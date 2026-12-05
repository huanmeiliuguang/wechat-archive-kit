"""Packed SHA-256 CAS and streaming official-backup MEDIA decryption.

The store keeps plaintext payload bytes in append-only pack files while the
SQLite index remains the content-addressed lookup authority.  Bytes after a
pack's committed length are never visible as CAS objects and are repaired on
an explicit reopen, which gives the caller a deterministic checkpoint boundary
without requiring one file and one fsync per object.
"""

from __future__ import annotations

import hashlib
import io
import os
import sqlite3
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Callable, Generic, Iterable, TypeVar

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


AES_BLOCK_SIZE = 16
DEFAULT_PACK_SIZE = 4 * 1024 * 1024 * 1024
DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024
INDEX_NAME = "packed-cas.sqlite"
PACK_DIRECTORY = "packs"
SCHEMA_VERSION = 1

_T = TypeVar("_T")


class PackedCasError(RuntimeError):
    """Raised when a packed CAS invariant fails closed."""


class AesStreamError(RuntimeError):
    """Raised when the official-backup AES stream is not strictly valid."""


@dataclass(frozen=True)
class PackedCasObject:
    sha256: str
    size: int
    pack_name: str
    offset: int
    reused: bool

    @property
    def pack_id(self) -> int:
        return int(self.pack_name[5:11])

    @property
    def length(self) -> int:
        return self.size

    @property
    def deduplicated(self) -> bool:
        return self.reused


@dataclass(frozen=True)
class PackedCasCommit:
    committed_object_count: int
    committed_payload_bytes: int
    pack_name: str | None
    pack_committed_length: int


@dataclass(frozen=True)
class PackedCasVerification:
    object_count: int
    payload_bytes: int
    pack_count: int
    pack_bytes: int


@dataclass(frozen=True)
class AesDecryptionReceipt:
    algorithm: str
    ciphertext_bytes: int
    ciphertext_sha256: str
    padding_bytes: int
    plaintext_bytes: int
    plaintext_sha256: str


@dataclass(frozen=True)
class GeneratedPutResult(Generic[_T]):
    object: PackedCasObject
    producer_result: _T


def _is_reparse_point(path: Path) -> bool:
    metadata = path.lstat()
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    attributes = getattr(metadata, "st_file_attributes", 0)
    return path.is_symlink() or bool(attributes & reparse_flag)


def _regular_single_link(path: Path, label: str) -> os.stat_result:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise PackedCasError(f"{label} is unavailable") from exc
    if (
        _is_reparse_point(path)
        or not stat.S_ISREG(metadata.st_mode)
        or metadata.st_nlink != 1
    ):
        raise PackedCasError(f"{label} is unsafe")
    return metadata


def _validate_sha256(value: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or value != value.lower()
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise PackedCasError("invalid SHA-256")
    return value


def _write_all(output: BinaryIO, value: bytes | bytearray | memoryview) -> int:
    view = memoryview(value)
    written = 0
    while written < len(view):
        amount = output.write(view[written:])
        if not isinstance(amount, int) or amount <= 0:
            raise OSError("short write")
        written += amount
    return written


def _clear(value: bytearray) -> None:
    value[:] = b"\x00" * len(value)


class _LimitedHashingWriter:
    def __init__(self, output: BinaryIO, maximum_bytes: int):
        self._output = output
        self._maximum_bytes = maximum_bytes
        self._digest = hashlib.sha256()
        self.size = 0

    @property
    def sha256(self) -> str:
        return self._digest.hexdigest()

    def write(self, value: bytes | bytearray | memoryview) -> int:
        if not isinstance(value, (bytes, bytearray, memoryview)):
            raise TypeError("packed CAS writes require bytes-like values")
        if self.size > self._maximum_bytes - len(value):
            raise PackedCasError("generated object exceeds expected maximum")
        amount = _write_all(self._output, value)
        self._digest.update(value)
        self.size += amount
        return amount

    def flush(self) -> None:
        self._output.flush()


class PackedSliceReader(io.RawIOBase):
    """Seekable, bounded view over one immutable committed pack slice."""

    def __init__(self, path: Path, offset: int, length: int):
        super().__init__()
        self._path = path
        self._offset = offset
        self._length = length
        self._position = 0
        self._stream = path.open("rb", buffering=0)

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        self._checkClosed()
        return self._position

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        self._checkClosed()
        if whence == os.SEEK_SET:
            target = offset
        elif whence == os.SEEK_CUR:
            target = self._position + offset
        elif whence == os.SEEK_END:
            target = self._length + offset
        else:
            raise ValueError("invalid whence")
        if target < 0:
            raise ValueError("negative seek position")
        self._position = min(target, self._length)
        return self._position

    def readinto(self, buffer: bytearray | memoryview) -> int:
        self._checkClosed()
        if self._position >= self._length:
            return 0
        view = memoryview(buffer).cast("B")
        amount = min(len(view), self._length - self._position)
        self._stream.seek(self._offset + self._position)
        result = self._stream.readinto(view[:amount])
        if result is None:
            result = 0
        if result != amount:
            raise PackedCasError("packed CAS slice short read")
        self._position += result
        return result

    def close(self) -> None:
        if not self.closed:
            self._stream.close()
        super().close()


class PackedContentAddressedStore:
    """Single-writer packed CAS with explicit durable batch commits."""

    def __init__(
        self,
        root: Path,
        *,
        pack_size: int = DEFAULT_PACK_SIZE,
        repair_uncommitted_tail: bool = True,
        connection: sqlite3.Connection | None = None,
        protect_file: Callable[[Path], None] | None = None,
    ):
        if (
            type(pack_size) is not int
            or pack_size <= 0
            or pack_size > DEFAULT_PACK_SIZE
        ):
            raise ValueError("pack_size must be in 1..4 GiB")
        source = Path(root)
        source.mkdir(parents=True, exist_ok=True)
        self.root = source.resolve(strict=True)
        if _is_reparse_point(self.root):
            raise PackedCasError("packed CAS root must not be a reparse point")
        self.packs = self.root / PACK_DIRECTORY
        self.packs.mkdir(exist_ok=True)
        if _is_reparse_point(self.packs):
            raise PackedCasError(
                "packed CAS pack directory must not be a reparse point"
            )
        self.pack_size = pack_size
        self._protect_file = protect_file
        self.index_path: Path | None = (
            self.root / INDEX_NAME if connection is None else None
        )
        existed = self.index_path is not None and self.index_path.exists()
        self._owns_connection = connection is None
        self._connection = (
            sqlite3.connect(self.index_path)
            if connection is None
            else connection
        )
        try:
            if self._owns_connection:
                self._connection.execute("PRAGMA foreign_keys=ON")
                self._connection.execute("PRAGMA journal_mode=DELETE")
                self._connection.execute("PRAGMA synchronous=FULL")
            self._create_schema()
            if existed and self.index_path is not None:
                _regular_single_link(self.index_path, "packed CAS index")
            self._validate_metadata()
            self._pending: dict[str, PackedCasObject] = {}
            self._pending_pack_ids: set[int] = set()
            self._closed = False
            self._recover_packs(repair_uncommitted_tail=repair_uncommitted_tail)
            self._current_pack_id = self._select_or_create_current_pack()
        except Exception:
            if self._owns_connection:
                self._connection.close()
            raise

    def _create_schema(self) -> None:
        self._connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS packed_cas_metadata(
              key TEXT PRIMARY KEY,
              value INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS packed_cas_packs(
              pack_id INTEGER PRIMARY KEY,
              pack_name TEXT NOT NULL UNIQUE,
              committed_length INTEGER NOT NULL,
              sealed INTEGER NOT NULL CHECK(sealed IN (0,1))
            );
            CREATE TABLE IF NOT EXISTS packed_cas_objects(
              sha256 TEXT PRIMARY KEY,
              size INTEGER NOT NULL,
              pack_id INTEGER NOT NULL REFERENCES packed_cas_packs(pack_id),
              offset INTEGER NOT NULL,
              UNIQUE(pack_id,offset)
            );
            """
        )
        self._connection.execute(
            "INSERT OR IGNORE INTO packed_cas_metadata(key,value) VALUES"
            "('schema_version',?),('pack_size',?)",
            (SCHEMA_VERSION, self.pack_size),
        )
        self._connection.commit()

    def _validate_metadata(self) -> None:
        rows = dict(
            self._connection.execute(
                "SELECT key,value FROM packed_cas_metadata"
            )
        )
        if rows != {
            "pack_size": self.pack_size,
            "schema_version": SCHEMA_VERSION,
        }:
            raise PackedCasError("packed CAS metadata mismatch")

    def _pack_path(self, pack_name: str) -> Path:
        if (
            not isinstance(pack_name, str)
            or len(pack_name) != len("pack-000000.bin")
            or not pack_name.startswith("pack-")
            or not pack_name.endswith(".bin")
            or not pack_name[5:11].isdigit()
        ):
            raise PackedCasError("invalid pack name")
        path = self.packs / pack_name
        if path.parent.resolve(strict=True) != self.packs:
            raise PackedCasError("pack path escaped root")
        return path

    def _recover_packs(self, *, repair_uncommitted_tail: bool) -> None:
        rows = self._connection.execute(
            "SELECT pack_id,pack_name,committed_length,sealed "
            "FROM packed_cas_packs ORDER BY pack_id"
        ).fetchall()
        expected_names = {row[1] for row in rows}
        actual_names = {path.name for path in self.packs.iterdir()}
        if actual_names != expected_names:
            raise PackedCasError("packed CAS member set mismatch")
        for _pack_id, name, committed_length, _sealed in rows:
            if (
                type(committed_length) is not int
                or committed_length < 0
                or committed_length > self.pack_size
            ):
                raise PackedCasError("invalid committed pack length")
            path = self._pack_path(name)
            metadata = _regular_single_link(path, "packed CAS pack")
            if self._protect_file is not None:
                self._protect_file(path)
            if metadata.st_size < committed_length:
                raise PackedCasError("pack is shorter than committed length")
            if metadata.st_size > committed_length:
                if not repair_uncommitted_tail:
                    raise PackedCasError("pack has an uncommitted tail")
                with path.open("r+b", buffering=0) as stream:
                    stream.truncate(committed_length)
                    stream.flush()
                    os.fsync(stream.fileno())

    def _select_or_create_current_pack(self) -> int:
        row = self._connection.execute(
            "SELECT pack_id FROM packed_cas_packs "
            "WHERE sealed=0 ORDER BY pack_id DESC"
        ).fetchone()
        if row is not None:
            return int(row[0])
        return self._create_pack()

    def _create_pack(self) -> int:
        row = self._connection.execute(
            "SELECT COALESCE(MAX(pack_id),-1)+1 FROM packed_cas_packs"
        ).fetchone()
        pack_id = int(row[0])
        if pack_id > 999999:
            raise PackedCasError("pack id limit exceeded")
        name = f"pack-{pack_id:06d}.bin"
        path = self._pack_path(name)
        with path.open("xb", buffering=0) as stream:
            stream.flush()
            os.fsync(stream.fileno())
        if self._protect_file is not None:
            self._protect_file(path)
        self._connection.execute(
            "INSERT INTO packed_cas_packs"
            "(pack_id,pack_name,committed_length,sealed) "
            "VALUES(?,?,0,0)",
            (pack_id, name),
        )
        self._connection.commit()
        return pack_id

    def _pack_row(self, pack_id: int) -> tuple[str, int, bool]:
        row = self._connection.execute(
            "SELECT pack_name,committed_length,sealed "
            "FROM packed_cas_packs "
            "WHERE pack_id=?",
            (pack_id,),
        ).fetchone()
        if row is None:
            raise PackedCasError("pack is missing from index")
        return str(row[0]), int(row[1]), bool(row[2])

    def _ensure_capacity(self, expected_max_size: int) -> tuple[int, str, Path]:
        if (
            type(expected_max_size) is not int
            or expected_max_size < 0
            or expected_max_size > self.pack_size
        ):
            raise ValueError("expected_max_size is outside pack capacity")
        pack_id = self._current_pack_id
        name, _committed, sealed = self._pack_row(pack_id)
        if sealed:
            raise PackedCasError("current pack is unexpectedly sealed")
        path = self._pack_path(name)
        current_size = _regular_single_link(path, "packed CAS pack").st_size
        if current_size > self.pack_size - expected_max_size:
            self.commit()
            self._connection.execute(
                "UPDATE packed_cas_packs SET sealed=1 WHERE pack_id=?",
                (pack_id,),
            )
            self._connection.commit()
            self._current_pack_id = self._create_pack()
            pack_id = self._current_pack_id
            name, _committed, _sealed = self._pack_row(pack_id)
            path = self._pack_path(name)
        return pack_id, name, path

    def _lookup(self, sha256: str) -> PackedCasObject | None:
        pending = self._pending.get(sha256)
        if pending is not None:
            return pending
        row = self._connection.execute(
            "SELECT o.size,p.pack_name,o.offset "
            "FROM packed_cas_objects AS o "
            "JOIN packed_cas_packs AS p ON p.pack_id=o.pack_id "
            "WHERE o.sha256=?",
            (sha256,),
        ).fetchone()
        if row is None:
            return None
        return PackedCasObject(
            sha256=sha256,
            size=int(row[0]),
            pack_name=str(row[1]),
            offset=int(row[2]),
            reused=True,
        )

    def put_generated(
        self,
        producer: Callable[[BinaryIO], _T],
        *,
        expected_max_size: int,
        expected_size: int | None = None,
    ) -> GeneratedPutResult[_T]:
        """Append producer output and return a pending CAS object.

        The caller must call ``commit`` at its chosen checkpoint boundary.
        Any producer error truncates only this uncommitted object.
        """

        self._require_open()
        if not callable(producer):
            raise TypeError("producer must be callable")
        if expected_size is not None and (
            type(expected_size) is not int
            or expected_size < 0
            or expected_size > expected_max_size
        ):
            raise ValueError("expected_size is invalid")
        pack_id, pack_name, path = self._ensure_capacity(expected_max_size)
        with path.open("r+b", buffering=0) as output:
            start = output.seek(0, os.SEEK_END)
            writer = _LimitedHashingWriter(output, expected_max_size)
            try:
                producer_result = producer(writer)
                writer.flush()
                if expected_size is not None and writer.size != expected_size:
                    raise PackedCasError("generated object size mismatch")
                sha256 = writer.sha256
                existing = self._lookup(sha256)
                if existing is not None:
                    output.truncate(start)
                    output.flush()
                    verified = self.verify_slice(sha256)
                    if verified.size != writer.size:
                        raise PackedCasError(
                            "SHA-256 collision or existing size mismatch"
                        )
                    return GeneratedPutResult(
                        PackedCasObject(
                            sha256=existing.sha256,
                            size=existing.size,
                            pack_name=existing.pack_name,
                            offset=existing.offset,
                            reused=True,
                        ),
                        producer_result,
                    )
                created = PackedCasObject(
                    sha256=sha256,
                    size=writer.size,
                    pack_name=pack_name,
                    offset=start,
                    reused=False,
                )
                self._pending[sha256] = created
                self._pending_pack_ids.add(pack_id)
                return GeneratedPutResult(created, producer_result)
            except Exception:
                output.truncate(start)
                output.flush()
                raise

    def put_stream(
        self,
        source: BinaryIO | Iterable[bytes | bytearray | memoryview],
        *,
        expected_max_size: int,
        expected_size: int | None = None,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
    ) -> PackedCasObject:
        if type(chunk_size) is not int or chunk_size <= 0:
            raise ValueError("chunk_size must be positive")

        def produce(output: BinaryIO) -> None:
            reader = getattr(source, "read", None)
            if callable(reader):
                while True:
                    chunk = reader(chunk_size)
                    if not chunk:
                        return
                    if not isinstance(chunk, (bytes, bytearray, memoryview)):
                        raise TypeError(
                            "source.read() must return bytes-like values"
                        )
                    _write_all(output, chunk)
            else:
                for chunk in source:
                    if not isinstance(chunk, (bytes, bytearray, memoryview)):
                        raise TypeError(
                            "source iterable must yield bytes-like values"
                        )
                    if chunk:
                        _write_all(output, chunk)

        return self.put_generated(
            produce,
            expected_max_size=expected_max_size,
            expected_size=expected_size,
        ).object

    def commit(self) -> PackedCasCommit:
        self._require_open()
        if not self._pending:
            name, committed, _sealed = self._pack_row(self._current_pack_id)
            return PackedCasCommit(0, 0, name, committed)
        pack_lengths: dict[int, int] = {}
        for pack_id in sorted(self._pending_pack_ids):
            name, _committed, _sealed = self._pack_row(pack_id)
            path = self._pack_path(name)
            with path.open("r+b", buffering=0) as stream:
                stream.flush()
                os.fsync(stream.fileno())
                pack_lengths[pack_id] = stream.seek(0, os.SEEK_END)
        objects = list(self._pending.values())
        try:
            if not self._connection.in_transaction:
                self._connection.execute("BEGIN IMMEDIATE")
            for item in objects:
                row = self._connection.execute(
                    "SELECT pack_id FROM packed_cas_packs WHERE pack_name=?",
                    (item.pack_name,),
                ).fetchone()
                if row is None:
                    raise PackedCasError("pending object pack is missing")
                self._connection.execute(
                    "INSERT INTO packed_cas_objects"
                    "(sha256,size,pack_id,offset) "
                    "VALUES(?,?,?,?)",
                    (item.sha256, item.size, int(row[0]), item.offset),
                )
            for pack_id, length in pack_lengths.items():
                self._connection.execute(
                    "UPDATE packed_cas_packs SET committed_length=? "
                    "WHERE pack_id=?",
                    (length, pack_id),
                )
            self._connection.commit()
        except Exception:
            self._connection.rollback()
            raise
        committed_count = len(objects)
        committed_bytes = sum(item.size for item in objects)
        self._pending.clear()
        self._pending_pack_ids.clear()
        name, committed, _sealed = self._pack_row(self._current_pack_id)
        return PackedCasCommit(
            committed_count,
            committed_bytes,
            name,
            committed,
        )

    def abort_pending(self) -> None:
        self._require_open()
        for pack_id in sorted(self._pending_pack_ids):
            name, committed, _sealed = self._pack_row(pack_id)
            path = self._pack_path(name)
            with path.open("r+b", buffering=0) as stream:
                stream.truncate(committed)
                stream.flush()
                os.fsync(stream.fileno())
        self._pending.clear()
        self._pending_pack_ids.clear()

    def open_slice(
        self,
        sha256: str | PackedCasObject,
    ) -> PackedSliceReader:
        self._require_open()
        if isinstance(sha256, PackedCasObject):
            sha256 = sha256.sha256
        value = self._lookup(_validate_sha256(sha256))
        if value is None:
            raise PackedCasError("packed CAS object is missing")
        path = self._pack_path(value.pack_name)
        metadata = _regular_single_link(path, "packed CAS pack")
        if value.offset > metadata.st_size or value.size > metadata.st_size - value.offset:
            raise PackedCasError("packed CAS slice is out of bounds")
        return PackedSliceReader(path, value.offset, value.size)

    def verify_slice(
        self,
        sha256: str | PackedCasObject,
        *,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
    ) -> PackedCasObject:
        self._require_open()
        if isinstance(sha256, PackedCasObject):
            sha256 = sha256.sha256
        sha256 = _validate_sha256(sha256)
        if type(chunk_size) is not int or chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        value = self._lookup(sha256)
        if value is None:
            raise PackedCasError("packed CAS object is missing")
        digest = hashlib.sha256()
        size = 0
        with self.open_slice(sha256) as source:
            while chunk := source.read(chunk_size):
                digest.update(chunk)
                size += len(chunk)
        if digest.hexdigest() != sha256 or size != value.size:
            raise PackedCasError("packed CAS slice failed verification")
        return PackedCasObject(
            sha256=value.sha256,
            size=value.size,
            pack_name=value.pack_name,
            offset=value.offset,
            reused=value.reused,
        )

    def verify_all_slices(
        self,
        *,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
    ) -> PackedCasVerification:
        self._require_open()
        if self._pending:
            raise PackedCasError("cannot verify all slices with pending objects")
        if type(chunk_size) is not int or chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        rows = self._connection.execute(
            "SELECT p.pack_id,p.pack_name,p.committed_length,"
            "o.sha256,o.size,o.offset "
            "FROM packed_cas_packs AS p "
            "LEFT JOIN packed_cas_objects AS o ON o.pack_id=p.pack_id "
            "ORDER BY p.pack_id,o.offset"
        )
        pack_count = 0
        object_count = 0
        payload_bytes = 0
        pack_bytes = 0
        current_pack: int | None = None
        current_stream: BinaryIO | None = None
        cursor = 0
        committed = 0
        try:
            for (
                pack_id,
                pack_name,
                pack_committed,
                sha256,
                size,
                offset,
            ) in rows:
                pack_id = int(pack_id)
                if current_pack != pack_id:
                    if current_pack is not None and cursor != committed:
                        raise PackedCasError(
                            "pack index does not close its bytes"
                        )
                    if current_stream is not None:
                        current_stream.close()
                    current_pack = pack_id
                    cursor = 0
                    committed = int(pack_committed)
                    path = self._pack_path(str(pack_name))
                    metadata = _regular_single_link(
                        path, "packed CAS pack"
                    )
                    if metadata.st_size != committed:
                        raise PackedCasError(
                            "pack length differs from committed length"
                        )
                    current_stream = path.open("rb", buffering=0)
                    pack_count += 1
                    pack_bytes += committed
                if sha256 is None:
                    continue
                if (
                    type(size) is not int
                    or type(offset) is not int
                    or size < 0
                    or offset != cursor
                    or size > committed - offset
                ):
                    raise PackedCasError(
                        "pack index has a gap, overlap or bounds error"
                    )
                if current_stream is None:
                    raise PackedCasError("pack stream is unavailable")
                digest = hashlib.sha256()
                remaining = size
                while remaining:
                    block = current_stream.read(
                        min(chunk_size, remaining)
                    )
                    if not block:
                        raise PackedCasError(
                            "packed CAS slice short read"
                        )
                    digest.update(block)
                    remaining -= len(block)
                if digest.hexdigest() != _validate_sha256(str(sha256)):
                    raise PackedCasError(
                        "packed CAS slice failed verification"
                    )
                cursor += size
                object_count += 1
                payload_bytes += size
            if current_pack is not None and cursor != committed:
                raise PackedCasError(
                    "pack index does not close its bytes"
                )
        finally:
            if current_stream is not None:
                current_stream.close()
        return PackedCasVerification(
            object_count=object_count,
            payload_bytes=payload_bytes,
            pack_count=pack_count,
            pack_bytes=pack_bytes,
        )

    def _require_open(self) -> None:
        if self._closed:
            raise PackedCasError("packed CAS is closed")

    def close(self) -> None:
        if self._closed:
            return
        if self._pending:
            raise PackedCasError("packed CAS has uncommitted objects")
        if self._owns_connection:
            self._connection.close()
        self._closed = True

    checkpoint = commit


class PackedCas(PackedContentAddressedStore):
    """M1-facing API using an optional caller-owned checkpoint database."""

    def __init__(
        self,
        root: Path,
        connection: sqlite3.Connection | None = None,
        *,
        pack_size_bytes: int = DEFAULT_PACK_SIZE,
        repair_uncommitted_tail: bool = True,
        protect_file: Callable[[Path], None] | None = None,
    ):
        super().__init__(
            root,
            pack_size=pack_size_bytes,
            repair_uncommitted_tail=repair_uncommitted_tail,
            connection=connection,
            protect_file=protect_file,
        )


def decrypt_aes128_ecb_pkcs7_fragments(
    fragments: Iterable[bytes | bytearray | memoryview],
    passphrase: bytes | bytearray | memoryview,
    output: BinaryIO,
    *,
    expected_ciphertext_bytes: int | None = None,
    maximum_ciphertext_bytes: int | None = None,
    require_nonempty_plaintext: bool = True,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> AesDecryptionReceipt:
    """Decrypt arbitrary fragment/chunk boundaries with strict PKCS#7.

    Only the final plaintext block is retained until padding is validated.
    The output must be a caller-owned uncommitted sink because an exception may
    occur after earlier plaintext blocks have already been written.
    """

    if not isinstance(passphrase, (bytes, bytearray, memoryview)):
        raise AesStreamError("passphrase must be bytes-like")
    if len(passphrase) != 32:
        raise AesStreamError("passphrase must be exactly 32 bytes")
    if type(chunk_size) is not int or chunk_size <= 0:
        raise AesStreamError("chunk_size must be a positive integer")
    for value, label in (
        (expected_ciphertext_bytes, "expected_ciphertext_bytes"),
        (maximum_ciphertext_bytes, "maximum_ciphertext_bytes"),
    ):
        if value is not None and (type(value) is not int or value <= 0):
            raise AesStreamError(f"{label} must be a positive integer")
    if (
        expected_ciphertext_bytes is not None
        and maximum_ciphertext_bytes is not None
        and expected_ciphertext_bytes > maximum_ciphertext_bytes
    ):
        raise AesStreamError("expected ciphertext exceeds maximum")

    key = bytearray(memoryview(passphrase)[:16])
    carry = bytearray()
    tail = bytearray()
    cipher_hash = hashlib.sha256()
    plain_hash = hashlib.sha256()
    ciphertext_bytes = 0
    plaintext_bytes = 0
    decryptor = None
    try:
        decryptor = Cipher(
            algorithms.AES(bytes(key)),
            modes.ECB(),
        ).decryptor()
        for raw in fragments:
            if not isinstance(raw, (bytes, bytearray, memoryview)):
                raise AesStreamError("ciphertext fragment must be bytes-like")
            if not raw:
                continue
            raw_view = memoryview(raw).cast("B")
            for position in range(0, len(raw_view), chunk_size):
                value = raw_view[position : position + chunk_size]
                if (
                    maximum_ciphertext_bytes is not None
                    and ciphertext_bytes
                    > maximum_ciphertext_bytes - len(value)
                ):
                    raise AesStreamError("ciphertext exceeds maximum")
                ciphertext_bytes += len(value)
                cipher_hash.update(value)
                carry.extend(value)
                aligned = len(carry) - (len(carry) % AES_BLOCK_SIZE)
                if aligned == 0:
                    continue
                decrypted = bytearray(
                    decryptor.update(bytes(carry[:aligned]))
                )
                del carry[:aligned]
                if tail:
                    _write_all(output, tail)
                    plain_hash.update(tail)
                    plaintext_bytes += len(tail)
                    _clear(tail)
                    tail.clear()
                if len(decrypted) > AES_BLOCK_SIZE:
                    emitted = memoryview(decrypted)[:-AES_BLOCK_SIZE]
                    _write_all(output, emitted)
                    plain_hash.update(emitted)
                    plaintext_bytes += len(emitted)
                tail.extend(decrypted[-AES_BLOCK_SIZE:])
                _clear(decrypted)
        if (
            expected_ciphertext_bytes is not None
            and ciphertext_bytes != expected_ciphertext_bytes
        ):
            raise AesStreamError("ciphertext length mismatch")
        if (
            ciphertext_bytes == 0
            or ciphertext_bytes % AES_BLOCK_SIZE
            or carry
        ):
            raise AesStreamError("ciphertext is empty or not block aligned")
        final = decryptor.finalize()
        if final:
            raise AesStreamError("unexpected AES final output")
        if len(tail) != AES_BLOCK_SIZE:
            raise AesStreamError("final plaintext block is unavailable")
        padding = tail[-1]
        if (
            padding < 1
            or padding > AES_BLOCK_SIZE
            or tail[-padding:] != bytes([padding]) * padding
        ):
            raise AesStreamError("strict PKCS#7 padding is invalid")
        final_plaintext = memoryview(tail)[:-padding]
        if final_plaintext:
            _write_all(output, final_plaintext)
            plain_hash.update(final_plaintext)
            plaintext_bytes += len(final_plaintext)
        if require_nonempty_plaintext and plaintext_bytes == 0:
            raise AesStreamError("plaintext is empty")
        return AesDecryptionReceipt(
            algorithm="aes_128_ecb_passphrase_prefix_16_pkcs7_strict",
            ciphertext_bytes=ciphertext_bytes,
            ciphertext_sha256=cipher_hash.hexdigest(),
            padding_bytes=padding,
            plaintext_bytes=plaintext_bytes,
            plaintext_sha256=plain_hash.hexdigest(),
        )
    except AesStreamError:
        raise
    except (TypeError, ValueError, OSError) as exc:
        raise AesStreamError("AES stream decryption failed") from exc
    finally:
        _clear(key)
        _clear(carry)
        _clear(tail)


def decrypt_aes_ecb_pkcs7_stream(
    cipher_chunks: Iterable[bytes | bytearray | memoryview],
    key: bytes | bytearray | memoryview,
    sink: BinaryIO,
    *,
    expected_ciphertext_bytes: int | None = None,
    maximum_ciphertext_bytes: int | None = None,
    require_nonempty_plaintext: bool = True,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> AesDecryptionReceipt:
    """M1-facing alias with explicit stream terminology."""

    return decrypt_aes128_ecb_pkcs7_fragments(
        cipher_chunks,
        key,
        sink,
        expected_ciphertext_bytes=expected_ciphertext_bytes,
        maximum_ciphertext_bytes=maximum_ciphertext_bytes,
        require_nonempty_plaintext=require_nonempty_plaintext,
        chunk_size=chunk_size,
    )

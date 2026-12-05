from __future__ import annotations

import hashlib
import os
import stat
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO


CAS_CHUNK_BYTES = 4 * 1024 * 1024


class CasError(RuntimeError):
    pass


@dataclass(frozen=True)
class CasObject:
    sha256: str
    size: int
    path: Path
    reused: bool


def _is_reparse_point(path: Path) -> bool:
    metadata = path.lstat()
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    attributes = getattr(metadata, "st_file_attributes", 0)
    return path.is_symlink() or bool(attributes & reparse_flag)


def _hash_file(path: Path, *, chunk_size: int = CAS_CHUNK_BYTES) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as source:
        while chunk := source.read(chunk_size):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


class ContentAddressedStore:
    def __init__(self, root: Path):
        source = Path(root)
        source.mkdir(parents=True, exist_ok=True)
        self.root = source.resolve(strict=True)
        if _is_reparse_point(self.root):
            raise CasError("CAS root must not be a reparse point")
        self.staging = self.root / ".staging"
        self.staging.mkdir(exist_ok=True)
        if _is_reparse_point(self.staging):
            raise CasError("CAS staging must not be a reparse point")

    def path_for(self, sha256: str) -> Path:
        if (
            len(sha256) != 64
            or sha256 != sha256.lower()
            or any(character not in "0123456789abcdef" for character in sha256)
        ):
            raise CasError("invalid SHA-256")
        return self.root / "sha256" / sha256[:2] / sha256

    def put_stream(
        self,
        source: BinaryIO,
        *,
        chunk_size: int = CAS_CHUNK_BYTES,
    ) -> CasObject:
        if chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        temporary = self.staging / f"{uuid.uuid4().hex}.tmp"
        digest = hashlib.sha256()
        size = 0
        try:
            with temporary.open("xb") as output:
                while chunk := source.read(chunk_size):
                    output.write(chunk)
                    digest.update(chunk)
                    size += len(chunk)
                output.flush()
                os.fsync(output.fileno())
            sha256 = digest.hexdigest()
            destination = self.path_for(sha256)
            destination.parent.mkdir(parents=True, exist_ok=True)
            if _is_reparse_point(destination.parent):
                raise CasError("CAS shard must not be a reparse point")
            if destination.exists():
                if _is_reparse_point(destination) or not destination.is_file():
                    raise CasError("existing CAS object is unsafe")
                actual_hash, actual_size = _hash_file(destination)
                if actual_hash != sha256 or actual_size != size:
                    raise CasError("existing CAS object failed verification")
                return CasObject(sha256, size, destination, True)
            try:
                os.rename(temporary, destination)
            except FileExistsError:
                actual_hash, actual_size = _hash_file(destination)
                if actual_hash != sha256 or actual_size != size:
                    raise CasError("racing CAS object failed verification")
                return CasObject(sha256, size, destination, True)
            return CasObject(sha256, size, destination, False)
        finally:
            if temporary.exists():
                temporary.unlink()

    def put_bytes(self, value: bytes | bytearray) -> CasObject:
        from io import BytesIO

        return self.put_stream(BytesIO(value))

    def read_verified(self, sha256: str) -> bytes:
        path = self.path_for(sha256)
        if _is_reparse_point(path) or not path.is_file():
            raise CasError("CAS object is missing or unsafe")
        actual_hash, _size = _hash_file(path)
        if actual_hash != sha256:
            raise CasError("CAS object failed verification")
        return path.read_bytes()

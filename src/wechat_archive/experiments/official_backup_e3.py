"""Bounded official-backup TEXT/MEDIA candidate materialization (WP-31-E3)."""

from __future__ import annotations

import hashlib
import io
import os
import re
import sqlite3
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

from PIL import Image
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from wechat_archive.analysis.real_artifact import (
    RealDiscoveryError,
    build_and_verify_staging_manifest,
    canonical_json,
    ensure_no_reparse_components,
    parse_canonical_json,
    publish_staging_directory,
    read_manifest_bound_canonical_json,
    verified_artifact,
    verify_staging_manifest,
    write_json,
)
from wechat_archive.capture.manifest import is_reparse_point
from wechat_archive.experiments.official_backup_e1 import (
    AES_BLOCK_SIZE,
    MEDIA_CONTAINER_PATTERN,
    TEXT_CONTAINER_PATTERN,
    _open_selection_database,
    _parse_wire_fields,
    _source_record,
    _validate_builtin_string,
    _bind_e1_inputs,
)
from wechat_archive.experiments.official_backup_e2_p2 import (
    validate_bak_chat_msg_list_compatibility,
)
from wechat_archive.experiments.official_backup_key import (
    INTAKE_ID_PATTERN,
    SOURCE_ID_PATTERN,
    _GlobalObservationLock,
    _reject_sensitive_output,
    _safe_output_root,
    _validate_code_commit,
    _validate_hash,
    _validate_id,
)
from wechat_archive.experiments.official_backup_secure import (
    KEYRING_ID_PATTERN,
    SCHEMA_ID_PATTERN,
)
from wechat_archive.security.keyring import (
    KeyringError,
    audit_file_acl,
    clear_mutable,
    restrict_file_acl,
)
from wechat_archive.sources.official_backup import (
    OfficialBackupError,
    _count_weixin_processes,
    _probe_conflicting_lock,
    _require_weixin_stopped,
    _safe_existing_directory,
    _same_topology,
    _scan_source,
    _topology_summary,
)
from wechat_archive.sources.official_backup_e0 import rank_image_variants


SOURCE_TYPE = "official_backup"
ARTIFACT_KIND = "official_backup_e3_candidate"
E3_ID_PATTERN = re.compile(
    r"^official-backup-e3-candidate-[A-Za-z0-9][A-Za-z0-9._-]{0,103}$"
)
OPERATION_ID_PATTERN = re.compile(
    r"^wp31-e3-[A-Za-z0-9][A-Za-z0-9._-]{0,99}$"
)
P2_ID_PATTERN = re.compile(
    r"^official-backup-e2-protobuf-compatibility-"
    r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}$"
)
ARCHIVE_VERSION_ID_PATTERN = re.compile(
    r"^archive-version-semantic-[0-9a-f]{32}$"
)
MAX_TEXT_EXTENTS = 256
MAX_TEXT_CIPHERTEXT_BYTES = 256 * 1024 * 1024
SENTINEL_EXTENTS = 64
MAX_MEDIA_GROUPS = 128
MAX_MEDIA_CIPHERTEXT_BYTES = 512 * 1024 * 1024
MAX_MEDIA_FRAGMENTS_PER_VARIANT = 4096
MAX_IMAGE_PIXELS = 100_000_000
CHUNK_SIZE = 1024 * 1024
RATE_LIMIT_BPS = 4 * 1024 * 1024
PARSER_VERSION = "official-backup-e3-historical-semantic-candidate-v1"
REPORT_NAME = "e3-report.json"
RECEIPT_NAME = "verification-receipt.json"
CANDIDATE_DB_NAME = "official-candidate.sqlite"


class OfficialBackupE3Error(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


@dataclass(frozen=True)
class Extent:
    container: str
    offset: int
    length: int

    @property
    def end(self) -> int:
        return self.offset + self.length


@dataclass(frozen=True)
class Fragment:
    container: str
    inner_offset: int
    length: int
    source_offset: int


@dataclass(frozen=True)
class MediaPlan:
    map_key: Any
    total_length: int
    fragments: tuple[Fragment, ...]


def _error(code: str, message: str) -> OfficialBackupE3Error:
    return OfficialBackupE3Error(code, f"official backup E3 {message}")


def _checked_int(
    value: Any,
    field: str,
    *,
    minimum: int = 0,
    maximum: int = (1 << 63) - 1,
) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise _error("bounded_contract_invalid", f"{field} 合同无效")
    return value


def _sha256_bytes(value: bytes | bytearray | memoryview) -> str:
    return hashlib.sha256(value).hexdigest()


def _stable_id(prefix: str, value: object) -> str:
    return prefix + hashlib.sha256(canonical_json(value)).hexdigest()


def select_bounded_text_extents(
    rows: Iterable[Sequence[Any]],
    *,
    extent_cap: int = MAX_TEXT_EXTENTS,
    byte_cap: int = MAX_TEXT_CIPHERTEXT_BYTES,
    sentinel_count: int = SENTINEL_EXTENTS,
) -> dict[str, Any]:
    """Validate, sort and cap distinct extents; values remain private."""

    extent_cap = _checked_int(extent_cap, "extent_cap", minimum=1, maximum=256)
    byte_cap = _checked_int(
        byte_cap,
        "byte_cap",
        minimum=AES_BLOCK_SIZE,
        maximum=MAX_TEXT_CIPHERTEXT_BYTES,
    )
    sentinel_count = _checked_int(
        sentinel_count,
        "sentinel_count",
        minimum=1,
        maximum=extent_cap,
    )
    normalized: list[Extent] = []
    seen: set[tuple[str, int, int]] = set()
    for row in rows:
        if len(row) != 3:
            raise _error("text_extent_invalid", "TEXT extent 行无效")
        offset = _checked_int(row[0], "TEXT offset")
        length = _checked_int(
            row[1],
            "TEXT length",
            minimum=AES_BLOCK_SIZE,
            maximum=16 * 1024 * 1024,
        )
        container = row[2]
        if (
            length % AES_BLOCK_SIZE
            or not isinstance(container, str)
            or TEXT_CONTAINER_PATTERN.fullmatch(container) is None
            or offset > (1 << 63) - 1 - length
        ):
            raise _error("text_extent_invalid", "TEXT extent 合同无效")
        identity = (container, offset, length)
        if identity in seen:
            raise _error("text_extent_duplicate", "TEXT extent 重复")
        seen.add(identity)
        normalized.append(Extent(container, offset, length))
    if not normalized:
        raise _error("text_extent_unavailable", "没有 TEXT extent")
    normalized.sort(key=lambda item: (item.container, item.offset, item.length))
    for previous, current in zip(normalized, normalized[1:]):
        if (
            previous.container == current.container
            and current.offset < previous.end
        ):
            raise _error("text_extent_overlap", "TEXT extent 非相同范围重叠")

    sentinel_target = min(sentinel_count, len(normalized), extent_cap)
    if sentinel_target == 1:
        sentinel_indexes = [0]
    else:
        sentinel_indexes = [
            (index * (len(normalized) - 1)) // (sentinel_target - 1)
            for index in range(sentinel_target)
        ]
    sentinel_indexes = list(dict.fromkeys(sentinel_indexes))
    sentinels = [normalized[index] for index in sentinel_indexes]
    selected: list[Extent] = []
    selected_set: set[Extent] = set()
    total = 0
    for extent in (*sentinels, *normalized):
        if extent in selected_set:
            continue
        if len(selected) >= extent_cap or total + extent.length > byte_cap:
            continue
        selected.append(extent)
        selected_set.add(extent)
        total += extent.length
    if not selected or any(item not in selected_set for item in sentinels):
        raise _error("text_budget_insufficient", "TEXT sentinel 超出字节额度")
    physical = sorted(selected, key=lambda item: (item.container, item.offset))
    sentinels_physical = sorted(
        sentinels,
        key=lambda item: (item.container, item.offset),
    )
    remaining = [item for item in physical if item not in set(sentinels)]
    return {
        "all_extent_count": len(normalized),
        "selected_extents": tuple(physical),
        "sentinel_extents": tuple(sentinels_physical),
        "remaining_extents": tuple(remaining),
        "selected_ciphertext_bytes": total,
        "extent_cap_reached": len(selected) == extent_cap,
        "byte_cap_reached": (
            len(selected) < min(extent_cap, len(normalized))
        ),
    }


def _decode_historical_messages(
    plaintext: bytes | bytearray | memoryview,
    *,
    work_id: str,
) -> list[dict[str, Any]]:
    validation = validate_bak_chat_msg_list_compatibility(plaintext)
    top = _parse_wire_fields(plaintext)
    messages = [
        value for number, wire, value in top if number == 2 and wire == 2
    ]
    if len(messages) != validation.message_count:
        raise _error("protobuf_count_mismatch", "protobuf count 不闭合")
    decoded: list[dict[str, Any]] = []
    for ordinal, raw_message in enumerate(messages):
        fields = _parse_wire_fields(raw_message)

        def one(number: int, wire: int, required: bool = False) -> Any:
            values = [
                value
                for observed, observed_wire, value in fields
                if observed == number and observed_wire == wire
            ]
            if len(values) > 1 or (required and len(values) != 1):
                raise _error(
                    "protobuf_candidate_field_invalid",
                    "protobuf 历史语义候选字段无效",
                )
            return values[0] if values else None

        message_type = one(1, 0, True)
        from_user = _validate_builtin_string(one(3, 2, True))
        to_user = _validate_builtin_string(one(4, 2, True))
        content = _validate_builtin_string(one(5, 2, True))
        seconds = one(7, 0, True)
        legacy_id = one(9, 0, True)
        new_id = one(16, 0)
        milliseconds = one(18, 0)
        media_ids = tuple(
            _validate_builtin_string(value)
            for number, wire, value in fields
            if number == 11 and wire == 2
        )
        if any(
            not value
            or len(value) > 1024
            or any(ord(character) < 32 for character in value)
            for value in media_ids
        ):
            raise _error(
                "media_identifier_invalid",
                "protobuf media identifier 无效",
            )
        timestamp_ms = (
            milliseconds
            if type(milliseconds) is int
            else _checked_int(seconds, "clientMsgTime") * 1000
        )
        candidate_key = {
            "work_id": work_id,
            "ordinal": ordinal,
            "legacy_id": legacy_id,
            "new_id": new_id,
        }
        decoded.append(
            {
                "candidate_message_id": _stable_id(
                    "official-message-", candidate_key
                ),
                "content": content,
                "content_sha256": hashlib.sha256(
                    content.encode("utf-8")
                ).hexdigest(),
                "from_user": from_user,
                "media_ids": media_ids,
                "message_type": message_type,
                "ordinal": ordinal,
                "timestamp_ms": timestamp_ms,
                "to_user": to_user,
            }
        )
    return decoded


def decrypt_bounded_segment(
    ciphertext: bytes | bytearray | memoryview,
    passphrase: bytes | bytearray,
    *,
    maximum_bytes: int,
) -> bytearray:
    if (
        not ciphertext
        or len(ciphertext) % AES_BLOCK_SIZE
        or len(ciphertext) > maximum_bytes
        or len(passphrase) != 32
    ):
        raise _error("ciphertext_contract_invalid", "ciphertext/key 合同无效")
    output = bytearray(len(ciphertext))
    buffer: bytearray | None = None
    try:
        decryptor = Cipher(
            algorithms.AES(bytes(passphrase[:16])),
            modes.ECB(),
        ).decryptor()
        buffer = bytearray(len(ciphertext) + AES_BLOCK_SIZE - 1)
        written = decryptor.update_into(ciphertext, buffer)
        tail = decryptor.finalize()
        buffer[written : written + len(tail)] = tail
        written += len(tail)
        if written != len(ciphertext):
            raise ValueError("unexpected AES output length")
        output[:] = buffer[:written]
        pad = output[-1]
        if (
            pad < 1
            or pad > AES_BLOCK_SIZE
            or output[-pad:] != bytes([pad]) * pad
        ):
            raise _error("pkcs7_padding_invalid", "PKCS#7 padding 无效")
        del output[-pad:]
        if not output:
            raise _error("plaintext_empty", "plaintext 为空")
        return output
    except OfficialBackupE3Error:
        clear_mutable(output)
        raise
    except (TypeError, ValueError) as exc:
        clear_mutable(output)
        raise _error("aes_decrypt_failed", "AES 解密失败") from exc
    finally:
        if buffer is not None:
            clear_mutable(buffer)


def validate_media_plan(rows: Iterable[Sequence[Any]]) -> MediaPlan:
    fragments: list[Fragment] = []
    map_key: Any = None
    total_length: int | None = None
    for row in rows:
        if len(row) != 6:
            raise _error("media_fragment_invalid", "MEDIA fragment 行无效")
        key, inner, length, total, source, container = row
        if map_key is None:
            map_key = key
        elif key != map_key:
            raise _error("media_map_key_mismatch", "MEDIA MapKey 不一致")
        inner = _checked_int(inner, "InnerOffSet")
        length = _checked_int(length, "Length", minimum=1)
        total = _checked_int(
            total,
            "TotalLen",
            minimum=AES_BLOCK_SIZE,
            maximum=MAX_MEDIA_CIPHERTEXT_BYTES,
        )
        source = _checked_int(source, "OffSet")
        if (
            length % AES_BLOCK_SIZE
            or total % AES_BLOCK_SIZE
            or not isinstance(container, str)
            or MEDIA_CONTAINER_PATTERN.fullmatch(container) is None
        ):
            raise _error(
                "media_ciphertext_contract_invalid",
                "MEDIA ciphertext 合同无效",
            )
        if total_length is None:
            total_length = total
        elif total_length != total:
            raise _error("media_total_mismatch", "MEDIA TotalLen 不一致")
        fragments.append(Fragment(container, inner, length, source))
    if (
        map_key is None
        or total_length is None
        or not fragments
        or len(fragments) > MAX_MEDIA_FRAGMENTS_PER_VARIANT
    ):
        raise _error("media_fragment_set_invalid", "MEDIA fragment 集合无效")
    fragments.sort(
        key=lambda item: (
            item.inner_offset,
            item.container,
            item.source_offset,
            item.length,
        )
    )
    cursor = 0
    identities: set[tuple[str, int, int, int]] = set()
    for fragment in fragments:
        identity = (
            fragment.container,
            fragment.inner_offset,
            fragment.source_offset,
            fragment.length,
        )
        if identity in identities:
            raise _error("media_fragment_duplicate", "MEDIA fragment 重复")
        identities.add(identity)
        if fragment.inner_offset != cursor:
            raise _error(
                "media_fragment_coverage_invalid",
                "MEDIA fragment 存在洞或重叠",
            )
        cursor += fragment.length
    if cursor != total_length:
        raise _error(
            "media_fragment_coverage_invalid",
            "MEDIA fragment 总长不闭合",
        )
    return MediaPlan(map_key, total_length, tuple(fragments))


def validate_static_image(
    plaintext: bytes | bytearray,
) -> dict[str, Any]:
    if not plaintext:
        raise _error("media_image_decode_failed", "静态图片为空")
    try:
        raw = bytes(plaintext)
        with Image.open(io.BytesIO(raw)) as probe:
            family = (probe.format or "").upper()
            width, height = probe.size
            frames = int(getattr(probe, "n_frames", 1))
            if (
                family not in {"BMP", "GIF", "JPEG", "PNG", "TIFF", "WEBP"}
                or frames != 1
                or width <= 0
                or height <= 0
                or width * height > MAX_IMAGE_PIXELS
            ):
                raise ValueError("unsupported or non-static image")
            probe.verify()
        with Image.open(io.BytesIO(raw)) as decoded:
            decoded.load()
            if decoded.size != (width, height):
                raise ValueError("image dimensions changed")
        return {
            "decoded_bytes": len(raw),
            "decoded_sha256": hashlib.sha256(raw).hexdigest(),
            "format_family": family.casefold(),
            "height": height,
            "width": width,
        }
    except (OSError, SyntaxError, ValueError, Image.DecompressionBombError) as exc:
        raise _error(
            "media_image_decode_failed",
            "MEDIA 不是可完整解码的静态图片",
        ) from exc


class _RateLimiter:
    def __init__(self, rate_bps: int = RATE_LIMIT_BPS):
        self.rate_bps = rate_bps
        self.started = time.monotonic()
        self.bytes = 0

    def account(self, amount: int) -> None:
        self.bytes += amount
        target = self.bytes / self.rate_bps
        elapsed = time.monotonic() - self.started
        if target > elapsed:
            time.sleep(min(target - elapsed, 1.0))


def _copy_range(
    record: Any,
    *,
    offset: int,
    length: int,
    destination: Path,
    limiter: _RateLimiter,
    process_counter: Callable[[], int],
) -> str:
    if offset < 0 or length <= 0 or offset > record.size - length:
        raise _error("source_range_out_of_bounds", "source range 越界")
    digest = hashlib.sha256()
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        _require_weixin_stopped(process_counter)
        with record.path.open("rb", buffering=0) as source, destination.open(
            "xb", buffering=0
        ) as output:
            before = os.fstat(source.fileno())
            if (
                before.st_size,
                before.st_mtime_ns,
                before.st_ino,
            ) != record.identity:
                raise _error(
                    "source_changed_before_read",
                    "source 在读取前变化",
                )
            source.seek(offset)
            remaining = length
            while remaining:
                _require_weixin_stopped(process_counter)
                chunk = source.read(min(CHUNK_SIZE, remaining))
                if not chunk:
                    raise _error("source_short_read", "source range 短读")
                output.write(chunk)
                digest.update(chunk)
                remaining -= len(chunk)
                limiter.account(len(chunk))
            output.flush()
            os.fsync(output.fileno())
            after = os.fstat(source.fileno())
            if (
                after.st_size,
                after.st_mtime_ns,
                after.st_ino,
            ) != record.identity:
                raise _error(
                    "source_changed_during_read",
                    "source 在读取中变化",
                )
        restrict_file_acl(destination)
        audit_file_acl(destination)
        return digest.hexdigest()
    except (KeyringError, OSError, OfficialBackupError) as exc:
        if isinstance(exc, OfficialBackupE3Error):
            raise
        raise _error("source_copy_failed", "source range 复制失败") from exc


def _read_private(path: Path, expected_size: int) -> bytearray:
    try:
        safe = ensure_no_reparse_components(
            path,
            code="e3_private_path_unsafe",
            public_message="official backup E3 私有路径不安全",
        ).resolve(strict=True)
        if (
            is_reparse_point(safe)
            or not stat.S_ISREG(safe.lstat().st_mode)
            or safe.stat().st_nlink != 1
        ):
            raise OSError("unsafe private member")
        audit_file_acl(safe)
        with safe.open("rb", buffering=0) as stream:
            before = os.fstat(stream.fileno())
            raw = bytearray(stream.read(expected_size + 1))
            after = os.fstat(stream.fileno())
        if before.st_size != expected_size or len(raw) != expected_size:
            raise OSError("private size mismatch")
        if (before.st_size, before.st_mtime_ns, before.st_ino) != (
            after.st_size,
            after.st_mtime_ns,
            after.st_ino,
        ):
            raise OSError("private member changed")
        return raw
    except (KeyringError, OSError, RealDiscoveryError) as exc:
        raise _error("private_member_invalid", "私有 member 无效") from exc


def _create_candidate_db(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path)
    connection.executescript(
        """
        PRAGMA journal_mode=DELETE;
        PRAGMA synchronous=FULL;
        CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
        CREATE TABLE text_work(
          work_id TEXT PRIMARY KEY,
          phase TEXT NOT NULL,
          ciphertext_bytes INTEGER NOT NULL,
          ciphertext_sha256 TEXT NOT NULL,
          parser_version TEXT NOT NULL,
          message_count INTEGER NOT NULL
        );
        CREATE TABLE messages(
          candidate_message_id TEXT PRIMARY KEY,
          work_id TEXT NOT NULL REFERENCES text_work(work_id),
          ordinal INTEGER NOT NULL,
          historical_type INTEGER NOT NULL,
          timestamp_ms INTEGER NOT NULL,
          from_user TEXT NOT NULL,
          to_user TEXT NOT NULL,
          body TEXT NOT NULL,
          body_sha256 TEXT NOT NULL,
          semantic_status TEXT NOT NULL
        );
        CREATE TABLE message_media(
          candidate_message_id TEXT NOT NULL REFERENCES messages(candidate_message_id),
          media_identifier TEXT NOT NULL,
          ordinal INTEGER NOT NULL,
          PRIMARY KEY(candidate_message_id,ordinal)
        );
        CREATE TABLE media_groups(
          group_id TEXT PRIMARY KEY,
          candidate_message_id TEXT NOT NULL REFERENCES messages(candidate_message_id),
          preferred_variant_id TEXT,
          preferred_display_role TEXT NOT NULL,
          original_role_verified INTEGER NOT NULL
        );
        CREATE TABLE media_variants(
          variant_id TEXT PRIMARY KEY,
          group_id TEXT NOT NULL REFERENCES media_groups(group_id),
          media_identifier TEXT NOT NULL,
          ciphertext_bytes INTEGER NOT NULL,
          ciphertext_sha256 TEXT NOT NULL,
          decoded_bytes INTEGER NOT NULL,
          decoded_sha256 TEXT NOT NULL,
          format_family TEXT NOT NULL,
          width INTEGER NOT NULL,
          height INTEGER NOT NULL,
          association_status TEXT NOT NULL,
          role_claim TEXT NOT NULL,
          cas_relative_path TEXT NOT NULL
        );
        CREATE TABLE pc_equivalence_assertions(
          assertion_id TEXT PRIMARY KEY,
          candidate_message_id TEXT NOT NULL REFERENCES messages(candidate_message_id),
          pc_message_id TEXT,
          status TEXT NOT NULL,
          basis TEXT NOT NULL
        );
        """
    )
    return connection


def _p2_binding(
    p2_root: Path,
    *,
    p2_id: str,
    p2_manifest_sha256: str,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    schema_manifest_sha256: str,
) -> dict[str, Any]:
    try:
        root, manifest_sha256, records = verified_artifact(p2_root)
        if (
            manifest_sha256 != p2_manifest_sha256
            or "protobuf-compatibility-report.json" not in records
        ):
            raise OSError("p2 manifest mismatch")
        report, _ = read_manifest_bound_canonical_json(
            root / "protobuf-compatibility-report.json",
            records["protobuf-compatibility-report.json"],
            code="e3_p2_invalid",
            public_message="official backup E3 P2 绑定无效",
        )
        bindings = report["bindings"]
        if (
            report["p2_artifact_id"] != p2_id
            or bindings["source_id"] != source_id
            or bindings["intake_artifact_id"] != intake_id
            or bindings["intake_manifest_sha256"] != intake_manifest_sha256
            or bindings["keyring_id"] != keyring_id
            or bindings["schema_artifact_id"] != schema_id
            or bindings["schema_manifest_sha256"]
            != schema_manifest_sha256
            or report["validation"]["protobuf_schema_verified"] is not False
        ):
            raise OSError("p2 binding mismatch")
        return {
            "p2_artifact_id": p2_id,
            "p2_manifest_sha256": p2_manifest_sha256,
        }
    except (KeyError, OSError, RealDiscoveryError) as exc:
        raise _error("p2_binding_invalid", "P2 绑定无效") from exc


def _query_extents(connection: Any) -> list[tuple[Any, ...]]:
    try:
        return connection.execute(
            "SELECT DISTINCT OffSet,Length,FilePath FROM MsgSegments "
            "WHERE typeof(OffSet)='integer' AND typeof(Length)='integer' "
            "AND typeof(FilePath)='text' AND OffSet>=0 "
            "AND Length BETWEEN 16 AND 16777216 AND (Length%16)=0 "
            "AND instr(FilePath,char(0))=0 "
            "AND FilePath GLOB 'BAK_[0-9]*_TEXT' "
            "ORDER BY FilePath COLLATE BINARY,OffSet,Length"
        ).fetchall()
    except Exception as exc:
        raise _error("text_extent_query_failed", "TEXT extent 查询失败") from exc


def _resolve_media(
    connection: Any,
    identifier: str,
) -> MediaPlan:
    try:
        media_ids = connection.execute(
            "SELECT DISTINCT MediaId FROM MsgMedia "
            "WHERE typeof(MediaIdStr)='text' AND MediaIdStr=? "
            "ORDER BY CAST(MediaId AS TEXT) COLLATE BINARY LIMIT 2",
            (identifier,),
        ).fetchall()
        if len(media_ids) != 1:
            raise _error(
                "media_association_ambiguous",
                "MEDIA identifier association 不唯一",
            )
        rows = connection.execute(
            "SELECT MapKey,InnerOffSet,Length,TotalLen,OffSet,FileName "
            "FROM MsgFileSegment WHERE MapKey=? "
            "ORDER BY InnerOffSet,FileName COLLATE BINARY,OffSet,Length",
            (media_ids[0][0],),
        ).fetchall()
        return validate_media_plan(rows)
    except OfficialBackupE3Error:
        raise
    except Exception as exc:
        raise _error("media_locator_query_failed", "MEDIA locator 查询失败") from exc


def _pc_assertion(
    pc: sqlite3.Connection | None,
    message: dict[str, Any],
) -> tuple[str | None, str, str]:
    if pc is None:
        return None, "not_compared", "pc_input_not_supplied"
    try:
        rows = pc.execute(
            """
            SELECT m.snapshot_local_message_id
            FROM messages AS m
            JOIN conversations AS c ON c.conversation_id=m.conversation_id
            WHERE m.sender_username=?
              AND m.sent_at_unix=?
              AND m.local_type=?
              AND m.body=?
              AND c.username IN (?,?)
            ORDER BY m.snapshot_local_message_id
            LIMIT 2
            """,
            (
                message["from_user"],
                message["timestamp_ms"] // 1000,
                message["message_type"],
                message["content"],
                message["from_user"],
                message["to_user"],
            ),
        ).fetchall()
    except sqlite3.DatabaseError as exc:
        raise _error("pc_comparison_failed", "PC 只读对照失败") from exc
    if len(rows) == 1:
        return rows[0][0], "candidate_equivalent", "composite_fingerprint_match"
    if len(rows) > 1:
        return None, "conflict", "multiple_composite_matches"
    return None, "source_unique", "no_composite_match"


def _validate_ids(
    *,
    source_id: str,
    intake_id: str,
    keyring_id: str,
    schema_id: str,
    p2_id: str,
    e3_id: str,
    operation_id: str,
) -> None:
    _validate_id(source_id, SOURCE_ID_PATTERN, "source_id")
    _validate_id(intake_id, INTAKE_ID_PATTERN, "intake_id")
    _validate_id(keyring_id, KEYRING_ID_PATTERN, "keyring_id")
    _validate_id(schema_id, SCHEMA_ID_PATTERN, "schema_id")
    _validate_id(p2_id, P2_ID_PATTERN, "p2_id")
    _validate_id(e3_id, E3_ID_PATTERN, "e3_id")
    _validate_id(operation_id, OPERATION_ID_PATTERN, "operation_id")


def create_official_backup_e3_candidate(
    *,
    source_root: Path,
    intake_root: Path,
    keyring_path: Path,
    schema_root: Path,
    p2_root: Path,
    output_root: Path,
    pc_query_db: Path | None,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    schema_manifest_sha256: str,
    p2_id: str,
    p2_manifest_sha256: str,
    pc_archive_version_id: str | None,
    pc_archive_manifest_sha256: str | None,
    e3_id: str,
    operation_id: str,
    code_commit: str,
    process_counter: Callable[[], int] = _count_weixin_processes,
    conflicting_lock_paths: Sequence[Path] = (),
) -> dict[str, Any]:
    """Create one E3 staging candidate. Publication is verifier-owned."""

    _validate_ids(
        source_id=source_id,
        intake_id=intake_id,
        keyring_id=keyring_id,
        schema_id=schema_id,
        p2_id=p2_id,
        e3_id=e3_id,
        operation_id=operation_id,
    )
    for value, field in (
        (intake_manifest_sha256, "intake_manifest_sha256"),
        (schema_manifest_sha256, "schema_manifest_sha256"),
        (p2_manifest_sha256, "p2_manifest_sha256"),
    ):
        _validate_hash(value, field)
    _validate_code_commit(code_commit)
    if (pc_query_db is None) != (pc_archive_version_id is None):
        raise _error("pc_binding_invalid", "PC 对照绑定不完整")
    if pc_query_db is not None:
        if (
            not isinstance(pc_archive_version_id, str)
            or ARCHIVE_VERSION_ID_PATTERN.fullmatch(pc_archive_version_id)
            is None
            or pc_archive_manifest_sha256 is None
        ):
            raise _error("pc_binding_invalid", "PC 对照绑定无效")
        _validate_hash(pc_archive_manifest_sha256, "pc_archive_manifest_sha256")

    source = _safe_existing_directory(
        source_root,
        code="e3_source_root_unsafe",
        public_message="official backup E3 source root 不安全",
    )
    output = _safe_output_root(output_root, intake_root)
    for child_name in ("staging", "derived", "runtime"):
        child = output / child_name
        child.mkdir(exist_ok=True)
        ensure_no_reparse_components(
            child,
            code="e3_output_root_unsafe",
            public_message="official backup E3 output root 不安全",
        )
    staging = output / "staging" / f"{e3_id}.staging"
    destination = output / "derived" / e3_id
    operation = output / "runtime" / operation_id
    if any(os.path.lexists(path) for path in (staging, destination, operation)):
        raise _error("operation_conflict", "operation/artifact 已存在")
    operation.mkdir()
    (operation / "stdout.log").write_bytes(b"")
    (operation / "stderr.log").write_bytes(b"")
    write_json(
        operation / "state.json",
        {
            "code_commit": code_commit,
            "operation_id": operation_id,
            "pid": os.getpid(),
            "schema_version": 1,
            "state": "running",
            "started_at_unix_ns": time.time_ns(),
        },
    )
    key = None
    selection_connection = None
    pc_connection = None
    try:
        with _GlobalObservationLock():
            _require_weixin_stopped(process_counter)
            for lock_path in conflicting_lock_paths:
                _probe_conflicting_lock(lock_path)
            _p2_binding(
                p2_root,
                p2_id=p2_id,
                p2_manifest_sha256=p2_manifest_sha256,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_id=keyring_id,
                schema_id=schema_id,
                schema_manifest_sha256=schema_manifest_sha256,
            )
            scratch = operation / "db-scratch"
            intake_report, key = _bind_e1_inputs(
                intake_root=intake_root,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_path=keyring_path,
                keyring_id=keyring_id,
                schema_root=schema_root,
                schema_id=schema_id,
                schema_manifest_sha256=schema_manifest_sha256,
                scratch=scratch,
            )
            selection_connection = _open_selection_database(
                scratch / "Backup.db", key
            )
            text_plan = select_bounded_text_extents(
                _query_extents(selection_connection)
            )
            pre_records = _scan_source(source)
            pre_summary = _topology_summary(pre_records, source_id)
            if intake_report.get("topology") != pre_summary:
                raise _error(
                    "source_intake_topology_mismatch",
                    "source topology 与 intake 绑定不一致",
                )
            staging.mkdir()
            text_dir = staging / "ciphertext" / "text"
            media_dir = staging / "ciphertext" / "media"
            objects_dir = staging / "objects" / "sha256"
            text_dir.mkdir(parents=True)
            media_dir.mkdir(parents=True)
            objects_dir.mkdir(parents=True)
            candidate_path = staging / CANDIDATE_DB_NAME
            candidate = _create_candidate_db(candidate_path)
            candidate.executemany(
                "INSERT INTO metadata(key,value) VALUES(?,?)",
                (
                    ("source_type", SOURCE_TYPE),
                    ("semantic_status", "historical_semantic_candidate_v1"),
                    ("parser_version", PARSER_VERSION),
                    ("checkpoint_kind", "sealed_snapshot_inventory"),
                    ("cursor", "null"),
                ),
            )
            limiter = _RateLimiter()
            work_messages: list[dict[str, Any]] = []
            sentinel_set = set(text_plan["sentinel_extents"])
            ordered = (
                *text_plan["sentinel_extents"],
                *text_plan["remaining_extents"],
            )
            for extent in ordered:
                extent_binding = {
                    "source_generation_id": source_id,
                    "backup_db_manifest_sha256": intake_manifest_sha256,
                    "container": extent.container,
                    "offset": extent.offset,
                    "length": extent.length,
                    "parser_version": PARSER_VERSION,
                }
                extent_id = _stable_id("extent-", extent_binding)
                cipher_path = text_dir / f"{extent_id}.bin"
                record = _source_record(
                    pre_records,
                    container=extent.container,
                    category="text",
                )
                ciphertext_sha256 = _copy_range(
                    record,
                    offset=extent.offset,
                    length=extent.length,
                    destination=cipher_path,
                    limiter=limiter,
                    process_counter=process_counter,
                )
                work_id = _stable_id(
                    "official-work-",
                    {**extent_binding, "ciphertext_sha256": ciphertext_sha256},
                )
                bound_cipher_path = text_dir / f"{work_id}.bin"
                os.replace(cipher_path, bound_cipher_path)
                cipher_path = bound_cipher_path
                ciphertext = _read_private(cipher_path, extent.length)
                plaintext = None
                try:
                    plaintext = decrypt_bounded_segment(
                        ciphertext,
                        key.value,
                        maximum_bytes=16 * 1024 * 1024,
                    )
                    messages = _decode_historical_messages(
                        plaintext, work_id=work_id
                    )
                finally:
                    clear_mutable(ciphertext)
                    if plaintext is not None:
                        clear_mutable(plaintext)
                phase = "sentinel" if extent in sentinel_set else "bounded_batch"
                candidate.execute(
                    "INSERT INTO text_work VALUES(?,?,?,?,?,?)",
                    (
                        work_id,
                        phase,
                        extent.length,
                        ciphertext_sha256,
                        PARSER_VERSION,
                        len(messages),
                    ),
                )
                for message in messages:
                    candidate.execute(
                        "INSERT INTO messages VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (
                            message["candidate_message_id"],
                            work_id,
                            message["ordinal"],
                            message["message_type"],
                            message["timestamp_ms"],
                            message["from_user"],
                            message["to_user"],
                            message["content"],
                            message["content_sha256"],
                            "historical_semantic_candidate_v1",
                        ),
                    )
                    for media_ordinal, identifier in enumerate(
                        message["media_ids"]
                    ):
                        candidate.execute(
                            "INSERT INTO message_media VALUES(?,?,?)",
                            (
                                message["candidate_message_id"],
                                identifier,
                                media_ordinal,
                            ),
                        )
                    work_messages.append(message)
                candidate.commit()

            image_messages = sorted(
                (
                    message
                    for message in work_messages
                    if message["message_type"] == 3 and message["media_ids"]
                ),
                key=lambda item: item["candidate_message_id"],
            )
            media_groups = 0
            media_bytes = 0
            media_decoded_bytes = 0
            variant_count = 0
            for message in image_messages:
                if media_groups >= MAX_MEDIA_GROUPS:
                    break
                plans = [
                    (identifier, _resolve_media(selection_connection, identifier))
                    for identifier in sorted(set(message["media_ids"]))
                ]
                group_bytes = sum(plan.total_length for _, plan in plans)
                if media_bytes + group_bytes > MAX_MEDIA_CIPHERTEXT_BYTES:
                    break
                group_id = _stable_id(
                    "official-media-group-",
                    {
                        "candidate_message_id": message[
                            "candidate_message_id"
                        ],
                        "identifiers": [
                            hashlib.sha256(value.encode("utf-8")).hexdigest()
                            for value, _ in plans
                        ],
                    },
                )
                ranked_inputs: list[dict[str, Any]] = []
                pending_rows: list[tuple[Any, ...]] = []
                for identifier, plan in plans:
                    variant_id = _stable_id(
                        "official-media-variant-",
                        {
                            "group_id": group_id,
                            "identifier_sha256": hashlib.sha256(
                                identifier.encode("utf-8")
                            ).hexdigest(),
                        },
                    )
                    cipher_path = media_dir / f"{variant_id}.bin"
                    digest = hashlib.sha256()
                    with cipher_path.open("xb", buffering=0) as output_stream:
                        for fragment in plan.fragments:
                            record = _source_record(
                                pre_records,
                                container=fragment.container,
                                category="media",
                            )
                            temporary = (
                                operation
                                / f"{variant_id}-{fragment.inner_offset}.part"
                            )
                            part_sha = _copy_range(
                                record,
                                offset=fragment.source_offset,
                                length=fragment.length,
                                destination=temporary,
                                limiter=limiter,
                                process_counter=process_counter,
                            )
                            part = _read_private(temporary, fragment.length)
                            try:
                                if _sha256_bytes(part) != part_sha:
                                    raise _error(
                                        "media_fragment_hash_mismatch",
                                        "MEDIA fragment hash 不一致",
                                    )
                                output_stream.write(part)
                                digest.update(part)
                            finally:
                                clear_mutable(part)
                                temporary.unlink()
                        output_stream.flush()
                        os.fsync(output_stream.fileno())
                    restrict_file_acl(cipher_path)
                    audit_file_acl(cipher_path)
                    ciphertext = _read_private(
                        cipher_path, plan.total_length
                    )
                    plaintext = None
                    try:
                        plaintext = decrypt_bounded_segment(
                            ciphertext,
                            key.value,
                            maximum_bytes=MAX_MEDIA_CIPHERTEXT_BYTES,
                        )
                        image = validate_static_image(plaintext)
                        object_path = (
                            objects_dir
                            / image["decoded_sha256"][:2]
                            / image["decoded_sha256"]
                        )
                        object_path.parent.mkdir(exist_ok=True)
                        if not object_path.exists():
                            with object_path.open("xb", buffering=0) as stream:
                                stream.write(plaintext)
                                stream.flush()
                                os.fsync(stream.fileno())
                            restrict_file_acl(object_path)
                            audit_file_acl(object_path)
                        else:
                            existing = _read_private(
                                object_path, image["decoded_bytes"]
                            )
                            try:
                                if _sha256_bytes(existing) != image[
                                    "decoded_sha256"
                                ]:
                                    raise _error(
                                        "candidate_cas_collision",
                                        "candidate CAS collision",
                                    )
                            finally:
                                clear_mutable(existing)
                    finally:
                        clear_mutable(ciphertext)
                        if plaintext is not None:
                            clear_mutable(plaintext)
                    ranked_inputs.append(
                        {
                            "association_status": "verified",
                            "decode_state": "decoded_static_image",
                            "decoded_sha256": image["decoded_sha256"],
                            "decoded_size": image["decoded_bytes"],
                            "height": image["height"],
                            "role_claim": "unknown",
                            "variant_id": variant_id,
                            "width": image["width"],
                        }
                    )
                    pending_rows.append(
                        (
                            variant_id,
                            group_id,
                            identifier,
                            plan.total_length,
                            digest.hexdigest(),
                            image["decoded_bytes"],
                            image["decoded_sha256"],
                            image["format_family"],
                            image["width"],
                            image["height"],
                            "verified",
                            "unknown",
                            (
                                f"objects/sha256/"
                                f"{image['decoded_sha256'][:2]}/"
                                f"{image['decoded_sha256']}"
                            ),
                        )
                    )
                    media_decoded_bytes += image["decoded_bytes"]
                ranking = rank_image_variants(ranked_inputs)
                candidate.execute(
                    "INSERT INTO media_groups VALUES(?,?,?,?,?)",
                    (
                        group_id,
                        message["candidate_message_id"],
                        ranking["preferred_variant_id"],
                        ranking["preferred_display_role"],
                        int(ranking["original_role_verified"]),
                    ),
                )
                candidate.executemany(
                    "INSERT INTO media_variants VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    pending_rows,
                )
                candidate.commit()
                media_groups += 1
                media_bytes += group_bytes
                variant_count += len(plans)

            if pc_query_db is not None:
                safe_pc = ensure_no_reparse_components(
                    pc_query_db,
                    code="pc_query_path_unsafe",
                    public_message="official backup E3 PC query 路径不安全",
                ).resolve(strict=True)
                pc_connection = sqlite3.connect(
                    f"file:{safe_pc.as_posix()}?mode=ro&immutable=1",
                    uri=True,
                )
            comparison_counts = {
                "candidate_equivalent": 0,
                "conflict": 0,
                "not_compared": 0,
                "source_unique": 0,
            }
            for message in work_messages:
                pc_id, status, basis = _pc_assertion(pc_connection, message)
                comparison_counts[status] += 1
                assertion_id = _stable_id(
                    "official-pc-assertion-",
                    {
                        "candidate_message_id": message[
                            "candidate_message_id"
                        ],
                        "pc_message_id": pc_id,
                        "status": status,
                    },
                )
                candidate.execute(
                    "INSERT INTO pc_equivalence_assertions VALUES(?,?,?,?,?)",
                    (
                        assertion_id,
                        message["candidate_message_id"],
                        pc_id,
                        status,
                        basis,
                    ),
                )
            candidate.commit()
            candidate.execute("PRAGMA foreign_key_check").fetchall()
            candidate.close()
            candidate = None
            restrict_file_acl(candidate_path)
            audit_file_acl(candidate_path)
            cas_files = [
                path
                for path in objects_dir.rglob("*")
                if path.is_file()
            ]
            cas_unique_bytes = sum(path.stat().st_size for path in cas_files)
            post_records = _scan_source(source)
            if not _same_topology(pre_records, post_records):
                raise _error(
                    "source_changed_during_window",
                    "source 在真实窗口发生变化",
                )
            _require_weixin_stopped(process_counter)
            report = {
                "artifact_kind": ARTIFACT_KIND,
                "bindings": {
                    "code_commit": code_commit,
                    "intake_artifact_id": intake_id,
                    "intake_manifest_sha256": intake_manifest_sha256,
                    "keyring_id": keyring_id,
                    "p2_artifact_id": p2_id,
                    "p2_manifest_sha256": p2_manifest_sha256,
                    "pc_archive_manifest_sha256": pc_archive_manifest_sha256,
                    "pc_archive_version_id": pc_archive_version_id,
                    "schema_artifact_id": schema_id,
                    "schema_manifest_sha256": schema_manifest_sha256,
                    "source_id": source_id,
                },
                "coverage": {
                    "chat_body_exported": False,
                    "chat_body_persisted_private_candidate": True,
                    "chat_body_read_in_memory": True,
                    "checkpoint_kind": "sealed_snapshot_inventory",
                    "cursor": None,
                    "existing_active_pointer_modified": False,
                    "existing_archive_cas_modified": False,
                    "full_backup_snapshot_verified": False,
                    "historical_backfill_complete": False,
                    "media_payload_read": media_bytes > 0,
                    "media_scope": "associated_static_images_only",
                    "semantic_interpretation": (
                        "historical_semantic_candidate_v1"
                    ),
                    "source_object_coverage_complete": False,
                },
                "e3_artifact_id": e3_id,
                "format": {
                    "aes_profile": "aes_128_ecb_passphrase_prefix_16",
                    "current_protobuf_schema_status": "unknown",
                    "protobuf_schema_verified": False,
                    "text_compatibility_profile": (
                        "compatibility_profile_v1"
                    ),
                },
                "media": {
                    "association_group_count": media_groups,
                    "ciphertext_bytes": media_bytes,
                    "group_cap": MAX_MEDIA_GROUPS,
                    "byte_cap": MAX_MEDIA_CIPHERTEXT_BYTES,
                    "static_variant_count": variant_count,
                    "decoded_bytes": media_decoded_bytes,
                    "candidate_cas_unique_object_count": len(cas_files),
                    "candidate_cas_unique_bytes": cas_unique_bytes,
                    "all_variants_retained": True,
                    "original_role_verified": False,
                },
                "pc_comparison": comparison_counts,
                "schema_version": 1,
                "candidate_database_bytes": candidate_path.stat().st_size,
                "key_status": "available_dpapi_current_user_verified",
                "source": {
                    "source_bytes_read": (
                        text_plan["selected_ciphertext_bytes"] + media_bytes
                    ),
                    "source_stable": True,
                    "topology_commitment_sha256": pre_summary[
                        "topology_commitment_sha256"
                    ],
                    "weixin_stopped_during_read": True,
                },
                "source_type": SOURCE_TYPE,
                "text": {
                    "all_extent_count": text_plan["all_extent_count"],
                    "ciphertext_bytes": text_plan[
                        "selected_ciphertext_bytes"
                    ],
                    "extent_count": len(text_plan["selected_extents"]),
                    "sentinel_extent_count": len(
                        text_plan["sentinel_extents"]
                    ),
                    "message_count": len(work_messages),
                    "extent_cap": MAX_TEXT_EXTENTS,
                    "byte_cap": MAX_TEXT_CIPHERTEXT_BYTES,
                },
            }
            _reject_sensitive_output(report)
            write_json(staging / REPORT_NAME, report)
            write_json(
                operation / "state.json",
                {
                    "code_commit": code_commit,
                    "e3_artifact_id": e3_id,
                    "operation_id": operation_id,
                    "pid": os.getpid(),
                    "schema_version": 1,
                    "state": "created_staging",
                    "updated_at_unix_ns": time.time_ns(),
                },
            )
            return {
                "e3_artifact_id": e3_id,
                "media_ciphertext_bytes": media_bytes,
                "media_group_count": media_groups,
                "message_count": len(work_messages),
                "state": "created_staging",
                "text_ciphertext_bytes": text_plan[
                    "selected_ciphertext_bytes"
                ],
                "text_extent_count": len(text_plan["selected_extents"]),
            }
    except Exception as exc:
        code = getattr(exc, "code", "e3_create_failed")
        write_json(
            operation / "state.json",
            {
                "code_commit": code_commit,
                "error_code": code,
                "e3_artifact_id": e3_id,
                "operation_id": operation_id,
                "pid": os.getpid(),
                "schema_version": 1,
                "state": "failed",
                "updated_at_unix_ns": time.time_ns(),
            },
        )
        raise
    finally:
        if pc_connection is not None:
            pc_connection.close()
        if selection_connection is not None:
            selection_connection.close()
        if key is not None:
            key.clear()


def _verify_candidate_database(
    candidate_path: Path,
    *,
    report: dict[str, Any],
) -> dict[str, int]:
    try:
        candidate_path = ensure_no_reparse_components(
            candidate_path,
            code="candidate_path_unsafe",
            public_message="official backup E3 candidate 路径不安全",
        ).resolve(strict=True)
        if (
            is_reparse_point(candidate_path)
            or not stat.S_ISREG(candidate_path.lstat().st_mode)
            or candidate_path.stat().st_nlink != 1
        ):
            raise OSError("unsafe candidate database")
        audit_file_acl(candidate_path)
    except (KeyringError, OSError, RealDiscoveryError) as exc:
        raise _error("candidate_path_unsafe", "candidate 路径不安全") from exc
    if candidate_path.stat().st_size != report["candidate_database_bytes"]:
        raise _error("candidate_size_mismatch", "candidate database 大小不一致")
    connection = sqlite3.connect(
        f"file:{candidate_path.resolve().as_posix()}?mode=ro&immutable=1",
        uri=True,
    )
    try:
        if connection.execute("PRAGMA quick_check").fetchone() != ("ok",):
            raise _error("candidate_quick_check_failed", "candidate quick_check 失败")
        if connection.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise _error(
                "candidate_integrity_check_failed",
                "candidate integrity_check 失败",
            )
        if connection.execute("PRAGMA foreign_key_check").fetchall():
            raise _error("candidate_fk_failed", "candidate foreign key 失败")
        counts = {
            "extent_count": connection.execute(
                "SELECT COUNT(*) FROM text_work"
            ).fetchone()[0],
            "message_count": connection.execute(
                "SELECT COUNT(*) FROM messages"
            ).fetchone()[0],
            "media_group_count": connection.execute(
                "SELECT COUNT(*) FROM media_groups"
            ).fetchone()[0],
            "media_variant_count": connection.execute(
                "SELECT COUNT(*) FROM media_variants"
            ).fetchone()[0],
            "assertion_count": connection.execute(
                "SELECT COUNT(*) FROM pc_equivalence_assertions"
            ).fetchone()[0],
        }
        if (
            counts["extent_count"] != report["text"]["extent_count"]
            or counts["message_count"] != report["text"]["message_count"]
            or counts["media_group_count"]
            != report["media"]["association_group_count"]
            or counts["media_variant_count"]
            != report["media"]["static_variant_count"]
            or counts["assertion_count"] != counts["message_count"]
        ):
            raise _error("candidate_count_mismatch", "candidate 计数不闭合")
        cas_relative_pattern = re.compile(
            r"^objects/sha256/[0-9a-f]{2}/[0-9a-f]{64}$"
        )
        for relative, digest, decoded_bytes in connection.execute(
            "SELECT cas_relative_path,decoded_sha256,decoded_bytes "
            "FROM media_variants"
        ):
            if (
                not isinstance(relative, str)
                or cas_relative_pattern.fullmatch(relative) is None
                or relative.split("/")[-1] != digest
                or relative.split("/")[-2] != digest[:2]
            ):
                raise _error(
                    "candidate_cas_path_invalid",
                    "candidate CAS 路径无效",
                )
            path = candidate_path.parent / relative
            raw = _read_private(path, decoded_bytes)
            try:
                if _sha256_bytes(raw) != digest:
                    raise _error("candidate_cas_mismatch", "candidate CAS 不一致")
                validate_static_image(raw)
            finally:
                clear_mutable(raw)
        cas_paths = {
            candidate_path.parent / row[0]
            for row in connection.execute(
                "SELECT DISTINCT cas_relative_path FROM media_variants"
            )
        }
        if (
            len(cas_paths)
            != report["media"]["candidate_cas_unique_object_count"]
            or sum(path.stat().st_size for path in cas_paths)
            != report["media"]["candidate_cas_unique_bytes"]
        ):
            raise _error("candidate_cas_count_mismatch", "candidate CAS 计数不闭合")
        return counts
    finally:
        connection.close()


def verify_and_publish_official_backup_e3_candidate(
    *,
    output_root: Path,
    intake_root: Path,
    keyring_path: Path,
    p2_root: Path,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    schema_manifest_sha256: str,
    p2_id: str,
    p2_manifest_sha256: str,
    pc_archive_version_id: str | None,
    pc_archive_manifest_sha256: str | None,
    e3_id: str,
    creator_operation_id: str,
    operation_id: str,
    code_commit: str,
) -> dict[str, Any]:
    """Independently recalculate private ciphertext and publish E3."""

    _validate_ids(
        source_id=source_id,
        intake_id=intake_id,
        keyring_id=keyring_id,
        schema_id=schema_id,
        p2_id=p2_id,
        e3_id=e3_id,
        operation_id=operation_id,
    )
    _validate_id(
        creator_operation_id, OPERATION_ID_PATTERN, "creator_operation_id"
    )
    _validate_code_commit(code_commit)
    output = _safe_output_root(output_root, intake_root)
    for child_name in ("staging", "derived", "runtime"):
        child = output / child_name
        child.mkdir(exist_ok=True)
        ensure_no_reparse_components(
            child,
            code="e3_output_root_unsafe",
            public_message="official backup E3 output root 不安全",
        )
    staging = output / "staging" / f"{e3_id}.staging"
    destination = output / "derived" / e3_id
    operation = output / "runtime" / operation_id
    if os.path.lexists(destination) or os.path.lexists(operation):
        raise _error("verification_conflict", "verifier operation 已存在")
    operation.mkdir()
    (operation / "stdout.log").write_bytes(b"")
    (operation / "stderr.log").write_bytes(b"")
    key = None
    try:
        with _GlobalObservationLock():
            _p2_binding(
                p2_root,
                p2_id=p2_id,
                p2_manifest_sha256=p2_manifest_sha256,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_id=keyring_id,
                schema_id=schema_id,
                schema_manifest_sha256=schema_manifest_sha256,
            )
            state_path = (
                output / "runtime" / creator_operation_id / "state.json"
            )
            state = parse_canonical_json(
                state_path.read_bytes(),
                code="e3_creator_state_invalid",
                public_message="official backup E3 creator state 无效",
            )
            if (
                state.get("state") != "created_staging"
                or state.get("e3_artifact_id") != e3_id
                or state.get("code_commit") != code_commit
            ):
                raise _error("creator_state_invalid", "creator state 无效")
            if os.path.lexists(staging / "COMPLETE"):
                raise _error("staging_complete_forbidden", "staging 已有 COMPLETE")
            report_raw = (staging / REPORT_NAME).read_bytes()
            report = parse_canonical_json(
                report_raw,
                code="e3_report_invalid",
                public_message="official backup E3 report 无效",
            )
            expected_bindings = {
                "code_commit": code_commit,
                "intake_artifact_id": intake_id,
                "intake_manifest_sha256": intake_manifest_sha256,
                "keyring_id": keyring_id,
                "p2_artifact_id": p2_id,
                "p2_manifest_sha256": p2_manifest_sha256,
                "pc_archive_manifest_sha256": pc_archive_manifest_sha256,
                "pc_archive_version_id": pc_archive_version_id,
                "schema_artifact_id": schema_id,
                "schema_manifest_sha256": schema_manifest_sha256,
                "source_id": source_id,
            }
            if (
                report.get("artifact_kind") != ARTIFACT_KIND
                or report.get("e3_artifact_id") != e3_id
                or report.get("source_type") != SOURCE_TYPE
                or report.get("bindings") != expected_bindings
                or report["format"]["protobuf_schema_verified"] is not False
                or report["coverage"]["full_backup_snapshot_verified"] is not False
            ):
                raise _error("e3_report_invalid", "report 绑定或声明无效")
            _reject_sensitive_output(report)

            # Re-open the bound key solely to independently recalculate all
            # private ciphertext; no source or intake DB content is read here.
            from wechat_archive.experiments.official_backup_secure import (
                load_official_keyring,
            )

            metadata, key = load_official_keyring(keyring_path)
            if (
                metadata.source_id != source_id
                or metadata.intake_artifact_id != intake_id
                or metadata.keyring_id != keyring_id
            ):
                raise _error("keyring_binding_invalid", "keyring 绑定无效")
            candidate_path = staging / CANDIDATE_DB_NAME
            counts = _verify_candidate_database(
                candidate_path, report=report
            )
            connection = sqlite3.connect(
                f"file:{candidate_path.resolve().as_posix()}"
                "?mode=ro&immutable=1",
                uri=True,
            )
            try:
                works = connection.execute(
                    "SELECT work_id,ciphertext_bytes,ciphertext_sha256 "
                    "FROM text_work ORDER BY work_id"
                ).fetchall()
                variants = connection.execute(
                    "SELECT variant_id,ciphertext_bytes,ciphertext_sha256 "
                    "FROM media_variants ORDER BY variant_id"
                ).fetchall()
            finally:
                connection.close()
            verified_text_bytes = 0
            verified_messages = 0
            for work_id, size, digest in works:
                if (
                    not isinstance(work_id, str)
                    or re.fullmatch(r"official-work-[0-9a-f]{64}", work_id)
                    is None
                ):
                    raise _error("work_id_invalid", "work id 无效")
                raw = _read_private(
                    staging / "ciphertext" / "text" / f"{work_id}.bin",
                    size,
                )
                plaintext = None
                try:
                    if _sha256_bytes(raw) != digest:
                        raise _error(
                            "text_ciphertext_hash_mismatch",
                            "TEXT ciphertext hash 不一致",
                        )
                    plaintext = decrypt_bounded_segment(
                        raw,
                        key.value,
                        maximum_bytes=16 * 1024 * 1024,
                    )
                    validation = validate_bak_chat_msg_list_compatibility(
                        plaintext
                    )
                    verified_messages += validation.message_count
                    verified_text_bytes += size
                finally:
                    clear_mutable(raw)
                    if plaintext is not None:
                        clear_mutable(plaintext)
            verified_media_bytes = 0
            for variant_id, size, digest in variants:
                if (
                    not isinstance(variant_id, str)
                    or re.fullmatch(
                        r"official-media-variant-[0-9a-f]{64}",
                        variant_id,
                    )
                    is None
                ):
                    raise _error("variant_id_invalid", "variant id 无效")
                raw = _read_private(
                    staging / "ciphertext" / "media" / f"{variant_id}.bin",
                    size,
                )
                plaintext = None
                try:
                    if _sha256_bytes(raw) != digest:
                        raise _error(
                            "media_ciphertext_hash_mismatch",
                            "MEDIA ciphertext hash 不一致",
                        )
                    plaintext = decrypt_bounded_segment(
                        raw,
                        key.value,
                        maximum_bytes=MAX_MEDIA_CIPHERTEXT_BYTES,
                    )
                    validate_static_image(plaintext)
                    verified_media_bytes += size
                finally:
                    clear_mutable(raw)
                    if plaintext is not None:
                        clear_mutable(plaintext)
            if (
                verified_text_bytes != report["text"]["ciphertext_bytes"]
                or verified_messages != report["text"]["message_count"]
                or verified_media_bytes != report["media"]["ciphertext_bytes"]
            ):
                raise _error(
                    "verifier_count_mismatch",
                    "独立 verifier 字节或消息计数不闭合",
                )
            receipt = {
                "creator_operation_id": creator_operation_id,
                "e3_artifact_id": e3_id,
                "independent_private_recalculation": True,
                "intake_database_content_read": False,
                "media_ciphertext_bytes": verified_media_bytes,
                "media_group_count": counts["media_group_count"],
                "result": "success",
                "schema_version": 1,
                "source_payload_reread": False,
                "text_ciphertext_bytes": verified_text_bytes,
                "text_extent_count": counts["extent_count"],
                "verifier_code_commit": code_commit,
                "verifier_operation_id": operation_id,
            }
            _reject_sensitive_output(receipt)
            write_json(staging / RECEIPT_NAME, receipt)
            manifest_sha256 = build_and_verify_staging_manifest(staging)
            verify_staging_manifest(
                staging,
                expected_manifest_sha256=manifest_sha256,
            )
            publish_staging_directory(
                staging,
                destination,
                manifest_sha256=manifest_sha256,
            )
            write_json(
                operation / "state.json",
                {
                    "code_commit": code_commit,
                    "e3_artifact_id": e3_id,
                    "manifest_sha256": manifest_sha256,
                    "operation_id": operation_id,
                    "pid": os.getpid(),
                    "schema_version": 1,
                    "state": "verified_published",
                    "updated_at_unix_ns": time.time_ns(),
                },
            )
            return {
                "e3_artifact_id": e3_id,
                "manifest_sha256": manifest_sha256,
                "media_ciphertext_bytes": verified_media_bytes,
                "media_group_count": counts["media_group_count"],
                "message_count": verified_messages,
                "text_ciphertext_bytes": verified_text_bytes,
                "text_extent_count": counts["extent_count"],
                "verifier_result": "success",
            }
    except Exception as exc:
        write_json(
            operation / "state.json",
            {
                "code_commit": code_commit,
                "e3_artifact_id": e3_id,
                "error_code": getattr(exc, "code", "e3_verify_failed"),
                "operation_id": operation_id,
                "pid": os.getpid(),
                "schema_version": 1,
                "state": "failed",
                "updated_at_unix_ns": time.time_ns(),
            },
        )
        raise
    finally:
        if key is not None:
            key.clear()


def verify_published_official_backup_e3_candidate(
    artifact: Path,
    *,
    expected_e3_id: str,
    expected_manifest_sha256: str,
) -> dict[str, Any]:
    """Static published-artifact verification without source/key access."""

    try:
        root, manifest_sha256, records = verified_artifact(artifact)
        if manifest_sha256 != expected_manifest_sha256:
            raise OSError("manifest mismatch")
        report, _ = read_manifest_bound_canonical_json(
            root / REPORT_NAME,
            records[REPORT_NAME],
            code="e3_report_invalid",
            public_message="official backup E3 report 无效",
        )
        receipt, _ = read_manifest_bound_canonical_json(
            root / RECEIPT_NAME,
            records[RECEIPT_NAME],
            code="e3_receipt_invalid",
            public_message="official backup E3 receipt 无效",
        )
        if (
            report["e3_artifact_id"] != expected_e3_id
            or receipt["e3_artifact_id"] != expected_e3_id
            or receipt["result"] != "success"
            or receipt["text_extent_count"]
            != report["text"]["extent_count"]
            or receipt["media_group_count"]
            != report["media"]["association_group_count"]
        ):
            raise OSError("report/receipt mismatch")
        _verify_candidate_database(root / CANDIDATE_DB_NAME, report=report)
        _reject_sensitive_output(report)
        _reject_sensitive_output(receipt)
        return {
            "e3_artifact_id": expected_e3_id,
            "manifest_sha256": manifest_sha256,
            "media_ciphertext_bytes": receipt["media_ciphertext_bytes"],
            "media_group_count": receipt["media_group_count"],
            "text_ciphertext_bytes": receipt["text_ciphertext_bytes"],
            "text_extent_count": receipt["text_extent_count"],
            "verifier_result": "success",
        }
    except (KeyError, OSError, RealDiscoveryError) as exc:
        raise _error("e3_artifact_invalid", "已发布 artifact 无效") from exc

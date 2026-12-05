"""Bounded TEXT/MEDIA format experiment for one official backup sample."""

from __future__ import annotations

import hashlib
import io
import os
import re
import stat
import subprocess
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from PIL import Image
from sqlcipher3 import dbapi2 as sqlcipher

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
from wechat_archive.capture.manifest import CaptureError, is_reparse_point
from wechat_archive.experiments.legacy_backup import (
    validate_legacy_page1_hmac,
)
from wechat_archive.experiments.official_backup_key import (
    INTAKE_ID_PATTERN,
    SOURCE_ID_PATTERN,
    MutableSecret,
    OfficialBackupKeyError,
    _bind_intake,
    _GlobalObservationLock,
    _reject_sensitive_output,
    _safe_output_root,
    _stable_first_page,
    _stable_sha256,
    _validate_code_commit,
    _validate_hash,
    _validate_id,
)
from wechat_archive.experiments.official_backup_secure import (
    KEYRING_ID_PATTERN,
    SCHEMA_ARTIFACT_KIND,
    SCHEMA_ID_PATTERN,
    OfficialBackupSecureError,
    _configure_legacy_sqlcipher,
    _copy_triplet_to_scratch,
    _finish_operation,
    _operation_directory,
    _validate_keyring_binding,
    load_official_keyring,
    verify_published_official_backup_secure_artifact,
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


SOURCE_TYPE = "official_backup"
ARTIFACT_KIND = "official_backup_e1_sample"
E1_ID_PATTERN = re.compile(
    r"^official-backup-e1-sample-[A-Za-z0-9][A-Za-z0-9._-]{0,111}$"
)
OPERATION_ID_PATTERN = re.compile(
    r"^wp31-e1-[A-Za-z0-9][A-Za-z0-9._-]{0,99}$"
)
TEXT_CONTAINER_PATTERN = re.compile(r"^BAK_[0-9]+_TEXT$")
MEDIA_CONTAINER_PATTERN = re.compile(r"^BAK_[0-9]+_MEDIA$")
AES_BLOCK_SIZE = 16
MAX_TEXT_CIPHERTEXT_BYTES = 16 * 1024 * 1024
MAX_MEDIA_CIPHERTEXT_BYTES = 8 * 1024 * 1024
MAX_MEDIA_FRAGMENTS = 64
MAX_MEDIA_IDENTIFIERS = 512
MAX_PROTOBUF_MESSAGES = 100_000
MAX_IMAGE_PIXELS = 100_000_000
COPY_CHUNK_SIZE = 1024 * 1024
TEXT_CIPHERTEXT_NAME = "text.cipher"
MEDIA_CIPHERTEXT_NAME = "media.cipher"
PRIVATE_PLAN_NAME = "plan.json"
PUBLIC_REPORT_NAME = "e1-report.json"


class OfficialBackupE1Error(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


@dataclass(frozen=True)
class TextLocator:
    container: str
    offset: int
    length: int
    segment_id: str

    def private_record(self) -> dict[str, Any]:
        return {
            "container": self.container,
            "length": self.length,
            "offset": self.offset,
        }


@dataclass(frozen=True)
class MediaFragment:
    container: str
    inner_offset: int
    length: int
    source_offset: int

    def private_record(self) -> dict[str, Any]:
        return {
            "container": self.container,
            "inner_offset": self.inner_offset,
            "length": self.length,
            "source_offset": self.source_offset,
        }


@dataclass(frozen=True)
class MediaSelection:
    fragments: tuple[MediaFragment, ...]
    map_key: Any
    total_length: int

    def private_record(self) -> dict[str, Any]:
        return {
            "fragments": [
                fragment.private_record() for fragment in self.fragments
            ],
            "total_length": self.total_length,
        }


@dataclass(frozen=True)
class TextValidation:
    image_media_identifiers: tuple[str, ...]
    message_count: int


@dataclass(frozen=True)
class MediaValidation:
    decoded_bytes: int
    format_family: str
    height: int
    width: int


def _convert_error(
    exc: Exception,
    *,
    code: str,
    public_message: str,
) -> OfficialBackupE1Error:
    return OfficialBackupE1Error(code, public_message)


def _validate_e1_id(value: str) -> str:
    return _validate_id(value, E1_ID_PATTERN, "e1_id")


def _validate_operation_id(value: str) -> str:
    return _validate_id(value, OPERATION_ID_PATTERN, "operation_id")


def _checked_int(
    value: Any,
    *,
    field: str,
    minimum: int = 0,
    maximum: int = (1 << 63) - 1,
) -> int:
    if (
        type(value) is not int
        or value < minimum
        or value > maximum
    ):
        raise OfficialBackupE1Error(
            "locator_invalid",
            f"official backup E1 {field} 无效",
        )
    return value


def _checked_container(value: Any, *, media: bool) -> str:
    pattern = MEDIA_CONTAINER_PATTERN if media else TEXT_CONTAINER_PATTERN
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise OfficialBackupE1Error(
            "locator_path_invalid",
            "official backup E1 locator 路径无效",
        )
    return value


def _read_varint(data: memoryview, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    for _ in range(10):
        if offset >= len(data):
            raise OfficialBackupE1Error(
                "protobuf_truncated",
                "official backup E1 protobuf 截断",
            )
        byte = int(data[offset])
        offset += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, offset
        shift += 7
    raise OfficialBackupE1Error(
        "protobuf_varint_invalid",
        "official backup E1 protobuf varint 无效",
    )


def _parse_wire_fields(
    payload: bytes | bytearray | memoryview,
) -> tuple[tuple[int, int, Any], ...]:
    data = memoryview(payload)
    offset = 0
    fields: list[tuple[int, int, Any]] = []
    while offset < len(data):
        tag, offset = _read_varint(data, offset)
        field_number = tag >> 3
        wire_type = tag & 7
        if field_number == 0 or wire_type in {3, 4, 6, 7}:
            raise OfficialBackupE1Error(
                "protobuf_wire_invalid",
                "official backup E1 protobuf wire format 无效",
            )
        if wire_type == 0:
            value, offset = _read_varint(data, offset)
        elif wire_type == 1:
            end = offset + 8
            if end > len(data):
                raise OfficialBackupE1Error(
                    "protobuf_truncated",
                    "official backup E1 protobuf 截断",
                )
            value = data[offset:end]
            offset = end
        elif wire_type == 2:
            length, offset = _read_varint(data, offset)
            end = offset + length
            if end < offset or end > len(data):
                raise OfficialBackupE1Error(
                    "protobuf_truncated",
                    "official backup E1 protobuf 截断",
                )
            value = data[offset:end]
            offset = end
        elif wire_type == 5:
            end = offset + 4
            if end > len(data):
                raise OfficialBackupE1Error(
                    "protobuf_truncated",
                    "official backup E1 protobuf 截断",
                )
            value = data[offset:end]
            offset = end
        else:  # pragma: no cover - guarded above
            raise AssertionError("unreachable")
        fields.append((field_number, wire_type, value))
    return tuple(fields)


def _single_required(
    fields: Sequence[tuple[int, int, Any]],
    field_number: int,
    wire_type: int,
) -> Any:
    matches = [
        value
        for number, observed_wire_type, value in fields
        if number == field_number and observed_wire_type == wire_type
    ]
    if len(matches) != 1:
        raise OfficialBackupE1Error(
            "protobuf_required_field_invalid",
            "official backup E1 protobuf required field 无效",
        )
    return matches[0]


def _decode_utf8(value: memoryview) -> str:
    try:
        return bytes(value).decode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise _convert_error(
            exc,
            code="protobuf_utf8_invalid",
            public_message="official backup E1 protobuf string 非 UTF-8",
        ) from exc


def _validate_builtin_string(value: memoryview) -> str:
    fields = _parse_wire_fields(value)
    matches = [
        item
        for number, wire_type, item in fields
        if number == 1 and wire_type == 2
    ]
    if len(matches) > 1:
        raise OfficialBackupE1Error(
            "protobuf_nested_string_invalid",
            "official backup E1 protobuf nested string 无效",
        )
    return "" if not matches else _decode_utf8(matches[0])


def _validate_builtin_uint32(value: memoryview) -> int:
    fields = _parse_wire_fields(value)
    number = _single_required(fields, 1, 0)
    if number > 0xFFFFFFFF:
        raise OfficialBackupE1Error(
            "protobuf_uint32_invalid",
            "official backup E1 protobuf uint32 无效",
        )
    return number


def validate_bak_chat_msg_list(
    plaintext: bytes | bytearray | memoryview,
) -> TextValidation:
    fields = _parse_wire_fields(plaintext)
    count = _single_required(fields, 1, 0)
    messages = [
        value
        for number, wire_type, value in fields
        if number == 2 and wire_type == 2
    ]
    if (
        count != len(messages)
        or count == 0
        or count > MAX_PROTOBUF_MESSAGES
    ):
        raise OfficialBackupE1Error(
            "protobuf_count_mismatch",
            "official backup E1 protobuf count/list 不闭合",
        )
    image_media_ids: set[str] = set()
    for message in messages:
        item_fields = _parse_wire_fields(message)
        message_type = _single_required(item_fields, 1, 0)
        for number in (3, 4, 5):
            _validate_builtin_string(
                _single_required(item_fields, number, 2)
            )
        for number in (6, 7, 9):
            value = _single_required(item_fields, number, 0)
            if value > 0xFFFFFFFF:
                raise OfficialBackupE1Error(
                    "protobuf_uint32_invalid",
                    "official backup E1 protobuf uint32 无效",
                )
        _decode_utf8(_single_required(item_fields, 8, 2))
        media_ids = [
            _validate_builtin_string(value)
            for number, wire_type, value in item_fields
            if number == 11 and wire_type == 2
        ]
        for number, wire_type, value in item_fields:
            if number == 12 and wire_type == 2:
                _validate_builtin_uint32(value)
        if message_type == 3:
            for media_id in media_ids:
                if (
                    not media_id
                    or len(media_id) > 1024
                    or any(ord(character) < 32 for character in media_id)
                ):
                    raise OfficialBackupE1Error(
                        "protobuf_media_identifier_invalid",
                        "official backup E1 media identifier 无效",
                    )
                image_media_ids.add(media_id)
    if not image_media_ids:
        raise OfficialBackupE1Error(
            "image_media_identifier_unavailable",
            "所选 TEXT segment 没有可关联的图片 MEDIA identifier",
        )
    if len(image_media_ids) > MAX_MEDIA_IDENTIFIERS:
        raise OfficialBackupE1Error(
            "media_identifier_limit_exceeded",
            "所选 TEXT segment 的 MEDIA identifier 超过上限",
        )
    return TextValidation(
        image_media_identifiers=tuple(sorted(image_media_ids)),
        message_count=count,
    )


def decrypt_legacy_segment(
    ciphertext: bytes | bytearray | memoryview,
    passphrase: bytes | bytearray,
) -> bytearray:
    if (
        not ciphertext
        or len(ciphertext) % AES_BLOCK_SIZE
        or len(ciphertext) > MAX_TEXT_CIPHERTEXT_BYTES
        or len(passphrase) != 32
    ):
        raise OfficialBackupE1Error(
            "ciphertext_contract_invalid",
            "official backup E1 ciphertext/key 合同无效",
        )
    decrypted = bytearray(len(ciphertext))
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
        decrypted[:] = buffer[:written]
        pad = decrypted[-1]
        if (
            pad < 1
            or pad > AES_BLOCK_SIZE
            or decrypted[-pad:] != bytes([pad]) * pad
        ):
            raise OfficialBackupE1Error(
                "pkcs7_padding_invalid",
                "official backup E1 PKCS#7 padding 无效",
            )
        del decrypted[-pad:]
        if not decrypted:
            raise OfficialBackupE1Error(
                "plaintext_empty",
                "official backup E1 plaintext 为空",
            )
        return decrypted
    except OfficialBackupE1Error:
        clear_mutable(decrypted)
        raise
    except (ValueError, TypeError) as exc:
        clear_mutable(decrypted)
        raise _convert_error(
            exc,
            code="aes_decrypt_failed",
            public_message="official backup E1 AES 解密失败",
        ) from exc
    finally:
        if buffer is not None:
            clear_mutable(buffer)


def validate_image_media(plaintext: bytes | bytearray) -> MediaValidation:
    if not plaintext or len(plaintext) > MAX_MEDIA_CIPHERTEXT_BYTES:
        raise OfficialBackupE1Error(
            "media_plaintext_invalid",
            "official backup E1 MEDIA plaintext 无效",
        )
    try:
        raw = bytes(plaintext)
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(raw)) as probe:
                format_family = (probe.format or "").upper()
                width, height = probe.size
                if (
                    width <= 0
                    or height <= 0
                    or width * height > MAX_IMAGE_PIXELS
                ):
                    raise ValueError("image dimensions out of range")
                probe.verify()
            with Image.open(io.BytesIO(raw)) as decoded:
                decoded.load()
                if decoded.size != (width, height):
                    raise ValueError("image dimensions changed")
        if format_family not in {
            "BMP",
            "GIF",
            "JPEG",
            "PNG",
            "TIFF",
            "WEBP",
        }:
            raise ValueError("unsupported image format")
        return MediaValidation(
            decoded_bytes=len(plaintext),
            format_family=format_family.casefold(),
            height=height,
            width=width,
        )
    except (
        Image.DecompressionBombError,
        Image.DecompressionBombWarning,
        OSError,
        SyntaxError,
        ValueError,
    ) as exc:
        raise _convert_error(
            exc,
            code="media_image_decode_failed",
            public_message="official backup E1 MEDIA 不是可完整解码的受支持图片",
        ) from exc


def validate_media_fragments(
    rows: Iterable[Sequence[Any]],
) -> MediaSelection:
    fragments: list[MediaFragment] = []
    expected_total: int | None = None
    map_key: Any = None
    for row in rows:
        if len(row) != 6:
            raise OfficialBackupE1Error(
                "media_fragment_invalid",
                "official backup E1 MEDIA fragment 无效",
            )
        observed_key, inner_offset, length, total, source_offset, container = row
        if map_key is None:
            map_key = observed_key
        elif observed_key != map_key:
            raise OfficialBackupE1Error(
                "media_map_key_mismatch",
                "official backup E1 MEDIA MapKey 不一致",
            )
        inner = _checked_int(inner_offset, field="InnerOffSet")
        size = _checked_int(length, field="Length", minimum=1)
        total_length = _checked_int(total, field="TotalLen", minimum=1)
        source = _checked_int(source_offset, field="OffSet")
        if (
            size % AES_BLOCK_SIZE
            or total_length % AES_BLOCK_SIZE
            or total_length > MAX_MEDIA_CIPHERTEXT_BYTES
        ):
            raise OfficialBackupE1Error(
                "media_ciphertext_contract_invalid",
                "official backup E1 MEDIA ciphertext 合同无效",
            )
        if expected_total is None:
            expected_total = total_length
        elif expected_total != total_length:
            raise OfficialBackupE1Error(
                "media_total_length_mismatch",
                "official backup E1 MEDIA TotalLen 不一致",
            )
        fragments.append(
            MediaFragment(
                container=_checked_container(container, media=True),
                inner_offset=inner,
                length=size,
                source_offset=source,
            )
        )
    if (
        map_key is None
        or expected_total is None
        or not fragments
        or len(fragments) > MAX_MEDIA_FRAGMENTS
    ):
        raise OfficialBackupE1Error(
            "media_fragment_set_invalid",
            "official backup E1 MEDIA fragment 集合无效",
        )
    ordered = sorted(
        fragments,
        key=lambda item: (
            item.inner_offset,
            item.container,
            item.source_offset,
            item.length,
        ),
    )
    cursor = 0
    identities: set[tuple[str, int, int, int]] = set()
    for fragment in ordered:
        identity = (
            fragment.container,
            fragment.inner_offset,
            fragment.source_offset,
            fragment.length,
        )
        if identity in identities:
            raise OfficialBackupE1Error(
                "media_fragment_duplicate",
                "official backup E1 MEDIA fragment 重复",
            )
        identities.add(identity)
        if fragment.inner_offset != cursor:
            code = (
                "media_fragment_gap"
                if fragment.inner_offset > cursor
                else "media_fragment_overlap"
            )
            raise OfficialBackupE1Error(
                code,
                "official backup E1 MEDIA fragment 覆盖不闭合",
            )
        cursor += fragment.length
    if cursor != expected_total:
        raise OfficialBackupE1Error(
            "media_fragment_coverage_mismatch",
            "official backup E1 MEDIA fragment 总长不闭合",
        )
    return MediaSelection(
        fragments=tuple(ordered),
        map_key=map_key,
        total_length=expected_total,
    )


def _select_text_locator(connection: Any) -> TextLocator:
    try:
        row = connection.execute(
            "SELECT ms.OffSet,ms.Length,ms.FilePath,ms.SegmentId "
            "FROM MsgSegments AS ms "
            "WHERE typeof(ms.OffSet)='integer' "
            "AND typeof(ms.Length)='integer' "
            "AND typeof(ms.FilePath)='text' "
            "AND typeof(ms.SegmentId)='text' "
            "AND ms.OffSet>=0 "
            "AND ms.Length>=16 "
            "AND ms.Length<=? "
            "AND (ms.Length % 16)=0 "
            "AND ms.FilePath GLOB 'BAK_[0-9]*_TEXT' "
            "AND ms.SegmentId<>'' "
            "AND ms.SegmentId NOT GLOB '*[^0-9]*' "
            "AND EXISTS ("
            "SELECT 1 FROM MsgMedia AS mm "
            "WHERE CAST(mm.MsgSegmentId AS TEXT)=ms.SegmentId"
            ") "
            "ORDER BY ms.Length,ms.FilePath COLLATE BINARY,"
            "ms.OffSet,ms.SegmentId COLLATE BINARY "
            "LIMIT 1",
            (MAX_TEXT_CIPHERTEXT_BYTES,),
        ).fetchone()
    except sqlcipher.DatabaseError as exc:
        raise _convert_error(
            exc,
            code="text_locator_query_failed",
            public_message="official backup E1 TEXT locator 查询失败",
        ) from exc
    if row is None or len(row) != 4:
        raise OfficialBackupE1Error(
            "text_locator_unavailable",
            "没有满足 E1 边界的关联 TEXT segment",
        )
    offset = _checked_int(row[0], field="TEXT OffSet")
    length = _checked_int(
        row[1],
        field="TEXT Length",
        minimum=AES_BLOCK_SIZE,
        maximum=MAX_TEXT_CIPHERTEXT_BYTES,
    )
    if length % AES_BLOCK_SIZE:
        raise OfficialBackupE1Error(
            "text_ciphertext_contract_invalid",
            "official backup E1 TEXT ciphertext 合同无效",
        )
    container = _checked_container(row[2], media=False)
    segment_id = row[3]
    if (
        not isinstance(segment_id, str)
        or not segment_id
        or len(segment_id) > 128
        or not segment_id.isascii()
        or not segment_id.isdecimal()
    ):
        raise OfficialBackupE1Error(
            "segment_identifier_invalid",
            "official backup E1 segment identifier 无效",
        )
    return TextLocator(
        container=container,
        offset=offset,
        length=length,
        segment_id=segment_id,
    )


def _select_media(
    connection: Any,
    *,
    text: TextLocator,
    image_media_identifiers: Sequence[str],
) -> MediaSelection:
    identifiers = tuple(sorted(set(image_media_identifiers)))
    if not identifiers or len(identifiers) > MAX_MEDIA_IDENTIFIERS:
        raise OfficialBackupE1Error(
            "media_identifier_set_invalid",
            "official backup E1 media identifier 集合无效",
        )
    placeholders = ",".join("?" for _ in identifiers)
    query = (
        "WITH linked(MediaId) AS ("
        "SELECT DISTINCT mm.MediaId FROM MsgMedia AS mm "
        "WHERE CAST(mm.MsgSegmentId AS TEXT)=? "
        f"AND mm.MediaIdStr IN ({placeholders})"
        ") "
        "SELECT fs.MapKey,MIN(fs.TotalLen) "
        "FROM MsgFileSegment AS fs "
        "JOIN linked AS linked_media ON fs.MapKey=linked_media.MediaId "
        "GROUP BY fs.MapKey "
        "HAVING COUNT(*) BETWEEN 1 AND ? "
        "AND MIN(fs.TotalLen)=MAX(fs.TotalLen) "
        "AND MIN(fs.TotalLen) BETWEEN 16 AND ? "
        "AND (MIN(fs.TotalLen) % 16)=0 "
        "AND SUM(CASE WHEN typeof(fs.Length)<>'integer' "
        "OR fs.Length<=0 OR (fs.Length % 16)<>0 THEN 1 ELSE 0 END)=0 "
        "ORDER BY MIN(fs.TotalLen),CAST(fs.MapKey AS TEXT) COLLATE BINARY "
        "LIMIT 1"
    )
    try:
        candidate = connection.execute(
            query,
            (
                text.segment_id,
                *identifiers,
                MAX_MEDIA_FRAGMENTS,
                MAX_MEDIA_CIPHERTEXT_BYTES,
            ),
        ).fetchone()
        if candidate is None or len(candidate) != 2:
            raise OfficialBackupE1Error(
                "associated_media_unavailable",
                "所选 TEXT segment 没有满足边界的关联图片 MEDIA",
            )
        rows = connection.execute(
            "SELECT MapKey,InnerOffSet,Length,TotalLen,OffSet,FileName "
            "FROM MsgFileSegment WHERE MapKey=? "
            "ORDER BY InnerOffSet,FileName COLLATE BINARY,OffSet,Length",
            (candidate[0],),
        ).fetchall()
    except OfficialBackupE1Error:
        raise
    except sqlcipher.DatabaseError as exc:
        raise _convert_error(
            exc,
            code="media_locator_query_failed",
            public_message="official backup E1 MEDIA locator 查询失败",
        ) from exc
    selection = validate_media_fragments(rows)
    if (
        selection.map_key != candidate[0]
        or selection.total_length != candidate[1]
    ):
        raise OfficialBackupE1Error(
            "media_candidate_binding_mismatch",
            "official backup E1 MEDIA candidate 绑定不一致",
        )
    return selection


def _open_selection_database(
    database: Path,
    key: MutableSecret,
) -> Any:
    connection: Any = None
    try:
        connection = sqlcipher.connect(str(database))
        _configure_legacy_sqlcipher(connection, key)
        connection.execute(
            "SELECT 1 FROM MsgSegments LIMIT 1"
        ).fetchall()
        connection.execute(
            "SELECT 1 FROM MsgMedia LIMIT 1"
        ).fetchall()
        connection.execute(
            "SELECT 1 FROM MsgFileSegment LIMIT 1"
        ).fetchall()
        return connection
    except (sqlcipher.DatabaseError, ValueError) as exc:
        if connection is not None:
            try:
                connection.close()
            except sqlcipher.DatabaseError:
                pass
        raise _convert_error(
            exc,
            code="selection_database_open_failed",
            public_message="official backup E1 无法打开已绑定的私有 Backup.db",
        ) from exc


def _source_record(
    records: Sequence[Any],
    *,
    container: str,
    category: str,
) -> Any:
    matches = [
        record
        for record in records
        if record.name == container and record.category == category
    ]
    folded = [
        record
        for record in records
        if record.name.casefold() == container.casefold()
    ]
    if len(matches) != 1 or len(folded) != 1:
        raise OfficialBackupE1Error(
            "source_container_binding_invalid",
            "official backup E1 source container 绑定无效",
        )
    return matches[0]


def _copy_exact_range(
    record: Any,
    *,
    offset: int,
    length: int,
    output: Any,
    process_counter: Callable[[], int],
    require_single_link: bool = False,
) -> str:
    if (
        offset < 0
        or length <= 0
        or offset > record.size
        or length > record.size - offset
    ):
        raise OfficialBackupE1Error(
            "source_range_out_of_bounds",
            "official backup E1 source range 越界",
        )
    digest = hashlib.sha256()
    remaining = length
    try:
        _require_weixin_stopped(process_counter)
        with record.path.open("rb", buffering=0) as stream:
            before = os.fstat(stream.fileno())
            if (
                before.st_size,
                before.st_mtime_ns,
                before.st_ino,
            ) != record.identity or (
                require_single_link and before.st_nlink != 1
            ):
                raise OfficialBackupE1Error(
                    "source_changed_before_read",
                    "official backup source 在 E1 读取前发生变化",
                )
            stream.seek(offset, os.SEEK_SET)
            while remaining:
                _require_weixin_stopped(process_counter)
                chunk = stream.read(min(COPY_CHUNK_SIZE, remaining))
                if not chunk:
                    raise OfficialBackupE1Error(
                        "source_range_short_read",
                        "official backup E1 source range 读取不完整",
                    )
                output.write(chunk)
                digest.update(chunk)
                remaining -= len(chunk)
            after = os.fstat(stream.fileno())
        current = record.path.lstat()
    except (OfficialBackupE1Error, OfficialBackupError):
        raise
    except OSError as exc:
        raise _convert_error(
            exc,
            code="source_range_read_failed",
            public_message="official backup E1 source range 读取失败",
        ) from exc
    if (
        (after.st_size, after.st_mtime_ns, after.st_ino)
        != record.identity
        or (current.st_size, current.st_mtime_ns, current.st_ino)
        != record.identity
        or (
            require_single_link
            and (after.st_nlink != 1 or current.st_nlink != 1)
        )
    ):
        raise OfficialBackupE1Error(
            "source_changed_during_read",
            "official backup source 在 E1 读取期间发生变化",
        )
    return digest.hexdigest()


def _hash_concat(parts: Sequence[str]) -> str:
    return hashlib.sha256(canonical_json(list(parts))).hexdigest()


def _write_private_plan(
    private_root: Path,
    *,
    text: TextLocator,
    text_ciphertext_sha256: str,
    media: MediaSelection,
    media_ciphertext_sha256: str,
) -> tuple[dict[str, Any], str]:
    plan = {
        "media": {
            **media.private_record(),
            "ciphertext_sha256": media_ciphertext_sha256,
        },
        "schema_version": 1,
        "text": {
            **text.private_record(),
            "ciphertext_sha256": text_ciphertext_sha256,
        },
    }
    path = private_root / PRIVATE_PLAN_NAME
    raw = write_json(path, plan)
    try:
        restrict_file_acl(path)
        audit_file_acl(path)
    except KeyringError as exc:
        raise _convert_error(
            exc,
            code="private_sample_acl_failed",
            public_message="official backup E1 私有样本 ACL 验证失败",
        ) from exc
    return plan, hashlib.sha256(raw).hexdigest()


def _read_private_plan(private_root: Path) -> tuple[dict[str, Any], str]:
    expected = {
        MEDIA_CIPHERTEXT_NAME,
        PRIVATE_PLAN_NAME,
        TEXT_CIPHERTEXT_NAME,
    }
    try:
        root = ensure_no_reparse_components(
            private_root,
            code="private_sample_path_unsafe",
            public_message="official backup E1 私有样本路径不安全",
        ).resolve(strict=True)
        if (
            is_reparse_point(root)
            or not stat.S_ISDIR(root.lstat().st_mode)
            or {entry.name for entry in os.scandir(root)} != expected
        ):
            raise OSError("private sample membership mismatch")
        for name in expected:
            target = root / name
            if (
                is_reparse_point(target)
                or not stat.S_ISREG(target.lstat().st_mode)
            ):
                raise OSError("unsafe private sample member")
            audit_file_acl(target)
        raw = (root / PRIVATE_PLAN_NAME).read_bytes()
        plan = parse_canonical_json(
            raw,
            code="private_sample_plan_invalid",
            public_message="official backup E1 私有 sample plan 无效",
        )
    except (
        KeyringError,
        OSError,
        RealDiscoveryError,
    ) as exc:
        raise _convert_error(
            exc,
            code="private_sample_invalid",
            public_message="official backup E1 私有样本无效",
        ) from exc
    if not isinstance(plan, dict):
        raise OfficialBackupE1Error(
            "private_sample_plan_invalid",
            "official backup E1 私有 sample plan 无效",
        )
    return plan, hashlib.sha256(raw).hexdigest()


def _plan_text(plan: dict[str, Any]) -> TextLocator:
    if (
        set(plan) != {"media", "schema_version", "text"}
        or plan.get("schema_version") != 1
        or not isinstance(plan.get("text"), dict)
        or set(plan["text"])
        != {"ciphertext_sha256", "container", "length", "offset"}
    ):
        raise OfficialBackupE1Error(
            "private_sample_plan_invalid",
            "official backup E1 私有 sample plan 无效",
        )
    text = plan["text"]
    _validate_hash(text["ciphertext_sha256"], "text_ciphertext_sha256")
    return TextLocator(
        container=_checked_container(text["container"], media=False),
        offset=_checked_int(text["offset"], field="TEXT OffSet"),
        length=_checked_int(
            text["length"],
            field="TEXT Length",
            minimum=AES_BLOCK_SIZE,
            maximum=MAX_TEXT_CIPHERTEXT_BYTES,
        ),
        segment_id="private-not-persisted",
    )


def _plan_media(plan: dict[str, Any]) -> dict[str, Any]:
    media = plan.get("media")
    if (
        not isinstance(media, dict)
        or set(media)
        != {
            "ciphertext_sha256",
            "fragments",
            "total_length",
        }
        or not isinstance(media["fragments"], list)
    ):
        raise OfficialBackupE1Error(
            "private_sample_plan_invalid",
            "official backup E1 私有 sample plan 无效",
        )
    _validate_hash(media["ciphertext_sha256"], "media_ciphertext_sha256")
    rows = []
    for fragment in media["fragments"]:
        if (
            not isinstance(fragment, dict)
            or set(fragment)
            != {
                "container",
                "inner_offset",
                "length",
                "source_offset",
            }
        ):
            raise OfficialBackupE1Error(
                "private_sample_plan_invalid",
                "official backup E1 私有 sample plan 无效",
            )
        rows.append(
            (
                "private-map",
                fragment["inner_offset"],
                fragment["length"],
                media["total_length"],
                fragment["source_offset"],
                fragment["container"],
            )
        )
    selection = validate_media_fragments(rows)
    return {
        **selection.private_record(),
        "ciphertext_sha256": media["ciphertext_sha256"],
    }


def _read_private_cipher(
    path: Path,
    *,
    expected_size: int,
    expected_sha256: str,
    maximum_size: int,
) -> bytearray:
    if (
        expected_size <= 0
        or expected_size > maximum_size
        or expected_size % AES_BLOCK_SIZE
    ):
        raise OfficialBackupE1Error(
            "private_cipher_size_invalid",
            "official backup E1 私有 ciphertext 大小无效",
        )
    try:
        safe = ensure_no_reparse_components(
            path,
            code="private_sample_path_unsafe",
            public_message="official backup E1 私有样本路径不安全",
        ).resolve(strict=True)
        if (
            is_reparse_point(safe)
            or not stat.S_ISREG(safe.lstat().st_mode)
        ):
            raise OSError("unsafe private ciphertext")
        audit_file_acl(safe)
        with safe.open("rb", buffering=0) as stream:
            before = os.fstat(stream.fileno())
            raw = bytearray(stream.read(maximum_size + 1))
            after = os.fstat(stream.fileno())
        if (
            (before.st_size, before.st_mtime_ns, before.st_ino)
            != (after.st_size, after.st_mtime_ns, after.st_ino)
            or len(raw) != expected_size
            or hashlib.sha256(raw).hexdigest() != expected_sha256
        ):
            raise OSError("private ciphertext mismatch")
        return raw
    except (KeyringError, OSError, RealDiscoveryError) as exc:
        raise _convert_error(
            exc,
            code="private_cipher_invalid",
            public_message="official backup E1 私有 ciphertext 无效",
        ) from exc


def _ciphertext_commitment(
    *,
    private_plan_sha256: str,
    text_ciphertext_sha256: str,
    media_ciphertext_sha256: str,
) -> str:
    return _hash_concat(
        (
            _validate_hash(private_plan_sha256, "private_plan_sha256"),
            _validate_hash(
                text_ciphertext_sha256,
                "text_ciphertext_sha256",
            ),
            _validate_hash(
                media_ciphertext_sha256,
                "media_ciphertext_sha256",
            ),
        )
    )


def _build_report(
    *,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    schema_manifest_sha256: str,
    e1_id: str,
    code_commit: str,
    source_topology: dict[str, Any],
    source_file_count: int,
    text: TextLocator,
    text_validation: TextValidation,
    media: MediaSelection,
    media_validation: MediaValidation,
    private_plan_sha256: str,
    text_ciphertext_sha256: str,
    media_ciphertext_sha256: str,
) -> dict[str, Any]:
    report = {
        "artifact_kind": ARTIFACT_KIND,
        "bindings": {
            "intake_artifact_id": intake_id,
            "intake_manifest_sha256": intake_manifest_sha256,
            "keyring_id": keyring_id,
            "schema_artifact_id": schema_id,
            "schema_manifest_sha256": schema_manifest_sha256,
            "source_id": source_id,
        },
        "ciphertext_commitment_sha256": _ciphertext_commitment(
            private_plan_sha256=private_plan_sha256,
            text_ciphertext_sha256=text_ciphertext_sha256,
            media_ciphertext_sha256=media_ciphertext_sha256,
        ),
        "code_commit": code_commit,
        "coverage": {
            "business_rows_read": True,
            "chat_body_exported": False,
            "chat_body_read_in_memory": True,
            "full_backup_snapshot_verified": False,
            "log_payload_read": False,
            "media_exported": False,
            "media_payload_read": True,
            "plaintext_payload_persisted": False,
            "schema_read": True,
            "semantic_interpretation": (
                "bounded_format_validation_only"
            ),
            "text_payload_read": True,
        },
        "e1_artifact_id": e1_id,
        "format": {
            "aes_profile": "aes_128_ecb_ascii_passphrase_prefix_16",
            "association_verified": True,
            "historical_format_status": "supported_for_exact_e1_sample",
            "media_image_decode_complete": True,
            "media_pkcs7_verified": True,
            "protobuf_profile": "BakChatMsgList_proto2",
            "text_pkcs7_verified": True,
        },
        "key_status": "available_dpapi_current_user_verified",
        "media": {
            "ciphertext_bytes": media.total_length,
            "decoded_bytes": media_validation.decoded_bytes,
            "format_family": media_validation.format_family,
            "fragment_count": len(media.fragments),
            "fragment_coverage_complete": True,
            "height": media_validation.height,
            "width": media_validation.width,
        },
        "private_plan_sha256": private_plan_sha256,
        "schema_version": 1,
        "source": {
            "full_container_hash_performed": False,
            "generation_file_count": source_file_count,
            "selected_container_count": len(
                {
                    text.container,
                    *(fragment.container for fragment in media.fragments),
                }
            ),
            "source_bytes_read": text.length + media.total_length,
            "source_stable": True,
            "topology_commitment_sha256": source_topology[
                "topology_commitment_sha256"
            ],
            "weixin_stopped_during_read": True,
        },
        "source_type": SOURCE_TYPE,
        "text": {
            "associated_image_media_identifier_count": len(
                text_validation.image_media_identifiers
            ),
            "ciphertext_bytes": text.length,
            "protobuf_full_consume": True,
            "protobuf_message_count": text_validation.message_count,
        },
    }
    return _validate_report(
        report,
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_id=keyring_id,
        schema_id=schema_id,
        schema_manifest_sha256=schema_manifest_sha256,
        e1_id=e1_id,
    )


def _validate_report(
    report: Any,
    *,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    schema_manifest_sha256: str,
    e1_id: str,
) -> dict[str, Any]:
    expected = {
        "artifact_kind",
        "bindings",
        "ciphertext_commitment_sha256",
        "code_commit",
        "coverage",
        "e1_artifact_id",
        "format",
        "key_status",
        "media",
        "private_plan_sha256",
        "schema_version",
        "source",
        "source_type",
        "text",
    }
    if not isinstance(report, dict) or set(report) != expected:
        raise OfficialBackupE1Error(
            "e1_report_invalid",
            "official backup E1 report 字段无效",
        )
    if (
        report["schema_version"] != 1
        or report["artifact_kind"] != ARTIFACT_KIND
        or report["source_type"] != SOURCE_TYPE
        or report["e1_artifact_id"] != e1_id
        or report["key_status"]
        != "available_dpapi_current_user_verified"
    ):
        raise OfficialBackupE1Error(
            "e1_report_binding_invalid",
            "official backup E1 report 绑定无效",
        )
    _validate_code_commit(report["code_commit"])
    bindings = report["bindings"]
    if bindings != {
        "intake_artifact_id": intake_id,
        "intake_manifest_sha256": intake_manifest_sha256,
        "keyring_id": keyring_id,
        "schema_artifact_id": schema_id,
        "schema_manifest_sha256": schema_manifest_sha256,
        "source_id": source_id,
    }:
        raise OfficialBackupE1Error(
            "e1_report_binding_invalid",
            "official backup E1 report 输入绑定无效",
        )
    if report["coverage"] != {
        "business_rows_read": True,
        "chat_body_exported": False,
        "chat_body_read_in_memory": True,
        "full_backup_snapshot_verified": False,
        "log_payload_read": False,
        "media_exported": False,
        "media_payload_read": True,
        "plaintext_payload_persisted": False,
        "schema_read": True,
        "semantic_interpretation": "bounded_format_validation_only",
        "text_payload_read": True,
    }:
        raise OfficialBackupE1Error(
            "e1_coverage_claim_invalid",
            "official backup E1 coverage 声明无效",
        )
    if report["format"] != {
        "aes_profile": "aes_128_ecb_ascii_passphrase_prefix_16",
        "association_verified": True,
        "historical_format_status": "supported_for_exact_e1_sample",
        "media_image_decode_complete": True,
        "media_pkcs7_verified": True,
        "protobuf_profile": "BakChatMsgList_proto2",
        "text_pkcs7_verified": True,
    }:
        raise OfficialBackupE1Error(
            "e1_format_claim_invalid",
            "official backup E1 format 声明无效",
        )
    text = report["text"]
    if (
        not isinstance(text, dict)
        or set(text)
        != {
            "associated_image_media_identifier_count",
            "ciphertext_bytes",
            "protobuf_full_consume",
            "protobuf_message_count",
        }
        or text["protobuf_full_consume"] is not True
        or type(text["ciphertext_bytes"]) is not int
        or not AES_BLOCK_SIZE
        <= text["ciphertext_bytes"]
        <= MAX_TEXT_CIPHERTEXT_BYTES
        or text["ciphertext_bytes"] % AES_BLOCK_SIZE
        or type(text["protobuf_message_count"]) is not int
        or not 1
        <= text["protobuf_message_count"]
        <= MAX_PROTOBUF_MESSAGES
        or type(text["associated_image_media_identifier_count"]) is not int
        or not 1
        <= text["associated_image_media_identifier_count"]
        <= MAX_MEDIA_IDENTIFIERS
    ):
        raise OfficialBackupE1Error(
            "e1_text_claim_invalid",
            "official backup E1 TEXT 声明无效",
        )
    media = report["media"]
    if (
        not isinstance(media, dict)
        or set(media)
        != {
            "ciphertext_bytes",
            "decoded_bytes",
            "format_family",
            "fragment_count",
            "fragment_coverage_complete",
            "height",
            "width",
        }
        or media["fragment_coverage_complete"] is not True
        or type(media["ciphertext_bytes"]) is not int
        or not AES_BLOCK_SIZE
        <= media["ciphertext_bytes"]
        <= MAX_MEDIA_CIPHERTEXT_BYTES
        or media["ciphertext_bytes"] % AES_BLOCK_SIZE
        or type(media["decoded_bytes"]) is not int
        or not 1 <= media["decoded_bytes"] < media["ciphertext_bytes"]
        or type(media["fragment_count"]) is not int
        or not 1 <= media["fragment_count"] <= MAX_MEDIA_FRAGMENTS
        or media["format_family"]
        not in {"bmp", "gif", "jpeg", "png", "tiff", "webp"}
        or type(media["width"]) is not int
        or type(media["height"]) is not int
        or media["width"] <= 0
        or media["height"] <= 0
        or media["width"] * media["height"] > MAX_IMAGE_PIXELS
    ):
        raise OfficialBackupE1Error(
            "e1_media_claim_invalid",
            "official backup E1 MEDIA 声明无效",
        )
    source = report["source"]
    if (
        not isinstance(source, dict)
        or set(source)
        != {
            "full_container_hash_performed",
            "generation_file_count",
            "selected_container_count",
            "source_bytes_read",
            "source_stable",
            "topology_commitment_sha256",
            "weixin_stopped_during_read",
        }
        or source["full_container_hash_performed"] is not False
        or source["source_stable"] is not True
        or source["weixin_stopped_during_read"] is not True
        or type(source["generation_file_count"]) is not int
        or source["generation_file_count"] < 3
        or type(source["selected_container_count"]) is not int
        or not 1 <= source["selected_container_count"] <= (
            MAX_MEDIA_FRAGMENTS + 1
        )
        or source["source_bytes_read"]
        != text["ciphertext_bytes"] + media["ciphertext_bytes"]
    ):
        raise OfficialBackupE1Error(
            "e1_source_claim_invalid",
            "official backup E1 source 声明无效",
        )
    _validate_hash(
        source["topology_commitment_sha256"],
        "topology_commitment_sha256",
    )
    _validate_hash(report["private_plan_sha256"], "private_plan_sha256")
    _validate_hash(
        report["ciphertext_commitment_sha256"],
        "ciphertext_commitment_sha256",
    )
    _reject_sensitive_output(report)
    return report


def _bind_e1_inputs(
    *,
    intake_root: Path,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_path: Path,
    keyring_id: str,
    schema_root: Path,
    schema_id: str,
    schema_manifest_sha256: str,
    scratch: Path,
) -> tuple[dict[str, Any], MutableSecret]:
    database, intake_report = _bind_intake(
        intake_root=intake_root,
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
    )
    verify_published_official_backup_secure_artifact(
        schema_root,
        artifact_kind=SCHEMA_ARTIFACT_KIND,
        artifact_id=schema_id,
        expected_source_id=source_id,
        expected_intake_id=intake_id,
        expected_intake_manifest_sha256=intake_manifest_sha256,
        expected_keyring_id=keyring_id,
        expected_manifest_sha256=schema_manifest_sha256,
    )
    database_sha256 = intake_report["database_triplet"]["members"][
        "database"
    ]["sha256"]
    metadata, key = load_official_keyring(keyring_path)
    page: MutableSecret | None = None
    try:
        _validate_keyring_binding(
            metadata,
            source_id=source_id,
            intake_id=intake_id,
            intake_manifest_sha256=intake_manifest_sha256,
            keyring_id=keyring_id,
            database_sha256=database_sha256,
        )
        page = _stable_first_page(database)
        if not validate_legacy_page1_hmac(page.value, key.value):
            raise OfficialBackupE1Error(
                "keyring_page_hmac_mismatch",
                "official backup E1 keyring 页 HMAC 复核失败",
            )
        _copy_triplet_to_scratch(
            intake_root=intake_root,
            intake_report=intake_report,
            scratch=scratch,
        )
        return intake_report, key
    except Exception:
        # This boundary owns the unprotected key on every downstream failure.
        key.clear()
        raise
    finally:
        if page is not None:
            page.clear()


def _restrict_private_file(path: Path) -> None:
    try:
        restrict_file_acl(path)
        audit_file_acl(path)
    except KeyringError as exc:
        raise _convert_error(
            exc,
            code="private_sample_acl_failed",
            public_message="official backup E1 私有样本 ACL 验证失败",
        ) from exc


def _safe_private_root(output: Path, e1_id: str) -> Path:
    root = output / "private" / e1_id
    if os.path.lexists(root):
        raise OfficialBackupE1Error(
            "private_sample_conflict",
            "official backup E1 私有样本已存在",
        )
    try:
        root.mkdir(parents=True)
        return ensure_no_reparse_components(
            root,
            code="private_sample_path_unsafe",
            public_message="official backup E1 私有样本路径不安全",
        ).resolve(strict=True)
    except (OSError, RealDiscoveryError) as exc:
        raise _convert_error(
            exc,
            code="private_sample_create_failed",
            public_message="official backup E1 私有样本目录创建失败",
        ) from exc


def _ensure_source_output_separate(source: Path, output: Path) -> None:
    if (
        source == output
        or source.is_relative_to(output)
        or output.is_relative_to(source)
    ):
        raise OfficialBackupE1Error(
            "output_root_overlaps_source",
            "official backup E1 output root 与 source 重叠",
        )


def _ensure_output_not_forbidden(
    output: Path,
    forbidden_roots: Sequence[Path],
) -> None:
    for candidate in forbidden_roots:
        try:
            root = Path(os.path.abspath(os.fspath(candidate)))
            if root.exists():
                root = ensure_no_reparse_components(
                    root,
                    code="forbidden_root_unsafe",
                    public_message="official backup E1 forbidden root 不安全",
                ).resolve(strict=True)
        except (OSError, RealDiscoveryError) as exc:
            raise _convert_error(
                exc,
                code="forbidden_root_unsafe",
                public_message="official backup E1 forbidden root 不安全",
            ) from exc
        if (
            output == root
            or output.is_relative_to(root)
            or root.is_relative_to(output)
        ):
            raise OfficialBackupE1Error(
                "output_root_forbidden",
                "official backup E1 output root 与现有 archive workspace 重叠",
            )


def _count_conflicting_heavy_operations() -> int:
    if os.name != "nt":  # pragma: no cover - execution target is Windows
        return 0
    heavy_commands = (
        "archive-version|authority-import|file-topology-inventory|"
        "identity-projection|materialize|media-characterization|"
        "media-link-projection|media-recoverability-census|"
        "media-retention-extension|native-architecture-map|"
        "production-static-source-contract|semantic-archive-version|"
        "snapshot|static-storage-profile"
    )
    script = (
        f"$excluded={os.getpid()};"
        "$items=Get-CimInstance Win32_Process -ErrorAction Stop | "
        "Where-Object { $_.ProcessId -ne $excluded -and "
        "$_.CommandLine -match 'wechat_archive\\.cli' -and "
        f"$_.CommandLine -match '{heavy_commands}' }};"
        "($items | Measure-Object).Count"
    )
    try:
        completed = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=15,
        )
        return int(completed.stdout.strip())
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise _convert_error(
            exc,
            code="heavy_operation_enumeration_failed",
            public_message="无法确认是否存在其他真实重 I/O operation",
        ) from exc


def _require_no_heavy_operation(
    counter: Callable[[], int],
) -> None:
    if counter() != 0:
        raise OfficialBackupE1Error(
            "heavy_operation_running",
            "检测到另一个真实重 I/O operation，E1 未读取来源",
        )


def create_official_backup_e1_sample(
    *,
    source_root: Path,
    intake_root: Path,
    output_root: Path,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_path: Path,
    keyring_id: str,
    schema_root: Path,
    schema_id: str,
    schema_manifest_sha256: str,
    e1_id: str,
    operation_id: str,
    code_commit: str,
    process_counter: Callable[[], int] = _count_weixin_processes,
    heavy_operation_counter: Callable[
        [], int
    ] = _count_conflicting_heavy_operations,
    conflicting_lock_paths: Sequence[Path] = (),
    forbidden_output_roots: Sequence[Path] = (),
) -> dict[str, Any]:
    source_id = _validate_id(source_id, SOURCE_ID_PATTERN, "source_id")
    intake_id = _validate_id(intake_id, INTAKE_ID_PATTERN, "intake_id")
    keyring_id = _validate_id(
        keyring_id,
        KEYRING_ID_PATTERN,
        "keyring_id",
    )
    schema_id = _validate_id(schema_id, SCHEMA_ID_PATTERN, "schema_id")
    e1_id = _validate_e1_id(e1_id)
    operation_id = _validate_operation_id(operation_id)
    intake_manifest_sha256 = _validate_hash(
        intake_manifest_sha256,
        "intake_manifest_sha256",
    )
    schema_manifest_sha256 = _validate_hash(
        schema_manifest_sha256,
        "schema_manifest_sha256",
    )
    code_commit = _validate_code_commit(code_commit)
    output = _safe_output_root(output_root, intake_root)
    _ensure_output_not_forbidden(output, forbidden_output_roots)
    staging = output / "staging" / e1_id
    destination = output / "derived" / e1_id
    if os.path.lexists(staging) or os.path.lexists(destination):
        raise OfficialBackupE1Error(
            "e1_artifact_conflict",
            "official backup E1 artifact ID 已存在",
        )
    operation = _operation_directory(
        output,
        operation_id=operation_id,
        artifact_id=e1_id,
        intake_id=intake_id,
        code_commit=code_commit,
        phase="e1_create",
    )
    private_root: Path | None = None
    key: MutableSecret | None = None
    text_plaintext: bytearray | None = None
    media_plaintext: bytearray | None = None
    try:
        with _GlobalObservationLock():
            _require_no_heavy_operation(heavy_operation_counter)
            for lock_path in conflicting_lock_paths:
                _probe_conflicting_lock(lock_path)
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
                scratch=output / "scratch" / operation_id,
            )
            connection = _open_selection_database(
                output / "scratch" / operation_id / "Backup.db",
                key,
            )
            try:
                text = _select_text_locator(connection)
                _require_no_heavy_operation(heavy_operation_counter)
                _require_weixin_stopped(process_counter)
                source = _safe_existing_directory(
                    source_root,
                    code="source_root_unsafe",
                    public_message="official backup E1 source root 不安全",
                )
                _ensure_source_output_separate(source, output)
                before = _scan_source(source)
                observed_topology = _topology_summary(before, source_id)
                if observed_topology != intake_report["topology"]:
                    raise OfficialBackupE1Error(
                        "source_intake_topology_mismatch",
                        "official backup E1 source 与 R1 intake topology 不一致",
                    )
                private_root = _safe_private_root(output, e1_id)
                text_path = private_root / TEXT_CIPHERTEXT_NAME
                text_record = _source_record(
                    before,
                    container=text.container,
                    category="text",
                )
                with text_path.open("xb", buffering=0) as output_stream:
                    text_ciphertext_sha256 = _copy_exact_range(
                        text_record,
                        offset=text.offset,
                        length=text.length,
                        output=output_stream,
                        process_counter=process_counter,
                    )
                    output_stream.flush()
                    os.fsync(output_stream.fileno())
                _restrict_private_file(text_path)
                text_ciphertext = _read_private_cipher(
                    text_path,
                    expected_size=text.length,
                    expected_sha256=text_ciphertext_sha256,
                    maximum_size=MAX_TEXT_CIPHERTEXT_BYTES,
                )
                try:
                    text_plaintext = decrypt_legacy_segment(
                        text_ciphertext,
                        key.value,
                    )
                finally:
                    clear_mutable(text_ciphertext)
                text_validation = validate_bak_chat_msg_list(
                    text_plaintext
                )
                media = _select_media(
                    connection,
                    text=text,
                    image_media_identifiers=(
                        text_validation.image_media_identifiers
                    ),
                )
                media_path = private_root / MEDIA_CIPHERTEXT_NAME
                with media_path.open("xb", buffering=0) as output_stream:
                    for fragment in media.fragments:
                        media_record = _source_record(
                            before,
                            container=fragment.container,
                            category="media",
                        )
                        _copy_exact_range(
                            media_record,
                            offset=fragment.source_offset,
                            length=fragment.length,
                            output=output_stream,
                            process_counter=process_counter,
                        )
                    output_stream.flush()
                    os.fsync(output_stream.fileno())
                _restrict_private_file(media_path)
                media_ciphertext_sha256 = _stable_sha256(media_path)
                _require_weixin_stopped(process_counter)
                after = _scan_source(source)
                if not _same_topology(before, after):
                    raise OfficialBackupE1Error(
                        "source_changed_during_e1",
                        "official backup source 在 E1 窗口内发生变化",
                    )
                media_ciphertext = _read_private_cipher(
                    media_path,
                    expected_size=media.total_length,
                    expected_sha256=media_ciphertext_sha256,
                    maximum_size=MAX_MEDIA_CIPHERTEXT_BYTES,
                )
                try:
                    media_plaintext = decrypt_legacy_segment(
                        media_ciphertext,
                        key.value,
                    )
                finally:
                    clear_mutable(media_ciphertext)
                media_validation = validate_image_media(media_plaintext)
                _, private_plan_sha256 = _write_private_plan(
                    private_root,
                    text=text,
                    text_ciphertext_sha256=text_ciphertext_sha256,
                    media=media,
                    media_ciphertext_sha256=media_ciphertext_sha256,
                )
                report = _build_report(
                    source_id=source_id,
                    intake_id=intake_id,
                    intake_manifest_sha256=intake_manifest_sha256,
                    keyring_id=keyring_id,
                    schema_id=schema_id,
                    schema_manifest_sha256=schema_manifest_sha256,
                    e1_id=e1_id,
                    code_commit=code_commit,
                    source_topology=observed_topology,
                    source_file_count=len(before),
                    text=text,
                    text_validation=text_validation,
                    media=media,
                    media_validation=media_validation,
                    private_plan_sha256=private_plan_sha256,
                    text_ciphertext_sha256=text_ciphertext_sha256,
                    media_ciphertext_sha256=media_ciphertext_sha256,
                )
            finally:
                connection.close()
            staging.mkdir(parents=True)
            write_json(staging / PUBLIC_REPORT_NAME, report)
        _finish_operation(
            operation,
            state="staged",
            error_code=None,
            stdout_line=(
                f"e1_artifact_id={e1_id} "
                f"source_bytes_read={report['source']['source_bytes_read']} "
                "source_stable=true plaintext_persisted=false "
                "staging_ready=true published=false\n"
            ),
        )
        return {
            "e1_artifact_id": e1_id,
            "media_ciphertext_bytes": report["media"][
                "ciphertext_bytes"
            ],
            "source_stable": True,
            "staging_ready": True,
            "text_ciphertext_bytes": report["text"][
                "ciphertext_bytes"
            ],
        }
    except (
        OfficialBackupE1Error,
        OfficialBackupError,
        OfficialBackupKeyError,
        OfficialBackupSecureError,
    ) as exc:
        code = getattr(exc, "code", "e1_create_failed")
        if private_root is not None:
            for name in (
                TEXT_CIPHERTEXT_NAME,
                MEDIA_CIPHERTEXT_NAME,
                PRIVATE_PLAN_NAME,
            ):
                path = private_root / name
                if path.is_file():
                    try:
                        restrict_file_acl(path)
                    except KeyringError:
                        pass
        _finish_operation(
            operation,
            state="failed",
            error_code=code,
            stdout_line="",
        )
        if isinstance(exc, OfficialBackupE1Error):
            raise
        raise _convert_error(
            exc,
            code=code,
            public_message=exc.public_message,
        ) from exc
    except (
        CaptureError,
        KeyringError,
        OSError,
        RealDiscoveryError,
        sqlcipher.DatabaseError,
    ) as exc:
        _finish_operation(
            operation,
            state="failed",
            error_code="e1_create_failed",
            stdout_line="",
        )
        raise _convert_error(
            exc,
            code="e1_create_failed",
            public_message="official backup E1 创建失败",
        ) from exc
    finally:
        if text_plaintext is not None:
            clear_mutable(text_plaintext)
        if media_plaintext is not None:
            clear_mutable(media_plaintext)
        if key is not None:
            key.clear()


def verify_and_publish_official_backup_e1_sample(
    *,
    intake_root: Path,
    output_root: Path,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_path: Path,
    keyring_id: str,
    schema_root: Path,
    schema_id: str,
    schema_manifest_sha256: str,
    e1_id: str,
    operation_id: str,
    code_commit: str,
    heavy_operation_counter: Callable[
        [], int
    ] = _count_conflicting_heavy_operations,
) -> dict[str, Any]:
    source_id = _validate_id(source_id, SOURCE_ID_PATTERN, "source_id")
    intake_id = _validate_id(intake_id, INTAKE_ID_PATTERN, "intake_id")
    keyring_id = _validate_id(
        keyring_id,
        KEYRING_ID_PATTERN,
        "keyring_id",
    )
    schema_id = _validate_id(schema_id, SCHEMA_ID_PATTERN, "schema_id")
    e1_id = _validate_e1_id(e1_id)
    operation_id = _validate_operation_id(operation_id)
    intake_manifest_sha256 = _validate_hash(
        intake_manifest_sha256,
        "intake_manifest_sha256",
    )
    schema_manifest_sha256 = _validate_hash(
        schema_manifest_sha256,
        "schema_manifest_sha256",
    )
    code_commit = _validate_code_commit(code_commit)
    output = _safe_output_root(output_root, intake_root)
    staging = output / "staging" / e1_id
    destination = output / "derived" / e1_id
    private_root = output / "private" / e1_id
    operation = _operation_directory(
        output,
        operation_id=operation_id,
        artifact_id=e1_id,
        intake_id=intake_id,
        code_commit=code_commit,
        phase="e1_verify",
    )
    key: MutableSecret | None = None
    text_plaintext: bytearray | None = None
    media_plaintext: bytearray | None = None
    try:
        with _GlobalObservationLock():
            _require_no_heavy_operation(heavy_operation_counter)
            try:
                if (
                    is_reparse_point(staging)
                    or not stat.S_ISDIR(staging.lstat().st_mode)
                    or {entry.name for entry in os.scandir(staging)}
                    != {PUBLIC_REPORT_NAME}
                ):
                    raise OSError("invalid staging membership")
                report_raw = (staging / PUBLIC_REPORT_NAME).read_bytes()
                report = parse_canonical_json(
                    report_raw,
                    code="e1_report_invalid",
                    public_message="official backup E1 report 无效",
                )
            except (OSError, RealDiscoveryError) as exc:
                raise _convert_error(
                    exc,
                    code="e1_staging_invalid",
                    public_message="official backup E1 staging 无效",
                ) from exc
            report = _validate_report(
                report,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_id=keyring_id,
                schema_id=schema_id,
                schema_manifest_sha256=schema_manifest_sha256,
                e1_id=e1_id,
            )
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
                scratch=output / "scratch" / operation_id,
            )
            if (
                report["source"]["topology_commitment_sha256"]
                != intake_report["topology"][
                    "topology_commitment_sha256"
                ]
                or report["source"]["generation_file_count"]
                != intake_report["topology"]["total_file_count"]
            ):
                raise OfficialBackupE1Error(
                    "e1_source_binding_mismatch",
                    "official backup E1 source 与 intake 绑定不一致",
                )
            plan, private_plan_sha256 = _read_private_plan(private_root)
            plan_text = _plan_text(plan)
            plan_media = _plan_media(plan)
            if private_plan_sha256 != report["private_plan_sha256"]:
                raise OfficialBackupE1Error(
                    "private_plan_hash_mismatch",
                    "official backup E1 私有 plan hash 不一致",
                )
            connection = _open_selection_database(
                output / "scratch" / operation_id / "Backup.db",
                key,
            )
            try:
                text = _select_text_locator(connection)
                if text.private_record() != plan_text.private_record():
                    raise OfficialBackupE1Error(
                        "independent_text_selection_mismatch",
                        "official backup E1 TEXT 独立选择不一致",
                    )
                text_ciphertext = _read_private_cipher(
                    private_root / TEXT_CIPHERTEXT_NAME,
                    expected_size=text.length,
                    expected_sha256=plan["text"][
                        "ciphertext_sha256"
                    ],
                    maximum_size=MAX_TEXT_CIPHERTEXT_BYTES,
                )
                try:
                    text_plaintext = decrypt_legacy_segment(
                        text_ciphertext,
                        key.value,
                    )
                finally:
                    clear_mutable(text_ciphertext)
                text_validation = validate_bak_chat_msg_list(
                    text_plaintext
                )
                media = _select_media(
                    connection,
                    text=text,
                    image_media_identifiers=(
                        text_validation.image_media_identifiers
                    ),
                )
                expected_media = {
                    **media.private_record(),
                    "ciphertext_sha256": plan["media"][
                        "ciphertext_sha256"
                    ],
                }
                if expected_media != plan_media:
                    raise OfficialBackupE1Error(
                        "independent_media_selection_mismatch",
                        "official backup E1 MEDIA 独立选择不一致",
                    )
                media_ciphertext = _read_private_cipher(
                    private_root / MEDIA_CIPHERTEXT_NAME,
                    expected_size=media.total_length,
                    expected_sha256=plan["media"][
                        "ciphertext_sha256"
                    ],
                    maximum_size=MAX_MEDIA_CIPHERTEXT_BYTES,
                )
                try:
                    media_plaintext = decrypt_legacy_segment(
                        media_ciphertext,
                        key.value,
                    )
                finally:
                    clear_mutable(media_ciphertext)
                media_validation = validate_image_media(media_plaintext)
            finally:
                connection.close()
            recomputed = _build_report(
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_id=keyring_id,
                schema_id=schema_id,
                schema_manifest_sha256=schema_manifest_sha256,
                e1_id=e1_id,
                code_commit=code_commit,
                source_topology=intake_report["topology"],
                source_file_count=intake_report["topology"][
                    "total_file_count"
                ],
                text=text,
                text_validation=text_validation,
                media=media,
                media_validation=media_validation,
                private_plan_sha256=private_plan_sha256,
                text_ciphertext_sha256=plan["text"][
                    "ciphertext_sha256"
                ],
                media_ciphertext_sha256=plan["media"][
                    "ciphertext_sha256"
                ],
            )
            if canonical_json(recomputed) != report_raw:
                raise OfficialBackupE1Error(
                    "independent_e1_report_mismatch",
                    "official backup E1 独立重算与 staging 不一致",
                )
            receipt = {
                "e1_artifact_id": e1_id,
                "e1_report_sha256": hashlib.sha256(
                    report_raw
                ).hexdigest(),
                "independent_private_recalculation": True,
                "intake_artifact_id": intake_id,
                "intake_manifest_sha256": intake_manifest_sha256,
                "keyring_id": keyring_id,
                "result": "success",
                "schema_artifact_id": schema_id,
                "schema_manifest_sha256": schema_manifest_sha256,
                "schema_version": 1,
                "source_ciphertext_reread": False,
                "verifier_code_commit": code_commit,
            }
            _reject_sensitive_output(receipt)
            write_json(staging / "verification-receipt.json", receipt)
            manifest_sha256 = build_and_verify_staging_manifest(staging)
            verify_staging_manifest(
                staging,
                expected_manifest_sha256=manifest_sha256,
            )
            destination.parent.mkdir(parents=True, exist_ok=True)
            publish_staging_directory(
                staging,
                destination,
                manifest_sha256=manifest_sha256,
            )
        _finish_operation(
            operation,
            state="verified_published",
            error_code=None,
            stdout_line=(
                f"e1_artifact_id={e1_id} "
                f"manifest_sha256={manifest_sha256} "
                "verifier_result=success published=true\n"
            ),
        )
        return {
            "e1_artifact_id": e1_id,
            "manifest_sha256": manifest_sha256,
            "media_ciphertext_bytes": report["media"][
                "ciphertext_bytes"
            ],
            "published": True,
            "text_ciphertext_bytes": report["text"][
                "ciphertext_bytes"
            ],
            "verifier_result": "success",
        }
    except (
        OfficialBackupE1Error,
        OfficialBackupError,
        OfficialBackupKeyError,
        OfficialBackupSecureError,
    ) as exc:
        code = getattr(exc, "code", "e1_verification_failed")
        for name in (
            "COMPLETE",
            "manifest.json",
            "verification-receipt.json",
        ):
            try:
                (staging / name).unlink(missing_ok=True)
            except OSError:
                pass
        _finish_operation(
            operation,
            state="failed",
            error_code=code,
            stdout_line="",
        )
        if isinstance(exc, OfficialBackupE1Error):
            raise
        raise _convert_error(
            exc,
            code=code,
            public_message=exc.public_message,
        ) from exc
    except (
        CaptureError,
        KeyringError,
        OSError,
        RealDiscoveryError,
        sqlcipher.DatabaseError,
    ) as exc:
        for name in (
            "COMPLETE",
            "manifest.json",
            "verification-receipt.json",
        ):
            try:
                (staging / name).unlink(missing_ok=True)
            except OSError:
                pass
        _finish_operation(
            operation,
            state="failed",
            error_code="e1_verification_failed",
            stdout_line="",
        )
        raise _convert_error(
            exc,
            code="e1_verification_failed",
            public_message="official backup E1 独立验证失败",
        ) from exc
    finally:
        if text_plaintext is not None:
            clear_mutable(text_plaintext)
        if media_plaintext is not None:
            clear_mutable(media_plaintext)
        if key is not None:
            key.clear()


def verify_published_official_backup_e1_sample(
    artifact: Path,
    *,
    expected_source_id: str,
    expected_intake_id: str,
    expected_intake_manifest_sha256: str,
    expected_keyring_id: str,
    expected_schema_id: str,
    expected_schema_manifest_sha256: str,
    expected_e1_id: str,
    expected_manifest_sha256: str,
) -> dict[str, Any]:
    try:
        root, manifest_sha256, records = verified_artifact(artifact)
        if (
            manifest_sha256 != expected_manifest_sha256
            or set(records)
            != {PUBLIC_REPORT_NAME, "verification-receipt.json"}
        ):
            raise OSError("manifest or membership mismatch")
        report, report_raw = read_manifest_bound_canonical_json(
            root / PUBLIC_REPORT_NAME,
            records[PUBLIC_REPORT_NAME],
            code="e1_report_invalid",
            public_message="official backup E1 report 无效",
        )
        receipt, _ = read_manifest_bound_canonical_json(
            root / "verification-receipt.json",
            records["verification-receipt.json"],
            code="e1_receipt_invalid",
            public_message="official backup E1 receipt 无效",
        )
    except (KeyError, OSError, RealDiscoveryError) as exc:
        raise _convert_error(
            exc,
            code="e1_artifact_invalid",
            public_message="official backup E1 artifact 无效",
        ) from exc
    _validate_report(
        report,
        source_id=expected_source_id,
        intake_id=expected_intake_id,
        intake_manifest_sha256=expected_intake_manifest_sha256,
        keyring_id=expected_keyring_id,
        schema_id=expected_schema_id,
        schema_manifest_sha256=expected_schema_manifest_sha256,
        e1_id=expected_e1_id,
    )
    expected_receipt = {
        "e1_artifact_id",
        "e1_report_sha256",
        "independent_private_recalculation",
        "intake_artifact_id",
        "intake_manifest_sha256",
        "keyring_id",
        "result",
        "schema_artifact_id",
        "schema_manifest_sha256",
        "schema_version",
        "source_ciphertext_reread",
        "verifier_code_commit",
    }
    if (
        not isinstance(receipt, dict)
        or set(receipt) != expected_receipt
        or receipt["schema_version"] != 1
        or receipt["result"] != "success"
        or receipt["e1_artifact_id"] != expected_e1_id
        or receipt["intake_artifact_id"] != expected_intake_id
        or receipt["intake_manifest_sha256"]
        != expected_intake_manifest_sha256
        or receipt["keyring_id"] != expected_keyring_id
        or receipt["schema_artifact_id"] != expected_schema_id
        or receipt["schema_manifest_sha256"]
        != expected_schema_manifest_sha256
        or receipt["e1_report_sha256"]
        != hashlib.sha256(report_raw).hexdigest()
        or receipt["independent_private_recalculation"] is not True
        or receipt["source_ciphertext_reread"] is not False
    ):
        raise OfficialBackupE1Error(
            "e1_receipt_invalid",
            "official backup E1 receipt 绑定无效",
        )
    _validate_code_commit(receipt["verifier_code_commit"])
    _reject_sensitive_output(receipt)
    return {
        "e1_artifact_id": expected_e1_id,
        "manifest_sha256": manifest_sha256,
        "media_ciphertext_bytes": report["media"][
            "ciphertext_bytes"
        ],
        "source_stable": report["source"]["source_stable"],
        "text_ciphertext_bytes": report["text"][
            "ciphertext_bytes"
        ],
        "verifier_result": "success",
    }

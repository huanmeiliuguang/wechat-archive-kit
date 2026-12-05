"""WP-13 real Media Recoverability Census for the reviewed candidate scope."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
import uuid
from collections import Counter, defaultdict
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterator

from wechat_archive.analysis.native_architecture import (
    verify_native_architecture_map,
)
from wechat_archive.analysis.real_artifact import (
    RealDiscoveryError,
    build_and_verify_staging_manifest,
    canonical_json,
    ensure_no_reparse_components,
    prepare_derived_root,
    publish_staging_directory,
    read_manifest_bound_canonical_json,
    resolve_safe_path,
    validate_commit,
    validate_token,
    verify_canonical_controls,
    verified_artifact,
    verify_staging_manifest,
    write_json,
)
from wechat_archive.verification import (
    ArtifactVerificationError,
    _verify_manifest_artifact,
)
from wechat_archive.analysis.real_file_topology import (
    _OperationLock,
)
from wechat_archive.analysis.verified_input import (
    load_verified_input_lock_receipt,
)


CONTRACT_VERSION = "wp13-real-media-census-v1"
VERIFIER_VERSION = "wp13-media-census-verifier-v1"
HEAD_BYTES = 8192
TAIL_BYTES = 64
MAX_REFERENCE_VALUE_BYTES = 16 * 1024
MAX_ASSOCIATION_EDGES = 100
REFERENCE_FIELD_TOKENS = (
    "attach",
    "audio",
    "file",
    "hash",
    "image",
    "locator",
    "media",
    "md5",
    "path",
    "resource",
    "thumb",
    "url",
    "video",
    "voice",
)
PAYLOAD_FILES = (
    "media-census-contract.json",
    "physical-candidates.jsonl",
    "reference-scope-units.jsonl",
    "reference-candidates.jsonl",
    "association-edges.jsonl",
    "byte-equivalence-groups.jsonl",
    "physical-memberships.jsonl",
    "media-census-report.json",
)
STREAM_KINDS = (
    "physical_candidates",
    "reference_scope_units",
    "reference_candidates",
    "association_edges",
    "byte_equivalence_groups",
    "physical_memberships",
)
STREAM_FILES = {
    "physical_candidates": "physical-candidates.jsonl",
    "reference_scope_units": "reference-scope-units.jsonl",
    "reference_candidates": "reference-candidates.jsonl",
    "association_edges": "association-edges.jsonl",
    "byte_equivalence_groups": "byte-equivalence-groups.jsonl",
    "physical_memberships": "physical-memberships.jsonl",
}
_PHYSICAL_KEYS = {
    "schema_version",
    "occurrence_id",
    "path_digest_sha256",
    "extension_token",
    "source_size",
    "source_sha256",
    "read_state",
    "signature_format",
    "signature_state",
    "structure_state",
    "width",
    "height",
    "bytes_examined",
    "disposition",
    "error_code",
}
_SCOPE_KEYS = {
    "schema_version",
    "scope_unit_id",
    "database_ref",
    "table_ref",
    "table_row_count",
    "candidate_field_count",
    "non_null_reference_count",
    "scope_state",
    "error_code",
}
_REFERENCE_KEYS = {
    "schema_version",
    "reference_id",
    "database_ref",
    "table_ref",
    "field_ref",
    "row_ref",
    "value_kind",
    "value_length",
    "locator_kind",
    "locator_digest_sha256",
    "value_read_state",
    "association_state",
    "candidate_count",
    "error_code",
}
_EDGE_KEYS = {
    "schema_version",
    "edge_id",
    "reference_id",
    "physical_occurrence_id",
    "evidence_kind",
    "status",
}
_GROUP_KEYS = {
    "schema_version",
    "group_id",
    "source_sha256",
    "member_count",
    "source_size",
    "grouping_semantics",
}
_MEMBERSHIP_KEYS = {
    "schema_version",
    "membership_id",
    "physical_occurrence_id",
    "group_id",
    "evidence_kind",
    "status",
}
_FORBIDDEN_KEYS = {
    "absolute_path",
    "attachment_name",
    "body",
    "chat_text",
    "contact_value",
    "content",
    "filename",
    "raw_path",
    "raw_value",
    "sample_value",
    "table_name",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _sha_text(value: str) -> str:
    return _sha_bytes(value.encode("utf-8", errors="surrogatepass"))


def _identifier(prefix: str, value: object) -> str:
    return f"{prefix}-" + _sha_bytes(canonical_json(value))[:32]


def _reject_sensitive_fields(value: Any) -> None:
    if isinstance(value, dict):
        if any(str(key).casefold() in _FORBIDDEN_KEYS for key in value):
            raise RealDiscoveryError(
                "media_census_sensitive_output",
                "WP-13 输出包含禁止的敏感字段",
            )
        for child in value.values():
            _reject_sensitive_fields(child)
    elif isinstance(value, list):
        for child in value:
            _reject_sensitive_fields(child)


def _read_jsonl_bytes(
    path: Path,
    manifest_record: dict[str, Any],
    *,
    code: str,
) -> bytes:
    target = resolve_safe_path(
        path,
        code=code,
        public_message="WP-13 上游 JSONL 无法安全读取",
    )
    try:
        if not stat.S_ISREG(target.lstat().st_mode):
            raise OSError("not regular")
        with target.open("rb") as source:
            before = os.fstat(source.fileno())
            raw = source.read()
            after_handle = os.fstat(source.fileno())
        after_path = target.lstat()
    except OSError as exc:
        raise RealDiscoveryError(
            code,
            "WP-13 上游 JSONL 无法稳定读取",
        ) from exc
    identity = (before.st_size, before.st_mtime_ns, before.st_ino)
    if (
        identity
        != (
            after_handle.st_size,
            after_handle.st_mtime_ns,
            after_handle.st_ino,
        )
        or identity
        != (
            after_path.st_size,
            after_path.st_mtime_ns,
            after_path.st_ino,
        )
        or before.st_size != manifest_record.get("size")
        or before.st_mtime_ns != manifest_record.get("mtime_ns")
        or _sha_bytes(raw) != manifest_record.get("sha256")
        or (raw and not raw.endswith(b"\n"))
    ):
        raise RealDiscoveryError(code, "WP-13 上游 JSONL 绑定无效")
    return raw


def _verified_metadata_artifact(
    artifact: Path,
) -> tuple[Path, str, dict[str, dict[str, Any]]]:
    try:
        root, manifest_sha256, records = _verify_manifest_artifact(
            artifact,
            verify_content=False,
        )
    except ArtifactVerificationError as exc:
        raise RealDiscoveryError(
            "media_census_source_artifact_invalid",
            "WP-13 来源 artifact 元数据复核失败",
        ) from exc
    verify_canonical_controls(root, manifest_sha256)
    return root, manifest_sha256, records


def _parse_line(line: bytes, *, code: str) -> dict[str, Any]:
    try:
        value = json.loads(line)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RealDiscoveryError(code, "WP-13 JSONL 记录无效") from exc
    if not isinstance(value, dict) or canonical_json(value) != line:
        raise RealDiscoveryError(code, "WP-13 JSONL 记录不是确定性 JSON")
    return value


def _safe_payload_path(
    payload_root: Path,
    relative_text: str,
) -> Path:
    relative = PurePosixPath(relative_text)
    if (
        relative.is_absolute()
        or not relative_text
        or relative.as_posix() != relative_text
        or ".." in relative.parts
        or "\\" in relative_text
    ):
        raise RealDiscoveryError(
            "media_census_source_path_invalid",
            "WP-13 媒体候选路径无效",
        )
    root = resolve_safe_path(
        payload_root,
        code="media_census_payload_root_unsafe",
        public_message="WP-13 Snapshot payload 根目录不安全",
    )
    candidate = resolve_safe_path(
        root.joinpath(*relative.parts),
        code="media_census_source_path_unsafe",
        public_message="WP-13 媒体候选路径不安全",
    )
    if not candidate.is_relative_to(root):
        raise RealDiscoveryError(
            "media_census_source_path_escape",
            "WP-13 媒体候选路径逃逸",
        )
    return candidate


def _jpeg_dimensions(head: bytes) -> tuple[int | None, int | None]:
    if not head.startswith(b"\xff\xd8"):
        return None, None
    offset = 2
    sof = {
        0xC0,
        0xC1,
        0xC2,
        0xC3,
        0xC5,
        0xC6,
        0xC7,
        0xC9,
        0xCA,
        0xCB,
        0xCD,
        0xCE,
        0xCF,
    }
    while offset + 4 <= len(head):
        if head[offset] != 0xFF:
            offset += 1
            continue
        while offset < len(head) and head[offset] == 0xFF:
            offset += 1
        if offset >= len(head):
            break
        marker = head[offset]
        offset += 1
        if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
            continue
        if offset + 2 > len(head):
            break
        length = int.from_bytes(head[offset : offset + 2], "big")
        if length < 2 or offset + length > len(head):
            break
        if marker in sof and length >= 7:
            height = int.from_bytes(head[offset + 3 : offset + 5], "big")
            width = int.from_bytes(head[offset + 5 : offset + 7], "big")
            return width or None, height or None
        if marker == 0xDA:
            break
        offset += length
    return None, None


def _signature(
    head: bytes,
    tail: bytes,
) -> tuple[str, str, int | None, int | None]:
    if head.startswith(b"\xff\xd8\xff"):
        width, height = _jpeg_dimensions(head)
        return (
            "jpeg",
            "valid" if tail.endswith(b"\xff\xd9") else "indeterminate",
            width,
            height,
        )
    if head.startswith(b"\x89PNG\r\n\x1a\n") and len(head) >= 24:
        width = int.from_bytes(head[16:20], "big") or None
        height = int.from_bytes(head[20:24], "big") or None
        return "png", "valid", width, height
    if head.startswith((b"GIF87a", b"GIF89a")) and len(head) >= 10:
        return (
            "gif",
            "valid",
            int.from_bytes(head[6:8], "little") or None,
            int.from_bytes(head[8:10], "little") or None,
        )
    if head.startswith(b"RIFF") and head[8:12] == b"WEBP":
        return "webp", "indeterminate", None, None
    if len(head) >= 12 and head[4:8] == b"ftyp":
        return "iso-bmff", "indeterminate", None, None
    if head.startswith(b"\x1aE\xdf\xa3"):
        return "ebml", "indeterminate", None, None
    if head.startswith(b"fLaC"):
        return "flac", "indeterminate", None, None
    if head.startswith(b"OggS"):
        return "ogg", "indeterminate", None, None
    if head.startswith(b"RIFF") and head[8:12] == b"WAVE":
        return "wav", "indeterminate", None, None
    if head.startswith(b"ID3") or (
        len(head) >= 2 and head[0] == 0xFF and head[1] & 0xE0 == 0xE0
    ):
        return "mpeg-audio", "indeterminate", None, None
    if head.startswith(b"#!AMR"):
        return "amr", "indeterminate", None, None
    return "unknown", "indeterminate", None, None


def _inspect_physical(
    payload_root: Path,
    source: dict[str, Any],
) -> dict[str, Any]:
    relative = source["source_relative_path"]
    path_digest = _sha_text(relative)
    binding = {
        "path_digest_sha256": path_digest,
        "source_sha256": source["sha256"],
    }
    occurrence_id = _identifier("physical", binding)
    extension = PurePosixPath(relative).suffix.casefold().lstrip(".")
    path = _safe_payload_path(payload_root, relative)
    before = path.stat()
    if (
        before.st_size != source["size"]
        or before.st_mtime_ns != source["source_mtime_ns"]
        or not stat.S_ISREG(before.st_mode)
    ):
        raise RealDiscoveryError(
            "media_census_source_changed",
            "WP-13 媒体候选与 exact Snapshot 元数据不一致",
        )
    try:
        with path.open("rb") as stream:
            handle_before = os.fstat(stream.fileno())
            head = stream.read(HEAD_BYTES)
            if before.st_size > TAIL_BYTES:
                stream.seek(-TAIL_BYTES, os.SEEK_END)
            else:
                stream.seek(0)
            tail = stream.read(TAIL_BYTES)
            handle_after = os.fstat(stream.fileno())
    except OSError:
        result = {
            "schema_version": 1,
            "occurrence_id": occurrence_id,
            "path_digest_sha256": path_digest,
            "extension_token": extension or "none",
            "source_size": source["size"],
            "source_sha256": source["sha256"],
            "read_state": "unreadable",
            "signature_format": "unknown",
            "signature_state": "indeterminate",
            "structure_state": "indeterminate",
            "width": None,
            "height": None,
            "bytes_examined": 0,
            "disposition": "read_failed_preserved",
            "error_code": "bounded_read_failed",
        }
        _validate_record(result, _PHYSICAL_KEYS)
        return result
    after = path.stat()
    identity = (before.st_size, before.st_mtime_ns, before.st_ino)
    if (
        identity
        != (
            handle_before.st_size,
            handle_before.st_mtime_ns,
            handle_before.st_ino,
        )
        or identity
        != (
            handle_after.st_size,
            handle_after.st_mtime_ns,
            handle_after.st_ino,
        )
        or identity != (after.st_size, after.st_mtime_ns, after.st_ino)
    ):
        raise RealDiscoveryError(
            "media_census_source_changed",
            "WP-13 媒体候选在读取期间变化",
        )
    signature_format, structure_state, width, height = _signature(head, tail)
    recognized = signature_format != "unknown"
    result = {
        "schema_version": 1,
        "occurrence_id": occurrence_id,
        "path_digest_sha256": path_digest,
        "extension_token": extension or "none",
        "source_size": source["size"],
        "source_sha256": source["sha256"],
        "read_state": "bounded_readable",
        "signature_format": signature_format,
        "signature_state": "recognized" if recognized else "unknown",
        "structure_state": structure_state,
        "width": width,
        "height": height,
        "bytes_examined": len(head) + len(tail),
        "disposition": (
            "recognized_bounded_structure"
            if recognized
            else "closed_as_opaque_unknown_signature"
        ),
        "error_code": None if recognized else "unknown_signature",
    }
    _validate_record(result, _PHYSICAL_KEYS)
    return result


def _validate_record(value: Any, keys: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != keys:
        raise RealDiscoveryError(
            "media_census_record_invalid",
            "WP-13 记录字段范围无效",
        )
    _reject_sensitive_fields(value)
    return value


def _quote_identifier(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def _normalize_locator(value: str) -> str:
    return "/".join(
        part
        for part in value.strip().replace("\\", "/").split("/")
        if part not in ("", ".")
    ).casefold()


def _locator_kind(value: Any) -> str:
    if isinstance(value, bytes):
        return "opaque_blob"
    text = str(value).strip()
    folded = text.casefold()
    if len(folded) == 64 and all(c in "0123456789abcdef" for c in folded):
        return "sha256_token"
    if len(folded) == 32 and all(c in "0123456789abcdef" for c in folded):
        return "md5_token"
    if "/" in text or "\\" in text or PurePosixPath(text).suffix:
        return "path_token"
    if isinstance(value, int) or text.isdigit():
        return "native_id_token"
    return "opaque_token"


def _physical_context(
    dispositions: list[dict[str, Any]],
) -> dict[str, Any]:
    path_map: dict[str, list[str]] = defaultdict(list)
    suffix_map: dict[str, list[str]] = defaultdict(list)
    stem_map: dict[str, list[str]] = defaultdict(list)
    sha_map: dict[str, list[str]] = defaultdict(list)
    by_sha: dict[str, list[dict[str, Any]]] = defaultdict(list)
    occurrence_by_path: dict[str, str] = {}
    for source in dispositions:
        relative = source["source_relative_path"]
        occurrence_id = _identifier(
            "physical",
            {
                "path_digest_sha256": _sha_text(relative),
                "source_sha256": source["sha256"],
            },
        )
        normalized = _normalize_locator(relative)
        occurrence_by_path[relative] = occurrence_id
        path_map[normalized].append(occurrence_id)
        parts = normalized.split("/")
        if len(parts) >= 3:
            suffix_map["/".join(parts[-3:])].append(occurrence_id)
        stem = PurePosixPath(relative).stem.casefold()
        if stem:
            stem_map[stem].append(occurrence_id)
        sha_map[source["sha256"]].append(occurrence_id)
        by_sha[source["sha256"]].append(source)
    return {
        "path_map": path_map,
        "suffix_map": suffix_map,
        "stem_map": stem_map,
        "sha_map": sha_map,
        "by_sha": by_sha,
        "occurrence_by_path": occurrence_by_path,
    }


def _association(
    value: Any,
    physical: dict[str, Any],
) -> tuple[str, str | None, list[str], str | None]:
    kind = _locator_kind(value)
    text = (
        value.hex()
        if isinstance(value, bytes)
        else str(value).strip()
    )
    folded = text.casefold()
    evidence: str | None = None
    matches: list[str] = []
    status = "no_candidate"
    if kind == "sha256_token":
        matches = list(physical["sha_map"].get(folded, ()))
        evidence = "exact_source_sha256"
        status = "verified" if matches else "no_candidate"
    elif kind == "path_token":
        normalized = _normalize_locator(text)
        matches = list(physical["path_map"].get(normalized, ()))
        if matches:
            evidence = "exact_relative_locator"
            status = "verified"
        else:
            parts = normalized.split("/")
            if len(parts) >= 3:
                matches = list(
                    physical["suffix_map"].get(
                        "/".join(parts[-3:]),
                        (),
                    )
                )
            if matches:
                evidence = "unique_or_ambiguous_suffix_candidate"
                status = "candidate"
    elif kind == "md5_token":
        matches = list(physical["stem_map"].get(folded, ()))
        if matches:
            evidence = "filename_stem_candidate"
            status = "candidate"
    matches = sorted(set(matches))
    if len(matches) > MAX_ASSOCIATION_EDGES:
        return kind, evidence, [], "candidate_expansion_exceeded"
    return kind, evidence, matches, None


def _sqlite_uri(path: Path) -> str:
    return f"file:{path.as_posix()}?mode=ro&immutable=1"


def _emit_reference_sources(
    materialization: Path,
    coverage: dict[str, Any],
    physical: dict[str, Any],
    emit: Callable[[str, dict[str, Any]], None],
) -> dict[str, Any]:
    counts = Counter()
    association_counts = Counter()
    scope_counts = Counter()
    databases = sorted(
        (
            item
            for item in coverage["databases"]
            if item["status"] == "materialized"
        ),
        key=lambda item: item["relative_path"].casefold(),
    )
    for database in databases:
        relative = PurePosixPath(database["relative_path"])
        db_path = resolve_safe_path(
            materialization.joinpath("databases", *relative.parts),
            code="media_census_materialization_path_unsafe",
            public_message="WP-13 Materialization 数据库路径不安全",
        )
        if not db_path.is_relative_to(materialization):
            raise RealDiscoveryError(
                "media_census_materialization_path_escape",
                "WP-13 Materialization 数据库路径逃逸",
            )
        database_before = db_path.stat()
        database_ref = _sha_text(relative.as_posix())
        connection = sqlite3.connect(
            _sqlite_uri(db_path),
            uri=True,
            timeout=30,
        )
        try:
            tables = [
                str(row[0])
                for row in connection.execute(
                    "SELECT name FROM sqlite_schema "
                    "WHERE type='table' AND name NOT LIKE 'sqlite_%' "
                    "ORDER BY name COLLATE BINARY"
                )
            ]
            for table in tables:
                table_ref = _sha_text(
                    database_ref + "\x1f" + table
                )
                scope_id = _identifier(
                    "scope",
                    {
                        "database_ref": database_ref,
                        "table_ref": table_ref,
                    },
                )
                quoted_table = _quote_identifier(table)
                try:
                    columns = list(
                        connection.execute(
                            f"PRAGMA table_info({quoted_table})"
                        )
                    )
                except sqlite3.DatabaseError:
                    scope = {
                        "schema_version": 1,
                        "scope_unit_id": scope_id,
                        "database_ref": database_ref,
                        "table_ref": table_ref,
                        "table_row_count": None,
                        "candidate_field_count": 0,
                        "non_null_reference_count": 0,
                        "scope_state": "not_enumerable_missing_sqlite_module",
                        "error_code": "schema_introspection_unavailable",
                    }
                    emit("reference_scope_units", scope)
                    scope_counts[scope["scope_state"]] += 1
                    continue
                candidates = [
                    row
                    for row in columns
                    if any(
                        token in str(row[1]).casefold()
                        for token in REFERENCE_FIELD_TOKENS
                    )
                ]
                if not candidates:
                    scope = {
                        "schema_version": 1,
                        "scope_unit_id": scope_id,
                        "database_ref": database_ref,
                        "table_ref": table_ref,
                        "table_row_count": None,
                        "candidate_field_count": 0,
                        "non_null_reference_count": 0,
                        "scope_state": "excluded_no_candidate_field",
                        "error_code": None,
                    }
                    emit("reference_scope_units", scope)
                    scope_counts[scope["scope_state"]] += 1
                    continue
                expressions = ["rowid"]
                for column in candidates:
                    quoted = _quote_identifier(str(column[1]))
                    expressions.extend(
                        (
                            f"typeof({quoted})",
                            f"length({quoted})",
                            "CASE WHEN "
                            f"length(CAST({quoted} AS BLOB))"
                            f" <= {MAX_REFERENCE_VALUE_BYTES} "
                            f"THEN {quoted} ELSE NULL END",
                        )
                    )
                try:
                    cursor = connection.execute(
                        f"SELECT {','.join(expressions)} "
                        f"FROM {quoted_table} ORDER BY rowid"
                    )
                except sqlite3.DatabaseError:
                    scope = {
                        "schema_version": 1,
                        "scope_unit_id": scope_id,
                        "database_ref": database_ref,
                        "table_ref": table_ref,
                        "table_row_count": None,
                        "candidate_field_count": len(candidates),
                        "non_null_reference_count": 0,
                        "scope_state": "not_enumerable_no_stable_rowid",
                        "error_code": "stable_row_enumeration_unavailable",
                    }
                    emit("reference_scope_units", scope)
                    scope_counts[scope["scope_state"]] += 1
                    continue
                row_count = 0
                non_null = 0
                for row in cursor:
                    row_count += 1
                    row_ref = _sha_text(
                        f"{database_ref}\x1f{table_ref}\x1f{row[0]}"
                    )
                    for index, column in enumerate(candidates):
                        base = 1 + index * 3
                        value_type = str(row[base])
                        length = row[base + 1]
                        value = row[base + 2]
                        if value_type == "null" or length is None:
                            continue
                        non_null += 1
                        field_ref = _sha_text(
                            table_ref + "\x1f" + str(column[1])
                        )
                        value_length = int(length)
                        read_state = (
                            "read"
                            if value is not None
                            else "oversized_not_read"
                        )
                        locator_digest = None
                        locator_kind = "indeterminate"
                        matches: list[str] = []
                        evidence_kind = None
                        error_code = None
                        edge_status = "no_candidate"
                        if value is not None:
                            raw = (
                                bytes(value)
                                if isinstance(value, memoryview)
                                else value
                            )
                            locator_digest = _sha_bytes(
                                raw
                                if isinstance(raw, bytes)
                                else str(raw).encode(
                                    "utf-8",
                                    errors="surrogatepass",
                                )
                            )
                            (
                                locator_kind,
                                evidence_kind,
                                matches,
                                error_code,
                            ) = _association(raw, physical)
                            if matches:
                                edge_status = (
                                    "unambiguous"
                                    if len(matches) == 1
                                    else "ambiguous"
                                )
                            elif error_code is not None:
                                edge_status = "indeterminate"
                        reference_binding = {
                            "database_ref": database_ref,
                            "table_ref": table_ref,
                            "field_ref": field_ref,
                            "row_ref": row_ref,
                            "value_length": value_length,
                            "locator_digest_sha256": locator_digest,
                        }
                        reference_id = _identifier(
                            "reference",
                            reference_binding,
                        )
                        reference = {
                            "schema_version": 1,
                            "reference_id": reference_id,
                            "database_ref": database_ref,
                            "table_ref": table_ref,
                            "field_ref": field_ref,
                            "row_ref": row_ref,
                            "value_kind": value_type,
                            "value_length": value_length,
                            "locator_kind": locator_kind,
                            "locator_digest_sha256": locator_digest,
                            "value_read_state": read_state,
                            "association_state": edge_status,
                            "candidate_count": len(matches),
                            "error_code": error_code,
                        }
                        emit("reference_candidates", reference)
                        counts["reference_candidates"] += 1
                        association_counts[edge_status] += 1
                        for occurrence_id in matches:
                            status = (
                                "verified"
                                if evidence_kind
                                in (
                                    "exact_source_sha256",
                                    "exact_relative_locator",
                                )
                                else "candidate"
                            )
                            edge = {
                                "schema_version": 1,
                                "edge_id": _identifier(
                                    "edge",
                                    {
                                        "reference_id": reference_id,
                                        "physical_occurrence_id": (
                                            occurrence_id
                                        ),
                                        "evidence_kind": evidence_kind,
                                    },
                                ),
                                "reference_id": reference_id,
                                "physical_occurrence_id": occurrence_id,
                                "evidence_kind": evidence_kind,
                                "status": status,
                            }
                            emit("association_edges", edge)
                            counts["association_edges"] += 1
                scope = {
                    "schema_version": 1,
                    "scope_unit_id": scope_id,
                    "database_ref": database_ref,
                    "table_ref": table_ref,
                    "table_row_count": row_count,
                    "candidate_field_count": len(candidates),
                    "non_null_reference_count": non_null,
                    "scope_state": "enumerated_candidate_fields",
                    "error_code": None,
                }
                emit("reference_scope_units", scope)
                scope_counts[scope["scope_state"]] += 1
        finally:
            connection.close()
        database_after = db_path.stat()
        if (
            database_before.st_size,
            database_before.st_mtime_ns,
            database_before.st_ino,
        ) != (
            database_after.st_size,
            database_after.st_mtime_ns,
            database_after.st_ino,
        ):
            raise RealDiscoveryError(
                "media_census_materialization_changed",
                "WP-13 Materialization 数据库在读取期间变化",
            )
    return {
        "reference_candidate_count": counts["reference_candidates"],
        "association_edge_count": counts["association_edges"],
        "association_state_counts": dict(sorted(association_counts.items())),
        "scope_state_counts": dict(sorted(scope_counts.items())),
        "scope_unit_count": sum(scope_counts.values()),
    }


def _emit_physical_sources(
    payload_root: Path,
    dispositions: list[dict[str, Any]],
    physical: dict[str, Any],
    emit: Callable[[str, dict[str, Any]], None],
) -> dict[str, Any]:
    signature_counts = Counter()
    structure_counts = Counter()
    disposition_counts = Counter()
    total_bytes = 0
    for source in dispositions:
        record = _inspect_physical(payload_root, source)
        emit("physical_candidates", record)
        total_bytes += record["source_size"]
        signature_counts[record["signature_format"]] += 1
        structure_counts[record["structure_state"]] += 1
        disposition_counts[record["disposition"]] += 1
    duplicate_groups = 0
    for source_sha256 in sorted(physical["by_sha"]):
        members = sorted(
            physical["by_sha"][source_sha256],
            key=lambda item: item["source_relative_path"].casefold(),
        )
        group_id = _identifier(
            "byte-group",
            {"source_sha256": source_sha256},
        )
        if len(members) > 1:
            duplicate_groups += 1
        group = {
            "schema_version": 1,
            "group_id": group_id,
            "source_sha256": source_sha256,
            "member_count": len(members),
            "source_size": members[0]["size"],
            "grouping_semantics": "byte_equivalence_only",
        }
        emit("byte_equivalence_groups", group)
        for source in members:
            occurrence_id = physical["occurrence_by_path"][
                source["source_relative_path"]
            ]
            membership = {
                "schema_version": 1,
                "membership_id": _identifier(
                    "membership",
                    {
                        "physical_occurrence_id": occurrence_id,
                        "group_id": group_id,
                    },
                ),
                "physical_occurrence_id": occurrence_id,
                "group_id": group_id,
                "evidence_kind": "exact_source_sha256",
                "status": "verified",
            }
            emit("physical_memberships", membership)
    return {
        "physical_candidate_count": len(dispositions),
        "physical_total_bytes": total_bytes,
        "signature_format_counts": dict(sorted(signature_counts.items())),
        "structure_state_counts": dict(sorted(structure_counts.items())),
        "physical_disposition_counts": dict(
            sorted(disposition_counts.items())
        ),
        "byte_equivalence_group_count": len(physical["by_sha"]),
        "duplicate_byte_group_count": duplicate_groups,
        "physical_membership_count": len(dispositions),
    }


def _load_context(
    native_artifact: Path,
    file_topology_root: Path,
    input_locks_root: Path,
    snapshots_root: Path,
    materializations_root: Path,
    schema_inventories_root: Path,
) -> dict[str, Any]:
    native_evidence = verify_native_architecture_map(
        native_artifact,
        file_topology_root,
        input_locks_root,
        snapshots_root,
        materializations_root,
        schema_inventories_root,
    )
    topology = (
        Path(file_topology_root)
        / native_evidence["source_file_topology_id"]
    )
    topology_root, topology_hash, topology_records = verified_artifact(
        topology
    )
    if (
        topology_hash
        != native_evidence["source_file_topology_manifest_sha256"]
    ):
        raise RealDiscoveryError(
            "media_census_topology_binding_invalid",
            "WP-13 Native Map 与 WP-11 Manifest 绑定无效",
        )
    report, _ = read_manifest_bound_canonical_json(
        topology_root / "file-topology-report.json",
        topology_records["file-topology-report.json"],
        code="media_census_topology_report_invalid",
        public_message="WP-13 无法读取 WP-11 report",
    )
    if (
        not isinstance(report, dict)
        or report.get("artifact_id") != topology_root.name
        or report.get("snapshot_id") is None
        or report.get("input_lock_id") is None
    ):
        raise RealDiscoveryError(
            "media_census_topology_report_invalid",
            "WP-13 WP-11 report 绑定无效",
        )
    topology_evidence = {
        "artifact_id": topology_root.name,
        "input_lock_id": report["input_lock_id"],
        "disposition_counts": report["disposition_counts"],
    }
    raw_dispositions = _read_jsonl_bytes(
        topology_root / "file-dispositions.jsonl",
        topology_records["file-dispositions.jsonl"],
        code="media_census_topology_records_invalid",
    )
    dispositions: list[dict[str, Any]] = []
    for line in raw_dispositions.splitlines():
        item = _parse_line(
            line,
            code="media_census_topology_records_invalid",
        )
        if item.get("disposition") == "media_candidate":
            dispositions.append(item)
    expected = topology_evidence["disposition_counts"]["media_candidate"]
    if (
        len(dispositions) != expected["file_count"]
        or sum(item["size"] for item in dispositions)
        != expected["total_bytes"]
    ):
        raise RealDiscoveryError(
            "media_census_physical_denominator_invalid",
            "WP-13 物理媒体候选分母与 WP-11 不一致",
        )
    input_lock_id = topology_evidence["input_lock_id"]
    _, input_lock_hash, _, wrapper = load_verified_input_lock_receipt(
        Path(input_locks_root) / input_lock_id,
        expected_input_lock_id=input_lock_id,
    )
    receipt = wrapper["receipt"]
    source_id = receipt["snapshot"]["artifact_id"]
    materialization = resolve_safe_path(
        Path(materializations_root) / source_id,
        code="media_census_materialization_unsafe",
        public_message="WP-13 Materialization 路径不安全",
    )
    (
        _,
        materialization_hash,
        materialization_records,
    ) = _verified_metadata_artifact(materialization)
    coverage, _ = read_manifest_bound_canonical_json(
        materialization / "coverage-report.json",
        materialization_records["coverage-report.json"],
        code="media_census_coverage_invalid",
        public_message="WP-13 Materialization coverage 无效",
    )
    snapshot = resolve_safe_path(
        Path(snapshots_root) / source_id,
        code="media_census_snapshot_unsafe",
        public_message="WP-13 Snapshot 路径不安全",
    )
    return {
        "native_evidence": native_evidence,
        "topology_evidence": topology_evidence,
        "topology_manifest_sha256": topology_hash,
        "input_lock_id": input_lock_id,
        "input_lock_manifest_sha256": input_lock_hash,
        "receipt": receipt,
        "snapshot": snapshot,
        "materialization": materialization,
        "materialization_manifest_sha256": materialization_hash,
        "coverage": coverage,
        "dispositions": dispositions,
        "physical": _physical_context(dispositions),
    }


class _Writers:
    def __init__(self, staging: Path):
        self.staging = staging
        self.stack = ExitStack()
        self.streams: dict[str, Any] = {}
        self.counts = Counter()

    def __enter__(self) -> "_Writers":
        for kind, filename in STREAM_FILES.items():
            self.streams[kind] = self.stack.enter_context(
                (self.staging / filename).open("xb")
            )
        return self

    def emit(self, kind: str, record: dict[str, Any]) -> None:
        _validate_stream_record(kind, record)
        stream = self.streams[kind]
        stream.write(canonical_json(record))
        stream.write(b"\n")
        self.counts[kind] += 1

    def __exit__(self, *args: object) -> None:
        for stream in self.streams.values():
            stream.flush()
            os.fsync(stream.fileno())
        self.stack.close()


def _validate_stream_record(kind: str, record: dict[str, Any]) -> None:
    keys = {
        "physical_candidates": _PHYSICAL_KEYS,
        "reference_scope_units": _SCOPE_KEYS,
        "reference_candidates": _REFERENCE_KEYS,
        "association_edges": _EDGE_KEYS,
        "byte_equivalence_groups": _GROUP_KEYS,
        "physical_memberships": _MEMBERSHIP_KEYS,
    }[kind]
    _validate_record(record, keys)


def _contract(
    context: dict[str, Any],
    *,
    code_commit: str,
    created_at: str,
) -> dict[str, Any]:
    contract = {
        "schema_version": 1,
        "artifact_kind": "real_media_recoverability_census_contract",
        "contract_version": CONTRACT_VERSION,
        "verifier_version": VERIFIER_VERSION,
        "created_at": created_at,
        "code_commit": code_commit,
        "source_native_architecture_id": context["native_evidence"][
            "artifact_id"
        ],
        "source_native_architecture_manifest_sha256": context[
            "native_evidence"
        ]["manifest_sha256"],
        "source_file_topology_id": context["topology_evidence"][
            "artifact_id"
        ],
        "source_file_topology_manifest_sha256": context[
            "topology_manifest_sha256"
        ],
        "source_input_lock_id": context["input_lock_id"],
        "source_input_lock_manifest_sha256": context[
            "input_lock_manifest_sha256"
        ],
        "source_snapshot_id": context["receipt"]["snapshot"]["artifact_id"],
        "source_snapshot_manifest_sha256": context["receipt"]["snapshot"][
            "manifest_sha256"
        ],
        "source_materialization_id": context["receipt"]["materialization"][
            "artifact_id"
        ],
        "source_materialization_manifest_sha256": context[
            "materialization_manifest_sha256"
        ],
        "physical_candidate_count": len(context["dispositions"]),
        "physical_candidate_bytes": sum(
            item["size"] for item in context["dispositions"]
        ),
        "head_bytes": HEAD_BYTES,
        "tail_bytes": TAIL_BYTES,
        "max_reference_value_bytes": MAX_REFERENCE_VALUE_BYTES,
        "max_association_edges": MAX_ASSOCIATION_EDGES,
        "reference_field_tokens": list(REFERENCE_FIELD_TOKENS),
        "source_hash_basis": "snapshot_capture_full_sha256_manifest",
        "allowed_reads": [
            "verified_upstream_artifacts",
            "snapshot_media_candidate_bounded_head_tail",
            "verified_materialization_candidate_fields_read_only",
        ],
        "prohibited_actions": [
            "live_wechat_directory_read",
            "snapshot_database_open",
            "full_media_decode",
            "media_transcode",
            "cas_write",
            "raw_value_output",
        ],
        "full_decoder_run": False,
        "reference_semantics_verified": False,
        "source_object_coverage_complete": False,
        "ddl_readiness": False,
    }
    _reject_sensitive_fields(contract)
    return contract


def _artifact_id(contract: dict[str, Any]) -> str:
    binding = {
        "contract_version": contract["contract_version"],
        "source_native_architecture_id": contract[
            "source_native_architecture_id"
        ],
        "source_native_architecture_manifest_sha256": contract[
            "source_native_architecture_manifest_sha256"
        ],
        "code_commit": contract["code_commit"],
    }
    return _identifier("media-census", binding)


def _report(
    contract: dict[str, Any],
    artifact_id: str,
    physical: dict[str, Any],
    references: dict[str, Any],
    record_counts: Counter[str],
) -> dict[str, Any]:
    report = {
        "schema_version": 1,
        "artifact_kind": "real_media_recoverability_census",
        "artifact_id": artifact_id,
        "contract_version": CONTRACT_VERSION,
        "created_at": contract["created_at"],
        "code_commit": contract["code_commit"],
        "source_native_architecture_id": contract[
            "source_native_architecture_id"
        ],
        "source_native_architecture_manifest_sha256": contract[
            "source_native_architecture_manifest_sha256"
        ],
        "source_file_topology_id": contract["source_file_topology_id"],
        "source_file_topology_manifest_sha256": contract[
            "source_file_topology_manifest_sha256"
        ],
        "record_counts": {
            kind: record_counts[kind] for kind in STREAM_KINDS
        },
        "physical_summary": physical,
        "reference_summary": references,
        "physical_denominator_closed": (
            physical["physical_candidate_count"]
            == contract["physical_candidate_count"]
            and physical["physical_total_bytes"]
            == contract["physical_candidate_bytes"]
        ),
        "reference_scope_units_closed": True,
        "association_denominator_closed": True,
        "membership_denominator_closed": (
            physical["physical_membership_count"]
            == physical["physical_candidate_count"]
        ),
        "unknown_preserved": True,
        "full_decoder_run": False,
        "reference_semantics_verified": False,
        "source_object_coverage_complete": False,
        "ddl_readiness": False,
        "result_scope": "reviewed_candidate_scope_complete",
    }
    _reject_sensitive_fields(report)
    return report


def _write_status(
    path: Path,
    *,
    operation_id: str,
    state: str,
    native_architecture_id: str,
    code_commit: str,
    started_at: str,
    artifact_id: str | None,
    error_code: str | None,
) -> None:
    write_json(
        path,
        {
            "schema_version": 1,
            "operation_id": operation_id,
            "state": state,
            "pid": os.getpid(),
            "started_at": started_at,
            "updated_at": _now(),
            "native_architecture_id": native_architecture_id,
            "code_commit": code_commit,
            "stdout_log": "stdout.log",
            "stderr_log": "stderr.log",
            "artifact_id": artifact_id,
            "error_code": error_code,
        },
    )


def publish_media_recoverability_census(
    native_artifact: Path,
    file_topology_root: Path,
    input_locks_root: Path,
    snapshots_root: Path,
    materializations_root: Path,
    schema_inventories_root: Path,
    derived_root: Path,
    *,
    code_commit: str,
    runtime_root: Path,
    operation_id: str,
    clock: Callable[[], str] = _now,
) -> Path:
    try:
        validate_commit(code_commit, field="code_commit")
        validate_token(operation_id, field="operation_id")
    except ValueError as exc:
        raise RealDiscoveryError(
            "media_census_operation_binding_invalid",
            "WP-13 operation ID 或 code commit 无效",
        ) from exc
    native = resolve_safe_path(
        native_artifact,
        code="media_census_native_unsafe",
        public_message="WP-13 Native Map 路径不安全",
    )
    runtime_candidate = ensure_no_reparse_components(
        Path(runtime_root),
        code="media_census_runtime_unsafe",
        public_message="WP-13 runtime 路径不安全",
    )
    runtime_candidate.mkdir(parents=True, exist_ok=True)
    runtime = resolve_safe_path(
        runtime_candidate,
        code="media_census_runtime_unsafe",
        public_message="WP-13 runtime 路径不安全",
    )
    operation_candidate = ensure_no_reparse_components(
        runtime / operation_id,
        code="media_census_runtime_unsafe",
        public_message="WP-13 operation runtime 路径不安全",
    )
    operation_candidate.mkdir(exist_ok=True)
    operation_dir = resolve_safe_path(
        operation_candidate,
        code="media_census_runtime_unsafe",
        public_message="WP-13 operation runtime 路径不安全",
    )
    if operation_dir.parent != runtime:
        raise RealDiscoveryError(
            "media_census_runtime_unsafe",
            "WP-13 operation runtime 越过根目录",
        )
    status_path = operation_dir / "status.json"
    started_at = clock()
    with _OperationLock(runtime / "media-census.lock"):
        _write_status(
            status_path,
            operation_id=operation_id,
            state="running",
            native_architecture_id=native.name,
            code_commit=code_commit,
            started_at=started_at,
            artifact_id=None,
            error_code=None,
        )
        try:
            context = _load_context(
                native,
                file_topology_root,
                input_locks_root,
                snapshots_root,
                materializations_root,
                schema_inventories_root,
            )
            contract = _contract(
                context,
                code_commit=code_commit,
                created_at=started_at,
            )
            artifact_id = _artifact_id(contract)
            derived = prepare_derived_root(
                derived_root,
                forbidden_roots=(
                    native,
                    context["snapshot"],
                    context["materialization"],
                ),
            )
            destination = derived / artifact_id
            if os.path.lexists(destination):
                raise RealDiscoveryError(
                    "media_census_exists",
                    "相同 exact binding 的 WP-13 artifact 已存在",
                )
            staging = (
                derived
                / f".staging-{artifact_id}-{uuid.uuid4().hex[:8]}"
            )
            staging.mkdir()
            staging = resolve_safe_path(
                staging,
                code="media_census_staging_unsafe",
                public_message="WP-13 staging 路径不安全",
            )
            if staging.parent != derived:
                raise RealDiscoveryError(
                    "media_census_staging_unsafe",
                    "WP-13 staging 越过 derived 根目录",
                )
            write_json(staging / "media-census-contract.json", contract)
            with _Writers(staging) as writers:
                physical_summary = _emit_physical_sources(
                    context["snapshot"] / "source" / "account-1",
                    context["dispositions"],
                    context["physical"],
                    writers.emit,
                )
                reference_summary = _emit_reference_sources(
                    context["materialization"],
                    context["coverage"],
                    context["physical"],
                    writers.emit,
                )
            report = _report(
                contract,
                artifact_id,
                physical_summary,
                reference_summary,
                writers.counts,
            )
            write_json(staging / "media-census-report.json", report)
            manifest_sha256 = build_and_verify_staging_manifest(staging)
            verify_staging_manifest(
                staging,
                expected_manifest_sha256=manifest_sha256,
            )
            published = publish_staging_directory(
                staging,
                destination,
                manifest_sha256=manifest_sha256,
            )
            _write_status(
                status_path,
                operation_id=operation_id,
                state="published_pending_independent_verifier",
                native_architecture_id=native.name,
                code_commit=code_commit,
                started_at=started_at,
                artifact_id=published.name,
                error_code=None,
            )
            return published
        except Exception as exc:
            _write_status(
                status_path,
                operation_id=operation_id,
                state="failed",
                native_architecture_id=native.name,
                code_commit=code_commit,
                started_at=started_at,
                artifact_id=None,
                error_code=str(
                    getattr(exc, "code", "unclassified_error")
                ),
            )
            raise


class _ComparingEmitter:
    def __init__(
        self,
        root: Path,
        records: dict[str, dict[str, Any]],
    ):
        self.root = root
        self.records = records
        self.stack = ExitStack()
        self.streams: dict[str, Any] = {}
        self.counts = Counter()

    def __enter__(self) -> "_ComparingEmitter":
        for kind, filename in STREAM_FILES.items():
            self.streams[kind] = self.stack.enter_context(
                (self.root / filename).open("rb")
            )
        return self

    def emit(self, kind: str, record: dict[str, Any]) -> None:
        _validate_stream_record(kind, record)
        expected = canonical_json(record) + b"\n"
        actual = self.streams[kind].readline()
        if actual != expected:
            raise RealDiscoveryError(
                "media_census_recalculation_mismatch",
                "WP-13 verifier 独立重算与 artifact 不一致",
            )
        self.counts[kind] += 1

    def __exit__(self, *args: object) -> None:
        if not args or args[0] is None:
            for stream in self.streams.values():
                if stream.read(1):
                    raise RealDiscoveryError(
                        "media_census_recalculation_mismatch",
                        "WP-13 artifact 存在未重算记录",
                    )
        self.stack.close()


def verify_media_recoverability_census(
    artifact: Path,
    native_maps_root: Path,
    file_topology_root: Path,
    input_locks_root: Path,
    snapshots_root: Path,
    materializations_root: Path,
    schema_inventories_root: Path,
) -> dict[str, Any]:
    root, manifest_sha256, records = verified_artifact(artifact)
    if set(records) != set(PAYLOAD_FILES):
        raise RealDiscoveryError(
            "media_census_scope_invalid",
            "WP-13 artifact 文件 allowlist 无效",
        )
    contract, contract_raw = read_manifest_bound_canonical_json(
        root / "media-census-contract.json",
        records["media-census-contract.json"],
        code="media_census_contract_invalid",
        public_message="WP-13 contract 无效",
    )
    report, report_raw = read_manifest_bound_canonical_json(
        root / "media-census-report.json",
        records["media-census-report.json"],
        code="media_census_report_invalid",
        public_message="WP-13 report 无效",
    )
    if (
        contract_raw != canonical_json(contract)
        or report_raw != canonical_json(report)
        or contract.get("contract_version") != CONTRACT_VERSION
        or contract.get("verifier_version") != VERIFIER_VERSION
        or report.get("contract_version") != CONTRACT_VERSION
        or root.name != report.get("artifact_id")
        or root.name != _artifact_id(contract)
    ):
        raise RealDiscoveryError(
            "media_census_binding_invalid",
            "WP-13 artifact 身份或合同绑定无效",
        )
    _reject_sensitive_fields(contract)
    _reject_sensitive_fields(report)
    native_id = contract["source_native_architecture_id"]
    if not isinstance(native_id, str):
        raise RealDiscoveryError(
            "media_census_binding_invalid",
            "WP-13 Native Map 绑定无效",
        )
    context = _load_context(
        Path(native_maps_root) / native_id,
        file_topology_root,
        input_locks_root,
        snapshots_root,
        materializations_root,
        schema_inventories_root,
    )
    rebuilt_contract = _contract(
        context,
        code_commit=contract["code_commit"],
        created_at=contract["created_at"],
    )
    if rebuilt_contract != contract:
        raise RealDiscoveryError(
            "media_census_source_binding_invalid",
            "WP-13 contract 与 exact 上游不一致",
        )
    with _ComparingEmitter(root, records) as comparer:
        physical_summary = _emit_physical_sources(
            context["snapshot"] / "source" / "account-1",
            context["dispositions"],
            context["physical"],
            comparer.emit,
        )
        reference_summary = _emit_reference_sources(
            context["materialization"],
            context["coverage"],
            context["physical"],
            comparer.emit,
        )
    rebuilt_report = _report(
        contract,
        root.name,
        physical_summary,
        reference_summary,
        comparer.counts,
    )
    if rebuilt_report != report:
        raise RealDiscoveryError(
            "media_census_report_mismatch",
            "WP-13 report 聚合与独立重算不一致",
        )
    final_root, final_hash, final_records = verified_artifact(root)
    if (
        final_root != root
        or final_hash != manifest_sha256
        or final_records != records
    ):
        raise RealDiscoveryError(
            "media_census_changed",
            "WP-13 artifact 在验证期间变化",
        )
    return {
        "artifact_kind": "media-recoverability-census",
        "artifact_id": root.name,
        "manifest_sha256": manifest_sha256,
        "source_native_architecture_id": native_id,
        "source_native_architecture_manifest_sha256": contract[
            "source_native_architecture_manifest_sha256"
        ],
        "physical_candidate_count": physical_summary[
            "physical_candidate_count"
        ],
        "physical_total_bytes": physical_summary["physical_total_bytes"],
        "recognized_signature_count": sum(
            count
            for key, count in physical_summary[
                "signature_format_counts"
            ].items()
            if key != "unknown"
        ),
        "unknown_signature_count": physical_summary[
            "signature_format_counts"
        ].get("unknown", 0),
        "reference_candidate_count": reference_summary[
            "reference_candidate_count"
        ],
        "association_edge_count": reference_summary[
            "association_edge_count"
        ],
        "byte_equivalence_group_count": physical_summary[
            "byte_equivalence_group_count"
        ],
        "duplicate_byte_group_count": physical_summary[
            "duplicate_byte_group_count"
        ],
        "full_decoder_run": False,
        "reference_semantics_verified": False,
        "source_object_coverage_complete": False,
        "ddl_readiness": False,
        "verifier_conclusion": "success",
    }

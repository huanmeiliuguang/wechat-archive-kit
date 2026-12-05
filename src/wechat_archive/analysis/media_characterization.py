"""MEDIA-R1 real static-image decode and candidate database BLOB census."""

from __future__ import annotations

import hashlib
import io
import json
import os
import sqlite3
import stat
import uuid
import warnings
from collections import Counter
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterable

from PIL import Image, UnidentifiedImageError, __version__ as pillow_version

from wechat_archive.analysis.media_census import (
    REFERENCE_FIELD_TOKENS,
    _contract as build_media_census_contract,
    _load_context as load_media_source_context,
    _parse_line,
    _quote_identifier,
    _read_jsonl_bytes,
    _safe_payload_path,
    _sqlite_uri,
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
    verified_artifact,
    verify_staging_manifest,
    write_json,
)
from wechat_archive.analysis.real_file_topology import _OperationLock


CONTRACT_VERSION = "media-r1-real-characterization-v1"
VERIFIER_VERSION = "media-r1-characterization-verifier-v1"
PILLOW_VERSION = "12.3.0"
STATIC_FORMATS = ("gif", "jpeg", "png", "webp")
MAX_IMAGE_PIXELS = 100_000_000
MAX_BLOB_BYTES = 64 * 1024 * 1024
STATUS_INTERVAL = 1_000
PAYLOAD_FILES = (
    "media-characterization-contract.json",
    "physical-image-results.jsonl",
    "database-blob-results.jsonl",
    "media-characterization-report.json",
)
PHYSICAL_KEYS = {
    "schema_version",
    "occurrence_id",
    "source_sha256",
    "source_size",
    "signature_format",
    "decode_state",
    "decoded_format",
    "width",
    "height",
    "pixel_count",
    "frame_count",
    "scale_candidate",
    "error_code",
}
BLOB_KEYS = {
    "schema_version",
    "blob_id",
    "database_ref",
    "table_ref",
    "field_ref",
    "value_size",
    "container_state",
    "decode_state",
    "decoded_format",
    "width",
    "height",
    "pixel_count",
    "frame_count",
    "scale_candidate",
    "exact_physical_match_count",
    "error_code",
}
FORBIDDEN_KEYS = {
    "absolute_path",
    "attachment_name",
    "body",
    "chat_text",
    "contact_value",
    "content",
    "filename",
    "path",
    "raw_path",
    "raw_value",
    "sample_value",
    "table_name",
    "value",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _sha_text(value: str) -> str:
    return _sha_bytes(value.encode("utf-8"))


def _identifier(prefix: str, value: object) -> str:
    return f"{prefix}-{_sha_bytes(canonical_json(value))[:32]}"


def _reject_sensitive_fields(value: Any) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if key.casefold() in FORBIDDEN_KEYS:
                raise RealDiscoveryError(
                    "media_r1_sensitive_output",
                    "MEDIA-R1 输出包含禁止字段",
                )
            _reject_sensitive_fields(item)
    elif isinstance(value, list):
        for item in value:
            _reject_sensitive_fields(item)


def _validate_record(record: dict[str, Any], keys: set[str]) -> None:
    if set(record) != keys:
        raise RealDiscoveryError(
            "media_r1_record_shape_invalid",
            "MEDIA-R1 输出记录结构无效",
        )
    _reject_sensitive_fields(record)


def _scale_candidate(
    width: int | None,
    height: int | None,
) -> str:
    if width is None or height is None:
        return "indeterminate"
    maximum = max(width, height)
    if maximum <= 320:
        return "small_preview_candidate"
    if maximum <= 640:
        return "preview_or_standard_candidate"
    if maximum <= 1280:
        return "standard_candidate"
    if maximum <= 2560:
        return "high_resolution_candidate"
    return "very_high_resolution_candidate"


def _error_code(exc: BaseException) -> str:
    if isinstance(exc, Image.DecompressionBombError):
        return "decompression_bomb_rejected"
    if isinstance(exc, UnidentifiedImageError):
        return "decoder_unidentified_image"
    if isinstance(exc, (OSError, ValueError, SyntaxError)):
        return "decoder_rejected_image"
    return "decoder_unclassified_failure"


def _decode_image(
    source: Path | io.BytesIO,
    *,
    expected_format: str | None,
) -> dict[str, Any]:
    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(source) as image:
                verified_format = str(image.format or "").casefold()
                image.verify()
        if isinstance(source, io.BytesIO):
            source.seek(0)
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(source) as image:
                decoded_format = str(image.format or "").casefold()
                width, height = image.size
                frame_count = int(getattr(image, "n_frames", 1))
                for frame in range(frame_count):
                    image.seek(frame)
                    image.load()
        normalized = "jpeg" if decoded_format == "jpg" else decoded_format
        verified = "jpeg" if verified_format == "jpg" else verified_format
        if (
            normalized not in STATIC_FORMATS
            or normalized != verified
            or (
                expected_format is not None
                and normalized != expected_format
            )
        ):
            raise ValueError("decoder format binding mismatch")
        return {
            "decode_state": "decoded_static_image",
            "decoded_format": normalized,
            "width": width,
            "height": height,
            "pixel_count": width * height,
            "frame_count": frame_count,
            "scale_candidate": _scale_candidate(width, height),
            "error_code": None,
        }
    except Exception as exc:
        return {
            "decode_state": "recognized_but_undecodable",
            "decoded_format": None,
            "width": None,
            "height": None,
            "pixel_count": None,
            "frame_count": None,
            "scale_candidate": "indeterminate",
            "error_code": _error_code(exc),
        }


def _physical_result(
    payload_root: Path,
    source: dict[str, Any],
    upstream: dict[str, Any],
) -> dict[str, Any]:
    relative = source["source_relative_path"]
    if (
        upstream.get("path_digest_sha256") != _sha_text(relative)
        or upstream.get("source_sha256") != source["sha256"]
        or upstream.get("source_size") != source["size"]
        or upstream.get("signature_format") not in STATIC_FORMATS
    ):
        raise RealDiscoveryError(
            "media_r1_physical_binding_invalid",
            "MEDIA-R1 静态图片与 exact WP-13 绑定无效",
        )
    path = _safe_payload_path(payload_root, relative)
    before = path.stat()
    identity = (before.st_size, before.st_mtime_ns, before.st_ino)
    if (
        identity[:2] != (source["size"], source["source_mtime_ns"])
        or not stat.S_ISREG(before.st_mode)
    ):
        raise RealDiscoveryError(
            "media_r1_source_changed",
            "MEDIA-R1 来源图片与 exact Snapshot 元数据不一致",
        )
    decoded = _decode_image(
        path,
        expected_format=upstream["signature_format"],
    )
    after = path.stat()
    if identity != (after.st_size, after.st_mtime_ns, after.st_ino):
        raise RealDiscoveryError(
            "media_r1_source_changed",
            "MEDIA-R1 来源图片在解码期间变化",
        )
    result = {
        "schema_version": 1,
        "occurrence_id": upstream["occurrence_id"],
        "source_sha256": source["sha256"],
        "source_size": source["size"],
        "signature_format": upstream["signature_format"],
        **decoded,
    }
    _validate_record(result, PHYSICAL_KEYS)
    return result


def _image_offset(value: bytes) -> tuple[int | None, str | None]:
    signatures = (
        (b"\xff\xd8\xff", "jpeg"),
        (b"\x89PNG\r\n\x1a\n", "png"),
        (b"GIF87a", "gif"),
        (b"GIF89a", "gif"),
        (b"RIFF", "webp"),
    )
    limit = min(len(value), 4096)
    best: tuple[int, str] | None = None
    for signature, image_format in signatures:
        start = 0
        while start < limit:
            offset = value.find(signature, start, limit)
            if offset < 0:
                break
            if (
                image_format != "webp"
                or len(value) < offset + 12
                or value[offset + 8 : offset + 12] != b"WEBP"
            ):
                if image_format == "webp":
                    start = offset + 1
                    continue
            if best is None or offset < best[0]:
                best = (offset, image_format)
            break
    return (None, None) if best is None else best


def _blob_result(
    *,
    blob_id: str,
    database_ref: str,
    table_ref: str,
    field_ref: str,
    value_size: int,
    value: bytes | None,
    physical_hash_counts: Counter[str],
) -> dict[str, Any]:
    common = {
        "schema_version": 1,
        "blob_id": blob_id,
        "database_ref": database_ref,
        "table_ref": table_ref,
        "field_ref": field_ref,
        "value_size": value_size,
    }
    if value is None:
        result = {
            **common,
            "container_state": "not_read_resource_limit",
            "decode_state": "oversized_not_read",
            "decoded_format": None,
            "width": None,
            "height": None,
            "pixel_count": None,
            "frame_count": None,
            "scale_candidate": "indeterminate",
            "exact_physical_match_count": 0,
            "error_code": "blob_size_limit",
        }
    else:
        offset, expected = _image_offset(value)
        if offset is None:
            result = {
                **common,
                "container_state": "not_static_image",
                "decode_state": "not_static_image",
                "decoded_format": None,
                "width": None,
                "height": None,
                "pixel_count": None,
                "frame_count": None,
                "scale_candidate": "indeterminate",
                "exact_physical_match_count": 0,
                "error_code": None,
            }
        else:
            payload = value[offset:]
            decoded = _decode_image(
                io.BytesIO(payload),
                expected_format=expected,
            )
            exact_matches = (
                physical_hash_counts.get(_sha_bytes(value), 0)
                if offset == 0
                else 0
            )
            result = {
                **common,
                "container_state": (
                    "raw_static_image"
                    if offset == 0
                    else "embedded_static_image_candidate"
                ),
                **decoded,
                "exact_physical_match_count": exact_matches,
            }
    _validate_record(result, BLOB_KEYS)
    return result


def _load_context(
    media_artifact: Path,
    native_maps_root: Path,
    file_topology_root: Path,
    input_locks_root: Path,
    snapshots_root: Path,
    materializations_root: Path,
    schema_inventories_root: Path,
) -> dict[str, Any]:
    media_root, media_hash, records = verified_artifact(media_artifact)
    if "media-census-contract.json" not in records:
        raise RealDiscoveryError(
            "media_r1_media_scope_invalid",
            "MEDIA-R1 exact WP-13 文件范围无效",
        )
    contract, _ = read_manifest_bound_canonical_json(
        media_root / "media-census-contract.json",
        records["media-census-contract.json"],
        code="media_r1_media_contract_invalid",
        public_message="MEDIA-R1 无法读取 exact WP-13 contract",
    )
    native_id = contract.get("source_native_architecture_id")
    if not isinstance(native_id, str):
        raise RealDiscoveryError(
            "media_r1_media_binding_invalid",
            "MEDIA-R1 exact WP-13 来源绑定无效",
        )
    context = load_media_source_context(
        Path(native_maps_root) / native_id,
        file_topology_root,
        input_locks_root,
        snapshots_root,
        materializations_root,
        schema_inventories_root,
    )
    rebuilt = build_media_census_contract(
        context,
        code_commit=contract["code_commit"],
        created_at=contract["created_at"],
    )
    if (
        rebuilt != contract
        or media_root.name
        != _identifier(
            "media-census",
            {
                "contract_version": contract["contract_version"],
                "source_native_architecture_id": native_id,
                "source_native_architecture_manifest_sha256": contract[
                    "source_native_architecture_manifest_sha256"
                ],
                "code_commit": contract["code_commit"],
            },
        )
    ):
        raise RealDiscoveryError(
            "media_r1_media_binding_invalid",
            "MEDIA-R1 exact WP-13 与上游绑定无效",
        )
    raw = _read_jsonl_bytes(
        media_root / "physical-candidates.jsonl",
        records["physical-candidates.jsonl"],
        code="media_r1_physical_records_invalid",
    )
    physical_records = [
        _parse_line(line, code="media_r1_physical_records_invalid")
        for line in raw.splitlines()
    ]
    if len(physical_records) != len(context["dispositions"]):
        raise RealDiscoveryError(
            "media_r1_physical_denominator_invalid",
            "MEDIA-R1 exact WP-13 物理分母不闭合",
        )
    context.update(
        {
            "media_root": media_root,
            "media_manifest_sha256": media_hash,
            "media_contract": contract,
            "physical_records": physical_records,
        }
    )
    return context


def _contract(
    context: dict[str, Any],
    *,
    code_commit: str,
    created_at: str,
) -> dict[str, Any]:
    if pillow_version != PILLOW_VERSION:
        raise RealDiscoveryError(
            "media_r1_decoder_version_mismatch",
            "MEDIA-R1 图像解码器版本与锁定合同不一致",
        )
    static_pairs = [
        (source, upstream)
        for source, upstream in zip(
            context["dispositions"],
            context["physical_records"],
            strict=True,
        )
        if upstream["signature_format"] in STATIC_FORMATS
    ]
    contract = {
        "schema_version": 1,
        "artifact_kind": "real_media_characterization_contract",
        "contract_version": CONTRACT_VERSION,
        "verifier_version": VERIFIER_VERSION,
        "created_at": created_at,
        "code_commit": code_commit,
        "decoder": f"Pillow/{PILLOW_VERSION}",
        "source_media_census_id": context["media_root"].name,
        "source_media_census_manifest_sha256": context[
            "media_manifest_sha256"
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
        "static_image_candidate_count": len(static_pairs),
        "static_image_candidate_bytes": sum(
            source["size"] for source, _ in static_pairs
        ),
        "static_formats": list(STATIC_FORMATS),
        "max_image_pixels": MAX_IMAGE_PIXELS,
        "max_blob_bytes": MAX_BLOB_BYTES,
        "blob_field_tokens": list(REFERENCE_FIELD_TOKENS),
        "allowed_reads": [
            "verified_upstream_artifacts",
            "snapshot_static_image_candidate_bytes",
            "verified_materialization_candidate_blob_values",
        ],
        "prohibited_actions": [
            "live_wechat_directory_read",
            "snapshot_database_open",
            "video_or_audio_decode",
            "media_transcode_or_export",
            "production_archive_or_cas_write",
            "raw_value_or_path_output",
        ],
        "pixel_decode_run": True,
        "video_decode_run": False,
        "semantic_interpretation": "none",
        "source_object_coverage_complete": False,
    }
    _reject_sensitive_fields(contract)
    return contract


def _artifact_id(contract: dict[str, Any]) -> str:
    return _identifier(
        "media-characterization",
        {
            "contract_version": contract["contract_version"],
            "source_media_census_id": contract["source_media_census_id"],
            "source_media_census_manifest_sha256": contract[
                "source_media_census_manifest_sha256"
            ],
            "code_commit": contract["code_commit"],
        },
    )


class _Writers:
    def __init__(self, staging: Path):
        self.staging = staging
        self.stack = ExitStack()
        self.physical: Any = None
        self.blobs: Any = None

    def __enter__(self) -> "_Writers":
        self.physical = self.stack.enter_context(
            (self.staging / "physical-image-results.jsonl").open("xb")
        )
        self.blobs = self.stack.enter_context(
            (self.staging / "database-blob-results.jsonl").open("xb")
        )
        return self

    def emit_physical(self, record: dict[str, Any]) -> None:
        _validate_record(record, PHYSICAL_KEYS)
        self.physical.write(canonical_json(record) + b"\n")

    def emit_blob(self, record: dict[str, Any]) -> None:
        _validate_record(record, BLOB_KEYS)
        self.blobs.write(canonical_json(record) + b"\n")

    def __exit__(self, *args: object) -> None:
        for stream in (self.physical, self.blobs):
            stream.flush()
            os.fsync(stream.fileno())
        self.stack.close()


def _source_databases(
    context: dict[str, Any],
) -> Iterable[tuple[str, Path]]:
    materialization = context["materialization"]
    for item in sorted(
        (
            row
            for row in context["coverage"]["databases"]
            if row["status"] == "materialized"
        ),
        key=lambda row: row["relative_path"].casefold(),
    ):
        relative = PurePosixPath(item["relative_path"])
        path = resolve_safe_path(
            materialization.joinpath("databases", *relative.parts),
            code="media_r1_materialization_path_unsafe",
            public_message="MEDIA-R1 Materialization 数据库路径不安全",
        )
        if not path.is_relative_to(materialization):
            raise RealDiscoveryError(
                "media_r1_materialization_path_escape",
                "MEDIA-R1 Materialization 数据库路径逃逸",
            )
        yield _sha_text(relative.as_posix()), path


def _blob_rows(
    context: dict[str, Any],
    *,
    include_values: bool,
    scope_counts: Counter[str] | None = None,
) -> Iterable[tuple[dict[str, Any], bytes | None]]:
    scope = scope_counts if scope_counts is not None else Counter()
    for database_ref, path in _source_databases(context):
        scope["databases_considered"] += 1
        before = path.stat()
        connection = sqlite3.connect(_sqlite_uri(path), uri=True, timeout=30)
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
                scope["tables_considered"] += 1
                table_ref = _sha_text(database_ref + "\x1f" + table)
                try:
                    columns = list(
                        connection.execute(
                            f"PRAGMA table_info({_quote_identifier(table)})"
                        )
                    )
                except sqlite3.DatabaseError:
                    scope["tables_schema_unavailable"] += 1
                    continue
                scope["tables_schema_enumerated"] += 1
                try:
                    connection.execute(
                        f"SELECT rowid FROM {_quote_identifier(table)} "
                        "LIMIT 0"
                    )
                    locator_expressions = ["rowid"]
                    locator_order = "rowid"
                except sqlite3.DatabaseError:
                    primary_key = [
                        str(row[1])
                        for row in sorted(
                            (row for row in columns if int(row[5]) > 0),
                            key=lambda row: int(row[5]),
                        )
                    ]
                    if not primary_key:
                        scope["tables_stable_locator_unavailable"] += 1
                        continue
                    locator_expressions = [
                        "typeof("
                        f"{_quote_identifier(name)})||':'||"
                        "hex(CAST("
                        f"{_quote_identifier(name)} AS BLOB))"
                        for name in primary_key
                    ]
                    locator_order = ",".join(
                        _quote_identifier(name) for name in primary_key
                    )
                for column in columns:
                    name = str(column[1])
                    if not any(
                        token in name.casefold()
                        for token in REFERENCE_FIELD_TOKENS
                    ):
                        continue
                    scope["candidate_fields_enumerated"] += 1
                    field_ref = _sha_text(table_ref + "\x1f" + name)
                    quoted = _quote_identifier(name)
                    value_expression = (
                        "CASE WHEN length(CAST("
                        f"{quoted} AS BLOB)) <= {MAX_BLOB_BYTES} "
                        f"THEN CAST({quoted} AS BLOB) ELSE NULL END"
                        if include_values
                        else "NULL"
                    )
                    try:
                        cursor = connection.execute(
                            f"SELECT {','.join(locator_expressions)},"
                            "length(CAST("
                            f"{quoted} AS BLOB)),{value_expression} "
                            f"FROM {_quote_identifier(table)} "
                            f"WHERE typeof({quoted})='blob' "
                            f"ORDER BY {locator_order}"
                        )
                    except sqlite3.DatabaseError:
                        raise RealDiscoveryError(
                            "media_r1_blob_enumeration_unavailable",
                            "MEDIA-R1 候选 BLOB 无法稳定枚举",
                        )
                    locator_width = len(locator_expressions)
                    for row in cursor:
                        locator = row[:locator_width]
                        length = row[locator_width]
                        value = row[locator_width + 1]
                        size = int(length or 0)
                        row_ref = _sha_text(
                            canonical_json(list(locator)).decode("ascii")
                        )
                        identity = {
                            "database_ref": database_ref,
                            "table_ref": table_ref,
                            "field_ref": field_ref,
                            "row_ref": row_ref,
                        }
                        scope["candidate_blob_values"] += 1
                        yield (
                            {
                                "blob_id": _identifier("blob", identity),
                                "database_ref": database_ref,
                                "table_ref": table_ref,
                                "field_ref": field_ref,
                                "value_size": size,
                            },
                            bytes(value) if value is not None else None,
                        )
        finally:
            connection.close()
        after = path.stat()
        if (
            before.st_size,
            before.st_mtime_ns,
            before.st_ino,
        ) != (after.st_size, after.st_mtime_ns, after.st_ino):
            raise RealDiscoveryError(
                "media_r1_materialization_changed",
                "MEDIA-R1 Materialization 数据库在读取期间变化",
            )


def _summary(records: Iterable[dict[str, Any]]) -> dict[str, Any]:
    count = 0
    total_bytes = 0
    decode = Counter()
    decode_bytes = Counter()
    formats = Counter()
    signatures = Counter()
    scales = Counter()
    scale_bytes = Counter()
    size_buckets = Counter()
    size_bucket_bytes = Counter()
    containers = Counter()
    error_codes = Counter()
    exact_matches = 0
    records_with_exact_matches = 0
    for record in records:
        count += 1
        size = int(
            record.get("source_size", record.get("value_size", 0))
        )
        total_bytes += size
        decode[record["decode_state"]] += 1
        decode_bytes[record["decode_state"]] += size
        if record.get("decoded_format") is not None:
            formats[record["decoded_format"]] += 1
        if record.get("signature_format") is not None:
            signatures[record["signature_format"]] += 1
        scales[record["scale_candidate"]] += 1
        scale_bytes[record["scale_candidate"]] += size
        if size <= 50 * 1024:
            size_bucket = "le_50_kib"
        elif size <= 200 * 1024:
            size_bucket = "le_200_kib"
        elif size <= 1024 * 1024:
            size_bucket = "le_1_mib"
        else:
            size_bucket = "gt_1_mib"
        size_buckets[size_bucket] += 1
        size_bucket_bytes[size_bucket] += size
        if "container_state" in record:
            containers[record["container_state"]] += 1
        if record.get("error_code") is not None:
            error_codes[record["error_code"]] += 1
        matches = int(record.get("exact_physical_match_count", 0))
        exact_matches += matches
        if matches:
            records_with_exact_matches += 1
    return {
        "count": count,
        "total_bytes": total_bytes,
        "decode_state_counts": dict(sorted(decode.items())),
        "decode_state_bytes": dict(sorted(decode_bytes.items())),
        "decoded_format_counts": dict(sorted(formats.items())),
        "signature_format_counts": dict(sorted(signatures.items())),
        "scale_candidate_counts": dict(sorted(scales.items())),
        "scale_candidate_bytes": dict(sorted(scale_bytes.items())),
        "size_bucket_counts": dict(sorted(size_buckets.items())),
        "size_bucket_bytes": dict(sorted(size_bucket_bytes.items())),
        "container_state_counts": dict(sorted(containers.items())),
        "error_code_counts": dict(sorted(error_codes.items())),
        "exact_physical_match_count": exact_matches,
        "records_with_exact_physical_match_count": (
            records_with_exact_matches
        ),
    }


def _deferred_media_summary(
    context: dict[str, Any],
) -> dict[str, Any]:
    counts = Counter()
    byte_counts = Counter()
    for source, upstream in zip(
        context["dispositions"],
        context["physical_records"],
        strict=True,
    ):
        image_format = upstream["signature_format"]
        if image_format in STATIC_FORMATS:
            continue
        counts[image_format] += 1
        byte_counts[image_format] += source["size"]
    return {
        "count": sum(counts.values()),
        "total_bytes": sum(byte_counts.values()),
        "signature_format_counts": dict(sorted(counts.items())),
        "signature_format_bytes": dict(sorted(byte_counts.items())),
        "disposition": "not_decoded_in_media_r1",
    }


def _report(
    contract: dict[str, Any],
    artifact_id: str,
    physical_summary: dict[str, Any],
    blob_summary: dict[str, Any],
    deferred_summary: dict[str, Any],
    blob_scope_counts: Counter[str],
) -> dict[str, Any]:
    blob_scope = {
        key: blob_scope_counts[key]
        for key in (
            "databases_considered",
            "tables_considered",
            "tables_schema_enumerated",
            "tables_schema_unavailable",
            "tables_stable_locator_unavailable",
            "candidate_fields_enumerated",
            "candidate_blob_values",
        )
    }
    return {
        "schema_version": 1,
        "artifact_kind": "real_media_characterization",
        "artifact_id": artifact_id,
        "contract_version": CONTRACT_VERSION,
        "created_at": contract["created_at"],
        "code_commit": contract["code_commit"],
        "source_media_census_id": contract["source_media_census_id"],
        "source_media_census_manifest_sha256": contract[
            "source_media_census_manifest_sha256"
        ],
        "physical_image_summary": physical_summary,
        "database_blob_summary": blob_summary,
        "database_blob_scope": blob_scope,
        "deferred_non_static_media_summary": deferred_summary,
        "physical_denominator_closed": (
            physical_summary["count"]
            == contract["static_image_candidate_count"]
            and physical_summary["total_bytes"]
            == contract["static_image_candidate_bytes"]
        ),
        "every_physical_candidate_has_one_outcome": True,
        "every_candidate_blob_has_one_outcome": True,
        "database_blob_scope_complete": (
            blob_scope["tables_schema_unavailable"] == 0
            and blob_scope["tables_stable_locator_unavailable"] == 0
        ),
        "pixel_decode_run": True,
        "video_decode_run": False,
        "original_role_verified": False,
        "thumbnail_role_verified": False,
        "reference_semantics_verified": False,
        "source_object_coverage_complete": False,
        "semantic_interpretation": "none",
    }


def _write_status(
    path: Path,
    *,
    operation_id: str,
    state: str,
    media_census_id: str,
    code_commit: str,
    started_at: str,
    phase: str,
    completed: int,
    total: int | None,
    artifact_id: str | None,
    manifest_sha256: str | None,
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
            "media_census_id": media_census_id,
            "code_commit": code_commit,
            "phase": phase,
            "completed": completed,
            "total": total,
            "stdout_log": "stdout.log",
            "stderr_log": "stderr.log",
            "artifact_id": artifact_id,
            "manifest_sha256": manifest_sha256,
            "error_code": error_code,
        },
    )


def publish_media_characterization(
    media_artifact: Path,
    native_maps_root: Path,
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
        validate_token(operation_id, field="operation_id")
        validate_commit(code_commit, field="code_commit")
    except ValueError as exc:
        raise RealDiscoveryError(
            "media_r1_operation_binding_invalid",
            "MEDIA-R1 operation ID 或 code commit 无效",
        ) from exc
    media = resolve_safe_path(
        media_artifact,
        code="media_r1_media_unsafe",
        public_message="MEDIA-R1 exact WP-13 路径不安全",
    )
    runtime_candidate = ensure_no_reparse_components(
        runtime_root,
        code="media_r1_runtime_unsafe",
        public_message="MEDIA-R1 runtime 路径不安全",
    )
    runtime_candidate.mkdir(parents=True, exist_ok=True)
    runtime = resolve_safe_path(
        runtime_candidate,
        code="media_r1_runtime_unsafe",
        public_message="MEDIA-R1 runtime 路径不安全",
    )
    operation_candidate = ensure_no_reparse_components(
        runtime / operation_id,
        code="media_r1_runtime_unsafe",
        public_message="MEDIA-R1 operation runtime 路径不安全",
    )
    operation_candidate.mkdir(exist_ok=True)
    operation_dir = resolve_safe_path(
        operation_candidate,
        code="media_r1_runtime_unsafe",
        public_message="MEDIA-R1 operation runtime 路径不安全",
    )
    if operation_dir.parent != runtime:
        raise RealDiscoveryError(
            "media_r1_runtime_unsafe",
            "MEDIA-R1 operation runtime 越过根目录",
        )
    for name in ("stdout.log", "stderr.log"):
        (operation_dir / name).touch(exist_ok=True)
    status_path = operation_dir / "status.json"
    started_at = clock()
    with _OperationLock(runtime / "media-characterization.lock"):
        _write_status(
            status_path,
            operation_id=operation_id,
            state="running",
            media_census_id=media.name,
            code_commit=code_commit,
            started_at=started_at,
            phase="binding",
            completed=0,
            total=None,
            artifact_id=None,
            manifest_sha256=None,
            error_code=None,
        )
        try:
            context = _load_context(
                media,
                native_maps_root,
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
                    media,
                    context["snapshot"],
                    context["materialization"],
                ),
            )
            destination = derived / artifact_id
            if os.path.lexists(destination):
                raise RealDiscoveryError(
                    "media_r1_exists",
                    "相同 exact binding 的 MEDIA-R1 artifact 已存在",
                )
            staging = (
                derived
                / f".staging-{artifact_id}-{uuid.uuid4().hex[:8]}"
            )
            staging.mkdir()
            staging = resolve_safe_path(
                staging,
                code="media_r1_staging_unsafe",
                public_message="MEDIA-R1 staging 路径不安全",
            )
            write_json(
                staging / "media-characterization-contract.json",
                contract,
            )
            static_pairs = [
                (source, upstream)
                for source, upstream in zip(
                    context["dispositions"],
                    context["physical_records"],
                    strict=True,
                )
                if upstream["signature_format"] in STATIC_FORMATS
            ]
            physical_results: list[dict[str, Any]] = []
            blob_results: list[dict[str, Any]] = []
            blob_scope_counts: Counter[str] = Counter()
            physical_hash_counts = Counter(
                source["sha256"] for source, _ in static_pairs
            )
            with _Writers(staging) as writers:
                for index, (source, upstream) in enumerate(
                    static_pairs,
                    start=1,
                ):
                    result = _physical_result(
                        context["snapshot"] / "source" / "account-1",
                        source,
                        upstream,
                    )
                    writers.emit_physical(result)
                    physical_results.append(result)
                    if index % STATUS_INTERVAL == 0:
                        _write_status(
                            status_path,
                            operation_id=operation_id,
                            state="running",
                            media_census_id=media.name,
                            code_commit=code_commit,
                            started_at=started_at,
                            phase="physical_images",
                            completed=index,
                            total=len(static_pairs),
                            artifact_id=None,
                            manifest_sha256=None,
                            error_code=None,
                        )
                _write_status(
                    status_path,
                    operation_id=operation_id,
                    state="running",
                    media_census_id=media.name,
                    code_commit=code_commit,
                    started_at=started_at,
                    phase="database_blobs",
                    completed=0,
                    total=None,
                    artifact_id=None,
                    manifest_sha256=None,
                    error_code=None,
                )
                for index, (identity, value) in enumerate(
                    _blob_rows(
                        context,
                        include_values=True,
                        scope_counts=blob_scope_counts,
                    ),
                    start=1,
                ):
                    result = _blob_result(
                        **identity,
                        value=value,
                        physical_hash_counts=physical_hash_counts,
                    )
                    writers.emit_blob(result)
                    blob_results.append(result)
                    if index % STATUS_INTERVAL == 0:
                        _write_status(
                            status_path,
                            operation_id=operation_id,
                            state="running",
                            media_census_id=media.name,
                            code_commit=code_commit,
                            started_at=started_at,
                            phase="database_blobs",
                            completed=index,
                            total=None,
                            artifact_id=None,
                            manifest_sha256=None,
                            error_code=None,
                        )
            physical_summary = _summary(physical_results)
            blob_summary = _summary(blob_results)
            report = _report(
                contract,
                artifact_id,
                physical_summary,
                blob_summary,
                _deferred_media_summary(context),
                blob_scope_counts,
            )
            if not report["physical_denominator_closed"]:
                raise RealDiscoveryError(
                    "media_r1_denominator_invalid",
                    "MEDIA-R1 静态图片分母不闭合",
                )
            _reject_sensitive_fields(report)
            write_json(
                staging / "media-characterization-report.json",
                report,
            )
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
                media_census_id=media.name,
                code_commit=code_commit,
                started_at=started_at,
                phase="published",
                completed=len(static_pairs) + len(blob_results),
                total=len(static_pairs) + len(blob_results),
                artifact_id=published.name,
                manifest_sha256=manifest_sha256,
                error_code=None,
            )
            return published
        except Exception as exc:
            _write_status(
                status_path,
                operation_id=operation_id,
                state="failed",
                media_census_id=media.name,
                code_commit=code_commit,
                started_at=started_at,
                phase="failed",
                completed=0,
                total=None,
                artifact_id=None,
                manifest_sha256=None,
                error_code=str(
                    getattr(exc, "code", "unclassified_error")
                ),
            )
            raise


def _read_jsonl_artifact(
    root: Path,
    records: dict[str, dict[str, Any]],
    filename: str,
    keys: set[str],
) -> list[dict[str, Any]]:
    raw = _read_jsonl_bytes(
        root / filename,
        records[filename],
        code="media_r1_result_records_invalid",
    )
    result = []
    for line in raw.splitlines():
        record = _parse_line(
            line,
            code="media_r1_result_records_invalid",
        )
        _validate_record(record, keys)
        result.append(record)
    return result


def verify_media_characterization(
    artifact: Path,
    media_censuses_root: Path,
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
            "media_r1_scope_invalid",
            "MEDIA-R1 artifact 文件 allowlist 无效",
        )
    contract, _ = read_manifest_bound_canonical_json(
        root / "media-characterization-contract.json",
        records["media-characterization-contract.json"],
        code="media_r1_contract_invalid",
        public_message="MEDIA-R1 contract 无效",
    )
    report, _ = read_manifest_bound_canonical_json(
        root / "media-characterization-report.json",
        records["media-characterization-report.json"],
        code="media_r1_report_invalid",
        public_message="MEDIA-R1 report 无效",
    )
    _reject_sensitive_fields(contract)
    _reject_sensitive_fields(report)
    media_id = contract.get("source_media_census_id")
    if (
        not isinstance(media_id, str)
        or contract.get("contract_version") != CONTRACT_VERSION
        or contract.get("verifier_version") != VERIFIER_VERSION
        or root.name != _artifact_id(contract)
        or report.get("artifact_id") != root.name
    ):
        raise RealDiscoveryError(
            "media_r1_binding_invalid",
            "MEDIA-R1 artifact 身份或合同绑定无效",
        )
    context = _load_context(
        Path(media_censuses_root) / media_id,
        native_maps_root,
        file_topology_root,
        input_locks_root,
        snapshots_root,
        materializations_root,
        schema_inventories_root,
    )
    if (
        _contract(
            context,
            code_commit=contract["code_commit"],
            created_at=contract["created_at"],
        )
        != contract
    ):
        raise RealDiscoveryError(
            "media_r1_source_binding_invalid",
            "MEDIA-R1 artifact 与 exact WP-13/upstream 不一致",
        )
    physical = _read_jsonl_artifact(
        root,
        records,
        "physical-image-results.jsonl",
        PHYSICAL_KEYS,
    )
    expected_physical = {
        upstream["occurrence_id"]: (
            source["sha256"],
            source["size"],
            upstream["signature_format"],
        )
        for source, upstream in zip(
            context["dispositions"],
            context["physical_records"],
            strict=True,
        )
        if upstream["signature_format"] in STATIC_FORMATS
    }
    if (
        len(physical) != len(expected_physical)
        or len({row["occurrence_id"] for row in physical})
        != len(physical)
        or any(
            expected_physical.get(row["occurrence_id"])
            != (
                row["source_sha256"],
                row["source_size"],
                row["signature_format"],
            )
            for row in physical
        )
    ):
        raise RealDiscoveryError(
            "media_r1_physical_recalculation_mismatch",
            "MEDIA-R1 verifier 静态图片分母或绑定重算失败",
        )
    blobs = _read_jsonl_artifact(
        root,
        records,
        "database-blob-results.jsonl",
        BLOB_KEYS,
    )
    blob_scope_counts: Counter[str] = Counter()
    expected_blobs = [
        identity
        for identity, _ in _blob_rows(
            context,
            include_values=False,
            scope_counts=blob_scope_counts,
        )
    ]
    if (
        len(blobs) != len(expected_blobs)
        or any(
            (
                actual["blob_id"],
                actual["database_ref"],
                actual["table_ref"],
                actual["field_ref"],
                actual["value_size"],
            )
            != (
                expected["blob_id"],
                expected["database_ref"],
                expected["table_ref"],
                expected["field_ref"],
                expected["value_size"],
            )
            for actual, expected in zip(
                blobs,
                expected_blobs,
                strict=True,
            )
        )
    ):
        raise RealDiscoveryError(
            "media_r1_blob_recalculation_mismatch",
            "MEDIA-R1 verifier 候选 BLOB 分母或绑定重算失败",
        )
    physical_summary = _summary(physical)
    blob_summary = _summary(blobs)
    rebuilt_report = _report(
        contract,
        root.name,
        physical_summary,
        blob_summary,
        _deferred_media_summary(context),
        blob_scope_counts,
    )
    if rebuilt_report != report:
        raise RealDiscoveryError(
            "media_r1_report_mismatch",
            "MEDIA-R1 verifier 聚合重算失败",
        )
    final_root, final_hash, final_records = verified_artifact(root)
    if (
        final_root != root
        or final_hash != manifest_sha256
        or final_records != records
    ):
        raise RealDiscoveryError(
            "media_r1_changed",
            "MEDIA-R1 artifact 在验证期间变化",
        )
    return {
        "artifact_kind": "media-characterization",
        "artifact_id": root.name,
        "manifest_sha256": manifest_sha256,
        "source_media_census_id": media_id,
        "source_media_census_manifest_sha256": context[
            "media_manifest_sha256"
        ],
        "physical_image_count": physical_summary["count"],
        "physical_image_bytes": physical_summary["total_bytes"],
        "decoded_physical_image_count": physical_summary[
            "decode_state_counts"
        ].get("decoded_static_image", 0),
        "database_blob_count": blob_summary["count"],
        "decoded_database_blob_image_count": blob_summary[
            "decode_state_counts"
        ].get("decoded_static_image", 0),
        "database_blob_scope_complete": report[
            "database_blob_scope_complete"
        ],
        "database_blob_schema_unavailable_table_count": report[
            "database_blob_scope"
        ]["tables_schema_unavailable"],
        "pixel_decode_run": True,
        "video_decode_run": False,
        "semantic_interpretation": "none",
        "source_object_coverage_complete": False,
        "verifier_conclusion": "success",
    }


def mark_media_characterization_operation_verified(
    runtime_root: Path,
    *,
    artifact_id: str,
    manifest_sha256: str,
) -> None:
    for status_path in Path(runtime_root).glob("*/status.json"):
        try:
            status = json.loads(status_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if status.get("artifact_id") != artifact_id:
            continue
        status.update(
            {
                "state": "verified",
                "updated_at": _now(),
                "manifest_sha256": manifest_sha256,
                "verifier_conclusion": "success",
                "verifier_pid": os.getpid(),
            }
        )
        _reject_sensitive_fields(status)
        write_json(status_path, status)
        return

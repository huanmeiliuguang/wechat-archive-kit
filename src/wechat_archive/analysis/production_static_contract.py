"""Versioned occurrence-only source contract for one verified materialization."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterable

from wechat_archive.analysis.media_characterization import (
    _load_context as load_media_context,
    verify_media_characterization,
)
from wechat_archive.analysis.media_census import _sqlite_uri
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
    write_bytes,
    write_json,
)
from wechat_archive.analysis.real_file_topology import _OperationLock


CONTRACT_VERSION = "pc-static-v1"
VERIFIER_VERSION = "production-static-source-contract-verifier-v1"
RETENTION_POLICY_VERSION = "media-retention-v1"
CHECKPOINT_KIND = "sealed_snapshot_inventory"
PAYLOAD_FILES = (
    "production-static-source-contract.json",
    "database-scope-results.jsonl",
    "table-scope-results.jsonl",
    "field-mappings.jsonl",
    "media-retention-results.jsonl",
    "production-static-source-contract-report.json",
)
OUTCOMES = ("excluded", "failed", "missing", "normalized", "opaque")
VIDEO_RULES = {
    ("ebml", "mkv"),
    ("ebml", "webm"),
    ("iso-bmff", "mp4"),
}
DATABASE_KEYS = {
    "schema_version",
    "database_selector",
    "source_status",
    "outcome",
    "reason_code",
    "table_count",
}
TABLE_KEYS = {
    "schema_version",
    "database_selector",
    "table_name",
    "table_selector",
    "schema_fingerprint",
    "object_class",
    "locator_kind",
    "locator_fields",
    "row_count",
    "field_count",
    "outcome",
    "reason_code",
}
FIELD_KEYS = {
    "schema_version",
    "database_selector",
    "table_selector",
    "field_name",
    "field_selector",
    "ordinal",
    "declared_type",
    "neutral_concept",
    "evidence_level",
    "null_count",
    "non_null_count",
    "storage_class_counts",
    "minimum_byte_length",
    "maximum_byte_length",
    "outcome",
    "reason_code",
}
RETENTION_KEYS = {
    "schema_version",
    "physical_occurrence_id",
    "signature_format",
    "extension_token",
    "source_size",
    "disposition",
    "reason_code",
    "policy_version",
}
FORBIDDEN_OUTPUT_KEYS = {
    "absolute_path",
    "attachment_name",
    "body",
    "chat_text",
    "contact_value",
    "content",
    "filename",
    "message_text",
    "raw_path",
    "raw_value",
    "sample",
    "sample_value",
    "value",
}
STORAGE_CLASSES = ("blob", "integer", "null", "real", "text")
FIELD_CHUNK_SIZE = 200
STATUS_INTERVAL = 100


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _identifier(prefix: str, value: object) -> str:
    digest = hashlib.sha256(canonical_json(value)).hexdigest()
    return f"{prefix}-{digest[:32]}"


def _quote_identifier(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def _reject_sensitive_fields(value: Any) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if key.casefold() in FORBIDDEN_OUTPUT_KEYS:
                raise RealDiscoveryError(
                    "static_contract_sensitive_output",
                    "Production Static Source Contract 输出包含禁止字段",
                )
            _reject_sensitive_fields(item)
    elif isinstance(value, list):
        for item in value:
            _reject_sensitive_fields(item)


def _validate_record(record: dict[str, Any], keys: set[str]) -> None:
    if set(record) != keys:
        raise RealDiscoveryError(
            "static_contract_record_shape_invalid",
            "Production Static Source Contract 记录结构无效",
        )
    if record.get("outcome") is not None and record["outcome"] not in OUTCOMES:
        raise RealDiscoveryError(
            "static_contract_outcome_invalid",
            "Production Static Source Contract outcome 无效",
        )
    _reject_sensitive_fields(record)


def _parse_json_line(line: bytes) -> dict[str, Any]:
    try:
        value = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RealDiscoveryError(
            "static_contract_jsonl_invalid",
            "Production Static Source Contract JSONL 无效",
        ) from exc
    if not isinstance(value, dict) or canonical_json(value) != line:
        raise RealDiscoveryError(
            "static_contract_jsonl_invalid",
            "Production Static Source Contract JSONL 不是确定性 JSON",
        )
    return value


def _read_jsonl(
    root: Path,
    records: dict[str, dict[str, Any]],
    filename: str,
    keys: set[str],
) -> list[dict[str, Any]]:
    record = records[filename]
    path = resolve_safe_path(
        root / filename,
        code="static_contract_payload_unsafe",
        public_message="Production Static Source Contract payload 路径不安全",
    )
    try:
        raw = path.read_bytes()
        metadata = path.stat()
    except OSError as exc:
        raise RealDiscoveryError(
            "static_contract_payload_invalid",
            "Production Static Source Contract payload 无法读取",
        ) from exc
    if (
        metadata.st_size != record.get("size")
        or metadata.st_mtime_ns != record.get("mtime_ns")
        or hashlib.sha256(raw).hexdigest() != record.get("sha256")
    ):
        raise RealDiscoveryError(
            "static_contract_payload_invalid",
            "Production Static Source Contract payload 与 Manifest 不一致",
        )
    rows = []
    for raw_line in raw.splitlines():
        row = _parse_json_line(raw_line)
        _validate_record(row, keys)
        rows.append(row)
    return rows


def _write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> None:
    output = bytearray()
    for row in rows:
        _reject_sensitive_fields(row)
        output.extend(canonical_json(row))
        output.extend(b"\n")
    write_bytes(path, bytes(output))


def _media_characterization_binding(
    artifact: Path,
) -> tuple[Path, str, dict[str, Any]]:
    root, manifest_sha256, records = verified_artifact(artifact)
    if "media-characterization-contract.json" not in records:
        raise RealDiscoveryError(
            "static_contract_media_characterization_invalid",
            "MEDIA-R1 artifact 范围无效",
        )
    contract, _ = read_manifest_bound_canonical_json(
        root / "media-characterization-contract.json",
        records["media-characterization-contract.json"],
        code="static_contract_media_characterization_invalid",
        public_message="MEDIA-R1 contract 无效",
    )
    if not isinstance(contract, dict):
        raise RealDiscoveryError(
            "static_contract_media_characterization_invalid",
            "MEDIA-R1 contract 无效",
        )
    return root, manifest_sha256, contract


def _load_context(
    native_artifact: Path,
    media_characterization_artifact: Path,
    media_censuses_root: Path,
    file_topology_root: Path,
    input_locks_root: Path,
    snapshots_root: Path,
    materializations_root: Path,
    schema_inventories_root: Path,
) -> dict[str, Any]:
    native_root, native_hash, _ = verified_artifact(native_artifact)
    media_root, media_hash, media_contract = _media_characterization_binding(
        media_characterization_artifact
    )
    media_census_id = media_contract.get("source_media_census_id")
    if not isinstance(media_census_id, str):
        raise RealDiscoveryError(
            "static_contract_media_binding_invalid",
            "Production Static Source Contract MEDIA-R1 来源绑定无效",
        )
    media_evidence = verify_media_characterization(
        media_root,
        media_censuses_root,
        native_root.parent,
        file_topology_root,
        input_locks_root,
        snapshots_root,
        materializations_root,
        schema_inventories_root,
    )
    context = load_media_context(
        Path(media_censuses_root) / media_census_id,
        native_root.parent,
        file_topology_root,
        input_locks_root,
        snapshots_root,
        materializations_root,
        schema_inventories_root,
    )
    upstream_native_id = context["media_contract"].get(
        "source_native_architecture_id"
    )
    if (
        upstream_native_id != native_root.name
        or context["media_contract"].get(
            "source_native_architecture_manifest_sha256"
        )
        != native_hash
        or media_evidence.get("artifact_id") != media_root.name
        or media_evidence.get("manifest_sha256") != media_hash
    ):
        raise RealDiscoveryError(
            "static_contract_source_binding_invalid",
            "Production Static Source Contract exact 来源绑定无效",
        )
    context.update(
        {
            "native_root": native_root,
            "native_manifest_sha256": native_hash,
            "media_characterization_root": media_root,
            "media_characterization_manifest_sha256": media_hash,
            "media_characterization_contract": media_contract,
            "media_characterization_evidence": media_evidence,
        }
    )
    return context


def _source_databases(
    context: dict[str, Any],
) -> Iterable[tuple[dict[str, Any], Path | None]]:
    materialization = context["materialization"]
    seen: set[str] = set()
    for item in sorted(
        context["coverage"]["databases"],
        key=lambda row: row["relative_path"].casefold(),
    ):
        relative_text = item["relative_path"]
        folded = relative_text.casefold()
        if folded in seen:
            raise RealDiscoveryError(
                "static_contract_database_case_collision",
                "Production Static Source Contract 数据库路径大小写冲突",
            )
        seen.add(folded)
        if item["status"] == "empty":
            yield item, None
            continue
        if item["status"] != "materialized":
            raise RealDiscoveryError(
                "static_contract_materialization_partial",
                "Production Static Source Contract 要求完整 Materialization",
            )
        relative = PurePosixPath(relative_text)
        if relative.is_absolute() or ".." in relative.parts:
            raise RealDiscoveryError(
                "static_contract_materialization_path_escape",
                "Production Static Source Contract Materialization 路径逃逸",
            )
        path = resolve_safe_path(
            materialization.joinpath("databases", *relative.parts),
            code="static_contract_materialization_path_unsafe",
            public_message="Production Static Source Contract Materialization 路径不安全",
        )
        if not path.is_relative_to(materialization):
            raise RealDiscoveryError(
                "static_contract_materialization_path_escape",
                "Production Static Source Contract Materialization 路径逃逸",
            )
        yield item, path


def _neutral_concept(field_name: str, declared_type: str) -> str:
    name = re.sub(r"[^a-z0-9]+", "_", field_name.casefold())
    declared = declared_type.casefold()
    if any(token in name for token in ("thumb", "image", "media", "video", "audio")):
        return "media_reference_candidate"
    if any(token in name for token in ("path", "url", "uri", "hash", "md5", "sha")):
        return "byte_locator_or_digest_candidate"
    if any(token in name for token in ("timestamp", "datetime", "createtime", "updatetime", "time", "date")):
        return "source_time_candidate"
    if any(token in name for token in ("sequence", "sort", "order", "ordinal", "seq")):
        return "source_order_candidate"
    if (
        name == "id"
        or name.endswith("_id")
        or name.endswith("id")
        or any(token in name for token in ("identifier", "primarykey", "localkey"))
    ):
        return "source_identifier_candidate"
    if any(token in name for token in ("type", "status", "state", "flag", "kind", "category")):
        return "source_classification_candidate"
    if any(token in name for token in ("text", "content", "body", "title", "summary", "remark", "description")):
        return "text_payload_candidate"
    if "blob" in declared or "binary" in declared:
        return "blob_payload_candidate"
    return "opaque_field"


def _field_stats(
    connection: sqlite3.Connection,
    table_name: str,
    columns: list[tuple[Any, ...]],
) -> list[dict[str, Any]]:
    result = [
        {
            "null_count": 0,
            "non_null_count": 0,
            "storage_class_counts": Counter(),
            "minimum_byte_length": None,
            "maximum_byte_length": None,
        }
        for _ in columns
    ]
    table = _quote_identifier(table_name)
    for start in range(0, len(columns), FIELD_CHUNK_SIZE):
        chunk = columns[start : start + FIELD_CHUNK_SIZE]
        expressions = []
        for column in chunk:
            field = _quote_identifier(str(column[1]))
            expressions.extend(
                (
                    f"typeof({field})",
                    f"length(CAST({field} AS BLOB))",
                )
            )
        query = f"SELECT {','.join(expressions)} FROM {table}"
        try:
            cursor = connection.execute(query)
            while True:
                rows = cursor.fetchmany(1_000)
                if not rows:
                    break
                for row in rows:
                    for offset in range(len(chunk)):
                        storage = str(row[offset * 2])
                        length = row[offset * 2 + 1]
                        stats = result[start + offset]
                        if storage not in STORAGE_CLASSES:
                            raise RealDiscoveryError(
                                "static_contract_storage_class_invalid",
                                "Production Static Source Contract SQLite storage class 无效",
                            )
                        stats["storage_class_counts"][storage] += 1
                        if storage == "null":
                            stats["null_count"] += 1
                            continue
                        stats["non_null_count"] += 1
                        if not isinstance(length, int) or length < 0:
                            raise RealDiscoveryError(
                                "static_contract_length_invalid",
                                "Production Static Source Contract 字段长度统计无效",
                            )
                        minimum = stats["minimum_byte_length"]
                        maximum = stats["maximum_byte_length"]
                        stats["minimum_byte_length"] = (
                            length if minimum is None else min(minimum, length)
                        )
                        stats["maximum_byte_length"] = (
                            length if maximum is None else max(maximum, length)
                        )
        except sqlite3.DatabaseError as exc:
            raise RealDiscoveryError(
                "static_contract_field_scan_failed",
                "Production Static Source Contract 字段统计失败",
            ) from exc
    return result


def _table_and_field_results(
    context: dict[str, Any],
    *,
    progress: Callable[[int], None] | None = None,
) -> tuple[
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
]:
    database_rows: list[dict[str, Any]] = []
    table_rows: list[dict[str, Any]] = []
    field_rows: list[dict[str, Any]] = []
    completed_tables = 0
    for database, path in _source_databases(context):
        database_selector = database["relative_path"]
        if path is None:
            row = {
                "schema_version": 1,
                "database_selector": database_selector,
                "source_status": "empty",
                "outcome": "excluded",
                "reason_code": "empty_database_no_rows",
                "table_count": 0,
            }
            _validate_record(row, DATABASE_KEYS)
            database_rows.append(row)
            continue
        before = path.stat()
        connection = sqlite3.connect(_sqlite_uri(path), uri=True, timeout=30)
        try:
            try:
                tables = list(
                    connection.execute(
                        "SELECT name,sql FROM sqlite_schema "
                        "WHERE type='table' AND name NOT LIKE 'sqlite_%' "
                        "ORDER BY name"
                    )
                )
            except sqlite3.DatabaseError as exc:
                raise RealDiscoveryError(
                    "static_contract_schema_read_failed",
                    "Production Static Source Contract 无法读取 SQLite schema",
                ) from exc
            names: set[str] = set()
            for table_name_raw, sql_raw in tables:
                table_name = str(table_name_raw)
                folded = table_name.casefold()
                if folded in names:
                    raise RealDiscoveryError(
                        "static_contract_table_case_collision",
                        "Production Static Source Contract 表名大小写冲突",
                    )
                names.add(folded)
                table_selector = _sha_text(
                    database_selector + "\x1f" + table_name
                )
                sql = "" if sql_raw is None else str(sql_raw)
                schema_fingerprint = _sha_text(sql)
                is_virtual = sql.lstrip().upper().startswith(
                    "CREATE VIRTUAL TABLE"
                )
                try:
                    columns = list(
                        connection.execute(
                            f"PRAGMA table_info({_quote_identifier(table_name)})"
                        )
                    )
                except sqlite3.DatabaseError:
                    if not is_virtual:
                        raise RealDiscoveryError(
                            "static_contract_table_schema_failed",
                            "Production Static Source Contract 普通表 schema 无法读取",
                        )
                    table = {
                        "schema_version": 1,
                        "database_selector": database_selector,
                        "table_name": table_name,
                        "table_selector": table_selector,
                        "schema_fingerprint": schema_fingerprint,
                        "object_class": "sqlite_virtual_table",
                        "locator_kind": "unavailable",
                        "locator_fields": [],
                        "row_count": None,
                        "field_count": None,
                        "outcome": "excluded",
                        "reason_code": "virtual_table_dependency_unavailable",
                    }
                    _validate_record(table, TABLE_KEYS)
                    table_rows.append(table)
                    completed_tables += 1
                    if progress is not None:
                        progress(completed_tables)
                    continue
                field_names: set[str] = set()
                for column in columns:
                    name = str(column[1])
                    folded_field = name.casefold()
                    if folded_field in field_names:
                        raise RealDiscoveryError(
                            "static_contract_field_case_collision",
                            "Production Static Source Contract 字段名大小写冲突",
                        )
                    field_names.add(folded_field)
                try:
                    connection.execute(
                        f"SELECT rowid FROM {_quote_identifier(table_name)} LIMIT 0"
                    )
                    locator_kind = "sqlite_rowid"
                    locator_fields: list[str] = []
                except sqlite3.DatabaseError:
                    primary_key_fields = [
                        (int(column[5]), str(column[1]))
                        for column in columns
                        if int(column[5]) > 0
                    ]
                    primary_key_fields.sort()
                    if not primary_key_fields:
                        raise RealDiscoveryError(
                            "static_contract_locator_unavailable",
                            "Production Static Source Contract 表缺少确定性 locator",
                        )
                    locator_kind = "primary_key_tuple"
                    locator_fields = [
                        field for _, field in primary_key_fields
                    ]
                try:
                    row_count = int(
                        connection.execute(
                            f"SELECT COUNT(*) FROM {_quote_identifier(table_name)}"
                        ).fetchone()[0]
                    )
                except sqlite3.DatabaseError:
                    if not is_virtual:
                        raise RealDiscoveryError(
                            "static_contract_row_count_failed",
                            "Production Static Source Contract 普通表行数统计失败",
                        )
                    table = {
                        "schema_version": 1,
                        "database_selector": database_selector,
                        "table_name": table_name,
                        "table_selector": table_selector,
                        "schema_fingerprint": schema_fingerprint,
                        "object_class": "sqlite_virtual_table",
                        "locator_kind": "unavailable",
                        "locator_fields": [],
                        "row_count": None,
                        "field_count": len(columns),
                        "outcome": "excluded",
                        "reason_code": "virtual_table_dependency_unavailable",
                    }
                    _validate_record(table, TABLE_KEYS)
                    table_rows.append(table)
                    completed_tables += 1
                    if progress is not None:
                        progress(completed_tables)
                    continue
                stats = _field_stats(connection, table_name, columns)
                table = {
                    "schema_version": 1,
                    "database_selector": database_selector,
                    "table_name": table_name,
                    "table_selector": table_selector,
                    "schema_fingerprint": schema_fingerprint,
                    "object_class": "sqlite_table_occurrence",
                    "locator_kind": locator_kind,
                    "locator_fields": locator_fields,
                    "row_count": row_count,
                    "field_count": len(columns),
                    "outcome": "normalized",
                    "reason_code": None,
                }
                _validate_record(table, TABLE_KEYS)
                table_rows.append(table)
                for column, field_stats in zip(
                    columns, stats, strict=True
                ):
                    ordinal = int(column[0])
                    field_name = str(column[1])
                    declared_type = str(column[2] or "")
                    concept = _neutral_concept(field_name, declared_type)
                    outcome = (
                        "opaque"
                        if concept == "opaque_field"
                        else "normalized"
                    )
                    field = {
                        "schema_version": 1,
                        "database_selector": database_selector,
                        "table_selector": table_selector,
                        "field_name": field_name,
                        "field_selector": _sha_text(
                            table_selector + "\x1f" + field_name
                        ),
                        "ordinal": ordinal,
                        "declared_type": declared_type,
                        "neutral_concept": concept,
                        "evidence_level": (
                            "structural_and_value_shape"
                            if field_stats["non_null_count"] > 0
                            else "structural_only"
                        ),
                        "null_count": field_stats["null_count"],
                        "non_null_count": field_stats["non_null_count"],
                        "storage_class_counts": {
                            key: field_stats["storage_class_counts"].get(
                                key, 0
                            )
                            for key in STORAGE_CLASSES
                        },
                        "minimum_byte_length": field_stats[
                            "minimum_byte_length"
                        ],
                        "maximum_byte_length": field_stats[
                            "maximum_byte_length"
                        ],
                        "outcome": outcome,
                        "reason_code": (
                            "no_neutral_mapping_evidence"
                            if outcome == "opaque"
                            else None
                        ),
                    }
                    _validate_record(field, FIELD_KEYS)
                    field_rows.append(field)
                completed_tables += 1
                if progress is not None:
                    progress(completed_tables)
            database_row = {
                "schema_version": 1,
                "database_selector": database_selector,
                "source_status": "materialized",
                "outcome": "normalized",
                "reason_code": None,
                "table_count": len(tables),
            }
            _validate_record(database_row, DATABASE_KEYS)
            database_rows.append(database_row)
        finally:
            connection.close()
        after = path.stat()
        if (
            before.st_size,
            before.st_mtime_ns,
            before.st_ino,
        ) != (
            after.st_size,
            after.st_mtime_ns,
            after.st_ino,
        ):
            raise RealDiscoveryError(
                "static_contract_materialization_changed",
                "Production Static Source Contract Materialization 在读取期间变化",
            )
    return database_rows, table_rows, field_rows


def _retention_results(
    context: dict[str, Any],
) -> list[dict[str, Any]]:
    rows = []
    seen: set[str] = set()
    for source in context["physical_records"]:
        occurrence_id = source["occurrence_id"]
        if occurrence_id in seen:
            raise RealDiscoveryError(
                "static_contract_media_duplicate",
                "Production Static Source Contract 媒体 occurrence 重复",
            )
        seen.add(occurrence_id)
        signature = source["signature_format"]
        extension = source["extension_token"]
        is_video = (signature, extension) in VIDEO_RULES
        row = {
            "schema_version": 1,
            "physical_occurrence_id": occurrence_id,
            "signature_format": signature,
            "extension_token": extension,
            "source_size": source["source_size"],
            "disposition": (
                "excluded_by_user_policy"
                if is_video
                else "deferred_to_future_media_contract"
            ),
            "reason_code": (
                "video_content_not_retained"
                if is_video
                else "not_a_video_exclusion_candidate"
            ),
            "policy_version": RETENTION_POLICY_VERSION,
        }
        _reject_sensitive_fields(row)
        rows.append(row)
    return rows


def _contract(
    context: dict[str, Any],
    *,
    code_commit: str,
    created_at: str,
) -> dict[str, Any]:
    statuses = Counter(
        row["status"] for row in context["coverage"]["databases"]
    )
    if set(statuses) - {"materialized", "empty"}:
        raise RealDiscoveryError(
            "static_contract_materialization_partial",
            "Production Static Source Contract 要求完整 Materialization",
        )
    contract = {
        "schema_version": 1,
        "artifact_kind": "production_static_source_contract",
        "contract_version": CONTRACT_VERSION,
        "verifier_version": VERIFIER_VERSION,
        "created_at": created_at,
        "code_commit": code_commit,
        "source_native_architecture_id": context["native_root"].name,
        "source_native_architecture_manifest_sha256": context[
            "native_manifest_sha256"
        ],
        "source_media_characterization_id": context[
            "media_characterization_root"
        ].name,
        "source_media_characterization_manifest_sha256": context[
            "media_characterization_manifest_sha256"
        ],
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
        "source_schema_inventory_id": context["receipt"][
            "schema_inventory"
        ]["artifact_id"],
        "source_schema_inventory_manifest_sha256": context["receipt"][
            "schema_inventory"
        ]["manifest_sha256"],
        "database_count": sum(statuses.values()),
        "materialized_database_count": statuses["materialized"],
        "empty_database_count": statuses["empty"],
        "physical_candidate_count": len(context["physical_records"]),
        "physical_candidate_bytes": sum(
            row["source_size"] for row in context["physical_records"]
        ),
        "occurrence_id_components": [
            "materialization_id",
            "contract_version",
            "canonical_locator",
        ],
        "checkpoint_kind": CHECKPOINT_KIND,
        "cursor": None,
        "outcomes": list(OUTCOMES),
        "retention_policy_version": RETENTION_POLICY_VERSION,
        "video_rules": [
            {"signature_format": signature, "extension_token": extension}
            for signature, extension in sorted(VIDEO_RULES)
        ],
        "allowed_reads": [
            "verified_upstream_artifacts",
            "verified_materialization_schema_row_counts_and_value_shapes",
            "wp13_physical_candidate_metadata",
        ],
        "prohibited_actions": [
            "snapshot_payload_read_or_rehash",
            "snapshot_database_open",
            "live_wechat_directory_read",
            "raw_field_value_output",
            "media_content_read_decode_copy_or_export",
            "production_archive_or_cas_write",
        ],
        "stable_identity_authorized": False,
        "deletion_semantics_authorized": False,
        "native_incremental_authorized": False,
        "semantic_interpretation": "neutral_candidates_only",
        "source_object_coverage_complete": False,
        "production_archive_created": False,
        "production_cas_created": False,
        "real_import_performed": False,
    }
    _reject_sensitive_fields(contract)
    return contract


def _artifact_id(contract: dict[str, Any]) -> str:
    return _identifier(
        "production-static-contract",
        {
            "contract_version": contract["contract_version"],
            "source_native_architecture_id": contract[
                "source_native_architecture_id"
            ],
            "source_native_architecture_manifest_sha256": contract[
                "source_native_architecture_manifest_sha256"
            ],
            "source_media_characterization_id": contract[
                "source_media_characterization_id"
            ],
            "source_media_characterization_manifest_sha256": contract[
                "source_media_characterization_manifest_sha256"
            ],
            "code_commit": contract["code_commit"],
        },
    )


def _summary(
    contract: dict[str, Any],
    artifact_id: str,
    databases: list[dict[str, Any]],
    tables: list[dict[str, Any]],
    fields: list[dict[str, Any]],
    retention: list[dict[str, Any]],
) -> dict[str, Any]:
    database_outcomes = Counter(row["outcome"] for row in databases)
    table_outcomes = Counter(row["outcome"] for row in tables)
    locator_kinds = Counter(row["locator_kind"] for row in tables)
    field_outcomes = Counter(row["outcome"] for row in fields)
    concepts = Counter(row["neutral_concept"] for row in fields)
    retention_counts = Counter(row["disposition"] for row in retention)
    retention_bytes: Counter[str] = Counter()
    retention_reasons = Counter(row["reason_code"] for row in retention)
    for row in retention:
        retention_bytes[row["disposition"]] += row["source_size"]
    accessible_tables = [
        row for row in tables if row["outcome"] == "normalized"
    ]
    report = {
        "schema_version": 1,
        "artifact_kind": "production_static_source_contract_report",
        "artifact_id": artifact_id,
        "contract_version": CONTRACT_VERSION,
        "code_commit": contract["code_commit"],
        "created_at": contract["created_at"],
        "source_native_architecture_id": contract[
            "source_native_architecture_id"
        ],
        "source_native_architecture_manifest_sha256": contract[
            "source_native_architecture_manifest_sha256"
        ],
        "source_media_characterization_id": contract[
            "source_media_characterization_id"
        ],
        "source_media_characterization_manifest_sha256": contract[
            "source_media_characterization_manifest_sha256"
        ],
        "source_materialization_id": contract[
            "source_materialization_id"
        ],
        "source_materialization_manifest_sha256": contract[
            "source_materialization_manifest_sha256"
        ],
        "database_summary": {
            "count": len(databases),
            "outcome_counts": dict(sorted(database_outcomes.items())),
        },
        "table_summary": {
            "count": len(tables),
            "outcome_counts": dict(sorted(table_outcomes.items())),
            "locator_kind_counts": dict(sorted(locator_kinds.items())),
            "row_count": sum(
                int(row["row_count"]) for row in accessible_tables
            ),
        },
        "field_summary": {
            "count": len(fields),
            "outcome_counts": dict(sorted(field_outcomes.items())),
            "neutral_concept_counts": dict(sorted(concepts.items())),
            "non_null_value_count": sum(
                row["non_null_count"] for row in fields
            ),
        },
        "media_retention_summary": {
            "count": len(retention),
            "total_bytes": sum(row["source_size"] for row in retention),
            "disposition_counts": dict(sorted(retention_counts.items())),
            "disposition_bytes": dict(sorted(retention_bytes.items())),
            "reason_code_counts": dict(sorted(retention_reasons.items())),
        },
        "database_denominator_closed": (
            len(databases) == contract["database_count"]
        ),
        "table_denominator_closed": (
            sum(row["table_count"] for row in databases) == len(tables)
        ),
        "field_denominator_closed": (
            sum(
                int(row["field_count"])
                for row in accessible_tables
            )
            == len(fields)
        ),
        "media_policy_denominator_closed": (
            len(retention)
            == len({row["physical_occurrence_id"] for row in retention})
            == contract["physical_candidate_count"]
            and sum(row["source_size"] for row in retention)
            == contract["physical_candidate_bytes"]
        ),
        "video_content_retained": False,
        "checkpoint_kind": CHECKPOINT_KIND,
        "cursor": None,
        "static_contract_decision_candidate": (
            "STATIC_GO_WITH_OCCURRENCE_FALLBACK"
        ),
        "semantic_interpretation": "neutral_candidates_only",
        "source_object_coverage_complete": False,
        "production_archive_created": False,
        "production_cas_created": False,
        "real_import_performed": False,
    }
    _reject_sensitive_fields(report)
    return report


def _validate_closure(report: dict[str, Any]) -> None:
    if not all(
        report[key]
        for key in (
            "database_denominator_closed",
            "table_denominator_closed",
            "field_denominator_closed",
            "media_policy_denominator_closed",
        )
    ):
        raise RealDiscoveryError(
            "static_contract_denominator_invalid",
            "Production Static Source Contract 分母不闭合",
        )
    if report["table_summary"]["outcome_counts"].get("failed", 0):
        raise RealDiscoveryError(
            "static_contract_failed_scope",
            "Production Static Source Contract 存在 failed scope",
        )


def _write_status(
    path: Path,
    *,
    operation_id: str,
    state: str,
    native_architecture_id: str,
    media_characterization_id: str,
    code_commit: str,
    started_at: str,
    phase: str,
    completed: int,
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
            "native_architecture_id": native_architecture_id,
            "media_characterization_id": media_characterization_id,
            "code_commit": code_commit,
            "phase": phase,
            "completed": completed,
            "stdout_log": "stdout.log",
            "stderr_log": "stderr.log",
            "artifact_id": artifact_id,
            "manifest_sha256": manifest_sha256,
            "error_code": error_code,
        },
    )


def publish_production_static_source_contract(
    native_artifact: Path,
    media_characterization_artifact: Path,
    media_censuses_root: Path,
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
            "static_contract_operation_binding_invalid",
            "Production Static Source Contract operation ID 或 code commit 无效",
        ) from exc
    native = resolve_safe_path(
        native_artifact,
        code="static_contract_native_unsafe",
        public_message="Production Static Source Contract Native Map 路径不安全",
    )
    media = resolve_safe_path(
        media_characterization_artifact,
        code="static_contract_media_unsafe",
        public_message="Production Static Source Contract MEDIA-R1 路径不安全",
    )
    runtime_candidate = ensure_no_reparse_components(
        runtime_root,
        code="static_contract_runtime_unsafe",
        public_message="Production Static Source Contract runtime 路径不安全",
    )
    runtime_candidate.mkdir(parents=True, exist_ok=True)
    runtime = resolve_safe_path(
        runtime_candidate,
        code="static_contract_runtime_unsafe",
        public_message="Production Static Source Contract runtime 路径不安全",
    )
    operation_candidate = ensure_no_reparse_components(
        runtime / operation_id,
        code="static_contract_runtime_unsafe",
        public_message="Production Static Source Contract operation 路径不安全",
    )
    operation_candidate.mkdir(exist_ok=True)
    operation_dir = resolve_safe_path(
        operation_candidate,
        code="static_contract_runtime_unsafe",
        public_message="Production Static Source Contract operation 路径不安全",
    )
    if operation_dir.parent != runtime:
        raise RealDiscoveryError(
            "static_contract_runtime_unsafe",
            "Production Static Source Contract operation 越过 runtime 根",
        )
    for name in ("stdout.log", "stderr.log"):
        (operation_dir / name).touch(exist_ok=True)
    status_path = operation_dir / "status.json"
    started_at = clock()
    with _OperationLock(runtime / "production-static-source-contract.lock"):
        _write_status(
            status_path,
            operation_id=operation_id,
            state="running",
            native_architecture_id=native.name,
            media_characterization_id=media.name,
            code_commit=code_commit,
            started_at=started_at,
            phase="binding",
            completed=0,
            artifact_id=None,
            manifest_sha256=None,
            error_code=None,
        )
        try:
            context = _load_context(
                native,
                media,
                media_censuses_root,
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
                    media,
                    context["materialization"],
                    context["snapshot"],
                ),
            )
            destination = derived / artifact_id
            if os.path.lexists(destination):
                raise RealDiscoveryError(
                    "static_contract_exists",
                    "相同 exact binding 的 Production Static Source Contract 已存在",
                )
            staging = (
                derived
                / f".staging-{artifact_id}-{uuid.uuid4().hex[:8]}"
            )
            staging.mkdir()
            staging = resolve_safe_path(
                staging,
                code="static_contract_staging_unsafe",
                public_message="Production Static Source Contract staging 路径不安全",
            )
            write_json(
                staging / "production-static-source-contract.json",
                contract,
            )

            def progress(completed: int) -> None:
                if completed % STATUS_INTERVAL == 0:
                    _write_status(
                        status_path,
                        operation_id=operation_id,
                        state="running",
                        native_architecture_id=native.name,
                        media_characterization_id=media.name,
                        code_commit=code_commit,
                        started_at=started_at,
                        phase="materialization_value_shapes",
                        completed=completed,
                        artifact_id=None,
                        manifest_sha256=None,
                        error_code=None,
                    )

            databases, tables, fields = _table_and_field_results(
                context,
                progress=progress,
            )
            retention = _retention_results(context)
            _write_jsonl(
                staging / "database-scope-results.jsonl", databases
            )
            _write_jsonl(staging / "table-scope-results.jsonl", tables)
            _write_jsonl(staging / "field-mappings.jsonl", fields)
            _write_jsonl(
                staging / "media-retention-results.jsonl", retention
            )
            report = _summary(
                contract,
                artifact_id,
                databases,
                tables,
                fields,
                retention,
            )
            _validate_closure(report)
            write_json(
                staging
                / "production-static-source-contract-report.json",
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
                native_architecture_id=native.name,
                media_characterization_id=media.name,
                code_commit=code_commit,
                started_at=started_at,
                phase="published",
                completed=len(tables),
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
                native_architecture_id=native.name,
                media_characterization_id=media.name,
                code_commit=code_commit,
                started_at=started_at,
                phase="failed",
                completed=0,
                artifact_id=None,
                manifest_sha256=None,
                error_code=str(
                    getattr(exc, "code", "unclassified_error")
                ),
            )
            raise


def verify_production_static_source_contract(
    artifact: Path,
    native_maps_root: Path,
    media_characterizations_root: Path,
    media_censuses_root: Path,
    file_topology_root: Path,
    input_locks_root: Path,
    snapshots_root: Path,
    materializations_root: Path,
    schema_inventories_root: Path,
) -> dict[str, Any]:
    root, manifest_sha256, records = verified_artifact(artifact)
    if set(records) != set(PAYLOAD_FILES):
        raise RealDiscoveryError(
            "static_contract_scope_invalid",
            "Production Static Source Contract artifact 文件 allowlist 无效",
        )
    contract, _ = read_manifest_bound_canonical_json(
        root / "production-static-source-contract.json",
        records["production-static-source-contract.json"],
        code="static_contract_contract_invalid",
        public_message="Production Static Source Contract contract 无效",
    )
    report, _ = read_manifest_bound_canonical_json(
        root / "production-static-source-contract-report.json",
        records["production-static-source-contract-report.json"],
        code="static_contract_report_invalid",
        public_message="Production Static Source Contract report 无效",
    )
    if (
        not isinstance(contract, dict)
        or not isinstance(report, dict)
        or contract.get("contract_version") != CONTRACT_VERSION
        or contract.get("verifier_version") != VERIFIER_VERSION
        or root.name != _artifact_id(contract)
        or report.get("artifact_id") != root.name
    ):
        raise RealDiscoveryError(
            "static_contract_binding_invalid",
            "Production Static Source Contract artifact 身份无效",
        )
    _reject_sensitive_fields(contract)
    _reject_sensitive_fields(report)
    native_id = contract["source_native_architecture_id"]
    media_id = contract["source_media_characterization_id"]
    context = _load_context(
        Path(native_maps_root) / native_id,
        Path(media_characterizations_root) / media_id,
        media_censuses_root,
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
            "static_contract_source_binding_invalid",
            "Production Static Source Contract 与 exact 来源不一致",
        )
    databases = _read_jsonl(
        root, records, "database-scope-results.jsonl", DATABASE_KEYS
    )
    tables = _read_jsonl(
        root, records, "table-scope-results.jsonl", TABLE_KEYS
    )
    fields = _read_jsonl(
        root, records, "field-mappings.jsonl", FIELD_KEYS
    )
    retention = _read_jsonl(
        root,
        records,
        "media-retention-results.jsonl",
        RETENTION_KEYS,
    )
    expected_databases, expected_tables, expected_fields = (
        _table_and_field_results(context)
    )
    expected_retention = _retention_results(context)
    if (
        databases != expected_databases
        or tables != expected_tables
        or fields != expected_fields
        or retention != expected_retention
    ):
        raise RealDiscoveryError(
            "static_contract_recalculation_mismatch",
            "Production Static Source Contract verifier 独立重算失败",
        )
    rebuilt_report = _summary(
        contract,
        root.name,
        databases,
        tables,
        fields,
        retention,
    )
    _validate_closure(rebuilt_report)
    if rebuilt_report != report:
        raise RealDiscoveryError(
            "static_contract_report_mismatch",
            "Production Static Source Contract report 聚合重算失败",
        )
    final_root, final_hash, final_records = verified_artifact(root)
    if (
        final_root != root
        or final_hash != manifest_sha256
        or final_records != records
    ):
        raise RealDiscoveryError(
            "static_contract_changed",
            "Production Static Source Contract 在验证期间变化",
        )
    media_summary = report["media_retention_summary"]
    return {
        "artifact_kind": "production-static-source-contract",
        "artifact_id": root.name,
        "manifest_sha256": manifest_sha256,
        "source_native_architecture_id": native_id,
        "source_media_characterization_id": media_id,
        "source_materialization_id": contract[
            "source_materialization_id"
        ],
        "database_count": report["database_summary"]["count"],
        "table_count": report["table_summary"]["count"],
        "row_count": report["table_summary"]["row_count"],
        "field_count": report["field_summary"]["count"],
        "opaque_field_count": report["field_summary"][
            "outcome_counts"
        ].get("opaque", 0),
        "excluded_table_count": report["table_summary"][
            "outcome_counts"
        ].get("excluded", 0),
        "video_excluded_count": media_summary[
            "reason_code_counts"
        ].get("video_content_not_retained", 0),
        "video_excluded_bytes": media_summary[
            "disposition_bytes"
        ].get("excluded_by_user_policy", 0),
        "checkpoint_kind": CHECKPOINT_KIND,
        "cursor": None,
        "static_contract_decision_candidate": report[
            "static_contract_decision_candidate"
        ],
        "source_object_coverage_complete": False,
        "verifier_conclusion": "success",
    }


def mark_production_static_source_contract_verified(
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

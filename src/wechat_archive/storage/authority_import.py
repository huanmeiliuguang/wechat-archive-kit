"""Real occurrence-only Authority Store import for one exact static contract."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
import stat
import struct
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from wechat_archive.analysis.media_census import (
    _safe_payload_path,
    _sqlite_uri,
    _verified_metadata_artifact,
)
from wechat_archive.analysis.media_characterization import (
    _load_context as load_media_context,
)
from wechat_archive.analysis.production_static_contract import (
    CHECKPOINT_KIND,
    CONTRACT_VERSION as SOURCE_CONTRACT_VERSION,
    DATABASE_KEYS,
    FIELD_KEYS,
    RETENTION_KEYS,
    TABLE_KEYS,
    VIDEO_RULES,
    _artifact_id as source_contract_artifact_id,
    _read_jsonl as read_source_jsonl,
    _retention_results,
    _source_databases,
)
from wechat_archive.analysis.real_artifact import (
    RealDiscoveryError,
    build_and_verify_staging_manifest,
    canonical_json,
    prepare_derived_root,
    publish_staging_directory,
    read_manifest_bound_canonical_json,
    resolve_safe_path,
    validate_commit,
    validate_sha256,
    validate_token,
    verified_artifact,
    write_json,
)
from wechat_archive.analysis.real_file_topology import _OperationLock
from wechat_archive.storage.archive import ArchiveStore


IMPORT_CONTRACT_VERSION = "occurrence-authority-v1"
VERIFIER_VERSION = "occurrence-authority-verifier-v1"
BINARY_STORAGE_POLICY_VERSION = "binary-storage-v1"
INLINE_BLOB_LIMIT = 65_536
STATUS_ROW_INTERVAL = 10_000
STATUS_MEDIA_INTERVAL = 250
KNOWN_PAYLOAD_FILES = {"archive.db", "authority-report.json"}
IMAGE_BLOB_STATES = {
    "decoded_static_image",
    "recognized_but_undecodable",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _sha_text(value: str) -> str:
    return _sha_bytes(value.encode("utf-8"))


def _identifier(prefix: str, value: object) -> str:
    return f"{prefix}-{_sha_bytes(canonical_json(value))[:32]}"


def _quote_identifier(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def _lossless_text(value: bytes) -> str | bytes:
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError:
        return value


def _read_jsonl_payload(
    root: Path,
    records: dict[str, dict[str, Any]],
    filename: str,
) -> list[dict[str, Any]]:
    record = records.get(filename)
    if record is None:
        raise RealDiscoveryError(
            "authority_source_scope_invalid",
            "WP-20 来源 artifact 文件范围无效",
        )
    path = resolve_safe_path(
        root / filename,
        code="authority_source_payload_unsafe",
        public_message="WP-20 来源 payload 路径不安全",
    )
    try:
        raw = path.read_bytes()
        metadata = path.stat()
    except OSError as exc:
        raise RealDiscoveryError(
            "authority_source_payload_invalid",
            "WP-20 来源 payload 无法读取",
        ) from exc
    if (
        metadata.st_size != record.get("size")
        or metadata.st_mtime_ns != record.get("mtime_ns")
        or _sha_bytes(raw) != record.get("sha256")
    ):
        raise RealDiscoveryError(
            "authority_source_payload_invalid",
            "WP-20 来源 payload 与 Manifest 不一致",
        )
    rows: list[dict[str, Any]] = []
    for line in raw.splitlines():
        try:
            row = json.loads(line)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RealDiscoveryError(
                "authority_source_payload_invalid",
                "WP-20 来源 JSONL 无效",
            ) from exc
        if not isinstance(row, dict) or canonical_json(row) != line:
            raise RealDiscoveryError(
                "authority_source_payload_invalid",
                "WP-20 来源 JSONL 不是确定性 JSON",
            )
        rows.append(row)
    return rows


def _load_source_context(
    contract_artifact: Path,
    *,
    expected_contract_manifest_sha256: str,
    native_maps_root: Path,
    media_characterizations_root: Path,
    media_censuses_root: Path,
    file_topology_root: Path,
    input_locks_root: Path,
    snapshots_root: Path,
    materializations_root: Path,
    schema_inventories_root: Path,
) -> dict[str, Any]:
    root, manifest_sha256, records = verified_artifact(contract_artifact)
    if manifest_sha256 != expected_contract_manifest_sha256:
        raise RealDiscoveryError(
            "authority_contract_manifest_mismatch",
            "WP-20 exact Production Contract Manifest 绑定错误",
        )
    contract, _ = read_manifest_bound_canonical_json(
        root / "production-static-source-contract.json",
        records["production-static-source-contract.json"],
        code="authority_contract_invalid",
        public_message="WP-20 Production Contract 无效",
    )
    report, _ = read_manifest_bound_canonical_json(
        root / "production-static-source-contract-report.json",
        records["production-static-source-contract-report.json"],
        code="authority_contract_report_invalid",
        public_message="WP-20 Production Contract report 无效",
    )
    if (
        not isinstance(contract, dict)
        or not isinstance(report, dict)
        or contract.get("contract_version") != SOURCE_CONTRACT_VERSION
        or source_contract_artifact_id(contract) != root.name
        or report.get("artifact_id") != root.name
        or report.get("source_object_coverage_complete") is not False
        or not all(
            report.get(key) is True
            for key in (
                "database_denominator_closed",
                "table_denominator_closed",
                "field_denominator_closed",
                "media_policy_denominator_closed",
            )
        )
    ):
        raise RealDiscoveryError(
            "authority_contract_binding_invalid",
            "WP-20 Production Contract 身份或分母无效",
        )
    databases = read_source_jsonl(
        root, records, "database-scope-results.jsonl", DATABASE_KEYS
    )
    tables = read_source_jsonl(
        root, records, "table-scope-results.jsonl", TABLE_KEYS
    )
    fields = read_source_jsonl(
        root, records, "field-mappings.jsonl", FIELD_KEYS
    )
    retention = read_source_jsonl(
        root, records, "media-retention-results.jsonl", RETENTION_KEYS
    )

    media_census_id = contract.get("source_media_census_id")
    if not isinstance(media_census_id, str):
        raise RealDiscoveryError(
            "authority_media_binding_invalid",
            "WP-20 媒体来源绑定无效",
        )
    source_context = load_media_context(
        Path(media_censuses_root) / media_census_id,
        native_maps_root,
        file_topology_root,
        input_locks_root,
        snapshots_root,
        materializations_root,
        schema_inventories_root,
    )
    if (
        source_context["receipt"]["snapshot"]["artifact_id"]
        != contract.get("source_snapshot_id")
        or source_context["receipt"]["snapshot"]["manifest_sha256"]
        != contract.get("source_snapshot_manifest_sha256")
        or source_context["receipt"]["materialization"]["artifact_id"]
        != contract.get("source_materialization_id")
        or source_context["materialization_manifest_sha256"]
        != contract.get("source_materialization_manifest_sha256")
        or source_context["media_root"].name != media_census_id
        or source_context["media_manifest_sha256"]
        != contract.get("source_media_census_manifest_sha256")
    ):
        raise RealDiscoveryError(
            "authority_source_binding_invalid",
            "WP-20 exact Snapshot/Materialization/Media 来源绑定错误",
        )
    if retention != _retention_results(source_context):
        raise RealDiscoveryError(
            "authority_media_policy_mismatch",
            "WP-20 媒体策略无法由 exact WP-13 重算",
        )

    media_characterization_id = contract.get(
        "source_media_characterization_id"
    )
    if not isinstance(media_characterization_id, str):
        raise RealDiscoveryError(
            "authority_media_characterization_binding_invalid",
            "WP-20 MEDIA-R1 来源绑定无效",
        )
    media_root, media_hash, media_records = verified_artifact(
        Path(media_characterizations_root) / media_characterization_id
    )
    if (
        media_hash
        != contract.get("source_media_characterization_manifest_sha256")
    ):
        raise RealDiscoveryError(
            "authority_media_characterization_binding_invalid",
            "WP-20 MEDIA-R1 Manifest 绑定错误",
        )
    blob_results = _read_jsonl_payload(
        media_root, media_records, "database-blob-results.jsonl"
    )
    image_blob_ids = {
        row["blob_id"]
        for row in blob_results
        if row.get("decode_state") in IMAGE_BLOB_STATES
    }
    _, _, materialization_records = _verified_metadata_artifact(
        source_context["materialization"]
    )
    coverage_record = materialization_records.get("coverage-report.json")
    if coverage_record is None:
        raise RealDiscoveryError(
            "authority_materialization_binding_invalid",
            "WP-20 Materialization coverage 绑定缺失",
        )
    source_context.update(
        {
            "source_contract_root": root,
            "source_contract_manifest_sha256": manifest_sha256,
            "source_contract": contract,
            "source_contract_report": report,
            "database_rows": databases,
            "table_rows": tables,
            "field_rows": fields,
            "retention_rows": retention,
            "image_blob_ids": image_blob_ids,
            "materialization_coverage_report_sha256": coverage_record[
                "sha256"
            ],
        }
    )
    return source_context


def _authority_id(
    contract_id: str,
    contract_manifest_sha256: str,
    code_commit: str,
    operation_id: str,
) -> str:
    return _identifier(
        "authority-store",
        {
            "import_contract_version": IMPORT_CONTRACT_VERSION,
            "source_contract_id": contract_id,
            "source_contract_manifest_sha256": contract_manifest_sha256,
            "code_commit": code_commit,
            "operation_id": operation_id,
        },
    )


def _run_id(authority_id: str) -> str:
    return _identifier("import-run", {"authority_id": authority_id})


def _write_status(
    path: Path,
    *,
    operation_id: str,
    state: str,
    contract_id: str,
    contract_manifest_sha256: str,
    code_commit: str,
    started_at: str,
    phase: str,
    completed_occurrences: int,
    completed_media: int,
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
            "source_contract_id": contract_id,
            "source_contract_manifest_sha256": contract_manifest_sha256,
            "code_commit": code_commit,
            "phase": phase,
            "completed_occurrences": completed_occurrences,
            "completed_media": completed_media,
            "stdout_log": "stdout.log",
            "stderr_log": "stderr.log",
            "artifact_id": artifact_id,
            "manifest_sha256": manifest_sha256,
            "error_code": error_code,
        },
    )


def _full_locator(
    scope_unit_id: str,
    locator: dict[str, Any],
) -> tuple[str, str]:
    locator_json = canonical_json(locator).decode("ascii")
    digest = _sha_bytes(
        canonical_json(
            {
                "scope_unit_id": scope_unit_id,
                "locator": locator,
            }
        )
    )
    return locator_json, digest


def _occurrence_id(
    *,
    materialization_id: str,
    source_contract_version: str,
    object_class: str,
    scope_unit_id: str,
    locator: dict[str, Any],
) -> str:
    return _identifier(
        "occurrence",
        {
            "materialization_id": materialization_id,
            "source_contract_version": source_contract_version,
            "object_class": object_class,
            "scope_unit_id": scope_unit_id,
            "locator": locator,
        },
    )


def _media_blob_id(
    *,
    database_selector: str,
    table_name: str,
    field_name: str,
    media_locator: tuple[Any, ...],
) -> str:
    database_ref = _sha_text(database_selector)
    table_ref = _sha_text(database_ref + "\x1f" + table_name)
    field_ref = _sha_text(table_ref + "\x1f" + field_name)
    row_ref = _sha_text(
        canonical_json(list(media_locator)).decode("ascii")
    )
    return _identifier(
        "blob",
        {
            "database_ref": database_ref,
            "table_ref": table_ref,
            "field_ref": field_ref,
            "row_ref": row_ref,
        },
    )


def _register_cas(
    connection: sqlite3.Connection,
    *,
    run_id: str,
    occurrence_id: str,
    object_sha256: str,
    object_size: int,
    ref_kind: str,
    field_selector: str | None,
) -> None:
    connection.execute(
        """
        INSERT INTO cas_objects(
            object_sha256, object_size, object_kind, first_run_id
        ) VALUES (?, ?, 'binary', ?)
        ON CONFLICT(object_sha256) DO NOTHING
        """,
        (object_sha256, object_size, run_id),
    )
    connection.execute(
        """
        INSERT INTO source_occurrence_cas_refs(
            occurrence_id, object_sha256, ref_kind, field_selector
        ) VALUES (?, ?, ?, ?)
        """,
        (occurrence_id, object_sha256, ref_kind, field_selector),
    )


def _encoded_value(
    *,
    storage_class: str,
    value: Any,
    is_image_blob: bool,
    store: ArchiveStore,
) -> tuple[Any, tuple[str, int, str] | None]:
    if storage_class == "null":
        if value is not None:
            raise RealDiscoveryError(
                "authority_storage_class_mismatch",
                "WP-20 SQLite NULL 值绑定无效",
            )
        return None, None
    if storage_class == "integer":
        if not isinstance(value, int):
            raise RealDiscoveryError(
                "authority_storage_class_mismatch",
                "WP-20 SQLite integer 值绑定无效",
            )
        return ["integer_v1", value], None
    if storage_class == "real":
        if not isinstance(value, float):
            raise RealDiscoveryError(
                "authority_storage_class_mismatch",
                "WP-20 SQLite real 值绑定无效",
            )
        return ["real_ieee754_v1", struct.pack(">d", value).hex()], None
    if storage_class == "text":
        if isinstance(value, str):
            return ["text_utf8_v1", value], None
        if not isinstance(value, bytes):
            raise RealDiscoveryError(
                "authority_storage_class_mismatch",
                "WP-20 SQLite text 值绑定无效",
            )
        obj = store.cas.put_bytes(value)
        return (
            ["cas_v1", obj.sha256, obj.size, "non_utf8_text"],
            (obj.sha256, obj.size, "non_utf8_text"),
        )
    if storage_class == "blob":
        if not isinstance(value, bytes):
            raise RealDiscoveryError(
                "authority_storage_class_mismatch",
                "WP-20 SQLite blob 值绑定无效",
            )
        if is_image_blob or len(value) > INLINE_BLOB_LIMIT:
            kind = "image_blob" if is_image_blob else "large_blob"
            obj = store.cas.put_bytes(value)
            return (
                ["cas_v1", obj.sha256, obj.size, kind],
                (obj.sha256, obj.size, kind),
            )
        return [
            "binary_inline_v1",
            base64.b64encode(value).decode("ascii"),
        ], None
    raise RealDiscoveryError(
        "authority_storage_class_invalid",
        "WP-20 SQLite storage class 无效",
    )


def _encoded_locator_value(storage_class: str, value: Any) -> Any:
    if storage_class == "null":
        return None
    if storage_class == "integer" and isinstance(value, int):
        return ["integer_v1", value]
    if storage_class == "real" and isinstance(value, float):
        return ["real_ieee754_v1", struct.pack(">d", value).hex()]
    if storage_class == "text":
        if isinstance(value, str):
            return ["text_utf8_v1", value]
        if isinstance(value, bytes):
            return [
                "text_bytes_v1",
                base64.b64encode(value).decode("ascii"),
            ]
    if storage_class == "blob" and isinstance(value, bytes):
        return [
            "binary_inline_v1",
            base64.b64encode(value).decode("ascii"),
        ]
    raise RealDiscoveryError(
        "authority_locator_value_invalid",
        "WP-20 primary key locator 值无效",
    )


def _insert_provenance(
    connection: sqlite3.Connection,
    *,
    context: dict[str, Any],
    run_id: str,
    code_commit: str,
    started_at: str,
    expected_count: int,
) -> int:
    contract = context["source_contract"]
    snapshot_id = contract["source_snapshot_id"]
    materialization_id = contract["source_materialization_id"]
    source_key = "verified-static:" + context["source_contract_root"].name
    account_locator_hash = _sha_text(snapshot_id)
    connection.execute(
        """
        INSERT INTO sources(source_key, source_kind, account_locator_hash)
        VALUES (?, 'pc_local_verified_snapshot_occurrence', ?)
        """,
        (source_key, account_locator_hash),
    )
    source_id = int(connection.execute("SELECT last_insert_rowid()").fetchone()[0])
    connection.execute(
        """
        INSERT INTO snapshots(
            snapshot_id, source_id, manifest_sha256, captured_at
        ) VALUES (?, ?, ?, ?)
        """,
        (
            snapshot_id,
            source_id,
            contract["source_snapshot_manifest_sha256"],
            started_at,
        ),
    )
    connection.execute(
        """
        INSERT INTO materializations(
            materialization_id, snapshot_id, manifest_sha256,
            coverage_report_sha256, verification_contract,
            coverage_scope, materializer_version, verified_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            materialization_id,
            snapshot_id,
            contract["source_materialization_manifest_sha256"],
            context["materialization_coverage_report_sha256"],
            "verified-a7b-manifest-v1",
            "database_scope_complete",
            "verified-a7b",
            started_at,
        ),
    )
    connection.execute(
        """
        INSERT INTO import_runs(
            run_id, snapshot_id, materialization_id, parser_version,
            coverage_scope, expected_item_count, status, started_at,
            production_contract_id, checkpoint_kind, cursor_json
        ) VALUES (?, ?, ?, ?, ?, ?, 'running', ?, ?, ?, NULL)
        """,
        (
            run_id,
            snapshot_id,
            materialization_id,
            IMPORT_CONTRACT_VERSION,
            "sealed_production_static_inventory",
            expected_count,
            started_at,
            context["source_contract_root"].name,
            CHECKPOINT_KIND,
        ),
    )
    connection.execute(
        """
        INSERT INTO production_source_contracts(
            production_contract_id, manifest_sha256, contract_version,
            code_commit, snapshot_id, materialization_id, imported_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            context["source_contract_root"].name,
            context["source_contract_manifest_sha256"],
            contract["contract_version"],
            code_commit,
            snapshot_id,
            materialization_id,
            started_at,
        ),
    )
    return source_id


def _insert_scope_units(
    connection: sqlite3.Connection,
    context: dict[str, Any],
) -> tuple[int, int]:
    contract_id = context["source_contract_root"].name
    count = 0
    excluded = 0
    database_expected_counts: Counter[str] = Counter()
    for table in context["table_rows"]:
        if table["outcome"] == "normalized":
            database_expected_counts[table["database_selector"]] += int(
                table["row_count"]
            )
    for row in context["database_rows"]:
        scope_id = _identifier(
            "database-scope",
            {"database_selector": row["database_selector"]},
        )
        connection.execute(
            """
            INSERT INTO source_scope_units(
                production_contract_id, scope_unit_id, scope_kind,
                outcome, reason_code, expected_occurrence_count
            ) VALUES (?, ?, 'database', ?, ?, ?)
            """,
            (
                contract_id,
                scope_id,
                row["outcome"],
                row["reason_code"],
                database_expected_counts[row["database_selector"]],
            ),
        )
        count += 1
        excluded += row["outcome"] == "excluded"
    for row in context["table_rows"]:
        connection.execute(
            """
            INSERT INTO source_scope_units(
                production_contract_id, scope_unit_id, scope_kind,
                outcome, reason_code, expected_occurrence_count
            ) VALUES (?, ?, 'table', ?, ?, ?)
            """,
            (
                contract_id,
                row["table_selector"],
                row["outcome"],
                row["reason_code"],
                row["row_count"],
            ),
        )
        count += 1
        excluded += row["outcome"] == "excluded"
    connection.execute(
        """
        INSERT INTO source_scope_units(
            production_contract_id, scope_unit_id, scope_kind,
            outcome, reason_code, expected_occurrence_count
        ) VALUES (?, 'media-policy-v1', 'media_policy', 'normalized', NULL, ?)
        """,
        (contract_id, len(context["retention_rows"])),
    )
    return count + 1, excluded


def _prepare_media_cas(
    context: dict[str, Any],
    store: ArchiveStore,
    *,
    progress: Callable[[int], None] | None,
) -> dict[str, dict[str, Any]]:
    sources: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
    for source, physical in zip(
        context["dispositions"],
        context["physical_records"],
        strict=True,
    ):
        occurrence_id = physical["occurrence_id"]
        if occurrence_id in sources:
            raise RealDiscoveryError(
                "authority_media_duplicate",
                "WP-20 媒体 occurrence 重复",
            )
        if (
            source["size"] != physical["source_size"]
            or source["sha256"] != physical["source_sha256"]
        ):
            raise RealDiscoveryError(
                "authority_media_source_mismatch",
                "WP-20 媒体来源 hash/size 绑定错误",
            )
        sources[occurrence_id] = (source, physical)
    prepared: dict[str, dict[str, Any]] = {}
    payload_root = context["snapshot"] / "source" / "account-1"
    completed = 0
    for retention in context["retention_rows"]:
        occurrence_id = retention["physical_occurrence_id"]
        source_pair = sources.get(occurrence_id)
        if source_pair is None:
            raise RealDiscoveryError(
                "authority_media_missing",
                "WP-20 媒体策略 occurrence 缺失",
            )
        source, physical = source_pair
        fingerprint = (
            f"{physical['signature_format']}/"
            f"{physical['extension_token']}"
        )
        if retention["disposition"] == "excluded_by_user_policy":
            if (
                (
                    physical["signature_format"],
                    physical["extension_token"],
                )
                not in VIDEO_RULES
            ):
                raise RealDiscoveryError(
                    "authority_video_policy_invalid",
                    "WP-20 视频排除规则绑定错误",
                )
            prepared[occurrence_id] = {
                "outcome": "excluded",
                "reason_code": retention["reason_code"],
                "source_size": source["size"],
                "type_fingerprint": fingerprint,
                "cas": None,
            }
            continue
        path = _safe_payload_path(payload_root, source["source_relative_path"])
        before = path.stat()
        identity = (before.st_size, before.st_mtime_ns, before.st_ino)
        if (
            not stat.S_ISREG(before.st_mode)
            or identity[:2] != (source["size"], source["source_mtime_ns"])
        ):
            raise RealDiscoveryError(
                "authority_media_source_changed",
                "WP-20 非视频媒体来源元数据已变化",
            )
        with path.open("rb") as stream:
            obj = store.cas.put_stream(stream)
        after = path.stat()
        if (
            identity != (after.st_size, after.st_mtime_ns, after.st_ino)
            or obj.sha256 != source["sha256"]
            or obj.size != source["size"]
        ):
            raise RealDiscoveryError(
                "authority_media_source_changed",
                "WP-20 非视频媒体来源 hash/size 已变化",
            )
        prepared[occurrence_id] = {
            "outcome": "normalized",
            "reason_code": None,
            "source_size": source["size"],
            "type_fingerprint": fingerprint,
            "cas": obj,
        }
        completed += 1
        if progress is not None and completed % STATUS_MEDIA_INTERVAL == 0:
            progress(completed)
    if set(prepared) != set(sources):
        raise RealDiscoveryError(
            "authority_media_denominator_invalid",
            "WP-20 媒体 occurrence 分母不闭合",
        )
    return prepared


def _insert_database_occurrences(
    connection: sqlite3.Connection,
    *,
    context: dict[str, Any],
    store: ArchiveStore,
    run_id: str,
    fail_after_occurrences: int | None,
    progress: Callable[[int], None] | None,
) -> Counter[str]:
    contract_id = context["source_contract_root"].name
    materialization_id = context["source_contract"][
        "source_materialization_id"
    ]
    table_fields: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(
        list
    )
    for field in context["field_rows"]:
        table_fields[
            (field["database_selector"], field["table_selector"])
        ].append(field)
    for values in table_fields.values():
        values.sort(key=lambda row: int(row["ordinal"]))
    table_rows: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for table in context["table_rows"]:
        table_rows[table["database_selector"]].append(table)
    source_databases = {
        item["relative_path"]: (item, path)
        for item, path in _source_databases(context)
    }
    outcome_counts: Counter[str] = Counter()
    completed = 0
    for database_selector in sorted(table_rows, key=str.casefold):
        source = source_databases.get(database_selector)
        if source is None or source[1] is None:
            raise RealDiscoveryError(
                "authority_database_binding_invalid",
                "WP-20 数据库 scope 与 Materialization 不一致",
            )
        path = source[1]
        before = path.stat()
        db_connection = sqlite3.connect(
            _sqlite_uri(path), uri=True, timeout=30
        )
        db_connection.text_factory = _lossless_text
        try:
            for table in sorted(
                table_rows[database_selector],
                key=lambda row: str(row["table_name"]).casefold(),
            ):
                if table["outcome"] == "excluded":
                    continue
                fields = table_fields[
                    (database_selector, table["table_selector"])
                ]
                if len(fields) != int(table["field_count"]):
                    raise RealDiscoveryError(
                        "authority_field_denominator_invalid",
                        "WP-20 table field 分母不闭合",
                    )
                actual_columns = list(
                    db_connection.execute(
                        f"PRAGMA table_info("
                        f"{_quote_identifier(table['table_name'])})"
                    )
                )
                if [
                    (int(row[0]), str(row[1]), str(row[2] or ""))
                    for row in actual_columns
                ] != [
                    (
                        int(row["ordinal"]),
                        row["field_name"],
                        row["declared_type"],
                    )
                    for row in fields
                ]:
                    raise RealDiscoveryError(
                        "authority_table_schema_mismatch",
                        "WP-20 table schema 与 Production Contract 不一致",
                    )
                schema_row = db_connection.execute(
                    "SELECT sql FROM sqlite_schema "
                    "WHERE type='table' AND name=?",
                    (table["table_name"],),
                ).fetchone()
                if (
                    schema_row is None
                    or _sha_text(str(schema_row[0] or ""))
                    != table["schema_fingerprint"]
                ):
                    raise RealDiscoveryError(
                        "authority_table_schema_mismatch",
                        "WP-20 table schema fingerprint 不一致",
                    )
                quoted_fields = [
                    _quote_identifier(row["field_name"]) for row in fields
                ]
                value_expressions: list[str] = []
                for quoted in quoted_fields:
                    value_expressions.extend(
                        (
                            f"typeof({quoted})",
                            f"length(CAST({quoted} AS BLOB))",
                            quoted,
                        )
                    )
                if table["locator_kind"] == "sqlite_rowid":
                    locator_width = 1
                    locator_sql = ["rowid"]
                    order_sql = "rowid"
                elif table["locator_kind"] == "primary_key_tuple":
                    locator_width = len(table["locator_fields"])
                    locator_sql = [
                        "typeof("
                        f"{_quote_identifier(name)})||':'||hex(CAST("
                        f"{_quote_identifier(name)} AS BLOB))"
                        for name in table["locator_fields"]
                    ]
                    order_sql = ",".join(
                        _quote_identifier(name)
                        for name in table["locator_fields"]
                    )
                else:
                    raise RealDiscoveryError(
                        "authority_locator_invalid",
                        "WP-20 canonical locator 无效",
                    )
                sql = (
                    f"SELECT {','.join(locator_sql + value_expressions)} "
                    f"FROM {_quote_identifier(table['table_name'])} "
                    f"ORDER BY {order_sql}"
                )
                table_count = 0
                table_is_opaque = any(
                    field["outcome"] == "opaque" for field in fields
                )
                observed = [
                    {
                        "storage_class_counts": Counter(),
                        "null_count": 0,
                        "non_null_count": 0,
                        "minimum_byte_length": None,
                        "maximum_byte_length": None,
                    }
                    for _field in fields
                ]
                for row in db_connection.execute(sql):
                    media_locator = tuple(row[:locator_width])
                    values = row[locator_width:]
                    storage_classes = [
                        str(values[index * 3])
                        for index in range(len(fields))
                    ]
                    byte_lengths = [
                        values[index * 3 + 1]
                        for index in range(len(fields))
                    ]
                    raw_values = [
                        values[index * 3 + 2]
                        for index in range(len(fields))
                    ]
                    for stats, storage, length in zip(
                        observed,
                        storage_classes,
                        byte_lengths,
                        strict=True,
                    ):
                        stats["storage_class_counts"][storage] += 1
                        if storage == "null":
                            stats["null_count"] += 1
                            continue
                        if not isinstance(length, int) or length < 0:
                            raise RealDiscoveryError(
                                "authority_value_shape_invalid",
                                "WP-20 SQLite value length 无效",
                            )
                        stats["non_null_count"] += 1
                        minimum = stats["minimum_byte_length"]
                        maximum = stats["maximum_byte_length"]
                        stats["minimum_byte_length"] = (
                            length
                            if minimum is None
                            else min(minimum, length)
                        )
                        stats["maximum_byte_length"] = (
                            length
                            if maximum is None
                            else max(maximum, length)
                        )
                    if table["locator_kind"] == "sqlite_rowid":
                        locator = {
                            "locator_kind": "sqlite_rowid",
                            "rowid": int(media_locator[0]),
                        }
                    else:
                        encoded_primary_key = []
                        by_name = {
                            field["field_name"]: (
                                storage,
                                value,
                            )
                            for field, storage, value in zip(
                                fields,
                                storage_classes,
                                raw_values,
                                strict=True,
                            )
                        }
                        for name in table["locator_fields"]:
                            storage, value = by_name[name]
                            encoded_primary_key.append(
                                _encoded_locator_value(storage, value)
                            )
                        locator = {
                            "locator_kind": "primary_key_tuple",
                            "values": encoded_primary_key,
                        }
                    occurrence_id = _occurrence_id(
                        materialization_id=materialization_id,
                        source_contract_version=SOURCE_CONTRACT_VERSION,
                        object_class="sqlite_table_occurrence",
                        scope_unit_id=table["table_selector"],
                        locator=locator,
                    )
                    locator_json, locator_sha256 = _full_locator(
                        table["table_selector"], locator
                    )
                    payload_values: list[Any] = []
                    refs: list[tuple[str, int, str, str]] = []
                    for field, storage, value in zip(
                        fields,
                        storage_classes,
                        raw_values,
                        strict=True,
                    ):
                        is_image = False
                        if storage == "blob":
                            blob_id = _media_blob_id(
                                database_selector=database_selector,
                                table_name=table["table_name"],
                                field_name=field["field_name"],
                                media_locator=media_locator,
                            )
                            is_image = blob_id in context["image_blob_ids"]
                        encoded, ref = _encoded_value(
                            storage_class=storage,
                            value=value,
                            is_image_blob=is_image,
                            store=store,
                        )
                        payload_values.append(encoded)
                        if ref is not None:
                            refs.append((*ref, field["field_selector"]))
                    payload = {
                        "schema_version": 1,
                        "binary_storage_policy": (
                            BINARY_STORAGE_POLICY_VERSION
                        ),
                        "values": payload_values,
                    }
                    payload_bytes = canonical_json(payload)
                    outcome = "opaque" if table_is_opaque else "normalized"
                    connection.execute(
                        """
                        INSERT INTO source_occurrences(
                            occurrence_id, run_id, production_contract_id,
                            scope_unit_id, object_class, source_locator_json,
                            source_locator_sha256, outcome, reason_code,
                            payload_json, payload_sha256, source_size,
                            type_fingerprint
                        ) VALUES (?, ?, ?, ?, 'sqlite_table_occurrence',
                                  ?, ?, ?, ?, ?, ?, NULL, ?)
                        """,
                        (
                            occurrence_id,
                            run_id,
                            contract_id,
                            table["table_selector"],
                            locator_json,
                            locator_sha256,
                            outcome,
                            (
                                "contains_opaque_contract_field"
                                if outcome == "opaque"
                                else None
                            ),
                            payload_bytes.decode("ascii"),
                            _sha_bytes(payload_bytes),
                            table["schema_fingerprint"],
                        ),
                    )
                    for sha256, size, kind, field_selector in refs:
                        _register_cas(
                            connection,
                            run_id=run_id,
                            occurrence_id=occurrence_id,
                            object_sha256=sha256,
                            object_size=size,
                            ref_kind=kind,
                            field_selector=field_selector,
                        )
                    outcome_counts[outcome] += 1
                    completed += 1
                    table_count += 1
                    if (
                        fail_after_occurrences is not None
                        and completed >= fail_after_occurrences
                    ):
                        raise RealDiscoveryError(
                            "authority_synthetic_failure",
                            "WP-20 synthetic failure",
                        )
                    if (
                        progress is not None
                        and completed % STATUS_ROW_INTERVAL == 0
                    ):
                        progress(completed)
                if table_count != int(table["row_count"]):
                    raise RealDiscoveryError(
                        "authority_row_denominator_invalid",
                        "WP-20 table row 分母不闭合",
                    )
                for field, stats in zip(fields, observed, strict=True):
                    if (
                        stats["null_count"] != field["null_count"]
                        or stats["non_null_count"]
                        != field["non_null_count"]
                        or {
                            key: stats["storage_class_counts"].get(key, 0)
                            for key in (
                                "blob",
                                "integer",
                                "null",
                                "real",
                                "text",
                            )
                        }
                        != field["storage_class_counts"]
                        or stats["minimum_byte_length"]
                        != field["minimum_byte_length"]
                        or stats["maximum_byte_length"]
                        != field["maximum_byte_length"]
                    ):
                        raise RealDiscoveryError(
                            "authority_value_shape_mismatch",
                            "WP-20 field value-shape 与 Production Contract 不一致",
                        )
        finally:
            db_connection.close()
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
                "authority_materialization_changed",
                "WP-20 Materialization 在读取期间变化",
            )
    expected = sum(
        int(row["row_count"])
        for row in context["table_rows"]
        if row["outcome"] == "normalized"
    )
    if sum(outcome_counts.values()) != expected:
        raise RealDiscoveryError(
            "authority_database_denominator_invalid",
            "WP-20 数据库 occurrence 分母不闭合",
        )
    return outcome_counts


def _insert_media_occurrences(
    connection: sqlite3.Connection,
    *,
    context: dict[str, Any],
    prepared: dict[str, dict[str, Any]],
    run_id: str,
) -> Counter[str]:
    contract_id = context["source_contract_root"].name
    materialization_id = context["source_contract"][
        "source_materialization_id"
    ]
    counts: Counter[str] = Counter()
    for retention in context["retention_rows"]:
        physical_id = retention["physical_occurrence_id"]
        item = prepared[physical_id]
        locator = {
            "locator_kind": "physical_occurrence_id",
            "physical_occurrence_id": physical_id,
        }
        occurrence_id = _occurrence_id(
            materialization_id=materialization_id,
            source_contract_version=SOURCE_CONTRACT_VERSION,
            object_class="physical_media_candidate",
            scope_unit_id="media-policy-v1",
            locator=locator,
        )
        locator_json, locator_sha256 = _full_locator(
            "media-policy-v1", locator
        )
        connection.execute(
            """
            INSERT INTO source_occurrences(
                occurrence_id, run_id, production_contract_id,
                scope_unit_id, object_class, source_locator_json,
                source_locator_sha256, outcome, reason_code,
                payload_json, payload_sha256, source_size,
                type_fingerprint
            ) VALUES (?, ?, ?, 'media-policy-v1',
                      'physical_media_candidate', ?, ?, ?, ?,
                      NULL, NULL, ?, ?)
            """,
            (
                occurrence_id,
                run_id,
                contract_id,
                locator_json,
                locator_sha256,
                item["outcome"],
                item["reason_code"],
                item["source_size"],
                item["type_fingerprint"],
            ),
        )
        if item["cas"] is not None:
            obj = item["cas"]
            _register_cas(
                connection,
                run_id=run_id,
                occurrence_id=occurrence_id,
                object_sha256=obj.sha256,
                object_size=obj.size,
                ref_kind="source_media",
                field_selector=None,
            )
        counts[item["outcome"]] += 1
    return counts


def _database_summary(
    database: Path,
    objects_root: Path,
    *,
    verify_payload_hashes: bool,
    manifest_records: dict[str, dict[str, Any]] | None,
) -> dict[str, Any]:
    uri = f"{database.resolve(strict=True).as_uri()}?mode=ro&immutable=1"
    connection = sqlite3.connect(uri, uri=True, timeout=30)
    connection.execute("PRAGMA foreign_keys=ON")
    try:
        if connection.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
            raise RealDiscoveryError(
                "authority_quick_check_failed",
                "WP-20 Authority Store quick_check 失败",
            )
        if connection.execute("PRAGMA integrity_check").fetchall() != [
            ("ok",)
        ]:
            raise RealDiscoveryError(
                "authority_integrity_check_failed",
                "WP-20 Authority Store integrity_check 失败",
            )
        if connection.execute("PRAGMA foreign_key_check").fetchall():
            raise RealDiscoveryError(
                "authority_foreign_key_check_failed",
                "WP-20 Authority Store foreign_key_check 失败",
            )
        migration_rows = connection.execute(
            "SELECT version,checksum FROM schema_migrations ORDER BY version"
        ).fetchall()
        migration_root = Path(__file__).with_name("migrations")
        expected_migrations = [
            (
                index,
                _sha_bytes(path.read_bytes()),
            )
            for index, path in enumerate(
                sorted(migration_root.glob("*.sql")), start=1
            )
        ]
        if migration_rows != expected_migrations:
            raise RealDiscoveryError(
                "authority_migration_binding_invalid",
                "WP-20 Authority Store migration 绑定无效",
            )
        run = connection.execute(
            """
            SELECT run_id,production_contract_id,status,
                   expected_item_count,item_count,normalized_count,
                   opaque_count,excluded_count,missing_count,failed_count,
                   checkpoint_kind,cursor_json,parser_version,started_at,
                   completed_at
            FROM import_runs
            """
        ).fetchall()
        if len(run) != 1 or run[0][2] != "complete":
            raise RealDiscoveryError(
                "authority_run_invalid",
                "WP-20 import run 状态无效",
            )
        (
            run_id,
            contract_id,
            _status,
            expected_count,
            item_count,
            normalized_count,
            opaque_count,
            excluded_count,
            missing_count,
            failed_count,
            checkpoint_kind,
            cursor_json,
            parser_version,
            started_at,
            completed_at,
        ) = run[0]
        if (
            expected_count != item_count
            or expected_count
            != normalized_count
            + opaque_count
            + excluded_count
            + missing_count
            + failed_count
            or missing_count != 0
            or failed_count != 0
            or checkpoint_kind != CHECKPOINT_KIND
            or cursor_json is not None
            or parser_version != IMPORT_CONTRACT_VERSION
        ):
            raise RealDiscoveryError(
                "authority_run_denominator_invalid",
                "WP-20 import run 分母无效",
            )
        occurrence_counts = dict(
            connection.execute(
                "SELECT outcome,count(*) FROM source_occurrences "
                "GROUP BY outcome"
            ).fetchall()
        )
        if (
            sum(occurrence_counts.values()) != item_count
            or occurrence_counts.get("normalized", 0) != normalized_count
            or occurrence_counts.get("opaque", 0) != opaque_count
            or occurrence_counts.get("excluded", 0) != excluded_count
            or connection.execute(
                "SELECT count(*) FROM source_occurrences"
            ).fetchone()[0]
            != connection.execute(
                "SELECT count(DISTINCT source_locator_sha256) "
                "FROM source_occurrences"
            ).fetchone()[0]
        ):
            raise RealDiscoveryError(
                "authority_occurrence_denominator_invalid",
                "WP-20 occurrence 分母或唯一性无效",
            )
        coverage = connection.execute(
            """
            SELECT expected_count,normalized_count,opaque_count,
                   excluded_count,missing_count,failed_count,
                   scope_unit_count,excluded_scope_unit_count,
                   source_object_coverage_complete,
                   media_cas_coverage_complete
            FROM coverage_assertions WHERE run_id=?
            """,
            (run_id,),
        ).fetchone()
        if (
            coverage is None
            or tuple(coverage[:6])
            != (
                expected_count,
                normalized_count,
                opaque_count,
                excluded_count,
                missing_count,
                failed_count,
            )
            or tuple(coverage[8:]) != (1, 1)
        ):
            raise RealDiscoveryError(
                "authority_coverage_invalid",
                "WP-20 coverage assertion 无效",
            )
        scope_counts = dict(
            connection.execute(
                "SELECT outcome,count(*) FROM source_scope_units "
                "GROUP BY outcome"
            ).fetchall()
        )
        if (
            sum(scope_counts.values()) != coverage[6]
            or scope_counts.get("excluded", 0) != coverage[7]
        ):
            raise RealDiscoveryError(
                "authority_scope_denominator_invalid",
                "WP-20 scope unit 分母无效",
            )
        checkpoint = connection.execute(
            """
            SELECT checkpoint_kind,cursor_json,committed_run_id
            FROM static_checkpoints
            """
        ).fetchall()
        if checkpoint != [(CHECKPOINT_KIND, None, run_id)]:
            raise RealDiscoveryError(
                "authority_checkpoint_invalid",
                "WP-20 静态 checkpoint 无效",
            )
        contract_row = connection.execute(
            """
            SELECT production_contract_id,manifest_sha256,
                   contract_version,code_commit,snapshot_id,
                   materialization_id,imported_at
            FROM production_source_contracts
            """
        ).fetchall()
        if len(contract_row) != 1 or contract_row[0][0] != contract_id:
            raise RealDiscoveryError(
                "authority_contract_record_invalid",
                "WP-20 Production Contract 记录无效",
            )
        media_counts = dict(
            connection.execute(
                """
                SELECT outcome,count(*) FROM source_occurrences
                WHERE object_class='physical_media_candidate'
                GROUP BY outcome
                """
            ).fetchall()
        )
        media_bytes = dict(
            connection.execute(
                """
                SELECT outcome,COALESCE(sum(source_size),0)
                FROM source_occurrences
                WHERE object_class='physical_media_candidate'
                GROUP BY outcome
                """
            ).fetchall()
        )
        invalid_media_refs = int(
            connection.execute(
                """
                SELECT count(*) FROM source_occurrences o
                WHERE o.object_class='physical_media_candidate'
                  AND (
                    (
                      o.outcome='normalized'
                      AND (
                        SELECT count(*)
                        FROM source_occurrence_cas_refs r
                        JOIN cas_objects c
                          ON c.object_sha256=r.object_sha256
                        WHERE r.occurrence_id=o.occurrence_id
                          AND r.ref_kind='source_media'
                          AND c.object_size=o.source_size
                      ) != 1
                    )
                    OR (
                      o.outcome='excluded'
                      AND EXISTS(
                        SELECT 1 FROM source_occurrence_cas_refs r
                        WHERE r.occurrence_id=o.occurrence_id
                      )
                    )
                  )
                """
            ).fetchone()[0]
        )
        if invalid_media_refs:
            raise RealDiscoveryError(
                "authority_media_cas_coverage_invalid",
                "WP-20 媒体 occurrence 与 CAS 引用不闭合",
            )
        database_occurrence_count = int(
            connection.execute(
                """
                SELECT count(*) FROM source_occurrences
                WHERE object_class='sqlite_table_occurrence'
                """
            ).fetchone()[0]
        )
        table_expected_count = int(
            connection.execute(
                """
                SELECT COALESCE(sum(expected_occurrence_count),0)
                FROM source_scope_units
                WHERE scope_kind='table' AND outcome='normalized'
                """
            ).fetchone()[0]
        )
        media_expected_count = int(
            connection.execute(
                """
                SELECT expected_occurrence_count
                FROM source_scope_units
                WHERE scope_kind='media_policy'
                """
            ).fetchone()[0]
        )
        if (
            table_expected_count != database_occurrence_count
            or media_expected_count != sum(media_counts.values())
        ):
            raise RealDiscoveryError(
                "authority_scope_occurrence_mismatch",
                "WP-20 scope unit 与 occurrence 分母不闭合",
            )
        ref_kind_counts = dict(
            connection.execute(
                """
                SELECT ref_kind,count(*)
                FROM source_occurrence_cas_refs GROUP BY ref_kind
                """
            ).fetchall()
        )
        cas_unique_count, cas_unique_bytes = connection.execute(
            "SELECT count(*),COALESCE(sum(object_size),0) FROM cas_objects"
        ).fetchone()
        cas_reference_count = int(
            connection.execute(
                "SELECT count(*) FROM source_occurrence_cas_refs"
            ).fetchone()[0]
        )
        unreferenced = int(
            connection.execute(
                """
                SELECT count(*) FROM cas_objects o
                LEFT JOIN source_occurrence_cas_refs r
                  ON r.object_sha256=o.object_sha256
                WHERE r.object_sha256 IS NULL
                """
            ).fetchone()[0]
        )
        if unreferenced:
            raise RealDiscoveryError(
                "authority_cas_orphan_invalid",
                "WP-20 发布候选包含未引用 CAS object",
            )
        if verify_payload_hashes:
            ref_cursor = iter(
                connection.execute(
                    """
                    SELECT r.occurrence_id,r.object_sha256,
                           c.object_size,r.ref_kind
                    FROM source_occurrence_cas_refs r
                    JOIN cas_objects c
                      ON c.object_sha256=r.object_sha256
                    WHERE ref_kind!='source_media'
                    ORDER BY r.occurrence_id,r.object_sha256,r.ref_kind
                    """
                )
            )
            next_ref = next(ref_cursor, None)
            for (
                occurrence_id,
                scope_unit_id,
                object_class,
                locator_json,
                locator_sha256,
                payload_json,
                payload_sha256,
            ) in connection.execute(
                """
                SELECT occurrence_id,scope_unit_id,object_class,
                       source_locator_json,source_locator_sha256,
                       payload_json,payload_sha256
                FROM source_occurrences ORDER BY occurrence_id
                """
            ):
                try:
                    locator = json.loads(locator_json)
                except json.JSONDecodeError as exc:
                    raise RealDiscoveryError(
                        "authority_locator_invalid",
                        "WP-20 occurrence locator 无效",
                    ) from exc
                if (
                    canonical_json(locator).decode("ascii") != locator_json
                    or _full_locator(scope_unit_id, locator)[1]
                    != locator_sha256
                    or _occurrence_id(
                        materialization_id=contract_row[0][5],
                        source_contract_version=contract_row[0][2],
                        object_class=object_class,
                        scope_unit_id=scope_unit_id,
                        locator=locator,
                    )
                    != occurrence_id
                ):
                    raise RealDiscoveryError(
                        "authority_occurrence_binding_invalid",
                        "WP-20 occurrence ID/locator 绑定无效",
                    )
                if (payload_json is None) != (payload_sha256 is None):
                    raise RealDiscoveryError(
                        "authority_payload_binding_invalid",
                        "WP-20 occurrence payload 绑定无效",
                    )
                if payload_json is not None:
                    raw = payload_json.encode("utf-8")
                    try:
                        parsed = json.loads(payload_json)
                    except json.JSONDecodeError as exc:
                        raise RealDiscoveryError(
                            "authority_payload_binding_invalid",
                            "WP-20 occurrence payload 无效",
                        ) from exc
                    if (
                        canonical_json(parsed) != raw
                        or _sha_bytes(raw) != payload_sha256
                        or not isinstance(parsed, dict)
                        or set(parsed)
                        != {
                            "schema_version",
                            "binary_storage_policy",
                            "values",
                        }
                        or parsed.get("schema_version") != 1
                        or parsed.get("binary_storage_policy")
                        != BINARY_STORAGE_POLICY_VERSION
                        or not isinstance(parsed.get("values"), list)
                    ):
                        raise RealDiscoveryError(
                            "authority_payload_binding_invalid",
                            "WP-20 occurrence payload hash 无效",
                        )
                    expected_refs = sorted(
                        (
                            value[1],
                            value[2],
                            value[3],
                        )
                        for value in parsed.get("values", [])
                        if (
                            isinstance(value, list)
                            and len(value) == 4
                            and value[0] == "cas_v1"
                        )
                    )
                else:
                    expected_refs = []
                actual_refs = []
                while (
                    next_ref is not None
                    and next_ref[0] == occurrence_id
                ):
                    actual_refs.append(
                        (next_ref[1], next_ref[2], next_ref[3])
                    )
                    next_ref = next(ref_cursor, None)
                if sorted(actual_refs) != expected_refs:
                    raise RealDiscoveryError(
                        "authority_payload_cas_ref_mismatch",
                        "WP-20 occurrence payload 与 CAS 引用不一致",
                    )
            if next_ref is not None:
                raise RealDiscoveryError(
                    "authority_payload_cas_ref_mismatch",
                    "WP-20 存在无法绑定 payload 的 CAS 引用",
                )
        cas_rows = connection.execute(
            "SELECT object_sha256,object_size FROM cas_objects "
            "ORDER BY object_sha256"
        ).fetchall()
        if manifest_records is not None:
            expected_cas_paths = set()
            for sha256, size in cas_rows:
                relative = f"objects/sha256/{sha256[:2]}/{sha256}"
                expected_cas_paths.add(relative)
                record = manifest_records.get(relative)
                if (
                    record is None
                    or record.get("sha256") != sha256
                    or record.get("size") != size
                ):
                    raise RealDiscoveryError(
                        "authority_cas_binding_invalid",
                        "WP-20 CAS Manifest/Authority 引用绑定无效",
                    )
            actual_cas_paths = {
                path
                for path in manifest_records
                if path.startswith("objects/sha256/")
            }
            if actual_cas_paths != expected_cas_paths:
                raise RealDiscoveryError(
                    "authority_cas_scope_invalid",
                    "WP-20 CAS 文件集合与 Authority 不一致",
                )
        else:
            for sha256, size in cas_rows:
                path = (
                    objects_root
                    / "sha256"
                    / sha256[:2]
                    / sha256
                )
                try:
                    metadata = path.lstat()
                except OSError as exc:
                    raise RealDiscoveryError(
                        "authority_cas_missing",
                        "WP-20 CAS object 缺失",
                    ) from exc
                if (
                    not stat.S_ISREG(metadata.st_mode)
                    or metadata.st_size != size
                ):
                    raise RealDiscoveryError(
                        "authority_cas_binding_invalid",
                        "WP-20 CAS object size 无效",
                    )
        return {
            "run_id": run_id,
            "production_contract_id": contract_id,
            "production_contract_manifest_sha256": contract_row[0][1],
            "source_contract_version": contract_row[0][2],
            "code_commit": contract_row[0][3],
            "snapshot_id": contract_row[0][4],
            "materialization_id": contract_row[0][5],
            "started_at": started_at,
            "completed_at": completed_at,
            "expected_count": expected_count,
            "database_occurrence_count": database_occurrence_count,
            "media_occurrence_count": sum(media_counts.values()),
            "outcome_counts": {
                key: occurrence_counts.get(key, 0)
                for key in (
                    "normalized",
                    "opaque",
                    "excluded",
                    "missing",
                    "failed",
                )
            },
            "media_outcome_counts": {
                key: media_counts.get(key, 0)
                for key in ("normalized", "opaque", "excluded")
            },
            "media_outcome_bytes": {
                key: media_bytes.get(key, 0)
                for key in ("normalized", "opaque", "excluded")
            },
            "scope_unit_count": coverage[6],
            "excluded_scope_unit_count": coverage[7],
            "scope_outcome_counts": dict(sorted(scope_counts.items())),
            "cas_unique_object_count": cas_unique_count,
            "cas_unique_bytes": cas_unique_bytes,
            "cas_reference_count": cas_reference_count,
            "cas_ref_kind_counts": dict(sorted(ref_kind_counts.items())),
            "checkpoint_kind": CHECKPOINT_KIND,
            "cursor": None,
            "source_object_coverage_complete": True,
            "media_cas_coverage_complete": True,
        }
    finally:
        connection.close()


def _report(
    *,
    authority_id: str,
    operation_id: str,
    summary: dict[str, Any],
    archive_database_bytes: int,
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "artifact_kind": "occurrence_authority_store",
        "artifact_id": authority_id,
        "import_contract_version": IMPORT_CONTRACT_VERSION,
        "verifier_version": VERIFIER_VERSION,
        "binary_storage_policy": BINARY_STORAGE_POLICY_VERSION,
        "inline_blob_limit": INLINE_BLOB_LIMIT,
        "operation_id": operation_id,
        **summary,
        "archive_database_bytes": archive_database_bytes,
        "video_content_retained": False,
        "semantic_interpretation": "neutral_candidates_only",
        "stable_message_identity_complete": False,
        "cross_snapshot_identity_complete": False,
        "real_import_performed": True,
    }


def publish_authority_store(
    contract_artifact: Path,
    *,
    expected_contract_manifest_sha256: str,
    native_maps_root: Path,
    media_characterizations_root: Path,
    media_censuses_root: Path,
    file_topology_root: Path,
    input_locks_root: Path,
    snapshots_root: Path,
    materializations_root: Path,
    schema_inventories_root: Path,
    authority_root: Path,
    staging_root: Path,
    runtime_root: Path,
    code_commit: str,
    operation_id: str,
    clock: Callable[[], str] = _now,
    fail_after_occurrences: int | None = None,
) -> Path:
    try:
        validate_token(operation_id, field="operation_id")
        validate_commit(code_commit, field="code_commit")
        validate_sha256(
            expected_contract_manifest_sha256,
            field="expected_contract_manifest_sha256",
        )
    except ValueError as exc:
        raise RealDiscoveryError(
            "authority_operation_binding_invalid",
            "WP-20 operation ID、commit 或 Manifest 无效",
        ) from exc
    contract_path = resolve_safe_path(
        contract_artifact,
        code="authority_contract_unsafe",
        public_message="WP-20 Production Contract 路径不安全",
    )
    runtime_candidate = Path(runtime_root)
    runtime_candidate.mkdir(parents=True, exist_ok=True)
    runtime = resolve_safe_path(
        runtime_candidate,
        code="authority_runtime_unsafe",
        public_message="WP-20 runtime 路径不安全",
    )
    operation_runtime = runtime / operation_id
    operation_runtime.mkdir(exist_ok=True)
    operation_runtime = resolve_safe_path(
        operation_runtime,
        code="authority_runtime_unsafe",
        public_message="WP-20 operation runtime 路径不安全",
    )
    for name in ("stdout.log", "stderr.log"):
        (operation_runtime / name).touch(exist_ok=True)
    status_path = operation_runtime / "status.json"
    started_at = clock()
    completed_occurrences = 0
    completed_media = 0
    with _OperationLock(runtime / "authority-import.lock"):
        _write_status(
            status_path,
            operation_id=operation_id,
            state="running",
            contract_id=contract_path.name,
            contract_manifest_sha256=expected_contract_manifest_sha256,
            code_commit=code_commit,
            started_at=started_at,
            phase="binding",
            completed_occurrences=0,
            completed_media=0,
            artifact_id=None,
            manifest_sha256=None,
            error_code=None,
        )
        try:
            context = _load_source_context(
                contract_path,
                expected_contract_manifest_sha256=(
                    expected_contract_manifest_sha256
                ),
                native_maps_root=native_maps_root,
                media_characterizations_root=media_characterizations_root,
                media_censuses_root=media_censuses_root,
                file_topology_root=file_topology_root,
                input_locks_root=input_locks_root,
                snapshots_root=snapshots_root,
                materializations_root=materializations_root,
                schema_inventories_root=schema_inventories_root,
            )
            authority_id = _authority_id(
                contract_path.name,
                expected_contract_manifest_sha256,
                code_commit,
                operation_id,
            )
            run_id = _run_id(authority_id)
            derived = prepare_derived_root(
                authority_root,
                forbidden_roots=(
                    contract_path,
                    context["snapshot"],
                    context["materialization"],
                ),
            )
            stages = prepare_derived_root(
                staging_root,
                forbidden_roots=(
                    contract_path,
                    context["snapshot"],
                    context["materialization"],
                    derived,
                ),
            )
            destination = derived / authority_id
            if os.path.lexists(destination):
                raise RealDiscoveryError(
                    "authority_exists",
                    "相同 exact binding 的 WP-20 Authority Store 已存在",
                )
            staging = stages / operation_id
            if os.path.lexists(staging):
                raise RealDiscoveryError(
                    "authority_staging_exists",
                    "WP-20 operation staging 已存在",
                )
            staging.mkdir()
            staging = resolve_safe_path(
                staging,
                code="authority_staging_unsafe",
                public_message="WP-20 staging 路径不安全",
            )
            store = ArchiveStore(
                staging / "archive.db",
                staging / "objects",
            )

            def media_progress(completed: int) -> None:
                nonlocal completed_media
                completed_media = completed
                _write_status(
                    status_path,
                    operation_id=operation_id,
                    state="running",
                    contract_id=contract_path.name,
                    contract_manifest_sha256=(
                        expected_contract_manifest_sha256
                    ),
                    code_commit=code_commit,
                    started_at=started_at,
                    phase="media_cas",
                    completed_occurrences=0,
                    completed_media=completed,
                    artifact_id=authority_id,
                    manifest_sha256=None,
                    error_code=None,
                )

            prepared_media = _prepare_media_cas(
                context, store, progress=media_progress
            )
            expected_database_rows = sum(
                int(row["row_count"])
                for row in context["table_rows"]
                if row["outcome"] == "normalized"
            )
            expected_count = expected_database_rows + len(
                context["retention_rows"]
            )
            connection = store.connect()
            connection.execute("PRAGMA locking_mode=EXCLUSIVE")
            connection.execute("PRAGMA cache_size=-262144")
            try:
                connection.execute("BEGIN IMMEDIATE")
                _insert_provenance(
                    connection,
                    context=context,
                    run_id=run_id,
                    code_commit=code_commit,
                    started_at=started_at,
                    expected_count=expected_count,
                )
                scope_count, excluded_scope_count = _insert_scope_units(
                    connection, context
                )

                def row_progress(completed: int) -> None:
                    nonlocal completed_occurrences
                    completed_occurrences = completed
                    _write_status(
                        status_path,
                        operation_id=operation_id,
                        state="running",
                        contract_id=contract_path.name,
                        contract_manifest_sha256=(
                            expected_contract_manifest_sha256
                        ),
                        code_commit=code_commit,
                        started_at=started_at,
                        phase="database_occurrences",
                        completed_occurrences=completed,
                        completed_media=len(prepared_media),
                        artifact_id=authority_id,
                        manifest_sha256=None,
                        error_code=None,
                    )

                counts = _insert_database_occurrences(
                    connection,
                    context=context,
                    store=store,
                    run_id=run_id,
                    fail_after_occurrences=fail_after_occurrences,
                    progress=row_progress,
                )
                counts.update(
                    _insert_media_occurrences(
                        connection,
                        context=context,
                        prepared=prepared_media,
                        run_id=run_id,
                    )
                )
                if (
                    sum(counts.values()) != expected_count
                    or counts.get("missing", 0)
                    or counts.get("failed", 0)
                ):
                    raise RealDiscoveryError(
                        "authority_coverage_not_closed",
                        "WP-20 source-object coverage 未闭合",
                    )
                normalized = counts.get("normalized", 0)
                opaque = counts.get("opaque", 0)
                excluded = counts.get("excluded", 0)
                connection.execute(
                    """
                    INSERT INTO coverage_assertions(
                        run_id,expected_count,normalized_count,opaque_count,
                        excluded_count,missing_count,failed_count,
                        scope_unit_count,excluded_scope_unit_count,
                        source_object_coverage_complete,
                        media_cas_coverage_complete
                    ) VALUES (?, ?, ?, ?, ?, 0, 0, ?, ?, 1, 1)
                    """,
                    (
                        run_id,
                        expected_count,
                        normalized,
                        opaque,
                        excluded,
                        scope_count,
                        excluded_scope_count,
                    ),
                )
                completed_at = clock()
                connection.execute(
                    """
                    UPDATE import_runs
                    SET status='complete',completed_at=?,item_count=?,
                        normalized_count=?,opaque_count=?,excluded_count=?,
                        missing_count=0,failed_count=0
                    WHERE run_id=?
                    """,
                    (
                        completed_at,
                        expected_count,
                        normalized,
                        opaque,
                        excluded,
                        run_id,
                    ),
                )
                connection.execute(
                    """
                    INSERT INTO static_checkpoints(
                        production_contract_id,checkpoint_kind,cursor_json,
                        committed_run_id,updated_at
                    ) VALUES (?, ?, NULL, ?, ?)
                    """,
                    (
                        contract_path.name,
                        CHECKPOINT_KIND,
                        run_id,
                        completed_at,
                    ),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
            finally:
                connection.close()

            summary = _database_summary(
                store.database,
                store.cas.root,
                verify_payload_hashes=False,
                manifest_records=None,
            )
            report = _report(
                authority_id=authority_id,
                operation_id=operation_id,
                summary=summary,
                archive_database_bytes=store.database.stat().st_size,
            )
            write_json(staging / "authority-report.json", report)
            manifest_sha256 = build_and_verify_staging_manifest(staging)
            published = publish_staging_directory(
                staging,
                destination,
                manifest_sha256=manifest_sha256,
            )
            _write_status(
                status_path,
                operation_id=operation_id,
                state="published_pending_independent_verifier",
                contract_id=contract_path.name,
                contract_manifest_sha256=(
                    expected_contract_manifest_sha256
                ),
                code_commit=code_commit,
                started_at=started_at,
                phase="published",
                completed_occurrences=expected_count,
                completed_media=len(prepared_media),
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
                contract_id=contract_path.name,
                contract_manifest_sha256=(
                    expected_contract_manifest_sha256
                ),
                code_commit=code_commit,
                started_at=started_at,
                phase="failed",
                completed_occurrences=completed_occurrences,
                completed_media=completed_media,
                artifact_id=None,
                manifest_sha256=None,
                error_code=str(
                    getattr(exc, "code", "unclassified_error")
                ),
            )
            raise


def verify_authority_store(artifact: Path) -> dict[str, Any]:
    root, manifest_sha256, records = verified_artifact(artifact)
    if not KNOWN_PAYLOAD_FILES.issubset(records):
        raise RealDiscoveryError(
            "authority_artifact_scope_invalid",
            "WP-20 Authority Store 文件范围无效",
        )
    if any(
        path not in KNOWN_PAYLOAD_FILES
        and not path.startswith("objects/sha256/")
        for path in records
    ):
        raise RealDiscoveryError(
            "authority_artifact_scope_invalid",
            "WP-20 Authority Store 包含未允许文件",
        )
    report, _ = read_manifest_bound_canonical_json(
        root / "authority-report.json",
        records["authority-report.json"],
        code="authority_report_invalid",
        public_message="WP-20 Authority Store report 无效",
    )
    if (
        not isinstance(report, dict)
        or report.get("artifact_id") != root.name
        or report.get("import_contract_version")
        != IMPORT_CONTRACT_VERSION
        or report.get("verifier_version") != VERIFIER_VERSION
        or report.get("video_content_retained") is not False
        or report.get("semantic_interpretation")
        != "neutral_candidates_only"
        or report.get("source_object_coverage_complete") is not True
        or report.get("media_cas_coverage_complete") is not True
    ):
        raise RealDiscoveryError(
            "authority_report_binding_invalid",
            "WP-20 Authority Store report 绑定无效",
        )
    expected_id = _authority_id(
        report["production_contract_id"],
        report["production_contract_manifest_sha256"],
        report["code_commit"],
        report["operation_id"],
    )
    if expected_id != root.name:
        raise RealDiscoveryError(
            "authority_identity_invalid",
            "WP-20 Authority Store ID 绑定无效",
        )
    summary = _database_summary(
        root / "archive.db",
        root / "objects",
        verify_payload_hashes=True,
        manifest_records=records,
    )
    rebuilt = _report(
        authority_id=root.name,
        operation_id=report["operation_id"],
        summary=summary,
        archive_database_bytes=records["archive.db"]["size"],
    )
    if rebuilt != report:
        raise RealDiscoveryError(
            "authority_report_mismatch",
            "WP-20 Authority Store report 独立重算失败",
        )
    final_root, final_hash, final_records = _verified_metadata_artifact(root)
    if (
        final_root != root
        or final_hash != manifest_sha256
        or final_records != records
    ):
        raise RealDiscoveryError(
            "authority_changed",
            "WP-20 Authority Store 在验证期间变化",
        )
    return {
        "artifact_kind": "authority-store",
        "artifact_id": root.name,
        "manifest_sha256": manifest_sha256,
        "production_contract_id": report["production_contract_id"],
        "production_contract_manifest_sha256": report[
            "production_contract_manifest_sha256"
        ],
        "expected_count": report["expected_count"],
        "database_occurrence_count": report[
            "database_occurrence_count"
        ],
        "media_occurrence_count": report["media_occurrence_count"],
        "outcome_counts": report["outcome_counts"],
        "media_outcome_counts": report["media_outcome_counts"],
        "media_outcome_bytes": report["media_outcome_bytes"],
        "cas_unique_object_count": report["cas_unique_object_count"],
        "cas_unique_bytes": report["cas_unique_bytes"],
        "cas_reference_count": report["cas_reference_count"],
        "cas_ref_kind_counts": report["cas_ref_kind_counts"],
        "checkpoint_kind": report["checkpoint_kind"],
        "cursor": None,
        "source_object_coverage_complete": True,
        "media_cas_coverage_complete": True,
        "semantic_interpretation": "neutral_candidates_only",
        "verifier_conclusion": "success",
    }


def mark_authority_store_verified(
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
        write_json(status_path, status)
        return

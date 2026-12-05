"""Count-only topology gate for the official backup E2 text-first path."""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import stat
from pathlib import Path
from typing import Any, Callable, Sequence

from sqlcipher3 import dbapi2 as sqlcipher

from wechat_archive.analysis.real_artifact import (
    RealDiscoveryError,
    build_and_verify_staging_manifest,
    canonical_json,
    parse_canonical_json,
    publish_staging_directory,
    read_manifest_bound_canonical_json,
    verified_artifact,
    verify_staging_manifest,
    write_json,
)
from wechat_archive.capture.manifest import CaptureError, is_reparse_point
from wechat_archive.experiments.official_backup_e1 import (
    MAX_TEXT_CIPHERTEXT_BYTES,
    OfficialBackupE1Error,
    _bind_e1_inputs,
    _count_conflicting_heavy_operations,
    _require_no_heavy_operation,
)
from wechat_archive.experiments.official_backup_e1_d1 import (
    PUBLIC_REPORT_NAME as D1_PUBLIC_REPORT_NAME,
    OfficialBackupE1D1Error,
    _QueryBudget,
    _clear_budget,
    _install_budget,
    _open_aggregate_database,
    _remove_publication_controls,
    _run_integrity_checks,
    _safe_oracle_output_root,
    verify_published_official_backup_e1_locator_oracle,
)
from wechat_archive.experiments.official_backup_e2 import (
    MAX_CONTAINER_NAME_LENGTH,
)
from wechat_archive.experiments.official_backup_key import (
    INTAKE_ID_PATTERN,
    SOURCE_ID_PATTERN,
    MutableSecret,
    OfficialBackupKeyError,
    _GlobalObservationLock,
    _reject_sensitive_output,
    _validate_code_commit,
    _validate_hash,
    _validate_id,
)
from wechat_archive.experiments.official_backup_secure import (
    KEYRING_ID_PATTERN,
    PROFILE,
    SCHEMA_ID_PATTERN,
    OfficialBackupSecureError,
    _finish_operation,
    _operation_directory,
)
from wechat_archive.security.keyring import KeyringError
from wechat_archive.sources.official_backup import (
    OfficialBackupError,
    _probe_conflicting_lock,
)


SOURCE_TYPE = "official_backup"
ARTIFACT_KIND = "official_backup_e2_locator_topology"
TOPOLOGY_ID_PATTERN = re.compile(
    r"^official-backup-e2-locator-topology-"
    r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}$"
)
D1_ID_PATTERN = re.compile(
    r"^official-backup-e1-locator-oracle-"
    r"[A-Za-z0-9][A-Za-z0-9._-]{0,103}$"
)
OPERATION_ID_PATTERN = re.compile(
    r"^wp31-e2-d2-[A-Za-z0-9][A-Za-z0-9._-]{0,96}$"
)
PUBLIC_REPORT_NAME = "locator-topology-report.json"
QUERY_CONTRACT_ID = "e2_locator_topology_aggregate_v1"
QUERY_PROGRESS_GRANULARITY = 1_000
QUERY_VM_STEP_BUDGET = 100_000_000
QUERY_WALL_CLOCK_SECONDS = 120
SQLITE_MAX_INTEGER = (1 << 63) - 1

AGGREGATE_FIELDS = (
    "all_row_count",
    "metadata_valid_row_count",
    "strict_container_row_count",
    "distinct_extent_count",
    "duplicate_extent_group_count",
    "duplicate_extent_extra_row_count",
    "selected_extent_alias_count",
    "selected_extent_nonidentical_overlap_count",
)
DECISION_STATUS_ALLOWLIST = {
    "resolved_conditional",
    "unresolved_no_go",
}
CONCLUSION_ALLOWLIST = {
    "no_strict_extent_candidate",
    "selected_extent_candidate_closed",
    "selected_extent_overlap_detected",
}

LOCATOR_TOPOLOGY_AGGREGATE_SQL = """
WITH metadata_valid AS MATERIALIZED (
    SELECT ms.FilePath, ms.OffSet, ms.Length
    FROM MsgSegments AS ms
    WHERE typeof(ms.OffSet) = 'integer'
      AND typeof(ms.Length) = 'integer'
      AND typeof(ms.FilePath) = 'text'
      AND ms.OffSet >= 0
      AND ms.Length BETWEEN 16 AND ?
      AND (ms.Length % 16) = 0
      AND ms.OffSet <= ? - ms.Length
),
strict_rows AS MATERIALIZED (
    SELECT FilePath, OffSet, Length
    FROM metadata_valid
    WHERE instr(FilePath, char(0)) = 0
      AND length(FilePath) BETWEEN 10 AND ?
      AND substr(FilePath, 1, 4) = 'BAK_'
      AND substr(FilePath, -5) = '_TEXT'
      AND substr(FilePath, 5, length(FilePath) - 9) <> ''
      AND substr(FilePath, 5, length(FilePath) - 9)
          NOT GLOB '*[^0-9]*'
),
extent_groups AS MATERIALIZED (
    SELECT FilePath, OffSet, Length, COUNT(*) AS alias_count
    FROM strict_rows
    GROUP BY FilePath, OffSet, Length
),
selected AS MATERIALIZED (
    SELECT FilePath, OffSet, Length, alias_count
    FROM extent_groups
    ORDER BY Length, FilePath COLLATE BINARY, OffSet
    LIMIT 1
)
SELECT
    (SELECT COUNT(*) FROM MsgSegments) AS all_row_count,
    (SELECT COUNT(*) FROM metadata_valid) AS metadata_valid_row_count,
    (SELECT COUNT(*) FROM strict_rows) AS strict_container_row_count,
    (SELECT COUNT(*) FROM extent_groups) AS distinct_extent_count,
    (
        SELECT COUNT(*) FROM extent_groups WHERE alias_count > 1
    ) AS duplicate_extent_group_count,
    COALESCE(
        (
            SELECT SUM(alias_count - 1)
            FROM extent_groups
            WHERE alias_count > 1
        ),
        0
    ) AS duplicate_extent_extra_row_count,
    COALESCE(
        (SELECT alias_count FROM selected),
        0
    ) AS selected_extent_alias_count,
    (
        SELECT COUNT(*)
        FROM extent_groups AS candidate
        CROSS JOIN selected
        WHERE candidate.FilePath = selected.FilePath
          AND NOT (
              candidate.OffSet = selected.OffSet
              AND candidate.Length = selected.Length
          )
          AND candidate.OffSet < selected.OffSet + selected.Length
          AND selected.OffSet < candidate.OffSet + candidate.Length
    ) AS selected_extent_nonidentical_overlap_count
""".strip()
QUERY_CONTRACT_SHA256 = hashlib.sha256(
    LOCATOR_TOPOLOGY_AGGREGATE_SQL.encode("utf-8")
).hexdigest()


class OfficialBackupE2D2Error(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


def _convert_error(
    exc: Exception,
    *,
    code: str,
    public_message: str,
) -> OfficialBackupE2D2Error:
    return OfficialBackupE2D2Error(code, public_message)


def _validate_topology_id(value: str) -> str:
    return _validate_id(value, TOPOLOGY_ID_PATTERN, "topology_id")


def _validate_d1_id(value: str) -> str:
    return _validate_id(value, D1_ID_PATTERN, "d1_id")


def _validate_operation_id(value: str) -> str:
    return _validate_id(value, OPERATION_ID_PATTERN, "operation_id")


def _read_single_aggregate_row(connection: Any) -> dict[str, int]:
    budget = _QueryBudget(
        vm_step_budget=QUERY_VM_STEP_BUDGET,
        wall_clock_seconds=QUERY_WALL_CLOCK_SECONDS,
    )
    try:
        _install_budget(
            connection,
            budget,
            error_code="query_budget_unavailable",
            public_message="official backup E2-D2 查询预算不可用",
        )
        cursor = connection.execute(
            LOCATOR_TOPOLOGY_AGGREGATE_SQL,
            (
                MAX_TEXT_CIPHERTEXT_BYTES,
                SQLITE_MAX_INTEGER,
                MAX_CONTAINER_NAME_LENGTH,
            ),
        )
        row = cursor.fetchone()
        extra = cursor.fetchone()
        description = tuple(
            item[0] for item in (cursor.description or ())
        )
    except (
        OfficialBackupE1D1Error,
        sqlcipher.DatabaseError,
        sqlite3.DatabaseError,
    ) as exc:
        if budget.exceeded:
            raise _convert_error(
                exc,
                code="query_budget_exceeded",
                public_message=(
                    "official backup E2-D2 聚合查询超过固定预算"
                ),
            ) from exc
        raise _convert_error(
            exc,
            code=getattr(exc, "code", "aggregate_query_failed"),
            public_message="official backup E2-D2 聚合查询失败",
        ) from exc
    finally:
        try:
            _clear_budget(connection)
        except OfficialBackupE1D1Error as exc:
            raise _convert_error(
                exc,
                code="query_budget_cleanup_failed",
                public_message=(
                    "official backup E2-D2 查询预算清理失败"
                ),
            ) from exc
    if (
        row is None
        or extra is not None
        or description != AGGREGATE_FIELDS
        or len(row) != len(AGGREGATE_FIELDS)
    ):
        raise OfficialBackupE2D2Error(
            "aggregate_result_shape_invalid",
            "official backup E2-D2 聚合结果形状无效",
        )
    result: dict[str, int] = {}
    for field, value in zip(AGGREGATE_FIELDS, row, strict=True):
        if (
            type(value) is not int
            or value < 0
            or value > SQLITE_MAX_INTEGER
        ):
            raise OfficialBackupE2D2Error(
                "aggregate_result_value_invalid",
                "official backup E2-D2 聚合结果值无效",
            )
        result[field] = value
    return _validate_aggregate_invariants(result)


def _validate_aggregate_invariants(
    aggregates: Any,
) -> dict[str, int]:
    if (
        not isinstance(aggregates, dict)
        or set(aggregates) != set(AGGREGATE_FIELDS)
    ):
        raise OfficialBackupE2D2Error(
            "aggregate_fields_invalid",
            "official backup E2-D2 聚合字段无效",
        )
    for value in aggregates.values():
        if (
            type(value) is not int
            or value < 0
            or value > SQLITE_MAX_INTEGER
        ):
            raise OfficialBackupE2D2Error(
                "aggregate_result_value_invalid",
                "official backup E2-D2 聚合结果值无效",
            )
    all_rows = aggregates["all_row_count"]
    metadata = aggregates["metadata_valid_row_count"]
    strict = aggregates["strict_container_row_count"]
    distinct = aggregates["distinct_extent_count"]
    duplicate_groups = aggregates["duplicate_extent_group_count"]
    duplicate_extra = aggregates["duplicate_extent_extra_row_count"]
    selected_aliases = aggregates["selected_extent_alias_count"]
    overlaps = aggregates[
        "selected_extent_nonidentical_overlap_count"
    ]
    if (
        metadata > all_rows
        or strict > metadata
        or distinct > strict
        or duplicate_groups > distinct
        or duplicate_extra != strict - distinct
        or (duplicate_groups == 0) != (duplicate_extra == 0)
        or duplicate_groups > duplicate_extra
        or (
            distinct == 0
            and (selected_aliases != 0 or overlaps != 0)
        )
        or (
            distinct > 0
            and (
                selected_aliases < 1
                or selected_aliases > strict
                or selected_aliases - 1 > duplicate_extra
                or overlaps > distinct - 1
            )
        )
    ):
        raise OfficialBackupE2D2Error(
            "aggregate_invariants_invalid",
            "official backup E2-D2 聚合计数不闭合",
        )
    return aggregates


def _diagnose(aggregates: dict[str, int]) -> dict[str, str]:
    aggregates = _validate_aggregate_invariants(aggregates)
    if aggregates["distinct_extent_count"] == 0:
        result = {
            "decision_status": "unresolved_no_go",
            "conclusion": "no_strict_extent_candidate",
        }
    elif (
        aggregates[
            "selected_extent_nonidentical_overlap_count"
        ]
        > 0
    ):
        result = {
            "decision_status": "unresolved_no_go",
            "conclusion": "selected_extent_overlap_detected",
        }
    else:
        result = {
            "decision_status": "resolved_conditional",
            "conclusion": "selected_extent_candidate_closed",
        }
    if (
        result["decision_status"] not in DECISION_STATUS_ALLOWLIST
        or result["conclusion"] not in CONCLUSION_ALLOWLIST
    ):
        raise OfficialBackupE2D2Error(
            "diagnosis_invalid",
            "official backup E2-D2 结论无效",
        )
    return result


def run_e2_locator_topology_aggregate(
    connection: Any,
) -> dict[str, Any]:
    try:
        _run_integrity_checks(connection)
    except OfficialBackupE1D1Error as exc:
        raise _convert_error(
            exc,
            code=getattr(exc, "code", "integrity_query_failed"),
            public_message=(
                "official backup E2-D2 私有数据库完整性检查失败"
            ),
        ) from exc
    aggregates = _read_single_aggregate_row(connection)
    return {"aggregates": aggregates, **_diagnose(aggregates)}


def _coverage() -> dict[str, Any]:
    return {
        "backupfiles_payload_read": False,
        "backupfiles_source_accessed": False,
        "business_rows_aggregated": True,
        "chat_body_read": False,
        "existing_official_keyring_used": True,
        "full_backup_snapshot_verified": False,
        "key_reacquired": False,
        "locator_values_returned": False,
        "log_payload_read": False,
        "media_payload_read": False,
        "offset_values_returned": False,
        "path_values_returned": False,
        "plaintext_database_exported": False,
        "process_memory_read": False,
        "raw_identifiers_returned": False,
        "raw_rows_exported": False,
        "row_values_persisted": False,
        "row_values_returned": False,
        "schema_requeried": False,
        "semantic_interpretation": "metadata_topology_counts_only",
        "source_stability": "not_applicable",
        "text_payload_read": False,
    }


def _load_bound_d1_report(
    d1_root: Path,
    *,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    schema_manifest_sha256: str,
    d1_id: str,
    d1_manifest_sha256: str,
) -> dict[str, Any]:
    verify_published_official_backup_e1_locator_oracle(
        d1_root,
        expected_source_id=source_id,
        expected_intake_id=intake_id,
        expected_intake_manifest_sha256=intake_manifest_sha256,
        expected_keyring_id=keyring_id,
        expected_schema_id=schema_id,
        expected_schema_manifest_sha256=schema_manifest_sha256,
        expected_oracle_id=d1_id,
        expected_manifest_sha256=d1_manifest_sha256,
    )
    try:
        root, manifest_sha256, records = verified_artifact(d1_root)
        if manifest_sha256 != d1_manifest_sha256:
            raise OSError("D1 manifest mismatch")
        report, _ = read_manifest_bound_canonical_json(
            root / D1_PUBLIC_REPORT_NAME,
            records[D1_PUBLIC_REPORT_NAME],
            code="d1_report_invalid",
            public_message="official backup E2-D2 D1 report 无效",
        )
    except (KeyError, OSError, RealDiscoveryError) as exc:
        raise _convert_error(
            exc,
            code="d1_artifact_invalid",
            public_message="official backup E2-D2 D1 artifact 无效",
        ) from exc
    return report


def _build_report(
    *,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    schema_manifest_sha256: str,
    d1_id: str,
    d1_manifest_sha256: str,
    d1_query_contract_sha256: str,
    topology_id: str,
    creator_operation_id: str,
    code_commit: str,
    aggregates: dict[str, int],
    d1_all_row_count: int,
) -> dict[str, Any]:
    aggregates = _validate_aggregate_invariants(dict(aggregates))
    if aggregates["all_row_count"] != d1_all_row_count:
        raise OfficialBackupE2D2Error(
            "d1_row_universe_mismatch",
            "official backup E2-D2 与 D1 行宇宙不一致",
        )
    diagnosis = _diagnose(aggregates)
    report = {
        "aggregates": aggregates,
        "artifact_kind": ARTIFACT_KIND,
        "bindings": {
            "d1_artifact_id": d1_id,
            "d1_manifest_sha256": d1_manifest_sha256,
            "d1_query_contract_sha256": d1_query_contract_sha256,
            "creator_operation_id": creator_operation_id,
            "intake_artifact_id": intake_id,
            "intake_manifest_sha256": intake_manifest_sha256,
            "keyring_id": keyring_id,
            "schema_artifact_id": schema_id,
            "schema_manifest_sha256": schema_manifest_sha256,
            "source_id": source_id,
        },
        "code_commit": code_commit,
        "conclusion": diagnosis["conclusion"],
        "count_invariants_closed": True,
        "coverage": _coverage(),
        "d1_row_universe_match": True,
        "decision_status": diagnosis["decision_status"],
        "integrity": {
            "cipher_integrity_check": "success",
            "historical_profile": PROFILE,
            "private_triplet_copy_verified": True,
            "query_only": True,
            "sqlite_hard_heap_limit_bytes": 512 * 1024 * 1024,
            "sqlite_integrity_check": "ok",
            "temp_store": "memory",
        },
        "query_contract": {
            "id": QUERY_CONTRACT_ID,
            "locator_values_returned": False,
            "maximum_text_ciphertext_bytes": (
                MAX_TEXT_CIPHERTEXT_BYTES
            ),
            "result_shape": (
                "single_row_nonnegative_integer_counts_only"
            ),
            "sql_sha256": QUERY_CONTRACT_SHA256,
            "statement_count": 1,
            "vm_step_budget": QUERY_VM_STEP_BUDGET,
            "wall_clock_seconds": QUERY_WALL_CLOCK_SECONDS,
        },
        "schema_version": 1,
        "source_type": SOURCE_TYPE,
        "topology_artifact_id": topology_id,
    }
    return _validate_report(
        report,
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_id=keyring_id,
        schema_id=schema_id,
        schema_manifest_sha256=schema_manifest_sha256,
        d1_id=d1_id,
        d1_manifest_sha256=d1_manifest_sha256,
        d1_query_contract_sha256=d1_query_contract_sha256,
        topology_id=topology_id,
        creator_operation_id=creator_operation_id,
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
    d1_id: str,
    d1_manifest_sha256: str,
    d1_query_contract_sha256: str,
    topology_id: str,
    creator_operation_id: str,
) -> dict[str, Any]:
    try:
        d1_query_contract_sha256 = _validate_hash(
            d1_query_contract_sha256,
            "d1_query_contract_sha256",
        )
    except (OfficialBackupKeyError, TypeError) as exc:
        raise _convert_error(
            exc,
            code="topology_report_binding_invalid",
            public_message="official backup E2-D2 report 绑定无效",
        ) from exc
    expected = {
        "aggregates",
        "artifact_kind",
        "bindings",
        "code_commit",
        "conclusion",
        "count_invariants_closed",
        "coverage",
        "d1_row_universe_match",
        "decision_status",
        "integrity",
        "query_contract",
        "schema_version",
        "source_type",
        "topology_artifact_id",
    }
    if not isinstance(report, dict) or set(report) != expected:
        raise OfficialBackupE2D2Error(
            "topology_report_invalid",
            "official backup E2-D2 report 字段无效",
        )
    if (
        report["schema_version"] != 1
        or report["artifact_kind"] != ARTIFACT_KIND
        or report["source_type"] != SOURCE_TYPE
        or report["topology_artifact_id"] != topology_id
    ):
        raise OfficialBackupE2D2Error(
            "topology_report_binding_invalid",
            "official backup E2-D2 report 绑定无效",
        )
    _validate_code_commit(report["code_commit"])
    if report["bindings"] != {
        "creator_operation_id": creator_operation_id,
        "d1_artifact_id": d1_id,
        "d1_manifest_sha256": d1_manifest_sha256,
        "d1_query_contract_sha256": d1_query_contract_sha256,
        "intake_artifact_id": intake_id,
        "intake_manifest_sha256": intake_manifest_sha256,
        "keyring_id": keyring_id,
        "schema_artifact_id": schema_id,
        "schema_manifest_sha256": schema_manifest_sha256,
        "source_id": source_id,
    }:
        raise OfficialBackupE2D2Error(
            "topology_report_binding_invalid",
            "official backup E2-D2 report 输入绑定无效",
        )
    if (
        report["coverage"] != _coverage()
        or report["count_invariants_closed"] is not True
        or report["d1_row_universe_match"] is not True
    ):
        raise OfficialBackupE2D2Error(
            "topology_report_claim_invalid",
            "official backup E2-D2 report 声明无效",
        )
    if report["integrity"] != {
        "cipher_integrity_check": "success",
        "historical_profile": PROFILE,
        "private_triplet_copy_verified": True,
        "query_only": True,
        "sqlite_hard_heap_limit_bytes": 512 * 1024 * 1024,
        "sqlite_integrity_check": "ok",
        "temp_store": "memory",
    }:
        raise OfficialBackupE2D2Error(
            "topology_integrity_invalid",
            "official backup E2-D2 integrity 声明无效",
        )
    if report["query_contract"] != {
        "id": QUERY_CONTRACT_ID,
        "locator_values_returned": False,
        "maximum_text_ciphertext_bytes": MAX_TEXT_CIPHERTEXT_BYTES,
        "result_shape": "single_row_nonnegative_integer_counts_only",
        "sql_sha256": QUERY_CONTRACT_SHA256,
        "statement_count": 1,
        "vm_step_budget": QUERY_VM_STEP_BUDGET,
        "wall_clock_seconds": QUERY_WALL_CLOCK_SECONDS,
    }:
        raise OfficialBackupE2D2Error(
            "query_contract_invalid",
            "official backup E2-D2 query contract 无效",
        )
    aggregates = _validate_aggregate_invariants(report["aggregates"])
    diagnosis = _diagnose(aggregates)
    if (
        report["decision_status"] != diagnosis["decision_status"]
        or report["conclusion"] != diagnosis["conclusion"]
    ):
        raise OfficialBackupE2D2Error(
            "diagnosis_invalid",
            "official backup E2-D2 结论声明无效",
        )
    try:
        _reject_sensitive_output(report)
    except OfficialBackupKeyError as exc:
        raise _convert_error(
            exc,
            code="sensitive_output",
            public_message="official backup E2-D2 输出包含敏感内容",
        ) from exc
    return report


def _validate_inputs(
    *,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    schema_manifest_sha256: str,
    d1_id: str,
    d1_manifest_sha256: str,
    topology_id: str,
    operation_id: str,
    code_commit: str,
) -> tuple[str, ...]:
    return (
        _validate_id(source_id, SOURCE_ID_PATTERN, "source_id"),
        _validate_id(intake_id, INTAKE_ID_PATTERN, "intake_id"),
        _validate_hash(
            intake_manifest_sha256,
            "intake_manifest_sha256",
        ),
        _validate_id(keyring_id, KEYRING_ID_PATTERN, "keyring_id"),
        _validate_id(schema_id, SCHEMA_ID_PATTERN, "schema_id"),
        _validate_hash(
            schema_manifest_sha256,
            "schema_manifest_sha256",
        ),
        _validate_d1_id(d1_id),
        _validate_hash(d1_manifest_sha256, "d1_manifest_sha256"),
        _validate_topology_id(topology_id),
        _validate_operation_id(operation_id),
        _validate_code_commit(code_commit),
    )


def _run_bound_analysis(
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
    d1_root: Path,
    d1_id: str,
    d1_manifest_sha256: str,
    scratch: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    try:
        d1_report = _load_bound_d1_report(
            d1_root,
            source_id=source_id,
            intake_id=intake_id,
            intake_manifest_sha256=intake_manifest_sha256,
            keyring_id=keyring_id,
            schema_id=schema_id,
            schema_manifest_sha256=schema_manifest_sha256,
            d1_id=d1_id,
            d1_manifest_sha256=d1_manifest_sha256,
        )
    except OfficialBackupE1D1Error as exc:
        raise _convert_error(
            exc,
            code=getattr(exc, "code", "d1_artifact_invalid"),
            public_message="official backup E2-D2 D1 artifact 无效",
        ) from exc
    key: MutableSecret | None = None
    connection: Any = None
    try:
        _, key = _bind_e1_inputs(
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
        connection = _open_aggregate_database(
            scratch / "Backup.db",
            key,
        )
        return run_e2_locator_topology_aggregate(connection), d1_report
    except OfficialBackupE1D1Error as exc:
        raise _convert_error(
            exc,
            code=getattr(exc, "code", "aggregate_database_open_failed"),
            public_message=(
                "official backup E2-D2 无法读取已绑定的私有 Backup.db"
            ),
        ) from exc
    finally:
        try:
            if connection is not None:
                connection.close()
        finally:
            if key is not None:
                key.clear()


def _create_report_from_analysis(
    *,
    analysis: dict[str, Any],
    d1_report: dict[str, Any],
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    schema_manifest_sha256: str,
    d1_id: str,
    d1_manifest_sha256: str,
    topology_id: str,
    creator_operation_id: str,
    code_commit: str,
) -> dict[str, Any]:
    try:
        d1_query_hash = d1_report["query_contract"]["sql_sha256"]
        d1_all_rows = d1_report["aggregates"]["primary_text"][
            "p00_all"
        ]
    except (KeyError, TypeError) as exc:
        raise _convert_error(
            exc,
            code="d1_report_invalid",
            public_message="official backup E2-D2 D1 report 无效",
        ) from exc
    return _build_report(
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_id=keyring_id,
        schema_id=schema_id,
        schema_manifest_sha256=schema_manifest_sha256,
        d1_id=d1_id,
        d1_manifest_sha256=d1_manifest_sha256,
        d1_query_contract_sha256=d1_query_hash,
        topology_id=topology_id,
        creator_operation_id=creator_operation_id,
        code_commit=code_commit,
        aggregates=analysis["aggregates"],
        d1_all_row_count=d1_all_rows,
    )


def _safe_output(
    output_root: Path,
    *,
    intake_root: Path,
    schema_root: Path,
    keyring_path: Path,
    d1_root: Path,
    operation_id: str,
    topology_id: str,
    forbidden_output_roots: Sequence[Path],
) -> Path:
    try:
        return _safe_oracle_output_root(
            output_root,
            intake_root=intake_root,
            schema_root=schema_root,
            keyring_path=keyring_path,
            operation_id=operation_id,
            oracle_id=topology_id,
            forbidden_output_roots=(
                d1_root,
                *forbidden_output_roots,
            ),
        )
    except OfficialBackupE1D1Error as exc:
        raise _convert_error(
            exc,
            code=getattr(exc, "code", "output_root_unsafe"),
            public_message="official backup E2-D2 output root 不安全",
        ) from exc


def create_official_backup_e2_locator_topology(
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
    d1_root: Path,
    d1_id: str,
    d1_manifest_sha256: str,
    topology_id: str,
    operation_id: str,
    code_commit: str,
    heavy_operation_counter: Callable[
        [], int
    ] = _count_conflicting_heavy_operations,
    conflicting_lock_paths: Sequence[Path] = (),
    forbidden_output_roots: Sequence[Path] = (),
) -> dict[str, Any]:
    (
        source_id,
        intake_id,
        intake_manifest_sha256,
        keyring_id,
        schema_id,
        schema_manifest_sha256,
        d1_id,
        d1_manifest_sha256,
        topology_id,
        operation_id,
        code_commit,
    ) = _validate_inputs(
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_id=keyring_id,
        schema_id=schema_id,
        schema_manifest_sha256=schema_manifest_sha256,
        d1_id=d1_id,
        d1_manifest_sha256=d1_manifest_sha256,
        topology_id=topology_id,
        operation_id=operation_id,
        code_commit=code_commit,
    )
    output = _safe_output(
        output_root,
        intake_root=intake_root,
        schema_root=schema_root,
        keyring_path=keyring_path,
        d1_root=d1_root,
        operation_id=operation_id,
        topology_id=topology_id,
        forbidden_output_roots=forbidden_output_roots,
    )
    staging = output / "staging" / topology_id
    destination = output / "derived" / topology_id
    if os.path.lexists(staging) or os.path.lexists(destination):
        raise OfficialBackupE2D2Error(
            "topology_artifact_conflict",
            "official backup E2-D2 artifact ID 已存在",
        )
    operation = _operation_directory(
        output,
        operation_id=operation_id,
        artifact_id=topology_id,
        intake_id=intake_id,
        code_commit=code_commit,
        phase="e2_d2_create",
    )
    try:
        with _GlobalObservationLock():
            _require_no_heavy_operation(heavy_operation_counter)
            for lock_path in conflicting_lock_paths:
                _probe_conflicting_lock(lock_path)
            analysis, d1_report = _run_bound_analysis(
                intake_root=intake_root,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_path=keyring_path,
                keyring_id=keyring_id,
                schema_root=schema_root,
                schema_id=schema_id,
                schema_manifest_sha256=schema_manifest_sha256,
                d1_root=d1_root,
                d1_id=d1_id,
                d1_manifest_sha256=d1_manifest_sha256,
                scratch=output / "scratch" / operation_id,
            )
            report = _create_report_from_analysis(
                analysis=analysis,
                d1_report=d1_report,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_id=keyring_id,
                schema_id=schema_id,
                schema_manifest_sha256=schema_manifest_sha256,
                d1_id=d1_id,
                d1_manifest_sha256=d1_manifest_sha256,
                topology_id=topology_id,
                creator_operation_id=operation_id,
                code_commit=code_commit,
            )
            staging.mkdir(parents=True)
            write_json(staging / PUBLIC_REPORT_NAME, report)
        _finish_operation(
            operation,
            state="staging_ready",
            error_code=None,
            stdout_line=(
                f"topology_artifact_id={topology_id} "
                f"decision_status={analysis['decision_status']} "
                f"conclusion={analysis['conclusion']} "
                "locator_values_returned=false "
                "backupfiles_source_accessed=false "
                "staging_ready=true published=false\n"
            ),
        )
        return {
            "backupfiles_source_accessed": False,
            "conclusion": analysis["conclusion"],
            "decision_status": analysis["decision_status"],
            "locator_values_returned": False,
            "staging_ready": True,
            "topology_artifact_id": topology_id,
        }
    except (
        OfficialBackupE2D2Error,
        OfficialBackupE1Error,
        OfficialBackupError,
        OfficialBackupKeyError,
        OfficialBackupSecureError,
    ) as exc:
        code = getattr(exc, "code", "topology_create_failed")
        _finish_operation(
            operation,
            state="failed",
            error_code=code,
            stdout_line="",
        )
        if isinstance(exc, OfficialBackupE2D2Error):
            raise
        raise _convert_error(
            exc,
            code=code,
            public_message=getattr(
                exc,
                "public_message",
                "official backup E2-D2 创建失败",
            ),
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
            error_code="topology_create_failed",
            stdout_line="",
        )
        raise _convert_error(
            exc,
            code="topology_create_failed",
            public_message="official backup E2-D2 创建失败",
        ) from exc


def verify_and_publish_official_backup_e2_locator_topology(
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
    d1_root: Path,
    d1_id: str,
    d1_manifest_sha256: str,
    topology_id: str,
    creator_operation_id: str,
    operation_id: str,
    code_commit: str,
    heavy_operation_counter: Callable[
        [], int
    ] = _count_conflicting_heavy_operations,
    forbidden_output_roots: Sequence[Path] = (),
) -> dict[str, Any]:
    creator_operation_id = _validate_operation_id(
        creator_operation_id
    )
    (
        source_id,
        intake_id,
        intake_manifest_sha256,
        keyring_id,
        schema_id,
        schema_manifest_sha256,
        d1_id,
        d1_manifest_sha256,
        topology_id,
        operation_id,
        code_commit,
    ) = _validate_inputs(
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_id=keyring_id,
        schema_id=schema_id,
        schema_manifest_sha256=schema_manifest_sha256,
        d1_id=d1_id,
        d1_manifest_sha256=d1_manifest_sha256,
        topology_id=topology_id,
        operation_id=operation_id,
        code_commit=code_commit,
    )
    output = _safe_output(
        output_root,
        intake_root=intake_root,
        schema_root=schema_root,
        keyring_path=keyring_path,
        d1_root=d1_root,
        operation_id=operation_id,
        topology_id=topology_id,
        forbidden_output_roots=forbidden_output_roots,
    )
    staging = output / "staging" / topology_id
    destination = output / "derived" / topology_id
    operation = _operation_directory(
        output,
        operation_id=operation_id,
        artifact_id=topology_id,
        intake_id=intake_id,
        code_commit=code_commit,
        phase="e2_d2_verify",
    )
    published_commit = False

    def finish(
        *,
        report: dict[str, Any],
        manifest_sha256: str,
        recovered: bool,
    ) -> dict[str, Any]:
        operation_state_recorded = True
        try:
            _finish_operation(
                operation,
                state=(
                    "verified_published_recovered"
                    if recovered
                    else "verified_published"
                ),
                error_code=None,
                stdout_line=(
                    f"topology_artifact_id={topology_id} "
                    f"manifest_sha256={manifest_sha256} "
                    "verifier_result=success published=true "
                    f"post_commit_recovered="
                    f"{str(recovered).lower()}\n"
                ),
            )
        except OfficialBackupSecureError:
            operation_state_recorded = False
        return {
            "conclusion": report["conclusion"],
            "decision_status": report["decision_status"],
            "manifest_sha256": manifest_sha256,
            "operation_state_recorded": operation_state_recorded,
            "post_commit_recovered": recovered,
            "published": True,
            "topology_artifact_id": topology_id,
            "verifier_result": "success",
        }

    def recover(
        *,
        report: dict[str, Any],
        manifest_sha256: str,
    ) -> dict[str, Any]:
        verify_published_official_backup_e2_locator_topology(
            destination,
            expected_source_id=source_id,
            expected_intake_id=intake_id,
            expected_intake_manifest_sha256=intake_manifest_sha256,
            expected_keyring_id=keyring_id,
            expected_schema_id=schema_id,
            expected_schema_manifest_sha256=schema_manifest_sha256,
            expected_d1_id=d1_id,
            expected_d1_manifest_sha256=d1_manifest_sha256,
            expected_topology_id=topology_id,
            expected_creator_operation_id=creator_operation_id,
            expected_verifier_operation_id=operation_id,
            expected_manifest_sha256=manifest_sha256,
        )
        return finish(
            report=report,
            manifest_sha256=manifest_sha256,
            recovered=True,
        )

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
                report_unbound = parse_canonical_json(
                    report_raw,
                    code="topology_report_invalid",
                    public_message=(
                        "official backup E2-D2 report 无效"
                    ),
                )
            except (OSError, RealDiscoveryError) as exc:
                raise _convert_error(
                    exc,
                    code="topology_staging_invalid",
                    public_message=(
                        "official backup E2-D2 staging 无效"
                    ),
                ) from exc
            d1_query_hash = report_unbound.get("bindings", {}).get(
                "d1_query_contract_sha256"
            )
            report = _validate_report(
                report_unbound,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_id=keyring_id,
                schema_id=schema_id,
                schema_manifest_sha256=schema_manifest_sha256,
                d1_id=d1_id,
                d1_manifest_sha256=d1_manifest_sha256,
                d1_query_contract_sha256=d1_query_hash,
                topology_id=topology_id,
                creator_operation_id=creator_operation_id,
            )
            analysis, d1_report = _run_bound_analysis(
                intake_root=intake_root,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_path=keyring_path,
                keyring_id=keyring_id,
                schema_root=schema_root,
                schema_id=schema_id,
                schema_manifest_sha256=schema_manifest_sha256,
                d1_root=d1_root,
                d1_id=d1_id,
                d1_manifest_sha256=d1_manifest_sha256,
                scratch=output / "scratch" / operation_id,
            )
            recomputed = _create_report_from_analysis(
                analysis=analysis,
                d1_report=d1_report,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_id=keyring_id,
                schema_id=schema_id,
                schema_manifest_sha256=schema_manifest_sha256,
                d1_id=d1_id,
                d1_manifest_sha256=d1_manifest_sha256,
                topology_id=topology_id,
                creator_operation_id=creator_operation_id,
                code_commit=code_commit,
            )
            if canonical_json(recomputed) != report_raw:
                raise OfficialBackupE2D2Error(
                    "independent_topology_mismatch",
                    "official backup E2-D2 独立重算与 staging 不一致",
                )
            receipt = {
                "creator_operation_id": creator_operation_id,
                "backupfiles_source_accessed": False,
                "d1_artifact_id": d1_id,
                "d1_manifest_sha256": d1_manifest_sha256,
                "independent_aggregate_recalculation": True,
                "intake_artifact_id": intake_id,
                "intake_manifest_sha256": intake_manifest_sha256,
                "keyring_id": keyring_id,
                "locator_values_returned": False,
                "query_contract_sha256": QUERY_CONTRACT_SHA256,
                "result": "success",
                "schema_artifact_id": schema_id,
                "schema_manifest_sha256": schema_manifest_sha256,
                "schema_version": 1,
                "topology_artifact_id": topology_id,
                "topology_report_sha256": hashlib.sha256(
                    report_raw
                ).hexdigest(),
                "verifier_operation_id": operation_id,
                "verifier_code_commit": code_commit,
            }
            try:
                _reject_sensitive_output(receipt)
            except OfficialBackupKeyError as exc:
                raise _convert_error(
                    exc,
                    code="sensitive_output",
                    public_message=(
                        "official backup E2-D2 receipt 包含敏感内容"
                    ),
                ) from exc
            write_json(staging / "verification-receipt.json", receipt)
            manifest_sha256 = build_and_verify_staging_manifest(staging)
            verify_staging_manifest(
                staging,
                expected_manifest_sha256=manifest_sha256,
            )
            destination.parent.mkdir(parents=True, exist_ok=True)
            _finish_operation(
                operation,
                state="verified_publish_ready",
                error_code=None,
                stdout_line=(
                    f"topology_artifact_id={topology_id} "
                    f"manifest_sha256={manifest_sha256} "
                    "verifier_result=success publish_pending=true\n"
                ),
            )
            publish_staging_directory(
                staging,
                destination,
                manifest_sha256=manifest_sha256,
            )
            published_commit = True
        return finish(
            report=report,
            manifest_sha256=manifest_sha256,
            recovered=False,
        )
    except (
        OfficialBackupE2D2Error,
        OfficialBackupE1Error,
        OfficialBackupError,
        OfficialBackupKeyError,
        OfficialBackupSecureError,
    ) as exc:
        if published_commit:
            return recover(
                report=report,
                manifest_sha256=manifest_sha256,
            )
        code = getattr(exc, "code", "topology_verification_failed")
        _remove_publication_controls(staging)
        _finish_operation(
            operation,
            state="failed",
            error_code=code,
            stdout_line="",
        )
        if isinstance(exc, OfficialBackupE2D2Error):
            raise
        raise _convert_error(
            exc,
            code=code,
            public_message=getattr(
                exc,
                "public_message",
                "official backup E2-D2 独立验证失败",
            ),
        ) from exc
    except (
        CaptureError,
        KeyringError,
        OSError,
        RealDiscoveryError,
        sqlcipher.DatabaseError,
    ) as exc:
        if published_commit:
            return recover(
                report=report,
                manifest_sha256=manifest_sha256,
            )
        _remove_publication_controls(staging)
        _finish_operation(
            operation,
            state="failed",
            error_code="topology_verification_failed",
            stdout_line="",
        )
        raise _convert_error(
            exc,
            code="topology_verification_failed",
            public_message="official backup E2-D2 独立验证失败",
        ) from exc


def verify_published_official_backup_e2_locator_topology(
    artifact: Path,
    *,
    expected_source_id: str,
    expected_intake_id: str,
    expected_intake_manifest_sha256: str,
    expected_keyring_id: str,
    expected_schema_id: str,
    expected_schema_manifest_sha256: str,
    expected_d1_id: str,
    expected_d1_manifest_sha256: str,
    expected_topology_id: str,
    expected_creator_operation_id: str,
    expected_verifier_operation_id: str,
    expected_manifest_sha256: str,
) -> dict[str, Any]:
    expected_creator_operation_id = _validate_operation_id(
        expected_creator_operation_id
    )
    expected_verifier_operation_id = _validate_operation_id(
        expected_verifier_operation_id
    )
    try:
        root, manifest_sha256, records = verified_artifact(artifact)
        if (
            manifest_sha256 != expected_manifest_sha256
            or set(records)
            != {PUBLIC_REPORT_NAME, "verification-receipt.json"}
        ):
            raise OSError("manifest or membership mismatch")
        report_unbound, report_raw = read_manifest_bound_canonical_json(
            root / PUBLIC_REPORT_NAME,
            records[PUBLIC_REPORT_NAME],
            code="topology_report_invalid",
            public_message="official backup E2-D2 report 无效",
        )
        receipt, _ = read_manifest_bound_canonical_json(
            root / "verification-receipt.json",
            records["verification-receipt.json"],
            code="topology_receipt_invalid",
            public_message="official backup E2-D2 receipt 无效",
        )
    except (KeyError, OSError, RealDiscoveryError) as exc:
        raise _convert_error(
            exc,
            code="topology_artifact_invalid",
            public_message="official backup E2-D2 artifact 无效",
        ) from exc
    d1_query_hash = report_unbound.get("bindings", {}).get(
        "d1_query_contract_sha256"
    )
    report = _validate_report(
        report_unbound,
        source_id=expected_source_id,
        intake_id=expected_intake_id,
        intake_manifest_sha256=expected_intake_manifest_sha256,
        keyring_id=expected_keyring_id,
        schema_id=expected_schema_id,
        schema_manifest_sha256=expected_schema_manifest_sha256,
        d1_id=expected_d1_id,
        d1_manifest_sha256=expected_d1_manifest_sha256,
        d1_query_contract_sha256=d1_query_hash,
        topology_id=expected_topology_id,
        creator_operation_id=expected_creator_operation_id,
    )
    expected_receipt_fields = {
        "backupfiles_source_accessed",
        "creator_operation_id",
        "d1_artifact_id",
        "d1_manifest_sha256",
        "independent_aggregate_recalculation",
        "intake_artifact_id",
        "intake_manifest_sha256",
        "keyring_id",
        "locator_values_returned",
        "query_contract_sha256",
        "result",
        "schema_artifact_id",
        "schema_manifest_sha256",
        "schema_version",
        "topology_artifact_id",
        "topology_report_sha256",
        "verifier_code_commit",
        "verifier_operation_id",
    }
    if (
        not isinstance(receipt, dict)
        or set(receipt) != expected_receipt_fields
        or receipt["schema_version"] != 1
        or receipt["result"] != "success"
        or receipt["independent_aggregate_recalculation"] is not True
        or receipt["backupfiles_source_accessed"] is not False
        or receipt["creator_operation_id"]
        != expected_creator_operation_id
        or receipt["locator_values_returned"] is not False
        or receipt["intake_artifact_id"] != expected_intake_id
        or receipt["intake_manifest_sha256"]
        != expected_intake_manifest_sha256
        or receipt["keyring_id"] != expected_keyring_id
        or receipt["schema_artifact_id"] != expected_schema_id
        or receipt["schema_manifest_sha256"]
        != expected_schema_manifest_sha256
        or receipt["d1_artifact_id"] != expected_d1_id
        or receipt["d1_manifest_sha256"]
        != expected_d1_manifest_sha256
        or receipt["topology_artifact_id"]
        != expected_topology_id
        or receipt["topology_report_sha256"]
        != hashlib.sha256(report_raw).hexdigest()
        or receipt["verifier_operation_id"]
        != expected_verifier_operation_id
        or receipt["query_contract_sha256"]
        != QUERY_CONTRACT_SHA256
    ):
        raise OfficialBackupE2D2Error(
            "topology_receipt_invalid",
            "official backup E2-D2 receipt 绑定无效",
        )
    _validate_code_commit(receipt["verifier_code_commit"])
    try:
        _reject_sensitive_output(receipt)
    except OfficialBackupKeyError as exc:
        raise _convert_error(
            exc,
            code="sensitive_output",
            public_message=(
                "official backup E2-D2 receipt 包含敏感内容"
            ),
        ) from exc
    return {
        "aggregates": report["aggregates"],
        "conclusion": report["conclusion"],
        "decision_status": report["decision_status"],
        "manifest_sha256": manifest_sha256,
        "topology_artifact_id": expected_topology_id,
        "verifier_result": "success",
    }

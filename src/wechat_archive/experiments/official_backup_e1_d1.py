"""Aggregate-only locator diagnostics for the official backup E1 failure."""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import stat
import time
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
    _ensure_output_not_forbidden,
    _require_no_heavy_operation,
)
from wechat_archive.experiments.official_backup_key import (
    INTAKE_ID_PATTERN,
    SOURCE_ID_PATTERN,
    MutableSecret,
    OfficialBackupKeyError,
    _GlobalObservationLock,
    _reject_sensitive_output,
    _safe_output_root,
    _validate_code_commit,
    _validate_hash,
    _validate_id,
)
from wechat_archive.experiments.official_backup_secure import (
    KEYRING_ID_PATTERN,
    PROFILE,
    SCHEMA_ID_PATTERN,
    OfficialBackupSecureError,
    _configure_legacy_sqlcipher,
    _finish_operation,
    _operation_directory,
)
from wechat_archive.security.keyring import KeyringError
from wechat_archive.sources.official_backup import (
    OfficialBackupError,
    _probe_conflicting_lock,
)


SOURCE_TYPE = "official_backup"
ARTIFACT_KIND = "official_backup_e1_locator_oracle"
ORACLE_ID_PATTERN = re.compile(
    r"^official-backup-e1-locator-oracle-"
    r"[A-Za-z0-9][A-Za-z0-9._-]{0,103}$"
)
OPERATION_ID_PATTERN = re.compile(
    r"^wp31-e1-d1-[A-Za-z0-9][A-Za-z0-9._-]{0,96}$"
)
PUBLIC_REPORT_NAME = "locator-oracle-report.json"
QUERY_CONTRACT_ID = "e1_locator_predicate_aggregate_v1"
QUERY_PROGRESS_GRANULARITY = 1_000
QUERY_VM_STEP_BUDGET = 100_000_000
QUERY_WALL_CLOCK_SECONDS = 120
INTEGRITY_VM_STEP_BUDGET = 100_000_000
INTEGRITY_WALL_CLOCK_SECONDS = 120
SQLITE_HARD_HEAP_LIMIT_BYTES = 512 * 1024 * 1024
SQLITE_MAX_INTEGER = (1 << 63) - 1

TEXT_AGGREGATE_FIELDS = (
    "p00_all",
    "p01_storage",
    "p02_bounds",
    "p03_e1_size",
    "p04_block",
    "p05_text_name",
    "p06_decimal_id",
    "p07_e1_association",
    "d01_without_association",
    "d02_without_size_limit",
    "d03_canonical_numeric_association",
)
MEDIA_AGGREGATE_FIELDS = (
    "m00_all",
    "m01_null",
    "m02_integer",
    "m03_text",
    "m04_other",
    "m05_nonempty",
)
AGGREGATE_ROLES = ("primary_text", "alternate_text", "association")
DIAGNOSIS_ALLOWLIST = {
    "ambiguous_aggregate_result",
    "both_text_tables_without_candidate",
    "candidate_only_in_alternate_text_table",
    "e1_association_prefilter_excludes_all",
    "e1_candidate_present_in_primary",
    "e1_size_limit_excludes_all",
    "primary_predicate_ladder_excludes_all",
    "primary_text_table_empty",
}
DIAGNOSIS_STATUS_ALLOWLIST = {
    "inconsistent_no_go",
    "resolved_conditional",
    "unresolved_no_go",
}

_TEXT_AGGREGATE_TEMPLATE = """
WITH media_keys(exact_text, canonical_integer) AS MATERIALIZED (
    SELECT DISTINCT
        CAST(mm.MsgSegmentId AS TEXT),
        CASE
            WHEN (
                typeof(mm.MsgSegmentId) = 'integer'
                AND mm.MsgSegmentId >= 0
            )
            OR (
                typeof(mm.MsgSegmentId) = 'text'
                AND mm.MsgSegmentId <> ''
                AND mm.MsgSegmentId NOT GLOB '*[^0-9]*'
                AND CAST(CAST(mm.MsgSegmentId AS INTEGER) AS TEXT)
                    = mm.MsgSegmentId
            )
            THEN CAST(mm.MsgSegmentId AS INTEGER)
            ELSE NULL
        END
    FROM MsgMedia AS mm
)
SELECT
    COUNT(*) AS p00_all,
    COALESCE(SUM(
        CASE
            WHEN typeof(ms.OffSet) = 'integer'
             AND typeof(ms.Length) = 'integer'
             AND typeof(ms.FilePath) = 'text'
             AND typeof(ms.SegmentId) = 'text'
            THEN 1 ELSE 0
        END
    ), 0) AS p01_storage,
    COALESCE(SUM(
        CASE
            WHEN typeof(ms.OffSet) = 'integer'
             AND typeof(ms.Length) = 'integer'
             AND typeof(ms.FilePath) = 'text'
             AND typeof(ms.SegmentId) = 'text'
             AND ms.OffSet >= 0
             AND ms.Length >= 16
            THEN 1 ELSE 0
        END
    ), 0) AS p02_bounds,
    COALESCE(SUM(
        CASE
            WHEN typeof(ms.OffSet) = 'integer'
             AND typeof(ms.Length) = 'integer'
             AND typeof(ms.FilePath) = 'text'
             AND typeof(ms.SegmentId) = 'text'
             AND ms.OffSet >= 0
             AND ms.Length BETWEEN 16 AND ?
            THEN 1 ELSE 0
        END
    ), 0) AS p03_e1_size,
    COALESCE(SUM(
        CASE
            WHEN typeof(ms.OffSet) = 'integer'
             AND typeof(ms.Length) = 'integer'
             AND typeof(ms.FilePath) = 'text'
             AND typeof(ms.SegmentId) = 'text'
             AND ms.OffSet >= 0
             AND ms.Length BETWEEN 16 AND ?
             AND (ms.Length % 16) = 0
            THEN 1 ELSE 0
        END
    ), 0) AS p04_block,
    COALESCE(SUM(
        CASE
            WHEN typeof(ms.OffSet) = 'integer'
             AND typeof(ms.Length) = 'integer'
             AND typeof(ms.FilePath) = 'text'
             AND typeof(ms.SegmentId) = 'text'
             AND ms.OffSet >= 0
             AND ms.Length BETWEEN 16 AND ?
             AND (ms.Length % 16) = 0
             AND ms.FilePath GLOB 'BAK_[0-9]*_TEXT'
            THEN 1 ELSE 0
        END
    ), 0) AS p05_text_name,
    COALESCE(SUM(
        CASE
            WHEN typeof(ms.OffSet) = 'integer'
             AND typeof(ms.Length) = 'integer'
             AND typeof(ms.FilePath) = 'text'
             AND typeof(ms.SegmentId) = 'text'
             AND ms.OffSet >= 0
             AND ms.Length BETWEEN 16 AND ?
             AND (ms.Length % 16) = 0
             AND ms.FilePath GLOB 'BAK_[0-9]*_TEXT'
             AND ms.SegmentId <> ''
             AND ms.SegmentId NOT GLOB '*[^0-9]*'
            THEN 1 ELSE 0
        END
    ), 0) AS p06_decimal_id,
    COALESCE(SUM(
        CASE
            WHEN typeof(ms.OffSet) = 'integer'
             AND typeof(ms.Length) = 'integer'
             AND typeof(ms.FilePath) = 'text'
             AND typeof(ms.SegmentId) = 'text'
             AND ms.OffSet >= 0
             AND ms.Length BETWEEN 16 AND ?
             AND (ms.Length % 16) = 0
             AND ms.FilePath GLOB 'BAK_[0-9]*_TEXT'
             AND ms.SegmentId <> ''
             AND ms.SegmentId NOT GLOB '*[^0-9]*'
             AND ms.SegmentId IN (
                 SELECT exact_text FROM media_keys
             )
            THEN 1 ELSE 0
        END
    ), 0) AS p07_e1_association,
    COALESCE(SUM(
        CASE
            WHEN typeof(ms.OffSet) = 'integer'
             AND typeof(ms.Length) = 'integer'
             AND typeof(ms.FilePath) = 'text'
             AND typeof(ms.SegmentId) = 'text'
             AND ms.OffSet >= 0
             AND ms.Length BETWEEN 16 AND ?
             AND (ms.Length % 16) = 0
             AND ms.FilePath GLOB 'BAK_[0-9]*_TEXT'
             AND ms.SegmentId <> ''
             AND ms.SegmentId NOT GLOB '*[^0-9]*'
            THEN 1 ELSE 0
        END
    ), 0) AS d01_without_association,
    COALESCE(SUM(
        CASE
            WHEN typeof(ms.OffSet) = 'integer'
             AND typeof(ms.Length) = 'integer'
             AND typeof(ms.FilePath) = 'text'
             AND typeof(ms.SegmentId) = 'text'
             AND ms.OffSet >= 0
             AND ms.Length >= 16
             AND (ms.Length % 16) = 0
             AND ms.FilePath GLOB 'BAK_[0-9]*_TEXT'
             AND ms.SegmentId <> ''
             AND ms.SegmentId NOT GLOB '*[^0-9]*'
             AND ms.SegmentId IN (
                 SELECT exact_text FROM media_keys
             )
            THEN 1 ELSE 0
        END
    ), 0) AS d02_without_size_limit,
    COALESCE(SUM(
        CASE
            WHEN typeof(ms.OffSet) = 'integer'
             AND typeof(ms.Length) = 'integer'
             AND typeof(ms.FilePath) = 'text'
             AND ms.OffSet >= 0
             AND ms.Length BETWEEN 16 AND ?
             AND (ms.Length % 16) = 0
             AND ms.FilePath GLOB 'BAK_[0-9]*_TEXT'
             AND (
                 (
                     typeof(ms.SegmentId) = 'integer'
                     AND ms.SegmentId >= 0
                 )
                 OR (
                     typeof(ms.SegmentId) = 'text'
                     AND ms.SegmentId <> ''
                     AND ms.SegmentId NOT GLOB '*[^0-9]*'
                     AND CAST(CAST(ms.SegmentId AS INTEGER) AS TEXT)
                         = ms.SegmentId
                 )
             )
             AND CAST(ms.SegmentId AS INTEGER) IN (
                 SELECT canonical_integer
                 FROM media_keys
                 WHERE canonical_integer IS NOT NULL
             )
            THEN 1 ELSE 0
        END
    ), 0) AS d03_canonical_numeric_association
FROM {table_name} AS ms
""".strip()

PRIMARY_TEXT_AGGREGATE_SQL = _TEXT_AGGREGATE_TEMPLATE.format(
    table_name="MsgSegments"
)
ALTERNATE_TEXT_AGGREGATE_SQL = _TEXT_AGGREGATE_TEMPLATE.format(
    table_name="TXTMsgSegments"
)

MEDIA_AGGREGATE_SQL = """
SELECT
    COUNT(*) AS m00_all,
    COALESCE(SUM(
        CASE WHEN typeof(mm.MsgSegmentId) = 'null' THEN 1 ELSE 0 END
    ), 0) AS m01_null,
    COALESCE(SUM(
        CASE WHEN typeof(mm.MsgSegmentId) = 'integer' THEN 1 ELSE 0 END
    ), 0) AS m02_integer,
    COALESCE(SUM(
        CASE WHEN typeof(mm.MsgSegmentId) = 'text' THEN 1 ELSE 0 END
    ), 0) AS m03_text,
    COALESCE(SUM(
        CASE
            WHEN typeof(mm.MsgSegmentId)
                NOT IN ('null', 'integer', 'text')
            THEN 1 ELSE 0
        END
    ), 0) AS m04_other,
    COALESCE(SUM(
        CASE
            WHEN typeof(mm.MediaIdStr) = 'text'
             AND mm.MediaIdStr <> ''
            THEN 1 ELSE 0
        END
    ), 0) AS m05_nonempty
FROM MsgMedia AS mm
""".strip()

AGGREGATE_STATEMENTS = (
    PRIMARY_TEXT_AGGREGATE_SQL,
    ALTERNATE_TEXT_AGGREGATE_SQL,
    MEDIA_AGGREGATE_SQL,
)
QUERY_CONTRACT_SHA256 = hashlib.sha256(
    "\n-- official-backup-e1-d1-statement-boundary --\n".join(
        AGGREGATE_STATEMENTS
    ).encode("utf-8")
).hexdigest()


class OfficialBackupE1D1Error(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


class _QueryBudget:
    def __init__(
        self,
        *,
        vm_step_budget: int,
        wall_clock_seconds: int,
    ) -> None:
        self.callbacks = 0
        self.exceeded = False
        self.started = time.monotonic()
        self.vm_step_budget = vm_step_budget
        self.wall_clock_seconds = wall_clock_seconds

    def progress(self) -> int:
        self.callbacks += 1
        if (
            self.callbacks * QUERY_PROGRESS_GRANULARITY
            > self.vm_step_budget
            or time.monotonic() - self.started
            > self.wall_clock_seconds
        ):
            self.exceeded = True
            return 1
        return 0


def _convert_error(
    exc: Exception,
    *,
    code: str,
    public_message: str,
) -> OfficialBackupE1D1Error:
    return OfficialBackupE1D1Error(code, public_message)


def _validate_oracle_id(value: str) -> str:
    return _validate_id(value, ORACLE_ID_PATTERN, "oracle_id")


def _validate_operation_id(value: str) -> str:
    return _validate_id(value, OPERATION_ID_PATTERN, "operation_id")


def _open_aggregate_database(
    database: Path,
    key: MutableSecret,
) -> Any:
    connection: Any = None
    try:
        connection = sqlcipher.connect(str(database))
        _configure_legacy_sqlcipher(connection, key)
        heap_limit_rows = connection.execute(
            "PRAGMA hard_heap_limit = "
            f"{SQLITE_HARD_HEAP_LIMIT_BYTES}"
        ).fetchall()
        if (
            len(heap_limit_rows) != 1
            or len(heap_limit_rows[0]) != 1
            or type(heap_limit_rows[0][0]) is not int
            or heap_limit_rows[0][0] != SQLITE_HARD_HEAP_LIMIT_BYTES
        ):
            raise ValueError("hard heap limit is not bounded")
        connection.execute("PRAGMA temp_store = MEMORY")
        if connection.execute("PRAGMA temp_store").fetchall() != [(2,)]:
            raise ValueError("temp_store is not memory")
        return connection
    except (sqlcipher.DatabaseError, ValueError) as exc:
        if connection is not None:
            try:
                connection.close()
            except sqlcipher.DatabaseError:
                pass
        raise _convert_error(
            exc,
            code="aggregate_database_open_failed",
            public_message=(
                "official backup E1-D1 无法打开已绑定的私有 Backup.db"
            ),
        ) from exc


def _read_single_aggregate_row(
    connection: Any,
    *,
    sql: str,
    parameters: tuple[Any, ...],
    fields: tuple[str, ...],
) -> dict[str, int]:
    try:
        cursor = connection.execute(sql, parameters)
        row = cursor.fetchone()
        extra = cursor.fetchone()
        description = tuple(item[0] for item in (cursor.description or ()))
    except (sqlcipher.DatabaseError, sqlite3.DatabaseError):
        raise
    if (
        row is None
        or extra is not None
        or description != fields
        or len(row) != len(fields)
    ):
        raise OfficialBackupE1D1Error(
            "aggregate_result_shape_invalid",
            "official backup E1-D1 聚合结果形状无效",
        )
    result: dict[str, int] = {}
    for field, value in zip(fields, row, strict=True):
        if (
            type(value) is not int
            or value < 0
            or value > SQLITE_MAX_INTEGER
        ):
            raise OfficialBackupE1D1Error(
                "aggregate_result_value_invalid",
                "official backup E1-D1 聚合结果值无效",
            )
        result[field] = value
    return result


def _validate_aggregate_invariants(
    aggregates: dict[str, dict[str, int]],
) -> dict[str, dict[str, int]]:
    if (
        not isinstance(aggregates, dict)
        or set(aggregates) != set(AGGREGATE_ROLES)
        or not isinstance(aggregates["primary_text"], dict)
        or set(aggregates["primary_text"]) != set(TEXT_AGGREGATE_FIELDS)
        or not isinstance(aggregates["alternate_text"], dict)
        or set(aggregates["alternate_text"]) != set(TEXT_AGGREGATE_FIELDS)
        or not isinstance(aggregates["association"], dict)
        or set(aggregates["association"]) != set(MEDIA_AGGREGATE_FIELDS)
    ):
        raise OfficialBackupE1D1Error(
            "aggregate_fields_invalid",
            "official backup E1-D1 聚合字段无效",
        )
    for role in AGGREGATE_ROLES:
        for value in aggregates[role].values():
            if (
                type(value) is not int
                or value < 0
                or value > SQLITE_MAX_INTEGER
            ):
                raise OfficialBackupE1D1Error(
                    "aggregate_result_value_invalid",
                    "official backup E1-D1 聚合结果值无效",
                )
    for role in ("primary_text", "alternate_text"):
        counts = aggregates[role]
        ladder = tuple(counts[field] for field in TEXT_AGGREGATE_FIELDS[:8])
        if (
            any(ladder[index] < ladder[index + 1] for index in range(7))
            or counts["d01_without_association"]
            != counts["p06_decimal_id"]
            or counts["p07_e1_association"]
            > counts["d02_without_size_limit"]
            or counts["d02_without_size_limit"] > counts["p00_all"]
            or counts["d03_canonical_numeric_association"]
            > counts["p00_all"]
        ):
            raise OfficialBackupE1D1Error(
                "aggregate_invariants_invalid",
                "official backup E1-D1 predicate ladder 不闭合",
            )
    media = aggregates["association"]
    if (
        media["m01_null"]
        + media["m02_integer"]
        + media["m03_text"]
        + media["m04_other"]
        != media["m00_all"]
        or media["m05_nonempty"] > media["m00_all"]
    ):
        raise OfficialBackupE1D1Error(
            "aggregate_invariants_invalid",
            "official backup E1-D1 association 聚合不闭合",
        )
    return aggregates


def _diagnose_locator_aggregates(
    aggregates: dict[str, dict[str, int]],
) -> dict[str, str]:
    aggregates = _validate_aggregate_invariants(aggregates)
    primary = aggregates["primary_text"]
    alternate = aggregates["alternate_text"]
    if primary["p07_e1_association"] > 0:
        result = {
            "diagnosis_status": "inconsistent_no_go",
            "root_cause_classification": (
                "e1_candidate_present_in_primary"
            ),
        }
    else:
        hypotheses: list[str] = []
        if primary["d01_without_association"] > 0:
            hypotheses.append("e1_association_prefilter_excludes_all")
        if primary["d02_without_size_limit"] > 0:
            hypotheses.append("e1_size_limit_excludes_all")
        if alternate["p07_e1_association"] > 0:
            hypotheses.append("candidate_only_in_alternate_text_table")
        if len(hypotheses) == 1:
            result = {
                "diagnosis_status": "resolved_conditional",
                "root_cause_classification": hypotheses[0],
            }
        elif len(hypotheses) > 1 or (
            primary["d03_canonical_numeric_association"] > 0
            or alternate["d03_canonical_numeric_association"] > 0
        ):
            result = {
                "diagnosis_status": "unresolved_no_go",
                "root_cause_classification": "ambiguous_aggregate_result",
            }
        elif (
            primary["p00_all"] == 0
            and alternate["p00_all"] == 0
        ):
            result = {
                "diagnosis_status": "unresolved_no_go",
                "root_cause_classification": (
                    "both_text_tables_without_candidate"
                ),
            }
        elif primary["p00_all"] == 0:
            result = {
                "diagnosis_status": "unresolved_no_go",
                "root_cause_classification": "primary_text_table_empty",
            }
        elif (
            primary["p07_e1_association"] == 0
            and alternate["p07_e1_association"] == 0
            and primary["p06_decimal_id"] == 0
            and alternate["p06_decimal_id"] == 0
        ):
            result = {
                "diagnosis_status": "unresolved_no_go",
                "root_cause_classification": (
                    "both_text_tables_without_candidate"
                ),
            }
        else:
            result = {
                "diagnosis_status": "unresolved_no_go",
                "root_cause_classification": (
                    "primary_predicate_ladder_excludes_all"
                ),
            }
    if (
        result["diagnosis_status"] not in DIAGNOSIS_STATUS_ALLOWLIST
        or result["root_cause_classification"]
        not in DIAGNOSIS_ALLOWLIST
    ):
        raise OfficialBackupE1D1Error(
            "diagnosis_invalid",
            "official backup E1-D1 diagnosis 无效",
        )
    return result


def _install_budget(
    connection: Any,
    budget: _QueryBudget,
    *,
    error_code: str,
    public_message: str,
) -> None:
    try:
        connection.set_progress_handler(
            budget.progress,
            QUERY_PROGRESS_GRANULARITY,
        )
    except (
        AttributeError,
        sqlcipher.DatabaseError,
        sqlite3.DatabaseError,
    ) as exc:
        raise _convert_error(
            exc,
            code=error_code,
            public_message=public_message,
        ) from exc


def _clear_budget(connection: Any) -> None:
    try:
        connection.set_progress_handler(None, 0)
    except (
        AttributeError,
        sqlcipher.DatabaseError,
        sqlite3.DatabaseError,
    ) as exc:
        raise _convert_error(
            exc,
            code="query_budget_cleanup_failed",
            public_message="official backup E1-D1 查询预算清理失败",
        ) from exc


def _run_integrity_checks(connection: Any) -> None:
    budget = _QueryBudget(
        vm_step_budget=INTEGRITY_VM_STEP_BUDGET,
        wall_clock_seconds=INTEGRITY_WALL_CLOCK_SECONDS,
    )
    _install_budget(
        connection,
        budget,
        error_code="integrity_budget_unavailable",
        public_message="official backup E1-D1 完整性预算不可用",
    )
    try:
        cipher_rows = connection.execute(
            "PRAGMA cipher_integrity_check"
        ).fetchall()
        if cipher_rows != []:
            raise OfficialBackupE1D1Error(
                "cipher_integrity_failed",
                "official backup E1-D1 SQLCipher 完整性检查失败",
            )
        integrity_rows = connection.execute(
            "PRAGMA integrity_check"
        ).fetchall()
        if integrity_rows != [("ok",)]:
            raise OfficialBackupE1D1Error(
                "sqlite_integrity_failed",
                "official backup E1-D1 SQLite 完整性检查失败",
            )
    except (sqlcipher.DatabaseError, sqlite3.DatabaseError) as exc:
        if budget.exceeded:
            raise _convert_error(
                exc,
                code="integrity_budget_exceeded",
                public_message=(
                    "official backup E1-D1 完整性检查超过固定预算"
                ),
            ) from exc
        raise _convert_error(
            exc,
            code="integrity_query_failed",
            public_message="official backup E1-D1 完整性检查失败",
        ) from exc
    finally:
        _clear_budget(connection)


def _collect_locator_aggregates(
    connection: Any,
) -> dict[str, dict[str, int]]:
    """Run the fixed aggregate contract without returning raw row values."""

    _run_integrity_checks(connection)
    budget = _QueryBudget(
        vm_step_budget=QUERY_VM_STEP_BUDGET,
        wall_clock_seconds=QUERY_WALL_CLOCK_SECONDS,
    )
    _install_budget(
        connection,
        budget,
        error_code="query_budget_unavailable",
        public_message="official backup E1-D1 查询预算不可用",
    )
    try:
        primary = _read_single_aggregate_row(
            connection,
            sql=PRIMARY_TEXT_AGGREGATE_SQL,
            parameters=(MAX_TEXT_CIPHERTEXT_BYTES,) * 7,
            fields=TEXT_AGGREGATE_FIELDS,
        )
        alternate = _read_single_aggregate_row(
            connection,
            sql=ALTERNATE_TEXT_AGGREGATE_SQL,
            parameters=(MAX_TEXT_CIPHERTEXT_BYTES,) * 7,
            fields=TEXT_AGGREGATE_FIELDS,
        )
        media = _read_single_aggregate_row(
            connection,
            sql=MEDIA_AGGREGATE_SQL,
            parameters=(),
            fields=MEDIA_AGGREGATE_FIELDS,
        )
    except (sqlcipher.DatabaseError, sqlite3.DatabaseError) as exc:
        if budget.exceeded:
            raise _convert_error(
                exc,
                code="query_budget_exceeded",
                public_message="official backup E1-D1 聚合查询超过固定预算",
            ) from exc
        raise _convert_error(
            exc,
            code="aggregate_query_failed",
            public_message="official backup E1-D1 聚合查询失败",
        ) from exc
    finally:
        _clear_budget(connection)
    return _validate_aggregate_invariants(
        {
            "alternate_text": alternate,
            "association": media,
            "primary_text": primary,
        }
    )


def run_e1_locator_aggregate_oracle(
    connection: Any,
) -> dict[str, Any]:
    aggregates = _collect_locator_aggregates(connection)
    return {
        "aggregates": aggregates,
        **_diagnose_locator_aggregates(aggregates),
    }


def _coverage() -> dict[str, Any]:
    return {
        "backupfiles_payload_read": False,
        "backupfiles_source_accessed": False,
        "business_rows_aggregated": True,
        "chat_body_read": False,
        "existing_official_keyring_used": True,
        "full_backup_snapshot_verified": False,
        "key_reacquired": False,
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
        "semantic_interpretation": (
            "aggregate_locator_diagnosis_only"
        ),
        "source_stability": "not_applicable",
        "text_payload_read": False,
    }


def _build_report(
    *,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    schema_manifest_sha256: str,
    oracle_id: str,
    code_commit: str,
    aggregates: dict[str, dict[str, int]],
) -> dict[str, Any]:
    aggregates = _validate_aggregate_invariants(dict(aggregates))
    diagnosis = _diagnose_locator_aggregates(aggregates)
    report = {
        "aggregates": aggregates,
        "artifact_kind": ARTIFACT_KIND,
        "bindings": {
            "intake_artifact_id": intake_id,
            "intake_manifest_sha256": intake_manifest_sha256,
            "keyring_id": keyring_id,
            "schema_artifact_id": schema_id,
            "schema_manifest_sha256": schema_manifest_sha256,
            "source_id": source_id,
        },
        "code_commit": code_commit,
        "coverage": _coverage(),
        "diagnosis_status": diagnosis["diagnosis_status"],
        "integrity": {
            "cipher_integrity_check": "success",
            "historical_profile": PROFILE,
            "integrity_vm_step_budget": INTEGRITY_VM_STEP_BUDGET,
            "integrity_wall_clock_seconds": (
                INTEGRITY_WALL_CLOCK_SECONDS
            ),
            "page_hmac_match": True,
            "private_triplet_copy_verified": True,
            "query_only": True,
            "sqlite_hard_heap_limit_bytes": (
                SQLITE_HARD_HEAP_LIMIT_BYTES
            ),
            "sqlite_integrity_check": "ok",
            "temp_store": "memory",
        },
        "oracle_artifact_id": oracle_id,
        "predicate_counts_closed": True,
        "query_contract": {
            "diagnostic_only_not_selection_authority": True,
            "e1_size_limit_bytes": MAX_TEXT_CIPHERTEXT_BYTES,
            "id": QUERY_CONTRACT_ID,
            "result_shape": "single_row_nonnegative_integer_counts_only",
            "sql_sha256": QUERY_CONTRACT_SHA256,
            "statement_count": len(AGGREGATE_STATEMENTS),
            "vm_step_budget": QUERY_VM_STEP_BUDGET,
            "wall_clock_seconds": QUERY_WALL_CLOCK_SECONDS,
        },
        "root_cause_classification": diagnosis[
            "root_cause_classification"
        ],
        "schema_version": 1,
        "source_type": SOURCE_TYPE,
    }
    return _validate_report(
        report,
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_id=keyring_id,
        schema_id=schema_id,
        schema_manifest_sha256=schema_manifest_sha256,
        oracle_id=oracle_id,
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
    oracle_id: str,
) -> dict[str, Any]:
    expected = {
        "aggregates",
        "artifact_kind",
        "bindings",
        "code_commit",
        "coverage",
        "diagnosis_status",
        "integrity",
        "oracle_artifact_id",
        "predicate_counts_closed",
        "query_contract",
        "root_cause_classification",
        "schema_version",
        "source_type",
    }
    if not isinstance(report, dict) or set(report) != expected:
        raise OfficialBackupE1D1Error(
            "oracle_report_invalid",
            "official backup E1-D1 report 字段无效",
        )
    if (
        report["schema_version"] != 1
        or report["artifact_kind"] != ARTIFACT_KIND
        or report["source_type"] != SOURCE_TYPE
        or report["oracle_artifact_id"] != oracle_id
    ):
        raise OfficialBackupE1D1Error(
            "oracle_report_binding_invalid",
            "official backup E1-D1 report 绑定无效",
        )
    _validate_code_commit(report["code_commit"])
    if report["bindings"] != {
        "intake_artifact_id": intake_id,
        "intake_manifest_sha256": intake_manifest_sha256,
        "keyring_id": keyring_id,
        "schema_artifact_id": schema_id,
        "schema_manifest_sha256": schema_manifest_sha256,
        "source_id": source_id,
    }:
        raise OfficialBackupE1D1Error(
            "oracle_report_binding_invalid",
            "official backup E1-D1 report 输入绑定无效",
        )
    if report["coverage"] != _coverage():
        raise OfficialBackupE1D1Error(
            "oracle_coverage_invalid",
            "official backup E1-D1 coverage 声明无效",
        )
    if report["integrity"] != {
        "cipher_integrity_check": "success",
        "historical_profile": PROFILE,
        "integrity_vm_step_budget": INTEGRITY_VM_STEP_BUDGET,
        "integrity_wall_clock_seconds": INTEGRITY_WALL_CLOCK_SECONDS,
        "page_hmac_match": True,
        "private_triplet_copy_verified": True,
        "query_only": True,
        "sqlite_hard_heap_limit_bytes": SQLITE_HARD_HEAP_LIMIT_BYTES,
        "sqlite_integrity_check": "ok",
        "temp_store": "memory",
    }:
        raise OfficialBackupE1D1Error(
            "oracle_integrity_invalid",
            "official backup E1-D1 integrity 声明无效",
        )
    if report["query_contract"] != {
        "diagnostic_only_not_selection_authority": True,
        "e1_size_limit_bytes": MAX_TEXT_CIPHERTEXT_BYTES,
        "id": QUERY_CONTRACT_ID,
        "result_shape": "single_row_nonnegative_integer_counts_only",
        "sql_sha256": QUERY_CONTRACT_SHA256,
        "statement_count": len(AGGREGATE_STATEMENTS),
        "vm_step_budget": QUERY_VM_STEP_BUDGET,
        "wall_clock_seconds": QUERY_WALL_CLOCK_SECONDS,
    }:
        raise OfficialBackupE1D1Error(
            "query_contract_invalid",
            "official backup E1-D1 query contract 无效",
        )
    if not isinstance(report["aggregates"], dict):
        raise OfficialBackupE1D1Error(
            "aggregate_fields_invalid",
            "official backup E1-D1 聚合字段无效",
        )
    aggregates = _validate_aggregate_invariants(report["aggregates"])
    diagnosis = _diagnose_locator_aggregates(aggregates)
    if (
        report["predicate_counts_closed"] is not True
        or report["diagnosis_status"] != diagnosis["diagnosis_status"]
        or report["root_cause_classification"]
        != diagnosis["root_cause_classification"]
    ):
        raise OfficialBackupE1D1Error(
            "diagnosis_invalid",
            "official backup E1-D1 diagnosis 声明无效",
        )
    try:
        _reject_sensitive_output(report)
    except OfficialBackupKeyError as exc:
        raise _convert_error(
            exc,
            code="sensitive_output",
            public_message="official backup E1-D1 输出包含敏感内容",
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
    oracle_id: str,
    operation_id: str,
    code_commit: str,
) -> tuple[str, str, str, str, str, str, str, str, str]:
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
        _validate_oracle_id(oracle_id),
        _validate_operation_id(operation_id),
        _validate_code_commit(code_commit),
    )


def _safe_oracle_output_root(
    output_root: Path,
    *,
    intake_root: Path,
    schema_root: Path,
    keyring_path: Path,
    operation_id: str,
    oracle_id: str,
    forbidden_output_roots: Sequence[Path],
) -> Path:
    protected_inputs = (
        schema_root,
        keyring_path,
        *forbidden_output_roots,
    )
    lexical_output = Path(os.path.abspath(os.fspath(output_root)))
    relative_write_targets = (
        Path("runtime") / operation_id,
        Path("scratch") / operation_id,
        Path("staging") / oracle_id,
        Path("derived") / oracle_id,
    )
    # This preflight runs before output creation so an incorrect output path
    # cannot create an operation or artifact inside a protected input. The
    # output root itself may legitimately contain existing K4/K5 siblings.
    try:
        for relative_target in relative_write_targets:
            _ensure_output_not_forbidden(
                lexical_output / relative_target,
                protected_inputs,
            )
        output = _safe_output_root(output_root, intake_root)
        for relative_target in relative_write_targets:
            _ensure_output_not_forbidden(
                output / relative_target,
                protected_inputs,
            )
    except (
        OfficialBackupE1Error,
        OfficialBackupError,
        OfficialBackupKeyError,
        OfficialBackupSecureError,
    ) as exc:
        raise _convert_error(
            exc,
            code=getattr(exc, "code", "output_root_unsafe"),
            public_message=getattr(
                exc,
                "public_message",
                "official backup E1-D1 output root 不安全",
            ),
        ) from exc
    return output


def _run_bound_oracle(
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
) -> dict[str, Any]:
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
        return run_e1_locator_aggregate_oracle(connection)
    finally:
        try:
            if connection is not None:
                connection.close()
        finally:
            if key is not None:
                key.clear()


def _remove_publication_controls(staging: Path) -> None:
    try:
        if (
            not os.path.lexists(staging)
            or is_reparse_point(staging)
            or not stat.S_ISDIR(staging.lstat().st_mode)
        ):
            return
    except OSError:
        return
    for name in (
        "COMPLETE",
        "manifest.json",
        "verification-receipt.json",
    ):
        try:
            (staging / name).unlink(missing_ok=True)
        except OSError:
            pass


def create_official_backup_e1_locator_oracle(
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
    oracle_id: str,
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
        oracle_id,
        operation_id,
        code_commit,
    ) = _validate_inputs(
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_id=keyring_id,
        schema_id=schema_id,
        schema_manifest_sha256=schema_manifest_sha256,
        oracle_id=oracle_id,
        operation_id=operation_id,
        code_commit=code_commit,
    )
    output = _safe_oracle_output_root(
        output_root,
        intake_root=intake_root,
        schema_root=schema_root,
        keyring_path=keyring_path,
        operation_id=operation_id,
        oracle_id=oracle_id,
        forbidden_output_roots=forbidden_output_roots,
    )
    staging = output / "staging" / oracle_id
    destination = output / "derived" / oracle_id
    if os.path.lexists(staging) or os.path.lexists(destination):
        raise OfficialBackupE1D1Error(
            "oracle_artifact_conflict",
            "official backup E1-D1 artifact ID 已存在",
        )
    operation = _operation_directory(
        output,
        operation_id=operation_id,
        artifact_id=oracle_id,
        intake_id=intake_id,
        code_commit=code_commit,
        phase="e1_d1_create",
    )
    try:
        with _GlobalObservationLock():
            _require_no_heavy_operation(heavy_operation_counter)
            for lock_path in conflicting_lock_paths:
                _probe_conflicting_lock(lock_path)
            analysis = _run_bound_oracle(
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
            aggregates = analysis["aggregates"]
            report = _build_report(
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_id=keyring_id,
                schema_id=schema_id,
                schema_manifest_sha256=schema_manifest_sha256,
                oracle_id=oracle_id,
                code_commit=code_commit,
                aggregates=aggregates,
            )
            staging.mkdir(parents=True)
            write_json(staging / PUBLIC_REPORT_NAME, report)
        _finish_operation(
            operation,
            state="staging_ready",
            error_code=None,
            stdout_line=(
                f"oracle_artifact_id={oracle_id} "
                f"diagnosis_status={analysis['diagnosis_status']} "
                f"root_cause_classification="
                f"{analysis['root_cause_classification']} "
                "row_values_returned=false "
                "backupfiles_source_accessed=false staging_ready=true "
                "published=false\n"
            ),
        )
        return {
            "diagnosis_status": analysis["diagnosis_status"],
            "oracle_artifact_id": oracle_id,
            "root_cause_classification": analysis[
                "root_cause_classification"
            ],
            "row_values_returned": False,
            "backupfiles_source_accessed": False,
            "staging_ready": True,
        }
    except (
        OfficialBackupE1D1Error,
        OfficialBackupE1Error,
        OfficialBackupError,
        OfficialBackupKeyError,
        OfficialBackupSecureError,
    ) as exc:
        code = getattr(exc, "code", "oracle_create_failed")
        _finish_operation(
            operation,
            state="failed",
            error_code=code,
            stdout_line="",
        )
        if isinstance(exc, OfficialBackupE1D1Error):
            raise
        raise _convert_error(
            exc,
            code=code,
            public_message=getattr(
                exc,
                "public_message",
                "official backup E1-D1 创建失败",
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
            error_code="oracle_create_failed",
            stdout_line="",
        )
        raise _convert_error(
            exc,
            code="oracle_create_failed",
            public_message="official backup E1-D1 创建失败",
        ) from exc


def verify_and_publish_official_backup_e1_locator_oracle(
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
    oracle_id: str,
    operation_id: str,
    code_commit: str,
    heavy_operation_counter: Callable[
        [], int
    ] = _count_conflicting_heavy_operations,
    forbidden_output_roots: Sequence[Path] = (),
) -> dict[str, Any]:
    (
        source_id,
        intake_id,
        intake_manifest_sha256,
        keyring_id,
        schema_id,
        schema_manifest_sha256,
        oracle_id,
        operation_id,
        code_commit,
    ) = _validate_inputs(
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_id=keyring_id,
        schema_id=schema_id,
        schema_manifest_sha256=schema_manifest_sha256,
        oracle_id=oracle_id,
        operation_id=operation_id,
        code_commit=code_commit,
    )
    output = _safe_oracle_output_root(
        output_root,
        intake_root=intake_root,
        schema_root=schema_root,
        keyring_path=keyring_path,
        operation_id=operation_id,
        oracle_id=oracle_id,
        forbidden_output_roots=forbidden_output_roots,
    )
    staging = output / "staging" / oracle_id
    destination = output / "derived" / oracle_id
    operation = _operation_directory(
        output,
        operation_id=operation_id,
        artifact_id=oracle_id,
        intake_id=intake_id,
        code_commit=code_commit,
        phase="e1_d1_verify",
    )
    published_commit = False

    def finish_committed_publication(
        *,
        report: dict[str, Any],
        manifest_sha256: str,
        recovered_after_commit: bool,
    ) -> dict[str, Any]:
        operation_state_recorded = True
        try:
            _finish_operation(
                operation,
                state=(
                    "verified_published_recovered"
                    if recovered_after_commit
                    else "verified_published"
                ),
                error_code=None,
                stdout_line=(
                    f"oracle_artifact_id={oracle_id} "
                    f"manifest_sha256={manifest_sha256} "
                    "verifier_result=success published=true "
                    f"post_commit_recovered="
                    f"{str(recovered_after_commit).lower()}\n"
                ),
            )
        except OfficialBackupSecureError:
            # The immutable artifact and its published verifier are the final
            # authority after the atomic commit point.
            operation_state_recorded = False
        return {
            "diagnosis_status": report["diagnosis_status"],
            "manifest_sha256": manifest_sha256,
            "operation_state_recorded": operation_state_recorded,
            "oracle_artifact_id": oracle_id,
            "post_commit_recovered": recovered_after_commit,
            "published": True,
            "root_cause_classification": report[
                "root_cause_classification"
            ],
            "verifier_result": "success",
        }

    def recover_committed_publication(
        *,
        report: dict[str, Any],
        manifest_sha256: str,
    ) -> dict[str, Any]:
        verify_published_official_backup_e1_locator_oracle(
            destination,
            expected_source_id=source_id,
            expected_intake_id=intake_id,
            expected_intake_manifest_sha256=intake_manifest_sha256,
            expected_keyring_id=keyring_id,
            expected_schema_id=schema_id,
            expected_schema_manifest_sha256=schema_manifest_sha256,
            expected_oracle_id=oracle_id,
            expected_manifest_sha256=manifest_sha256,
        )
        return finish_committed_publication(
            report=report,
            manifest_sha256=manifest_sha256,
            recovered_after_commit=True,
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
                report = parse_canonical_json(
                    report_raw,
                    code="oracle_report_invalid",
                    public_message="official backup E1-D1 report 无效",
                )
            except (OSError, RealDiscoveryError) as exc:
                raise _convert_error(
                    exc,
                    code="oracle_staging_invalid",
                    public_message="official backup E1-D1 staging 无效",
                ) from exc
            report = _validate_report(
                report,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_id=keyring_id,
                schema_id=schema_id,
                schema_manifest_sha256=schema_manifest_sha256,
                oracle_id=oracle_id,
            )
            analysis = _run_bound_oracle(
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
            aggregates = analysis["aggregates"]
            recomputed = _build_report(
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_id=keyring_id,
                schema_id=schema_id,
                schema_manifest_sha256=schema_manifest_sha256,
                oracle_id=oracle_id,
                code_commit=code_commit,
                aggregates=aggregates,
            )
            if canonical_json(recomputed) != report_raw:
                raise OfficialBackupE1D1Error(
                    "independent_oracle_mismatch",
                    "official backup E1-D1 独立重算与 staging 不一致",
                )
            receipt = {
                "independent_aggregate_recalculation": True,
                "intake_artifact_id": intake_id,
                "intake_manifest_sha256": intake_manifest_sha256,
                "keyring_id": keyring_id,
                "oracle_artifact_id": oracle_id,
                "oracle_report_sha256": hashlib.sha256(
                    report_raw
                ).hexdigest(),
                "query_contract_sha256": QUERY_CONTRACT_SHA256,
                "result": "success",
                "schema_artifact_id": schema_id,
                "schema_manifest_sha256": schema_manifest_sha256,
                "schema_version": 1,
                "backupfiles_source_accessed": False,
                "row_values_returned": False,
                "verifier_code_commit": code_commit,
            }
            try:
                _reject_sensitive_output(receipt)
            except OfficialBackupKeyError as exc:
                raise _convert_error(
                    exc,
                    code="sensitive_output",
                    public_message=(
                        "official backup E1-D1 receipt 包含敏感内容"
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
                    f"oracle_artifact_id={oracle_id} "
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
        return finish_committed_publication(
            report=report,
            manifest_sha256=manifest_sha256,
            recovered_after_commit=False,
        )
    except (
        OfficialBackupE1D1Error,
        OfficialBackupE1Error,
        OfficialBackupError,
        OfficialBackupKeyError,
        OfficialBackupSecureError,
    ) as exc:
        if published_commit:
            return recover_committed_publication(
                report=report,
                manifest_sha256=manifest_sha256,
            )
        code = getattr(exc, "code", "oracle_verification_failed")
        _remove_publication_controls(staging)
        _finish_operation(
            operation,
            state="failed",
            error_code=code,
            stdout_line="",
        )
        if isinstance(exc, OfficialBackupE1D1Error):
            raise
        raise _convert_error(
            exc,
            code=code,
            public_message=getattr(
                exc,
                "public_message",
                "official backup E1-D1 独立验证失败",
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
            return recover_committed_publication(
                report=report,
                manifest_sha256=manifest_sha256,
            )
        _remove_publication_controls(staging)
        _finish_operation(
            operation,
            state="failed",
            error_code="oracle_verification_failed",
            stdout_line="",
        )
        raise _convert_error(
            exc,
            code="oracle_verification_failed",
            public_message="official backup E1-D1 独立验证失败",
        ) from exc


def verify_published_official_backup_e1_locator_oracle(
    artifact: Path,
    *,
    expected_source_id: str,
    expected_intake_id: str,
    expected_intake_manifest_sha256: str,
    expected_keyring_id: str,
    expected_schema_id: str,
    expected_schema_manifest_sha256: str,
    expected_oracle_id: str,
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
            code="oracle_report_invalid",
            public_message="official backup E1-D1 report 无效",
        )
        receipt, _ = read_manifest_bound_canonical_json(
            root / "verification-receipt.json",
            records["verification-receipt.json"],
            code="oracle_receipt_invalid",
            public_message="official backup E1-D1 receipt 无效",
        )
    except (KeyError, OSError, RealDiscoveryError) as exc:
        raise _convert_error(
            exc,
            code="oracle_artifact_invalid",
            public_message="official backup E1-D1 artifact 无效",
        ) from exc
    report = _validate_report(
        report,
        source_id=expected_source_id,
        intake_id=expected_intake_id,
        intake_manifest_sha256=expected_intake_manifest_sha256,
        keyring_id=expected_keyring_id,
        schema_id=expected_schema_id,
        schema_manifest_sha256=expected_schema_manifest_sha256,
        oracle_id=expected_oracle_id,
    )
    expected_receipt_fields = {
        "independent_aggregate_recalculation",
        "intake_artifact_id",
        "intake_manifest_sha256",
        "keyring_id",
        "oracle_artifact_id",
        "oracle_report_sha256",
        "query_contract_sha256",
        "result",
        "schema_artifact_id",
        "schema_manifest_sha256",
        "schema_version",
        "backupfiles_source_accessed",
        "row_values_returned",
        "verifier_code_commit",
    }
    if (
        not isinstance(receipt, dict)
        or set(receipt) != expected_receipt_fields
        or receipt["schema_version"] != 1
        or receipt["result"] != "success"
        or receipt["independent_aggregate_recalculation"] is not True
        or receipt["backupfiles_source_accessed"] is not False
        or receipt["row_values_returned"] is not False
        or receipt["intake_artifact_id"] != expected_intake_id
        or receipt["intake_manifest_sha256"]
        != expected_intake_manifest_sha256
        or receipt["keyring_id"] != expected_keyring_id
        or receipt["schema_artifact_id"] != expected_schema_id
        or receipt["schema_manifest_sha256"]
        != expected_schema_manifest_sha256
        or receipt["oracle_artifact_id"] != expected_oracle_id
        or receipt["oracle_report_sha256"]
        != hashlib.sha256(report_raw).hexdigest()
        or receipt["query_contract_sha256"] != QUERY_CONTRACT_SHA256
    ):
        raise OfficialBackupE1D1Error(
            "oracle_receipt_invalid",
            "official backup E1-D1 receipt 绑定无效",
        )
    _validate_code_commit(receipt["verifier_code_commit"])
    try:
        _reject_sensitive_output(receipt)
    except OfficialBackupKeyError as exc:
        raise _convert_error(
            exc,
            code="sensitive_output",
            public_message="official backup E1-D1 receipt 包含敏感内容",
        ) from exc
    return {
        "diagnosis_status": report["diagnosis_status"],
        "manifest_sha256": manifest_sha256,
        "oracle_artifact_id": expected_oracle_id,
        "root_cause_classification": report[
            "root_cause_classification"
        ],
        "verifier_result": "success",
    }

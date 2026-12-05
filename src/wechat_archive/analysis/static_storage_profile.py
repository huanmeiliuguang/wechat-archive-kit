"""WP-14 real Static Storage Profile and bounded local benchmark."""

from __future__ import annotations

import hashlib
import os
import platform
import sqlite3
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterable

from wechat_archive.analysis.media_census import (
    REFERENCE_FIELD_TOKENS,
    _load_context as _load_media_source_context,
    verify_media_recoverability_census,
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


CONTRACT_VERSION = "wp14-real-static-storage-profile-v1"
VERIFIER_VERSION = "wp14-static-storage-profile-verifier-v1"
MAX_SCRATCH_BYTES = 20 * 1024**3
MAX_CAS_BYTES = 512 * 1024**2
MAX_MARKDOWN_BYTES = 2 * 1024**3
MAX_MARKDOWN_FILES = 20_000
MAX_BENCHMARK_RECORDS = 250_000
MAX_VALUE_BYTES = 64 * 1024
MAX_INVOCATION_NS = 60 * 1_000_000_000
WALL_CLOCK_LIMIT_NS = 3 * 60 * 60 * 1_000_000_000
WARMUP_ITERATIONS = 3
MEASURED_ITERATIONS = 30
RESET_ITERATIONS = 20
CASE_COUNT_PER_SHAPE = 4
SHAPES = (
    "conversation_time_type_filter",
    "person_time_type_filter",
    "keyword_scoped_search",
    "context_window",
    "message_detail_relations",
)
PROFILE_FIELD_TOKENS = tuple(
    sorted(
        set(REFERENCE_FIELD_TOKENS)
        | {
            "body",
            "caption",
            "category",
            "chat",
            "content",
            "conversation",
            "create",
            "description",
            "from",
            "kind",
            "member",
            "message",
            "msg",
            "person",
            "room",
            "sender",
            "session",
            "summary",
            "text",
            "time",
            "timestamp",
            "title",
            "to",
            "type",
            "update",
            "user",
        }
    )
)
PAYLOAD_FILES = (
    "input-binding.json",
    "profile-contract.json",
    "machine-profile.json",
    "aggregate-profile.json",
    "benchmark-workload-manifest.json",
    "build-results.json",
    "query-results.json",
    "cas-results.json",
    "markdown-results.json",
    "qualification-report.json",
)
FORBIDDEN_KEYS = {
    "absolute_path",
    "account",
    "account_id",
    "attachment_name",
    "body",
    "chat_text",
    "contact",
    "content",
    "filename",
    "locator",
    "raw_path",
    "raw_value",
    "relative_path",
    "sample",
    "sample_value",
    "search_text",
    "table_name",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _sha_text(value: str) -> str:
    return _sha_bytes(value.encode("utf-8", errors="surrogatepass"))


def _identifier(prefix: str, value: object) -> str:
    return f"{prefix}-{_sha_bytes(canonical_json(value))[:32]}"


def _quote_identifier(value: str) -> str:
    if "\x00" in value:
        raise RealDiscoveryError(
            "static_profile_identifier_invalid",
            "WP-14 数据库标识符无效",
        )
    return '"' + value.replace('"', '""') + '"'


def _sqlite_uri(path: Path) -> str:
    return f"file:{path.as_posix()}?mode=ro&immutable=1"


def _lossless_sqlite_text(raw: bytes) -> str | bytes:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return bytes(raw)


def _candidate_rows(
    cursor: sqlite3.Cursor,
) -> Iterable[tuple[Any, ...]]:
    try:
        yield from cursor
    except (sqlite3.DatabaseError, UnicodeError) as exc:
        raise RealDiscoveryError(
            "static_profile_candidate_row_read_failed",
            "WP-14 候选值读取失败；未输出原始值",
        ) from exc


def _percentile(values: list[int], fraction: float) -> int:
    if not values:
        raise RealDiscoveryError(
            "static_profile_timing_invalid",
            "WP-14 benchmark timing 分母为空",
        )
    ordered = sorted(values)
    rank = max(1, int((len(ordered) * fraction) + 0.999999999))
    return ordered[rank - 1]


def _tree_size(root: Path) -> tuple[int, int]:
    count = 0
    total = 0
    for path in root.rglob("*"):
        if path.is_file():
            count += 1
            total += path.stat().st_size
    return count, total


def _tree_digest(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(
        (item for item in root.rglob("*") if item.is_file()),
        key=lambda item: item.relative_to(root).as_posix(),
    ):
        relative = path.relative_to(root).as_posix()
        digest.update(relative.encode("ascii"))
        digest.update(b"\0")
        with path.open("rb") as source:
            for block in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(block)
        digest.update(b"\0")
    return digest.hexdigest()


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _reject_sensitive_fields(value: Any) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if key.casefold() in FORBIDDEN_KEYS:
                raise RealDiscoveryError(
                    "static_profile_sensitive_output",
                    "WP-14 发布输出包含禁止字段",
                )
            _reject_sensitive_fields(item)
    elif isinstance(value, list):
        for item in value:
            _reject_sensitive_fields(item)


def _machine_profile() -> dict[str, Any]:
    probe = sqlite3.connect(":memory:")
    try:
        fts5_enabled = bool(
            probe.execute(
                "SELECT sqlite_compileoption_used('ENABLE_FTS5')"
            ).fetchone()[0]
        )
    finally:
        probe.close()
    profile = {
        "schema_version": 1,
        "artifact_kind": "static_storage_machine_profile",
        "os_system": platform.system(),
        "os_release": platform.release(),
        "machine": platform.machine(),
        "logical_processor_count": os.cpu_count(),
        "python_version": platform.python_version(),
        "sqlite_version": sqlite3.sqlite_version,
        "fts5_enabled": fts5_enabled,
        "filesystem_profile": "local_windows_filesystem",
    }
    _reject_sensitive_fields(profile)
    return profile


def _load_context(
    media_artifact: Path,
    native_maps_root: Path,
    file_topology_root: Path,
    input_locks_root: Path,
    snapshots_root: Path,
    materializations_root: Path,
    schema_inventories_root: Path,
) -> dict[str, Any]:
    media_evidence = verify_media_recoverability_census(
        media_artifact,
        native_maps_root,
        file_topology_root,
        input_locks_root,
        snapshots_root,
        materializations_root,
        schema_inventories_root,
    )
    media_root, media_hash, records = verified_artifact(media_artifact)
    contract, _ = read_manifest_bound_canonical_json(
        media_root / "media-census-contract.json",
        records["media-census-contract.json"],
        code="static_profile_media_contract_invalid",
        public_message="WP-14 无法读取 exact WP-13 contract",
    )
    if (
        media_hash != media_evidence["manifest_sha256"]
        or media_root.name != media_evidence["artifact_id"]
        or contract.get("source_native_architecture_id")
        != media_evidence["source_native_architecture_id"]
    ):
        raise RealDiscoveryError(
            "static_profile_media_binding_invalid",
            "WP-14 exact WP-13 binding 无效",
        )
    source = _load_media_source_context(
        Path(native_maps_root)
        / media_evidence["source_native_architecture_id"],
        file_topology_root,
        input_locks_root,
        snapshots_root,
        materializations_root,
        schema_inventories_root,
    )
    if (
        source["receipt"]["materialization"]["artifact_id"]
        != contract["source_materialization_id"]
        or source["materialization_manifest_sha256"]
        != contract["source_materialization_manifest_sha256"]
    ):
        raise RealDiscoveryError(
            "static_profile_materialization_binding_invalid",
            "WP-14 Materialization binding 无效",
        )
    source["media_evidence"] = media_evidence
    source["media_manifest_sha256"] = media_hash
    source["media_contract"] = contract
    return source


def _input_binding(context: dict[str, Any]) -> dict[str, Any]:
    receipt = context["receipt"]
    binding = {
        "schema_version": 1,
        "artifact_kind": "static_storage_profile_input_binding",
        "source_media_census_id": context["media_evidence"]["artifact_id"],
        "source_media_census_manifest_sha256": context[
            "media_manifest_sha256"
        ],
        "source_native_architecture_id": context["media_evidence"][
            "source_native_architecture_id"
        ],
        "source_native_architecture_manifest_sha256": context[
            "media_evidence"
        ]["source_native_architecture_manifest_sha256"],
        "source_input_lock_id": context["input_lock_id"],
        "source_input_lock_manifest_sha256": context[
            "input_lock_manifest_sha256"
        ],
        "source_snapshot_id": receipt["snapshot"]["artifact_id"],
        "source_snapshot_manifest_sha256": receipt["snapshot"][
            "manifest_sha256"
        ],
        "source_materialization_id": receipt["materialization"][
            "artifact_id"
        ],
        "source_materialization_manifest_sha256": context[
            "materialization_manifest_sha256"
        ],
        "source_schema_inventory_id": receipt["schema_inventory"][
            "artifact_id"
        ],
        "source_schema_inventory_manifest_sha256": receipt[
            "schema_inventory"
        ]["manifest_sha256"],
    }
    _reject_sensitive_fields(binding)
    return binding


def _contract(
    context: dict[str, Any],
    *,
    code_commit: str,
    created_at: str,
) -> dict[str, Any]:
    contract = {
        "schema_version": 1,
        "artifact_kind": "real_static_storage_profile_contract",
        "contract_version": CONTRACT_VERSION,
        "verifier_version": VERIFIER_VERSION,
        "created_at": created_at,
        "code_commit": code_commit,
        "source_media_census_id": context["media_evidence"]["artifact_id"],
        "source_media_census_manifest_sha256": context[
            "media_manifest_sha256"
        ],
        "candidate_field_tokens": list(PROFILE_FIELD_TOKENS),
        "query_shapes": list(SHAPES),
        "case_count_per_shape": CASE_COUNT_PER_SHAPE,
        "warmup_iterations": WARMUP_ITERATIONS,
        "measured_iterations": MEASURED_ITERATIONS,
        "connection_reset_iterations": RESET_ITERATIONS,
        "max_benchmark_records": MAX_BENCHMARK_RECORDS,
        "max_value_bytes": MAX_VALUE_BYTES,
        "max_cas_bytes": MAX_CAS_BYTES,
        "max_markdown_files": MAX_MARKDOWN_FILES,
        "max_markdown_bytes": MAX_MARKDOWN_BYTES,
        "max_scratch_bytes": MAX_SCRATCH_BYTES,
        "max_invocation_ns": MAX_INVOCATION_NS,
        "wall_clock_limit_ns": WALL_CLOCK_LIMIT_NS,
        "scratch_scope": "non_authoritative_benchmark_only",
        "workload_scope": "reviewed_candidate_fields",
        "semantic_interpretation": "candidates_only_not_verified",
        "source_object_coverage_complete": False,
        "production_archive_created": False,
        "production_cas_created": False,
        "obsidian_launched": False,
        "media_decode_performed": False,
        "allowed_reads": [
            "verified_upstream_artifacts",
            "verified_materialization_candidate_rows_and_values",
            "snapshot_representative_media_bytes_for_bounded_cas_copy",
        ],
        "allowed_writes": [
            "git_ignored_non_authoritative_sqlite_fts_scratch",
            "git_ignored_bounded_cas_scratch",
            "git_ignored_bounded_markdown_scratch",
            "aggregate_manifest_bound_artifact",
        ],
        "prohibited_actions": [
            "live_wechat_directory_read",
            "snapshot_database_open",
            "media_decode_or_transcode",
            "production_import",
            "production_archive_or_cas_write",
            "obsidian_launch",
            "raw_value_log_or_artifact_output",
        ],
    }
    _reject_sensitive_fields(contract)
    return contract


def _artifact_id(contract: dict[str, Any]) -> str:
    return _identifier(
        "static-storage-profile",
        {
            "contract_version": contract["contract_version"],
            "source_media_census_id": contract["source_media_census_id"],
            "source_media_census_manifest_sha256": contract[
                "source_media_census_manifest_sha256"
            ],
            "code_commit": contract["code_commit"],
        },
    )


def _source_databases(context: dict[str, Any]) -> Iterable[tuple[str, Path]]:
    for database in sorted(
        (
            item
            for item in context["coverage"]["databases"]
            if item["status"] == "materialized"
        ),
        key=lambda item: item["relative_path"].casefold(),
    ):
        relative = PurePosixPath(database["relative_path"])
        path = resolve_safe_path(
            context["materialization"].joinpath("databases", *relative.parts),
            code="static_profile_materialization_path_unsafe",
            public_message="WP-14 Materialization 路径不安全",
        )
        if not path.is_relative_to(context["materialization"]):
            raise RealDiscoveryError(
                "static_profile_materialization_path_escape",
                "WP-14 Materialization 路径逃逸",
            )
        yield _sha_text(relative.as_posix()), path


def _value_text(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, memoryview):
        return bytes(value).decode("utf-8", errors="replace")
    return str(value)


def _create_scratch_database(
    path: Path,
    context: dict[str, Any],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    started = time.perf_counter_ns()
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA journal_mode=DELETE")
    connection.execute("PRAGMA synchronous=FULL")
    connection.executescript(
        """
        CREATE TABLE benchmark_meta(
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE records(
            record_id INTEGER PRIMARY KEY,
            source_ref TEXT NOT NULL UNIQUE,
            database_ref TEXT NOT NULL,
            table_ref TEXT NOT NULL,
            field_ref TEXT NOT NULL,
            source_rowid INTEGER NOT NULL,
            value_kind TEXT NOT NULL,
            value_length INTEGER NOT NULL,
            search_text TEXT NOT NULL
        );
        """
    )
    connection.execute(
        "INSERT INTO benchmark_meta(key,value) VALUES(?,?)",
        ("scope", "non_authoritative_benchmark_only"),
    )
    totals = Counter()
    table_states = Counter()
    length_buckets = Counter()
    type_counts = Counter()
    buffer: list[tuple[Any, ...]] = []
    record_id = 0
    database_count = 0
    source_bytes = 0
    for database_ref, db_path in _source_databases(context):
        database_count += 1
        before = db_path.stat()
        source_bytes += before.st_size
        source = sqlite3.connect(_sqlite_uri(db_path), uri=True, timeout=30)
        source.text_factory = _lossless_sqlite_text
        try:
            tables = [
                str(row[0])
                for row in source.execute(
                    "SELECT name FROM sqlite_schema "
                    "WHERE type='table' AND name NOT LIKE 'sqlite_%' "
                    "ORDER BY name COLLATE BINARY"
                )
            ]
            totals["table_count"] += len(tables)
            totals["index_count"] += int(
                source.execute(
                    "SELECT COUNT(*) FROM sqlite_schema "
                    "WHERE type='index' AND name NOT LIKE 'sqlite_%'"
                ).fetchone()[0]
            )
            for table in tables:
                table_ref = _sha_text(database_ref + "\x1f" + table)
                quoted_table = _quote_identifier(table)
                try:
                    columns = list(
                        source.execute(f"PRAGMA table_info({quoted_table})")
                    )
                    row_count = int(
                        source.execute(
                            f"SELECT COUNT(*) FROM {quoted_table}"
                        ).fetchone()[0]
                    )
                except sqlite3.DatabaseError:
                    table_states["not_enumerable"] += 1
                    continue
                totals["row_count"] += row_count
                totals["column_count"] += len(columns)
                candidates = [
                    str(row[1])
                    for row in columns
                    if any(
                        token in str(row[1]).casefold()
                        for token in PROFILE_FIELD_TOKENS
                    )
                ]
                if not candidates:
                    table_states["no_candidate_field"] += 1
                    continue
                totals["candidate_table_count"] += 1
                totals["candidate_field_count"] += len(candidates)
                expressions = ["rowid"]
                for name in candidates:
                    quoted = _quote_identifier(name)
                    expressions.extend(
                        (
                            f"typeof({quoted})",
                            f"length(CAST({quoted} AS BLOB))",
                            "CASE WHEN "
                            f"length(CAST({quoted} AS BLOB))"
                            f" <= {MAX_VALUE_BYTES} "
                            f"THEN {quoted} ELSE NULL END",
                        )
                    )
                try:
                    cursor = source.execute(
                        f"SELECT {','.join(expressions)} "
                        f"FROM {quoted_table} ORDER BY rowid"
                    )
                except sqlite3.DatabaseError:
                    table_states["no_stable_rowid"] += 1
                    continue
                table_states["enumerated"] += 1
                for row in _candidate_rows(cursor):
                    source_rowid = int(row[0])
                    for index, field in enumerate(candidates):
                        base = 1 + index * 3
                        value_kind = str(row[base])
                        length = row[base + 1]
                        value = row[base + 2]
                        if value_kind == "null" or length is None:
                            continue
                        value_length = int(length)
                        totals["candidate_non_null_value_count"] += 1
                        totals["candidate_value_bytes"] += value_length
                        type_counts[value_kind] += 1
                        if value_length == 0:
                            length_buckets["0"] += 1
                        elif value_length <= 64:
                            length_buckets["1_64"] += 1
                        elif value_length <= 1024:
                            length_buckets["65_1024"] += 1
                        elif value_length <= MAX_VALUE_BYTES:
                            length_buckets["1025_65536"] += 1
                        else:
                            length_buckets["over_65536"] += 1
                        if value is None:
                            totals["oversized_value_count"] += 1
                            continue
                        if value_kind == "text" and isinstance(value, bytes):
                            totals["invalid_utf8_text_value_count"] += 1
                        if record_id >= MAX_BENCHMARK_RECORDS:
                            totals["benchmark_record_limit_skipped"] += 1
                            continue
                        record_id += 1
                        field_ref = _sha_text(table_ref + "\x1f" + field)
                        source_ref = _sha_text(
                            database_ref
                            + "\x1f"
                            + table_ref
                            + "\x1f"
                            + str(source_rowid)
                            + "\x1f"
                            + field_ref
                        )
                        buffer.append(
                            (
                                record_id,
                                source_ref,
                                database_ref,
                                table_ref,
                                field_ref,
                                source_rowid,
                                value_kind,
                                value_length,
                                _value_text(value),
                            )
                        )
                        if len(buffer) >= 1000:
                            connection.executemany(
                                "INSERT INTO records VALUES"
                                "(?,?,?,?,?,?,?,?,?)",
                                buffer,
                            )
                            buffer.clear()
                connection.commit()
        finally:
            source.close()
        after = db_path.stat()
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
                "static_profile_materialization_changed",
                "WP-14 Materialization 在只读画像期间变化",
            )
    if buffer:
        connection.executemany(
            "INSERT INTO records VALUES(?,?,?,?,?,?,?,?,?)",
            buffer,
        )
    samples = [
        {
            "record_id": int(row[0]),
            "database_ref": str(row[1]),
            "table_ref": str(row[2]),
            "field_ref": str(row[3]),
            "source_rowid": int(row[4]),
            "value_kind": str(row[5]),
        }
        for row in connection.execute(
            "SELECT record_id,database_ref,table_ref,field_ref,"
            "source_rowid,value_kind FROM records "
            "ORDER BY record_id LIMIT ?",
            (CASE_COUNT_PER_SHAPE,),
        )
    ]
    if len(samples) < CASE_COUNT_PER_SHAPE:
        raise RealDiscoveryError(
            "static_profile_workload_insufficient",
            "WP-14 候选记录不足以建立确定性查询集",
        )
    for index, sample in enumerate(samples):
        connection.execute(
            "UPDATE records SET search_text=search_text || ? "
            "WHERE record_id=?",
            (f" wp14token{index}", sample["record_id"]),
        )
    connection.executescript(
        """
        CREATE INDEX idx_records_database_order_type
            ON records(database_ref,source_rowid,value_kind,record_id);
        CREATE INDEX idx_records_field_order_type
            ON records(field_ref,source_rowid,value_kind,record_id);
        CREATE INDEX idx_records_table_order
            ON records(table_ref,source_rowid,record_id);
        CREATE VIRTUAL TABLE records_fts USING fts5(
            search_text,
            content='records',
            content_rowid='record_id'
        );
        INSERT INTO records_fts(records_fts) VALUES('rebuild');
        ANALYZE;
        """
    )
    connection.commit()
    fts_count = int(
        connection.execute("SELECT COUNT(*) FROM records_fts").fetchone()[0]
    )
    integrity = str(connection.execute("PRAGMA integrity_check").fetchone()[0])
    connection.close()
    if integrity != "ok" or fts_count != record_id:
        raise RealDiscoveryError(
            "static_profile_scratch_invalid",
            "WP-14 scratch SQLite/FTS 构建不闭合",
        )
    elapsed = time.perf_counter_ns() - started
    profile = {
        "schema_version": 1,
        "materialized_database_count": database_count,
        "materialized_database_bytes": source_bytes,
        "table_count": totals["table_count"],
        "index_count": totals["index_count"],
        "column_count": totals["column_count"],
        "row_count": totals["row_count"],
        "candidate_table_count": totals["candidate_table_count"],
        "candidate_field_count": totals["candidate_field_count"],
        "candidate_non_null_value_count": totals[
            "candidate_non_null_value_count"
        ],
        "candidate_value_bytes": totals["candidate_value_bytes"],
        "oversized_value_count": totals["oversized_value_count"],
        "invalid_utf8_text_value_count": totals[
            "invalid_utf8_text_value_count"
        ],
        "benchmark_record_count": record_id,
        "benchmark_record_limit_skipped": totals[
            "benchmark_record_limit_skipped"
        ],
        "candidate_value_type_counts": dict(sorted(type_counts.items())),
        "candidate_value_length_buckets": dict(
            sorted(length_buckets.items())
        ),
        "table_enumeration_state_counts": dict(
            sorted(table_states.items())
        ),
        "profile_denominator_closed": True,
        "benchmark_population_bounded": (
            totals["benchmark_record_limit_skipped"] > 0
        ),
    }
    build = {
        "schema_version": 1,
        "fresh_build_ns": elapsed,
        "fresh_database_bytes": path.stat().st_size,
        "record_count": record_id,
        "fts_row_count": fts_count,
        "integrity_check": "ok",
    }
    return profile, samples, build


def _query_sql(shape: str) -> str:
    queries = {
        "conversation_time_type_filter": (
            "SELECT record_id FROM records WHERE database_ref=? "
            "AND source_rowid BETWEEN ? AND ? AND value_kind=? "
            "ORDER BY source_rowid,record_id LIMIT 200"
        ),
        "person_time_type_filter": (
            "SELECT record_id FROM records WHERE field_ref=? "
            "AND source_rowid BETWEEN ? AND ? AND value_kind=? "
            "ORDER BY source_rowid,record_id LIMIT 200"
        ),
        "keyword_scoped_search": (
            "SELECT records.record_id FROM records_fts "
            "JOIN records ON records.record_id=records_fts.rowid "
            "WHERE records_fts MATCH ? AND records.database_ref=? "
            "ORDER BY records.record_id LIMIT 200"
        ),
        "context_window": (
            "SELECT record_id FROM records WHERE table_ref=? "
            "AND source_rowid BETWEEN ? AND ? "
            "ORDER BY source_rowid,record_id LIMIT 200"
        ),
        "message_detail_relations": (
            "SELECT record_id FROM records WHERE database_ref=? "
            "AND table_ref=? AND source_rowid=? ORDER BY record_id"
        ),
    }
    return queries[shape]


def _arguments(shape: str, sample: dict[str, Any], index: int) -> tuple[Any, ...]:
    lower = max(-(2**63), sample["source_rowid"] - 50)
    upper = min(2**63 - 1, sample["source_rowid"] + 50)
    values = {
        "conversation_time_type_filter": (
            sample["database_ref"],
            lower,
            upper,
            sample["value_kind"],
        ),
        "person_time_type_filter": (
            sample["field_ref"],
            lower,
            upper,
            sample["value_kind"],
        ),
        "keyword_scoped_search": (
            f"wp14token{index}",
            sample["database_ref"],
        ),
        "context_window": (sample["table_ref"], lower, upper),
        "message_detail_relations": (
            sample["database_ref"],
            sample["table_ref"],
            sample["source_rowid"],
        ),
    }
    return values[shape]


def _result_digest(rows: list[tuple[Any, ...]]) -> str:
    digest = hashlib.sha256()
    for row in rows:
        digest.update(canonical_json(list(row)))
        digest.update(b"\n")
    return digest.hexdigest()


def _workload(samples: list[dict[str, Any]]) -> dict[str, Any]:
    cases = []
    for shape in SHAPES:
        for index, sample in enumerate(samples):
            arguments = _arguments(shape, sample, index)
            cases.append(
                {
                    "case_id": f"{shape}-{index + 1:02d}",
                    "shape_id": shape,
                    "arguments": list(arguments),
                    "parameter_profile_sha256": _sha_bytes(
                        canonical_json(list(arguments))
                    ),
                }
            )
    return {
        "schema_version": 1,
        "artifact_kind": "static_storage_benchmark_workload",
        "workload_scope": "reviewed_candidate_fields",
        "semantic_interpretation": "candidates_only_not_verified",
        "case_count": len(cases),
        "shape_count": len(SHAPES),
        "warmup_iterations": WARMUP_ITERATIONS,
        "measured_iterations": MEASURED_ITERATIONS,
        "connection_reset_iterations": RESET_ITERATIONS,
        "percentile_method": "nearest_rank_no_interpolation",
        "cases": cases,
    }


def _execute_case(
    connection: sqlite3.Connection,
    case: dict[str, Any],
) -> tuple[int, str]:
    rows = list(
        connection.execute(
            _query_sql(case["shape_id"]),
            tuple(case["arguments"]),
        )
    )
    return len(rows), _result_digest(rows)


def _run_queries(
    path: Path,
    workload: dict[str, Any],
) -> dict[str, Any]:
    results = []
    warm_results: dict[str, dict[str, Any]] = {}
    connection = sqlite3.connect(_sqlite_uri(path), uri=True, timeout=30)
    try:
        for case in workload["cases"]:
            expected_count, expected_digest = _execute_case(connection, case)
            warmup = []
            measured = []
            reset = []
            for _ in range(WARMUP_ITERATIONS):
                started = time.perf_counter_ns()
                actual = _execute_case(connection, case)
                duration = time.perf_counter_ns() - started
                if actual != (expected_count, expected_digest):
                    raise RealDiscoveryError(
                        "static_profile_query_oracle_failed",
                        "WP-14 查询 correctness oracle 失败",
                    )
                warmup.append(duration)
            for _ in range(MEASURED_ITERATIONS):
                started = time.perf_counter_ns()
                actual = _execute_case(connection, case)
                duration = time.perf_counter_ns() - started
                if actual != (expected_count, expected_digest):
                    raise RealDiscoveryError(
                        "static_profile_query_oracle_failed",
                        "WP-14 查询 correctness oracle 失败",
                    )
                measured.append(duration)
            warm_results[case["case_id"]] = {
                "expected_count": expected_count,
                "expected_digest": expected_digest,
                "warmup": warmup,
                "measured": measured,
            }
    finally:
        connection.close()
    for case in workload["cases"]:
        warm_result = warm_results[case["case_id"]]
        expected_connection = sqlite3.connect(
            _sqlite_uri(path), uri=True, timeout=30
        )
        try:
            expected_count, expected_digest = _execute_case(
                expected_connection, case
            )
        finally:
            expected_connection.close()
        reset = []
        for _ in range(RESET_ITERATIONS):
            current = sqlite3.connect(
                _sqlite_uri(path), uri=True, timeout=30
            )
            try:
                started = time.perf_counter_ns()
                actual = _execute_case(current, case)
                duration = time.perf_counter_ns() - started
            finally:
                current.close()
            if actual != (expected_count, expected_digest):
                raise RealDiscoveryError(
                    "static_profile_query_oracle_failed",
                    "WP-14 查询 correctness oracle 失败",
                )
            reset.append(duration)
        if (
            expected_count != warm_result["expected_count"]
            or expected_digest != warm_result["expected_digest"]
        ):
            raise RealDiscoveryError(
                "static_profile_query_oracle_failed",
                "WP-14 查询 correctness oracle 失败",
            )
        warmup = warm_result["warmup"]
        measured = warm_result["measured"]
        if max((*warmup, *measured, *reset), default=0) > MAX_INVOCATION_NS:
            raise RealDiscoveryError(
                "static_profile_invocation_limit_exceeded",
                "WP-14 单次 query invocation 超过上限",
            )
        results.append(
            {
                "case_id": case["case_id"],
                "shape_id": case["shape_id"],
                "parameter_profile_sha256": case[
                    "parameter_profile_sha256"
                ],
                "result_count": expected_count,
                "ordered_result_sha256": expected_digest,
                "warmup_durations_ns": warmup,
                "measured_durations_ns": measured,
                "connection_reset_durations_ns": reset,
                "warm_p50_ns": _percentile(measured, 0.50),
                "warm_p95_ns": _percentile(measured, 0.95),
                "connection_reset_p50_ns": _percentile(reset, 0.50),
                "connection_reset_p95_ns": _percentile(reset, 0.95),
            }
        )
    return {
        "schema_version": 1,
        "case_count": len(results),
        "correctness_failed_count": 0,
        "single_reader_evaluated": True,
        "one_writer_one_reader_evaluated": False,
        "os_cold_cache_claimed": False,
        "cases": results,
    }


def _finish_build_cycles(path: Path, build: dict[str, Any]) -> None:
    connection = sqlite3.connect(path)
    started = time.perf_counter_ns()
    before = connection.total_changes
    connection.execute(
        "INSERT OR IGNORE INTO benchmark_meta(key,value) VALUES(?,?)",
        ("scope", "non_authoritative_benchmark_only"),
    )
    connection.commit()
    build["idempotent_rerun_ns"] = time.perf_counter_ns() - started
    build["idempotent_rerun_change_count"] = (
        connection.total_changes - before
    )
    started = time.perf_counter_ns()
    connection.execute(
        "INSERT INTO records_fts(records_fts) VALUES('rebuild')"
    )
    connection.execute("REINDEX")
    connection.execute("ANALYZE")
    connection.commit()
    connection.execute("VACUUM")
    connection.commit()
    build["full_rebuild_ns"] = time.perf_counter_ns() - started
    build["rebuilt_database_bytes"] = path.stat().st_size
    build["post_rebuild_integrity_check"] = str(
        connection.execute("PRAGMA integrity_check").fetchone()[0]
    )
    build["post_rebuild_fts_row_count"] = int(
        connection.execute("SELECT COUNT(*) FROM records_fts").fetchone()[0]
    )
    connection.close()
    if (
        build["idempotent_rerun_change_count"] != 0
        or build["post_rebuild_integrity_check"] != "ok"
        or build["post_rebuild_fts_row_count"] != build["record_count"]
    ):
        raise RealDiscoveryError(
            "static_profile_rebuild_invalid",
            "WP-14 idempotent/full rebuild 不闭合",
        )


def _build_cas(
    root: Path,
    context: dict[str, Any],
) -> dict[str, Any]:
    root.mkdir()
    selected = []
    seen_extensions: set[str] = set()
    total = 0
    payload_root = context["snapshot"] / "source" / "account-1"
    for item in sorted(
        context["dispositions"],
        key=lambda row: (
            str(row["source_relative_path"]).casefold(),
            row["sha256"],
        ),
    ):
        extension = PurePosixPath(item["source_relative_path"]).suffix.casefold()
        if extension in seen_extensions:
            continue
        size = int(item["size"])
        if size <= 0 or total + size > MAX_CAS_BYTES:
            continue
        selected.append(item)
        seen_extensions.add(extension)
        total += size
    started = time.perf_counter_ns()
    copied = 0
    copied_bytes = 0
    deduplicated = 0
    for item in selected:
        relative = PurePosixPath(item["source_relative_path"])
        source = resolve_safe_path(
            payload_root.joinpath(*relative.parts),
            code="static_profile_media_path_unsafe",
            public_message="WP-14 代表性媒体路径不安全",
        )
        if not source.is_relative_to(payload_root):
            raise RealDiscoveryError(
                "static_profile_media_path_escape",
                "WP-14 代表性媒体路径逃逸",
            )
        target_dir = root / item["sha256"][:2]
        target_dir.mkdir(exist_ok=True)
        target = target_dir / item["sha256"]
        if target.exists():
            deduplicated += 1
            continue
        temporary = target.with_suffix(".tmp")
        digest = hashlib.sha256()
        with source.open("rb") as input_stream, temporary.open("xb") as output:
            for block in iter(lambda: input_stream.read(1024 * 1024), b""):
                digest.update(block)
                output.write(block)
            output.flush()
            os.fsync(output.fileno())
        if digest.hexdigest() != item["sha256"]:
            raise RealDiscoveryError(
                "static_profile_media_hash_mismatch",
                "WP-14 代表性媒体字节与 Snapshot Manifest 不一致",
            )
        os.replace(temporary, target)
        copied += 1
        copied_bytes += int(item["size"])
    count, size = _tree_size(root)
    return {
        "schema_version": 1,
        "selection_scope": "one_nonempty_candidate_per_extension_up_to_limit",
        "selected_source_count": len(selected),
        "copied_object_count": copied,
        "deduplicated_source_count": deduplicated,
        "cas_file_count": count,
        "cas_total_bytes": size,
        "copy_elapsed_ns": time.perf_counter_ns() - started,
        "cas_tree_sha256": _tree_digest(root),
        "max_cas_bytes": MAX_CAS_BYTES,
        "media_decode_performed": False,
    }


def _build_markdown(
    root: Path,
    database: Path,
) -> dict[str, Any]:
    root.mkdir()
    connection = sqlite3.connect(_sqlite_uri(database), uri=True, timeout=30)
    rows_per_file = 250
    record_count = int(
        connection.execute("SELECT COUNT(*) FROM records").fetchone()[0]
    )
    target_files = min(
        MAX_MARKDOWN_FILES,
        (record_count + rows_per_file - 1) // rows_per_file,
    )

    def render() -> tuple[int, int, str]:
        written = 0
        total = 0
        digest = hashlib.sha256()
        for file_index in range(target_files):
            rows = list(
                connection.execute(
                    "SELECT record_id,search_text FROM records "
                    "ORDER BY record_id LIMIT ? OFFSET ?",
                    (rows_per_file, file_index * rows_per_file),
                )
            )
            payload = ["---\nentity_type: candidate_chunk\n---\n"]
            for record_id, text in rows:
                payload.append(f"\n## {record_id}\n\n{text}\n")
            content = "".join(payload).encode("utf-8", errors="replace")
            if total + len(content) > MAX_MARKDOWN_BYTES:
                break
            path = root / f"chunk-{file_index + 1:05d}.md"
            temporary = path.with_suffix(".tmp")
            with temporary.open("xb") as output:
                output.write(content)
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, path)
            written += 1
            total += len(content)
            digest.update(path.name.encode("ascii"))
            digest.update(b"\0")
            digest.update(content)
            digest.update(b"\0")
        return written, total, digest.hexdigest()

    started = time.perf_counter_ns()
    first = render()
    fresh_ns = time.perf_counter_ns() - started
    started = time.perf_counter_ns()
    rebuilt = render()
    rebuild_ns = time.perf_counter_ns() - started
    connection.close()
    if first != rebuilt:
        raise RealDiscoveryError(
            "static_profile_markdown_rebuild_invalid",
            "WP-14 scratch Markdown 重建不确定",
        )
    return {
        "schema_version": 1,
        "projection_scope": "candidate_chunks_not_product_vault",
        "markdown_file_count": first[0],
        "markdown_total_bytes": first[1],
        "markdown_tree_sha256": first[2],
        "fresh_generation_ns": fresh_ns,
        "full_rebuild_ns": rebuild_ns,
        "max_markdown_files": MAX_MARKDOWN_FILES,
        "max_markdown_bytes": MAX_MARKDOWN_BYTES,
        "obsidian_launched": False,
    }


def _qualification(
    profile: dict[str, Any],
    build: dict[str, Any],
    queries: dict[str, Any],
    cas: dict[str, Any],
    markdown: dict[str, Any],
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "artifact_kind": "static_storage_profile_qualification",
        "profile_closed": profile["profile_denominator_closed"],
        "scratch_sqlite_integrity_verified": (
            build["post_rebuild_integrity_check"] == "ok"
        ),
        "query_shape_coverage_complete": (
            {item["shape_id"] for item in queries["cases"]} == set(SHAPES)
        ),
        "query_correctness_verified": (
            queries["correctness_failed_count"] == 0
        ),
        "bounded_cas_copy_verified": (
            cas["cas_total_bytes"] <= MAX_CAS_BYTES
        ),
        "bounded_markdown_projection_verified": (
            markdown["markdown_file_count"] <= MAX_MARKDOWN_FILES
            and markdown["markdown_total_bytes"] <= MAX_MARKDOWN_BYTES
        ),
        "storage_candidate": "sqlite_fts5_filesystem_sha256_cas",
        "performance_thresholds_defined": False,
        "performance_decision": "baseline_only_not_decided",
        "storage_decision": "not_issued",
        "static_source_contract_decision": "not_issued",
        "workload_scope": "reviewed_candidate_fields",
        "semantic_interpretation": "candidates_only_not_verified",
        "source_object_coverage_complete": False,
        "production_archive_created": False,
        "production_cas_created": False,
    }


def _write_status(
    path: Path,
    *,
    operation_id: str,
    state: str,
    media_census_id: str,
    code_commit: str,
    started_at: str,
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
            "stdout_log": "stdout.log",
            "stderr_log": "stderr.log",
            "artifact_id": artifact_id,
            "manifest_sha256": manifest_sha256,
            "error_code": error_code,
        },
    )


def publish_real_static_storage_profile(
    media_artifact: Path,
    native_maps_root: Path,
    file_topology_root: Path,
    input_locks_root: Path,
    snapshots_root: Path,
    materializations_root: Path,
    schema_inventories_root: Path,
    derived_root: Path,
    scratch_root: Path,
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
            "static_profile_operation_binding_invalid",
            "WP-14 operation ID 或 code commit 无效",
        ) from exc
    media = resolve_safe_path(
        media_artifact,
        code="static_profile_media_unsafe",
        public_message="WP-14 exact WP-13 路径不安全",
    )
    runtime_candidate = ensure_no_reparse_components(
        runtime_root,
        code="static_profile_runtime_unsafe",
        public_message="WP-14 runtime 路径不安全",
    )
    runtime_candidate.mkdir(parents=True, exist_ok=True)
    runtime = resolve_safe_path(
        runtime_candidate,
        code="static_profile_runtime_unsafe",
        public_message="WP-14 runtime 路径不安全",
    )
    operation_candidate = ensure_no_reparse_components(
        runtime / operation_id,
        code="static_profile_runtime_unsafe",
        public_message="WP-14 operation runtime 路径不安全",
    )
    operation_candidate.mkdir(exist_ok=True)
    operation_dir = resolve_safe_path(
        operation_candidate,
        code="static_profile_runtime_unsafe",
        public_message="WP-14 operation runtime 路径不安全",
    )
    if operation_dir.parent != runtime:
        raise RealDiscoveryError(
            "static_profile_runtime_unsafe",
            "WP-14 operation runtime 越过根目录",
        )
    for name in ("stdout.log", "stderr.log"):
        (operation_dir / name).touch(exist_ok=True)
    status_path = operation_dir / "status.json"
    started_at = clock()
    wall_started = time.perf_counter_ns()
    with _OperationLock(runtime / "static-storage-profile.lock"):
        _write_status(
            status_path,
            operation_id=operation_id,
            state="running",
            media_census_id=media.name,
            code_commit=code_commit,
            started_at=started_at,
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
            scratch_parent = prepare_derived_root(
                scratch_root,
                forbidden_roots=(
                    media,
                    context["snapshot"],
                    context["materialization"],
                ),
            )
            destination = derived / artifact_id
            scratch_destination = scratch_parent / artifact_id
            if os.path.lexists(destination) or os.path.lexists(
                scratch_destination
            ):
                raise RealDiscoveryError(
                    "static_profile_exists",
                    "相同 exact binding 的 WP-14 输出已存在",
                )
            scratch_staging = (
                scratch_parent
                / f".staging-{artifact_id}-{uuid.uuid4().hex[:8]}"
            )
            scratch_staging.mkdir()
            database = scratch_staging / "benchmark.sqlite"
            profile, samples, build = _create_scratch_database(
                database, context
            )
            workload = _workload(samples)
            queries = _run_queries(database, workload)
            _finish_build_cycles(database, build)
            cas = _build_cas(scratch_staging / "cas", context)
            markdown = _build_markdown(
                scratch_staging / "markdown", database
            )
            scratch_file_count, scratch_bytes = _tree_size(scratch_staging)
            if (
                scratch_bytes > MAX_SCRATCH_BYTES
                or time.perf_counter_ns() - wall_started
                > WALL_CLOCK_LIMIT_NS
            ):
                raise RealDiscoveryError(
                    "static_profile_resource_limit_exceeded",
                    "WP-14 scratch 或 wall clock 超过上限",
                )
            scratch_receipt = {
                "schema_version": 1,
                "artifact_id": artifact_id,
                "scope": "non_authoritative_benchmark_only",
                "scratch_file_count": scratch_file_count + 1,
                "scratch_payload_bytes_before_receipt": scratch_bytes,
                "database_sha256": _file_sha256(database),
                "database_bytes": database.stat().st_size,
                "cas_tree_sha256": cas["cas_tree_sha256"],
                "markdown_tree_sha256": markdown[
                    "markdown_tree_sha256"
                ],
            }
            write_json(
                scratch_staging / "scratch-receipt.json",
                scratch_receipt,
            )
            os.replace(scratch_staging, scratch_destination)
            staging = (
                derived
                / f".staging-{artifact_id}-{uuid.uuid4().hex[:8]}"
            )
            staging.mkdir()
            machine = _machine_profile()
            build["scratch_file_count"] = scratch_receipt[
                "scratch_file_count"
            ]
            build["scratch_total_bytes"] = (
                scratch_destination.stat().st_size
                if scratch_destination.is_file()
                else _tree_size(scratch_destination)[1]
            )
            qualification = _qualification(
                profile, build, queries, cas, markdown
            )
            documents = {
                "input-binding.json": _input_binding(context),
                "profile-contract.json": contract,
                "machine-profile.json": machine,
                "aggregate-profile.json": profile,
                "benchmark-workload-manifest.json": workload,
                "build-results.json": build,
                "query-results.json": queries,
                "cas-results.json": cas,
                "markdown-results.json": markdown,
                "qualification-report.json": qualification,
            }
            for value in documents.values():
                _reject_sensitive_fields(value)
            for name, value in documents.items():
                write_json(staging / name, value)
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
                artifact_id=None,
                manifest_sha256=None,
                error_code=str(
                    getattr(exc, "code", "unclassified_error")
                ),
            )
            raise


def _read_documents(
    root: Path,
    records: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    values = {}
    for name in PAYLOAD_FILES:
        value, raw = read_manifest_bound_canonical_json(
            root / name,
            records[name],
            code="static_profile_document_invalid",
            public_message="WP-14 artifact 文档无效",
        )
        if raw != canonical_json(value):
            raise RealDiscoveryError(
                "static_profile_document_invalid",
                "WP-14 artifact 文档不是确定性 JSON",
            )
        _reject_sensitive_fields(value)
        values[name] = value
    return values


def _verify_query_results(
    database: Path,
    workload: dict[str, Any],
    results: dict[str, Any],
) -> None:
    cases = workload.get("cases")
    reported = results.get("cases")
    if (
        not isinstance(cases, list)
        or not isinstance(reported, list)
        or len(cases) != len(reported)
        or len(cases) != len(SHAPES) * CASE_COUNT_PER_SHAPE
    ):
        raise RealDiscoveryError(
            "static_profile_query_report_invalid",
            "WP-14 查询分母不闭合",
        )
    connection = sqlite3.connect(_sqlite_uri(database), uri=True, timeout=30)
    try:
        for case, report in zip(cases, reported, strict=True):
            if (
                case.get("case_id") != report.get("case_id")
                or case.get("shape_id") != report.get("shape_id")
                or case.get("parameter_profile_sha256")
                != report.get("parameter_profile_sha256")
            ):
                raise RealDiscoveryError(
                    "static_profile_query_binding_invalid",
                    "WP-14 查询 case binding 无效",
                )
            actual = _execute_case(connection, case)
            if actual != (
                report.get("result_count"),
                report.get("ordered_result_sha256"),
            ):
                raise RealDiscoveryError(
                    "static_profile_query_oracle_failed",
                    "WP-14 verifier 查询 oracle 失败",
                )
            warmup = report.get("warmup_durations_ns")
            measured = report.get("measured_durations_ns")
            reset = report.get("connection_reset_durations_ns")
            if (
                not isinstance(warmup, list)
                or len(warmup) != WARMUP_ITERATIONS
                or not all(
                    type(value) is int and value >= 0 for value in warmup
                )
                or not isinstance(measured, list)
                or len(measured) != MEASURED_ITERATIONS
                or not all(type(value) is int and value >= 0 for value in measured)
                or not isinstance(reset, list)
                or len(reset) != RESET_ITERATIONS
                or not all(type(value) is int and value >= 0 for value in reset)
                or report.get("warm_p50_ns")
                != _percentile(measured, 0.50)
                or report.get("warm_p95_ns")
                != _percentile(measured, 0.95)
                or report.get("connection_reset_p50_ns")
                != _percentile(reset, 0.50)
                or report.get("connection_reset_p95_ns")
                != _percentile(reset, 0.95)
            ):
                raise RealDiscoveryError(
                    "static_profile_percentile_invalid",
                    "WP-14 verifier percentile 重算失败",
                )
    finally:
        connection.close()


def verify_real_static_storage_profile(
    artifact: Path,
    media_censuses_root: Path,
    native_maps_root: Path,
    file_topology_root: Path,
    input_locks_root: Path,
    snapshots_root: Path,
    materializations_root: Path,
    schema_inventories_root: Path,
    scratch_root: Path,
) -> dict[str, Any]:
    root, manifest_sha256, records = verified_artifact(artifact)
    if set(records) != set(PAYLOAD_FILES):
        raise RealDiscoveryError(
            "static_profile_scope_invalid",
            "WP-14 artifact 文件 allowlist 无效",
        )
    documents = _read_documents(root, records)
    contract = documents["profile-contract.json"]
    if (
        contract.get("contract_version") != CONTRACT_VERSION
        or contract.get("verifier_version") != VERIFIER_VERSION
        or root.name != _artifact_id(contract)
    ):
        raise RealDiscoveryError(
            "static_profile_binding_invalid",
            "WP-14 artifact 身份或合同绑定无效",
        )
    media_id = contract.get("source_media_census_id")
    if not isinstance(media_id, str):
        raise RealDiscoveryError(
            "static_profile_binding_invalid",
            "WP-14 WP-13 source binding 无效",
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
        or _input_binding(context) != documents["input-binding.json"]
        or _machine_profile() != documents["machine-profile.json"]
    ):
        raise RealDiscoveryError(
            "static_profile_source_binding_invalid",
            "WP-14 artifact 与 exact WP-13/upstream 不一致",
        )
    scratch = resolve_safe_path(
        Path(scratch_root) / root.name,
        code="static_profile_scratch_unsafe",
        public_message="WP-14 verifier scratch 路径不安全",
    )
    database = resolve_safe_path(
        scratch / "benchmark.sqlite",
        code="static_profile_scratch_unsafe",
        public_message="WP-14 verifier scratch SQLite 路径不安全",
    )
    receipt = read_manifest_bound_canonical_json  # keep verifier imports explicit
    del receipt
    scratch_receipt_raw = (scratch / "scratch-receipt.json").read_bytes()
    from wechat_archive.analysis.real_artifact import parse_canonical_json

    scratch_receipt = parse_canonical_json(
        scratch_receipt_raw,
        code="static_profile_scratch_receipt_invalid",
        public_message="WP-14 scratch receipt 无效",
    )
    if (
        scratch_receipt.get("artifact_id") != root.name
        or scratch_receipt.get("database_sha256") != _file_sha256(database)
        or scratch_receipt.get("database_bytes") != database.stat().st_size
    ):
        raise RealDiscoveryError(
            "static_profile_scratch_binding_invalid",
            "WP-14 scratch 与 artifact binding 无效",
        )
    connection = sqlite3.connect(_sqlite_uri(database), uri=True, timeout=30)
    try:
        record_count = int(
            connection.execute("SELECT COUNT(*) FROM records").fetchone()[0]
        )
        fts_count = int(
            connection.execute("SELECT COUNT(*) FROM records_fts").fetchone()[0]
        )
        integrity = str(
            connection.execute("PRAGMA integrity_check").fetchone()[0]
        )
    finally:
        connection.close()
    build = documents["build-results.json"]
    profile = documents["aggregate-profile.json"]
    if (
        integrity != "ok"
        or record_count != fts_count
        or record_count != build.get("record_count")
        or record_count != profile.get("benchmark_record_count")
        or profile.get("materialized_database_count")
        != sum(
            1
            for item in context["coverage"]["databases"]
            if item["status"] == "materialized"
        )
        or profile.get("candidate_non_null_value_count")
        != (
            record_count
            + profile.get("benchmark_record_limit_skipped", -1)
            + profile.get("oversized_value_count", -1)
        )
    ):
        raise RealDiscoveryError(
            "static_profile_scratch_recalculation_mismatch",
            "WP-14 verifier scratch SQLite/FTS 重算失败",
        )
    _verify_query_results(
        database,
        documents["benchmark-workload-manifest.json"],
        documents["query-results.json"],
    )
    cas = documents["cas-results.json"]
    markdown = documents["markdown-results.json"]
    if (
        _tree_digest(scratch / "cas") != cas.get("cas_tree_sha256")
        or _tree_size(scratch / "cas")
        != (cas.get("cas_file_count"), cas.get("cas_total_bytes"))
        or _tree_digest(scratch / "markdown")
        != markdown.get("markdown_tree_sha256")
        or _tree_size(scratch / "markdown")
        != (
            markdown.get("markdown_file_count"),
            markdown.get("markdown_total_bytes"),
        )
    ):
        raise RealDiscoveryError(
            "static_profile_scratch_recalculation_mismatch",
            "WP-14 verifier CAS/Markdown 重算失败",
        )
    qualification = documents["qualification-report.json"]
    expected_qualification = _qualification(
        profile, build, documents["query-results.json"], cas, markdown
    )
    if qualification != expected_qualification:
        raise RealDiscoveryError(
            "static_profile_qualification_invalid",
            "WP-14 qualification report 重算失败",
        )
    final_root, final_hash, final_records = verified_artifact(root)
    if (
        final_root != root
        or final_hash != manifest_sha256
        or final_records != records
    ):
        raise RealDiscoveryError(
            "static_profile_changed",
            "WP-14 artifact 在验证期间变化",
        )
    return {
        "artifact_kind": "static-storage-profile",
        "artifact_id": root.name,
        "manifest_sha256": manifest_sha256,
        "source_media_census_id": media_id,
        "source_media_census_manifest_sha256": context[
            "media_manifest_sha256"
        ],
        "materialized_database_count": profile[
            "materialized_database_count"
        ],
        "table_count": profile["table_count"],
        "row_count": profile["row_count"],
        "candidate_non_null_value_count": profile[
            "candidate_non_null_value_count"
        ],
        "benchmark_record_count": record_count,
        "query_case_count": documents["query-results.json"]["case_count"],
        "cas_file_count": cas["cas_file_count"],
        "cas_total_bytes": cas["cas_total_bytes"],
        "markdown_file_count": markdown["markdown_file_count"],
        "markdown_total_bytes": markdown["markdown_total_bytes"],
        "semantic_interpretation": "candidates_only_not_verified",
        "source_object_coverage_complete": False,
        "performance_decision": "baseline_only_not_decided",
        "verifier_conclusion": "success",
    }


def mark_static_storage_profile_operation_verified(
    runtime_root: Path,
    *,
    artifact_id: str,
    manifest_sha256: str,
) -> None:
    for status_path in Path(runtime_root).glob("*/status.json"):
        try:
            from wechat_archive.analysis.real_artifact import (
                parse_canonical_json,
            )

            status = parse_canonical_json(
                status_path.read_bytes(),
                code="static_profile_status_invalid",
                public_message="WP-14 runtime status 无效",
            )
        except (OSError, RealDiscoveryError):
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

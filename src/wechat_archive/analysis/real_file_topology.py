"""WP-11 real, Manifest-bound file/topology inventory."""

from __future__ import annotations

import hashlib
import io
import json
import os
import uuid
from collections import defaultdict
from contextlib import AbstractContextManager
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, BinaryIO, Callable, Iterator

from wechat_archive.analysis.real_artifact import (
    RealDiscoveryError,
    build_and_verify_staging_manifest,
    canonical_json,
    ensure_no_reparse_components,
    parse_canonical_json,
    prepare_derived_root,
    publish_staging_directory,
    read_manifest_bound_canonical_json,
    resolve_safe_path,
    validate_commit,
    validate_sha256,
    validate_token,
    verify_staging_manifest,
    verified_artifact,
    write_bytes,
    write_json,
)
from wechat_archive.analysis.verified_input import (
    load_verified_input_lock_receipt,
    verify_verified_input_lock,
)
from wechat_archive.capture.manifest import CaptureError
from wechat_archive.verification import (
    ArtifactVerificationError,
    _read_manifest_bound_json,
    _validated_payload_manifest,
    _verify_manifest_artifact,
    verify_a7a_snapshot,
)


CONTRACT_VERSION = "wp11-real-file-topology-v1"
ENUMERATOR_VERSION = "wp11-manifest-file-topology-v1"
VERIFIER_VERSION = "wp11-file-topology-verifier-v1"
EVIDENCE_SCOPE = "real_verified_snapshot_manifest_metadata_only"
DIRECTORY_COVERAGE = "file_path_prefixes_only"
DISPOSITIONS = (
    "materialized_database",
    "empty_database",
    "database_sidecar",
    "kvdb_or_opaque_database_family",
    "media_candidate",
    "cache_or_derived_candidate",
    "configuration_or_metadata",
    "unknown_or_opaque",
    "excluded_by_reviewed_contract",
)
MEDIA_EXTENSIONS = (
    ".3gp",
    ".aac",
    ".amr",
    ".avi",
    ".avif",
    ".bmp",
    ".flac",
    ".gif",
    ".heic",
    ".heif",
    ".jpeg",
    ".jpg",
    ".m4a",
    ".m4v",
    ".mkv",
    ".mov",
    ".mp3",
    ".mp4",
    ".ogg",
    ".opus",
    ".png",
    ".silk",
    ".wav",
    ".webm",
    ".webp",
)
CONFIGURATION_EXTENSIONS = (
    ".cfg",
    ".conf",
    ".config",
    ".ini",
    ".json",
    ".plist",
    ".toml",
    ".xml",
    ".yaml",
    ".yml",
)
CACHE_PATH_COMPONENTS = (
    "cache",
    "caches",
    "derived",
    "index",
    "indexes",
    "logs",
    "temp",
    "tmp",
)
CLASSIFICATION_PRIORITY = (
    "exact_materialization_database_mapping",
    "exact_database_sidecar_owner_mapping",
    "kvdb_or_opaque_database_family_suffix",
    "media_extension_candidate",
    "cache_or_derived_path_component_candidate",
    "configuration_or_metadata_extension_candidate",
    "unknown_or_opaque_fallback",
)
ALLOWED_READS = (
    "verified_input_lock_receipt",
    "snapshot_source_manifest_records",
    "verified_materialization_coverage_report",
    "verified_schema_inventory_binding_summary",
)
PROHIBITED_READS = (
    "attachment_content",
    "chat_content",
    "contact_content",
    "live_wechat_account_directory",
    "materialized_database_business_rows",
    "media_decode",
    "snapshot_database_sqlite_connection",
    "snapshot_payload_content",
)
_CONTRACT_KEYS = {
    "schema_version",
    "artifact_kind",
    "contract_version",
    "evidence_scope",
    "semantic_interpretation",
    "input_lock_id",
    "input_lock_manifest_sha256",
    "enumerator_version",
    "verifier_version",
    "directory_coverage",
    "allowed_reads",
    "prohibited_reads",
    "disposition_categories",
    "classification_priority",
    "media_extensions",
    "cache_path_components",
    "configuration_extensions",
    "exclusion_rules",
    "unknown_object_policy",
    "database_mapping_policy",
}
_DISPOSITION_KEYS = {
    "schema_version",
    "source_relative_path",
    "source_mtime_ns",
    "size",
    "sha256",
    "disposition",
    "reason_code",
    "database_owner_relative_path",
    "materialization_relative_path",
    "materialization_status",
    "sidecar_kind",
}
_DIRECTORY_KEYS = {
    "schema_version",
    "relative_path",
    "direct_file_count",
    "direct_total_bytes",
    "recursive_file_count",
    "recursive_total_bytes",
}
_COUNT_BYTES_KEYS = {"file_count", "total_bytes"}
_DATABASE_FAMILY_KEYS = {
    "db_files",
    "db_wal",
    "db_shm",
    "kvdb_files",
    "kvdb_wal",
    "kvdb_shm",
    "other_database_family_files",
}
_MAPPING_KEYS = {
    "expected_database_count",
    "mapped_database_count",
    "materialized_database_count",
    "empty_database_count",
    "unmatched_database_count",
    "missing_database_count",
    "database_sidecar_count",
    "database_sidecar_bytes",
    "mapping_complete",
}
_REPORT_KEYS = {
    "schema_version",
    "artifact_kind",
    "artifact_id",
    "contract_version",
    "contract_sha256",
    "evidence_scope",
    "semantic_interpretation",
    "created_at",
    "code_commit",
    "input_lock_id",
    "input_lock_manifest_sha256",
    "snapshot_id",
    "snapshot_manifest_sha256",
    "source_payload_manifest_sha256",
    "materialization_id",
    "materialization_manifest_sha256",
    "schema_inventory_id",
    "schema_inventory_manifest_sha256",
    "expected_file_count",
    "expected_total_bytes",
    "observed_file_count",
    "observed_total_bytes",
    "file_denominator_closed",
    "disposition_record_count",
    "disposition_counts",
    "excluded_reason_counts",
    "topology_directory_count",
    "directory_coverage",
    "database_family_counts",
    "materialization_mapping",
    "database_materialization_complete",
    "source_object_coverage_complete",
    "snapshot_payload_content_read",
    "snapshot_payload_content_rehashed",
    "anomaly_counts",
}
_ANOMALY_KEYS = {
    "duplicate_records",
    "missing_records",
    "ambiguous_database_mappings",
    "path_collisions",
    "path_escapes",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _validate_time(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("timestamp is invalid")
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("timestamp lacks timezone")
    return value


def _safe_relative_path(value: Any, *, allow_dot: bool = False) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("path is invalid")
    if value == ".":
        if allow_dot:
            return value
        raise ValueError("root path is not a file")
    relative = PurePosixPath(value)
    if (
        relative.is_absolute()
        or relative.as_posix() != value
        or "\\" in value
        or any(part in {"", ".", ".."} for part in relative.parts)
        or any(
            ord(character) < 32 or ord(character) == 127
            for character in value
        )
    ):
        raise ValueError("path is not canonical")
    for part in relative.parts:
        if (
            part.rstrip(" .") != part
            or PureWindowsPath(part).is_reserved()
            or ":" in part
        ):
            raise ValueError("path is not portable")
    return value


def build_real_file_topology_contract(
    input_lock_id: str,
    input_lock_manifest_sha256: str,
) -> dict[str, Any]:
    try:
        validate_token(input_lock_id, field="input_lock_id")
        validate_sha256(
            input_lock_manifest_sha256,
            field="input_lock_manifest_sha256",
        )
    except ValueError as exc:
        raise RealDiscoveryError(
            "file_topology_contract_invalid",
            "WP-11 real File/Topology Contract binding 无效",
        ) from exc
    contract = {
        "schema_version": 1,
        "artifact_kind": "real_file_topology_contract",
        "contract_version": CONTRACT_VERSION,
        "evidence_scope": EVIDENCE_SCOPE,
        "semantic_interpretation": "none",
        "input_lock_id": input_lock_id,
        "input_lock_manifest_sha256": input_lock_manifest_sha256,
        "enumerator_version": ENUMERATOR_VERSION,
        "verifier_version": VERIFIER_VERSION,
        "directory_coverage": DIRECTORY_COVERAGE,
        "allowed_reads": list(ALLOWED_READS),
        "prohibited_reads": list(PROHIBITED_READS),
        "disposition_categories": list(DISPOSITIONS),
        "classification_priority": list(CLASSIFICATION_PRIORITY),
        "media_extensions": list(MEDIA_EXTENSIONS),
        "cache_path_components": list(CACHE_PATH_COMPONENTS),
        "configuration_extensions": list(
            CONFIGURATION_EXTENSIONS
        ),
        "exclusion_rules": [],
        "unknown_object_policy": "preserve_as_unknown_or_opaque",
        "database_mapping_policy": (
            "all_db_exact_coverage_mapping;"
            "db_sidecar_exact_owner;"
            "kvdb_never_materialized_sqlite"
        ),
    }
    return _validated_contract(contract)


def _validated_contract(value: Any) -> dict[str, Any]:
    try:
        if not isinstance(value, dict) or set(value) != _CONTRACT_KEYS:
            raise ValueError("contract keys are invalid")
        if (
            type(value.get("schema_version")) is not int
            or value["schema_version"] != 1
            or value.get("artifact_kind")
            != "real_file_topology_contract"
            or value.get("contract_version") != CONTRACT_VERSION
            or value.get("evidence_scope") != EVIDENCE_SCOPE
            or value.get("semantic_interpretation") != "none"
            or value.get("enumerator_version") != ENUMERATOR_VERSION
            or value.get("verifier_version") != VERIFIER_VERSION
            or value.get("directory_coverage") != DIRECTORY_COVERAGE
            or value.get("allowed_reads") != list(ALLOWED_READS)
            or value.get("prohibited_reads")
            != list(PROHIBITED_READS)
            or value.get("disposition_categories") != list(DISPOSITIONS)
            or value.get("classification_priority")
            != list(CLASSIFICATION_PRIORITY)
            or value.get("media_extensions") != list(MEDIA_EXTENSIONS)
            or value.get("cache_path_components")
            != list(CACHE_PATH_COMPONENTS)
            or value.get("configuration_extensions")
            != list(CONFIGURATION_EXTENSIONS)
            or value.get("exclusion_rules") != []
            or value.get("unknown_object_policy")
            != "preserve_as_unknown_or_opaque"
            or value.get("database_mapping_policy")
            != (
                "all_db_exact_coverage_mapping;"
                "db_sidecar_exact_owner;"
                "kvdb_never_materialized_sqlite"
            )
        ):
            raise ValueError("contract values are invalid")
        validate_token(value.get("input_lock_id"), field="input_lock_id")
        validate_sha256(
            value.get("input_lock_manifest_sha256"),
            field="input_lock_manifest_sha256",
        )
    except ValueError as exc:
        raise RealDiscoveryError(
            "file_topology_contract_invalid",
            "WP-11 real File/Topology Contract 无效",
        ) from exc
    return value


def _inventory_artifact_id(
    input_lock_id: str,
    input_lock_manifest_sha256: str,
    contract_sha256: str,
    code_commit: str,
) -> str:
    binding = {
        "contract_version": CONTRACT_VERSION,
        "input_lock_id": input_lock_id,
        "input_lock_manifest_sha256": input_lock_manifest_sha256,
        "contract_sha256": contract_sha256,
        "code_commit": code_commit,
    }
    return (
        "file-topology-"
        + hashlib.sha256(canonical_json(binding)).hexdigest()[:32]
    )


def _load_snapshot_records(
    snapshot: Path,
    receipt: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    source_manifest = resolve_safe_path(
        snapshot / "source-manifest.json",
        code="file_topology_source_manifest_invalid",
        public_message="WP-11 Snapshot payload Manifest 无法安全读取",
    )
    try:
        before = source_manifest.stat()
        raw = source_manifest.read_bytes()
        after = source_manifest.stat()
        manifest = json.loads(raw)
        records = _validated_payload_manifest(manifest)
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        CaptureError,
    ) as exc:
        raise RealDiscoveryError(
            "file_topology_source_manifest_invalid",
            "WP-11 Snapshot payload Manifest 无法稳定读取",
        ) from exc
    if (
        (before.st_size, before.st_mtime_ns, before.st_ino)
        != (after.st_size, after.st_mtime_ns, after.st_ino)
        or hashlib.sha256(raw).hexdigest()
        != receipt["snapshot"]["source_payload_manifest_sha256"]
        or len(records) != receipt["snapshot"]["file_count"]
        or sum(int(record["size"]) for record in records.values())
        != receipt["snapshot"]["total_bytes"]
    ):
        raise RealDiscoveryError(
            "file_topology_source_binding_invalid",
            "WP-11 Snapshot payload Manifest 与 input-lock 不一致",
        )
    return records


def _load_coverage(
    materialization: Path,
    receipt: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    try:
        root, manifest_hash, records = _verify_manifest_artifact(
            materialization
        )
    except ArtifactVerificationError as exc:
        raise RealDiscoveryError(
            "file_topology_materialization_invalid",
            "WP-11 Materialization 无法复核",
        ) from exc
    if (
        root.name != receipt["materialization"]["artifact_id"]
        or manifest_hash != receipt["materialization"]["manifest_sha256"]
        or "coverage-report.json" not in records
    ):
        raise RealDiscoveryError(
            "file_topology_materialization_binding_invalid",
            "WP-11 Materialization 与 input-lock 不一致",
        )
    try:
        coverage = _read_manifest_bound_json(
            root / "coverage-report.json",
            records["coverage-report.json"],
            code="file_topology_coverage_invalid",
            public_message="WP-11 coverage report 无法稳定读取",
        )
    except ArtifactVerificationError as exc:
        raise RealDiscoveryError(
            "file_topology_coverage_invalid",
            "WP-11 coverage report 无法稳定读取",
        ) from exc
    raw_records = coverage.get("databases")
    if (
        not isinstance(raw_records, list)
        or coverage.get("complete") is not True
        or coverage.get("status") != "complete"
        or coverage.get("database_count") != len(raw_records)
        or len(raw_records) != receipt["materialization"]["database_count"]
        or coverage.get("failed_count") != 0
    ):
        raise RealDiscoveryError(
            "file_topology_coverage_partial",
            "WP-11 拒绝 partial 或未闭合 Materialization coverage",
        )
    mapped: dict[str, dict[str, Any]] = {}
    for record in raw_records:
        if not isinstance(record, dict):
            raise RealDiscoveryError(
                "file_topology_coverage_invalid",
                "WP-11 coverage database record 无效",
            )
        try:
            path = _safe_relative_path(record.get("relative_path"))
        except ValueError as exc:
            raise RealDiscoveryError(
                "file_topology_coverage_invalid",
                "WP-11 coverage database path 无效",
            ) from exc
        folded = path.casefold()
        if (
            folded in mapped
            or not folded.endswith(".db")
            or record.get("status") not in {"materialized", "empty"}
            or type(record.get("source_wal_present")) is not bool
            or type(record.get("source_shm_present")) is not bool
        ):
            raise RealDiscoveryError(
                "file_topology_coverage_invalid",
                "WP-11 coverage database mapping 无效",
            )
        mapped[folded] = {
            "relative_path": path,
            "status": record["status"],
            "source_wal_present": record["source_wal_present"],
            "source_shm_present": record["source_shm_present"],
        }
    return mapped


def _validate_database_mappings(
    source_records: dict[str, dict[str, Any]],
    coverage: dict[str, dict[str, Any]],
) -> None:
    folded_source = {
        path.casefold(): path for path in source_records
    }
    source_databases = {
        path.casefold()
        for path in source_records
        if path.casefold().endswith(".db")
    }
    if source_databases != set(coverage):
        raise RealDiscoveryError(
            "file_topology_database_mapping_not_closed",
            "WP-11 Snapshot .db 与 Materialization 分母不闭合",
        )
    for folded, mapping in coverage.items():
        for suffix, present_field in (
            ("-wal", "source_wal_present"),
            ("-shm", "source_shm_present"),
        ):
            present = f"{folded}{suffix}" in folded_source
            if present != mapping[present_field]:
                raise RealDiscoveryError(
                    "file_topology_database_sidecar_mismatch",
                    "WP-11 DB sidecar 与 Materialization coverage 不一致",
                )
    for path in source_records:
        folded = path.casefold()
        if not folded.endswith(("-wal", "-shm")):
            continue
        owner = folded[:-4]
        if owner not in folded_source:
            raise RealDiscoveryError(
                "file_topology_orphan_sidecar",
                "WP-11 发现无法归属 owner 的 WAL/SHM",
            )


def _record_count_bytes() -> dict[str, int]:
    return {"file_count": 0, "total_bytes": 0}


def _increment(
    target: dict[str, dict[str, int]],
    key: str,
    size: int,
) -> None:
    target[key]["file_count"] += 1
    target[key]["total_bytes"] += size


def _database_family(
    folded_path: str,
) -> tuple[str | None, str | None, str | None]:
    if folded_path.endswith(".db"):
        return "db_files", folded_path, None
    if folded_path.endswith(".db-wal"):
        return "db_wal", folded_path[:-4], "wal"
    if folded_path.endswith(".db-shm"):
        return "db_shm", folded_path[:-4], "shm"
    if folded_path.endswith(".kvdb"):
        return "kvdb_files", folded_path, None
    if folded_path.endswith(".kvdb-wal"):
        return "kvdb_wal", folded_path[:-4], "wal"
    if folded_path.endswith(".kvdb-shm"):
        return "kvdb_shm", folded_path[:-4], "shm"
    if folded_path.endswith(("-wal", "-shm", ".sqlite", ".sqlite3")):
        owner = (
            folded_path[:-4]
            if folded_path.endswith(("-wal", "-shm"))
            else folded_path
        )
        sidecar = (
            folded_path[-3:]
            if folded_path.endswith(("-wal", "-shm"))
            else None
        )
        return "other_database_family_files", owner, sidecar
    return None, None, None


def _classify_record(
    path: str,
    source_record: dict[str, Any],
    coverage: dict[str, dict[str, Any]],
    canonical_source_paths: dict[str, str],
) -> tuple[dict[str, Any], str | None]:
    folded = path.casefold()
    size = int(source_record["size"])
    family, owner_folded, sidecar_kind = _database_family(folded)
    disposition: str
    reason: str
    owner_path: str | None = None
    materialization_path: str | None = None
    materialization_status: str | None = None
    if folded.endswith(".db"):
        mapping = coverage.get(folded)
        if mapping is None:
            raise RealDiscoveryError(
                "file_topology_database_mapping_not_closed",
                "WP-11 .db 缺少 exact Materialization mapping",
            )
        disposition = (
            "materialized_database"
            if mapping["status"] == "materialized"
            else "empty_database"
        )
        reason = "exact_materialization_coverage_mapping"
        owner_path = path
        materialization_path = mapping["relative_path"]
        materialization_status = mapping["status"]
    elif folded.endswith((".db-wal", ".db-shm")):
        assert owner_folded is not None
        mapping = coverage.get(owner_folded)
        if mapping is None:
            raise RealDiscoveryError(
                "file_topology_database_sidecar_mismatch",
                "WP-11 .db sidecar 缺少 exact owner mapping",
            )
        owner_path = canonical_source_paths[owner_folded]
        disposition = "database_sidecar"
        reason = "exact_database_sidecar_owner_mapping"
        materialization_path = mapping["relative_path"]
        materialization_status = mapping["status"]
    elif family is not None:
        assert owner_folded is not None
        owner_path = canonical_source_paths.get(owner_folded)
        if sidecar_kind is not None and owner_path is None:
            raise RealDiscoveryError(
                "file_topology_orphan_sidecar",
                "WP-11 opaque database sidecar 缺少 owner",
            )
        disposition = "kvdb_or_opaque_database_family"
        reason = "opaque_database_family_suffix"
    else:
        suffix = PurePosixPath(path).suffix.casefold()
        parent_parts = {
            part.casefold() for part in PurePosixPath(path).parts[:-1]
        }
        if suffix in MEDIA_EXTENSIONS:
            disposition = "media_candidate"
            reason = "extension_topology_candidate"
        elif parent_parts.intersection(CACHE_PATH_COMPONENTS):
            disposition = "cache_or_derived_candidate"
            reason = "path_component_topology_candidate"
        elif suffix in CONFIGURATION_EXTENSIONS:
            disposition = "configuration_or_metadata"
            reason = "extension_topology_candidate"
        else:
            disposition = "unknown_or_opaque"
            reason = "unclassified_by_topology_contract"
    record = {
        "schema_version": 1,
        "source_relative_path": path,
        "source_mtime_ns": int(source_record["mtime_ns"]),
        "size": size,
        "sha256": str(source_record["sha256"]),
        "disposition": disposition,
        "reason_code": reason,
        "database_owner_relative_path": owner_path,
        "materialization_relative_path": materialization_path,
        "materialization_status": materialization_status,
        "sidecar_kind": sidecar_kind,
    }
    _validated_disposition(record)
    return record, family


def _validated_disposition(value: Any) -> dict[str, Any]:
    try:
        if not isinstance(value, dict) or set(value) != _DISPOSITION_KEYS:
            raise ValueError("disposition fields are invalid")
        if (
            type(value.get("schema_version")) is not int
            or value["schema_version"] != 1
            or value.get("disposition") not in DISPOSITIONS
            or not isinstance(value.get("reason_code"), str)
            or not value["reason_code"]
            or type(value.get("source_mtime_ns")) is not int
            or value["source_mtime_ns"] < 0
            or type(value.get("size")) is not int
            or value["size"] < 0
        ):
            raise ValueError("disposition values are invalid")
        _safe_relative_path(value.get("source_relative_path"))
        validate_sha256(value.get("sha256"), field="sha256")
        for field in (
            "database_owner_relative_path",
            "materialization_relative_path",
        ):
            if value.get(field) is not None:
                _safe_relative_path(value[field])
        if value.get("materialization_status") not in {
            None,
            "materialized",
            "empty",
        }:
            raise ValueError("materialization status is invalid")
        if value.get("sidecar_kind") not in {None, "wal", "shm"}:
            raise ValueError("sidecar kind is invalid")
        disposition = value["disposition"]
        if disposition in {
            "materialized_database",
            "empty_database",
            "database_sidecar",
        }:
            if (
                value.get("database_owner_relative_path") is None
                or value.get("materialization_relative_path") is None
                or value.get("materialization_status") is None
            ):
                raise ValueError("database mapping is incomplete")
        elif (
            value.get("materialization_relative_path") is not None
            or value.get("materialization_status") is not None
        ):
            raise ValueError("non-target has materialization mapping")
        if disposition == "excluded_by_reviewed_contract" and not value[
            "reason_code"
        ].startswith("excluded_"):
            raise ValueError("excluded reason is invalid")
    except ValueError as exc:
        raise RealDiscoveryError(
            "file_topology_disposition_invalid",
            "WP-11 disposition 字段或敏感字段 allowlist 无效",
        ) from exc
    return value


def _directory_records(
    source_records: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    direct_count: dict[str, int] = defaultdict(int)
    direct_bytes: dict[str, int] = defaultdict(int)
    recursive_count: dict[str, int] = defaultdict(int)
    recursive_bytes: dict[str, int] = defaultdict(int)
    for path, record in source_records.items():
        size = int(record["size"])
        parts = PurePosixPath(path).parts
        parent = (
            PurePosixPath(*parts[:-1]).as_posix()
            if len(parts) > 1
            else "."
        )
        direct_count[parent] += 1
        direct_bytes[parent] += size
        ancestors = ["."]
        ancestors.extend(
            PurePosixPath(*parts[:depth]).as_posix()
            for depth in range(1, len(parts))
        )
        for directory in ancestors:
            recursive_count[directory] += 1
            recursive_bytes[directory] += size
    directories = sorted(
        recursive_count,
        key=lambda value: (value.casefold(), value),
    )
    result = [
        {
            "schema_version": 1,
            "relative_path": directory,
            "direct_file_count": direct_count[directory],
            "direct_total_bytes": direct_bytes[directory],
            "recursive_file_count": recursive_count[directory],
            "recursive_total_bytes": recursive_bytes[directory],
        }
        for directory in directories
    ]
    for record in result:
        _validated_directory(record)
    return result


def _validated_directory(value: Any) -> dict[str, Any]:
    try:
        if not isinstance(value, dict) or set(value) != _DIRECTORY_KEYS:
            raise ValueError("directory fields are invalid")
        if (
            type(value.get("schema_version")) is not int
            or value["schema_version"] != 1
        ):
            raise ValueError("directory version is invalid")
        _safe_relative_path(value.get("relative_path"), allow_dot=True)
        for field in _DIRECTORY_KEYS - {"schema_version", "relative_path"}:
            if type(value.get(field)) is not int or value[field] < 0:
                raise ValueError("directory count is invalid")
        if (
            value["direct_file_count"] > value["recursive_file_count"]
            or value["direct_total_bytes"] > value["recursive_total_bytes"]
        ):
            raise ValueError("directory totals are invalid")
    except ValueError as exc:
        raise RealDiscoveryError(
            "file_topology_directory_invalid",
            "WP-11 directory topology 无效",
        ) from exc
    return value


def _build_inventory_content(
    source_records: dict[str, dict[str, Any]],
    coverage: dict[str, dict[str, Any]],
) -> tuple[
    bytes,
    bytes,
    dict[str, dict[str, int]],
    dict[str, dict[str, int]],
    dict[str, int],
]:
    folded_paths: set[str] = set()
    for path, record in source_records.items():
        try:
            _safe_relative_path(path)
            if (
                path.casefold() in folded_paths
                or not isinstance(record, dict)
                or type(record.get("size")) is not int
                or record["size"] < 0
                or type(record.get("mtime_ns")) is not int
                or record["mtime_ns"] < 0
            ):
                raise ValueError("source record is invalid")
            validate_sha256(record.get("sha256"), field="source sha256")
        except ValueError as exc:
            raise RealDiscoveryError(
                "file_topology_source_record_invalid",
                "WP-11 Snapshot Manifest 路径逃逸、大小写冲突或记录无效",
            ) from exc
        folded_paths.add(path.casefold())
    _validate_database_mappings(source_records, coverage)
    canonical_source_paths = {
        path.casefold(): path for path in source_records
    }
    disposition_counts = {
        disposition: _record_count_bytes() for disposition in DISPOSITIONS
    }
    database_family_counts = {
        family: _record_count_bytes()
        for family in sorted(_DATABASE_FAMILY_KEYS)
    }
    excluded_reason_counts: dict[str, int] = {}
    disposition_buffer = io.BytesIO()
    for path in sorted(
        source_records,
        key=lambda value: (value.casefold(), value),
    ):
        record, family = _classify_record(
            path,
            source_records[path],
            coverage,
            canonical_source_paths,
        )
        disposition_buffer.write(canonical_json(record))
        disposition_buffer.write(b"\n")
        _increment(
            disposition_counts,
            record["disposition"],
            int(record["size"]),
        )
        if family is not None:
            _increment(
                database_family_counts,
                family,
                int(record["size"]),
            )
        if record["disposition"] == "excluded_by_reviewed_contract":
            reason = str(record["reason_code"])
            excluded_reason_counts[reason] = (
                excluded_reason_counts.get(reason, 0) + 1
            )
    directory_lines = [
        canonical_json(record) + b"\n"
        for record in _directory_records(source_records)
    ]
    return (
        disposition_buffer.getvalue(),
        b"".join(directory_lines),
        disposition_counts,
        database_family_counts,
        excluded_reason_counts,
    )


def _build_report(
    *,
    artifact_id: str,
    contract_sha256: str,
    receipt: dict[str, Any],
    input_lock_manifest_sha256: str,
    source_records: dict[str, dict[str, Any]],
    coverage: dict[str, dict[str, Any]],
    disposition_counts: dict[str, dict[str, int]],
    database_family_counts: dict[str, dict[str, int]],
    excluded_reason_counts: dict[str, int],
    topology_directory_count: int,
    code_commit: str,
    created_at: str,
) -> dict[str, Any]:
    observed_count = sum(
        item["file_count"] for item in disposition_counts.values()
    )
    observed_bytes = sum(
        item["total_bytes"] for item in disposition_counts.values()
    )
    expected_count = int(receipt["snapshot"]["file_count"])
    expected_bytes = int(receipt["snapshot"]["total_bytes"])
    mapped = (
        disposition_counts["materialized_database"]["file_count"]
        + disposition_counts["empty_database"]["file_count"]
    )
    sidecars = disposition_counts["database_sidecar"]
    report = {
        "schema_version": 1,
        "artifact_kind": "real_file_topology_inventory",
        "artifact_id": artifact_id,
        "contract_version": CONTRACT_VERSION,
        "contract_sha256": contract_sha256,
        "evidence_scope": EVIDENCE_SCOPE,
        "semantic_interpretation": "none",
        "created_at": created_at,
        "code_commit": code_commit,
        "input_lock_id": receipt["input_lock_id"],
        "input_lock_manifest_sha256": input_lock_manifest_sha256,
        "snapshot_id": receipt["snapshot"]["artifact_id"],
        "snapshot_manifest_sha256": receipt["snapshot"][
            "manifest_sha256"
        ],
        "source_payload_manifest_sha256": receipt["snapshot"][
            "source_payload_manifest_sha256"
        ],
        "materialization_id": receipt["materialization"]["artifact_id"],
        "materialization_manifest_sha256": receipt["materialization"][
            "manifest_sha256"
        ],
        "schema_inventory_id": receipt["schema_inventory"]["artifact_id"],
        "schema_inventory_manifest_sha256": receipt["schema_inventory"][
            "manifest_sha256"
        ],
        "expected_file_count": expected_count,
        "expected_total_bytes": expected_bytes,
        "observed_file_count": observed_count,
        "observed_total_bytes": observed_bytes,
        "file_denominator_closed": (
            observed_count == expected_count
            and observed_bytes == expected_bytes
            and observed_count == len(source_records)
        ),
        "disposition_record_count": observed_count,
        "disposition_counts": disposition_counts,
        "excluded_reason_counts": excluded_reason_counts,
        "topology_directory_count": topology_directory_count,
        "directory_coverage": DIRECTORY_COVERAGE,
        "database_family_counts": database_family_counts,
        "materialization_mapping": {
            "expected_database_count": len(coverage),
            "mapped_database_count": mapped,
            "materialized_database_count": disposition_counts[
                "materialized_database"
            ]["file_count"],
            "empty_database_count": disposition_counts[
                "empty_database"
            ]["file_count"],
            "unmatched_database_count": 0,
            "missing_database_count": 0,
            "database_sidecar_count": sidecars["file_count"],
            "database_sidecar_bytes": sidecars["total_bytes"],
            "mapping_complete": mapped == len(coverage),
        },
        "database_materialization_complete": True,
        "source_object_coverage_complete": False,
        "snapshot_payload_content_read": False,
        "snapshot_payload_content_rehashed": False,
        "anomaly_counts": {
            "duplicate_records": 0,
            "missing_records": 0,
            "ambiguous_database_mappings": 0,
            "path_collisions": 0,
            "path_escapes": 0,
        },
    }
    _validated_report(report)
    return report


def _validated_count_bytes(value: Any) -> None:
    if (
        not isinstance(value, dict)
        or set(value) != _COUNT_BYTES_KEYS
        or any(type(item) is not int or item < 0 for item in value.values())
    ):
        raise ValueError("count/bytes pair is invalid")


def _validated_report(value: Any) -> dict[str, Any]:
    try:
        if not isinstance(value, dict) or set(value) != _REPORT_KEYS:
            raise ValueError("report keys are invalid")
        if (
            type(value.get("schema_version")) is not int
            or value["schema_version"] != 1
            or value.get("artifact_kind")
            != "real_file_topology_inventory"
            or value.get("contract_version") != CONTRACT_VERSION
            or value.get("evidence_scope") != EVIDENCE_SCOPE
            or value.get("semantic_interpretation") != "none"
            or value.get("directory_coverage") != DIRECTORY_COVERAGE
            or value.get("database_materialization_complete") is not True
            or value.get("source_object_coverage_complete") is not False
            or value.get("snapshot_payload_content_read") is not False
            or value.get("snapshot_payload_content_rehashed") is not False
        ):
            raise ValueError("report header is invalid")
        validate_token(value.get("artifact_id"), field="artifact_id")
        validate_token(value.get("input_lock_id"), field="input_lock_id")
        for field in (
            "snapshot_id",
            "materialization_id",
            "schema_inventory_id",
        ):
            validate_token(value.get(field), field=field)
        for field in (
            "contract_sha256",
            "input_lock_manifest_sha256",
            "snapshot_manifest_sha256",
            "source_payload_manifest_sha256",
            "materialization_manifest_sha256",
            "schema_inventory_manifest_sha256",
        ):
            validate_sha256(value.get(field), field=field)
        validate_commit(value.get("code_commit"), field="code_commit")
        _validate_time(value.get("created_at"))
        for field in (
            "expected_file_count",
            "expected_total_bytes",
            "observed_file_count",
            "observed_total_bytes",
            "disposition_record_count",
            "topology_directory_count",
        ):
            if type(value.get(field)) is not int or value[field] < 0:
                raise ValueError("report numeric field is invalid")
        dispositions = value.get("disposition_counts")
        if (
            not isinstance(dispositions, dict)
            or set(dispositions) != set(DISPOSITIONS)
        ):
            raise ValueError("disposition summary is invalid")
        for item in dispositions.values():
            _validated_count_bytes(item)
        families = value.get("database_family_counts")
        if (
            not isinstance(families, dict)
            or set(families) != _DATABASE_FAMILY_KEYS
        ):
            raise ValueError("database family summary is invalid")
        for item in families.values():
            _validated_count_bytes(item)
        reasons = value.get("excluded_reason_counts")
        if (
            not isinstance(reasons, dict)
            or any(
                not isinstance(key, str)
                or not key.startswith("excluded_")
                or type(count) is not int
                or count <= 0
                for key, count in reasons.items()
            )
        ):
            raise ValueError("excluded reasons are invalid")
        mapping = value.get("materialization_mapping")
        if not isinstance(mapping, dict) or set(mapping) != _MAPPING_KEYS:
            raise ValueError("materialization mapping is invalid")
        for field in _MAPPING_KEYS - {"mapping_complete"}:
            if type(mapping.get(field)) is not int or mapping[field] < 0:
                raise ValueError("mapping count is invalid")
        if (
            mapping.get("mapping_complete") is not True
            or mapping["expected_database_count"]
            != mapping["mapped_database_count"]
            or mapping["unmatched_database_count"] != 0
            or mapping["missing_database_count"] != 0
        ):
            raise ValueError("mapping is not closed")
        anomalies = value.get("anomaly_counts")
        if (
            not isinstance(anomalies, dict)
            or set(anomalies) != _ANOMALY_KEYS
            or any(type(count) is not int or count != 0 for count in anomalies.values())
        ):
            raise ValueError("anomalies are invalid")
        if (
            value.get("file_denominator_closed") is not True
            or value["expected_file_count"] != value["observed_file_count"]
            or value["expected_total_bytes"] != value["observed_total_bytes"]
            or value["disposition_record_count"]
            != value["observed_file_count"]
            or value["observed_file_count"]
            != sum(item["file_count"] for item in dispositions.values())
            or value["observed_total_bytes"]
            != sum(item["total_bytes"] for item in dispositions.values())
            or sum(reasons.values())
            != dispositions["excluded_by_reviewed_contract"]["file_count"]
        ):
            raise ValueError("report denominator is not closed")
    except ValueError as exc:
        raise RealDiscoveryError(
            "file_topology_report_invalid",
            "WP-11 report 字段、敏感字段 allowlist 或分母无效",
        ) from exc
    return value


def _expected_artifact_content(
    *,
    input_lock_artifact: Path,
    snapshots_root: Path,
    materializations_root: Path,
    schema_inventories_root: Path,
    code_commit: str,
    created_at: str,
) -> tuple[
    str,
    dict[str, Any],
    bytes,
    bytes,
    dict[str, Any],
]:
    input_lock_evidence = verify_verified_input_lock(
        input_lock_artifact,
        snapshots_root,
        materializations_root,
        schema_inventories_root,
        expected_input_lock_id=input_lock_artifact.name,
    )
    _, input_lock_manifest_sha256, _, wrapper = (
        load_verified_input_lock_receipt(
            input_lock_artifact,
            expected_input_lock_id=input_lock_artifact.name,
        )
    )
    receipt = wrapper["receipt"]
    contract = build_real_file_topology_contract(
        receipt["input_lock_id"],
        input_lock_manifest_sha256,
    )
    contract_sha256 = hashlib.sha256(canonical_json(contract)).hexdigest()
    try:
        code_commit = validate_commit(code_commit, field="code_commit")
        _validate_time(created_at)
    except ValueError as exc:
        raise RealDiscoveryError(
            "file_topology_execution_binding_invalid",
            "WP-11 code commit 或时间无效",
        ) from exc
    artifact_id = _inventory_artifact_id(
        receipt["input_lock_id"],
        input_lock_manifest_sha256,
        contract_sha256,
        code_commit,
    )
    snapshot = snapshots_root / receipt["snapshot"]["artifact_id"]
    materialization = (
        materializations_root / receipt["materialization"]["artifact_id"]
    )
    source_records = _load_snapshot_records(snapshot, receipt)
    coverage = _load_coverage(materialization, receipt)
    (
        dispositions_bytes,
        directories_bytes,
        disposition_counts,
        database_family_counts,
        excluded_reason_counts,
    ) = _build_inventory_content(source_records, coverage)
    topology_directory_count = (
        directories_bytes.count(b"\n") if directories_bytes else 0
    )
    report = _build_report(
        artifact_id=artifact_id,
        contract_sha256=contract_sha256,
        receipt=receipt,
        input_lock_manifest_sha256=input_lock_manifest_sha256,
        source_records=source_records,
        coverage=coverage,
        disposition_counts=disposition_counts,
        database_family_counts=database_family_counts,
        excluded_reason_counts=excluded_reason_counts,
        topology_directory_count=topology_directory_count,
        code_commit=code_commit,
        created_at=created_at,
    )
    if (
        input_lock_evidence["source_file_count"]
        != report["expected_file_count"]
        or input_lock_evidence["source_total_bytes"]
        != report["expected_total_bytes"]
    ):
        raise RealDiscoveryError(
            "file_topology_input_lock_denominator_mismatch",
            "WP-11 input-lock 分母发生变化",
        )
    return (
        artifact_id,
        contract,
        dispositions_bytes,
        directories_bytes,
        report,
    )


def _verify_staged_semantics(
    staging: Path,
    expected_contract: dict[str, Any],
    expected_dispositions: bytes,
    expected_directories: bytes,
    expected_report: dict[str, Any],
) -> None:
    try:
        contract_raw = (staging / "real-file-topology-contract.json").read_bytes()
        dispositions_raw = (staging / "file-dispositions.jsonl").read_bytes()
        directories_raw = (staging / "directory-topology.jsonl").read_bytes()
        report_raw = (staging / "file-topology-report.json").read_bytes()
    except OSError as exc:
        raise RealDiscoveryError(
            "file_topology_staging_invalid",
            "WP-11 staging 无法稳定读取",
        ) from exc
    if (
        parse_canonical_json(
            contract_raw,
            code="file_topology_contract_invalid",
            public_message="WP-11 staging contract 无效",
        )
        != expected_contract
        or dispositions_raw != expected_dispositions
        or directories_raw != expected_directories
        or parse_canonical_json(
            report_raw,
            code="file_topology_report_invalid",
            public_message="WP-11 staging report 无效",
        )
        != expected_report
    ):
        raise RealDiscoveryError(
            "file_topology_staging_semantic_mismatch",
            "WP-11 staging 与独立重算结果不一致",
        )
    _validated_contract(expected_contract)
    _validated_report(expected_report)
    for raw in dispositions_raw.splitlines():
        _validated_disposition(
            parse_canonical_json(
                raw,
                code="file_topology_disposition_invalid",
                public_message="WP-11 disposition JSONL 无效",
            )
        )
    for raw in directories_raw.splitlines():
        _validated_directory(
            parse_canonical_json(
                raw,
                code="file_topology_directory_invalid",
                public_message="WP-11 directory JSONL 无效",
            )
        )


class _OperationLock(AbstractContextManager["_OperationLock"]):
    def __init__(self, path: Path):
        self.path = path
        self._stream: BinaryIO | None = None

    def __enter__(self) -> "_OperationLock":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._stream = self.path.open("a+b")
        self._stream.seek(0)
        if self._stream.read(1) == b"":
            self._stream.seek(0)
            self._stream.write(b"\0")
            self._stream.flush()
        self._stream.seek(0)
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(
                    self._stream.fileno(),
                    msvcrt.LK_NBLCK,
                    1,
                )
            else:  # pragma: no cover
                import fcntl

                fcntl.flock(
                    self._stream.fileno(),
                    fcntl.LOCK_EX | fcntl.LOCK_NB,
                )
        except OSError as exc:
            self._stream.close()
            self._stream = None
            raise RealDiscoveryError(
                "file_topology_already_running",
                "检测到另一个真实 WP-11 operation",
            ) from exc
        return self

    def __exit__(self, *args: object) -> None:
        if self._stream is None:
            return
        try:
            self._stream.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(
                    self._stream.fileno(),
                    msvcrt.LK_UNLCK,
                    1,
                )
            else:  # pragma: no cover
                import fcntl

                fcntl.flock(self._stream.fileno(), fcntl.LOCK_UN)
        finally:
            self._stream.close()
            self._stream = None


def _write_operation_status(
    path: Path,
    *,
    operation_id: str,
    state: str,
    input_lock_id: str,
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
            "input_lock_id": input_lock_id,
            "code_commit": code_commit,
            "stdout_log": "stdout.log",
            "stderr_log": "stderr.log",
            "artifact_id": artifact_id,
            "error_code": error_code,
        },
    )


def publish_real_file_topology_inventory(
    input_lock_artifact: Path,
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
            "file_topology_operation_binding_invalid",
            "WP-11 operation ID 或 code commit 无效",
        ) from exc
    input_lock = resolve_safe_path(
        input_lock_artifact,
        code="input_lock_artifact_unsafe",
        public_message="WP-11 input-lock 路径不安全",
    )
    runtime_candidate = ensure_no_reparse_components(
        Path(runtime_root),
        code="file_topology_runtime_unsafe",
        public_message="WP-11 runtime 路径不安全",
    )
    runtime_candidate.mkdir(parents=True, exist_ok=True)
    runtime = resolve_safe_path(
        runtime_candidate,
        code="file_topology_runtime_unsafe",
        public_message="WP-11 runtime 路径不安全",
    )
    operation_candidate = ensure_no_reparse_components(
        runtime / operation_id,
        code="file_topology_runtime_unsafe",
        public_message="WP-11 operation runtime 路径不安全",
    )
    operation_candidate.mkdir(exist_ok=True)
    operation_dir = resolve_safe_path(
        operation_candidate,
        code="file_topology_runtime_unsafe",
        public_message="WP-11 operation runtime 路径不安全",
    )
    if operation_dir.parent != runtime:
        raise RealDiscoveryError(
            "file_topology_runtime_unsafe",
            "WP-11 operation runtime 越过根目录",
        )
    status_path = operation_dir / "status.json"
    started_at = clock()
    _validate_time(started_at)
    with _OperationLock(runtime / "file-topology.lock"):
        _write_operation_status(
            status_path,
            operation_id=operation_id,
            state="running",
            input_lock_id=input_lock.name,
            code_commit=code_commit,
            started_at=started_at,
            artifact_id=None,
            error_code=None,
        )
        try:
            (
                artifact_id,
                contract,
                dispositions,
                directories,
                report,
            ) = _expected_artifact_content(
                input_lock_artifact=input_lock,
                snapshots_root=snapshots_root,
                materializations_root=materializations_root,
                schema_inventories_root=schema_inventories_root,
                code_commit=code_commit,
                created_at=started_at,
            )
            derived = prepare_derived_root(
                derived_root,
                forbidden_roots=(
                    input_lock,
                    snapshots_root
                    / report["snapshot_id"],
                    materializations_root
                    / report["materialization_id"],
                    schema_inventories_root
                    / report["schema_inventory_id"],
                ),
            )
            destination = derived / artifact_id
            if os.path.lexists(destination):
                raise RealDiscoveryError(
                    "file_topology_inventory_exists",
                    "相同 exact binding 的 WP-11 artifact 已存在",
                )
            staging = (
                derived
                / f".staging-{artifact_id}-{uuid.uuid4().hex[:8]}"
            )
            staging.mkdir()
            staging = resolve_safe_path(
                staging,
                code="file_topology_staging_unsafe",
                public_message="WP-11 staging 路径不安全",
            )
            if staging.parent != derived:
                raise RealDiscoveryError(
                    "file_topology_staging_unsafe",
                    "WP-11 staging 越过 derived 根目录",
                )
            write_json(
                staging / "real-file-topology-contract.json",
                contract,
            )
            write_bytes(
                staging / "file-dispositions.jsonl",
                dispositions,
            )
            write_bytes(
                staging / "directory-topology.jsonl",
                directories,
            )
            write_json(
                staging / "file-topology-report.json",
                report,
            )
            manifest_sha256 = build_and_verify_staging_manifest(staging)
            _verify_staged_semantics(
                staging,
                contract,
                dispositions,
                directories,
                report,
            )
            verify_staging_manifest(
                staging,
                expected_manifest_sha256=manifest_sha256,
            )
            published = publish_staging_directory(
                staging,
                destination,
                manifest_sha256=manifest_sha256,
            )
            _write_operation_status(
                status_path,
                operation_id=operation_id,
                state="published_pending_independent_verifier",
                input_lock_id=input_lock.name,
                code_commit=code_commit,
                started_at=started_at,
                artifact_id=published.name,
                error_code=None,
            )
            return published
        except Exception as exc:
            error_code = getattr(exc, "code", "unclassified_error")
            _write_operation_status(
                status_path,
                operation_id=operation_id,
                state="failed",
                input_lock_id=input_lock.name,
                code_commit=code_commit,
                started_at=started_at,
                artifact_id=None,
                error_code=str(error_code),
            )
            raise


def _read_jsonl_records(
    raw: bytes,
    validator: Callable[[Any], dict[str, Any]],
    *,
    code: str,
    public_message: str,
) -> Iterator[dict[str, Any]]:
    if raw and not raw.endswith(b"\n"):
        raise RealDiscoveryError(code, public_message)
    for line in raw.splitlines():
        yield validator(
            parse_canonical_json(
                line,
                code=code,
                public_message=public_message,
            )
        )


def verify_real_file_topology_inventory(
    artifact: Path,
    input_locks_root: Path,
    snapshots_root: Path,
    materializations_root: Path,
    schema_inventories_root: Path,
) -> dict[str, Any]:
    root, manifest_sha256, records = verified_artifact(artifact)
    expected_files = {
        "real-file-topology-contract.json",
        "file-dispositions.jsonl",
        "directory-topology.jsonl",
        "file-topology-report.json",
    }
    if set(records) != expected_files:
        raise RealDiscoveryError(
            "file_topology_artifact_scope_invalid",
            "WP-11 artifact 文件 allowlist 无效",
        )
    contract, contract_raw = read_manifest_bound_canonical_json(
        root / "real-file-topology-contract.json",
        records["real-file-topology-contract.json"],
        code="file_topology_contract_invalid",
        public_message="WP-11 contract 无法稳定读取",
    )
    report, report_raw = read_manifest_bound_canonical_json(
        root / "file-topology-report.json",
        records["file-topology-report.json"],
        code="file_topology_report_invalid",
        public_message="WP-11 report 无法稳定读取",
    )
    contract = _validated_contract(contract)
    report = _validated_report(report)
    if (
        contract_raw != canonical_json(contract)
        or report_raw != canonical_json(report)
        or report["contract_sha256"]
        != hashlib.sha256(contract_raw).hexdigest()
        or report["input_lock_id"] != contract["input_lock_id"]
        or report["input_lock_manifest_sha256"]
        != contract["input_lock_manifest_sha256"]
    ):
        raise RealDiscoveryError(
            "file_topology_contract_binding_invalid",
            "WP-11 report 与 Contract/input-lock 绑定无效",
        )
    input_lock = input_locks_root / report["input_lock_id"]
    (
        expected_id,
        expected_contract,
        expected_dispositions,
        expected_directories,
        expected_report,
    ) = _expected_artifact_content(
        input_lock_artifact=input_lock,
        snapshots_root=snapshots_root,
        materializations_root=materializations_root,
        schema_inventories_root=schema_inventories_root,
        code_commit=report["code_commit"],
        created_at=report["created_at"],
    )
    try:
        dispositions_raw = (
            root / "file-dispositions.jsonl"
        ).read_bytes()
        directories_raw = (
            root / "directory-topology.jsonl"
        ).read_bytes()
    except OSError as exc:
        raise RealDiscoveryError(
            "file_topology_artifact_read_failed",
            "WP-11 JSONL artifact 无法读取",
        ) from exc
    if (
        root.name != expected_id
        or report["artifact_id"] != expected_id
        or contract != expected_contract
        or report != expected_report
        or dispositions_raw != expected_dispositions
        or directories_raw != expected_directories
    ):
        raise RealDiscoveryError(
            "file_topology_recompute_mismatch",
            "WP-11 artifact 与独立重算结果不一致",
        )
    disposition_record_count = sum(
        1
        for _ in _read_jsonl_records(
            dispositions_raw,
            _validated_disposition,
            code="file_topology_disposition_invalid",
            public_message="WP-11 disposition JSONL 无效",
        )
    )
    directory_record_count = sum(
        1
        for _ in _read_jsonl_records(
            directories_raw,
            _validated_directory,
            code="file_topology_directory_invalid",
            public_message="WP-11 directory JSONL 无效",
        )
    )
    if (
        disposition_record_count != report["disposition_record_count"]
        or directory_record_count != report["topology_directory_count"]
    ):
        raise RealDiscoveryError(
            "file_topology_record_count_mismatch",
            "WP-11 JSONL 记录数与 report 不一致",
        )
    final_root, final_manifest_sha256, final_records = verified_artifact(root)
    source_evidence = verify_a7a_snapshot(
        snapshots_root / report["snapshot_id"]
    )
    if (
        final_root != root
        or final_manifest_sha256 != manifest_sha256
        or final_records != records
        or source_evidence["manifest_sha256"]
        != report["snapshot_manifest_sha256"]
    ):
        raise RealDiscoveryError(
            "file_topology_changed_during_verification",
            "WP-11 artifact 或来源在验证期间变化",
        )
    return {
        "artifact_kind": "real-file-topology-inventory",
        "artifact_id": root.name,
        "manifest_sha256": manifest_sha256,
        "input_lock_id": report["input_lock_id"],
        "input_lock_manifest_sha256": report[
            "input_lock_manifest_sha256"
        ],
        "expected_file_count": report["expected_file_count"],
        "expected_total_bytes": report["expected_total_bytes"],
        "observed_file_count": report["observed_file_count"],
        "observed_total_bytes": report["observed_total_bytes"],
        "file_denominator_closed": True,
        "disposition_counts": report["disposition_counts"],
        "database_family_counts": report["database_family_counts"],
        "materialization_mapping": report["materialization_mapping"],
        "topology_directory_count": report["topology_directory_count"],
        "semantic_interpretation": "none",
        "source_object_coverage_complete": False,
        "verifier_conclusion": "success",
    }


def mark_file_topology_operation_verified(
    runtime_root: Path,
    *,
    artifact_id: str,
    manifest_sha256: str,
) -> None:
    runtime = Path(runtime_root)
    matches: list[tuple[Path, dict[str, Any]]] = []
    if runtime.is_dir():
        for child in runtime.iterdir():
            status_path = child / "status.json"
            if not child.is_dir() or not status_path.is_file():
                continue
            try:
                status = json.loads(status_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                continue
            if status.get("artifact_id") == artifact_id:
                matches.append((status_path, status))
    if len(matches) != 1:
        raise RealDiscoveryError(
            "file_topology_operation_status_ambiguous",
            "WP-11 verifier 无法唯一绑定 operation status",
        )
    status_path, status = matches[0]
    if status.get("state") == "verified":
        if (
            status.get("manifest_sha256") == manifest_sha256
            and status.get("verifier_conclusion") == "success"
        ):
            return
        raise RealDiscoveryError(
            "file_topology_operation_status_invalid",
            "WP-11 verified status 与 Manifest 不一致",
        )
    if status.get("state") != "published_pending_independent_verifier":
        raise RealDiscoveryError(
            "file_topology_operation_status_invalid",
            "WP-11 operation status 不允许签发 verified",
        )
    status["state"] = "verified"
    status["updated_at"] = _now()
    status["manifest_sha256"] = manifest_sha256
    status["verifier_conclusion"] = "success"
    write_json(status_path, status)

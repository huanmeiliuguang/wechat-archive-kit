"""WP-12 static Native Architecture Map and Evidence Ledger."""

from __future__ import annotations

import hashlib
import os
import re
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from wechat_archive.analysis.real_artifact import (
    RealDiscoveryError,
    build_and_verify_staging_manifest,
    canonical_json,
    parse_canonical_json,
    prepare_derived_root,
    publish_staging_directory,
    read_manifest_bound_canonical_json,
    resolve_safe_path,
    validate_commit,
    validate_sha256,
    validate_token,
    verified_artifact,
    verify_staging_manifest,
    write_bytes,
    write_json,
)
from wechat_archive.analysis.real_file_topology import (
    verify_real_file_topology_inventory,
)
from wechat_archive.analysis.verified_input import (
    load_verified_input_lock_receipt,
)


CONTRACT_VERSION = "wp12-static-native-architecture-v1"
VERIFIER_VERSION = "wp12-native-architecture-verifier-v1"
CLASSIFICATIONS = (
    "observed_static",
    "semantic_candidate",
    "deferred_to_01B",
)
SECTION_NAMES = (
    "storage_topology",
    "database_family_catalog",
    "schema_registry",
    "shard_map",
    "native_relationship_graph",
    "message_type_payload_matrix",
    "identity_and_timeline_report",
    "media_availability_matrix",
    "compatibility_fingerprint",
)
_TOKEN_DOMAINS = {
    "identity": ("contact", "friend", "member", "participant", "user"),
    "media": (
        "attach",
        "audio",
        "file",
        "image",
        "media",
        "resource",
        "video",
        "voice",
    ),
    "message": ("chat", "message", "msg"),
    "timeline": ("create", "date", "sort", "time", "timestamp", "update"),
}
_FORBIDDEN_KEYS = {
    "attachment_name",
    "body",
    "chat_text",
    "contact_value",
    "content",
    "raw_sql",
    "sample_value",
}
_MAP_KEYS = {
    "schema_version",
    "artifact_kind",
    "artifact_id",
    "contract_version",
    "created_at",
    "code_commit",
    "source_file_topology_id",
    "source_file_topology_manifest_sha256",
    "source_input_lock_id",
    "source_input_lock_manifest_sha256",
    "source_schema_inventory_id",
    "source_schema_inventory_manifest_sha256",
    "semantic_interpretation",
    "business_row_read",
    "source_object_coverage_complete",
    "sections",
    "evidence_summary",
}
_LEDGER_KEYS = {
    "schema_version",
    "claim_id",
    "classification",
    "claim_kind",
    "subject_ref",
    "evidence_source",
    "evidence_ref",
    "support_status",
    "unknown_status",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha(value: object) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _claim(
    *,
    classification: str,
    claim_kind: str,
    subject_ref: str,
    evidence_source: str,
    evidence_ref: str,
    support_status: str,
    unknown_status: str,
) -> dict[str, Any]:
    binding = {
        "classification": classification,
        "claim_kind": claim_kind,
        "subject_ref": subject_ref,
        "evidence_source": evidence_source,
        "evidence_ref": evidence_ref,
    }
    value = {
        "schema_version": 1,
        "claim_id": "claim-" + _sha(binding)[:32],
        **binding,
        "support_status": support_status,
        "unknown_status": unknown_status,
    }
    return _validated_claim(value)


def _validated_claim(value: Any) -> dict[str, Any]:
    try:
        if not isinstance(value, dict) or set(value) != _LEDGER_KEYS:
            raise ValueError("claim fields")
        if (
            type(value.get("schema_version")) is not int
            or value["schema_version"] != 1
            or value.get("classification") not in CLASSIFICATIONS
        ):
            raise ValueError("claim header")
        validate_token(value.get("claim_id"), field="claim_id")
        for field in (
            "claim_kind",
            "subject_ref",
            "evidence_source",
            "evidence_ref",
            "support_status",
            "unknown_status",
        ):
            if not isinstance(value.get(field), str) or not value[field]:
                raise ValueError(field)
    except ValueError as exc:
        raise RealDiscoveryError(
            "native_architecture_claim_invalid",
            "WP-12 Evidence Ledger claim 无效",
        ) from exc
    return value


def _reject_sensitive_fields(value: Any) -> None:
    if isinstance(value, dict):
        if _FORBIDDEN_KEYS.intersection(value):
            raise RealDiscoveryError(
                "native_architecture_sensitive_field",
                "WP-12 输出出现禁止的正文或样本字段",
            )
        for item in value.values():
            _reject_sensitive_fields(item)
    elif isinstance(value, list):
        for item in value:
            _reject_sensitive_fields(item)


def _candidate_domains(*names: str) -> tuple[str, ...]:
    folded = " ".join(names).casefold()
    return tuple(
        domain
        for domain, tokens in sorted(_TOKEN_DOMAINS.items())
        if any(token in folded for token in tokens)
    )


def _schema_object(
    database_ref: str,
    value: dict[str, Any],
) -> dict[str, Any]:
    sql = value.get("sql")
    if sql is not None and not isinstance(sql, str):
        raise RealDiscoveryError(
            "native_architecture_schema_invalid",
            "WP-12 Schema object SQL 类型无效",
        )
    result = {
        "database_ref": database_ref,
        "object_type": value.get("object_type"),
        "name": value.get("name"),
        "table_name": value.get("table_name"),
        "root_page": value.get("root_page"),
        "ddl_sha256": (
            hashlib.sha256(sql.encode("utf-8")).hexdigest()
            if sql is not None
            else None
        ),
        "ddl_present": sql is not None,
        "declared_relationship_ddl_present": (
            bool(re.search(r"\bREFERENCES\b", sql, re.IGNORECASE))
            if sql is not None
            else False
        ),
        "semantic_candidate_domains": list(
            _candidate_domains(
                str(value.get("name", "")),
                str(value.get("table_name", "")),
            )
        ),
    }
    if (
        result["object_type"] not in {"table", "index", "view", "trigger"}
        or not isinstance(result["name"], str)
        or not isinstance(result["table_name"], str)
        or type(result["root_page"]) is not int
        or result["root_page"] < 0
    ):
        raise RealDiscoveryError(
            "native_architecture_schema_invalid",
            "WP-12 Schema object 字段无效",
        )
    return result


def _load_schema_inventory(
    schema_artifact: Path,
    *,
    expected_manifest_sha256: str,
) -> tuple[dict[str, Any], str]:
    root, manifest_sha256, records = verified_artifact(schema_artifact)
    if (
        manifest_sha256 != expected_manifest_sha256
        or set(records) != {"schema-inventory.json"}
    ):
        raise RealDiscoveryError(
            "native_architecture_schema_binding_invalid",
            "WP-12 Schema Inventory 与 input-lock 不一致",
        )
    report, raw = read_manifest_bound_canonical_json(
        root / "schema-inventory.json",
        records["schema-inventory.json"],
        code="native_architecture_schema_invalid",
        public_message="WP-12 Schema Inventory 无法稳定读取",
    )
    if (
        not isinstance(report, dict)
        or raw != canonical_json(report)
        or report.get("semantic_interpretation") != "none"
        or report.get("source_materialization_id") != root.name
        or report.get("database_count") != len(report.get("databases", []))
    ):
        raise RealDiscoveryError(
            "native_architecture_schema_invalid",
            "WP-12 Schema Inventory 合同无效",
        )
    return report, manifest_sha256


def _load_topology_report(
    topology_artifact: Path,
) -> tuple[dict[str, Any], str]:
    root, manifest_sha256, records = verified_artifact(topology_artifact)
    report, raw = read_manifest_bound_canonical_json(
        root / "file-topology-report.json",
        records.get("file-topology-report.json", {}),
        code="native_architecture_topology_invalid",
        public_message="WP-12 File/Topology report 无法稳定读取",
    )
    if (
        not isinstance(report, dict)
        or raw != canonical_json(report)
        or report.get("artifact_id") != root.name
        or report.get("file_denominator_closed") is not True
        or report.get("semantic_interpretation") != "none"
    ):
        raise RealDiscoveryError(
            "native_architecture_topology_invalid",
            "WP-12 File/Topology report 合同无效",
        )
    return report, manifest_sha256


def build_native_architecture_content(
    topology_artifact: Path,
    input_locks_root: Path,
    snapshots_root: Path,
    materializations_root: Path,
    schema_inventories_root: Path,
    *,
    code_commit: str,
    created_at: str,
) -> tuple[str, dict[str, Any], dict[str, Any], bytes]:
    try:
        validate_commit(code_commit, field="code_commit")
        parsed_time = datetime.fromisoformat(created_at)
        if parsed_time.tzinfo is None or parsed_time.utcoffset() is None:
            raise ValueError("timestamp lacks timezone")
    except (TypeError, ValueError) as exc:
        raise RealDiscoveryError(
            "native_architecture_execution_binding_invalid",
            "WP-12 code commit 或时间无效",
        ) from exc
    topology_evidence = verify_real_file_topology_inventory(
        topology_artifact,
        input_locks_root,
        snapshots_root,
        materializations_root,
        schema_inventories_root,
    )
    topology_report, topology_manifest_sha256 = _load_topology_report(
        topology_artifact
    )
    input_lock_id = topology_report["input_lock_id"]
    (
        _,
        input_lock_manifest_sha256,
        _,
        input_wrapper,
    ) = load_verified_input_lock_receipt(
        input_locks_root / input_lock_id,
        expected_input_lock_id=input_lock_id,
    )
    receipt = input_wrapper["receipt"]
    schema_id = receipt["schema_inventory"]["artifact_id"]
    schema_report, schema_manifest_sha256 = _load_schema_inventory(
        schema_inventories_root / schema_id,
        expected_manifest_sha256=receipt["schema_inventory"][
            "manifest_sha256"
        ],
    )
    contract = {
        "schema_version": 1,
        "artifact_kind": "static_native_architecture_contract",
        "contract_version": CONTRACT_VERSION,
        "source_file_topology_id": topology_report["artifact_id"],
        "source_file_topology_manifest_sha256": topology_manifest_sha256,
        "source_input_lock_id": input_lock_id,
        "source_input_lock_manifest_sha256": input_lock_manifest_sha256,
        "source_schema_inventory_id": schema_id,
        "source_schema_inventory_manifest_sha256": schema_manifest_sha256,
        "section_names": list(SECTION_NAMES),
        "claim_classifications": list(CLASSIFICATIONS),
        "business_row_read": False,
        "raw_ddl_copied": False,
        "semantic_policy": "candidates_only_not_verified",
        "verifier_version": VERIFIER_VERSION,
    }
    contract_sha256 = _sha(contract)
    artifact_binding = {
        "contract_version": CONTRACT_VERSION,
        "contract_sha256": contract_sha256,
        "source_file_topology_id": topology_report["artifact_id"],
        "source_file_topology_manifest_sha256": topology_manifest_sha256,
        "code_commit": code_commit,
    }
    artifact_id = "native-architecture-" + _sha(artifact_binding)[:32]

    ledger: list[dict[str, Any]] = []
    databases: list[dict[str, Any]] = []
    schema_databases: list[dict[str, Any]] = []
    object_types: Counter[str] = Counter()
    candidate_counts: Counter[str] = Counter()
    relationship_count = 0
    schema_fingerprints: list[str] = []
    for database in schema_report["databases"]:
        if not isinstance(database, dict):
            raise RealDiscoveryError(
                "native_architecture_schema_invalid",
                "WP-12 database Schema record 无效",
            )
        database_ref = str(database.get("relative_path"))
        raw_objects = database.get("schema_objects")
        if (
            not isinstance(raw_objects, list)
            or type(database.get("page_count")) is not int
            or database["page_count"] < 0
            or database.get("status") not in {"materialized", "empty"}
        ):
            raise RealDiscoveryError(
                "native_architecture_schema_invalid",
                "WP-12 database Schema record 无效",
            )
        objects = [
            _schema_object(database_ref, item)
            for item in raw_objects
        ]
        database_fingerprint = _sha(objects)
        schema_fingerprints.append(database_fingerprint)
        databases.append(
            {
                "database_ref": database_ref,
                "status": database.get("status"),
                "page_count": database.get("page_count"),
                "schema_object_count": len(objects),
                "schema_fingerprint_sha256": database_fingerprint,
                "page_size_status": "not_observed_in_scope",
                "journal_mode_status": "not_observed_in_scope",
                "user_version_status": "not_observed_in_scope",
            }
        )
        schema_databases.append(
            {
                "database_ref": database_ref,
                "schema_fingerprint_sha256": database_fingerprint,
                "objects": objects,
            }
        )
        ledger.append(
            _claim(
                classification="observed_static",
                claim_kind="database_schema_family",
                subject_ref=database_ref,
                evidence_source="verified_schema_inventory",
                evidence_ref=schema_manifest_sha256,
                support_status="verified_structure",
                unknown_status="business_role_unknown",
            )
        )
        for item in objects:
            object_types[item["object_type"]] += 1
            relationship_count += int(
                item["declared_relationship_ddl_present"]
            )
            object_ref = (
                f"{database_ref}::{item['object_type']}::{item['name']}"
            )
            ledger.append(
                _claim(
                    classification="observed_static",
                    claim_kind="schema_object",
                    subject_ref=object_ref,
                    evidence_source="verified_schema_inventory",
                    evidence_ref=schema_manifest_sha256,
                    support_status="verified_structure",
                    unknown_status="business_role_unknown",
                )
            )
            for domain in item["semantic_candidate_domains"]:
                candidate_counts[domain] += 1
                ledger.append(
                    _claim(
                        classification="semantic_candidate",
                        claim_kind=f"{domain}_identifier_token",
                        subject_ref=object_ref,
                        evidence_source="schema_identifier_token",
                        evidence_ref=item["ddl_sha256"] or database_fingerprint,
                        support_status="candidate_only",
                        unknown_status="requires_bounded_semantic_evidence",
                    )
                )
    deferred_claims = (
        "cross_snapshot_identity_stability",
        "native_incremental_cursor",
        "shard_rollover_semantics",
        "late_arrival_semantics",
        "object_disappearance_semantics",
        "revision_update_semantics",
    )
    for kind in deferred_claims:
        ledger.append(
            _claim(
                classification="deferred_to_01B",
                claim_kind=kind,
                subject_ref="single_snapshot_scope",
                evidence_source="wp12_scope_contract",
                evidence_ref=contract_sha256,
                support_status="not_testable_with_single_snapshot",
                unknown_status="deferred_to_01B",
            )
        )
    ledger.sort(key=lambda item: item["claim_id"])
    classification_counts = Counter(
        item["classification"] for item in ledger
    )
    sections = {
        "storage_topology": {
            "status": "observed_static",
            "directory_coverage": topology_report["directory_coverage"],
            "topology_directory_count": topology_report[
                "topology_directory_count"
            ],
            "disposition_counts": topology_report["disposition_counts"],
            "database_family_counts": topology_report[
                "database_family_counts"
            ],
        },
        "database_family_catalog": {
            "status": "observed_static_with_unobserved_pragmas",
            "database_count": len(databases),
            "databases": databases,
        },
        "schema_registry": {
            "status": "observed_static_object_level",
            "database_count": len(schema_databases),
            "schema_object_count": sum(object_types.values()),
            "object_type_counts": dict(sorted(object_types.items())),
            "column_registry_status": "not_observed_in_upstream_inventory",
            "value_profile_status": "not_observed_no_business_row_reads",
            "databases": schema_databases,
        },
        "shard_map": {
            "status": "semantic_candidates_only",
            "candidate_count": candidate_counts["message"],
            "object_range_status": "not_observed_no_business_row_reads",
            "rollover_semantics": "deferred_to_01B",
        },
        "native_relationship_graph": {
            "status": "observed_declared_ddl_presence_only",
            "declared_relationship_ddl_count": relationship_count,
            "implicit_relationship_status": "not_observed_in_scope",
        },
        "message_type_payload_matrix": {
            "status": "semantic_candidates_only",
            "candidate_schema_object_count": candidate_counts["message"],
            "type_value_distribution_status": (
                "not_observed_no_business_row_reads"
            ),
            "payload_encoding_status": "not_observed_in_scope",
        },
        "identity_and_timeline_report": {
            "status": "semantic_candidates_and_deferred",
            "identity_candidate_count": candidate_counts["identity"],
            "timeline_candidate_count": candidate_counts["timeline"],
            "null_duplicate_collision_status": (
                "not_observed_no_business_row_reads"
            ),
            "cross_snapshot_stability": "deferred_to_01B",
        },
        "media_availability_matrix": {
            "status": "topology_candidate_only",
            "topology_media_candidate": topology_report[
                "disposition_counts"
            ]["media_candidate"],
            "schema_media_candidate_count": candidate_counts["media"],
            "recoverability_status": "deferred_to_WP13",
        },
        "compatibility_fingerprint": {
            "status": "observed_static",
            "snapshot_manifest_sha256": topology_report[
                "snapshot_manifest_sha256"
            ],
            "materialization_manifest_sha256": topology_report[
                "materialization_manifest_sha256"
            ],
            "schema_inventory_manifest_sha256": schema_manifest_sha256,
            "file_topology_manifest_sha256": topology_manifest_sha256,
            "schema_family_fingerprint_sha256": _sha(
                sorted(schema_fingerprints)
            ),
            "contract_sha256": contract_sha256,
            "extractor_version": CONTRACT_VERSION,
        },
    }
    architecture_map = {
        "schema_version": 1,
        "artifact_kind": "static_native_architecture_map",
        "artifact_id": artifact_id,
        "contract_version": CONTRACT_VERSION,
        "created_at": created_at,
        "code_commit": code_commit,
        "source_file_topology_id": topology_report["artifact_id"],
        "source_file_topology_manifest_sha256": topology_manifest_sha256,
        "source_input_lock_id": input_lock_id,
        "source_input_lock_manifest_sha256": input_lock_manifest_sha256,
        "source_schema_inventory_id": schema_id,
        "source_schema_inventory_manifest_sha256": schema_manifest_sha256,
        "semantic_interpretation": "candidates_only_not_verified",
        "business_row_read": False,
        "source_object_coverage_complete": False,
        "sections": sections,
        "evidence_summary": {
            "claim_count": len(ledger),
            "classification_counts": {
                key: classification_counts.get(key, 0)
                for key in CLASSIFICATIONS
            },
            "unknown_preserved": True,
        },
    }
    _validated_map(architecture_map)
    _reject_sensitive_fields(contract)
    _reject_sensitive_fields(architecture_map)
    for item in ledger:
        _reject_sensitive_fields(item)
    if (
        topology_evidence["manifest_sha256"] != topology_manifest_sha256
        or len(schema_databases) != receipt["schema_inventory"][
            "database_count"
        ]
        or sum(object_types.values())
        != receipt["schema_inventory"]["schema_object_count"]
    ):
        raise RealDiscoveryError(
            "native_architecture_denominator_mismatch",
            "WP-12 Schema/Topology 分母不闭合",
        )
    final_topology = verified_artifact(topology_artifact)
    final_schema = verified_artifact(schema_inventories_root / schema_id)
    if (
        final_topology[1] != topology_manifest_sha256
        or final_schema[1] != schema_manifest_sha256
    ):
        raise RealDiscoveryError(
            "native_architecture_source_changed",
            "WP-12 来源 artifact 在构建期间变化",
        )
    ledger_bytes = b"".join(
        canonical_json(item) + b"\n" for item in ledger
    )
    return artifact_id, contract, architecture_map, ledger_bytes


def _validated_map(value: Any) -> dict[str, Any]:
    try:
        if not isinstance(value, dict) or set(value) != _MAP_KEYS:
            raise ValueError("map fields")
        if (
            type(value.get("schema_version")) is not int
            or value["schema_version"] != 1
            or value.get("artifact_kind")
            != "static_native_architecture_map"
            or value.get("contract_version") != CONTRACT_VERSION
            or value.get("business_row_read") is not False
            or value.get("source_object_coverage_complete") is not False
            or value.get("semantic_interpretation")
            != "candidates_only_not_verified"
            or not isinstance(value.get("sections"), dict)
            or set(value["sections"]) != set(SECTION_NAMES)
        ):
            raise ValueError("map header")
        validate_token(value.get("artifact_id"), field="artifact_id")
        validate_commit(value.get("code_commit"), field="code_commit")
        for field in (
            "source_file_topology_manifest_sha256",
            "source_input_lock_manifest_sha256",
            "source_schema_inventory_manifest_sha256",
        ):
            validate_sha256(value.get(field), field=field)
        for field in (
            "source_file_topology_id",
            "source_input_lock_id",
            "source_schema_inventory_id",
        ):
            validate_token(value.get(field), field=field)
        summary = value.get("evidence_summary")
        if (
            not isinstance(summary, dict)
            or set(summary)
            != {"claim_count", "classification_counts", "unknown_preserved"}
            or type(summary.get("claim_count")) is not int
            or summary["claim_count"] < 0
            or summary.get("unknown_preserved") is not True
            or not isinstance(summary.get("classification_counts"), dict)
            or set(summary["classification_counts"])
            != set(CLASSIFICATIONS)
            or any(
                type(count) is not int or count < 0
                for count in summary["classification_counts"].values()
            )
            or sum(summary["classification_counts"].values())
            != summary["claim_count"]
        ):
            raise ValueError("evidence summary")
    except ValueError as exc:
        raise RealDiscoveryError(
            "native_architecture_map_invalid",
            "WP-12 Native Architecture Map 无效",
        ) from exc
    _reject_sensitive_fields(value)
    return value


def publish_native_architecture_map(
    topology_artifact: Path,
    input_locks_root: Path,
    snapshots_root: Path,
    materializations_root: Path,
    schema_inventories_root: Path,
    derived_root: Path,
    *,
    code_commit: str,
    clock: Callable[[], str] = _now,
) -> Path:
    created_at = clock()
    artifact_id, contract, architecture_map, ledger = (
        build_native_architecture_content(
            topology_artifact,
            input_locks_root,
            snapshots_root,
            materializations_root,
            schema_inventories_root,
            code_commit=code_commit,
            created_at=created_at,
        )
    )
    derived = prepare_derived_root(
        derived_root,
        forbidden_roots=(
            topology_artifact,
            input_locks_root,
            snapshots_root,
            materializations_root,
            schema_inventories_root,
        ),
    )
    destination = derived / artifact_id
    if os.path.lexists(destination):
        raise RealDiscoveryError(
            "native_architecture_exists",
            "相同 exact binding 的 WP-12 artifact 已存在",
        )
    staging = derived / f".staging-{artifact_id}-{uuid.uuid4().hex[:8]}"
    staging.mkdir()
    staging = resolve_safe_path(
        staging,
        code="native_architecture_staging_unsafe",
        public_message="WP-12 staging 路径不安全",
    )
    if staging.parent != derived:
        raise RealDiscoveryError(
            "native_architecture_staging_unsafe",
            "WP-12 staging 越过 derived 根目录",
        )
    write_json(staging / "native-architecture-contract.json", contract)
    write_json(staging / "native-architecture-map.json", architecture_map)
    write_bytes(staging / "evidence-ledger.jsonl", ledger)
    manifest_sha256 = build_and_verify_staging_manifest(staging)
    verify_staging_manifest(
        staging,
        expected_manifest_sha256=manifest_sha256,
    )
    return publish_staging_directory(
        staging,
        destination,
        manifest_sha256=manifest_sha256,
    )


def verify_native_architecture_map(
    artifact: Path,
    file_topology_root: Path,
    input_locks_root: Path,
    snapshots_root: Path,
    materializations_root: Path,
    schema_inventories_root: Path,
) -> dict[str, Any]:
    root, manifest_sha256, records = verified_artifact(artifact)
    expected_files = {
        "native-architecture-contract.json",
        "native-architecture-map.json",
        "evidence-ledger.jsonl",
    }
    if set(records) != expected_files:
        raise RealDiscoveryError(
            "native_architecture_scope_invalid",
            "WP-12 artifact 文件 allowlist 无效",
        )
    contract, contract_raw = read_manifest_bound_canonical_json(
        root / "native-architecture-contract.json",
        records["native-architecture-contract.json"],
        code="native_architecture_contract_invalid",
        public_message="WP-12 contract 无法稳定读取",
    )
    architecture_map, map_raw = read_manifest_bound_canonical_json(
        root / "native-architecture-map.json",
        records["native-architecture-map.json"],
        code="native_architecture_map_invalid",
        public_message="WP-12 map 无法稳定读取",
    )
    architecture_map = _validated_map(architecture_map)
    if (
        contract_raw != canonical_json(contract)
        or map_raw != canonical_json(architecture_map)
        or root.name != architecture_map["artifact_id"]
        or contract.get("contract_version") != CONTRACT_VERSION
        or contract.get("section_names") != list(SECTION_NAMES)
        or contract.get("claim_classifications")
        != list(CLASSIFICATIONS)
        or contract.get("business_row_read") is not False
        or contract.get("raw_ddl_copied") is not False
    ):
        raise RealDiscoveryError(
            "native_architecture_contract_invalid",
            "WP-12 contract/map 绑定无效",
        )
    (
        expected_id,
        expected_contract,
        expected_map,
        expected_ledger,
    ) = build_native_architecture_content(
        file_topology_root
        / architecture_map["source_file_topology_id"],
        input_locks_root,
        snapshots_root,
        materializations_root,
        schema_inventories_root,
        code_commit=architecture_map["code_commit"],
        created_at=architecture_map["created_at"],
    )
    ledger_raw = (
        root / "evidence-ledger.jsonl"
    ).read_bytes()
    if (
        root.name != expected_id
        or contract != expected_contract
        or architecture_map != expected_map
        or ledger_raw != expected_ledger
    ):
        raise RealDiscoveryError(
            "native_architecture_recompute_mismatch",
            "WP-12 artifact 与独立重算结果不一致",
        )
    if ledger_raw and not ledger_raw.endswith(b"\n"):
        raise RealDiscoveryError(
            "native_architecture_ledger_invalid",
            "WP-12 Evidence Ledger JSONL 无效",
        )
    claims = [
        _validated_claim(
            parse_canonical_json(
                line,
                code="native_architecture_ledger_invalid",
                public_message="WP-12 Evidence Ledger JSONL 无效",
            )
        )
        for line in ledger_raw.splitlines()
    ]
    if (
        len(claims)
        != architecture_map["evidence_summary"]["claim_count"]
        or len({item["claim_id"] for item in claims}) != len(claims)
    ):
        raise RealDiscoveryError(
            "native_architecture_ledger_invalid",
            "WP-12 Evidence Ledger 分母或 claim ID 不闭合",
        )
    final_root, final_hash, final_records = verified_artifact(root)
    if (
        final_root != root
        or final_hash != manifest_sha256
        or final_records != records
    ):
        raise RealDiscoveryError(
            "native_architecture_changed",
            "WP-12 artifact 在验证期间变化",
        )
    return {
        "artifact_kind": "native-architecture-map",
        "artifact_id": root.name,
        "manifest_sha256": manifest_sha256,
        "source_file_topology_id": architecture_map[
            "source_file_topology_id"
        ],
        "source_file_topology_manifest_sha256": architecture_map[
            "source_file_topology_manifest_sha256"
        ],
        "section_count": len(architecture_map["sections"]),
        "claim_count": len(claims),
        "classification_counts": architecture_map["evidence_summary"][
            "classification_counts"
        ],
        "business_row_read": False,
        "source_object_coverage_complete": False,
        "semantic_interpretation": "candidates_only_not_verified",
        "verifier_conclusion": "success",
    }

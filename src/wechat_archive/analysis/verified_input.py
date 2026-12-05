"""WP-10 exact verified-input lock receipt and independent verifier."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from wechat_archive.analysis.real_artifact import (
    RealDiscoveryError,
    SHA256_PATTERN,
    build_and_verify_staging_manifest,
    canonical_json,
    prepare_derived_root,
    publish_staging_directory,
    read_manifest_bound_canonical_json,
    resolve_safe_path,
    validate_commit,
    validate_sha256,
    validate_token,
    verify_staging_manifest,
    verified_artifact,
    write_json,
)
from wechat_archive.analysis.schema_inventory import (
    SchemaInventoryError,
    verify_schema_inventory,
)
from wechat_archive.capture.manifest import CaptureError
from wechat_archive.verification import (
    ArtifactVerificationError,
    _validated_payload_manifest,
    verify_a7a_snapshot,
    verify_a7b_materialization,
)


INPUT_LOCK_PREFIX = "verified-input-lock-"
INPUT_LOCK_CONTRACT_VERSION = "wp10-verified-input-lock-v1"
INPUT_LOCK_VERIFIER_VERSION = "wp10-input-lock-verifier-v1"
EVIDENCE_SCOPE = "real_verified_snapshot_file_topology_only"
ALLOWED_READS = [
    "verified_snapshot_control_and_source_manifest",
    "verified_materialization_coverage_and_integrity",
    "verified_schema_inventory_structure",
]
NON_GOALS = [
    "archive_db",
    "business_semantic_interpretation",
    "cas",
    "live_wechat_source",
    "media_decode",
    "native_architecture_map",
    "obsidian",
    "product_query",
    "real_archive_import",
    "snapshot_or_materialization_regeneration",
    "source_object_coverage",
    "wp12_or_later",
]
_WRAPPER_KEYS = {
    "schema_version",
    "receipt",
    "receipt_content_sha256",
}
_RECEIPT_KEYS = {
    "schema_version",
    "artifact_kind",
    "contract_version",
    "input_lock_id",
    "evidence_scope",
    "semantic_interpretation",
    "verified_at",
    "snapshot",
    "materialization",
    "schema_inventory",
    "assertions",
    "code_commits",
    "verifier_results",
    "allowed_reads",
    "non_goals",
    "weixin_process_policy",
}
_SNAPSHOT_KEYS = {
    "artifact_id",
    "manifest_sha256",
    "source_payload_manifest_sha256",
    "complete",
    "file_count",
    "total_bytes",
    "verification_basis",
}
_MATERIALIZATION_KEYS = {
    "artifact_id",
    "manifest_sha256",
    "complete",
    "database_count",
    "materialized_count",
    "empty_count",
    "failed_count",
    "partial_count",
    "output_bytes",
}
_SCHEMA_KEYS = {
    "artifact_id",
    "manifest_sha256",
    "complete",
    "database_count",
    "schema_object_count",
    "semantic_interpretation",
}
_ASSERTION_KEYS = {
    "database_materialization_complete",
    "source_object_coverage_complete",
    "semantic_interpretation",
}
_COMMIT_KEYS = {
    "recovery_runtime",
    "materialization_verifier_fix",
    "synthetic_discovery_scaffold",
    "input_lock_verifier",
}
_VERIFIER_KEYS = {"snapshot", "materialization", "schema_inventory"}
_VERIFIER_RESULT_KEYS = {
    "verified_at",
    "conclusion",
    "verifier_version",
    "code_commit",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _validated_timestamp(value: Any, *, field: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} is invalid")
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{field} lacks timezone")
    return value


def _source_payload_manifest(
    snapshot: Path,
) -> tuple[str, dict[str, dict[str, Any]]]:
    try:
        source_manifest = resolve_safe_path(
            snapshot / "source-manifest.json",
            code="snapshot_payload_manifest_invalid",
            public_message="Snapshot payload Manifest 无法安全读取",
        )
        with source_manifest.open("rb") as source:
            before = os.fstat(source.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise OSError("source manifest is not regular")
            raw = source.read()
            after_handle = os.fstat(source.fileno())
        after_path = source_manifest.lstat()
        if (
            (before.st_size, before.st_mtime_ns, before.st_ino)
            != (
                after_handle.st_size,
                after_handle.st_mtime_ns,
                after_handle.st_ino,
            )
            or (before.st_size, before.st_mtime_ns, before.st_ino)
            != (
                after_path.st_size,
                after_path.st_mtime_ns,
                after_path.st_ino,
            )
        ):
            raise OSError("source manifest changed")
        manifest = json.loads(raw)
        records = _validated_payload_manifest(manifest)
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        CaptureError,
    ) as exc:
        raise RealDiscoveryError(
            "snapshot_payload_manifest_invalid",
            "Snapshot payload Manifest 无效",
        ) from exc
    return hashlib.sha256(raw).hexdigest(), records


def _input_lock_id(
    *,
    artifact_id: str,
    snapshot_manifest_sha256: str,
    materialization_manifest_sha256: str,
    schema_inventory_manifest_sha256: str,
    source_payload_manifest_sha256: str,
    code_commits: dict[str, str],
) -> str:
    binding = {
        "contract_version": INPUT_LOCK_CONTRACT_VERSION,
        "artifact_id": artifact_id,
        "snapshot_manifest_sha256": snapshot_manifest_sha256,
        "materialization_manifest_sha256": (
            materialization_manifest_sha256
        ),
        "schema_inventory_manifest_sha256": (
            schema_inventory_manifest_sha256
        ),
        "source_payload_manifest_sha256": source_payload_manifest_sha256,
        "code_commits": code_commits,
    }
    digest = hashlib.sha256(canonical_json(binding)).hexdigest()
    return f"{INPUT_LOCK_PREFIX}{digest[:32]}"


def _verify_exact_inputs(
    snapshot: Path,
    materialization: Path,
    schema_inventory: Path,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], str]:
    try:
        snapshot_evidence = verify_a7a_snapshot(snapshot)
        materialization_evidence = verify_a7b_materialization(
            materialization,
            snapshot,
        )
        schema_evidence = verify_schema_inventory(
            schema_inventory,
            materialization,
            snapshot,
        )
    except (
        ArtifactVerificationError,
        SchemaInventoryError,
        RealDiscoveryError,
    ) as exc:
        raise RealDiscoveryError(
            "input_artifact_verification_failed",
            "WP-10 exact input artifact 独立 verifier 失败",
        ) from exc
    payload_hash, records = _source_payload_manifest(snapshot)
    if (
        snapshot_evidence["artifact_id"]
        != materialization_evidence["artifact_id"]
        or snapshot_evidence["artifact_id"]
        != schema_evidence["artifact_id"]
        or len(records) != snapshot_evidence["source_file_count"]
        or sum(int(record["size"]) for record in records.values())
        != snapshot_evidence["source_total_size"]
    ):
        raise RealDiscoveryError(
            "input_artifact_binding_failed",
            "WP-10 exact input artifact ID 或 payload 分母不一致",
        )
    return (
        snapshot_evidence,
        materialization_evidence,
        schema_evidence,
        payload_hash,
    )


def _validated_receipt_wrapper(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != _WRAPPER_KEYS:
        raise RealDiscoveryError(
            "input_lock_receipt_invalid",
            "WP-10 input-lock receipt 字段无效",
        )
    receipt = value.get("receipt")
    content_hash = value.get("receipt_content_sha256")
    if (
        type(value.get("schema_version")) is not int
        or value["schema_version"] != 1
        or not isinstance(receipt, dict)
        or not isinstance(content_hash, str)
        or SHA256_PATTERN.fullmatch(content_hash) is None
        or hashlib.sha256(canonical_json(receipt)).hexdigest() != content_hash
    ):
        raise RealDiscoveryError(
            "input_lock_receipt_invalid",
            "WP-10 input-lock receipt 内容哈希无效",
        )
    _validated_receipt(receipt)
    return value


def _validated_receipt(receipt: Any) -> dict[str, Any]:
    try:
        if not isinstance(receipt, dict) or set(receipt) != _RECEIPT_KEYS:
            raise ValueError("receipt keys are invalid")
        if (
            type(receipt.get("schema_version")) is not int
            or receipt["schema_version"] != 1
            or receipt.get("artifact_kind") != "verified_input_lock"
            or receipt.get("contract_version") != INPUT_LOCK_CONTRACT_VERSION
            or receipt.get("evidence_scope") != EVIDENCE_SCOPE
            or receipt.get("semantic_interpretation") != "none"
            or receipt.get("allowed_reads") != ALLOWED_READS
            or receipt.get("non_goals") != NON_GOALS
            or receipt.get("weixin_process_policy")
            != "allowed_but_not_a_read_source"
        ):
            raise ValueError("receipt header is invalid")
        input_lock_id = validate_token(
            receipt.get("input_lock_id"),
            field="input_lock_id",
        )
        if not input_lock_id.startswith(INPUT_LOCK_PREFIX):
            raise ValueError("input lock prefix is invalid")
        _validated_timestamp(receipt.get("verified_at"), field="verified_at")

        snapshot = receipt.get("snapshot")
        materialization = receipt.get("materialization")
        schema_inventory = receipt.get("schema_inventory")
        assertions = receipt.get("assertions")
        commits = receipt.get("code_commits")
        verifier_results = receipt.get("verifier_results")
        if (
            not isinstance(snapshot, dict)
            or set(snapshot) != _SNAPSHOT_KEYS
            or not isinstance(materialization, dict)
            or set(materialization) != _MATERIALIZATION_KEYS
            or not isinstance(schema_inventory, dict)
            or set(schema_inventory) != _SCHEMA_KEYS
            or not isinstance(assertions, dict)
            or set(assertions) != _ASSERTION_KEYS
            or not isinstance(commits, dict)
            or set(commits) != _COMMIT_KEYS
            or not isinstance(verifier_results, dict)
            or set(verifier_results) != _VERIFIER_KEYS
        ):
            raise ValueError("receipt sections are invalid")
        artifact_id = validate_token(
            snapshot.get("artifact_id"),
            field="snapshot artifact id",
        )
        if (
            materialization.get("artifact_id") != artifact_id
            or schema_inventory.get("artifact_id") != artifact_id
        ):
            raise ValueError("artifact ids differ")
        for section, fields in (
            (
                snapshot,
                (
                    "manifest_sha256",
                    "source_payload_manifest_sha256",
                ),
            ),
            (materialization, ("manifest_sha256",)),
            (schema_inventory, ("manifest_sha256",)),
        ):
            for field in fields:
                validate_sha256(section.get(field), field=field)
        for section, fields in (
            (snapshot, ("file_count", "total_bytes")),
            (
                materialization,
                (
                    "database_count",
                    "materialized_count",
                    "empty_count",
                    "failed_count",
                    "partial_count",
                    "output_bytes",
                ),
            ),
            (
                schema_inventory,
                ("database_count", "schema_object_count"),
            ),
        ):
            for field in fields:
                if type(section.get(field)) is not int or section[field] < 0:
                    raise ValueError(f"{field} is invalid")
        if (
            snapshot.get("complete") is not True
            or materialization.get("complete") is not True
            or schema_inventory.get("complete") is not True
            or snapshot.get("verification_basis")
            != "capture_full_hash_plus_current_metadata"
            or materialization["database_count"]
            != materialization["materialized_count"]
            + materialization["empty_count"]
            + materialization["failed_count"]
            + materialization["partial_count"]
            or materialization["failed_count"] != 0
            or materialization["partial_count"] != 0
            or schema_inventory["database_count"]
            != materialization["database_count"]
            or schema_inventory.get("semantic_interpretation") != "none"
            or assertions
            != {
                "database_materialization_complete": True,
                "source_object_coverage_complete": False,
                "semantic_interpretation": "none",
            }
        ):
            raise ValueError("completion assertions are invalid")
        for field in _COMMIT_KEYS:
            validate_commit(commits.get(field), field=field)
        for kind in sorted(_VERIFIER_KEYS):
            result = verifier_results.get(kind)
            if (
                not isinstance(result, dict)
                or set(result) != _VERIFIER_RESULT_KEYS
                or result.get("conclusion") != "success"
                or result.get("verifier_version")
                != INPUT_LOCK_VERIFIER_VERSION
                or result.get("code_commit")
                != commits["input_lock_verifier"]
            ):
                raise ValueError("verifier result is invalid")
            _validated_timestamp(
                result.get("verified_at"),
                field=f"{kind}.verified_at",
            )
        expected_id = _input_lock_id(
            artifact_id=artifact_id,
            snapshot_manifest_sha256=snapshot["manifest_sha256"],
            materialization_manifest_sha256=materialization[
                "manifest_sha256"
            ],
            schema_inventory_manifest_sha256=schema_inventory[
                "manifest_sha256"
            ],
            source_payload_manifest_sha256=snapshot[
                "source_payload_manifest_sha256"
            ],
            code_commits=commits,
        )
        if input_lock_id != expected_id:
            raise ValueError("input lock id is invalid")
    except (TypeError, ValueError) as exc:
        raise RealDiscoveryError(
            "input_lock_receipt_invalid",
            "WP-10 input-lock receipt 内容无效",
        ) from exc
    return receipt


def build_verified_input_lock_receipt(
    snapshot: Path,
    materialization: Path,
    schema_inventory: Path,
    *,
    expected_snapshot_manifest_sha256: str,
    expected_materialization_manifest_sha256: str,
    expected_schema_inventory_manifest_sha256: str,
    recovery_runtime_commit: str,
    materialization_verifier_fix_commit: str,
    synthetic_discovery_scaffold_commit: str,
    verifier_code_commit: str,
    clock: Callable[[], str] = _now,
) -> dict[str, Any]:
    try:
        expected_snapshot_manifest_sha256 = validate_sha256(
            expected_snapshot_manifest_sha256,
            field="expected_snapshot_manifest_sha256",
        )
        expected_materialization_manifest_sha256 = validate_sha256(
            expected_materialization_manifest_sha256,
            field="expected_materialization_manifest_sha256",
        )
        expected_schema_inventory_manifest_sha256 = validate_sha256(
            expected_schema_inventory_manifest_sha256,
            field="expected_schema_inventory_manifest_sha256",
        )
        commits = {
            "recovery_runtime": validate_commit(
                recovery_runtime_commit,
                field="recovery_runtime_commit",
            ),
            "materialization_verifier_fix": validate_commit(
                materialization_verifier_fix_commit,
                field="materialization_verifier_fix_commit",
            ),
            "synthetic_discovery_scaffold": validate_commit(
                synthetic_discovery_scaffold_commit,
                field="synthetic_discovery_scaffold_commit",
            ),
            "input_lock_verifier": validate_commit(
                verifier_code_commit,
                field="verifier_code_commit",
            ),
        }
    except ValueError as exc:
        raise RealDiscoveryError(
            "input_lock_expected_binding_invalid",
            "WP-10 expected binding 或 code commit 无效",
        ) from exc
    (
        snapshot_evidence,
        materialization_evidence,
        schema_evidence,
        payload_hash,
    ) = _verify_exact_inputs(snapshot, materialization, schema_inventory)
    if (
        snapshot_evidence["manifest_sha256"]
        != expected_snapshot_manifest_sha256
        or materialization_evidence["manifest_sha256"]
        != expected_materialization_manifest_sha256
        or schema_evidence["manifest_sha256"]
        != expected_schema_inventory_manifest_sha256
    ):
        raise RealDiscoveryError(
            "input_lock_expected_binding_mismatch",
            "WP-10 exact artifact Manifest 与 expected binding 不一致",
        )
    artifact_id = str(snapshot_evidence["artifact_id"])
    input_lock_id = _input_lock_id(
        artifact_id=artifact_id,
        snapshot_manifest_sha256=expected_snapshot_manifest_sha256,
        materialization_manifest_sha256=(
            expected_materialization_manifest_sha256
        ),
        schema_inventory_manifest_sha256=(
            expected_schema_inventory_manifest_sha256
        ),
        source_payload_manifest_sha256=payload_hash,
        code_commits=commits,
    )
    verified_at = clock()
    _validated_timestamp(verified_at, field="verified_at")
    verifier_result = {
        "verified_at": verified_at,
        "conclusion": "success",
        "verifier_version": INPUT_LOCK_VERIFIER_VERSION,
        "code_commit": verifier_code_commit,
    }
    receipt = {
        "schema_version": 1,
        "artifact_kind": "verified_input_lock",
        "contract_version": INPUT_LOCK_CONTRACT_VERSION,
        "input_lock_id": input_lock_id,
        "evidence_scope": EVIDENCE_SCOPE,
        "semantic_interpretation": "none",
        "verified_at": verified_at,
        "snapshot": {
            "artifact_id": artifact_id,
            "manifest_sha256": expected_snapshot_manifest_sha256,
            "source_payload_manifest_sha256": payload_hash,
            "complete": True,
            "file_count": snapshot_evidence["source_file_count"],
            "total_bytes": snapshot_evidence["source_total_size"],
            "verification_basis": snapshot_evidence[
                "verification_basis"
            ],
        },
        "materialization": {
            "artifact_id": artifact_id,
            "manifest_sha256": expected_materialization_manifest_sha256,
            "complete": True,
            "database_count": materialization_evidence["database_count"],
            "materialized_count": materialization_evidence[
                "materialized_count"
            ],
            "empty_count": materialization_evidence["empty_count"],
            "failed_count": materialization_evidence["failed_count"],
            "partial_count": 0,
            "output_bytes": materialization_evidence["output_bytes"],
        },
        "schema_inventory": {
            "artifact_id": artifact_id,
            "manifest_sha256": expected_schema_inventory_manifest_sha256,
            "complete": True,
            "database_count": schema_evidence["database_count"],
            "schema_object_count": schema_evidence[
                "schema_object_count"
            ],
            "semantic_interpretation": "none",
        },
        "assertions": {
            "database_materialization_complete": True,
            "source_object_coverage_complete": False,
            "semantic_interpretation": "none",
        },
        "code_commits": commits,
        "verifier_results": {
            "snapshot": dict(verifier_result),
            "materialization": dict(verifier_result),
            "schema_inventory": dict(verifier_result),
        },
        "allowed_reads": list(ALLOWED_READS),
        "non_goals": list(NON_GOALS),
        "weixin_process_policy": "allowed_but_not_a_read_source",
    }
    wrapper = {
        "schema_version": 1,
        "receipt": receipt,
        "receipt_content_sha256": hashlib.sha256(
            canonical_json(receipt)
        ).hexdigest(),
    }
    return _validated_receipt_wrapper(wrapper)


def _compare_evidence_to_receipt(
    receipt: dict[str, Any],
    snapshot_evidence: dict[str, Any],
    materialization_evidence: dict[str, Any],
    schema_evidence: dict[str, Any],
    payload_hash: str,
) -> None:
    snapshot = receipt["snapshot"]
    materialization = receipt["materialization"]
    schema_inventory = receipt["schema_inventory"]
    if (
        snapshot_evidence["artifact_id"] != snapshot["artifact_id"]
        or snapshot_evidence["manifest_sha256"]
        != snapshot["manifest_sha256"]
        or snapshot_evidence["source_file_count"] != snapshot["file_count"]
        or snapshot_evidence["source_total_size"] != snapshot["total_bytes"]
        or snapshot_evidence["verification_basis"]
        != snapshot["verification_basis"]
        or payload_hash != snapshot["source_payload_manifest_sha256"]
        or materialization_evidence["artifact_id"]
        != materialization["artifact_id"]
        or materialization_evidence["manifest_sha256"]
        != materialization["manifest_sha256"]
        or materialization_evidence["database_count"]
        != materialization["database_count"]
        or materialization_evidence["materialized_count"]
        != materialization["materialized_count"]
        or materialization_evidence["empty_count"]
        != materialization["empty_count"]
        or materialization_evidence["failed_count"]
        != materialization["failed_count"]
        or materialization_evidence["output_bytes"]
        != materialization["output_bytes"]
        or schema_evidence["artifact_id"] != schema_inventory["artifact_id"]
        or schema_evidence["manifest_sha256"]
        != schema_inventory["manifest_sha256"]
        or schema_evidence["database_count"]
        != schema_inventory["database_count"]
        or schema_evidence["schema_object_count"]
        != schema_inventory["schema_object_count"]
        or schema_evidence["semantic_interpretation"] != "none"
    ):
        raise RealDiscoveryError(
            "input_lock_source_binding_changed",
            "WP-10 input-lock 与当前 exact artifacts 不一致",
        )


def verify_verified_input_lock(
    artifact: Path,
    snapshots_root: Path,
    materializations_root: Path,
    schema_inventories_root: Path,
    *,
    expected_input_lock_id: str | None = None,
) -> dict[str, Any]:
    root, manifest_sha256, records, validated_wrapper = (
        load_verified_input_lock_receipt(
            artifact,
            expected_input_lock_id=expected_input_lock_id,
        )
    )
    receipt = validated_wrapper["receipt"]
    input_lock_id = receipt["input_lock_id"]
    source_id = receipt["snapshot"]["artifact_id"]
    (
        snapshot_evidence,
        materialization_evidence,
        schema_evidence,
        payload_hash,
    ) = _verify_exact_inputs(
        snapshots_root / source_id,
        materializations_root / source_id,
        schema_inventories_root / source_id,
    )
    _compare_evidence_to_receipt(
        receipt,
        snapshot_evidence,
        materialization_evidence,
        schema_evidence,
        payload_hash,
    )
    final_root, final_manifest_sha256, final_records = verified_artifact(root)
    if (
        final_root != root
        or final_manifest_sha256 != manifest_sha256
        or final_records != records
    ):
        raise RealDiscoveryError(
            "input_lock_changed_during_verification",
            "WP-10 input-lock artifact 在验证期间变化",
        )
    return {
        "artifact_kind": "verified-input-lock",
        "artifact_id": input_lock_id,
        "manifest_sha256": manifest_sha256,
        "receipt_content_sha256": validated_wrapper[
            "receipt_content_sha256"
        ],
        "source_artifact_id": source_id,
        "snapshot_manifest_sha256": receipt["snapshot"][
            "manifest_sha256"
        ],
        "materialization_manifest_sha256": receipt["materialization"][
            "manifest_sha256"
        ],
        "schema_inventory_manifest_sha256": receipt["schema_inventory"][
            "manifest_sha256"
        ],
        "source_file_count": receipt["snapshot"]["file_count"],
        "source_total_bytes": receipt["snapshot"]["total_bytes"],
        "database_count": receipt["materialization"]["database_count"],
        "schema_object_count": receipt["schema_inventory"][
            "schema_object_count"
        ],
        "database_materialization_complete": True,
        "source_object_coverage_complete": False,
        "semantic_interpretation": "none",
        "verifier_conclusion": "success",
    }


def load_verified_input_lock_receipt(
    artifact: Path,
    *,
    expected_input_lock_id: str | None = None,
) -> tuple[
    Path,
    str,
    dict[str, dict[str, Any]],
    dict[str, Any],
]:
    root, manifest_sha256, records = verified_artifact(artifact)
    if set(records) != {"input-lock-receipt.json"}:
        raise RealDiscoveryError(
            "input_lock_artifact_scope_invalid",
            "WP-10 input-lock artifact 文件范围无效",
        )
    wrapper, raw = read_manifest_bound_canonical_json(
        root / "input-lock-receipt.json",
        records["input-lock-receipt.json"],
        code="input_lock_receipt_invalid",
        public_message="WP-10 input-lock receipt 无法稳定读取",
    )
    validated_wrapper = _validated_receipt_wrapper(wrapper)
    if raw != canonical_json(validated_wrapper):
        raise RealDiscoveryError(
            "input_lock_receipt_invalid",
            "WP-10 input-lock receipt 不是确定性序列化",
        )
    receipt = validated_wrapper["receipt"]
    input_lock_id = receipt["input_lock_id"]
    if (
        root.name != input_lock_id
        or (
            expected_input_lock_id is not None
            and input_lock_id != expected_input_lock_id
        )
    ):
        raise RealDiscoveryError(
            "input_lock_identity_invalid",
            "WP-10 input-lock artifact ID 与 receipt 不一致",
        )
    return root, manifest_sha256, records, validated_wrapper


def publish_verified_input_lock(
    snapshot: Path,
    materialization: Path,
    schema_inventory: Path,
    derived_root: Path,
    *,
    expected_snapshot_manifest_sha256: str,
    expected_materialization_manifest_sha256: str,
    expected_schema_inventory_manifest_sha256: str,
    recovery_runtime_commit: str,
    materialization_verifier_fix_commit: str,
    synthetic_discovery_scaffold_commit: str,
    verifier_code_commit: str,
    clock: Callable[[], str] = _now,
) -> Path:
    wrapper = build_verified_input_lock_receipt(
        snapshot,
        materialization,
        schema_inventory,
        expected_snapshot_manifest_sha256=(
            expected_snapshot_manifest_sha256
        ),
        expected_materialization_manifest_sha256=(
            expected_materialization_manifest_sha256
        ),
        expected_schema_inventory_manifest_sha256=(
            expected_schema_inventory_manifest_sha256
        ),
        recovery_runtime_commit=recovery_runtime_commit,
        materialization_verifier_fix_commit=(
            materialization_verifier_fix_commit
        ),
        synthetic_discovery_scaffold_commit=(
            synthetic_discovery_scaffold_commit
        ),
        verifier_code_commit=verifier_code_commit,
        clock=clock,
    )
    receipt = wrapper["receipt"]
    input_lock_id = receipt["input_lock_id"]
    derived = prepare_derived_root(
        derived_root,
        forbidden_roots=(snapshot, materialization, schema_inventory),
    )
    destination = derived / input_lock_id
    if os.path.lexists(destination):
        raise RealDiscoveryError(
            "input_lock_exists",
            "相同 exact binding 的 WP-10 input-lock 已存在",
        )
    staging = derived / f".staging-{input_lock_id}-{uuid.uuid4().hex[:8]}"
    try:
        staging.mkdir()
    except OSError as exc:
        raise RealDiscoveryError(
            "input_lock_staging_failed",
            "WP-10 input-lock staging 无法创建",
        ) from exc
    write_json(staging / "input-lock-receipt.json", wrapper)
    manifest_sha256 = build_and_verify_staging_manifest(staging)
    # Staging semantics are independently rebuilt before COMPLETE exists.
    staged_wrapper = json.loads(
        (staging / "input-lock-receipt.json").read_text(encoding="utf-8")
    )
    _validated_receipt_wrapper(staged_wrapper)
    (
        snapshot_evidence,
        materialization_evidence,
        schema_evidence,
        payload_hash,
    ) = _verify_exact_inputs(snapshot, materialization, schema_inventory)
    _compare_evidence_to_receipt(
        receipt,
        snapshot_evidence,
        materialization_evidence,
        schema_evidence,
        payload_hash,
    )
    verify_staging_manifest(
        staging,
        expected_manifest_sha256=manifest_sha256,
    )
    return publish_staging_directory(
        staging,
        destination,
        manifest_sha256=manifest_sha256,
    )

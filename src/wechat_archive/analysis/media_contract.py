"""Synthetic-only media evidence contract and closure validation artifact."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import uuid
from collections import Counter, defaultdict
from pathlib import Path, PureWindowsPath
from typing import Any, Iterable

from wechat_archive.analysis.discovery_inventory import (
    DiscoveryInventoryError,
    verify_synthetic_file_topology_inventory,
)
from wechat_archive.capture.manifest import (
    CaptureError,
    build_manifest,
    is_reparse_point,
)
from wechat_archive.capture.publish import _verify_staging
from wechat_archive.verification import (
    ArtifactVerificationError,
    _verify_manifest_artifact,
)


_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
_SYNTHETIC_SCOPE = "synthetic_fixture_only"
_CONTRACT_VERSION = "wp02b-media-evidence-v1"
_ARTIFACT_KIND = "synthetic_media_contract_validation"
_EVIDENCE_KIND = "synthetic_media_evidence_fixture"
_IDENTITY_SCOPE = "artifact_local_only"
_MAX_ARTIFACT_ID = 180
_MAX_RELATION_EXPANSION = 1_000_000

_PREVIEW_RESULTS = (
    "not_observed",
    "available",
    "unavailable",
    "indeterminate",
    "not_applicable",
)
_OPEN_RESULTS = (
    "not_observed",
    "opened",
    "client_reported_expired",
    "client_reported_unavailable",
    "other_error",
    "indeterminate",
    "not_applicable",
)
_REFERENCE_RESOLUTIONS = (
    "no_candidate_in_scope",
    "candidates_found",
    "indeterminate",
)
_LOCATOR_PRESENCE = (
    "found",
    "not_found_in_scope",
    "indeterminate",
)
_COMPLETENESS_STATES = (
    "complete",
    "partial",
    "indeterminate",
    "not_applicable",
)
_READ_STATES = ("not_attempted", "readable", "unreadable")
_EDGE_STATES = ("candidate", "verified", "rejected")
_ASSOCIATION_RESOLUTIONS = (
    "no_candidate",
    "unambiguous",
    "ambiguous",
    "conflicted",
    "indeterminate",
)
_MEMBERSHIP_RESOLUTIONS = (
    "grouped",
    "ungrouped",
    "ambiguous",
    "conflicted",
    "not_applicable",
)
_MATERIALIZATION_STATES = (
    "not_attempted",
    "not_needed",
    "succeeded",
    "unsupported",
    "failed",
)
_VALIDATION_STATES = (
    "not_attempted",
    "valid",
    "invalid",
    "indeterminate",
)
_FUNCTIONAL_ROLES = ("main", "thumbnail", "cover", "preview", "unknown")
_QUALITY_CLASSES = ("high", "standard", "low", "unknown")
_RELATIVE_RANKS = ("highest_available", "not_highest", "indeterminate")
_TRANSFORM_EVIDENCE = ("transcoded", "no_transform_proven", "unknown")
_ROLE_CLAIMS = ("original", "thumbnail", "cover", "other", "unknown")
_ASSESSMENT_STATES = (
    "unassessed",
    "consistent",
    "contradicted",
    "indeterminate",
)
_IMPLEMENTATION_KINDS = (
    "ordinary_file",
    "database_blob",
    "ordered_container_extents",
    "opaque",
)
_SOURCE_DISPOSITIONS = (
    "candidate_preserved",
    "closed_as_opaque",
    "unsupported_preserved",
)
_MEDIA_TYPES = (
    "image",
    "video",
    "voice",
    "file",
    "sticker",
    "card",
    "unknown",
)
_LOCATOR_KINDS = (
    "opaque_path_token",
    "database_locator_token",
    "container_extent_token",
    "native_id_token",
)
_SOURCE_SCOPES = ("synthetic_pc", "synthetic_official")
_ASSOCIATION_EVIDENCE = (
    "exact_native_id",
    "exact_locator",
    "declared_hash",
    "content_hash",
    "fuzzy_name",
    "directory_proximity",
    "synthetic_fixture",
)
_MEMBERSHIP_EVIDENCE = (
    "exact_native_role",
    "validated_content",
    "transform_evidence",
    "fuzzy_similarity",
    "synthetic_fixture",
)
_HASH_KINDS = (
    "declared",
    "ciphertext",
    "source_bytes",
    "materialized_plaintext",
    "derived",
    "cas",
)
_EXTENT_COVERAGE = ("covered", "partial", "unreadable", "indeterminate")

_RECORD_KINDS = (
    "references",
    "reference_resolutions",
    "observations",
    "role_claims",
    "locators",
    "source_bytes",
    "association_edges",
    "association_resolutions",
    "variants",
    "memberships",
    "membership_resolutions",
    "materialization_attempts",
    "characterizations",
    "hash_observations",
    "cas_observations",
    "extents",
)

_CONTRACT_KEYS = {
    "schema_version",
    "contract_kind",
    "contract_version",
    "evidence_scope",
    "semantic_interpretation",
    "real_census_qualified",
    "stable_identity_scope",
    "source_topology_contract_sha256",
    "ordinary_file_candidate_families",
    "max_records_per_kind",
    "max_total_records",
    "max_json_bytes",
    "max_extent_bytes",
    "state_domains",
    "unsupported_policy",
}
_STATE_DOMAINS = {
    "preview_result": list(_PREVIEW_RESULTS),
    "open_result": list(_OPEN_RESULTS),
    "reference_resolution": list(_REFERENCE_RESOLUTIONS),
    "locator_presence": list(_LOCATOR_PRESENCE),
    "source_completeness": list(_COMPLETENESS_STATES),
    "source_read": list(_READ_STATES),
    "association_edge": list(_EDGE_STATES),
    "association_resolution": list(_ASSOCIATION_RESOLUTIONS),
    "membership_edge": list(_EDGE_STATES),
    "membership_resolution": list(_MEMBERSHIP_RESOLUTIONS),
    "materialization": list(_MATERIALIZATION_STATES),
    "validation": list(_VALIDATION_STATES),
    "functional_role": list(_FUNCTIONAL_ROLES),
    "quality_class": list(_QUALITY_CLASSES),
    "relative_rank": list(_RELATIVE_RANKS),
    "transform_evidence": list(_TRANSFORM_EVIDENCE),
}
_EVIDENCE_KEYS = {
    "schema_version",
    "artifact_kind",
    "evidence_scope",
    "semantic_interpretation",
    "real_census_qualified",
    "records",
}
_VALIDATION_KEYS = {
    "schema_version",
    "artifact_kind",
    "evidence_scope",
    "semantic_interpretation",
    "real_census_qualified",
    "stable_identity_scope",
    "source_topology_artifact_id",
    "source_topology_manifest_sha256",
    "source_topology_contract_sha256",
    "source_evidence_artifact_id",
    "source_evidence_manifest_sha256",
    "media_contract_version",
    "media_contract_sha256",
    "counts",
    "state_counts",
    "records",
}

_ROW_KEYS = {
    "references": {
        "reference_id",
        "source_scope",
        "media_type",
        "evidence_ref",
    },
    "reference_resolutions": {
        "resolution_id",
        "reference_id",
        "resolution_state",
        "evidence_ref",
    },
    "observations": {
        "observation_id",
        "reference_id",
        "preview_result",
        "open_result",
        "evidence_ref",
    },
    "role_claims": {
        "claim_id",
        "claimant_kind",
        "claimant_id",
        "claimed_role",
        "assessment_state",
        "evidence_ref",
    },
    "locators": {
        "locator_id",
        "source_scope",
        "locator_kind",
        "locator_presence_state",
        "evidence_ref",
    },
    "source_bytes": {
        "source_byte_id",
        "source_scope",
        "implementation_kind",
        "disposition",
        "completeness_state",
        "read_state",
        "topology_occurrence_id",
        "synthetic_evidence_ref",
        "total_length",
    },
    "association_edges": {
        "association_id",
        "from_kind",
        "from_id",
        "to_kind",
        "to_id",
        "evidence_kind",
        "evidence_ref",
        "status",
    },
    "association_resolutions": {
        "resolution_id",
        "reference_id",
        "association_state",
        "candidate_count",
        "evidence_ref",
    },
    "variants": {
        "variant_id",
        "source_scope",
        "media_type",
        "evidence_ref",
    },
    "memberships": {
        "membership_id",
        "source_byte_id",
        "variant_id",
        "evidence_kind",
        "evidence_ref",
        "status",
    },
    "membership_resolutions": {
        "resolution_id",
        "source_byte_id",
        "membership_state",
        "evidence_ref",
    },
    "materialization_attempts": {
        "attempt_id",
        "source_byte_id",
        "materialization_state",
        "processor_id",
        "processor_version",
        "input_hash_id",
        "output_hash_id",
        "output_size",
        "error_code",
    },
    "characterizations": {
        "characterization_id",
        "source_byte_id",
        "validation_state",
        "functional_role",
        "quality_class",
        "relative_rank",
        "comparison_group_id",
        "transform_evidence",
        "format_token",
        "width",
        "height",
        "duration_ms",
    },
    "hash_observations": {
        "hash_id",
        "owner_kind",
        "owner_id",
        "hash_kind",
        "digest_sha256",
        "evidence_ref",
    },
    "cas_observations": {
        "cas_observation_id",
        "source_scope",
        "cas_hash_id",
        "parent_hash_id",
        "evidence_ref",
    },
    "extents": {
        "extent_id",
        "source_byte_id",
        "ordinal",
        "offset",
        "length",
        "total_length",
        "read_state",
        "coverage_state",
        "evidence_ref",
    },
}
_PRIMARY_KEYS = {
    "references": "reference_id",
    "reference_resolutions": "resolution_id",
    "observations": "observation_id",
    "role_claims": "claim_id",
    "locators": "locator_id",
    "source_bytes": "source_byte_id",
    "association_edges": "association_id",
    "association_resolutions": "resolution_id",
    "variants": "variant_id",
    "memberships": "membership_id",
    "membership_resolutions": "resolution_id",
    "materialization_attempts": "attempt_id",
    "characterizations": "characterization_id",
    "hash_observations": "hash_id",
    "cas_observations": "cas_observation_id",
    "extents": "extent_id",
}
_COUNT_KEYS = {
    f"{kind[:-1] if kind.endswith('s') else kind}_count"
    for kind in _RECORD_KINDS
}
_COUNT_KEYS.remove("source_byte_count")
_COUNT_KEYS.add("source_bytes_count")


class MediaContractError(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


def _fail(code: str, message: str) -> None:
    raise MediaContractError(code, message)


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _parse_canonical_json(raw: bytes, *, code: str) -> Any:
    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def reject_constant(value: str) -> None:
        raise ValueError(f"unsupported constant: {value}")

    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
        if _canonical_json(value) != raw:
            raise ValueError("noncanonical JSON")
        return value
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        TypeError,
        ValueError,
    ) as exc:
        raise MediaContractError(code, "synthetic media JSON 无效") from exc


def _require_token(value: Any, *, field: str, optional: bool = False) -> None:
    if optional and value is None:
        return
    if (
        not isinstance(value, str)
        or not _TOKEN.fullmatch(value)
        or ".." in value
        or value.rstrip(" .") != value
        or PureWindowsPath(value).is_reserved()
    ):
        _fail("media_token_invalid", f"{field} 必须是受限 token")


def _require_sha256(value: Any, *, field: str) -> None:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        _fail("media_hash_invalid", f"{field} 必须是 SHA-256")


def _require_exact_int(
    value: Any,
    *,
    field: str,
    minimum: int = 0,
    maximum: int | None = None,
) -> None:
    if type(value) is not int or value < minimum:
        _fail("media_integer_invalid", f"{field} 必须是受限整数")
    if maximum is not None and value > maximum:
        _fail("media_integer_invalid", f"{field} 超过上限")


def _require_enum(value: Any, allowed: Iterable[str], *, field: str) -> None:
    if not isinstance(value, str) or value not in allowed:
        _fail("media_enum_invalid", f"{field} 枚举值无效")


def _absolute_path(path: Path) -> Path:
    return Path(os.path.abspath(os.fspath(path)))


def _ensure_no_reparse_components(path: Path, *, code: str) -> Path:
    absolute = _absolute_path(path)
    for component in (absolute, *absolute.parents):
        try:
            component.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise MediaContractError(code, "artifact 路径边界无效") from exc
        if is_reparse_point(component):
            _fail(code, "artifact 路径包含 reparse point")
    return absolute


def _resolve_safe_path(path: Path, *, code: str) -> Path:
    raw = _ensure_no_reparse_components(path, code=code)
    try:
        resolved = raw.resolve(strict=True)
    except OSError as exc:
        raise MediaContractError(code, "artifact 路径边界无效") from exc
    _ensure_no_reparse_components(resolved, code=code)
    return resolved


def _write_json(path: Path, value: object) -> bytes:
    raw = _canonical_json(value)
    try:
        with path.open("xb") as output:
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())
    except OSError as exc:
        raise MediaContractError(
            "media_artifact_write_failed",
            "synthetic media artifact 写入失败",
        ) from exc
    return raw


def _read_bound_json(
    path: Path,
    manifest_record: dict[str, Any],
    *,
    code: str,
    max_bytes: int,
) -> tuple[Any, bytes]:
    target = _resolve_safe_path(path, code=code)
    try:
        if not stat.S_ISREG(target.lstat().st_mode):
            raise OSError("not regular")
        with target.open("rb") as source:
            before = os.fstat(source.fileno())
            if before.st_size > max_bytes:
                _fail("media_json_limit_exceeded", "synthetic media JSON 超过上限")
            raw = source.read(max_bytes + 1)
            after_handle = os.fstat(source.fileno())
        after_path = target.lstat()
    except MediaContractError:
        raise
    except OSError as exc:
        raise MediaContractError(code, "artifact 文件无法稳定读取") from exc
    identity = (before.st_size, before.st_mtime_ns, before.st_ino)
    if (
        len(raw) > max_bytes
        or identity
        != (after_handle.st_size, after_handle.st_mtime_ns, after_handle.st_ino)
        or identity
        != (after_path.st_size, after_path.st_mtime_ns, after_path.st_ino)
        or before.st_size != manifest_record.get("size")
        or before.st_mtime_ns != manifest_record.get("mtime_ns")
        or hashlib.sha256(raw).hexdigest() != manifest_record.get("sha256")
    ):
        _fail(code, "artifact 文件绑定无效")
    return _parse_canonical_json(raw, code=code), raw


def _verify_control_files(root: Path, expected_manifest_sha256: str) -> None:
    try:
        manifest_raw = (root / "manifest.json").read_bytes()
        complete_raw = (root / "COMPLETE").read_bytes()
    except OSError as exc:
        raise MediaContractError(
            "media_control_invalid",
            "artifact 控制文件无效",
        ) from exc
    manifest = _parse_canonical_json(
        manifest_raw,
        code="media_manifest_not_canonical",
    )
    complete = _parse_canonical_json(
        complete_raw,
        code="media_complete_not_canonical",
    )
    if (
        not isinstance(manifest, dict)
        or hashlib.sha256(manifest_raw).hexdigest()
        != expected_manifest_sha256
        or complete
        != {
            "schema_version": 1,
            "manifest_sha256": expected_manifest_sha256,
        }
    ):
        _fail("media_control_binding_invalid", "artifact 控制文件绑定无效")


def _verify_artifact(
    artifact: Path,
    expected_payload_files: set[str],
) -> tuple[Path, str, dict[str, dict[str, Any]]]:
    try:
        root, manifest_sha256, records = _verify_manifest_artifact(artifact)
    except ArtifactVerificationError as exc:
        raise MediaContractError(
            "media_artifact_invalid",
            "synthetic media artifact 完整性复核失败",
        ) from exc
    _verify_control_files(root, manifest_sha256)
    if set(records) != expected_payload_files:
        _fail("media_artifact_scope_invalid", "artifact 文件范围无效")
    return root, manifest_sha256, records


def _artifact_id(prefix: str, parts: Iterable[str]) -> str:
    material = "\x1f".join(parts).encode("utf-8")
    identifier = f"{prefix}-{hashlib.sha256(material).hexdigest()[:32]}"
    if (
        len(identifier) > _MAX_ARTIFACT_ID
        or identifier.rstrip(" .") != identifier
        or PureWindowsPath(identifier).is_reserved()
    ):
        _fail("media_artifact_id_invalid", "artifact ID 无效")
    return identifier


def _prepare_output(
    derived_root: Path,
    *,
    artifact_id: str,
    protected_roots: Iterable[Path],
) -> tuple[Path, Path, Path]:
    protected = [
        _resolve_safe_path(path, code="media_source_path_invalid")
        for path in protected_roots
    ]
    raw_derived = _ensure_no_reparse_components(
        derived_root,
        code="media_derived_root_unsafe",
    )
    for source in protected:
        if raw_derived == source or raw_derived.is_relative_to(source):
            _fail(
                "media_derived_overlaps_source",
                "synthetic media 输出不能位于输入 artifact 内",
            )
    raw_derived.mkdir(parents=True, exist_ok=True)
    derived = _resolve_safe_path(
        raw_derived,
        code="media_derived_root_unsafe",
    )
    for source in protected:
        if derived == source or derived.is_relative_to(source):
            _fail(
                "media_derived_overlaps_source",
                "synthetic media 输出不能位于输入 artifact 内",
            )
    destination = derived / artifact_id
    if os.path.lexists(destination):
        _fail("media_artifact_exists", "synthetic media artifact 已存在")
    staging = derived / f".staging-{artifact_id}-{uuid.uuid4().hex[:8]}"
    staging.mkdir()
    staging = _resolve_safe_path(staging, code="media_staging_unsafe")
    if staging.parent != derived:
        _fail("media_staging_unsafe", "synthetic media staging 越界")
    return derived, staging, destination


def _publish_staging(staging: Path, destination: Path) -> Path:
    manifest = build_manifest(staging)
    manifest_raw = _write_json(staging / "manifest.json", manifest)
    manifest_sha256 = hashlib.sha256(manifest_raw).hexdigest()
    try:
        _verify_staging(staging, manifest_raw)
    except CaptureError as exc:
        raise MediaContractError(
            "media_staging_verification_failed",
            "synthetic media staging 校验失败",
        ) from exc
    _write_json(
        staging / "COMPLETE",
        {
            "schema_version": 1,
            "manifest_sha256": manifest_sha256,
        },
    )
    if os.path.lexists(destination):
        try:
            (staging / "COMPLETE").unlink()
        except OSError as exc:
            raise MediaContractError(
                "media_publish_cleanup_failed",
                "发布冲突且无法撤销 COMPLETE",
            ) from exc
        _fail("media_artifact_exists", "synthetic media artifact 已存在")
    try:
        os.replace(staging, destination)
    except OSError as exc:
        try:
            (staging / "COMPLETE").unlink(missing_ok=True)
        except OSError as cleanup_exc:
            raise MediaContractError(
                "media_publish_cleanup_failed",
                "发布失败且无法撤销 COMPLETE",
            ) from cleanup_exc
        raise MediaContractError(
            "media_publish_failed",
            "synthetic media artifact 原子发布失败",
        ) from exc
    return destination


def build_synthetic_media_contract(
    *,
    source_topology_contract_sha256: str,
    max_records_per_kind: int = 1_000,
    max_total_records: int = 8_000,
    max_json_bytes: int = 4 * 1024 * 1024,
    max_extent_bytes: int = 1 << 40,
) -> dict[str, Any]:
    _require_sha256(
        source_topology_contract_sha256,
        field="source_topology_contract_sha256",
    )
    for field, value, minimum, maximum in (
        ("max_records_per_kind", max_records_per_kind, 1, 100_000),
        ("max_total_records", max_total_records, 1, 500_000),
        ("max_json_bytes", max_json_bytes, 1_024, 64 * 1024 * 1024),
        ("max_extent_bytes", max_extent_bytes, 1, 1 << 50),
    ):
        _require_exact_int(
            value,
            field=field,
            minimum=minimum,
            maximum=maximum,
        )
    if max_total_records < max_records_per_kind:
        _fail("media_contract_limit_invalid", "合同总记录上限小于单类上限")
    return {
        "schema_version": 1,
        "contract_kind": "synthetic_media_evidence_contract",
        "contract_version": _CONTRACT_VERSION,
        "evidence_scope": _SYNTHETIC_SCOPE,
        "semantic_interpretation": "none",
        "real_census_qualified": False,
        "stable_identity_scope": _IDENTITY_SCOPE,
        "source_topology_contract_sha256": (
            source_topology_contract_sha256
        ),
        "ordinary_file_candidate_families": [
            "opaque_media_candidate",
        ],
        "max_records_per_kind": max_records_per_kind,
        "max_total_records": max_total_records,
        "max_json_bytes": max_json_bytes,
        "max_extent_bytes": max_extent_bytes,
        "state_domains": {
            field: list(values)
            for field, values in _STATE_DOMAINS.items()
        },
        "unsupported_policy": "preserve_and_fail_closed",
    }


def _validated_contract(contract: Any) -> dict[str, Any]:
    if not isinstance(contract, dict) or set(contract) != _CONTRACT_KEYS:
        _fail("media_contract_invalid", "Media Contract 字段无效")
    expected = build_synthetic_media_contract(
        source_topology_contract_sha256=contract.get(
            "source_topology_contract_sha256"
        ),
        max_records_per_kind=contract.get("max_records_per_kind"),
        max_total_records=contract.get("max_total_records"),
        max_json_bytes=contract.get("max_json_bytes"),
        max_extent_bytes=contract.get("max_extent_bytes"),
    )
    if contract != expected:
        _fail("media_contract_invalid", "Media Contract 内容无效")
    return expected


def media_contract_sha256(contract: dict[str, Any]) -> str:
    validated = _validated_contract(contract)
    return hashlib.sha256(_canonical_json(validated)).hexdigest()


def build_synthetic_media_evidence(
    records: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    _validate_evidence_shape(records)
    evidence = {
        "schema_version": 1,
        "artifact_kind": _EVIDENCE_KIND,
        "evidence_scope": _SYNTHETIC_SCOPE,
        "semantic_interpretation": "none",
        "real_census_qualified": False,
        "records": records,
    }
    if len(_canonical_json(evidence)) > 64 * 1024 * 1024:
        _fail("media_json_limit_exceeded", "Media evidence JSON 超过硬上限")
    return evidence


def _validate_evidence_shape(records: Any) -> None:
    if not isinstance(records, dict) or set(records) != set(_RECORD_KINDS):
        _fail("media_evidence_invalid", "Media evidence 记录范围无效")
    total = 0
    all_ids: set[str] = set()
    for kind in _RECORD_KINDS:
        rows = records[kind]
        if not isinstance(rows, list) or len(rows) > 100_000:
            _fail("media_evidence_invalid", "Media evidence 记录必须是受限列表")
        total += len(rows)
        primary = _PRIMARY_KEYS[kind]
        previous: str | None = None
        for row in rows:
            if not isinstance(row, dict) or set(row) != _ROW_KEYS[kind]:
                _fail("media_record_invalid", f"{kind} 字段无效")
            for field, value in row.items():
                if isinstance(value, str):
                    _require_token(value, field=field)
                elif value is not None and not isinstance(value, (int, bool)):
                    _fail(
                        "media_record_invalid",
                        f"{kind}.{field} 值类型无效",
                    )
            identifier = row.get(primary)
            _require_token(identifier, field=primary)
            if identifier in all_ids:
                _fail("media_duplicate_id", "Media record ID 重复")
            if previous is not None and identifier <= previous:
                _fail("media_records_not_sorted", f"{kind} 排序不确定")
            all_ids.add(identifier)
            previous = identifier
    if total > 500_000:
        _fail("media_record_limit_exceeded", "Media records 总量超过硬上限")


def _require_evidence_envelope(evidence: Any) -> None:
    if (
        not isinstance(evidence, dict)
        or set(evidence) != _EVIDENCE_KEYS
        or evidence.get("schema_version") != 1
        or type(evidence.get("schema_version")) is not int
        or evidence.get("artifact_kind") != _EVIDENCE_KIND
        or evidence.get("evidence_scope") != _SYNTHETIC_SCOPE
        or evidence.get("semantic_interpretation") != "none"
        or evidence.get("real_census_qualified") is not False
    ):
        _fail("media_evidence_invalid", "Media evidence envelope 无效")
    records = evidence.get("records")
    _validate_evidence_shape(records)


def _validated_evidence_envelope(evidence: Any) -> dict[str, Any]:
    _require_evidence_envelope(evidence)
    try:
        raw = _canonical_json(evidence)
    except (TypeError, ValueError, RuntimeError) as exc:
        raise MediaContractError(
            "media_evidence_invalid",
            "Media evidence 无法稳定冻结",
        ) from exc
    frozen = _parse_canonical_json(raw, code="media_evidence_invalid")
    _require_evidence_envelope(frozen)
    return frozen


def publish_synthetic_media_evidence(
    derived_root: Path,
    evidence: dict[str, Any],
) -> Path:
    validated = _validated_evidence_envelope(evidence)
    evidence_hash = hashlib.sha256(_canonical_json(validated)).hexdigest()
    artifact_id = _artifact_id("media-evidence", (evidence_hash,))
    raw_derived = _ensure_no_reparse_components(
        Path(derived_root),
        code="media_derived_root_unsafe",
    )
    raw_derived.mkdir(parents=True, exist_ok=True)
    derived = _resolve_safe_path(
        raw_derived,
        code="media_derived_root_unsafe",
    )
    destination = derived / artifact_id
    if os.path.lexists(destination):
        _fail("media_artifact_exists", "Media evidence artifact 已存在")
    staging = derived / f".staging-{artifact_id}-{uuid.uuid4().hex[:8]}"
    staging.mkdir()
    staging = _resolve_safe_path(staging, code="media_staging_unsafe")
    if staging.parent != derived:
        _fail("media_staging_unsafe", "Media evidence staging 越界")
    _write_json(staging / "media-evidence.json", validated)
    return _publish_staging(staging, destination)


def verify_synthetic_media_evidence(
    artifact: Path,
    *,
    expected_manifest_sha256: str,
    max_json_bytes: int,
) -> tuple[dict[str, Any], dict[str, Any]]:
    _require_sha256(expected_manifest_sha256, field="expected_manifest_sha256")
    _require_exact_int(
        max_json_bytes,
        field="max_json_bytes",
        minimum=1_024,
        maximum=64 * 1024 * 1024,
    )
    root, manifest_sha256, records = _verify_artifact(
        artifact,
        {"media-evidence.json"},
    )
    if manifest_sha256 != expected_manifest_sha256:
        _fail("media_evidence_binding_invalid", "Media evidence Manifest 不匹配")
    evidence, raw = _read_bound_json(
        root / "media-evidence.json",
        records["media-evidence.json"],
        code="media_evidence_invalid",
        max_bytes=max_json_bytes,
    )
    validated = _validated_evidence_envelope(evidence)
    if raw != _canonical_json(validated):
        _fail("media_evidence_invalid", "Media evidence 不是 canonical JSON")
    expected_id = _artifact_id(
        "media-evidence",
        (hashlib.sha256(raw).hexdigest(),),
    )
    if root.name != expected_id:
        _fail("media_evidence_identity_invalid", "Media evidence ID 不匹配")
    receipt = {
        "artifact_kind": _EVIDENCE_KIND,
        "artifact_id": root.name,
        "manifest_sha256": manifest_sha256,
        "evidence_scope": _SYNTHETIC_SCOPE,
        "semantic_interpretation": "none",
        "real_census_qualified": False,
    }
    final_root, final_manifest_sha256, final_records = _verify_artifact(
        root,
        {"media-evidence.json"},
    )
    if (
        final_root != root
        or final_manifest_sha256 != manifest_sha256
        or final_records != records
    ):
        _fail(
            "media_evidence_changed",
            "Media evidence 在验证期间发生变化",
        )
    return validated, receipt


def _strict_rows(
    records: Any,
    contract: dict[str, Any],
) -> dict[str, list[dict[str, Any]]]:
    if not isinstance(records, dict) or set(records) != set(_RECORD_KINDS):
        _fail("media_records_invalid", "Media records 范围无效")
    normalized: dict[str, list[dict[str, Any]]] = {}
    total = 0
    all_ids: set[str] = set()
    for kind in _RECORD_KINDS:
        rows = records[kind]
        if not isinstance(rows, list):
            _fail("media_records_invalid", f"{kind} 必须是列表")
        if len(rows) > contract["max_records_per_kind"]:
            _fail("media_record_limit_exceeded", f"{kind} 超过记录上限")
        total += len(rows)
        primary = _PRIMARY_KEYS[kind]
        checked: list[dict[str, Any]] = []
        for row in rows:
            if not isinstance(row, dict) or set(row) != _ROW_KEYS[kind]:
                _fail("media_record_invalid", f"{kind} 字段无效")
            identifier = row.get(primary)
            _require_token(identifier, field=primary)
            if identifier in all_ids:
                _fail("media_duplicate_id", "Media record ID 重复")
            all_ids.add(identifier)
            checked.append(dict(row))
        checked.sort(key=lambda item: item[primary])
        if checked != rows:
            _fail("media_records_not_sorted", f"{kind} 排序不确定")
        normalized[kind] = checked
    if total > contract["max_total_records"]:
        _fail("media_record_limit_exceeded", "Media records 总量超过上限")
    return normalized


def _index(rows: list[dict[str, Any]], key: str) -> dict[str, dict[str, Any]]:
    return {str(row[key]): row for row in rows}


def _validate_simple_rows(
    records: dict[str, list[dict[str, Any]]],
) -> None:
    for row in records["references"]:
        _require_token(row["reference_id"], field="reference_id")
        _require_enum(row["source_scope"], _SOURCE_SCOPES, field="source_scope")
        _require_enum(row["media_type"], _MEDIA_TYPES, field="media_type")
        _require_token(row["evidence_ref"], field="evidence_ref")
    for row in records["reference_resolutions"]:
        _require_token(row["reference_id"], field="reference_id")
        _require_enum(
            row["resolution_state"],
            _REFERENCE_RESOLUTIONS,
            field="resolution_state",
        )
        _require_token(row["evidence_ref"], field="evidence_ref")
    for row in records["observations"]:
        _require_token(row["reference_id"], field="reference_id")
        _require_enum(
            row["preview_result"],
            _PREVIEW_RESULTS,
            field="preview_result",
        )
        _require_enum(row["open_result"], _OPEN_RESULTS, field="open_result")
        _require_token(row["evidence_ref"], field="evidence_ref")
    for row in records["role_claims"]:
        _require_enum(
            row["claimant_kind"],
            ("reference", "locator"),
            field="claimant_kind",
        )
        _require_token(row["claimant_id"], field="claimant_id")
        _require_enum(
            row["claimed_role"],
            _ROLE_CLAIMS,
            field="claimed_role",
        )
        _require_enum(
            row["assessment_state"],
            _ASSESSMENT_STATES,
            field="assessment_state",
        )
        _require_token(row["evidence_ref"], field="evidence_ref")
    for row in records["locators"]:
        _require_enum(row["source_scope"], _SOURCE_SCOPES, field="source_scope")
        _require_enum(row["locator_kind"], _LOCATOR_KINDS, field="locator_kind")
        _require_enum(
            row["locator_presence_state"],
            _LOCATOR_PRESENCE,
            field="locator_presence_state",
        )
        _require_token(row["evidence_ref"], field="evidence_ref")
    for row in records["variants"]:
        _require_enum(row["source_scope"], _SOURCE_SCOPES, field="source_scope")
        _require_enum(row["media_type"], _MEDIA_TYPES, field="media_type")
        _require_token(row["evidence_ref"], field="evidence_ref")


def _validate_source_bytes(
    records: dict[str, list[dict[str, Any]]],
    *,
    topology_entries: dict[str, dict[str, Any]],
    allowed_ordinary_file_families: set[str],
    max_extent_bytes: int,
) -> None:
    bound_ordinary_occurrences: set[str] = set()
    for row in records["source_bytes"]:
        _require_enum(row["source_scope"], _SOURCE_SCOPES, field="source_scope")
        _require_enum(
            row["implementation_kind"],
            _IMPLEMENTATION_KINDS,
            field="implementation_kind",
        )
        _require_enum(
            row["disposition"],
            _SOURCE_DISPOSITIONS,
            field="disposition",
        )
        _require_enum(
            row["completeness_state"],
            _COMPLETENESS_STATES,
            field="completeness_state",
        )
        _require_enum(row["read_state"], _READ_STATES, field="read_state")
        _require_exact_int(
            row["total_length"],
            field="total_length",
            maximum=max_extent_bytes,
        )
        if row["implementation_kind"] == "ordinary_file":
            _require_token(
                row["topology_occurrence_id"],
                field="topology_occurrence_id",
            )
            topology_entry = topology_entries.get(row["topology_occurrence_id"])
            if topology_entry is None:
                _fail(
                    "media_topology_binding_invalid",
                    "ordinary file 未绑定 WP-02A occurrence",
                )
            if (
                topology_entry["candidate_family"]
                not in allowed_ordinary_file_families
            ):
                _fail(
                    "media_topology_family_invalid",
                    "ordinary file 绑定了非媒体 candidate family",
                )
            if row["topology_occurrence_id"] in bound_ordinary_occurrences:
                _fail(
                    "media_topology_occurrence_duplicate",
                    "ordinary file occurrence 被重复建模",
                )
            bound_ordinary_occurrences.add(row["topology_occurrence_id"])
            if row["total_length"] != topology_entry["size"]:
                _fail(
                    "media_topology_binding_invalid",
                    "ordinary file 长度与 WP-02A occurrence 不一致",
                )
            if row["synthetic_evidence_ref"] is not None:
                _fail(
                    "media_source_byte_invalid",
                    "ordinary file 不接受额外 evidence ref",
                )
        else:
            if row["topology_occurrence_id"] is not None:
                _fail(
                    "media_source_byte_invalid",
                    "非普通文件不能伪造 topology occurrence",
                )
            _require_token(
                row["synthetic_evidence_ref"],
                field="synthetic_evidence_ref",
            )


def _validate_associations(
    records: dict[str, list[dict[str, Any]]],
) -> dict[str, set[str]]:
    references = _index(records["references"], "reference_id")
    locators = _index(records["locators"], "locator_id")
    source_bytes = _index(records["source_bytes"], "source_byte_id")
    endpoint_maps = {
        "reference": references,
        "locator": locators,
        "source_byte": source_bytes,
    }
    allowed_pairs = {
        ("reference", "locator"),
        ("reference", "source_byte"),
        ("locator", "source_byte"),
    }
    direct: dict[str, list[tuple[str, str]]] = defaultdict(list)
    ref_locators: dict[str, list[tuple[str, str]]] = defaultdict(list)
    locator_bytes: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for row in records["association_edges"]:
        pair = (row["from_kind"], row["to_kind"])
        if pair not in allowed_pairs:
            _fail(
                "media_association_endpoint_invalid",
                "Association endpoint 类型无效",
            )
        if row["from_id"] not in endpoint_maps[row["from_kind"]]:
            _fail("media_association_dangling", "Association 起点悬空")
        if row["to_id"] not in endpoint_maps[row["to_kind"]]:
            _fail("media_association_dangling", "Association 终点悬空")
        _require_enum(
            row["evidence_kind"],
            _ASSOCIATION_EVIDENCE,
            field="evidence_kind",
        )
        _require_enum(row["status"], _EDGE_STATES, field="status")
        _require_token(row["evidence_ref"], field="evidence_ref")
        if (
            row["status"] == "verified"
            and row["evidence_kind"] in {"fuzzy_name", "directory_proximity"}
        ):
            _fail(
                "media_association_evidence_invalid",
                "模糊证据不能升级为 verified",
            )
        from_scope = endpoint_maps[row["from_kind"]][row["from_id"]][
            "source_scope"
        ]
        to_scope = endpoint_maps[row["to_kind"]][row["to_id"]][
            "source_scope"
        ]
        if from_scope != to_scope:
            _fail("media_cross_scope_edge", "Association 不能跨来源 scope")
        if row["status"] == "rejected":
            continue
        if pair == ("reference", "source_byte"):
            direct[row["from_id"]].append((row["to_id"], row["status"]))
        elif pair == ("reference", "locator"):
            ref_locators[row["from_id"]].append(
                (row["to_id"], row["status"])
            )
        else:
            locator = locators[row["from_id"]]
            if locator["locator_presence_state"] == "not_found_in_scope":
                _fail(
                    "media_locator_byte_conflict",
                    "not_found locator 不能连接实际字节",
                )
            locator_bytes[row["from_id"]].append(
                (row["to_id"], row["status"])
            )

    candidates: dict[str, set[str]] = defaultdict(set)
    verified_candidates: dict[str, set[str]] = defaultdict(set)
    relation_expansion = sum(
        len(locator_bytes.get(locator_id, ()))
        for rows in ref_locators.values()
        for locator_id, _ in rows
    )
    if relation_expansion > _MAX_RELATION_EXPANSION:
        _fail(
            "media_relation_limit_exceeded",
            "Association 关系展开超过硬上限",
        )
    for reference_id in references:
        for byte_id, status in direct.get(reference_id, []):
            candidates[reference_id].add(byte_id)
            if status == "verified":
                verified_candidates[reference_id].add(byte_id)
        for locator_id, ref_status in ref_locators.get(reference_id, []):
            for byte_id, byte_status in locator_bytes.get(locator_id, []):
                candidates[reference_id].add(byte_id)
                if ref_status == byte_status == "verified":
                    verified_candidates[reference_id].add(byte_id)
    return {
        reference_id: candidates.get(reference_id, set())
        for reference_id in references
    } | {
        f"verified::{reference_id}": verified_candidates.get(
            reference_id,
            set(),
        )
        for reference_id in references
    }


def _validate_reference_closure(
    records: dict[str, list[dict[str, Any]]],
    candidates: dict[str, set[str]],
) -> None:
    references = _index(records["references"], "reference_id")
    reference_outcomes: dict[str, list[dict[str, Any]]] = defaultdict(list)
    association_outcomes: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in records["reference_resolutions"]:
        if row["reference_id"] not in references:
            _fail("media_reference_dangling", "Reference outcome 悬空")
        reference_outcomes[row["reference_id"]].append(row)
    for row in records["association_resolutions"]:
        if row["reference_id"] not in references:
            _fail("media_reference_dangling", "Association outcome 悬空")
        _require_enum(
            row["association_state"],
            _ASSOCIATION_RESOLUTIONS,
            field="association_state",
        )
        _require_exact_int(row["candidate_count"], field="candidate_count")
        _require_token(row["evidence_ref"], field="evidence_ref")
        association_outcomes[row["reference_id"]].append(row)
    for reference_id in references:
        if len(reference_outcomes[reference_id]) != 1:
            _fail(
                "media_reference_closure_invalid",
                "每个 reference 必须恰有一个 resolution",
            )
        if len(association_outcomes[reference_id]) != 1:
            _fail(
                "media_association_closure_invalid",
                "每个 reference 必须恰有一个 association resolution",
            )
        candidate_ids = candidates[reference_id]
        verified = candidates[f"verified::{reference_id}"]
        reference_state = reference_outcomes[reference_id][0][
            "resolution_state"
        ]
        association = association_outcomes[reference_id][0]
        association_state = association["association_state"]
        if association["candidate_count"] != len(candidate_ids):
            _fail(
                "media_association_count_invalid",
                "Association candidate count 不闭合",
            )
        if reference_state == "no_candidate_in_scope" and candidate_ids:
            _fail(
                "media_reference_state_conflict",
                "no-candidate reference 存在实际候选",
            )
        if reference_state == "candidates_found" and not candidate_ids:
            _fail(
                "media_reference_state_conflict",
                "candidates-found reference 没有候选",
            )
        if association_state == "no_candidate" and candidate_ids:
            _fail(
                "media_association_state_conflict",
                "no-candidate association 存在候选",
            )
        if association_state == "unambiguous" and len(candidate_ids) != 1:
            _fail(
                "media_association_state_conflict",
                "unambiguous association 候选数不是 1",
            )
        if association_state in {"ambiguous", "conflicted"}:
            if len(candidate_ids) < 2:
                _fail(
                    "media_association_state_conflict",
                    "ambiguous/conflicted 候选不足",
                )
            if association_state == "ambiguous" and verified:
                _fail(
                    "media_ambiguous_verified",
                    "ambiguous 关系不能升级 verified",
                )
            if association_state == "conflicted" and len(verified) < 2:
                _fail(
                    "media_conflict_evidence_invalid",
                    "conflicted 关系必须有至少两个 verified 候选",
                )


def _validate_memberships(
    records: dict[str, list[dict[str, Any]]],
) -> None:
    source_bytes = _index(records["source_bytes"], "source_byte_id")
    variants = _index(records["variants"], "variant_id")
    memberships: dict[str, list[dict[str, Any]]] = defaultdict(list)
    resolutions: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in records["memberships"]:
        if row["source_byte_id"] not in source_bytes:
            _fail("media_membership_dangling", "Membership source byte 悬空")
        if row["variant_id"] not in variants:
            _fail("media_membership_dangling", "Membership variant 悬空")
        if (
            source_bytes[row["source_byte_id"]]["source_scope"]
            != variants[row["variant_id"]]["source_scope"]
        ):
            _fail("media_cross_scope_edge", "Membership 不能跨来源 scope")
        _require_enum(
            row["evidence_kind"],
            _MEMBERSHIP_EVIDENCE,
            field="evidence_kind",
        )
        _require_enum(row["status"], _EDGE_STATES, field="status")
        _require_token(row["evidence_ref"], field="evidence_ref")
        if (
            row["status"] == "verified"
            and row["evidence_kind"] == "fuzzy_similarity"
        ):
            _fail(
                "media_membership_evidence_invalid",
                "模糊 membership 不能升级 verified",
            )
        if row["status"] != "rejected":
            memberships[row["source_byte_id"]].append(row)
    for row in records["membership_resolutions"]:
        if row["source_byte_id"] not in source_bytes:
            _fail("media_membership_dangling", "Membership outcome 悬空")
        _require_enum(
            row["membership_state"],
            _MEMBERSHIP_RESOLUTIONS,
            field="membership_state",
        )
        _require_token(row["evidence_ref"], field="evidence_ref")
        resolutions[row["source_byte_id"]].append(row)
    for byte_id in source_bytes:
        if len(resolutions[byte_id]) != 1:
            _fail(
                "media_membership_closure_invalid",
                "每个 source byte 必须恰有一个 membership resolution",
            )
        active = memberships[byte_id]
        verified = [row for row in active if row["status"] == "verified"]
        active_variants = {row["variant_id"] for row in active}
        verified_variants = {row["variant_id"] for row in verified}
        state = resolutions[byte_id][0]["membership_state"]
        if state == "grouped" and len(verified_variants) != 1:
            _fail(
                "media_membership_state_conflict",
                "grouped 必须恰有一个 verified membership",
            )
        if state in {"ungrouped", "not_applicable"} and active:
            _fail(
                "media_membership_state_conflict",
                "ungrouped/not-applicable 不能有 active membership",
            )
        if state == "ambiguous":
            if len(active_variants) < 2 or verified_variants:
                _fail(
                    "media_membership_state_conflict",
                    "ambiguous membership 未闭合",
                )
        if state == "conflicted":
            if len(active_variants) < 2 or len(verified_variants) < 2:
                _fail(
                    "media_membership_state_conflict",
                    "conflicted membership 必须有至少两个 verified 候选",
                )


def _validate_extents(
    records: dict[str, list[dict[str, Any]]],
    *,
    max_extent_bytes: int,
) -> None:
    source_bytes = _index(records["source_bytes"], "source_byte_id")
    extents: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in records["extents"]:
        byte = source_bytes.get(row["source_byte_id"])
        if byte is None:
            _fail("media_extent_dangling", "Container extent 悬空")
        if byte["implementation_kind"] != "ordered_container_extents":
            _fail("media_extent_kind_invalid", "非 container source 不能有 extent")
        for field in ("ordinal", "offset", "length", "total_length"):
            _require_exact_int(
                row[field],
                field=field,
                maximum=max_extent_bytes,
            )
        if row["length"] == 0:
            _fail("media_extent_invalid", "Container extent 长度必须大于 0")
        if row["offset"] > max_extent_bytes - row["length"]:
            _fail("media_extent_invalid", "Container extent 范围溢出")
        if row["offset"] + row["length"] > row["total_length"]:
            _fail("media_extent_invalid", "Container extent 超过 TotalLen")
        if row["total_length"] != byte["total_length"]:
            _fail("media_extent_total_conflict", "Container total length 冲突")
        _require_enum(row["read_state"], _READ_STATES, field="read_state")
        _require_enum(
            row["coverage_state"],
            _EXTENT_COVERAGE,
            field="coverage_state",
        )
        _require_token(row["evidence_ref"], field="evidence_ref")
        extents[row["source_byte_id"]].append(row)
    for byte_id, byte in source_bytes.items():
        rows = sorted(extents.get(byte_id, []), key=lambda item: item["ordinal"])
        if byte["implementation_kind"] != "ordered_container_extents":
            continue
        if not rows:
            _fail("media_extent_closure_invalid", "Container source 缺少 extent")
        if [row["ordinal"] for row in rows] != list(range(len(rows))):
            _fail("media_extent_order_invalid", "Container extent ordinal 不连续")
        ranges = [(row["offset"], row["offset"] + row["length"]) for row in rows]
        for previous, current in zip(ranges, ranges[1:]):
            if current[0] < previous[1]:
                _fail("media_extent_overlap", "Container extent 重叠")
        if byte["completeness_state"] == "complete":
            if byte["read_state"] != "readable":
                _fail(
                    "media_extent_coverage_invalid",
                    "complete container 父级必须为 readable",
                )
            cursor = 0
            for row, (start, end) in zip(rows, ranges):
                if (
                    start != cursor
                    or row["read_state"] != "readable"
                    or row["coverage_state"] != "covered"
                ):
                    _fail(
                        "media_extent_coverage_invalid",
                        "complete container 存在空洞或不可读范围",
                    )
                cursor = end
            if cursor != byte["total_length"]:
                _fail(
                    "media_extent_coverage_invalid",
                    "complete container 未覆盖 TotalLen",
                )


def _validate_hashes_and_processing(
    records: dict[str, list[dict[str, Any]]],
    *,
    topology_entries: dict[str, dict[str, Any]],
) -> None:
    source_bytes = _index(records["source_bytes"], "source_byte_id")
    references = _index(records["references"], "reference_id")
    locators = _index(records["locators"], "locator_id")
    attempts = _index(records["materialization_attempts"], "attempt_id")
    cas_observations = _index(
        records["cas_observations"],
        "cas_observation_id",
    )
    hashes = _index(records["hash_observations"], "hash_id")
    hashes_by_source: dict[str, list[dict[str, Any]]] = defaultdict(list)
    attempts_by_byte: dict[str, list[dict[str, Any]]] = defaultdict(list)
    chars_by_byte: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in records["hash_observations"]:
        _require_enum(row["hash_kind"], _HASH_KINDS, field="hash_kind")
        _require_sha256(row["digest_sha256"], field="digest_sha256")
        _require_token(row["evidence_ref"], field="evidence_ref")
        if row["owner_kind"] == "source_byte":
            if row["owner_id"] not in source_bytes:
                _fail("media_hash_owner_invalid", "Hash source byte 悬空")
            hashes_by_source[row["owner_id"]].append(row)
            if row["hash_kind"] not in {
                "declared",
                "ciphertext",
                "source_bytes",
            }:
                _fail(
                    "media_hash_semantics_invalid",
                    "Source Byte hash kind 无效",
                )
        elif row["owner_kind"] == "reference":
            if row["owner_id"] not in references or row["hash_kind"] != "declared":
                _fail(
                    "media_hash_semantics_invalid",
                    "Reference 只允许 declared hash",
                )
        elif row["owner_kind"] == "locator":
            if row["owner_id"] not in locators or row["hash_kind"] != "declared":
                _fail(
                    "media_hash_semantics_invalid",
                    "Locator 只允许 declared hash",
                )
        elif row["owner_kind"] == "materialization_attempt":
            if row["owner_id"] not in attempts:
                _fail("media_hash_owner_invalid", "Hash attempt 悬空")
            if row["hash_kind"] not in {
                "materialized_plaintext",
                "derived",
            }:
                _fail(
                    "media_hash_semantics_invalid",
                    "Materialization hash kind 无效",
                )
            attempt = attempts[row["owner_id"]]
            if (
                attempt["materialization_state"] != "succeeded"
                or attempt["output_hash_id"] != row["hash_id"]
            ):
                _fail(
                    "media_hash_semantics_invalid",
                    "Materialization output hash 未由 succeeded attempt 闭合",
                )
        elif row["owner_kind"] == "cas_observation":
            cas_observation = cas_observations.get(row["owner_id"])
            if (
                cas_observation is None
                or row["hash_kind"] != "cas"
                or cas_observation["cas_hash_id"] != row["hash_id"]
            ):
                _fail(
                    "media_hash_semantics_invalid",
                    "CAS observation 只允许 cas hash",
                )
        else:
            _fail("media_hash_owner_invalid", "Hash owner 类型无效")
    for row in records["cas_observations"]:
        _require_enum(row["source_scope"], _SOURCE_SCOPES, field="source_scope")
        _require_token(row["cas_hash_id"], field="cas_hash_id")
        _require_token(row["parent_hash_id"], field="parent_hash_id")
        _require_token(row["evidence_ref"], field="evidence_ref")
        cas_hash = hashes.get(row["cas_hash_id"])
        parent_hash = hashes.get(row["parent_hash_id"])
        if (
            cas_hash is None
            or cas_hash["owner_kind"] != "cas_observation"
            or cas_hash["owner_id"] != row["cas_observation_id"]
            or cas_hash["hash_kind"] != "cas"
        ):
            _fail(
                "media_cas_hash_binding_invalid",
                "CAS observation hash 绑定无效",
            )
        if parent_hash is None or parent_hash["hash_kind"] not in {
            "source_bytes",
            "materialized_plaintext",
            "derived",
        }:
            _fail(
                "media_cas_parent_invalid",
                "CAS observation parent hash 无效",
            )
        if parent_hash["owner_kind"] == "source_byte":
            parent_source = source_bytes[parent_hash["owner_id"]]
            parent_scope = parent_source["source_scope"]
            if parent_source["read_state"] != "readable":
                _fail(
                    "media_cas_parent_invalid",
                    "CAS parent source bytes 必须为 readable",
                )
        elif parent_hash["owner_kind"] == "materialization_attempt":
            parent_attempt = attempts[parent_hash["owner_id"]]
            parent_scope = source_bytes[parent_attempt["source_byte_id"]][
                "source_scope"
            ]
        else:
            _fail(
                "media_cas_parent_invalid",
                "CAS observation parent owner 无效",
            )
        if row["source_scope"] != parent_scope:
            _fail("media_cross_scope_edge", "CAS observation 不能跨来源 scope")
        if cas_hash["digest_sha256"] != parent_hash["digest_sha256"]:
            _fail(
                "media_cas_digest_invalid",
                "CAS hash 与 parent bytes hash 不一致",
            )
    for byte_id, source_byte in source_bytes.items():
        if source_byte["implementation_kind"] != "ordinary_file":
            continue
        topology_entry = topology_entries[source_byte["topology_occurrence_id"]]
        source_hashes = [
            row
            for row in hashes_by_source[byte_id]
            if row["hash_kind"] == "source_bytes"
        ]
        if (
            len(source_hashes) != 1
            or source_hashes[0]["digest_sha256"] != topology_entry["sha256"]
        ):
            _fail(
                "media_topology_hash_binding_invalid",
                "ordinary file 必须唯一绑定 WP-02A occurrence hash",
            )
    for byte_id, source_byte in source_bytes.items():
        if source_byte["read_state"] != "readable":
            continue
        source_hashes = [
            row
            for row in hashes_by_source[byte_id]
            if row["hash_kind"] == "source_bytes"
        ]
        if len(source_hashes) != 1:
            _fail(
                "media_source_hash_closure_invalid",
                "每个 readable source byte 必须恰有一个 source-bytes hash",
            )
    for row in records["materialization_attempts"]:
        if row["source_byte_id"] not in source_bytes:
            _fail("media_attempt_dangling", "Materialization attempt 悬空")
        _require_enum(
            row["materialization_state"],
            _MATERIALIZATION_STATES,
            field="materialization_state",
        )
        attempts_by_byte[row["source_byte_id"]].append(row)
        state = row["materialization_state"]
        if state in {"not_attempted", "not_needed"}:
            if any(
                row[field] is not None
                for field in (
                    "processor_id",
                    "processor_version",
                    "input_hash_id",
                    "output_hash_id",
                    "output_size",
                    "error_code",
                )
            ):
                _fail("media_attempt_state_conflict", "空 attempt 携带处理结果")
        elif state == "succeeded":
            for field in (
                "processor_id",
                "processor_version",
                "input_hash_id",
                "output_hash_id",
            ):
                _require_token(row[field], field=field)
            _require_exact_int(row["output_size"], field="output_size")
            if row["error_code"] is not None:
                _fail("media_attempt_state_conflict", "成功 attempt 携带错误")
            if (
                row["input_hash_id"] not in hashes
                or row["output_hash_id"] not in hashes
                or hashes[row["input_hash_id"]]["owner_kind"] != "source_byte"
                or hashes[row["input_hash_id"]]["owner_id"]
                != row["source_byte_id"]
                or hashes[row["input_hash_id"]]["hash_kind"]
                not in {"source_bytes", "ciphertext"}
                or hashes[row["output_hash_id"]]["owner_kind"]
                != "materialization_attempt"
                or hashes[row["output_hash_id"]]["owner_id"] != row["attempt_id"]
                or hashes[row["output_hash_id"]]["hash_kind"]
                not in {"materialized_plaintext", "derived"}
            ):
                _fail("media_attempt_hash_invalid", "成功 attempt hash 绑定无效")
        else:
            for field in ("processor_id", "processor_version", "input_hash_id"):
                _require_token(row[field], field=field)
            _require_token(row["error_code"], field="error_code")
            if (
                row["input_hash_id"] not in hashes
                or hashes[row["input_hash_id"]]["owner_kind"] != "source_byte"
                or hashes[row["input_hash_id"]]["owner_id"]
                != row["source_byte_id"]
                or hashes[row["input_hash_id"]]["hash_kind"]
                not in {"source_bytes", "ciphertext"}
            ):
                _fail(
                    "media_attempt_hash_invalid",
                    "失败 attempt input hash 绑定无效",
                )
            if (
                row["output_hash_id"] is not None
                or row["output_size"] is not None
            ):
                _fail("media_attempt_state_conflict", "失败 attempt 携带输出")
    for row in records["characterizations"]:
        if row["source_byte_id"] not in source_bytes:
            _fail("media_characterization_dangling", "Characterization 悬空")
        chars_by_byte[row["source_byte_id"]].append(row)
        _require_enum(
            row["validation_state"],
            _VALIDATION_STATES,
            field="validation_state",
        )
        _require_enum(
            row["functional_role"],
            _FUNCTIONAL_ROLES,
            field="functional_role",
        )
        _require_enum(
            row["quality_class"],
            _QUALITY_CLASSES,
            field="quality_class",
        )
        _require_enum(
            row["relative_rank"],
            _RELATIVE_RANKS,
            field="relative_rank",
        )
        _require_enum(
            row["transform_evidence"],
            _TRANSFORM_EVIDENCE,
            field="transform_evidence",
        )
        _require_token(
            row["comparison_group_id"],
            field="comparison_group_id",
        )
        if row["validation_state"] == "valid":
            _require_token(row["format_token"], field="format_token")
            for field in ("width", "height", "duration_ms"):
                if row[field] is not None:
                    _require_exact_int(row[field], field=field)
        else:
            if any(
                row[field] is not None
                for field in ("format_token", "width", "height", "duration_ms")
            ):
                _fail(
                    "media_characterization_state_conflict",
                    "未验证 characterization 携带格式细节",
                )
            if (
                row["functional_role"] != "unknown"
                or row["quality_class"] != "unknown"
                or row["relative_rank"] != "indeterminate"
                or row["transform_evidence"] != "unknown"
            ):
                _fail(
                    "media_characterization_state_conflict",
                    "未验证 characterization 携带结论",
                )
    for byte_id in source_bytes:
        if len(attempts_by_byte[byte_id]) != 1:
            _fail(
                "media_attempt_closure_invalid",
                "每个 source byte 必须恰有一个 attempt",
            )
        if len(chars_by_byte[byte_id]) != 1:
            _fail(
                "media_characterization_closure_invalid",
                "每个 source byte 必须恰有一个 characterization",
            )
        attempt_state = attempts_by_byte[byte_id][0]["materialization_state"]
        validation_state = chars_by_byte[byte_id][0]["validation_state"]
        read_state = source_bytes[byte_id]["read_state"]
        if attempt_state == "succeeded" and read_state != "readable":
            _fail(
                "media_processing_state_conflict",
                "非 readable source byte 不能处理成功",
            )
        if validation_state in {"valid", "invalid"} and (
            read_state != "readable"
            or attempt_state not in {"not_needed", "succeeded"}
        ):
            _fail(
                "media_processing_state_conflict",
                "valid/invalid characterization 缺少 readable 处理前提",
            )
        if attempt_state in {"failed", "unsupported", "not_attempted"}:
            if validation_state not in {"not_attempted", "indeterminate"}:
                _fail(
                    "media_processing_state_conflict",
                    "未成功处理不能声明有效 characterization",
                )
        if attempt_state == "succeeded" and validation_state == "not_attempted":
            _fail(
                "media_processing_state_conflict",
                "成功处理后 validation 不能未执行",
            )


def _validate_satellite_foreign_keys(
    records: dict[str, list[dict[str, Any]]],
) -> None:
    references = _index(records["references"], "reference_id")
    locators = _index(records["locators"], "locator_id")
    for row in records["observations"]:
        if row["reference_id"] not in references:
            _fail("media_observation_dangling", "Client observation 悬空")
    for row in records["role_claims"]:
        owners = references if row["claimant_kind"] == "reference" else locators
        if row["claimant_id"] not in owners:
            _fail("media_role_claim_dangling", "Role claim 悬空")


def _validated_records(
    records: Any,
    contract: dict[str, Any],
    *,
    topology_entries: dict[str, dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    normalized = _strict_rows(records, contract)
    _validate_simple_rows(normalized)
    _validate_source_bytes(
        normalized,
        topology_entries=topology_entries,
        allowed_ordinary_file_families=set(
            contract["ordinary_file_candidate_families"]
        ),
        max_extent_bytes=contract["max_extent_bytes"],
    )
    _validate_satellite_foreign_keys(normalized)
    candidates = _validate_associations(normalized)
    _validate_reference_closure(normalized, candidates)
    _validate_memberships(normalized)
    _validate_extents(
        normalized,
        max_extent_bytes=contract["max_extent_bytes"],
    )
    _validate_hashes_and_processing(
        normalized,
        topology_entries=topology_entries,
    )
    return normalized


def _state_count(
    rows: list[dict[str, Any]],
    field: str,
    states: Iterable[str],
) -> dict[str, int]:
    counts = Counter(str(row[field]) for row in rows)
    return {state: counts.get(state, 0) for state in states}


def _counts(records: dict[str, list[dict[str, Any]]]) -> dict[str, int]:
    result: dict[str, int] = {}
    for kind in _RECORD_KINDS:
        key = f"{kind[:-1] if kind.endswith('s') else kind}_count"
        if kind == "source_bytes":
            key = "source_bytes_count"
        result[key] = len(records[kind])
    if set(result) != _COUNT_KEYS:
        _fail("media_internal_count_error", "Media count schema 内部错误")
    return result


def _state_counts(
    records: dict[str, list[dict[str, Any]]],
) -> dict[str, dict[str, int]]:
    return {
        "preview_result": _state_count(
            records["observations"],
            "preview_result",
            _PREVIEW_RESULTS,
        ),
        "open_result": _state_count(
            records["observations"],
            "open_result",
            _OPEN_RESULTS,
        ),
        "reference_resolution": _state_count(
            records["reference_resolutions"],
            "resolution_state",
            _REFERENCE_RESOLUTIONS,
        ),
        "locator_presence": _state_count(
            records["locators"],
            "locator_presence_state",
            _LOCATOR_PRESENCE,
        ),
        "source_disposition": _state_count(
            records["source_bytes"],
            "disposition",
            _SOURCE_DISPOSITIONS,
        ),
        "source_completeness": _state_count(
            records["source_bytes"],
            "completeness_state",
            _COMPLETENESS_STATES,
        ),
        "source_read": _state_count(
            records["source_bytes"],
            "read_state",
            _READ_STATES,
        ),
        "implementation_kind": _state_count(
            records["source_bytes"],
            "implementation_kind",
            _IMPLEMENTATION_KINDS,
        ),
        "association_edge": _state_count(
            records["association_edges"],
            "status",
            _EDGE_STATES,
        ),
        "association_resolution": _state_count(
            records["association_resolutions"],
            "association_state",
            _ASSOCIATION_RESOLUTIONS,
        ),
        "membership_edge": _state_count(
            records["memberships"],
            "status",
            _EDGE_STATES,
        ),
        "membership_resolution": _state_count(
            records["membership_resolutions"],
            "membership_state",
            _MEMBERSHIP_RESOLUTIONS,
        ),
        "materialization": _state_count(
            records["materialization_attempts"],
            "materialization_state",
            _MATERIALIZATION_STATES,
        ),
        "validation": _state_count(
            records["characterizations"],
            "validation_state",
            _VALIDATION_STATES,
        ),
        "functional_role": _state_count(
            records["characterizations"],
            "functional_role",
            _FUNCTIONAL_ROLES,
        ),
        "quality_class": _state_count(
            records["characterizations"],
            "quality_class",
            _QUALITY_CLASSES,
        ),
        "relative_rank": _state_count(
            records["characterizations"],
            "relative_rank",
            _RELATIVE_RANKS,
        ),
        "transform_evidence": _state_count(
            records["characterizations"],
            "transform_evidence",
            _TRANSFORM_EVIDENCE,
        ),
        "role_claim_assessment": _state_count(
            records["role_claims"],
            "assessment_state",
            _ASSESSMENT_STATES,
        ),
        "hash_kind": _state_count(
            records["hash_observations"],
            "hash_kind",
            _HASH_KINDS,
        ),
        "extent_coverage": _state_count(
            records["extents"],
            "coverage_state",
            _EXTENT_COVERAGE,
        ),
    }


def _topology_context(
    topology_artifact: Path,
    source_artifact: Path,
    *,
    expected_topology_contract_sha256: str,
    expected_source_manifest_sha256: str,
    expected_topology_manifest_sha256: str,
    max_json_bytes: int,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    try:
        receipt = verify_synthetic_file_topology_inventory(
            topology_artifact,
            source_artifact,
            expected_contract_sha256=expected_topology_contract_sha256,
            expected_source_manifest_sha256=expected_source_manifest_sha256,
        )
    except DiscoveryInventoryError as exc:
        raise MediaContractError(
            "media_topology_invalid",
            "WP-02A synthetic topology artifact 无效",
        ) from exc
    if receipt["manifest_sha256"] != expected_topology_manifest_sha256:
        _fail("media_topology_binding_invalid", "WP-02A Manifest 不匹配")
    root, manifest_sha256, manifest_records = _verify_artifact(
        topology_artifact,
        {
            "discovery-contract.json",
            "file-topology-inventory.json",
        },
    )
    if manifest_sha256 != expected_topology_manifest_sha256:
        _fail("media_topology_binding_invalid", "WP-02A Manifest 不匹配")
    inventory, _ = _read_bound_json(
        root / "file-topology-inventory.json",
        manifest_records["file-topology-inventory.json"],
        code="media_topology_inventory_invalid",
        max_bytes=max_json_bytes,
    )
    if not isinstance(inventory, dict) or not isinstance(
        inventory.get("entries"),
        list,
    ):
        _fail("media_topology_inventory_invalid", "WP-02A inventory 无效")
    topology_entries = {
        str(row["discovery_occurrence_id"]): {
            "size": row["size"],
            "sha256": row["sha256"],
            "candidate_family": row["candidate_family"],
        }
        for row in inventory["entries"]
        if isinstance(row, dict)
        and row.get("entry_kind") == "file"
        and row.get("disposition") == "candidate_in_scope"
        and isinstance(row.get("discovery_occurrence_id"), str)
        and type(row.get("size")) is int
        and isinstance(row.get("sha256"), str)
        and _SHA256.fullmatch(row["sha256"])
        and isinstance(row.get("candidate_family"), str)
    }
    return receipt, topology_entries


def build_synthetic_media_contract_validation(
    topology_artifact: Path,
    source_artifact: Path,
    evidence_artifact: Path,
    contract: dict[str, Any],
    *,
    expected_topology_contract_sha256: str,
    expected_source_manifest_sha256: str,
    expected_topology_manifest_sha256: str,
    expected_evidence_manifest_sha256: str,
) -> dict[str, Any]:
    validated_contract = _validated_contract(contract)
    contract_hash = media_contract_sha256(validated_contract)
    if (
        validated_contract["source_topology_contract_sha256"]
        != expected_topology_contract_sha256
    ):
        _fail(
            "media_contract_topology_binding_invalid",
            "Media Contract 未绑定 WP-02A Contract",
        )
    topology_receipt, topology_entries = _topology_context(
        topology_artifact,
        source_artifact,
        expected_topology_contract_sha256=expected_topology_contract_sha256,
        expected_source_manifest_sha256=expected_source_manifest_sha256,
        expected_topology_manifest_sha256=expected_topology_manifest_sha256,
        max_json_bytes=validated_contract["max_json_bytes"],
    )
    evidence, evidence_receipt = verify_synthetic_media_evidence(
        evidence_artifact,
        expected_manifest_sha256=expected_evidence_manifest_sha256,
        max_json_bytes=validated_contract["max_json_bytes"],
    )
    records = _validated_records(
        evidence["records"],
        validated_contract,
        topology_entries=topology_entries,
    )
    validation = {
        "schema_version": 1,
        "artifact_kind": _ARTIFACT_KIND,
        "evidence_scope": _SYNTHETIC_SCOPE,
        "semantic_interpretation": "none",
        "real_census_qualified": False,
        "stable_identity_scope": _IDENTITY_SCOPE,
        "source_topology_artifact_id": topology_receipt["artifact_id"],
        "source_topology_manifest_sha256": topology_receipt[
            "manifest_sha256"
        ],
        "source_topology_contract_sha256": topology_receipt[
            "discovery_contract_sha256"
        ],
        "source_evidence_artifact_id": evidence_receipt["artifact_id"],
        "source_evidence_manifest_sha256": evidence_receipt[
            "manifest_sha256"
        ],
        "media_contract_version": validated_contract["contract_version"],
        "media_contract_sha256": contract_hash,
        "counts": _counts(records),
        "state_counts": _state_counts(records),
        "records": records,
    }
    if len(_canonical_json(validation)) > validated_contract["max_json_bytes"]:
        _fail("media_json_limit_exceeded", "Media validation JSON 超过上限")
    return validation


def _validation_artifact_id(validation: dict[str, Any]) -> str:
    return _artifact_id(
        "media-validation",
        (
            str(validation["source_topology_artifact_id"]),
            str(validation["source_topology_manifest_sha256"]),
            str(validation["source_evidence_artifact_id"]),
            str(validation["source_evidence_manifest_sha256"]),
            str(validation["media_contract_version"]),
            str(validation["media_contract_sha256"]),
        ),
    )


def publish_synthetic_media_contract_validation(
    topology_artifact: Path,
    source_artifact: Path,
    evidence_artifact: Path,
    derived_root: Path,
    contract: dict[str, Any],
    *,
    expected_topology_contract_sha256: str,
    expected_source_manifest_sha256: str,
    expected_topology_manifest_sha256: str,
    expected_evidence_manifest_sha256: str,
) -> Path:
    validation = build_synthetic_media_contract_validation(
        topology_artifact,
        source_artifact,
        evidence_artifact,
        contract,
        expected_topology_contract_sha256=(
            expected_topology_contract_sha256
        ),
        expected_source_manifest_sha256=expected_source_manifest_sha256,
        expected_topology_manifest_sha256=expected_topology_manifest_sha256,
        expected_evidence_manifest_sha256=expected_evidence_manifest_sha256,
    )
    artifact_id = _validation_artifact_id(validation)
    _, staging, destination = _prepare_output(
        Path(derived_root),
        artifact_id=artifact_id,
        protected_roots=(
            Path(source_artifact),
            Path(topology_artifact),
            Path(evidence_artifact),
        ),
    )
    _write_json(staging / "media-contract.json", _validated_contract(contract))
    _write_json(staging / "media-validation.json", validation)
    final_validation = build_synthetic_media_contract_validation(
        topology_artifact,
        source_artifact,
        evidence_artifact,
        contract,
        expected_topology_contract_sha256=(
            expected_topology_contract_sha256
        ),
        expected_source_manifest_sha256=expected_source_manifest_sha256,
        expected_topology_manifest_sha256=expected_topology_manifest_sha256,
        expected_evidence_manifest_sha256=expected_evidence_manifest_sha256,
    )
    if final_validation != validation:
        _fail(
            "media_source_changed",
            "synthetic media 输入在发布期间发生变化",
        )
    return _publish_staging(staging, destination)


def _validated_validation_envelope(value: Any) -> dict[str, Any]:
    if (
        not isinstance(value, dict)
        or set(value) != _VALIDATION_KEYS
        or value.get("schema_version") != 1
        or type(value.get("schema_version")) is not int
        or value.get("artifact_kind") != _ARTIFACT_KIND
        or value.get("evidence_scope") != _SYNTHETIC_SCOPE
        or value.get("semantic_interpretation") != "none"
        or value.get("real_census_qualified") is not False
        or value.get("stable_identity_scope") != _IDENTITY_SCOPE
        or not isinstance(value.get("counts"), dict)
        or not isinstance(value.get("state_counts"), dict)
        or not isinstance(value.get("records"), dict)
    ):
        _fail("media_validation_invalid", "Media validation envelope 无效")
    for field in (
        "source_topology_artifact_id",
        "source_evidence_artifact_id",
        "media_contract_version",
    ):
        _require_token(value[field], field=field)
    for field in (
        "source_topology_manifest_sha256",
        "source_topology_contract_sha256",
        "source_evidence_manifest_sha256",
        "media_contract_sha256",
    ):
        _require_sha256(value[field], field=field)
    return value


def verify_synthetic_media_contract_validation(
    artifact: Path,
    topology_artifact: Path,
    source_artifact: Path,
    evidence_artifact: Path,
    *,
    expected_media_contract_sha256: str,
    expected_topology_contract_sha256: str,
    expected_source_manifest_sha256: str,
    expected_topology_manifest_sha256: str,
    expected_evidence_manifest_sha256: str,
) -> dict[str, Any]:
    for field, value in (
        ("expected_media_contract_sha256", expected_media_contract_sha256),
        (
            "expected_topology_contract_sha256",
            expected_topology_contract_sha256,
        ),
        ("expected_source_manifest_sha256", expected_source_manifest_sha256),
        (
            "expected_topology_manifest_sha256",
            expected_topology_manifest_sha256,
        ),
        (
            "expected_evidence_manifest_sha256",
            expected_evidence_manifest_sha256,
        ),
    ):
        _require_sha256(value, field=field)
    root, manifest_sha256, manifest_records = _verify_artifact(
        artifact,
        {"media-contract.json", "media-validation.json"},
    )
    contract, contract_raw = _read_bound_json(
        root / "media-contract.json",
        manifest_records["media-contract.json"],
        code="media_contract_artifact_invalid",
        max_bytes=4 * 1024 * 1024,
    )
    validated_contract = _validated_contract(contract)
    if len(contract_raw) > validated_contract["max_json_bytes"]:
        _fail("media_json_limit_exceeded", "Media Contract JSON 超过上限")
    contract_hash = hashlib.sha256(contract_raw).hexdigest()
    if (
        contract_hash != expected_media_contract_sha256
        or validated_contract["source_topology_contract_sha256"]
        != expected_topology_contract_sha256
    ):
        _fail("media_contract_binding_invalid", "Media Contract binding 无效")
    validation, validation_raw = _read_bound_json(
        root / "media-validation.json",
        manifest_records["media-validation.json"],
        code="media_validation_artifact_invalid",
        max_bytes=validated_contract["max_json_bytes"],
    )
    validated_validation = _validated_validation_envelope(validation)
    expected_validation = build_synthetic_media_contract_validation(
        topology_artifact,
        source_artifact,
        evidence_artifact,
        validated_contract,
        expected_topology_contract_sha256=(
            expected_topology_contract_sha256
        ),
        expected_source_manifest_sha256=expected_source_manifest_sha256,
        expected_topology_manifest_sha256=expected_topology_manifest_sha256,
        expected_evidence_manifest_sha256=expected_evidence_manifest_sha256,
    )
    if (
        validation_raw != _canonical_json(validated_validation)
        or validated_validation != expected_validation
    ):
        _fail(
            "media_validation_binding_invalid",
            "Media validation 与合成 evidence 不一致",
        )
    expected_id = _validation_artifact_id(expected_validation)
    if root.name != expected_id:
        _fail("media_artifact_identity_invalid", "Media artifact ID 不匹配")
    final_root, final_manifest_sha256, final_records = _verify_artifact(
        root,
        {"media-contract.json", "media-validation.json"},
    )
    if (
        final_root != root
        or final_manifest_sha256 != manifest_sha256
        or final_records != manifest_records
    ):
        _fail("media_artifact_changed", "Media artifact 验证期间发生变化")
    topology_receipt, _ = _topology_context(
        topology_artifact,
        source_artifact,
        expected_topology_contract_sha256=expected_topology_contract_sha256,
        expected_source_manifest_sha256=expected_source_manifest_sha256,
        expected_topology_manifest_sha256=expected_topology_manifest_sha256,
        max_json_bytes=validated_contract["max_json_bytes"],
    )
    _, evidence_receipt = verify_synthetic_media_evidence(
        evidence_artifact,
        expected_manifest_sha256=expected_evidence_manifest_sha256,
        max_json_bytes=validated_contract["max_json_bytes"],
    )
    return {
        "artifact_kind": _ARTIFACT_KIND,
        "artifact_id": root.name,
        "manifest_sha256": manifest_sha256,
        "source_topology_artifact_id": topology_receipt["artifact_id"],
        "source_topology_manifest_sha256": topology_receipt[
            "manifest_sha256"
        ],
        "source_evidence_artifact_id": evidence_receipt["artifact_id"],
        "source_evidence_manifest_sha256": evidence_receipt[
            "manifest_sha256"
        ],
        "media_contract_sha256": contract_hash,
        "reference_count": expected_validation["counts"]["reference_count"],
        "source_bytes_count": expected_validation["counts"][
            "source_bytes_count"
        ],
        "semantic_interpretation": "none",
        "evidence_scope": _SYNTHETIC_SCOPE,
        "real_census_qualified": False,
        "stable_identity_scope": _IDENTITY_SCOPE,
    }

"""Synthetic-only Discovery Contract and file/topology inventory scaffold."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import uuid
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Sequence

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
_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SYNTHETIC_SOURCE_ID = re.compile(
    r"^synthetic-[A-Za-z0-9][A-Za-z0-9._-]{0,100}$"
)
_CONTRACT_KIND = "file_topology_discovery"
_EVIDENCE_SCOPE = "synthetic_fixture_only"
_LOCATOR_SYNTAX = "root_id:relative_posix_path"
_ENUMERATOR_VERSION = "wp02a-file-topology-v1"
_ALLOWED_READS = ["manifest_records"]
_UNKNOWN_POLICY = "record_as_opaque_candidate"
_UNSUPPORTED_ENTRY_POLICY = "fail_closed"
_DIRECTORY_COVERAGE = "file_path_prefixes_only"
_DISPOSITIONS = (
    "candidate_in_scope",
    "excluded_by_contract",
    "excluded_path_absent",
    "topology_only",
)
_CLASSIFICATIONS = ("not_evaluated", "recognized", "unknown")
_CONTRACT_KEYS = {
    "schema_version",
    "contract_kind",
    "contract_version",
    "evidence_scope",
    "semantic_interpretation",
    "source_schema_fingerprint_sha256",
    "locator_syntax",
    "enumerator_version",
    "allowed_reads",
    "unknown_object_policy",
    "unsupported_entry_policy",
    "directory_coverage",
    "max_objects",
    "enumeration_roots",
    "exclusions",
}
_ROOT_KEYS = {"root_id", "relative_path", "candidate_family"}
_EXCLUSION_KEYS = {"root_id", "relative_path", "reason_code"}
_INVENTORY_KEYS = {
    "schema_version",
    "artifact_kind",
    "evidence_scope",
    "evidence_kind",
    "semantic_interpretation",
    "source_artifact_id",
    "source_manifest_sha256",
    "source_schema_fingerprint_sha256",
    "discovery_contract_version",
    "discovery_contract_sha256",
    "locator_syntax",
    "enumerator_version",
    "directory_coverage",
    "source_payload_file_count",
    "scope_manifest_file_count",
    "outside_scope_file_count",
    "candidate_file_count",
    "excluded_manifest_file_count",
    "topology_directory_count",
    "entry_count",
    "disposition_counts",
    "classification_counts",
    "entries",
}
_ENTRY_KEYS = {
    "discovery_locator",
    "discovery_occurrence_id",
    "root_id",
    "relative_path",
    "entry_kind",
    "candidate_family",
    "disposition",
    "classification",
    "rule_ref",
    "size",
    "sha256",
    "covered_file_count",
    "covered_total_size",
}


class DiscoveryInventoryError(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _parse_canonical_json_bytes(
    raw: bytes,
    *,
    code: str,
    public_message: str,
) -> Any:
    def reject_duplicate_keys(
        pairs: list[tuple[str, Any]],
    ) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate JSON key")
            value[key] = item
        return value

    def reject_constant(value: str) -> None:
        raise ValueError(f"unsupported JSON constant: {value}")

    try:
        parsed = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_constant,
        )
        if raw != _canonical_json(parsed):
            raise ValueError("JSON bytes are not canonical")
        return parsed
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        TypeError,
        ValueError,
    ) as exc:
        raise DiscoveryInventoryError(code, public_message) from exc


def _absolute_path(path: Path) -> Path:
    return Path(os.path.abspath(os.fspath(path)))


def _ensure_no_reparse_components(
    path: Path,
    *,
    code: str,
    public_message: str,
) -> Path:
    absolute = _absolute_path(path)
    for component in (absolute, *absolute.parents):
        try:
            component.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise DiscoveryInventoryError(code, public_message) from exc
        if is_reparse_point(component):
            raise DiscoveryInventoryError(code, public_message)
    return absolute


def _resolve_safe_path(
    path: Path,
    *,
    code: str,
    public_message: str,
) -> Path:
    absolute = _ensure_no_reparse_components(
        path,
        code=code,
        public_message=public_message,
    )
    try:
        resolved = absolute.resolve(strict=True)
    except OSError as exc:
        raise DiscoveryInventoryError(code, public_message) from exc
    _ensure_no_reparse_components(
        resolved,
        code=code,
        public_message=public_message,
    )
    return resolved


def _safe_relative_path(value: Any, *, allow_dot: bool) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("relative path must be a non-empty string")
    if value == ".":
        if allow_dot:
            return value
        raise ValueError("relative path cannot be the root")
    relative = PurePosixPath(value)
    if (
        relative.is_absolute()
        or relative.as_posix() != value
        or "\\" in value
        or any(
            ord(character) < 32 or ord(character) == 127
            for character in value
        )
        or any(part in {"", ".", ".."} for part in relative.parts)
    ):
        raise ValueError("relative path is not canonical")
    for part in relative.parts:
        windows_part = PureWindowsPath(part)
        if (
            part.rstrip(" .") != part
            or windows_part.is_reserved()
            or ":" in part
        ):
            raise ValueError("relative path is not portable")
    return value


def _path_parts(value: str) -> tuple[str, ...]:
    return () if value == "." else PurePosixPath(value).parts


def _is_prefix(
    prefix: tuple[str, ...],
    candidate: tuple[str, ...],
) -> bool:
    return len(prefix) <= len(candidate) and tuple(
        part.casefold() for part in candidate[: len(prefix)]
    ) == tuple(part.casefold() for part in prefix)


def _safe_token(value: Any, *, field: str) -> str:
    if (
        not isinstance(value, str)
        or not _TOKEN.fullmatch(value)
        or value.rstrip(" .") != value
        or PureWindowsPath(value).is_reserved()
    ):
        raise ValueError(f"{field} is invalid")
    return value


def _validated_contract(contract: Any) -> dict[str, Any]:
    if not isinstance(contract, dict) or set(contract) != _CONTRACT_KEYS:
        raise DiscoveryInventoryError(
            "discovery_contract_invalid",
            "Discovery Contract 字段无效",
        )
    try:
        if (
            type(contract.get("schema_version")) is not int
            or contract["schema_version"] != 1
            or contract.get("contract_kind") != _CONTRACT_KIND
            or contract.get("evidence_scope") != _EVIDENCE_SCOPE
            or contract.get("semantic_interpretation") != "none"
            or contract.get("locator_syntax") != _LOCATOR_SYNTAX
            or contract.get("enumerator_version") != _ENUMERATOR_VERSION
            or contract.get("allowed_reads") != _ALLOWED_READS
            or contract.get("unknown_object_policy") != _UNKNOWN_POLICY
            or contract.get("unsupported_entry_policy")
            != _UNSUPPORTED_ENTRY_POLICY
            or contract.get("directory_coverage") != _DIRECTORY_COVERAGE
            or type(contract.get("max_objects")) is not int
            or contract["max_objects"] <= 0
        ):
            raise ValueError("contract header is invalid")
        contract_version = _safe_token(
            contract.get("contract_version"),
            field="contract_version",
        )
        source_schema_fingerprint = contract.get(
            "source_schema_fingerprint_sha256"
        )
        if (
            not isinstance(source_schema_fingerprint, str)
            or not _SHA256.fullmatch(source_schema_fingerprint)
        ):
            raise ValueError("source schema fingerprint is invalid")

        raw_roots = contract.get("enumeration_roots")
        if not isinstance(raw_roots, list) or not raw_roots:
            raise ValueError("enumeration roots are invalid")
        roots: list[dict[str, str]] = []
        root_ids: set[str] = set()
        root_paths: list[tuple[str, tuple[str, ...]]] = []
        for raw_root in raw_roots:
            if not isinstance(raw_root, dict) or set(raw_root) != _ROOT_KEYS:
                raise ValueError("enumeration root is invalid")
            root_id = _safe_token(raw_root.get("root_id"), field="root_id")
            relative_path = _safe_relative_path(
                raw_root.get("relative_path"),
                allow_dot=True,
            )
            candidate_family = _safe_token(
                raw_root.get("candidate_family"),
                field="candidate_family",
            )
            folded_id = root_id.casefold()
            if folded_id in root_ids:
                raise ValueError("enumeration root id collision")
            root_ids.add(folded_id)
            path_parts = _path_parts(relative_path)
            for _, existing_parts in root_paths:
                if _is_prefix(existing_parts, path_parts) or _is_prefix(
                    path_parts,
                    existing_parts,
                ):
                    raise ValueError("enumeration roots overlap")
            root_paths.append((root_id, path_parts))
            roots.append(
                {
                    "root_id": root_id,
                    "relative_path": relative_path,
                    "candidate_family": candidate_family,
                }
            )
        if roots != sorted(
            roots,
            key=lambda item: (
                item["root_id"].casefold(),
                item["root_id"],
            ),
        ):
            raise ValueError("enumeration roots are not canonical")

        raw_exclusions = contract.get("exclusions")
        if not isinstance(raw_exclusions, list):
            raise ValueError("exclusions are invalid")
        exclusions: list[dict[str, str]] = []
        exclusions_by_root: dict[str, list[tuple[str, ...]]] = {}
        canonical_root_ids = {root["root_id"]: root for root in roots}
        for raw_exclusion in raw_exclusions:
            if (
                not isinstance(raw_exclusion, dict)
                or set(raw_exclusion) != _EXCLUSION_KEYS
            ):
                raise ValueError("exclusion is invalid")
            root_id = _safe_token(
                raw_exclusion.get("root_id"),
                field="exclusion root_id",
            )
            if root_id not in canonical_root_ids:
                raise ValueError("exclusion root_id is unknown")
            relative_path = _safe_relative_path(
                raw_exclusion.get("relative_path"),
                allow_dot=False,
            )
            reason_code = _safe_token(
                raw_exclusion.get("reason_code"),
                field="reason_code",
            )
            parts = _path_parts(relative_path)
            prior = exclusions_by_root.setdefault(root_id, [])
            if any(
                _is_prefix(existing, parts) or _is_prefix(parts, existing)
                for existing in prior
            ):
                raise ValueError("exclusions overlap")
            prior.append(parts)
            exclusions.append(
                {
                    "root_id": root_id,
                    "relative_path": relative_path,
                    "reason_code": reason_code,
                }
            )
        if exclusions != sorted(
            exclusions,
            key=lambda item: (
                item["root_id"].casefold(),
                item["root_id"],
                item["relative_path"].casefold(),
                item["relative_path"],
            ),
        ):
            raise ValueError("exclusions are not canonical")
    except ValueError as exc:
        raise DiscoveryInventoryError(
            "discovery_contract_invalid",
            "Discovery Contract 内容无效",
        ) from exc

    return {
        "schema_version": 1,
        "contract_kind": _CONTRACT_KIND,
        "contract_version": contract_version,
        "evidence_scope": _EVIDENCE_SCOPE,
        "semantic_interpretation": "none",
        "source_schema_fingerprint_sha256": source_schema_fingerprint,
        "locator_syntax": _LOCATOR_SYNTAX,
        "enumerator_version": _ENUMERATOR_VERSION,
        "allowed_reads": list(_ALLOWED_READS),
        "unknown_object_policy": _UNKNOWN_POLICY,
        "unsupported_entry_policy": _UNSUPPORTED_ENTRY_POLICY,
        "directory_coverage": _DIRECTORY_COVERAGE,
        "max_objects": contract["max_objects"],
        "enumeration_roots": roots,
        "exclusions": exclusions,
    }


def build_synthetic_file_topology_contract(
    *,
    contract_version: str,
    source_schema_fingerprint_sha256: str,
    enumeration_roots: Sequence[dict[str, str]],
    exclusions: Sequence[dict[str, str]] = (),
    max_objects: int = 100_000,
) -> dict[str, Any]:
    contract = {
        "schema_version": 1,
        "contract_kind": _CONTRACT_KIND,
        "contract_version": contract_version,
        "evidence_scope": _EVIDENCE_SCOPE,
        "semantic_interpretation": "none",
        "source_schema_fingerprint_sha256": (
            source_schema_fingerprint_sha256
        ),
        "locator_syntax": _LOCATOR_SYNTAX,
        "enumerator_version": _ENUMERATOR_VERSION,
        "allowed_reads": list(_ALLOWED_READS),
        "unknown_object_policy": _UNKNOWN_POLICY,
        "unsupported_entry_policy": _UNSUPPORTED_ENTRY_POLICY,
        "directory_coverage": _DIRECTORY_COVERAGE,
        "max_objects": max_objects,
        "enumeration_roots": sorted(
            (dict(root) for root in enumeration_roots),
            key=lambda item: (
                str(item.get("root_id", "")).casefold(),
                str(item.get("root_id", "")),
            ),
        ),
        "exclusions": sorted(
            (dict(exclusion) for exclusion in exclusions),
            key=lambda item: (
                str(item.get("root_id", "")).casefold(),
                str(item.get("root_id", "")),
                str(item.get("relative_path", "")).casefold(),
                str(item.get("relative_path", "")),
            ),
        ),
    }
    return _validated_contract(contract)


def discovery_contract_sha256(contract: dict[str, Any]) -> str:
    validated = _validated_contract(contract)
    return hashlib.sha256(_canonical_json(validated)).hexdigest()


def _validate_synthetic_source_id(source_id: str) -> None:
    if (
        not _SYNTHETIC_SOURCE_ID.fullmatch(source_id)
        or source_id.rstrip(" .") != source_id
        or PureWindowsPath(source_id).is_reserved()
    ):
        raise DiscoveryInventoryError(
            "synthetic_source_id_invalid",
            "WP-02A 只接受显式 synthetic fixture ID",
        )


def _entry_record(
    *,
    root_id: str,
    relative_path: str,
    entry_kind: str,
    candidate_family: str,
    disposition: str,
    size: int | None,
    sha256: str | None,
    covered_file_count: int,
    covered_total_size: int,
    rule_ref: str | None = None,
) -> dict[str, Any]:
    classification = (
        "unknown" if disposition == "candidate_in_scope" else "not_evaluated"
    )
    return {
        "discovery_locator": f"{root_id}:{relative_path}",
        "discovery_occurrence_id": "",
        "root_id": root_id,
        "relative_path": relative_path,
        "entry_kind": entry_kind,
        "candidate_family": candidate_family,
        "disposition": disposition,
        "classification": classification,
        "rule_ref": rule_ref,
        "size": size,
        "sha256": sha256,
        "covered_file_count": covered_file_count,
        "covered_total_size": covered_total_size,
    }


def _discovery_occurrence_id(
    source_artifact_id: str,
    contract_version: str,
    locator: str,
) -> str:
    payload = [
        "wechat.discovery-occurrence.v1",
        source_artifact_id,
        contract_version,
        locator,
    ]
    return hashlib.sha256(_canonical_json(payload)).hexdigest()


def _discovery_artifact_id(
    source_artifact_id: str,
    source_manifest_sha256: str,
    contract_version: str,
    contract_sha256: str,
) -> str:
    payload = [
        "wechat.discovery-artifact.v1",
        source_artifact_id,
        source_manifest_sha256,
        contract_version,
        contract_sha256,
    ]
    return f"file-topology-{hashlib.sha256(_canonical_json(payload)).hexdigest()[:32]}"


def _manifest_files_under(
    records: dict[str, dict[str, Any]],
    source_prefix: tuple[str, ...],
) -> dict[str, dict[str, Any]]:
    selected: dict[str, dict[str, Any]] = {}
    for path_text, record in records.items():
        parts = PurePosixPath(path_text).parts
        if _is_prefix(source_prefix, parts):
            if parts[: len(source_prefix)] != source_prefix:
                raise DiscoveryInventoryError(
                    "discovery_path_case_mismatch",
                    "Discovery 合同路径大小写与来源 Manifest 不一致",
                )
            relative_parts = parts[len(source_prefix) :]
            if relative_parts:
                selected[PurePosixPath(*relative_parts).as_posix()] = record
    return selected


def _scan_root(
    source_root: Path,
    root_spec: dict[str, str],
    exclusions: list[dict[str, str]],
    source_records: dict[str, dict[str, Any]],
    *,
    max_objects: int,
) -> tuple[list[dict[str, Any]], int, int]:
    del source_root  # WP-02A derives topology only from Manifest-bound paths.
    root_parts = _path_parts(root_spec["relative_path"])
    root_manifest = _manifest_files_under(source_records, root_parts)
    if not root_manifest:
        raise DiscoveryInventoryError(
            "discovery_root_not_manifest_bound",
            "Discovery 枚举根没有 Manifest-bound 文件证据",
        )
    exclusion_by_parts = {
        _path_parts(exclusion["relative_path"]): exclusion
        for exclusion in exclusions
    }
    entries: list[dict[str, Any]] = [
        _entry_record(
            root_id=root_spec["root_id"],
            relative_path=".",
            entry_kind="directory",
            candidate_family=root_spec["candidate_family"],
            disposition="topology_only",
            size=None,
            sha256=None,
            covered_file_count=0,
            covered_total_size=0,
        )
    ]
    excluded_paths: set[str] = set()
    directory_paths: set[str] = set()
    excluded_file_count = 0
    for exclusion_parts, exclusion in exclusion_by_parts.items():
        matched_paths = [
            path_text
            for path_text in root_manifest
            if _is_prefix(
                exclusion_parts,
                PurePosixPath(path_text).parts,
            )
        ]
        relative_path = exclusion["relative_path"]
        if not matched_paths:
            entries.append(
                _entry_record(
                    root_id=root_spec["root_id"],
                    relative_path=relative_path,
                    entry_kind="absent",
                    candidate_family=root_spec["candidate_family"],
                    disposition="excluded_path_absent",
                    size=None,
                    sha256=None,
                    covered_file_count=0,
                    covered_total_size=0,
                    rule_ref=exclusion["reason_code"],
                )
            )
            continue
        matched_paths.sort(key=lambda value: (value.casefold(), value))
        for matched_path in matched_paths:
            matched_parts = PurePosixPath(matched_path).parts
            if matched_parts[: len(exclusion_parts)] != exclusion_parts:
                raise DiscoveryInventoryError(
                    "discovery_path_case_mismatch",
                    "Discovery 排除路径大小写与来源 Manifest 不一致",
                )
        excluded_paths.update(matched_paths)
        excluded_file_count += len(matched_paths)
        for matched_path in matched_paths:
            manifest_record = root_manifest[matched_path]
            entries.append(
                _entry_record(
                    root_id=root_spec["root_id"],
                    relative_path=matched_path,
                    entry_kind="file",
                    candidate_family=root_spec["candidate_family"],
                    disposition="excluded_by_contract",
                    size=int(manifest_record["size"]),
                    sha256=str(manifest_record["sha256"]),
                    covered_file_count=1,
                    covered_total_size=int(manifest_record["size"]),
                    rule_ref=exclusion["reason_code"],
                )
            )
            matched_parts = PurePosixPath(matched_path).parts
            for depth in range(1, len(matched_parts)):
                directory_paths.add(
                    PurePosixPath(*matched_parts[:depth]).as_posix()
                )

    candidate_paths = sorted(
        (path_text for path_text in root_manifest if path_text not in excluded_paths),
        key=lambda value: (value.casefold(), value),
    )
    for relative_path in candidate_paths:
        manifest_record = root_manifest[relative_path]
        entries.append(
            _entry_record(
                root_id=root_spec["root_id"],
                relative_path=relative_path,
                entry_kind="file",
                candidate_family=root_spec["candidate_family"],
                disposition="candidate_in_scope",
                size=int(manifest_record["size"]),
                sha256=str(manifest_record["sha256"]),
                covered_file_count=1,
                covered_total_size=int(manifest_record["size"]),
            )
        )
        parts = PurePosixPath(relative_path).parts
        for depth in range(1, len(parts)):
            directory_paths.add(PurePosixPath(*parts[:depth]).as_posix())

    occupied_paths = {
        str(entry["relative_path"]).casefold() for entry in entries
    }
    for relative_path in sorted(
        directory_paths,
        key=lambda value: (value.casefold(), value),
    ):
        if relative_path.casefold() in occupied_paths:
            continue
        entries.append(
            _entry_record(
                root_id=root_spec["root_id"],
                relative_path=relative_path,
                entry_kind="directory",
                candidate_family=root_spec["candidate_family"],
                disposition="topology_only",
                size=None,
                sha256=None,
                covered_file_count=0,
                covered_total_size=0,
            )
        )
        occupied_paths.add(relative_path.casefold())

    casefolded_locators: set[str] = set()
    for entry in entries:
        locator = str(entry["discovery_locator"])
        if locator.casefold() in casefolded_locators:
            raise DiscoveryInventoryError(
                "discovery_locator_collision",
                "Discovery locator 存在大小写冲突",
            )
        casefolded_locators.add(locator.casefold())
    if len(entries) > max_objects:
        raise DiscoveryInventoryError(
            "discovery_object_limit_exceeded",
            "Discovery 枚举对象数超过合同上限",
        )
    if (
        len(candidate_paths) + excluded_file_count != len(root_manifest)
    ):
        raise DiscoveryInventoryError(
            "discovery_coverage_not_closed",
            "Discovery 文件候选分母未闭合",
        )
    return entries, len(root_manifest), excluded_file_count


def _build_inventory_from_verified_source(
    source_root: Path,
    source_manifest_sha256: str,
    source_records: dict[str, dict[str, Any]],
    contract: dict[str, Any],
) -> dict[str, Any]:
    validated_contract = _validated_contract(contract)
    contract_hash = hashlib.sha256(
        _canonical_json(validated_contract)
    ).hexdigest()
    exclusions_by_root: dict[str, list[dict[str, str]]] = {}
    for exclusion in validated_contract["exclusions"]:
        exclusions_by_root.setdefault(exclusion["root_id"], []).append(
            exclusion
        )

    entries: list[dict[str, Any]] = []
    scope_file_count = 0
    excluded_manifest_file_count = 0
    remaining_limit = int(validated_contract["max_objects"])
    for root_spec in validated_contract["enumeration_roots"]:
        root_entries, root_file_count, root_excluded_count = _scan_root(
            source_root,
            root_spec,
            exclusions_by_root.get(root_spec["root_id"], []),
            source_records,
            max_objects=remaining_limit,
        )
        entries.extend(root_entries)
        remaining_limit -= len(root_entries)
        scope_file_count += root_file_count
        excluded_manifest_file_count += root_excluded_count
    entries.sort(
        key=lambda item: (
            item["discovery_locator"].casefold(),
            item["discovery_locator"],
        )
    )
    for entry in entries:
        entry["discovery_occurrence_id"] = _discovery_occurrence_id(
            source_root.name,
            validated_contract["contract_version"],
            entry["discovery_locator"],
        )
    disposition_counts = {
        disposition: sum(
            entry["disposition"] == disposition for entry in entries
        )
        for disposition in _DISPOSITIONS
    }
    classification_counts = {
        classification: sum(
            entry["classification"] == classification for entry in entries
        )
        for classification in _CLASSIFICATIONS
    }
    candidate_file_count = disposition_counts["candidate_in_scope"]
    if (
        candidate_file_count + excluded_manifest_file_count
        != scope_file_count
    ):
        raise DiscoveryInventoryError(
            "discovery_coverage_not_closed",
            "Discovery 文件候选分母未闭合",
        )
    return {
        "schema_version": 1,
        "artifact_kind": "synthetic_file_topology_inventory",
        "evidence_scope": _EVIDENCE_SCOPE,
        "evidence_kind": "manifest_bound_metadata_only",
        "semantic_interpretation": "none",
        "source_artifact_id": source_root.name,
        "source_manifest_sha256": source_manifest_sha256,
        "source_schema_fingerprint_sha256": validated_contract[
            "source_schema_fingerprint_sha256"
        ],
        "discovery_contract_version": validated_contract[
            "contract_version"
        ],
        "discovery_contract_sha256": contract_hash,
        "locator_syntax": _LOCATOR_SYNTAX,
        "enumerator_version": _ENUMERATOR_VERSION,
        "directory_coverage": _DIRECTORY_COVERAGE,
        "source_payload_file_count": len(source_records),
        "scope_manifest_file_count": scope_file_count,
        "outside_scope_file_count": len(source_records) - scope_file_count,
        "candidate_file_count": candidate_file_count,
        "excluded_manifest_file_count": excluded_manifest_file_count,
        "topology_directory_count": sum(
            entry["entry_kind"] == "directory" for entry in entries
        ),
        "entry_count": len(entries),
        "disposition_counts": disposition_counts,
        "classification_counts": classification_counts,
        "entries": entries,
    }


def build_synthetic_file_topology_inventory(
    source_artifact: Path,
    contract: dict[str, Any],
) -> dict[str, Any]:
    validated_contract = _validated_contract(contract)
    source_candidate = Path(source_artifact)
    _validate_synthetic_source_id(source_candidate.name)
    try:
        source_root, source_manifest_sha256, source_records = (
            _verify_manifest_artifact(source_candidate)
        )
    except ArtifactVerificationError as exc:
        raise DiscoveryInventoryError(
            "synthetic_source_artifact_invalid",
            "synthetic fixture 未通过 Manifest/COMPLETE 验证",
        ) from exc
    _validate_synthetic_source_id(source_root.name)
    _verify_canonical_control_files(
        source_root,
        source_manifest_sha256,
    )
    inventory = _build_inventory_from_verified_source(
        source_root,
        source_manifest_sha256,
        source_records,
        validated_contract,
    )
    _validated_inventory(inventory)
    try:
        final_root, final_hash, final_records = _verify_manifest_artifact(
            source_root
        )
    except ArtifactVerificationError as exc:
        raise DiscoveryInventoryError(
            "synthetic_source_changed",
            "synthetic fixture 在枚举期间发生变化",
        ) from exc
    if (
        final_root != source_root
        or final_hash != source_manifest_sha256
        or final_records != source_records
    ):
        raise DiscoveryInventoryError(
            "synthetic_source_changed",
            "synthetic fixture 在枚举期间发生变化",
        )
    _verify_canonical_control_files(final_root, final_hash)
    return inventory


def _write_json(path: Path, value: object) -> bytes:
    encoded = _canonical_json(value)
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("xb") as output:
        output.write(encoded)
        output.flush()
        os.fsync(output.fileno())
    os.replace(temporary, path)
    return encoded


def _verify_canonical_control_files(
    artifact: Path,
    expected_manifest_sha256: str,
) -> None:
    manifest_path = artifact / "manifest.json"
    complete_path = artifact / "COMPLETE"
    try:
        if (
            is_reparse_point(manifest_path)
            or is_reparse_point(complete_path)
            or not stat.S_ISREG(manifest_path.lstat().st_mode)
            or not stat.S_ISREG(complete_path.lstat().st_mode)
        ):
            raise OSError("control file is not regular")
        manifest_bytes = manifest_path.read_bytes()
        complete_bytes = complete_path.read_bytes()
    except OSError as exc:
        raise DiscoveryInventoryError(
            "artifact_control_invalid",
            "artifact 控制文件边界无效",
        ) from exc
    manifest = _parse_canonical_json_bytes(
        manifest_bytes,
        code="artifact_manifest_not_canonical",
        public_message="artifact Manifest 不是确定性 JSON",
    )
    complete = _parse_canonical_json_bytes(
        complete_bytes,
        code="artifact_complete_not_canonical",
        public_message="artifact COMPLETE 不是确定性 JSON",
    )
    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
    if (
        manifest_sha256 != expected_manifest_sha256
        or complete
        != {
            "schema_version": 1,
            "manifest_sha256": expected_manifest_sha256,
        }
        or not isinstance(manifest, dict)
    ):
        raise DiscoveryInventoryError(
            "artifact_control_binding_invalid",
            "artifact 控制文件绑定无效",
        )


def publish_synthetic_file_topology_inventory(
    source_artifact: Path,
    derived_root: Path,
    contract: dict[str, Any],
) -> Path:
    validated_contract = _validated_contract(contract)
    inventory = build_synthetic_file_topology_inventory(
        source_artifact,
        validated_contract,
    )
    contract_hash = str(inventory["discovery_contract_sha256"])
    artifact_id = _discovery_artifact_id(
        str(inventory["source_artifact_id"]),
        str(inventory["source_manifest_sha256"]),
        str(validated_contract["contract_version"]),
        contract_hash,
    )
    if (
        not _TOKEN.fullmatch(validated_contract["contract_version"])
        or len(artifact_id) > 180
        or artifact_id.rstrip(" .") != artifact_id
        or PureWindowsPath(artifact_id).is_reserved()
    ):
        raise DiscoveryInventoryError(
            "discovery_artifact_id_invalid",
            "Discovery artifact ID 无效",
        )

    source = _resolve_safe_path(
        Path(source_artifact),
        code="synthetic_source_artifact_invalid",
        public_message="synthetic fixture 路径边界无效",
    )
    raw_derived = _ensure_no_reparse_components(
        Path(derived_root),
        code="derived_root_unsafe",
        public_message="Discovery derived 根目录不安全",
    )
    if raw_derived == source or raw_derived.is_relative_to(source):
        raise DiscoveryInventoryError(
            "derived_root_overlaps_source",
            "Discovery 输出不能位于来源 artifact 内",
        )
    raw_derived.mkdir(parents=True, exist_ok=True)
    derived = _resolve_safe_path(
        raw_derived,
        code="derived_root_unsafe",
        public_message="Discovery derived 根目录不安全",
    )
    if not derived.is_dir():
        raise DiscoveryInventoryError(
            "derived_root_unsafe",
            "Discovery derived 根目录不安全",
        )
    if derived == source or derived.is_relative_to(source):
        raise DiscoveryInventoryError(
            "derived_root_overlaps_source",
            "Discovery 输出不能位于来源 artifact 内",
        )
    destination = derived / artifact_id
    if os.path.lexists(destination):
        raise DiscoveryInventoryError(
            "discovery_inventory_exists",
            "该 synthetic fixture 的 Discovery Inventory 已存在",
        )

    staging = derived / f".staging-{artifact_id}-{uuid.uuid4().hex[:8]}"
    staging.mkdir()
    staging = _resolve_safe_path(
        staging,
        code="discovery_staging_unsafe",
        public_message="Discovery staging 路径边界无效",
    )
    if staging.parent != derived:
        raise DiscoveryInventoryError(
            "discovery_staging_unsafe",
            "Discovery staging 越过 derived 根目录",
        )
    _write_json(staging / "discovery-contract.json", validated_contract)
    _write_json(staging / "file-topology-inventory.json", inventory)
    manifest = build_manifest(staging)
    manifest_bytes = _write_json(staging / "manifest.json", manifest)
    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
    try:
        _verify_staging(staging, manifest_bytes)
    except CaptureError as exc:
        raise DiscoveryInventoryError(
            "discovery_staging_verification_failed",
            "Discovery Inventory staging 完整性校验失败",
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
        except OSError as cleanup_exc:
            raise DiscoveryInventoryError(
                "discovery_publish_cleanup_failed",
                "Discovery 发布冲突且无法撤销 staging COMPLETE",
            ) from cleanup_exc
        raise DiscoveryInventoryError(
            "discovery_inventory_exists",
            "Discovery 发布目标在构建期间出现",
        )
    try:
        os.replace(staging, destination)
    except OSError as exc:
        complete = staging / "COMPLETE"
        try:
            complete.unlink(missing_ok=True)
        except OSError as cleanup_exc:
            raise DiscoveryInventoryError(
                "discovery_publish_cleanup_failed",
                "Discovery 发布失败且无法撤销 staging COMPLETE",
            ) from cleanup_exc
        raise DiscoveryInventoryError(
            "discovery_publish_failed",
            "Discovery Inventory 目录原子发布失败",
        ) from exc
    return destination


def _read_manifest_bound_json(
    path: Path,
    manifest_record: dict[str, Any],
    *,
    code: str,
    public_message: str,
) -> tuple[Any, bytes]:
    target = _resolve_safe_path(
        path,
        code=code,
        public_message=public_message,
    )
    try:
        if not stat.S_ISREG(target.lstat().st_mode):
            raise OSError("artifact report is not a regular file")
        with target.open("rb") as source:
            before = os.fstat(source.fileno())
            raw = source.read()
            after_handle = os.fstat(source.fileno())
        after_path = target.lstat()
    except OSError as exc:
        raise DiscoveryInventoryError(code, public_message) from exc
    before_identity = (before.st_size, before.st_mtime_ns, before.st_ino)
    if (
        before_identity
        != (after_handle.st_size, after_handle.st_mtime_ns, after_handle.st_ino)
        or before_identity
        != (after_path.st_size, after_path.st_mtime_ns, after_path.st_ino)
        or before.st_size != manifest_record.get("size")
        or before.st_mtime_ns != manifest_record.get("mtime_ns")
        or hashlib.sha256(raw).hexdigest() != manifest_record.get("sha256")
    ):
        raise DiscoveryInventoryError(code, public_message)

    return (
        _parse_canonical_json_bytes(
            raw,
            code=code,
            public_message=public_message,
        ),
        raw,
    )


def _validated_inventory(inventory: Any) -> dict[str, Any]:
    if not isinstance(inventory, dict) or set(inventory) != _INVENTORY_KEYS:
        raise DiscoveryInventoryError(
            "discovery_inventory_contract_invalid",
            "Discovery Inventory 字段无效",
        )
    try:
        if (
            type(inventory.get("schema_version")) is not int
            or inventory["schema_version"] != 1
            or inventory.get("artifact_kind")
            != "synthetic_file_topology_inventory"
            or inventory.get("evidence_scope") != _EVIDENCE_SCOPE
            or inventory.get("evidence_kind")
            != "manifest_bound_metadata_only"
            or inventory.get("semantic_interpretation") != "none"
            or inventory.get("locator_syntax") != _LOCATOR_SYNTAX
            or inventory.get("enumerator_version") != _ENUMERATOR_VERSION
            or inventory.get("directory_coverage") != _DIRECTORY_COVERAGE
        ):
            raise ValueError("inventory header is invalid")
        _validate_synthetic_source_id(
            str(inventory.get("source_artifact_id", ""))
        )
        for field in (
            "source_manifest_sha256",
            "source_schema_fingerprint_sha256",
            "discovery_contract_sha256",
        ):
            value = inventory.get(field)
            if not isinstance(value, str) or not _SHA256.fullmatch(value):
                raise ValueError(f"{field} is invalid")
        _safe_token(
            inventory.get("discovery_contract_version"),
            field="discovery_contract_version",
        )
        numeric_fields = (
            "source_payload_file_count",
            "scope_manifest_file_count",
            "outside_scope_file_count",
            "candidate_file_count",
            "excluded_manifest_file_count",
            "topology_directory_count",
            "entry_count",
        )
        for field in numeric_fields:
            if type(inventory.get(field)) is not int or inventory[field] < 0:
                raise ValueError(f"{field} is invalid")
        counts = inventory.get("disposition_counts")
        if (
            not isinstance(counts, dict)
            or set(counts) != set(_DISPOSITIONS)
            or any(type(counts[key]) is not int or counts[key] < 0 for key in counts)
        ):
            raise ValueError("disposition counts are invalid")
        classification_counts = inventory.get("classification_counts")
        if (
            not isinstance(classification_counts, dict)
            or set(classification_counts) != set(_CLASSIFICATIONS)
            or any(
                type(classification_counts[key]) is not int
                or classification_counts[key] < 0
                for key in classification_counts
            )
        ):
            raise ValueError("classification counts are invalid")
        entries = inventory.get("entries")
        if not isinstance(entries, list):
            raise ValueError("entries are invalid")
        seen: set[str] = set()
        occurrence_ids: set[str] = set()
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) != _ENTRY_KEYS:
                raise ValueError("entry fields are invalid")
            root_id = _safe_token(entry.get("root_id"), field="root_id")
            relative_path = _safe_relative_path(
                entry.get("relative_path"),
                allow_dot=True,
            )
            candidate_family = _safe_token(
                entry.get("candidate_family"),
                field="candidate_family",
            )
            disposition = entry.get("disposition")
            entry_kind = entry.get("entry_kind")
            classification = entry.get("classification")
            rule_ref = entry.get("rule_ref")
            if disposition not in _DISPOSITIONS:
                raise ValueError("entry disposition is invalid")
            if classification not in _CLASSIFICATIONS:
                raise ValueError("entry classification is invalid")
            if entry_kind not in {"absent", "directory", "file"}:
                raise ValueError("entry kind is invalid")
            locator = f"{root_id}:{relative_path}"
            if entry.get("discovery_locator") != locator:
                raise ValueError("entry locator is invalid")
            occurrence_id = entry.get("discovery_occurrence_id")
            expected_occurrence_id = _discovery_occurrence_id(
                inventory["source_artifact_id"],
                inventory["discovery_contract_version"],
                locator,
            )
            if (
                occurrence_id != expected_occurrence_id
                or occurrence_id in occurrence_ids
            ):
                raise ValueError("entry occurrence id is invalid")
            occurrence_ids.add(occurrence_id)
            folded = locator.casefold()
            if folded in seen:
                raise ValueError("entry locator collision")
            seen.add(folded)
            size = entry.get("size")
            sha256 = entry.get("sha256")
            covered_count = entry.get("covered_file_count")
            covered_size = entry.get("covered_total_size")
            if (
                type(covered_count) is not int
                or covered_count < 0
                or type(covered_size) is not int
                or covered_size < 0
            ):
                raise ValueError("entry coverage is invalid")
            if entry_kind == "file":
                if (
                    type(size) is not int
                    or size < 0
                    or not isinstance(sha256, str)
                    or not _SHA256.fullmatch(sha256)
                ):
                    raise ValueError("file evidence is invalid")
            elif size is not None or sha256 is not None:
                raise ValueError("non-file evidence is invalid")
            if disposition == "candidate_in_scope" and (
                entry_kind != "file"
                or covered_count != 1
                or covered_size != size
                or classification != "unknown"
                or rule_ref is not None
            ):
                raise ValueError("candidate disposition is invalid")
            if disposition == "topology_only" and (
                entry_kind != "directory"
                or covered_count != 0
                or covered_size != 0
                or classification != "not_evaluated"
                or rule_ref is not None
            ):
                raise ValueError("topology disposition is invalid")
            if disposition == "excluded_path_absent" and (
                entry_kind != "absent"
                or covered_count != 0
                or covered_size != 0
                or classification != "not_evaluated"
            ):
                raise ValueError("absent exclusion disposition is invalid")
            if disposition in {
                "excluded_by_contract",
                "excluded_path_absent",
            }:
                _safe_token(rule_ref, field="rule_ref")
            if disposition == "excluded_by_contract" and (
                entry_kind == "absent"
                or classification != "not_evaluated"
            ):
                raise ValueError("matched exclusion disposition is invalid")
            if not candidate_family:
                raise ValueError("candidate family is invalid")
        if entries != sorted(
            entries,
            key=lambda item: (
                item["discovery_locator"].casefold(),
                item["discovery_locator"],
            ),
        ):
            raise ValueError("entries are not canonical")
        recomputed_counts = {
            disposition: sum(
                entry["disposition"] == disposition for entry in entries
            )
            for disposition in _DISPOSITIONS
        }
        if counts != recomputed_counts:
            raise ValueError("disposition counts do not close")
        recomputed_classification_counts = {
            classification: sum(
                entry["classification"] == classification
                for entry in entries
            )
            for classification in _CLASSIFICATIONS
        }
        if classification_counts != recomputed_classification_counts:
            raise ValueError("classification counts do not close")
        if (
            inventory["entry_count"] != len(entries)
            or inventory["candidate_file_count"]
            != counts["candidate_in_scope"]
            or inventory["topology_directory_count"]
            != sum(entry["entry_kind"] == "directory" for entry in entries)
            or inventory["scope_manifest_file_count"]
            != inventory["candidate_file_count"]
            + inventory["excluded_manifest_file_count"]
            or inventory["source_payload_file_count"]
            != inventory["scope_manifest_file_count"]
            + inventory["outside_scope_file_count"]
            or inventory["excluded_manifest_file_count"]
            != sum(
                entry["covered_file_count"]
                for entry in entries
                if entry["disposition"] == "excluded_by_contract"
            )
        ):
            raise ValueError("inventory totals do not close")
    except (TypeError, ValueError) as exc:
        raise DiscoveryInventoryError(
            "discovery_inventory_contract_invalid",
            "Discovery Inventory 内容或计数未闭合",
        ) from exc
    return inventory


def verify_synthetic_file_topology_inventory(
    artifact: Path,
    source_artifact: Path,
    *,
    expected_contract_sha256: str,
    expected_source_manifest_sha256: str,
) -> dict[str, Any]:
    if (
        not isinstance(expected_contract_sha256, str)
        or not _SHA256.fullmatch(expected_contract_sha256)
        or not isinstance(expected_source_manifest_sha256, str)
        or not _SHA256.fullmatch(expected_source_manifest_sha256)
    ):
        raise DiscoveryInventoryError(
            "discovery_expected_binding_invalid",
            "Discovery verifier 的 expected binding 无效",
        )
    try:
        root, manifest_sha256, manifest_records = _verify_manifest_artifact(
            artifact
        )
    except ArtifactVerificationError as exc:
        raise DiscoveryInventoryError(
            "discovery_artifact_invalid",
            "Discovery Inventory 发布物完整性复核失败",
        ) from exc
    _verify_canonical_control_files(root, manifest_sha256)
    expected_files = {
        "discovery-contract.json",
        "file-topology-inventory.json",
    }
    if set(manifest_records) != expected_files:
        raise DiscoveryInventoryError(
            "discovery_artifact_scope_invalid",
            "Discovery Inventory Manifest 覆盖范围无效",
        )
    contract, contract_bytes = _read_manifest_bound_json(
        root / "discovery-contract.json",
        manifest_records["discovery-contract.json"],
        code="discovery_contract_artifact_invalid",
        public_message="Discovery Contract 无法稳定读取",
    )
    inventory, inventory_bytes = _read_manifest_bound_json(
        root / "file-topology-inventory.json",
        manifest_records["file-topology-inventory.json"],
        code="discovery_inventory_artifact_invalid",
        public_message="Discovery Inventory 无法稳定读取",
    )
    validated_contract = _validated_contract(contract)
    validated_inventory = _validated_inventory(inventory)
    if (
        contract_bytes != _canonical_json(validated_contract)
        or inventory_bytes != _canonical_json(validated_inventory)
    ):
        raise DiscoveryInventoryError(
            "discovery_artifact_not_canonical",
            "Discovery artifact JSON 不是确定性编码",
        )
    contract_hash = hashlib.sha256(contract_bytes).hexdigest()
    if (
        contract_hash != expected_contract_sha256
        or validated_inventory["discovery_contract_sha256"] != contract_hash
        or validated_inventory["discovery_contract_version"]
        != validated_contract["contract_version"]
        or validated_inventory["source_schema_fingerprint_sha256"]
        != validated_contract["source_schema_fingerprint_sha256"]
    ):
        raise DiscoveryInventoryError(
            "discovery_contract_binding_invalid",
            "Discovery Inventory 未绑定 exact Contract",
        )
    if (
        validated_inventory["source_manifest_sha256"]
        != expected_source_manifest_sha256
    ):
        raise DiscoveryInventoryError(
            "discovery_source_binding_invalid",
            "Discovery Inventory 未绑定 expected source Manifest",
        )
    expected_artifact_id = _discovery_artifact_id(
        str(validated_inventory["source_artifact_id"]),
        str(validated_inventory["source_manifest_sha256"]),
        str(validated_contract["contract_version"]),
        contract_hash,
    )
    if root.name != expected_artifact_id:
        raise DiscoveryInventoryError(
            "discovery_artifact_identity_invalid",
            "Discovery artifact 目录名与 exact binding 不一致",
        )

    expected_inventory = build_synthetic_file_topology_inventory(
        source_artifact,
        validated_contract,
    )
    if validated_inventory != expected_inventory:
        raise DiscoveryInventoryError(
            "discovery_source_binding_invalid",
            "Discovery Inventory 与 synthetic fixture 不一致",
        )
    try:
        final_root, final_manifest_sha256, final_manifest_records = (
            _verify_manifest_artifact(root)
        )
    except ArtifactVerificationError as exc:
        raise DiscoveryInventoryError(
            "discovery_artifact_changed",
            "Discovery Inventory 在验证期间发生变化",
        ) from exc
    if (
        final_root != root
        or final_manifest_sha256 != manifest_sha256
        or final_manifest_records != manifest_records
    ):
        raise DiscoveryInventoryError(
            "discovery_artifact_changed",
            "Discovery Inventory 在验证期间发生变化",
        )
    _verify_canonical_control_files(
        final_root,
        final_manifest_sha256,
    )
    return {
        "artifact_kind": "synthetic-file-topology-inventory",
        "artifact_id": root.name,
        "manifest_sha256": manifest_sha256,
        "source_artifact_id": validated_inventory["source_artifact_id"],
        "source_manifest_sha256": validated_inventory[
            "source_manifest_sha256"
        ],
        "discovery_contract_version": validated_contract[
            "contract_version"
        ],
        "discovery_contract_sha256": contract_hash,
        "entry_count": validated_inventory["entry_count"],
        "candidate_file_count": validated_inventory[
            "candidate_file_count"
        ],
        "excluded_manifest_file_count": validated_inventory[
            "excluded_manifest_file_count"
        ],
        "semantic_interpretation": "none",
        "evidence_scope": _EVIDENCE_SCOPE,
    }

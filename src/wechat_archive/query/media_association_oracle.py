from __future__ import annotations

import hashlib
import os
import re
import shutil
import sqlite3
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

from wechat_archive.analysis.real_artifact import (
    RealDiscoveryError,
    build_and_verify_staging_manifest,
    canonical_json,
    prepare_derived_root,
    publish_staging_directory,
    read_manifest_bound_canonical_json,
    validate_commit,
    validate_sha256,
    validate_token,
    verify_staging_manifest,
    write_json,
)
from wechat_archive.query.archive_version import (
    DEFAULT_IO_RATE_LIMIT_BPS,
    _OperationLock,
    _control_only_artifact,
    _sqlite_uri,
)
from wechat_archive.query.media_link_projection import (
    _copy_sources,
    _read_projection,
    _source_context,
)
from wechat_archive.query.navigator import prepare_local_query_cache


ORACLE_CONTRACT = "snapshot-local-media-association-oracle-v1"
ORACLE_VERIFIER_VERSION = "snapshot-local-media-association-oracle-verifier-v1"
TOKEN = re.compile(r"(?<![0-9A-Fa-f])([0-9A-Fa-f]{32})(?![0-9A-Fa-f])")


def _fail(code: str, message: str) -> None:
    raise RealDiscoveryError(code, message)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _tokens(value: object) -> set[str]:
    if value is None:
        return set()
    if isinstance(value, bytes):
        text = value.decode("latin-1")
    elif isinstance(value, str):
        text = value
    else:
        return set()
    return {match.lower() for match in TOKEN.findall(text)}


def _open_readonly(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(_sqlite_uri(path), uri=True)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA query_only=ON")
    return connection


def _commitment(rows: Iterable[tuple[object, ...]]) -> str:
    digest = hashlib.sha256()
    for row in rows:
        digest.update(canonical_json(list(row)))
        digest.update(b"\n")
    return digest.hexdigest()


def calculate_media_association_oracle(
    *,
    semantic_database: Path,
    message_resource_database: Path,
    hardlink_database: Path,
    snapshot_records: Iterable[dict[str, Any]],
) -> dict[str, Any]:
    """Return aggregate-only evidence; no locator, filename, path, or message ID."""
    snapshot_by_name: dict[str, list[tuple[str, int]]] = defaultdict(list)
    snapshot_stem_count: Counter[str] = Counter()
    snapshot_image_file_count = 0
    snapshot_image_bytes = 0
    for record in snapshot_records:
        path = str(record["path"])
        parts = tuple(part.casefold() for part in PurePosixPath(path).parts)
        if (
            not path.casefold().endswith(".dat")
            or "msg" not in parts
            or "attach" not in parts
            or "img" not in parts
        ):
            continue
        name = PurePosixPath(path).name.casefold()
        path_digest = hashlib.sha256(path.encode("utf-8")).hexdigest()
        size = int(record["size"])
        snapshot_by_name[name].append((path_digest, size))
        snapshot_stem_count[PurePosixPath(name).stem] += 1
        snapshot_image_file_count += 1
        snapshot_image_bytes += size

    resources = _open_readonly(message_resource_database)
    hardlinks = _open_readonly(hardlink_database)
    semantic = _open_readonly(semantic_database)
    try:
        hardlink_by_stem: dict[str, list[dict[str, Any]]] = defaultdict(list)
        hardlink_rows = 0
        hardlink_md5_valid = 0
        hardlink_md5_equals_stem = 0
        for row in hardlinks.execute(
            """
            SELECT file_name,type,md5,file_size,modify_time,dir1,dir2
            FROM image_hardlink_info_v4
            """
        ):
            hardlink_rows += 1
            file_name = row["file_name"]
            if not isinstance(file_name, str):
                continue
            pure = PurePosixPath(file_name)
            if (
                len(pure.parts) != 1
                or file_name in {"", ".", ".."}
                or "\\" in file_name
            ):
                _fail(
                    "media_oracle_hardlink_path_unsafe",
                    "WP-21-R4 hardlink filename 路径不安全",
                )
            stem = pure.stem.casefold()
            md5_tokens = _tokens(row["md5"])
            if len(md5_tokens) == 1:
                hardlink_md5_valid += 1
                if stem in md5_tokens:
                    hardlink_md5_equals_stem += 1
            hardlink_by_stem[stem].append(
                {
                    "name": file_name.casefold(),
                    "type": row["type"],
                    "md5_matches_stem": stem in md5_tokens,
                    "size": row["file_size"],
                }
            )

        info_tokens: dict[int, set[str]] = {}
        for message_id, packed_info in resources.execute(
            "SELECT message_id,packed_info FROM MessageResourceInfo"
        ):
            info_tokens[int(message_id)] = _tokens(packed_info)

        details: dict[int, list[dict[str, Any]]] = defaultdict(list)
        detail_rows = 0
        for row in resources.execute(
            """
            SELECT message_id,resource_id,type,size,data_index,packed_info
            FROM MessageResourceDetail
            """
        ):
            detail_rows += 1
            if row["message_id"] is None:
                continue
            details[int(row["message_id"])].append(
                {
                    "resource_id": row["resource_id"],
                    "type": row["type"],
                    "size": row["size"],
                    "data_index_tokens": _tokens(row["data_index"]),
                    "packed_tokens": _tokens(row["packed_info"]),
                }
            )

        def resolve_token(token: str) -> list[dict[str, Any]]:
            resolved: list[dict[str, Any]] = []
            for hardlink in hardlink_by_stem.get(token, []):
                for path_digest, snapshot_size in snapshot_by_name.get(
                    str(hardlink["name"]), []
                ):
                    resolved.append(
                        {
                            "path_digest": path_digest,
                            "snapshot_size": snapshot_size,
                            "hardlink_size": hardlink["size"],
                            "hardlink_md5_matches": hardlink[
                                "md5_matches_stem"
                            ],
                        }
                    )
            return resolved

        counts: Counter[str] = Counter()
        eligible_rows: list[tuple[object, ...]] = []
        all_rows: list[tuple[object, ...]] = []
        rows = semantic.execute(
            """
            SELECT l.snapshot_local_message_id,l.resource_occurrence_id,
                   r.message_id
            FROM message_resource_links l
            JOIN resource_messages r
              ON r.occurrence_id=l.resource_occurrence_id
            ORDER BY l.snapshot_local_message_id,l.resource_occurrence_id
            """
        )
        for semantic_message_id, occurrence_id, resource_message_id in rows:
            counts["resource_link_count"] += 1
            numeric_id = (
                int(resource_message_id)
                if resource_message_id is not None
                else None
            )
            info = (
                info_tokens.get(numeric_id, set())
                if numeric_id is not None
                else set()
            )
            detail_group = (
                details.get(numeric_id, [])
                if numeric_id is not None
                else []
            )
            if detail_group:
                counts["detail_present_link_count"] += 1
            if len(info) == 1:
                counts["info_single_token_link_count"] += 1
            elif len(info) > 1:
                counts["info_multi_token_link_count"] += 1
            else:
                counts["info_no_token_link_count"] += 1

            info_targets: set[str] = set()
            if len(info) == 1:
                token = next(iter(info))
                hardlink_matches = hardlink_by_stem.get(token, [])
                if not hardlink_matches:
                    counts["r3_candidate_missing_recomputed_count"] += 1
                elif len(hardlink_matches) > 1:
                    counts["r3_ambiguous_recomputed_count"] += 1
                else:
                    snapshot_matches = snapshot_by_name.get(
                        str(hardlink_matches[0]["name"]), []
                    )
                    info_targets = {
                        item[0] for item in snapshot_matches
                    }
                    if len(snapshot_matches) == 1:
                        counts["r3_exact_recomputed_count"] += 1
                    elif len(snapshot_matches) > 1:
                        counts["r3_ambiguous_recomputed_count"] += 1
                    else:
                        counts["r3_snapshot_missing_recomputed_count"] += 1

            data_tokens = set().union(
                *(detail["data_index_tokens"] for detail in detail_group)
            ) if detail_group else set()
            packed_tokens = set().union(
                *(detail["packed_tokens"] for detail in detail_group)
            ) if detail_group else set()
            if data_tokens:
                counts["detail_data_index_token_link_count"] += 1
            if packed_tokens:
                counts["detail_packed_token_link_count"] += 1
            shared_tokens = data_tokens & packed_tokens
            if shared_tokens:
                counts["detail_dual_field_token_link_count"] += 1

            detail_targets = {
                item["path_digest"]
                for token in data_tokens | packed_tokens
                for item in resolve_token(token)
            }
            if len(detail_targets) == 1:
                counts["detail_unique_snapshot_candidate_count"] += 1
            elif len(detail_targets) > 1:
                counts["detail_ambiguous_snapshot_candidate_count"] += 1

            dual_targets: dict[str, list[dict[str, Any]]] = defaultdict(list)
            for detail in detail_group:
                for token in (
                    detail["data_index_tokens"] & detail["packed_tokens"]
                ):
                    for candidate in resolve_token(token):
                        dual_targets[candidate["path_digest"]].append(
                            {
                                **candidate,
                                "detail_size": detail["size"],
                            }
                        )
            if len(dual_targets) == 1:
                counts["dual_field_unique_candidate_count"] += 1
                target, candidate_rows = next(iter(dual_targets.items()))
                md5_axis = all(
                    item["hardlink_md5_matches"] for item in candidate_rows
                )
                exact_sizes = [
                    item
                    for item in candidate_rows
                    if type(item["detail_size"]) is int
                    and type(item["hardlink_size"]) is int
                    and item["detail_size"] == item["hardlink_size"]
                    and item["hardlink_size"] == item["snapshot_size"]
                ]
                if md5_axis:
                    counts["dual_field_plus_md5_unique_count"] += 1
                if exact_sizes:
                    counts["dual_field_plus_exact_size_unique_count"] += 1
                if md5_axis and exact_sizes:
                    counts["promotion_eligible_count"] += 1
                    eligible_rows.append(
                        (semantic_message_id, occurrence_id, target)
                    )
            elif len(dual_targets) > 1:
                counts["dual_field_ambiguous_candidate_count"] += 1

            all_rows.append(
                (
                    semantic_message_id,
                    occurrence_id,
                    len(info_targets),
                    len(detail_targets),
                    len(dual_targets),
                )
            )

        count_keys = (
            "resource_link_count",
            "detail_present_link_count",
            "info_single_token_link_count",
            "info_multi_token_link_count",
            "info_no_token_link_count",
            "r3_exact_recomputed_count",
            "r3_ambiguous_recomputed_count",
            "r3_candidate_missing_recomputed_count",
            "r3_snapshot_missing_recomputed_count",
            "detail_data_index_token_link_count",
            "detail_packed_token_link_count",
            "detail_dual_field_token_link_count",
            "detail_unique_snapshot_candidate_count",
            "detail_ambiguous_snapshot_candidate_count",
            "dual_field_unique_candidate_count",
            "dual_field_ambiguous_candidate_count",
            "dual_field_plus_md5_unique_count",
            "dual_field_plus_exact_size_unique_count",
            "promotion_eligible_count",
        )
        return {
            "schema_version": 1,
            "oracle_contract": ORACLE_CONTRACT,
            "media_payload_read": False,
            "semantic_interpretation": "none",
            "snapshot_image_file_count": snapshot_image_file_count,
            "snapshot_image_bytes": snapshot_image_bytes,
            "snapshot_unique_basename_count": sum(
                len(values) == 1 for values in snapshot_by_name.values()
            ),
            "snapshot_casefold_basename_collision_count": sum(
                len(values) > 1 for values in snapshot_by_name.values()
            ),
            "snapshot_stem_collision_count": sum(
                value > 1 for value in snapshot_stem_count.values()
            ),
            "hardlink_row_count": hardlink_rows,
            "hardlink_md5_valid_count": hardlink_md5_valid,
            "hardlink_md5_equals_stem_count": hardlink_md5_equals_stem,
            "resource_detail_row_count": detail_rows,
            **{key: counts[key] for key in count_keys},
            "eligible_mapping_commitment_sha256": _commitment(eligible_rows),
            "link_topology_commitment_sha256": _commitment(all_rows),
        }
    finally:
        semantic.close()
        hardlinks.close()
        resources.close()


def _artifact_id(bindings: dict[str, Any]) -> str:
    return (
        "media-association-oracle-"
        + hashlib.sha256(canonical_json(bindings)).hexdigest()[:32]
    )


def create_media_association_oracle(
    *,
    input_lock: Path,
    semantic_artifact: Path,
    expected_semantic_manifest_sha256: str,
    baseline_projection: Path,
    expected_baseline_manifest_sha256: str,
    materializations_root: Path,
    snapshots_root: Path,
    output_root: Path,
    staging_root: Path,
    local_scratch_root: Path,
    semantic_runtime_root: Path,
    runtime_root: Path,
    code_commit: str,
    operation_id: str,
    io_rate_limit_bps: int | None = DEFAULT_IO_RATE_LIMIT_BPS,
) -> Path:
    try:
        validate_commit(code_commit, field="code_commit")
        validate_token(operation_id, field="operation_id")
        validate_sha256(expected_baseline_manifest_sha256, field="baseline")
    except ValueError as exc:
        raise RealDiscoveryError(
            "media_oracle_binding_invalid",
            "WP-21-R4 operation binding 无效",
        ) from exc
    context = _source_context(
        input_lock=input_lock,
        semantic_artifact=semantic_artifact,
        materializations_root=materializations_root,
        snapshots_root=snapshots_root,
        expected_semantic_manifest_sha256=expected_semantic_manifest_sha256,
        semantic_runtime_root=semantic_runtime_root,
    )
    baseline_root, baseline_manifest, _records, baseline, _contract = (
        _read_projection(baseline_projection)
    )
    if (
        baseline_manifest != expected_baseline_manifest_sha256
        or baseline.get("archive_version_id") != context["semantic"].name
        or baseline.get("archive_version_manifest_sha256")
        != context["semantic_manifest_sha256"]
    ):
        _fail(
            "media_oracle_baseline_invalid",
            "WP-21-R4 R3 baseline 绑定错误",
        )
    bindings = {
        "oracle_contract": ORACLE_CONTRACT,
        "input_lock_id": context["input_lock"].name,
        "input_lock_manifest_sha256": context["input_lock_manifest_sha256"],
        "snapshot_id": context["snapshot_id"],
        "snapshot_manifest_sha256": context["snapshot_manifest_sha256"],
        "materialization_manifest_sha256": context[
            "materialization_manifest_sha256"
        ],
        "archive_version_id": context["semantic"].name,
        "archive_version_manifest_sha256": context[
            "semantic_manifest_sha256"
        ],
        "baseline_projection_id": baseline_root.name,
        "baseline_projection_manifest_sha256": baseline_manifest,
        "code_commit": code_commit,
    }
    artifact_id = _artifact_id(bindings)
    forbidden = (
        context["input_lock"],
        context["snapshot"],
        context["materialization"],
        context["semantic"],
        baseline_root,
    )
    derived = prepare_derived_root(output_root, forbidden_roots=forbidden)
    staging_parent = prepare_derived_root(staging_root, forbidden_roots=forbidden)
    scratch_parent = prepare_derived_root(
        local_scratch_root, forbidden_roots=forbidden
    )
    staging = staging_parent / operation_id
    scratch = scratch_parent / operation_id
    destination = derived / artifact_id
    if any(os.path.lexists(path) for path in (staging, scratch, destination)):
        _fail("media_oracle_conflict", "WP-21-R4 operation 或目标已存在")
    runtime = Path(runtime_root)
    runtime.mkdir(parents=True, exist_ok=True)
    with _OperationLock(runtime / "media-association-oracle.lock"):
        staging.mkdir()
        scratch.mkdir()
        try:
            _copy_sources(context, scratch / "sources", rate_limit_bps=io_rate_limit_bps)
            semantic_cache = prepare_local_query_cache(
                context["semantic"],
                Path(semantic_runtime_root) / "query-cache",
                rate_limit_bps=io_rate_limit_bps,
            )
            report = calculate_media_association_oracle(
                semantic_database=semantic_cache,
                message_resource_database=scratch / "sources/message_resource.db",
                hardlink_database=scratch / "sources/hardlink.db",
                snapshot_records=context["snapshot_records"],
            )
            if (
                report["resource_link_count"] != baseline["resource_link_count"]
                or report["r3_exact_recomputed_count"]
                != baseline["exact_file_link_count"]
            ):
                _fail(
                    "media_oracle_r3_baseline_mismatch",
                    "WP-21-R4 R3 baseline 复算不闭合",
                )
            payload = {
                "artifact_kind": "media_association_oracle",
                "artifact_id": artifact_id,
                "operation_id": operation_id,
                "created_at": _now(),
                **bindings,
                **report,
                "baseline_exact_file_link_count": baseline[
                    "exact_file_link_count"
                ],
                "exact_promotion_applied": False,
                "active_pointer_modified": False,
            }
            write_json(staging / "oracle-report.json", payload)
            write_json(
                staging / "oracle-contract.json",
                {
                    "schema_version": 1,
                    "oracle_contract": ORACLE_CONTRACT,
                    "aggregate_only": True,
                    "media_payload_read": False,
                    "exact_promotion_applied": False,
                    "active_pointer_modified": False,
                },
            )
            manifest = build_and_verify_staging_manifest(staging)
            verify_staging_manifest(staging, expected_manifest_sha256=manifest)
            published = publish_staging_directory(
                staging, destination, manifest_sha256=manifest
            )
            write_json(
                runtime / f"{operation_id}.status.json",
                {
                    "schema_version": 1,
                    "operation_id": operation_id,
                    "state": "published_pending_independent_verifier",
                    "pid": os.getpid(),
                    "artifact_id": artifact_id,
                    "manifest_sha256": manifest,
                    "code_commit": code_commit,
                },
            )
            return published
        finally:
            shutil.rmtree(scratch, ignore_errors=True)


def verify_media_association_oracle(
    artifact: Path,
    *,
    input_locks_root: Path,
    materializations_root: Path,
    snapshots_root: Path,
    archive_versions_root: Path,
    media_link_projections_root: Path,
    semantic_runtime_root: Path,
    local_scratch_root: Path,
    io_rate_limit_bps: int | None = DEFAULT_IO_RATE_LIMIT_BPS,
) -> dict[str, Any]:
    root, manifest, records = _control_only_artifact(
        artifact,
        code="media_oracle_artifact_invalid",
        public_message="WP-21-R4 oracle 控制文件无效",
    )
    if not {"oracle-report.json", "oracle-contract.json"} <= records.keys():
        _fail(
            "media_oracle_artifact_invalid",
            "WP-21-R4 oracle payload 不闭合",
        )
    report, _ = read_manifest_bound_canonical_json(
        root / "oracle-report.json",
        records["oracle-report.json"],
        code="media_oracle_artifact_invalid",
        public_message="WP-21-R4 oracle report 无效",
    )
    contract, _ = read_manifest_bound_canonical_json(
        root / "oracle-contract.json",
        records["oracle-contract.json"],
        code="media_oracle_artifact_invalid",
        public_message="WP-21-R4 oracle contract 无效",
    )
    if (
        not isinstance(report, dict)
        or report.get("artifact_id") != root.name
        or not isinstance(contract, dict)
        or contract.get("oracle_contract") != ORACLE_CONTRACT
        or contract.get("aggregate_only") is not True
        or report.get("media_payload_read") is not False
    ):
        _fail("media_oracle_artifact_invalid", "WP-21-R4 oracle 绑定无效")
    context = _source_context(
        input_lock=Path(input_locks_root) / report["input_lock_id"],
        semantic_artifact=Path(archive_versions_root)
        / report["archive_version_id"],
        materializations_root=materializations_root,
        snapshots_root=snapshots_root,
        expected_semantic_manifest_sha256=report[
            "archive_version_manifest_sha256"
        ],
        semantic_runtime_root=semantic_runtime_root,
    )
    baseline_root, baseline_manifest, _r, baseline, _c = _read_projection(
        Path(media_link_projections_root) / report["baseline_projection_id"]
    )
    if (
        baseline_manifest != report["baseline_projection_manifest_sha256"]
        or baseline_root.name != report["baseline_projection_id"]
    ):
        _fail("media_oracle_baseline_invalid", "WP-21-R4 baseline 绑定无效")
    scratch_parent = prepare_derived_root(
        local_scratch_root,
        forbidden_roots=(
            root,
            context["snapshot"],
            context["materialization"],
            context["semantic"],
            baseline_root,
        ),
    )
    scratch = scratch_parent / f"verify-{root.name}"
    if os.path.lexists(scratch):
        _fail("media_oracle_verifier_conflict", "WP-21-R4 verifier scratch 已存在")
    scratch.mkdir()
    try:
        _copy_sources(context, scratch / "sources", rate_limit_bps=io_rate_limit_bps)
        semantic_cache = prepare_local_query_cache(
            context["semantic"],
            Path(semantic_runtime_root) / "query-cache",
            rate_limit_bps=io_rate_limit_bps,
        )
        recomputed = calculate_media_association_oracle(
            semantic_database=semantic_cache,
            message_resource_database=scratch / "sources/message_resource.db",
            hardlink_database=scratch / "sources/hardlink.db",
            snapshot_records=context["snapshot_records"],
        )
        for key, value in recomputed.items():
            if report.get(key) != value:
                _fail(
                    "media_oracle_verification_failed",
                    "WP-21-R4 oracle 独立重算不一致",
                )
        if (
            report.get("baseline_exact_file_link_count")
            != baseline.get("exact_file_link_count")
            or report.get("r3_exact_recomputed_count")
            != baseline.get("exact_file_link_count")
        ):
            _fail(
                "media_oracle_r3_baseline_mismatch",
                "WP-21-R4 R3 baseline 复算不闭合",
            )
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return {
        **report,
        "manifest_sha256": manifest,
        "verifier_conclusion": "success",
        "verifier_version": ORACLE_VERIFIER_VERSION,
    }


def mark_media_association_oracle_verified(
    runtime_root: Path,
    *,
    artifact_id: str,
    manifest_sha256: str,
) -> None:
    verified = Path(runtime_root) / "verified"
    verified.mkdir(parents=True, exist_ok=True)
    write_json(
        verified / f"{artifact_id}.json",
        {
            "schema_version": 1,
            "artifact_id": artifact_id,
            "manifest_sha256": manifest_sha256,
            "state": "verified",
            "verifier_conclusion": "success",
            "verifier_version": ORACLE_VERIFIER_VERSION,
            "verified_at": _now(),
        },
    )

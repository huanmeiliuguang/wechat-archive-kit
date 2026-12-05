from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Sequence

from wechat_archive.config import ArchiveConfig, ConfigError, load_config


def _safe_id(value: str, prefix: str) -> str:
    if (
        not value.startswith(prefix)
        or value == prefix
        or len(value) > 128
        or value.rstrip(" .") != value
        or any(
            character
            not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"
            for character in value
        )
    ):
        raise argparse.ArgumentTypeError("invalid artifact id")
    return value


def _safe_artifact_id(value: str) -> str:
    if (
        not value
        or len(value) > 180
        or value.rstrip(" .") != value
        or any(
            character
            not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"
            for character in value
        )
    ):
        raise argparse.ArgumentTypeError("invalid artifact id")
    return value


def _activatable_archive_version_id(value: str) -> str:
    for prefix in (
        "archive-version-semantic-",
        "official-backup-query-projection-",
    ):
        if value.startswith(prefix):
            return _safe_id(value, prefix)
    raise argparse.ArgumentTypeError("invalid artifact id")


def _sha256(value: str) -> str:
    if len(value) != 64 or any(
        character not in "0123456789abcdef" for character in value
    ):
        raise argparse.ArgumentTypeError("invalid SHA-256")
    return value


def _commit(value: str) -> str:
    if len(value) != 40 or any(
        character not in "0123456789abcdef" for character in value
    ):
        raise argparse.ArgumentTypeError("invalid Git commit")
    return value


def _io_rate_limit_mib(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "I/O rate limit must be an integer"
        ) from exc
    if not 1 <= parsed <= 64:
        raise argparse.ArgumentTypeError(
            "I/O rate limit must be between 1 and 64 MiB/s"
        )
    return parsed


def _local_port(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("port must be an integer") from exc
    if not 1024 <= parsed <= 65535:
        raise argparse.ArgumentTypeError(
            "port must be between 1024 and 65535"
        )
    return parsed


def _variant_sample_limit(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "variant sample limit must be an integer"
        ) from exc
    if not 0 <= parsed <= 5_000:
        raise argparse.ArgumentTypeError(
            "variant sample limit must be between 0 and 5000"
        )
    return parsed


def _git_head_clean() -> str:
    project_root = Path(__file__).resolve().parents[2]
    try:
        head = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=project_root,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        dirty = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=all"],
            cwd=project_root,
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ConfigError("Git repository state is unavailable") from exc
    if len(head) != 40 or any(
        character not in "0123456789abcdef" for character in head
    ):
        raise ConfigError("Git HEAD is invalid")
    if dirty:
        raise ConfigError("real Discovery requires a clean worktree")
    return head


def _official_backup_conflicting_locks(
    config: ArchiveConfig,
) -> tuple[Path, ...]:
    runtime = Path(__file__).resolve().parents[2] / "runtime"
    return (
        config.workspace / "runtime" / "a7a.lock",
        runtime / "file-topology.lock",
        runtime / "media-census.lock",
        runtime / "static-storage-profile.lock",
        runtime / "media-characterization.lock",
        runtime / "production-static-source-contract.lock",
        runtime / "authority-import.lock",
        runtime / "archive-version.lock",
        runtime / "semantic-archive-version.lock",
        runtime / "identity-projection.lock",
        runtime / "media-link-projection.lock",
    )


def _run_snapshot(
    config: ArchiveConfig,
    resume_id: str | None,
    snapshot_id: str | None,
) -> str:
    from wechat_archive.capture.pc_local_snapshot import capture_pc_account

    published = capture_pc_account(
        config.workspace,
        resume_id=resume_id,
        snapshot_id=snapshot_id,
    )
    return f"snapshot_id={published.name}"


def _run_snapshot_background(
    config: ArchiveConfig,
    resume_id: str | None,
) -> str:
    from wechat_archive.capture.background import (
        launch_snapshot_background,
    )

    evidence = launch_snapshot_background(
        config.workspace,
        resume_id=resume_id,
    )
    return (
        f"snapshot_id={evidence['snapshot_id']} "
        f"launcher_pid={evidence['launcher_pid']} "
        f"launch_record={evidence['launch_record']}"
    )


def _run_official_backup_snapshot(
    config: ArchiveConfig,
    source_id: str,
    intake_id: str,
    snapshot_id: str,
    *,
    source_root: Path,
    intake_root: Path,
    output_root: Path,
    intake_manifest_sha256: str,
    operation_id: str,
    resume: bool,
    space_budget_bytes: int,
    io_rate_limit_mib_per_second: int,
) -> str:
    from wechat_archive.capture.official_backup_snapshot import (
        capture_and_publish_official_snapshot,
    )

    evidence = capture_and_publish_official_snapshot(
        source_root=source_root,
        intake_root=intake_root,
        output_root=output_root,
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        snapshot_id=snapshot_id,
        operation_id=operation_id,
        code_commit=_git_head_clean(),
        resume=resume,
        budget_bytes=space_budget_bytes,
        conflicting_lock_paths=_official_backup_conflicting_locks(config),
        rate_limit_mib_per_second=io_rate_limit_mib_per_second,
        defer_verification=True,
    )
    return (
        f"snapshot_id={evidence['snapshot_id']} "
        f"payload_file_count={evidence['payload_file_count']} "
        f"payload_total_bytes={evidence['payload_total_bytes']} "
        "full_backup_snapshot_verified=false "
        "source_stable=true staging_ready=true published=false"
    )


def _run_official_backup_full_plan(
    config: ArchiveConfig,
    source_id: str,
    intake_id: str,
    snapshot_id: str,
    plan_id: str,
    *,
    snapshot_root: Path,
    intake_root: Path,
    keyring_path: Path,
    schema_root: Path,
    output_root: Path,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    schema_manifest_sha256: str,
    snapshot_manifest_sha256: str,
    operation_id: str,
    space_budget_bytes: int,
) -> str:
    from wechat_archive.experiments.official_backup_full_plan import (
        create_official_backup_full_plan,
    )

    evidence = create_official_backup_full_plan(
        snapshot_root=snapshot_root,
        intake_root=intake_root,
        keyring_path=keyring_path,
        schema_root=schema_root,
        output_root=output_root,
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_id=keyring_id,
        schema_id=schema_id,
        schema_manifest_sha256=schema_manifest_sha256,
        snapshot_id=snapshot_id,
        snapshot_manifest_sha256=snapshot_manifest_sha256,
        plan_id=plan_id,
        operation_id=operation_id,
        code_commit=_git_head_clean(),
        budget_bytes=space_budget_bytes,
    )
    return (
        f"plan_artifact_id={evidence['plan_artifact_id']} "
        f"state={evidence['state']} "
        f"materialization_ready="
        f"{str(evidence['materialization_ready']).lower()} "
        f"projected_peak_bytes={evidence['projected_peak_bytes']} "
        "live_backupfiles_source_accessed=false published=false"
    )


def _run_official_backup_full_materialization(
    config: ArchiveConfig,
    source_id: str,
    intake_id: str,
    snapshot_id: str,
    plan_id: str,
    materialization_id: str,
    *,
    snapshot_root: Path,
    intake_root: Path,
    keyring_path: Path,
    schema_root: Path,
    p2_root: Path,
    plan_root: Path,
    output_root: Path,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    schema_manifest_sha256: str,
    p2_id: str,
    p2_manifest_sha256: str,
    snapshot_manifest_sha256: str,
    plan_manifest_sha256: str,
    operation_id: str,
    space_budget_bytes: int,
    resume: bool,
) -> str:
    from wechat_archive.experiments.official_backup_full_materialization import (
        create_official_backup_full_materialization,
    )

    evidence = create_official_backup_full_materialization(
        snapshot_root=snapshot_root,
        intake_root=intake_root,
        keyring_path=keyring_path,
        schema_root=schema_root,
        p2_root=p2_root,
        plan_root=plan_root,
        output_root=output_root,
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_id=keyring_id,
        schema_id=schema_id,
        schema_manifest_sha256=schema_manifest_sha256,
        p2_id=p2_id,
        p2_manifest_sha256=p2_manifest_sha256,
        snapshot_id=snapshot_id,
        snapshot_manifest_sha256=snapshot_manifest_sha256,
        plan_id=plan_id,
        plan_manifest_sha256=plan_manifest_sha256,
        materialization_id=materialization_id,
        operation_id=operation_id,
        code_commit=_git_head_clean(),
        budget_bytes=space_budget_bytes,
        resume=resume,
        protected_active_pointer_paths=(
            config.active_archive_version_pointer,
            config.active_identity_projection_pointer,
            config.active_media_link_projection_pointer,
            config.active_media_retention_extension_pointer,
            config.active_video_association_projection_pointer,
        ),
    )
    return (
        f"materialization_artifact_id="
        f"{evidence['materialization_artifact_id']} "
        f"state={evidence['state']} "
        f"text_extent_count={evidence['text_extent_count']} "
        f"media_object_count={evidence['media_object_count']} "
        f"cas_unique_bytes={evidence['cas_unique_bytes']} "
        "live_backupfiles_source_accessed=false published=false"
    )


def _run_official_backup_authority_composite(
    config: ArchiveConfig,
    source_id: str,
    materialization_id: str,
    pc_archive_version_id: str,
    a1_id: str,
    *,
    materialization_root: Path,
    pc_archive_root: Path,
    output_root: Path,
    materialization_manifest_sha256: str,
    pc_archive_manifest_sha256: str,
    operation_id: str,
    space_budget_bytes: int,
) -> str:
    from wechat_archive.experiments.official_backup_authority_composite import (
        create_official_backup_authority_composite,
    )

    evidence = create_official_backup_authority_composite(
        materialization_root=materialization_root,
        pc_archive_root=pc_archive_root,
        output_root=output_root,
        source_id=source_id,
        materialization_id=materialization_id,
        materialization_manifest_sha256=(
            materialization_manifest_sha256
        ),
        pc_archive_version_id=pc_archive_version_id,
        pc_archive_manifest_sha256=pc_archive_manifest_sha256,
        a1_id=a1_id,
        operation_id=operation_id,
        code_commit=_git_head_clean(),
        protected_active_pointer_paths=(
            config.active_archive_version_pointer,
            config.active_identity_projection_pointer,
            config.active_media_link_projection_pointer,
            config.active_media_retention_extension_pointer,
            config.active_video_association_projection_pointer,
        ),
        space_budget_bytes=space_budget_bytes,
    )
    reconciliation = evidence["reconciliation"]
    return (
        f"a1_artifact_id={evidence['a1_artifact_id']} "
        f"official_message_count={evidence['official_message_count']} "
        f"matched={reconciliation['matched']} "
        f"source_only={reconciliation['source_only']} "
        f"conflict={reconciliation['conflict']} "
        f"ambiguous={reconciliation['ambiguous']} "
        "historical_backfill_complete=true "
        "active_pointer_modified=false published=false"
    )


def _run_official_backup_query_projection(
    config: ArchiveConfig,
    source_id: str,
    materialization_id: str,
    a1_id: str,
    pc_archive_version_id: str,
    a2_id: str,
    *,
    materialization_root: Path,
    a1_root: Path,
    pc_archive_root: Path,
    output_root: Path,
    staging_root: Path,
    materialization_manifest_sha256: str,
    a1_manifest_sha256: str,
    pc_archive_manifest_sha256: str,
    operation_id: str,
    space_budget_bytes: int,
    io_rate_limit_mib: int,
) -> str:
    from wechat_archive.query.official_composite_archive import (
        create_official_composite_archive,
    )

    project_root = Path(__file__).resolve().parents[2]
    evidence = create_official_composite_archive(
        materialization_root=materialization_root,
        a1_root=a1_root,
        pc_archive_root=pc_archive_root,
        output_root=output_root,
        staging_root=staging_root,
        runtime_root=(
            project_root / "runtime" / "official-composite-archive"
        ),
        semantic_runtime_root=(
            project_root / "runtime" / "semantic-archive-version"
        ),
        source_id=source_id,
        materialization_id=materialization_id,
        materialization_manifest_sha256=(
            materialization_manifest_sha256
        ),
        a1_id=a1_id,
        a1_manifest_sha256=a1_manifest_sha256,
        pc_archive_version_id=pc_archive_version_id,
        pc_archive_manifest_sha256=pc_archive_manifest_sha256,
        a2_id=a2_id,
        operation_id=operation_id,
        code_commit=_git_head_clean(),
        space_budget_bytes=space_budget_bytes,
        io_rate_limit_bps=io_rate_limit_mib * 1024 * 1024,
    )
    return (
        f"a2_artifact_id={evidence['a2_artifact_id']} "
        f"pc_message_count={evidence['pc_message_count']} "
        f"official_message_count={evidence['official_message_count']} "
        f"composite_message_count={evidence['composite_message_count']} "
        f"conversation_count={evidence['conversation_count']} "
        f"official_preferred_media_count="
        f"{evidence['official_preferred_media_count']} "
        f"official_renderable_media_count="
        f"{evidence['official_renderable_media_count']} "
        "active_pointer_modified=false published=false"
    )


def _run_official_backup_query_projection_salvage(
    config: ArchiveConfig,
    source_id: str,
    materialization_id: str,
    a1_id: str,
    pc_archive_version_id: str,
    failed_a2_id: str,
    a2_id: str,
    *,
    materialization_root: Path,
    a1_root: Path,
    pc_archive_root: Path,
    output_root: Path,
    staging_root: Path,
    materialization_manifest_sha256: str,
    a1_manifest_sha256: str,
    pc_archive_manifest_sha256: str,
    failed_creator_operation_id: str,
    operation_id: str,
    space_budget_bytes: int,
    io_rate_limit_mib: int,
) -> str:
    from wechat_archive.query.official_composite_archive import (
        salvage_official_composite_archive,
    )

    project_root = Path(__file__).resolve().parents[2]
    evidence = salvage_official_composite_archive(
        materialization_root=materialization_root,
        a1_root=a1_root,
        pc_archive_root=pc_archive_root,
        output_root=output_root,
        staging_root=staging_root,
        runtime_root=(
            project_root / "runtime" / "official-composite-archive"
        ),
        semantic_runtime_root=(
            project_root / "runtime" / "semantic-archive-version"
        ),
        source_id=source_id,
        materialization_id=materialization_id,
        materialization_manifest_sha256=(
            materialization_manifest_sha256
        ),
        a1_id=a1_id,
        a1_manifest_sha256=a1_manifest_sha256,
        pc_archive_version_id=pc_archive_version_id,
        pc_archive_manifest_sha256=pc_archive_manifest_sha256,
        failed_a2_id=failed_a2_id,
        failed_creator_operation_id=failed_creator_operation_id,
        a2_id=a2_id,
        operation_id=operation_id,
        code_commit=_git_head_clean(),
        space_budget_bytes=space_budget_bytes,
        io_rate_limit_bps=io_rate_limit_mib * 1024 * 1024,
    )
    return (
        f"a2_artifact_id={evidence['a2_artifact_id']} "
        f"creator_mode={evidence['creator_mode']} "
        f"pc_message_count={evidence['pc_message_count']} "
        f"official_message_count={evidence['official_message_count']} "
        f"composite_message_count={evidence['composite_message_count']} "
        f"conversation_count={evidence['conversation_count']} "
        "active_pointer_modified=false published=false"
    )


def _run_official_backup_query_projection_repair(
    config: ArchiveConfig,
    source_id: str,
    materialization_id: str,
    a1_id: str,
    pc_archive_version_id: str,
    failed_a2_id: str,
    a2_id: str,
    *,
    materialization_root: Path,
    a1_root: Path,
    pc_archive_root: Path,
    output_root: Path,
    staging_root: Path,
    materialization_manifest_sha256: str,
    a1_manifest_sha256: str,
    pc_archive_manifest_sha256: str,
    failed_creator_operation_id: str,
    failed_verifier_operation_id: str,
    operation_id: str,
    space_budget_bytes: int,
    io_rate_limit_mib: int,
) -> str:
    from wechat_archive.query.official_composite_archive import (
        repair_official_composite_conversation_rollups,
    )

    project_root = Path(__file__).resolve().parents[2]
    evidence = repair_official_composite_conversation_rollups(
        materialization_root=materialization_root,
        a1_root=a1_root,
        pc_archive_root=pc_archive_root,
        output_root=output_root,
        staging_root=staging_root,
        runtime_root=(
            project_root / "runtime" / "official-composite-archive"
        ),
        semantic_runtime_root=(
            project_root / "runtime" / "semantic-archive-version"
        ),
        source_id=source_id,
        materialization_id=materialization_id,
        materialization_manifest_sha256=(
            materialization_manifest_sha256
        ),
        a1_id=a1_id,
        a1_manifest_sha256=a1_manifest_sha256,
        pc_archive_version_id=pc_archive_version_id,
        pc_archive_manifest_sha256=pc_archive_manifest_sha256,
        failed_a2_id=failed_a2_id,
        failed_creator_operation_id=failed_creator_operation_id,
        failed_verifier_operation_id=failed_verifier_operation_id,
        a2_id=a2_id,
        operation_id=operation_id,
        code_commit=_git_head_clean(),
        space_budget_bytes=space_budget_bytes,
        io_rate_limit_bps=io_rate_limit_mib * 1024 * 1024,
    )
    return (
        f"a2_artifact_id={evidence['a2_artifact_id']} "
        f"creator_mode={evidence['creator_mode']} "
        f"pre_repair_value_mismatch_count="
        f"{evidence['pre_repair_value_mismatch_count']} "
        f"pc_message_count={evidence['pc_message_count']} "
        f"official_message_count={evidence['official_message_count']} "
        f"composite_message_count={evidence['composite_message_count']} "
        f"conversation_count={evidence['conversation_count']} "
        "active_pointer_modified=false published=false"
    )


def _run_status(config: ArchiveConfig, snapshot_id: str) -> str:
    from wechat_archive.capture.background import snapshot_status

    evidence = snapshot_status(config.workspace, snapshot_id)
    return (
        f"snapshot_id={snapshot_id} state={evidence['state']} "
        f"weixin_process_count={evidence['weixin_process_count']} "
        f"active_process_count={evidence['active_process_count']} "
        f"launcher_pid={evidence['launcher_pid']} "
        f"worker_pid={evidence['worker_pid']} "
        f"process_io_count={evidence['process_io_count']} "
        f"process_read_bytes={evidence['process_read_bytes']} "
        f"process_write_bytes={evidence['process_write_bytes']} "
        f"completed_files={evidence['completed_files']} "
        f"total_files={evidence['total_files']} "
        f"completed_bytes={evidence['completed_bytes']} "
        f"total_bytes={evidence['total_bytes']} "
        f"journal_bytes={evidence['journal_bytes']} "
        f"journal_mtime_ns={evidence['journal_mtime_ns']} "
        f"stdout_bytes={evidence['stdout_bytes']} "
        f"stderr_bytes={evidence['stderr_bytes']} "
        f"workspace_free_bytes={evidence['workspace_free_bytes']} "
        f"published={str(evidence['published']).lower()}"
    )


def _run_keyring(config: ArchiveConfig, snapshot_id: str) -> str:
    from wechat_archive.experiments.pc_local_keyring import (
        acquire_and_save_snapshot_key,
    )
    from wechat_archive.experiments.pc_local_key import CLIENT_VERSION

    if config.client_version != CLIENT_VERSION:
        raise ConfigError(
            "WECHAT_CLIENT_VERSION does not match the reviewed client version"
        )

    snapshot_id, key_epoch_id = acquire_and_save_snapshot_key(
        config.exe_path,
        config.dll_path,
        config.workspace,
        config.keyring_path,
        snapshot_id=snapshot_id,
    )
    return f"snapshot_id={snapshot_id} key_epoch_id={key_epoch_id}"


def _run_materialize(config: ArchiveConfig, snapshot_id: str) -> str:
    from wechat_archive.experiments.pc_local_batch import run_a7b
    from wechat_archive.experiments.pc_local_key import CLIENT_VERSION

    if config.client_version != CLIENT_VERSION:
        raise ConfigError(
            "WECHAT_CLIENT_VERSION does not match the reviewed client version"
        )

    _success, _message, published = run_a7b(
        config.exe_path,
        config.dll_path,
        config.workspace,
        config.keyring_path,
        snapshot_id=snapshot_id,
    )
    return f"materialization_id={published.name}"


def _run_keyring_check(config: ArchiveConfig, snapshot_id: str) -> str:
    from wechat_archive.experiments.pc_local_batch import run_keyring_check
    from wechat_archive.experiments.pc_local_key import CLIENT_VERSION

    if config.client_version != CLIENT_VERSION:
        raise ConfigError(
            "WECHAT_CLIENT_VERSION does not match the reviewed client version"
        )
    (
        checked_snapshot_id,
        key_epoch_id,
        report_id,
        report_sha256,
    ) = run_keyring_check(
        config.exe_path,
        config.dll_path,
        config.workspace,
        config.keyring_path,
        snapshot_id=snapshot_id,
    )
    return (
        f"snapshot_id={checked_snapshot_id} "
        f"key_epoch_id={key_epoch_id} "
        f"report_id={report_id} "
        f"report_sha256={report_sha256}"
    )


def _artifact_path(
    config: ArchiveConfig,
    artifact_kind: str,
    artifact_id: str,
) -> Path:
    if artifact_kind == "snapshot":
        return config.snapshots_root / artifact_id
    if artifact_kind == "materialization":
        return config.materializations_root / artifact_id
    if artifact_kind == "schema-inventory":
        return config.schema_inventories_root / artifact_id
    if artifact_kind == "input-lock":
        return config.input_locks_root / artifact_id
    if artifact_kind == "file-topology-inventory":
        return config.file_topology_inventories_root / artifact_id
    if artifact_kind == "native-architecture-map":
        return config.native_architecture_maps_root / artifact_id
    if artifact_kind == "media-recoverability-census":
        return config.media_censuses_root / artifact_id
    if artifact_kind == "static-storage-profile":
        return config.static_storage_profiles_root / artifact_id
    if artifact_kind == "production-static-source-contract":
        return config.production_static_source_contracts_root / artifact_id
    if artifact_kind == "authority-store":
        return config.authority_stores_root / artifact_id
    if artifact_kind == "archive-version":
        return config.archive_versions_root / artifact_id
    if artifact_kind == "semantic-archive-version":
        return config.archive_versions_root / artifact_id
    if artifact_kind == "identity-projection":
        return config.identity_projections_root / artifact_id
    if artifact_kind == "media-link-projection":
        return config.media_link_projections_root / artifact_id
    return config.media_characterizations_root / artifact_id


def _run_verify(
    config: ArchiveConfig,
    artifact_kind: str,
    artifact_id: str,
    *,
    source_id: str | None = None,
    source_root: Path | None = None,
    output_root: Path | None = None,
    operation_id: str | None = None,
    intake_root: Path | None = None,
    intake_id: str | None = None,
    intake_manifest_sha256: str | None = None,
    exe_path: Path | None = None,
    dll_path: Path | None = None,
    keyring_id: str | None = None,
    keyring_path: Path | None = None,
    schema_id: str | None = None,
    schema_root: Path | None = None,
    schema_manifest_sha256: str | None = None,
    d1_root: Path | None = None,
    d1_id: str | None = None,
    d1_manifest_sha256: str | None = None,
    d2_root: Path | None = None,
    d2_id: str | None = None,
    d2_manifest_sha256: str | None = None,
    d2_creator_operation_id: str | None = None,
    d2_verifier_operation_id: str | None = None,
    creator_operation_id: str | None = None,
    p1_private_root: Path | None = None,
    p1_state_path: Path | None = None,
    p1_id: str | None = None,
    p1_creator_operation_id: str | None = None,
    p1_code_commit: str | None = None,
    p1_private_commitment: str | None = None,
    p2_root: Path | None = None,
    p2_id: str | None = None,
    p2_manifest_sha256: str | None = None,
    pc_archive_version_id: str | None = None,
    pc_archive_manifest_sha256: str | None = None,
    artifact_manifest_sha256: str | None = None,
    snapshot_creator_operation_id: str | None = None,
    snapshot_verifier_operation_id: str | None = None,
    snapshot_root: Path | None = None,
    snapshot_id: str | None = None,
    snapshot_manifest_sha256: str | None = None,
    plan_root: Path | None = None,
    plan_id: str | None = None,
    plan_manifest_sha256: str | None = None,
    materialization_root: Path | None = None,
    materialization_id: str | None = None,
    materialization_manifest_sha256: str | None = None,
    pc_archive_root: Path | None = None,
    a1_root: Path | None = None,
    a1_id: str | None = None,
    a1_manifest_sha256: str | None = None,
    staging_root: Path | None = None,
    space_budget_bytes: int = 200_000_000_000,
) -> str:
    if artifact_kind == "official-backup-query-projection":
        if source_root is not None:
            raise ConfigError(
                "official backup query projection verifier "
                "does not accept source-root"
            )
        if (
            source_id is None
            or materialization_root is None
            or materialization_id is None
            or materialization_manifest_sha256 is None
            or a1_root is None
            or a1_id is None
            or a1_manifest_sha256 is None
            or pc_archive_root is None
            or pc_archive_version_id is None
            or pc_archive_manifest_sha256 is None
            or output_root is None
            or staging_root is None
            or creator_operation_id is None
            or operation_id is None
        ):
            raise ConfigError(
                "official backup query projection verifier "
                "requires explicit bindings"
            )
        from wechat_archive.query.official_composite_archive import (
            verify_and_publish_official_composite_archive,
        )

        project_root = Path(__file__).resolve().parents[2]
        evidence = verify_and_publish_official_composite_archive(
            materialization_root=materialization_root,
            a1_root=a1_root,
            pc_archive_root=pc_archive_root,
            output_root=output_root,
            staging_root=staging_root,
            runtime_root=(
                project_root / "runtime" / "official-composite-archive"
            ),
            semantic_runtime_root=(
                project_root / "runtime" / "semantic-archive-version"
            ),
            source_id=source_id,
            materialization_id=materialization_id,
            materialization_manifest_sha256=(
                materialization_manifest_sha256
            ),
            a1_id=a1_id,
            a1_manifest_sha256=a1_manifest_sha256,
            pc_archive_version_id=pc_archive_version_id,
            pc_archive_manifest_sha256=(
                pc_archive_manifest_sha256
            ),
            a2_id=artifact_id,
            creator_operation_id=creator_operation_id,
            operation_id=operation_id,
            code_commit=_git_head_clean(),
            space_budget_bytes=space_budget_bytes,
        )
        return (
            f"artifact_kind={artifact_kind} "
            f"artifact_id={artifact_id} "
            f"manifest_sha256={evidence['manifest_sha256']} "
            f"pc_message_count={evidence['pc_message_count']} "
            f"official_message_count={evidence['official_message_count']} "
            f"composite_message_count={evidence['composite_message_count']} "
            f"conversation_count={evidence['conversation_count']} "
            f"official_preferred_media_count="
            f"{evidence['official_preferred_media_count']} "
            f"official_renderable_media_count="
            f"{evidence['official_renderable_media_count']} "
            "active_pointer_modified=false "
            "verifier_conclusion=success published=true"
        )
    if artifact_kind == "official-backup-authority-composite":
        if source_root is not None:
            raise ConfigError(
                "official backup Authority/composite verifier "
                "does not accept source-root"
            )
        if (
            source_id is None
            or materialization_root is None
            or materialization_id is None
            or materialization_manifest_sha256 is None
            or pc_archive_root is None
            or pc_archive_version_id is None
            or pc_archive_manifest_sha256 is None
            or output_root is None
            or creator_operation_id is None
            or operation_id is None
        ):
            raise ConfigError(
                "official backup Authority/composite verifier "
                "requires explicit bindings"
            )
        from wechat_archive.experiments.official_backup_authority_composite import (
            verify_and_publish_official_backup_authority_composite,
        )

        evidence = (
            verify_and_publish_official_backup_authority_composite(
                materialization_root=materialization_root,
                pc_archive_root=pc_archive_root,
                output_root=output_root,
                source_id=source_id,
                materialization_id=materialization_id,
                materialization_manifest_sha256=(
                    materialization_manifest_sha256
                ),
                pc_archive_version_id=pc_archive_version_id,
                pc_archive_manifest_sha256=(
                    pc_archive_manifest_sha256
                ),
                a1_id=artifact_id,
                creator_operation_id=creator_operation_id,
                operation_id=operation_id,
                code_commit=_git_head_clean(),
                protected_active_pointer_paths=(
                    config.active_archive_version_pointer,
                    config.active_identity_projection_pointer,
                    config.active_media_link_projection_pointer,
                    config.active_media_retention_extension_pointer,
                    config.active_video_association_projection_pointer,
                ),
                space_budget_bytes=space_budget_bytes,
            )
        )
        reconciliation = evidence["reconciliation"]
        return (
            f"artifact_kind={artifact_kind} "
            f"artifact_id={artifact_id} "
            f"manifest_sha256={evidence['manifest_sha256']} "
            f"matched={reconciliation['matched']} "
            f"source_only={reconciliation['source_only']} "
            f"conflict={reconciliation['conflict']} "
            f"ambiguous={reconciliation['ambiguous']} "
            "historical_backfill_complete=true "
            "active_pointer_modified=false "
            "verifier_conclusion=success published=true"
        )
    if artifact_kind == "official-backup-full-materialization":
        if source_root is not None:
            raise ConfigError(
                "official backup full materialization verifier "
                "does not accept source-root"
            )
        if (
            source_id is None
            or intake_id is None
            or intake_root is None
            or intake_manifest_sha256 is None
            or keyring_id is None
            or keyring_path is None
            or schema_id is None
            or schema_root is None
            or schema_manifest_sha256 is None
            or p2_root is None
            or p2_id is None
            or p2_manifest_sha256 is None
            or snapshot_root is None
            or snapshot_id is None
            or snapshot_manifest_sha256 is None
            or plan_root is None
            or plan_id is None
            or plan_manifest_sha256 is None
            or output_root is None
            or creator_operation_id is None
            or operation_id is None
        ):
            raise ConfigError(
                "official backup full materialization verifier "
                "requires explicit bindings"
            )
        from wechat_archive.experiments.official_backup_full_materialization import (
            verify_and_publish_official_backup_full_materialization,
        )

        evidence = verify_and_publish_official_backup_full_materialization(
            snapshot_root=snapshot_root,
            intake_root=intake_root,
            keyring_path=keyring_path,
            schema_root=schema_root,
            p2_root=p2_root,
            plan_root=plan_root,
            output_root=output_root,
            source_id=source_id,
            intake_id=intake_id,
            intake_manifest_sha256=intake_manifest_sha256,
            keyring_id=keyring_id,
            schema_id=schema_id,
            schema_manifest_sha256=schema_manifest_sha256,
            p2_id=p2_id,
            p2_manifest_sha256=p2_manifest_sha256,
            snapshot_id=snapshot_id,
            snapshot_manifest_sha256=snapshot_manifest_sha256,
            plan_id=plan_id,
            plan_manifest_sha256=plan_manifest_sha256,
            materialization_id=artifact_id,
            creator_operation_id=creator_operation_id,
            operation_id=operation_id,
            code_commit=_git_head_clean(),
            budget_bytes=space_budget_bytes,
            protected_active_pointer_paths=(
                config.active_archive_version_pointer,
                config.active_identity_projection_pointer,
                config.active_media_link_projection_pointer,
                config.active_media_retention_extension_pointer,
                config.active_video_association_projection_pointer,
            ),
        )
        return (
            f"materialization_artifact_id="
            f"{evidence['materialization_artifact_id']} "
            f"manifest_sha256={evidence['manifest_sha256']} "
            f"verifier_result={evidence['verifier_result']} "
            f"text_extent_count={evidence['text_extent_count']} "
            f"media_object_count={evidence['media_object_count']} "
            f"cas_unique_bytes={evidence['cas_unique_bytes']} "
            "complete=true published=true"
        )
    if artifact_kind == "official-backup-full-plan":
        if source_root is not None:
            raise ConfigError(
                "official backup full plan verifier does not accept source-root"
            )
        if (
            source_id is None
            or intake_id is None
            or intake_root is None
            or intake_manifest_sha256 is None
            or keyring_id is None
            or keyring_path is None
            or schema_id is None
            or schema_root is None
            or schema_manifest_sha256 is None
            or snapshot_root is None
            or snapshot_id is None
            or snapshot_manifest_sha256 is None
            or output_root is None
            or creator_operation_id is None
            or operation_id is None
        ):
            raise ConfigError(
                "official backup full plan verifier requires explicit bindings"
            )
        from wechat_archive.experiments.official_backup_full_plan import (
            verify_and_publish_official_backup_full_plan,
            verify_published_official_backup_full_plan,
        )

        code_commit = _git_head_clean()
        evidence = verify_and_publish_official_backup_full_plan(
            snapshot_root=snapshot_root,
            intake_root=intake_root,
            keyring_path=keyring_path,
            schema_root=schema_root,
            output_root=output_root,
            source_id=source_id,
            intake_id=intake_id,
            intake_manifest_sha256=intake_manifest_sha256,
            keyring_id=keyring_id,
            schema_id=schema_id,
            schema_manifest_sha256=schema_manifest_sha256,
            snapshot_id=snapshot_id,
            snapshot_manifest_sha256=snapshot_manifest_sha256,
            plan_id=artifact_id,
            creator_operation_id=creator_operation_id,
            operation_id=operation_id,
            code_commit=code_commit,
            budget_bytes=space_budget_bytes,
        )
        verified = verify_published_official_backup_full_plan(
            output_root / "derived" / artifact_id,
            expected_plan_id=artifact_id,
            expected_manifest_sha256=evidence["manifest_sha256"],
        )
        return (
            f"artifact_kind={artifact_kind} artifact_id={artifact_id} "
            f"manifest_sha256={verified['manifest_sha256']} "
            f"text_extent_count={verified['text_extent_count']} "
            f"media_fragment_row_count="
            f"{verified['media_fragment_row_count']} "
            f"media_object_count={verified['media_object_count']} "
            f"projected_peak_bytes={verified['projected_peak_bytes']} "
            f"materialization_ready="
            f"{str(verified['materialization_ready']).lower()} "
            "live_backupfiles_source_accessed=false "
            "verifier_conclusion=success published=true"
        )
    if artifact_kind == "official-backup-snapshot":
        if (
            source_id is None
            or output_root is None
            or snapshot_creator_operation_id is None
            or snapshot_verifier_operation_id is None
        ):
            raise ConfigError(
                "official snapshot verifier requires explicit source, output, and operation IDs"
            )
        from wechat_archive.capture.official_backup_snapshot import (
            verify_and_publish_official_snapshot_staging,
            verify_published_official_snapshot,
        )

        if artifact_manifest_sha256 is None:
            evidence = verify_and_publish_official_snapshot_staging(
                output_root=output_root,
                source_id=source_id,
                snapshot_id=artifact_id,
                creator_operation_id=snapshot_creator_operation_id,
                verifier_operation_id=snapshot_verifier_operation_id,
                code_commit=_git_head_clean(),
                conflicting_lock_paths=_official_backup_conflicting_locks(
                    config
                ),
            )
            # The independent verifier already performed the mandatory full
            # payload pass; this post-publication check is metadata-only.
            evidence = verify_published_official_snapshot(
                output_root / "snapshots" / artifact_id,
                expected_snapshot_id=artifact_id,
                expected_source_id=source_id,
                expected_manifest_sha256=evidence["manifest_sha256"],
                verify_payload_content=False,
            )
        else:
            evidence = verify_published_official_snapshot(
                output_root / "snapshots" / artifact_id,
                expected_snapshot_id=artifact_id,
                expected_source_id=source_id,
                expected_manifest_sha256=artifact_manifest_sha256,
                verify_payload_content=True,
            )
        return (
            f"artifact_kind={artifact_kind} artifact_id={artifact_id} "
            f"manifest_sha256={evidence['manifest_sha256']} "
            f"payload_file_count={evidence['payload_file_count']} "
            f"payload_total_bytes={evidence['payload_total_bytes']} "
            "full_backup_snapshot_verified=true "
            "verifier_conclusion=success"
        )
    if artifact_kind == "official-backup-intake":
        if (
            source_id is None
            or source_root is None
            or output_root is None
            or operation_id is None
        ):
            raise ConfigError(
                "official backup verifier requires explicit source and operation inputs"
            )
        from wechat_archive.sources.official_backup import (
            verify_and_publish_official_backup_intake,
            verify_published_official_backup_intake,
        )

        code_commit = _git_head_clean()
        project_root = Path(__file__).resolve().parents[2]
        evidence = verify_and_publish_official_backup_intake(
            source_root=source_root,
            output_root=output_root,
            source_id=source_id,
            intake_id=artifact_id,
            operation_id=operation_id,
            code_commit=code_commit,
            conflicting_lock_paths=_official_backup_conflicting_locks(
                config
            ),
            forbidden_output_roots=(config.workspace,),
        )
        published = output_root / "derived" / artifact_id
        verified = verify_published_official_backup_intake(
            published,
            expected_source_id=source_id,
            expected_intake_id=artifact_id,
            expected_manifest_sha256=evidence["manifest_sha256"],
        )
        return (
            f"artifact_kind={artifact_kind} artifact_id={artifact_id} "
            f"manifest_sha256={evidence['manifest_sha256']} "
            f"database_triplet_count="
            f"{verified['database_triplet_count']} "
            f"database_triplet_bytes="
            f"{verified['database_triplet_bytes']} "
            f"verifier_conclusion=success published=true"
        )
    if artifact_kind == "official-backup-key-observation":
        if (
            source_id is None
            or intake_id is None
            or intake_root is None
            or output_root is None
            or operation_id is None
            or intake_manifest_sha256 is None
            or exe_path is None
            or dll_path is None
        ):
            raise ConfigError(
                "official backup key verifier requires explicit inputs"
            )
        from wechat_archive.experiments.official_backup_key import (
            verify_and_publish_official_backup_key_observation,
            verify_published_official_backup_key_observation,
        )

        code_commit = _git_head_clean()
        evidence = verify_and_publish_official_backup_key_observation(
            intake_root=intake_root,
            output_root=output_root,
            source_id=source_id,
            intake_id=intake_id,
            intake_manifest_sha256=intake_manifest_sha256,
            observation_id=artifact_id,
            operation_id=operation_id,
            code_commit=code_commit,
            exe_path=exe_path,
            dll_path=dll_path,
        )
        verified = verify_published_official_backup_key_observation(
            output_root / "derived" / artifact_id,
            expected_source_id=source_id,
            expected_intake_id=intake_id,
            expected_intake_manifest_sha256=intake_manifest_sha256,
            expected_observation_id=artifact_id,
            expected_manifest_sha256=evidence["manifest_sha256"],
        )
        return (
            f"artifact_kind={artifact_kind} artifact_id={artifact_id} "
            f"manifest_sha256={verified['manifest_sha256']} "
            f"key_status={verified['key_status']} "
            f"page_hmac_match="
            f"{str(verified['page_hmac_match']).lower()} "
            "verifier_conclusion=success published=true"
        )
    if artifact_kind == "official-backup-keyring":
        if (
            source_id is None
            or intake_id is None
            or intake_root is None
            or output_root is None
            or operation_id is None
            or intake_manifest_sha256 is None
            or exe_path is None
            or dll_path is None
        ):
            raise ConfigError(
                "official backup keyring verifier requires explicit inputs"
            )
        from wechat_archive.experiments.official_backup_secure import (
            KEYRING_ARTIFACT_KIND,
            verify_and_publish_official_backup_keyring,
            verify_published_official_backup_secure_artifact,
        )

        code_commit = _git_head_clean()
        evidence = verify_and_publish_official_backup_keyring(
            intake_root=intake_root,
            output_root=output_root,
            source_id=source_id,
            intake_id=intake_id,
            intake_manifest_sha256=intake_manifest_sha256,
            keyring_id=artifact_id,
            operation_id=operation_id,
            code_commit=code_commit,
            exe_path=exe_path,
            dll_path=dll_path,
        )
        verified = verify_published_official_backup_secure_artifact(
            output_root / "derived" / artifact_id,
            artifact_kind=KEYRING_ARTIFACT_KIND,
            artifact_id=artifact_id,
            expected_source_id=source_id,
            expected_intake_id=intake_id,
            expected_intake_manifest_sha256=intake_manifest_sha256,
            expected_keyring_id=artifact_id,
            expected_manifest_sha256=evidence["manifest_sha256"],
        )
        return (
            f"artifact_kind={artifact_kind} artifact_id={artifact_id} "
            f"manifest_sha256={verified['manifest_sha256']} "
            "key_status=available_dpapi_current_user "
            "verifier_conclusion=success published=true"
        )
    if artifact_kind == "official-backup-schema":
        if (
            source_id is None
            or intake_id is None
            or intake_root is None
            or output_root is None
            or operation_id is None
            or intake_manifest_sha256 is None
            or keyring_id is None
            or keyring_path is None
        ):
            raise ConfigError(
                "official backup Schema verifier requires explicit inputs"
            )
        from wechat_archive.experiments.official_backup_secure import (
            SCHEMA_ARTIFACT_KIND,
            verify_and_publish_official_backup_schema,
            verify_published_official_backup_secure_artifact,
        )

        code_commit = _git_head_clean()
        evidence = verify_and_publish_official_backup_schema(
            intake_root=intake_root,
            output_root=output_root,
            source_id=source_id,
            intake_id=intake_id,
            intake_manifest_sha256=intake_manifest_sha256,
            keyring_path=keyring_path,
            keyring_id=keyring_id,
            schema_id=artifact_id,
            operation_id=operation_id,
            code_commit=code_commit,
        )
        verified = verify_published_official_backup_secure_artifact(
            output_root / "derived" / artifact_id,
            artifact_kind=SCHEMA_ARTIFACT_KIND,
            artifact_id=artifact_id,
            expected_source_id=source_id,
            expected_intake_id=intake_id,
            expected_intake_manifest_sha256=intake_manifest_sha256,
            expected_keyring_id=keyring_id,
            expected_manifest_sha256=evidence["manifest_sha256"],
        )
        return (
            f"artifact_kind={artifact_kind} artifact_id={artifact_id} "
            f"manifest_sha256={verified['manifest_sha256']} "
            f"schema_object_count={evidence['schema_object_count']} "
            "schema_read=true business_rows_read=false "
            "verifier_conclusion=success published=true"
        )
    if artifact_kind == "official-backup-e1-sample":
        if (
            source_id is None
            or intake_id is None
            or intake_root is None
            or output_root is None
            or operation_id is None
            or intake_manifest_sha256 is None
            or keyring_id is None
            or keyring_path is None
            or schema_id is None
            or schema_root is None
            or schema_manifest_sha256 is None
        ):
            raise ConfigError(
                "official backup E1 verifier requires explicit inputs"
            )
        from wechat_archive.experiments.official_backup_e1 import (
            verify_and_publish_official_backup_e1_sample,
            verify_published_official_backup_e1_sample,
        )

        code_commit = _git_head_clean()
        evidence = verify_and_publish_official_backup_e1_sample(
            intake_root=intake_root,
            output_root=output_root,
            source_id=source_id,
            intake_id=intake_id,
            intake_manifest_sha256=intake_manifest_sha256,
            keyring_path=keyring_path,
            keyring_id=keyring_id,
            schema_root=schema_root,
            schema_id=schema_id,
            schema_manifest_sha256=schema_manifest_sha256,
            e1_id=artifact_id,
            operation_id=operation_id,
            code_commit=code_commit,
        )
        verified = verify_published_official_backup_e1_sample(
            output_root / "derived" / artifact_id,
            expected_source_id=source_id,
            expected_intake_id=intake_id,
            expected_intake_manifest_sha256=intake_manifest_sha256,
            expected_keyring_id=keyring_id,
            expected_schema_id=schema_id,
            expected_schema_manifest_sha256=schema_manifest_sha256,
            expected_e1_id=artifact_id,
            expected_manifest_sha256=evidence["manifest_sha256"],
        )
        return (
            f"artifact_kind={artifact_kind} artifact_id={artifact_id} "
            f"manifest_sha256={verified['manifest_sha256']} "
            f"text_ciphertext_bytes="
            f"{verified['text_ciphertext_bytes']} "
            f"media_ciphertext_bytes="
            f"{verified['media_ciphertext_bytes']} "
            "verifier_conclusion=success published=true"
        )
    if artifact_kind == "official-backup-e1-locator-oracle":
        if source_root is not None:
            raise ConfigError(
                "official backup E1-D1 verifier does not accept source-root"
            )
        if (
            source_id is None
            or intake_id is None
            or intake_root is None
            or output_root is None
            or operation_id is None
            or intake_manifest_sha256 is None
            or keyring_id is None
            or keyring_path is None
            or schema_id is None
            or schema_root is None
            or schema_manifest_sha256 is None
        ):
            raise ConfigError(
                "official backup E1-D1 verifier requires explicit inputs"
            )
        from wechat_archive.experiments.official_backup_e1_d1 import (
            verify_and_publish_official_backup_e1_locator_oracle,
            verify_published_official_backup_e1_locator_oracle,
        )

        code_commit = _git_head_clean()
        evidence = (
            verify_and_publish_official_backup_e1_locator_oracle(
                intake_root=intake_root,
                output_root=output_root,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_path=keyring_path,
                keyring_id=keyring_id,
                schema_root=schema_root,
                schema_id=schema_id,
                schema_manifest_sha256=schema_manifest_sha256,
                oracle_id=artifact_id,
                operation_id=operation_id,
                code_commit=code_commit,
                forbidden_output_roots=(config.workspace,),
            )
        )
        verified = verify_published_official_backup_e1_locator_oracle(
            output_root / "derived" / artifact_id,
            expected_source_id=source_id,
            expected_intake_id=intake_id,
            expected_intake_manifest_sha256=intake_manifest_sha256,
            expected_keyring_id=keyring_id,
            expected_schema_id=schema_id,
            expected_schema_manifest_sha256=schema_manifest_sha256,
            expected_oracle_id=artifact_id,
            expected_manifest_sha256=evidence["manifest_sha256"],
        )
        return (
            f"artifact_kind={artifact_kind} artifact_id={artifact_id} "
            f"manifest_sha256={verified['manifest_sha256']} "
            f"diagnosis_status={verified['diagnosis_status']} "
            f"root_cause_classification="
            f"{verified['root_cause_classification']} "
            "row_values_returned=false "
            "backupfiles_source_accessed=false "
            f"operation_state_recorded="
            f"{str(evidence['operation_state_recorded']).lower()} "
            f"post_commit_recovered="
            f"{str(evidence['post_commit_recovered']).lower()} "
            "verifier_conclusion=success published=true"
        )
    if artifact_kind == "official-backup-e2-locator-topology":
        if source_root is not None:
            raise ConfigError(
                "official backup E2-D2 verifier does not accept source-root"
            )
        if (
            source_id is None
            or intake_id is None
            or intake_root is None
            or output_root is None
            or operation_id is None
            or intake_manifest_sha256 is None
            or keyring_id is None
            or keyring_path is None
            or schema_id is None
            or schema_root is None
            or schema_manifest_sha256 is None
            or d1_root is None
            or d1_id is None
            or d1_manifest_sha256 is None
            or creator_operation_id is None
        ):
            raise ConfigError(
                "official backup E2-D2 verifier requires explicit inputs"
            )
        from wechat_archive.experiments.official_backup_e2_d2 import (
            verify_and_publish_official_backup_e2_locator_topology,
            verify_published_official_backup_e2_locator_topology,
        )

        code_commit = _git_head_clean()
        evidence = (
            verify_and_publish_official_backup_e2_locator_topology(
                intake_root=intake_root,
                output_root=output_root,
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
                topology_id=artifact_id,
                creator_operation_id=creator_operation_id,
                operation_id=operation_id,
                code_commit=code_commit,
                forbidden_output_roots=(config.workspace,),
            )
        )
        verified = (
            verify_published_official_backup_e2_locator_topology(
                output_root / "derived" / artifact_id,
                expected_source_id=source_id,
                expected_intake_id=intake_id,
                expected_intake_manifest_sha256=(
                    intake_manifest_sha256
                ),
                expected_keyring_id=keyring_id,
                expected_schema_id=schema_id,
                expected_schema_manifest_sha256=(
                    schema_manifest_sha256
                ),
                expected_d1_id=d1_id,
                expected_d1_manifest_sha256=d1_manifest_sha256,
                expected_topology_id=artifact_id,
                expected_creator_operation_id=creator_operation_id,
                expected_verifier_operation_id=operation_id,
                expected_manifest_sha256=evidence["manifest_sha256"],
            )
        )
        return (
            f"artifact_kind={artifact_kind} artifact_id={artifact_id} "
            f"manifest_sha256={verified['manifest_sha256']} "
            f"decision_status={verified['decision_status']} "
            f"conclusion={verified['conclusion']} "
            "locator_values_returned=false "
            "backupfiles_source_accessed=false "
            f"operation_state_recorded="
            f"{str(evidence['operation_state_recorded']).lower()} "
            f"post_commit_recovered="
            f"{str(evidence['post_commit_recovered']).lower()} "
            "verifier_conclusion=success published=true"
        )
    if artifact_kind == "official-backup-e2-text-format-sample":
        if source_root is not None:
            raise ConfigError(
                "official backup E2-P1 verifier does not accept source-root"
            )
        if (
            source_id is None
            or intake_id is None
            or intake_root is None
            or output_root is None
            or operation_id is None
            or intake_manifest_sha256 is None
            or keyring_id is None
            or keyring_path is None
            or schema_id is None
            or schema_root is None
            or schema_manifest_sha256 is None
            or d1_id is None
            or d1_manifest_sha256 is None
            or d2_root is None
            or d2_id is None
            or d2_manifest_sha256 is None
            or d2_creator_operation_id is None
            or d2_verifier_operation_id is None
            or creator_operation_id is None
        ):
            raise ConfigError(
                "official backup E2-P1 verifier requires explicit inputs"
            )
        from wechat_archive.experiments.official_backup_e2_p1 import (
            verify_and_publish_official_backup_e2_text_format_sample,
            verify_published_official_backup_e2_text_format_sample,
        )

        code_commit = _git_head_clean()
        evidence = (
            verify_and_publish_official_backup_e2_text_format_sample(
                intake_root=intake_root,
                output_root=output_root,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_path=keyring_path,
                keyring_id=keyring_id,
                schema_root=schema_root,
                schema_id=schema_id,
                schema_manifest_sha256=schema_manifest_sha256,
                d1_id=d1_id,
                d1_manifest_sha256=d1_manifest_sha256,
                d2_root=d2_root,
                d2_id=d2_id,
                d2_manifest_sha256=d2_manifest_sha256,
                d2_creator_operation_id=d2_creator_operation_id,
                d2_verifier_operation_id=d2_verifier_operation_id,
                p1_id=artifact_id,
                creator_operation_id=creator_operation_id,
                operation_id=operation_id,
                code_commit=code_commit,
                forbidden_output_roots=(config.workspace,),
            )
        )
        verified = (
            verify_published_official_backup_e2_text_format_sample(
                output_root / "derived" / artifact_id,
                expected_source_id=source_id,
                expected_intake_id=intake_id,
                expected_intake_manifest_sha256=(
                    intake_manifest_sha256
                ),
                expected_keyring_id=keyring_id,
                expected_schema_id=schema_id,
                expected_schema_manifest_sha256=(
                    schema_manifest_sha256
                ),
                expected_d1_id=d1_id,
                expected_d1_manifest_sha256=d1_manifest_sha256,
                expected_d2_id=d2_id,
                expected_d2_manifest_sha256=d2_manifest_sha256,
                expected_d2_creator_operation_id=(
                    d2_creator_operation_id
                ),
                expected_d2_verifier_operation_id=(
                    d2_verifier_operation_id
                ),
                expected_p1_id=artifact_id,
                expected_creator_operation_id=creator_operation_id,
                expected_verifier_operation_id=operation_id,
                expected_manifest_sha256=evidence["manifest_sha256"],
            )
        )
        return (
            f"artifact_kind={artifact_kind} artifact_id={artifact_id} "
            f"manifest_sha256={verified['manifest_sha256']} "
            f"text_ciphertext_bytes="
            f"{verified['text_ciphertext_bytes']} "
            f"protobuf_message_count="
            f"{verified['protobuf_message_count']} "
            "source_ciphertext_reread=false "
            "verifier_private_ciphertext_verified=true "
            "verifier_conclusion=success published=true"
        )
    if artifact_kind == "official-backup-e2-protobuf-compatibility":
        if source_root is not None:
            raise ConfigError(
                "official backup E2-P2 verifier does not accept source-root"
            )
        if (
            source_id is None
            or intake_id is None
            or intake_root is None
            or output_root is None
            or operation_id is None
            or intake_manifest_sha256 is None
            or keyring_id is None
            or keyring_path is None
            or schema_id is None
            or schema_root is None
            or schema_manifest_sha256 is None
            or d1_root is None
            or d1_id is None
            or d1_manifest_sha256 is None
            or d2_root is None
            or d2_id is None
            or d2_manifest_sha256 is None
            or d2_creator_operation_id is None
            or d2_verifier_operation_id is None
            or p1_private_root is None
            or p1_state_path is None
            or p1_id is None
            or p1_creator_operation_id is None
            or p1_code_commit is None
            or p1_private_commitment is None
            or creator_operation_id is None
        ):
            raise ConfigError(
                "official backup E2-P2 verifier requires explicit inputs"
            )
        from wechat_archive.experiments.official_backup_e2_p2 import (
            _bindings,
            verify_and_publish_official_backup_e2_protobuf_compatibility,
            verify_published_official_backup_e2_protobuf_compatibility,
        )

        code_commit = _git_head_clean()
        evidence = (
            verify_and_publish_official_backup_e2_protobuf_compatibility(
                intake_root=intake_root,
                keyring_path=keyring_path,
                schema_root=schema_root,
                d1_root=d1_root,
                d2_root=d2_root,
                p1_private_root=p1_private_root,
                p1_state_path=p1_state_path,
                output_root=output_root,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_id=keyring_id,
                schema_id=schema_id,
                schema_manifest_sha256=schema_manifest_sha256,
                d1_id=d1_id,
                d1_manifest_sha256=d1_manifest_sha256,
                d2_id=d2_id,
                d2_manifest_sha256=d2_manifest_sha256,
                d2_creator_operation_id=d2_creator_operation_id,
                d2_verifier_operation_id=d2_verifier_operation_id,
                p1_id=p1_id,
                p1_creator_operation_id=p1_creator_operation_id,
                p1_code_commit=p1_code_commit,
                p1_private_commitment=p1_private_commitment,
                p2_id=artifact_id,
                creator_operation_id=creator_operation_id,
                operation_id=operation_id,
                code_commit=code_commit,
                forbidden_output_roots=(config.workspace,),
            )
        )
        bindings = _bindings(
            source_id=source_id,
            intake_id=intake_id,
            intake_manifest_sha256=intake_manifest_sha256,
            keyring_id=keyring_id,
            schema_id=schema_id,
            schema_manifest_sha256=schema_manifest_sha256,
            d1_id=d1_id,
            d1_manifest_sha256=d1_manifest_sha256,
            d2_id=d2_id,
            d2_manifest_sha256=d2_manifest_sha256,
            d2_creator_operation_id=d2_creator_operation_id,
            d2_verifier_operation_id=d2_verifier_operation_id,
            p1_id=p1_id,
            p1_creator_operation_id=p1_creator_operation_id,
            p1_code_commit=p1_code_commit,
            p1_private_commitment=p1_private_commitment,
            creator_operation_id=creator_operation_id,
        )
        verified = (
            verify_published_official_backup_e2_protobuf_compatibility(
                output_root / "derived" / artifact_id,
                expected_bindings=bindings,
                expected_p2_id=artifact_id,
                expected_verifier_operation_id=operation_id,
                expected_manifest_sha256=evidence["manifest_sha256"],
            )
        )
        return (
            f"artifact_kind={artifact_kind} artifact_id={artifact_id} "
            f"manifest_sha256={verified['manifest_sha256']} "
            f"protobuf_message_count="
            f"{verified['protobuf_message_count']} "
            f"historical_wire_profile_status="
            f"{verified['historical_wire_profile_status']} "
            "source_payload_ranges_read=0 "
            "intake_database_content_read=false "
            "verifier_conclusion=success published=true"
        )
    if artifact_kind == "official-backup-e3-candidate":
        if source_root is not None:
            raise ConfigError(
                "official backup E3 verifier does not accept source-root"
            )
        if (
            source_id is None
            or output_root is None
            or operation_id is None
            or intake_root is None
            or intake_id is None
            or intake_manifest_sha256 is None
            or keyring_id is None
            or keyring_path is None
            or schema_id is None
            or schema_manifest_sha256 is None
            or creator_operation_id is None
            or p2_id is None
            or p2_manifest_sha256 is None
            or p2_root is None
        ):
            raise ConfigError(
                "official backup E3 verifier requires explicit bindings"
            )
        from wechat_archive.experiments.official_backup_e3 import (
            verify_and_publish_official_backup_e3_candidate,
            verify_published_official_backup_e3_candidate,
        )

        code_commit = _git_head_clean()
        evidence = verify_and_publish_official_backup_e3_candidate(
            output_root=output_root,
            intake_root=intake_root,
            keyring_path=keyring_path,
            p2_root=p2_root,
            source_id=source_id,
            intake_id=intake_id,
            intake_manifest_sha256=intake_manifest_sha256,
            keyring_id=keyring_id,
            schema_id=schema_id,
            schema_manifest_sha256=schema_manifest_sha256,
            p2_id=p2_id,
            p2_manifest_sha256=p2_manifest_sha256,
            pc_archive_version_id=pc_archive_version_id,
            pc_archive_manifest_sha256=pc_archive_manifest_sha256,
            e3_id=artifact_id,
            creator_operation_id=creator_operation_id,
            operation_id=operation_id,
            code_commit=code_commit,
        )
        verified = verify_published_official_backup_e3_candidate(
            output_root / "derived" / artifact_id,
            expected_e3_id=artifact_id,
            expected_manifest_sha256=evidence["manifest_sha256"],
        )
        return (
            f"artifact_kind={artifact_kind} artifact_id={artifact_id} "
            f"manifest_sha256={verified['manifest_sha256']} "
            f"text_extent_count={verified['text_extent_count']} "
            f"text_ciphertext_bytes={verified['text_ciphertext_bytes']} "
            f"media_group_count={verified['media_group_count']} "
            f"media_ciphertext_bytes={verified['media_ciphertext_bytes']} "
            "verifier_conclusion=success published=true"
        )
    artifact = _artifact_path(config, artifact_kind, artifact_id)
    if artifact_kind == "snapshot":
        from wechat_archive.verification import verify_a7a_snapshot

        evidence = verify_a7a_snapshot(artifact)
        details = (
            f"source_file_count={evidence['source_file_count']} "
            f"source_total_size={evidence['source_total_size']} "
            f"verification_basis={evidence['verification_basis']}"
        )
    elif artifact_kind == "materialization":
        from wechat_archive.verification import verify_a7b_materialization

        evidence = verify_a7b_materialization(
            artifact,
            config.snapshots_root / artifact_id,
        )
        details = (
            f"source_snapshot_id={evidence['source_snapshot_id']} "
            f"source_snapshot_manifest_sha256="
            f"{evidence['source_snapshot_manifest_sha256']} "
            f"database_count={evidence['database_count']} "
            f"materialized_count={evidence['materialized_count']} "
            f"empty_count={evidence['empty_count']} "
            f"failed_count={evidence['failed_count']} "
            f"output_bytes={evidence['output_bytes']}"
        )
    elif artifact_kind == "schema-inventory":
        from wechat_archive.analysis.schema_inventory import (
            verify_schema_inventory,
        )

        evidence = verify_schema_inventory(
            artifact,
            config.materializations_root / artifact_id,
            config.snapshots_root / artifact_id,
        )
        details = (
            f"source_snapshot_id={evidence['source_snapshot_id']} "
            f"source_snapshot_manifest_sha256="
            f"{evidence['source_snapshot_manifest_sha256']} "
            f"source_materialization_id="
            f"{evidence['source_materialization_id']} "
            f"database_count={evidence['database_count']} "
            f"schema_object_count={evidence['schema_object_count']} "
            f"semantic_interpretation="
            f"{evidence['semantic_interpretation']}"
        )
    elif artifact_kind == "input-lock":
        from wechat_archive.analysis.verified_input import (
            verify_verified_input_lock,
        )

        evidence = verify_verified_input_lock(
            artifact,
            config.snapshots_root,
            config.materializations_root,
            config.schema_inventories_root,
            expected_input_lock_id=artifact_id,
        )
        details = (
            f"source_artifact_id={evidence['source_artifact_id']} "
            f"snapshot_manifest_sha256="
            f"{evidence['snapshot_manifest_sha256']} "
            f"materialization_manifest_sha256="
            f"{evidence['materialization_manifest_sha256']} "
            f"schema_inventory_manifest_sha256="
            f"{evidence['schema_inventory_manifest_sha256']} "
            f"source_file_count={evidence['source_file_count']} "
            f"source_total_bytes={evidence['source_total_bytes']} "
            f"database_materialization_complete=true "
            f"source_object_coverage_complete=false "
            f"semantic_interpretation=none"
        )
    elif artifact_kind == "file-topology-inventory":
        from wechat_archive.analysis.real_file_topology import (
            mark_file_topology_operation_verified,
            verify_real_file_topology_inventory,
        )

        evidence = verify_real_file_topology_inventory(
            artifact,
            config.input_locks_root,
            config.snapshots_root,
            config.materializations_root,
            config.schema_inventories_root,
        )
        mark_file_topology_operation_verified(
            Path(__file__).resolve().parents[2]
            / "runtime"
            / "discovery",
            artifact_id=artifact_id,
            manifest_sha256=evidence["manifest_sha256"],
        )
        mapping = evidence["materialization_mapping"]
        details = (
            f"input_lock_id={evidence['input_lock_id']} "
            f"input_lock_manifest_sha256="
            f"{evidence['input_lock_manifest_sha256']} "
            f"expected_file_count={evidence['expected_file_count']} "
            f"expected_total_bytes={evidence['expected_total_bytes']} "
            f"observed_file_count={evidence['observed_file_count']} "
            f"observed_total_bytes={evidence['observed_total_bytes']} "
            f"mapped_database_count={mapping['mapped_database_count']} "
            f"mapping_complete=true "
            f"semantic_interpretation=none"
        )
    elif artifact_kind == "native-architecture-map":
        from wechat_archive.analysis.native_architecture import (
            verify_native_architecture_map,
        )

        evidence = verify_native_architecture_map(
            artifact,
            config.file_topology_inventories_root,
            config.input_locks_root,
            config.snapshots_root,
            config.materializations_root,
            config.schema_inventories_root,
        )
        classifications = evidence["classification_counts"]
        details = (
            f"source_file_topology_id="
            f"{evidence['source_file_topology_id']} "
            f"source_file_topology_manifest_sha256="
            f"{evidence['source_file_topology_manifest_sha256']} "
            f"section_count={evidence['section_count']} "
            f"claim_count={evidence['claim_count']} "
            f"observed_static={classifications['observed_static']} "
            f"semantic_candidate={classifications['semantic_candidate']} "
            f"deferred_to_01B={classifications['deferred_to_01B']} "
            f"business_row_read=false "
            f"source_object_coverage_complete=false "
            f"semantic_interpretation=candidates_only_not_verified"
        )
    elif artifact_kind == "media-recoverability-census":
        from wechat_archive.analysis.media_census import (
            verify_media_recoverability_census,
        )

        evidence = verify_media_recoverability_census(
            artifact,
            config.native_architecture_maps_root,
            config.file_topology_inventories_root,
            config.input_locks_root,
            config.snapshots_root,
            config.materializations_root,
            config.schema_inventories_root,
        )
        details = (
            f"source_native_architecture_id="
            f"{evidence['source_native_architecture_id']} "
            f"source_native_architecture_manifest_sha256="
            f"{evidence['source_native_architecture_manifest_sha256']} "
            f"physical_candidate_count="
            f"{evidence['physical_candidate_count']} "
            f"physical_total_bytes={evidence['physical_total_bytes']} "
            f"recognized_signature_count="
            f"{evidence['recognized_signature_count']} "
            f"unknown_signature_count="
            f"{evidence['unknown_signature_count']} "
            f"reference_candidate_count="
            f"{evidence['reference_candidate_count']} "
            f"association_edge_count="
            f"{evidence['association_edge_count']} "
            f"byte_equivalence_group_count="
            f"{evidence['byte_equivalence_group_count']} "
            f"duplicate_byte_group_count="
            f"{evidence['duplicate_byte_group_count']} "
            f"full_decoder_run=false "
            f"reference_semantics_verified=false "
            f"source_object_coverage_complete=false "
            f"ddl_readiness=false"
        )
    elif artifact_kind == "static-storage-profile":
        from wechat_archive.analysis.static_storage_profile import (
            mark_static_storage_profile_operation_verified,
            verify_real_static_storage_profile,
        )

        evidence = verify_real_static_storage_profile(
            artifact,
            config.media_censuses_root,
            config.native_architecture_maps_root,
            config.file_topology_inventories_root,
            config.input_locks_root,
            config.snapshots_root,
            config.materializations_root,
            config.schema_inventories_root,
            config.static_storage_profile_scratch_root,
        )
        mark_static_storage_profile_operation_verified(
            Path(__file__).resolve().parents[2]
            / "runtime"
            / "static-storage-profile",
            artifact_id=artifact_id,
            manifest_sha256=evidence["manifest_sha256"],
        )
        details = (
            f"source_media_census_id={evidence['source_media_census_id']} "
            f"source_media_census_manifest_sha256="
            f"{evidence['source_media_census_manifest_sha256']} "
            f"materialized_database_count="
            f"{evidence['materialized_database_count']} "
            f"table_count={evidence['table_count']} "
            f"row_count={evidence['row_count']} "
            f"candidate_non_null_value_count="
            f"{evidence['candidate_non_null_value_count']} "
            f"benchmark_record_count={evidence['benchmark_record_count']} "
            f"query_case_count={evidence['query_case_count']} "
            f"cas_file_count={evidence['cas_file_count']} "
            f"cas_total_bytes={evidence['cas_total_bytes']} "
            f"markdown_file_count={evidence['markdown_file_count']} "
            f"markdown_total_bytes={evidence['markdown_total_bytes']} "
            f"semantic_interpretation="
            f"{evidence['semantic_interpretation']} "
            f"source_object_coverage_complete=false "
            f"performance_decision={evidence['performance_decision']}"
        )
    elif artifact_kind == "media-characterization":
        from wechat_archive.analysis.media_characterization import (
            mark_media_characterization_operation_verified,
            verify_media_characterization,
        )

        evidence = verify_media_characterization(
            artifact,
            config.media_censuses_root,
            config.native_architecture_maps_root,
            config.file_topology_inventories_root,
            config.input_locks_root,
            config.snapshots_root,
            config.materializations_root,
            config.schema_inventories_root,
        )
        mark_media_characterization_operation_verified(
            Path(__file__).resolve().parents[2]
            / "runtime"
            / "media-characterization",
            artifact_id=artifact_id,
            manifest_sha256=evidence["manifest_sha256"],
        )
        details = (
            f"source_media_census_id={evidence['source_media_census_id']} "
            f"source_media_census_manifest_sha256="
            f"{evidence['source_media_census_manifest_sha256']} "
            f"physical_image_count={evidence['physical_image_count']} "
            f"physical_image_bytes={evidence['physical_image_bytes']} "
            f"decoded_physical_image_count="
            f"{evidence['decoded_physical_image_count']} "
            f"database_blob_count={evidence['database_blob_count']} "
            f"decoded_database_blob_image_count="
            f"{evidence['decoded_database_blob_image_count']} "
            f"database_blob_scope_complete="
            f"{str(evidence['database_blob_scope_complete']).lower()} "
            f"database_blob_schema_unavailable_table_count="
            f"{evidence['database_blob_schema_unavailable_table_count']} "
            f"pixel_decode_run=true video_decode_run=false "
            f"semantic_interpretation=none "
            f"source_object_coverage_complete=false"
        )
    elif artifact_kind == "production-static-source-contract":
        from wechat_archive.analysis.production_static_contract import (
            mark_production_static_source_contract_verified,
            verify_production_static_source_contract,
        )

        evidence = verify_production_static_source_contract(
            artifact,
            config.native_architecture_maps_root,
            config.media_characterizations_root,
            config.media_censuses_root,
            config.file_topology_inventories_root,
            config.input_locks_root,
            config.snapshots_root,
            config.materializations_root,
            config.schema_inventories_root,
        )
        mark_production_static_source_contract_verified(
            Path(__file__).resolve().parents[2]
            / "runtime"
            / "production-static-source-contract",
            artifact_id=artifact_id,
            manifest_sha256=evidence["manifest_sha256"],
        )
        details = (
            f"source_native_architecture_id="
            f"{evidence['source_native_architecture_id']} "
            f"source_media_characterization_id="
            f"{evidence['source_media_characterization_id']} "
            f"source_materialization_id="
            f"{evidence['source_materialization_id']} "
            f"database_count={evidence['database_count']} "
            f"table_count={evidence['table_count']} "
            f"row_count={evidence['row_count']} "
            f"field_count={evidence['field_count']} "
            f"opaque_field_count={evidence['opaque_field_count']} "
            f"excluded_table_count={evidence['excluded_table_count']} "
            f"video_excluded_count={evidence['video_excluded_count']} "
            f"video_excluded_bytes={evidence['video_excluded_bytes']} "
            f"checkpoint_kind={evidence['checkpoint_kind']} "
            f"cursor=null "
            f"static_contract_decision_candidate="
            f"{evidence['static_contract_decision_candidate']} "
            f"source_object_coverage_complete=false"
        )
    elif artifact_kind == "authority-store":
        from wechat_archive.storage.authority_import import (
            mark_authority_store_verified,
            verify_authority_store,
        )

        evidence = verify_authority_store(artifact)
        mark_authority_store_verified(
            Path(__file__).resolve().parents[2]
            / "runtime"
            / "authority-import",
            artifact_id=artifact_id,
            manifest_sha256=evidence["manifest_sha256"],
        )
        outcomes = evidence["outcome_counts"]
        media = evidence["media_outcome_counts"]
        details = (
            f"production_contract_id="
            f"{evidence['production_contract_id']} "
            f"production_contract_manifest_sha256="
            f"{evidence['production_contract_manifest_sha256']} "
            f"expected_count={evidence['expected_count']} "
            f"database_occurrence_count="
            f"{evidence['database_occurrence_count']} "
            f"media_occurrence_count="
            f"{evidence['media_occurrence_count']} "
            f"normalized_count={outcomes['normalized']} "
            f"opaque_count={outcomes['opaque']} "
            f"excluded_count={outcomes['excluded']} "
            f"missing_count={outcomes['missing']} "
            f"failed_count={outcomes['failed']} "
            f"media_normalized_count={media['normalized']} "
            f"media_excluded_count={media['excluded']} "
            f"cas_unique_object_count="
            f"{evidence['cas_unique_object_count']} "
            f"cas_unique_bytes={evidence['cas_unique_bytes']} "
            f"cas_reference_count={evidence['cas_reference_count']} "
            f"checkpoint_kind={evidence['checkpoint_kind']} "
            f"cursor=null source_object_coverage_complete=true "
            f"media_cas_coverage_complete=true "
            f"semantic_interpretation=neutral_candidates_only"
        )
    elif artifact_kind == "archive-version":
        from wechat_archive.query.archive_version import (
            archive_version_bindings,
            cleanup_archive_version_scratch,
            mark_archive_version_verified,
            verify_archive_version,
        )

        project_root = Path(__file__).resolve().parents[2]
        scratch_root = (
            project_root / "runtime" / "archive-version-scratch"
        )
        bindings = archive_version_bindings(artifact)
        evidence = verify_archive_version(
            artifact,
            config.authority_stores_root / bindings["authority_id"],
            config.production_static_source_contracts_root
            / bindings["production_contract_id"],
            local_scratch_root=scratch_root,
        )
        mark_archive_version_verified(
            project_root / "runtime" / "archive-version",
            artifact_id=artifact_id,
            manifest_sha256=evidence["manifest_sha256"],
        )
        cleanup_archive_version_scratch(
            scratch_root,
            operation_id=evidence["operation_id"],
        )
        details = (
            f"authority_id={evidence['authority_id']} "
            f"authority_manifest_sha256="
            f"{evidence['authority_manifest_sha256']} "
            f"member_count={evidence['member_count']} "
            f"indexed_text_value_count="
            f"{evidence['indexed_text_value_count']} "
            f"query_database_bytes={evidence['query_database_bytes']} "
            f"active_version=false "
            f"semantic_interpretation=neutral_candidates_only "
            f"verifier_conclusion=success"
        )
    elif artifact_kind == "semantic-archive-version":
        from wechat_archive.query.semantic_archive import (
            cleanup_semantic_version_scratch,
            mark_semantic_version_verified,
            semantic_archive_bindings,
            verify_semantic_archive_version,
        )

        project_root = Path(__file__).resolve().parents[2]
        bindings = semantic_archive_bindings(artifact)
        scratch_root = (
            project_root
            / "runtime"
            / "semantic-archive-version-scratch"
        )
        evidence = verify_semantic_archive_version(
            artifact,
            authority_artifact=(
                config.authority_stores_root / bindings["authority_id"]
            ),
            contract_artifact=(
                config.production_static_source_contracts_root
                / bindings["production_contract_id"]
            ),
            neutral_archive_version=(
                config.archive_versions_root
                / bindings["neutral_archive_version_id"]
            ),
            authority_runtime_root=(
                project_root / "runtime" / "authority-import"
            ),
            archive_version_runtime_root=(
                project_root / "runtime" / "archive-version"
            ),
            local_scratch_root=scratch_root,
        )
        mark_semantic_version_verified(
            project_root / "runtime" / "semantic-archive-version",
            artifact_id=artifact_id,
            manifest_sha256=evidence["manifest_sha256"],
        )
        cleanup_semantic_version_scratch(
            scratch_root,
            operation_id=evidence["operation_id"],
        )
        details = (
            f"message_count={evidence['message_count']} "
            f"conversation_count={evidence['conversation_count']} "
            f"time_mapped_count={evidence['time_mapped_count']} "
            f"sender_mapped_count={evidence['sender_mapped_count']} "
            f"resource_linked_message_count="
            f"{evidence['resource_linked_message_count']} "
            f"direct_cas_linked_message_count="
            f"{evidence['direct_cas_linked_message_count']} "
            f"semantic_interpretation=snapshot_local_messages_v1 "
            f"verifier_conclusion=success"
        )
    elif artifact_kind == "identity-projection":
        from wechat_archive.query.identity_projection import (
            mark_identity_projection_verified,
            verify_identity_projection,
        )

        project_root = Path(__file__).resolve().parents[2]
        evidence = verify_identity_projection(
            artifact,
            input_locks_root=config.input_locks_root,
            materializations_root=config.materializations_root,
            archive_versions_root=config.archive_versions_root,
            semantic_runtime_root=(
                project_root / "runtime" / "semantic-archive-version"
            ),
            local_scratch_root=(
                project_root / "runtime" / "identity-projection-scratch"
            ),
        )
        mark_identity_projection_verified(
            project_root / "runtime" / "identity-projection",
            artifact_id=artifact_id,
            manifest_sha256=evidence["manifest_sha256"],
        )
        details = (
            f"conversation_count={evidence['conversation_count']} "
            f"conversation_named_count="
            f"{evidence['conversation_named_count']} "
            f"distinct_sender_count={evidence['distinct_sender_count']} "
            f"distinct_sender_named_count="
            f"{evidence['distinct_sender_named_count']} "
            f"group_member_edge_count="
            f"{evidence['group_member_edge_count']} "
            f"group_member_named_count="
            f"{evidence['group_member_named_count']} "
            f"semantic_interpretation="
            f"snapshot_local_identity_labels_v1 "
            f"verifier_conclusion=success"
        )
    else:
        from wechat_archive.query.media_link_projection import (
            mark_media_link_projection_verified,
            verify_media_link_projection,
        )

        project_root = Path(__file__).resolve().parents[2]
        evidence = verify_media_link_projection(
            artifact,
            input_locks_root=config.input_locks_root,
            materializations_root=config.materializations_root,
            snapshots_root=config.snapshots_root,
            archive_versions_root=config.archive_versions_root,
            semantic_runtime_root=(
                project_root / "runtime" / "semantic-archive-version"
            ),
            local_scratch_root=(
                project_root / "runtime" / "media-link-verifier-scratch"
            ),
        )
        mark_media_link_projection_verified(
            project_root / "runtime" / "media-link-projection",
            artifact_id=artifact_id,
            manifest_sha256=evidence["manifest_sha256"],
        )
        details = (
            f"resource_link_count={evidence['resource_link_count']} "
            f"exact_file_link_count={evidence['exact_file_link_count']} "
            f"unique_exact_source_file_count="
            f"{evidence['unique_exact_source_file_count']} "
            f"decoded_source_file_count="
            f"{evidence['decoded_source_file_count']} "
            f"decoded_unique_object_count="
            f"{evidence['decoded_unique_object_count']} "
            f"original_role_verified=false "
            f"video_content_read=false "
            f"verifier_conclusion=success"
        )
    return (
        f"artifact_kind={artifact_kind} artifact_id={artifact_id} "
        f"manifest_sha256={evidence['manifest_sha256']} {details}"
    )


def _run_official_backup_intake(
    config: ArchiveConfig,
    source_id: str,
    intake_id: str,
    *,
    source_root: Path,
    output_root: Path,
    operation_id: str,
    io_rate_limit_mib_per_second: int,
) -> str:
    from wechat_archive.sources.official_backup import (
        create_official_backup_intake,
    )

    code_commit = _git_head_clean()
    evidence = create_official_backup_intake(
        source_root=source_root,
        output_root=output_root,
        source_id=source_id,
        intake_id=intake_id,
        operation_id=operation_id,
        code_commit=code_commit,
        rate_limit_mib_per_second=io_rate_limit_mib_per_second,
        conflicting_lock_paths=_official_backup_conflicting_locks(config),
        forbidden_output_roots=(config.workspace,),
    )
    return (
        f"source_id={source_id} intake_id={intake_id} "
        f"operation_id={operation_id} "
        f"staging_ready={str(evidence['staging_ready']).lower()} "
        "published=false"
    )


def _run_official_backup_key_observe(
    source_id: str,
    intake_id: str,
    observation_id: str,
    *,
    intake_root: Path,
    output_root: Path,
    intake_manifest_sha256: str,
    operation_id: str,
    client_version: str,
    exe_path: Path,
    dll_path: Path,
    expected_exe_sha256: str,
    expected_dll_sha256: str,
) -> str:
    from wechat_archive.experiments.official_backup_key import (
        observe_official_backup_key,
    )

    code_commit = _git_head_clean()
    evidence = observe_official_backup_key(
        intake_root=intake_root,
        output_root=output_root,
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        observation_id=observation_id,
        operation_id=operation_id,
        code_commit=code_commit,
        client_version=client_version,
        exe_path=exe_path,
        dll_path=dll_path,
        expected_exe_sha256=expected_exe_sha256,
        expected_dll_sha256=expected_dll_sha256,
    )
    return (
        f"observation_id={observation_id} "
        f"key_status={evidence['key_status']} "
        f"page_hmac_match="
        f"{str(evidence['page_hmac_match']).lower()} "
        f"staging_ready={str(evidence['staging_ready']).lower()} "
        "published=false"
    )


def _run_official_backup_keyring(
    source_id: str,
    intake_id: str,
    keyring_id: str,
    *,
    intake_root: Path,
    output_root: Path,
    intake_manifest_sha256: str,
    operation_id: str,
    client_version: str,
    exe_path: Path,
    dll_path: Path,
    expected_exe_sha256: str,
    expected_dll_sha256: str,
) -> str:
    from wechat_archive.experiments.official_backup_secure import (
        acquire_official_backup_keyring,
    )

    code_commit = _git_head_clean()
    evidence = acquire_official_backup_keyring(
        intake_root=intake_root,
        output_root=output_root,
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_id=keyring_id,
        operation_id=operation_id,
        code_commit=code_commit,
        client_version=client_version,
        exe_path=exe_path,
        dll_path=dll_path,
        expected_exe_sha256=expected_exe_sha256,
        expected_dll_sha256=expected_dll_sha256,
    )
    return (
        f"keyring_id={keyring_id} "
        f"key_status={evidence['key_status']} "
        "page_hmac_match=true staging_ready=true published=false"
    )


def _run_official_backup_schema(
    source_id: str,
    intake_id: str,
    schema_id: str,
    *,
    intake_root: Path,
    output_root: Path,
    intake_manifest_sha256: str,
    keyring_id: str,
    keyring_path: Path,
    operation_id: str,
) -> str:
    from wechat_archive.experiments.official_backup_secure import (
        create_official_backup_schema,
    )

    code_commit = _git_head_clean()
    evidence = create_official_backup_schema(
        intake_root=intake_root,
        output_root=output_root,
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_path=keyring_path,
        keyring_id=keyring_id,
        schema_id=schema_id,
        operation_id=operation_id,
        code_commit=code_commit,
    )
    return (
        f"schema_artifact_id={schema_id} "
        f"schema_read={str(evidence['schema_read']).lower()} "
        "business_rows_read=false staging_ready=true published=false"
    )


def _run_official_backup_e1_sample(
    config: ArchiveConfig,
    source_id: str,
    intake_id: str,
    e1_id: str,
    *,
    source_root: Path,
    intake_root: Path,
    output_root: Path,
    intake_manifest_sha256: str,
    keyring_id: str,
    keyring_path: Path,
    schema_id: str,
    schema_root: Path,
    schema_manifest_sha256: str,
    operation_id: str,
) -> str:
    from wechat_archive.experiments.official_backup_e1 import (
        create_official_backup_e1_sample,
    )

    code_commit = _git_head_clean()
    evidence = create_official_backup_e1_sample(
        source_root=source_root,
        intake_root=intake_root,
        output_root=output_root,
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_path=keyring_path,
        keyring_id=keyring_id,
        schema_root=schema_root,
        schema_id=schema_id,
        schema_manifest_sha256=schema_manifest_sha256,
        e1_id=e1_id,
        operation_id=operation_id,
        code_commit=code_commit,
        conflicting_lock_paths=_official_backup_conflicting_locks(config),
        forbidden_output_roots=(config.workspace,),
    )
    return (
        f"e1_artifact_id={e1_id} "
        f"text_ciphertext_bytes="
        f"{evidence['text_ciphertext_bytes']} "
        f"media_ciphertext_bytes="
        f"{evidence['media_ciphertext_bytes']} "
        "source_stable=true plaintext_persisted=false "
        "staging_ready=true published=false"
    )


def _run_official_backup_e1_locator_oracle(
    config: ArchiveConfig,
    source_id: str,
    intake_id: str,
    oracle_id: str,
    *,
    intake_root: Path,
    output_root: Path,
    intake_manifest_sha256: str,
    keyring_id: str,
    keyring_path: Path,
    schema_id: str,
    schema_root: Path,
    schema_manifest_sha256: str,
    operation_id: str,
) -> str:
    from wechat_archive.experiments.official_backup_e1_d1 import (
        create_official_backup_e1_locator_oracle,
    )

    code_commit = _git_head_clean()
    evidence = create_official_backup_e1_locator_oracle(
        intake_root=intake_root,
        output_root=output_root,
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_path=keyring_path,
        keyring_id=keyring_id,
        schema_root=schema_root,
        schema_id=schema_id,
        schema_manifest_sha256=schema_manifest_sha256,
        oracle_id=oracle_id,
        operation_id=operation_id,
        code_commit=code_commit,
        conflicting_lock_paths=_official_backup_conflicting_locks(config),
        forbidden_output_roots=(config.workspace,),
    )
    return (
        f"oracle_artifact_id={oracle_id} "
        f"diagnosis_status={evidence['diagnosis_status']} "
        f"root_cause_classification="
        f"{evidence['root_cause_classification']} "
        "row_values_returned=false "
        "backupfiles_source_accessed=false "
        "staging_ready=true published=false"
    )


def _run_official_backup_e2_locator_topology(
    config: ArchiveConfig,
    source_id: str,
    intake_id: str,
    topology_id: str,
    *,
    intake_root: Path,
    output_root: Path,
    intake_manifest_sha256: str,
    keyring_id: str,
    keyring_path: Path,
    schema_id: str,
    schema_root: Path,
    schema_manifest_sha256: str,
    d1_root: Path,
    d1_id: str,
    d1_manifest_sha256: str,
    operation_id: str,
) -> str:
    from wechat_archive.experiments.official_backup_e2_d2 import (
        create_official_backup_e2_locator_topology,
    )

    code_commit = _git_head_clean()
    evidence = create_official_backup_e2_locator_topology(
        intake_root=intake_root,
        output_root=output_root,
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
        topology_id=topology_id,
        operation_id=operation_id,
        code_commit=code_commit,
        conflicting_lock_paths=_official_backup_conflicting_locks(config),
        forbidden_output_roots=(config.workspace,),
    )
    return (
        f"topology_artifact_id={topology_id} "
        f"decision_status={evidence['decision_status']} "
        f"conclusion={evidence['conclusion']} "
        "locator_values_returned=false "
        "backupfiles_source_accessed=false "
        "staging_ready=true published=false"
    )


def _run_official_backup_e2_text_format_sample(
    config: ArchiveConfig,
    source_id: str,
    intake_id: str,
    p1_id: str,
    *,
    source_root: Path,
    intake_root: Path,
    output_root: Path,
    intake_manifest_sha256: str,
    keyring_id: str,
    keyring_path: Path,
    schema_id: str,
    schema_root: Path,
    schema_manifest_sha256: str,
    d1_id: str,
    d1_manifest_sha256: str,
    d2_root: Path,
    d2_id: str,
    d2_manifest_sha256: str,
    d2_creator_operation_id: str,
    d2_verifier_operation_id: str,
    operation_id: str,
) -> str:
    from wechat_archive.experiments.official_backup_e2_p1 import (
        create_official_backup_e2_text_format_sample,
    )

    code_commit = _git_head_clean()
    evidence = create_official_backup_e2_text_format_sample(
        source_root=source_root,
        intake_root=intake_root,
        output_root=output_root,
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_path=keyring_path,
        keyring_id=keyring_id,
        schema_root=schema_root,
        schema_id=schema_id,
        schema_manifest_sha256=schema_manifest_sha256,
        d1_id=d1_id,
        d1_manifest_sha256=d1_manifest_sha256,
        d2_root=d2_root,
        d2_id=d2_id,
        d2_manifest_sha256=d2_manifest_sha256,
        d2_creator_operation_id=d2_creator_operation_id,
        d2_verifier_operation_id=d2_verifier_operation_id,
        p1_id=p1_id,
        operation_id=operation_id,
        code_commit=code_commit,
        conflicting_lock_paths=_official_backup_conflicting_locks(config),
        forbidden_output_roots=(config.workspace,),
    )
    return (
        f"p1_artifact_id={p1_id} "
        f"text_ciphertext_bytes="
        f"{evidence['text_ciphertext_bytes']} "
        "source_payload_ranges_read=1 "
        "source_stable=true plaintext_persisted=false "
        "staging_ready=true published=false"
    )


def _run_official_backup_e2_protobuf_compatibility(
    config: ArchiveConfig,
    source_id: str,
    intake_id: str,
    p2_id: str,
    *,
    intake_root: Path,
    keyring_path: Path,
    schema_root: Path,
    d1_root: Path,
    d2_root: Path,
    p1_private_root: Path,
    p1_state_path: Path,
    output_root: Path,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    schema_manifest_sha256: str,
    d1_id: str,
    d1_manifest_sha256: str,
    d2_id: str,
    d2_manifest_sha256: str,
    d2_creator_operation_id: str,
    d2_verifier_operation_id: str,
    p1_id: str,
    p1_creator_operation_id: str,
    p1_code_commit: str,
    p1_private_commitment: str,
    operation_id: str,
) -> str:
    from wechat_archive.experiments.official_backup_e2_p2 import (
        create_official_backup_e2_protobuf_compatibility,
    )

    code_commit = _git_head_clean()
    evidence = create_official_backup_e2_protobuf_compatibility(
        intake_root=intake_root,
        keyring_path=keyring_path,
        schema_root=schema_root,
        d1_root=d1_root,
        d2_root=d2_root,
        p1_private_root=p1_private_root,
        p1_state_path=p1_state_path,
        output_root=output_root,
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_id=keyring_id,
        schema_id=schema_id,
        schema_manifest_sha256=schema_manifest_sha256,
        d1_id=d1_id,
        d1_manifest_sha256=d1_manifest_sha256,
        d2_id=d2_id,
        d2_manifest_sha256=d2_manifest_sha256,
        d2_creator_operation_id=d2_creator_operation_id,
        d2_verifier_operation_id=d2_verifier_operation_id,
        p1_id=p1_id,
        p1_creator_operation_id=p1_creator_operation_id,
        p1_code_commit=p1_code_commit,
        p1_private_commitment=p1_private_commitment,
        p2_id=p2_id,
        operation_id=operation_id,
        code_commit=code_commit,
        forbidden_output_roots=(config.workspace,),
    )
    return (
        f"p2_artifact_id={p2_id} "
        f"protobuf_message_count={evidence['protobuf_message_count']} "
        f"historical_wire_profile_status="
        f"{evidence['historical_wire_profile_status']} "
        "source_payload_ranges_read=0 "
        "intake_database_content_read=false "
        "staging_ready=true published=false"
    )


def _run_official_backup_e3_candidate(
    config: ArchiveConfig,
    source_id: str,
    intake_id: str,
    e3_id: str,
    *,
    source_root: Path,
    intake_root: Path,
    keyring_path: Path,
    schema_root: Path,
    p2_root: Path,
    output_root: Path,
    pc_query_db: Path | None,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    schema_manifest_sha256: str,
    p2_id: str,
    p2_manifest_sha256: str,
    pc_archive_version_id: str | None,
    pc_archive_manifest_sha256: str | None,
    operation_id: str,
) -> str:
    from wechat_archive.experiments.official_backup_e3 import (
        create_official_backup_e3_candidate,
    )

    code_commit = _git_head_clean()
    evidence = create_official_backup_e3_candidate(
        source_root=source_root,
        intake_root=intake_root,
        keyring_path=keyring_path,
        schema_root=schema_root,
        p2_root=p2_root,
        output_root=output_root,
        pc_query_db=pc_query_db,
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_id=keyring_id,
        schema_id=schema_id,
        schema_manifest_sha256=schema_manifest_sha256,
        p2_id=p2_id,
        p2_manifest_sha256=p2_manifest_sha256,
        pc_archive_version_id=pc_archive_version_id,
        pc_archive_manifest_sha256=pc_archive_manifest_sha256,
        e3_id=e3_id,
        operation_id=operation_id,
        code_commit=code_commit,
        conflicting_lock_paths=_official_backup_conflicting_locks(config),
    )
    return (
        f"e3_artifact_id={e3_id} "
        f"text_extent_count={evidence['text_extent_count']} "
        f"text_ciphertext_bytes={evidence['text_ciphertext_bytes']} "
        f"message_count={evidence['message_count']} "
        f"media_group_count={evidence['media_group_count']} "
        f"media_ciphertext_bytes={evidence['media_ciphertext_bytes']} "
        "source_stable=true staging_ready=true published=false"
    )


def _run_schema_inventory(
    config: ArchiveConfig,
    materialization_id: str,
) -> str:
    from wechat_archive.analysis.schema_inventory import (
        publish_schema_inventory,
    )

    materialization = config.materializations_root / materialization_id
    published = publish_schema_inventory(
        materialization,
        config.snapshots_root / materialization_id,
        config.schema_inventories_root,
    )
    return f"materialization_id={published.name}"


def _run_input_lock(
    config: ArchiveConfig,
    artifact_id: str,
    *,
    snapshot_manifest_sha256: str,
    materialization_manifest_sha256: str,
    schema_inventory_manifest_sha256: str,
    recovery_runtime_commit: str,
    materialization_verifier_fix_commit: str,
    synthetic_discovery_scaffold_commit: str,
) -> str:
    from wechat_archive.analysis.verified_input import (
        publish_verified_input_lock,
    )

    code_commit = _git_head_clean()
    published = publish_verified_input_lock(
        config.snapshots_root / artifact_id,
        config.materializations_root / artifact_id,
        config.schema_inventories_root / artifact_id,
        config.input_locks_root,
        expected_snapshot_manifest_sha256=snapshot_manifest_sha256,
        expected_materialization_manifest_sha256=(
            materialization_manifest_sha256
        ),
        expected_schema_inventory_manifest_sha256=(
            schema_inventory_manifest_sha256
        ),
        recovery_runtime_commit=recovery_runtime_commit,
        materialization_verifier_fix_commit=(
            materialization_verifier_fix_commit
        ),
        synthetic_discovery_scaffold_commit=(
            synthetic_discovery_scaffold_commit
        ),
        verifier_code_commit=code_commit,
    )
    return f"input_lock_id={published.name} code_commit={code_commit}"


def _run_file_topology_inventory(
    config: ArchiveConfig,
    input_lock_id: str,
    operation_id: str,
) -> str:
    from wechat_archive.analysis.real_file_topology import (
        publish_real_file_topology_inventory,
    )

    code_commit = _git_head_clean()
    published = publish_real_file_topology_inventory(
        config.input_locks_root / input_lock_id,
        config.snapshots_root,
        config.materializations_root,
        config.schema_inventories_root,
        config.file_topology_inventories_root,
        code_commit=code_commit,
        runtime_root=(
            Path(__file__).resolve().parents[2]
            / "runtime"
            / "discovery"
        ),
        operation_id=operation_id,
    )
    return (
        f"file_topology_inventory_id={published.name} "
        f"input_lock_id={input_lock_id} code_commit={code_commit}"
    )


def _run_native_architecture_map(
    config: ArchiveConfig,
    file_topology_inventory_id: str,
) -> str:
    from wechat_archive.analysis.native_architecture import (
        publish_native_architecture_map,
    )

    code_commit = _git_head_clean()
    published = publish_native_architecture_map(
        config.file_topology_inventories_root
        / file_topology_inventory_id,
        config.input_locks_root,
        config.snapshots_root,
        config.materializations_root,
        config.schema_inventories_root,
        config.native_architecture_maps_root,
        code_commit=code_commit,
    )
    return (
        f"native_architecture_map_id={published.name} "
        f"file_topology_inventory_id={file_topology_inventory_id} "
        f"code_commit={code_commit}"
    )


def _run_media_recoverability_census(
    config: ArchiveConfig,
    native_architecture_map_id: str,
    operation_id: str,
) -> str:
    from wechat_archive.analysis.media_census import (
        publish_media_recoverability_census,
    )

    code_commit = _git_head_clean()
    published = publish_media_recoverability_census(
        config.native_architecture_maps_root
        / native_architecture_map_id,
        config.file_topology_inventories_root,
        config.input_locks_root,
        config.snapshots_root,
        config.materializations_root,
        config.schema_inventories_root,
        config.media_censuses_root,
        code_commit=code_commit,
        runtime_root=(
            Path(__file__).resolve().parents[2]
            / "runtime"
            / "media-census"
        ),
        operation_id=operation_id,
    )
    return (
        f"media_census_id={published.name} "
        f"native_architecture_map_id={native_architecture_map_id} "
        f"code_commit={code_commit}"
    )


def _run_static_storage_profile(
    config: ArchiveConfig,
    media_census_id: str,
    operation_id: str,
) -> str:
    from wechat_archive.analysis.static_storage_profile import (
        publish_real_static_storage_profile,
    )

    code_commit = _git_head_clean()
    published = publish_real_static_storage_profile(
        config.media_censuses_root / media_census_id,
        config.native_architecture_maps_root,
        config.file_topology_inventories_root,
        config.input_locks_root,
        config.snapshots_root,
        config.materializations_root,
        config.schema_inventories_root,
        config.static_storage_profiles_root,
        config.static_storage_profile_scratch_root,
        code_commit=code_commit,
        runtime_root=(
            Path(__file__).resolve().parents[2]
            / "runtime"
            / "static-storage-profile"
        ),
        operation_id=operation_id,
    )
    return (
        f"static_storage_profile_id={published.name} "
        f"media_census_id={media_census_id} code_commit={code_commit}"
    )


def _run_media_characterization(
    config: ArchiveConfig,
    media_census_id: str,
    operation_id: str,
) -> str:
    from wechat_archive.analysis.media_characterization import (
        publish_media_characterization,
    )

    code_commit = _git_head_clean()
    published = publish_media_characterization(
        config.media_censuses_root / media_census_id,
        config.native_architecture_maps_root,
        config.file_topology_inventories_root,
        config.input_locks_root,
        config.snapshots_root,
        config.materializations_root,
        config.schema_inventories_root,
        config.media_characterizations_root,
        code_commit=code_commit,
        runtime_root=(
            Path(__file__).resolve().parents[2]
            / "runtime"
            / "media-characterization"
        ),
        operation_id=operation_id,
    )
    return (
        f"media_characterization_id={published.name} "
        f"media_census_id={media_census_id} code_commit={code_commit}"
    )


def _run_production_static_source_contract(
    config: ArchiveConfig,
    native_architecture_map_id: str,
    media_characterization_id: str,
    operation_id: str,
) -> str:
    from wechat_archive.analysis.production_static_contract import (
        publish_production_static_source_contract,
    )

    code_commit = _git_head_clean()
    published = publish_production_static_source_contract(
        config.native_architecture_maps_root / native_architecture_map_id,
        config.media_characterizations_root / media_characterization_id,
        config.media_censuses_root,
        config.file_topology_inventories_root,
        config.input_locks_root,
        config.snapshots_root,
        config.materializations_root,
        config.schema_inventories_root,
        config.production_static_source_contracts_root,
        code_commit=code_commit,
        runtime_root=(
            Path(__file__).resolve().parents[2]
            / "runtime"
            / "production-static-source-contract"
        ),
        operation_id=operation_id,
    )
    return (
        f"production_static_source_contract_id={published.name} "
        f"native_architecture_map_id={native_architecture_map_id} "
        f"media_characterization_id={media_characterization_id} "
        f"code_commit={code_commit}"
    )


def _run_authority_import(
    config: ArchiveConfig,
    production_contract_id: str,
    production_contract_manifest_sha256: str,
    operation_id: str,
) -> str:
    from wechat_archive.storage.authority_import import (
        publish_authority_store,
    )

    code_commit = _git_head_clean()
    published = publish_authority_store(
        config.production_static_source_contracts_root
        / production_contract_id,
        expected_contract_manifest_sha256=(
            production_contract_manifest_sha256
        ),
        native_maps_root=config.native_architecture_maps_root,
        media_characterizations_root=config.media_characterizations_root,
        media_censuses_root=config.media_censuses_root,
        file_topology_root=config.file_topology_inventories_root,
        input_locks_root=config.input_locks_root,
        snapshots_root=config.snapshots_root,
        materializations_root=config.materializations_root,
        schema_inventories_root=config.schema_inventories_root,
        authority_root=config.authority_stores_root,
        staging_root=config.authority_import_staging_root,
        runtime_root=(
            Path(__file__).resolve().parents[2]
            / "runtime"
            / "authority-import"
        ),
        code_commit=code_commit,
        operation_id=operation_id,
    )
    return (
        f"authority_store_id={published.name} "
        f"production_contract_id={production_contract_id} "
        f"code_commit={code_commit}"
    )


def _run_archive_version(
    config: ArchiveConfig,
    authority_id: str,
    authority_manifest_sha256: str,
    production_contract_id: str,
    operation_id: str,
    io_rate_limit_mib: int,
) -> str:
    from wechat_archive.query.archive_version import build_archive_version

    code_commit = _git_head_clean()
    project_root = Path(__file__).resolve().parents[2]
    published = build_archive_version(
        config.authority_stores_root / authority_id,
        config.production_static_source_contracts_root
        / production_contract_id,
        expected_authority_manifest_sha256=authority_manifest_sha256,
        authority_runtime_root=(
            Path(__file__).resolve().parents[2]
            / "runtime"
            / "authority-import"
        ),
        archive_versions_root=config.archive_versions_root,
        staging_root=config.archive_version_staging_root,
        local_scratch_root=(
            project_root / "runtime" / "archive-version-scratch"
        ),
        runtime_root=(
            project_root / "runtime" / "archive-version"
        ),
        code_commit=code_commit,
        operation_id=operation_id,
        io_rate_limit_bps=io_rate_limit_mib * 1024 * 1024,
        require_separate_volume=True,
    )
    return (
        f"archive_version_id={published.name} "
        f"authority_id={authority_id} code_commit={code_commit} "
        f"active_version=false"
    )


def _run_semantic_archive_version(
    config: ArchiveConfig,
    authority_id: str,
    authority_manifest_sha256: str,
    production_contract_id: str,
    neutral_archive_version_id: str,
    neutral_archive_version_manifest_sha256: str,
    operation_id: str,
    io_rate_limit_mib: int,
) -> str:
    from wechat_archive.query.semantic_archive import (
        build_semantic_archive_version,
    )

    code_commit = _git_head_clean()
    project_root = Path(__file__).resolve().parents[2]
    published = build_semantic_archive_version(
        config.authority_stores_root / authority_id,
        config.production_static_source_contracts_root
        / production_contract_id,
        config.archive_versions_root / neutral_archive_version_id,
        expected_authority_manifest_sha256=authority_manifest_sha256,
        expected_neutral_manifest_sha256=(
            neutral_archive_version_manifest_sha256
        ),
        authority_runtime_root=(
            project_root / "runtime" / "authority-import"
        ),
        archive_version_runtime_root=(
            project_root / "runtime" / "archive-version"
        ),
        archive_versions_root=config.archive_versions_root,
        staging_root=config.archive_version_staging_root,
        local_scratch_root=(
            project_root / "runtime" / "semantic-archive-version-scratch"
        ),
        runtime_root=(
            project_root / "runtime" / "semantic-archive-version"
        ),
        code_commit=code_commit,
        operation_id=operation_id,
        io_rate_limit_bps=io_rate_limit_mib * 1024 * 1024,
        require_separate_volume=True,
    )
    return (
        f"archive_version_id={published.name} authority_id={authority_id} "
        f"neutral_archive_version_id={neutral_archive_version_id} "
        f"code_commit={code_commit} active_version=false"
    )


def _run_semantic_query(
    config: ArchiveConfig,
    archive_version_id: str,
    request_id: str,
) -> str:
    from wechat_archive.analysis.real_artifact import (
        RealDiscoveryError,
        canonical_json,
        resolve_safe_path,
        write_json,
    )
    from wechat_archive.query.semantic_archive import run_semantic_query

    project_root = Path(__file__).resolve().parents[2]
    request_dir = resolve_safe_path(
        project_root / "runtime" / "semantic-query" / request_id,
        code="semantic_query_request_path_invalid",
        public_message="WP-21 semantic query request 路径无效",
    )
    request_path = request_dir / "request.json"
    response_path = request_dir / "response.json"
    temporary_path = request_dir / "response.json.tmp"
    if os.path.lexists(response_path) or os.path.lexists(temporary_path):
        raise RealDiscoveryError(
            "semantic_query_response_exists",
            "WP-21 semantic query response 已存在",
        )
    try:
        raw = request_path.read_bytes()
        request = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        raise RealDiscoveryError(
            "semantic_query_request_invalid",
            "WP-21 semantic query request 无效",
        ) from exc
    if not isinstance(request, dict) or canonical_json(request) != raw:
        raise RealDiscoveryError(
            "semantic_query_request_invalid",
            "WP-21 semantic query request 必须是确定性 JSON",
        )
    result = run_semantic_query(
        config.archive_versions_root / archive_version_id,
        request,
        runtime_root=(
            project_root / "runtime" / "semantic-archive-version"
        ),
    )
    write_json(temporary_path, result)
    os.replace(temporary_path, response_path)
    return (
        f"archive_version_id={archive_version_id} request_id={request_id} "
        f"mode={result['mode']} result_count={result['result_count']} "
        f"response_written=true"
    )


def _run_identity_projection(
    config: ArchiveConfig,
    input_lock_id: str,
    archive_version_id: str,
    archive_version_manifest_sha256: str,
    operation_id: str,
    io_rate_limit_mib: int,
) -> str:
    from wechat_archive.query.identity_projection import (
        build_identity_projection,
    )

    code_commit = _git_head_clean()
    project_root = Path(__file__).resolve().parents[2]
    published = build_identity_projection(
        input_lock=config.input_locks_root / input_lock_id,
        semantic_artifact=(
            config.archive_versions_root / archive_version_id
        ),
        expected_semantic_manifest_sha256=(
            archive_version_manifest_sha256
        ),
        materializations_root=config.materializations_root,
        identity_projections_root=config.identity_projections_root,
        staging_root=config.identity_projection_staging_root,
        local_scratch_root=(
            project_root / "runtime" / "identity-projection-scratch"
        ),
        semantic_runtime_root=(
            project_root / "runtime" / "semantic-archive-version"
        ),
        identity_runtime_root=(
            project_root / "runtime" / "identity-projection"
        ),
        code_commit=code_commit,
        operation_id=operation_id,
        io_rate_limit_bps=io_rate_limit_mib * 1024 * 1024,
    )
    return (
        f"identity_projection_id={published.name} "
        f"input_lock_id={input_lock_id} "
        f"archive_version_id={archive_version_id} "
        f"code_commit={code_commit}"
    )


def _run_identity_query(
    config: ArchiveConfig,
    identity_projection_id: str,
    request_id: str,
) -> str:
    from wechat_archive.analysis.real_artifact import (
        RealDiscoveryError,
        canonical_json,
        resolve_safe_path,
        write_json,
    )
    from wechat_archive.query.identity_projection import (
        prepare_local_identity_cache,
        run_identity_query,
    )

    project_root = Path(__file__).resolve().parents[2]
    request_dir = resolve_safe_path(
        project_root / "runtime" / "identity-query" / request_id,
        code="identity_query_request_path_invalid",
        public_message="WP-21-R2 identity query request 路径无效",
    )
    request_path = request_dir / "request.json"
    response_path = request_dir / "response.json"
    temporary_path = request_dir / "response.json.tmp"
    if os.path.lexists(response_path) or os.path.lexists(temporary_path):
        raise RealDiscoveryError(
            "identity_query_response_exists",
            "WP-21-R2 identity query response 已存在",
        )
    try:
        raw = request_path.read_bytes()
        request = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        raise RealDiscoveryError(
            "identity_query_request_invalid",
            "WP-21-R2 identity query request 无效",
        ) from exc
    if not isinstance(request, dict) or canonical_json(request) != raw:
        raise RealDiscoveryError(
            "identity_query_request_invalid",
            "WP-21-R2 identity query request 必须是确定性 JSON",
        )
    artifact = config.identity_projections_root / identity_projection_id
    local_database = prepare_local_identity_cache(
        artifact,
        project_root / "runtime" / "identity-projection" / "query-cache",
    )
    result = run_identity_query(
        artifact,
        request,
        database_path=local_database,
    )
    write_json(temporary_path, result)
    os.replace(temporary_path, response_path)
    return (
        f"identity_projection_id={identity_projection_id} "
        f"request_id={request_id} mode={result['mode']} "
        f"result_count={result['result_count']} response_written=true"
    )


def _run_activate_semantic_version(
    config: ArchiveConfig,
    archive_version_id: str,
) -> str:
    from wechat_archive.query.semantic_archive import (
        activate_semantic_archive_version,
    )

    project_root = Path(__file__).resolve().parents[2]
    evidence = activate_semantic_archive_version(
        config.archive_versions_root / archive_version_id,
        runtime_root=(
            project_root / "runtime" / "semantic-archive-version"
        ),
        active_pointer=config.active_archive_version_pointer,
    )
    return (
        f"archive_version_id={evidence['archive_version_id']} "
        f"manifest_sha256="
        f"{evidence['archive_version_manifest_sha256']} "
        f"active_version=true"
    )


def _run_activate_identity_projection(
    config: ArchiveConfig,
    identity_projection_id: str,
) -> str:
    from wechat_archive.query.identity_projection import (
        activate_identity_projection,
    )
    from wechat_archive.query.semantic_archive import (
        read_active_semantic_archive,
        semantic_archive_bindings,
    )

    project_root = Path(__file__).resolve().parents[2]
    active = read_active_semantic_archive(
        config.archive_versions_root,
        runtime_root=(
            project_root / "runtime" / "semantic-archive-version"
        ),
        active_pointer=config.active_archive_version_pointer,
    )
    bindings = semantic_archive_bindings(active)
    evidence = activate_identity_projection(
        config.identity_projections_root / identity_projection_id,
        runtime_root=(
            project_root / "runtime" / "identity-projection"
        ),
        active_pointer=config.active_identity_projection_pointer,
        expected_archive_version_id=bindings["archive_version_id"],
        expected_archive_version_manifest_sha256=(
            bindings["archive_version_manifest_sha256"]
        ),
    )
    return (
        f"identity_projection_id="
        f"{evidence['identity_projection_id']} "
        f"manifest_sha256="
        f"{evidence['identity_projection_manifest_sha256']} "
        f"active_identity_projection=true"
    )


def _run_media_link_projection(
    config: ArchiveConfig,
    input_lock_id: str,
    archive_version_id: str,
    archive_version_manifest_sha256: str,
    operation_id: str,
    io_rate_limit_mib: int,
    variant_sample_limit: int,
) -> str:
    from wechat_archive.query.media_link_projection import (
        build_media_link_projection,
    )

    code_commit = _git_head_clean()
    project_root = Path(__file__).resolve().parents[2]
    published = build_media_link_projection(
        input_lock=config.input_locks_root / input_lock_id,
        semantic_artifact=(
            config.archive_versions_root / archive_version_id
        ),
        expected_semantic_manifest_sha256=(
            archive_version_manifest_sha256
        ),
        materializations_root=config.materializations_root,
        snapshots_root=config.snapshots_root,
        projections_root=config.media_link_projections_root,
        staging_root=config.media_link_projection_staging_root,
        local_scratch_root=(
            project_root / "runtime" / "media-link-projection-scratch"
        ),
        semantic_runtime_root=(
            project_root / "runtime" / "semantic-archive-version"
        ),
        runtime_root=(
            project_root / "runtime" / "media-link-projection"
        ),
        code_commit=code_commit,
        operation_id=operation_id,
        io_rate_limit_bps=io_rate_limit_mib * 1024 * 1024,
        variant_sample_limit=variant_sample_limit,
    )
    return (
        f"media_link_projection_id={published.name} "
        f"input_lock_id={input_lock_id} "
        f"archive_version_id={archive_version_id} "
        f"code_commit={code_commit}"
    )


def _run_activate_media_link_projection(
    config: ArchiveConfig,
    media_link_projection_id: str,
) -> str:
    from wechat_archive.query.media_link_projection import (
        activate_media_link_projection,
        media_link_projection_bindings,
    )
    from wechat_archive.query.semantic_archive import (
        read_active_semantic_archive,
        semantic_archive_bindings,
    )

    project_root = Path(__file__).resolve().parents[2]
    active = read_active_semantic_archive(
        config.archive_versions_root,
        runtime_root=(
            project_root / "runtime" / "semantic-archive-version"
        ),
        active_pointer=config.active_archive_version_pointer,
    )
    semantic = semantic_archive_bindings(active)
    artifact = (
        config.media_link_projections_root / media_link_projection_id
    )
    media = media_link_projection_bindings(artifact)
    if (
        media["archive_version_id"] != semantic["archive_version_id"]
        or media["archive_version_manifest_sha256"]
        != semantic["archive_version_manifest_sha256"]
    ):
        raise ConfigError(
            "media projection does not match active Archive Version"
        )
    evidence = activate_media_link_projection(
        artifact,
        runtime_root=(
            project_root / "runtime" / "media-link-projection"
        ),
        active_pointer=config.active_media_link_projection_pointer,
    )
    return (
        f"media_link_projection_id="
        f"{evidence['media_link_projection_id']} "
        f"manifest_sha256="
        f"{evidence['media_link_projection_manifest_sha256']} "
        f"active_media_link_projection=true"
    )


def _run_media_association_oracle(
    config: ArchiveConfig,
    input_lock_id: str,
    archive_version_id: str,
    archive_version_manifest_sha256: str,
    baseline_projection_id: str,
    baseline_projection_manifest_sha256: str,
    operation_id: str,
    io_rate_limit_mib_per_second: int,
) -> str:
    from wechat_archive.query.media_association_oracle import (
        create_media_association_oracle,
    )

    project_root = Path(__file__).resolve().parents[2]
    code_commit = _git_head_clean()
    published = create_media_association_oracle(
        input_lock=config.input_locks_root / input_lock_id,
        semantic_artifact=config.archive_versions_root / archive_version_id,
        expected_semantic_manifest_sha256=archive_version_manifest_sha256,
        baseline_projection=(
            config.media_link_projections_root / baseline_projection_id
        ),
        expected_baseline_manifest_sha256=(
            baseline_projection_manifest_sha256
        ),
        materializations_root=config.materializations_root,
        snapshots_root=config.snapshots_root,
        output_root=config.media_association_oracles_root,
        staging_root=config.media_association_oracle_staging_root,
        local_scratch_root=(
            project_root / "runtime" / "media-association-oracle-scratch"
        ),
        semantic_runtime_root=(
            project_root / "runtime" / "semantic-archive-version"
        ),
        runtime_root=(
            project_root / "runtime" / "media-association-oracle"
        ),
        code_commit=code_commit,
        operation_id=operation_id,
        io_rate_limit_bps=io_rate_limit_mib_per_second * 1024 * 1024,
    )
    return (
        f"artifact_id={published.name} code_commit={code_commit} "
        f"media_payload_read=false active_pointer_modified=false"
    )


def _run_verify_media_association_oracle(
    config: ArchiveConfig,
    artifact_id: str,
    io_rate_limit_mib_per_second: int,
) -> str:
    from wechat_archive.query.media_association_oracle import (
        mark_media_association_oracle_verified,
        verify_media_association_oracle,
    )

    project_root = Path(__file__).resolve().parents[2]
    evidence = verify_media_association_oracle(
        config.media_association_oracles_root / artifact_id,
        input_locks_root=config.input_locks_root,
        materializations_root=config.materializations_root,
        snapshots_root=config.snapshots_root,
        archive_versions_root=config.archive_versions_root,
        media_link_projections_root=config.media_link_projections_root,
        semantic_runtime_root=(
            project_root / "runtime" / "semantic-archive-version"
        ),
        local_scratch_root=(
            project_root / "runtime" / "media-association-oracle-verifier-scratch"
        ),
        io_rate_limit_bps=io_rate_limit_mib_per_second * 1024 * 1024,
    )
    mark_media_association_oracle_verified(
        project_root / "runtime" / "media-association-oracle",
        artifact_id=artifact_id,
        manifest_sha256=evidence["manifest_sha256"],
    )
    return (
        f"artifact_id={artifact_id} "
        f"manifest_sha256={evidence['manifest_sha256']} "
        f"resource_link_count={evidence['resource_link_count']} "
        f"promotion_eligible_count={evidence['promotion_eligible_count']} "
        f"verifier_conclusion=success"
    )


def _run_local_ui(config: ArchiveConfig, port: int) -> str:
    from wechat_archive.query.local_ui import serve_local_ui

    project_root = Path(__file__).resolve().parents[2]
    print("LOCAL-UI INITIALIZING: preparing archive and realtime view", flush=True)
    serve_local_ui(
        config.archive_versions_root,
        config=config,
        runtime_root=(
            project_root / "runtime" / "semantic-archive-version"
        ),
        active_pointer=config.active_archive_version_pointer,
        identity_projections_root=config.identity_projections_root,
        identity_runtime_root=(
            project_root / "runtime" / "identity-projection"
        ),
        active_identity_pointer=(
            config.active_identity_projection_pointer
        ),
        media_link_projections_root=config.media_link_projections_root,
        media_link_runtime_root=(
            project_root / "runtime" / "media-link-projection"
        ),
        active_media_link_pointer=(
            config.active_media_link_projection_pointer
        ),
        query_cache_root=config.semantic_query_cache_root,
        official_derived_root=config.official_derived_root,
        port=port,
    )
    return f"url=http://127.0.0.1:{port}"


def _run_agent_context(
    config: ArchiveConfig,
    *,
    target: str,
    start_time: str | None = None,
    end_time: str | None = None,
    limit: int = 100,
    format: str = "markdown",
    resolve_images: bool = False,
    jit_sync: bool = True,
    cursor: str | None = None,
) -> str:
    from wechat_archive.query.agent_interface import (
        format_as_markdown,
        get_conversation_context,
    )

    project_root = Path(__file__).resolve().parents[2]
    context_dict = get_conversation_context(
        target=target,
        start_time=start_time,
        end_time=end_time,
        limit=limit,
        resolve_images=resolve_images,
        jit_sync=jit_sync,
        output_dir=project_root / "runtime" / "decoded-media",
        config=config, cursor=cursor,
    )
    if format == "json":
        return json.dumps(context_dict, ensure_ascii=False, indent=2)
    return format_as_markdown(context_dict)


def _run_watch(
    config: ArchiveConfig,
    poll_interval_ms: int,
    debounce_ms: int,
    min_interval_ms: int,
) -> str:
    import time
    from wechat_archive.capture.watcher_engine import IncrementalWatcherService
    from wechat_archive.capture.incremental_worker import synchronize_available_sources
    from wechat_archive.experiments.pc_local_key import discover_db_storage_directories
    from wechat_archive.query.navigator import prepare_live_query_cache
    from wechat_archive.query.semantic_archive import read_active_semantic_archive
    artifact = read_active_semantic_archive(config.archive_versions_root,
        runtime_root=Path(__file__).resolve().parents[2] / "runtime" / "semantic-archive-version",
        active_pointer=config.active_archive_version_pointer)
    target = prepare_live_query_cache(artifact, config.semantic_query_cache_root,
        journal_path=config.workspace / "archive" / "realtime" / "observations.sqlite")
    accounts = {str(i): p for i,p in enumerate(discover_db_storage_directories())}
    if not accounts:
        raise ValueError("source_unavailable")
    def on_change(_account, _path):
        results = synchronize_available_sources(config, target)
        print(json.dumps({"event":"sync_finished","results":results}, ensure_ascii=False), flush=True)
    service = IncrementalWatcherService(accounts, on_change,
        poll_interval_ms=poll_interval_ms, debounce_ms=debounce_ms, min_interval_ms=min_interval_ms)
    service.start()
    print("WATCHER READY: realtime observations, independent of verified archive", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        service.stop()
    return "watcher stopped"


def _run_private_query(
    config: ArchiveConfig,
    archive_version_id: str,
    request_id: str,
) -> str:
    from wechat_archive.analysis.real_artifact import (
        RealDiscoveryError,
        canonical_json,
        resolve_safe_path,
        write_json,
    )
    from wechat_archive.query.archive_version import (
        archive_version_bindings,
        run_private_query,
    )

    project_root = Path(__file__).resolve().parents[2]
    request_dir = resolve_safe_path(
        project_root / "runtime" / "query" / request_id,
        code="query_request_path_invalid",
        public_message="WP-21 query request 路径无效",
    )
    request_path = resolve_safe_path(
        request_dir / "request.json",
        code="query_request_path_invalid",
        public_message="WP-21 query request 路径无效",
    )
    response_path = request_dir / "response.json"
    temporary_path = request_dir / "response.json.tmp"
    if os.path.lexists(response_path) or os.path.lexists(temporary_path):
        raise RealDiscoveryError(
            "query_response_exists",
            "WP-21 query response 已存在",
        )
    try:
        raw = request_path.read_bytes()
        request = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        raise RealDiscoveryError(
            "query_request_invalid",
            "WP-21 query request 无效",
        ) from exc
    if not isinstance(request, dict) or canonical_json(request) != raw:
        raise RealDiscoveryError(
            "query_request_invalid",
            "WP-21 query request 必须是确定性 JSON",
        )
    artifact = config.archive_versions_root / archive_version_id
    bindings = archive_version_bindings(artifact)
    result = run_private_query(
        artifact,
        config.authority_stores_root / bindings["authority_id"],
        archive_version_runtime_root=(
            project_root / "runtime" / "archive-version"
        ),
        request=request,
    )
    write_json(temporary_path, result)
    os.replace(temporary_path, response_path)
    return (
        f"archive_version_id={archive_version_id} "
        f"request_id={request_id} mode={result['mode']} "
        f"result_count={result['result_count']} response_written=true"
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wechat-archive",
        description="Deterministic local WeChat archive pipeline",
    )
    subcommands = parser.add_subparsers(dest="command", required=True)
    snapshot = subcommands.add_parser("snapshot")
    snapshot_mode = snapshot.add_mutually_exclusive_group()
    snapshot_mode.add_argument(
        "--resume-id",
        type=lambda value: _safe_id(value, "pc-local-full-"),
    )
    snapshot_mode.add_argument(
        "--snapshot-id",
        type=lambda value: _safe_id(value, "pc-local-full-"),
        help=argparse.SUPPRESS,
    )
    snapshot.add_argument("--background", action="store_true")
    status = subcommands.add_parser("status")
    status.add_argument(
        "snapshot_id",
        type=lambda value: _safe_id(value, "pc-local-full-"),
    )
    keyring = subcommands.add_parser("keyring")
    keyring.add_argument(
        "snapshot_id",
        type=lambda value: _safe_id(value, "pc-local-full-"),
    )
    keyring_check = subcommands.add_parser("keyring-check")
    keyring_check.add_argument(
        "snapshot_id",
        type=lambda value: _safe_id(value, "pc-local-full-"),
    )
    materialize = subcommands.add_parser("materialize")
    materialize.add_argument(
        "snapshot_id",
        type=lambda value: _safe_id(value, "pc-local-full-"),
    )
    official_snapshot = subcommands.add_parser(
        "official-backup-snapshot"
    )
    official_snapshot.add_argument(
        "source_id",
        type=lambda value: _safe_id(value, "official-backup-source-"),
    )
    official_snapshot.add_argument(
        "intake_id",
        type=lambda value: _safe_id(value, "official-backup-intake-"),
    )
    official_snapshot.add_argument(
        "snapshot_id",
        type=lambda value: _safe_id(value, "official-backup-full-"),
    )
    for option in (
        "--source-root",
        "--intake-root",
        "--output-root",
    ):
        official_snapshot.add_argument(option, type=Path, required=True)
    official_snapshot.add_argument(
        "--intake-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_snapshot.add_argument(
        "--operation-id",
        type=lambda value: _safe_id(value, "wp32-s1-"),
        required=True,
    )
    official_snapshot.add_argument("--resume", action="store_true")
    official_snapshot.add_argument(
        "--space-budget-bytes",
        type=int,
        default=200_000_000_000,
    )
    official_snapshot.add_argument(
        "--io-rate-limit-mib-per-second",
        type=_io_rate_limit_mib,
        default=64,
    )
    official_backup = subcommands.add_parser(
        "official-backup-intake"
    )
    official_backup.add_argument(
        "source_id",
        type=lambda value: _safe_id(
            value, "official-backup-source-"
        ),
    )
    official_backup.add_argument(
        "intake_id",
        type=lambda value: _safe_id(
            value, "official-backup-intake-"
        ),
    )
    official_backup.add_argument(
        "--source-root",
        type=Path,
        required=True,
    )
    official_backup.add_argument(
        "--output-root",
        type=Path,
        required=True,
    )
    official_backup.add_argument(
        "--operation-id",
        type=lambda value: _safe_id(value, "wp31-"),
        required=True,
    )
    official_backup.add_argument(
        "--io-rate-limit-mib-per-second",
        type=_io_rate_limit_mib,
        default=4,
    )
    official_backup_key = subcommands.add_parser(
        "official-backup-key-observe"
    )
    official_backup_key.add_argument(
        "source_id",
        type=lambda value: _safe_id(
            value, "official-backup-source-"
        ),
    )
    official_backup_key.add_argument(
        "intake_id",
        type=lambda value: _safe_id(
            value, "official-backup-intake-"
        ),
    )
    official_backup_key.add_argument(
        "observation_id",
        type=lambda value: _safe_id(
            value, "official-backup-key-observation-"
        ),
    )
    official_backup_key.add_argument(
        "--intake-root",
        type=Path,
        required=True,
    )
    official_backup_key.add_argument(
        "--output-root",
        type=Path,
        required=True,
    )
    official_backup_key.add_argument(
        "--intake-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_key.add_argument(
        "--operation-id",
        type=lambda value: _safe_id(value, "wp31-k3-"),
        required=True,
    )
    official_backup_key.add_argument(
        "--client-version",
        required=True,
    )
    official_backup_key.add_argument(
        "--exe-path",
        type=Path,
        required=True,
    )
    official_backup_key.add_argument(
        "--dll-path",
        type=Path,
        required=True,
    )
    official_backup_key.add_argument(
        "--expected-exe-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_key.add_argument(
        "--expected-dll-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_keyring = subcommands.add_parser(
        "official-backup-keyring"
    )
    official_backup_keyring.add_argument(
        "source_id",
        type=lambda value: _safe_id(
            value, "official-backup-source-"
        ),
    )
    official_backup_keyring.add_argument(
        "intake_id",
        type=lambda value: _safe_id(
            value, "official-backup-intake-"
        ),
    )
    official_backup_keyring.add_argument(
        "keyring_id",
        type=lambda value: _safe_id(
            value, "official-backup-keyring-"
        ),
    )
    official_backup_keyring.add_argument(
        "--intake-root",
        type=Path,
        required=True,
    )
    official_backup_keyring.add_argument(
        "--output-root",
        type=Path,
        required=True,
    )
    official_backup_keyring.add_argument(
        "--intake-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_keyring.add_argument(
        "--operation-id",
        type=lambda value: _safe_id(value, "wp31-k4-"),
        required=True,
    )
    official_backup_keyring.add_argument("--client-version", required=True)
    official_backup_keyring.add_argument(
        "--exe-path",
        type=Path,
        required=True,
    )
    official_backup_keyring.add_argument(
        "--dll-path",
        type=Path,
        required=True,
    )
    official_backup_keyring.add_argument(
        "--expected-exe-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_keyring.add_argument(
        "--expected-dll-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_schema = subcommands.add_parser(
        "official-backup-schema"
    )
    official_backup_schema.add_argument(
        "source_id",
        type=lambda value: _safe_id(
            value, "official-backup-source-"
        ),
    )
    official_backup_schema.add_argument(
        "intake_id",
        type=lambda value: _safe_id(
            value, "official-backup-intake-"
        ),
    )
    official_backup_schema.add_argument(
        "schema_id",
        type=lambda value: _safe_id(
            value, "official-backup-schema-"
        ),
    )
    official_backup_schema.add_argument(
        "--intake-root",
        type=Path,
        required=True,
    )
    official_backup_schema.add_argument(
        "--output-root",
        type=Path,
        required=True,
    )
    official_backup_schema.add_argument(
        "--intake-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_schema.add_argument(
        "--keyring-id",
        type=lambda value: _safe_id(
            value, "official-backup-keyring-"
        ),
        required=True,
    )
    official_backup_schema.add_argument(
        "--keyring-path",
        type=Path,
        required=True,
    )
    official_backup_schema.add_argument(
        "--operation-id",
        type=lambda value: _safe_id(value, "wp31-k5-"),
        required=True,
    )
    official_backup_e1 = subcommands.add_parser(
        "official-backup-e1-sample"
    )
    official_backup_e1.add_argument(
        "source_id",
        type=lambda value: _safe_id(
            value, "official-backup-source-"
        ),
    )
    official_backup_e1.add_argument(
        "intake_id",
        type=lambda value: _safe_id(
            value, "official-backup-intake-"
        ),
    )
    official_backup_e1.add_argument(
        "e1_id",
        type=lambda value: _safe_id(
            value, "official-backup-e1-sample-"
        ),
    )
    official_backup_e1.add_argument(
        "--source-root",
        type=Path,
        required=True,
    )
    official_backup_e1.add_argument(
        "--intake-root",
        type=Path,
        required=True,
    )
    official_backup_e1.add_argument(
        "--output-root",
        type=Path,
        required=True,
    )
    official_backup_e1.add_argument(
        "--intake-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_e1.add_argument(
        "--keyring-id",
        type=lambda value: _safe_id(
            value, "official-backup-keyring-"
        ),
        required=True,
    )
    official_backup_e1.add_argument(
        "--keyring-path",
        type=Path,
        required=True,
    )
    official_backup_e1.add_argument(
        "--schema-id",
        type=lambda value: _safe_id(
            value, "official-backup-schema-"
        ),
        required=True,
    )
    official_backup_e1.add_argument(
        "--schema-root",
        type=Path,
        required=True,
    )
    official_backup_e1.add_argument(
        "--schema-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_e1.add_argument(
        "--operation-id",
        type=lambda value: _safe_id(value, "wp31-e1-"),
        required=True,
    )
    official_backup_e1_d1 = subcommands.add_parser(
        "official-backup-e1-locator-oracle"
    )
    official_backup_e1_d1.add_argument(
        "source_id",
        type=lambda value: _safe_id(
            value, "official-backup-source-"
        ),
    )
    official_backup_e1_d1.add_argument(
        "intake_id",
        type=lambda value: _safe_id(
            value, "official-backup-intake-"
        ),
    )
    official_backup_e1_d1.add_argument(
        "oracle_id",
        type=lambda value: _safe_id(
            value, "official-backup-e1-locator-oracle-"
        ),
    )
    official_backup_e1_d1.add_argument(
        "--intake-root",
        type=Path,
        required=True,
    )
    official_backup_e1_d1.add_argument(
        "--output-root",
        type=Path,
        required=True,
    )
    official_backup_e1_d1.add_argument(
        "--intake-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_e1_d1.add_argument(
        "--keyring-id",
        type=lambda value: _safe_id(
            value, "official-backup-keyring-"
        ),
        required=True,
    )
    official_backup_e1_d1.add_argument(
        "--keyring-path",
        type=Path,
        required=True,
    )
    official_backup_e1_d1.add_argument(
        "--schema-id",
        type=lambda value: _safe_id(
            value, "official-backup-schema-"
        ),
        required=True,
    )
    official_backup_e1_d1.add_argument(
        "--schema-root",
        type=Path,
        required=True,
    )
    official_backup_e1_d1.add_argument(
        "--schema-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_e1_d1.add_argument(
        "--operation-id",
        type=lambda value: _safe_id(value, "wp31-e1-d1-"),
        required=True,
    )
    official_backup_e2_d2 = subcommands.add_parser(
        "official-backup-e2-locator-topology"
    )
    official_backup_e2_d2.add_argument(
        "source_id",
        type=lambda value: _safe_id(
            value, "official-backup-source-"
        ),
    )
    official_backup_e2_d2.add_argument(
        "intake_id",
        type=lambda value: _safe_id(
            value, "official-backup-intake-"
        ),
    )
    official_backup_e2_d2.add_argument(
        "topology_id",
        type=lambda value: _safe_id(
            value, "official-backup-e2-locator-topology-"
        ),
    )
    official_backup_e2_d2.add_argument(
        "--intake-root",
        type=Path,
        required=True,
    )
    official_backup_e2_d2.add_argument(
        "--output-root",
        type=Path,
        required=True,
    )
    official_backup_e2_d2.add_argument(
        "--intake-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_e2_d2.add_argument(
        "--keyring-id",
        type=lambda value: _safe_id(
            value, "official-backup-keyring-"
        ),
        required=True,
    )
    official_backup_e2_d2.add_argument(
        "--keyring-path",
        type=Path,
        required=True,
    )
    official_backup_e2_d2.add_argument(
        "--schema-id",
        type=lambda value: _safe_id(
            value, "official-backup-schema-"
        ),
        required=True,
    )
    official_backup_e2_d2.add_argument(
        "--schema-root",
        type=Path,
        required=True,
    )
    official_backup_e2_d2.add_argument(
        "--schema-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_e2_d2.add_argument(
        "--d1-root",
        type=Path,
        required=True,
    )
    official_backup_e2_d2.add_argument(
        "--d1-id",
        type=lambda value: _safe_id(
            value, "official-backup-e1-locator-oracle-"
        ),
        required=True,
    )
    official_backup_e2_d2.add_argument(
        "--d1-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_e2_d2.add_argument(
        "--operation-id",
        type=lambda value: _safe_id(value, "wp31-e2-d2-"),
        required=True,
    )
    official_backup_e2_p1 = subcommands.add_parser(
        "official-backup-e2-text-format-sample"
    )
    official_backup_e2_p1.add_argument(
        "source_id",
        type=lambda value: _safe_id(
            value, "official-backup-source-"
        ),
    )
    official_backup_e2_p1.add_argument(
        "intake_id",
        type=lambda value: _safe_id(
            value, "official-backup-intake-"
        ),
    )
    official_backup_e2_p1.add_argument(
        "p1_id",
        type=lambda value: _safe_id(
            value, "official-backup-e2-text-format-sample-"
        ),
    )
    official_backup_e2_p1.add_argument(
        "--source-root",
        type=Path,
        required=True,
    )
    official_backup_e2_p1.add_argument(
        "--intake-root",
        type=Path,
        required=True,
    )
    official_backup_e2_p1.add_argument(
        "--output-root",
        type=Path,
        required=True,
    )
    official_backup_e2_p1.add_argument(
        "--intake-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_e2_p1.add_argument(
        "--keyring-id",
        type=lambda value: _safe_id(
            value, "official-backup-keyring-"
        ),
        required=True,
    )
    official_backup_e2_p1.add_argument(
        "--keyring-path",
        type=Path,
        required=True,
    )
    official_backup_e2_p1.add_argument(
        "--schema-id",
        type=lambda value: _safe_id(
            value, "official-backup-schema-"
        ),
        required=True,
    )
    official_backup_e2_p1.add_argument(
        "--schema-root",
        type=Path,
        required=True,
    )
    official_backup_e2_p1.add_argument(
        "--schema-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_e2_p1.add_argument(
        "--d1-id",
        type=lambda value: _safe_id(
            value, "official-backup-e1-locator-oracle-"
        ),
        required=True,
    )
    official_backup_e2_p1.add_argument(
        "--d1-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_e2_p1.add_argument(
        "--d2-root",
        type=Path,
        required=True,
    )
    official_backup_e2_p1.add_argument(
        "--d2-id",
        type=lambda value: _safe_id(
            value, "official-backup-e2-locator-topology-"
        ),
        required=True,
    )
    official_backup_e2_p1.add_argument(
        "--d2-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_e2_p1.add_argument(
        "--d2-creator-operation-id",
        type=lambda value: _safe_id(value, "wp31-e2-d2-"),
        required=True,
    )
    official_backup_e2_p1.add_argument(
        "--d2-verifier-operation-id",
        type=lambda value: _safe_id(value, "wp31-e2-d2-"),
        required=True,
    )
    official_backup_e2_p1.add_argument(
        "--operation-id",
        type=lambda value: _safe_id(value, "wp31-e2-p1-"),
        required=True,
    )
    official_backup_e2_p2 = subcommands.add_parser(
        "official-backup-e2-protobuf-compatibility"
    )
    official_backup_e2_p2.add_argument(
        "source_id",
        type=lambda value: _safe_id(
            value, "official-backup-source-"
        ),
    )
    official_backup_e2_p2.add_argument(
        "intake_id",
        type=lambda value: _safe_id(
            value, "official-backup-intake-"
        ),
    )
    official_backup_e2_p2.add_argument(
        "p2_id",
        type=lambda value: _safe_id(
            value, "official-backup-e2-protobuf-compatibility-"
        ),
    )
    for option in (
        "--intake-root",
        "--keyring-path",
        "--schema-root",
        "--d1-root",
        "--d2-root",
        "--p1-private-root",
        "--p1-state-path",
        "--output-root",
    ):
        official_backup_e2_p2.add_argument(
            option,
            type=Path,
            required=True,
        )
    official_backup_e2_p2.add_argument(
        "--intake-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_e2_p2.add_argument(
        "--keyring-id",
        type=lambda value: _safe_id(
            value, "official-backup-keyring-"
        ),
        required=True,
    )
    official_backup_e2_p2.add_argument(
        "--schema-id",
        type=lambda value: _safe_id(
            value, "official-backup-schema-"
        ),
        required=True,
    )
    official_backup_e2_p2.add_argument(
        "--schema-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_e2_p2.add_argument(
        "--d1-id",
        type=lambda value: _safe_id(
            value, "official-backup-e1-locator-oracle-"
        ),
        required=True,
    )
    official_backup_e2_p2.add_argument(
        "--d1-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_e2_p2.add_argument(
        "--d2-id",
        type=lambda value: _safe_id(
            value, "official-backup-e2-locator-topology-"
        ),
        required=True,
    )
    official_backup_e2_p2.add_argument(
        "--d2-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_e2_p2.add_argument(
        "--d2-creator-operation-id",
        type=lambda value: _safe_id(value, "wp31-e2-d2-"),
        required=True,
    )
    official_backup_e2_p2.add_argument(
        "--d2-verifier-operation-id",
        type=lambda value: _safe_id(value, "wp31-e2-d2-"),
        required=True,
    )
    official_backup_e2_p2.add_argument(
        "--p1-id",
        type=lambda value: _safe_id(
            value, "official-backup-e2-text-format-sample-"
        ),
        required=True,
    )
    official_backup_e2_p2.add_argument(
        "--p1-creator-operation-id",
        type=lambda value: _safe_id(value, "wp31-e2-p1-"),
        required=True,
    )
    official_backup_e2_p2.add_argument(
        "--p1-code-commit",
        type=_commit,
        required=True,
    )
    official_backup_e2_p2.add_argument(
        "--p1-private-commitment",
        type=_sha256,
        required=True,
    )
    official_backup_e2_p2.add_argument(
        "--operation-id",
        type=lambda value: _safe_id(value, "wp31-e2-p2-"),
        required=True,
    )
    official_backup_e3 = subcommands.add_parser(
        "official-backup-e3-candidate"
    )
    official_backup_e3.add_argument(
        "source_id",
        type=lambda value: _safe_id(value, "official-backup-source-"),
    )
    official_backup_e3.add_argument(
        "intake_id",
        type=lambda value: _safe_id(value, "official-backup-intake-"),
    )
    official_backup_e3.add_argument(
        "e3_id",
        type=lambda value: _safe_id(
            value, "official-backup-e3-candidate-"
        ),
    )
    for option in (
        "--source-root",
        "--intake-root",
        "--keyring-path",
        "--schema-root",
        "--p2-root",
        "--output-root",
    ):
        official_backup_e3.add_argument(option, type=Path, required=True)
    official_backup_e3.add_argument("--pc-query-db", type=Path)
    official_backup_e3.add_argument(
        "--intake-manifest-sha256", type=_sha256, required=True
    )
    official_backup_e3.add_argument(
        "--keyring-id",
        type=lambda value: _safe_id(
            value, "official-backup-keyring-"
        ),
        required=True,
    )
    official_backup_e3.add_argument(
        "--schema-id",
        type=lambda value: _safe_id(
            value, "official-backup-schema-"
        ),
        required=True,
    )
    official_backup_e3.add_argument(
        "--schema-manifest-sha256", type=_sha256, required=True
    )
    official_backup_e3.add_argument(
        "--p2-id",
        type=lambda value: _safe_id(
            value, "official-backup-e2-protobuf-compatibility-"
        ),
        required=True,
    )
    official_backup_e3.add_argument(
        "--p2-manifest-sha256", type=_sha256, required=True
    )
    official_backup_e3.add_argument(
        "--pc-archive-version-id",
        type=lambda value: _safe_id(
            value, "archive-version-semantic-"
        ),
    )
    official_backup_e3.add_argument(
        "--pc-archive-manifest-sha256", type=_sha256
    )
    official_backup_e3.add_argument(
        "--operation-id",
        type=lambda value: _safe_id(value, "wp31-e3-"),
        required=True,
    )
    official_backup_full_plan = subcommands.add_parser(
        "official-backup-full-plan"
    )
    official_backup_full_plan.add_argument(
        "source_id",
        type=lambda value: _safe_id(value, "official-backup-source-"),
    )
    official_backup_full_plan.add_argument(
        "intake_id",
        type=lambda value: _safe_id(value, "official-backup-intake-"),
    )
    official_backup_full_plan.add_argument(
        "snapshot_id",
        type=lambda value: _safe_id(value, "official-backup-full-"),
    )
    official_backup_full_plan.add_argument(
        "plan_id",
        type=lambda value: _safe_id(
            value, "official-backup-full-plan-"
        ),
    )
    for option in (
        "--snapshot-root",
        "--intake-root",
        "--keyring-path",
        "--schema-root",
        "--output-root",
    ):
        official_backup_full_plan.add_argument(
            option, type=Path, required=True
        )
    official_backup_full_plan.add_argument(
        "--intake-manifest-sha256", type=_sha256, required=True
    )
    official_backup_full_plan.add_argument(
        "--keyring-id",
        type=lambda value: _safe_id(
            value, "official-backup-keyring-"
        ),
        required=True,
    )
    official_backup_full_plan.add_argument(
        "--schema-id",
        type=lambda value: _safe_id(
            value, "official-backup-schema-"
        ),
        required=True,
    )
    official_backup_full_plan.add_argument(
        "--schema-manifest-sha256", type=_sha256, required=True
    )
    official_backup_full_plan.add_argument(
        "--snapshot-manifest-sha256", type=_sha256, required=True
    )
    official_backup_full_plan.add_argument(
        "--operation-id",
        type=lambda value: _safe_id(value, "wp32-p1-"),
        required=True,
    )
    official_backup_full_plan.add_argument(
        "--space-budget-bytes",
        type=int,
        default=200_000_000_000,
    )
    official_backup_full_materialization = subcommands.add_parser(
        "official-backup-full-materialization"
    )
    official_backup_full_materialization.add_argument(
        "source_id",
        type=lambda value: _safe_id(value, "official-backup-source-"),
    )
    official_backup_full_materialization.add_argument(
        "intake_id",
        type=lambda value: _safe_id(value, "official-backup-intake-"),
    )
    official_backup_full_materialization.add_argument(
        "snapshot_id",
        type=lambda value: _safe_id(value, "official-backup-full-"),
    )
    official_backup_full_materialization.add_argument(
        "plan_id",
        type=lambda value: _safe_id(
            value, "official-backup-full-plan-"
        ),
    )
    official_backup_full_materialization.add_argument(
        "materialization_id",
        type=lambda value: _safe_id(
            value, "official-backup-full-materialization-"
        ),
    )
    for option in (
        "--snapshot-root",
        "--intake-root",
        "--keyring-path",
        "--schema-root",
        "--p2-root",
        "--plan-root",
        "--output-root",
    ):
        official_backup_full_materialization.add_argument(
            option, type=Path, required=True
        )
    official_backup_full_materialization.add_argument(
        "--intake-manifest-sha256", type=_sha256, required=True
    )
    official_backup_full_materialization.add_argument(
        "--keyring-id",
        type=lambda value: _safe_id(
            value, "official-backup-keyring-"
        ),
        required=True,
    )
    official_backup_full_materialization.add_argument(
        "--schema-id",
        type=lambda value: _safe_id(
            value, "official-backup-schema-"
        ),
        required=True,
    )
    official_backup_full_materialization.add_argument(
        "--schema-manifest-sha256", type=_sha256, required=True
    )
    official_backup_full_materialization.add_argument(
        "--p2-id",
        type=lambda value: _safe_id(
            value, "official-backup-e2-protobuf-compatibility-"
        ),
        required=True,
    )
    official_backup_full_materialization.add_argument(
        "--p2-manifest-sha256", type=_sha256, required=True
    )
    official_backup_full_materialization.add_argument(
        "--snapshot-manifest-sha256", type=_sha256, required=True
    )
    official_backup_full_materialization.add_argument(
        "--plan-manifest-sha256", type=_sha256, required=True
    )
    official_backup_full_materialization.add_argument(
        "--operation-id",
        type=lambda value: _safe_id(value, "wp32-m1-"),
        required=True,
    )
    official_backup_full_materialization.add_argument(
        "--space-budget-bytes",
        type=int,
        default=200_000_000_000,
    )
    official_backup_full_materialization.add_argument(
        "--resume", action="store_true"
    )
    official_backup_authority_composite = subcommands.add_parser(
        "official-backup-authority-composite"
    )
    official_backup_authority_composite.add_argument(
        "source_id",
        type=lambda value: _safe_id(value, "official-backup-source-"),
    )
    official_backup_authority_composite.add_argument(
        "materialization_id",
        type=lambda value: _safe_id(
            value, "official-backup-full-materialization-"
        ),
    )
    official_backup_authority_composite.add_argument(
        "pc_archive_version_id",
        type=lambda value: _safe_id(
            value, "archive-version-semantic-"
        ),
    )
    official_backup_authority_composite.add_argument(
        "a1_id",
        type=lambda value: _safe_id(
            value, "official-backup-authority-composite-"
        ),
    )
    for option in (
        "--materialization-root",
        "--pc-archive-root",
        "--output-root",
    ):
        official_backup_authority_composite.add_argument(
            option, type=Path, required=True
        )
    official_backup_authority_composite.add_argument(
        "--materialization-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_authority_composite.add_argument(
        "--pc-archive-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_authority_composite.add_argument(
        "--operation-id",
        type=lambda value: _safe_id(value, "wp32-a1-"),
        required=True,
    )
    official_backup_authority_composite.add_argument(
        "--space-budget-bytes",
        type=int,
        default=200_000_000_000,
    )
    official_backup_query_projection = subcommands.add_parser(
        "official-backup-query-projection"
    )
    official_backup_query_projection.add_argument(
        "source_id",
        type=lambda value: _safe_id(value, "official-backup-source-"),
    )
    official_backup_query_projection.add_argument(
        "materialization_id",
        type=lambda value: _safe_id(
            value, "official-backup-full-materialization-"
        ),
    )
    official_backup_query_projection.add_argument(
        "a1_id",
        type=lambda value: _safe_id(
            value, "official-backup-authority-composite-"
        ),
    )
    official_backup_query_projection.add_argument(
        "pc_archive_version_id",
        type=lambda value: _safe_id(
            value, "archive-version-semantic-"
        ),
    )
    official_backup_query_projection.add_argument(
        "a2_id",
        type=lambda value: _safe_id(
            value, "official-backup-query-projection-"
        ),
    )
    for option in (
        "--materialization-root",
        "--a1-root",
        "--pc-archive-root",
        "--output-root",
        "--staging-root",
    ):
        official_backup_query_projection.add_argument(
            option, type=Path, required=True
        )
    official_backup_query_projection.add_argument(
        "--materialization-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_query_projection.add_argument(
        "--a1-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_query_projection.add_argument(
        "--pc-archive-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_query_projection.add_argument(
        "--operation-id",
        type=lambda value: _safe_id(value, "wp32-a2-"),
        required=True,
    )
    official_backup_query_projection.add_argument(
        "--space-budget-bytes",
        type=int,
        default=200_000_000_000,
    )
    official_backup_query_projection.add_argument(
        "--io-rate-limit-mib",
        type=_io_rate_limit_mib,
        default=32,
    )
    official_backup_query_projection_salvage = subcommands.add_parser(
        "official-backup-query-projection-salvage"
    )
    official_backup_query_projection_salvage.add_argument(
        "source_id",
        type=lambda value: _safe_id(value, "official-backup-source-"),
    )
    official_backup_query_projection_salvage.add_argument(
        "materialization_id",
        type=lambda value: _safe_id(
            value, "official-backup-full-materialization-"
        ),
    )
    official_backup_query_projection_salvage.add_argument(
        "a1_id",
        type=lambda value: _safe_id(
            value, "official-backup-authority-composite-"
        ),
    )
    official_backup_query_projection_salvage.add_argument(
        "pc_archive_version_id",
        type=lambda value: _safe_id(
            value, "archive-version-semantic-"
        ),
    )
    official_backup_query_projection_salvage.add_argument(
        "failed_a2_id",
        type=lambda value: _safe_id(
            value, "official-backup-query-projection-"
        ),
    )
    official_backup_query_projection_salvage.add_argument(
        "a2_id",
        type=lambda value: _safe_id(
            value, "official-backup-query-projection-"
        ),
    )
    for option in (
        "--materialization-root",
        "--a1-root",
        "--pc-archive-root",
        "--output-root",
        "--staging-root",
    ):
        official_backup_query_projection_salvage.add_argument(
            option,
            type=Path,
            required=True,
        )
    official_backup_query_projection_salvage.add_argument(
        "--materialization-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_query_projection_salvage.add_argument(
        "--a1-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_query_projection_salvage.add_argument(
        "--pc-archive-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_query_projection_salvage.add_argument(
        "--failed-creator-operation-id",
        type=lambda value: _safe_id(value, "wp32-a2-"),
        required=True,
    )
    official_backup_query_projection_salvage.add_argument(
        "--operation-id",
        type=lambda value: _safe_id(value, "wp32-a2-"),
        required=True,
    )
    official_backup_query_projection_salvage.add_argument(
        "--space-budget-bytes",
        type=int,
        default=200_000_000_000,
    )
    official_backup_query_projection_salvage.add_argument(
        "--io-rate-limit-mib",
        type=_io_rate_limit_mib,
        default=32,
    )
    official_backup_query_projection_repair = subcommands.add_parser(
        "official-backup-query-projection-repair"
    )
    official_backup_query_projection_repair.add_argument(
        "source_id",
        type=lambda value: _safe_id(value, "official-backup-source-"),
    )
    official_backup_query_projection_repair.add_argument(
        "materialization_id",
        type=lambda value: _safe_id(
            value, "official-backup-full-materialization-"
        ),
    )
    official_backup_query_projection_repair.add_argument(
        "a1_id",
        type=lambda value: _safe_id(
            value, "official-backup-authority-composite-"
        ),
    )
    official_backup_query_projection_repair.add_argument(
        "pc_archive_version_id",
        type=lambda value: _safe_id(
            value, "archive-version-semantic-"
        ),
    )
    official_backup_query_projection_repair.add_argument(
        "failed_a2_id",
        type=lambda value: _safe_id(
            value, "official-backup-query-projection-"
        ),
    )
    official_backup_query_projection_repair.add_argument(
        "a2_id",
        type=lambda value: _safe_id(
            value, "official-backup-query-projection-"
        ),
    )
    for option in (
        "--materialization-root",
        "--a1-root",
        "--pc-archive-root",
        "--output-root",
        "--staging-root",
    ):
        official_backup_query_projection_repair.add_argument(
            option,
            type=Path,
            required=True,
        )
    official_backup_query_projection_repair.add_argument(
        "--materialization-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_query_projection_repair.add_argument(
        "--a1-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_query_projection_repair.add_argument(
        "--pc-archive-manifest-sha256",
        type=_sha256,
        required=True,
    )
    official_backup_query_projection_repair.add_argument(
        "--failed-creator-operation-id",
        type=lambda value: _safe_id(value, "wp32-a2-"),
        required=True,
    )
    official_backup_query_projection_repair.add_argument(
        "--failed-verifier-operation-id",
        type=lambda value: _safe_id(value, "wp32-a2-"),
        required=True,
    )
    official_backup_query_projection_repair.add_argument(
        "--operation-id",
        type=lambda value: _safe_id(value, "wp32-a2-"),
        required=True,
    )
    official_backup_query_projection_repair.add_argument(
        "--space-budget-bytes",
        type=int,
        default=200_000_000_000,
    )
    official_backup_query_projection_repair.add_argument(
        "--io-rate-limit-mib",
        type=_io_rate_limit_mib,
        default=32,
    )
    verify = subcommands.add_parser("verify")
    verify.add_argument(
        "artifact_kind",
        choices=(
            "snapshot",
            "materialization",
            "schema-inventory",
            "input-lock",
            "file-topology-inventory",
            "native-architecture-map",
            "media-recoverability-census",
            "static-storage-profile",
            "media-characterization",
            "production-static-source-contract",
            "authority-store",
            "archive-version",
            "semantic-archive-version",
            "identity-projection",
            "media-link-projection",
            "official-backup-intake",
            "official-backup-key-observation",
            "official-backup-keyring",
            "official-backup-schema",
            "official-backup-e1-sample",
            "official-backup-e1-locator-oracle",
            "official-backup-e2-locator-topology",
            "official-backup-e2-text-format-sample",
            "official-backup-e2-protobuf-compatibility",
            "official-backup-e3-candidate",
            "official-backup-snapshot",
            "official-backup-full-plan",
            "official-backup-full-materialization",
            "official-backup-authority-composite",
            "official-backup-query-projection",
        ),
    )
    verify.add_argument(
        "artifact_id",
        type=_safe_artifact_id,
    )
    verify.add_argument(
        "--source-id",
        type=lambda value: _safe_id(
            value, "official-backup-source-"
        ),
    )
    verify.add_argument("--source-root", type=Path)
    verify.add_argument("--output-root", type=Path)
    verify.add_argument("--intake-root", type=Path)
    verify.add_argument(
        "--intake-id",
        type=lambda value: _safe_id(
            value, "official-backup-intake-"
        ),
    )
    verify.add_argument("--intake-manifest-sha256", type=_sha256)
    verify.add_argument("--exe-path", type=Path)
    verify.add_argument("--dll-path", type=Path)
    verify.add_argument(
        "--keyring-id",
        type=lambda value: _safe_id(
            value, "official-backup-keyring-"
        ),
    )
    verify.add_argument("--keyring-path", type=Path)
    verify.add_argument(
        "--schema-id",
        type=lambda value: _safe_id(
            value, "official-backup-schema-"
        ),
    )
    verify.add_argument("--schema-root", type=Path)
    verify.add_argument("--schema-manifest-sha256", type=_sha256)
    verify.add_argument("--d1-root", type=Path)
    verify.add_argument(
        "--d1-id",
        type=lambda value: _safe_id(
            value, "official-backup-e1-locator-oracle-"
        ),
    )
    verify.add_argument("--d1-manifest-sha256", type=_sha256)
    verify.add_argument("--d2-root", type=Path)
    verify.add_argument(
        "--d2-id",
        type=lambda value: _safe_id(
            value, "official-backup-e2-locator-topology-"
        ),
    )
    verify.add_argument("--d2-manifest-sha256", type=_sha256)
    verify.add_argument(
        "--d2-creator-operation-id",
        type=lambda value: _safe_id(value, "wp31-e2-d2-"),
    )
    verify.add_argument(
        "--d2-verifier-operation-id",
        type=lambda value: _safe_id(value, "wp31-e2-d2-"),
    )
    verify.add_argument("--creator-operation-id", type=_safe_artifact_id)
    verify.add_argument("--p1-private-root", type=Path)
    verify.add_argument("--p1-state-path", type=Path)
    verify.add_argument(
        "--p1-id",
        type=lambda value: _safe_id(
            value, "official-backup-e2-text-format-sample-"
        ),
    )
    verify.add_argument(
        "--p1-creator-operation-id",
        type=lambda value: _safe_id(value, "wp31-e2-p1-"),
    )
    verify.add_argument("--p1-code-commit", type=_commit)
    verify.add_argument("--p1-private-commitment", type=_sha256)
    verify.add_argument("--p2-root", type=Path)
    verify.add_argument(
        "--p2-id",
        type=lambda value: _safe_id(
            value, "official-backup-e2-protobuf-compatibility-"
        ),
    )
    verify.add_argument("--p2-manifest-sha256", type=_sha256)
    verify.add_argument(
        "--pc-archive-version-id",
        type=lambda value: _safe_id(
            value, "archive-version-semantic-"
        ),
    )
    verify.add_argument("--pc-archive-manifest-sha256", type=_sha256)
    verify.add_argument("--artifact-manifest-sha256", type=_sha256)
    verify.add_argument("--snapshot-root", type=Path)
    verify.add_argument(
        "--snapshot-id",
        type=lambda value: _safe_id(value, "official-backup-full-"),
    )
    verify.add_argument("--snapshot-manifest-sha256", type=_sha256)
    verify.add_argument("--plan-root", type=Path)
    verify.add_argument(
        "--plan-id",
        type=lambda value: _safe_id(
            value, "official-backup-full-plan-"
        ),
    )
    verify.add_argument("--plan-manifest-sha256", type=_sha256)
    verify.add_argument("--materialization-root", type=Path)
    verify.add_argument(
        "--materialization-id",
        type=lambda value: _safe_id(
            value, "official-backup-full-materialization-"
        ),
    )
    verify.add_argument(
        "--materialization-manifest-sha256", type=_sha256
    )
    verify.add_argument("--pc-archive-root", type=Path)
    verify.add_argument("--a1-root", type=Path)
    verify.add_argument(
        "--a1-id",
        type=lambda value: _safe_id(
            value, "official-backup-authority-composite-"
        ),
    )
    verify.add_argument("--a1-manifest-sha256", type=_sha256)
    verify.add_argument("--staging-root", type=Path)
    verify.add_argument(
        "--snapshot-creator-operation-id",
        type=lambda value: _safe_id(value, "wp32-s1-"),
    )
    verify.add_argument(
        "--snapshot-verifier-operation-id",
        type=lambda value: _safe_id(value, "wp32-s1-"),
    )
    verify.add_argument("--operation-id", type=_safe_artifact_id)
    verify.add_argument(
        "--space-budget-bytes",
        type=int,
        default=200_000_000_000,
    )
    schema = subcommands.add_parser("schema-inventory")
    schema.add_argument(
        "materialization_id",
        type=lambda value: _safe_id(value, "pc-local-full-"),
    )
    input_lock = subcommands.add_parser("input-lock")
    input_lock.add_argument(
        "artifact_id",
        type=lambda value: _safe_id(value, "pc-local-full-"),
    )
    input_lock.add_argument(
        "--snapshot-manifest-sha256",
        type=_sha256,
        required=True,
    )
    input_lock.add_argument(
        "--materialization-manifest-sha256",
        type=_sha256,
        required=True,
    )
    input_lock.add_argument(
        "--schema-inventory-manifest-sha256",
        type=_sha256,
        required=True,
    )
    input_lock.add_argument(
        "--recovery-runtime-commit",
        type=_commit,
        required=True,
    )
    input_lock.add_argument(
        "--materialization-verifier-fix-commit",
        type=_commit,
        required=True,
    )
    input_lock.add_argument(
        "--synthetic-discovery-scaffold-commit",
        type=_commit,
        required=True,
    )
    topology = subcommands.add_parser("file-topology-inventory")
    topology.add_argument(
        "input_lock_id",
        type=lambda value: _safe_id(value, "verified-input-lock-"),
    )
    topology.add_argument(
        "--operation-id",
        type=_safe_artifact_id,
        required=True,
    )
    native_map = subcommands.add_parser("native-architecture-map")
    native_map.add_argument(
        "file_topology_inventory_id",
        type=lambda value: _safe_id(value, "file-topology-"),
    )
    media_census = subcommands.add_parser(
        "media-recoverability-census"
    )
    media_census.add_argument(
        "native_architecture_map_id",
        type=lambda value: _safe_id(value, "native-architecture-"),
    )
    media_census.add_argument(
        "--operation-id",
        type=_safe_artifact_id,
        required=True,
    )
    storage_profile = subcommands.add_parser(
        "static-storage-profile"
    )
    storage_profile.add_argument(
        "media_census_id",
        type=lambda value: _safe_id(value, "media-census-"),
    )
    storage_profile.add_argument(
        "--operation-id",
        type=_safe_artifact_id,
        required=True,
    )
    media_characterization = subcommands.add_parser(
        "media-characterization"
    )
    media_characterization.add_argument(
        "media_census_id",
        type=lambda value: _safe_id(value, "media-census-"),
    )
    media_characterization.add_argument(
        "--operation-id",
        type=_safe_artifact_id,
        required=True,
    )
    static_contract = subcommands.add_parser(
        "production-static-source-contract"
    )
    static_contract.add_argument(
        "native_architecture_map_id",
        type=lambda value: _safe_id(value, "native-architecture-"),
    )
    static_contract.add_argument(
        "media_characterization_id",
        type=lambda value: _safe_id(value, "media-characterization-"),
    )
    static_contract.add_argument(
        "--operation-id",
        type=_safe_artifact_id,
        required=True,
    )
    authority_import = subcommands.add_parser("authority-import")
    authority_import.add_argument(
        "production_contract_id",
        type=lambda value: _safe_id(value, "production-static-contract-"),
    )
    authority_import.add_argument(
        "--production-contract-manifest-sha256",
        type=_sha256,
        required=True,
    )
    authority_import.add_argument(
        "--operation-id",
        type=_safe_artifact_id,
        required=True,
    )
    archive_version = subcommands.add_parser("archive-version")
    archive_version.add_argument(
        "authority_id",
        type=lambda value: _safe_id(value, "authority-store-"),
    )
    archive_version.add_argument(
        "--authority-manifest-sha256",
        type=_sha256,
        required=True,
    )
    archive_version.add_argument(
        "--production-contract-id",
        type=lambda value: _safe_id(
            value, "production-static-contract-"
        ),
        required=True,
    )
    archive_version.add_argument(
        "--operation-id",
        type=_safe_artifact_id,
        required=True,
    )
    archive_version.add_argument(
        "--io-rate-limit-mib-per-second",
        type=_io_rate_limit_mib,
        default=4,
    )
    semantic_version = subcommands.add_parser(
        "semantic-archive-version"
    )
    semantic_version.add_argument(
        "authority_id",
        type=lambda value: _safe_id(value, "authority-store-"),
    )
    semantic_version.add_argument(
        "--authority-manifest-sha256",
        type=_sha256,
        required=True,
    )
    semantic_version.add_argument(
        "--production-contract-id",
        type=lambda value: _safe_id(
            value, "production-static-contract-"
        ),
        required=True,
    )
    semantic_version.add_argument(
        "--neutral-archive-version-id",
        type=lambda value: _safe_id(value, "archive-version-"),
        required=True,
    )
    semantic_version.add_argument(
        "--neutral-archive-version-manifest-sha256",
        type=_sha256,
        required=True,
    )
    semantic_version.add_argument(
        "--operation-id",
        type=_safe_artifact_id,
        required=True,
    )
    semantic_version.add_argument(
        "--io-rate-limit-mib-per-second",
        type=_io_rate_limit_mib,
        default=4,
    )
    query = subcommands.add_parser("query")
    query.add_argument(
        "archive_version_id",
        type=lambda value: _safe_id(value, "archive-version-"),
    )
    query.add_argument(
        "--request-id",
        type=_safe_artifact_id,
        required=True,
    )
    semantic_query = subcommands.add_parser("semantic-query")
    semantic_query.add_argument(
        "archive_version_id",
        type=lambda value: _safe_id(
            value, "archive-version-semantic-"
        ),
    )
    semantic_query.add_argument(
        "--request-id",
        type=_safe_artifact_id,
        required=True,
    )
    identity_projection = subcommands.add_parser(
        "identity-projection"
    )
    identity_projection.add_argument(
        "input_lock_id",
        type=lambda value: _safe_id(value, "verified-input-lock-"),
    )
    identity_projection.add_argument(
        "--archive-version-id",
        type=lambda value: _safe_id(
            value, "archive-version-semantic-"
        ),
        required=True,
    )
    identity_projection.add_argument(
        "--archive-version-manifest-sha256",
        type=_sha256,
        required=True,
    )
    identity_projection.add_argument(
        "--operation-id",
        type=_safe_artifact_id,
        required=True,
    )
    identity_projection.add_argument(
        "--io-rate-limit-mib-per-second",
        type=_io_rate_limit_mib,
        default=4,
    )
    media_link_projection = subcommands.add_parser(
        "media-link-projection"
    )
    media_link_projection.add_argument(
        "input_lock_id",
        type=lambda value: _safe_id(value, "verified-input-lock-"),
    )
    media_link_projection.add_argument(
        "--archive-version-id",
        type=lambda value: _safe_id(
            value, "archive-version-semantic-"
        ),
        required=True,
    )
    media_link_projection.add_argument(
        "--archive-version-manifest-sha256",
        type=_sha256,
        required=True,
    )
    media_link_projection.add_argument(
        "--operation-id",
        type=_safe_artifact_id,
        required=True,
    )
    media_link_projection.add_argument(
        "--io-rate-limit-mib-per-second",
        type=_io_rate_limit_mib,
        default=4,
    )
    media_link_projection.add_argument(
        "--variant-sample-limit",
        type=_variant_sample_limit,
        default=256,
    )
    media_association_oracle = subcommands.add_parser(
        "media-association-oracle"
    )
    media_association_oracle.add_argument(
        "input_lock_id",
        type=lambda value: _safe_id(value, "verified-input-lock-"),
    )
    media_association_oracle.add_argument(
        "--archive-version-id",
        type=lambda value: _safe_id(value, "archive-version-semantic-"),
        required=True,
    )
    media_association_oracle.add_argument(
        "--archive-version-manifest-sha256",
        type=_sha256,
        required=True,
    )
    media_association_oracle.add_argument(
        "--baseline-projection-id",
        type=lambda value: _safe_id(value, "media-link-projection-"),
        required=True,
    )
    media_association_oracle.add_argument(
        "--baseline-projection-manifest-sha256",
        type=_sha256,
        required=True,
    )
    media_association_oracle.add_argument(
        "--operation-id",
        type=_safe_artifact_id,
        required=True,
    )
    media_association_oracle.add_argument(
        "--io-rate-limit-mib-per-second",
        type=_io_rate_limit_mib,
        default=16,
    )
    verify_media_association_oracle = subcommands.add_parser(
        "verify-media-association-oracle"
    )
    verify_media_association_oracle.add_argument(
        "artifact_id",
        type=lambda value: _safe_id(value, "media-association-oracle-"),
    )
    verify_media_association_oracle.add_argument(
        "--io-rate-limit-mib-per-second",
        type=_io_rate_limit_mib,
        default=16,
    )
    identity_query = subcommands.add_parser("identity-query")
    identity_query.add_argument(
        "identity_projection_id",
        type=lambda value: _safe_id(value, "identity-projection-"),
    )
    identity_query.add_argument(
        "--request-id",
        type=_safe_artifact_id,
        required=True,
    )
    activate = subcommands.add_parser("activate-archive-version")
    activate.add_argument(
        "archive_version_id",
        type=_activatable_archive_version_id,
    )
    activate_identity = subcommands.add_parser(
        "activate-identity-projection"
    )
    activate_identity.add_argument(
        "identity_projection_id",
        type=lambda value: _safe_id(value, "identity-projection-"),
    )
    activate_media = subcommands.add_parser(
        "activate-media-link-projection"
    )
    activate_media.add_argument(
        "media_link_projection_id",
        type=lambda value: _safe_id(value, "media-link-projection-"),
    )
    local_ui = subcommands.add_parser("local-ui")
    local_ui.add_argument("--port", type=_local_port, default=8765)
    watch_cmd = subcommands.add_parser("watch")
    watch_cmd.add_argument("--poll-interval-ms", type=int, default=1000)
    watch_cmd.add_argument("--debounce-ms", type=int, default=600)
    watch_cmd.add_argument("--min-interval-ms", type=int, default=5000)
    agent_cmd = subcommands.add_parser("agent-context")
    agent_cmd.add_argument("--target", required=True)
    agent_cmd.add_argument("--start", dest="start_time", default=None)
    agent_cmd.add_argument("--end", dest="end_time", default=None)
    agent_cmd.add_argument("--limit", type=int, default=100)
    agent_cmd.add_argument(
        "--format", choices=["markdown", "json"], default="markdown"
    )
    agent_cmd.add_argument(
        "--resolve-images", action="store_true", default=False
    )
    agent_cmd.add_argument(
        "--jit-sync", action="store_true", default=True
    )
    agent_cmd.add_argument("--no-sync", dest="jit_sync", action="store_false", help="Read stored observations without contacting live files")
    agent_cmd.add_argument("--cursor", default=None)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if (
        args.command == "snapshot"
        and args.background
        and args.snapshot_id is not None
    ):
        parser.error("--background cannot be combined with --snapshot-id")
    try:
        config = load_config()
        if args.command == "snapshot":
            if args.background:
                result = _run_snapshot_background(
                    config,
                    args.resume_id,
                )
            else:
                result = _run_snapshot(
                    config,
                    args.resume_id,
                    args.snapshot_id,
                )
        elif args.command == "status":
            result = _run_status(config, args.snapshot_id)
        elif args.command == "keyring":
            result = _run_keyring(config, args.snapshot_id)
        elif args.command == "keyring-check":
            result = _run_keyring_check(config, args.snapshot_id)
        elif args.command == "materialize":
            result = _run_materialize(config, args.snapshot_id)
        elif args.command == "official-backup-snapshot":
            result = _run_official_backup_snapshot(
                config,
                args.source_id,
                args.intake_id,
                args.snapshot_id,
                source_root=args.source_root,
                intake_root=args.intake_root,
                output_root=args.output_root,
                intake_manifest_sha256=args.intake_manifest_sha256,
                operation_id=args.operation_id,
                resume=args.resume,
                space_budget_bytes=args.space_budget_bytes,
                io_rate_limit_mib_per_second=(
                    args.io_rate_limit_mib_per_second
                ),
            )
        elif args.command == "official-backup-intake":
            result = _run_official_backup_intake(
                config,
                args.source_id,
                args.intake_id,
                source_root=args.source_root,
                output_root=args.output_root,
                operation_id=args.operation_id,
                io_rate_limit_mib_per_second=(
                    args.io_rate_limit_mib_per_second
                ),
            )
        elif args.command == "official-backup-key-observe":
            result = _run_official_backup_key_observe(
                args.source_id,
                args.intake_id,
                args.observation_id,
                intake_root=args.intake_root,
                output_root=args.output_root,
                intake_manifest_sha256=args.intake_manifest_sha256,
                operation_id=args.operation_id,
                client_version=args.client_version,
                exe_path=args.exe_path,
                dll_path=args.dll_path,
                expected_exe_sha256=args.expected_exe_sha256,
                expected_dll_sha256=args.expected_dll_sha256,
            )
        elif args.command == "official-backup-keyring":
            result = _run_official_backup_keyring(
                args.source_id,
                args.intake_id,
                args.keyring_id,
                intake_root=args.intake_root,
                output_root=args.output_root,
                intake_manifest_sha256=args.intake_manifest_sha256,
                operation_id=args.operation_id,
                client_version=args.client_version,
                exe_path=args.exe_path,
                dll_path=args.dll_path,
                expected_exe_sha256=args.expected_exe_sha256,
                expected_dll_sha256=args.expected_dll_sha256,
            )
        elif args.command == "official-backup-schema":
            result = _run_official_backup_schema(
                args.source_id,
                args.intake_id,
                args.schema_id,
                intake_root=args.intake_root,
                output_root=args.output_root,
                intake_manifest_sha256=args.intake_manifest_sha256,
                keyring_id=args.keyring_id,
                keyring_path=args.keyring_path,
                operation_id=args.operation_id,
            )
        elif args.command == "official-backup-e1-sample":
            result = _run_official_backup_e1_sample(
                config,
                args.source_id,
                args.intake_id,
                args.e1_id,
                source_root=args.source_root,
                intake_root=args.intake_root,
                output_root=args.output_root,
                intake_manifest_sha256=args.intake_manifest_sha256,
                keyring_id=args.keyring_id,
                keyring_path=args.keyring_path,
                schema_id=args.schema_id,
                schema_root=args.schema_root,
                schema_manifest_sha256=(
                    args.schema_manifest_sha256
                ),
                operation_id=args.operation_id,
            )
        elif args.command == "official-backup-e1-locator-oracle":
            result = _run_official_backup_e1_locator_oracle(
                config,
                args.source_id,
                args.intake_id,
                args.oracle_id,
                intake_root=args.intake_root,
                output_root=args.output_root,
                intake_manifest_sha256=args.intake_manifest_sha256,
                keyring_id=args.keyring_id,
                keyring_path=args.keyring_path,
                schema_id=args.schema_id,
                schema_root=args.schema_root,
                schema_manifest_sha256=(
                    args.schema_manifest_sha256
                ),
                operation_id=args.operation_id,
            )
        elif args.command == "official-backup-e2-locator-topology":
            result = _run_official_backup_e2_locator_topology(
                config,
                args.source_id,
                args.intake_id,
                args.topology_id,
                intake_root=args.intake_root,
                output_root=args.output_root,
                intake_manifest_sha256=args.intake_manifest_sha256,
                keyring_id=args.keyring_id,
                keyring_path=args.keyring_path,
                schema_id=args.schema_id,
                schema_root=args.schema_root,
                schema_manifest_sha256=(
                    args.schema_manifest_sha256
                ),
                d1_root=args.d1_root,
                d1_id=args.d1_id,
                d1_manifest_sha256=args.d1_manifest_sha256,
                operation_id=args.operation_id,
            )
        elif args.command == "official-backup-e2-text-format-sample":
            result = _run_official_backup_e2_text_format_sample(
                config,
                args.source_id,
                args.intake_id,
                args.p1_id,
                source_root=args.source_root,
                intake_root=args.intake_root,
                output_root=args.output_root,
                intake_manifest_sha256=args.intake_manifest_sha256,
                keyring_id=args.keyring_id,
                keyring_path=args.keyring_path,
                schema_id=args.schema_id,
                schema_root=args.schema_root,
                schema_manifest_sha256=(
                    args.schema_manifest_sha256
                ),
                d1_id=args.d1_id,
                d1_manifest_sha256=args.d1_manifest_sha256,
                d2_root=args.d2_root,
                d2_id=args.d2_id,
                d2_manifest_sha256=args.d2_manifest_sha256,
                d2_creator_operation_id=(
                    args.d2_creator_operation_id
                ),
                d2_verifier_operation_id=(
                    args.d2_verifier_operation_id
                ),
                operation_id=args.operation_id,
            )
        elif (
            args.command
            == "official-backup-e2-protobuf-compatibility"
        ):
            result = _run_official_backup_e2_protobuf_compatibility(
                config,
                args.source_id,
                args.intake_id,
                args.p2_id,
                intake_root=args.intake_root,
                keyring_path=args.keyring_path,
                schema_root=args.schema_root,
                d1_root=args.d1_root,
                d2_root=args.d2_root,
                p1_private_root=args.p1_private_root,
                p1_state_path=args.p1_state_path,
                output_root=args.output_root,
                intake_manifest_sha256=(
                    args.intake_manifest_sha256
                ),
                keyring_id=args.keyring_id,
                schema_id=args.schema_id,
                schema_manifest_sha256=(
                    args.schema_manifest_sha256
                ),
                d1_id=args.d1_id,
                d1_manifest_sha256=args.d1_manifest_sha256,
                d2_id=args.d2_id,
                d2_manifest_sha256=args.d2_manifest_sha256,
                d2_creator_operation_id=(
                    args.d2_creator_operation_id
                ),
                d2_verifier_operation_id=(
                    args.d2_verifier_operation_id
                ),
                p1_id=args.p1_id,
                p1_creator_operation_id=(
                    args.p1_creator_operation_id
                ),
                p1_code_commit=args.p1_code_commit,
                p1_private_commitment=args.p1_private_commitment,
                operation_id=args.operation_id,
            )
        elif args.command == "official-backup-e3-candidate":
            result = _run_official_backup_e3_candidate(
                config,
                args.source_id,
                args.intake_id,
                args.e3_id,
                source_root=args.source_root,
                intake_root=args.intake_root,
                keyring_path=args.keyring_path,
                schema_root=args.schema_root,
                p2_root=args.p2_root,
                output_root=args.output_root,
                pc_query_db=args.pc_query_db,
                intake_manifest_sha256=(
                    args.intake_manifest_sha256
                ),
                keyring_id=args.keyring_id,
                schema_id=args.schema_id,
                schema_manifest_sha256=(
                    args.schema_manifest_sha256
                ),
                p2_id=args.p2_id,
                p2_manifest_sha256=args.p2_manifest_sha256,
                pc_archive_version_id=args.pc_archive_version_id,
                pc_archive_manifest_sha256=(
                    args.pc_archive_manifest_sha256
                ),
                operation_id=args.operation_id,
            )
        elif args.command == "official-backup-full-plan":
            result = _run_official_backup_full_plan(
                config,
                args.source_id,
                args.intake_id,
                args.snapshot_id,
                args.plan_id,
                snapshot_root=args.snapshot_root,
                intake_root=args.intake_root,
                keyring_path=args.keyring_path,
                schema_root=args.schema_root,
                output_root=args.output_root,
                intake_manifest_sha256=(
                    args.intake_manifest_sha256
                ),
                keyring_id=args.keyring_id,
                schema_id=args.schema_id,
                schema_manifest_sha256=(
                    args.schema_manifest_sha256
                ),
                snapshot_manifest_sha256=(
                    args.snapshot_manifest_sha256
                ),
                operation_id=args.operation_id,
                space_budget_bytes=args.space_budget_bytes,
            )
        elif args.command == "official-backup-full-materialization":
            result = _run_official_backup_full_materialization(
                config,
                args.source_id,
                args.intake_id,
                args.snapshot_id,
                args.plan_id,
                args.materialization_id,
                snapshot_root=args.snapshot_root,
                intake_root=args.intake_root,
                keyring_path=args.keyring_path,
                schema_root=args.schema_root,
                p2_root=args.p2_root,
                plan_root=args.plan_root,
                output_root=args.output_root,
                intake_manifest_sha256=(
                    args.intake_manifest_sha256
                ),
                keyring_id=args.keyring_id,
                schema_id=args.schema_id,
                schema_manifest_sha256=(
                    args.schema_manifest_sha256
                ),
                p2_id=args.p2_id,
                p2_manifest_sha256=args.p2_manifest_sha256,
                snapshot_manifest_sha256=(
                    args.snapshot_manifest_sha256
                ),
                plan_manifest_sha256=(
                    args.plan_manifest_sha256
                ),
                operation_id=args.operation_id,
                space_budget_bytes=args.space_budget_bytes,
                resume=args.resume,
            )
        elif args.command == "official-backup-authority-composite":
            result = _run_official_backup_authority_composite(
                config,
                args.source_id,
                args.materialization_id,
                args.pc_archive_version_id,
                args.a1_id,
                materialization_root=args.materialization_root,
                pc_archive_root=args.pc_archive_root,
                output_root=args.output_root,
                materialization_manifest_sha256=(
                    args.materialization_manifest_sha256
                ),
                pc_archive_manifest_sha256=(
                    args.pc_archive_manifest_sha256
                ),
                operation_id=args.operation_id,
                space_budget_bytes=args.space_budget_bytes,
            )
        elif args.command == "official-backup-query-projection":
            result = _run_official_backup_query_projection(
                config,
                args.source_id,
                args.materialization_id,
                args.a1_id,
                args.pc_archive_version_id,
                args.a2_id,
                materialization_root=args.materialization_root,
                a1_root=args.a1_root,
                pc_archive_root=args.pc_archive_root,
                output_root=args.output_root,
                staging_root=args.staging_root,
                materialization_manifest_sha256=(
                    args.materialization_manifest_sha256
                ),
                a1_manifest_sha256=args.a1_manifest_sha256,
                pc_archive_manifest_sha256=(
                    args.pc_archive_manifest_sha256
                ),
                operation_id=args.operation_id,
                space_budget_bytes=args.space_budget_bytes,
                io_rate_limit_mib=args.io_rate_limit_mib,
            )
        elif args.command == "official-backup-query-projection-salvage":
            result = _run_official_backup_query_projection_salvage(
                config,
                args.source_id,
                args.materialization_id,
                args.a1_id,
                args.pc_archive_version_id,
                args.failed_a2_id,
                args.a2_id,
                materialization_root=args.materialization_root,
                a1_root=args.a1_root,
                pc_archive_root=args.pc_archive_root,
                output_root=args.output_root,
                staging_root=args.staging_root,
                materialization_manifest_sha256=(
                    args.materialization_manifest_sha256
                ),
                a1_manifest_sha256=args.a1_manifest_sha256,
                pc_archive_manifest_sha256=(
                    args.pc_archive_manifest_sha256
                ),
                failed_creator_operation_id=(
                    args.failed_creator_operation_id
                ),
                operation_id=args.operation_id,
                space_budget_bytes=args.space_budget_bytes,
                io_rate_limit_mib=args.io_rate_limit_mib,
            )
        elif args.command == "official-backup-query-projection-repair":
            result = _run_official_backup_query_projection_repair(
                config,
                args.source_id,
                args.materialization_id,
                args.a1_id,
                args.pc_archive_version_id,
                args.failed_a2_id,
                args.a2_id,
                materialization_root=args.materialization_root,
                a1_root=args.a1_root,
                pc_archive_root=args.pc_archive_root,
                output_root=args.output_root,
                staging_root=args.staging_root,
                materialization_manifest_sha256=(
                    args.materialization_manifest_sha256
                ),
                a1_manifest_sha256=args.a1_manifest_sha256,
                pc_archive_manifest_sha256=(
                    args.pc_archive_manifest_sha256
                ),
                failed_creator_operation_id=(
                    args.failed_creator_operation_id
                ),
                failed_verifier_operation_id=(
                    args.failed_verifier_operation_id
                ),
                operation_id=args.operation_id,
                space_budget_bytes=args.space_budget_bytes,
                io_rate_limit_mib=args.io_rate_limit_mib,
            )
        elif args.command == "verify":
            verify_arguments = {
                "source_id": args.source_id,
                "source_root": args.source_root,
                "output_root": args.output_root,
                "operation_id": args.operation_id,
                "intake_root": args.intake_root,
                "intake_id": args.intake_id,
                "intake_manifest_sha256": (
                    args.intake_manifest_sha256
                ),
                "exe_path": args.exe_path,
                "dll_path": args.dll_path,
                "keyring_id": args.keyring_id,
                "keyring_path": args.keyring_path,
                "schema_id": args.schema_id,
                "schema_root": args.schema_root,
                "schema_manifest_sha256": (
                    args.schema_manifest_sha256
                ),
                "d1_root": args.d1_root,
                "d1_id": args.d1_id,
                "d1_manifest_sha256": args.d1_manifest_sha256,
                "d2_root": args.d2_root,
                "d2_id": args.d2_id,
                "d2_manifest_sha256": args.d2_manifest_sha256,
                "d2_creator_operation_id": (
                    args.d2_creator_operation_id
                ),
                "d2_verifier_operation_id": (
                    args.d2_verifier_operation_id
                ),
                "creator_operation_id": args.creator_operation_id,
            }
            if (
                args.artifact_kind
                == "official-backup-full-materialization"
            ):
                verify_arguments.update(
                    {
                        "plan_root": args.plan_root,
                        "plan_id": args.plan_id,
                        "plan_manifest_sha256": (
                            args.plan_manifest_sha256
                        ),
                        "p2_root": args.p2_root,
                        "p2_id": args.p2_id,
                        "p2_manifest_sha256": (
                            args.p2_manifest_sha256
                        ),
                    }
                )
            if args.artifact_kind in {
                "official-backup-full-plan",
                "official-backup-full-materialization",
            }:
                verify_arguments.update(
                    {
                        "snapshot_root": args.snapshot_root,
                        "snapshot_id": args.snapshot_id,
                        "snapshot_manifest_sha256": (
                            args.snapshot_manifest_sha256
                        ),
                        "space_budget_bytes": args.space_budget_bytes,
                    }
                )
            if (
                args.artifact_kind
                == "official-backup-authority-composite"
            ):
                verify_arguments.update(
                    {
                        "materialization_root": (
                            args.materialization_root
                        ),
                        "materialization_id": args.materialization_id,
                        "materialization_manifest_sha256": (
                            args.materialization_manifest_sha256
                        ),
                        "pc_archive_root": args.pc_archive_root,
                        "pc_archive_version_id": (
                            args.pc_archive_version_id
                        ),
                        "pc_archive_manifest_sha256": (
                            args.pc_archive_manifest_sha256
                        ),
                        "space_budget_bytes": args.space_budget_bytes,
                    }
                )
            if (
                args.artifact_kind
                == "official-backup-query-projection"
            ):
                verify_arguments.update(
                    {
                        "materialization_root": (
                            args.materialization_root
                        ),
                        "materialization_id": args.materialization_id,
                        "materialization_manifest_sha256": (
                            args.materialization_manifest_sha256
                        ),
                        "a1_root": args.a1_root,
                        "a1_id": args.a1_id,
                        "a1_manifest_sha256": (
                            args.a1_manifest_sha256
                        ),
                        "pc_archive_root": args.pc_archive_root,
                        "pc_archive_version_id": (
                            args.pc_archive_version_id
                        ),
                        "pc_archive_manifest_sha256": (
                            args.pc_archive_manifest_sha256
                        ),
                        "staging_root": args.staging_root,
                        "space_budget_bytes": args.space_budget_bytes,
                    }
                )
            if args.artifact_kind == "official-backup-snapshot":
                verify_arguments.update(
                    {
                        "artifact_manifest_sha256": (
                            args.artifact_manifest_sha256
                        ),
                        "snapshot_creator_operation_id": (
                            args.snapshot_creator_operation_id
                        ),
                        "snapshot_verifier_operation_id": (
                            args.snapshot_verifier_operation_id
                        ),
                    }
                )
            if (
                args.artifact_kind
                == "official-backup-e2-protobuf-compatibility"
            ):
                verify_arguments.update(
                    {
                        "p1_private_root": args.p1_private_root,
                        "p1_state_path": args.p1_state_path,
                        "p1_id": args.p1_id,
                        "p1_creator_operation_id": (
                            args.p1_creator_operation_id
                        ),
                        "p1_code_commit": args.p1_code_commit,
                        "p1_private_commitment": (
                            args.p1_private_commitment
                        ),
                    }
                )
            if args.artifact_kind == "official-backup-e3-candidate":
                verify_arguments.update(
                    {
                        "p2_root": args.p2_root,
                        "p2_id": args.p2_id,
                        "p2_manifest_sha256": (
                            args.p2_manifest_sha256
                        ),
                        "pc_archive_version_id": (
                            args.pc_archive_version_id
                        ),
                        "pc_archive_manifest_sha256": (
                            args.pc_archive_manifest_sha256
                        ),
                    }
                )
            result = _run_verify(
                config,
                args.artifact_kind,
                args.artifact_id,
                **verify_arguments,
            )
        elif args.command == "schema-inventory":
            result = _run_schema_inventory(
                config,
                args.materialization_id,
            )
        elif args.command == "input-lock":
            result = _run_input_lock(
                config,
                args.artifact_id,
                snapshot_manifest_sha256=(
                    args.snapshot_manifest_sha256
                ),
                materialization_manifest_sha256=(
                    args.materialization_manifest_sha256
                ),
                schema_inventory_manifest_sha256=(
                    args.schema_inventory_manifest_sha256
                ),
                recovery_runtime_commit=args.recovery_runtime_commit,
                materialization_verifier_fix_commit=(
                    args.materialization_verifier_fix_commit
                ),
                synthetic_discovery_scaffold_commit=(
                    args.synthetic_discovery_scaffold_commit
                ),
            )
        elif args.command == "file-topology-inventory":
            result = _run_file_topology_inventory(
                config,
                args.input_lock_id,
                args.operation_id,
            )
        elif args.command == "native-architecture-map":
            result = _run_native_architecture_map(
                config,
                args.file_topology_inventory_id,
            )
        elif args.command == "media-recoverability-census":
            result = _run_media_recoverability_census(
                config,
                args.native_architecture_map_id,
                args.operation_id,
            )
        elif args.command == "static-storage-profile":
            result = _run_static_storage_profile(
                config,
                args.media_census_id,
                args.operation_id,
            )
        elif args.command == "media-characterization":
            result = _run_media_characterization(
                config,
                args.media_census_id,
                args.operation_id,
            )
        elif args.command == "production-static-source-contract":
            result = _run_production_static_source_contract(
                config,
                args.native_architecture_map_id,
                args.media_characterization_id,
                args.operation_id,
            )
        elif args.command == "authority-import":
            result = _run_authority_import(
                config,
                args.production_contract_id,
                args.production_contract_manifest_sha256,
                args.operation_id,
            )
        elif args.command == "archive-version":
            result = _run_archive_version(
                config,
                args.authority_id,
                args.authority_manifest_sha256,
                args.production_contract_id,
                args.operation_id,
                args.io_rate_limit_mib_per_second,
            )
        elif args.command == "semantic-archive-version":
            result = _run_semantic_archive_version(
                config,
                args.authority_id,
                args.authority_manifest_sha256,
                args.production_contract_id,
                args.neutral_archive_version_id,
                args.neutral_archive_version_manifest_sha256,
                args.operation_id,
                args.io_rate_limit_mib_per_second,
            )
        elif args.command == "query":
            result = _run_private_query(
                config,
                args.archive_version_id,
                args.request_id,
            )
        elif args.command == "semantic-query":
            result = _run_semantic_query(
                config,
                args.archive_version_id,
                args.request_id,
            )
        elif args.command == "identity-projection":
            result = _run_identity_projection(
                config,
                args.input_lock_id,
                args.archive_version_id,
                args.archive_version_manifest_sha256,
                args.operation_id,
                args.io_rate_limit_mib_per_second,
            )
        elif args.command == "identity-query":
            result = _run_identity_query(
                config,
                args.identity_projection_id,
                args.request_id,
            )
        elif args.command == "media-link-projection":
            result = _run_media_link_projection(
                config,
                args.input_lock_id,
                args.archive_version_id,
                args.archive_version_manifest_sha256,
                args.operation_id,
                args.io_rate_limit_mib_per_second,
                args.variant_sample_limit,
            )
        elif args.command == "media-association-oracle":
            result = _run_media_association_oracle(
                config,
                args.input_lock_id,
                args.archive_version_id,
                args.archive_version_manifest_sha256,
                args.baseline_projection_id,
                args.baseline_projection_manifest_sha256,
                args.operation_id,
                args.io_rate_limit_mib_per_second,
            )
        elif args.command == "verify-media-association-oracle":
            result = _run_verify_media_association_oracle(
                config,
                args.artifact_id,
                args.io_rate_limit_mib_per_second,
            )
        elif args.command == "activate-archive-version":
            result = _run_activate_semantic_version(
                config,
                args.archive_version_id,
            )
        elif args.command == "activate-identity-projection":
            result = _run_activate_identity_projection(
                config,
                args.identity_projection_id,
            )
        elif args.command == "activate-media-link-projection":
            result = _run_activate_media_link_projection(
                config,
                args.media_link_projection_id,
            )
        elif args.command == "watch":
            result = _run_watch(
                config,
                args.poll_interval_ms,
                args.debounce_ms,
                args.min_interval_ms,
            )
        elif args.command == "agent-context":
            result = _run_agent_context(
                config,
                target=args.target,
                start_time=args.start_time,
                end_time=args.end_time,
                limit=args.limit,
                format=args.format,
                resolve_images=args.resolve_images,
                jit_sync=args.jit_sync,
                cursor=args.cursor,
            )
            print(result)
            return 0
        else:
            result = _run_local_ui(config, args.port)
    except ConfigError as exc:
        print(f"CONFIG FAILED: {exc}")
        return 2
    except Exception as exc:
        if args.command == "agent-context":
            code = getattr(exc, "code", None) or (str(exc).split(":", 1)[0] if isinstance(exc, (ValueError, RuntimeError)) else "query_failed")
            error = {"schema_version": 1, "error": code}
            if isinstance(exc, ValueError) and str(exc).startswith("ambiguous_target: "):
                error["candidates"] = json.loads(str(exc).split(": ", 1)[1])
            print(json.dumps(error, ensure_ascii=False))
            return 2
        public_message = getattr(exc, "public_message", None)
        if isinstance(public_message, str):
            print(f"{args.command.upper()} FAILED: {public_message}")
            return 2
        print(f"{args.command.upper()} FAILED: 未分类错误已去敏")
        return 3
    print(f"{args.command.upper()} SUCCESS: {result}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

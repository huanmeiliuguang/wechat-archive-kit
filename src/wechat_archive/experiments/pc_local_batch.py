from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
import stat
import sys
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath
from typing import Sequence

from wechat_archive.capture.manifest import (
    CaptureError,
    build_manifest,
    hash_stable_file,
    is_reparse_point,
)
from wechat_archive.capture.publish import _verify_staging
from wechat_archive.experiments.pc_local_decrypt import (
    A6Error,
    export_consistent_plain_database,
)
from wechat_archive.experiments.pc_local_key import (
    A5Error,
    CLIENT_VERSION,
    EXPECTED_DLL_SHA256,
    EXPECTED_EXE_SHA256,
    _read_stable_page,
    sha256_file,
    validate_v4_page1_hmac,
)
from wechat_archive.security.keyring import (
    KeyringError,
    KeyringMetadata,
    audit_file_acl,
    clear_mutable,
    load_keyring,
)
from wechat_archive.verification import (
    ArtifactVerificationError,
    _verify_manifest_artifact,
    verify_a7a_snapshot,
)


MAX_DATABASES = 4096
_MATERIALIZATION_ID = re.compile(r"^pc-local-full-[A-Za-z0-9._-]{1,100}$")
EXPECTED_WORKSPACE_ROOT = Path(r"X:\path\to\wechat-archive-kit-data")


class BatchMaterializationError(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


class SnapshotImmutabilityError(BatchMaterializationError):
    pass


def _absolute_without_reparse(
    path: Path,
    *,
    code: str,
    public_message: str,
) -> Path:
    absolute = Path(os.path.abspath(os.fspath(path)))
    for component in (absolute, *absolute.parents):
        try:
            component.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise BatchMaterializationError(code, public_message) from exc
        if is_reparse_point(component):
            raise BatchMaterializationError(code, public_message)
    return absolute


def _resolve_without_reparse(
    path: Path,
    *,
    code: str,
    public_message: str,
) -> Path:
    absolute = _absolute_without_reparse(
        path,
        code=code,
        public_message=public_message,
    )
    try:
        resolved = absolute.resolve(strict=True)
    except OSError as exc:
        raise BatchMaterializationError(code, public_message) from exc
    for component in (resolved, *resolved.parents):
        try:
            component.lstat()
        except OSError as exc:
            raise BatchMaterializationError(code, public_message) from exc
        if is_reparse_point(component):
            raise BatchMaterializationError(code, public_message)
    return resolved


@dataclass(frozen=True)
class SourceTripletEvidence:
    relative_path: str
    member_count: int
    source_bytes: int
    members: tuple[tuple[str, int, int, str], ...]


@dataclass(frozen=True)
class DatabaseMaterialization:
    relative_path: str
    source_size: int
    source_locator_sha256: str
    status: str
    source_wal_present: bool = False
    source_shm_present: bool = False
    output_size: int = 0
    output_sha256: str = ""
    output_schema_objects: int = 0
    output_page_count: int = 0
    source_physical_page_count: int = 0
    source_verified_main_page_count: int = 0
    source_logical_page_count: int = 0
    source_preallocated_zero_tail_pages: int = 0
    source_view_strategy: str = ""
    cipher_integrity_ok: bool = False
    quick_check_ok: bool = False
    integrity_check_ok: bool = False
    error_code: str = ""


def _write_json(path: Path, value: object) -> bytes:
    encoded = json.dumps(
        value,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("wb") as output:
        output.write(encoded)
        output.flush()
        os.fsync(output.fileno())
    os.replace(temporary, path)
    return encoded


def _safe_relative_database_paths(account_root: Path) -> tuple[Path, ...]:
    root = _resolve_without_reparse(
        account_root,
        code="snapshot_reparse_point",
        public_message="快照账号根目录或祖先路径不安全",
    )
    database_root = root / "db_storage"
    if not database_root.is_dir() or is_reparse_point(database_root):
        raise BatchMaterializationError(
            "snapshot_db_storage_missing",
            "快照不含安全的 db_storage",
        )
    found: list[Path] = []
    pending = [database_root]
    while pending:
        directory = pending.pop()
        try:
            entries = tuple(os.scandir(directory))
        except OSError as exc:
            raise BatchMaterializationError(
                "snapshot_database_enumeration_failed",
                "无法枚举快照数据库目录",
            ) from exc
        for entry in entries:
            path = Path(entry.path)
            metadata = path.lstat()
            attributes = getattr(metadata, "st_file_attributes", 0)
            reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
            if entry.is_symlink() or bool(attributes & reparse_flag):
                raise BatchMaterializationError(
                    "snapshot_database_unsafe",
                    "快照数据库目录包含 reparse point",
                )
            if entry.is_dir(follow_symlinks=False):
                pending.append(path)
                continue
            if not entry.is_file(follow_symlinks=False):
                raise BatchMaterializationError(
                    "snapshot_database_unsafe",
                    "快照数据库目录包含非普通文件",
                )
            if path.suffix.casefold() != ".db":
                continue
            resolved = path.resolve(strict=True)
            if root not in resolved.parents:
                raise BatchMaterializationError(
                    "snapshot_database_escape",
                    "快照数据库路径越界",
                )
            found.append(resolved)
    found.sort(key=lambda item: item.relative_to(root).as_posix().casefold())
    if not found:
        raise BatchMaterializationError(
            "snapshot_databases_missing",
            "快照中没有数据库",
        )
    if len(found) > MAX_DATABASES:
        raise BatchMaterializationError(
            "snapshot_database_limit_exceeded",
            "快照数据库数量超过 4,096 上限",
        )
    return tuple(found)


def _verify_source_triplets(
    account_root: Path,
    databases: tuple[Path, ...],
    snapshot_manifest_records: dict[str, dict[str, object]],
) -> dict[str, SourceTripletEvidence]:
    root = account_root.resolve(strict=True)
    manifest_by_fold = {
        path_text.casefold(): record
        for path_text, record in snapshot_manifest_records.items()
    }
    prefix = "source/account-1/"
    expected_databases = {
        path_text[len(prefix) :].casefold()
        for path_text in snapshot_manifest_records
        if path_text.casefold().startswith(
            f"{prefix}db_storage/".casefold()
        )
        and path_text.casefold().endswith(".db")
    }
    # Opaque stores such as .kvdb are not A7B targets, but their Manifest-bound
    # sidecars still have a valid owner and must not be mistaken for orphans.
    sidecar_owners = {
        path_text[len(prefix) :].casefold()
        for path_text in snapshot_manifest_records
        if path_text.casefold().startswith(
            f"{prefix}db_storage/".casefold()
        )
        and not path_text.casefold().endswith(("-wal", "-shm"))
    }
    sidecar_bases = {
        path_text[len(prefix) : -4].casefold()
        for path_text in snapshot_manifest_records
        if path_text.casefold().startswith(
            f"{prefix}db_storage/".casefold()
        )
        and path_text.casefold().endswith(("-wal", "-shm"))
    }
    if not sidecar_bases.issubset(sidecar_owners):
        raise SnapshotImmutabilityError(
            "snapshot_immutability_violation",
            "Snapshot 包含无法归属主数据库的 WAL/SHM",
        )
    actual_databases = {
        database.relative_to(root).as_posix().casefold()
        for database in databases
    }
    if expected_databases != actual_databases:
        raise SnapshotImmutabilityError(
            "snapshot_immutability_violation",
            "Snapshot 数据库集合与已验证 Manifest 不一致",
        )

    evidence: dict[str, SourceTripletEvidence] = {}
    for database in databases:
        relative_text = database.relative_to(root).as_posix()
        members: list[tuple[str, int, int, str]] = []
        for member_kind, suffix in (
            ("main", ""),
            ("wal", "-wal"),
            ("shm", "-shm"),
        ):
            member = database if not suffix else Path(f"{database}{suffix}")
            manifest_key = f"{prefix}{relative_text}{suffix}"
            manifest_record = manifest_by_fold.get(manifest_key.casefold())
            try:
                member.lstat()
                member_present = True
            except FileNotFoundError:
                member_present = False
            except OSError as exc:
                raise SnapshotImmutabilityError(
                    "snapshot_immutability_violation",
                    "Snapshot triplet 无法稳定检查",
                ) from exc
            if member_present != (manifest_record is not None):
                raise SnapshotImmutabilityError(
                    "snapshot_immutability_violation",
                    "Snapshot triplet 成员集合与已验证 Manifest 不一致",
                )
            if manifest_record is None:
                continue
            try:
                observed = hash_stable_file(
                    member,
                    display_name=f"source-{member_kind}",
                )
            except CaptureError as exc:
                raise SnapshotImmutabilityError(
                    "snapshot_immutability_violation",
                    "Snapshot triplet 无法稳定校验",
                ) from exc
            if any(
                observed[field] != manifest_record.get(field)
                for field in ("size", "mtime_ns", "sha256")
            ):
                raise SnapshotImmutabilityError(
                    "snapshot_immutability_violation",
                    "Snapshot triplet 与已验证 Manifest 不一致",
                )
            members.append(
                (
                    member_kind,
                    int(observed["size"]),
                    int(observed["mtime_ns"]),
                    str(observed["sha256"]),
                )
            )
        evidence[relative_text] = SourceTripletEvidence(
            relative_path=relative_text,
            member_count=len(members),
            source_bytes=sum(member[1] for member in members),
            members=tuple(members),
        )
    return evidence


def _source_triplet_summary(
    evidence: dict[str, SourceTripletEvidence],
) -> dict[str, object]:
    return {
        "schema_version": 1,
        "verification_strategy": (
            "snapshot_manifest_bound_pre_and_post_sha256_size_mtime_membership"
        ),
        "database_count": len(evidence),
        "member_count": sum(item.member_count for item in evidence.values()),
        "source_bytes": sum(item.source_bytes for item in evidence.values()),
        "preflight_manifest_match": True,
        "postflight_manifest_match": True,
        "pre_post_match": True,
    }


def _output_path(output_root: Path, relative_text: str) -> Path:
    relative = PurePosixPath(relative_text)
    if relative.is_absolute() or ".." in relative.parts:
        raise BatchMaterializationError(
            "relative_path_invalid",
            "数据库相对路径无效",
        )
    output = output_root.joinpath("databases", *relative.parts)
    resolved_parent = output.parent.resolve(strict=False)
    resolved_root = output_root.resolve(strict=True)
    if resolved_root not in resolved_parent.parents and resolved_parent != resolved_root:
        raise BatchMaterializationError(
            "output_path_escape",
            "数据库输出路径越界",
        )
    return output


def materialize_database_tree(
    account_root: Path,
    output_root: Path,
    key_material: bytes | bytearray,
    snapshot_manifest_records: dict[str, dict[str, object]],
) -> dict[str, object]:
    source_root = _resolve_without_reparse(
        account_root,
        code="snapshot_reparse_point",
        public_message="快照账号根目录或祖先路径不安全",
    )
    destination = _resolve_without_reparse(
        output_root,
        code="output_reparse_point",
        public_message="批量物化输出目录或祖先路径不安全",
    )
    try:
        databases = _safe_relative_database_paths(source_root)
    except (BatchMaterializationError, OSError) as exc:
        error_code = getattr(
            exc,
            "code",
            "snapshot_database_enumeration_failed",
        )
        return {
            "schema_version": 1,
            "database_count": 0,
            "materialized_count": 0,
            "empty_count": 0,
            "failed_count": 0,
            "output_bytes": 0,
            "status": "partial",
            "complete": False,
            "global_error_code": error_code,
            "databases": [],
        }
    preflight_triplets = _verify_source_triplets(
        source_root,
        databases,
        snapshot_manifest_records,
    )
    records: list[DatabaseMaterialization] = []
    for index, source in enumerate(databases, start=1):
        relative_text = source.relative_to(source_root).as_posix()
        locator_digest = hashlib.sha256(relative_text.encode("utf-8")).hexdigest()
        output = _output_path(destination, relative_text)
        temporary = output.with_name(output.name + ".tmp")
        try:
            if output.exists() or temporary.exists():
                raise BatchMaterializationError(
                    "output_collision",
                    "批量物化输出已存在",
                )
            evidence = export_consistent_plain_database(
                source,
                temporary,
                key_material,
                require_schema=False,
            )
            output.parent.mkdir(parents=True, exist_ok=True)
            os.replace(temporary, output)
            status = "empty" if evidence.output_schema_objects == 0 else "materialized"
            records.append(
                DatabaseMaterialization(
                    relative_path=relative_text,
                    source_size=source.stat().st_size,
                    source_locator_sha256=locator_digest,
                    status=status,
                    source_wal_present=Path(f"{source}-wal").is_file(),
                    source_shm_present=Path(f"{source}-shm").is_file(),
                    output_size=evidence.output_size,
                    output_sha256=evidence.output_sha256,
                    output_schema_objects=evidence.output_schema_objects,
                    output_page_count=evidence.output_page_count,
                    source_physical_page_count=(
                        evidence.source_physical_page_count
                    ),
                    source_verified_main_page_count=(
                        evidence.source_verified_main_page_count
                    ),
                    source_logical_page_count=evidence.source_logical_page_count,
                    source_preallocated_zero_tail_pages=(
                        evidence.source_preallocated_zero_tail_pages
                    ),
                    source_view_strategy=evidence.source_view_strategy,
                    cipher_integrity_ok=evidence.cipher_integrity_ok,
                    quick_check_ok=evidence.quick_check_ok,
                    integrity_check_ok=evidence.integrity_check_ok,
                )
            )
        except (A6Error, BatchMaterializationError) as exc:
            if temporary.is_file():
                temporary.unlink()
            records.append(
                DatabaseMaterialization(
                    relative_path=relative_text,
                    source_size=source.stat().st_size,
                    source_locator_sha256=locator_digest,
                    status="failed",
                    source_wal_present=Path(f"{source}-wal").is_file(),
                    source_shm_present=Path(f"{source}-shm").is_file(),
                    error_code=getattr(exc, "code", "batch_error"),
                )
            )
        except Exception:
            if temporary.is_file():
                temporary.unlink()
            records.append(
                DatabaseMaterialization(
                    relative_path=relative_text,
                    source_size=source.stat().st_size,
                    source_locator_sha256=locator_digest,
                    status="failed",
                    source_wal_present=Path(f"{source}-wal").is_file(),
                    source_shm_present=Path(f"{source}-shm").is_file(),
                    error_code="unexpected_error",
                )
            )
        if index % 10 == 0 or index == len(databases):
            print(f"A7B progress: databases={index}/{len(databases)}")

    try:
        final_databases = _safe_relative_database_paths(source_root)
    except (BatchMaterializationError, OSError) as exc:
        raise SnapshotImmutabilityError(
            "snapshot_immutability_violation",
            "Snapshot 数据库集合在 A7B 期间发生变化",
        ) from exc
    postflight_triplets = _verify_source_triplets(
        source_root,
        final_databases,
        snapshot_manifest_records,
    )
    if preflight_triplets != postflight_triplets:
        raise SnapshotImmutabilityError(
            "snapshot_immutability_violation",
            "Snapshot triplet 在 A7B 期间发生变化",
        )

    materialized = sum(record.status == "materialized" for record in records)
    empty = sum(record.status == "empty" for record in records)
    failed = sum(record.status == "failed" for record in records)
    output_bytes = sum(record.output_size for record in records)
    return {
        "schema_version": 1,
        "database_count": len(records),
        "materialized_count": materialized,
        "empty_count": empty,
        "failed_count": failed,
        "output_bytes": output_bytes,
        "status": "complete" if failed == 0 else "partial",
        "complete": failed == 0,
        "source_snapshot_immutability": _source_triplet_summary(
            postflight_triplets
        ),
        "databases": [asdict(record) for record in records],
    }


def verify_snapshot_key(
    account_root: Path,
    key_material: bytes | bytearray,
) -> dict[str, object]:
    matches: list[tuple[str, bytes]] = []
    resolved_account = _resolve_without_reparse(
        account_root,
        code="snapshot_reparse_point",
        public_message="快照账号根目录或祖先路径不安全",
    )
    try:
        for source in _safe_relative_database_paths(resolved_account):
            if source.stat().st_size < 4096:
                continue
            page = _read_stable_page(source)
            try:
                if not validate_v4_page1_hmac(page.value, key_material):
                    continue
                salt = bytes(page.value[:16])
                if any(existing_salt == salt for _, existing_salt in matches):
                    continue
                relative = source.relative_to(resolved_account).as_posix()
                matches.append(
                    (
                        hashlib.sha256(relative.encode("utf-8")).hexdigest(),
                        salt,
                    )
                )
                if len(matches) == 2:
                    break
            finally:
                page.clear()
    except A5Error as exc:
        raise BatchMaterializationError(
            "snapshot_key_probe_failed",
            "无法稳定读取 A7A 快照 key 探针",
        ) from exc
    if len(matches) != 2:
        raise BatchMaterializationError(
            "snapshot_key_verification_failed",
            "key 未能通过快照内两个不同 salt 数据库验证",
        )
    return {
        "probe_page_count": 2,
        "probe_salts_distinct": True,
        "probe_locator_sha256": [locator for locator, _salt in matches],
    }


def _verify_snapshot(snapshot: Path) -> dict[str, object]:
    try:
        evidence = verify_a7a_snapshot(snapshot)
    except ArtifactVerificationError as exc:
        raise BatchMaterializationError(
            exc.code,
            exc.public_message,
        ) from exc
    return evidence


def _validate_keyring_metadata_for_snapshot(
    metadata: KeyringMetadata,
    *,
    exe_hash: str,
    dll_hash: str,
    account_locator_hash: str,
) -> dict[str, object]:
    if (
        metadata.client_version != CLIENT_VERSION
        or metadata.exe_sha256 != exe_hash
        or metadata.dll_sha256 != dll_hash
    ):
        raise BatchMaterializationError(
            "keyring_metadata_mismatch",
            "keyring 与固定客户端不匹配",
        )
    if not _MATERIALIZATION_ID.fullmatch(
        metadata.validated_snapshot_id
    ):
        raise BatchMaterializationError(
            "keyring_origin_snapshot_invalid",
            "keyring 原始 Snapshot 绑定无效",
        )
    if metadata.account_locator_hash != account_locator_hash:
        raise BatchMaterializationError(
            "keyring_account_locator_mismatch",
            "keyring 与当前 A7A Snapshot 账号不匹配",
        )
    return {
        "keyring_origin_snapshot_id": metadata.validated_snapshot_id,
        "keyring_binding_policy": (
            "preserve_origin_and_revalidate_current_snapshot"
        ),
        "keyring_account_locator_match": True,
    }


def revalidate_preserved_keyring_for_snapshot(
    exe: Path,
    dll: Path,
    snapshot: Path,
    keyring_path: Path,
) -> tuple[KeyringMetadata, bytearray, dict[str, object]]:
    snapshot_evidence = _verify_snapshot(snapshot)
    snapshot_manifest_hash = str(snapshot_evidence["manifest_sha256"])
    account_locator_hash = str(
        snapshot_evidence["source_locator_sha256"]
    )
    exe_hash = sha256_file(exe.resolve(strict=True))
    dll_hash = sha256_file(dll.resolve(strict=True))
    if exe_hash != EXPECTED_EXE_SHA256 or dll_hash != EXPECTED_DLL_SHA256:
        raise BatchMaterializationError(
            "binary_hash_mismatch",
            "微信二进制哈希已变化",
        )
    try:
        keyring_before = hash_stable_file(
            keyring_path,
            display_name="keyring",
        )
    except CaptureError as exc:
        raise BatchMaterializationError(
            "keyring_read_failed",
            "无法稳定读取既有 keyring",
        ) from exc

    key: bytearray | None = None
    try:
        metadata, key = load_keyring(keyring_path)
        keyring_binding = _validate_keyring_metadata_for_snapshot(
            metadata,
            exe_hash=exe_hash,
            dll_hash=dll_hash,
            account_locator_hash=account_locator_hash,
        )
        verification = verify_snapshot_key(
            snapshot / "source" / "account-1",
            key,
        )
        try:
            keyring_after = hash_stable_file(
                keyring_path,
                display_name="keyring",
            )
        except CaptureError as exc:
            raise BatchMaterializationError(
                "keyring_changed_during_revalidation",
                "keyring 在复验期间发生变化",
            ) from exc
        if keyring_before != keyring_after:
            raise BatchMaterializationError(
                "keyring_changed_during_revalidation",
                "keyring 在复验期间发生变化",
            )
        try:
            audit_file_acl(keyring_path)
        except KeyringError as exc:
            raise BatchMaterializationError(
                "keyring_acl_changed_during_revalidation",
                "keyring ACL 在复验期间发生变化",
            ) from exc
        evidence = {
            "source_snapshot_id": snapshot.name,
            "source_snapshot_manifest_sha256": snapshot_manifest_hash,
            "binary_hashes_verified": True,
            "keyring_acl_verified": True,
            "keyring_file_unchanged": True,
            **keyring_binding,
            "key_snapshot_verification": verification,
        }
        return metadata, key, evidence
    except Exception:
        if key is not None:
            clear_mutable(key)
        raise


def run_keyring_check(
    exe: Path,
    dll: Path,
    workspace: Path,
    keyring_path: Path,
    *,
    snapshot_id: str,
) -> tuple[str, str, str, str]:
    root = _resolve_without_reparse(
        workspace,
        code="workspace_boundary_failed",
        public_message="keyring-check 只允许使用固定 G 盘工作区",
    )
    expected = _resolve_without_reparse(
        EXPECTED_WORKSPACE_ROOT,
        code="workspace_boundary_failed",
        public_message="keyring-check 固定工作区边界无效",
    )
    if root != expected:
        raise BatchMaterializationError(
            "workspace_boundary_failed",
            "keyring-check 只允许使用固定 G 盘工作区",
        )
    snapshot = select_full_snapshot(root / "snapshots", snapshot_id)
    report_root = _absolute_without_reparse(
        root / "runtime" / "keyring-checks",
        code="keyring_check_report_boundary_failed",
        public_message="keyring-check 报告目录边界无效",
    )
    try:
        report_root.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise BatchMaterializationError(
            "keyring_check_report_boundary_failed",
            "keyring-check 报告目录无法创建",
        ) from exc
    report_root = _resolve_without_reparse(
        report_root,
        code="keyring_check_report_boundary_failed",
        public_message="keyring-check 报告目录边界无效",
    )
    key: bytearray | None = None
    try:
        metadata, key, evidence = revalidate_preserved_keyring_for_snapshot(
            exe,
            dll,
            snapshot,
            keyring_path,
        )
        verification = evidence["key_snapshot_verification"]
        if not isinstance(verification, dict):
            raise BatchMaterializationError(
                "keyring_check_evidence_invalid",
                "keyring-check 复验证据无效",
            )
        report_id = (
            f"keyring-check-{snapshot.name}-{uuid.uuid4().hex[:8]}"
        )
        report_path = report_root / f"{report_id}.json"
        if report_path.exists():
            raise BatchMaterializationError(
                "keyring_check_report_boundary_failed",
                "keyring-check 报告目录边界无效",
            )
        report_bytes = _write_json(
            report_path,
            {
                "schema_version": 1,
                "operation": "preserved_keyring_revalidate_only",
                "source_snapshot_id": snapshot.name,
                "source_snapshot_manifest_sha256": evidence[
                    "source_snapshot_manifest_sha256"
                ],
                "key_epoch_id": metadata.key_epoch_id,
                "keyring_origin_snapshot_id": evidence[
                    "keyring_origin_snapshot_id"
                ],
                "keyring_binding_policy": evidence[
                    "keyring_binding_policy"
                ],
                "keyring_account_locator_match": True,
                "binary_hashes_verified": True,
                "keyring_acl_verified": True,
                "keyring_file_unchanged": True,
                "probe_page_count": verification["probe_page_count"],
                "probe_salts_distinct": verification[
                    "probe_salts_distinct"
                ],
                "success": True,
                "sensitive_payload_in_report": False,
            },
        )
        return (
            snapshot.name,
            metadata.key_epoch_id,
            report_id,
            hashlib.sha256(report_bytes).hexdigest(),
        )
    finally:
        if key is not None:
            clear_mutable(key)


def _publish_materialization(
    staging: Path,
    materializations_root: Path,
    *,
    materialization_id: str,
    manifest_hash: str,
) -> Path:
    if (
        not _MATERIALIZATION_ID.fullmatch(materialization_id)
        or materialization_id.rstrip(" .") != materialization_id
    ):
        raise BatchMaterializationError(
            "materialization_id_invalid",
            "物化 ID 无效",
        )
    root = _resolve_without_reparse(
        materializations_root,
        code="materialization_boundary_failed",
        public_message="物化发布目录边界无效",
    )
    source = _resolve_without_reparse(
        staging,
        code="materialization_boundary_failed",
        public_message="物化 staging 边界无效",
    )
    if source.parent != root:
        raise BatchMaterializationError(
            "materialization_boundary_failed",
            "物化发布目录边界无效",
        )
    destination = root / materialization_id
    if destination.exists():
        raise BatchMaterializationError(
            "materialization_exists",
            "该快照的物化目录已存在",
        )
    manifest_bytes = (source / "manifest.json").read_bytes()
    if hashlib.sha256(manifest_bytes).hexdigest() != manifest_hash:
        raise BatchMaterializationError(
            "materialization_manifest_mismatch",
            "物化 Manifest 哈希不匹配",
        )
    try:
        _verify_staging(source, manifest_bytes)
    except CaptureError as exc:
        raise BatchMaterializationError(
            "materialization_verification_failed",
            "物化 staging 全量复核失败",
        ) from exc
    marker = {
        "schema_version": 1,
        "manifest_sha256": manifest_hash,
    }
    temporary_marker = source / "COMPLETE.tmp"
    complete_marker = source / "COMPLETE"
    _write_json(temporary_marker, marker)
    os.replace(temporary_marker, complete_marker)
    try:
        os.replace(source, destination)
    except OSError as exc:
        try:
            complete_marker.unlink(missing_ok=True)
        except OSError as cleanup_exc:
            raise BatchMaterializationError(
                "materialization_publish_cleanup_failed",
                "物化发布失败且无法撤销 staging COMPLETE",
            ) from cleanup_exc
        raise BatchMaterializationError(
            "materialization_publish_failed",
            "物化目录原子发布失败",
        ) from exc
    return destination


def select_full_snapshot(
    snapshots_root: Path,
    snapshot_id: str,
) -> Path:
    if (
        not isinstance(snapshot_id, str)
        or not _MATERIALIZATION_ID.fullmatch(snapshot_id)
        or snapshot_id.rstrip(" .") != snapshot_id
    ):
        raise BatchMaterializationError(
            "snapshot_id_invalid",
            "A7A snapshot id 无效",
        )
    try:
        root = _resolve_without_reparse(
            snapshots_root,
            code="snapshot_boundary_invalid",
            public_message="A7A snapshots 根目录边界无效",
        )
        selected = _resolve_without_reparse(
            root / snapshot_id,
            code="snapshot_boundary_invalid",
            public_message="指定的 A7A 快照目录边界无效",
        )
    except BatchMaterializationError as exc:
        raise BatchMaterializationError(
            exc.code,
            exc.public_message,
        ) from exc
    if (
        selected.parent != root
        or not selected.is_dir()
    ):
        raise BatchMaterializationError(
            "snapshot_boundary_invalid",
            "指定的 A7A 快照目录边界无效",
        )
    return selected


def run_a7b(
    exe: Path,
    dll: Path,
    workspace: Path,
    keyring_path: Path,
    *,
    snapshot_id: str,
) -> tuple[bool, str, Path]:
    started = time.monotonic()
    root = _resolve_without_reparse(
        workspace,
        code="workspace_boundary_failed",
        public_message="A7B 只允许写入固定 G 盘工作区",
    )
    expected = _resolve_without_reparse(
        EXPECTED_WORKSPACE_ROOT,
        code="workspace_boundary_failed",
        public_message="A7B 固定工作区边界无效",
    )
    if root != expected:
        raise BatchMaterializationError(
            "workspace_boundary_failed",
            "A7B 只允许写入固定 G 盘工作区",
        )
    snapshots_root = root / "snapshots"
    materializations_root = _absolute_without_reparse(
        root / "archive" / "materializations",
        code="materializations_reparse_point",
        public_message="物化根目录或祖先路径不安全",
    )
    try:
        materializations_root.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise BatchMaterializationError(
            "materializations_reparse_point",
            "物化根目录无法安全创建",
        ) from exc
    materializations_root = _resolve_without_reparse(
        materializations_root,
        code="materializations_reparse_point",
        public_message="物化根目录或祖先路径不安全",
    )

    snapshot = select_full_snapshot(snapshots_root, snapshot_id)
    key: bytearray | None = None
    metadata, key, keyring_preflight = (
        revalidate_preserved_keyring_for_snapshot(
            exe,
            dll,
            snapshot,
            keyring_path,
        )
    )
    try:
        snapshot_manifest_hash = str(
            keyring_preflight["source_snapshot_manifest_sha256"]
        )
        try:
            (
                snapshot_root,
                snapshot_records_manifest_hash,
                snapshot_manifest_records,
            ) = _verify_manifest_artifact(snapshot, verify_content=False)
        except ArtifactVerificationError as exc:
            raise BatchMaterializationError(
                "snapshot_verification_failed",
                "A7A Snapshot Manifest 复核失败",
            ) from exc
        if (
            snapshot_root != snapshot
            or snapshot_records_manifest_hash != snapshot_manifest_hash
        ):
            raise BatchMaterializationError(
                "snapshot_verification_failed",
                "A7A Snapshot Manifest 绑定不一致",
            )
        materialization_id = snapshot.name
        account_root = snapshot / "source" / "account-1"
    except Exception:
        if key is not None:
            clear_mutable(key)
            key = None
        raise

    try:
        staging = materializations_root / (
            f".staging-{materialization_id}-{uuid.uuid4().hex[:8]}"
        )
        staging.mkdir()
        try:
            coverage = materialize_database_tree(
                account_root,
                staging,
                key,
                snapshot_manifest_records,
            )
        except SnapshotImmutabilityError:
            _write_json(
                staging / "snapshot-immutability-report.json",
                {
                    "schema_version": 1,
                    "classification": "snapshot_immutability_violation",
                    "source_snapshot_id": snapshot.name,
                    "source_snapshot_manifest_sha256": snapshot_manifest_hash,
                    "sensitive_payload_in_report": False,
                    "published": False,
                },
            )
            raise
        report = {
            **coverage,
            "experiment": "A7B_pc_local_batch_materialization",
            "source_snapshot_id": snapshot.name,
            "source_snapshot_manifest_sha256": snapshot_manifest_hash,
            "key_source": "windows-dpapi-current-user",
            "key_epoch_id": metadata.key_epoch_id,
            "keyring_origin_snapshot_id": keyring_preflight[
                "keyring_origin_snapshot_id"
            ],
            "keyring_binding_policy": keyring_preflight[
                "keyring_binding_policy"
            ],
            "keyring_account_locator_match": keyring_preflight[
                "keyring_account_locator_match"
            ],
            "key_snapshot_verification": keyring_preflight[
                "key_snapshot_verification"
            ],
            "keyring_preflight": {
                "binary_hashes_verified": keyring_preflight[
                    "binary_hashes_verified"
                ],
                "acl_verified": keyring_preflight[
                    "keyring_acl_verified"
                ],
                "keyring_file_unchanged": keyring_preflight[
                    "keyring_file_unchanged"
                ],
            },
            "memory_zeroization": (
                "best_effort_mutable_buffers; interpreter_sqlcipher_and_crypto_"
                "library_temporaries_not_guaranteed"
            ),
            "elapsed_ms": round((time.monotonic() - started) * 1000),
        }
        _write_json(staging / "coverage-report.json", report)
        if not coverage["complete"]:
            raise BatchMaterializationError(
                "batch_materialization_partial",
                "A7B 有数据库未能物化；结果保留在 staging 且不会写 COMPLETE",
            )
        manifest = build_manifest(staging)
        manifest_bytes = _write_json(staging / "manifest.json", manifest)
        manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
        published = _publish_materialization(
            staging,
            materializations_root,
            materialization_id=materialization_id,
            manifest_hash=manifest_hash,
        )
        return True, "A7B 全部数据库已物化", published
    finally:
        if key is not None:
            clear_mutable(key)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Materialize every database from an A7A snapshot",
    )
    parser.add_argument(
        "--exe-path",
        type=Path,
        default=Path(r"C:\Program Files\Tencent\Weixin\Weixin.exe"),
    )
    parser.add_argument(
        "--dll-path",
        type=Path,
        default=Path(r"C:\Program Files\Tencent\Weixin\4.1.11.54\Weixin.dll"),
    )
    parser.add_argument(
        "--workspace",
        type=Path,
        default=Path(r"X:\path\to\wechat-archive-kit-data"),
    )
    parser.add_argument(
        "--keyring-path",
        type=Path,
        default=Path(
            r"X:\path\to\wechat-archive-kit-data\secrets\keyring.json.dpapi"
        ),
    )
    parser.add_argument("--snapshot-id", required=True)
    args = parser.parse_args(argv)
    try:
        success, message, published = run_a7b(
            args.exe_path.resolve(),
            args.dll_path.resolve(),
            args.workspace,
            args.keyring_path,
            snapshot_id=args.snapshot_id,
        )
    except (BatchMaterializationError, KeyringError) as exc:
        print(f"A7B FAILED: {exc.public_message}")
        return 2
    except Exception:
        print("A7B FAILED: 未分类错误已去敏")
        return 3
    print(f"A7B {'SUCCESS' if success else 'FAILED'}: {message}")
    print(f"Published materialization id: {published.name}")
    return 0 if success else 2


if __name__ == "__main__":
    sys.exit(main())

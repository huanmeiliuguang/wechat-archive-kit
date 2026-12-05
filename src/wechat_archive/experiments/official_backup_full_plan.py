"""Source-free full official-backup work planning (WP-32-P1)."""

from __future__ import annotations

import hashlib
import os
import re
import stat
import time
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Iterator, Sequence

from wechat_archive.analysis.real_artifact import (
    RealDiscoveryError,
    build_and_verify_staging_manifest,
    canonical_json,
    ensure_no_reparse_components,
    parse_canonical_json,
    publish_staging_directory,
    read_manifest_bound_canonical_json,
    verify_staging_manifest,
    write_json,
)
from wechat_archive.capture.manifest import is_reparse_point
from wechat_archive.capture.official_backup_snapshot import (
    SPACE_BUDGET_BYTES,
    verify_published_official_snapshot,
)
from wechat_archive.experiments.official_backup_e1 import (
    AES_BLOCK_SIZE,
    MEDIA_CONTAINER_PATTERN,
    TEXT_CONTAINER_PATTERN,
)
from wechat_archive.experiments.official_backup_e1_d1 import (
    _QueryBudget,
    _clear_budget,
    _install_budget,
    _open_aggregate_database,
    _run_integrity_checks,
)
from wechat_archive.experiments.official_backup_key import (
    INTAKE_ID_PATTERN,
    SOURCE_ID_PATTERN,
    _GlobalObservationLock,
    _reject_sensitive_output,
    _safe_output_root,
    _validate_code_commit,
    _validate_hash,
    _validate_id,
)
from wechat_archive.experiments.official_backup_secure import (
    KEYRING_ID_PATTERN,
    SCHEMA_ARTIFACT_KIND,
    SCHEMA_ID_PATTERN,
    _validate_keyring_binding,
    load_official_keyring,
    verify_published_official_backup_secure_artifact,
)
from wechat_archive.experiments.legacy_backup import validate_legacy_page1_hmac
from wechat_archive.security.keyring import (
    KeyringError,
    audit_file_acl,
    clear_mutable,
    restrict_file_acl,
)
from wechat_archive.verification import _verify_manifest_artifact


SOURCE_TYPE = "official_backup"
ARTIFACT_KIND = "official_backup_full_plan"
PLAN_ID_PATTERN = re.compile(
    r"^official-backup-full-plan-[A-Za-z0-9][A-Za-z0-9._-]{0,94}$"
)
SNAPSHOT_ID_PATTERN = re.compile(
    r"^official-backup-full-[A-Za-z0-9][A-Za-z0-9._-]{0,99}$"
)
OPERATION_ID_PATTERN = re.compile(
    r"^wp32-p1-[A-Za-z0-9][A-Za-z0-9._-]{0,99}$"
)
REPORT_NAME = "full-plan-report.json"
RECEIPT_NAME = "verification-receipt.json"
COPY_CHUNK_BYTES = 16 * 1024 * 1024
STREAM_BATCH_ROWS = 4096
PLAN_QUERY_VM_STEP_BUDGET = 1_000_000_000
PLAN_QUERY_WALL_CLOCK_SECONDS = 900
FIXED_RUNTIME_RESERVE_BYTES = 2_000_000_000
MESSAGE_AUTHORITY_RESERVE_BYTES = 15_000_000_000
COMPOSITE_AND_INDEX_RESERVE_BYTES = 8_000_000_000
MEDIA_CAS_CAP_BYTES = 85_000_000_000


class OfficialBackupFullPlanError(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


def _error(code: str, message: str) -> OfficialBackupFullPlanError:
    return OfficialBackupFullPlanError(
        code, f"official backup full plan {message}"
    )


def _checked_int(
    value: Any,
    field: str,
    *,
    minimum: int = 0,
    maximum: int = (1 << 63) - 1,
) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise _error("database_contract_invalid", f"{field} 合同无效")
    return value


def _safe_member_path(value: Any) -> str:
    if not isinstance(value, str):
        raise _error("snapshot_manifest_invalid", "Snapshot 成员路径无效")
    pure = PurePosixPath(value)
    if (
        not value
        or pure.is_absolute()
        or pure.as_posix() != value
        or "\\" in value
        or ".." in pure.parts
    ):
        raise _error("snapshot_manifest_invalid", "Snapshot 成员路径无效")
    return value


def _snapshot_payload_records(
    snapshot_root: Path,
    *,
    snapshot_id: str,
    snapshot_manifest_sha256: str,
    source_id: str,
) -> tuple[Path, dict[str, dict[str, Any]], dict[str, Any]]:
    verify_published_official_snapshot(
        snapshot_root,
        expected_snapshot_id=snapshot_id,
        expected_source_id=source_id,
        expected_manifest_sha256=snapshot_manifest_sha256,
        verify_payload_content=False,
    )
    try:
        root, manifest_sha256, outer_records = _verify_manifest_artifact(
            snapshot_root, verify_content=False
        )
        if manifest_sha256 != snapshot_manifest_sha256:
            raise OSError("snapshot manifest mismatch")
        payload_manifest, _ = read_manifest_bound_canonical_json(
            root / "source-manifest.json",
            outer_records["source-manifest.json"],
            code="full_plan_snapshot_manifest_invalid",
            public_message="official backup full plan Snapshot Manifest 无效",
        )
        report, _ = read_manifest_bound_canonical_json(
            root / "capture-report.json",
            outer_records["capture-report.json"],
            code="full_plan_snapshot_report_invalid",
            public_message="official backup full plan Snapshot report 无效",
        )
        files = payload_manifest["files"]
        if (
            payload_manifest.get("schema_version") != 1
            or type(payload_manifest.get("file_count")) is not int
            or type(payload_manifest.get("total_size")) is not int
            or not isinstance(files, list)
        ):
            raise OSError("payload manifest shape")
        records: dict[str, dict[str, Any]] = {}
        folded: set[str] = set()
        for record in files:
            path_text = _safe_member_path(record.get("path"))
            if (
                path_text.casefold() in folded
                or type(record.get("size")) is not int
                or record["size"] < 0
                or type(record.get("mtime_ns")) is not int
                or record["mtime_ns"] < 0
                or not isinstance(record.get("sha256"), str)
            ):
                raise OSError("payload record invalid")
            _validate_hash(record["sha256"], "snapshot_member_sha256")
            folded.add(path_text.casefold())
            records[path_text] = record
        if (
            len(records) != payload_manifest["file_count"]
            or sum(item["size"] for item in records.values())
            != payload_manifest["total_size"]
            or report.get("payload_file_count") != len(records)
            or report.get("payload_total_bytes")
            != payload_manifest["total_size"]
        ):
            raise OSError("payload totals mismatch")
        return root, records, report
    except (
        KeyError,
        OSError,
        RealDiscoveryError,
        OfficialBackupFullPlanError,
    ) as exc:
        if isinstance(exc, OfficialBackupFullPlanError):
            raise
        raise _error(
            "snapshot_binding_invalid", "Snapshot 绑定无效"
        ) from exc


def _category(path_text: str) -> str | None:
    name = PurePosixPath(path_text).name
    folded = name.casefold()
    if folded == "backup.db":
        return "database"
    if folded == "backup.db-wal":
        return "wal"
    if folded == "backup.db-shm":
        return "shm"
    if TEXT_CONTAINER_PATTERN.fullmatch(name):
        return "text"
    if MEDIA_CONTAINER_PATTERN.fullmatch(name):
        return "media"
    return None


def _regular_single_link(path: Path, code: str) -> os.stat_result:
    try:
        if is_reparse_point(path):
            raise OSError("reparse")
        observed = path.lstat()
        if not stat.S_ISREG(observed.st_mode) or observed.st_nlink != 1:
            raise OSError("not private regular file")
        return observed
    except OSError as exc:
        raise _error(code, "文件边界不安全") from exc


def _copy_snapshot_triplet(
    root: Path,
    records: dict[str, dict[str, Any]],
    scratch: Path,
) -> tuple[dict[str, dict[str, Any]], int]:
    selected: dict[str, tuple[str, dict[str, Any]]] = {}
    for path_text, record in records.items():
        category = _category(path_text)
        if category in {"database", "wal", "shm"}:
            if category in selected:
                raise _error(
                    "snapshot_triplet_invalid", "Snapshot DB 三件套归属不唯一"
                )
            selected[category] = (path_text, record)
    if "database" not in selected:
        raise _error(
            "snapshot_triplet_invalid", "Snapshot 缺少 Backup.db"
        )
    scratch.mkdir()
    try:
        safe_scratch = ensure_no_reparse_components(
            scratch,
            code="snapshot_triplet_scratch_unsafe",
            public_message="official backup full plan DB scratch 不安全",
        ).resolve(strict=True)
        if safe_scratch.parent != scratch.parent.resolve(strict=True):
            raise OSError("scratch escaped operation")
    except (OSError, RealDiscoveryError) as exc:
        raise _error(
            "snapshot_triplet_scratch_unsafe", "DB scratch 路径不安全"
        ) from exc
    copied: dict[str, dict[str, Any]] = {}
    total = 0
    for category in ("database", "wal", "shm"):
        if category not in selected:
            continue
        path_text, record = selected[category]
        source = ensure_no_reparse_components(
            root / "payload" / Path(*PurePosixPath(path_text).parts),
            code="snapshot_member_unsafe",
            public_message="official backup full plan Snapshot 成员不安全",
        ).resolve(strict=True)
        payload_root = (root / "payload").resolve(strict=True)
        if not source.is_relative_to(payload_root):
            raise _error("snapshot_member_escape", "Snapshot 成员越界")
        before = _regular_single_link(source, "snapshot_member_unsafe")
        if before.st_size != record["size"]:
            raise _error("snapshot_member_changed", "Snapshot 成员大小变化")
        destination = scratch / {
            "database": "Backup.db",
            "wal": "Backup.db-wal",
            "shm": "Backup.db-shm",
        }[category]
        digest = hashlib.sha256()
        with source.open("rb", buffering=0) as input_stream, destination.open(
            "xb", buffering=0
        ) as output_stream:
            while True:
                block = input_stream.read(COPY_CHUNK_BYTES)
                if not block:
                    break
                if output_stream.write(block) != len(block):
                    raise _error(
                        "snapshot_triplet_short_write",
                        "Snapshot DB 三件套发生短写",
                    )
                digest.update(block)
            output_stream.flush()
            os.fsync(output_stream.fileno())
            after_handle = os.fstat(input_stream.fileno())
        after_path = source.lstat()
        identity = (before.st_size, before.st_mtime_ns, before.st_ino)
        if identity != (
            after_handle.st_size,
            after_handle.st_mtime_ns,
            after_handle.st_ino,
        ) or identity != (
            after_path.st_size,
            after_path.st_mtime_ns,
            after_path.st_ino,
        ):
            raise _error("snapshot_member_changed", "Snapshot 成员复制时变化")
        observed_sha = digest.hexdigest()
        if observed_sha != record["sha256"]:
            raise _error("snapshot_member_hash_mismatch", "Snapshot 成员 hash 不一致")
        restrict_file_acl(destination)
        audit_file_acl(destination)
        destination_stat = _regular_single_link(
            destination, "snapshot_triplet_destination_unsafe"
        )
        destination_digest = hashlib.sha256()
        with destination.open("rb", buffering=0) as copied_stream:
            while True:
                block = copied_stream.read(COPY_CHUNK_BYTES)
                if not block:
                    break
                destination_digest.update(block)
        if (
            destination_stat.st_size != record["size"]
            or destination_digest.hexdigest() != record["sha256"]
        ):
            raise _error(
                "snapshot_triplet_destination_mismatch",
                "Snapshot DB 三件套副本 hash 不一致",
            )
        copied[category] = {
            "sha256": observed_sha,
            "size": before.st_size,
        }
        total += before.st_size
    return copied, total


def _bind_key_and_schema(
    *,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    keyring_path: Path,
    schema_id: str,
    schema_root: Path,
    schema_manifest_sha256: str,
    database_path: Path,
    database_sha256: str,
) -> Any:
    verify_published_official_backup_secure_artifact(
        schema_root,
        artifact_kind=SCHEMA_ARTIFACT_KIND,
        artifact_id=schema_id,
        expected_source_id=source_id,
        expected_intake_id=intake_id,
        expected_intake_manifest_sha256=intake_manifest_sha256,
        expected_keyring_id=keyring_id,
        expected_manifest_sha256=schema_manifest_sha256,
    )
    metadata, key = load_official_keyring(keyring_path)
    page = None
    try:
        _validate_keyring_binding(
            metadata,
            source_id=source_id,
            intake_id=intake_id,
            intake_manifest_sha256=intake_manifest_sha256,
            keyring_id=keyring_id,
            database_sha256=database_sha256,
        )
        with database_path.open("rb", buffering=0) as stream:
            page = bytearray(stream.read(4096))
        if len(page) != 4096 or not validate_legacy_page1_hmac(
            page, key.value
        ):
            raise _error("keyring_page_hmac_mismatch", "keyring 页 HMAC 不匹配")
        return key
    except Exception:
        key.clear()
        raise
    finally:
        if page is not None:
            clear_mutable(page)


def _iter_rows(cursor: Any) -> Iterator[Sequence[Any]]:
    while True:
        rows = cursor.fetchmany(STREAM_BATCH_ROWS)
        if not rows:
            return
        yield from rows


def _commit_row(hasher: Any, domain: bytes, row: Sequence[Any]) -> None:
    hasher.update(domain)
    hasher.update(canonical_json(list(row)))
    hasher.update(b"\n")


def _container_sizes(
    records: dict[str, dict[str, Any]], category: str
) -> dict[str, int]:
    result: dict[str, int] = {}
    folded: set[str] = set()
    for name, record in records.items():
        if _category(name) != category:
            continue
        leaf = PurePosixPath(name).name
        if leaf.casefold() in folded:
            raise _error(
                "snapshot_container_case_conflict",
                "Snapshot container 存在大小写冲突",
            )
        folded.add(leaf.casefold())
        result[leaf] = record["size"]
    return result


def _tree_logical_bytes(root: Path) -> int:
    total = 0
    folded: set[str] = set()
    try:
        for path in root.rglob("*"):
            relative = path.relative_to(root).as_posix()
            if relative.casefold() in folded or is_reparse_point(path):
                raise OSError("unsafe or case-conflicting tree member")
            folded.add(relative.casefold())
            observed = path.lstat()
            if stat.S_ISREG(observed.st_mode):
                if observed.st_nlink != 1:
                    raise OSError("hardlinked tree member")
                total += observed.st_size
            elif not stat.S_ISDIR(observed.st_mode):
                raise OSError("unsupported tree member")
        return total
    except OSError as exc:
        raise _error(
            "snapshot_tree_unsafe", "Snapshot tree 逻辑字节盘点失败"
        ) from exc


def _merged_union_bytes(intervals: Sequence[tuple[int, int]]) -> int:
    total = 0
    cursor_start: int | None = None
    cursor_end = 0
    for start, length in sorted(intervals):
        end = start + length
        if cursor_start is None:
            cursor_start, cursor_end = start, end
        elif start > cursor_end:
            total += cursor_end - cursor_start
            cursor_start, cursor_end = start, end
        else:
            cursor_end = max(cursor_end, end)
    if cursor_start is not None:
        total += cursor_end - cursor_start
    return total


def _text_plan(connection: Any, records: dict[str, dict[str, Any]]) -> dict[str, Any]:
    containers = _container_sizes(records, "text")
    hasher = hashlib.sha256(b"wp32-p1-text-work-v1\0")
    row_count = 0
    valid_count = 0
    total_bytes = 0
    largest_extent = 0
    over_16_mib = 0
    invalid_count = 0
    overlap_count = 0
    per_container: dict[str, list[tuple[int, int]]] = {}
    distinct_seen: set[tuple[str, int, int]] = set()
    duplicate_groups: set[tuple[str, int, int]] = set()
    duplicate_extra = 0
    try:
        cursor = connection.execute(
            "SELECT OffSet,Length,FilePath FROM MsgSegments "
            "ORDER BY FilePath COLLATE BINARY,OffSet,Length,rowid"
        )
        for row in _iter_rows(cursor):
            if len(row) != 3:
                raise ValueError("row shape")
            offset, length, container = row
            valid = (
                type(offset) is int
                and type(length) is int
                and isinstance(container, str)
                and offset >= 0
                and length >= AES_BLOCK_SIZE
                and length % AES_BLOCK_SIZE == 0
                and TEXT_CONTAINER_PATTERN.fullmatch(container) is not None
                and container in containers
                and offset <= containers.get(container, -1)
                and length <= containers.get(container, -1) - offset
            )
            if not valid:
                invalid_count += 1
            else:
                valid_count += 1
                identity = (container, offset, length)
                if identity in distinct_seen:
                    duplicate_groups.add(identity)
                    duplicate_extra += 1
                else:
                    distinct_seen.add(identity)
                    total_bytes += length
                    largest_extent = max(largest_extent, length)
                    over_16_mib += int(length > 16 * 1024 * 1024)
                    per_container.setdefault(container, []).append(
                        (offset, length)
                    )
            _commit_row(hasher, b"T", row)
            row_count += 1
    except Exception as exc:
        if isinstance(exc, OfficialBackupFullPlanError):
            raise
        raise _error("text_plan_query_failed", "TEXT plan 查询失败") from exc
    referenced_union_bytes = 0
    for extents in per_container.values():
        cursor_end = 0
        for offset, length in extents:
            if offset < cursor_end:
                overlap_count += 1
            cursor_end = max(cursor_end, offset + length)
        referenced_union_bytes += _merged_union_bytes(extents)
    container_total_bytes = sum(containers.values())
    return {
        "all_extent_count": row_count,
        "ciphertext_bytes": total_bytes,
        "container_count": len(containers),
        "container_total_bytes": container_total_bytes,
        "distinct_extent_count": len(distinct_seen),
        "duplicate_extra_count": duplicate_extra,
        "duplicate_group_count": len(duplicate_groups),
        "invalid_extent_count": invalid_count,
        "largest_extent_bytes": largest_extent,
        "overlap_extent_count": overlap_count,
        "over_16_mib_extent_count": over_16_mib,
        "planned_extent_count": len(distinct_seen),
        "referenced_container_count": len(per_container),
        "referenced_union_bytes": referenced_union_bytes,
        "unreferenced_bytes": container_total_bytes - referenced_union_bytes,
        "unreferenced_container_count": len(containers) - len(per_container),
        "valid_extent_count": valid_count,
        "work_plan_commitment_sha256": hasher.hexdigest(),
    }


def _finalize_media_group(
    rows: list[Sequence[Any]],
    containers: dict[str, int],
) -> dict[str, Any]:
    flags: set[str] = set()
    exact_seen: set[tuple[Any, ...]] = set()
    unique: list[tuple[int, int, int, str, int]] = []
    totals: set[int] = set()
    duplicate_extra = 0
    for row in rows:
        if len(row) != 6:
            flags.add("invalid")
            continue
        _map_key, inner, length, total, source_offset, container = row
        if (
            type(inner) is not int
            or type(length) is not int
            or type(total) is not int
            or type(source_offset) is not int
            or not isinstance(container, str)
            or inner < 0
            or length <= 0
            or total <= 0
            or source_offset < 0
            or MEDIA_CONTAINER_PATTERN.fullmatch(container) is None
        ):
            flags.add("invalid")
            continue
        totals.add(total)
        identity = (inner, length, total, source_offset, container)
        if identity in exact_seen:
            duplicate_extra += 1
            continue
        exact_seen.add(identity)
        unique.append((inner, length, source_offset, container, total))
        if (
            container not in containers
            or source_offset > containers.get(container, -1)
            or length > containers.get(container, -1) - source_offset
        ):
            flags.add("bounds")
    if len(totals) != 1:
        flags.add("inconsistent_total")
        total_length = max(totals, default=0)
    else:
        total_length = next(iter(totals))
    if total_length <= 0 or total_length % AES_BLOCK_SIZE:
        flags.add("cipher_contract")
    cursor = 0
    logical_seen: dict[tuple[int, int], tuple[str, int]] = {}
    for inner, length, source_offset, container, _total in sorted(unique):
        logical = (inner, length)
        physical = (container, source_offset)
        if logical in logical_seen and logical_seen[logical] != physical:
            flags.add("payload_compare_required")
            continue
        logical_seen[logical] = physical
        if inner > cursor:
            flags.add("gap")
        elif inner < cursor:
            flags.add("conflicting_overlap")
        cursor = max(cursor, inner + length)
        if cursor > total_length:
            flags.add("coverage_overrun")
    if cursor != total_length:
        flags.add("coverage_mismatch")
    return {
        "closed": not flags,
        "duplicate_extra": duplicate_extra,
        "flags": flags,
        "fragment_count": len(rows),
        "plan_fingerprint_sha256": hashlib.sha256(
            canonical_json(
                {
                    "fragments": [
                        {
                            "container": container,
                            "inner_offset": inner,
                            "length": length,
                            "source_offset": source_offset,
                        }
                        for inner, length, source_offset, container, _total
                        in sorted(unique)
                    ],
                    "total_length": total_length,
                }
            )
        ).hexdigest(),
        "total_length": total_length,
    }


def _media_plan(connection: Any, records: dict[str, dict[str, Any]]) -> dict[str, Any]:
    containers = _container_sizes(records, "media")
    association_hasher = hashlib.sha256(b"wp32-p1-media-association-v1\0")
    association_rows = 0
    media_ids: set[int] = set()
    identifier_first_id: dict[str, int] = {}
    ambiguous_identifiers: set[str] = set()
    try:
        cursor = connection.execute(
            "SELECT MediaId,MediaIdStr,MsgSegmentId FROM MsgMedia "
            "ORDER BY rowid"
        )
        for row in _iter_rows(cursor):
            if (
                len(row) != 3
                or type(row[0]) is not int
                or not isinstance(row[1], str)
                or not row[1]
                or len(row[1]) > 4096
                or "\x00" in row[1]
                or type(row[2]) is not int
            ):
                raise _error(
                    "media_association_invalid", "MEDIA association 行无效"
                )
            media_id = row[0]
            identifier = row[1]
            media_ids.add(media_id)
            previous = identifier_first_id.get(identifier)
            if previous is None:
                identifier_first_id[identifier] = media_id
            elif previous != media_id:
                ambiguous_identifiers.add(identifier)
            _commit_row(association_hasher, b"A", row)
            association_rows += 1
    except Exception as exc:
        if isinstance(exc, OfficialBackupFullPlanError):
            raise
        raise _error(
            "media_association_query_failed", "MEDIA association 查询失败"
        ) from exc

    fragment_hasher = hashlib.sha256(b"wp32-p1-media-fragments-v1\0")
    group_key: Any = object()
    group_rows: list[Sequence[Any]] = []
    object_count = 0
    closed_count = 0
    ciphertext_upper = 0
    largest_object = 0
    fragment_rows = 0
    duplicate_extra = 0
    over_512_mib = 0
    max_fragment_count = 0
    orphan_map_keys = 0
    linked_media_ids: set[int] = set()
    plan_fingerprints: set[str] = set()
    flag_counts = {
        name: 0
        for name in (
            "bounds",
            "cipher_contract",
            "conflicting_overlap",
            "coverage_mismatch",
            "coverage_overrun",
            "gap",
            "inconsistent_total",
            "invalid",
            "payload_compare_required",
        )
    }

    def finalize() -> None:
        nonlocal object_count, closed_count, ciphertext_upper
        nonlocal largest_object, duplicate_extra, over_512_mib
        nonlocal max_fragment_count, orphan_map_keys
        if not group_rows:
            return
        summary = _finalize_media_group(group_rows, containers)
        object_count += 1
        closed_count += int(summary["closed"])
        duplicate_extra += summary["duplicate_extra"]
        total = summary["total_length"]
        if summary["plan_fingerprint_sha256"] not in plan_fingerprints:
            plan_fingerprints.add(summary["plan_fingerprint_sha256"])
            ciphertext_upper += total
        largest_object = max(largest_object, total)
        max_fragment_count = max(
            max_fragment_count, summary["fragment_count"]
        )
        over_512_mib += int(total > 512 * 1024 * 1024)
        try:
            numeric_key = int(group_key, 10)
        except (TypeError, ValueError):
            numeric_key = -1
        if (
            numeric_key < 0
            or numeric_key > (1 << 63) - 1
            or str(numeric_key) != group_key
            or numeric_key not in media_ids
        ):
            orphan_map_keys += 1
        else:
            linked_media_ids.add(numeric_key)
        for flag in summary["flags"]:
            flag_counts[flag] += 1

    try:
        cursor = connection.execute(
            "SELECT MapKey,InnerOffSet,Length,TotalLen,OffSet,FileName "
            "FROM MsgFileSegment "
            "ORDER BY MapKey COLLATE BINARY,InnerOffSet,rowid"
        )
        sentinel = group_key
        for row in _iter_rows(cursor):
            fragment_rows += 1
            _commit_row(fragment_hasher, b"F", row)
            key = row[0] if row else sentinel
            if (
                not isinstance(key, str)
                or not key
                or len(key) > 1024
                or "\x00" in key
            ):
                raise _error(
                    "media_map_key_invalid", "MEDIA MapKey 非安全 TEXT"
                )
            if group_key is sentinel:
                group_key = key
            elif key != group_key:
                finalize()
                group_rows = []
                group_key = key
            group_rows.append(row)
        finalize()
    except Exception as exc:
        if isinstance(exc, OfficialBackupFullPlanError):
            raise
        raise _error("media_plan_query_failed", "MEDIA plan 查询失败") from exc

    distinct_identifier_count = len(identifier_first_id)
    multi_map_identifier_count = len(ambiguous_identifiers)
    del identifier_first_id
    del ambiguous_identifiers
    return {
        "association_commitment_sha256": association_hasher.hexdigest(),
        "association_row_count": association_rows,
        "canonical_plan_count": len(plan_fingerprints),
        "closed_object_count": closed_count,
        "container_count": len(containers),
        "ciphertext_upper_bound_bytes": ciphertext_upper,
        "distinct_media_id_count": len(media_ids),
        "distinct_media_identifier_count": distinct_identifier_count,
        "duplicate_fragment_extra_count": duplicate_extra,
        "fragment_row_count": fragment_rows,
        "largest_object_bytes": largest_object,
        "linked_media_id_count": len(linked_media_ids),
        "max_fragment_count": max_fragment_count,
        "media_id_without_fragments_count": len(
            media_ids - linked_media_ids
        ),
        "multi_map_identifier_count": multi_map_identifier_count,
        "object_count": object_count,
        "object_flag_counts": flag_counts,
        "object_over_512_mib_count": over_512_mib,
        "orphan_map_key_count": orphan_map_keys,
        "work_plan_commitment_sha256": fragment_hasher.hexdigest(),
    }


def compute_full_plan(
    connection: Any,
    *,
    records: dict[str, dict[str, Any]],
    snapshot_total_bytes: int,
    triplet_bytes: int,
    budget_bytes: int = SPACE_BUDGET_BYTES,
) -> dict[str, Any]:
    text = _text_plan(connection, records)
    media = _media_plan(connection, records)
    retained_verifier_scratch = triplet_bytes * 2
    projected_peak = sum(
        (
            snapshot_total_bytes,
            media["ciphertext_upper_bound_bytes"],
            MESSAGE_AUTHORITY_RESERVE_BYTES,
            COMPOSITE_AND_INDEX_RESERVE_BYTES,
            retained_verifier_scratch,
            FIXED_RUNTIME_RESERVE_BYTES,
        )
    )
    blockers: list[str] = []
    if text["invalid_extent_count"]:
        blockers.append("text_extent_invalid")
    if text["duplicate_extra_count"]:
        blockers.append("text_extent_duplicate")
    if text["overlap_extent_count"]:
        blockers.append("text_extent_overlap")
    if text["over_16_mib_extent_count"]:
        blockers.append("text_extent_implementation_limit")
    if media["multi_map_identifier_count"]:
        blockers.append("media_identifier_ambiguous")
    structural_media_flags = sum(
        media["object_flag_counts"][name]
        for name in (
            "bounds",
            "cipher_contract",
            "conflicting_overlap",
            "coverage_mismatch",
            "coverage_overrun",
            "gap",
            "inconsistent_total",
            "invalid",
        )
    )
    if structural_media_flags:
        blockers.append("media_structure_not_closed")
    if media["ciphertext_upper_bound_bytes"] > MEDIA_CAS_CAP_BYTES:
        blockers.append("media_cas_cap_exceeded")
    if projected_peak > budget_bytes:
        blockers.append("space_budget_exceeded")
    return {
        "budget": {
            "authorized_bytes": budget_bytes,
            "fixed_runtime_reserve_bytes": FIXED_RUNTIME_RESERVE_BYTES,
            "composite_and_index_reserve_bytes": (
                COMPOSITE_AND_INDEX_RESERVE_BYTES
            ),
            "media_cas_cap_bytes": MEDIA_CAS_CAP_BYTES,
            "media_cas_upper_bound_bytes": media[
                "ciphertext_upper_bound_bytes"
            ],
            "message_authority_reserve_bytes": (
                MESSAGE_AUTHORITY_RESERVE_BYTES
            ),
            "projected_peak_bytes": projected_peak,
            "remaining_bytes": budget_bytes - projected_peak,
            "retained_creator_verifier_db_scratch_bytes": (
                retained_verifier_scratch
            ),
            "snapshot_bytes": snapshot_total_bytes,
            "within_budget": projected_peak <= budget_bytes,
        },
        "decision": {
            "blockers": blockers,
            "materialization_ready": not blockers,
            "object_level_fail_closed_allowed": True,
            "payload_compare_required_object_count": media[
                "object_flag_counts"
            ]["payload_compare_required"],
            "status": (
                "no_go"
                if blockers
                else (
                    "conditional_go"
                    if media["object_flag_counts"][
                        "payload_compare_required"
                    ]
                    else "go"
                )
            ),
        },
        "media": media,
        "text": text,
    }


def _validate_inputs(
    *,
    source_id: str,
    intake_id: str,
    keyring_id: str,
    schema_id: str,
    snapshot_id: str,
    plan_id: str,
    operation_id: str,
    hashes: Iterable[tuple[str, str]],
    code_commit: str,
) -> None:
    _validate_id(source_id, SOURCE_ID_PATTERN, "source_id")
    _validate_id(intake_id, INTAKE_ID_PATTERN, "intake_id")
    _validate_id(keyring_id, KEYRING_ID_PATTERN, "keyring_id")
    _validate_id(schema_id, SCHEMA_ID_PATTERN, "schema_id")
    _validate_id(snapshot_id, SNAPSHOT_ID_PATTERN, "snapshot_id")
    _validate_id(plan_id, PLAN_ID_PATTERN, "plan_id")
    _validate_id(operation_id, OPERATION_ID_PATTERN, "operation_id")
    for value, label in hashes:
        _validate_hash(value, label)
    _validate_code_commit(code_commit)


def _operation_start(output: Path, operation_id: str, code_commit: str) -> Path:
    operation = output / "runtime" / operation_id
    if os.path.lexists(operation):
        raise _error("operation_conflict", "operation 已存在")
    operation.mkdir()
    try:
        safe = ensure_no_reparse_components(
            operation,
            code="operation_path_unsafe",
            public_message="official backup full plan operation 路径不安全",
        ).resolve(strict=True)
        if safe.parent != (output / "runtime").resolve(strict=True):
            raise OSError("operation escaped runtime")
    except (OSError, RealDiscoveryError) as exc:
        raise _error("operation_path_unsafe", "operation 路径不安全") from exc
    (operation / "stdout.log").write_bytes(b"")
    (operation / "stderr.log").write_bytes(b"")
    write_json(
        operation / "state.json",
        {
            "code_commit": code_commit,
            "operation_id": operation_id,
            "pid": os.getpid(),
            "schema_version": 1,
            "state": "running",
            "started_at_unix_ns": time.time_ns(),
        },
    )
    return operation


def _validate_creator_state(
    output: Path,
    *,
    creator_operation_id: str,
    plan_id: str,
    code_commit: str,
) -> None:
    try:
        path = ensure_no_reparse_components(
            output / "runtime" / creator_operation_id / "state.json",
            code="creator_state_unsafe",
            public_message="official backup full plan creator state 不安全",
        ).resolve(strict=True)
        _regular_single_link(path, "creator_state_unsafe")
        state = parse_canonical_json(
            path.read_bytes(),
            code="creator_state_invalid",
            public_message="official backup full plan creator state 无效",
        )
        if (
            state.get("operation_id") != creator_operation_id
            or state.get("plan_artifact_id") != plan_id
            or state.get("code_commit") != code_commit
            or state.get("state") != "created_staging"
        ):
            raise OSError("creator state mismatch")
    except (
        AttributeError,
        OSError,
        RealDiscoveryError,
    ) as exc:
        raise _error(
            "creator_state_invalid", "creator state 绑定无效"
        ) from exc


def _protect_write_roots(
    output_root: Path,
    *,
    protected_inputs: Sequence[Path],
    write_targets: Sequence[Path],
) -> None:
    try:
        output = ensure_no_reparse_components(
            output_root,
            code="output_root_unsafe",
            public_message="official backup full plan output root 不安全",
        )
        protected = tuple(
            ensure_no_reparse_components(
                item,
                code="protected_input_unsafe",
                public_message="official backup full plan 输入路径不安全",
            ).resolve(strict=True)
            for item in protected_inputs
        )
        for relative in write_targets:
            if relative.is_absolute() or ".." in relative.parts:
                raise OSError("write target invalid")
            write_root = output / relative
            for item in protected:
                if (
                    write_root == item
                    or write_root.is_relative_to(item)
                    or item.is_relative_to(write_root)
                ):
                    raise OSError("write root overlaps protected input")
    except (OSError, RealDiscoveryError) as exc:
        raise _error(
            "output_overlaps_protected_input",
            "output write root 与受保护输入重叠",
        ) from exc


def _build_report(
    *,
    code_commit: str,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    schema_manifest_sha256: str,
    snapshot_id: str,
    snapshot_manifest_sha256: str,
    plan_id: str,
    plan: dict[str, Any],
    triplet_bytes: int,
) -> dict[str, Any]:
    return {
        "artifact_kind": ARTIFACT_KIND,
        "bindings": {
            "code_commit": code_commit,
            "intake_artifact_id": intake_id,
            "intake_manifest_sha256": intake_manifest_sha256,
            "keyring_id": keyring_id,
            "schema_artifact_id": schema_id,
            "schema_manifest_sha256": schema_manifest_sha256,
            "snapshot_id": snapshot_id,
            "snapshot_manifest_sha256": snapshot_manifest_sha256,
            "source_id": source_id,
        },
        "coverage": {
            "backupfiles_live_source_accessed": False,
            "business_metadata_rows_read": True,
            "chat_body_read": False,
            "checkpoint_kind": "sealed_snapshot_inventory",
            "cursor": None,
            "existing_active_pointer_modified": False,
            "existing_archive_cas_modified": False,
            "full_backup_snapshot_verified": True,
            "historical_backfill_complete": False,
            "media_payload_read": False,
            "semantic_interpretation": "none",
            "semantic_coverage_complete": False,
            "source_byte_coverage_complete": True,
            "text_payload_read": False,
        },
        "contracts": {
            "cas_physical_copy_count": 1,
            "ciphertext_object_copy_persisted": False,
            "equivalence_default_status": "proposed_candidate",
            "image_preference_algorithm": (
                "decoded_pixel_area_short_edge_bytes_stable_id_v1"
            ),
            "media_variant_occurrence_id_version": (
                "official-media-occurrence-v1"
            ),
            "message_occurrence_id_version": (
                "official-message-occurrence-v1"
            ),
            "original_role_verified": False,
            "text_media_reference_denominator_status": (
                "deferred_until_text_materialization"
            ),
        },
        "database_triplet_bytes_per_recalculation": triplet_bytes,
        "format": {
            "current_protobuf_schema_status": "unknown",
            "protobuf_schema_verified": False,
        },
        "full_plan": plan,
        "plan_artifact_id": plan_id,
        "schema_version": 1,
        "source_type": SOURCE_TYPE,
    }


def _run_recalculation(
    *,
    snapshot_root: Path,
    snapshot_id: str,
    snapshot_manifest_sha256: str,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    keyring_path: Path,
    schema_id: str,
    schema_root: Path,
    schema_manifest_sha256: str,
    scratch: Path,
    budget_bytes: int,
) -> tuple[dict[str, Any], int]:
    root, records, _snapshot_report = _snapshot_payload_records(
        snapshot_root,
        snapshot_id=snapshot_id,
        snapshot_manifest_sha256=snapshot_manifest_sha256,
        source_id=source_id,
    )
    copied, triplet_bytes = _copy_snapshot_triplet(root, records, scratch)
    key = None
    connection = None
    try:
        key = _bind_key_and_schema(
            source_id=source_id,
            intake_id=intake_id,
            intake_manifest_sha256=intake_manifest_sha256,
            keyring_id=keyring_id,
            keyring_path=keyring_path,
            schema_id=schema_id,
            schema_root=schema_root,
            schema_manifest_sha256=schema_manifest_sha256,
            database_path=scratch / "Backup.db",
            database_sha256=copied["database"]["sha256"],
        )
        connection = _open_aggregate_database(scratch / "Backup.db", key)
        connection.execute("PRAGMA query_only=ON")
        connection.execute("PRAGMA trusted_schema=OFF")
        _run_integrity_checks(connection)
        budget = _QueryBudget(
            vm_step_budget=PLAN_QUERY_VM_STEP_BUDGET,
            wall_clock_seconds=PLAN_QUERY_WALL_CLOCK_SECONDS,
        )
        _install_budget(
            connection,
            budget,
            error_code="full_plan_query_budget_unavailable",
            public_message="official backup full plan 查询预算不可用",
        )
        try:
            plan = compute_full_plan(
                connection,
                records=records,
                snapshot_total_bytes=_tree_logical_bytes(root),
                triplet_bytes=triplet_bytes,
                budget_bytes=budget_bytes,
            )
        finally:
            _clear_budget(connection)
        return plan, triplet_bytes
    finally:
        if connection is not None:
            connection.close()
        if key is not None:
            key.clear()


def create_official_backup_full_plan(
    *,
    snapshot_root: Path,
    intake_root: Path,
    keyring_path: Path,
    schema_root: Path,
    output_root: Path,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    schema_manifest_sha256: str,
    snapshot_id: str,
    snapshot_manifest_sha256: str,
    plan_id: str,
    operation_id: str,
    code_commit: str,
    budget_bytes: int = SPACE_BUDGET_BYTES,
) -> dict[str, Any]:
    _validate_inputs(
        source_id=source_id,
        intake_id=intake_id,
        keyring_id=keyring_id,
        schema_id=schema_id,
        snapshot_id=snapshot_id,
        plan_id=plan_id,
        operation_id=operation_id,
        hashes=(
            (intake_manifest_sha256, "intake_manifest_sha256"),
            (schema_manifest_sha256, "schema_manifest_sha256"),
            (snapshot_manifest_sha256, "snapshot_manifest_sha256"),
        ),
        code_commit=code_commit,
    )
    if type(budget_bytes) is not int or budget_bytes != SPACE_BUDGET_BYTES:
        raise _error("space_budget_invalid", "空间预算必须精确绑定 200 GB")
    _protect_write_roots(
        output_root,
        protected_inputs=(
            snapshot_root,
            intake_root,
            keyring_path,
            schema_root,
        ),
        write_targets=(
            Path("staging") / f"{plan_id}.staging",
            Path("derived") / plan_id,
            Path("runtime") / operation_id,
        ),
    )
    output = _safe_output_root(output_root, intake_root)
    for name in ("staging", "derived", "runtime"):
        (output / name).mkdir(exist_ok=True)
    staging = output / "staging" / f"{plan_id}.staging"
    destination = output / "derived" / plan_id
    if os.path.lexists(staging) or os.path.lexists(destination):
        raise _error("artifact_conflict", "plan artifact 已存在")
    operation = _operation_start(output, operation_id, code_commit)
    try:
        with _GlobalObservationLock():
            plan, triplet_bytes = _run_recalculation(
                snapshot_root=snapshot_root,
                snapshot_id=snapshot_id,
                snapshot_manifest_sha256=snapshot_manifest_sha256,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_id=keyring_id,
                keyring_path=keyring_path,
                schema_id=schema_id,
                schema_root=schema_root,
                schema_manifest_sha256=schema_manifest_sha256,
                scratch=operation / "db-scratch",
                budget_bytes=budget_bytes,
            )
            staging.mkdir()
            try:
                safe_staging = ensure_no_reparse_components(
                    staging,
                    code="staging_path_unsafe",
                    public_message="official backup full plan staging 不安全",
                ).resolve(strict=True)
                if safe_staging.parent != (
                    output / "staging"
                ).resolve(strict=True):
                    raise OSError("staging escaped output")
            except (OSError, RealDiscoveryError) as exc:
                raise _error(
                    "staging_path_unsafe", "staging 路径不安全"
                ) from exc
            report = _build_report(
                code_commit=code_commit,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_id=keyring_id,
                schema_id=schema_id,
                schema_manifest_sha256=schema_manifest_sha256,
                snapshot_id=snapshot_id,
                snapshot_manifest_sha256=snapshot_manifest_sha256,
                plan_id=plan_id,
                plan=plan,
                triplet_bytes=triplet_bytes,
            )
            _reject_sensitive_output(report)
            write_json(staging / REPORT_NAME, report)
            write_json(
                operation / "state.json",
                {
                    "code_commit": code_commit,
                    "operation_id": operation_id,
                    "pid": os.getpid(),
                    "plan_artifact_id": plan_id,
                    "schema_version": 1,
                    "state": "created_staging",
                    "updated_at_unix_ns": time.time_ns(),
                },
            )
            return {
                "plan_artifact_id": plan_id,
                "state": "created_staging",
                **plan["decision"],
                "projected_peak_bytes": plan["budget"]["projected_peak_bytes"],
            }
    except Exception as exc:
        write_json(
            operation / "state.json",
            {
                "code_commit": code_commit,
                "error_code": getattr(exc, "code", "full_plan_create_failed"),
                "operation_id": operation_id,
                "pid": os.getpid(),
                "plan_artifact_id": plan_id,
                "schema_version": 1,
                "state": "failed",
                "updated_at_unix_ns": time.time_ns(),
            },
        )
        raise


def verify_and_publish_official_backup_full_plan(
    *,
    snapshot_root: Path,
    intake_root: Path,
    keyring_path: Path,
    schema_root: Path,
    output_root: Path,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    schema_manifest_sha256: str,
    snapshot_id: str,
    snapshot_manifest_sha256: str,
    plan_id: str,
    creator_operation_id: str,
    operation_id: str,
    code_commit: str,
    budget_bytes: int = SPACE_BUDGET_BYTES,
) -> dict[str, Any]:
    _validate_inputs(
        source_id=source_id,
        intake_id=intake_id,
        keyring_id=keyring_id,
        schema_id=schema_id,
        snapshot_id=snapshot_id,
        plan_id=plan_id,
        operation_id=operation_id,
        hashes=(
            (intake_manifest_sha256, "intake_manifest_sha256"),
            (schema_manifest_sha256, "schema_manifest_sha256"),
            (snapshot_manifest_sha256, "snapshot_manifest_sha256"),
        ),
        code_commit=code_commit,
    )
    _validate_id(
        creator_operation_id,
        OPERATION_ID_PATTERN,
        "creator_operation_id",
    )
    if type(budget_bytes) is not int or budget_bytes != SPACE_BUDGET_BYTES:
        raise _error("space_budget_invalid", "空间预算必须精确绑定 200 GB")
    if creator_operation_id == operation_id:
        raise _error(
            "verifier_not_independent", "verifier operation 必须独立"
        )
    _protect_write_roots(
        output_root,
        protected_inputs=(
            snapshot_root,
            intake_root,
            keyring_path,
            schema_root,
        ),
        write_targets=(
            Path("staging") / f"{plan_id}.staging",
            Path("derived") / plan_id,
            Path("runtime") / operation_id,
        ),
    )
    output = _safe_output_root(output_root, intake_root)
    staging = output / "staging" / f"{plan_id}.staging"
    destination = output / "derived" / plan_id
    try:
        safe_staging = ensure_no_reparse_components(
            staging,
            code="staging_path_unsafe",
            public_message="official backup full plan staging 不安全",
        ).resolve(strict=True)
        if safe_staging.parent != (output / "staging").resolve(strict=True):
            raise OSError("staging escaped output")
    except (OSError, RealDiscoveryError) as exc:
        raise _error("staging_path_unsafe", "plan staging 路径不安全") from exc
    if (
        not staging.is_dir()
        or os.path.lexists(destination)
        or os.path.lexists(staging / "COMPLETE")
        or os.path.lexists(staging / "manifest.json")
        or os.path.lexists(staging / RECEIPT_NAME)
    ):
        raise _error("staging_invalid", "plan staging 无效")
    _validate_creator_state(
        output,
        creator_operation_id=creator_operation_id,
        plan_id=plan_id,
        code_commit=code_commit,
    )
    operation = _operation_start(output, operation_id, code_commit)
    try:
        report = parse_canonical_json(
            (staging / REPORT_NAME).read_bytes(),
            code="full_plan_report_invalid",
            public_message="official backup full plan report 无效",
        )
        with _GlobalObservationLock():
            expected_plan, triplet_bytes = _run_recalculation(
                snapshot_root=snapshot_root,
                snapshot_id=snapshot_id,
                snapshot_manifest_sha256=snapshot_manifest_sha256,
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_id=keyring_id,
                keyring_path=keyring_path,
                schema_id=schema_id,
                schema_root=schema_root,
                schema_manifest_sha256=schema_manifest_sha256,
                scratch=operation / "db-scratch",
                budget_bytes=budget_bytes,
            )
        expected_report = _build_report(
            code_commit=code_commit,
            source_id=source_id,
            intake_id=intake_id,
            intake_manifest_sha256=intake_manifest_sha256,
            keyring_id=keyring_id,
            schema_id=schema_id,
            schema_manifest_sha256=schema_manifest_sha256,
            snapshot_id=snapshot_id,
            snapshot_manifest_sha256=snapshot_manifest_sha256,
            plan_id=plan_id,
            plan=expected_plan,
            triplet_bytes=triplet_bytes,
        )
        if report != expected_report:
            raise _error("independent_recalculation_mismatch", "独立重算不一致")
        receipt = {
            "creator_operation_id": creator_operation_id,
            "independent_database_copy": True,
            "independent_recalculation": True,
            "live_backupfiles_source_accessed": False,
            "object_accounting_complete": True,
            "plan_artifact_id": plan_id,
            "result": "success",
            "schema_version": 1,
            "verifier_operation_id": operation_id,
        }
        _reject_sensitive_output(receipt)
        write_json(staging / RECEIPT_NAME, receipt)
        manifest_sha256 = build_and_verify_staging_manifest(staging)
        verify_staging_manifest(
            staging, expected_manifest_sha256=manifest_sha256
        )
        publish_staging_directory(
            staging, destination, manifest_sha256=manifest_sha256
        )
        write_json(
            operation / "state.json",
            {
                "code_commit": code_commit,
                "manifest_sha256": manifest_sha256,
                "operation_id": operation_id,
                "pid": os.getpid(),
                "plan_artifact_id": plan_id,
                "schema_version": 1,
                "state": "verified_published",
                "updated_at_unix_ns": time.time_ns(),
            },
        )
        return {
            "manifest_sha256": manifest_sha256,
            "materialization_ready": expected_plan["decision"][
                "materialization_ready"
            ],
            "plan_artifact_id": plan_id,
            "projected_peak_bytes": expected_plan["budget"][
                "projected_peak_bytes"
            ],
            "state": "verified_published",
        }
    except Exception as exc:
        write_json(
            operation / "state.json",
            {
                "code_commit": code_commit,
                "error_code": getattr(exc, "code", "full_plan_verify_failed"),
                "operation_id": operation_id,
                "pid": os.getpid(),
                "plan_artifact_id": plan_id,
                "schema_version": 1,
                "state": "failed",
                "updated_at_unix_ns": time.time_ns(),
            },
        )
        raise


def verify_published_official_backup_full_plan(
    artifact: Path,
    *,
    expected_plan_id: str,
    expected_manifest_sha256: str,
) -> dict[str, Any]:
    _validate_id(expected_plan_id, PLAN_ID_PATTERN, "plan_id")
    _validate_hash(expected_manifest_sha256, "manifest_sha256")
    try:
        root, manifest_sha256, records = _verify_manifest_artifact(artifact)
        if root.name != expected_plan_id or manifest_sha256 != expected_manifest_sha256:
            raise OSError("artifact binding")
        report, _ = read_manifest_bound_canonical_json(
            root / REPORT_NAME,
            records[REPORT_NAME],
            code="full_plan_report_invalid",
            public_message="official backup full plan report 无效",
        )
        receipt, _ = read_manifest_bound_canonical_json(
            root / RECEIPT_NAME,
            records[RECEIPT_NAME],
            code="full_plan_receipt_invalid",
            public_message="official backup full plan receipt 无效",
        )
        if (
            report.get("artifact_kind") != ARTIFACT_KIND
            or report.get("plan_artifact_id") != expected_plan_id
            or receipt.get("plan_artifact_id") != expected_plan_id
            or receipt.get("result") != "success"
            or receipt.get("independent_database_copy") is not True
            or receipt.get("independent_recalculation") is not True
            or receipt.get("object_accounting_complete") is not True
            or receipt.get("live_backupfiles_source_accessed") is not False
            or report["coverage"]["text_payload_read"] is not False
            or report["coverage"]["media_payload_read"] is not False
            or report["coverage"]["chat_body_read"] is not False
            or report["coverage"]["semantic_coverage_complete"] is not False
            or report["coverage"]["historical_backfill_complete"] is not False
            or report["format"]
            != {
                "current_protobuf_schema_status": "unknown",
                "protobuf_schema_verified": False,
            }
            or report["contracts"]["cas_physical_copy_count"] != 1
            or report["contracts"]["ciphertext_object_copy_persisted"]
            is not False
            or report["contracts"][
                "text_media_reference_denominator_status"
            ]
            != "deferred_until_text_materialization"
        ):
            raise OSError("claims mismatch")
        _reject_sensitive_output(report)
        return {
            "manifest_sha256": manifest_sha256,
            "materialization_ready": report["full_plan"]["decision"][
                "materialization_ready"
            ],
            "media_fragment_row_count": report["full_plan"]["media"][
                "fragment_row_count"
            ],
            "media_object_count": report["full_plan"]["media"]["object_count"],
            "plan_artifact_id": expected_plan_id,
            "projected_peak_bytes": report["full_plan"]["budget"][
                "projected_peak_bytes"
            ],
            "text_ciphertext_bytes": report["full_plan"]["text"][
                "ciphertext_bytes"
            ],
            "text_extent_count": report["full_plan"]["text"][
                "all_extent_count"
            ],
            "verifier_result": "success",
        }
    except (
        KeyError,
        OSError,
        RealDiscoveryError,
        KeyringError,
    ) as exc:
        raise _error("published_artifact_invalid", "已发布 plan artifact 无效") from exc

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import stat
from pathlib import Path, PurePosixPath
from typing import Any

from wechat_archive.capture.copy import _validated_inventory
from wechat_archive.capture.manifest import (
    CaptureError,
    hash_stable_file,
    is_reparse_point,
)
from wechat_archive.capture.publish import (
    _validated_manifest_records,
    _verify_staging,
    _verify_staging_metadata,
)


_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_PC_LOCAL_SNAPSHOT_ID = re.compile(
    r"^pc-local-full-[A-Za-z0-9._-]{1,100}$"
)
_A7B_PAGE_SIZE = 4096
_KEY_EPOCH_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_A7B_MEMORY_ZEROIZATION = (
    "best_effort_mutable_buffers; "
    "interpreter_sqlcipher_and_crypto_library_temporaries_not_guaranteed"
)
_A7B_COVERAGE_KEYS = {
    "schema_version",
    "database_count",
    "materialized_count",
    "empty_count",
    "failed_count",
    "output_bytes",
    "status",
    "complete",
    "source_snapshot_immutability",
    "databases",
    "experiment",
    "source_snapshot_id",
    "source_snapshot_manifest_sha256",
    "key_source",
    "key_epoch_id",
    "keyring_origin_snapshot_id",
    "keyring_binding_policy",
    "keyring_account_locator_match",
    "key_snapshot_verification",
    "keyring_preflight",
    "memory_zeroization",
    "elapsed_ms",
}
_A7B_DATABASE_RECORD_KEYS = {
    "relative_path",
    "source_size",
    "source_locator_sha256",
    "status",
    "source_wal_present",
    "source_shm_present",
    "output_size",
    "output_sha256",
    "output_schema_objects",
    "output_page_count",
    "source_physical_page_count",
    "source_verified_main_page_count",
    "source_logical_page_count",
    "source_preallocated_zero_tail_pages",
    "source_view_strategy",
    "cipher_integrity_ok",
    "quick_check_ok",
    "integrity_check_ok",
    "error_code",
}
_A7A_CONTROL_FILES = {
    "source-inventory.json",
    "source-manifest.json",
    "capture-plan.json",
    "capture-journal.jsonl",
    "progress.json",
    "capture-report.json",
}


class ArtifactVerificationError(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


def _resolve_without_reparse(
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
            raise ArtifactVerificationError(code, public_message) from exc
        if is_reparse_point(component):
            raise ArtifactVerificationError(code, public_message)
    try:
        resolved = absolute.resolve(strict=True)
    except OSError as exc:
        raise ArtifactVerificationError(code, public_message) from exc
    for component in (resolved, *resolved.parents):
        try:
            component.lstat()
        except OSError as exc:
            raise ArtifactVerificationError(code, public_message) from exc
        if is_reparse_point(component):
            raise ArtifactVerificationError(code, public_message)
    return resolved


def _read_json(path: Path, code: str, public_message: str) -> Any:
    try:
        if (
            is_reparse_point(path)
            or not stat.S_ISREG(path.lstat().st_mode)
        ):
            raise OSError("control file is not a regular file")
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ArtifactVerificationError(code, public_message) from exc


def _read_manifest_bound_json(
    path: Path,
    manifest_record: dict[str, Any],
    *,
    code: str,
    public_message: str,
) -> Any:
    try:
        if (
            is_reparse_point(path)
            or not stat.S_ISREG(path.lstat().st_mode)
        ):
            raise OSError("control file is not a regular file")
        with path.open("rb") as source:
            before = os.fstat(source.fileno())
            raw = source.read()
            after_handle = os.fstat(source.fileno())
        after_path = path.lstat()
    except OSError as exc:
        raise ArtifactVerificationError(code, public_message) from exc
    identity = (before.st_size, before.st_mtime_ns, before.st_ino)
    if (
        identity
        != (
            after_handle.st_size,
            after_handle.st_mtime_ns,
            after_handle.st_ino,
        )
        or identity
        != (
            after_path.st_size,
            after_path.st_mtime_ns,
            after_path.st_ino,
        )
        or before.st_size != manifest_record.get("size")
        or before.st_mtime_ns != manifest_record.get("mtime_ns")
        or hashlib.sha256(raw).hexdigest() != manifest_record.get("sha256")
    ):
        raise ArtifactVerificationError(code, public_message)
    try:
        def reject_duplicate_keys(
            pairs: list[tuple[str, Any]],
        ) -> dict[str, Any]:
            value: dict[str, Any] = {}
            for key, item in pairs:
                if key in value:
                    raise ValueError("duplicate JSON key")
                value[key] = item
            return value

        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=reject_duplicate_keys,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ArtifactVerificationError(code, public_message) from exc


def _verify_manifest_artifact(
    artifact: Path,
    *,
    verify_content: bool = True,
) -> tuple[Path, str, dict[str, dict[str, Any]]]:
    candidate = Path(artifact)
    try:
        root = _resolve_without_reparse(
            candidate,
            code="artifact_root_unsafe",
            public_message="归档产物目录或祖先路径边界无效",
        )
    except ArtifactVerificationError as exc:
        if not candidate.exists():
            raise ArtifactVerificationError(
                "artifact_missing",
                "归档产物目录不存在",
            ) from exc
        raise
    if not root.is_dir():
        raise ArtifactVerificationError(
            "artifact_root_unsafe",
            "归档产物目录边界无效",
        )
    manifest_path = root / "manifest.json"
    complete_path = root / "COMPLETE"
    try:
        if (
            is_reparse_point(manifest_path)
            or is_reparse_point(complete_path)
            or not stat.S_ISREG(manifest_path.lstat().st_mode)
            or not stat.S_ISREG(complete_path.lstat().st_mode)
        ):
            raise OSError("control file is not a regular file")
        manifest_bytes = manifest_path.read_bytes()
        manifest = json.loads(manifest_bytes)
        complete = json.loads(complete_path.read_text(encoding="utf-8"))
        records = _validated_manifest_records(manifest)
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        CaptureError,
    ) as exc:
        raise ArtifactVerificationError(
            "artifact_control_invalid",
            "归档产物控制文件无效",
        ) from exc
    manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
    if complete != {"schema_version": 1, "manifest_sha256": manifest_hash}:
        raise ArtifactVerificationError(
            "artifact_complete_mismatch",
            "COMPLETE 与 Manifest 不匹配",
        )
    try:
        if verify_content:
            _verify_staging(root, manifest_bytes)
        else:
            _verify_staging_metadata(root, manifest_bytes)
    except CaptureError as exc:
        raise ArtifactVerificationError(
            "artifact_content_mismatch",
            "归档产物文件集合或内容校验失败",
        ) from exc
    return root, manifest_hash, records


def _require_nonnegative_int(value: Any) -> int:
    if type(value) is not int or value < 0:
        raise ValueError("expected a non-negative integer")
    return value


def _validated_payload_manifest(
    manifest: Any,
) -> dict[str, dict[str, Any]]:
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise CaptureError("unsupported payload manifest schema")
    files = manifest.get("files")
    if (
        type(manifest.get("file_count")) is not int
        or type(manifest.get("total_size")) is not int
        or not isinstance(files, list)
    ):
        raise CaptureError("payload manifest totals are invalid")
    records: dict[str, dict[str, Any]] = {}
    folded: set[str] = set()
    for record in files:
        if not isinstance(record, dict):
            raise CaptureError("payload manifest record is invalid")
        path_text = record.get("path")
        relative = (
            PurePosixPath(path_text)
            if isinstance(path_text, str)
            else None
        )
        if (
            relative is None
            or not path_text
            or relative.is_absolute()
            or relative.as_posix() != path_text
            or "\\" in path_text
            or ".." in relative.parts
            or path_text.casefold() in folded
        ):
            raise CaptureError("payload manifest path is invalid")
        folded.add(path_text.casefold())
        if (
            type(record.get("size")) is not int
            or record["size"] < 0
            or type(record.get("mtime_ns")) is not int
            or record["mtime_ns"] < 0
            or not isinstance(record.get("sha256"), str)
            or not _SHA256.fullmatch(record["sha256"])
        ):
            raise CaptureError("payload manifest file evidence is invalid")
        records[path_text] = record
    if (
        manifest["file_count"] != len(records)
        or manifest["total_size"]
        != sum(int(record["size"]) for record in records.values())
    ):
        raise CaptureError("payload manifest totals do not match files")
    return records


def verify_a7a_snapshot(snapshot: Path) -> dict[str, Any]:
    # A7A already performs exactly one complete destination SHA-256 pass before
    # same-volume publication. Downstream gates revalidate that Manifest-bound
    # receipt plus the current file set/size/mtime instead of rereading the
    # 52+ GiB payload at every verify, keyring, and materialization transition.
    root, manifest_hash, top_records = _verify_manifest_artifact(
        snapshot,
        verify_content=False,
    )
    inventory = _read_json(
        root / "source-inventory.json",
        "source_inventory_invalid",
        "A7A source inventory 无效",
    )
    source_manifest = _read_json(
        root / "source-manifest.json",
        "source_manifest_invalid",
        "A7A source Manifest 无效",
    )
    plan = _read_json(
        root / "capture-plan.json",
        "capture_plan_invalid",
        "A7A capture plan 无效",
    )
    progress = _read_json(
        root / "progress.json",
        "capture_progress_invalid",
        "A7A progress 记录无效",
    )
    report = _read_json(
        root / "capture-report.json",
        "capture_report_invalid",
        "A7A capture report 无效",
    )
    try:
        inventory_records = _validated_inventory(inventory)
        source_records = _validated_payload_manifest(source_manifest)
        source_count = _require_nonnegative_int(inventory["file_count"])
        source_bytes = _require_nonnegative_int(inventory["total_size"])
    except (CaptureError, KeyError, TypeError, ValueError) as exc:
        raise ArtifactVerificationError(
            "source_evidence_invalid",
            "A7A 源清单证据无效",
        ) from exc
    if set(inventory_records) != set(source_records):
        raise ArtifactVerificationError(
            "source_evidence_mismatch",
            "A7A source inventory 与 source Manifest 文件集合不一致",
        )
    for path_text, source_record in source_records.items():
        inventory_record = inventory_records[path_text]
        if any(
            source_record[field] != inventory_record[field]
            for field in ("size", "mtime_ns")
        ):
            raise ArtifactVerificationError(
                "source_evidence_mismatch",
                "A7A source inventory 与 source Manifest 元数据不一致",
            )

    expected_top_paths = {
        f"source/account-1/{path_text}"
        for path_text in source_records
    } | _A7A_CONTROL_FILES
    if set(top_records) != expected_top_paths:
        raise ArtifactVerificationError(
            "snapshot_manifest_scope_mismatch",
            "A7A 顶层 Manifest 覆盖范围不完整",
        )
    try:
        for path_text in _A7A_CONTROL_FILES:
            actual = hash_stable_file(
                root / path_text,
                display_name=path_text,
            )
            expected = top_records[path_text]
            if any(
                actual[field] != expected[field]
                for field in ("size", "mtime_ns", "sha256")
            ):
                raise CaptureError("A7A control content mismatch")
    except CaptureError as exc:
        raise ArtifactVerificationError(
            "snapshot_control_content_mismatch",
            "A7A 控制证据与 Manifest 不一致",
        ) from exc
    for path_text, source_record in source_records.items():
        top_record = top_records[f"source/account-1/{path_text}"]
        if any(
            top_record[field] != source_record[field]
            for field in ("size", "mtime_ns", "sha256")
        ):
            raise ArtifactVerificationError(
                "snapshot_manifest_source_mismatch",
                "A7A 顶层 Manifest 与 source Manifest 不一致",
            )

    inventory_bytes = (root / "source-inventory.json").read_bytes()
    source_manifest_bytes = (root / "source-manifest.json").read_bytes()
    try:
        plan_valid = (
            plan.get("schema_version") == 2
            and plan.get("snapshot_id") == root.name
            and plan.get("source_kind") == "pc_local_account"
            and plan.get("file_count") == source_count
            and plan.get("total_size") == source_bytes
            and plan.get("source_inventory_sha256")
            == hashlib.sha256(inventory_bytes).hexdigest()
            and isinstance(plan.get("source_locator_sha256"), str)
            and _SHA256.fullmatch(plan["source_locator_sha256"]) is not None
            and plan.get("read_plan")
            == {
                "source_content_passes": 1,
                "destination_content_passes": 1,
            }
        )
        progress_valid = (
            progress.get("schema_version") == 1
            and progress.get("snapshot_id") == root.name
            and progress.get("state") == "verified"
            and progress.get("completed_files") == source_count
            and progress.get("total_files") == source_count
            and progress.get("completed_bytes") == source_bytes
            and progress.get("total_bytes") == source_bytes
        )
        copied_files = _require_nonnegative_int(report.get("copied_files"))
        skipped_files = _require_nonnegative_int(report.get("skipped_files"))
        copied_bytes = _require_nonnegative_int(report.get("copied_bytes"))
        skipped_bytes = _require_nonnegative_int(report.get("skipped_bytes"))
        report_valid = (
            report.get("schema_version") == 2
            and report.get("snapshot_id") == root.name
            and report.get("source_kind") == "pc_local_account"
            and report.get("success") is True
            and report.get("result_code")
            == "stable_two_pass_full_account_copy"
            and report.get("source_file_count") == source_count
            and report.get("source_total_size") == source_bytes
            and report.get("source_manifest_sha256")
            == hashlib.sha256(source_manifest_bytes).hexdigest()
            and copied_files + skipped_files == source_count
            and copied_bytes + skipped_bytes == source_bytes
            and report.get("source_metadata_stable") is True
            and report.get("destination_full_sha256_verified") is True
            and report.get("weixin_seen_during_capture") is False
            and report.get("weixin_process_count_at_publish") == 0
            and report.get("key_read_or_persisted") is False
        )
    except (TypeError, ValueError) as exc:
        raise ArtifactVerificationError(
            "snapshot_evidence_invalid",
            "A7A 发布证据字段无效",
        ) from exc
    if not plan_valid or not progress_valid or not report_valid:
        raise ArtifactVerificationError(
            "snapshot_evidence_mismatch",
            "A7A 发布证据不满足稳定采集合同",
        )
    return {
        "artifact_kind": "snapshot",
        "artifact_id": root.name,
        "manifest_sha256": manifest_hash,
        "source_locator_sha256": plan["source_locator_sha256"],
        "source_file_count": source_count,
        "source_total_size": source_bytes,
        "source_metadata_stable": True,
        "destination_full_sha256_verified": True,
        "verification_basis": "capture_full_hash_plus_current_metadata",
        "weixin_seen_during_capture": False,
    }


def _validate_database_path(relative_text: Any) -> PurePosixPath:
    relative = (
        PurePosixPath(relative_text)
        if isinstance(relative_text, str)
        else None
    )
    if (
        relative is None
        or not relative_text
        or relative.is_absolute()
        or relative.as_posix() != relative_text
        or "\\" in relative_text
        or ".." in relative.parts
        or relative.suffix.casefold() != ".db"
    ):
        raise ArtifactVerificationError(
            "coverage_record_invalid",
            "A7B coverage 数据库路径无效",
        )
    return relative


def _verify_plain_database(path: Path) -> tuple[int, int]:
    try:
        if is_reparse_point(path) or not stat.S_ISREG(path.lstat().st_mode):
            raise OSError("database is not a regular file")
        with path.open("rb") as source:
            if source.read(16) != b"SQLite format 3\x00":
                raise ArtifactVerificationError(
                    "sqlite_header_invalid",
                    "A7B 数据库缺少标准 SQLite header",
                )
        uri = path.resolve(strict=True).as_uri() + "?mode=ro&immutable=1"
        connection = sqlite3.connect(uri, uri=True)
        connection.execute("PRAGMA query_only = ON")
        try:
            if connection.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                raise ArtifactVerificationError(
                    "sqlite_quick_check_failed",
                    "A7B 数据库 quick_check 未通过",
                )
            if connection.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise ArtifactVerificationError(
                    "sqlite_integrity_check_failed",
                    "A7B 数据库 integrity_check 未通过",
                )
            page_count = int(
                connection.execute("PRAGMA page_count").fetchone()[0]
            )
            schema_objects = int(
                connection.execute(
                    "SELECT COUNT(*) FROM sqlite_schema"
                ).fetchone()[0]
            )
        finally:
            connection.close()
    except ArtifactVerificationError:
        raise
    except (OSError, sqlite3.Error, TypeError, ValueError) as exc:
        raise ArtifactVerificationError(
            "sqlite_verification_failed",
            "A7B 数据库只读完整性复核失败",
        ) from exc
    return page_count, schema_objects


def verify_a7b_materialization(
    materialization: Path,
    source_snapshot: Path,
) -> dict[str, Any]:
    root, manifest_hash, top_records = _verify_manifest_artifact(materialization)
    coverage_record = top_records.get("coverage-report.json")
    if coverage_record is None:
        raise ArtifactVerificationError(
            "coverage_report_invalid",
            "A7B coverage report 未被 Manifest 覆盖",
        )
    coverage = _read_manifest_bound_json(
        root / "coverage-report.json",
        coverage_record,
        code="coverage_report_invalid",
        public_message="A7B coverage report 无法稳定读取",
    )
    records = coverage.get("databases") if isinstance(coverage, dict) else None
    try:
        schema_version = _require_nonnegative_int(
            coverage.get("schema_version")
        )
        database_count = _require_nonnegative_int(
            coverage.get("database_count")
        )
        declared_materialized = _require_nonnegative_int(
            coverage.get("materialized_count")
        )
        declared_empty = _require_nonnegative_int(
            coverage.get("empty_count")
        )
        declared_failed = _require_nonnegative_int(
            coverage.get("failed_count")
        )
        declared_output_bytes = _require_nonnegative_int(
            coverage.get("output_bytes")
        )
        _require_nonnegative_int(coverage.get("elapsed_ms"))
    except (AttributeError, ValueError) as exc:
        raise ArtifactVerificationError(
            "coverage_report_partial",
            "A7B coverage report 计数或版本无效",
        ) from exc
    if (
        not isinstance(coverage, dict)
        or set(coverage) != _A7B_COVERAGE_KEYS
        or not isinstance(records, list)
        or not 1 <= len(records) <= 4096
        or schema_version != 1
        or coverage.get("status") != "complete"
        or coverage.get("complete") is not True
        or database_count != len(records)
        or declared_failed != 0
        or coverage.get("memory_zeroization")
        != _A7B_MEMORY_ZEROIZATION
    ):
        raise ArtifactVerificationError(
            "coverage_report_partial",
            "A7B coverage report 不是完整状态",
        )
    key_verification = coverage.get("key_snapshot_verification")
    probe_locators = (
        key_verification.get("probe_locator_sha256")
        if isinstance(key_verification, dict)
        else None
    )
    source_manifest_hash = coverage.get(
        "source_snapshot_manifest_sha256"
    )
    source_snapshot_id = coverage.get("source_snapshot_id")
    try:
        source_root = _resolve_without_reparse(
            Path(source_snapshot),
            code="source_snapshot_verification_failed",
            public_message="A7B 来源 Snapshot 路径边界无效",
        )
        source_evidence = verify_a7a_snapshot(source_root)
        (
            source_manifest_root,
            source_manifest_actual_hash,
            source_manifest_records,
        ) = _verify_manifest_artifact(
            source_root,
            verify_content=False,
        )
    except ArtifactVerificationError as exc:
        raise ArtifactVerificationError(
            "source_snapshot_verification_failed",
            "A7B 来源 Snapshot 独立复核失败",
        ) from exc
    key_epoch_id = coverage.get("key_epoch_id")
    keyring_preflight = coverage.get("keyring_preflight")
    keyring_origin_snapshot_id = coverage.get(
        "keyring_origin_snapshot_id"
    )
    if (
        coverage.get("experiment")
        != "A7B_pc_local_batch_materialization"
        or source_snapshot_id != root.name
        or source_root.name != root.name
        or source_manifest_root != source_root
        or _PC_LOCAL_SNAPSHOT_ID.fullmatch(root.name) is None
        or not isinstance(source_manifest_hash, str)
        or _SHA256.fullmatch(source_manifest_hash) is None
        or source_evidence.get("manifest_sha256") != source_manifest_hash
        or source_manifest_actual_hash != source_manifest_hash
        or coverage.get("key_source") != "windows-dpapi-current-user"
        or not isinstance(keyring_origin_snapshot_id, str)
        or _PC_LOCAL_SNAPSHOT_ID.fullmatch(
            keyring_origin_snapshot_id
        )
        is None
        or coverage.get("keyring_binding_policy")
        != "preserve_origin_and_revalidate_current_snapshot"
        or coverage.get("keyring_account_locator_match") is not True
        or not isinstance(keyring_preflight, dict)
        or keyring_preflight
        != {
            "binary_hashes_verified": True,
            "acl_verified": True,
            "keyring_file_unchanged": True,
        }
        or not isinstance(key_epoch_id, str)
        or _KEY_EPOCH_ID.fullmatch(key_epoch_id) is None
        or not isinstance(key_verification, dict)
        or set(key_verification)
        != {
            "probe_page_count",
            "probe_salts_distinct",
            "probe_locator_sha256",
        }
        or type(key_verification.get("probe_page_count")) is not int
        or key_verification["probe_page_count"] != 2
        or key_verification.get("probe_salts_distinct") is not True
        or not isinstance(probe_locators, list)
        or len(probe_locators) != 2
        or len(set(probe_locators)) != 2
        or any(
            not isinstance(locator, str)
            or _SHA256.fullmatch(locator) is None
            for locator in probe_locators
        )
    ):
        raise ArtifactVerificationError(
            "coverage_provenance_invalid",
            "A7B coverage 来源或 key 验证证据无效",
        )

    seen: set[str] = set()
    materialized = 0
    empty = 0
    output_bytes = 0
    source_main_bytes = 0
    expected_triplet_members = 0
    verified_triplet_bytes = 0
    verified_triplet_members = 0
    for record in records:
        if (
            not isinstance(record, dict)
            or set(record) != _A7B_DATABASE_RECORD_KEYS
        ):
            raise ArtifactVerificationError(
                "coverage_record_invalid",
                "A7B coverage 数据库记录无效",
            )
        relative = _validate_database_path(record.get("relative_path"))
        relative_text = relative.as_posix()
        folded = relative_text.casefold()
        if folded in seen:
            raise ArtifactVerificationError(
                "coverage_record_duplicate",
                "A7B coverage 数据库路径重复",
            )
        seen.add(folded)
        status = record.get("status")
        if status == "materialized":
            materialized += 1
        elif status == "empty":
            empty += 1
        else:
            raise ArtifactVerificationError(
                "coverage_record_status_invalid",
                "A7B coverage 数据库状态无效",
            )
        try:
            source_size = _require_nonnegative_int(record.get("source_size"))
            output_size = _require_nonnegative_int(record.get("output_size"))
            output_page_count = _require_nonnegative_int(
                record.get("output_page_count")
            )
            output_schema_objects = _require_nonnegative_int(
                record.get("output_schema_objects")
            )
            source_physical_page_count = _require_nonnegative_int(
                record.get("source_physical_page_count")
            )
            source_verified_main_page_count = _require_nonnegative_int(
                record.get("source_verified_main_page_count")
            )
            source_logical_page_count = _require_nonnegative_int(
                record.get("source_logical_page_count")
            )
            source_preallocated_zero_tail_pages = _require_nonnegative_int(
                record.get("source_preallocated_zero_tail_pages")
            )
        except ValueError as exc:
            raise ArtifactVerificationError(
                "coverage_record_metrics_invalid",
                "A7B coverage 数据库指标无效",
            ) from exc
        output_hash = record.get("output_sha256")
        source_locator_hash = record.get("source_locator_sha256")
        source_view_strategy = record.get("source_view_strategy")
        source_view_evidence_valid = (
            source_physical_page_count > 0
            and source_verified_main_page_count > 0
            and source_logical_page_count > 0
            and source_size
            == source_physical_page_count * _A7B_PAGE_SIZE
            and source_verified_main_page_count
            + source_preallocated_zero_tail_pages
            == source_physical_page_count
            and (
                (
                    source_view_strategy == "isolated_full_copy"
                    and source_preallocated_zero_tail_pages == 0
                    and source_verified_main_page_count
                    == source_physical_page_count
                )
                or (
                    source_view_strategy
                    == "isolated_trimmed_preallocated_zero_tail"
                    and source_preallocated_zero_tail_pages > 0
                    and source_verified_main_page_count
                    < source_physical_page_count
                )
            )
        )
        if (
            source_size == 0
            or output_size == 0
            or output_page_count == 0
            or not isinstance(source_locator_hash, str)
            or _SHA256.fullmatch(source_locator_hash) is None
            or source_locator_hash
            != hashlib.sha256(relative_text.encode("utf-8")).hexdigest()
            or not isinstance(output_hash, str)
            or not _SHA256.fullmatch(output_hash)
            or type(record.get("source_wal_present")) is not bool
            or type(record.get("source_shm_present")) is not bool
            or not source_view_evidence_valid
            or record.get("cipher_integrity_ok") is not True
            or record.get("quick_check_ok") is not True
            or record.get("integrity_check_ok") is not True
            or record.get("error_code") != ""
            or (status == "empty") != (output_schema_objects == 0)
        ):
            raise ArtifactVerificationError(
                "coverage_record_evidence_invalid",
                "A7B coverage 数据库完整性证据无效",
            )
        source_prefix = f"source/account-1/{relative_text}"
        for member_kind, suffix, expected_present in (
            ("main", "", True),
            ("wal", "-wal", record["source_wal_present"]),
            ("shm", "-shm", record["source_shm_present"]),
        ):
            source_manifest_record = source_manifest_records.get(
                f"{source_prefix}{suffix}"
            )
            if (source_manifest_record is not None) != expected_present:
                raise ArtifactVerificationError(
                    "coverage_source_triplet_mismatch",
                    "A7B coverage 与来源 Snapshot triplet 集合不一致",
                )
            if source_manifest_record is None:
                continue
            source_member = source_root.joinpath(
                "source",
                "account-1",
                *PurePosixPath(f"{relative_text}{suffix}").parts,
            )
            try:
                observed_source = hash_stable_file(
                    source_member,
                    display_name=f"source-{member_kind}",
                )
            except CaptureError as exc:
                raise ArtifactVerificationError(
                    "coverage_source_triplet_mismatch",
                    "A7B 来源 Snapshot triplet 无法稳定复核",
                ) from exc
            if any(
                observed_source[field] != source_manifest_record[field]
                for field in ("size", "mtime_ns", "sha256")
            ):
                raise ArtifactVerificationError(
                    "coverage_source_triplet_mismatch",
                    "A7B 来源 Snapshot triplet 与 Manifest 不一致",
                )
            if member_kind == "main" and observed_source["size"] != source_size:
                raise ArtifactVerificationError(
                    "coverage_source_triplet_mismatch",
                    "A7B coverage 来源数据库大小不一致",
                )
            verified_triplet_members += 1
            verified_triplet_bytes += int(observed_source["size"])
        manifest_path = f"databases/{relative_text}"
        manifest_record = top_records.get(manifest_path)
        if (
            manifest_record is None
            or manifest_record["size"] != output_size
            or manifest_record["sha256"] != output_hash
        ):
            raise ArtifactVerificationError(
                "coverage_manifest_mismatch",
                "A7B coverage 与 Manifest 不一致",
            )
        database = root.joinpath("databases", *relative.parts)
        page_count, schema_objects = _verify_plain_database(database)
        if (
            page_count != output_page_count
            or schema_objects != output_schema_objects
        ):
            raise ArtifactVerificationError(
                "coverage_database_mismatch",
                "A7B coverage 与数据库只读复核结果不一致",
            )
        output_bytes += output_size
        source_main_bytes += source_size
        expected_triplet_members += (
            1
            + int(record["source_wal_present"])
            + int(record["source_shm_present"])
        )

    manifest_databases = {
        path_text.casefold()
        for path_text in top_records
        if path_text.casefold().startswith("databases/")
        and path_text.casefold().endswith(".db")
    }
    expected_databases = {
        f"databases/{path_text}".casefold()
        for path_text in seen
    }
    if manifest_databases != expected_databases:
        raise ArtifactVerificationError(
            "coverage_database_set_mismatch",
            "A7B coverage 未覆盖全部明文数据库",
        )
    expected_artifact_paths = {"coverage-report.json"} | {
        f"databases/{path_text}"
        for path_text in seen
    }
    if {
        path_text.casefold()
        for path_text in top_records
    } != {
        path_text.casefold()
        for path_text in expected_artifact_paths
    }:
        raise ArtifactVerificationError(
            "materialization_artifact_scope_invalid",
            "A7B Materialization 包含合同外文件",
        )
    source_database_prefix = "source/account-1/"
    source_manifest_databases = {
        path_text[len(source_database_prefix) :].casefold()
        for path_text in source_manifest_records
        if path_text.casefold().startswith(
            f"{source_database_prefix}db_storage/".casefold()
        )
        and path_text.casefold().endswith(".db")
    }
    # A7B only materializes .db targets, but opaque stores such as .kvdb can
    # legitimately own Manifest-covered WAL/SHM sidecars.
    source_manifest_sidecar_owners = {
        path_text[len(source_database_prefix) :].casefold()
        for path_text in source_manifest_records
        if path_text.casefold().startswith(
            f"{source_database_prefix}db_storage/".casefold()
        )
        and not path_text.casefold().endswith(("-wal", "-shm"))
    }
    source_manifest_sidecar_bases = {
        path_text[len(source_database_prefix) : -4].casefold()
        for path_text in source_manifest_records
        if path_text.casefold().startswith(
            f"{source_database_prefix}db_storage/".casefold()
        )
        and path_text.casefold().endswith(("-wal", "-shm"))
    }
    if not source_manifest_sidecar_bases.issubset(
        source_manifest_sidecar_owners
    ):
        raise ArtifactVerificationError(
            "coverage_source_orphan_sidecar",
            "来源 Snapshot 包含无法归属主数据库的 WAL/SHM",
        )
    if source_manifest_databases != seen:
        raise ArtifactVerificationError(
            "coverage_source_database_set_mismatch",
            "A7B coverage 未覆盖来源 Snapshot 的全部数据库",
        )
    if (
        declared_materialized != materialized
        or declared_empty != empty
        or declared_output_bytes != output_bytes
    ):
        raise ArtifactVerificationError(
            "coverage_totals_mismatch",
            "A7B coverage 汇总计数不一致",
        )
    immutability = coverage.get("source_snapshot_immutability")
    if (
        not isinstance(immutability, dict)
        or set(immutability)
        != {
            "schema_version",
            "verification_strategy",
            "database_count",
            "member_count",
            "source_bytes",
            "preflight_manifest_match",
            "postflight_manifest_match",
            "pre_post_match",
        }
        or type(immutability.get("schema_version")) is not int
        or immutability["schema_version"] != 1
        or immutability.get("verification_strategy")
        != (
            "snapshot_manifest_bound_pre_and_post_"
            "sha256_size_mtime_membership"
        )
        or immutability.get("database_count") != len(records)
        or type(immutability.get("member_count")) is not int
        or immutability["member_count"] != expected_triplet_members
        or immutability["member_count"] != verified_triplet_members
        or type(immutability.get("source_bytes")) is not int
        or immutability["source_bytes"] != verified_triplet_bytes
        or verified_triplet_bytes < source_main_bytes
        or immutability.get("preflight_manifest_match") is not True
        or immutability.get("postflight_manifest_match") is not True
        or immutability.get("pre_post_match") is not True
    ):
        raise ArtifactVerificationError(
            "source_snapshot_immutability_evidence_invalid",
            "A7B 来源 Snapshot 不变性证据无效",
        )
    try:
        final_root, final_manifest_hash, final_records = (
            _verify_manifest_artifact(root)
        )
    except ArtifactVerificationError as exc:
        raise ArtifactVerificationError(
            "materialization_changed_during_verification",
            "A7B materialization 在验证期间发生变化",
        ) from exc
    if (
        final_root != root
        or final_manifest_hash != manifest_hash
        or final_records != top_records
    ):
        raise ArtifactVerificationError(
            "materialization_changed_during_verification",
            "A7B materialization 在验证期间发生变化",
        )
    return {
        "artifact_kind": "materialization",
        "artifact_id": root.name,
        "manifest_sha256": manifest_hash,
        "database_count": len(records),
        "materialized_count": materialized,
        "empty_count": empty,
        "failed_count": 0,
        "output_bytes": output_bytes,
        "source_snapshot_id": source_root.name,
        "source_snapshot_manifest_sha256": source_manifest_hash,
        "source_snapshot_verification_basis": source_evidence[
            "verification_basis"
        ],
        "source_snapshot_immutability_verified": True,
        "quick_check_ok": True,
        "integrity_check_ok": True,
    }

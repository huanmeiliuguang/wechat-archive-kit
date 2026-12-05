"""Immutable full-generation capture for the official BackupFiles source."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import threading
import time
from contextlib import AbstractContextManager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from wechat_archive.analysis.real_artifact import (
    canonical_json,
    parse_canonical_json,
    read_manifest_bound_canonical_json,
    verified_artifact,
)
from wechat_archive.capture.copy import (
    CopyStats,
    build_source_inventory,
    capture_inventory_payload,
)
from wechat_archive.capture.manifest import (
    CaptureError,
    build_manifest,
    hash_stable_file,
    is_reparse_point,
)
from wechat_archive.capture.publish import publish_staging
from wechat_archive.experiments.pc_local_key import (
    A5Error,
    count_processes_by_name,
)
from wechat_archive.sources.official_backup import (
    OfficialBackupError,
    _GlobalOperationLock,
    _category_for_name,
    _probe_conflicting_lock,
    _scan_source,
    _topology_summary,
    verify_published_official_backup_intake,
)
from wechat_archive.verification import _verify_manifest_artifact


ARTIFACT_KIND = "official_backup_snapshot"
SOURCE_KIND = "official_backup"
SPACE_BUDGET_BYTES = 200_000_000_000
MIN_FREE_MARGIN_BYTES = 10 * 1024 * 1024 * 1024
CONTROL_RESERVE_BYTES = 64 * 1024 * 1024
COPY_CHUNK_BYTES = 16 * 1024 * 1024
WEIXIN_POLL_SECONDS = 2.0
_SNAPSHOT_ID = re.compile(
    r"^official-backup-full-[A-Za-z0-9][A-Za-z0-9._-]{0,99}$"
)
_OPERATION_ID = re.compile(
    r"^wp32-s1-[A-Za-z0-9][A-Za-z0-9._-]{0,99}$"
)
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_CONTROL_NAMES = (
    "capture-journal.jsonl",
    "capture-plan.json",
    "capture-report.json",
    "progress.json",
    "source-inventory.json",
    "source-manifest.json",
    "verification-receipt.json",
)


class OfficialSnapshotError(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _atomic_json(path: Path, value: object) -> bytes:
    encoded = canonical_json(value)
    temporary = path.with_name(path.name + ".tmp")
    if os.path.lexists(temporary):
        if is_reparse_point(temporary) or not stat.S_ISREG(
            temporary.lstat().st_mode
        ):
            raise OfficialSnapshotError(
                "control_temp_unsafe",
                "official snapshot 控制文件临时路径不安全",
            )
        temporary.unlink()
    with temporary.open("xb") as output:
        output.write(encoded)
        output.flush()
        os.fsync(output.fileno())
    os.replace(temporary, path)
    return encoded


def _read_json(path: Path, *, code: str) -> Any:
    try:
        if is_reparse_point(path) or not stat.S_ISREG(path.lstat().st_mode):
            raise OSError("not a regular file")
        return parse_canonical_json(
            path.read_bytes(),
            code=code,
            public_message="official snapshot 控制文件无效",
        )
    except (OSError, ValueError) as exc:
        raise OfficialSnapshotError(
            code,
            "official snapshot 控制文件无效",
        ) from exc


def _safe_root(path: Path, *, must_exist: bool, label: str) -> Path:
    candidate = Path(os.path.abspath(os.fspath(path)))
    if must_exist:
        try:
            resolved = candidate.resolve(strict=True)
        except OSError as exc:
            raise OfficialSnapshotError(
                f"{label}_invalid",
                f"official snapshot {label} 无效",
            ) from exc
    else:
        parent = candidate
        missing: list[str] = []
        while not os.path.lexists(parent):
            if parent.parent == parent:
                raise OfficialSnapshotError(
                    f"{label}_invalid",
                    f"official snapshot {label} 无效",
                )
            missing.append(parent.name)
            parent = parent.parent
        try:
            resolved = parent.resolve(strict=True)
        except OSError as exc:
            raise OfficialSnapshotError(
                f"{label}_invalid",
                f"official snapshot {label} 无效",
            ) from exc
        for name in reversed(missing):
            resolved /= name
    for component in (resolved, *resolved.parents):
        if os.path.lexists(component) and is_reparse_point(component):
            raise OfficialSnapshotError(
                f"{label}_reparse",
                f"official snapshot {label} 存在 reparse point",
            )
    if must_exist and not resolved.is_dir():
        raise OfficialSnapshotError(
            f"{label}_invalid",
            f"official snapshot {label} 无效",
        )
    return resolved


def _prepare_output_root(output_root: Path, source: Path) -> Path:
    root = _safe_root(output_root, must_exist=False, label="output_root")
    if (
        root == source
        or root.is_relative_to(source)
        or source.is_relative_to(root)
    ):
        raise OfficialSnapshotError(
            "source_output_overlap",
            "official snapshot source 与 output root 不能重叠",
        )
    root.mkdir(parents=True, exist_ok=True)
    root = _safe_root(root, must_exist=True, label="output_root")
    for name in ("staging", "snapshots", "runtime"):
        child = root / name
        child.mkdir(exist_ok=True)
        resolved = _safe_root(child, must_exist=True, label=name)
        if resolved.parent != root:
            raise OfficialSnapshotError(
                "output_boundary_invalid",
                "official snapshot output 布局越界",
            )
    devices = {
        (root / name).stat().st_dev
        for name in ("staging", "snapshots", "runtime")
    }
    if len(devices) != 1:
        raise OfficialSnapshotError(
            "output_cross_volume",
            "official snapshot staging 与 snapshots 必须同卷",
        )
    return root


def _require_identifier(value: str, pattern: re.Pattern[str], label: str) -> str:
    if pattern.fullmatch(value) is None or "wxid" in value.casefold():
        raise OfficialSnapshotError(
            f"{label}_invalid",
            f"official snapshot {label} 无效",
        )
    return value


def _require_sha256(value: str, label: str) -> str:
    if _SHA256.fullmatch(value) is None:
        raise OfficialSnapshotError(
            f"{label}_invalid",
            f"official snapshot {label} 无效",
        )
    return value


def _require_weixin_stopped() -> None:
    try:
        count = count_processes_by_name("Weixin.exe")
    except A5Error as exc:
        raise OfficialSnapshotError(
            "process_enumeration_failed",
            "无法确认微信停写状态",
        ) from exc
    if count:
        raise OfficialSnapshotError(
            "weixin_running",
            "微信尚未完全退出；未读取或复制 BackupFiles",
        )


class _WeixinMonitor(AbstractContextManager["_WeixinMonitor"]):
    def __init__(self) -> None:
        self._stop = threading.Event()
        self._failure = threading.Event()
        self._thread = threading.Thread(
            target=self._poll,
            name="official-backup-weixin-monitor",
            daemon=True,
        )

    def _poll(self) -> None:
        while not self._stop.wait(WEIXIN_POLL_SECONDS):
            try:
                _require_weixin_stopped()
            except OfficialSnapshotError:
                self._failure.set()
                return

    def check(self) -> None:
        if self._failure.is_set():
            raise OfficialSnapshotError(
                "weixin_started_during_capture",
                "完整官方快照期间检测到微信重新启动，已停止",
            )

    def force_check(self) -> None:
        self.check()
        _require_weixin_stopped()

    def __enter__(self) -> "_WeixinMonitor":
        _require_weixin_stopped()
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self._stop.set()
        self._thread.join(timeout=WEIXIN_POLL_SECONDS + 1)


class _OperationLock(AbstractContextManager["_OperationLock"]):
    def __init__(self, root: Path) -> None:
        self.path = root / "runtime" / "official-snapshot.lock"
        self._stream: Any = None

    def __enter__(self) -> "_OperationLock":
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

                msvcrt.locking(self._stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:  # pragma: no cover
                import fcntl

                fcntl.flock(self._stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            self._stream.close()
            self._stream = None
            raise OfficialSnapshotError(
                "official_snapshot_already_running",
                "检测到另一个 official snapshot operation",
            ) from exc
        return self

    def __exit__(self, *args: object) -> None:
        if self._stream is None:
            return
        try:
            self._stream.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(self._stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:  # pragma: no cover
                import fcntl

                fcntl.flock(self._stream.fileno(), fcntl.LOCK_UN)
        finally:
            self._stream.close()


def _tree_allocated_bytes(root: Path) -> int:
    total = 0
    for current, directories, files in os.walk(root, followlinks=False):
        current_path = Path(current)
        for name in directories:
            if is_reparse_point(current_path / name):
                raise OfficialSnapshotError(
                    "output_reparse",
                    "official snapshot output 存在 reparse point",
                )
        for name in files:
            path = current_path / name
            metadata = path.lstat()
            if is_reparse_point(path) or not stat.S_ISREG(metadata.st_mode):
                raise OfficialSnapshotError(
                    "output_member_unsafe",
                    "official snapshot output 存在非普通文件",
                )
            total += int(metadata.st_size)
    return total


def _validate_budget(
    root: Path,
    *,
    additional_bytes: int,
    budget_bytes: int,
) -> None:
    if (
        type(budget_bytes) is not int
        or budget_bytes <= 0
        or budget_bytes > SPACE_BUDGET_BYTES
        or additional_bytes < 0
    ):
        raise OfficialSnapshotError(
            "space_budget_invalid",
            "official snapshot 空间预算无效",
        )
    current = _tree_allocated_bytes(root)
    if current + additional_bytes > budget_bytes:
        raise OfficialSnapshotError(
            "space_budget_exceeded",
            "official snapshot 预计新增占用超过授权预算",
        )
    free = shutil.disk_usage(root).free
    if free < additional_bytes + MIN_FREE_MARGIN_BYTES:
        raise OfficialSnapshotError(
            "free_space_insufficient",
            "G 盘剩余空间不足以安全创建完整官方快照",
        )


def _intake_report(
    intake_root: Path,
    *,
    source_id: str,
    intake_id: str,
    manifest_sha256: str,
) -> dict[str, Any]:
    verify_published_official_backup_intake(
        intake_root,
        expected_source_id=source_id,
        expected_intake_id=intake_id,
        expected_manifest_sha256=manifest_sha256,
    )
    root, _, records = verified_artifact(intake_root)
    report, _ = read_manifest_bound_canonical_json(
        root / "intake-report.json",
        records["intake-report.json"],
        code="intake_report_invalid",
        public_message="official backup intake report 无效",
    )
    if not isinstance(report, dict):
        raise OfficialSnapshotError(
            "intake_report_invalid",
            "official backup intake report 无效",
        )
    return report


def _write_progress(
    path: Path,
    *,
    snapshot_id: str,
    state: str,
    stats: CopyStats | None = None,
) -> None:
    record: dict[str, Any] = {
        "schema_version": 1,
        "snapshot_id": snapshot_id,
        "pid": os.getpid(),
        "state": state,
        "updated_at": _utc_now(),
    }
    if stats is not None:
        record.update(
            {
                "completed_files": stats.copied_files + stats.skipped_files,
                "total_files": stats.total_files,
                "completed_bytes": stats.copied_bytes + stats.skipped_bytes,
                "total_bytes": stats.total_bytes,
                "copied_files": stats.copied_files,
                "skipped_files": stats.skipped_files,
            }
        )
    _atomic_json(path, record)


def _full_manifest(staging: Path, payload_manifest: dict[str, Any]) -> dict[str, Any]:
    records = [
        {**record, "path": f"payload/{record['path']}"}
        for record in payload_manifest["files"]
    ]
    for name in _CONTROL_NAMES:
        entry = {"path": name}
        entry.update(hash_stable_file(staging / name, display_name=name))
        records.append(entry)
    records.sort(key=lambda item: str(item["path"]).casefold())
    return {
        "schema_version": 1,
        "file_count": len(records),
        "total_size": sum(int(item["size"]) for item in records),
        "files": records,
    }


def _verify_creator_denominators(
    staging: Path,
    *,
    inventory: dict[str, Any],
    source_manifest: dict[str, Any],
    report: dict[str, Any],
) -> None:
    inventory_files = inventory.get("files")
    manifest_files = source_manifest.get("files")
    if not isinstance(inventory_files, list) or not isinstance(manifest_files, list):
        raise OfficialSnapshotError(
            "verifier_denominator_invalid",
            "official snapshot creator denominator 无效",
        )
    inventory_by_path: dict[str, dict[str, Any]] = {}
    manifest_by_path: dict[str, dict[str, Any]] = {}
    folded: set[str] = set()
    for record in inventory_files:
        path_text = record.get("path") if isinstance(record, dict) else None
        if (
            not isinstance(path_text, str)
            or not path_text
            or "/" in path_text
            or "\\" in path_text
            or path_text.casefold() in folded
            or type(record.get("size")) is not int
            or type(record.get("mtime_ns")) is not int
            or type(record.get("file_id")) is not int
        ):
            raise OfficialSnapshotError(
                "verifier_inventory_record_invalid",
                "official snapshot source inventory 记录无效",
            )
        folded.add(path_text.casefold())
        inventory_by_path[path_text] = record
    folded.clear()
    for record in manifest_files:
        path_text = record.get("path") if isinstance(record, dict) else None
        if (
            not isinstance(path_text, str)
            or not path_text
            or "/" in path_text
            or "\\" in path_text
            or path_text.casefold() in folded
            or type(record.get("size")) is not int
            or type(record.get("mtime_ns")) is not int
            or not isinstance(record.get("sha256"), str)
            or _SHA256.fullmatch(record["sha256"]) is None
        ):
            raise OfficialSnapshotError(
                "verifier_manifest_record_invalid",
                "official snapshot source Manifest 记录无效",
            )
        folded.add(path_text.casefold())
        manifest_by_path[path_text] = record
    if set(inventory_by_path) != set(manifest_by_path):
        raise OfficialSnapshotError(
            "verifier_file_set_mismatch",
            "official snapshot inventory 与 Manifest 文件集合不一致",
        )
    for path_text, inventory_record in inventory_by_path.items():
        manifest_record = manifest_by_path[path_text]
        if (
            inventory_record["size"] != manifest_record["size"]
            or inventory_record["mtime_ns"] != manifest_record["mtime_ns"]
        ):
            raise OfficialSnapshotError(
                "verifier_file_record_mismatch",
                "official snapshot inventory 与 Manifest 记录不一致",
            )
    journal_records: dict[str, dict[str, Any]] = {}
    try:
        lines = (staging / "capture-journal.jsonl").read_text(
            encoding="utf-8"
        ).splitlines()
        for line in lines:
            value = parse_canonical_json(
                line.encode("utf-8"),
                code="capture_journal_invalid",
                public_message="official snapshot capture journal 无效",
            )
            path_text = value.get("path") if isinstance(value, dict) else None
            if not isinstance(path_text, str) or path_text in journal_records:
                raise ValueError("duplicate or invalid journal record")
            journal_records[path_text] = value
    except (OSError, ValueError) as exc:
        raise OfficialSnapshotError(
            "capture_journal_invalid",
            "official snapshot capture journal 无效",
        ) from exc
    if journal_records != manifest_by_path:
        raise OfficialSnapshotError(
            "capture_journal_not_closed",
            "official snapshot capture journal 与 Manifest 不闭合",
        )
    categories = {
        name: {"file_count": 0, "total_bytes": 0}
        for name in ("database", "wal", "shm", "text", "media", "log")
    }
    for path_text, record in manifest_by_path.items():
        category = _category_for_name(path_text)
        if category not in categories:
            raise OfficialSnapshotError(
                "verifier_member_unclassified",
                "official snapshot 存在未识别 generation 成员",
            )
        categories[category]["file_count"] += 1
        categories[category]["total_bytes"] += record["size"]
    if (
        categories["database"]["file_count"] != 1
        or categories["wal"]["file_count"] > 1
        or categories["shm"]["file_count"] > 1
    ):
        raise OfficialSnapshotError(
            "verifier_triplet_invalid",
            "official snapshot DB/WAL/SHM 归属无效",
        )
    for category, totals in categories.items():
        if (
            report.get(f"{category}_file_count") != totals["file_count"]
            or report.get(f"{category}_bytes") != totals["total_bytes"]
        ):
            raise OfficialSnapshotError(
                "verifier_category_mismatch",
                "official snapshot 分类计数或字节数不一致",
            )


def capture_and_publish_official_snapshot(
    *,
    source_root: Path,
    intake_root: Path,
    output_root: Path,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    snapshot_id: str,
    operation_id: str,
    code_commit: str,
    resume: bool = False,
    budget_bytes: int = SPACE_BUDGET_BYTES,
    progress_hook: Callable[[CopyStats], None] | None = None,
    conflicting_lock_paths: tuple[Path, ...] = (),
    rate_limit_mib_per_second: int = 64,
    defer_verification: bool = True,
) -> dict[str, Any]:
    snapshot_id = _require_identifier(snapshot_id, _SNAPSHOT_ID, "snapshot_id")
    operation_id = _require_identifier(operation_id, _OPERATION_ID, "operation_id")
    _require_sha256(intake_manifest_sha256, "intake_manifest_sha256")
    if re.fullmatch(r"[0-9a-f]{7,40}", code_commit) is None:
        raise OfficialSnapshotError(
            "code_commit_invalid",
            "official snapshot code_commit 无效",
        )
    if (
        type(rate_limit_mib_per_second) is not int
        or not 1 <= rate_limit_mib_per_second <= 256
    ):
        raise OfficialSnapshotError(
            "io_rate_limit_invalid",
            "official snapshot I/O 限速无效",
        )
    if defer_verification is not True:
        raise OfficialSnapshotError(
            "independent_verifier_required",
            "official snapshot creator 只能生成 staging，必须另行运行 verifier",
        )
    source = _safe_root(source_root, must_exist=True, label="source_root")
    root = _prepare_output_root(output_root, source)
    staging = root / "staging" / snapshot_id
    destination = root / "snapshots" / snapshot_id
    if destination.exists():
        raise OfficialSnapshotError(
            "snapshot_already_published",
            "official snapshot ID 已发布",
        )
    operation_state = root / "runtime" / f"{operation_id}.json"
    if operation_state.exists() and not resume:
        raise OfficialSnapshotError(
            "operation_id_collision",
            "official snapshot operation ID 已存在",
        )
    started_at = _utc_now()
    _atomic_json(
        operation_state,
        {
            "schema_version": 1,
            "operation_id": operation_id,
            "snapshot_id": snapshot_id,
            "pid": os.getpid(),
            "state": "preflight",
            "started_at": started_at,
            "updated_at": started_at,
        },
    )
    try:
        with (
            _GlobalOperationLock(),
            _OperationLock(root),
            _WeixinMonitor() as monitor,
        ):
            for lock_path in conflicting_lock_paths:
                _probe_conflicting_lock(lock_path)
            intake = _intake_report(
                intake_root,
                source_id=source_id,
                intake_id=intake_id,
                manifest_sha256=intake_manifest_sha256,
            )
            monitor.force_check()
            source_records = _scan_source(source)
            topology = _topology_summary(source_records, source_id)
            if topology != intake.get("topology"):
                raise OfficialSnapshotError(
                    "intake_topology_mismatch",
                    "official snapshot source 与 intake topology 不一致",
                )
            file_ids = [record.file_id for record in source_records]
            if len(set(file_ids)) != len(file_ids):
                raise OfficialSnapshotError(
                    "source_file_identity_duplicate",
                    "official snapshot source 存在重复文件 identity",
                )
            inventory = build_source_inventory(
                source,
                health_check=monitor.check,
            )
            if (
                inventory["file_count"] != topology["total_file_count"]
                or inventory["total_size"] != topology["total_bytes"]
            ):
                raise OfficialSnapshotError(
                    "source_inventory_mismatch",
                    "official snapshot source inventory 不闭合",
                )
            if resume:
                if not staging.is_dir() or is_reparse_point(staging):
                    raise OfficialSnapshotError(
                        "resume_staging_invalid",
                        "official snapshot resume staging 无效",
                    )
                plan = _read_json(staging / "capture-plan.json", code="plan_invalid")
                inventory_bytes = (staging / "source-inventory.json").read_bytes()
                if (
                    plan.get("snapshot_id") != snapshot_id
                    or plan.get("source_id") != source_id
                    or plan.get("intake_id") != intake_id
                    or plan.get("intake_manifest_sha256")
                    != intake_manifest_sha256
                    or plan.get("source_inventory_sha256")
                    != hashlib.sha256(inventory_bytes).hexdigest()
                    or plan.get("operation_id") != operation_id
                    or plan.get("code_commit") != code_commit
                    or plan.get("space_budget_bytes") != budget_bytes
                    or plan.get("io_rate_limit_mib_per_second")
                    != rate_limit_mib_per_second
                    or parse_canonical_json(
                        inventory_bytes,
                        code="inventory_invalid",
                        public_message="official snapshot inventory 无效",
                    )
                    != inventory
                ):
                    raise OfficialSnapshotError(
                        "resume_binding_mismatch",
                        "official snapshot resume 绑定无效",
                    )
                existing_payload_bytes = _tree_allocated_bytes(
                    staging / "payload"
                )
                _validate_budget(
                    root,
                    additional_bytes=(
                        max(
                            0,
                            int(inventory["total_size"])
                            - existing_payload_bytes,
                        )
                        + CONTROL_RESERVE_BYTES
                    ),
                    budget_bytes=budget_bytes,
                )
            else:
                if staging.exists():
                    raise OfficialSnapshotError(
                        "snapshot_id_collision",
                        "official snapshot staging ID 已存在",
                    )
                _validate_budget(
                    root,
                    additional_bytes=(
                        int(inventory["total_size"])
                        + CONTROL_RESERVE_BYTES
                    ),
                    budget_bytes=budget_bytes,
                )
                staging.mkdir()
                inventory_bytes = _atomic_json(
                    staging / "source-inventory.json",
                    inventory,
                )
                _atomic_json(
                    staging / "capture-plan.json",
                    {
                        "schema_version": 1,
                        "artifact_kind": ARTIFACT_KIND,
                        "source_kind": SOURCE_KIND,
                        "source_id": source_id,
                        "intake_id": intake_id,
                        "intake_manifest_sha256": intake_manifest_sha256,
                        "snapshot_id": snapshot_id,
                        "operation_id": operation_id,
                        "code_commit": code_commit,
                        "source_inventory_sha256": hashlib.sha256(
                            inventory_bytes
                        ).hexdigest(),
                        "source_locator_sha256": hashlib.sha256(
                            str(source).casefold().encode("utf-8")
                        ).hexdigest(),
                        "file_count": inventory["file_count"],
                        "total_bytes": inventory["total_size"],
                        "space_budget_bytes": budget_bytes,
                        "io_rate_limit_mib_per_second": (
                            rate_limit_mib_per_second
                        ),
                        "full_backup_snapshot_verified": False,
                        "semantic_interpretation": "none",
                        "started_at": started_at,
                    },
                )
            payload = staging / "payload"
            payload.mkdir(exist_ok=True)
            progress_path = staging / "progress.json"

            def progress(stats: CopyStats) -> None:
                _write_progress(
                    progress_path,
                    snapshot_id=snapshot_id,
                    state="copying",
                    stats=stats,
                )
                if progress_hook is not None:
                    progress_hook(stats)

            _write_progress(
                progress_path,
                snapshot_id=snapshot_id,
                state="copying",
            )
            payload_manifest, stats = capture_inventory_payload(
                source,
                payload,
                staging / "capture-journal.jsonl",
                inventory,
                chunk_size=COPY_CHUNK_BYTES,
                progress=progress,
                health_check=monitor.check,
                rate_limit_bytes_per_second=(
                    rate_limit_mib_per_second * 1024 * 1024
                ),
            )
            monitor.force_check()
            after = _scan_source(source)
            if _topology_summary(after, source_id) != topology:
                raise OfficialSnapshotError(
                    "source_changed_during_capture",
                    "official snapshot source 在复制窗口内发生变化",
                )
            _atomic_json(staging / "source-manifest.json", payload_manifest)
            _atomic_json(
                staging / "capture-report.json",
                {
                    "schema_version": 1,
                    "artifact_kind": ARTIFACT_KIND,
                    "source_kind": SOURCE_KIND,
                    "source_id": source_id,
                    "intake_id": intake_id,
                    "snapshot_id": snapshot_id,
                    "operation_id": operation_id,
                    "code_commit": code_commit,
                    "source_stable": True,
                    "source_content_passes": 1,
                    "creator_destination_content_passes": 1,
                    "io_rate_limit_mib_per_second": (
                        rate_limit_mib_per_second
                    ),
                    "database_file_count": topology["categories"]["database"][
                        "file_count"
                    ],
                    "database_bytes": topology["categories"]["database"][
                        "total_bytes"
                    ],
                    "wal_file_count": topology["categories"]["wal"]["file_count"],
                    "wal_bytes": topology["categories"]["wal"]["total_bytes"],
                    "shm_file_count": topology["categories"]["shm"]["file_count"],
                    "shm_bytes": topology["categories"]["shm"]["total_bytes"],
                    "text_file_count": topology["categories"]["text"]["file_count"],
                    "text_bytes": topology["categories"]["text"]["total_bytes"],
                    "media_file_count": topology["categories"]["media"]["file_count"],
                    "media_bytes": topology["categories"]["media"]["total_bytes"],
                    "log_file_count": topology["categories"]["log"]["file_count"],
                    "log_bytes": topology["categories"]["log"]["total_bytes"],
                    "payload_file_count": topology["total_file_count"],
                    "payload_total_bytes": topology["total_bytes"],
                    "full_backup_snapshot_verified": False,
                    "semantic_interpretation": "none",
                    "key_verified": False,
                    "schema_read": False,
                    "text_read": False,
                    "media_read": False,
                    "started_at": started_at,
                    "capture_completed_at": _utc_now(),
                },
            )
            _write_progress(
                progress_path,
                snapshot_id=snapshot_id,
                state="staging_ready",
                stats=stats,
            )
            _atomic_json(
                operation_state,
                {
                    "schema_version": 1,
                    "operation_id": operation_id,
                    "snapshot_id": snapshot_id,
                    "pid": os.getpid(),
                    "code_commit": code_commit,
                    "state": "staging_ready",
                    "started_at": started_at,
                    "updated_at": _utc_now(),
                },
            )
            return {
                "snapshot_id": snapshot_id,
                "payload_file_count": payload_manifest["file_count"],
                "payload_total_bytes": payload_manifest["total_size"],
                "full_backup_snapshot_verified": False,
                "source_stable": True,
                "staging_ready": True,
                "published": False,
            }
    except (OfficialSnapshotError, OfficialBackupError, CaptureError):
        _atomic_json(
            operation_state,
            {
                "schema_version": 1,
                "operation_id": operation_id,
                "snapshot_id": snapshot_id,
                "pid": os.getpid(),
                "state": "failed",
                "started_at": started_at,
                "updated_at": _utc_now(),
            },
        )
        raise
    except Exception as exc:
        _atomic_json(
            operation_state,
            {
                "schema_version": 1,
                "operation_id": operation_id,
                "snapshot_id": snapshot_id,
                "pid": os.getpid(),
                "state": "failed",
                "started_at": started_at,
                "updated_at": _utc_now(),
            },
        )
        raise OfficialSnapshotError(
            "unclassified_snapshot_failure",
            "official snapshot 未分类失败，已去敏停止",
        ) from exc


def verify_and_publish_official_snapshot_staging(
    *,
    output_root: Path,
    source_id: str,
    snapshot_id: str,
    creator_operation_id: str,
    verifier_operation_id: str,
    code_commit: str,
    conflicting_lock_paths: tuple[Path, ...] = (),
) -> dict[str, Any]:
    snapshot_id = _require_identifier(snapshot_id, _SNAPSHOT_ID, "snapshot_id")
    creator_operation_id = _require_identifier(
        creator_operation_id,
        _OPERATION_ID,
        "creator_operation_id",
    )
    verifier_operation_id = _require_identifier(
        verifier_operation_id,
        _OPERATION_ID,
        "verifier_operation_id",
    )
    if creator_operation_id == verifier_operation_id:
        raise OfficialSnapshotError(
            "verifier_operation_not_independent",
            "official snapshot verifier 必须使用独立 operation ID",
        )
    if re.fullmatch(r"[0-9a-f]{7,40}", code_commit) is None:
        raise OfficialSnapshotError(
            "code_commit_invalid",
            "official snapshot verifier code_commit 无效",
        )
    root = _safe_root(output_root, must_exist=True, label="output_root")
    staging = root / "staging" / snapshot_id
    destination = root / "snapshots" / snapshot_id
    if (
        not staging.is_dir()
        or is_reparse_point(staging)
        or staging.resolve(strict=True).parent
        != (root / "staging").resolve(strict=True)
        or destination.exists()
    ):
        raise OfficialSnapshotError(
            "verifier_staging_invalid",
            "official snapshot verifier staging 无效",
        )
    for forbidden in ("COMPLETE", "manifest.json", "verification-receipt.json"):
        if os.path.lexists(staging / forbidden):
            raise OfficialSnapshotError(
                "premature_verifier_control",
                "official snapshot staging 含提前生成的 verifier 控制文件",
            )
    operation_state = root / "runtime" / f"{verifier_operation_id}.json"
    if operation_state.exists():
        raise OfficialSnapshotError(
            "operation_id_collision",
            "official snapshot verifier operation ID 已存在",
        )
    started_at = _utc_now()
    _atomic_json(
        operation_state,
        {
            "schema_version": 1,
            "operation_id": verifier_operation_id,
            "snapshot_id": snapshot_id,
            "pid": os.getpid(),
            "code_commit": code_commit,
            "state": "verifying",
            "started_at": started_at,
            "updated_at": started_at,
        },
    )
    try:
        with _GlobalOperationLock(), _OperationLock(root):
            for lock_path in conflicting_lock_paths:
                _probe_conflicting_lock(lock_path)
            plan = _read_json(staging / "capture-plan.json", code="plan_invalid")
            report = _read_json(
                staging / "capture-report.json",
                code="capture_report_invalid",
            )
            inventory = _read_json(
                staging / "source-inventory.json",
                code="source_inventory_invalid",
            )
            source_manifest = _read_json(
                staging / "source-manifest.json",
                code="source_manifest_invalid",
            )
            if (
                not isinstance(plan, dict)
                or not isinstance(report, dict)
                or not isinstance(inventory, dict)
                or not isinstance(source_manifest, dict)
                or plan.get("artifact_kind") != ARTIFACT_KIND
                or plan.get("source_kind") != SOURCE_KIND
                or plan.get("source_id") != source_id
                or plan.get("snapshot_id") != snapshot_id
                or plan.get("operation_id") != creator_operation_id
                or report.get("source_id") != source_id
                or report.get("snapshot_id") != snapshot_id
                or report.get("operation_id") != creator_operation_id
                or report.get("code_commit") != plan.get("code_commit")
                or report.get("source_stable") is not True
                or report.get("semantic_interpretation") != "none"
                or report.get("key_verified") is not False
                or report.get("schema_read") is not False
                or report.get("text_read") is not False
                or report.get("media_read") is not False
                or report.get("full_backup_snapshot_verified") is not False
                or plan.get("source_inventory_sha256")
                != hashlib.sha256(canonical_json(inventory)).hexdigest()
                or inventory.get("file_count")
                != source_manifest.get("file_count")
                or inventory.get("total_size")
                != source_manifest.get("total_size")
                or report.get("payload_file_count")
                != source_manifest.get("file_count")
                or report.get("payload_total_bytes")
                != source_manifest.get("total_size")
            ):
                raise OfficialSnapshotError(
                    "verifier_control_binding_mismatch",
                    "official snapshot creator 控制文件绑定无效",
                )
            _verify_creator_denominators(
                staging,
                inventory=inventory,
                source_manifest=source_manifest,
                report=report,
            )
            category_file_count = sum(
                int(report.get(f"{name}_file_count", -1))
                for name in ("database", "wal", "shm", "text", "media", "log")
            )
            category_bytes = sum(
                int(report.get(f"{name}_bytes", -1))
                for name in ("database", "wal", "shm", "text", "media", "log")
            )
            if (
                category_file_count != report["payload_file_count"]
                or category_bytes != report["payload_total_bytes"]
            ):
                raise OfficialSnapshotError(
                    "verifier_topology_not_closed",
                    "official snapshot 分类计数或字节数不闭合",
                )
            observed = build_manifest(staging / "payload")
            if observed != source_manifest:
                raise OfficialSnapshotError(
                    "snapshot_payload_mismatch",
                    "official snapshot 副本独立 hash 验证失败",
                )
            receipt = {
                "schema_version": 1,
                "artifact_kind": ARTIFACT_KIND,
                "snapshot_id": snapshot_id,
                "source_id": source_id,
                "creator_operation_id": creator_operation_id,
                "creator_code_commit": plan["code_commit"],
                "verifier_operation_id": verifier_operation_id,
                "verifier_code_commit": code_commit,
                "result": "success",
                "payload_file_count": observed["file_count"],
                "payload_total_bytes": observed["total_size"],
                "payload_manifest_sha256": hashlib.sha256(
                    canonical_json(observed)
                ).hexdigest(),
                "verifier_destination_content_passes": 1,
                "full_backup_snapshot_verified": True,
                "source_byte_coverage_complete": True,
            }
            _atomic_json(staging / "verification-receipt.json", receipt)
            _write_progress(
                staging / "progress.json",
                snapshot_id=snapshot_id,
                state="verified",
            )
            full_manifest = _full_manifest(staging, observed)
            manifest_bytes = _atomic_json(staging / "manifest.json", full_manifest)
            manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
            try:
                published = publish_staging(
                    staging,
                    root / "snapshots",
                    snapshot_id=snapshot_id,
                    manifest_sha256=manifest_sha256,
                    verify_content=False,
                )
            except Exception:
                complete = staging / "COMPLETE"
                if complete.exists() and not is_reparse_point(complete):
                    complete.unlink()
                raise
        _atomic_json(
            operation_state,
            {
                "schema_version": 1,
                "operation_id": verifier_operation_id,
                "snapshot_id": snapshot_id,
                "pid": os.getpid(),
                "code_commit": code_commit,
                "state": "verified_published",
                "manifest_sha256": manifest_sha256,
                "started_at": started_at,
                "updated_at": _utc_now(),
            },
        )
        return {
            "snapshot_id": snapshot_id,
            "manifest_sha256": manifest_sha256,
            "payload_file_count": observed["file_count"],
            "payload_total_bytes": observed["total_size"],
            "full_backup_snapshot_verified": True,
            "verifier_operation_id": verifier_operation_id,
            "published": published.is_dir(),
        }
    except (OfficialSnapshotError, OfficialBackupError, CaptureError):
        _atomic_json(
            operation_state,
            {
                "schema_version": 1,
                "operation_id": verifier_operation_id,
                "snapshot_id": snapshot_id,
                "pid": os.getpid(),
                "code_commit": code_commit,
                "state": "failed",
                "started_at": started_at,
                "updated_at": _utc_now(),
            },
        )
        raise
    except Exception as exc:
        _atomic_json(
            operation_state,
            {
                "schema_version": 1,
                "operation_id": verifier_operation_id,
                "snapshot_id": snapshot_id,
                "pid": os.getpid(),
                "code_commit": code_commit,
                "state": "failed",
                "started_at": started_at,
                "updated_at": _utc_now(),
            },
        )
        raise OfficialSnapshotError(
            "unclassified_verifier_failure",
            "official snapshot verifier 未分类失败，已去敏停止",
        ) from exc


def verify_published_official_snapshot(
    artifact: Path,
    *,
    expected_snapshot_id: str,
    expected_source_id: str,
    expected_manifest_sha256: str,
    verify_payload_content: bool = True,
) -> dict[str, Any]:
    _require_identifier(expected_snapshot_id, _SNAPSHOT_ID, "snapshot_id")
    _require_sha256(expected_manifest_sha256, "manifest_sha256")
    root, manifest_sha256, records = _verify_manifest_artifact(
        artifact,
        verify_content=verify_payload_content,
    )
    if root.name != expected_snapshot_id or manifest_sha256 != expected_manifest_sha256:
        raise OfficialSnapshotError(
            "snapshot_binding_mismatch",
            "official snapshot artifact 绑定无效",
        )
    try:
        report, _ = read_manifest_bound_canonical_json(
            root / "capture-report.json",
            records["capture-report.json"],
            code="snapshot_report_invalid",
            public_message="official snapshot report 无效",
        )
        receipt, _ = read_manifest_bound_canonical_json(
            root / "verification-receipt.json",
            records["verification-receipt.json"],
            code="snapshot_receipt_invalid",
            public_message="official snapshot verifier receipt 无效",
        )
        payload_manifest, _ = read_manifest_bound_canonical_json(
            root / "source-manifest.json",
            records["source-manifest.json"],
            code="snapshot_payload_manifest_invalid",
            public_message="official snapshot payload Manifest 无效",
        )
    except (KeyError, OSError) as exc:
        raise OfficialSnapshotError(
            "snapshot_controls_invalid",
            "official snapshot 控制文件无效",
        ) from exc
    if (
        not isinstance(report, dict)
        or not isinstance(receipt, dict)
        or report.get("snapshot_id") != expected_snapshot_id
        or report.get("source_id") != expected_source_id
        or receipt.get("snapshot_id") != expected_snapshot_id
        or receipt.get("source_id") != expected_source_id
        or receipt.get("result") != "success"
        or receipt.get("full_backup_snapshot_verified") is not True
        or receipt.get("source_byte_coverage_complete") is not True
        or receipt.get("verifier_destination_content_passes") != 1
        or receipt.get("creator_operation_id") != report.get("operation_id")
        or receipt.get("creator_code_commit") != report.get("code_commit")
        or receipt.get("verifier_operation_id")
        == receipt.get("creator_operation_id")
        or _OPERATION_ID.fullmatch(
            str(receipt.get("verifier_operation_id", ""))
        )
        is None
        or report.get("source_stable") is not True
        or report.get("semantic_interpretation") != "none"
        or report.get("key_verified") is not False
        or report.get("schema_read") is not False
        or report.get("text_read") is not False
        or report.get("media_read") is not False
        or report.get("full_backup_snapshot_verified") is not False
        or receipt.get("payload_manifest_sha256")
        != hashlib.sha256(canonical_json(payload_manifest)).hexdigest()
        or receipt.get("payload_file_count") != report.get("payload_file_count")
        or receipt.get("payload_total_bytes") != report.get("payload_total_bytes")
    ):
        raise OfficialSnapshotError(
            "snapshot_controls_mismatch",
            "official snapshot report/receipt 绑定无效",
        )
    if (
        sum(
            int(report.get(f"{name}_file_count", -1))
            for name in ("database", "wal", "shm", "text", "media", "log")
        )
        != report["payload_file_count"]
        or sum(
            int(report.get(f"{name}_bytes", -1))
            for name in ("database", "wal", "shm", "text", "media", "log")
        )
        != report["payload_total_bytes"]
    ):
        raise OfficialSnapshotError(
            "snapshot_topology_not_closed",
            "official snapshot 分类计数或字节数不闭合",
        )
    return {
        "snapshot_id": expected_snapshot_id,
        "source_id": expected_source_id,
        "manifest_sha256": manifest_sha256,
        "payload_file_count": receipt["payload_file_count"],
        "payload_total_bytes": receipt["payload_total_bytes"],
        "full_backup_snapshot_verified": True,
        "verifier_result": "success",
    }

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import threading
import time
import uuid
from contextlib import AbstractContextManager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from wechat_archive.capture.copy import (
    CopyStats,
    build_source_inventory,
    capture_inventory_payload,
)
from wechat_archive.capture.manifest import (
    CaptureError,
    hash_stable_file,
    is_reparse_point,
)
from wechat_archive.capture.publish import publish_staging
from wechat_archive.experiments.pc_local_key import (
    A5Error,
    count_processes_by_name,
    discover_db_storage_directories,
)


_RESUME_ID = re.compile(r"^pc-local-full-[A-Za-z0-9._-]{1,100}$")
MIN_FREE_MARGIN_BYTES = 1024 * 1024 * 1024
PROGRESS_FILE_INTERVAL = 10_000
WEIXIN_POLL_SECONDS = 2.0
EXPECTED_WORKSPACE_ROOT = Path(r"X:\path\to\wechat-archive-kit-data")


class PcSnapshotError(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


def new_snapshot_id() -> str:
    return (
        f"pc-local-full-{time.strftime('%Y%m%dT%H%M%S')}-"
        f"{uuid.uuid4().hex[:8]}"
    )


def _write_json(path: Path, value: object) -> bytes:
    encoded = json.dumps(
        value,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    temporary = path.with_name(path.name + ".tmp")
    if temporary.exists() and (
        is_reparse_point(temporary) or not temporary.is_file()
    ):
        raise PcSnapshotError("control_temp_unsafe", "A7A 控制文件临时路径不安全")
    with temporary.open("wb") as output:
        output.write(encoded)
        output.flush()
        os.fsync(output.fileno())
    os.replace(temporary, path)
    return encoded


def _require_weixin_stopped() -> None:
    try:
        count = count_processes_by_name("Weixin.exe")
    except A5Error as exc:
        raise PcSnapshotError(exc.code, exc.public_message) from exc
    if count:
        raise PcSnapshotError(
            "weixin_still_running",
            "微信尚未完全退出；A7A 未读取或复制源目录",
        )


class _WeixinStopMonitor(AbstractContextManager["_WeixinStopMonitor"]):
    def __init__(self) -> None:
        self._stop = threading.Event()
        self._failed = threading.Event()
        self._failure: PcSnapshotError | None = None
        self._thread = threading.Thread(
            target=self._poll,
            name="a7a-weixin-stop-monitor",
            daemon=True,
        )

    def _poll(self) -> None:
        while not self._stop.wait(WEIXIN_POLL_SECONDS):
            try:
                _require_weixin_stopped()
            except PcSnapshotError as exc:
                self._failure = exc
                self._failed.set()
                return

    def check(self) -> None:
        if self._failed.is_set():
            assert self._failure is not None
            raise PcSnapshotError(
                "weixin_started_during_capture",
                "A7A 运行期间检测到微信进程，已拒绝继续和发布",
            ) from self._failure

    def force_check(self) -> None:
        self.check()
        _require_weixin_stopped()

    def __enter__(self) -> "_WeixinStopMonitor":
        _require_weixin_stopped()
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self._stop.set()
        self._thread.join(timeout=WEIXIN_POLL_SECONDS + 1)


class _CaptureLock(AbstractContextManager["_CaptureLock"]):
    def __init__(self, workspace: Path) -> None:
        self.path = workspace / "runtime" / "a7a.lock"
        self.path.parent.mkdir(exist_ok=True)
        self._stream: Any = None

    def __enter__(self) -> "_CaptureLock":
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
            else:  # pragma: no cover - project execution target is Windows
                import fcntl

                fcntl.flock(self._stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            self._stream.close()
            self._stream = None
            raise PcSnapshotError(
                "a7a_already_running",
                "检测到另一个 A7A 持有运行锁，拒绝并行启动",
            ) from exc
        self.update(snapshot_id=None, state="starting")
        return self

    def update(self, *, snapshot_id: str | None, state: str) -> None:
        assert self._stream is not None
        record = {
            "schema_version": 1,
            "pid": os.getpid(),
            "snapshot_id": snapshot_id,
            "state": state,
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        encoded = json.dumps(
            record,
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        self._stream.seek(0)
        self._stream.truncate()
        self._stream.write(encoded)
        self._stream.flush()
        os.fsync(self._stream.fileno())
        self._stream.seek(0)

    def __exit__(self, *args: object) -> None:
        if self._stream is None:
            return
        try:
            self.update(snapshot_id=None, state="stopped")
            self._stream.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(self._stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:  # pragma: no cover - project execution target is Windows
                import fcntl

                fcntl.flock(self._stream.fileno(), fcntl.LOCK_UN)
        finally:
            self._stream.close()
            self._stream = None


def _selected_account_root() -> Path:
    accounts = discover_db_storage_directories()

    def latest_mtime(root: Path) -> int:
        return max(
            (
                path.stat().st_mtime_ns
                for path in root.rglob("*.db")
                if path.is_file() and path.stat().st_size >= 4096
            ),
            default=0,
        )

    return max(accounts, key=latest_mtime).parent.resolve(strict=True)


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PcSnapshotError("resume_metadata_invalid", "A7A resume 元数据无效") from exc


def _progress_reporter(progress_path: Path, snapshot_id: str) -> Any:
    last_reported = 0

    def report(stats: CopyStats) -> None:
        nonlocal last_reported
        completed = stats.copied_files + stats.skipped_files
        if (
            completed == stats.total_files
            or completed - last_reported >= PROGRESS_FILE_INTERVAL
        ):
            progress_record = {
                "schema_version": 1,
                "snapshot_id": snapshot_id,
                "pid": os.getpid(),
                "state": "copying",
                "completed_files": completed,
                "total_files": stats.total_files,
                "completed_bytes": stats.copied_bytes + stats.skipped_bytes,
                "total_bytes": stats.total_bytes,
                "copied_files": stats.copied_files,
                "skipped_files": stats.skipped_files,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
            _write_json(progress_path, progress_record)
            print(
                "A7A progress: "
                f"files={completed}/{stats.total_files} "
                f"bytes={stats.copied_bytes + stats.skipped_bytes}/{stats.total_bytes}",
                flush=True,
            )
            last_reported = completed

    return report


def _build_staging_manifest(
    staging: Path,
    payload_manifest: dict[str, Any],
) -> dict[str, Any]:
    records = [
        {
            **record,
            "path": f"source/account-1/{record['path']}",
        }
        for record in payload_manifest["files"]
    ]
    for name in (
        "source-inventory.json",
        "source-manifest.json",
        "capture-plan.json",
        "capture-journal.jsonl",
        "progress.json",
        "capture-report.json",
    ):
        record = {"path": name}
        record.update(hash_stable_file(staging / name, display_name=name))
        records.append(record)
    records.sort(key=lambda record: str(record["path"]).casefold())
    return {
        "schema_version": 1,
        "file_count": len(records),
        "total_size": sum(int(record["size"]) for record in records),
        "files": records,
    }


def capture_pc_account(
    workspace: Path,
    *,
    resume_id: str | None = None,
    snapshot_id: str | None = None,
) -> Path:
    if resume_id is not None and snapshot_id is not None:
        raise PcSnapshotError(
            "snapshot_mode_conflict",
            "A7A 新建 ID 与恢复 ID 不能同时使用",
        )
    started = time.monotonic()
    started_at = datetime.now(timezone.utc).isoformat()
    root = Path(workspace).resolve(strict=True)
    expected_root = EXPECTED_WORKSPACE_ROOT.resolve(strict=True)
    staging_root = root / "staging"
    snapshots_root = root / "snapshots"
    if (
        root != expected_root
        or not staging_root.is_dir()
        or not snapshots_root.is_dir()
        or is_reparse_point(root)
        or is_reparse_point(staging_root)
        or is_reparse_point(snapshots_root)
    ):
        raise PcSnapshotError("workspace_boundary_failed", "A7A 只允许写入固定 G 盘工作区")

    with _CaptureLock(root) as capture_lock, _WeixinStopMonitor() as monitor:
        source = _selected_account_root()
        monitor.force_check()
        source_locator_digest = hashlib.sha256(
            str(source).casefold().encode("utf-8")
        ).hexdigest()

        if resume_id is None:
            snapshot_id = snapshot_id or new_snapshot_id()
            if not _RESUME_ID.fullmatch(snapshot_id):
                raise PcSnapshotError(
                    "snapshot_id_invalid",
                    "A7A snapshot id 无效",
                )
            if (
                (staging_root / snapshot_id).exists()
                or (snapshots_root / snapshot_id).exists()
            ):
                raise PcSnapshotError(
                    "snapshot_id_collision",
                    "A7A snapshot id 已存在",
                )
            source_inventory = build_source_inventory(
                source,
                health_check=monitor.check,
            )
            monitor.force_check()
            free = shutil.disk_usage(root).free
            required = int(source_inventory["total_size"]) + MIN_FREE_MARGIN_BYTES
            if free < required:
                raise PcSnapshotError(
                    "insufficient_workspace_space",
                    "G 盘剩余空间不足以创建完整账号快照",
                )
            staging = staging_root / snapshot_id
            staging.mkdir()
            inventory_bytes = _write_json(
                staging / "source-inventory.json",
                source_inventory,
            )
            plan = {
                "schema_version": 2,
                "snapshot_id": snapshot_id,
                "source_kind": "pc_local_account",
                "source_locator_sha256": source_locator_digest,
                "source_inventory_sha256": hashlib.sha256(
                    inventory_bytes
                ).hexdigest(),
                "file_count": source_inventory["file_count"],
                "total_size": source_inventory["total_size"],
                "started_at": started_at,
                "pid": os.getpid(),
                "read_plan": {
                    "source_content_passes": 1,
                    "destination_content_passes": 1,
                },
            }
            _write_json(staging / "capture-plan.json", plan)
        else:
            if not _RESUME_ID.fullmatch(resume_id):
                raise PcSnapshotError("resume_id_invalid", "A7A resume id 无效")
            snapshot_id = resume_id
            if (snapshots_root / snapshot_id).exists():
                raise PcSnapshotError(
                    "snapshot_already_published",
                    "同 ID A7A 快照已发布，拒绝恢复 staging",
                )
            staging = (staging_root / snapshot_id).resolve(strict=True)
            if staging.parent != staging_root.resolve(strict=True):
                raise PcSnapshotError("resume_boundary_failed", "A7A resume 目录越界")
            plan = _load_json(staging / "capture-plan.json")
            inventory_bytes = (staging / "source-inventory.json").read_bytes()
            if (
                plan.get("schema_version") != 2
                or plan.get("snapshot_id") != snapshot_id
                or plan.get("source_locator_sha256") != source_locator_digest
                or plan.get("source_inventory_sha256")
                != hashlib.sha256(inventory_bytes).hexdigest()
            ):
                raise PcSnapshotError(
                    "resume_metadata_mismatch",
                    "A7A resume 元数据不匹配",
                )
            try:
                source_inventory = json.loads(inventory_bytes)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise PcSnapshotError(
                    "resume_inventory_invalid",
                    "A7A source inventory 无效",
                ) from exc
            current_inventory = build_source_inventory(
                source,
                health_check=monitor.check,
            )
            if current_inventory != source_inventory:
                raise PcSnapshotError(
                    "source_changed_before_resume",
                    "源账号目录与 A7A 初始 inventory 不一致，拒绝恢复",
                )

        capture_lock.update(snapshot_id=snapshot_id, state="copying")
        payload = staging / "source" / "account-1"
        payload.mkdir(parents=True, exist_ok=True)
        journal = staging / "capture-journal.jsonl"
        progress_path = staging / "progress.json"
        payload_manifest, stats = capture_inventory_payload(
            source,
            payload,
            journal,
            source_inventory,
            progress=_progress_reporter(progress_path, snapshot_id),
            health_check=monitor.check,
        )
        monitor.force_check()
        source_manifest_bytes = _write_json(
            staging / "source-manifest.json",
            payload_manifest,
        )
        _write_json(
            progress_path,
            {
                "schema_version": 1,
                "snapshot_id": snapshot_id,
                "pid": os.getpid(),
                "state": "verified",
                "completed_files": stats.total_files,
                "total_files": stats.total_files,
                "completed_bytes": stats.total_bytes,
                "total_bytes": stats.total_bytes,
                "copied_files": stats.copied_files,
                "skipped_files": stats.skipped_files,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        capture_report = {
            "schema_version": 2,
            "source_kind": "pc_local_account",
            "snapshot_id": snapshot_id,
            "success": True,
            "result_code": "stable_two_pass_full_account_copy",
            "source_locator_sha256": source_locator_digest,
            "source_manifest_sha256": hashlib.sha256(
                source_manifest_bytes
            ).hexdigest(),
            "source_file_count": source_inventory["file_count"],
            "source_total_size": source_inventory["total_size"],
            "copied_files": stats.copied_files,
            "copied_bytes": stats.copied_bytes,
            "skipped_files": stats.skipped_files,
            "skipped_bytes": stats.skipped_bytes,
            "source_metadata_stable": True,
            "destination_full_sha256_verified": True,
            "weixin_process_monitor_interval_seconds": WEIXIN_POLL_SECONDS,
            "weixin_seen_during_capture": False,
            "weixin_process_count_at_publish": 0,
            "key_read_or_persisted": False,
            "started_at": plan["started_at"],
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "elapsed_ms": round((time.monotonic() - started) * 1000),
        }
        _write_json(staging / "capture-report.json", capture_report)
        full_manifest = _build_staging_manifest(staging, payload_manifest)
        manifest_bytes = _write_json(staging / "manifest.json", full_manifest)
        manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
        monitor.force_check()
        capture_lock.update(snapshot_id=snapshot_id, state="publishing")
        return publish_staging(
            staging,
            snapshots_root,
            snapshot_id=snapshot_id,
            manifest_sha256=manifest_hash,
            verify_content=False,
        )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Capture a stopped PC WeChat account as an immutable snapshot",
    )
    parser.add_argument(
        "--workspace",
        type=Path,
        default=Path(r"X:\path\to\wechat-archive-kit-data"),
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--resume-id")
    mode.add_argument("--snapshot-id")
    args = parser.parse_args(argv)
    try:
        published = capture_pc_account(
            args.workspace,
            resume_id=args.resume_id,
            snapshot_id=args.snapshot_id,
        )
    except (PcSnapshotError, CaptureError) as exc:
        message = getattr(exc, "public_message", str(exc))
        print(f"A7A FAILED: {message}")
        return 2
    except Exception:
        print("A7A FAILED: 未分类错误已去敏")
        return 3
    print(f"A7A SUCCESS: {published}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

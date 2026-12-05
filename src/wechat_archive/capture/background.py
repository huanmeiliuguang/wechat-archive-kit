from __future__ import annotations

import ctypes
import json
import os
import shutil
import stat
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from wechat_archive.capture.manifest import is_reparse_point
from wechat_archive.capture.pc_local_snapshot import (
    _RESUME_ID,
    new_snapshot_id,
)
from wechat_archive.experiments.pc_local_key import (
    A5Error,
    count_processes_by_name,
)


class BackgroundSnapshotError(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


class _IoCounters(ctypes.Structure):
    _fields_ = [
        ("read_operation_count", ctypes.c_ulonglong),
        ("write_operation_count", ctypes.c_ulonglong),
        ("other_operation_count", ctypes.c_ulonglong),
        ("read_transfer_count", ctypes.c_ulonglong),
        ("write_transfer_count", ctypes.c_ulonglong),
        ("other_transfer_count", ctypes.c_ulonglong),
    ]


class _ProcessEntry(ctypes.Structure):
    _fields_ = [
        ("size", ctypes.c_ulong),
        ("usage_count", ctypes.c_ulong),
        ("process_id", ctypes.c_ulong),
        ("default_heap_id", ctypes.c_size_t),
        ("module_id", ctypes.c_ulong),
        ("thread_count", ctypes.c_ulong),
        ("parent_process_id", ctypes.c_ulong),
        ("base_priority", ctypes.c_long),
        ("flags", ctypes.c_ulong),
        ("executable_name", ctypes.c_wchar * 260),
    ]


def _atomic_json(path: Path, value: object) -> None:
    encoded = json.dumps(
        value,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("xb") as output:
            output.write(encoded)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink()


def _capture_lock_available(workspace: Path) -> bool:
    lock_path = workspace / "runtime" / "a7a.lock"
    try:
        with lock_path.open("a+b") as stream:
            stream.seek(0)
            if stream.read(1) == b"":
                stream.seek(0)
                stream.write(b"\0")
                stream.flush()
            stream.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:  # pragma: no cover - project execution target is Windows
                import fcntl

                fcntl.flock(
                    stream.fileno(),
                    fcntl.LOCK_EX | fcntl.LOCK_NB,
                )
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
    except OSError:
        return False
    return True


def _validate_workspace(workspace: Path) -> tuple[Path, Path]:
    try:
        root = workspace.resolve(strict=True)
        runtime = (root / "runtime").resolve(strict=True)
        staging = (root / "staging").resolve(strict=True)
        snapshots = (root / "snapshots").resolve(strict=True)
    except OSError as exc:
        raise BackgroundSnapshotError(
            "workspace_layout_invalid",
            "A7A 后台工作区布局无效",
        ) from exc
    if (
        any(is_reparse_point(path) for path in (root, runtime, staging, snapshots))
        or runtime.parent != root
        or staging.parent != root
        or snapshots.parent != root
    ):
        raise BackgroundSnapshotError(
            "workspace_boundary_invalid",
            "A7A 后台工作区边界无效",
        )
    return root, runtime


def _safe_direct_child_directory(parent: Path, child: Path) -> bool:
    try:
        return (
            child.is_dir()
            and not is_reparse_point(child)
            and child.resolve(strict=True).parent == parent.resolve(strict=True)
        )
    except OSError:
        return False


def launch_snapshot_background(
    workspace: Path,
    *,
    resume_id: str | None = None,
    project_root: Path | None = None,
    environ: Mapping[str, str] | None = None,
    popen: Any = subprocess.Popen,
) -> dict[str, Any]:
    root, runtime = _validate_workspace(workspace)
    try:
        if count_processes_by_name("Weixin.exe") != 0:
            raise BackgroundSnapshotError(
                "weixin_running",
                "微信尚未完全退出，拒绝启动 A7A",
            )
    except A5Error as exc:
        raise BackgroundSnapshotError(
            "process_enumeration_failed",
            "无法确认微信停写状态",
        ) from exc
    if not _capture_lock_available(root):
        raise BackgroundSnapshotError(
            "a7a_already_running",
            "检测到另一个 A7A，拒绝并行启动",
        )

    if resume_id is not None:
        if not _RESUME_ID.fullmatch(resume_id):
            raise BackgroundSnapshotError(
                "resume_id_invalid",
                "A7A resume id 无效",
            )
        snapshot_id = resume_id
        if not _safe_direct_child_directory(
            root / "staging",
            root / "staging" / snapshot_id,
        ):
            raise BackgroundSnapshotError(
                "resume_staging_missing",
                "A7A resume staging 不存在",
            )
    else:
        snapshot_id = new_snapshot_id()
        if (
            (root / "staging" / snapshot_id).exists()
            or (root / "snapshots" / snapshot_id).exists()
        ):
            raise BackgroundSnapshotError(
                "snapshot_id_collision",
                "A7A snapshot id 已存在",
            )
    if (root / "snapshots" / snapshot_id).exists():
        raise BackgroundSnapshotError(
            "snapshot_already_published",
            "同 ID A7A 快照已经发布",
        )

    code_root = (
        project_root.resolve(strict=True)
        if project_root is not None
        else Path(__file__).resolve().parents[3]
    )
    source_root = code_root / "src"
    if not source_root.is_dir():
        raise BackgroundSnapshotError(
            "project_layout_invalid",
            "项目 src 目录不存在",
        )
    token = (
        datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
        + "-"
        + uuid.uuid4().hex[:8]
    )
    stdout_path = runtime / f"a7a-{token}.stdout.log"
    stderr_path = runtime / f"a7a-{token}.stderr.log"
    metadata_path = runtime / f"a7a-{token}.launch.json"
    started_at = datetime.now(timezone.utc).isoformat()
    metadata: dict[str, Any] = {
        "schema_version": 1,
        "snapshot_id": snapshot_id,
        "started_at": started_at,
        "state": "launching",
        "launcher_pid": None,
        "worker_pid": None,
        "stdout_log": str(stdout_path),
        "stderr_log": str(stderr_path),
        "updated_at": started_at,
    }
    _atomic_json(metadata_path, metadata)

    arguments = [
        sys.executable,
        "-m",
        "wechat_archive.cli",
        "snapshot",
    ]
    if resume_id is None:
        arguments.extend(("--snapshot-id", snapshot_id))
    else:
        arguments.extend(("--resume-id", snapshot_id))
    child_environment = dict(os.environ if environ is None else environ)
    child_environment["PYTHONPATH"] = str(source_root)
    creation_flags = 0
    if os.name == "nt":
        creation_flags = (
            subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS
        )

    try:
        with (
            stdout_path.open("xb") as stdout,
            stderr_path.open("xb") as stderr,
        ):
            process = popen(
                arguments,
                cwd=code_root,
                env=child_environment,
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=stderr,
                close_fds=True,
                creationflags=creation_flags,
            )
    except Exception as exc:
        metadata.update(
            {
                "state": "launch_failed",
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
        )
        _atomic_json(metadata_path, metadata)
        raise BackgroundSnapshotError(
            "background_launch_failed",
            "A7A 后台进程启动失败",
        ) from exc

    metadata.update(
        {
            "state": "launched",
            "pid": int(process.pid),
            "launcher_pid": int(process.pid),
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
    )
    _atomic_json(metadata_path, metadata)
    return {
        "snapshot_id": snapshot_id,
        "launcher_pid": int(process.pid),
        "launch_record": metadata_path.name,
    }


def _safe_json(path: Path) -> dict[str, Any] | None:
    try:
        if (
            is_reparse_point(path)
            or not stat.S_ISREG(path.lstat().st_mode)
            or path.stat().st_size > 1024 * 1024
        ):
            return None
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _pid_is_active(pid: Any) -> bool:
    if type(pid) is not int or not 0 < pid <= 0xFFFFFFFF:
        return False
    if os.name != "nt":  # pragma: no cover - project execution target is Windows
        try:
            os.kill(pid, 0)
        except OSError:
            return False
        return True
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [
        ctypes.c_ulong,
        ctypes.c_int,
        ctypes.c_ulong,
    ]
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.GetExitCodeProcess.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_ulong),
    ]
    kernel32.GetExitCodeProcess.restype = ctypes.c_int
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int
    handle = kernel32.OpenProcess(0x1000, 0, pid)
    if not handle:
        return False
    try:
        exit_code = ctypes.c_ulong()
        if not kernel32.GetExitCodeProcess(
            handle,
            ctypes.byref(exit_code),
        ):
            return False
        return exit_code.value == 259
    finally:
        kernel32.CloseHandle(handle)


def _pid_io_counters(pid: Any) -> tuple[int, int] | None:
    if type(pid) is not int or not 0 < pid <= 0xFFFFFFFF or os.name != "nt":
        return None
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [
        ctypes.c_ulong,
        ctypes.c_int,
        ctypes.c_ulong,
    ]
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.GetProcessIoCounters.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_IoCounters),
    ]
    kernel32.GetProcessIoCounters.restype = ctypes.c_int
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int
    handle = kernel32.OpenProcess(0x1000, 0, pid)
    if not handle:
        return None
    try:
        counters = _IoCounters()
        if not kernel32.GetProcessIoCounters(
            handle,
            ctypes.byref(counters),
        ):
            return None
        return (
            int(counters.read_transfer_count),
            int(counters.write_transfer_count),
        )
    finally:
        kernel32.CloseHandle(handle)


def _direct_child_process_ids(parent_pid: Any) -> tuple[int, ...]:
    if (
        type(parent_pid) is not int
        or not 0 < parent_pid <= 0xFFFFFFFF
        or os.name != "nt"
    ):
        return ()
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.argtypes = [
        ctypes.c_ulong,
        ctypes.c_ulong,
    ]
    kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    kernel32.Process32FirstW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_ProcessEntry),
    ]
    kernel32.Process32FirstW.restype = ctypes.c_int
    kernel32.Process32NextW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_ProcessEntry),
    ]
    kernel32.Process32NextW.restype = ctypes.c_int
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int
    handle = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
    if handle == ctypes.c_void_p(-1).value:
        return ()
    try:
        entry = _ProcessEntry()
        entry.size = ctypes.sizeof(_ProcessEntry)
        if not kernel32.Process32FirstW(handle, ctypes.byref(entry)):
            return ()
        found: list[int] = []
        while True:
            if int(entry.parent_process_id) == parent_pid:
                found.append(int(entry.process_id))
                if len(found) > 32:
                    return ()
            entry.size = ctypes.sizeof(_ProcessEntry)
            if not kernel32.Process32NextW(handle, ctypes.byref(entry)):
                break
        return tuple(sorted(set(found)))
    finally:
        kernel32.CloseHandle(handle)


def _latest_launch(runtime: Path, snapshot_id: str) -> dict[str, Any] | None:
    matches: list[tuple[int, dict[str, Any]]] = []
    for index, path in enumerate(runtime.glob("a7a-*.launch.json")):
        if index >= 4096:
            break
        value = _safe_json(path)
        if value is None or value.get("snapshot_id") != snapshot_id:
            continue
        try:
            modified = path.stat().st_mtime_ns
        except OSError:
            continue
        matches.append((modified, value))
    return max(matches, key=lambda item: item[0])[1] if matches else None


def _safe_log_size(runtime: Path, value: Any) -> int:
    if not isinstance(value, str):
        return 0
    try:
        path = Path(value).resolve(strict=True)
        if (
            path.parent != runtime
            or is_reparse_point(path)
            or not stat.S_ISREG(path.lstat().st_mode)
        ):
            return 0
        return path.stat().st_size
    except OSError:
        return 0


def snapshot_status(workspace: Path, snapshot_id: str) -> dict[str, Any]:
    if not _RESUME_ID.fullmatch(snapshot_id):
        raise BackgroundSnapshotError(
            "snapshot_id_invalid",
            "A7A snapshot id 无效",
        )
    root, runtime = _validate_workspace(workspace)
    staging = root / "staging" / snapshot_id
    published = root / "snapshots" / snapshot_id
    staging_safe = _safe_direct_child_directory(
        root / "staging",
        staging,
    )
    published_safe = _safe_direct_child_directory(
        root / "snapshots",
        published,
    )
    unsafe_artifact_boundary = (
        (staging.exists() and not staging_safe)
        or (published.exists() and not published_safe)
    )
    launch = _latest_launch(runtime, snapshot_id) or {}
    lock = _safe_json(runtime / "a7a.lock") or {}
    worker_pid = (
        lock.get("pid")
        if lock.get("snapshot_id") == snapshot_id
        else launch.get("worker_pid")
    )
    launcher_pid = launch.get("launcher_pid", launch.get("pid"))
    if (
        not _pid_is_active(worker_pid)
        and _pid_is_active(launcher_pid)
    ):
        active_children = tuple(
            pid
            for pid in _direct_child_process_ids(launcher_pid)
            if _pid_is_active(pid)
        )
        if len(active_children) == 1:
            worker_pid = active_children[0]
    active_pids = {
        pid
        for pid in (launcher_pid, worker_pid)
        if _pid_is_active(pid)
    }
    process_io = tuple(
        counters
        for pid in active_pids
        if (counters := _pid_io_counters(pid)) is not None
    )
    progress = (
        _safe_json(staging / "progress.json")
        if staging_safe
        else None
    ) or {}
    journal_path = staging / "capture-journal.jsonl"
    try:
        journal_size = (
            journal_path.stat().st_size
            if (
                staging_safe
                and journal_path.is_file()
                and not is_reparse_point(journal_path)
            )
            else 0
        )
        journal_mtime_ns = (
            journal_path.stat().st_mtime_ns if journal_size else 0
        )
    except OSError:
        journal_size = 0
        journal_mtime_ns = 0
    try:
        weixin_count = count_processes_by_name("Weixin.exe")
    except A5Error as exc:
        raise BackgroundSnapshotError(
            "process_enumeration_failed",
            "无法确认微信进程状态",
        ) from exc

    if unsafe_artifact_boundary:
        state = "unsafe_artifact_boundary"
    elif weixin_count:
        state = "unsafe_weixin_running"
    elif published_safe:
        state = "published_unverified"
    elif active_pids and staging_safe:
        state = "copying"
    elif active_pids:
        state = "inventory"
    elif staging_safe:
        state = "stopped_with_staging"
    else:
        state = "not_found"
    return {
        "schema_version": 1,
        "snapshot_id": snapshot_id,
        "state": state,
        "weixin_process_count": weixin_count,
        "active_process_count": len(active_pids),
        "launcher_pid": launcher_pid if launcher_pid in active_pids else None,
        "worker_pid": worker_pid if worker_pid in active_pids else None,
        "process_io_count": len(process_io),
        "process_read_bytes": sum(item[0] for item in process_io),
        "process_write_bytes": sum(item[1] for item in process_io),
        "completed_files": progress.get("completed_files", 0),
        "total_files": progress.get("total_files", 0),
        "completed_bytes": progress.get("completed_bytes", 0),
        "total_bytes": progress.get("total_bytes", 0),
        "copied_files": progress.get("copied_files", 0),
        "skipped_files": progress.get("skipped_files", 0),
        "journal_bytes": journal_size,
        "journal_mtime_ns": journal_mtime_ns,
        "stdout_bytes": _safe_log_size(runtime, launch.get("stdout_log")),
        "stderr_bytes": _safe_log_size(runtime, launch.get("stderr_log")),
        "workspace_free_bytes": shutil.disk_usage(root).free,
        "published": published_safe,
    }

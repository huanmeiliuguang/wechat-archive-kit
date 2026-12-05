"""Bounded intake for Windows WeChat official ``BackupFiles`` generations."""

from __future__ import annotations

import hashlib
import os
import re
import stat
import subprocess
import time
from contextlib import AbstractContextManager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

from wechat_archive.analysis.real_artifact import (
    RealDiscoveryError,
    build_and_verify_staging_manifest,
    canonical_json,
    ensure_no_reparse_components,
    parse_canonical_json,
    publish_staging_directory,
    read_manifest_bound_canonical_json,
    resolve_safe_path,
    validate_commit,
    validate_sha256,
    validate_token,
    verified_artifact,
    verify_staging_manifest,
    write_json,
)
from wechat_archive.capture.manifest import CaptureError, is_reparse_point


SOURCE_TYPE = "official_backup"
ARTIFACT_KIND = "official_backup_intake"
COVERAGE_SCOPE = "metadata_plus_backup_db_triplet"
FORMAT_HYPOTHESIS = "historical_sqlcipher_profile_unverified"
FORMAT_EVIDENCE_LEVEL = "bounded_header_candidate_only"
SOURCE_ID_PATTERN = re.compile(
    r"^official-backup-source-[A-Za-z0-9][A-Za-z0-9._-]{0,119}$"
)
INTAKE_ID_PATTERN = re.compile(
    r"^official-backup-intake-[A-Za-z0-9][A-Za-z0-9._-]{0,119}$"
)
OPERATION_ID_PATTERN = re.compile(
    r"^wp31-[A-Za-z0-9][A-Za-z0-9._-]{0,119}$"
)
TEXT_PATTERN = re.compile(r"^bak_[0-9]+_text$", re.IGNORECASE)
MEDIA_PATTERN = re.compile(r"^bak_[0-9]+_media$", re.IGNORECASE)
LOG_SUFFIXES = {".zip", ".log"}
COPY_CHUNK_SIZE = 4 * 1024 * 1024
HEADER_READ_LIMIT = 4096
LEGACY_PAGE_SIZE = 4096
SQLITE_HEADER = b"SQLite format 3\x00"
_CATEGORIES = ("database", "wal", "shm", "text", "media", "log")
_TRIPLET_NAMES = {
    "database": "Backup.db",
    "wal": "Backup.db-wal",
    "shm": "Backup.db-shm",
}
_PROJECT_RUNTIME_ROOT = Path(__file__).resolve().parents[3] / "runtime"
_FORBIDDEN_STRING_TOKENS = (
    "wxid_",
    "file://",
    "content://",
    "conversation:",
    "message:",
)


class OfficialBackupError(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


@dataclass(frozen=True)
class _SourceRecord:
    category: str
    name: str
    path: Path
    size: int
    mtime_ns: int
    file_id: int

    @property
    def identity(self) -> tuple[int, int, int]:
        return self.size, self.mtime_ns, self.file_id


def _raise_from_real(
    exc: RealDiscoveryError,
    *,
    code: str,
    public_message: str,
) -> OfficialBackupError:
    return OfficialBackupError(code, public_message)


def _validate_source_id(value: str) -> str:
    try:
        validate_token(value, field="source_id")
    except ValueError as exc:
        raise OfficialBackupError(
            "source_id_invalid",
            "official backup source ID 无效",
        ) from exc
    if SOURCE_ID_PATTERN.fullmatch(value) is None or "wxid" in value.casefold():
        raise OfficialBackupError(
            "source_id_invalid",
            "official backup source ID 无效",
        )
    return value


def _validate_intake_id(value: str) -> str:
    try:
        validate_token(value, field="intake_id")
    except ValueError as exc:
        raise OfficialBackupError(
            "intake_id_invalid",
            "official backup intake ID 无效",
        ) from exc
    if (
        INTAKE_ID_PATTERN.fullmatch(value) is None
        or "wxid" in value.casefold()
    ):
        raise OfficialBackupError(
            "intake_id_invalid",
            "official backup intake ID 无效",
        )
    return value


def _validate_operation_id(value: str) -> str:
    try:
        validate_token(value, field="operation_id")
    except ValueError as exc:
        raise OfficialBackupError(
            "operation_id_invalid",
            "official backup operation ID 无效",
        ) from exc
    if (
        OPERATION_ID_PATTERN.fullmatch(value) is None
        or "wxid" in value.casefold()
    ):
        raise OfficialBackupError(
            "operation_id_invalid",
            "official backup operation ID 无效",
        )
    return value


def _validate_code_commit(value: str) -> str:
    try:
        return validate_commit(value, field="code_commit")
    except ValueError as exc:
        raise OfficialBackupError(
            "code_commit_invalid",
            "official backup code commit 无效",
        ) from exc


def _safe_existing_directory(
    path: Path,
    *,
    code: str,
    public_message: str,
) -> Path:
    try:
        resolved = resolve_safe_path(
            path,
            code=code,
            public_message=public_message,
        )
    except RealDiscoveryError as exc:
        raise _raise_from_real(
            exc,
            code=code,
            public_message=public_message,
        ) from exc
    if not resolved.is_dir():
        raise OfficialBackupError(code, public_message)
    return resolved


def _canonical_candidate_path(path: Path) -> Path:
    missing: list[str] = []
    cursor = path
    while not os.path.lexists(cursor):
        if cursor.parent == cursor:
            raise OfficialBackupError(
                "output_root_unsafe",
                "official backup output root 不安全",
            )
        missing.append(cursor.name)
        cursor = cursor.parent
    try:
        canonical = resolve_safe_path(
            cursor,
            code="output_root_unsafe",
            public_message="official backup output root 不安全",
        )
    except RealDiscoveryError as exc:
        raise OfficialBackupError(
            "output_root_unsafe",
            "official backup output root 不安全",
        ) from exc
    for component in reversed(missing):
        canonical /= component
    return canonical


def _safe_output_root(
    output_root: Path,
    source_root: Path,
    *,
    forbidden_roots: tuple[Path, ...],
) -> Path:
    try:
        raw = ensure_no_reparse_components(
            output_root,
            code="output_root_unsafe",
            public_message="official backup output root 不安全",
        )
        forbidden_resolved = tuple(
            _safe_existing_directory(
                forbidden_raw,
                code="forbidden_output_root_unsafe",
                public_message="official backup 禁止输出根目录无效",
            )
            for forbidden_raw in forbidden_roots
        )
        candidate = _canonical_candidate_path(raw)
        if (
            candidate == source_root
            or candidate.is_relative_to(source_root)
            or source_root.is_relative_to(candidate)
        ):
            raise OfficialBackupError(
                "source_output_overlap",
                "official backup source 与 output root 不能重叠",
            )
        for forbidden in forbidden_resolved:
            if (
                candidate == forbidden
                or candidate.is_relative_to(forbidden)
                or forbidden.is_relative_to(candidate)
            ):
                raise OfficialBackupError(
                    "output_overlaps_forbidden_root",
                    "official backup output root 与既有归档 workspace 重叠",
                )
        raw.mkdir(parents=True, exist_ok=True)
        root = resolve_safe_path(
            raw,
            code="output_root_unsafe",
            public_message="official backup output root 不安全",
        )
    except OfficialBackupError:
        raise
    except (OSError, RealDiscoveryError) as exc:
        raise OfficialBackupError(
            "output_root_unsafe",
            "official backup output root 不安全",
        ) from exc
    if (
        root == source_root
        or root.is_relative_to(source_root)
        or source_root.is_relative_to(root)
    ):
        raise OfficialBackupError(
            "source_output_overlap",
            "official backup source 与 output root 不能重叠",
        )
    for forbidden in forbidden_resolved:
        if (
            root == forbidden
            or root.is_relative_to(forbidden)
            or forbidden.is_relative_to(root)
        ):
            raise OfficialBackupError(
                "output_overlaps_forbidden_root",
                "official backup output root 与既有归档 workspace 重叠",
            )
    for name in ("staging", "derived", "runtime"):
        child = root / name
        try:
            ensure_no_reparse_components(
                child,
                code="output_root_unsafe",
                public_message="official backup output root 不安全",
            )
            child.mkdir(exist_ok=True)
            resolved = resolve_safe_path(
                child,
                code="output_root_unsafe",
                public_message="official backup output root 不安全",
            )
        except (OSError, RealDiscoveryError) as exc:
            raise OfficialBackupError(
                "output_root_unsafe",
                "official backup output root 不安全",
            ) from exc
        if resolved.parent != root:
            raise OfficialBackupError(
                "output_root_unsafe",
                "official backup output root 不安全",
            )
    if (root / "staging").stat().st_dev != (root / "derived").stat().st_dev:
        raise OfficialBackupError(
            "publication_cross_volume",
            "official backup staging 与 derived 必须位于同一卷",
        )
    return root


def _category_for_name(name: str) -> str | None:
    folded = name.casefold()
    if folded == "backup.db":
        return "database"
    if folded == "backup.db-wal":
        return "wal"
    if folded == "backup.db-shm":
        return "shm"
    if TEXT_PATTERN.fullmatch(name):
        return "text"
    if MEDIA_PATTERN.fullmatch(name):
        return "media"
    if Path(name).suffix.casefold() in LOG_SUFFIXES:
        return "log"
    return None


def _scan_source(source_root: Path) -> tuple[_SourceRecord, ...]:
    try:
        entries = sorted(
            os.scandir(source_root),
            key=lambda item: (item.name.casefold(), item.name),
        )
    except OSError as exc:
        raise OfficialBackupError(
            "source_inventory_failed",
            "official backup source metadata inventory 失败",
        ) from exc
    records: list[_SourceRecord] = []
    folded_names: set[str] = set()
    for entry in entries:
        folded = entry.name.casefold()
        if folded in folded_names:
            raise OfficialBackupError(
                "source_case_collision",
                "official backup source 存在大小写冲突",
            )
        folded_names.add(folded)
        path = Path(os.path.abspath(entry.path))
        if path.parent != source_root:
            raise OfficialBackupError(
                "source_path_escape",
                "official backup source 存在路径逃逸",
            )
        try:
            metadata = path.lstat()
        except OSError as exc:
            raise OfficialBackupError(
                "source_inventory_failed",
                "official backup source metadata inventory 失败",
            ) from exc
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        attributes = getattr(metadata, "st_file_attributes", 0)
        if entry.is_symlink() or bool(attributes & reparse_flag):
            raise OfficialBackupError(
                "source_reparse_point",
                "official backup source 存在 reparse point",
            )
        if not entry.is_file(follow_symlinks=False) or not stat.S_ISREG(
            metadata.st_mode
        ):
            raise OfficialBackupError(
                "source_generation_ambiguous",
                "official backup source generation 存在非普通文件或子目录",
            )
        category = _category_for_name(entry.name)
        if category is None:
            raise OfficialBackupError(
                "source_generation_ambiguous",
                "official backup source generation 存在未识别成员",
            )
        records.append(
            _SourceRecord(
                category=category,
                name=entry.name,
                path=path,
                size=int(metadata.st_size),
                mtime_ns=int(metadata.st_mtime_ns),
                file_id=int(metadata.st_ino),
            )
        )
    category_counts = {
        category: sum(record.category == category for record in records)
        for category in _CATEGORIES
    }
    if category_counts["database"] != 1:
        raise OfficialBackupError(
            "database_member_invalid",
            "official backup generation 必须恰好包含一个 Backup.db",
        )
    if category_counts["wal"] > 1 or category_counts["shm"] > 1:
        raise OfficialBackupError(
            "database_sidecar_ambiguous",
            "official backup WAL/SHM 归属存在歧义",
        )
    if not records:
        raise OfficialBackupError(
            "source_generation_empty",
            "official backup source generation 为空",
        )
    return tuple(records)


def _topology_commitment(
    records: Iterable[_SourceRecord],
    source_id: str,
) -> str:
    committed: list[dict[str, Any]] = []
    for record in sorted(
        records,
        key=lambda item: (item.category, item.name.casefold(), item.name),
    ):
        name_commitment = hashlib.sha256(
            source_id.encode("utf-8")
            + b"\0"
            + record.name.casefold().encode("utf-8")
        ).hexdigest()
        committed.append(
            {
                "category": record.category,
                "file_id": record.file_id,
                "mtime_ns": record.mtime_ns,
                "name_commitment_sha256": name_commitment,
                "size": record.size,
            }
        )
    return hashlib.sha256(canonical_json(committed)).hexdigest()


def _topology_summary(
    records: tuple[_SourceRecord, ...],
    source_id: str,
) -> dict[str, Any]:
    categories = {
        category: {
            "file_count": sum(
                record.category == category for record in records
            ),
            "total_bytes": sum(
                record.size
                for record in records
                if record.category == category
            ),
        }
        for category in _CATEGORIES
    }
    return {
        "categories": categories,
        "case_collision_count": 0,
        "classification_complete": True,
        "duplicate_count": 0,
        "generation_ambiguous": False,
        "path_escape_count": 0,
        "reparse_point_count": 0,
        "topology_commitment_sha256": _topology_commitment(
            records,
            source_id,
        ),
        "total_bytes": sum(record.size for record in records),
        "total_file_count": len(records),
        "unknown_count": 0,
    }


def _record_map(
    records: tuple[_SourceRecord, ...],
) -> dict[str, _SourceRecord]:
    return {
        record.category: record
        for record in records
        if record.category in _TRIPLET_NAMES
    }


def _same_topology(
    left: tuple[_SourceRecord, ...],
    right: tuple[_SourceRecord, ...],
) -> bool:
    def identities(
        records: tuple[_SourceRecord, ...],
    ) -> dict[str, tuple[int, int, int]]:
        return {
            record.name.casefold(): record.identity
            for record in records
        }

    return identities(left) == identities(right)


def _count_weixin_processes() -> int:
    if os.name != "nt":  # pragma: no cover - project execution target is Windows
        return 0
    command = (
        "(Get-Process -Name Weixin -ErrorAction SilentlyContinue | "
        "Measure-Object).Count"
    )
    try:
        completed = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                command,
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=15,
        )
        return int(completed.stdout.strip())
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise OfficialBackupError(
            "process_enumeration_failed",
            "无法确认 Weixin.exe 是否已停止",
        ) from exc


def _require_weixin_stopped(process_counter: Callable[[], int]) -> None:
    if process_counter() != 0:
        raise OfficialBackupError(
            "weixin_still_running",
            "Weixin.exe 尚未停止，official backup intake 未读取来源",
        )


class _OperationLock(AbstractContextManager["_OperationLock"]):
    def __init__(self, output_root: Path) -> None:
        self.path = output_root / "runtime" / "official-backup.lock"
        self.stream: Any = None

    def __enter__(self) -> "_OperationLock":
        try:
            self.stream = self.path.open("a+b")
            self.stream.seek(0)
            if self.stream.read(1) == b"":
                self.stream.seek(0)
                self.stream.write(b"\0")
                self.stream.flush()
            self.stream.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(self.stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:  # pragma: no cover - project execution target is Windows
                import fcntl

                fcntl.flock(
                    self.stream.fileno(),
                    fcntl.LOCK_EX | fcntl.LOCK_NB,
                )
        except OSError as exc:
            if self.stream is not None:
                self.stream.close()
                self.stream = None
            raise OfficialBackupError(
                "official_backup_operation_running",
                "检测到另一个 official backup operation",
            ) from exc
        return self

    def __exit__(self, *args: object) -> None:
        if self.stream is None:
            return
        try:
            self.stream.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(self.stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:  # pragma: no cover
                import fcntl

                fcntl.flock(self.stream.fileno(), fcntl.LOCK_UN)
        finally:
            self.stream.close()
            self.stream = None


class _GlobalOperationLock(_OperationLock):
    def __init__(self) -> None:
        _PROJECT_RUNTIME_ROOT.mkdir(parents=True, exist_ok=True)
        self.path = (
            _PROJECT_RUNTIME_ROOT / "official-backup-global.lock"
        )
        self.stream = None


def _probe_conflicting_lock(path: Path) -> None:
    if not path.exists():
        return
    try:
        with path.open("r+b") as stream:
            stream.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:  # pragma: no cover
                import fcntl

                fcntl.flock(
                    stream.fileno(),
                    fcntl.LOCK_EX | fcntl.LOCK_NB,
                )
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
    except OSError as exc:
        raise OfficialBackupError(
            "conflicting_io_operation",
            "检测到另一个真实重 I/O operation",
        ) from exc


def _operation_directory(
    output_root: Path,
    *,
    operation_id: str,
    phase: str,
    source_id: str,
    intake_id: str,
    code_commit: str,
) -> Path:
    operation = output_root / "runtime" / operation_id
    if os.path.lexists(operation):
        raise OfficialBackupError(
            "operation_id_conflict",
            "official backup operation ID 已存在",
        )
    try:
        operation.mkdir()
        (operation / "stdout.log").write_bytes(b"")
        (operation / "stderr.log").write_bytes(b"")
        write_json(
            operation / "state.json",
            {
                "code_commit": code_commit,
                "ended_at": None,
                "error_code": None,
                "intake_id": intake_id,
                "operation_id": operation_id,
                "phase": phase,
                "pid": os.getpid(),
                "schema_version": 1,
                "source_id": source_id,
                "started_at": time.time_ns(),
                "state": "running",
                "stderr_file": "stderr.log",
                "stdout_file": "stdout.log",
            },
        )
    except (OSError, RealDiscoveryError) as exc:
        raise OfficialBackupError(
            "operation_state_failed",
            "official backup operation 状态无法落盘",
        ) from exc
    return operation


def _finish_operation(
    operation: Path,
    *,
    state: str,
    error_code: str | None,
    stdout_line: str,
) -> None:
    try:
        current = parse_canonical_json(
            (operation / "state.json").read_bytes(),
            code="operation_state_failed",
            public_message="official backup operation 状态无效",
        )
        assert isinstance(current, dict)
        current["ended_at"] = time.time_ns()
        current["error_code"] = error_code
        current["state"] = state
        write_json(operation / "state.json", current)
        (operation / "stdout.log").write_text(
            stdout_line,
            encoding="utf-8",
            newline="\n",
        )
        (operation / "stderr.log").write_text(
            "" if error_code is None else f"error_code={error_code}\n",
            encoding="utf-8",
            newline="\n",
        )
    except (OSError, RealDiscoveryError) as exc:
        raise OfficialBackupError(
            "operation_state_failed",
            "official backup operation 状态无法落盘",
        ) from exc


def _copy_stable_file(
    source: _SourceRecord,
    destination: Path,
    *,
    rate_limit_mib_per_second: int,
    process_counter: Callable[[], int],
) -> dict[str, Any]:
    temporary = destination.with_name(destination.name + ".tmp")
    digest = hashlib.sha256()
    bytes_written = 0
    start = time.monotonic()
    try:
        if os.path.lexists(temporary) or os.path.lexists(destination):
            raise OSError("copy destination exists")
        with source.path.open("rb") as input_stream:
            before = os.fstat(input_stream.fileno())
            if (
                not stat.S_ISREG(before.st_mode)
                or is_reparse_point(source.path)
                or (before.st_size, before.st_mtime_ns, before.st_ino)
                != source.identity
            ):
                raise OSError("source identity changed")
            with temporary.open("xb") as output_stream:
                while chunk := input_stream.read(COPY_CHUNK_SIZE):
                    digest.update(chunk)
                    output_stream.write(chunk)
                    bytes_written += len(chunk)
                    _require_weixin_stopped(process_counter)
                    expected_elapsed = bytes_written / (
                        rate_limit_mib_per_second * 1024 * 1024
                    )
                    remaining = expected_elapsed - (time.monotonic() - start)
                    if remaining > 0:
                        time.sleep(min(remaining, 1.0))
                output_stream.flush()
                os.fsync(output_stream.fileno())
            after_handle = os.fstat(input_stream.fileno())
        after_path = source.path.lstat()
        if (
            (after_handle.st_size, after_handle.st_mtime_ns, after_handle.st_ino)
            != source.identity
            or (after_path.st_size, after_path.st_mtime_ns, after_path.st_ino)
            != source.identity
            or bytes_written != source.size
        ):
            raise OSError("source changed during copy")
        os.replace(temporary, destination)
    except OfficialBackupError:
        raise
    except OSError as exc:
        raise OfficialBackupError(
            "source_changed_during_copy",
            "official backup source 在复制窗口内发生变化",
        ) from exc
    source_sha256 = digest.hexdigest()
    copy_sha256 = _hash_private_copy(destination)
    if source_sha256 != copy_sha256:
        raise OfficialBackupError(
            "source_copy_hash_mismatch",
            "official backup source 与私有副本 hash 不一致",
        )
    return {
        "present": True,
        "sha256": copy_sha256,
        "size": bytes_written,
    }


def _hash_private_copy(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        if is_reparse_point(path) or not stat.S_ISREG(path.lstat().st_mode):
            raise OSError("copy is unsafe")
        with path.open("rb") as stream:
            before = os.fstat(stream.fileno())
            while chunk := stream.read(COPY_CHUNK_SIZE):
                digest.update(chunk)
            after_handle = os.fstat(stream.fileno())
        after_path = path.lstat()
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
            raise OSError("copy changed")
    except OSError as exc:
        raise OfficialBackupError(
            "private_copy_invalid",
            "official backup 私有副本无效",
        ) from exc
    return digest.hexdigest()


def _inspect_database_header(path: Path) -> dict[str, Any]:
    try:
        size = path.stat().st_size
        with path.open("rb") as stream:
            header = stream.read(HEADER_READ_LIMIT)
    except OSError as exc:
        raise OfficialBackupError(
            "database_header_read_failed",
            "official Backup.db 私有副本头部读取失败",
        ) from exc
    plaintext_sqlite = header.startswith(SQLITE_HEADER)
    legacy_candidate = (
        size >= LEGACY_PAGE_SIZE
        and size % LEGACY_PAGE_SIZE == 0
        and len(header) >= LEGACY_PAGE_SIZE
        and not plaintext_sqlite
    )
    return {
        "bytes_read": len(header),
        "format_hypothesis": FORMAT_HYPOTHESIS,
        "historical_profile_status": "unknown_not_tested",
        "page_layout_candidate": (
            "4096_byte_alignment_only"
            if legacy_candidate
            else "unsupported_or_unknown"
        ),
        "format_verified": False,
        "historical_page_size_candidate": (
            LEGACY_PAGE_SIZE if legacy_candidate else None
        ),
        "plaintext_sqlite_header_observed": plaintext_sqlite,
        "profile_evidence_level": FORMAT_EVIDENCE_LEVEL,
    }


def _absent_member() -> dict[str, Any]:
    return {"present": False, "sha256": None, "size": 0}


def _build_report(
    *,
    source_id: str,
    intake_id: str,
    topology: dict[str, Any],
    triplet: dict[str, dict[str, Any]],
    header: dict[str, Any],
) -> dict[str, Any]:
    present = [member for member in triplet.values() if member["present"]]
    return {
        "artifact_kind": ARTIFACT_KIND,
        "coverage": {
            "coverage_scope": COVERAGE_SCOPE,
            "full_backup_snapshot_verified": False,
            "log_payload_read": False,
            "media_payload_read": False,
            "schema_read": False,
            "semantic_interpretation": "none",
            "text_payload_read": False,
        },
        "database_header_analysis": header,
        "database_triplet": {
            "member_count": len(present),
            "members": triplet,
            "membership_closed": True,
            "source_copy_hash_match": True,
            "total_bytes": sum(member["size"] for member in present),
        },
        "intake_artifact_id": intake_id,
        "key_status": "unavailable",
        "schema_version": 1,
        "source_generation_scope": "explicit_root_single_generation",
        "source_id": source_id,
        "source_stable": True,
        "source_stability_basis": (
            "full_generation_metadata_plus_triplet_content"
        ),
        "source_type": SOURCE_TYPE,
        "topology": topology,
    }


def _validate_aggregate(report: dict[str, Any]) -> None:
    if set(report) != {
        "artifact_kind",
        "coverage",
        "database_header_analysis",
        "database_triplet",
        "intake_artifact_id",
        "key_status",
        "schema_version",
        "source_generation_scope",
        "source_id",
        "source_stable",
        "source_stability_basis",
        "source_type",
        "topology",
    }:
        raise OfficialBackupError(
            "report_schema_invalid",
            "official backup intake report 字段无效",
        )
    if (
        report["schema_version"] != 1
        or report["artifact_kind"] != ARTIFACT_KIND
        or report["source_type"] != SOURCE_TYPE
        or report["key_status"] != "unavailable"
        or report["source_stable"] is not True
        or report["source_stability_basis"]
        != "full_generation_metadata_plus_triplet_content"
        or report["source_generation_scope"]
        != "explicit_root_single_generation"
    ):
        raise OfficialBackupError(
            "report_schema_invalid",
            "official backup intake report 结论无效",
        )
    coverage = report["coverage"]
    if coverage != {
        "coverage_scope": COVERAGE_SCOPE,
        "full_backup_snapshot_verified": False,
        "log_payload_read": False,
        "media_payload_read": False,
        "schema_read": False,
        "semantic_interpretation": "none",
        "text_payload_read": False,
    }:
        raise OfficialBackupError(
            "report_scope_invalid",
            "official backup intake coverage 声明无效",
        )
    topology = report["topology"]
    if not isinstance(topology, dict) or set(topology) != {
        "categories",
        "case_collision_count",
        "classification_complete",
        "duplicate_count",
        "generation_ambiguous",
        "path_escape_count",
        "reparse_point_count",
        "topology_commitment_sha256",
        "total_bytes",
        "total_file_count",
        "unknown_count",
    }:
        raise OfficialBackupError(
            "topology_schema_invalid",
            "official backup topology 字段无效",
        )
    categories = topology["categories"]
    if not isinstance(categories, dict) or set(categories) != set(_CATEGORIES):
        raise OfficialBackupError(
            "topology_schema_invalid",
            "official backup topology 分类无效",
        )
    for category in _CATEGORIES:
        aggregate = categories[category]
        if (
            not isinstance(aggregate, dict)
            or set(aggregate) != {"file_count", "total_bytes"}
            or type(aggregate["file_count"]) is not int
            or type(aggregate["total_bytes"]) is not int
            or aggregate["file_count"] < 0
            or aggregate["total_bytes"] < 0
        ):
            raise OfficialBackupError(
                "topology_schema_invalid",
                "official backup topology 聚合无效",
            )
    if (
        topology["total_file_count"]
        != sum(item["file_count"] for item in categories.values())
        or topology["total_bytes"]
        != sum(item["total_bytes"] for item in categories.values())
        or any(
            topology[field] != 0
            for field in (
                "case_collision_count",
                "duplicate_count",
                "path_escape_count",
                "reparse_point_count",
                "unknown_count",
            )
        )
        or topology["classification_complete"] is not True
        or topology["generation_ambiguous"] is not False
    ):
        raise OfficialBackupError(
            "topology_not_closed",
            "official backup topology 计数或字节数不闭合",
        )
    try:
        validate_sha256(
            topology["topology_commitment_sha256"],
            field="topology_commitment_sha256",
        )
    except ValueError as exc:
        raise OfficialBackupError(
            "topology_schema_invalid",
            "official backup topology commitment 无效",
        ) from exc


def _validate_report(
    report: Any,
    *,
    expected_source_id: str,
    expected_intake_id: str,
) -> dict[str, Any]:
    if not isinstance(report, dict):
        raise OfficialBackupError(
            "report_schema_invalid",
            "official backup intake report 不是对象",
        )
    _validate_aggregate(report)
    if (
        report["source_id"] != expected_source_id
        or report["intake_artifact_id"] != expected_intake_id
    ):
        raise OfficialBackupError(
            "source_binding_mismatch",
            "official backup source/intake ID 绑定错误",
        )
    triplet = report["database_triplet"]
    if not isinstance(triplet, dict) or set(triplet) != {
        "member_count",
        "members",
        "membership_closed",
        "source_copy_hash_match",
        "total_bytes",
    }:
        raise OfficialBackupError(
            "triplet_schema_invalid",
            "official backup database triplet 字段无效",
        )
    members = triplet["members"]
    if not isinstance(members, dict) or set(members) != set(_TRIPLET_NAMES):
        raise OfficialBackupError(
            "triplet_schema_invalid",
            "official backup database triplet 成员无效",
        )
    for role, member in members.items():
        if not isinstance(member, dict) or set(member) != {
            "present",
            "sha256",
            "size",
        }:
            raise OfficialBackupError(
                "triplet_schema_invalid",
                "official backup database triplet 成员无效",
            )
        if type(member["present"]) is not bool or type(member["size"]) is not int:
            raise OfficialBackupError(
                "triplet_schema_invalid",
                "official backup database triplet 成员无效",
            )
        if member["present"]:
            try:
                validate_sha256(member["sha256"], field=f"{role}.sha256")
            except ValueError as exc:
                raise OfficialBackupError(
                    "triplet_schema_invalid",
                    "official backup database triplet hash 无效",
                ) from exc
            if member["size"] < 0:
                raise OfficialBackupError(
                    "triplet_schema_invalid",
                    "official backup database triplet size 无效",
                )
        elif member != _absent_member():
            raise OfficialBackupError(
                "triplet_schema_invalid",
                "official backup database triplet 缺失状态无效",
            )
    present = [member for member in members.values() if member["present"]]
    if (
        members["database"]["present"] is not True
        or triplet["member_count"] != len(present)
        or triplet["total_bytes"]
        != sum(member["size"] for member in present)
        or triplet["membership_closed"] is not True
        or triplet["source_copy_hash_match"] is not True
    ):
        raise OfficialBackupError(
            "triplet_not_closed",
            "official backup database triplet 不闭合",
        )
    header = report["database_header_analysis"]
    if not isinstance(header, dict) or set(header) != {
        "bytes_read",
        "format_hypothesis",
        "format_verified",
        "historical_profile_status",
        "historical_page_size_candidate",
        "page_layout_candidate",
        "plaintext_sqlite_header_observed",
        "profile_evidence_level",
    }:
        raise OfficialBackupError(
            "format_report_invalid",
            "official Backup.db 格式候选报告无效",
        )
    if (
        header["format_hypothesis"] != FORMAT_HYPOTHESIS
        or header["profile_evidence_level"] != FORMAT_EVIDENCE_LEVEL
        or header["format_verified"] is not False
        or header["historical_profile_status"] != "unknown_not_tested"
        or header["page_layout_candidate"]
        not in {
            "4096_byte_alignment_only",
            "unsupported_or_unknown",
        }
        or type(header["plaintext_sqlite_header_observed"]) is not bool
        or type(header["bytes_read"]) is not int
        or not 0 <= header["bytes_read"] <= HEADER_READ_LIMIT
        or (
            header["historical_page_size_candidate"]
            not in {None, LEGACY_PAGE_SIZE}
        )
    ):
        raise OfficialBackupError(
            "format_report_invalid",
            "official Backup.db 格式候选报告无效",
        )
    _reject_sensitive_output(report)
    return report


def _reject_sensitive_output(value: Any) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            folded = key.casefold()
            if folded in {
                "absolute_path",
                "account",
                "account_id",
                "attachment_name",
                "body",
                "chat_text",
                "filename",
                "relative_path",
                "source_root",
            }:
                raise OfficialBackupError(
                    "sensitive_output",
                    "official backup 输出包含禁止的敏感字段",
                )
            _reject_sensitive_output(item)
        return
    if isinstance(value, list):
        for item in value:
            _reject_sensitive_output(item)
        return
    if not isinstance(value, str):
        return
    folded_value = value.casefold()
    windows_path = bool(re.match(r"^[a-z]:[\\/]", value, re.IGNORECASE))
    if (
        windows_path
        or value.startswith(("\\\\", "/"))
        or "\\" in value
        or any(token in folded_value for token in _FORBIDDEN_STRING_TOKENS)
    ):
        raise OfficialBackupError(
            "sensitive_output",
            "official backup 输出包含敏感路径、账号或正文标识",
        )


def _write_report(staging: Path, report: dict[str, Any]) -> None:
    _reject_sensitive_output(report)
    try:
        write_json(staging / "intake-report.json", report)
    except RealDiscoveryError as exc:
        raise OfficialBackupError(
            "artifact_write_failed",
            "official backup intake report 写入失败",
        ) from exc


def create_official_backup_intake(
    *,
    source_root: Path,
    output_root: Path,
    source_id: str,
    intake_id: str,
    operation_id: str,
    code_commit: str,
    rate_limit_mib_per_second: int = 4,
    process_counter: Callable[[], int] = _count_weixin_processes,
    conflicting_lock_paths: tuple[Path, ...] = (),
    forbidden_output_roots: tuple[Path, ...] = (),
) -> dict[str, Any]:
    source_id = _validate_source_id(source_id)
    intake_id = _validate_intake_id(intake_id)
    operation_id = _validate_operation_id(operation_id)
    code_commit = _validate_code_commit(code_commit)
    if not 1 <= rate_limit_mib_per_second <= 64:
        raise OfficialBackupError(
            "rate_limit_invalid",
            "official backup I/O 限速必须在 1 到 64 MiB/s",
        )
    _require_weixin_stopped(process_counter)
    source = _safe_existing_directory(
        source_root,
        code="source_root_unsafe",
        public_message="official backup source root 不安全",
    )
    output = _safe_output_root(
        output_root,
        source,
        forbidden_roots=forbidden_output_roots,
    )
    staging = output / "staging" / intake_id
    destination = output / "derived" / intake_id
    if os.path.lexists(staging) or os.path.lexists(destination):
        raise OfficialBackupError(
            "intake_id_conflict",
            "official backup intake ID 已存在；拒绝自动重试或覆盖",
        )
    operation = _operation_directory(
        output,
        operation_id=operation_id,
        phase="intake",
        source_id=source_id,
        intake_id=intake_id,
        code_commit=code_commit,
    )
    try:
        with _GlobalOperationLock(), _OperationLock(output):
            for lock_path in conflicting_lock_paths:
                _probe_conflicting_lock(lock_path)
            _require_weixin_stopped(process_counter)
            before = _scan_source(source)
            topology = _topology_summary(before, source_id)
            try:
                staging.mkdir()
                copies = staging / "copies"
                copies.mkdir()
            except OSError as exc:
                raise OfficialBackupError(
                    "staging_create_failed",
                    "official backup staging 无法创建",
                ) from exc
            by_role = _record_map(before)
            triplet: dict[str, dict[str, Any]] = {}
            for role, target_name in _TRIPLET_NAMES.items():
                member = by_role.get(role)
                if member is None:
                    triplet[role] = _absent_member()
                    continue
                triplet[role] = _copy_stable_file(
                    member,
                    copies / target_name,
                    rate_limit_mib_per_second=rate_limit_mib_per_second,
                    process_counter=process_counter,
                )
            _require_weixin_stopped(process_counter)
            after = _scan_source(source)
            if not _same_topology(before, after):
                raise OfficialBackupError(
                    "source_changed_during_copy",
                    "official backup source 在复制窗口内发生变化",
                )
            if _topology_summary(after, source_id) != topology:
                raise OfficialBackupError(
                    "source_changed_during_copy",
                    "official backup source 在复制窗口内发生变化",
                )
            header = _inspect_database_header(
                copies / _TRIPLET_NAMES["database"]
            )
            report = _build_report(
                source_id=source_id,
                intake_id=intake_id,
                topology=topology,
                triplet=triplet,
                header=header,
            )
            _validate_report(
                report,
                expected_source_id=source_id,
                expected_intake_id=intake_id,
            )
            _write_report(staging, report)
        result = {
            "intake_id": intake_id,
            "operation_id": operation_id,
            "published": False,
            "source_id": source_id,
            "staging_ready": True,
        }
        _finish_operation(
            operation,
            state="staged",
            error_code=None,
            stdout_line=(
                f"intake_id={intake_id} source_id={source_id} "
                "staging_ready=true published=false\n"
            ),
        )
        return result
    except OfficialBackupError as exc:
        _finish_operation(
            operation,
            state="failed",
            error_code=exc.code,
            stdout_line="",
        )
        raise
    except Exception as exc:
        _finish_operation(
            operation,
            state="failed",
            error_code="unclassified_intake_failure",
            stdout_line="",
        )
        raise OfficialBackupError(
            "unclassified_intake_failure",
            "official backup intake 未分类失败，已去敏停止",
        ) from exc


def _read_intake_report(staging: Path) -> tuple[dict[str, Any], bytes]:
    path = staging / "intake-report.json"
    try:
        if is_reparse_point(path) or not stat.S_ISREG(path.lstat().st_mode):
            raise OSError("report unsafe")
        raw = path.read_bytes()
        parsed = parse_canonical_json(
            raw,
            code="report_not_canonical",
            public_message="official backup intake report 不是确定性 JSON",
        )
    except (OSError, RealDiscoveryError) as exc:
        raise OfficialBackupError(
            "report_invalid",
            "official backup intake report 无效",
        ) from exc
    if not isinstance(parsed, dict):
        raise OfficialBackupError(
            "report_invalid",
            "official backup intake report 无效",
        )
    return parsed, raw


def _preflight_staging_members(
    staging: Path,
    report: dict[str, Any],
) -> None:
    expected_copies = {
        target_name
        for role, target_name in _TRIPLET_NAMES.items()
        if report["database_triplet"]["members"][role]["present"]
    }
    try:
        root_entries = {
            entry.name: entry
            for entry in os.scandir(staging)
        }
        if set(root_entries) != {"copies", "intake-report.json"}:
            raise OSError("unexpected staging member")
        report_entry = root_entries["intake-report.json"]
        copies_entry = root_entries["copies"]
        if (
            report_entry.is_symlink()
            or not report_entry.is_file(follow_symlinks=False)
            or copies_entry.is_symlink()
            or not copies_entry.is_dir(follow_symlinks=False)
            or is_reparse_point(Path(copies_entry.path))
        ):
            raise OSError("unsafe staging member")
        copy_entries = {
            entry.name: entry
            for entry in os.scandir(Path(copies_entry.path))
        }
        if set(copy_entries) != expected_copies:
            raise OSError("unexpected copy member")
        for entry in copy_entries.values():
            path = Path(entry.path)
            if (
                entry.is_symlink()
                or not entry.is_file(follow_symlinks=False)
                or is_reparse_point(path)
            ):
                raise OSError("unsafe copy member")
    except OSError as exc:
        raise OfficialBackupError(
            "staging_membership_mismatch",
            "official backup staging 存在遗漏、重复或额外成员",
        ) from exc


def _remove_verifier_controls(staging: Path) -> None:
    for name in (
        "COMPLETE",
        "COMPLETE.tmp",
        "manifest.json",
        "manifest.json.tmp",
        "verification-receipt.json",
        "verification-receipt.json.tmp",
    ):
        path = staging / name
        if not os.path.lexists(path):
            continue
        try:
            if is_reparse_point(path) or not stat.S_ISREG(
                path.lstat().st_mode
            ):
                raise OSError("unsafe verifier control")
            path.unlink()
        except OSError as exc:
            raise OfficialBackupError(
                "verifier_control_cleanup_failed",
                "official backup verifier 失败控制文件无法回退",
            ) from exc


def _validate_manifest_members(
    records: dict[str, dict[str, Any]],
    report: dict[str, Any],
) -> None:
    expected = {
        "intake-report.json",
        "verification-receipt.json",
    }
    for role, target_name in _TRIPLET_NAMES.items():
        if report["database_triplet"]["members"][role]["present"]:
            expected.add(f"copies/{target_name}")
    if set(records) != expected:
        raise OfficialBackupError(
            "artifact_membership_mismatch",
            "official backup artifact 存在遗漏、重复或额外成员",
        )
    for role, target_name in _TRIPLET_NAMES.items():
        member = report["database_triplet"]["members"][role]
        if not member["present"]:
            continue
        record = records[f"copies/{target_name}"]
        if (
            record.get("size") != member["size"]
            or record.get("sha256") != member["sha256"]
        ):
            raise OfficialBackupError(
                "artifact_membership_mismatch",
                "official backup artifact 成员与 intake report 不一致",
            )


def _read_staging_manifest_records(
    staging: Path,
) -> dict[str, dict[str, Any]]:
    try:
        manifest = parse_canonical_json(
            (staging / "manifest.json").read_bytes(),
            code="manifest_invalid",
            public_message="official backup intake Manifest 无效",
        )
        files = manifest["files"]
        records = {
            item["path"]: item
            for item in files
            if isinstance(item, dict) and isinstance(item.get("path"), str)
        }
    except (KeyError, OSError, RealDiscoveryError, TypeError) as exc:
        raise OfficialBackupError(
            "manifest_invalid",
            "official backup intake Manifest 无效",
        ) from exc
    if (
        not isinstance(manifest, dict)
        or not isinstance(files, list)
        or len(records) != len(files)
    ):
        raise OfficialBackupError(
            "manifest_invalid",
            "official backup intake Manifest 无效",
        )
    return records


def _verify_source_and_copies(
    *,
    source: Path,
    staging: Path,
    source_id: str,
    report: dict[str, Any],
    process_counter: Callable[[], int],
) -> None:
    _require_weixin_stopped(process_counter)
    before = _scan_source(source)
    observed_topology = _topology_summary(before, source_id)
    if observed_topology != report["topology"]:
        raise OfficialBackupError(
            "source_stability_mismatch",
            "official backup source topology 与 intake report 不一致",
        )
    by_role = _record_map(before)
    for role, target_name in _TRIPLET_NAMES.items():
        expected = report["database_triplet"]["members"][role]
        source_record = by_role.get(role)
        copy_path = staging / "copies" / target_name
        if source_record is None:
            if expected != _absent_member() or os.path.lexists(copy_path):
                raise OfficialBackupError(
                    "triplet_membership_mismatch",
                    "official backup database triplet 成员不一致",
                )
            continue
        if (
            expected["present"] is not True
            or expected["size"] != source_record.size
            or not copy_path.is_file()
            or is_reparse_point(copy_path)
        ):
            raise OfficialBackupError(
                "triplet_membership_mismatch",
                "official backup database triplet 成员不一致",
            )
        source_sha256 = _hash_private_copy(source_record.path)
        copy_sha256 = _hash_private_copy(copy_path)
        if (
            source_sha256 != expected["sha256"]
            or copy_sha256 != expected["sha256"]
        ):
            raise OfficialBackupError(
                "source_copy_hash_mismatch",
                "official backup source 与私有副本 hash 不一致",
            )
    _require_weixin_stopped(process_counter)
    after = _scan_source(source)
    if not _same_topology(before, after):
        raise OfficialBackupError(
            "source_changed_during_verification",
            "official backup source 在 verifier 窗口内发生变化",
        )
    if _topology_summary(after, source_id) != observed_topology:
        raise OfficialBackupError(
            "source_changed_during_verification",
            "official backup source 在 verifier 窗口内发生变化",
        )
    header = _inspect_database_header(
        staging / "copies" / _TRIPLET_NAMES["database"]
    )
    if header != report["database_header_analysis"]:
        raise OfficialBackupError(
            "format_report_mismatch",
            "official Backup.db 格式候选报告不一致",
        )


def verify_and_publish_official_backup_intake(
    *,
    source_root: Path,
    output_root: Path,
    source_id: str,
    intake_id: str,
    operation_id: str,
    code_commit: str,
    process_counter: Callable[[], int] = _count_weixin_processes,
    conflicting_lock_paths: tuple[Path, ...] = (),
    forbidden_output_roots: tuple[Path, ...] = (),
) -> dict[str, Any]:
    source_id = _validate_source_id(source_id)
    intake_id = _validate_intake_id(intake_id)
    operation_id = _validate_operation_id(operation_id)
    code_commit = _validate_code_commit(code_commit)
    _require_weixin_stopped(process_counter)
    source = _safe_existing_directory(
        source_root,
        code="source_root_unsafe",
        public_message="official backup source root 不安全",
    )
    output = _safe_output_root(
        output_root,
        source,
        forbidden_roots=forbidden_output_roots,
    )
    staging = output / "staging" / intake_id
    destination = output / "derived" / intake_id
    if os.path.lexists(destination):
        raise OfficialBackupError(
            "intake_already_published",
            "official backup intake 已发布",
        )
    staging = _safe_existing_directory(
        staging,
        code="staging_invalid",
        public_message="official backup staging 不安全或不存在",
    )
    if os.path.lexists(staging / "COMPLETE"):
        raise OfficialBackupError(
            "staging_complete_forbidden",
            "official backup staging 在 verifier 前不得含 COMPLETE",
        )
    operation = _operation_directory(
        output,
        operation_id=operation_id,
        phase="verify",
        source_id=source_id,
        intake_id=intake_id,
        code_commit=code_commit,
    )
    try:
        with _GlobalOperationLock(), _OperationLock(output):
            for lock_path in conflicting_lock_paths:
                _probe_conflicting_lock(lock_path)
            report, report_bytes = _read_intake_report(staging)
            report = _validate_report(
                report,
                expected_source_id=source_id,
                expected_intake_id=intake_id,
            )
            _preflight_staging_members(staging, report)
            _verify_source_and_copies(
                source=source,
                staging=staging,
                source_id=source_id,
                report=report,
                process_counter=process_counter,
            )
            receipt = {
                "intake_artifact_id": intake_id,
                "intake_report_sha256": hashlib.sha256(
                    report_bytes
                ).hexdigest(),
                "result": "success",
                "schema_version": 1,
                "source_id": source_id,
                "source_stable": True,
                "verifier_code_commit": code_commit,
            }
            _reject_sensitive_output(receipt)
            try:
                write_json(staging / "verification-receipt.json", receipt)
                manifest_sha256 = build_and_verify_staging_manifest(staging)
                _validate_manifest_members(
                    _read_staging_manifest_records(staging),
                    report,
                )
                verify_staging_manifest(
                    staging,
                    expected_manifest_sha256=manifest_sha256,
                )
                publish_staging_directory(
                    staging,
                    destination,
                    manifest_sha256=manifest_sha256,
                )
            except (
                CaptureError,
                OfficialBackupError,
                OSError,
                RealDiscoveryError,
            ) as exc:
                _remove_verifier_controls(staging)
                raise OfficialBackupError(
                    "publication_failed",
                    "official backup verifier 控制或原子发布失败",
                ) from exc
        result = {
            "intake_id": intake_id,
            "manifest_sha256": manifest_sha256,
            "operation_id": operation_id,
            "published": True,
            "source_id": source_id,
            "verifier_result": "success",
        }
        _finish_operation(
            operation,
            state="verified_published",
            error_code=None,
            stdout_line=(
                f"intake_id={intake_id} source_id={source_id} "
                f"manifest_sha256={manifest_sha256} "
                "verifier_result=success published=true\n"
            ),
        )
        return result
    except OfficialBackupError as exc:
        _finish_operation(
            operation,
            state="failed",
            error_code=exc.code,
            stdout_line="",
        )
        raise
    except Exception as exc:
        _finish_operation(
            operation,
            state="failed",
            error_code="unclassified_verifier_failure",
            stdout_line="",
        )
        raise OfficialBackupError(
            "unclassified_verifier_failure",
            "official backup verifier 未分类失败，已去敏停止",
        ) from exc


def verify_published_official_backup_intake(
    artifact: Path,
    *,
    expected_source_id: str,
    expected_intake_id: str,
    expected_manifest_sha256: str,
) -> dict[str, Any]:
    source_id = _validate_source_id(expected_source_id)
    intake_id = _validate_intake_id(expected_intake_id)
    try:
        validate_sha256(
            expected_manifest_sha256,
            field="expected_manifest_sha256",
        )
    except ValueError as exc:
        raise OfficialBackupError(
            "manifest_hash_invalid",
            "official backup 预期 Manifest SHA-256 无效",
        ) from exc
    try:
        root, manifest_sha256, records = verified_artifact(artifact)
        report, _ = read_manifest_bound_canonical_json(
            root / "intake-report.json",
            records["intake-report.json"],
            code="report_invalid",
            public_message="official backup intake report 无效",
        )
        receipt, _ = read_manifest_bound_canonical_json(
            root / "verification-receipt.json",
            records["verification-receipt.json"],
            code="receipt_invalid",
            public_message="official backup verifier receipt 无效",
        )
        _validate_manifest_members(records, report)
        complete = parse_canonical_json(
            (root / "COMPLETE").read_bytes(),
            code="complete_invalid",
            public_message="official backup COMPLETE 无效",
        )
    except (
        KeyError,
        OSError,
        RealDiscoveryError,
    ) as exc:
        raise OfficialBackupError(
            "artifact_invalid",
            "official backup intake artifact 验证失败",
        ) from exc
    if manifest_sha256 != expected_manifest_sha256:
        raise OfficialBackupError(
            "manifest_hash_mismatch",
            "official backup intake Manifest 与预期 hash 不一致",
        )
    report = _validate_report(
        report,
        expected_source_id=source_id,
        expected_intake_id=intake_id,
    )
    if (
        complete
        != {"manifest_sha256": manifest_sha256, "schema_version": 1}
        or not isinstance(receipt, dict)
        or receipt
        != {
            "intake_artifact_id": intake_id,
            "intake_report_sha256": hashlib.sha256(
                canonical_json(report)
            ).hexdigest(),
            "result": "success",
            "schema_version": 1,
            "source_id": source_id,
            "source_stable": True,
            "verifier_code_commit": receipt.get("verifier_code_commit"),
        }
    ):
        raise OfficialBackupError(
            "artifact_binding_invalid",
            "official backup intake artifact 绑定无效",
        )
    try:
        validate_commit(
            receipt["verifier_code_commit"],
            field="verifier_code_commit",
        )
    except ValueError as exc:
        raise OfficialBackupError(
            "artifact_invalid",
            "official backup intake artifact 验证失败",
        ) from exc
    _reject_sensitive_output(receipt)
    return {
        "database_triplet_bytes": report["database_triplet"]["total_bytes"],
        "database_triplet_count": report["database_triplet"]["member_count"],
        "intake_id": intake_id,
        "manifest_sha256": manifest_sha256,
        "media_file_count": report["topology"]["categories"]["media"][
            "file_count"
        ],
        "media_total_bytes": report["topology"]["categories"]["media"][
            "total_bytes"
        ],
        "source_id": source_id,
        "text_file_count": report["topology"]["categories"]["text"][
            "file_count"
        ],
        "text_total_bytes": report["topology"]["categories"]["text"][
            "total_bytes"
        ],
        "verifier_result": "success",
    }

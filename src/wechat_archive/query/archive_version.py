"""Candidate Archive Version and neutral occurrence query boundary."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import stat
import time
from collections import Counter
from collections.abc import Callable, Iterator
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from wechat_archive.analysis.real_artifact import (
    RealDiscoveryError,
    build_and_verify_staging_manifest,
    canonical_json,
    prepare_derived_root,
    publish_staging_directory,
    read_manifest_bound_canonical_json,
    resolve_safe_path,
    validate_commit,
    validate_sha256,
    validate_token,
    verified_artifact,
    verify_canonical_controls,
    verify_staging_manifest,
    write_json,
)
from wechat_archive.capture.manifest import hash_stable_file, is_reparse_point


ARCHIVE_VERSION_CONTRACT = "neutral-occurrence-query-v1"
VERIFIER_VERSION = "neutral-occurrence-archive-version-verifier-v1"
TEXT_INDEX_CONCEPT = "text_payload_candidate"
INDEX_TOKENIZER = "trigram"
MAX_INDEX_TEXT_BYTES = 1_048_576
STATUS_INTERVAL = 10_000
IO_STATUS_INTERVAL = 64 * 1024 * 1024
DEFAULT_IO_RATE_LIMIT_BPS = 4 * 1024 * 1024
PAYLOAD_FILES = {
    "archive-summary.json",
    "query-contract.json",
    "query.sqlite",
}
PUBLIC_QUERY_MODES = {"search", "detail", "context", "cas_refs"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _identifier(prefix: str, value: object) -> str:
    digest = hashlib.sha256(canonical_json(value)).hexdigest()
    return f"{prefix}-{digest[:32]}"


def _archive_version_id(
    authority_id: str,
    authority_manifest_sha256: str,
    contract_id: str,
    contract_manifest_sha256: str,
    code_commit: str,
) -> str:
    return _identifier(
        "archive-version",
        {
            "archive_version_contract": ARCHIVE_VERSION_CONTRACT,
            "authority_id": authority_id,
            "authority_manifest_sha256": authority_manifest_sha256,
            "production_contract_id": contract_id,
            "production_contract_manifest_sha256": (
                contract_manifest_sha256
            ),
            "code_commit": code_commit,
        },
    )


def _sqlite_uri(path: Path) -> str:
    return f"file:{path.as_posix()}?mode=ro&immutable=1"


def _control_only_artifact(
    artifact: Path,
    *,
    expected_manifest_sha256: str | None = None,
    code: str = "archive_version_artifact_control_invalid",
    public_message: str = "WP-21 artifact 控制文件无效",
) -> tuple[Path, str, dict[str, dict[str, Any]]]:
    root = resolve_safe_path(
        artifact,
        code=code,
        public_message=public_message,
    )
    try:
        if not root.is_dir():
            raise OSError("artifact root is not a directory")
        raw = (root / "manifest.json").read_bytes()
    except OSError as exc:
        raise RealDiscoveryError(code, public_message) from exc
    manifest_sha256 = hashlib.sha256(raw).hexdigest()
    if (
        expected_manifest_sha256 is not None
        and manifest_sha256 != expected_manifest_sha256
    ):
        raise RealDiscoveryError(code, public_message)
    verify_canonical_controls(root, manifest_sha256)
    manifest = json.loads(raw)
    files = manifest.get("files") if isinstance(manifest, dict) else None
    if (
        not isinstance(manifest, dict)
        or manifest.get("schema_version") != 1
        or type(manifest.get("file_count")) is not int
        or type(manifest.get("total_size")) is not int
        or not isinstance(files, list)
        or manifest["file_count"] != len(files)
    ):
        raise RealDiscoveryError(code, public_message)
    records: dict[str, dict[str, Any]] = {}
    folded: set[str] = set()
    total_size = 0
    for item in files:
        path = item.get("path") if isinstance(item, dict) else None
        candidate = PurePosixPath(path) if isinstance(path, str) else None
        if (
            not isinstance(item, dict)
            or set(item) != {"path", "size", "mtime_ns", "sha256"}
            or candidate is None
            or candidate.is_absolute()
            or not candidate.parts
            or any(part in {"", ".", ".."} for part in candidate.parts)
            or "\\" in path
            or type(item.get("size")) is not int
            or item["size"] < 0
            or type(item.get("mtime_ns")) is not int
            or item["mtime_ns"] < 0
        ):
            raise RealDiscoveryError(code, public_message)
        try:
            validate_sha256(item.get("sha256"), field="payload_sha256")
        except ValueError as exc:
            raise RealDiscoveryError(code, public_message) from exc
        folded_path = path.casefold()
        if folded_path in folded:
            raise RealDiscoveryError(code, public_message)
        folded.add(folded_path)
        records[path] = item
        total_size += item["size"]
    if total_size != manifest["total_size"]:
        raise RealDiscoveryError(code, public_message)
    return root, manifest_sha256, records


def _copy_manifest_payload(
    source_root: Path,
    relative_path: str,
    record: dict[str, Any],
    destination: Path,
    *,
    rate_limit_bps: int | None,
    progress: Callable[[int, int], None] | None = None,
    sleeper: Callable[[float], None] = time.sleep,
    monotonic: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    if rate_limit_bps is not None and rate_limit_bps <= 0:
        raise ValueError("rate_limit_bps must be positive")
    source = resolve_safe_path(
        source_root / relative_path,
        code="archive_version_payload_path_unsafe",
        public_message="WP-21 payload 路径不安全",
    )
    destination.parent.mkdir(parents=True, exist_ok=True)
    if os.path.lexists(destination):
        raise RealDiscoveryError(
            "archive_version_copy_destination_exists",
            "WP-21 限速复制目标已存在",
        )
    digest = hashlib.sha256()
    copied = 0
    next_status = IO_STATUS_INTERVAL
    started = monotonic()
    try:
        if is_reparse_point(source):
            raise OSError("source is a reparse point")
        with source.open("rb") as input_stream:
            before = os.fstat(input_stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise OSError("source is not a regular file")
            with destination.open("xb") as output_stream:
                while chunk := input_stream.read(1024 * 1024):
                    output_stream.write(chunk)
                    digest.update(chunk)
                    copied += len(chunk)
                    if progress is not None and copied >= next_status:
                        progress(copied, before.st_size)
                        next_status += IO_STATUS_INTERVAL
                    if rate_limit_bps is not None:
                        delay = copied / rate_limit_bps - (
                            monotonic() - started
                        )
                        if delay > 0:
                            sleeper(delay)
                output_stream.flush()
                os.fsync(output_stream.fileno())
            after_handle = os.fstat(input_stream.fileno())
        after_path = source.lstat()
        destination_stat = destination.lstat()
    except OSError as exc:
        try:
            destination.unlink(missing_ok=True)
        except OSError:
            pass
        raise RealDiscoveryError(
            "archive_version_payload_copy_failed",
            "WP-21 限速顺序复制失败",
        ) from exc
    identity = (before.st_size, before.st_mtime_ns, before.st_ino)
    actual_hash = digest.hexdigest()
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
        or copied != record.get("size")
        or before.st_mtime_ns != record.get("mtime_ns")
        or actual_hash != record.get("sha256")
        or not stat.S_ISREG(destination_stat.st_mode)
        or destination_stat.st_size != copied
    ):
        try:
            destination.unlink(missing_ok=True)
        except OSError:
            pass
        raise RealDiscoveryError(
            "archive_version_payload_copy_mismatch",
            "WP-21 限速复制与 Manifest 不一致",
        )
    if progress is not None:
        progress(copied, copied)
    return {
        "path": relative_path,
        "size": copied,
        "mtime_ns": destination_stat.st_mtime_ns,
        "sha256": actual_hash,
    }


def _load_verified_receipt(
    runtime_root: Path,
    *,
    artifact_id: str,
    manifest_sha256: str,
    code: str = "archive_version_authority_not_verified",
    public_message: str = (
        "WP-21 exact Authority Store 缺少成功 verifier receipt"
    ),
) -> None:
    found = False
    for status_path in Path(runtime_root).glob("*/status.json"):
        try:
            status = json.loads(status_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if (
            status.get("artifact_id") == artifact_id
            and status.get("manifest_sha256") == manifest_sha256
            and status.get("state") == "verified"
            and status.get("verifier_conclusion") == "success"
        ):
            found = True
            break
    if not found:
        raise RealDiscoveryError(code, public_message)


def _load_context(
    authority_artifact: Path,
    contract_artifact: Path,
    *,
    expected_authority_manifest_sha256: str,
    authority_runtime_root: Path,
) -> dict[str, Any]:
    authority, authority_manifest, authority_records = _control_only_artifact(
        authority_artifact,
        expected_manifest_sha256=expected_authority_manifest_sha256,
        code="archive_version_authority_binding_invalid",
        public_message="WP-21 Authority Store Manifest 绑定错误",
    )
    if not {"archive.db", "authority-report.json"}.issubset(
        authority_records
    ):
        raise RealDiscoveryError(
            "archive_version_authority_scope_invalid",
            "WP-21 Authority Store 文件范围无效",
        )
    authority_report, _ = read_manifest_bound_canonical_json(
        authority / "authority-report.json",
        authority_records["authority-report.json"],
        code="archive_version_authority_report_invalid",
        public_message="WP-21 Authority Store report 无效",
    )
    if (
        not isinstance(authority_report, dict)
        or authority_report.get("artifact_id") != authority.name
        or authority_report.get("source_object_coverage_complete") is not True
        or authority_report.get("media_cas_coverage_complete") is not True
        or authority_report.get("semantic_interpretation")
        != "neutral_candidates_only"
    ):
        raise RealDiscoveryError(
            "archive_version_authority_report_invalid",
            "WP-21 Authority Store report 绑定无效",
        )
    _load_verified_receipt(
        authority_runtime_root,
        artifact_id=authority.name,
        manifest_sha256=authority_manifest,
    )

    contract, contract_manifest, contract_records = verified_artifact(
        contract_artifact
    )
    if (
        contract.name != authority_report.get("production_contract_id")
        or contract_manifest
        != authority_report.get("production_contract_manifest_sha256")
        or "field-mappings.jsonl" not in contract_records
    ):
        raise RealDiscoveryError(
            "archive_version_contract_binding_invalid",
            "WP-21 Production Contract 绑定错误",
        )
    return {
        "authority": authority,
        "authority_manifest_sha256": authority_manifest,
        "authority_records": authority_records,
        "authority_report": authority_report,
        "contract": contract,
        "contract_manifest_sha256": contract_manifest,
        "contract_records": contract_records,
    }


def _field_map(context: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    record = context["contract_records"]["field-mappings.jsonl"]
    path = resolve_safe_path(
        context["contract"] / "field-mappings.jsonl",
        code="archive_version_field_mapping_unsafe",
        public_message="WP-21 field mapping 路径不安全",
    )
    try:
        raw = path.read_bytes()
        metadata = path.stat()
    except OSError as exc:
        raise RealDiscoveryError(
            "archive_version_field_mapping_invalid",
            "WP-21 field mapping 无法读取",
        ) from exc
    if (
        len(raw) != record.get("size")
        or metadata.st_mtime_ns != record.get("mtime_ns")
        or hashlib.sha256(raw).hexdigest() != record.get("sha256")
    ):
        raise RealDiscoveryError(
            "archive_version_field_mapping_invalid",
            "WP-21 field mapping 与 Manifest 不一致",
        )
    result: dict[str, list[dict[str, Any]]] = {}
    for line in raw.splitlines():
        try:
            row = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RealDiscoveryError(
                "archive_version_field_mapping_invalid",
                "WP-21 field mapping JSONL 无效",
            ) from exc
        if (
            not isinstance(row, dict)
            or canonical_json(row) != line
            or not isinstance(row.get("table_selector"), str)
            or not isinstance(row.get("field_selector"), str)
            or not isinstance(row.get("ordinal"), int)
            or not isinstance(row.get("neutral_concept"), str)
        ):
            raise RealDiscoveryError(
                "archive_version_field_mapping_invalid",
                "WP-21 field mapping 记录无效",
            )
        result.setdefault(row["table_selector"], []).append(row)
    for rows in result.values():
        rows.sort(key=lambda item: item["ordinal"])
        if [row["ordinal"] for row in rows] != list(range(len(rows))):
            raise RealDiscoveryError(
                "archive_version_field_mapping_invalid",
                "WP-21 field mapping ordinal 不闭合",
            )
    return result


def _create_query_database(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA foreign_keys=OFF")
    connection.execute("PRAGMA journal_mode=OFF")
    connection.execute("PRAGMA synchronous=OFF")
    connection.execute("PRAGMA temp_store=MEMORY")
    connection.execute("PRAGMA cache_size=-262144")
    connection.execute("PRAGMA locking_mode=EXCLUSIVE")
    connection.executescript(
        """
        CREATE TABLE metadata(
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE members(
            source_sequence INTEGER PRIMARY KEY,
            occurrence_id TEXT NOT NULL,
            outcome TEXT NOT NULL,
            object_class TEXT NOT NULL,
            scope_unit_id TEXT NOT NULL,
            source_locator_sha256 TEXT NOT NULL,
            payload_sha256 TEXT
        );
        CREATE TABLE text_values(
            text_id INTEGER PRIMARY KEY,
            occurrence_id TEXT NOT NULL REFERENCES members(occurrence_id),
            field_selector TEXT NOT NULL,
            value_ordinal INTEGER NOT NULL,
            text_value TEXT NOT NULL
        );
        """
    )
    connection.execute("BEGIN IMMEDIATE")
    return connection


def _finalize_query_database(connection: sqlite3.Connection) -> None:
    connection.commit()
    connection.executescript(
        """
        CREATE UNIQUE INDEX members_occurrence_unique
        ON members(occurrence_id);
        CREATE INDEX members_scope_sequence
        ON members(scope_unit_id, source_sequence);
        CREATE UNIQUE INDEX text_values_identity_unique
        ON text_values(occurrence_id, field_selector, value_ordinal);
        CREATE INDEX text_values_occurrence
        ON text_values(occurrence_id, value_ordinal);
        CREATE VIRTUAL TABLE text_fts USING fts5(
            text_value,
            content='text_values',
            content_rowid='text_id',
            tokenize='trigram'
        );
        """
    )
    connection.execute("INSERT INTO text_fts(text_fts) VALUES('rebuild')")
    connection.commit()
    connection.execute("PRAGMA locking_mode=NORMAL")
    connection.execute("PRAGMA journal_mode=DELETE")
    connection.execute("PRAGMA synchronous=FULL")
    connection.execute("PRAGMA foreign_keys=ON")


def _decode_payload(raw: str | None) -> list[Any]:
    if raw is None:
        return []
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RealDiscoveryError(
            "archive_version_payload_invalid",
            "WP-21 Authority payload 无效",
        ) from exc
    if (
        not isinstance(payload, dict)
        or payload.get("schema_version") != 1
        or not isinstance(payload.get("values"), list)
    ):
        raise RealDiscoveryError(
            "archive_version_payload_invalid",
            "WP-21 Authority payload 结构无效",
        )
    return payload["values"]


def _iter_authority_rows(
    connection: sqlite3.Connection,
) -> Iterator[tuple[Any, ...]]:
    yield from connection.execute(
        """
        SELECT rowid, occurrence_id, outcome, object_class, scope_unit_id,
               source_locator_sha256, payload_sha256, payload_json
        FROM source_occurrences
        ORDER BY rowid
        """
    )


def _write_status(
    path: Path,
    *,
    operation_id: str,
    state: str,
    phase: str,
    authority_id: str,
    authority_manifest_sha256: str,
    code_commit: str,
    started_at: str,
    completed_members: int,
    completed_text_values: int,
    artifact_id: str | None,
    manifest_sha256: str | None,
    error_code: str | None,
    io_bytes_completed: int = 0,
    io_bytes_total: int = 0,
    io_rate_limit_bps: int | None = None,
    scratch_removed: bool = False,
) -> None:
    write_json(
        path,
        {
            "schema_version": 1,
            "operation_id": operation_id,
            "state": state,
            "phase": phase,
            "pid": os.getpid(),
            "started_at": started_at,
            "updated_at": _now(),
            "authority_id": authority_id,
            "authority_manifest_sha256": authority_manifest_sha256,
            "code_commit": code_commit,
            "completed_members": completed_members,
            "completed_text_values": completed_text_values,
            "io_bytes_completed": io_bytes_completed,
            "io_bytes_total": io_bytes_total,
            "io_rate_limit_bps": io_rate_limit_bps,
            "resource_isolation": (
                "rate_limited_sequential_io_local_bulk_build"
            ),
            "scratch_removed": scratch_removed,
            "artifact_id": artifact_id,
            "manifest_sha256": manifest_sha256,
            "error_code": error_code,
            "stdout_log": "stdout.log",
            "stderr_log": "stderr.log",
        },
    )


class _OperationLock:
    def __init__(self, path: Path):
        self.path = path
        self.stream: Any = None

    def __enter__(self) -> "_OperationLock":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.stream = self.path.open("a+b")
        self.stream.seek(0)
        if not self.stream.read(1):
            self.stream.write(b"\0")
            self.stream.flush()
        self.stream.seek(0)
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(self.stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:  # pragma: no cover
                import fcntl

                fcntl.flock(
                    self.stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB
                )
        except OSError as exc:
            self.stream.close()
            self.stream = None
            raise RealDiscoveryError(
                "archive_version_already_running",
                "检测到另一个真实 WP-21 Archive Version operation",
            ) from exc
        return self

    def __exit__(self, *_args: object) -> None:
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


def build_archive_version(
    authority_artifact: Path,
    contract_artifact: Path,
    *,
    expected_authority_manifest_sha256: str,
    authority_runtime_root: Path,
    archive_versions_root: Path,
    staging_root: Path,
    local_scratch_root: Path,
    runtime_root: Path,
    code_commit: str,
    operation_id: str,
    io_rate_limit_bps: int | None = DEFAULT_IO_RATE_LIMIT_BPS,
    require_separate_volume: bool = True,
    clock: Callable[[], str] = _now,
    fail_after_members: int | None = None,
) -> Path:
    try:
        validate_token(operation_id, field="operation_id")
        validate_commit(code_commit, field="code_commit")
        validate_sha256(
            expected_authority_manifest_sha256,
            field="expected_authority_manifest_sha256",
        )
    except ValueError as exc:
        raise RealDiscoveryError(
            "archive_version_operation_binding_invalid",
            "WP-21 operation ID、commit 或 Manifest 无效",
        ) from exc
    authority_path = resolve_safe_path(
        authority_artifact,
        code="archive_version_authority_unsafe",
        public_message="WP-21 Authority Store 路径不安全",
    )
    contract_path = resolve_safe_path(
        contract_artifact,
        code="archive_version_contract_unsafe",
        public_message="WP-21 Production Contract 路径不安全",
    )
    runtime = Path(runtime_root)
    runtime.mkdir(parents=True, exist_ok=True)
    runtime = resolve_safe_path(
        runtime,
        code="archive_version_runtime_unsafe",
        public_message="WP-21 runtime 路径不安全",
    )
    operation_runtime = runtime / operation_id
    operation_runtime.mkdir(exist_ok=True)
    operation_runtime = resolve_safe_path(
        operation_runtime,
        code="archive_version_runtime_unsafe",
        public_message="WP-21 operation runtime 路径不安全",
    )
    for name in ("stdout.log", "stderr.log"):
        (operation_runtime / name).touch(exist_ok=True)
    status_path = operation_runtime / "status.json"
    started_at = clock()
    completed_members = 0
    completed_text_values = 0
    io_bytes_completed = 0
    io_bytes_total = 0
    local_operation: Path | None = None
    staging: Path | None = None
    local_operation_created = False
    staging_created = False
    with _OperationLock(runtime / "archive-version.lock"):
        _write_status(
            status_path,
            operation_id=operation_id,
            state="running",
            phase="binding",
            authority_id=authority_path.name,
            authority_manifest_sha256=expected_authority_manifest_sha256,
            code_commit=code_commit,
            started_at=started_at,
            completed_members=0,
            completed_text_values=0,
            artifact_id=None,
            manifest_sha256=None,
            error_code=None,
        )
        try:
            context = _load_context(
                authority_path,
                contract_path,
                expected_authority_manifest_sha256=(
                    expected_authority_manifest_sha256
                ),
                authority_runtime_root=authority_runtime_root,
            )
            field_map = _field_map(context)
            archive_record = context["authority_records"].get("archive.db")
            if not isinstance(archive_record, dict):
                raise RealDiscoveryError(
                    "archive_version_authority_scope_invalid",
                    "WP-21 Authority Store 缺少 archive.db",
                )
            version_id = _archive_version_id(
                authority_path.name,
                context["authority_manifest_sha256"],
                contract_path.name,
                context["contract_manifest_sha256"],
                code_commit,
            )
            derived = prepare_derived_root(
                archive_versions_root,
                forbidden_roots=(authority_path, contract_path),
            )
            staging_parent = prepare_derived_root(
                staging_root,
                forbidden_roots=(authority_path, contract_path, derived),
            )
            scratch_parent = prepare_derived_root(
                local_scratch_root,
                forbidden_roots=(
                    authority_path,
                    contract_path,
                    derived,
                    staging_parent,
                ),
            )
            if (
                require_separate_volume
                and os.name == "nt"
                and authority_path.drive
                and scratch_parent.drive
                and authority_path.drive.casefold()
                == scratch_parent.drive.casefold()
            ):
                raise RealDiscoveryError(
                    "archive_version_scratch_volume_not_isolated",
                    "WP-21 本地 scratch 必须与 Authority Store 分盘",
                )
            staging = staging_parent / operation_id
            if os.path.lexists(staging):
                raise RealDiscoveryError(
                    "archive_version_staging_exists",
                    "WP-21 operation staging 已存在",
                )
            destination = derived / version_id
            if os.path.lexists(destination):
                raise RealDiscoveryError(
                    "archive_version_already_exists",
                    "相同 exact binding 的 WP-21 Archive Version 已存在",
                )
            local_operation = scratch_parent / operation_id
            if os.path.lexists(local_operation):
                raise RealDiscoveryError(
                    "archive_version_scratch_exists",
                    "WP-21 operation 本地 scratch 已存在",
                )
            local_source = local_operation / "source"
            local_candidate = local_operation / "candidate"
            local_source.mkdir(parents=True)
            local_operation_created = True
            local_candidate.mkdir()

            def source_copy_progress(completed: int, total: int) -> None:
                nonlocal io_bytes_completed, io_bytes_total
                io_bytes_completed = completed
                io_bytes_total = total
                _write_status(
                    status_path,
                    operation_id=operation_id,
                    state="running",
                    phase="source_copy",
                    authority_id=authority_path.name,
                    authority_manifest_sha256=(
                        context["authority_manifest_sha256"]
                    ),
                    code_commit=code_commit,
                    started_at=started_at,
                    completed_members=completed_members,
                    completed_text_values=completed_text_values,
                    artifact_id=version_id,
                    manifest_sha256=None,
                    error_code=None,
                    io_bytes_completed=completed,
                    io_bytes_total=total,
                    io_rate_limit_bps=io_rate_limit_bps,
                )

            local_authority_db = local_source / "archive.db"
            _copy_manifest_payload(
                authority_path,
                "archive.db",
                archive_record,
                local_authority_db,
                rate_limit_bps=io_rate_limit_bps,
                progress=source_copy_progress,
            )
            query_db = local_candidate / "query.sqlite"
            query = _create_query_database(query_db)
            authority = sqlite3.connect(
                _sqlite_uri(local_authority_db), uri=True
            )
            authority.execute("PRAGMA query_only=ON")
            outcome_counts: Counter[str] = Counter()
            object_counts: Counter[str] = Counter()
            deferred_counts: Counter[str] = Counter()
            membership_digest = hashlib.sha256()
            text_digest = hashlib.sha256()
            try:
                query.executemany(
                    "INSERT INTO metadata(key,value) VALUES(?,?)",
                    (
                        ("archive_version_id", version_id),
                        ("authority_id", authority_path.name),
                        (
                            "authority_manifest_sha256",
                            context["authority_manifest_sha256"],
                        ),
                        ("production_contract_id", contract_path.name),
                        (
                            "production_contract_manifest_sha256",
                            context["contract_manifest_sha256"],
                        ),
                        ("archive_version_contract", ARCHIVE_VERSION_CONTRACT),
                        ("code_commit", code_commit),
                    ),
                )
                for source_row in _iter_authority_rows(authority):
                    (
                        source_sequence,
                        occurrence_id,
                        outcome,
                        object_class,
                        scope_unit_id,
                        locator_sha256,
                        payload_sha256,
                        payload_json,
                    ) = source_row
                    member = {
                        "source_sequence": source_sequence,
                        "occurrence_id": occurrence_id,
                        "outcome": outcome,
                        "object_class": object_class,
                        "scope_unit_id": scope_unit_id,
                        "source_locator_sha256": locator_sha256,
                        "payload_sha256": payload_sha256,
                    }
                    membership_digest.update(canonical_json(member))
                    membership_digest.update(b"\n")
                    query.execute(
                        """
                        INSERT INTO members(
                            source_sequence, occurrence_id, outcome,
                            object_class, scope_unit_id,
                            source_locator_sha256, payload_sha256
                        ) VALUES(?,?,?,?,?,?,?)
                        """,
                        (
                            source_sequence,
                            occurrence_id,
                            outcome,
                            object_class,
                            scope_unit_id,
                            locator_sha256,
                            payload_sha256,
                        ),
                    )
                    outcome_counts[outcome] += 1
                    object_counts[object_class] += 1
                    values = _decode_payload(payload_json)
                    mappings = field_map.get(scope_unit_id, [])
                    if values and len(values) != len(mappings):
                        raise RealDiscoveryError(
                            "archive_version_payload_mapping_mismatch",
                            "WP-21 payload 与 field mapping 不一致",
                        )
                    for mapping, encoded in zip(
                        mappings, values, strict=True
                    ):
                        if (
                            mapping["neutral_concept"] != TEXT_INDEX_CONCEPT
                            or not isinstance(encoded, list)
                            or len(encoded) != 2
                            or encoded[0] != "text_utf8_v1"
                            or not isinstance(encoded[1], str)
                        ):
                            continue
                        text = encoded[1]
                        text_bytes = text.encode("utf-8")
                        if b"\0" in text_bytes:
                            deferred_counts["embedded_nul"] += 1
                            continue
                        if len(text_bytes) > MAX_INDEX_TEXT_BYTES:
                            deferred_counts["oversized"] += 1
                            continue
                        query.execute(
                            """
                            INSERT INTO text_values(
                                occurrence_id, field_selector,
                                value_ordinal, text_value
                            ) VALUES(?,?,?,?)
                            """,
                            (
                                occurrence_id,
                                mapping["field_selector"],
                                mapping["ordinal"],
                                text,
                            ),
                        )
                        completed_text_values += 1
                        text_digest.update(
                            canonical_json(
                                {
                                    "occurrence_id": occurrence_id,
                                    "field_selector": mapping[
                                        "field_selector"
                                    ],
                                    "value_ordinal": mapping["ordinal"],
                                    "text_sha256": hashlib.sha256(
                                        text_bytes
                                    ).hexdigest(),
                                }
                            )
                        )
                        text_digest.update(b"\n")
                    completed_members += 1
                    if (
                        fail_after_members is not None
                        and completed_members >= fail_after_members
                    ):
                        raise RealDiscoveryError(
                            "archive_version_injected_failure",
                            "WP-21 合成故障已触发",
                        )
                    if completed_members % STATUS_INTERVAL == 0:
                        _write_status(
                            status_path,
                            operation_id=operation_id,
                            state="running",
                            phase="membership",
                            authority_id=authority_path.name,
                            authority_manifest_sha256=(
                                context["authority_manifest_sha256"]
                            ),
                            code_commit=code_commit,
                            started_at=started_at,
                            completed_members=completed_members,
                            completed_text_values=completed_text_values,
                            artifact_id=version_id,
                            manifest_sha256=None,
                            error_code=None,
                            io_rate_limit_bps=io_rate_limit_bps,
                        )
                _write_status(
                    status_path,
                    operation_id=operation_id,
                    state="running",
                    phase="fts_build",
                    authority_id=authority_path.name,
                    authority_manifest_sha256=(
                        context["authority_manifest_sha256"]
                    ),
                    code_commit=code_commit,
                    started_at=started_at,
                    completed_members=completed_members,
                    completed_text_values=completed_text_values,
                    artifact_id=version_id,
                    manifest_sha256=None,
                    error_code=None,
                    io_rate_limit_bps=io_rate_limit_bps,
                )
                _finalize_query_database(query)
                query.execute(
                    "INSERT INTO text_fts(text_fts,rank) "
                    "VALUES('integrity-check',1)"
                )
                query.commit()
                integrity = query.execute(
                    "PRAGMA integrity_check"
                ).fetchone()[0]
                foreign_keys = list(query.execute("PRAGMA foreign_key_check"))
                fts_count = int(
                    query.execute("SELECT count(*) FROM text_fts").fetchone()[0]
                )
                if (
                    integrity != "ok"
                    or foreign_keys
                    or fts_count != completed_text_values
                ):
                    raise RealDiscoveryError(
                        "archive_version_query_integrity_failed",
                        "WP-21 query index 完整性检查失败",
                    )
            finally:
                authority.close()
                query.close()

            expected_members = context["authority_report"].get(
                "expected_count"
            )
            if (
                not isinstance(expected_members, int)
                or completed_members != expected_members
            ):
                raise RealDiscoveryError(
                    "archive_version_membership_count_mismatch",
                    "WP-21 Authority membership 分母不闭合",
                )
            query_bytes = query_db.stat().st_size
            summary = {
                "schema_version": 1,
                "artifact_kind": "candidate_archive_version",
                "artifact_id": version_id,
                "archive_version_contract": ARCHIVE_VERSION_CONTRACT,
                "verifier_version": VERIFIER_VERSION,
                "code_commit": code_commit,
                "operation_id": operation_id,
                "created_at": clock(),
                "authority_id": authority_path.name,
                "authority_manifest_sha256": context[
                    "authority_manifest_sha256"
                ],
                "production_contract_id": contract_path.name,
                "production_contract_manifest_sha256": context[
                    "contract_manifest_sha256"
                ],
                "member_count": completed_members,
                "membership_sha256": membership_digest.hexdigest(),
                "outcome_counts": dict(sorted(outcome_counts.items())),
                "object_class_counts": dict(sorted(object_counts.items())),
                "indexed_text_value_count": completed_text_values,
                "indexed_text_membership_sha256": text_digest.hexdigest(),
                "text_index_deferred_counts": dict(
                    sorted(deferred_counts.items())
                ),
                "query_database_bytes": query_bytes,
                "text_index_tokenizer": INDEX_TOKENIZER,
                "semantic_interpretation": "neutral_candidates_only",
                "business_message_mapping_complete": False,
                "conversation_context_complete": False,
                "active_version": False,
                "resource_isolation": (
                    "rate_limited_sequential_io_local_bulk_build"
                ),
                "io_rate_limit_bps": io_rate_limit_bps,
                "indexes_built_after_membership": True,
                "fts_built_after_membership": True,
            }
            contract = {
                "schema_version": 1,
                "artifact_kind": "candidate_archive_version_contract",
                "archive_version_contract": ARCHIVE_VERSION_CONTRACT,
                "artifact_id": version_id,
                "authority_id": authority_path.name,
                "authority_manifest_sha256": context[
                    "authority_manifest_sha256"
                ],
                "production_contract_id": contract_path.name,
                "production_contract_manifest_sha256": context[
                    "contract_manifest_sha256"
                ],
                "membership_scope": "all_exact_authority_occurrences",
                "text_index_concept": TEXT_INDEX_CONCEPT,
                "text_index_tokenizer": INDEX_TOKENIZER,
                "max_index_text_bytes": MAX_INDEX_TEXT_BYTES,
                "query_modes": sorted(PUBLIC_QUERY_MODES),
                "context_semantics": "same_source_scope_import_order_only",
                "semantic_interpretation": "neutral_candidates_only",
                "active_version": False,
                "resource_isolation": (
                    "rate_limited_sequential_io_local_bulk_build"
                ),
            }
            write_json(local_candidate / "query-contract.json", contract)
            write_json(local_candidate / "archive-summary.json", summary)
            local_manifest_sha256 = build_and_verify_staging_manifest(
                local_candidate
            )
            verify_staging_manifest(
                local_candidate,
                expected_manifest_sha256=local_manifest_sha256,
            )
            local_manifest = json.loads(
                (local_candidate / "manifest.json").read_bytes()
            )
            local_records = {
                item["path"]: item for item in local_manifest["files"]
            }
            staging.mkdir()
            staging_created = True
            published_records: list[dict[str, Any]] = []
            publish_total = sum(
                local_records[name]["size"] for name in PAYLOAD_FILES
            )
            publish_completed = 0
            for name in sorted(PAYLOAD_FILES, key=str.casefold):
                base_completed = publish_completed

                def publish_progress(
                    completed: int,
                    _total: int,
                    *,
                    base: int = base_completed,
                ) -> None:
                    _write_status(
                        status_path,
                        operation_id=operation_id,
                        state="running",
                        phase="publish_copy",
                        authority_id=authority_path.name,
                        authority_manifest_sha256=(
                            context["authority_manifest_sha256"]
                        ),
                        code_commit=code_commit,
                        started_at=started_at,
                        completed_members=completed_members,
                        completed_text_values=completed_text_values,
                        artifact_id=version_id,
                        manifest_sha256=None,
                        error_code=None,
                        io_bytes_completed=base + completed,
                        io_bytes_total=publish_total,
                        io_rate_limit_bps=io_rate_limit_bps,
                    )

                published_records.append(
                    _copy_manifest_payload(
                        local_candidate,
                        name,
                        local_records[name],
                        staging / name,
                        rate_limit_bps=io_rate_limit_bps,
                        progress=publish_progress,
                    )
                )
                publish_completed += local_records[name]["size"]
            published_records.sort(key=lambda item: item["path"].casefold())
            published_manifest = {
                "schema_version": 1,
                "file_count": len(published_records),
                "total_size": sum(
                    item["size"] for item in published_records
                ),
                "files": published_records,
            }
            manifest_bytes = write_json(
                staging / "manifest.json",
                published_manifest,
            )
            manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
            published = publish_staging_directory(
                staging,
                destination,
                manifest_sha256=manifest_sha256,
            )
            _write_status(
                status_path,
                operation_id=operation_id,
                state="published_pending_independent_verifier",
                phase="published",
                authority_id=authority_path.name,
                authority_manifest_sha256=context[
                    "authority_manifest_sha256"
                ],
                code_commit=code_commit,
                started_at=started_at,
                completed_members=completed_members,
                completed_text_values=completed_text_values,
                artifact_id=version_id,
                manifest_sha256=manifest_sha256,
                error_code=None,
                io_bytes_completed=publish_total,
                io_bytes_total=publish_total,
                io_rate_limit_bps=io_rate_limit_bps,
            )
            return published
        except Exception as exc:
            cleanup_failed = False
            cleanup_targets = (
                staging if staging_created else None,
                local_operation if local_operation_created else None,
            )
            for cleanup_target in cleanup_targets:
                if (
                    cleanup_target is None
                    or not os.path.lexists(cleanup_target)
                ):
                    continue
                try:
                    shutil.rmtree(cleanup_target)
                except OSError:
                    cleanup_failed = True
            _write_status(
                status_path,
                operation_id=operation_id,
                state="failed",
                phase="failed",
                authority_id=authority_path.name,
                authority_manifest_sha256=(
                    expected_authority_manifest_sha256
                ),
                code_commit=code_commit,
                started_at=started_at,
                completed_members=completed_members,
                completed_text_values=completed_text_values,
                artifact_id=None,
                manifest_sha256=None,
                error_code=(
                    "archive_version_failure_cleanup_failed"
                    if cleanup_failed
                    else str(
                        getattr(exc, "code", "unclassified_error")
                    )
                ),
                io_bytes_completed=io_bytes_completed,
                io_bytes_total=io_bytes_total,
                io_rate_limit_bps=io_rate_limit_bps,
                scratch_removed=not cleanup_failed,
            )
            raise


def _read_summary(
    artifact: Path,
) -> tuple[Path, str, dict[str, dict[str, Any]], dict[str, Any]]:
    root, manifest_sha256, records = _control_only_artifact(
        artifact,
        code="archive_version_artifact_control_invalid",
        public_message="WP-21 Archive Version 控制文件无效",
    )
    if set(records) != PAYLOAD_FILES:
        raise RealDiscoveryError(
            "archive_version_artifact_scope_invalid",
            "WP-21 Archive Version 文件范围无效",
        )
    summary, _ = read_manifest_bound_canonical_json(
        root / "archive-summary.json",
        records["archive-summary.json"],
        code="archive_version_summary_invalid",
        public_message="WP-21 Archive Version summary 无效",
    )
    if (
        not isinstance(summary, dict)
        or summary.get("artifact_id") != root.name
        or summary.get("archive_version_contract")
        != ARCHIVE_VERSION_CONTRACT
        or summary.get("verifier_version") != VERIFIER_VERSION
        or summary.get("semantic_interpretation")
        != "neutral_candidates_only"
        or summary.get("active_version") is not False
        or summary.get("resource_isolation")
        != "rate_limited_sequential_io_local_bulk_build"
        or summary.get("indexes_built_after_membership") is not True
        or summary.get("fts_built_after_membership") is not True
    ):
        raise RealDiscoveryError(
            "archive_version_summary_invalid",
            "WP-21 Archive Version summary 绑定无效",
        )
    query_contract, _ = read_manifest_bound_canonical_json(
        root / "query-contract.json",
        records["query-contract.json"],
        code="archive_version_query_contract_invalid",
        public_message="WP-21 Archive Version query contract 无效",
    )
    if (
        not isinstance(query_contract, dict)
        or query_contract.get("artifact_id") != root.name
        or query_contract.get("archive_version_contract")
        != ARCHIVE_VERSION_CONTRACT
        or query_contract.get("authority_id")
        != summary.get("authority_id")
        or query_contract.get("authority_manifest_sha256")
        != summary.get("authority_manifest_sha256")
        or query_contract.get("production_contract_id")
        != summary.get("production_contract_id")
        or query_contract.get("production_contract_manifest_sha256")
        != summary.get("production_contract_manifest_sha256")
        or query_contract.get("query_modes") != sorted(PUBLIC_QUERY_MODES)
        or query_contract.get("membership_scope")
        != "all_exact_authority_occurrences"
        or query_contract.get("text_index_concept") != TEXT_INDEX_CONCEPT
        or query_contract.get("text_index_tokenizer") != INDEX_TOKENIZER
        or query_contract.get("max_index_text_bytes")
        != MAX_INDEX_TEXT_BYTES
        or query_contract.get("context_semantics")
        != "same_source_scope_import_order_only"
        or query_contract.get("active_version") is not False
        or query_contract.get("resource_isolation")
        != "rate_limited_sequential_io_local_bulk_build"
    ):
        raise RealDiscoveryError(
            "archive_version_query_contract_invalid",
            "WP-21 Archive Version query contract 绑定无效",
        )
    return root, manifest_sha256, records, summary


def archive_version_bindings(artifact: Path) -> dict[str, str]:
    """Return exact source identifiers after verifying artifact controls."""
    root, manifest_sha256, _records, summary = _read_summary(artifact)
    return {
        "archive_version_id": root.name,
        "archive_version_manifest_sha256": manifest_sha256,
        "authority_id": summary["authority_id"],
        "authority_manifest_sha256": summary[
            "authority_manifest_sha256"
        ],
        "production_contract_id": summary["production_contract_id"],
        "production_contract_manifest_sha256": summary[
            "production_contract_manifest_sha256"
        ],
    }


def verify_archive_version(
    artifact: Path,
    authority_artifact: Path,
    contract_artifact: Path,
    *,
    local_scratch_root: Path,
    io_rate_limit_bps: int | None = DEFAULT_IO_RATE_LIMIT_BPS,
) -> dict[str, Any]:
    root, manifest_sha256, records, summary = _read_summary(artifact)
    authority, authority_manifest, authority_records = _control_only_artifact(
        authority_artifact,
        expected_manifest_sha256=summary["authority_manifest_sha256"],
        code="archive_version_source_binding_invalid",
        public_message="WP-21 Archive Version 来源绑定无效",
    )
    contract, contract_manifest, contract_records = verified_artifact(
        contract_artifact
    )
    if (
        summary["authority_id"] != authority.name
        or summary["authority_manifest_sha256"] != authority_manifest
        or summary["production_contract_id"] != contract.name
        or summary["production_contract_manifest_sha256"]
        != contract_manifest
        or summary["query_database_bytes"] != records["query.sqlite"]["size"]
    ):
        raise RealDiscoveryError(
            "archive_version_source_binding_invalid",
            "WP-21 Archive Version 来源绑定无效",
        )
    expected_id = _archive_version_id(
        authority.name,
        authority_manifest,
        contract.name,
        contract_manifest,
        summary["code_commit"],
    )
    if expected_id != root.name:
        raise RealDiscoveryError(
            "archive_version_identity_invalid",
            "WP-21 Archive Version ID 绑定无效",
        )
    scratch_parent = prepare_derived_root(
        local_scratch_root,
        forbidden_roots=(root, authority, contract),
    )
    operation_scratch = resolve_safe_path(
        scratch_parent / summary["operation_id"],
        code="archive_version_verifier_scratch_unsafe",
        public_message="WP-21 verifier scratch 路径无效",
    )
    local_authority_db = operation_scratch / "source" / "archive.db"
    authority_record = authority_records.get("archive.db")
    if not isinstance(authority_record, dict):
        raise RealDiscoveryError(
            "archive_version_source_binding_invalid",
            "WP-21 Archive Version 来源绑定无效",
        )
    if not local_authority_db.exists():
        local_authority_db.parent.mkdir(parents=True, exist_ok=True)
        _copy_manifest_payload(
            authority,
            "archive.db",
            authority_record,
            local_authority_db,
            rate_limit_bps=io_rate_limit_bps,
        )
    else:
        try:
            local_record = hash_stable_file(local_authority_db)
        except Exception as exc:
            raise RealDiscoveryError(
                "archive_version_source_binding_invalid",
                "WP-21 Archive Version 来源绑定无效",
            ) from exc
        if (
            local_record["size"] != authority_record["size"]
            or local_record["sha256"] != authority_record["sha256"]
        ):
            raise RealDiscoveryError(
                "archive_version_source_binding_invalid",
                "WP-21 Archive Version 来源绑定无效",
            )
    verifier_scratch = operation_scratch / "verifier"
    if os.path.lexists(verifier_scratch):
        raise RealDiscoveryError(
            "archive_version_verifier_scratch_exists",
            "WP-21 verifier scratch 已存在",
        )
    verifier_scratch.mkdir()
    local_query_db = verifier_scratch / "query.sqlite"
    try:
        _copy_manifest_payload(
            root,
            "query.sqlite",
            records["query.sqlite"],
            local_query_db,
            rate_limit_bps=io_rate_limit_bps,
        )
        fields = _field_map(
            {
                "contract": contract,
                "contract_records": contract_records,
            }
        )
    except Exception:
        shutil.rmtree(verifier_scratch, ignore_errors=True)
        raise
    query = sqlite3.connect(_sqlite_uri(local_query_db), uri=True)
    source = sqlite3.connect(
        _sqlite_uri(local_authority_db), uri=True
    )
    query.execute("PRAGMA query_only=ON")
    source.execute("PRAGMA query_only=ON")
    membership_digest = hashlib.sha256()
    text_digest = hashlib.sha256()
    member_count = 0
    text_count = 0
    deferred: Counter[str] = Counter()
    outcomes: Counter[str] = Counter()
    object_classes: Counter[str] = Counter()
    try:
        integrity = query.execute("PRAGMA integrity_check").fetchone()[0]
        foreign_keys = list(query.execute("PRAGMA foreign_key_check"))
        if integrity != "ok" or foreign_keys:
            raise RealDiscoveryError(
                "archive_version_query_integrity_failed",
                "WP-21 query index 完整性检查失败",
            )
        metadata = dict(query.execute("SELECT key,value FROM metadata"))
        if metadata != {
            "archive_version_id": root.name,
            "authority_id": authority.name,
            "authority_manifest_sha256": authority_manifest,
            "production_contract_id": contract.name,
            "production_contract_manifest_sha256": contract_manifest,
            "archive_version_contract": ARCHIVE_VERSION_CONTRACT,
            "code_commit": summary["code_commit"],
        }:
            raise RealDiscoveryError(
                "archive_version_metadata_mismatch",
                "WP-21 Archive Version metadata 绑定无效",
            )
        member_rows = iter(query.execute(
            """
            SELECT source_sequence, occurrence_id, outcome, object_class,
                   scope_unit_id, source_locator_sha256, payload_sha256
            FROM members ORDER BY source_sequence
            """
        ))
        text_rows = iter(
            query.execute(
                """
                SELECT occurrence_id,field_selector,value_ordinal,text_value
                FROM text_values ORDER BY text_id
                """
            )
        )
        current_text = next(text_rows, None)
        for source_row in _iter_authority_rows(source):
            member_row = next(member_rows, None)
            if member_row is None:
                raise RealDiscoveryError(
                    "archive_version_membership_mismatch",
                    "WP-21 Archive Version membership 存在遗漏",
                )
            (
                source_sequence,
                occurrence_id,
                outcome,
                object_class,
                scope_unit_id,
                locator_sha256,
                payload_sha256,
                payload_json,
            ) = source_row
            expected_member = (
                source_sequence,
                occurrence_id,
                outcome,
                object_class,
                scope_unit_id,
                locator_sha256,
                payload_sha256,
            )
            if tuple(member_row) != expected_member:
                raise RealDiscoveryError(
                    "archive_version_membership_mismatch",
                    "WP-21 Archive Version membership 不一致",
                )
            member = {
                "source_sequence": source_sequence,
                "occurrence_id": occurrence_id,
                "outcome": outcome,
                "object_class": object_class,
                "scope_unit_id": scope_unit_id,
                "source_locator_sha256": locator_sha256,
                "payload_sha256": payload_sha256,
            }
            membership_digest.update(canonical_json(member))
            membership_digest.update(b"\n")
            outcomes[outcome] += 1
            object_classes[object_class] += 1
            mappings = fields.get(scope_unit_id, [])
            values = _decode_payload(payload_json)
            if values and len(values) != len(mappings):
                raise RealDiscoveryError(
                    "archive_version_payload_mapping_mismatch",
                    "WP-21 payload 与 field mapping 不一致",
                )
            for mapping, encoded in zip(mappings, values, strict=True):
                if (
                    mapping["neutral_concept"] != TEXT_INDEX_CONCEPT
                    or not isinstance(encoded, list)
                    or len(encoded) != 2
                    or encoded[0] != "text_utf8_v1"
                    or not isinstance(encoded[1], str)
                ):
                    continue
                text = encoded[1]
                raw = text.encode("utf-8")
                if b"\0" in raw:
                    deferred["embedded_nul"] += 1
                    continue
                if len(raw) > MAX_INDEX_TEXT_BYTES:
                    deferred["oversized"] += 1
                    continue
                expected_text = (
                    occurrence_id,
                    mapping["field_selector"],
                    mapping["ordinal"],
                    text,
                )
                if current_text is None or tuple(current_text) != expected_text:
                    raise RealDiscoveryError(
                        "archive_version_text_membership_mismatch",
                        "WP-21 text index membership 不一致",
                    )
                text_digest.update(
                    canonical_json(
                        {
                            "occurrence_id": occurrence_id,
                            "field_selector": mapping["field_selector"],
                            "value_ordinal": mapping["ordinal"],
                            "text_sha256": hashlib.sha256(raw).hexdigest(),
                        }
                    )
                )
                text_digest.update(b"\n")
                text_count += 1
                current_text = next(text_rows, None)
            member_count += 1
        if next(member_rows, None) is not None:
            raise RealDiscoveryError(
                "archive_version_membership_mismatch",
                "WP-21 Archive Version membership 包含额外成员",
            )
        if current_text is not None:
            raise RealDiscoveryError(
                "archive_version_text_membership_mismatch",
                "WP-21 text index 包含额外成员",
            )
        fts_count = int(
            query.execute("SELECT count(*) FROM text_fts").fetchone()[0]
        )
    finally:
        source.close()
        query.close()
        shutil.rmtree(verifier_scratch, ignore_errors=True)
    if (
        member_count != summary["member_count"]
        or membership_digest.hexdigest() != summary["membership_sha256"]
        or text_count != summary["indexed_text_value_count"]
        or text_digest.hexdigest()
        != summary["indexed_text_membership_sha256"]
        or dict(sorted(deferred.items()))
        != summary["text_index_deferred_counts"]
        or dict(sorted(outcomes.items())) != summary["outcome_counts"]
        or dict(sorted(object_classes.items()))
        != summary["object_class_counts"]
        or fts_count != text_count
    ):
        raise RealDiscoveryError(
            "archive_version_summary_mismatch",
            "WP-21 Archive Version 独立重算失败",
        )
    return {
        "artifact_kind": "archive-version",
        "artifact_id": root.name,
        "operation_id": summary["operation_id"],
        "manifest_sha256": manifest_sha256,
        "authority_id": authority.name,
        "authority_manifest_sha256": authority_manifest,
        "member_count": member_count,
        "membership_sha256": summary["membership_sha256"],
        "indexed_text_value_count": text_count,
        "indexed_text_membership_sha256": summary[
            "indexed_text_membership_sha256"
        ],
        "text_index_deferred_counts": summary[
            "text_index_deferred_counts"
        ],
        "outcome_counts": summary["outcome_counts"],
        "object_class_counts": summary["object_class_counts"],
        "query_database_bytes": summary["query_database_bytes"],
        "semantic_interpretation": "neutral_candidates_only",
        "active_version": False,
        "resource_isolation": (
            "rate_limited_sequential_io_local_bulk_build"
        ),
        "verifier_conclusion": "success",
    }


def mark_archive_version_verified(
    runtime_root: Path,
    *,
    artifact_id: str,
    manifest_sha256: str,
) -> None:
    for status_path in Path(runtime_root).glob("*/status.json"):
        try:
            status = json.loads(status_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if status.get("artifact_id") != artifact_id:
            continue
        status.update(
            {
                "state": "verified",
                "updated_at": _now(),
                "manifest_sha256": manifest_sha256,
                "verifier_conclusion": "success",
                "verifier_pid": os.getpid(),
            }
        )
        write_json(status_path, status)
        return


def cleanup_archive_version_scratch(
    local_scratch_root: Path,
    *,
    operation_id: str,
) -> None:
    validate_token(operation_id, field="operation_id")
    root = resolve_safe_path(
        local_scratch_root,
        code="archive_version_scratch_unsafe",
        public_message="WP-21 scratch 路径无效",
    )
    target = root / operation_id
    if not os.path.lexists(target):
        return
    resolved = resolve_safe_path(
        target,
        code="archive_version_scratch_unsafe",
        public_message="WP-21 scratch 路径无效",
    )
    if resolved.parent != root:
        raise RealDiscoveryError(
            "archive_version_scratch_unsafe",
            "WP-21 scratch 路径无效",
        )
    try:
        shutil.rmtree(resolved)
    except OSError as exc:
        raise RealDiscoveryError(
            "archive_version_scratch_cleanup_failed",
            "WP-21 已验证 scratch 清理失败",
        ) from exc


def run_private_query(
    archive_version: Path,
    authority_artifact: Path,
    *,
    archive_version_runtime_root: Path,
    request: dict[str, Any],
) -> dict[str, Any]:
    root, manifest, _records, summary = _read_summary(archive_version)
    _load_verified_receipt(
        archive_version_runtime_root,
        artifact_id=root.name,
        manifest_sha256=manifest,
        code="query_archive_version_not_verified",
        public_message=(
            "WP-21 query 只允许读取已独立验证的 Archive Version"
        ),
    )
    authority, authority_manifest, _ = _control_only_artifact(
        authority_artifact,
        expected_manifest_sha256=summary["authority_manifest_sha256"],
        code="query_authority_binding_invalid",
        public_message="WP-21 query Authority 绑定无效",
    )
    if (
        summary["authority_id"] != authority.name
        or summary["authority_manifest_sha256"] != authority_manifest
    ):
        raise RealDiscoveryError(
            "query_authority_binding_invalid",
            "WP-21 query Authority 绑定无效",
        )
    mode = request.get("mode")
    if mode not in PUBLIC_QUERY_MODES:
        raise RealDiscoveryError(
            "query_request_invalid",
            "WP-21 query request 无效",
        )
    query = sqlite3.connect(_sqlite_uri(root / "query.sqlite"), uri=True)
    source = sqlite3.connect(
        _sqlite_uri(authority / "archive.db"), uri=True
    )
    query.execute("PRAGMA query_only=ON")
    source.execute("PRAGMA query_only=ON")
    try:
        if mode == "search":
            text = request.get("query_text")
            limit = request.get("limit", 20)
            scope = request.get("scope_unit_id")
            if (
                not isinstance(text, str)
                or not text
                or len(text) > 512
                or not isinstance(limit, int)
                or not 1 <= limit <= 100
                or (scope is not None and not isinstance(scope, str))
                or (len(text) < 3 and scope is None)
            ):
                raise RealDiscoveryError(
                    "query_request_invalid",
                    "WP-21 query request 无效",
                )
            if len(text) >= 3:
                sql = """
                    SELECT m.occurrence_id,m.scope_unit_id,
                           m.source_sequence,t.field_selector,
                           t.value_ordinal,t.text_value
                    FROM text_fts f
                    JOIN text_values t ON t.text_id=f.rowid
                    JOIN members m ON m.occurrence_id=t.occurrence_id
                    WHERE text_fts MATCH ?
                """
                params: list[Any] = [f'"{text.replace(chr(34), chr(34)*2)}"']
                if scope is not None:
                    sql += " AND m.scope_unit_id=?"
                    params.append(scope)
                sql += " ORDER BY rank,m.source_sequence,t.value_ordinal LIMIT ?"
                params.append(limit)
            else:
                sql = """
                    SELECT m.occurrence_id,m.scope_unit_id,
                           m.source_sequence,t.field_selector,
                           t.value_ordinal,t.text_value
                    FROM text_values t
                    JOIN members m ON m.occurrence_id=t.occurrence_id
                    WHERE m.scope_unit_id=? AND instr(t.text_value,?)>0
                    ORDER BY m.source_sequence,t.value_ordinal LIMIT ?
                """
                params = [scope, text, limit]
            rows = list(query.execute(sql, params))
            results = [
                {
                    "occurrence_id": row[0],
                    "scope_unit_id": row[1],
                    "source_sequence": row[2],
                    "field_selector": row[3],
                    "value_ordinal": row[4],
                    "text_value": row[5],
                }
                for row in rows
            ]
        elif mode == "detail":
            occurrence_id = request.get("occurrence_id")
            if not isinstance(occurrence_id, str):
                raise RealDiscoveryError(
                    "query_request_invalid",
                    "WP-21 query request 无效",
                )
            row = query.execute(
                """
                SELECT source_sequence,occurrence_id,outcome,object_class,
                       scope_unit_id,source_locator_sha256,payload_sha256
                FROM members WHERE occurrence_id=?
                """,
                (occurrence_id,),
            ).fetchone()
            results = [] if row is None else [
                {
                    "source_sequence": row[0],
                    "occurrence_id": row[1],
                    "outcome": row[2],
                    "object_class": row[3],
                    "scope_unit_id": row[4],
                    "source_locator_sha256": row[5],
                    "payload_sha256": row[6],
                    "text_candidates": [
                        {
                            "field_selector": item[0],
                            "value_ordinal": item[1],
                            "text_value": item[2],
                        }
                        for item in query.execute(
                            """
                            SELECT field_selector,value_ordinal,text_value
                            FROM text_values WHERE occurrence_id=?
                            ORDER BY value_ordinal
                            """,
                            (occurrence_id,),
                        )
                    ],
                }
            ]
        elif mode == "context":
            occurrence_id = request.get("occurrence_id")
            before = request.get("before", 5)
            after = request.get("after", 5)
            if (
                not isinstance(occurrence_id, str)
                or not isinstance(before, int)
                or not isinstance(after, int)
                or not 0 <= before <= 50
                or not 0 <= after <= 50
            ):
                raise RealDiscoveryError(
                    "query_request_invalid",
                    "WP-21 query request 无效",
                )
            anchor = query.execute(
                "SELECT scope_unit_id,source_sequence FROM members "
                "WHERE occurrence_id=?",
                (occurrence_id,),
            ).fetchone()
            if anchor is None:
                results = []
            else:
                previous_rows = list(
                    query.execute(
                        """
                        SELECT occurrence_id,scope_unit_id,source_sequence,
                               outcome,object_class
                        FROM members
                        WHERE scope_unit_id=? AND source_sequence<?
                        ORDER BY source_sequence DESC
                        LIMIT ?
                        """,
                        (anchor[0], anchor[1], before),
                    )
                )
                previous_rows.reverse()
                anchor_row = query.execute(
                    """
                    SELECT occurrence_id,scope_unit_id,source_sequence,
                           outcome,object_class
                    FROM members WHERE occurrence_id=?
                    """,
                    (occurrence_id,),
                ).fetchone()
                next_rows = list(
                    query.execute(
                        """
                        SELECT occurrence_id,scope_unit_id,source_sequence,
                               outcome,object_class
                        FROM members
                        WHERE scope_unit_id=? AND source_sequence>?
                        ORDER BY source_sequence
                        LIMIT ?
                        """,
                        (anchor[0], anchor[1], after),
                    )
                )
                rows = previous_rows + [anchor_row] + next_rows
                results = [
                    {
                        "occurrence_id": row[0],
                        "scope_unit_id": row[1],
                        "source_sequence": row[2],
                        "outcome": row[3],
                        "object_class": row[4],
                        "is_anchor": row[0] == occurrence_id,
                    }
                    for row in rows
                ]
        else:
            occurrence_id = request.get("occurrence_id")
            if not isinstance(occurrence_id, str):
                raise RealDiscoveryError(
                    "query_request_invalid",
                    "WP-21 query request 无效",
                )
            results = [
                {
                    "object_sha256": row[0],
                    "object_size": row[1],
                    "ref_kind": row[2],
                    "field_selector": row[3],
                }
                for row in source.execute(
                    """
                    SELECT r.object_sha256,o.object_size,
                           r.ref_kind,r.field_selector
                    FROM source_occurrence_cas_refs r
                    JOIN cas_objects o ON o.object_sha256=r.object_sha256
                    WHERE r.occurrence_id=?
                    ORDER BY r.ref_kind,r.field_selector,r.object_sha256
                    """,
                    (occurrence_id,),
                )
            ]
    finally:
        source.close()
        query.close()
    return {
        "schema_version": 1,
        "archive_version_id": root.name,
        "authority_id": authority.name,
        "mode": mode,
        "context_semantics": (
            "same_source_scope_import_order_only"
            if mode == "context"
            else None
        ),
        "result_count": len(results),
        "results": results,
        "semantic_interpretation": "neutral_candidates_only",
    }

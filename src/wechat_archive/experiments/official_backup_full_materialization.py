"""Full offline materialization of one immutable official BackupFiles Snapshot.

This stage deliberately owns a separate Authority candidate and packed CAS.  It
never opens or mutates the pc_local_database Authority, CAS, projections, or
active pointers.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import shutil
import sqlite3
import stat
import time
from collections.abc import Iterable, Iterator, Sequence
from itertools import zip_longest
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from typing import Any

from PIL import Image, UnidentifiedImageError

from wechat_archive.analysis.real_artifact import (
    RealDiscoveryError,
    canonical_json,
    ensure_no_reparse_components,
    parse_canonical_json,
    publish_staging_directory,
    read_manifest_bound_canonical_json,
    write_json,
)
from wechat_archive.capture.manifest import is_reparse_point
from wechat_archive.capture.official_backup_snapshot import SPACE_BUDGET_BYTES
from wechat_archive.experiments.official_backup_e1_d1 import (
    _QueryBudget,
    _clear_budget,
    _install_budget,
    _open_aggregate_database,
    _run_integrity_checks,
)
from wechat_archive.experiments.official_backup_e3 import _p2_binding
from wechat_archive.experiments.official_backup_full_plan import (
    COMPOSITE_AND_INDEX_RESERVE_BYTES,
    FIXED_RUNTIME_RESERVE_BYTES,
    MEDIA_CAS_CAP_BYTES,
    MESSAGE_AUTHORITY_RESERVE_BYTES,
    PLAN_QUERY_VM_STEP_BUDGET,
    PLAN_QUERY_WALL_CLOCK_SECONDS,
    PLAN_ID_PATTERN,
    SNAPSHOT_ID_PATTERN,
    _bind_key_and_schema,
    _category,
    _container_sizes,
    _copy_snapshot_triplet,
    _finalize_media_group,
    _iter_rows,
    _protect_write_roots,
    _regular_single_link,
    _snapshot_payload_records,
    _tree_logical_bytes,
    compute_full_plan,
    verify_published_official_backup_full_plan,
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
    SCHEMA_ID_PATTERN,
)
from wechat_archive.security.keyring import (
    KeyringError,
    audit_directory_acl,
    audit_file_acl,
    clear_mutable,
    restrict_file_acl,
    restrict_directory_acl,
)
from wechat_archive.verification import _verify_manifest_artifact


SOURCE_TYPE = "official_backup"
ARTIFACT_KIND = "official_backup_full_materialization"
MATERIALIZATION_ID_PATTERN = re.compile(
    r"^official-backup-full-materialization-"
    r"[A-Za-z0-9][A-Za-z0-9._-]{0,91}$"
)
OPERATION_ID_PATTERN = re.compile(
    r"^wp32-m1-[A-Za-z0-9][A-Za-z0-9._-]{0,99}$"
)
REPORT_NAME = "materialization-report.json"
RECEIPT_NAME = "verification-receipt.json"
DATABASE_NAME = "official-materialization.sqlite"
PACK_DIRECTORY = "cas/packs"
PACK_SIZE_BYTES = 4 * 1024 * 1024 * 1024
TEXT_BATCH_EXTENTS = 64
MEDIA_BATCH_OBJECTS = 4096
MEDIA_BATCH_BYTES = 256 * 1024 * 1024
MAX_TEXT_EXTENT_BYTES = 16 * 1024 * 1024
IO_CHUNK_BYTES = 4 * 1024 * 1024
MATERIALIZER_VERSION = "official-full-materializer-v1"
IMAGE_PREFERENCE_VERSION = (
    "decoded_pixel_area_short_edge_bytes_stable_id_v1"
)
MESSAGE_OCCURRENCE_VERSION = "official-message-occurrence-v1"
MEDIA_OCCURRENCE_VERSION = "official-media-occurrence-v1"
EXPECTED_TEXT_EXTENTS = 4_403
EXPECTED_TEXT_CIPHERTEXT_BYTES = 3_598_834_864
EXPECTED_MEDIA_OBJECTS = 874_223
EXPECTED_MEDIA_FRAGMENTS = 986_342
EXPECTED_MEDIA_CIPHERTEXT_UPPER_BYTES = 83_201_392_352


class OfficialBackupFullMaterializationError(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


def _error(
    code: str, message: str
) -> OfficialBackupFullMaterializationError:
    return OfficialBackupFullMaterializationError(
        code, f"official backup full materialization {message}"
    )


def _stable_id(prefix: str, domain: str, value: dict[str, Any]) -> str:
    digest = hashlib.sha256(
        domain.encode("ascii") + b"\0" + canonical_json(value)
    ).hexdigest()
    return f"{prefix}{digest}"


def extent_occurrence_id(
    *,
    snapshot_manifest_sha256: str,
    member_sha256: str,
    offset: int,
    length: int,
) -> str:
    return _stable_id(
        "official-text-extent-",
        "official-text-extent-occurrence-v1",
        {
            "length": length,
            "member_sha256": member_sha256,
            "offset": offset,
            "snapshot_manifest_sha256": snapshot_manifest_sha256,
        },
    )


def media_occurrence_id(
    *,
    snapshot_manifest_sha256: str,
    map_key: str,
    canonical_plan_sha256: str,
) -> str:
    return _stable_id(
        "official-media-occurrence-",
        MEDIA_OCCURRENCE_VERSION,
        {
            "canonical_fragment_map_sha256": canonical_plan_sha256,
            "map_key_sha256": hashlib.sha256(
                map_key.encode("utf-8")
            ).hexdigest(),
            "snapshot_manifest_sha256": snapshot_manifest_sha256,
        },
    )


def _validate_inputs(
    *,
    source_id: str,
    intake_id: str,
    keyring_id: str,
    schema_id: str,
    snapshot_id: str,
    plan_id: str,
    materialization_id: str,
    operation_id: str,
    code_commit: str,
    hashes: Iterable[tuple[str, str]],
) -> None:
    _validate_id(source_id, SOURCE_ID_PATTERN, "source_id")
    _validate_id(intake_id, INTAKE_ID_PATTERN, "intake_id")
    _validate_id(keyring_id, KEYRING_ID_PATTERN, "keyring_id")
    _validate_id(schema_id, SCHEMA_ID_PATTERN, "schema_id")
    _validate_id(snapshot_id, SNAPSHOT_ID_PATTERN, "snapshot_id")
    _validate_id(plan_id, PLAN_ID_PATTERN, "plan_id")
    _validate_id(
        materialization_id, MATERIALIZATION_ID_PATTERN, "materialization_id"
    )
    _validate_id(operation_id, OPERATION_ID_PATTERN, "operation_id")
    for value, label in hashes:
        _validate_hash(value, label)
    _validate_code_commit(code_commit)


def _operation_start(
    output: Path,
    operation_id: str,
    code_commit: str,
    *,
    materialization_id: str,
    resume: bool,
) -> Path:
    operation = output / "runtime" / operation_id
    if resume:
        try:
            state_path = operation / "state.json"
            _regular_single_link(state_path, "operation_state_unsafe")
            state = parse_canonical_json(
                state_path.read_bytes(),
                code="operation_state_invalid",
                public_message=(
                    "official backup full materialization operation state 无效"
                ),
            )
            if (
                state.get("operation_id") != operation_id
                or state.get("materialization_artifact_id")
                != materialization_id
                or state.get("code_commit") != code_commit
                or state.get("state")
                not in {"running", "interrupted", "failed"}
            ):
                raise OSError("resume binding mismatch")
            return operation
        except (OSError, RealDiscoveryError) as exc:
            raise _error(
                "resume_binding_invalid", "resume operation 绑定无效"
            ) from exc
    if os.path.lexists(operation):
        raise _error("operation_conflict", "operation 已存在")
    operation.mkdir()
    (operation / "stdout.log").write_bytes(b"")
    (operation / "stderr.log").write_bytes(b"")
    write_json(
        operation / "state.json",
        {
            "code_commit": code_commit,
            "materialization_artifact_id": materialization_id,
            "operation_id": operation_id,
            "pid": os.getpid(),
            "schema_version": 1,
            "state": "running",
            "started_at_unix_ns": time.time_ns(),
        },
    )
    return operation


def _state(
    operation: Path,
    *,
    code_commit: str,
    materialization_id: str,
    operation_id: str,
    state: str,
    error_code: str | None = None,
) -> None:
    document: dict[str, Any] = {
        "code_commit": code_commit,
        "materialization_artifact_id": materialization_id,
        "operation_id": operation_id,
        "pid": os.getpid(),
        "schema_version": 1,
        "state": state,
        "updated_at_unix_ns": time.time_ns(),
    }
    if error_code is not None:
        document["error_code"] = error_code
    write_json(operation / "state.json", document)


def _create_database(path: Path) -> sqlite3.Connection:
    if os.path.lexists(path):
        raise _error(
            "materialization_database_conflict",
            "materialization DB 已存在",
        )
    try:
        parent = ensure_no_reparse_components(
            path.parent,
            code="materialization_database_path_unsafe",
            public_message=(
                "official backup full materialization DB 路径不安全"
            ),
        ).resolve(strict=True)
        if parent != path.parent.resolve(strict=True):
            raise OSError("database parent changed")
    except (OSError, RealDiscoveryError) as exc:
        raise _error(
            "materialization_database_path_unsafe",
            "materialization DB 路径不安全",
        ) from exc
    connection = sqlite3.connect(path)
    try:
        connection.executescript(
        """
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=FULL;
        PRAGMA foreign_keys=ON;
        PRAGMA trusted_schema=OFF;

        CREATE TABLE metadata(
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        ) STRICT;
        CREATE TABLE text_extent_ledger(
            extent_occurrence_id TEXT PRIMARY KEY,
            container_member_sha256 TEXT NOT NULL,
            source_offset INTEGER NOT NULL,
            ciphertext_bytes INTEGER NOT NULL,
            ciphertext_sha256 TEXT,
            message_count INTEGER NOT NULL,
            recognized_count INTEGER NOT NULL,
            opaque_count INTEGER NOT NULL,
            terminal_status TEXT NOT NULL
                CHECK(terminal_status IN ('recognized','partial','failed')),
            error_code TEXT
        ) STRICT;
        CREATE TABLE message_ledger(
            message_occurrence_id TEXT PRIMARY KEY,
            extent_occurrence_id TEXT NOT NULL,
            message_ordinal INTEGER NOT NULL,
            raw_message_sha256 TEXT NOT NULL,
            terminal_status TEXT NOT NULL
                CHECK(terminal_status IN ('recognized','opaque')),
            error_code TEXT,
            UNIQUE(extent_occurrence_id,message_ordinal),
            FOREIGN KEY(extent_occurrence_id)
                REFERENCES text_extent_ledger(extent_occurrence_id)
        ) STRICT;
        CREATE TABLE messages(
            message_occurrence_id TEXT PRIMARY KEY,
            message_type INTEGER,
            timestamp_ms INTEGER,
            from_user TEXT,
            to_user TEXT,
            body TEXT,
            body_sha256 TEXT,
            semantic_status TEXT NOT NULL,
            FOREIGN KEY(message_occurrence_id)
                REFERENCES message_ledger(message_occurrence_id)
        ) STRICT;
        CREATE TABLE message_media_refs(
            message_occurrence_id TEXT NOT NULL,
            media_ordinal INTEGER NOT NULL,
            media_identifier TEXT NOT NULL,
            PRIMARY KEY(message_occurrence_id,media_ordinal),
            FOREIGN KEY(message_occurrence_id)
                REFERENCES message_ledger(message_occurrence_id)
        ) STRICT;
        CREATE TABLE media_objects(
            media_occurrence_id TEXT PRIMARY KEY,
            map_key TEXT NOT NULL UNIQUE,
            canonical_plan_sha256 TEXT NOT NULL,
            fragment_count INTEGER NOT NULL,
            ciphertext_bytes INTEGER NOT NULL,
            ciphertext_sha256 TEXT,
            plaintext_sha256 TEXT,
            plaintext_bytes INTEGER,
            cas_pack_id INTEGER,
            cas_offset INTEGER,
            decode_state TEXT,
            format_family TEXT,
            width INTEGER,
            height INTEGER,
            terminal_status TEXT NOT NULL
                CHECK(terminal_status IN ('static','opaque','failed')),
            error_code TEXT,
            FOREIGN KEY(
                plaintext_sha256,plaintext_bytes,cas_pack_id,cas_offset
            ) REFERENCES cas_objects(
                plaintext_sha256,plaintext_bytes,pack_id,pack_offset
            )
        ) STRICT;
        CREATE TABLE media_fragments(
            media_occurrence_id TEXT NOT NULL,
            fragment_ordinal INTEGER NOT NULL,
            container_member_sha256 TEXT NOT NULL,
            inner_offset INTEGER NOT NULL,
            source_offset INTEGER NOT NULL,
            length INTEGER NOT NULL,
            PRIMARY KEY(media_occurrence_id,fragment_ordinal),
            FOREIGN KEY(media_occurrence_id)
                REFERENCES media_objects(media_occurrence_id)
        ) STRICT;
        CREATE TABLE media_identifiers(
            media_id INTEGER NOT NULL,
            media_identifier TEXT NOT NULL,
            msg_segment_id INTEGER NOT NULL,
            media_occurrence_id TEXT,
            PRIMARY KEY(media_id,media_identifier,msg_segment_id),
            FOREIGN KEY(media_occurrence_id)
                REFERENCES media_objects(media_occurrence_id)
        ) STRICT;
        CREATE TABLE message_media_resolution(
            message_occurrence_id TEXT NOT NULL,
            media_ordinal INTEGER NOT NULL,
            media_occurrence_id TEXT,
            resolution_status TEXT NOT NULL
                CHECK(resolution_status IN
                    ('resolved','missing','ambiguous')),
            PRIMARY KEY(message_occurrence_id,media_ordinal),
            FOREIGN KEY(message_occurrence_id,media_ordinal)
                REFERENCES message_media_refs(
                    message_occurrence_id,media_ordinal
                ),
            FOREIGN KEY(media_occurrence_id)
                REFERENCES media_objects(media_occurrence_id)
        ) STRICT;
        CREATE TABLE message_media_preferences(
            message_occurrence_id TEXT PRIMARY KEY,
            preferred_media_occurrence_id TEXT NOT NULL,
            preference_algorithm_version TEXT NOT NULL,
            preferred_display_role TEXT NOT NULL,
            original_role_verified INTEGER NOT NULL CHECK(
                original_role_verified=0
            ),
            FOREIGN KEY(message_occurrence_id)
                REFERENCES message_ledger(message_occurrence_id),
            FOREIGN KEY(preferred_media_occurrence_id)
                REFERENCES media_objects(media_occurrence_id)
        ) STRICT;
        CREATE TABLE cas_objects(
            plaintext_sha256 TEXT PRIMARY KEY,
            plaintext_bytes INTEGER NOT NULL,
            pack_id INTEGER NOT NULL,
            pack_offset INTEGER NOT NULL,
            pack_length INTEGER NOT NULL,
            UNIQUE(pack_id,pack_offset),
            UNIQUE(
                plaintext_sha256,plaintext_bytes,pack_id,pack_offset
            )
        ) STRICT;
        CREATE TABLE checkpoints(
            phase TEXT PRIMARY KEY,
            completed_count INTEGER NOT NULL,
            completed_bytes INTEGER NOT NULL,
            commitment_sha256 TEXT NOT NULL
        ) STRICT;
        CREATE INDEX message_media_refs_by_identifier
            ON message_media_refs(media_identifier);
        CREATE INDEX media_identifiers_by_identifier
            ON media_identifiers(media_identifier,media_occurrence_id);
        CREATE INDEX media_objects_by_plaintext
            ON media_objects(plaintext_sha256);
        CREATE INDEX media_resolution_by_occurrence
            ON message_media_resolution(media_occurrence_id);
            """
        )
        _regular_single_link(
            path, "materialization_database_path_unsafe"
        )
        return connection
    except Exception:
        connection.close()
        raise


def _open_materialization_database(
    path: Path, *, writable: bool
) -> sqlite3.Connection:
    try:
        safe = ensure_no_reparse_components(
            path,
            code="materialization_database_path_unsafe",
            public_message=(
                "official backup full materialization DB 路径不安全"
            ),
        ).resolve(strict=True)
        before = _regular_single_link(
            safe, "materialization_database_path_unsafe"
        )
        if writable:
            connection = sqlite3.connect(safe)
        else:
            connection = sqlite3.connect(
                f"file:{safe.as_posix()}?mode=ro&immutable=1", uri=True
            )
        after = _regular_single_link(
            safe, "materialization_database_path_unsafe"
        )
        if (
            before.st_ino != after.st_ino
            or before.st_nlink != after.st_nlink
        ):
            connection.close()
            raise OSError("database identity changed")
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA trusted_schema=OFF")
        if not writable:
            connection.execute("PRAGMA query_only=ON")
        return connection
    except (OSError, RealDiscoveryError, sqlite3.DatabaseError) as exc:
        raise _error(
            "materialization_database_path_unsafe",
            "materialization DB 路径或 identity 不安全",
        ) from exc


def _protect_private_file(path: Path) -> None:
    try:
        restrict_file_acl(path)
        audit_file_acl(path)
    except KeyringError as exc:
        raise _error(
            "private_acl_invalid", "私有 materialization ACL 无效"
        ) from exc


def _audit_private_file(path: Path) -> None:
    try:
        audit_file_acl(path)
    except KeyringError as exc:
        raise _error(
            "private_acl_invalid", "私有 materialization ACL 无效"
        ) from exc


def _protect_private_directory(path: Path) -> None:
    try:
        restrict_directory_acl(path)
        audit_directory_acl(path)
    except KeyringError as exc:
        raise _error(
            "private_acl_invalid", "私有 materialization 目录 ACL 无效"
        ) from exc


def _audit_private_directory(path: Path) -> None:
    try:
        audit_directory_acl(path)
    except KeyringError as exc:
        raise _error(
            "private_acl_invalid", "私有 materialization 目录 ACL 无效"
        ) from exc


def _read_plan_report(
    plan_root: Path,
    *,
    plan_id: str,
    plan_manifest_sha256: str,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    schema_manifest_sha256: str,
    snapshot_id: str,
    snapshot_manifest_sha256: str,
) -> dict[str, Any]:
    verify_published_official_backup_full_plan(
        plan_root,
        expected_plan_id=plan_id,
        expected_manifest_sha256=plan_manifest_sha256,
    )
    try:
        root, manifest_sha256, records = _verify_manifest_artifact(plan_root)
        if manifest_sha256 != plan_manifest_sha256:
            raise OSError("plan manifest mismatch")
        report, _ = read_manifest_bound_canonical_json(
            root / "full-plan-report.json",
            records["full-plan-report.json"],
            code="materialization_plan_report_invalid",
            public_message=(
                "official backup full materialization plan report 无效"
            ),
        )
        bindings = report["bindings"]
        plan = report["full_plan"]
        if (
            report.get("plan_artifact_id") != plan_id
            or bindings.get("source_id") != source_id
            or bindings.get("intake_artifact_id") != intake_id
            or bindings.get("intake_manifest_sha256")
            != intake_manifest_sha256
            or bindings.get("keyring_id") != keyring_id
            or bindings.get("schema_artifact_id") != schema_id
            or bindings.get("schema_manifest_sha256")
            != schema_manifest_sha256
            or bindings.get("snapshot_id") != snapshot_id
            or bindings.get("snapshot_manifest_sha256")
            != snapshot_manifest_sha256
            or plan["decision"]["materialization_ready"] is not True
            or plan["decision"]["status"] != "go"
            or plan["text"]["planned_extent_count"] != EXPECTED_TEXT_EXTENTS
            or plan["text"]["ciphertext_bytes"]
            != EXPECTED_TEXT_CIPHERTEXT_BYTES
            or plan["media"]["object_count"] != EXPECTED_MEDIA_OBJECTS
            or plan["media"]["closed_object_count"]
            != EXPECTED_MEDIA_OBJECTS
            or plan["media"]["fragment_row_count"]
            != EXPECTED_MEDIA_FRAGMENTS
            or plan["media"]["ciphertext_upper_bound_bytes"]
            != EXPECTED_MEDIA_CIPHERTEXT_UPPER_BYTES
            or report["contracts"]["cas_physical_copy_count"] != 1
            or report["contracts"]["ciphertext_object_copy_persisted"]
            is not False
        ):
            raise OSError("plan binding or denominator mismatch")
        return report
    except (KeyError, OSError, RealDiscoveryError) as exc:
        raise _error(
            "plan_binding_invalid", "P1 plan 绑定或分母无效"
        ) from exc


def _current_scope_logical_bytes(output: Path) -> int:
    return _tree_logical_bytes(output)


def _budget_gate(
    output: Path,
    *,
    plan_report: dict[str, Any],
    budget_bytes: int,
    completed_media_ciphertext_bytes: int = 0,
) -> dict[str, int]:
    if type(budget_bytes) is not int or budget_bytes != SPACE_BUDGET_BYTES:
        raise _error("space_budget_invalid", "空间预算必须精确绑定 200 GB")
    current = _current_scope_logical_bytes(output)
    media_upper = plan_report["full_plan"]["media"][
        "ciphertext_upper_bound_bytes"
    ]
    if (
        type(completed_media_ciphertext_bytes) is not int
        or completed_media_ciphertext_bytes < 0
        or completed_media_ciphertext_bytes > media_upper
    ):
        raise _error(
            "space_budget_invalid", "已完成 MEDIA bytes 合同无效"
        )
    remaining_media_upper = media_upper - completed_media_ciphertext_bytes
    projected = (
        current
        + remaining_media_upper
        + MESSAGE_AUTHORITY_RESERVE_BYTES
        + COMPOSITE_AND_INDEX_RESERVE_BYTES
        + FIXED_RUNTIME_RESERVE_BYTES
    )
    if media_upper > MEDIA_CAS_CAP_BYTES or projected > budget_bytes:
        raise _error(
            "space_budget_exceeded", "当前实际占用加保留量超过 200 GB"
        )
    try:
        free = shutil.disk_usage(output).free
    except OSError as exc:
        raise _error(
            "filesystem_space_unavailable",
            "无法读取 output filesystem 可用空间",
        ) from exc
    required_free = (
        remaining_media_upper
        + MESSAGE_AUTHORITY_RESERVE_BYTES
        + FIXED_RUNTIME_RESERVE_BYTES
    )
    if free < required_free:
        raise _error(
            "filesystem_space_insufficient",
            "output filesystem 可用空间不足",
        )
    return {
        "authorized_bytes": budget_bytes,
        "current_scope_logical_bytes": current,
        "future_media_cas_upper_bound_bytes": media_upper,
        "completed_media_ciphertext_bytes": (
            completed_media_ciphertext_bytes
        ),
        "remaining_media_cas_upper_bound_bytes": remaining_media_upper,
        "projected_scope_bytes": projected,
        "remaining_authorized_bytes": budget_bytes - projected,
        "filesystem_free_bytes": free,
        "filesystem_required_free_bytes": required_free,
    }


def _payload_member(
    root: Path,
    records: dict[str, dict[str, Any]],
    *,
    container: str,
    category: str,
) -> tuple[Path, dict[str, Any]]:
    matches = [
        (name, record)
        for name, record in records.items()
        if _category(name) == category
        and PurePosixPath(name).name == container
    ]
    if len(matches) != 1:
        raise _error(
            "snapshot_container_binding_invalid",
            "Snapshot container 归属不唯一",
        )
    name, record = matches[0]
    path = root / "payload" / Path(*PurePosixPath(name).parts)
    observed = _regular_single_link(
        path, "snapshot_container_member_unsafe"
    )
    if observed.st_size != record["size"]:
        raise _error(
            "snapshot_container_member_changed",
            "Snapshot container size 与 Manifest 不一致",
        )
    return path, record


def _read_exact_range(
    path: Path,
    *,
    offset: int,
    length: int,
    expected_size: int,
) -> bytearray:
    if (
        type(offset) is not int
        or type(length) is not int
        or offset < 0
        or length <= 0
        or offset > expected_size
        or length > expected_size - offset
    ):
        raise _error("range_invalid", "Snapshot payload range 无效")
    result = bytearray(length)
    view = memoryview(result)
    try:
        with path.open("rb", buffering=0) as stream:
            before = os.fstat(stream.fileno())
            stream.seek(offset)
            position = 0
            while position < length:
                read = stream.readinto(view[position:])
                if not read:
                    raise OSError("short read")
                position += read
            after = os.fstat(stream.fileno())
        if (
            before.st_size != expected_size
            or after.st_size != expected_size
            or before.st_ino != after.st_ino
            or before.st_mtime_ns != after.st_mtime_ns
        ):
            raise OSError("member changed")
        return result
    except OSError as exc:
        clear_mutable(result)
        raise _error(
            "snapshot_payload_read_failed",
            "Snapshot payload range 读取失败",
        ) from exc
    finally:
        view.release()


def _iter_text_extents(
    aggregate: sqlite3.Connection,
) -> Iterator[tuple[int, int, str]]:
    cursor = aggregate.execute(
        "SELECT DISTINCT OffSet,Length,FilePath FROM MsgSegments "
        "WHERE typeof(OffSet)='integer' AND typeof(Length)='integer' "
        "AND typeof(FilePath)='text' "
        "ORDER BY FilePath COLLATE BINARY,OffSet,Length"
    )
    for row in _iter_rows(cursor):
        if (
            len(row) != 3
            or type(row[0]) is not int
            or type(row[1]) is not int
            or not isinstance(row[2], str)
        ):
            raise _error("text_extent_invalid", "TEXT extent 行无效")
        yield row[0], row[1], row[2]


def _iter_media_groups(
    aggregate: sqlite3.Connection,
) -> Iterator[tuple[str, list[Sequence[Any]], dict[str, Any]]]:
    cursor = aggregate.execute(
        "SELECT MapKey,InnerOffSet,Length,TotalLen,OffSet,FileName "
        "FROM MsgFileSegment "
        "ORDER BY MapKey COLLATE BINARY,InnerOffSet,rowid"
    )
    current: str | None = None
    rows: list[Sequence[Any]] = []
    containers: dict[str, int] = {}
    for row in _iter_rows(cursor):
        key = row[0] if row else None
        if not isinstance(key, str):
            raise _error("media_map_key_invalid", "MEDIA MapKey 无效")
        if current is None:
            current = key
        elif key != current:
            yield current, rows, containers
            current = key
            rows = []
        rows.append(row)
    if current is not None:
        yield current, rows, containers


def _normalized_media_fragments(
    rows: Sequence[Sequence[Any]],
    *,
    container_sizes: dict[str, int],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    summary = _finalize_media_group(list(rows), container_sizes)
    if not summary["closed"]:
        raise _error(
            "media_plan_not_closed", "MEDIA object fragment plan 不闭合"
        )
    exact: set[tuple[int, int, int, str, int]] = set()
    fragments: list[dict[str, Any]] = []
    for row in rows:
        _map_key, inner, length, total, source_offset, container = row
        identity = (inner, length, source_offset, container, total)
        if identity in exact:
            continue
        exact.add(identity)
        fragments.append(
            {
                "container": container,
                "inner_offset": inner,
                "length": length,
                "source_offset": source_offset,
            }
        )
    fragments.sort(
        key=lambda item: (
            item["inner_offset"],
            item["container"],
            item["source_offset"],
            item["length"],
        )
    )
    return fragments, summary


class _SnapshotContainerReader:
    def __init__(
        self,
        snapshot_root: Path,
        records: dict[str, dict[str, Any]],
        *,
        category: str,
    ):
        self._members: dict[
            str, tuple[Any, os.stat_result, dict[str, Any]]
        ] = {}
        for name, record in records.items():
            if _category(name) != category:
                continue
            leaf = PurePosixPath(name).name
            if leaf in self._members:
                raise _error(
                    "snapshot_container_binding_invalid",
                    "Snapshot container 归属不唯一",
                )
            path = (
                snapshot_root
                / "payload"
                / Path(*PurePosixPath(name).parts)
            )
            observed = _regular_single_link(
                path, "snapshot_container_member_unsafe"
            )
            if observed.st_size != record["size"]:
                raise _error(
                    "snapshot_container_member_changed",
                    "Snapshot container size 与 Manifest 不一致",
                )
            handle = path.open("rb", buffering=0)
            opened = os.fstat(handle.fileno())
            if (
                opened.st_size != observed.st_size
                or opened.st_ino != observed.st_ino
                or opened.st_mtime_ns != observed.st_mtime_ns
            ):
                handle.close()
                raise _error(
                    "snapshot_container_member_changed",
                    "Snapshot container 在打开时发生变化",
                )
            self._members[leaf] = (handle, opened, record)

    def record(self, container: str) -> dict[str, Any]:
        try:
            return self._members[container][2]
        except KeyError as exc:
            raise _error(
                "snapshot_container_missing", "Snapshot container 缺失"
            ) from exc

    def iter_range(
        self, container: str, offset: int, length: int
    ) -> Iterator[bytes]:
        try:
            handle, opened, _record = self._members[container]
            if (
                type(offset) is not int
                or type(length) is not int
                or offset < 0
                or length <= 0
                or offset > opened.st_size
                or length > opened.st_size - offset
            ):
                raise OSError("range invalid")
            handle.seek(offset)
            remaining = length
            while remaining:
                chunk = handle.read(min(IO_CHUNK_BYTES, remaining))
                if not chunk:
                    raise OSError("short read")
                remaining -= len(chunk)
                yield chunk
        except OSError as exc:
            raise _error(
                "snapshot_payload_read_failed",
                "Snapshot payload range 读取失败",
            ) from exc

    def close(self) -> None:
        changed = False
        for handle, opened, _record in self._members.values():
            try:
                after = os.fstat(handle.fileno())
                if (
                    after.st_size != opened.st_size
                    or after.st_ino != opened.st_ino
                    or after.st_mtime_ns != opened.st_mtime_ns
                ):
                    changed = True
            finally:
                handle.close()
        self._members.clear()
        if changed:
            raise _error(
                "snapshot_container_member_changed",
                "Snapshot container 在读取期间发生变化",
            )

    def __enter__(self) -> "_SnapshotContainerReader":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


def _materialize_text(
    aggregate: sqlite3.Connection,
    destination: sqlite3.Connection,
    *,
    snapshot_root: Path,
    records: dict[str, dict[str, Any]],
    snapshot_manifest_sha256: str,
    key_bytes: bytearray,
) -> dict[str, int]:
    from wechat_archive.experiments.official_backup_e3 import (
        decrypt_bounded_segment,
    )
    from wechat_archive.experiments.official_backup_text_materialization import (
        TextMaterializationError,
        parse_text_extent,
    )

    counts = {
        "planned_extent_count": 0,
        "ciphertext_bytes": 0,
        "recognized_extent_count": 0,
        "partial_extent_count": 0,
        "failed_extent_count": 0,
        "message_count": 0,
        "recognized_message_count": 0,
        "opaque_message_count": 0,
        "media_reference_count": 0,
    }
    commitment = hashlib.sha256(b"wp32-m1-text-ledger-v1\0")
    for offset, length, container in _iter_text_extents(aggregate):
        path, record = _payload_member(
            snapshot_root,
            records,
            container=container,
            category="text",
        )
        extent_id = extent_occurrence_id(
            snapshot_manifest_sha256=snapshot_manifest_sha256,
            member_sha256=record["sha256"],
            offset=offset,
            length=length,
        )
        existing = destination.execute(
            "SELECT terminal_status,ciphertext_bytes,message_count,"
            "recognized_count,opaque_count "
            "FROM text_extent_ledger WHERE extent_occurrence_id=?",
            (extent_id,),
        ).fetchone()
        if existing is not None:
            counts["planned_extent_count"] += 1
            counts["ciphertext_bytes"] += existing[1]
            counts[f"{existing[0]}_extent_count"] += 1
            counts["message_count"] += existing[2]
            counts["recognized_message_count"] += existing[3]
            counts["opaque_message_count"] += existing[4]
            counts["media_reference_count"] += destination.execute(
                "SELECT count(*) FROM message_media_refs AS r "
                "JOIN message_ledger AS m USING(message_occurrence_id) "
                "WHERE m.extent_occurrence_id=?",
                (extent_id,),
            ).fetchone()[0]
            commitment.update(
                canonical_json(
                    {
                        "ciphertext_sha256": destination.execute(
                            "SELECT ciphertext_sha256 "
                            "FROM text_extent_ledger "
                            "WHERE extent_occurrence_id=?",
                            (extent_id,),
                        ).fetchone()[0],
                        "extent_occurrence_id": extent_id,
                        "message_count": existing[2],
                        "terminal_status": existing[0],
                    }
                )
            )
            continue
        ciphertext = _read_exact_range(
            path,
            offset=offset,
            length=length,
            expected_size=record["size"],
        )
        ciphertext_sha = hashlib.sha256(ciphertext).hexdigest()
        plaintext: bytearray | None = None
        terminal_status = "failed"
        error_code: str | None = None
        parsed: Any = None
        try:
            plaintext = decrypt_bounded_segment(
                ciphertext,
                key_bytes,
                maximum_bytes=MAX_TEXT_EXTENT_BYTES,
            )
            parsed = parse_text_extent(
                plaintext, extent_occurrence_id=extent_id
            )
            recognized = sum(
                item.status == "recognized" for item in parsed.messages
            )
            opaque = len(parsed.messages) - recognized
            terminal_status = "recognized" if opaque == 0 else "partial"
        except (TextMaterializationError, Exception) as exc:
            # System and binding failures are never object-level outcomes.
            if not isinstance(exc, TextMaterializationError) and not hasattr(
                exc, "code"
            ):
                raise
            error_code = getattr(exc, "code", "text_extent_failed")
            recognized = 0
            opaque = 0
        finally:
            clear_mutable(ciphertext)
            if plaintext is not None:
                clear_mutable(plaintext)

        message_count = 0 if parsed is None else len(parsed.messages)
        destination.execute(
            "INSERT INTO text_extent_ledger VALUES(?,?,?,?,?,?,?,?,?,?)",
            (
                extent_id,
                record["sha256"],
                offset,
                length,
                ciphertext_sha,
                message_count,
                recognized,
                opaque,
                terminal_status,
                error_code,
            ),
        )
        if parsed is not None:
            for message in parsed.messages:
                destination.execute(
                    "INSERT INTO message_ledger VALUES(?,?,?,?,?,?)",
                    (
                        message.message_occurrence_id,
                        extent_id,
                        message.ordinal,
                        message.raw_message_sha256,
                        message.status,
                        message.error_code,
                    ),
                )
                if message.status == "recognized":
                    value = message.recognized
                    destination.execute(
                        "INSERT INTO messages VALUES(?,?,?,?,?,?,?,?)",
                        (
                            message.message_occurrence_id,
                            value.message_type,
                            value.timestamp_ms,
                            value.from_user,
                            value.to_user,
                            value.body,
                            value.body_sha256,
                            "historical_semantic_candidate_v1",
                        ),
                    )
                    destination.executemany(
                        "INSERT INTO message_media_refs VALUES(?,?,?)",
                        (
                            (
                                message.message_occurrence_id,
                                ordinal,
                                identifier,
                            )
                            for ordinal, identifier in enumerate(
                                value.media_ids
                            )
                        ),
                    )
                    counts["media_reference_count"] += len(value.media_ids)
        commitment.update(
            canonical_json(
                {
                    "ciphertext_sha256": ciphertext_sha,
                    "extent_occurrence_id": extent_id,
                    "message_count": message_count,
                    "terminal_status": terminal_status,
                }
            )
        )
        counts["planned_extent_count"] += 1
        counts["ciphertext_bytes"] += length
        counts[f"{terminal_status}_extent_count"] += 1
        counts["message_count"] += message_count
        counts["recognized_message_count"] += recognized
        counts["opaque_message_count"] += opaque
        if counts["planned_extent_count"] % TEXT_BATCH_EXTENTS == 0:
            destination.execute(
                "INSERT OR REPLACE INTO checkpoints VALUES(?,?,?,?)",
                (
                    "text",
                    counts["planned_extent_count"],
                    counts["ciphertext_bytes"],
                    commitment.hexdigest(),
                ),
            )
            destination.commit()
    destination.execute(
        "INSERT OR REPLACE INTO checkpoints VALUES(?,?,?,?)",
        (
            "text",
            counts["planned_extent_count"],
            counts["ciphertext_bytes"],
            commitment.hexdigest(),
        ),
    )
    destination.commit()
    if (
        counts["planned_extent_count"] != EXPECTED_TEXT_EXTENTS
        or counts["ciphertext_bytes"] != EXPECTED_TEXT_CIPHERTEXT_BYTES
        or counts["message_count"]
        != counts["recognized_message_count"]
        + counts["opaque_message_count"]
    ):
        raise _error(
            "text_terminal_ledger_not_closed", "TEXT 终态账不闭合"
        )
    return counts


def _characterize_cas_object(
    cas: Any, cas_object: Any
) -> dict[str, Any]:
    from wechat_archive.experiments.official_backup_packed_cas import (
        PackedSliceReader,
    )

    def open_value() -> Any:
        if cas_object.reused:
            return cas.open_slice(cas_object.sha256)
        return PackedSliceReader(
            cas.packs / cas_object.pack_name,
            cas_object.offset,
            cas_object.size,
        )

    supported = {"BMP", "GIF", "JPEG", "PNG", "TIFF", "WEBP"}
    try:
        with open_value() as raw:
            with Image.open(raw) as probe:
                family = (probe.format or "").upper()
                width, height = probe.size
                frames = int(getattr(probe, "n_frames", 1))
                if (
                    family not in supported
                    or frames != 1
                    or width <= 0
                    or height <= 0
                    or width * height > 100_000_000
                ):
                    return {
                        "decode_state": "opaque_non_static_image",
                        "format_family": (
                            family.casefold() if family else None
                        ),
                        "width": None,
                        "height": None,
                    }
                probe.verify()
        with open_value() as raw:
            with Image.open(raw) as decoded:
                decoded.load()
                if decoded.size != (width, height):
                    raise ValueError("image dimensions changed")
        return {
            "decode_state": "decoded_static_image",
            "format_family": family.casefold(),
            "width": width,
            "height": height,
        }
    except UnidentifiedImageError:
        return {
            "decode_state": "opaque_unrecognized",
            "format_family": None,
            "width": None,
            "height": None,
        }
    except (
        OSError,
        SyntaxError,
        ValueError,
        Image.DecompressionBombError,
    ):
        return {
            "decode_state": "opaque_decode_failed",
            "format_family": None,
            "width": None,
            "height": None,
        }


def _load_media_associations(
    aggregate: sqlite3.Connection,
) -> list[tuple[int, str, int]]:
    rows: list[tuple[int, str, int]] = []
    for row in _iter_rows(
        aggregate.execute(
            "SELECT MediaId,MediaIdStr,MsgSegmentId FROM MsgMedia "
            "ORDER BY rowid"
        )
    ):
        if (
            len(row) != 3
            or type(row[0]) is not int
            or not isinstance(row[1], str)
            or not row[1]
            or "\x00" in row[1]
            or type(row[2]) is not int
        ):
            raise _error(
                "media_association_invalid", "MEDIA association 行无效"
            )
        rows.append((row[0], row[1], row[2]))
    return rows


def _materialize_media(
    aggregate: sqlite3.Connection,
    destination: sqlite3.Connection,
    *,
    snapshot_root: Path,
    records: dict[str, dict[str, Any]],
    snapshot_manifest_sha256: str,
    key_bytes: bytearray,
    cas_root: Path,
) -> dict[str, int]:
    from wechat_archive.experiments.official_backup_packed_cas import (
        AesStreamError,
        PackedCas,
        decrypt_aes128_ecb_pkcs7_fragments,
    )

    container_sizes = _container_sizes(records, "media")
    associations = _load_media_associations(aggregate)
    counts = {
        "planned_object_count": 0,
        "fragment_count": 0,
        "ciphertext_bytes": 0,
        "static_object_count": 0,
        "opaque_object_count": 0,
        "failed_object_count": 0,
        "cas_reference_count": 0,
        "cas_unique_object_count": 0,
        "cas_unique_bytes": 0,
        "association_row_count": len(associations),
    }
    existing = destination.execute(
        "SELECT terminal_status,count(*),"
        "coalesce(sum(fragment_count),0),"
        "coalesce(sum(ciphertext_bytes),0) "
        "FROM media_objects GROUP BY terminal_status"
    ).fetchall()
    for status, amount, fragments, ciphertext in existing:
        counts["planned_object_count"] += amount
        counts["fragment_count"] += fragments
        counts["ciphertext_bytes"] += ciphertext
        counts[f"{status}_object_count"] += amount
        if status != "failed":
            counts["cas_reference_count"] += amount
    row = destination.execute(
        "SELECT count(*),coalesce(sum(plaintext_bytes),0) FROM cas_objects"
    ).fetchone()
    counts["cas_unique_object_count"] = row[0]
    counts["cas_unique_bytes"] = row[1]

    batch_objects = 0
    batch_ciphertext = 0
    commitment = hashlib.sha256(b"wp32-m1-media-ledger-v1\0")
    for row in destination.execute(
        "SELECT media_occurrence_id,canonical_plan_sha256,"
        "plaintext_sha256,terminal_status FROM media_objects "
        "ORDER BY map_key COLLATE BINARY"
    ):
        commitment.update(
            canonical_json(
                {
                    "canonical_plan_sha256": row[1],
                    "media_occurrence_id": row[0],
                    "plaintext_sha256": row[2],
                    "terminal_status": row[3],
                }
            )
        )
    cas = PackedCas(
        cas_root,
        destination,
        pack_size_bytes=PACK_SIZE_BYTES,
        repair_uncommitted_tail=True,
        protect_file=_protect_private_file,
    )
    try:
        with _SnapshotContainerReader(
            snapshot_root, records, category="media"
        ) as reader:
            cursor = aggregate.execute(
                "SELECT MapKey,InnerOffSet,Length,TotalLen,OffSet,FileName "
                "FROM MsgFileSegment "
                "ORDER BY MapKey COLLATE BINARY,InnerOffSet,rowid"
            )
            current: str | None = None
            rows: list[Sequence[Any]] = []

            def checkpoint() -> None:
                nonlocal batch_objects, batch_ciphertext
                cas.commit()
                destination.execute(
                    "INSERT OR REPLACE INTO checkpoints VALUES(?,?,?,?)",
                    (
                        "media",
                        counts["planned_object_count"],
                        counts["ciphertext_bytes"],
                        commitment.hexdigest(),
                    ),
                )
                destination.commit()
                batch_objects = 0
                batch_ciphertext = 0

            def finalize_group(
                map_key: str, group_rows: Sequence[Sequence[Any]]
            ) -> None:
                nonlocal batch_objects, batch_ciphertext
                fragments, summary = _normalized_media_fragments(
                    group_rows, container_sizes=container_sizes
                )
                occurrence_id = media_occurrence_id(
                    snapshot_manifest_sha256=snapshot_manifest_sha256,
                    map_key=map_key,
                    canonical_plan_sha256=summary[
                        "plan_fingerprint_sha256"
                    ],
                )
                if (
                    destination.execute(
                        "SELECT 1 FROM media_objects "
                        "WHERE media_occurrence_id=?",
                        (occurrence_id,),
                    ).fetchone()
                    is not None
                ):
                    return

                def cipher_chunks() -> Iterator[bytes]:
                    for fragment in fragments:
                        yield from reader.iter_range(
                            fragment["container"],
                            fragment["source_offset"],
                            fragment["length"],
                        )

                error_code: str | None = None
                cas_object: Any = None
                receipt: Any = None
                characterization: dict[str, Any] = {
                    "decode_state": None,
                    "format_family": None,
                    "width": None,
                    "height": None,
                }
                terminal_status = "failed"
                try:
                    generated = cas.put_generated(
                        lambda output: decrypt_aes128_ecb_pkcs7_fragments(
                            cipher_chunks(),
                            key_bytes,
                            output,
                            expected_ciphertext_bytes=summary[
                                "total_length"
                            ],
                            maximum_ciphertext_bytes=(
                                MEDIA_CAS_CAP_BYTES
                            ),
                        ),
                        expected_max_size=summary["total_length"],
                    )
                    cas_object = generated.object
                    receipt = generated.producer_result
                    characterization = _characterize_cas_object(
                        cas, cas_object
                    )
                    terminal_status = (
                        "static"
                        if characterization["decode_state"]
                        == "decoded_static_image"
                        else "opaque"
                    )
                except AesStreamError as exc:
                    error_code = "media_aes_or_padding_invalid"
                    if not str(exc):
                        error_code = "media_decrypt_failed"
                if cas_object is not None:
                    destination.execute(
                        "INSERT OR IGNORE INTO cas_objects VALUES(?,?,?,?,?)",
                        (
                            cas_object.sha256,
                            cas_object.size,
                            int(cas_object.pack_name[5:11]),
                            cas_object.offset,
                            cas_object.size,
                        ),
                    )
                destination.execute(
                    "INSERT INTO media_objects VALUES("
                    "?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        occurrence_id,
                        map_key,
                        summary["plan_fingerprint_sha256"],
                        len(fragments),
                        summary["total_length"],
                        (
                            receipt.ciphertext_sha256
                            if receipt is not None
                            else None
                        ),
                        (
                            cas_object.sha256
                            if cas_object is not None
                            else None
                        ),
                        (
                            cas_object.size
                            if cas_object is not None
                            else None
                        ),
                        (
                            int(cas_object.pack_name[5:11])
                            if cas_object is not None
                            else None
                        ),
                        (
                            cas_object.offset
                            if cas_object is not None
                            else None
                        ),
                        characterization["decode_state"],
                        characterization["format_family"],
                        characterization["width"],
                        characterization["height"],
                        terminal_status,
                        error_code,
                    ),
                )
                destination.executemany(
                    "INSERT INTO media_fragments VALUES(?,?,?,?,?,?)",
                    (
                        (
                            occurrence_id,
                            ordinal,
                            reader.record(fragment["container"])[
                                "sha256"
                            ],
                            fragment["inner_offset"],
                            fragment["source_offset"],
                            fragment["length"],
                        )
                        for ordinal, fragment in enumerate(fragments)
                    ),
                )
                if cas_object is not None:
                    counts["cas_reference_count"] += 1
                    if not cas_object.reused:
                        counts["cas_unique_object_count"] += 1
                        counts["cas_unique_bytes"] += cas_object.size
                counts["planned_object_count"] += 1
                counts["fragment_count"] += len(group_rows)
                counts["ciphertext_bytes"] += summary["total_length"]
                counts[f"{terminal_status}_object_count"] += 1
                batch_objects += 1
                batch_ciphertext += summary["total_length"]
                commitment.update(
                    canonical_json(
                        {
                            "canonical_plan_sha256": summary[
                                "plan_fingerprint_sha256"
                            ],
                            "media_occurrence_id": occurrence_id,
                            "plaintext_sha256": (
                                cas_object.sha256
                                if cas_object is not None
                                else None
                            ),
                            "terminal_status": terminal_status,
                        }
                    )
                )
                if (
                    batch_objects >= MEDIA_BATCH_OBJECTS
                    or batch_ciphertext >= MEDIA_BATCH_BYTES
                ):
                    checkpoint()

            sentinel = object()
            current_value: Any = sentinel
            for row_value in _iter_rows(cursor):
                key = row_value[0] if row_value else None
                if not isinstance(key, str) or not key or "\x00" in key:
                    raise _error(
                        "media_map_key_invalid", "MEDIA MapKey 无效"
                    )
                if current_value is sentinel:
                    current_value = key
                elif key != current_value:
                    finalize_group(current_value, rows)
                    rows = []
                    current_value = key
                rows.append(row_value)
            if current_value is not sentinel:
                finalize_group(current_value, rows)
            checkpoint()
    except Exception:
        cas.abort_pending()
        raise
    finally:
        cas.close()

    if (
        counts["planned_object_count"] != EXPECTED_MEDIA_OBJECTS
        or counts["fragment_count"] != EXPECTED_MEDIA_FRAGMENTS
        or counts["ciphertext_bytes"] != EXPECTED_MEDIA_CIPHERTEXT_UPPER_BYTES
        or counts["planned_object_count"]
        != counts["static_object_count"]
        + counts["opaque_object_count"]
        + counts["failed_object_count"]
        or counts["cas_reference_count"]
        != counts["static_object_count"] + counts["opaque_object_count"]
        or counts["cas_unique_bytes"] > MEDIA_CAS_CAP_BYTES
    ):
        raise _error(
            "media_terminal_ledger_not_closed", "MEDIA 终态账不闭合"
        )

    occurrence_for_media_id = {
        int(map_key): occurrence_id
        for map_key, occurrence_id in destination.execute(
            "SELECT map_key,media_occurrence_id FROM media_objects"
        )
    }
    if any(
        media_id not in occurrence_for_media_id
        for media_id, _identifier, _segment_id in associations
    ):
        raise _error(
            "media_association_not_closed",
            "MsgMedia 到 MEDIA object 的归属不闭合",
        )
    # Resume may enter here after MEDIA and association rows were committed but
    # a later resolution/pointer/report step failed.  Rebuild this private
    # derived ledger transactionally from the immutable aggregate DB.
    destination.execute("DELETE FROM media_identifiers")
    destination.executemany(
        "INSERT INTO media_identifiers VALUES(?,?,?,?)",
        (
            (
                media_id,
                identifier,
                segment_id,
                occurrence_for_media_id.get(media_id),
            )
            for media_id, identifier, segment_id in associations
        ),
    )
    destination.commit()
    return counts


def _resolve_message_media(
    connection: sqlite3.Connection,
) -> dict[str, int]:
    counts = {"resolved": 0, "missing": 0, "ambiguous": 0}
    cursor = connection.execute(
        "SELECT r.message_occurrence_id,r.media_ordinal,"
        "r.media_identifier,"
        "group_concat(DISTINCT i.media_occurrence_id),"
        "count(DISTINCT i.media_occurrence_id) "
        "FROM message_media_refs AS r "
        "LEFT JOIN media_identifiers AS i "
        "ON i.media_identifier=r.media_identifier "
        "GROUP BY r.message_occurrence_id,r.media_ordinal,"
        "r.media_identifier "
        "ORDER BY r.message_occurrence_id,r.media_ordinal"
    )
    pending: list[tuple[Any, ...]] = []
    for message_id, ordinal, _identifier, joined, amount in _iter_rows(
        cursor
    ):
        if amount == 1:
            status = "resolved"
            occurrence_id = joined
        elif amount == 0:
            status = "missing"
            occurrence_id = None
        else:
            status = "ambiguous"
            occurrence_id = None
        counts[status] += 1
        pending.append((message_id, ordinal, occurrence_id, status))
        if len(pending) >= 4096:
            connection.executemany(
                "INSERT OR REPLACE INTO message_media_resolution "
                "VALUES(?,?,?,?)",
                pending,
            )
            pending.clear()
    if pending:
        connection.executemany(
            "INSERT OR REPLACE INTO message_media_resolution VALUES(?,?,?,?)",
            pending,
        )

    current: str | None = None
    variants: list[tuple[Any, ...]] = []

    def finalize() -> None:
        if current is None or not variants:
            return
        preferred = _choose_preferred_variant(variants)
        connection.execute(
            "INSERT OR REPLACE INTO message_media_preferences "
            "VALUES(?,?,?,?,0)",
            (
                current,
                preferred,
                IMAGE_PREFERENCE_VERSION,
                "highest_available_variant",
            ),
        )

    for row in _iter_rows(
        connection.execute(
            "SELECT r.message_occurrence_id,o.media_occurrence_id,"
            "o.decode_state,o.plaintext_bytes,o.width,o.height "
            "FROM message_media_resolution AS r "
            "JOIN media_objects AS o "
            "ON o.media_occurrence_id=r.media_occurrence_id "
            "WHERE r.resolution_status='resolved' "
            "AND o.terminal_status IN ('static','opaque') "
            "ORDER BY r.message_occurrence_id,o.media_occurrence_id"
        )
    ):
        message_id = row[0]
        if current is None:
            current = message_id
        elif message_id != current:
            finalize()
            variants = []
            current = message_id
        variants.append((row[1], row[2], row[3], row[4], row[5]))
    finalize()
    connection.commit()
    total_refs = connection.execute(
        "SELECT count(*) FROM message_media_refs"
    ).fetchone()[0]
    if total_refs != sum(counts.values()):
        raise _error(
            "message_media_resolution_not_closed",
            "TEXT→MEDIA reference 终态账不闭合",
        )
    return counts


def _choose_preferred_variant(
    variants: Sequence[tuple[Any, ...]],
) -> str:
    if not variants:
        raise _error(
            "media_preference_empty", "图片 preference 候选为空"
        )
    ranked = sorted(
        variants,
        key=lambda row: (
            -int(row[1] == "decoded_static_image"),
            -(int(row[3] or 0) * int(row[4] or 0)),
            -min(int(row[3] or 0), int(row[4] or 0)),
            -int(row[2] or 0),
            row[0],
        ),
    )
    return str(ranked[0][0])


def _materialization_report(
    *,
    code_commit: str,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    schema_manifest_sha256: str,
    p2_id: str,
    p2_manifest_sha256: str,
    snapshot_id: str,
    snapshot_manifest_sha256: str,
    plan_id: str,
    plan_manifest_sha256: str,
    materialization_id: str,
    budget: dict[str, int],
    text: dict[str, int],
    media: dict[str, int],
    resolution: dict[str, int],
    active_pointer_commitments_sha256: Sequence[str] = (),
) -> dict[str, Any]:
    return {
        "artifact_kind": ARTIFACT_KIND,
        "bindings": {
            "code_commit": code_commit,
            "intake_artifact_id": intake_id,
            "intake_manifest_sha256": intake_manifest_sha256,
            "keyring_id": keyring_id,
            "p2_artifact_id": p2_id,
            "p2_manifest_sha256": p2_manifest_sha256,
            "plan_artifact_id": plan_id,
            "plan_manifest_sha256": plan_manifest_sha256,
            "schema_artifact_id": schema_id,
            "schema_manifest_sha256": schema_manifest_sha256,
            "snapshot_id": snapshot_id,
            "snapshot_manifest_sha256": snapshot_manifest_sha256,
            "source_id": source_id,
        },
        "budget": budget,
        "contracts": {
            "cas_physical_copy_count": 1,
            "ciphertext_object_copy_persisted": False,
            "image_preference_algorithm": IMAGE_PREFERENCE_VERSION,
            "media_variant_occurrence_id_version": (
                MEDIA_OCCURRENCE_VERSION
            ),
            "message_occurrence_id_version": MESSAGE_OCCURRENCE_VERSION,
            "original_role_verified": False,
        },
        "coverage": {
            "backupfiles_live_source_accessed": False,
            "chat_body_exported": False,
            "chat_body_persisted_private_authority_candidate": True,
            "chat_body_read": True,
            "checkpoint_kind": "sealed_snapshot_inventory",
            "cursor": None,
            "existing_active_pointer_modified": False,
            "existing_archive_cas_modified": False,
            "full_backup_snapshot_verified": True,
            "historical_backfill_complete": False,
            "media_payload_read": True,
            "semantic_coverage_complete": False,
            "semantic_interpretation": (
                "historical_semantic_candidate_v1"
            ),
            "source_byte_coverage_complete": True,
            "text_payload_read": True,
        },
        "format": {
            "aes_profile": "aes_128_ecb_passphrase_prefix_16_pkcs7_strict",
            "current_protobuf_schema_status": "unknown",
            "protobuf_schema_verified": False,
        },
        "materialization_artifact_id": materialization_id,
        "materializer_version": MATERIALIZER_VERSION,
        "media": media,
        "message_media_resolution": resolution,
        "protected_active_pointer_commitments_sha256": list(
            active_pointer_commitments_sha256
        ),
        "protected_active_pointer_count": len(
            active_pointer_commitments_sha256
        ),
        "schema_version": 1,
        "source_type": SOURCE_TYPE,
        "text": text,
    }


def create_official_backup_full_materialization(
    *,
    snapshot_root: Path,
    intake_root: Path,
    keyring_path: Path,
    schema_root: Path,
    p2_root: Path,
    plan_root: Path,
    output_root: Path,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    schema_manifest_sha256: str,
    p2_id: str,
    p2_manifest_sha256: str,
    snapshot_id: str,
    snapshot_manifest_sha256: str,
    plan_id: str,
    plan_manifest_sha256: str,
    materialization_id: str,
    operation_id: str,
    code_commit: str,
    budget_bytes: int = SPACE_BUDGET_BYTES,
    resume: bool = False,
    protected_active_pointer_paths: Sequence[Path] = (),
) -> dict[str, Any]:
    _validate_inputs(
        source_id=source_id,
        intake_id=intake_id,
        keyring_id=keyring_id,
        schema_id=schema_id,
        snapshot_id=snapshot_id,
        plan_id=plan_id,
        materialization_id=materialization_id,
        operation_id=operation_id,
        code_commit=code_commit,
        hashes=(
            (intake_manifest_sha256, "intake_manifest_sha256"),
            (schema_manifest_sha256, "schema_manifest_sha256"),
            (p2_manifest_sha256, "p2_manifest_sha256"),
            (snapshot_manifest_sha256, "snapshot_manifest_sha256"),
            (plan_manifest_sha256, "plan_manifest_sha256"),
        ),
    )
    if len(protected_active_pointer_paths) != 5:
        raise _error(
            "active_pointer_set_invalid",
            "必须精确保护五个既有 active pointer",
        )
    _protect_write_roots(
        output_root,
        protected_inputs=(
            snapshot_root,
            intake_root,
            keyring_path,
            schema_root,
            p2_root,
            plan_root,
            *protected_active_pointer_paths,
        ),
        write_targets=(
            Path("staging") / f"{materialization_id}.staging",
            Path("derived") / materialization_id,
            Path("runtime") / operation_id,
        ),
    )
    output = _safe_output_root(output_root, intake_root)
    for name in ("staging", "derived", "runtime"):
        (output / name).mkdir(exist_ok=True)
    staging = output / "staging" / f"{materialization_id}.staging"
    destination = output / "derived" / materialization_id
    if os.path.lexists(destination):
        raise _error("artifact_conflict", "materialization 已发布")
    if resume:
        if not staging.is_dir():
            raise _error("resume_staging_missing", "resume staging 不存在")
    elif os.path.lexists(staging):
        raise _error("artifact_conflict", "materialization staging 已存在")

    plan_report = _read_plan_report(
        plan_root,
        plan_id=plan_id,
        plan_manifest_sha256=plan_manifest_sha256,
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_id=keyring_id,
        schema_id=schema_id,
        schema_manifest_sha256=schema_manifest_sha256,
        snapshot_id=snapshot_id,
        snapshot_manifest_sha256=snapshot_manifest_sha256,
    )
    _p2_binding(
        p2_root,
        p2_id=p2_id,
        p2_manifest_sha256=p2_manifest_sha256,
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_id=keyring_id,
        schema_id=schema_id,
        schema_manifest_sha256=schema_manifest_sha256,
    )
    completed_media_ciphertext_bytes = 0
    if resume:
        _audit_private_directory(staging)
        resume_database = None
        try:
            resume_database = _open_materialization_database(
                staging / DATABASE_NAME, writable=False
            )
            completed_media_ciphertext_bytes = resume_database.execute(
                "SELECT coalesce(sum(ciphertext_bytes),0) "
                "FROM media_objects"
            ).fetchone()[0]
        except sqlite3.DatabaseError as exc:
            raise _error(
                "resume_database_invalid",
                "resume materialization DB 无效",
            ) from exc
        finally:
            if resume_database is not None:
                resume_database.close()
    budget = _budget_gate(
        output,
        plan_report=plan_report,
        budget_bytes=budget_bytes,
        completed_media_ciphertext_bytes=(
            completed_media_ciphertext_bytes
        ),
    )
    operation = _operation_start(
        output,
        operation_id,
        code_commit,
        materialization_id=materialization_id,
        resume=resume,
    )
    if resume:
        _audit_private_directory(operation)
    else:
        _protect_private_directory(operation)
    active_pointer_commitments = _pointer_commitments(
        protected_active_pointer_paths
    )
    key = None
    aggregate = None
    materialization = None
    try:
        with _GlobalObservationLock():
            snapshot, records, _snapshot_report = _snapshot_payload_records(
                snapshot_root,
                snapshot_id=snapshot_id,
                snapshot_manifest_sha256=snapshot_manifest_sha256,
                source_id=source_id,
            )
            if resume:
                attempt = 1
                while os.path.lexists(
                    operation / f"db-scratch-resume-{attempt:03d}"
                ):
                    attempt += 1
                scratch = operation / f"db-scratch-resume-{attempt:03d}"
            else:
                scratch = operation / "db-scratch"
            if os.path.lexists(scratch):
                raise _error(
                    "resume_db_scratch_conflict",
                    "resume DB scratch 已存在，停止避免覆盖",
                )
            copied, triplet_bytes = _copy_snapshot_triplet(
                snapshot, records, scratch
            )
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
            aggregate = _open_aggregate_database(
                scratch / "Backup.db", key
            )
            aggregate.execute("PRAGMA query_only=ON")
            aggregate.execute("PRAGMA trusted_schema=OFF")
            _run_integrity_checks(aggregate)
            query_budget = _QueryBudget(
                vm_step_budget=PLAN_QUERY_VM_STEP_BUDGET,
                wall_clock_seconds=PLAN_QUERY_WALL_CLOCK_SECONDS,
            )
            _install_budget(
                aggregate,
                query_budget,
                error_code="materialization_query_budget_unavailable",
                public_message=(
                    "official backup full materialization 查询预算不可用"
                ),
            )
            try:
                recalculated = compute_full_plan(
                    aggregate,
                    records=records,
                    snapshot_total_bytes=_tree_logical_bytes(snapshot),
                    triplet_bytes=triplet_bytes,
                    budget_bytes=budget_bytes,
                )
            finally:
                _clear_budget(aggregate)
            if recalculated != plan_report["full_plan"]:
                raise _error(
                    "plan_recalculation_mismatch", "P1 plan 独立重算不一致"
                )

            if not resume:
                staging.mkdir()
                _protect_private_directory(staging)
                materialization = _create_database(
                    staging / DATABASE_NAME
                )
                _protect_private_file(staging / DATABASE_NAME)
                materialization.executemany(
                    "INSERT INTO metadata VALUES(?,?)",
                    (
                        ("source_type", SOURCE_TYPE),
                        ("snapshot_id", snapshot_id),
                        (
                            "snapshot_manifest_sha256",
                            snapshot_manifest_sha256,
                        ),
                        ("plan_artifact_id", plan_id),
                        ("plan_manifest_sha256", plan_manifest_sha256),
                        ("materializer_version", MATERIALIZER_VERSION),
                        (
                            "semantic_status",
                            "historical_semantic_candidate_v1",
                        ),
                        ("checkpoint_kind", "sealed_snapshot_inventory"),
                        ("cursor", "null"),
                    ),
                )
                materialization.commit()
            else:
                materialization = _open_materialization_database(
                    staging / DATABASE_NAME, writable=True
                )
                _audit_private_file(staging / DATABASE_NAME)
                metadata = dict(
                    materialization.execute(
                        "SELECT key,value FROM metadata"
                    )
                )
                if (
                    metadata.get("snapshot_id") != snapshot_id
                    or metadata.get("snapshot_manifest_sha256")
                    != snapshot_manifest_sha256
                    or metadata.get("plan_artifact_id") != plan_id
                    or metadata.get("plan_manifest_sha256")
                    != plan_manifest_sha256
                    or metadata.get("materializer_version")
                    != MATERIALIZER_VERSION
                ):
                    raise _error(
                        "resume_binding_invalid",
                        "resume materialization 绑定无效",
                    )

            text = _materialize_text(
                aggregate,
                materialization,
                snapshot_root=snapshot,
                records=records,
                snapshot_manifest_sha256=snapshot_manifest_sha256,
                key_bytes=key.value,
            )
            media = _materialize_media(
                aggregate,
                materialization,
                snapshot_root=snapshot,
                records=records,
                snapshot_manifest_sha256=snapshot_manifest_sha256,
                key_bytes=key.value,
                cas_root=staging / "cas",
            )
            resolution = _resolve_message_media(materialization)
            if (
                _pointer_commitments(protected_active_pointer_paths)
                != active_pointer_commitments
            ):
                raise _error(
                    "active_pointer_changed",
                    "active pointer 在 materialization 期间发生变化",
                )
            violations = materialization.execute(
                "PRAGMA foreign_key_check"
            ).fetchall()
            if violations:
                raise _error(
                    "foreign_key_check_failed",
                    "materialization 外键检查失败",
                )
            materialization.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            materialization.execute("PRAGMA journal_mode=DELETE")
            materialization.commit()
            materialization.close()
            materialization = None
            report = _materialization_report(
                code_commit=code_commit,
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
                budget=budget,
                text=text,
                media=media,
                resolution=resolution,
                active_pointer_commitments_sha256=(
                    active_pointer_commitments
                ),
            )
            _reject_sensitive_output(report)
            write_json(staging / REPORT_NAME, report)
            _state(
                operation,
                code_commit=code_commit,
                materialization_id=materialization_id,
                operation_id=operation_id,
                state="created_staging",
            )
            return {
                "materialization_artifact_id": materialization_id,
                "state": "created_staging",
                "text_extent_count": text["planned_extent_count"],
                "media_object_count": media["planned_object_count"],
                "cas_unique_bytes": media["cas_unique_bytes"],
                "published": False,
            }
    except Exception as exc:
        _state(
            operation,
            code_commit=code_commit,
            materialization_id=materialization_id,
            operation_id=operation_id,
            state="failed",
            error_code=getattr(exc, "code", "materialization_create_failed"),
        )
        raise
    finally:
        if materialization is not None:
            materialization.close()
        if aggregate is not None:
            aggregate.close()
        if key is not None:
            key.clear()


class _HashingNullWriter:
    def __init__(self):
        self.digest = hashlib.sha256()
        self.size = 0

    def write(self, value: bytes | bytearray | memoryview) -> int:
        view = memoryview(value).cast("B")
        self.digest.update(view)
        self.size += len(view)
        return len(view)

    def flush(self) -> None:
        return None


def _hash_regular_file(path: Path) -> dict[str, Any]:
    observed = _regular_single_link(path, "artifact_member_unsafe")
    digest = hashlib.sha256()
    try:
        with path.open("rb", buffering=0) as stream:
            before = os.fstat(stream.fileno())
            while chunk := stream.read(IO_CHUNK_BYTES):
                digest.update(chunk)
            after = os.fstat(stream.fileno())
        final = path.lstat()
        identity = (before.st_size, before.st_mtime_ns, before.st_ino)
        if identity != (
            observed.st_size,
            observed.st_mtime_ns,
            observed.st_ino,
        ) or identity != (
            after.st_size,
            after.st_mtime_ns,
            after.st_ino,
        ) or identity != (
            final.st_size,
            final.st_mtime_ns,
            final.st_ino,
        ):
            raise OSError("member changed")
        return {
            "size": observed.st_size,
            "mtime_ns": observed.st_mtime_ns,
            "sha256": digest.hexdigest(),
        }
    except OSError as exc:
        raise _error(
            "artifact_member_hash_failed", "artifact member hash 失败"
        ) from exc


def _pointer_commitments(paths: Sequence[Path]) -> tuple[str, ...]:
    commitments: list[str] = []
    folded: set[str] = set()
    for path in paths:
        try:
            safe = ensure_no_reparse_components(
                path,
                code="active_pointer_unsafe",
                public_message=(
                    "official backup full materialization active pointer "
                    "不安全"
                ),
            ).resolve(strict=True)
            key = os.path.normcase(os.fspath(safe))
            if key in folded:
                raise OSError("duplicate pointer")
            folded.add(key)
            commitments.append(_hash_regular_file(safe)["sha256"])
        except (OSError, RealDiscoveryError) as exc:
            raise _error(
                "active_pointer_unsafe",
                "active pointer 无法形成只读承诺",
            ) from exc
    return tuple(commitments)


def _verify_packed_cas(
    root: Path,
    connection: sqlite3.Connection,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    try:
        packs = connection.execute(
            "SELECT pack_id,pack_name,committed_length,sealed "
            "FROM packed_cas_packs ORDER BY pack_id"
        ).fetchall()
        objects = connection.execute(
            "SELECT o.sha256,o.size,o.pack_id,o.offset,p.pack_name "
            "FROM packed_cas_objects AS o "
            "JOIN packed_cas_packs AS p USING(pack_id) "
            "ORDER BY o.pack_id,o.offset"
        )
        expected_names = {row[1] for row in packs}
        pack_root = root / "cas" / "packs"
        actual_names = {
            path.name
            for path in pack_root.iterdir()
            if path.is_file() or path.is_symlink()
        }
        if actual_names != expected_names:
            raise OSError("pack member mismatch")
        by_pack: dict[int, list[tuple[Any, ...]]] = {}
        for row in _iter_rows(objects):
            by_pack.setdefault(row[2], []).append(tuple(row))
        manifest_records: dict[str, dict[str, Any]] = {}
        object_count = 0
        payload_bytes = 0
        pack_bytes = 0
        for expected_pack_id, (
            pack_id,
            pack_name,
            committed_length,
            sealed,
        ) in enumerate(packs):
            if (
                pack_id != expected_pack_id
                or pack_name != f"pack-{pack_id:06d}.bin"
                or type(committed_length) is not int
                or not 0 <= committed_length <= PACK_SIZE_BYTES
                or sealed not in (0, 1)
            ):
                raise OSError("pack metadata contract mismatch")
            path = pack_root / pack_name
            observed = _regular_single_link(path, "packed_cas_pack_unsafe")
            if observed.st_size != committed_length:
                raise OSError("pack committed length mismatch")
            pack_digest = hashlib.sha256()
            cursor = 0
            with path.open("rb", buffering=0) as stream:
                before = os.fstat(stream.fileno())
                for sha256, size, row_pack_id, offset, row_name in by_pack.get(
                    pack_id, []
                ):
                    if (
                        row_pack_id != pack_id
                        or row_name != pack_name
                        or offset != cursor
                        or type(size) is not int
                        or size < 0
                    ):
                        raise OSError("pack object layout mismatch")
                    object_digest = hashlib.sha256()
                    remaining = size
                    while remaining:
                        chunk = stream.read(min(IO_CHUNK_BYTES, remaining))
                        if not chunk:
                            raise OSError("pack short read")
                        pack_digest.update(chunk)
                        object_digest.update(chunk)
                        remaining -= len(chunk)
                    if object_digest.hexdigest() != sha256:
                        raise OSError("CAS object hash mismatch")
                    cursor += size
                    object_count += 1
                    payload_bytes += size
                if cursor != committed_length:
                    raise OSError("pack has gap or unindexed tail")
                after = os.fstat(stream.fileno())
            if (
                before.st_size != after.st_size
                or before.st_ino != after.st_ino
                or before.st_mtime_ns != after.st_mtime_ns
            ):
                raise OSError("pack changed")
            pack_bytes += committed_length
            manifest_records[f"cas/packs/{pack_name}"] = {
                "size": observed.st_size,
                "mtime_ns": observed.st_mtime_ns,
                "sha256": pack_digest.hexdigest(),
            }
        mismatch = connection.execute(
            "SELECT count(*) FROM ("
            "SELECT sha256,size,pack_id,offset FROM packed_cas_objects "
            "EXCEPT SELECT plaintext_sha256,plaintext_bytes,pack_id,"
            "pack_offset FROM cas_objects"
            ")"
        ).fetchone()[0] + connection.execute(
            "SELECT count(*) FROM ("
            "SELECT plaintext_sha256,plaintext_bytes,pack_id,pack_offset "
            "FROM cas_objects EXCEPT "
            "SELECT sha256,size,pack_id,offset FROM packed_cas_objects"
            ")"
        ).fetchone()[0]
        mismatch += connection.execute(
            "SELECT count(*) FROM media_objects AS m "
            "LEFT JOIN cas_objects AS c "
            "ON c.plaintext_sha256=m.plaintext_sha256 "
            "AND c.plaintext_bytes=m.plaintext_bytes "
            "AND c.pack_id=m.cas_pack_id "
            "AND c.pack_offset=m.cas_offset "
            "WHERE m.terminal_status IN ('static','opaque') "
            "AND c.plaintext_sha256 IS NULL"
        ).fetchone()[0]
        mismatch += connection.execute(
            "SELECT count(*) FROM media_objects "
            "WHERE terminal_status='failed' AND ("
            "plaintext_sha256 IS NOT NULL OR plaintext_bytes IS NOT NULL "
            "OR cas_pack_id IS NOT NULL OR cas_offset IS NOT NULL)"
        ).fetchone()[0]
        if mismatch:
            raise OSError("CAS index mirrors mismatch")
        return (
            {
                "object_count": object_count,
                "payload_bytes": payload_bytes,
                "pack_count": len(packs),
                "pack_bytes": pack_bytes,
            },
            manifest_records,
        )
    except (OSError, sqlite3.DatabaseError) as exc:
        raise _error(
            "packed_cas_verification_failed", "packed CAS 独立验证失败"
        ) from exc


def _verify_text_replay(
    aggregate: sqlite3.Connection,
    materialization: sqlite3.Connection,
    *,
    snapshot_root: Path,
    records: dict[str, dict[str, Any]],
    snapshot_manifest_sha256: str,
    key_bytes: bytearray,
) -> dict[str, int]:
    from wechat_archive.experiments.official_backup_e3 import (
        decrypt_bounded_segment,
    )
    from wechat_archive.experiments.official_backup_text_materialization import (
        TextMaterializationError,
        parse_text_extent,
    )

    counts = {
        "planned_extent_count": 0,
        "ciphertext_bytes": 0,
        "recognized_extent_count": 0,
        "partial_extent_count": 0,
        "failed_extent_count": 0,
        "message_count": 0,
        "recognized_message_count": 0,
        "opaque_message_count": 0,
        "media_reference_count": 0,
    }
    with _SnapshotContainerReader(
        snapshot_root, records, category="text"
    ) as reader:
        for offset, length, container in _iter_text_extents(aggregate):
            record = reader.record(container)
            extent_id = extent_occurrence_id(
                snapshot_manifest_sha256=snapshot_manifest_sha256,
                member_sha256=record["sha256"],
                offset=offset,
                length=length,
            )
            expected = materialization.execute(
                "SELECT container_member_sha256,source_offset,"
                "ciphertext_bytes,ciphertext_sha256,message_count,"
                "recognized_count,opaque_count,terminal_status,error_code "
                "FROM text_extent_ledger WHERE extent_occurrence_id=?",
                (extent_id,),
            ).fetchone()
            if expected is None:
                raise _error(
                    "text_replay_mismatch", "TEXT extent ledger 遗漏"
                )
            raw = bytearray()
            for chunk in reader.iter_range(container, offset, length):
                raw.extend(chunk)
            raw_sha = hashlib.sha256(raw).hexdigest()
            plaintext: bytearray | None = None
            parsed: Any = None
            error_code: str | None = None
            try:
                plaintext = decrypt_bounded_segment(
                    raw,
                    key_bytes,
                    maximum_bytes=MAX_TEXT_EXTENT_BYTES,
                )
                parsed = parse_text_extent(
                    plaintext, extent_occurrence_id=extent_id
                )
                recognized = parsed.recognized_message_count
                opaque = parsed.opaque_message_count
                terminal = "recognized" if opaque == 0 else "partial"
            except Exception as exc:
                if not isinstance(exc, TextMaterializationError) and not hasattr(
                    exc, "code"
                ):
                    raise
                terminal = "failed"
                error_code = getattr(exc, "code", "text_extent_failed")
                recognized = 0
                opaque = 0
            finally:
                clear_mutable(raw)
                if plaintext is not None:
                    clear_mutable(plaintext)
            message_count = 0 if parsed is None else parsed.message_count
            if expected != (
                record["sha256"],
                offset,
                length,
                raw_sha,
                message_count,
                recognized,
                opaque,
                terminal,
                error_code,
            ):
                raise _error(
                    "text_replay_mismatch", "TEXT extent replay 不一致"
                )
            if parsed is not None:
                expected_messages = materialization.execute(
                    "SELECT message_occurrence_id,message_ordinal,"
                    "raw_message_sha256,terminal_status,error_code "
                    "FROM message_ledger WHERE extent_occurrence_id=? "
                    "ORDER BY message_ordinal",
                    (extent_id,),
                ).fetchall()
                if len(expected_messages) != len(parsed.messages):
                    raise _error(
                        "text_replay_mismatch", "TEXT message ledger 不闭合"
                    )
                for observed, expected_message in zip(
                    parsed.messages, expected_messages, strict=True
                ):
                    if expected_message != (
                        observed.message_occurrence_id,
                        observed.ordinal,
                        observed.raw_message_sha256,
                        observed.status,
                        observed.error_code,
                    ):
                        raise _error(
                            "text_replay_mismatch",
                            "TEXT message replay 不一致",
                        )
                    if observed.status == "recognized":
                        value = observed.recognized
                        private = materialization.execute(
                            "SELECT message_type,timestamp_ms,from_user,"
                            "to_user,body,body_sha256,semantic_status "
                            "FROM messages WHERE message_occurrence_id=?",
                            (observed.message_occurrence_id,),
                        ).fetchone()
                        if private != (
                            value.message_type,
                            value.timestamp_ms,
                            value.from_user,
                            value.to_user,
                            value.body,
                            value.body_sha256,
                            "historical_semantic_candidate_v1",
                        ):
                            raise _error(
                                "text_replay_mismatch",
                                "TEXT semantic candidate replay 不一致",
                            )
                        refs = tuple(
                            row[0]
                            for row in materialization.execute(
                                "SELECT media_identifier "
                                "FROM message_media_refs "
                                "WHERE message_occurrence_id=? "
                                "ORDER BY media_ordinal",
                                (observed.message_occurrence_id,),
                            )
                        )
                        if refs != value.media_ids:
                            raise _error(
                                "text_replay_mismatch",
                                "TEXT MEDIA refs replay 不一致",
                            )
                        counts["media_reference_count"] += len(refs)
            counts["planned_extent_count"] += 1
            counts["ciphertext_bytes"] += length
            counts[f"{terminal}_extent_count"] += 1
            counts["message_count"] += message_count
            counts["recognized_message_count"] += recognized
            counts["opaque_message_count"] += opaque
    if (
        counts["planned_extent_count"] != EXPECTED_TEXT_EXTENTS
        or counts["ciphertext_bytes"] != EXPECTED_TEXT_CIPHERTEXT_BYTES
    ):
        raise _error(
            "text_replay_mismatch", "TEXT replay 分母不闭合"
        )
    return counts


def _verify_media_replay(
    aggregate: sqlite3.Connection,
    materialization: sqlite3.Connection,
    *,
    snapshot_root: Path,
    records: dict[str, dict[str, Any]],
    snapshot_manifest_sha256: str,
    key_bytes: bytearray,
    staging: Path,
) -> dict[str, int]:
    from wechat_archive.experiments.official_backup_packed_cas import (
        AesStreamError,
        PackedSliceReader,
        decrypt_aes128_ecb_pkcs7_fragments,
    )

    container_sizes = _container_sizes(records, "media")
    counts = {
        "planned_object_count": 0,
        "fragment_count": 0,
        "ciphertext_bytes": 0,
        "static_object_count": 0,
        "opaque_object_count": 0,
        "failed_object_count": 0,
        "cas_reference_count": 0,
        "cas_unique_object_count": materialization.execute(
            "SELECT count(*) FROM cas_objects"
        ).fetchone()[0],
        "cas_unique_bytes": materialization.execute(
            "SELECT coalesce(sum(plaintext_bytes),0) FROM cas_objects"
        ).fetchone()[0],
        "association_row_count": materialization.execute(
            "SELECT count(*) FROM media_identifiers"
        ).fetchone()[0],
    }
    pack_root = staging / "cas" / "packs"
    with _SnapshotContainerReader(
        snapshot_root, records, category="media"
    ) as reader:
        cursor = aggregate.execute(
            "SELECT MapKey,InnerOffSet,Length,TotalLen,OffSet,FileName "
            "FROM MsgFileSegment "
            "ORDER BY MapKey COLLATE BINARY,InnerOffSet,rowid"
        )
        current: str | None = None
        rows: list[Sequence[Any]] = []

        def finalize(
            map_key: str, group_rows: Sequence[Sequence[Any]]
        ) -> None:
            fragments, summary = _normalized_media_fragments(
                group_rows, container_sizes=container_sizes
            )
            occurrence_id = media_occurrence_id(
                snapshot_manifest_sha256=snapshot_manifest_sha256,
                map_key=map_key,
                canonical_plan_sha256=summary[
                    "plan_fingerprint_sha256"
                ],
            )
            expected = materialization.execute(
                "SELECT canonical_plan_sha256,fragment_count,"
                "ciphertext_bytes,ciphertext_sha256,plaintext_sha256,"
                "plaintext_bytes,cas_pack_id,cas_offset,decode_state,"
                "format_family,width,height,terminal_status,error_code "
                "FROM media_objects WHERE media_occurrence_id=?",
                (occurrence_id,),
            ).fetchone()
            if expected is None:
                raise _error(
                    "media_replay_mismatch", "MEDIA object ledger 遗漏"
                )
            expected_fragments = materialization.execute(
                "SELECT container_member_sha256,inner_offset,"
                "source_offset,length FROM media_fragments "
                "WHERE media_occurrence_id=? ORDER BY fragment_ordinal",
                (occurrence_id,),
            ).fetchall()
            observed_fragments = [
                (
                    reader.record(item["container"])["sha256"],
                    item["inner_offset"],
                    item["source_offset"],
                    item["length"],
                )
                for item in fragments
            ]
            if expected_fragments != observed_fragments:
                raise _error(
                    "media_replay_mismatch", "MEDIA fragment replay 不一致"
                )

            def chunks() -> Iterator[bytes]:
                for fragment in fragments:
                    yield from reader.iter_range(
                        fragment["container"],
                        fragment["source_offset"],
                        fragment["length"],
                    )

            sink = _HashingNullWriter()
            receipt: Any = None
            replay_error: str | None = None
            try:
                receipt = decrypt_aes128_ecb_pkcs7_fragments(
                    chunks(),
                    key_bytes,
                    sink,
                    expected_ciphertext_bytes=summary["total_length"],
                    maximum_ciphertext_bytes=MEDIA_CAS_CAP_BYTES,
                )
            except AesStreamError:
                replay_error = "media_aes_or_padding_invalid"
            (
                plan_sha,
                fragment_count,
                ciphertext_bytes,
                ciphertext_sha,
                plaintext_sha,
                plaintext_bytes,
                pack_id,
                pack_offset,
                decode_state,
                format_family,
                width,
                height,
                terminal,
                error_code,
            ) = expected
            if (
                plan_sha != summary["plan_fingerprint_sha256"]
                or fragment_count != len(fragments)
                or ciphertext_bytes != summary["total_length"]
            ):
                raise _error(
                    "media_replay_mismatch", "MEDIA plan replay 不一致"
                )
            if terminal == "failed":
                if receipt is not None or error_code != replay_error:
                    raise _error(
                        "media_replay_mismatch",
                        "MEDIA failed outcome replay 不一致",
                    )
            else:
                if (
                    receipt is None
                    or replay_error is not None
                    or receipt.ciphertext_sha256 != ciphertext_sha
                    or receipt.plaintext_sha256 != plaintext_sha
                    or receipt.plaintext_bytes != plaintext_bytes
                    or sink.digest.hexdigest() != plaintext_sha
                    or sink.size != plaintext_bytes
                ):
                    raise _error(
                        "media_replay_mismatch",
                        "MEDIA plaintext replay 不一致",
                    )
                packed = SimpleNamespace(
                    sha256=plaintext_sha,
                    size=plaintext_bytes,
                    pack_name=f"pack-{pack_id:06d}.bin",
                    offset=pack_offset,
                    reused=False,
                )
                cas_view = SimpleNamespace(packs=pack_root)
                characterization = _characterize_cas_object(
                    cas_view, packed
                )
                if (
                    characterization["decode_state"] != decode_state
                    or characterization["format_family"] != format_family
                    or characterization["width"] != width
                    or characterization["height"] != height
                    or terminal
                    != (
                        "static"
                        if decode_state == "decoded_static_image"
                        else "opaque"
                    )
                    or error_code is not None
                ):
                    raise _error(
                        "media_replay_mismatch",
                        "MEDIA characterization replay 不一致",
                    )
                counts["cas_reference_count"] += 1
            counts["planned_object_count"] += 1
            counts["fragment_count"] += len(group_rows)
            counts["ciphertext_bytes"] += summary["total_length"]
            counts[f"{terminal}_object_count"] += 1

        sentinel = object()
        current_value: Any = sentinel
        for row in _iter_rows(cursor):
            key = row[0] if row else None
            if not isinstance(key, str) or not key:
                raise _error(
                    "media_replay_mismatch", "MEDIA MapKey replay 无效"
                )
            if current_value is sentinel:
                current_value = key
            elif key != current_value:
                finalize(current_value, rows)
                rows = []
                current_value = key
            rows.append(row)
        if current_value is not sentinel:
            finalize(current_value, rows)
    if (
        counts["planned_object_count"] != EXPECTED_MEDIA_OBJECTS
        or counts["fragment_count"] != EXPECTED_MEDIA_FRAGMENTS
        or counts["ciphertext_bytes"] != EXPECTED_MEDIA_CIPHERTEXT_UPPER_BYTES
    ):
        raise _error(
            "media_replay_mismatch", "MEDIA replay 分母不闭合"
        )
    return counts


def _verify_association_resolution_preferences(
    aggregate: sqlite3.Connection,
    materialization: sqlite3.Connection,
) -> dict[str, int]:
    media_by_id: dict[int, str] = {}
    for map_key, occurrence_id in materialization.execute(
        "SELECT map_key,media_occurrence_id FROM media_objects"
    ):
        try:
            media_id = int(map_key, 10)
        except (TypeError, ValueError) as exc:
            raise _error(
                "media_association_replay_mismatch",
                "MEDIA map key 不能绑定 MediaId",
            ) from exc
        if str(media_id) != map_key or media_id in media_by_id:
            raise _error(
                "media_association_replay_mismatch",
                "MEDIA map key 到 MediaId 不唯一",
            )
        media_by_id[media_id] = occurrence_id

    identifiers: dict[str, set[str]] = {}
    aggregate_rows = aggregate.execute(
        "SELECT MediaId,MediaIdStr,MsgSegmentId FROM MsgMedia "
        "ORDER BY MediaId,MediaIdStr COLLATE BINARY,MsgSegmentId,rowid"
    )
    materialized_rows = materialization.execute(
        "SELECT media_id,media_identifier,msg_segment_id,"
        "media_occurrence_id FROM media_identifiers "
        "ORDER BY media_id,media_identifier COLLATE BINARY,msg_segment_id"
    )
    association_count = 0
    sentinel = object()
    for source, stored in zip_longest(
        _iter_rows(aggregate_rows),
        _iter_rows(materialized_rows),
        fillvalue=sentinel,
    ):
        if source is sentinel or stored is sentinel:
            raise _error(
                "media_association_replay_mismatch",
                "MsgMedia association 行数不闭合",
            )
        media_id, identifier, segment_id = source
        if (
            type(media_id) is not int
            or not isinstance(identifier, str)
            or not identifier
            or "\x00" in identifier
            or type(segment_id) is not int
        ):
            raise _error(
                "media_association_replay_mismatch",
                "MsgMedia association 行无效",
            )
        occurrence_id = media_by_id.get(media_id)
        if occurrence_id is None or tuple(stored) != (
            media_id,
            identifier,
            segment_id,
            occurrence_id,
        ):
            raise _error(
                "media_association_replay_mismatch",
                "MsgMedia association exact replay 不一致",
            )
        identifiers.setdefault(identifier, set()).add(occurrence_id)
        association_count += 1

    expected_resolution = materialization.execute(
        "SELECT message_occurrence_id,media_ordinal,"
        "media_occurrence_id,resolution_status "
        "FROM message_media_resolution "
        "ORDER BY message_occurrence_id,media_ordinal"
    )
    actual_refs = materialization.execute(
        "SELECT message_occurrence_id,media_ordinal,media_identifier "
        "FROM message_media_refs "
        "ORDER BY message_occurrence_id,media_ordinal"
    )
    counts = {"resolved": 0, "missing": 0, "ambiguous": 0}
    for ref, stored in zip_longest(
        _iter_rows(actual_refs),
        _iter_rows(expected_resolution),
        fillvalue=sentinel,
    ):
        if ref is sentinel or stored is sentinel:
            raise _error(
                "media_resolution_replay_mismatch",
                "message MEDIA resolution 行数不闭合",
            )
        message_id, ordinal, identifier = ref
        matches = identifiers.get(identifier, set())
        if len(matches) == 1:
            status = "resolved"
            occurrence_id = next(iter(matches))
        elif not matches:
            status = "missing"
            occurrence_id = None
        else:
            status = "ambiguous"
            occurrence_id = None
        if tuple(stored) != (
            message_id,
            ordinal,
            occurrence_id,
            status,
        ):
            raise _error(
                "media_resolution_replay_mismatch",
                "message MEDIA resolution exact replay 不一致",
            )
        counts[status] += 1

    expected_preferences = iter(
        materialization.execute(
            "SELECT message_occurrence_id,preferred_media_occurrence_id,"
            "preference_algorithm_version,preferred_display_role,"
            "original_role_verified FROM message_media_preferences "
            "ORDER BY message_occurrence_id"
        )
    )
    current: str | None = None
    variants: list[tuple[Any, ...]] = []

    def verify_preference() -> None:
        if current is None or not variants:
            return
        expected = next(expected_preferences, sentinel)
        observed = (
            current,
            _choose_preferred_variant(variants),
            IMAGE_PREFERENCE_VERSION,
            "highest_available_variant",
            0,
        )
        if expected is sentinel or tuple(expected) != observed:
            raise _error(
                "media_preference_replay_mismatch",
                "message 图片 preference replay 不一致",
            )

    for row in _iter_rows(
        materialization.execute(
            "SELECT r.message_occurrence_id,o.media_occurrence_id,"
            "o.decode_state,o.plaintext_bytes,o.width,o.height "
            "FROM message_media_resolution AS r "
            "JOIN media_objects AS o "
            "ON o.media_occurrence_id=r.media_occurrence_id "
            "WHERE r.resolution_status='resolved' "
            "AND o.terminal_status IN ('static','opaque') "
            "ORDER BY r.message_occurrence_id,o.media_occurrence_id"
        )
    ):
        message_id = row[0]
        if current is None:
            current = message_id
        elif message_id != current:
            verify_preference()
            variants = []
            current = message_id
        variants.append((row[1], row[2], row[3], row[4], row[5]))
    verify_preference()
    if next(expected_preferences, sentinel) is not sentinel:
        raise _error(
            "media_preference_replay_mismatch",
            "message 图片 preference 存在多余行",
        )
    counts["association_row_count"] = association_count
    return counts


def _validate_creator_state(
    output: Path,
    *,
    creator_operation_id: str,
    materialization_id: str,
    code_commit: str,
) -> None:
    _validate_id(
        creator_operation_id, OPERATION_ID_PATTERN, "creator_operation_id"
    )
    try:
        path = output / "runtime" / creator_operation_id / "state.json"
        _regular_single_link(path, "creator_state_unsafe")
        state = parse_canonical_json(
            path.read_bytes(),
            code="creator_state_invalid",
            public_message=(
                "official backup full materialization creator state 无效"
            ),
        )
        if (
            state.get("operation_id") != creator_operation_id
            or state.get("materialization_artifact_id")
            != materialization_id
            or state.get("code_commit") != code_commit
            or state.get("state") != "created_staging"
        ):
            raise OSError("creator state mismatch")
    except (OSError, RealDiscoveryError) as exc:
        raise _error(
            "creator_state_invalid", "creator state 绑定无效"
        ) from exc


def _specialized_manifest(
    staging: Path,
    *,
    pack_records: dict[str, dict[str, Any]],
) -> str:
    records = dict(pack_records)
    for relative in (DATABASE_NAME, REPORT_NAME, RECEIPT_NAME):
        records[relative] = _hash_regular_file(staging / relative)
    expected = set(records)
    actual: set[str] = set()
    folded: set[str] = set()
    for path in staging.rglob("*"):
        relative = path.relative_to(staging).as_posix()
        if relative.casefold() in folded or is_reparse_point(path):
            raise _error(
                "staging_member_unsafe",
                "materialization staging 路径冲突或 reparse",
            )
        folded.add(relative.casefold())
        observed = path.lstat()
        if stat.S_ISREG(observed.st_mode):
            if observed.st_nlink != 1:
                raise _error(
                    "staging_member_unsafe",
                    "materialization staging hardlink 无效",
                )
            actual.add(relative)
        elif not stat.S_ISDIR(observed.st_mode):
            raise _error(
                "staging_member_unsafe",
                "materialization staging member 无效",
            )
    if actual != expected:
        raise _error(
            "staging_member_set_mismatch",
            "materialization staging member 集合不闭合",
        )
    manifest = {
        "schema_version": 1,
        "file_count": len(records),
        "total_size": sum(record["size"] for record in records.values()),
        "files": [
            {"path": relative, **records[relative]}
            for relative in sorted(records, key=str.casefold)
        ],
    }
    raw = write_json(staging / "manifest.json", manifest)
    return hashlib.sha256(raw).hexdigest()


def verify_and_publish_official_backup_full_materialization(
    *,
    snapshot_root: Path,
    intake_root: Path,
    keyring_path: Path,
    schema_root: Path,
    p2_root: Path,
    plan_root: Path,
    output_root: Path,
    source_id: str,
    intake_id: str,
    intake_manifest_sha256: str,
    keyring_id: str,
    schema_id: str,
    schema_manifest_sha256: str,
    p2_id: str,
    p2_manifest_sha256: str,
    snapshot_id: str,
    snapshot_manifest_sha256: str,
    plan_id: str,
    plan_manifest_sha256: str,
    materialization_id: str,
    creator_operation_id: str,
    operation_id: str,
    code_commit: str,
    budget_bytes: int = SPACE_BUDGET_BYTES,
    protected_active_pointer_paths: Sequence[Path] = (),
) -> dict[str, Any]:
    _validate_inputs(
        source_id=source_id,
        intake_id=intake_id,
        keyring_id=keyring_id,
        schema_id=schema_id,
        snapshot_id=snapshot_id,
        plan_id=plan_id,
        materialization_id=materialization_id,
        operation_id=operation_id,
        code_commit=code_commit,
        hashes=(
            (intake_manifest_sha256, "intake_manifest_sha256"),
            (schema_manifest_sha256, "schema_manifest_sha256"),
            (p2_manifest_sha256, "p2_manifest_sha256"),
            (snapshot_manifest_sha256, "snapshot_manifest_sha256"),
            (plan_manifest_sha256, "plan_manifest_sha256"),
        ),
    )
    if len(protected_active_pointer_paths) != 5:
        raise _error(
            "active_pointer_set_invalid",
            "verifier 必须精确保护五个既有 active pointer",
        )
    if creator_operation_id == operation_id:
        raise _error(
            "verifier_not_independent", "verifier operation 必须独立"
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
            p2_root,
            plan_root,
            *protected_active_pointer_paths,
        ),
        write_targets=(
            Path("staging") / f"{materialization_id}.staging",
            Path("derived") / materialization_id,
            Path("runtime") / operation_id,
        ),
    )
    output = _safe_output_root(output_root, intake_root)
    staging = output / "staging" / f"{materialization_id}.staging"
    destination = output / "derived" / materialization_id
    if os.path.lexists(destination):
        raise _error("artifact_conflict", "materialization 已发布")
    try:
        safe_staging = ensure_no_reparse_components(
            staging,
            code="staging_path_unsafe",
            public_message=(
                "official backup full materialization staging 不安全"
            ),
        ).resolve(strict=True)
        if safe_staging.parent != (output / "staging").resolve(strict=True):
            raise OSError("staging escaped")
        if os.path.lexists(staging / "COMPLETE") or os.path.lexists(
            staging / "manifest.json"
        ):
            raise OSError("creator wrote publication controls")
    except (OSError, RealDiscoveryError) as exc:
        raise _error(
            "staging_path_unsafe", "materialization staging 不安全"
        ) from exc
    _audit_private_directory(staging)
    _validate_creator_state(
        output,
        creator_operation_id=creator_operation_id,
        materialization_id=materialization_id,
        code_commit=code_commit,
    )
    plan_report = _read_plan_report(
        plan_root,
        plan_id=plan_id,
        plan_manifest_sha256=plan_manifest_sha256,
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_id=keyring_id,
        schema_id=schema_id,
        schema_manifest_sha256=schema_manifest_sha256,
        snapshot_id=snapshot_id,
        snapshot_manifest_sha256=snapshot_manifest_sha256,
    )
    _p2_binding(
        p2_root,
        p2_id=p2_id,
        p2_manifest_sha256=p2_manifest_sha256,
        source_id=source_id,
        intake_id=intake_id,
        intake_manifest_sha256=intake_manifest_sha256,
        keyring_id=keyring_id,
        schema_id=schema_id,
        schema_manifest_sha256=schema_manifest_sha256,
    )
    operation = _operation_start(
        output,
        operation_id,
        code_commit,
        materialization_id=materialization_id,
        resume=False,
    )
    _protect_private_directory(operation)
    active_pointer_commitments = _pointer_commitments(
        protected_active_pointer_paths
    )
    key = None
    aggregate = None
    materialization = None
    try:
        with _GlobalObservationLock():
            snapshot, records, _snapshot_report = _snapshot_payload_records(
                snapshot_root,
                snapshot_id=snapshot_id,
                snapshot_manifest_sha256=snapshot_manifest_sha256,
                source_id=source_id,
            )
            copied, triplet_bytes = _copy_snapshot_triplet(
                snapshot, records, operation / "db-scratch"
            )
            key = _bind_key_and_schema(
                source_id=source_id,
                intake_id=intake_id,
                intake_manifest_sha256=intake_manifest_sha256,
                keyring_id=keyring_id,
                keyring_path=keyring_path,
                schema_id=schema_id,
                schema_root=schema_root,
                schema_manifest_sha256=schema_manifest_sha256,
                database_path=operation / "db-scratch" / "Backup.db",
                database_sha256=copied["database"]["sha256"],
            )
            aggregate = _open_aggregate_database(
                operation / "db-scratch" / "Backup.db", key
            )
            aggregate.execute("PRAGMA query_only=ON")
            aggregate.execute("PRAGMA trusted_schema=OFF")
            _run_integrity_checks(aggregate)
            query_budget = _QueryBudget(
                vm_step_budget=PLAN_QUERY_VM_STEP_BUDGET,
                wall_clock_seconds=PLAN_QUERY_WALL_CLOCK_SECONDS,
            )
            _install_budget(
                aggregate,
                query_budget,
                error_code="materialization_query_budget_unavailable",
                public_message=(
                    "official backup full materialization 查询预算不可用"
                ),
            )
            try:
                recalculated = compute_full_plan(
                    aggregate,
                    records=records,
                    snapshot_total_bytes=_tree_logical_bytes(snapshot),
                    triplet_bytes=triplet_bytes,
                    budget_bytes=budget_bytes,
                )
            finally:
                _clear_budget(aggregate)
            if recalculated != plan_report["full_plan"]:
                raise _error(
                    "plan_recalculation_mismatch",
                    "verifier P1 plan 独立重算不一致",
                )
            materialization = _open_materialization_database(
                staging / DATABASE_NAME, writable=False
            )
            quick = materialization.execute("PRAGMA quick_check").fetchall()
            integrity = materialization.execute(
                "PRAGMA integrity_check"
            ).fetchall()
            foreign = materialization.execute(
                "PRAGMA foreign_key_check"
            ).fetchall()
            if quick != [("ok",)] or integrity != [("ok",)] or foreign:
                raise _error(
                    "materialization_database_invalid",
                    "materialization DB 完整性失败",
                )
            report = parse_canonical_json(
                (staging / REPORT_NAME).read_bytes(),
                code="materialization_report_invalid",
                public_message=(
                    "official backup full materialization report 无效"
                ),
            )
            _reject_sensitive_output(report)
            expected_bindings = {
                "code_commit": code_commit,
                "intake_artifact_id": intake_id,
                "intake_manifest_sha256": intake_manifest_sha256,
                "keyring_id": keyring_id,
                "p2_artifact_id": p2_id,
                "p2_manifest_sha256": p2_manifest_sha256,
                "plan_artifact_id": plan_id,
                "plan_manifest_sha256": plan_manifest_sha256,
                "schema_artifact_id": schema_id,
                "schema_manifest_sha256": schema_manifest_sha256,
                "snapshot_id": snapshot_id,
                "snapshot_manifest_sha256": snapshot_manifest_sha256,
                "source_id": source_id,
            }
            if (
                report.get("artifact_kind") != ARTIFACT_KIND
                or report.get("materialization_artifact_id")
                != materialization_id
                or report.get("bindings") != expected_bindings
                or report.get("coverage")
                != {
                    "backupfiles_live_source_accessed": False,
                    "chat_body_exported": False,
                    "chat_body_persisted_private_authority_candidate": True,
                    "chat_body_read": True,
                    "checkpoint_kind": "sealed_snapshot_inventory",
                    "cursor": None,
                    "existing_active_pointer_modified": False,
                    "existing_archive_cas_modified": False,
                    "full_backup_snapshot_verified": True,
                    "historical_backfill_complete": False,
                    "media_payload_read": True,
                    "semantic_coverage_complete": False,
                    "semantic_interpretation": (
                        "historical_semantic_candidate_v1"
                    ),
                    "source_byte_coverage_complete": True,
                    "text_payload_read": True,
                }
                or report.get("format")
                != {
                    "aes_profile": (
                        "aes_128_ecb_passphrase_prefix_16_pkcs7_strict"
                    ),
                    "current_protobuf_schema_status": "unknown",
                    "protobuf_schema_verified": False,
                }
                or report.get("contracts")
                != {
                    "cas_physical_copy_count": 1,
                    "ciphertext_object_copy_persisted": False,
                    "image_preference_algorithm": (
                        IMAGE_PREFERENCE_VERSION
                    ),
                    "media_variant_occurrence_id_version": (
                        MEDIA_OCCURRENCE_VERSION
                    ),
                    "message_occurrence_id_version": (
                        MESSAGE_OCCURRENCE_VERSION
                    ),
                    "original_role_verified": False,
                }
                or report.get("materializer_version")
                != MATERIALIZER_VERSION
                or report.get("schema_version") != 1
                or report.get("source_type") != SOURCE_TYPE
                or report.get("protected_active_pointer_count")
                != len(active_pointer_commitments)
                or report.get(
                    "protected_active_pointer_commitments_sha256"
                )
                != list(active_pointer_commitments)
                or report["budget"].get("authorized_bytes")
                != SPACE_BUDGET_BYTES
                or report["budget"].get(
                    "future_media_cas_upper_bound_bytes"
                )
                != EXPECTED_MEDIA_CIPHERTEXT_UPPER_BYTES
                or report["budget"].get("projected_scope_bytes", 1)
                > SPACE_BUDGET_BYTES
            ):
                raise _error(
                    "materialization_report_invalid",
                    "materialization report claim/binding 无效",
                )
            current_scope = _current_scope_logical_bytes(output)
            if (
                current_scope
                + MESSAGE_AUTHORITY_RESERVE_BYTES
                + COMPOSITE_AND_INDEX_RESERVE_BYTES
                + FIXED_RUNTIME_RESERVE_BYTES
                > budget_bytes
            ):
                raise _error(
                    "space_budget_exceeded",
                    "verifier 当前实际占用超过 200 GB 合同",
                )
            text = _verify_text_replay(
                aggregate,
                materialization,
                snapshot_root=snapshot,
                records=records,
                snapshot_manifest_sha256=snapshot_manifest_sha256,
                key_bytes=key.value,
            )
            media = _verify_media_replay(
                aggregate,
                materialization,
                snapshot_root=snapshot,
                records=records,
                snapshot_manifest_sha256=snapshot_manifest_sha256,
                key_bytes=key.value,
                staging=staging,
            )
            cas, pack_records = _verify_packed_cas(
                staging, materialization
            )
            association_replay = (
                _verify_association_resolution_preferences(
                    aggregate, materialization
                )
            )
            resolution = {
                status: association_replay[status]
                for status in ("resolved", "missing", "ambiguous")
            }
            if (
                report["text"] != text
                or report["media"] != media
                or report["message_media_resolution"] != resolution
                or association_replay["association_row_count"]
                != media["association_row_count"]
                or cas["object_count"] != media["cas_unique_object_count"]
                or cas["payload_bytes"] != media["cas_unique_bytes"]
            ):
                raise _error(
                    "materialization_replay_mismatch",
                    "creator/verifier 终态账不一致",
                )
            materialization.close()
            materialization = None
            receipt = {
                "backupfiles_live_source_accessed": False,
                "cas_payload_reused": True,
                "creator_operation_id": creator_operation_id,
                "independent_database_copy": True,
                "independent_media_payload_replay": True,
                "independent_media_association_replay": True,
                "independent_media_preference_replay": True,
                "independent_media_resolution_replay": True,
                "independent_packed_cas_verification": True,
                "independent_text_payload_replay": True,
                "materialization_artifact_id": materialization_id,
                "media_object_accounting_complete": True,
                "result": "success",
                "schema_version": 1,
                "text_extent_accounting_complete": True,
                "verifier_code_commit": code_commit,
                "verifier_operation_id": operation_id,
            }
            _reject_sensitive_output(receipt)
            write_json(staging / RECEIPT_NAME, receipt)
            if (
                _pointer_commitments(protected_active_pointer_paths)
                != active_pointer_commitments
            ):
                raise _error(
                    "active_pointer_changed",
                    "active pointer 在 verifier 期间发生变化",
                )
            manifest_sha256 = _specialized_manifest(
                staging, pack_records=pack_records
            )
            publish_staging_directory(
                staging,
                destination,
                manifest_sha256=manifest_sha256,
            )
            _state(
                operation,
                code_commit=code_commit,
                materialization_id=materialization_id,
                operation_id=operation_id,
                state="verified_published",
            )
            return {
                "materialization_artifact_id": materialization_id,
                "manifest_sha256": manifest_sha256,
                "state": "verified_published",
                "verifier_result": "success",
                "text_extent_count": text["planned_extent_count"],
                "media_object_count": media["planned_object_count"],
                "cas_unique_bytes": media["cas_unique_bytes"],
            }
    except Exception as exc:
        _state(
            operation,
            code_commit=code_commit,
            materialization_id=materialization_id,
            operation_id=operation_id,
            state="failed",
            error_code=getattr(exc, "code", "materialization_verify_failed"),
        )
        raise
    finally:
        if materialization is not None:
            materialization.close()
        if aggregate is not None:
            aggregate.close()
        if key is not None:
            key.clear()


def verify_published_official_backup_full_materialization(
    artifact: Path,
    *,
    expected_materialization_id: str,
    expected_manifest_sha256: str,
) -> dict[str, Any]:
    _validate_id(
        expected_materialization_id,
        MATERIALIZATION_ID_PATTERN,
        "materialization_id",
    )
    _validate_hash(expected_manifest_sha256, "manifest_sha256")
    connection = None
    try:
        root, manifest_sha256, records = _verify_manifest_artifact(artifact)
        if (
            root.name != expected_materialization_id
            or manifest_sha256 != expected_manifest_sha256
        ):
            raise OSError("artifact binding mismatch")
        report, _ = read_manifest_bound_canonical_json(
            root / REPORT_NAME,
            records[REPORT_NAME],
            code="materialization_report_invalid",
            public_message=(
                "official backup full materialization report 无效"
            ),
        )
        receipt, _ = read_manifest_bound_canonical_json(
            root / RECEIPT_NAME,
            records[RECEIPT_NAME],
            code="materialization_receipt_invalid",
            public_message=(
                "official backup full materialization receipt 无效"
            ),
        )
        if (
            report.get("artifact_kind") != ARTIFACT_KIND
            or report.get("materialization_artifact_id")
            != expected_materialization_id
            or receipt.get("materialization_artifact_id")
            != expected_materialization_id
            or receipt.get("result") != "success"
            or receipt.get("independent_database_copy") is not True
            or receipt.get("independent_text_payload_replay") is not True
            or receipt.get("independent_media_payload_replay") is not True
            or receipt.get("independent_media_association_replay")
            is not True
            or receipt.get("independent_media_resolution_replay")
            is not True
            or receipt.get("independent_media_preference_replay")
            is not True
            or receipt.get("independent_packed_cas_verification") is not True
            or receipt.get("cas_payload_reused") is not True
            or report["coverage"]["backupfiles_live_source_accessed"]
            is not False
            or report["coverage"]["existing_active_pointer_modified"]
            is not False
            or report["coverage"]["existing_archive_cas_modified"]
            is not False
            or report["coverage"]["historical_backfill_complete"]
            is not False
            or report["coverage"]["semantic_coverage_complete"] is not False
            or report["format"]["protobuf_schema_verified"] is not False
            or report["contracts"]["cas_physical_copy_count"] != 1
            or report["contracts"]["ciphertext_object_copy_persisted"]
            is not False
            or report.get("protected_active_pointer_count") != 5
            or len(
                report.get(
                    "protected_active_pointer_commitments_sha256", []
                )
            )
            != 5
            or report["text"]["planned_extent_count"]
            != EXPECTED_TEXT_EXTENTS
            or report["media"]["planned_object_count"]
            != EXPECTED_MEDIA_OBJECTS
        ):
            raise OSError("published claims mismatch")
        _reject_sensitive_output(report)
        _reject_sensitive_output(receipt)
        connection = _open_materialization_database(
            root / DATABASE_NAME, writable=False
        )
        if (
            connection.execute("PRAGMA quick_check").fetchall()
            != [("ok",)]
            or connection.execute("PRAGMA foreign_key_check").fetchall()
        ):
            raise OSError("published database invalid")
        return {
            "materialization_artifact_id": expected_materialization_id,
            "manifest_sha256": manifest_sha256,
            "verifier_result": "success",
            "text_extent_count": report["text"]["planned_extent_count"],
            "media_object_count": report["media"][
                "planned_object_count"
            ],
            "cas_unique_bytes": report["media"]["cas_unique_bytes"],
            "semantic_coverage_complete": False,
            "historical_backfill_complete": False,
        }
    except (
        KeyError,
        OSError,
        RealDiscoveryError,
        sqlite3.DatabaseError,
    ) as exc:
        raise _error(
            "published_artifact_invalid",
            "已发布 full materialization artifact 无效",
        ) from exc
    finally:
        if connection is not None:
            connection.close()

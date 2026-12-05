"""Verified official Authority release and non-active composite shadow.

The stage consumes only two already-published artifacts: the full official
materialization and one explicit PC semantic Archive Version.  It never reads
BackupFiles, copies the official CAS payload, or changes an active pointer.
"""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import stat
import struct
import time
from collections import Counter
from collections.abc import Iterable, Sequence
from itertools import zip_longest
from pathlib import Path, PurePosixPath
from typing import Any

from wechat_archive.analysis.real_artifact import (
    RealDiscoveryError,
    ensure_no_reparse_components,
    parse_canonical_json,
    publish_staging_directory,
    read_manifest_bound_canonical_json,
    verify_canonical_controls,
    verify_staging_manifest,
    write_json,
)
from wechat_archive.capture.manifest import (
    CaptureError,
    hash_stable_file,
    is_reparse_point,
)
from wechat_archive.experiments.official_backup_full_materialization import (
    ARTIFACT_KIND as MATERIALIZATION_KIND,
    DATABASE_NAME as MATERIALIZATION_DATABASE,
    MATERIALIZATION_ID_PATTERN,
    REPORT_NAME as MATERIALIZATION_REPORT,
    RECEIPT_NAME as MATERIALIZATION_RECEIPT,
    _reject_sensitive_output,
)
from wechat_archive.experiments.official_backup_key import (
    SOURCE_ID_PATTERN,
    _validate_code_commit,
    _validate_hash,
    _validate_id,
)


SOURCE_TYPE = "official_backup"
ARTIFACT_KIND = "official_backup_authority_composite_shadow"
CONTRACT_VERSION = "official-authority-composite-shadow-v1"
AUTHORITY_VERSION = "official-occurrence-authority-release-v1"
RECONCILIATION_VERSION = "cross-source-reconciliation-candidate-v1"
INCREMENTAL_CHECKPOINT_VERSION = "official-manifest-checkpoint-v1"
IMAGE_PREFERENCE_VERSION = (
    "decoded_pixel_area_short_edge_bytes_stable_id_v1"
)
A1_ID_PATTERN = re.compile(
    r"^official-backup-authority-composite-"
    r"[A-Za-z0-9][A-Za-z0-9._-]{0,91}$"
)
OPERATION_ID_PATTERN = re.compile(
    r"^wp32-a1-[A-Za-z0-9][A-Za-z0-9._-]{0,99}$"
)
PC_ARCHIVE_ID_PATTERN = re.compile(
    r"^archive-version-semantic-"
    r"[A-Za-z0-9][A-Za-z0-9._-]{0,91}$"
)
DATABASE_NAME = "official-authority-composite.sqlite"
REPORT_NAME = "authority-composite-report.json"
RECEIPT_NAME = "verification-receipt.json"
EXPECTED_ACTIVE_POINTERS = 5
MAX_ARTIFACT_BYTES = 8_000_000_000
EXPECTED_MATERIALIZATION_FILES = 21


class OfficialBackupAuthorityCompositeError(RuntimeError):
    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


def _error(
    code: str, message: str
) -> OfficialBackupAuthorityCompositeError:
    return OfficialBackupAuthorityCompositeError(
        code, f"official backup Authority/composite {message}"
    )


def _validate_inputs(
    *,
    source_id: str,
    materialization_id: str,
    pc_archive_version_id: str,
    a1_id: str,
    operation_id: str,
    code_commit: str,
    hashes: Iterable[tuple[str, str]],
) -> None:
    _validate_id(source_id, SOURCE_ID_PATTERN, "source_id")
    _validate_id(
        materialization_id,
        MATERIALIZATION_ID_PATTERN,
        "materialization_id",
    )
    _validate_id(
        pc_archive_version_id,
        PC_ARCHIVE_ID_PATTERN,
        "pc_archive_version_id",
    )
    _validate_id(a1_id, A1_ID_PATTERN, "a1_id")
    _validate_id(operation_id, OPERATION_ID_PATTERN, "operation_id")
    _validate_code_commit(code_commit)
    for value, label in hashes:
        _validate_hash(value, label)


def _regular_single_link(path: Path, code: str) -> os.stat_result:
    try:
        if is_reparse_point(path):
            raise OSError("reparse point")
        value = path.lstat()
        if not stat.S_ISREG(value.st_mode) or value.st_nlink != 1:
            raise OSError("not a single-link regular file")
        return value
    except OSError as exc:
        raise _error(code, "artifact 成员路径不安全") from exc


def _read_control_artifact(
    artifact: Path,
    *,
    expected_id: str,
    expected_manifest_sha256: str,
    code: str,
) -> tuple[Path, dict[str, dict[str, Any]]]:
    try:
        root = ensure_no_reparse_components(
            artifact,
            code=code,
            public_message="上游 artifact 路径不安全",
        ).resolve(strict=True)
        if not root.is_dir() or root.name != expected_id:
            raise OSError("artifact identity mismatch")
        manifest_path = root / "manifest.json"
        manifest_raw = manifest_path.read_bytes()
        if hashlib.sha256(manifest_raw).hexdigest() != (
            expected_manifest_sha256
        ):
            raise OSError("manifest hash mismatch")
        manifest = parse_canonical_json(
            manifest_raw,
            code=code,
            public_message="上游 artifact Manifest 无效",
        )
        verify_canonical_controls(root, expected_manifest_sha256)
        files = manifest.get("files")
        if (
            not isinstance(manifest, dict)
            or manifest.get("schema_version") != 1
            or type(manifest.get("file_count")) is not int
            or type(manifest.get("total_size")) is not int
            or not isinstance(files, list)
            or len(files) != manifest["file_count"]
        ):
            raise OSError("manifest shape mismatch")
        records: dict[str, dict[str, Any]] = {}
        folded: set[str] = set()
        total = 0
        for item in files:
            relative = (
                PurePosixPath(item.get("path"))
                if isinstance(item, dict)
                and isinstance(item.get("path"), str)
                else None
            )
            if (
                not isinstance(item, dict)
                or set(item)
                != {"path", "size", "mtime_ns", "sha256"}
                or relative is None
                or relative.is_absolute()
                or not relative.parts
                or any(part in {"", ".", ".."} for part in relative.parts)
                or "\\" in item["path"]
                or type(item.get("size")) is not int
                or item["size"] < 0
                or type(item.get("mtime_ns")) is not int
                or item["mtime_ns"] < 0
            ):
                raise OSError("invalid manifest record")
            _validate_hash(item.get("sha256"), "payload_sha256")
            folded_path = item["path"].casefold()
            if folded_path in folded:
                raise OSError("case collision")
            folded.add(folded_path)
            member = root.joinpath(*relative.parts)
            resolved_member = ensure_no_reparse_components(
                member,
                code=code,
                public_message="上游 artifact 成员路径不安全",
            ).resolve(strict=True)
            if not resolved_member.is_relative_to(root):
                raise OSError("member path escape")
            metadata = _regular_single_link(resolved_member, code)
            if (
                metadata.st_size != item["size"]
                or metadata.st_mtime_ns != item["mtime_ns"]
            ):
                raise OSError("member identity mismatch")
            records[item["path"]] = item
            total += item["size"]
        if total != manifest["total_size"]:
            raise OSError("manifest total mismatch")
        return root, records
    except (
        OSError,
        RealDiscoveryError,
        ValueError,
        KeyError,
        TypeError,
    ) as exc:
        if isinstance(exc, OfficialBackupAuthorityCompositeError):
            raise
        raise _error(code, "上游 artifact 控制绑定无效") from exc


def _verify_file_hash(
    path: Path, record: dict[str, Any], *, code: str
) -> None:
    try:
        safe = ensure_no_reparse_components(
            path,
            code=code,
            public_message="上游数据库路径不安全",
        ).resolve(strict=True)
        actual = hash_stable_file(safe)
    except (CaptureError, RealDiscoveryError, OSError) as exc:
        raise _error(code, "上游数据库稳定性验证失败") from exc
    if (
        actual["size"] != record["size"]
        or actual["mtime_ns"] != record["mtime_ns"]
        or actual["sha256"] != record["sha256"]
    ):
        raise _error(code, "上游数据库与 Manifest 不一致")


def _read_json_member(
    root: Path,
    records: dict[str, dict[str, Any]],
    name: str,
    *,
    code: str,
) -> dict[str, Any]:
    if name not in records:
        raise _error(code, "上游 artifact 缺少必需成员")
    value, _ = read_manifest_bound_canonical_json(
        root / name,
        records[name],
        code=code,
        public_message="上游 artifact JSON 成员无效",
    )
    if not isinstance(value, dict):
        raise _error(code, "上游 artifact JSON 结构无效")
    return value


def _bind_materialization(
    root: Path,
    *,
    materialization_id: str,
    manifest_sha256: str,
) -> tuple[Path, dict[str, Any], dict[str, dict[str, Any]]]:
    artifact, records = _read_control_artifact(
        root,
        expected_id=materialization_id,
        expected_manifest_sha256=manifest_sha256,
        code="materialization_binding_invalid",
    )
    required = {
        MATERIALIZATION_DATABASE,
        MATERIALIZATION_REPORT,
        MATERIALIZATION_RECEIPT,
    }
    if (
        len(records) != EXPECTED_MATERIALIZATION_FILES
        or not required.issubset(records)
        or any(
            name not in required
            and re.fullmatch(r"cas/packs/pack-\d{6}\.bin", name) is None
            for name in records
        )
    ):
        raise _error(
            "materialization_binding_invalid",
            "M1 artifact 成员集合无效",
        )
    report = _read_json_member(
        artifact,
        records,
        MATERIALIZATION_REPORT,
        code="materialization_binding_invalid",
    )
    receipt = _read_json_member(
        artifact,
        records,
        MATERIALIZATION_RECEIPT,
        code="materialization_binding_invalid",
    )
    if (
        report.get("artifact_kind") != MATERIALIZATION_KIND
        or report.get("materialization_artifact_id") != materialization_id
        or receipt.get("materialization_artifact_id") != materialization_id
        or receipt.get("result") != "success"
        or receipt.get("independent_text_payload_replay") is not True
        or receipt.get("independent_media_payload_replay") is not True
        or receipt.get("independent_packed_cas_verification") is not True
        or report.get("coverage", {}).get(
            "backupfiles_live_source_accessed"
        )
        is not False
        or report.get("coverage", {}).get("semantic_coverage_complete")
        is not False
        or report.get("format", {}).get("protobuf_schema_verified")
        is not False
        or report.get("contracts", {}).get("cas_physical_copy_count") != 1
    ):
        raise _error(
            "materialization_binding_invalid",
            "M1 verifier 资格或边界无效",
        )
    _verify_file_hash(
        artifact / MATERIALIZATION_DATABASE,
        records[MATERIALIZATION_DATABASE],
        code="materialization_database_mismatch",
    )
    return artifact, report, records


def _bind_pc_archive(
    root: Path,
    *,
    archive_version_id: str,
    manifest_sha256: str,
) -> tuple[Path, dict[str, Any], dict[str, dict[str, Any]]]:
    artifact, records = _read_control_artifact(
        root,
        expected_id=archive_version_id,
        expected_manifest_sha256=manifest_sha256,
        code="pc_archive_binding_invalid",
    )
    required = {
        "archive-summary.json",
        "query-contract.json",
        "query.sqlite",
        "semantic-evidence.json",
    }
    if set(records) != required:
        raise _error(
            "pc_archive_binding_invalid",
            "PC Archive Version 成员集合无效",
        )
    summary = _read_json_member(
        artifact,
        records,
        "archive-summary.json",
        code="pc_archive_binding_invalid",
    )
    if (
        summary.get("artifact_id") != archive_version_id
        or summary.get("artifact_kind") != "semantic_archive_version"
        or summary.get("semantic_contract")
        != "snapshot-local-message-query-v1"
        or type(summary.get("message_count")) is not int
    ):
        raise _error(
            "pc_archive_binding_invalid",
            "PC Archive Version summary 绑定无效",
        )
    _verify_file_hash(
        artifact / "query.sqlite",
        records["query.sqlite"],
        code="pc_archive_database_mismatch",
    )
    return artifact, summary, records


def _sqlite_uri(path: Path) -> str:
    return f"{path.resolve(strict=True).as_uri()}?mode=ro&immutable=1"


def _open_ro(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(_sqlite_uri(path), uri=True)
    connection.execute("PRAGMA query_only=ON")
    connection.execute("PRAGMA trusted_schema=OFF")
    return connection


def _integrity(connection: sqlite3.Connection, *, code: str) -> None:
    try:
        if (
            connection.execute("PRAGMA quick_check").fetchall()
            != [("ok",)]
            or connection.execute("PRAGMA integrity_check").fetchall()
            != [("ok",)]
            or connection.execute("PRAGMA foreign_key_check").fetchall()
        ):
            raise sqlite3.DatabaseError("integrity failure")
    except sqlite3.DatabaseError as exc:
        raise _error(code, "SQLite 完整性验证失败") from exc


def _digest_value(digest: Any, value: Any) -> None:
    if value is None:
        digest.update(b"N")
    elif type(value) is int:
        digest.update(b"I")
        digest.update(struct.pack(">q", value))
    elif isinstance(value, str):
        encoded = value.encode("utf-8")
        digest.update(b"S")
        digest.update(struct.pack(">Q", len(encoded)))
        digest.update(encoded)
    else:
        raise TypeError("unsupported digest value")


def _digest_rows(rows: Iterable[Sequence[Any]]) -> tuple[int, str]:
    digest = hashlib.sha256()
    count = 0
    for row in rows:
        digest.update(b"R")
        for value in row:
            _digest_value(digest, value)
        digest.update(b"E")
        count += 1
    return count, digest.hexdigest()


def _source_commitments(
    connection: sqlite3.Connection,
) -> dict[str, Any]:
    message_count, message_sha = _digest_rows(
        connection.execute(
            """
            SELECT l.rowid,l.message_occurrence_id,l.extent_occurrence_id,
                   l.message_ordinal,l.raw_message_sha256,l.terminal_status,
                   m.message_type,m.timestamp_ms,m.from_user,m.to_user,
                   m.body_sha256,m.semantic_status
            FROM message_ledger AS l
            LEFT JOIN messages AS m USING(message_occurrence_id)
            ORDER BY l.rowid
            """
        )
    )
    media_count, media_sha = _digest_rows(
        connection.execute(
            """
            SELECT rowid,media_occurrence_id,canonical_plan_sha256,
                   fragment_count,ciphertext_bytes,ciphertext_sha256,
                   plaintext_sha256,plaintext_bytes,cas_pack_id,cas_offset,
                   decode_state,format_family,width,height,terminal_status,
                   error_code
            FROM media_objects ORDER BY rowid
            """
        )
    )
    cas_count, cas_sha = _digest_rows(
        connection.execute(
            """
            SELECT rowid,plaintext_sha256,plaintext_bytes,pack_id,
                   pack_offset,pack_length
            FROM cas_objects ORDER BY rowid
            """
        )
    )
    resolution_count, resolution_sha = _digest_rows(
        connection.execute(
            """
            SELECT r.rowid,r.message_occurrence_id,r.media_ordinal,
                   r.media_occurrence_id,r.resolution_status
            FROM message_media_resolution AS r ORDER BY r.rowid
            """
        )
    )
    preference_count, preference_sha = _digest_rows(
        connection.execute(
            """
            SELECT p.rowid,p.message_occurrence_id,
                   p.preferred_media_occurrence_id,
                   p.preference_algorithm_version,
                   p.preferred_display_role,p.original_role_verified
            FROM message_media_preferences AS p ORDER BY p.rowid
            """
        )
    )
    return {
        "cas_membership_count": cas_count,
        "cas_membership_sha256": cas_sha,
        "media_membership_count": media_count,
        "media_membership_sha256": media_sha,
        "message_membership_count": message_count,
        "message_membership_sha256": message_sha,
        "preference_membership_count": preference_count,
        "preference_membership_sha256": preference_sha,
        "resolution_membership_count": resolution_count,
        "resolution_membership_sha256": resolution_sha,
    }


def _normalize_timestamp(value: Any) -> int | None:
    if type(value) is not int or value <= 0:
        return None
    if value >= 100_000_000_000:
        return value // 1000
    if value >= 100_000_000:
        return value
    return None


def _sha256_text(value: Any) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _participant_compatible(
    pc_sender: Any, from_user: Any, to_user: Any
) -> int:
    if not isinstance(pc_sender, str) or not pc_sender:
        return 1
    participants = {
        value for value in (from_user, to_user)
        if isinstance(value, str) and value
    }
    return int(not participants or pc_sender in participants)


def _participant_exact(
    pc_sender: Any, from_user: Any, to_user: Any
) -> int:
    if not isinstance(pc_sender, str) or not pc_sender:
        return 0
    return int(pc_sender in {from_user, to_user})


def _register_functions(connection: sqlite3.Connection) -> None:
    connection.create_function(
        "official_normalize_time", 1, _normalize_timestamp,
        deterministic=True,
    )
    connection.create_function(
        "sha256_text", 1, _sha256_text, deterministic=True
    )
    connection.create_function(
        "participant_compatible", 3, _participant_compatible,
        deterministic=True,
    )
    connection.create_function(
        "participant_exact", 3, _participant_exact,
        deterministic=True,
    )


def _attach_inputs(
    connection: sqlite3.Connection,
    *,
    materialization_database: Path,
    pc_database: Path,
) -> None:
    connection.execute(
        "ATTACH DATABASE ? AS official",
        (_sqlite_uri(materialization_database),),
    )
    connection.execute(
        "ATTACH DATABASE ? AS pc",
        (_sqlite_uri(pc_database),),
    )
    _register_functions(connection)
    connection.execute("PRAGMA temp_store=MEMORY")


def _prepare_reconciliation(connection: sqlite3.Connection) -> None:
    connection.executescript(
        """
        CREATE TEMP TABLE pc_index(
            pc_message_seq INTEGER PRIMARY KEY,
            sent_at_unix INTEGER,
            local_type INTEGER,
            sender_username TEXT,
            body_sha256 TEXT
        ) STRICT;
        INSERT INTO pc_index
        SELECT message_seq,sent_at_unix,local_type,sender_username,
               sha256_text(body)
        FROM pc.messages;
        CREATE INDEX temp.pc_exact_index
        ON pc_index(sent_at_unix,body_sha256);
        CREATE INDEX temp.pc_conflict_index
        ON pc_index(sent_at_unix,local_type,sender_username);

        CREATE TEMP TABLE exact_candidates(
            official_message_seq INTEGER PRIMARY KEY,
            candidate_count INTEGER NOT NULL,
            candidate_pc_message_seq INTEGER
        ) STRICT;
        INSERT INTO exact_candidates
        SELECT l.rowid,count(*),min(p.pc_message_seq)
        FROM official.messages AS o
        JOIN official.message_ledger AS l
          USING(message_occurrence_id)
        JOIN pc_index AS p
          ON p.sent_at_unix=official_normalize_time(o.timestamp_ms)
         AND p.body_sha256=o.body_sha256
         AND participant_compatible(
                p.sender_username,o.from_user,o.to_user
             )=1
        WHERE o.body_sha256 IS NOT NULL
        GROUP BY l.rowid;

        CREATE TEMP TABLE conflict_candidates(
            official_message_seq INTEGER PRIMARY KEY,
            candidate_count INTEGER NOT NULL,
            candidate_pc_message_seq INTEGER
        ) STRICT;
        INSERT INTO conflict_candidates
        SELECT l.rowid,count(*),min(p.pc_message_seq)
        FROM official.messages AS o
        JOIN official.message_ledger AS l
          USING(message_occurrence_id)
        JOIN pc_index AS p
          ON p.sent_at_unix=official_normalize_time(o.timestamp_ms)
         AND p.local_type=o.message_type
         AND participant_exact(
                p.sender_username,o.from_user,o.to_user
             )=1
         AND (
                p.body_sha256 IS NOT o.body_sha256
             )
        LEFT JOIN exact_candidates AS e
          ON e.official_message_seq=l.rowid
        WHERE e.official_message_seq IS NULL
        GROUP BY l.rowid;
        """
    )


def _expected_reconciliation_rows(
    connection: sqlite3.Connection,
) -> Iterable[Sequence[Any]]:
    return connection.execute(
        """
        SELECT l.rowid,
               CASE
                 WHEN coalesce(e.candidate_count,0)=1 THEN 'matched'
                 WHEN coalesce(e.candidate_count,0)>1 THEN 'ambiguous'
                 WHEN coalesce(c.candidate_count,0)=1 THEN 'conflict'
                 WHEN coalesce(c.candidate_count,0)>1 THEN 'ambiguous'
                 ELSE 'source_only'
               END AS outcome,
               CASE
                 WHEN coalesce(e.candidate_count,0)=1
                   THEN e.candidate_pc_message_seq
                 WHEN coalesce(c.candidate_count,0)=1
                   THEN c.candidate_pc_message_seq
                 ELSE NULL
               END AS pc_message_seq,
               CASE
                 WHEN coalesce(e.candidate_count,0)>0
                   THEN e.candidate_count
                 ELSE coalesce(c.candidate_count,0)
               END AS candidate_count,
               CASE
                 WHEN coalesce(e.candidate_count,0)>0
                   THEN 'exact_body_time_participant_compatible'
                 WHEN coalesce(c.candidate_count,0)>0
                   THEN 'same_time_type_sender_body_diff'
                 ELSE 'no_candidate'
               END AS match_basis
        FROM official.message_ledger AS l
        LEFT JOIN official.messages AS o
          USING(message_occurrence_id)
        LEFT JOIN exact_candidates AS e
          ON e.official_message_seq=l.rowid
        LEFT JOIN conflict_candidates AS c
          ON c.official_message_seq=l.rowid
        ORDER BY l.rowid
        """
    )


def _expected_overlay_rows(
    connection: sqlite3.Connection,
) -> Iterable[Sequence[Any]]:
    return connection.execute(
        """
        SELECT ml.rowid,mo.rowid,p.preference_algorithm_version,
               p.original_role_verified
        FROM official.message_media_preferences AS p
        JOIN official.message_ledger AS ml
          ON ml.message_occurrence_id=p.message_occurrence_id
        JOIN official.media_objects AS mo
          ON mo.media_occurrence_id=p.preferred_media_occurrence_id
        ORDER BY ml.rowid
        """
    )


def _create_database(path: Path) -> sqlite3.Connection:
    if os.path.lexists(path):
        raise _error("output_database_conflict", "输出数据库已存在")
    connection = sqlite3.connect(
        f"{path.absolute().as_uri()}?mode=rwc", uri=True
    )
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
        CREATE TABLE source_releases(
            source_type TEXT PRIMARY KEY,
            materialization_id TEXT NOT NULL,
            materialization_manifest_sha256 TEXT NOT NULL,
            pc_archive_version_id TEXT NOT NULL,
            pc_archive_manifest_sha256 TEXT NOT NULL,
            authority_version TEXT NOT NULL,
            checkpoint_version TEXT NOT NULL
        ) STRICT;
        CREATE TABLE official_reconciliation(
            official_message_seq INTEGER PRIMARY KEY,
            outcome TEXT NOT NULL CHECK(
                outcome IN (
                    'matched','source_only','conflict','ambiguous'
                )
            ),
            pc_message_seq INTEGER,
            candidate_count INTEGER NOT NULL,
            match_basis TEXT NOT NULL
        ) STRICT;
        CREATE TABLE official_media_overlay(
            official_message_seq INTEGER PRIMARY KEY,
            preferred_media_seq INTEGER NOT NULL,
            preference_algorithm_version TEXT NOT NULL,
            original_role_verified INTEGER NOT NULL CHECK(
                original_role_verified=0
            )
        ) STRICT;
        CREATE TABLE coverage_assertions(
            scope TEXT PRIMARY KEY,
            expected_count INTEGER NOT NULL,
            accounted_count INTEGER NOT NULL,
            missing_count INTEGER NOT NULL,
            opaque_count INTEGER NOT NULL,
            failed_count INTEGER NOT NULL,
            complete INTEGER NOT NULL CHECK(complete IN (0,1))
        ) STRICT;
        CREATE TABLE checkpoints(
            source_type TEXT PRIMARY KEY,
            checkpoint_kind TEXT NOT NULL,
            cursor_json TEXT,
            snapshot_manifest_sha256 TEXT NOT NULL,
            materialization_manifest_sha256 TEXT NOT NULL,
            message_membership_sha256 TEXT NOT NULL,
            parser_version TEXT NOT NULL
        ) STRICT;
        """
    )
    connection.execute("BEGIN IMMEDIATE")
    return connection


def _finalize_database(connection: sqlite3.Connection) -> None:
    connection.commit()
    connection.execute(
        "CREATE INDEX reconciliation_outcome "
        "ON official_reconciliation(outcome)"
    )
    connection.execute(
        "CREATE INDEX reconciliation_pc_message "
        "ON official_reconciliation(pc_message_seq)"
    )
    connection.execute("ANALYZE main")
    connection.commit()
    connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    connection.execute("PRAGMA journal_mode=DELETE")
    connection.execute("PRAGMA synchronous=FULL")
    connection.commit()


def _database_reconciliation_summary(
    connection: sqlite3.Connection,
) -> dict[str, Any]:
    counts = Counter(
        dict(
            connection.execute(
                "SELECT outcome,count(*) FROM official_reconciliation "
                "GROUP BY outcome"
            )
        )
    )
    count, digest = _digest_rows(
        connection.execute(
            """
            SELECT official_message_seq,outcome,pc_message_seq,
                   candidate_count,match_basis
            FROM official_reconciliation
            ORDER BY official_message_seq
            """
        )
    )
    return {
        "ambiguous": counts["ambiguous"],
        "conflict": counts["conflict"],
        "matched": counts["matched"],
        "reconciliation_count": count,
        "reconciliation_sha256": digest,
        "source_only": counts["source_only"],
    }


def _database_overlay_summary(
    connection: sqlite3.Connection,
) -> dict[str, Any]:
    count, digest = _digest_rows(
        connection.execute(
            """
            SELECT official_message_seq,preferred_media_seq,
                   preference_algorithm_version,original_role_verified
            FROM official_media_overlay ORDER BY official_message_seq
            """
        )
    )
    return {
        "overlay_count": count,
        "overlay_sha256": digest,
    }


def _tree_bytes(root: Path) -> int:
    total = 0
    try:
        for current, directories, files in os.walk(root):
            current_path = Path(current)
            if is_reparse_point(current_path):
                raise OSError("reparse directory")
            directories.sort(key=str.casefold)
            files.sort(key=str.casefold)
            for name in files:
                path = current_path / name
                metadata = _regular_single_link(
                    path, "output_budget_scan_unsafe"
                )
                total += metadata.st_size
    except OSError as exc:
        raise _error(
            "output_budget_scan_unsafe", "输出预算扫描失败"
        ) from exc
    return total


def _pointer_commitments(paths: Sequence[Path]) -> tuple[str, ...]:
    if len(paths) != EXPECTED_ACTIVE_POINTERS:
        raise _error(
            "active_pointer_set_invalid", "active pointer 集合不完整"
        )
    commitments: list[str] = []
    resolved_paths: set[Path] = set()
    for path in paths:
        try:
            resolved = ensure_no_reparse_components(
                path,
                code="active_pointer_unsafe",
                public_message="active pointer 路径不安全",
            ).resolve(strict=True)
            _regular_single_link(resolved, "active_pointer_unsafe")
            if resolved in resolved_paths:
                raise OSError("duplicate active pointer")
            resolved_paths.add(resolved)
            raw = resolved.read_bytes()
        except OSError as exc:
            raise _error(
                "active_pointer_unsafe", "active pointer 不可读取"
            ) from exc
        commitments.append(hashlib.sha256(raw).hexdigest())
    return tuple(commitments)


def _safe_output_root(
    output_root: Path,
    forbidden_roots: Sequence[Path],
) -> Path:
    try:
        raw = ensure_no_reparse_components(
            output_root,
            code="output_root_unsafe",
            public_message="A1 输出根目录不安全",
        )
        raw.mkdir(parents=True, exist_ok=True)
        output = raw.resolve(strict=True)
        for forbidden_root in forbidden_roots:
            forbidden = ensure_no_reparse_components(
                forbidden_root,
                code="input_root_unsafe",
                public_message="A1 输入根目录不安全",
            ).resolve(strict=True)
            if (
                output == forbidden
                or output.is_relative_to(forbidden)
            ):
                raise OSError("input/output overlap")
        for name in ("staging", "derived", "runtime"):
            child = output / name
            child.mkdir(exist_ok=True)
            if is_reparse_point(child):
                raise OSError("output child reparse")
        return output
    except (OSError, RealDiscoveryError) as exc:
        raise _error("output_root_unsafe", "输出与输入边界无效") from exc


def _operation_start(
    output: Path,
    *,
    a1_id: str,
    operation_id: str,
    code_commit: str,
) -> Path:
    operation = output / "runtime" / operation_id
    if os.path.lexists(operation):
        raise _error("operation_conflict", "operation ID 已存在")
    operation.mkdir()
    (operation / "stdout.log").write_bytes(b"")
    (operation / "stderr.log").write_bytes(b"")
    _write_state(
        operation,
        a1_id=a1_id,
        operation_id=operation_id,
        code_commit=code_commit,
        state="running",
        started=True,
    )
    return operation


def _write_state(
    operation: Path,
    *,
    a1_id: str,
    operation_id: str,
    code_commit: str,
    state: str,
    error_code: str | None = None,
    started: bool = False,
) -> None:
    value: dict[str, Any] = {
        "a1_artifact_id": a1_id,
        "code_commit": code_commit,
        "operation_id": operation_id,
        "pid": os.getpid(),
        "schema_version": 1,
        "state": state,
    }
    value[
        "started_at_unix_ns" if started else "updated_at_unix_ns"
    ] = time.time_ns()
    if error_code is not None:
        value["error_code"] = error_code
    write_json(operation / "state.json", value)


def _build_report(
    *,
    source_id: str,
    materialization_id: str,
    materialization_manifest_sha256: str,
    materialization_report: dict[str, Any],
    pc_archive_version_id: str,
    pc_archive_manifest_sha256: str,
    pc_summary: dict[str, Any],
    a1_id: str,
    code_commit: str,
    source_commitments: dict[str, Any],
    reconciliation: dict[str, Any],
    overlay: dict[str, Any],
    active_pointer_commitments: Sequence[str],
) -> dict[str, Any]:
    media = materialization_report["media"]
    resolution = materialization_report["message_media_resolution"]
    text = materialization_report["text"]
    total_occurrence_count = (
        text["message_count"] + pc_summary["message_count"]
    )
    return {
        "a1_artifact_id": a1_id,
        "artifact_kind": ARTIFACT_KIND,
        "authority": {
            **source_commitments,
            "historical_backfill_complete": True,
            "source_release_complete": True,
        },
        "bindings": {
            "code_commit": code_commit,
            "materialization_artifact_id": materialization_id,
            "materialization_manifest_sha256": (
                materialization_manifest_sha256
            ),
            "pc_archive_manifest_sha256": pc_archive_manifest_sha256,
            "pc_archive_version_id": pc_archive_version_id,
            "source_id": source_id,
        },
        "composite": {
            "candidate_deduplicated_message_count": (
                total_occurrence_count - reconciliation["matched"]
            ),
            "occurrence_membership_preserved": True,
            "official_occurrence_count": text["message_count"],
            "pc_occurrence_count": pc_summary["message_count"],
            "query_smoke": True,
            "source_count": 2,
            "total_occurrence_count": total_occurrence_count,
        },
        "contracts": {
            "authority_version": AUTHORITY_VERSION,
            "cas_payload_copied": False,
            "composite_shadow_only": True,
            "contract_version": CONTRACT_VERSION,
            "existing_pc_occurrences_modified": False,
            "image_preference_algorithm": IMAGE_PREFERENCE_VERSION,
            "incremental_checkpoint_version": (
                INCREMENTAL_CHECKPOINT_VERSION
            ),
            "original_role_verified": False,
            "reconciliation_version": RECONCILIATION_VERSION,
        },
        "coverage": {
            "active_pointer_modified": False,
            "backupfiles_live_source_accessed": False,
            "composite_shadow_complete": True,
            "cross_source_reconciliation_complete": True,
            "existing_archive_cas_modified": False,
            "historical_backfill_complete": True,
            "official_cas_payload_reused": True,
            "semantic_coverage_complete": False,
            "semantic_interpretation": (
                "historical_semantic_candidate_v1"
            ),
        },
        "format": {
            "current_protobuf_schema_status": "unknown",
            "protobuf_schema_verified": False,
        },
        "media": {
            "cas_unique_bytes": media["cas_unique_bytes"],
            "cas_unique_object_count": media["cas_unique_object_count"],
            "failed_object_count": media["failed_object_count"],
            "media_object_count": media["planned_object_count"],
            "missing_reference_count": resolution["missing"],
            "opaque_object_count": media["opaque_object_count"],
            "resolved_reference_count": resolution["resolved"],
            "static_object_count": media["static_object_count"],
        },
        "official_message_count": text["message_count"],
        "pc_message_count": pc_summary["message_count"],
        "protected_active_pointer_commitments_sha256": list(
            active_pointer_commitments
        ),
        "protected_active_pointer_count": len(
            active_pointer_commitments
        ),
        "reconciliation": reconciliation,
        "schema_version": 1,
        "source_type": SOURCE_TYPE,
        "variant_overlay": {
            **overlay,
            "all_variants_retained_in_materialization": True,
            "preference_changes_membership": False,
        },
    }


def create_official_backup_authority_composite(
    *,
    materialization_root: Path,
    pc_archive_root: Path,
    output_root: Path,
    source_id: str,
    materialization_id: str,
    materialization_manifest_sha256: str,
    pc_archive_version_id: str,
    pc_archive_manifest_sha256: str,
    a1_id: str,
    operation_id: str,
    code_commit: str,
    protected_active_pointer_paths: Sequence[Path],
    space_budget_bytes: int = 200_000_000_000,
) -> dict[str, Any]:
    _validate_inputs(
        source_id=source_id,
        materialization_id=materialization_id,
        pc_archive_version_id=pc_archive_version_id,
        a1_id=a1_id,
        operation_id=operation_id,
        code_commit=code_commit,
        hashes=(
            (
                materialization_manifest_sha256,
                "materialization_manifest_sha256",
            ),
            (
                pc_archive_manifest_sha256,
                "pc_archive_manifest_sha256",
            ),
        ),
    )
    if (
        type(space_budget_bytes) is not int
        or space_budget_bytes <= MAX_ARTIFACT_BYTES
    ):
        raise _error("space_budget_invalid", "空间预算无效")
    output = _safe_output_root(
        output_root, (materialization_root, pc_archive_root)
    )
    if _tree_bytes(output) + MAX_ARTIFACT_BYTES > space_budget_bytes:
        raise _error(
            "space_budget_exceeded", "A1 最坏情况超过授权空间"
        )
    staging = output / "staging" / f"{a1_id}.staging"
    destination = output / "derived" / a1_id
    if os.path.lexists(staging) or os.path.lexists(destination):
        raise _error("artifact_conflict", "A1 artifact 已存在")
    operation = _operation_start(
        output,
        a1_id=a1_id,
        operation_id=operation_id,
        code_commit=code_commit,
    )
    active_commitments = _pointer_commitments(
        protected_active_pointer_paths
    )
    connection: sqlite3.Connection | None = None
    official_ro: sqlite3.Connection | None = None
    try:
        materialization, materialization_report, _ = (
            _bind_materialization(
                materialization_root,
                materialization_id=materialization_id,
                manifest_sha256=materialization_manifest_sha256,
            )
        )
        pc_archive, pc_summary, _ = _bind_pc_archive(
            pc_archive_root,
            archive_version_id=pc_archive_version_id,
            manifest_sha256=pc_archive_manifest_sha256,
        )
        official_ro = _open_ro(
            materialization / MATERIALIZATION_DATABASE
        )
        _integrity(
            official_ro, code="materialization_database_invalid"
        )
        source_commitments = _source_commitments(official_ro)
        official_ro.close()
        official_ro = None

        staging.mkdir()
        connection = _create_database(staging / DATABASE_NAME)
        _attach_inputs(
            connection,
            materialization_database=(
                materialization / MATERIALIZATION_DATABASE
            ),
            pc_database=pc_archive / "query.sqlite",
        )
        _prepare_reconciliation(connection)
        connection.executemany(
            """
            INSERT INTO official_reconciliation(
                official_message_seq,outcome,pc_message_seq,
                candidate_count,match_basis
            ) VALUES(?,?,?,?,?)
            """,
            _expected_reconciliation_rows(connection),
        )
        connection.executemany(
            "INSERT INTO official_media_overlay VALUES(?,?,?,?)",
            _expected_overlay_rows(connection),
        )
        connection.executemany(
            "INSERT INTO metadata VALUES(?,?)",
            (
                ("artifact_kind", ARTIFACT_KIND),
                ("a1_artifact_id", a1_id),
                ("source_type", SOURCE_TYPE),
                ("contract_version", CONTRACT_VERSION),
                ("active_pointer_modified", "false"),
            ),
        )
        connection.execute(
            "INSERT INTO source_releases VALUES(?,?,?,?,?,?,?)",
            (
                SOURCE_TYPE,
                materialization_id,
                materialization_manifest_sha256,
                pc_archive_version_id,
                pc_archive_manifest_sha256,
                AUTHORITY_VERSION,
                INCREMENTAL_CHECKPOINT_VERSION,
            ),
        )
        resolution = materialization_report[
            "message_media_resolution"
        ]
        media = materialization_report["media"]
        text = materialization_report["text"]
        connection.executemany(
            "INSERT INTO coverage_assertions VALUES(?,?,?,?,?,?,?)",
            (
                (
                    "messages",
                    text["message_count"],
                    source_commitments["message_membership_count"],
                    0,
                    0,
                    0,
                    1,
                ),
                (
                    "media_objects",
                    media["planned_object_count"],
                    source_commitments["media_membership_count"],
                    0,
                    media["opaque_object_count"],
                    media["failed_object_count"],
                    1,
                ),
                (
                    "message_media_references",
                    (
                        resolution["resolved"]
                        + resolution["missing"]
                        + resolution["ambiguous"]
                    ),
                    source_commitments[
                        "resolution_membership_count"
                    ],
                    resolution["missing"],
                    0,
                    0,
                    1,
                ),
            ),
        )
        snapshot_manifest_sha256 = materialization_report[
            "bindings"
        ]["snapshot_manifest_sha256"]
        connection.execute(
            "INSERT INTO checkpoints VALUES(?,?,?,?,?,?,?)",
            (
                SOURCE_TYPE,
                "sealed_snapshot_inventory",
                None,
                snapshot_manifest_sha256,
                materialization_manifest_sha256,
                source_commitments["message_membership_sha256"],
                CONTRACT_VERSION,
            ),
        )
        _finalize_database(connection)
        reconciliation = _database_reconciliation_summary(connection)
        overlay = _database_overlay_summary(connection)
        _integrity(connection, code="output_database_invalid")
        connection.close()
        connection = None
        if (
            reconciliation["reconciliation_count"]
            != source_commitments["message_membership_count"]
        ):
            raise _error(
                "reconciliation_accounting_invalid",
                "reconciliation 分母未闭合",
            )
        if (
            _pointer_commitments(protected_active_pointer_paths)
            != active_commitments
        ):
            raise _error(
                "active_pointer_changed",
                "active pointer 在 A1 create 期间变化",
            )
        report = _build_report(
            source_id=source_id,
            materialization_id=materialization_id,
            materialization_manifest_sha256=(
                materialization_manifest_sha256
            ),
            materialization_report=materialization_report,
            pc_archive_version_id=pc_archive_version_id,
            pc_archive_manifest_sha256=pc_archive_manifest_sha256,
            pc_summary=pc_summary,
            a1_id=a1_id,
            code_commit=code_commit,
            source_commitments=source_commitments,
            reconciliation=reconciliation,
            overlay=overlay,
            active_pointer_commitments=active_commitments,
        )
        _reject_sensitive_output(report)
        write_json(staging / REPORT_NAME, report)
        if _tree_bytes(output) > space_budget_bytes:
            raise _error(
                "space_budget_exceeded", "A1 实际输出超过授权空间"
            )
        _write_state(
            operation,
            a1_id=a1_id,
            operation_id=operation_id,
            code_commit=code_commit,
            state="created_staging",
        )
        return {
            "a1_artifact_id": a1_id,
            "historical_backfill_complete": True,
            "official_message_count": report[
                "official_message_count"
            ],
            "reconciliation": reconciliation,
            "state": "created_staging",
        }
    except Exception as exc:
        _write_state(
            operation,
            a1_id=a1_id,
            operation_id=operation_id,
            code_commit=code_commit,
            state="failed",
            error_code=getattr(exc, "code", "a1_create_failed"),
        )
        raise
    finally:
        if connection is not None:
            connection.close()
        if official_ro is not None:
            official_ro.close()


def _compare_rows(
    expected: Iterable[Sequence[Any]],
    actual: Iterable[Sequence[Any]],
    *,
    code: str,
) -> None:
    for left, right in zip_longest(expected, actual):
        if left is None or right is None or tuple(left) != tuple(right):
            raise _error(code, "独立重算与 staging 不一致")


def verify_and_publish_official_backup_authority_composite(
    *,
    materialization_root: Path,
    pc_archive_root: Path,
    output_root: Path,
    source_id: str,
    materialization_id: str,
    materialization_manifest_sha256: str,
    pc_archive_version_id: str,
    pc_archive_manifest_sha256: str,
    a1_id: str,
    creator_operation_id: str,
    operation_id: str,
    code_commit: str,
    protected_active_pointer_paths: Sequence[Path],
    space_budget_bytes: int = 200_000_000_000,
) -> dict[str, Any]:
    _validate_inputs(
        source_id=source_id,
        materialization_id=materialization_id,
        pc_archive_version_id=pc_archive_version_id,
        a1_id=a1_id,
        operation_id=operation_id,
        code_commit=code_commit,
        hashes=(
            (
                materialization_manifest_sha256,
                "materialization_manifest_sha256",
            ),
            (
                pc_archive_manifest_sha256,
                "pc_archive_manifest_sha256",
            ),
        ),
    )
    _validate_id(
        creator_operation_id, OPERATION_ID_PATTERN,
        "creator_operation_id",
    )
    output = _safe_output_root(
        output_root, (materialization_root, pc_archive_root)
    )
    staging = output / "staging" / f"{a1_id}.staging"
    destination = output / "derived" / a1_id
    if (
        not staging.is_dir()
        or os.path.lexists(destination)
        or os.path.lexists(staging / "COMPLETE")
        or os.path.lexists(staging / "manifest.json")
    ):
        raise _error("staging_invalid", "A1 staging 状态无效")
    creator_state_path = (
        output / "runtime" / creator_operation_id / "state.json"
    )
    creator_state = parse_canonical_json(
        creator_state_path.read_bytes(),
        code="creator_state_invalid",
        public_message="A1 creator state 无效",
    )
    if (
        creator_state.get("a1_artifact_id") != a1_id
        or creator_state.get("code_commit") != code_commit
        or creator_state.get("state") != "created_staging"
    ):
        raise _error(
            "creator_state_invalid", "A1 creator state 绑定无效"
        )
    operation = _operation_start(
        output,
        a1_id=a1_id,
        operation_id=operation_id,
        code_commit=code_commit,
    )
    active_commitments = _pointer_commitments(
        protected_active_pointer_paths
    )
    connection: sqlite3.Connection | None = None
    official_ro: sqlite3.Connection | None = None
    try:
        materialization, materialization_report, _ = (
            _bind_materialization(
                materialization_root,
                materialization_id=materialization_id,
                manifest_sha256=materialization_manifest_sha256,
            )
        )
        pc_archive, pc_summary, _ = _bind_pc_archive(
            pc_archive_root,
            archive_version_id=pc_archive_version_id,
            manifest_sha256=pc_archive_manifest_sha256,
        )
        report_raw = (staging / REPORT_NAME).read_bytes()
        report = parse_canonical_json(
            report_raw,
            code="report_invalid",
            public_message="A1 report 无效",
        )
        if (
            not isinstance(report, dict)
            or report.get("a1_artifact_id") != a1_id
            or report.get("bindings", {}).get("code_commit")
            != code_commit
        ):
            raise _error("report_invalid", "A1 report 绑定无效")
        _reject_sensitive_output(report)
        official_ro = _open_ro(
            materialization / MATERIALIZATION_DATABASE
        )
        _integrity(
            official_ro, code="materialization_database_invalid"
        )
        source_commitments = _source_commitments(official_ro)
        official_ro.close()
        official_ro = None
        connection = sqlite3.connect(
            _sqlite_uri(staging / DATABASE_NAME), uri=True
        )
        _attach_inputs(
            connection,
            materialization_database=(
                materialization / MATERIALIZATION_DATABASE
            ),
            pc_database=pc_archive / "query.sqlite",
        )
        _integrity(connection, code="output_database_invalid")
        _prepare_reconciliation(connection)
        _compare_rows(
            _expected_reconciliation_rows(connection),
            connection.execute(
                """
                SELECT official_message_seq,outcome,pc_message_seq,
                       candidate_count,match_basis
                FROM main.official_reconciliation
                ORDER BY official_message_seq
                """
            ),
            code="reconciliation_recalculation_mismatch",
        )
        _compare_rows(
            _expected_overlay_rows(connection),
            connection.execute(
                """
                SELECT official_message_seq,preferred_media_seq,
                       preference_algorithm_version,
                       original_role_verified
                FROM main.official_media_overlay
                ORDER BY official_message_seq
                """
            ),
            code="overlay_recalculation_mismatch",
        )
        reconciliation = _database_reconciliation_summary(connection)
        overlay = _database_overlay_summary(connection)
        connection.close()
        connection = None
        expected_report = _build_report(
            source_id=source_id,
            materialization_id=materialization_id,
            materialization_manifest_sha256=(
                materialization_manifest_sha256
            ),
            materialization_report=materialization_report,
            pc_archive_version_id=pc_archive_version_id,
            pc_archive_manifest_sha256=pc_archive_manifest_sha256,
            pc_summary=pc_summary,
            a1_id=a1_id,
            code_commit=code_commit,
            source_commitments=source_commitments,
            reconciliation=reconciliation,
            overlay=overlay,
            active_pointer_commitments=(
                report[
                    "protected_active_pointer_commitments_sha256"
                ]
            ),
        )
        if report != expected_report:
            raise _error(
                "report_recalculation_mismatch",
                "A1 report 独立重算不一致",
            )
        if (
            tuple(
                report[
                    "protected_active_pointer_commitments_sha256"
                ]
            )
            != active_commitments
            or _pointer_commitments(protected_active_pointer_paths)
            != active_commitments
        ):
            raise _error(
                "active_pointer_changed",
                "active pointer 在 A1 verify 期间变化",
            )
        receipt = {
            "a1_artifact_id": a1_id,
            "active_pointer_modified": False,
            "backupfiles_live_source_accessed": False,
            "cas_payload_copied": False,
            "creator_operation_id": creator_operation_id,
            "independent_active_pointer_verification": True,
            "independent_authority_membership_replay": True,
            "independent_database_integrity": True,
            "independent_media_overlay_replay": True,
            "independent_reconciliation_replay": True,
            "result": "success",
            "schema_version": 1,
            "verifier_code_commit": code_commit,
            "verifier_operation_id": operation_id,
        }
        _reject_sensitive_output(receipt)
        write_json(staging / RECEIPT_NAME, receipt)
        from wechat_archive.analysis.real_artifact import (
            build_and_verify_staging_manifest,
        )

        manifest_sha256 = build_and_verify_staging_manifest(staging)
        verify_staging_manifest(
            staging, expected_manifest_sha256=manifest_sha256
        )
        if _tree_bytes(output) > space_budget_bytes:
            raise _error(
                "space_budget_exceeded", "A1 发布前超过授权空间"
            )
        published = publish_staging_directory(
            staging,
            destination,
            manifest_sha256=manifest_sha256,
        )
        if published != destination:
            raise _error("publication_failed", "A1 发布路径异常")
        _write_state(
            operation,
            a1_id=a1_id,
            operation_id=operation_id,
            code_commit=code_commit,
            state="verified_published",
        )
        return {
            "a1_artifact_id": a1_id,
            "historical_backfill_complete": True,
            "manifest_sha256": manifest_sha256,
            "reconciliation": reconciliation,
            "state": "verified_published",
            "verifier_result": "success",
        }
    except Exception as exc:
        _write_state(
            operation,
            a1_id=a1_id,
            operation_id=operation_id,
            code_commit=code_commit,
            state="failed",
            error_code=getattr(exc, "code", "a1_verify_failed"),
        )
        raise
    finally:
        if connection is not None:
            connection.close()
        if official_ro is not None:
            official_ro.close()


def verify_published_official_backup_authority_composite(
    artifact: Path,
    *,
    expected_a1_id: str,
    expected_manifest_sha256: str,
) -> dict[str, Any]:
    _validate_id(expected_a1_id, A1_ID_PATTERN, "a1_id")
    _validate_hash(expected_manifest_sha256, "manifest_sha256")
    root, records = _read_control_artifact(
        artifact,
        expected_id=expected_a1_id,
        expected_manifest_sha256=expected_manifest_sha256,
        code="published_artifact_invalid",
    )
    if set(records) != {DATABASE_NAME, REPORT_NAME, RECEIPT_NAME}:
        raise _error(
            "published_artifact_invalid",
            "A1 published 成员集合无效",
        )
    report = _read_json_member(
        root, records, REPORT_NAME, code="published_artifact_invalid"
    )
    receipt = _read_json_member(
        root, records, RECEIPT_NAME, code="published_artifact_invalid"
    )
    if (
        report.get("a1_artifact_id") != expected_a1_id
        or receipt.get("a1_artifact_id") != expected_a1_id
        or receipt.get("result") != "success"
        or receipt.get("independent_authority_membership_replay")
        is not True
        or receipt.get("independent_reconciliation_replay") is not True
        or receipt.get("independent_media_overlay_replay") is not True
        or receipt.get("active_pointer_modified") is not False
        or report.get("coverage", {}).get(
            "historical_backfill_complete"
        )
        is not True
        or report.get("coverage", {}).get(
            "semantic_coverage_complete"
        )
        is not False
        or report.get("contracts", {}).get("composite_shadow_only")
        is not True
    ):
        raise _error(
            "published_artifact_invalid",
            "A1 published 声明无效",
        )
    _reject_sensitive_output(report)
    _reject_sensitive_output(receipt)
    _verify_file_hash(
        root / DATABASE_NAME,
        records[DATABASE_NAME],
        code="published_database_mismatch",
    )
    connection = _open_ro(root / DATABASE_NAME)
    try:
        _integrity(connection, code="published_database_invalid")
    finally:
        connection.close()
    return {
        "a1_artifact_id": expected_a1_id,
        "historical_backfill_complete": True,
        "manifest_sha256": expected_manifest_sha256,
        "official_message_count": report["official_message_count"],
        "reconciliation": report["reconciliation"],
        "verifier_result": "success",
    }

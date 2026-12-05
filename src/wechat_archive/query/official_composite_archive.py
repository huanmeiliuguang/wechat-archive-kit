"""Build and verify the Official + PC composite query projection.

The projection preserves the verified PC query child byte-for-byte at the row
level, appends Official occurrences from M1, and keeps Official media in the
single M1 packed CAS.  It never opens live BackupFiles or changes an active
pointer.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import time
from datetime import datetime, timezone
from pathlib import Path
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
    verify_staging_manifest,
    write_json,
)
from wechat_archive.capture.manifest import is_reparse_point
from wechat_archive.experiments.official_backup_authority_composite import (
    A1_ID_PATTERN,
    MATERIALIZATION_DATABASE,
    MATERIALIZATION_ID_PATTERN,
    REPORT_NAME as A1_REPORT_NAME,
    _bind_materialization,
    _bind_pc_archive,
    _read_control_artifact,
    _read_json_member,
    _reject_sensitive_output,
    _validate_id,
    verify_published_official_backup_authority_composite,
)
from wechat_archive.query.archive_version import _copy_manifest_payload
from wechat_archive.query.semantic_archive import (
    PAYLOAD_FILES,
    SEMANTIC_CONTRACT,
    _body_format,
    _database_evidence,
    _digest_database,
    _normalize_epoch,
    _read_summary,
    _verified_semantic_receipt,
    mark_semantic_version_verified,
)


A2_ID_PATTERN = re.compile(
    r"official-backup-query-projection-[a-z0-9][a-z0-9-]{0,95}"
)
A2_KIND = "official_composite_archive_version"
A2_INTERPRETATION = "composite_historical_candidate_v1"
A2_VERIFIER_VERSION = "official-composite-query-verifier-v1"
A2_CONTRACT_VERSION = "official-composite-query-v1"
DATABASE_NAME = "query.sqlite"
SUMMARY_NAME = "archive-summary.json"
CONTRACT_NAME = "query-contract.json"
EVIDENCE_NAME = "semantic-evidence.json"
SOURCE_PC = "pc_local_database"
SOURCE_OFFICIAL = "official_backup"
MAX_ARTIFACT_BYTES = 120_000_000_000
MIN_SELF_RATIO_MILLI = 4_000
OFFICIAL_MEDIA_PATH = re.compile(r"cas/packs/pack-\d{6}\.bin")


class OfficialCompositeArchiveError(RealDiscoveryError):
    """Sanitized A2 failure."""


def _error(code: str, message: str) -> OfficialCompositeArchiveError:
    return OfficialCompositeArchiveError(code, message)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _validate_a2_id(value: str) -> None:
    if not isinstance(value, str) or A2_ID_PATTERN.fullmatch(value) is None:
        raise ValueError("a2_id must be an explicit official projection id")


def _validate_source_id(value: str) -> None:
    if (
        not isinstance(value, str)
        or re.fullmatch(
            r"official-backup-source-[a-z0-9][a-z0-9-]{0,95}", value
        )
        is None
    ):
        raise ValueError("source_id must be an explicit official source id")


def _operation_directory(
    runtime_root: Path,
    *,
    operation_id: str,
) -> Path:
    validate_token(operation_id, field="operation_id")
    root = Path(runtime_root)
    root.mkdir(parents=True, exist_ok=True)
    operation = root / operation_id
    if os.path.lexists(operation):
        raise _error(
            "operation_conflict",
            "A2 operation ID 已存在",
        )
    operation.mkdir()
    (operation / "stdout.log").touch()
    (operation / "stderr.log").touch()
    return operation


def _write_state(
    operation: Path,
    *,
    a2_id: str,
    operation_id: str,
    code_commit: str,
    state: str,
    error_code: str | None = None,
    manifest_sha256: str | None = None,
) -> None:
    payload: dict[str, Any] = {
        "schema_version": 1,
        "a2_artifact_id": a2_id,
        "operation_id": operation_id,
        "pid": os.getpid(),
        "code_commit": code_commit,
        "state": state,
        "updated_at": _now(),
    }
    if error_code is not None:
        payload["error_code"] = error_code
    if manifest_sha256 is not None:
        payload["manifest_sha256"] = manifest_sha256
    write_json(operation / "state.json", payload)


def _sha256_file(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _copy_unbound_stable_database(
    source: Path,
    destination: Path,
    *,
    rate_limit_bps: int,
) -> dict[str, Any]:
    if rate_limit_bps <= 0:
        raise ValueError("rate_limit_bps must be positive")
    source = resolve_safe_path(
        source,
        code="a2_salvage_source_unsafe",
        public_message="A2 salvage 来源路径不安全",
    )
    if os.path.lexists(destination):
        raise _error(
            "a2_salvage_destination_exists",
            "A2 salvage 目标已存在",
        )
    digest = hashlib.sha256()
    copied = 0
    started = time.monotonic()
    try:
        if is_reparse_point(source):
            raise OSError("source is a reparse point")
        with source.open("rb") as input_stream:
            before = os.fstat(input_stream.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                raise OSError("source is not a single-link regular file")
            with destination.open("xb") as output_stream:
                while chunk := input_stream.read(1024 * 1024):
                    output_stream.write(chunk)
                    digest.update(chunk)
                    copied += len(chunk)
                    delay = copied / rate_limit_bps - (
                        time.monotonic() - started
                    )
                    if delay > 0:
                        time.sleep(delay)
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
        raise _error(
            "a2_salvage_copy_failed",
            "A2 salvage 限速顺序复制失败",
        ) from exc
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
        or copied != before.st_size
        or not stat.S_ISREG(destination_stat.st_mode)
        or destination_stat.st_size != copied
        or destination_stat.st_nlink != 1
        or is_reparse_point(destination)
    ):
        try:
            destination.unlink(missing_ok=True)
        except OSError:
            pass
        raise _error(
            "a2_salvage_copy_mismatch",
            "A2 salvage 来源稳定性或副本闭合失败",
        )
    return {
        "size": copied,
        "sha256": digest.hexdigest(),
        "source_mtime_ns": before.st_mtime_ns,
    }


def _open_readonly(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(
        f"{path.absolute().as_uri()}?mode=ro&immutable=1",
        uri=True,
    )
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA query_only=ON")
    return connection


def _attach_readonly(
    connection: sqlite3.Connection,
    path: Path,
    schema: str,
) -> None:
    connection.execute(
        f"ATTACH DATABASE ? AS {schema}",
        (f"{path.absolute().as_uri()}?mode=ro&immutable=1",),
    )


def _dominant_participant(
    official: sqlite3.Connection,
    pc: sqlite3.Connection,
) -> tuple[str, dict[str, Any]]:
    message_count = int(
        official.execute("SELECT count(*) FROM messages").fetchone()[0]
    )
    rows = official.execute(
        """
        SELECT participant,count(*) AS occurrence_count
        FROM (
            SELECT from_user AS participant
            FROM messages
            WHERE from_user IS NOT NULL AND from_user<>''
              AND from_user NOT LIKE '%@chatroom'
            UNION ALL
            SELECT to_user
            FROM messages
            WHERE to_user IS NOT NULL AND to_user<>''
              AND to_user NOT LIKE '%@chatroom'
        )
        GROUP BY participant
        ORDER BY occurrence_count DESC,participant
        LIMIT 2
        """
    ).fetchall()
    if not rows:
        raise _error(
            "self_candidate_unavailable",
            "A2 dominant participant 候选不存在",
        )
    candidate = str(rows[0][0])
    first = int(rows[0][1])
    second = int(rows[1][1]) if len(rows) > 1 else 0
    participant_rows = int(
        official.execute(
            """
            SELECT count(*) FROM messages
            WHERE from_user=? OR to_user=?
            """,
            (candidate, candidate),
        ).fetchone()[0]
    )
    direct_without_candidate = int(
        official.execute(
            """
            SELECT count(*) FROM messages
            WHERE from_user NOT LIKE '%@chatroom'
              AND to_user NOT LIKE '%@chatroom'
              AND from_user<>? AND to_user<>?
            """,
            (candidate, candidate),
        ).fetchone()[0]
    )
    in_pc_senders = (
        pc.execute(
            "SELECT 1 FROM messages WHERE sender_username=? LIMIT 1",
            (candidate,),
        ).fetchone()
        is not None
    )
    in_pc_conversations = (
        pc.execute(
            "SELECT 1 FROM conversations WHERE username=? LIMIT 1",
            (candidate,),
        ).fetchone()
        is not None
    )
    ratio_milli = (
        first * 1000 // second if second > 0 else 1_000_000_000
    )
    if (
        message_count <= 0
        or participant_rows != message_count
        or direct_without_candidate != 0
        or ratio_milli < MIN_SELF_RATIO_MILLI
        or not in_pc_senders
        or in_pc_conversations
    ):
        raise _error(
            "self_candidate_gate_failed",
            "A2 dominant participant 证据门禁未闭合",
        )
    return candidate, {
        "dominant_participant_sha256": hashlib.sha256(
            candidate.encode("utf-8")
        ).hexdigest(),
        "dominant_participant_occurrence_count": first,
        "runner_up_occurrence_count": second,
        "dominance_ratio_milli": ratio_milli,
        "message_participant_coverage_count": participant_rows,
        "direct_without_dominant_participant_count": (
            direct_without_candidate
        ),
        "pc_sender_crosscheck": True,
        "pc_conversation_negative_crosscheck": True,
    }


def _conversation_username(
    from_user: Any,
    to_user: Any,
    self_username: str,
) -> str | None:
    if isinstance(from_user, str) and from_user.endswith("@chatroom"):
        return from_user
    if isinstance(to_user, str) and to_user.endswith("@chatroom"):
        return to_user
    if from_user == self_username and isinstance(to_user, str) and to_user:
        return to_user
    if to_user == self_username and isinstance(from_user, str) and from_user:
        return from_user
    return None


def _sender_username(
    from_user: Any,
    to_user: Any,
    self_username: str,
) -> str | None:
    del self_username
    if isinstance(from_user, str) and from_user.endswith("@chatroom"):
        return None
    if isinstance(to_user, str) and to_user.endswith("@chatroom"):
        return from_user if isinstance(from_user, str) and from_user else None
    return from_user if isinstance(from_user, str) and from_user else None


def _md5_utf8(value: Any) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    return hashlib.md5(value.encode("utf-8")).hexdigest()


def _register_projection_functions(
    connection: sqlite3.Connection,
    *,
    self_username: str,
) -> None:
    connection.create_function(
        "official_conversation_username",
        2,
        lambda from_user, to_user: _conversation_username(
            from_user, to_user, self_username
        ),
        deterministic=True,
    )
    connection.create_function(
        "official_sender_username",
        2,
        lambda from_user, to_user: _sender_username(
            from_user, to_user, self_username
        ),
        deterministic=True,
    )
    connection.create_function("md5_utf8", 1, _md5_utf8, deterministic=True)
    connection.create_function(
        "normalize_official_time",
        1,
        _normalize_epoch,
        deterministic=True,
    )
    connection.create_function(
        "official_body_format",
        1,
        _body_format,
        deterministic=True,
    )


def _drop_rebuildable_indexes(connection: sqlite3.Connection) -> None:
    connection.executescript(
        """
        DROP TABLE IF EXISTS message_fts;
        DROP INDEX IF EXISTS messages_server_id;
        DROP INDEX IF EXISTS messages_local_identity;
        DROP INDEX IF EXISTS messages_conversation_time;
        DROP INDEX IF EXISTS messages_sender;
        DROP INDEX IF EXISTS message_resource_links_message;
        """
    )


def _create_composite_tables(connection: sqlite3.Connection) -> None:
    connection.executescript(
        """
        CREATE TABLE composite_message_sources(
            message_seq INTEGER PRIMARY KEY,
            source_type TEXT NOT NULL CHECK(
                source_type IN ('pc_local_database','official_backup')
            ),
            source_occurrence_id TEXT NOT NULL,
            source_manifest_sha256 TEXT NOT NULL,
            UNIQUE(source_type,source_occurrence_id)
        );
        CREATE TABLE official_preferred_media(
            snapshot_local_message_id TEXT PRIMARY KEY,
            media_occurrence_id TEXT NOT NULL,
            availability_status TEXT NOT NULL CHECK(
                availability_status IN (
                    'renderable_static','opaque_or_unsupported'
                )
            ),
            object_sha256 TEXT,
            object_size INTEGER,
            pack_id INTEGER,
            pack_offset INTEGER,
            pack_length INTEGER,
            encoded_format TEXT,
            width INTEGER,
            height INTEGER,
            preference_algorithm_version TEXT NOT NULL,
            original_role_verified INTEGER NOT NULL CHECK(
                original_role_verified=0
            )
        );
        """
    )


def _rebuild_query_indexes(connection: sqlite3.Connection) -> None:
    connection.executescript(
        """
        CREATE INDEX messages_server_id ON messages(server_id);
        CREATE INDEX messages_local_identity
        ON messages(conversation_id,local_id,create_time_raw,local_type);
        CREATE INDEX messages_conversation_time
        ON messages(conversation_id,sent_at_unix,message_seq);
        CREATE INDEX messages_sender ON messages(sender_username);
        CREATE INDEX message_resource_links_message
        ON message_resource_links(snapshot_local_message_id);
        CREATE INDEX composite_sources_type
        ON composite_message_sources(source_type,message_seq);
        CREATE INDEX official_media_object
        ON official_preferred_media(object_sha256);
        CREATE VIRTUAL TABLE message_fts USING fts5(
            body,
            content='messages',
            content_rowid='message_seq',
            tokenize='trigram'
        );
        """
    )
    connection.execute("INSERT INTO message_fts(message_fts) VALUES('rebuild')")


def _source_membership_digest(connection: sqlite3.Connection) -> str:
    digest = hashlib.sha256()
    for row in connection.execute(
        """
        SELECT message_seq,source_type,source_occurrence_id,
               source_manifest_sha256
        FROM composite_message_sources ORDER BY message_seq
        """
    ):
        digest.update(canonical_json(list(row)))
        digest.update(b"\n")
    return digest.hexdigest()


def _official_media_digest(connection: sqlite3.Connection) -> str:
    digest = hashlib.sha256()
    for row in connection.execute(
        """
        SELECT snapshot_local_message_id,media_occurrence_id,
               availability_status,object_sha256,object_size,pack_id,
               pack_offset,pack_length,encoded_format,width,height,
               preference_algorithm_version,
               original_role_verified
        FROM official_preferred_media
        ORDER BY snapshot_local_message_id
        """
    ):
        digest.update(canonical_json(list(row)))
        digest.update(b"\n")
    return digest.hexdigest()


def _collect_projection_evidence(
    connection: sqlite3.Connection,
    *,
    pc_count: int,
    pc_max_seq: int,
    message_scope_count: int,
    self_evidence: dict[str, Any],
) -> dict[str, Any]:
    official_count = int(
        connection.execute(
            """
            SELECT count(*) FROM composite_message_sources
            WHERE source_type=?
            """,
            (SOURCE_OFFICIAL,),
        ).fetchone()[0]
    )
    evidence = _database_evidence(
        connection,
        expected_message_count=pc_count + official_count,
        expected_message_scope_count=message_scope_count,
        message_digest_order="message_seq",
        include_message_body_in_digest=False,
    )
    evidence["semantic_interpretation"] = A2_INTERPRETATION
    evidence.update(
        {
            "pc_message_count": pc_count,
            "official_message_count": official_count,
            "composite_message_count": pc_count + official_count,
            "source_membership_count": int(
                connection.execute(
                    "SELECT count(*) FROM composite_message_sources"
                ).fetchone()[0]
            ),
            "source_membership_sha256": _source_membership_digest(connection),
            "official_preferred_media_count": int(
                connection.execute(
                    "SELECT count(*) FROM official_preferred_media"
                ).fetchone()[0]
            ),
            "official_preferred_media_sha256": _official_media_digest(
                connection
            ),
            "official_renderable_media_count": int(
                connection.execute(
                    """
                    SELECT count(*) FROM official_preferred_media
                    WHERE availability_status='renderable_static'
                    """
                ).fetchone()[0]
            ),
            "pc_child_max_message_seq": pc_max_seq,
            **self_evidence,
        }
    )
    return evidence


def _refresh_conversation_rollups(
    connection: sqlite3.Connection,
) -> dict[str, int]:
    before = _conversation_projection_counts(connection)
    connection.execute("DROP TABLE IF EXISTS temp.a2_conversation_rollup")
    connection.execute(
        """
        CREATE TEMP TABLE a2_conversation_rollup(
            conversation_id TEXT PRIMARY KEY,
            message_count INTEGER NOT NULL,
            last_raw,
            last_unix
        ) WITHOUT ROWID
        """
    )
    connection.execute(
        """
        INSERT INTO a2_conversation_rollup(
            conversation_id,message_count,last_raw,last_unix
        )
        SELECT conversation_id,count(*),
               max(create_time_raw),max(sent_at_unix)
        FROM messages
        GROUP BY conversation_id
        """
    )
    connection.execute(
        """
        UPDATE conversations
        SET message_count=(
                SELECT r.message_count
                FROM a2_conversation_rollup AS r
                WHERE r.conversation_id=conversations.conversation_id
            ),
            last_timestamp_raw=(
                SELECT r.last_raw
                FROM a2_conversation_rollup AS r
                WHERE r.conversation_id=conversations.conversation_id
            ),
            last_timestamp_unix=(
                SELECT r.last_unix
                FROM a2_conversation_rollup AS r
                WHERE r.conversation_id=conversations.conversation_id
            )
        WHERE conversation_id IN (
            SELECT conversation_id FROM a2_conversation_rollup
        )
        """
    )
    connection.execute("DROP TABLE temp.a2_conversation_rollup")
    after = _conversation_projection_counts(connection)
    if (
        after["missing_conversation_count"]
        or after["value_mismatch_count"]
        or after["extra_conversation_count"]
    ):
        raise _error(
            "conversation_projection_failed",
            "A2 conversation aggregate 重建失败",
        )
    return {
        "conversation_count": after["conversation_count"],
        "pre_repair_missing_conversation_count": before[
            "missing_conversation_count"
        ],
        "pre_repair_value_mismatch_count": before[
            "value_mismatch_count"
        ],
        "pre_repair_extra_conversation_count": before[
            "extra_conversation_count"
        ],
    }


def _build_projection_database(
    *,
    database_path: Path,
    official_database: Path,
    pc_manifest_sha256: str,
    materialization_manifest_sha256: str,
    message_scope_count: int,
) -> dict[str, Any]:
    connection = sqlite3.connect(
        f"{database_path.absolute().as_uri()}?mode=rw",
        uri=True,
    )
    connection.row_factory = sqlite3.Row
    try:
        official_ro = _open_readonly(official_database)
        pc_ro = _open_readonly(database_path)
        try:
            self_username, self_evidence = _dominant_participant(
                official_ro, pc_ro
            )
        finally:
            official_ro.close()
            pc_ro.close()
        _register_projection_functions(
            connection,
            self_username=self_username,
        )
        connection.execute("PRAGMA foreign_keys=OFF")
        connection.execute("PRAGMA journal_mode=OFF")
        connection.execute("PRAGMA synchronous=OFF")
        connection.execute("PRAGMA temp_store=MEMORY")
        connection.execute("PRAGMA cache_size=-524288")
        connection.execute("PRAGMA locking_mode=EXCLUSIVE")
        _attach_readonly(connection, official_database, "official")
    except Exception:
        connection.close()
        raise
    try:
        _drop_rebuildable_indexes(connection)
        _create_composite_tables(connection)
        pc_count = int(
            connection.execute("SELECT count(*) FROM messages").fetchone()[0]
        )
        pc_max_seq = int(
            connection.execute(
                "SELECT coalesce(max(message_seq),0) FROM messages"
            ).fetchone()[0]
        )
        if pc_count <= 0 or pc_max_seq <= 0:
            raise _error(
                "pc_sequence_boundary_invalid",
                "A2 PC child message sequence 边界无效",
            )
        connection.execute(
            """
            INSERT INTO composite_message_sources
            SELECT message_seq,?,snapshot_local_message_id,?
            FROM messages ORDER BY message_seq
            """,
            (SOURCE_PC, pc_manifest_sha256),
        )
        connection.execute(
            """
            INSERT INTO messages(
                message_seq,snapshot_local_message_id,conversation_id,
                database_selector,scope_unit_id,local_id,server_id,
                local_type,type_label,create_time_raw,sent_at_unix,
                sender_id_raw,sender_username,body,body_format,
                direct_cas_ref_count,resource_match_count
            )
            SELECT ?+l.rowid,
                   'official:'||l.message_occurrence_id,
                   md5_utf8(official_conversation_username(
                       m.from_user,m.to_user
                   )),
                   'official_backup',
                   l.extent_occurrence_id,
                   l.message_ordinal,
                   NULL,
                   m.message_type,
                   'unknown',
                   m.timestamp_ms,
                   normalize_official_time(m.timestamp_ms),
                   NULL,
                   official_sender_username(m.from_user,m.to_user),
                   m.body,
                   official_body_format(m.body),
                   0,
                   0
            FROM official.message_ledger AS l
            JOIN official.messages AS m USING(message_occurrence_id)
            ORDER BY l.rowid
            """,
            (pc_max_seq,),
        )
        unmapped = int(
            connection.execute(
                """
                SELECT count(*) FROM messages
                WHERE message_seq>? AND conversation_id IS NULL
                """,
                (pc_max_seq,),
            ).fetchone()[0]
        )
        if unmapped:
            raise _error(
                "official_conversation_unmapped",
                "A2 official conversation 映射不闭合",
            )
        connection.execute(
            """
            INSERT INTO composite_message_sources
            SELECT ?+l.rowid,?,'official:'||l.message_occurrence_id,?
            FROM official.message_ledger AS l ORDER BY l.rowid
            """,
            (
                pc_max_seq,
                SOURCE_OFFICIAL,
                materialization_manifest_sha256,
            ),
        )
        connection.execute(
            """
            INSERT INTO official_preferred_media
            SELECT 'official:'||p.message_occurrence_id,
                   p.preferred_media_occurrence_id,
                   CASE
                       WHEN m.plaintext_sha256 IS NOT NULL
                        AND m.plaintext_bytes IS NOT NULL
                        AND m.cas_pack_id IS NOT NULL
                        AND m.cas_offset IS NOT NULL
                        AND c.pack_length IS NOT NULL
                        AND m.format_family IN (
                            'avif','bmp','gif','jpeg','png','webp'
                        )
                        AND m.width>0 AND m.height>0
                       THEN 'renderable_static'
                       ELSE 'opaque_or_unsupported'
                   END,
                   m.plaintext_sha256,
                   m.plaintext_bytes,
                   m.cas_pack_id,
                   m.cas_offset,
                   c.pack_length,
                   m.format_family,
                   m.width,
                   m.height,
                   p.preference_algorithm_version,
                   p.original_role_verified
            FROM official.message_media_preferences AS p
            JOIN official.media_objects AS m
              ON m.media_occurrence_id=p.preferred_media_occurrence_id
            LEFT JOIN official.cas_objects AS c
              ON c.plaintext_sha256=m.plaintext_sha256
            WHERE p.original_role_verified=0
            ORDER BY p.message_occurrence_id
            """
        )
        connection.execute(
            """
            INSERT INTO message_resource_links
            SELECT snapshot_local_message_id,
                   'official:'||media_occurrence_id,
                   'official_materialization_preferred_variant'
            FROM official_preferred_media
            ORDER BY snapshot_local_message_id
            """
        )
        connection.execute(
            """
            UPDATE messages
            SET resource_match_count=1,
                type_label='resource_metadata_reference'
            WHERE snapshot_local_message_id IN (
                SELECT snapshot_local_message_id
                FROM official_preferred_media
            )
            """
        )
        connection.execute(
            """
            UPDATE messages
            SET type_label=CASE
                WHEN resource_match_count>0
                    THEN 'resource_metadata_reference'
                WHEN local_type=1 AND body_format='plain_text_candidate'
                    THEN 'text'
                WHEN body_format='structured_xml_candidate'
                    THEN 'structured_content'
                ELSE 'unknown'
            END
            WHERE message_seq>?
            """,
            (pc_max_seq,),
        )
        connection.execute(
            """
            INSERT INTO conversations(
                conversation_id,table_suffix,username,
                session_occurrence_id,session_match_status,
                last_timestamp_raw,last_timestamp_unix,message_count
            )
            SELECT md5_utf8(official_conversation_username(
                       m.from_user,m.to_user
                   )),
                   md5_utf8(official_conversation_username(
                       m.from_user,m.to_user
                   )),
                   official_conversation_username(m.from_user,m.to_user),
                   NULL,
                   'official_peer_candidate',
                   max(m.timestamp_ms),
                   max(normalize_official_time(m.timestamp_ms)),
                   count(*)
            FROM official.messages AS m
            GROUP BY official_conversation_username(
                m.from_user,m.to_user
            )
            ORDER BY md5_utf8(official_conversation_username(
                m.from_user,m.to_user
            ))
            ON CONFLICT(conversation_id) DO UPDATE SET
                username=coalesce(conversations.username,excluded.username),
                last_timestamp_raw=max(
                    conversations.last_timestamp_raw,
                    excluded.last_timestamp_raw
                ),
                last_timestamp_unix=max(
                    conversations.last_timestamp_unix,
                    excluded.last_timestamp_unix
                ),
                message_count=conversations.message_count+
                    excluded.message_count
            """
        )
        _refresh_conversation_rollups(connection)
        connection.executemany(
            "INSERT OR REPLACE INTO metadata(key,value) VALUES(?,?)",
            (
                ("semantic_contract", SEMANTIC_CONTRACT),
                ("semantic_interpretation", A2_INTERPRETATION),
                ("composite_contract", A2_CONTRACT_VERSION),
                ("pc_archive_manifest_sha256", pc_manifest_sha256),
                (
                    "official_materialization_manifest_sha256",
                    materialization_manifest_sha256,
                ),
            ),
        )
        _rebuild_query_indexes(connection)
        connection.execute("PRAGMA optimize")
        # PRAGMA optimize may update sqlite_stat1 for a large real projection.
        # Commit that work before switching the connection to evidence-only
        # reads.  Reverting connection-local build pragmas here can otherwise
        # fail after the durable projection transaction has already committed.
        connection.commit()
        connection.execute("PRAGMA query_only=ON")
        evidence = _collect_projection_evidence(
            connection,
            pc_count=pc_count,
            pc_max_seq=pc_max_seq,
            message_scope_count=message_scope_count,
            self_evidence=self_evidence,
        )
        return evidence
    finally:
        connection.close()


def _bind_a1(
    root: Path,
    *,
    a1_id: str,
    manifest_sha256: str,
    source_id: str,
    materialization_id: str,
    materialization_manifest_sha256: str,
    pc_archive_version_id: str,
    pc_archive_manifest_sha256: str,
) -> dict[str, Any]:
    evidence = verify_published_official_backup_authority_composite(
        root,
        expected_a1_id=a1_id,
        expected_manifest_sha256=manifest_sha256,
    )
    artifact, records = _read_control_artifact(
        root,
        expected_id=a1_id,
        expected_manifest_sha256=manifest_sha256,
        code="a1_binding_invalid",
    )
    report = _read_json_member(
        artifact,
        records,
        A1_REPORT_NAME,
        code="a1_binding_invalid",
    )
    bindings = report.get("bindings", {})
    if (
        bindings.get("source_id") != source_id
        or bindings.get("materialization_artifact_id")
        != materialization_id
        or bindings.get("materialization_manifest_sha256")
        != materialization_manifest_sha256
        or bindings.get("pc_archive_version_id")
        != pc_archive_version_id
        or bindings.get("pc_archive_manifest_sha256")
        != pc_archive_manifest_sha256
        or report.get("contracts", {}).get("composite_shadow_only")
        is not True
        or report.get("reconciliation", {}).get("matched") != 0
        or report.get("reconciliation", {}).get("conflict") != 0
        or report.get("reconciliation", {}).get("ambiguous") != 0
    ):
        raise _error("a1_binding_invalid", "A2 A1 exact binding 无效")
    return {**evidence, "report": report}


def _prepare_inputs(
    *,
    materialization_root: Path,
    a1_root: Path,
    pc_archive_root: Path,
    source_id: str,
    materialization_id: str,
    materialization_manifest_sha256: str,
    a1_id: str,
    a1_manifest_sha256: str,
    pc_archive_version_id: str,
    pc_archive_manifest_sha256: str,
    semantic_runtime_root: Path,
) -> dict[str, Any]:
    _validate_source_id(source_id)
    _validate_id(
        materialization_id,
        MATERIALIZATION_ID_PATTERN,
        "materialization_id",
    )
    _validate_id(a1_id, A1_ID_PATTERN, "a1_id")
    for field, value in (
        ("materialization_manifest_sha256", materialization_manifest_sha256),
        ("a1_manifest_sha256", a1_manifest_sha256),
        ("pc_archive_manifest_sha256", pc_archive_manifest_sha256),
    ):
        validate_sha256(value, field=field)
    materialization, materialization_report, materialization_records = (
        _bind_materialization(
            Path(materialization_root),
            materialization_id=materialization_id,
            manifest_sha256=materialization_manifest_sha256,
        )
    )
    pc_archive, pc_summary, pc_records = _bind_pc_archive(
        Path(pc_archive_root),
        archive_version_id=pc_archive_version_id,
        manifest_sha256=pc_archive_manifest_sha256,
    )
    _verified_semantic_receipt(
        Path(semantic_runtime_root),
        artifact_id=pc_archive_version_id,
        manifest_sha256=pc_archive_manifest_sha256,
    )
    a1 = _bind_a1(
        Path(a1_root),
        a1_id=a1_id,
        manifest_sha256=a1_manifest_sha256,
        source_id=source_id,
        materialization_id=materialization_id,
        materialization_manifest_sha256=materialization_manifest_sha256,
        pc_archive_version_id=pc_archive_version_id,
        pc_archive_manifest_sha256=pc_archive_manifest_sha256,
    )
    return {
        "materialization": materialization,
        "materialization_report": materialization_report,
        "materialization_records": materialization_records,
        "pc_archive": pc_archive,
        "pc_summary": pc_summary,
        "pc_records": pc_records,
        "a1": Path(a1_root),
        "a1_evidence": a1,
    }


def _projection_json(
    *,
    a2_id: str,
    operation_id: str,
    code_commit: str,
    source_id: str,
    materialization_id: str,
    materialization_manifest_sha256: str,
    a1_id: str,
    a1_manifest_sha256: str,
    pc_archive_version_id: str,
    pc_archive_manifest_sha256: str,
    pc_summary: dict[str, Any],
    materialization_report: dict[str, Any],
    evidence: dict[str, Any],
    database_bytes: int,
    database_sha256: str,
    creator_mode: str = "from_bound_sources",
    salvage_provenance: dict[str, Any] | None = None,
    repair_provenance: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    if creator_mode not in {
        "from_bound_sources",
        "stable_copy_of_committed_failed_staging",
        "conversation_rollup_repair_of_failed_verifier",
    }:
        raise ValueError("unsupported A2 creator mode")
    expected_provenance = {
        "from_bound_sources": (False, False),
        "stable_copy_of_committed_failed_staging": (True, False),
        "conversation_rollup_repair_of_failed_verifier": (False, True),
    }[creator_mode]
    if expected_provenance != (
        salvage_provenance is not None,
        repair_provenance is not None,
    ):
        raise ValueError("A2 creator provenance binding is invalid")
    summary = {
        "schema_version": 1,
        "artifact_kind": A2_KIND,
        "artifact_id": a2_id,
        "semantic_contract": SEMANTIC_CONTRACT,
        "semantic_interpretation": A2_INTERPRETATION,
        "verifier_version": A2_VERIFIER_VERSION,
        "code_commit": code_commit,
        "operation_id": operation_id,
        "created_at": _now(),
        "source_id": source_id,
        "official_materialization_id": materialization_id,
        "official_materialization_manifest_sha256": (
            materialization_manifest_sha256
        ),
        "official_authority_composite_id": a1_id,
        "official_authority_composite_manifest_sha256": a1_manifest_sha256,
        "pc_archive_version_id": pc_archive_version_id,
        "pc_archive_manifest_sha256": pc_archive_manifest_sha256,
        "authority_id": pc_summary["authority_id"],
        "authority_manifest_sha256": pc_summary["authority_manifest_sha256"],
        "production_contract_id": pc_summary["production_contract_id"],
        "production_contract_manifest_sha256": pc_summary[
            "production_contract_manifest_sha256"
        ],
        "neutral_archive_version_id": pc_summary[
            "neutral_archive_version_id"
        ],
        "neutral_archive_version_manifest_sha256": pc_summary[
            "neutral_archive_version_manifest_sha256"
        ],
        "message_scope_count": evidence["message_scope_count"],
        **evidence,
        "semantic_interpretation": A2_INTERPRETATION,
        "query_database_bytes": database_bytes,
        "query_database_sha256": database_sha256,
        "active_version": False,
        "historical_backfill_complete": True,
        "semantic_coverage_complete": False,
        "cross_snapshot_stable_identity": False,
        "media_payload_recovery_complete": False,
        "current_protobuf_schema_status": "unknown",
        "official_missing_reference_count": materialization_report[
            "message_media_resolution"
        ]["missing"],
        "official_opaque_object_count": materialization_report["media"][
            "opaque_object_count"
        ],
        "original_role_verified": False,
        "official_cas_payload_copied": False,
        "creator_database_validation": (
            "complete_query_replay_digests_and_file_sha256"
        ),
        "verifier_database_validation": (
            "sqlite_quick_check_exact_source_replay_digests_and_file_sha256"
        ),
        "message_digest_order": "message_seq",
        "message_body_integrity_basis": (
            "query_database_sha256_and_exact_source_replay"
        ),
        "creator_mode": creator_mode,
    }
    if salvage_provenance is not None:
        summary["salvage_provenance"] = salvage_provenance
    if repair_provenance is not None:
        summary["repair_provenance"] = repair_provenance
    contract = {
        "schema_version": 1,
        "artifact_kind": "official_composite_archive_version_contract",
        "artifact_id": a2_id,
        "semantic_contract": SEMANTIC_CONTRACT,
        "composite_contract": A2_CONTRACT_VERSION,
        "message_identity": "source_scoped_occurrence_id",
        "conversation_identity": "md5_verified_conversation_username",
        "official_sender_policy": (
            "from_user_when_not_chatroom_else_unknown"
        ),
        "official_image_policy": (
            "m1_preferred_variant_packed_cas_slice_hash_verified"
        ),
        "pc_child_preserved": True,
        "equivalence_policy": "candidate_only_no_automatic_merge",
        "unknown_policy": "preserve_unknown_without_guessing",
        "active_version": False,
        "creator_mode": creator_mode,
    }
    public_evidence = {
        key: value
        for key, value in evidence.items()
        if key
        not in {
            "messages_sha256",
            "conversations_sha256",
        }
    }
    public_evidence.update(
        {
            "schema_version": 1,
            "artifact_id": a2_id,
            "messages_sha256": evidence["messages_sha256"],
            "conversations_sha256": evidence["conversations_sha256"],
            "sensitive_samples": "none",
        }
    )
    _reject_sensitive_output(summary)
    _reject_sensitive_output(contract)
    _reject_sensitive_output(public_evidence)
    return summary, contract, public_evidence


def create_official_composite_archive(
    *,
    materialization_root: Path,
    a1_root: Path,
    pc_archive_root: Path,
    output_root: Path,
    staging_root: Path,
    runtime_root: Path,
    semantic_runtime_root: Path,
    source_id: str,
    materialization_id: str,
    materialization_manifest_sha256: str,
    a1_id: str,
    a1_manifest_sha256: str,
    pc_archive_version_id: str,
    pc_archive_manifest_sha256: str,
    a2_id: str,
    operation_id: str,
    code_commit: str,
    space_budget_bytes: int,
    io_rate_limit_bps: int,
) -> dict[str, Any]:
    _validate_a2_id(a2_id)
    validate_commit(code_commit, field="code_commit")
    if (
        isinstance(space_budget_bytes, bool)
        or not 1 <= space_budget_bytes <= 200_000_000_000
        or isinstance(io_rate_limit_bps, bool)
        or io_rate_limit_bps <= 0
    ):
        raise ValueError("A2 resource budget is invalid")
    operation = _operation_directory(
        Path(runtime_root), operation_id=operation_id
    )
    _write_state(
        operation,
        a2_id=a2_id,
        operation_id=operation_id,
        code_commit=code_commit,
        state="binding_inputs",
    )
    try:
        inputs = _prepare_inputs(
            materialization_root=materialization_root,
            a1_root=a1_root,
            pc_archive_root=pc_archive_root,
            source_id=source_id,
            materialization_id=materialization_id,
            materialization_manifest_sha256=(
                materialization_manifest_sha256
            ),
            a1_id=a1_id,
            a1_manifest_sha256=a1_manifest_sha256,
            pc_archive_version_id=pc_archive_version_id,
            pc_archive_manifest_sha256=pc_archive_manifest_sha256,
            semantic_runtime_root=semantic_runtime_root,
        )
        output = prepare_derived_root(
            output_root,
            forbidden_roots=(
                inputs["materialization"],
                inputs["pc_archive"],
                Path(a1_root),
            ),
        )
        staging_parent = prepare_derived_root(
            staging_root,
            forbidden_roots=(
                inputs["materialization"],
                inputs["pc_archive"],
                Path(a1_root),
            ),
        )
        staging = staging_parent / f"{a2_id}.staging"
        destination = output / a2_id
        if os.path.lexists(staging) or os.path.lexists(destination):
            raise _error(
                "output_conflict",
                "A2 staging 或目标已存在",
            )
        pc_database_bytes = int(
            inputs["pc_records"][DATABASE_NAME]["size"]
        )
        official_connection = _open_readonly(
            inputs["materialization"] / MATERIALIZATION_DATABASE
        )
        try:
            official_body_bytes = int(
                official_connection.execute(
                    """
                    SELECT coalesce(sum(length(CAST(body AS BLOB))),0)
                    FROM messages
                    """
                ).fetchone()[0]
            )
            official_extent_count = int(
                official_connection.execute(
                    "SELECT count(*) FROM text_extent_ledger"
                ).fetchone()[0]
            )
        finally:
            official_connection.close()
        projected_bytes = (
            pc_database_bytes + official_body_bytes * 12 + 8_000_000_000
        )
        if (
            projected_bytes > space_budget_bytes
            or projected_bytes > MAX_ARTIFACT_BYTES
            or shutil.disk_usage(staging_parent).free < projected_bytes
        ):
            raise _error(
                "space_budget_exceeded",
                "A2 projected query artifact 超出空间预算",
            )
        staging.mkdir()
        database = staging / DATABASE_NAME
        _copy_manifest_payload(
            inputs["pc_archive"],
            DATABASE_NAME,
            inputs["pc_records"][DATABASE_NAME],
            database,
            rate_limit_bps=io_rate_limit_bps,
        )
        _write_state(
            operation,
            a2_id=a2_id,
            operation_id=operation_id,
            code_commit=code_commit,
            state="building_projection",
        )
        evidence = _build_projection_database(
            database_path=database,
            official_database=(
                inputs["materialization"] / MATERIALIZATION_DATABASE
            ),
            pc_manifest_sha256=pc_archive_manifest_sha256,
            materialization_manifest_sha256=(
                materialization_manifest_sha256
            ),
            message_scope_count=(
                int(inputs["pc_summary"]["message_scope_count"])
                + official_extent_count
            ),
        )
        database_bytes = database.stat().st_size
        if database_bytes > space_budget_bytes or database_bytes > MAX_ARTIFACT_BYTES:
            raise _error(
                "space_budget_exceeded",
                "A2 query artifact 超出空间预算",
            )
        database_sha256 = _sha256_file(database)
        summary, contract, public_evidence = _projection_json(
            a2_id=a2_id,
            operation_id=operation_id,
            code_commit=code_commit,
            source_id=source_id,
            materialization_id=materialization_id,
            materialization_manifest_sha256=(
                materialization_manifest_sha256
            ),
            a1_id=a1_id,
            a1_manifest_sha256=a1_manifest_sha256,
            pc_archive_version_id=pc_archive_version_id,
            pc_archive_manifest_sha256=pc_archive_manifest_sha256,
            pc_summary=inputs["pc_summary"],
            materialization_report=inputs["materialization_report"],
            evidence=evidence,
            database_bytes=database_bytes,
            database_sha256=database_sha256,
        )
        write_json(staging / SUMMARY_NAME, summary)
        write_json(staging / CONTRACT_NAME, contract)
        write_json(staging / EVIDENCE_NAME, public_evidence)
        if set(path.name for path in staging.iterdir()) != PAYLOAD_FILES:
            raise _error(
                "staging_scope_invalid",
                "A2 staging 成员集合无效",
            )
        _write_state(
            operation,
            a2_id=a2_id,
            operation_id=operation_id,
            code_commit=code_commit,
            state="created_staging",
        )
        return {
            "a2_artifact_id": a2_id,
            "state": "created_staging",
            "published": False,
            **{
                key: evidence[key]
                for key in (
                    "pc_message_count",
                    "official_message_count",
                    "composite_message_count",
                    "conversation_count",
                    "official_preferred_media_count",
                    "official_renderable_media_count",
                )
            },
        }
    except Exception as exc:
        _write_state(
            operation,
            a2_id=a2_id,
            operation_id=operation_id,
            code_commit=code_commit,
            state="failed",
            error_code=getattr(exc, "code", "a2_create_failed"),
        )
        raise


def _bind_failed_staging_seed(
    *,
    staging_parent: Path,
    runtime_root: Path,
    failed_a2_id: str,
    failed_creator_operation_id: str,
) -> tuple[Path, dict[str, Any]]:
    _validate_a2_id(failed_a2_id)
    validate_token(
        failed_creator_operation_id,
        field="failed_creator_operation_id",
    )
    failed_staging = resolve_safe_path(
        staging_parent / f"{failed_a2_id}.staging",
        code="a2_salvage_seed_invalid",
        public_message="A2 salvage 来源 staging 无效",
    )
    if (
        not failed_staging.is_dir()
        or set(path.name for path in failed_staging.iterdir())
        != {DATABASE_NAME}
        or os.path.lexists(failed_staging / "COMPLETE")
        or os.path.lexists(failed_staging / "manifest.json")
    ):
        raise _error(
            "a2_salvage_seed_invalid",
            "A2 salvage 来源 staging 范围无效",
        )
    operation = resolve_safe_path(
        Path(runtime_root) / failed_creator_operation_id,
        code="a2_salvage_seed_invalid",
        public_message="A2 salvage 来源 operation 无效",
    )
    try:
        raw = (operation / "state.json").read_bytes()
        state_value = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        raise _error(
            "a2_salvage_seed_invalid",
            "A2 salvage 来源 state 无效",
        ) from exc
    if (
        not isinstance(state_value, dict)
        or canonical_json(state_value) != raw
        or state_value.get("a2_artifact_id") != failed_a2_id
        or state_value.get("operation_id") != failed_creator_operation_id
        or state_value.get("state") != "failed"
        or state_value.get("error_code") != "a2_create_failed"
    ):
        raise _error(
            "a2_salvage_seed_invalid",
            "A2 salvage 来源失败状态绑定无效",
        )
    validate_commit(
        str(state_value.get("code_commit", "")),
        field="failed_code_commit",
    )
    return failed_staging / DATABASE_NAME, state_value


def salvage_official_composite_archive(
    *,
    materialization_root: Path,
    a1_root: Path,
    pc_archive_root: Path,
    output_root: Path,
    staging_root: Path,
    runtime_root: Path,
    semantic_runtime_root: Path,
    source_id: str,
    materialization_id: str,
    materialization_manifest_sha256: str,
    a1_id: str,
    a1_manifest_sha256: str,
    pc_archive_version_id: str,
    pc_archive_manifest_sha256: str,
    failed_a2_id: str,
    failed_creator_operation_id: str,
    a2_id: str,
    operation_id: str,
    code_commit: str,
    space_budget_bytes: int,
    io_rate_limit_bps: int,
) -> dict[str, Any]:
    _validate_a2_id(a2_id)
    if a2_id == failed_a2_id:
        raise ValueError("salvage target must use a new explicit A2 id")
    validate_commit(code_commit, field="code_commit")
    if (
        isinstance(space_budget_bytes, bool)
        or not 1 <= space_budget_bytes <= 200_000_000_000
        or isinstance(io_rate_limit_bps, bool)
        or io_rate_limit_bps <= 0
    ):
        raise ValueError("A2 salvage resource budget is invalid")
    operation = _operation_directory(
        Path(runtime_root),
        operation_id=operation_id,
    )
    _write_state(
        operation,
        a2_id=a2_id,
        operation_id=operation_id,
        code_commit=code_commit,
        state="binding_salvage_inputs",
    )
    try:
        inputs = _prepare_inputs(
            materialization_root=materialization_root,
            a1_root=a1_root,
            pc_archive_root=pc_archive_root,
            source_id=source_id,
            materialization_id=materialization_id,
            materialization_manifest_sha256=materialization_manifest_sha256,
            a1_id=a1_id,
            a1_manifest_sha256=a1_manifest_sha256,
            pc_archive_version_id=pc_archive_version_id,
            pc_archive_manifest_sha256=pc_archive_manifest_sha256,
            semantic_runtime_root=semantic_runtime_root,
        )
        output = prepare_derived_root(
            output_root,
            forbidden_roots=(
                inputs["materialization"],
                inputs["pc_archive"],
                Path(a1_root),
            ),
        )
        staging_parent = prepare_derived_root(
            staging_root,
            forbidden_roots=(
                inputs["materialization"],
                inputs["pc_archive"],
                Path(a1_root),
            ),
        )
        source_database, failed_state = _bind_failed_staging_seed(
            staging_parent=staging_parent,
            runtime_root=runtime_root,
            failed_a2_id=failed_a2_id,
            failed_creator_operation_id=failed_creator_operation_id,
        )
        staging = staging_parent / f"{a2_id}.staging"
        destination = output / a2_id
        if os.path.lexists(staging) or os.path.lexists(destination):
            raise _error(
                "output_conflict",
                "A2 salvage staging 或目标已存在",
            )
        source_bytes = source_database.stat().st_size
        if (
            source_bytes > space_budget_bytes
            or source_bytes > MAX_ARTIFACT_BYTES
            or shutil.disk_usage(staging_parent).free < source_bytes
        ):
            raise _error(
                "space_budget_exceeded",
                "A2 salvage query artifact 超出空间预算",
            )
        staging.mkdir()
        database = staging / DATABASE_NAME
        _write_state(
            operation,
            a2_id=a2_id,
            operation_id=operation_id,
            code_commit=code_commit,
            state="copying_salvage_database",
        )
        copy_evidence = _copy_unbound_stable_database(
            source_database,
            database,
            rate_limit_bps=io_rate_limit_bps,
        )
        _write_state(
            operation,
            a2_id=a2_id,
            operation_id=operation_id,
            code_commit=code_commit,
            state="collecting_salvage_evidence",
        )
        official_database = (
            inputs["materialization"] / MATERIALIZATION_DATABASE
        )
        pc_database = inputs["pc_archive"] / DATABASE_NAME
        official_ro = _open_readonly(official_database)
        pc_ro = _open_readonly(pc_database)
        try:
            self_username, self_evidence = _dominant_participant(
                official_ro,
                pc_ro,
            )
            official_expected = int(
                official_ro.execute(
                    "SELECT count(*) FROM message_ledger"
                ).fetchone()[0]
            )
            official_extent_count = int(
                official_ro.execute(
                    "SELECT count(*) FROM text_extent_ledger"
                ).fetchone()[0]
            )
            pc_expected = int(
                pc_ro.execute("SELECT count(*) FROM messages").fetchone()[0]
            )
            pc_max_seq = int(
                pc_ro.execute(
                    "SELECT max(message_seq) FROM messages"
                ).fetchone()[0]
            )
        finally:
            official_ro.close()
            pc_ro.close()
        connection = _open_readonly(database)
        try:
            _register_projection_functions(
                connection,
                self_username=self_username,
            )
            metadata = dict(
                connection.execute(
                    """
                    SELECT key,value FROM metadata
                    WHERE key IN (
                        'semantic_contract',
                        'semantic_interpretation',
                        'composite_contract',
                        'pc_archive_manifest_sha256',
                        'official_materialization_manifest_sha256'
                    )
                    """
                )
            )
            evidence = _collect_projection_evidence(
                connection,
                pc_count=pc_expected,
                pc_max_seq=pc_max_seq,
                message_scope_count=(
                    int(inputs["pc_summary"]["message_scope_count"])
                    + official_extent_count
                ),
                self_evidence=self_evidence,
            )
        finally:
            connection.close()
        if (
            evidence["pc_message_count"] != pc_expected
            or evidence["official_message_count"] != official_expected
            or evidence["pc_child_max_message_seq"] != pc_max_seq
            or metadata
            != {
                "semantic_contract": SEMANTIC_CONTRACT,
                "semantic_interpretation": A2_INTERPRETATION,
                "composite_contract": A2_CONTRACT_VERSION,
                "pc_archive_manifest_sha256": pc_archive_manifest_sha256,
                "official_materialization_manifest_sha256": (
                    materialization_manifest_sha256
                ),
            }
        ):
            raise _error(
                "a2_salvage_database_binding_invalid",
                "A2 salvage 数据库来源绑定无效",
            )
        salvage_provenance = {
            "source_artifact_id": failed_a2_id,
            "source_operation_id": failed_creator_operation_id,
            "source_code_commit": failed_state["code_commit"],
            "source_error_code": failed_state["error_code"],
            "source_database_bytes": copy_evidence["size"],
            "source_database_sha256": copy_evidence["sha256"],
            "source_stability_verified": True,
        }
        summary, contract, public_evidence = _projection_json(
            a2_id=a2_id,
            operation_id=operation_id,
            code_commit=code_commit,
            source_id=source_id,
            materialization_id=materialization_id,
            materialization_manifest_sha256=(
                materialization_manifest_sha256
            ),
            a1_id=a1_id,
            a1_manifest_sha256=a1_manifest_sha256,
            pc_archive_version_id=pc_archive_version_id,
            pc_archive_manifest_sha256=pc_archive_manifest_sha256,
            pc_summary=inputs["pc_summary"],
            materialization_report=inputs["materialization_report"],
            evidence=evidence,
            database_bytes=copy_evidence["size"],
            database_sha256=copy_evidence["sha256"],
            creator_mode="stable_copy_of_committed_failed_staging",
            salvage_provenance=salvage_provenance,
        )
        write_json(staging / SUMMARY_NAME, summary)
        write_json(staging / CONTRACT_NAME, contract)
        write_json(staging / EVIDENCE_NAME, public_evidence)
        if set(path.name for path in staging.iterdir()) != PAYLOAD_FILES:
            raise _error(
                "staging_scope_invalid",
                "A2 salvage staging 成员集合无效",
            )
        _write_state(
            operation,
            a2_id=a2_id,
            operation_id=operation_id,
            code_commit=code_commit,
            state="created_staging",
        )
        return {
            "a2_artifact_id": a2_id,
            "state": "created_staging",
            "published": False,
            "creator_mode": "stable_copy_of_committed_failed_staging",
            **{
                key: evidence[key]
                for key in (
                    "pc_message_count",
                    "official_message_count",
                    "composite_message_count",
                    "conversation_count",
                    "official_preferred_media_count",
                    "official_renderable_media_count",
                )
            },
        }
    except Exception as exc:
        _write_state(
            operation,
            a2_id=a2_id,
            operation_id=operation_id,
            code_commit=code_commit,
            state="failed",
            error_code=getattr(exc, "code", "a2_salvage_failed"),
        )
        raise


def _read_staging_json(
    staging: Path,
    name: str,
) -> dict[str, Any]:
    try:
        raw = (staging / name).read_bytes()
        value = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        raise _error("staging_invalid", "A2 staging JSON 无效") from exc
    if not isinstance(value, dict) or canonical_json(value) != raw:
        raise _error("staging_invalid", "A2 staging JSON 非确定性")
    _reject_sensitive_output(value)
    return value


def _read_operation_state(
    runtime_root: Path,
    *,
    operation_id: str,
    expected_a2_id: str,
    expected_state: str,
    expected_error_code: str | None = None,
) -> dict[str, Any]:
    validate_token(operation_id, field="operation_id")
    operation = resolve_safe_path(
        Path(runtime_root) / operation_id,
        code="a2_repair_seed_invalid",
        public_message="A2 repair 来源 operation 无效",
    )
    try:
        raw = (operation / "state.json").read_bytes()
        state_value = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        raise _error(
            "a2_repair_seed_invalid",
            "A2 repair 来源 state 无效",
        ) from exc
    if (
        not isinstance(state_value, dict)
        or canonical_json(state_value) != raw
        or state_value.get("a2_artifact_id") != expected_a2_id
        or state_value.get("operation_id") != operation_id
        or state_value.get("state") != expected_state
        or (
            expected_error_code is not None
            and state_value.get("error_code") != expected_error_code
        )
    ):
        raise _error(
            "a2_repair_seed_invalid",
            "A2 repair 来源失败状态绑定无效",
        )
    validate_commit(
        str(state_value.get("code_commit", "")),
        field="failed_code_commit",
    )
    return state_value


def _json_member_commitments(staging: Path) -> dict[str, str]:
    commitments: dict[str, str] = {}
    for name in (SUMMARY_NAME, CONTRACT_NAME, EVIDENCE_NAME):
        path = resolve_safe_path(
            staging / name,
            code="a2_repair_seed_invalid",
            public_message="A2 repair 来源 JSON 无效",
        )
        item = path.lstat()
        if (
            is_reparse_point(path)
            or not stat.S_ISREG(item.st_mode)
            or item.st_nlink != 1
        ):
            raise _error(
                "a2_repair_seed_invalid",
                "A2 repair 来源 JSON 范围无效",
            )
        commitments[name] = _sha256_file(path)
    return commitments


def _bind_failed_conversation_verifier_seed(
    *,
    staging_parent: Path,
    runtime_root: Path,
    failed_a2_id: str,
    failed_creator_operation_id: str,
    failed_verifier_operation_id: str,
    expected_bindings: dict[str, str],
) -> tuple[
    Path,
    dict[str, Any],
    dict[str, Any],
    dict[str, str],
]:
    _validate_a2_id(failed_a2_id)
    failed_staging = resolve_safe_path(
        staging_parent / f"{failed_a2_id}.staging",
        code="a2_repair_seed_invalid",
        public_message="A2 repair 来源 staging 无效",
    )
    if (
        not failed_staging.is_dir()
        or set(path.name for path in failed_staging.iterdir())
        != PAYLOAD_FILES
        or os.path.lexists(failed_staging / "COMPLETE")
        or os.path.lexists(failed_staging / "manifest.json")
    ):
        raise _error(
            "a2_repair_seed_invalid",
            "A2 repair 来源 staging 范围无效",
        )
    summary = _read_staging_json(failed_staging, SUMMARY_NAME)
    contract = _read_staging_json(failed_staging, CONTRACT_NAME)
    public_evidence = _read_staging_json(failed_staging, EVIDENCE_NAME)
    creator_state = _read_operation_state(
        runtime_root,
        operation_id=failed_creator_operation_id,
        expected_a2_id=failed_a2_id,
        expected_state="created_staging",
    )
    verifier_state = _read_operation_state(
        runtime_root,
        operation_id=failed_verifier_operation_id,
        expected_a2_id=failed_a2_id,
        expected_state="failed",
        expected_error_code="conversation_projection_failed",
    )
    if (
        summary.get("artifact_id") != failed_a2_id
        or summary.get("operation_id") != failed_creator_operation_id
        or summary.get("code_commit") != creator_state["code_commit"]
        or verifier_state["code_commit"] != creator_state["code_commit"]
        or summary.get("artifact_kind") != A2_KIND
        or summary.get("semantic_contract") != SEMANTIC_CONTRACT
        or summary.get("semantic_interpretation") != A2_INTERPRETATION
        or summary.get("active_version") is not False
        or summary.get("historical_backfill_complete") is not True
        or contract.get("artifact_id") != failed_a2_id
        or contract.get("semantic_contract") != SEMANTIC_CONTRACT
        or contract.get("composite_contract") != A2_CONTRACT_VERSION
        or contract.get("pc_child_preserved") is not True
        or contract.get("creator_mode") != summary.get("creator_mode")
        or public_evidence.get("artifact_id") != failed_a2_id
        or public_evidence.get("messages_sha256")
        != summary.get("messages_sha256")
        or public_evidence.get("conversations_sha256")
        != summary.get("conversations_sha256")
        or public_evidence.get("sensitive_samples") != "none"
        or any(
            summary.get(key) != value
            for key, value in expected_bindings.items()
        )
        or not isinstance(summary.get("query_database_bytes"), int)
        or not isinstance(summary.get("query_database_sha256"), str)
    ):
        raise _error(
            "a2_repair_seed_invalid",
            "A2 repair 来源 summary/state 绑定无效",
        )
    validate_sha256(
        summary["query_database_sha256"],
        field="source_query_database_sha256",
    )
    database = resolve_safe_path(
        failed_staging / DATABASE_NAME,
        code="a2_repair_seed_invalid",
        public_message="A2 repair 来源数据库无效",
    )
    item = database.lstat()
    if (
        is_reparse_point(database)
        or not stat.S_ISREG(item.st_mode)
        or item.st_nlink != 1
        or item.st_size != summary["query_database_bytes"]
    ):
        raise _error(
            "a2_repair_seed_invalid",
            "A2 repair 来源数据库范围无效",
        )
    return (
        database,
        summary,
        verifier_state,
        _json_member_commitments(failed_staging),
    )


def repair_official_composite_conversation_rollups(
    *,
    materialization_root: Path,
    a1_root: Path,
    pc_archive_root: Path,
    output_root: Path,
    staging_root: Path,
    runtime_root: Path,
    semantic_runtime_root: Path,
    source_id: str,
    materialization_id: str,
    materialization_manifest_sha256: str,
    a1_id: str,
    a1_manifest_sha256: str,
    pc_archive_version_id: str,
    pc_archive_manifest_sha256: str,
    failed_a2_id: str,
    failed_creator_operation_id: str,
    failed_verifier_operation_id: str,
    a2_id: str,
    operation_id: str,
    code_commit: str,
    space_budget_bytes: int,
    io_rate_limit_bps: int,
) -> dict[str, Any]:
    _validate_a2_id(a2_id)
    if a2_id == failed_a2_id:
        raise ValueError("repair target must use a new explicit A2 id")
    validate_commit(code_commit, field="code_commit")
    if (
        isinstance(space_budget_bytes, bool)
        or not 1 <= space_budget_bytes <= 200_000_000_000
        or isinstance(io_rate_limit_bps, bool)
        or io_rate_limit_bps <= 0
    ):
        raise ValueError("A2 repair resource budget is invalid")
    operation = _operation_directory(
        Path(runtime_root),
        operation_id=operation_id,
    )
    _write_state(
        operation,
        a2_id=a2_id,
        operation_id=operation_id,
        code_commit=code_commit,
        state="binding_repair_inputs",
    )
    try:
        inputs = _prepare_inputs(
            materialization_root=materialization_root,
            a1_root=a1_root,
            pc_archive_root=pc_archive_root,
            source_id=source_id,
            materialization_id=materialization_id,
            materialization_manifest_sha256=materialization_manifest_sha256,
            a1_id=a1_id,
            a1_manifest_sha256=a1_manifest_sha256,
            pc_archive_version_id=pc_archive_version_id,
            pc_archive_manifest_sha256=pc_archive_manifest_sha256,
            semantic_runtime_root=semantic_runtime_root,
        )
        output = prepare_derived_root(
            output_root,
            forbidden_roots=(
                inputs["materialization"],
                inputs["pc_archive"],
                Path(a1_root),
            ),
        )
        staging_parent = prepare_derived_root(
            staging_root,
            forbidden_roots=(
                inputs["materialization"],
                inputs["pc_archive"],
                Path(a1_root),
            ),
        )
        expected_bindings = {
            "source_id": source_id,
            "official_materialization_id": materialization_id,
            "official_materialization_manifest_sha256": (
                materialization_manifest_sha256
            ),
            "official_authority_composite_id": a1_id,
            "official_authority_composite_manifest_sha256": (
                a1_manifest_sha256
            ),
            "pc_archive_version_id": pc_archive_version_id,
            "pc_archive_manifest_sha256": pc_archive_manifest_sha256,
        }
        (
            source_database,
            source_summary,
            failed_verifier_state,
            source_json_commitments,
        ) = _bind_failed_conversation_verifier_seed(
            staging_parent=staging_parent,
            runtime_root=runtime_root,
            failed_a2_id=failed_a2_id,
            failed_creator_operation_id=failed_creator_operation_id,
            failed_verifier_operation_id=failed_verifier_operation_id,
            expected_bindings=expected_bindings,
        )
        staging = staging_parent / f"{a2_id}.staging"
        destination = output / a2_id
        if os.path.lexists(staging) or os.path.lexists(destination):
            raise _error(
                "output_conflict",
                "A2 repair staging 或目标已存在",
            )
        source_bytes = source_database.stat().st_size
        if (
            source_bytes > space_budget_bytes
            or source_bytes > MAX_ARTIFACT_BYTES
            or shutil.disk_usage(staging_parent).free < source_bytes
        ):
            raise _error(
                "space_budget_exceeded",
                "A2 repair query artifact 超出空间预算",
            )
        staging.mkdir()
        database = staging / DATABASE_NAME
        _write_state(
            operation,
            a2_id=a2_id,
            operation_id=operation_id,
            code_commit=code_commit,
            state="copying_repair_database",
        )
        copy_evidence = _copy_unbound_stable_database(
            source_database,
            database,
            rate_limit_bps=io_rate_limit_bps,
        )
        if (
            copy_evidence["size"]
            != source_summary["query_database_bytes"]
            or copy_evidence["sha256"]
            != source_summary["query_database_sha256"]
            or _json_member_commitments(source_database.parent)
            != source_json_commitments
        ):
            raise _error(
                "a2_repair_seed_changed",
                "A2 repair 来源在复制窗口内发生变化",
            )
        _write_state(
            operation,
            a2_id=a2_id,
            operation_id=operation_id,
            code_commit=code_commit,
            state="repairing_conversation_rollups",
        )
        connection = sqlite3.connect(
            f"{database.absolute().as_uri()}?mode=rw",
            uri=True,
        )
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA journal_mode=OFF")
            connection.execute("PRAGMA synchronous=OFF")
            connection.execute("PRAGMA temp_store=MEMORY")
            connection.execute("PRAGMA cache_size=-524288")
            repair_evidence = _refresh_conversation_rollups(connection)
            connection.commit()
            _verify_conversations(connection)
        finally:
            connection.close()
        _write_state(
            operation,
            a2_id=a2_id,
            operation_id=operation_id,
            code_commit=code_commit,
            state="collecting_repair_evidence",
        )
        self_evidence_keys = (
            "dominant_participant_sha256",
            "dominant_participant_occurrence_count",
            "runner_up_occurrence_count",
            "dominance_ratio_milli",
            "message_participant_coverage_count",
            "direct_without_dominant_participant_count",
            "pc_sender_crosscheck",
            "pc_conversation_negative_crosscheck",
        )
        self_evidence = {
            key: source_summary[key] for key in self_evidence_keys
        }
        connection = _open_readonly(database)
        try:
            metadata = dict(
                connection.execute(
                    """
                    SELECT key,value FROM metadata
                    WHERE key IN (
                        'semantic_contract',
                        'semantic_interpretation',
                        'composite_contract',
                        'pc_archive_manifest_sha256',
                        'official_materialization_manifest_sha256'
                    )
                    """
                )
            )
            evidence = _collect_projection_evidence(
                connection,
                pc_count=int(source_summary["pc_message_count"]),
                pc_max_seq=int(
                    source_summary["pc_child_max_message_seq"]
                ),
                message_scope_count=int(
                    source_summary["message_scope_count"]
                ),
                self_evidence=self_evidence,
            )
        finally:
            connection.close()
        if metadata != {
            "semantic_contract": SEMANTIC_CONTRACT,
            "semantic_interpretation": A2_INTERPRETATION,
            "composite_contract": A2_CONTRACT_VERSION,
            "pc_archive_manifest_sha256": pc_archive_manifest_sha256,
            "official_materialization_manifest_sha256": (
                materialization_manifest_sha256
            ),
        }:
            raise _error(
                "a2_repair_database_binding_invalid",
                "A2 repair 数据库来源绑定无效",
            )
        unchanged_evidence_keys = (
            "messages_sha256",
            "source_membership_sha256",
            "official_preferred_media_sha256",
            "pc_message_count",
            "official_message_count",
            "composite_message_count",
            "message_count",
            "message_scope_count",
            "source_membership_count",
            "official_preferred_media_count",
            "official_renderable_media_count",
        )
        if any(
            evidence[key] != source_summary[key]
            for key in unchanged_evidence_keys
        ):
            raise _error(
                "a2_repair_scope_invalid",
                "A2 repair 修改超出 conversation rollup 范围",
            )
        connection = _open_readonly(database)
        try:
            post_repair = _conversation_projection_counts(connection)
        finally:
            connection.close()
        database_bytes = database.stat().st_size
        database_sha256 = _sha256_file(database)
        repair_provenance = {
            "source_artifact_id": failed_a2_id,
            "source_creator_operation_id": failed_creator_operation_id,
            "source_verifier_operation_id": failed_verifier_operation_id,
            "source_code_commit": failed_verifier_state["code_commit"],
            "source_verifier_error_code": failed_verifier_state[
                "error_code"
            ],
            "source_database_bytes": copy_evidence["size"],
            "source_database_sha256": copy_evidence["sha256"],
            "source_stability_verified": True,
            "repair_scope": "conversation_rollup_only",
            "source_message_rows_modified": 0,
            "pre_repair_value_mismatch_count": repair_evidence[
                "pre_repair_value_mismatch_count"
            ],
            "pre_repair_missing_conversation_count": repair_evidence[
                "pre_repair_missing_conversation_count"
            ],
            "pre_repair_extra_conversation_count": repair_evidence[
                "pre_repair_extra_conversation_count"
            ],
            "post_repair_value_mismatch_count": post_repair[
                "value_mismatch_count"
            ],
            "post_repair_missing_conversation_count": post_repair[
                "missing_conversation_count"
            ],
            "post_repair_extra_conversation_count": post_repair[
                "extra_conversation_count"
            ],
        }
        summary, contract, public_evidence = _projection_json(
            a2_id=a2_id,
            operation_id=operation_id,
            code_commit=code_commit,
            source_id=source_id,
            materialization_id=materialization_id,
            materialization_manifest_sha256=(
                materialization_manifest_sha256
            ),
            a1_id=a1_id,
            a1_manifest_sha256=a1_manifest_sha256,
            pc_archive_version_id=pc_archive_version_id,
            pc_archive_manifest_sha256=pc_archive_manifest_sha256,
            pc_summary=inputs["pc_summary"],
            materialization_report=inputs["materialization_report"],
            evidence=evidence,
            database_bytes=database_bytes,
            database_sha256=database_sha256,
            creator_mode=(
                "conversation_rollup_repair_of_failed_verifier"
            ),
            repair_provenance=repair_provenance,
        )
        write_json(staging / SUMMARY_NAME, summary)
        write_json(staging / CONTRACT_NAME, contract)
        write_json(staging / EVIDENCE_NAME, public_evidence)
        if set(path.name for path in staging.iterdir()) != PAYLOAD_FILES:
            raise _error(
                "staging_scope_invalid",
                "A2 repair staging 成员集合无效",
            )
        _write_state(
            operation,
            a2_id=a2_id,
            operation_id=operation_id,
            code_commit=code_commit,
            state="created_staging",
        )
        return {
            "a2_artifact_id": a2_id,
            "state": "created_staging",
            "published": False,
            "creator_mode": (
                "conversation_rollup_repair_of_failed_verifier"
            ),
            "pre_repair_value_mismatch_count": repair_provenance[
                "pre_repair_value_mismatch_count"
            ],
            **{
                key: evidence[key]
                for key in (
                    "pc_message_count",
                    "official_message_count",
                    "composite_message_count",
                    "conversation_count",
                    "official_preferred_media_count",
                    "official_renderable_media_count",
                )
            },
        }
    except Exception as exc:
        _write_state(
            operation,
            a2_id=a2_id,
            operation_id=operation_id,
            code_commit=code_commit,
            state="failed",
            error_code=getattr(exc, "code", "a2_repair_failed"),
        )
        raise


def _verify_pc_child(
    connection: sqlite3.Connection,
    *,
    pc_count: int,
    pc_manifest_sha256: str,
) -> None:
    mismatch = int(
        connection.execute(
            """
            SELECT count(*) FROM pc.messages AS p
            LEFT JOIN messages AS q USING(message_seq)
            WHERE q.message_seq IS NULL
               OR q.snapshot_local_message_id
                    IS NOT p.snapshot_local_message_id
               OR q.conversation_id IS NOT p.conversation_id
               OR q.database_selector IS NOT p.database_selector
               OR q.scope_unit_id IS NOT p.scope_unit_id
               OR q.local_id IS NOT p.local_id
               OR q.server_id IS NOT p.server_id
               OR q.local_type IS NOT p.local_type
               OR q.type_label IS NOT p.type_label
               OR q.create_time_raw IS NOT p.create_time_raw
               OR q.sent_at_unix IS NOT p.sent_at_unix
               OR q.sender_id_raw IS NOT p.sender_id_raw
               OR q.sender_username IS NOT p.sender_username
               OR q.body IS NOT p.body
               OR q.body_format IS NOT p.body_format
               OR q.direct_cas_ref_count IS NOT p.direct_cas_ref_count
               OR q.resource_match_count IS NOT p.resource_match_count
            """
        ).fetchone()[0]
    )
    source_mismatch = int(
        connection.execute(
            """
            SELECT count(*) FROM pc.messages AS p
            LEFT JOIN composite_message_sources AS s
              USING(message_seq)
            WHERE s.message_seq IS NULL
               OR s.source_type<>?
               OR s.source_occurrence_id<>p.snapshot_local_message_id
               OR s.source_manifest_sha256<>?
            """,
            (SOURCE_PC, pc_manifest_sha256),
        ).fetchone()[0]
    )
    observed = int(
        connection.execute(
            """
            SELECT count(*) FROM composite_message_sources
            WHERE source_type=?
            """,
            (SOURCE_PC,),
        ).fetchone()[0]
    )
    if mismatch or source_mismatch or observed != pc_count:
        raise _error(
            "pc_child_preservation_failed",
            "A2 PC child preservation 复核失败",
        )


def _verify_official_transform(
    connection: sqlite3.Connection,
    *,
    pc_max_seq: int,
    official_count: int,
    materialization_manifest_sha256: str,
) -> None:
    mismatch = int(
        connection.execute(
            """
            SELECT count(*) FROM official.message_ledger AS l
            JOIN official.messages AS m USING(message_occurrence_id)
            LEFT JOIN messages AS q ON q.message_seq=?+l.rowid
            LEFT JOIN official_preferred_media AS media
              ON media.snapshot_local_message_id=
                    'official:'||l.message_occurrence_id
            WHERE q.message_seq IS NULL
               OR q.snapshot_local_message_id
                    <>'official:'||l.message_occurrence_id
               OR q.conversation_id<>md5_utf8(
                    official_conversation_username(
                        m.from_user,m.to_user
                    )
                  )
               OR q.database_selector<>'official_backup'
               OR q.scope_unit_id<>l.extent_occurrence_id
               OR q.local_id IS NOT l.message_ordinal
               OR q.server_id IS NOT NULL
               OR q.local_type IS NOT m.message_type
               OR q.create_time_raw IS NOT m.timestamp_ms
               OR q.sent_at_unix IS NOT
                    normalize_official_time(m.timestamp_ms)
               OR q.sender_id_raw IS NOT NULL
               OR q.sender_username IS NOT
                    official_sender_username(m.from_user,m.to_user)
               OR q.body IS NOT m.body
               OR q.body_format IS NOT official_body_format(m.body)
               OR q.direct_cas_ref_count<>0
               OR q.resource_match_count IS NOT
                    CASE WHEN media.snapshot_local_message_id IS NULL
                         THEN 0 ELSE 1 END
               OR q.type_label IS NOT CASE
                    WHEN media.snapshot_local_message_id IS NOT NULL
                        THEN 'resource_metadata_reference'
                    WHEN m.message_type=1
                     AND official_body_format(m.body)=
                        'plain_text_candidate'
                        THEN 'text'
                    WHEN official_body_format(m.body)=
                        'structured_xml_candidate'
                        THEN 'structured_content'
                    ELSE 'unknown'
                  END
            """,
            (pc_max_seq,),
        ).fetchone()[0]
    )
    source_mismatch = int(
        connection.execute(
            """
            SELECT count(*) FROM official.message_ledger AS l
            LEFT JOIN composite_message_sources AS s
              ON s.message_seq=?+l.rowid
            WHERE s.message_seq IS NULL
               OR s.source_type<>?
               OR s.source_occurrence_id
                    <>'official:'||l.message_occurrence_id
               OR s.source_manifest_sha256<>?
            """,
            (
                pc_max_seq,
                SOURCE_OFFICIAL,
                materialization_manifest_sha256,
            ),
        ).fetchone()[0]
    )
    observed = int(
        connection.execute(
            """
            SELECT count(*) FROM composite_message_sources
            WHERE source_type=?
            """,
            (SOURCE_OFFICIAL,),
        ).fetchone()[0]
    )
    if mismatch or source_mismatch or observed != official_count:
        raise _error(
            "official_transform_failed",
            "A2 official message transformation 复核失败",
        )


def _verify_official_media(
    connection: sqlite3.Connection,
    *,
    expected_count: int,
) -> None:
    mismatch = int(
        connection.execute(
            """
            SELECT count(*)
            FROM official.message_media_preferences AS p
            JOIN official.media_objects AS m
              ON m.media_occurrence_id=p.preferred_media_occurrence_id
            LEFT JOIN official.cas_objects AS c
              ON c.plaintext_sha256=m.plaintext_sha256
            LEFT JOIN official_preferred_media AS q
              ON q.snapshot_local_message_id=
                    'official:'||p.message_occurrence_id
            WHERE (
                   q.snapshot_local_message_id IS NULL
                OR q.media_occurrence_id
                    <>p.preferred_media_occurrence_id
                OR q.availability_status IS NOT CASE
                       WHEN m.plaintext_sha256 IS NOT NULL
                        AND m.plaintext_bytes IS NOT NULL
                        AND m.cas_pack_id IS NOT NULL
                        AND m.cas_offset IS NOT NULL
                        AND c.pack_length IS NOT NULL
                        AND m.format_family IN (
                            'avif','bmp','gif','jpeg','png','webp'
                        )
                        AND m.width>0 AND m.height>0
                       THEN 'renderable_static'
                       ELSE 'opaque_or_unsupported'
                   END
                OR q.object_sha256 IS NOT m.plaintext_sha256
                OR q.object_size IS NOT m.plaintext_bytes
                OR q.pack_id IS NOT m.cas_pack_id
                OR q.pack_offset IS NOT m.cas_offset
                OR q.pack_length IS NOT c.pack_length
                OR q.encoded_format IS NOT m.format_family
                OR q.width IS NOT m.width OR q.height IS NOT m.height
                OR q.preference_algorithm_version
                    <>p.preference_algorithm_version
                OR q.original_role_verified<>0
              )
            """
        ).fetchone()[0]
    )
    observed = int(
        connection.execute(
            "SELECT count(*) FROM official_preferred_media"
        ).fetchone()[0]
    )
    if mismatch or observed != expected_count:
        raise _error(
            "official_media_projection_failed",
            "A2 official media projection 复核失败",
        )


def _conversation_projection_counts(
    connection: sqlite3.Connection,
) -> dict[str, int]:
    row = connection.execute(
        """
        WITH message_rollup AS (
            SELECT conversation_id,count(*) AS message_count,
                   max(create_time_raw) AS last_raw,
                   max(sent_at_unix) AS last_unix
            FROM messages GROUP BY conversation_id
        )
        SELECT count(*) AS conversation_count,
               coalesce(sum(
                   CASE WHEN c.conversation_id IS NULL THEN 1 ELSE 0 END
               ),0) AS missing_conversation_count,
               coalesce(sum(
                   CASE WHEN c.conversation_id IS NOT NULL
                              AND (
                                  c.message_count<>m.message_count
                                  OR c.last_timestamp_raw IS NOT m.last_raw
                                  OR c.last_timestamp_unix IS NOT m.last_unix
                              )
                        THEN 1 ELSE 0 END
               ),0) AS value_mismatch_count
        FROM message_rollup AS m
        LEFT JOIN conversations AS c USING(conversation_id)
        """
    ).fetchone()
    extra = int(
        connection.execute(
            """
            SELECT count(*) FROM conversations AS c
            LEFT JOIN messages AS m USING(conversation_id)
            WHERE m.message_seq IS NULL
            """
        ).fetchone()[0]
    )
    return {
        "conversation_count": int(row[0]),
        "missing_conversation_count": int(row[1]),
        "value_mismatch_count": int(row[2]),
        "extra_conversation_count": extra,
    }


def _verify_conversations(connection: sqlite3.Connection) -> None:
    evidence = _conversation_projection_counts(connection)
    if (
        evidence["missing_conversation_count"]
        or evidence["value_mismatch_count"]
        or evidence["extra_conversation_count"]
    ):
        raise _error(
            "conversation_projection_failed",
            "A2 conversation aggregate 复核失败",
        )


def _verify_database_against_inputs(
    *,
    database: Path,
    official_database: Path,
    pc_database: Path,
    summary: dict[str, Any],
) -> dict[str, Any]:
    connection = sqlite3.connect(
        f"{database.absolute().as_uri()}?mode=ro",
        uri=True,
    )
    connection.row_factory = sqlite3.Row
    official_ro = _open_readonly(official_database)
    pc_ro = _open_readonly(pc_database)
    try:
        self_username, self_evidence = _dominant_participant(
            official_ro, pc_ro
        )
    finally:
        official_ro.close()
        pc_ro.close()
    _register_projection_functions(
        connection,
        self_username=self_username,
    )
    connection.execute("PRAGMA query_only=ON")
    _attach_readonly(connection, official_database, "official")
    _attach_readonly(connection, pc_database, "pc")
    try:
        integrity = connection.execute(
            "PRAGMA quick_check(1)"
        ).fetchone()[0]
        if integrity != "ok":
            raise _error(
                "projection_integrity_failed",
                "A2 verifier SQLite integrity 失败",
            )
        pc_count = int(summary["pc_message_count"])
        pc_max_seq = int(summary["pc_child_max_message_seq"])
        official_count = int(summary["official_message_count"])
        _verify_pc_child(
            connection,
            pc_count=pc_count,
            pc_manifest_sha256=str(
                summary["pc_archive_manifest_sha256"]
            ),
        )
        _verify_official_transform(
            connection,
            pc_max_seq=pc_max_seq,
            official_count=official_count,
            materialization_manifest_sha256=str(
                summary["official_materialization_manifest_sha256"]
            ),
        )
        _verify_official_media(
            connection,
            expected_count=int(summary["official_preferred_media_count"]),
        )
        _verify_conversations(connection)
        evidence = _database_evidence(
            connection,
            expected_message_count=int(summary["composite_message_count"]),
            expected_message_scope_count=int(summary["message_scope_count"]),
            message_digest_order="message_seq",
            include_message_body_in_digest=False,
        )
        evidence["semantic_interpretation"] = A2_INTERPRETATION
        evidence.update(
            {
                "pc_message_count": pc_count,
                "official_message_count": official_count,
                "composite_message_count": pc_count + official_count,
                "source_membership_count": int(
                    connection.execute(
                        "SELECT count(*) FROM composite_message_sources"
                    ).fetchone()[0]
                ),
                "source_membership_sha256": _source_membership_digest(
                    connection
                ),
                "official_preferred_media_count": int(
                    connection.execute(
                        "SELECT count(*) FROM official_preferred_media"
                    ).fetchone()[0]
                ),
                "official_preferred_media_sha256": (
                    _official_media_digest(connection)
                ),
                "official_renderable_media_count": int(
                    connection.execute(
                        """
                        SELECT count(*) FROM official_preferred_media
                        WHERE availability_status='renderable_static'
                        """
                    ).fetchone()[0]
                ),
                "pc_child_max_message_seq": int(
                    connection.execute(
                        """
                        SELECT max(message_seq)
                        FROM composite_message_sources
                        WHERE source_type=?
                        """,
                        (SOURCE_PC,),
                    ).fetchone()[0]
                ),
                **self_evidence,
            }
        )
        return evidence
    finally:
        connection.close()


def verify_and_publish_official_composite_archive(
    *,
    materialization_root: Path,
    a1_root: Path,
    pc_archive_root: Path,
    output_root: Path,
    staging_root: Path,
    runtime_root: Path,
    semantic_runtime_root: Path,
    source_id: str,
    materialization_id: str,
    materialization_manifest_sha256: str,
    a1_id: str,
    a1_manifest_sha256: str,
    pc_archive_version_id: str,
    pc_archive_manifest_sha256: str,
    a2_id: str,
    creator_operation_id: str,
    operation_id: str,
    code_commit: str,
    space_budget_bytes: int,
) -> dict[str, Any]:
    _validate_a2_id(a2_id)
    validate_commit(code_commit, field="code_commit")
    validate_token(creator_operation_id, field="creator_operation_id")
    if (
        isinstance(space_budget_bytes, bool)
        or not 1 <= space_budget_bytes <= 200_000_000_000
    ):
        raise ValueError("A2 verifier space budget is invalid")
    operation = _operation_directory(
        Path(runtime_root), operation_id=operation_id
    )
    _write_state(
        operation,
        a2_id=a2_id,
        operation_id=operation_id,
        code_commit=code_commit,
        state="binding_inputs",
    )
    try:
        creator_state_path = (
            Path(runtime_root) / creator_operation_id / "state.json"
        )
        try:
            creator_state = json.loads(creator_state_path.read_bytes())
        except (OSError, json.JSONDecodeError) as exc:
            raise _error(
                "creator_state_invalid",
                "A2 creator state 无效",
            ) from exc
        if (
            not isinstance(creator_state, dict)
            or creator_state.get("state") != "created_staging"
            or creator_state.get("a2_artifact_id") != a2_id
            or creator_state.get("code_commit") != code_commit
        ):
            raise _error(
                "creator_state_invalid",
                "A2 creator state binding 无效",
            )
        inputs = _prepare_inputs(
            materialization_root=materialization_root,
            a1_root=a1_root,
            pc_archive_root=pc_archive_root,
            source_id=source_id,
            materialization_id=materialization_id,
            materialization_manifest_sha256=(
                materialization_manifest_sha256
            ),
            a1_id=a1_id,
            a1_manifest_sha256=a1_manifest_sha256,
            pc_archive_version_id=pc_archive_version_id,
            pc_archive_manifest_sha256=pc_archive_manifest_sha256,
            semantic_runtime_root=semantic_runtime_root,
        )
        output = prepare_derived_root(
            output_root,
            forbidden_roots=(
                inputs["materialization"],
                inputs["pc_archive"],
                Path(a1_root),
            ),
        )
        staging_parent = prepare_derived_root(
            staging_root,
            forbidden_roots=(
                inputs["materialization"],
                inputs["pc_archive"],
                Path(a1_root),
            ),
        )
        staging = staging_parent / f"{a2_id}.staging"
        destination = output / a2_id
        if (
            not staging.is_dir()
            or os.path.lexists(destination)
            or os.path.lexists(staging / "COMPLETE")
            or os.path.lexists(staging / "manifest.json")
            or set(path.name for path in staging.iterdir()) != PAYLOAD_FILES
        ):
            raise _error(
                "staging_invalid",
                "A2 staging 范围无效",
            )
        summary = _read_staging_json(staging, SUMMARY_NAME)
        contract = _read_staging_json(staging, CONTRACT_NAME)
        public_evidence = _read_staging_json(staging, EVIDENCE_NAME)
        expected_bindings = {
            "artifact_kind": A2_KIND,
            "artifact_id": a2_id,
            "semantic_contract": SEMANTIC_CONTRACT,
            "semantic_interpretation": A2_INTERPRETATION,
            "code_commit": code_commit,
            "operation_id": creator_operation_id,
            "source_id": source_id,
            "official_materialization_id": materialization_id,
            "official_materialization_manifest_sha256": (
                materialization_manifest_sha256
            ),
            "official_authority_composite_id": a1_id,
            "official_authority_composite_manifest_sha256": (
                a1_manifest_sha256
            ),
            "pc_archive_version_id": pc_archive_version_id,
            "pc_archive_manifest_sha256": pc_archive_manifest_sha256,
        }
        if any(
            summary.get(key) != value
            for key, value in expected_bindings.items()
        ):
            raise _error(
                "summary_binding_invalid",
                "A2 summary exact binding 无效",
            )
        if (
            contract.get("artifact_id") != a2_id
            or contract.get("composite_contract") != A2_CONTRACT_VERSION
            or contract.get("pc_child_preserved") is not True
            or contract.get("creator_mode") != summary.get("creator_mode")
            or public_evidence.get("artifact_id") != a2_id
            or summary.get("active_version") is not False
            or summary.get("historical_backfill_complete") is not True
            or summary.get("semantic_coverage_complete") is not False
            or summary.get("official_cas_payload_copied") is not False
            or summary.get("creator_database_validation")
            != "complete_query_replay_digests_and_file_sha256"
            or summary.get("verifier_database_validation")
            != (
                "sqlite_quick_check_exact_source_replay_digests_"
                "and_file_sha256"
            )
            or summary.get("message_digest_order") != "message_seq"
            or summary.get("message_body_integrity_basis")
            != "query_database_sha256_and_exact_source_replay"
        ):
            raise _error(
                "summary_contract_invalid",
                "A2 summary/contract 声明无效",
            )
        creator_mode = summary.get("creator_mode")
        salvage = summary.get("salvage_provenance")
        repair = summary.get("repair_provenance")
        if creator_mode == "from_bound_sources":
            if salvage is not None or repair is not None:
                raise _error(
                    "summary_contract_invalid",
                    "A2 原始 creator summary 含非法来源声明",
                )
        elif creator_mode == "stable_copy_of_committed_failed_staging":
            if (
                repair is not None
                or not isinstance(salvage, dict)
                or salvage.get("source_stability_verified") is not True
                or salvage.get("source_database_bytes")
                != summary.get("query_database_bytes")
                or salvage.get("source_database_sha256")
                != summary.get("query_database_sha256")
                or salvage.get("source_error_code") != "a2_create_failed"
            ):
                raise _error(
                    "summary_contract_invalid",
                    "A2 salvage provenance 声明无效",
                )
            _validate_a2_id(str(salvage.get("source_artifact_id", "")))
            validate_token(
                str(salvage.get("source_operation_id", "")),
                field="salvage_source_operation_id",
            )
            validate_commit(
                str(salvage.get("source_code_commit", "")),
                field="salvage_source_code_commit",
            )
        elif creator_mode == "conversation_rollup_repair_of_failed_verifier":
            repair_counts = (
                repair.get("pre_repair_value_mismatch_count", 0),
                repair.get("pre_repair_missing_conversation_count", 0),
                repair.get("pre_repair_extra_conversation_count", 0),
            ) if isinstance(repair, dict) else ()
            if (
                salvage is not None
                or not isinstance(repair, dict)
                or repair.get("source_stability_verified") is not True
                or not all(
                    isinstance(value, int)
                    and not isinstance(value, bool)
                    and value >= 0
                    for value in repair_counts
                )
                or sum(repair_counts) <= 0
                or repair.get("source_verifier_error_code")
                != "conversation_projection_failed"
                or repair.get("repair_scope")
                != "conversation_rollup_only"
                or repair.get("source_message_rows_modified") != 0
                or repair.get("source_database_bytes")
                != summary.get("query_database_bytes")
                or repair.get("source_database_sha256")
                == summary.get("query_database_sha256")
                or repair.get("post_repair_value_mismatch_count") != 0
                or repair.get("post_repair_missing_conversation_count") != 0
                or repair.get("post_repair_extra_conversation_count") != 0
            ):
                raise _error(
                    "summary_contract_invalid",
                    "A2 conversation repair provenance 声明无效",
                )
            _validate_a2_id(
                str(repair.get("source_artifact_id", ""))
            )
            validate_token(
                str(repair.get("source_creator_operation_id", "")),
                field="repair_source_creator_operation_id",
            )
            validate_token(
                str(repair.get("source_verifier_operation_id", "")),
                field="repair_source_verifier_operation_id",
            )
            validate_commit(
                str(repair.get("source_code_commit", "")),
                field="repair_source_code_commit",
            )
            validate_sha256(
                str(repair.get("source_database_sha256", "")),
                field="repair_source_database_sha256",
            )
        else:
            raise _error(
                "summary_contract_invalid",
                "A2 creator mode 无效",
            )
        database = staging / DATABASE_NAME
        observed_size = database.stat().st_size
        observed_sha256 = _sha256_file(database)
        if (
            observed_size != summary.get("query_database_bytes")
            or observed_sha256 != summary.get("query_database_sha256")
            or observed_size > space_budget_bytes
            or observed_size > MAX_ARTIFACT_BYTES
        ):
            raise _error(
                "database_binding_invalid",
                "A2 query database binding 无效",
            )
        _write_state(
            operation,
            a2_id=a2_id,
            operation_id=operation_id,
            code_commit=code_commit,
            state="verifying_projection",
        )
        evidence = _verify_database_against_inputs(
            database=database,
            official_database=(
                inputs["materialization"] / MATERIALIZATION_DATABASE
            ),
            pc_database=inputs["pc_archive"] / DATABASE_NAME,
            summary=summary,
        )
        evidence_keys = set(evidence)
        if any(summary.get(key) != evidence[key] for key in evidence_keys):
            raise _error(
                "verifier_recalculation_mismatch",
                "A2 verifier 独立重算不一致",
            )
        if any(
            public_evidence.get(key) != evidence[key]
            for key in evidence_keys
            if key
            not in {
                "messages_sha256",
                "conversations_sha256",
            }
        ):
            raise _error(
                "verifier_evidence_mismatch",
                "A2 public evidence 与独立重算不一致",
            )
        manifest_sha256 = build_and_verify_staging_manifest(staging)
        verify_staging_manifest(
            staging,
            expected_manifest_sha256=manifest_sha256,
        )
        publish_staging_directory(
            staging,
            destination,
            manifest_sha256=manifest_sha256,
        )
        mark_semantic_version_verified(
            semantic_runtime_root,
            artifact_id=a2_id,
            manifest_sha256=manifest_sha256,
        )
        receipt = {
            "schema_version": 1,
            "a2_artifact_id": a2_id,
            "manifest_sha256": manifest_sha256,
            "creator_operation_id": creator_operation_id,
            "verifier_operation_id": operation_id,
            "result": "success",
            "independent_pc_child_replay": True,
            "independent_official_transform_replay": True,
            "independent_conversation_replay": True,
            "independent_media_locator_replay": True,
            "independent_database_integrity": True,
            "database_integrity_method": (
                "sqlite_quick_check_exact_source_replay_digests_"
                "and_file_sha256"
            ),
            "active_pointer_modified": False,
        }
        write_json(operation / "verification-receipt.json", receipt)
        _write_state(
            operation,
            a2_id=a2_id,
            operation_id=operation_id,
            code_commit=code_commit,
            state="verified_published",
            manifest_sha256=manifest_sha256,
        )
        return {
            "a2_artifact_id": a2_id,
            "manifest_sha256": manifest_sha256,
            "verifier_result": "success",
            "state": "verified_published",
            **{
                key: evidence[key]
                for key in (
                    "pc_message_count",
                    "official_message_count",
                    "composite_message_count",
                    "conversation_count",
                    "official_preferred_media_count",
                    "official_renderable_media_count",
                )
            },
        }
    except Exception as exc:
        _write_state(
            operation,
            a2_id=a2_id,
            operation_id=operation_id,
            code_commit=code_commit,
            state="failed",
            error_code=getattr(exc, "code", "a2_verify_failed"),
        )
        raise


def verify_published_official_composite_archive(
    artifact: Path,
    *,
    expected_a2_id: str,
    expected_manifest_sha256: str,
) -> dict[str, Any]:
    _validate_a2_id(expected_a2_id)
    validate_sha256(
        expected_manifest_sha256,
        field="expected_manifest_sha256",
    )
    root, manifest_sha256, summary = _read_summary(
        artifact,
        expected_manifest_sha256=expected_manifest_sha256,
    )
    if (
        root.name != expected_a2_id
        or manifest_sha256 != expected_manifest_sha256
        or summary.get("artifact_kind") != A2_KIND
        or summary.get("semantic_interpretation") != A2_INTERPRETATION
        or summary.get("historical_backfill_complete") is not True
        or summary.get("active_version") is not False
    ):
        raise _error(
            "published_projection_invalid",
            "A2 published projection 声明无效",
        )
    return {
        "a2_artifact_id": root.name,
        "manifest_sha256": manifest_sha256,
        "pc_message_count": summary["pc_message_count"],
        "official_message_count": summary["official_message_count"],
        "composite_message_count": summary["composite_message_count"],
        "conversation_count": summary["conversation_count"],
        "official_preferred_media_count": summary[
            "official_preferred_media_count"
        ],
        "official_renderable_media_count": summary[
            "official_renderable_media_count"
        ],
        "verifier_result": "success",
    }


def official_media_query(
    database_path: Path,
    *,
    message_id: str,
) -> dict[str, Any]:
    if (
        not isinstance(message_id, str)
        or not message_id.startswith("official:")
        or len(message_id) > 180
    ):
        return {
            "schema_version": 1,
            "mode": "official_media_link",
            "result_count": 0,
            "results": [],
            "original_role_verified": False,
        }
    connection = _open_readonly(database_path)
    try:
        rows = [
            {
                "resource_occurrence_id": row["media_occurrence_id"],
                "association_status": "exact_archive_object_link",
                "availability_status": row["availability_status"],
                "related_variant_count": 1,
                "decode_state": (
                    "decoded_static_image"
                    if row["availability_status"] == "renderable_static"
                    else "opaque_or_unsupported"
                ),
                "encoded_format": row["encoded_format"],
                "width": row["width"],
                "height": row["height"],
                "role_state": "highest_available_variant",
                "original_role_verified": False,
                "media_url": (
                    f"/official-media/{row['object_sha256']}"
                    if row["availability_status"] == "renderable_static"
                    else None
                ),
            }
            for row in connection.execute(
                """
                SELECT media_occurrence_id,availability_status,
                       object_sha256,encoded_format,width,height
                FROM official_preferred_media
                WHERE snapshot_local_message_id=?
                """,
                (message_id,),
            )
        ]
        return {
            "schema_version": 1,
            "mode": "official_media_link",
            "result_count": len(rows),
            "results": rows,
            "original_role_verified": False,
        }
    finally:
        connection.close()


def prepare_official_media_context(
    semantic_artifact: Path,
    official_derived_root: Path,
) -> dict[str, Any] | None:
    root, _manifest, summary = _read_summary(semantic_artifact)
    if summary.get("artifact_kind") != A2_KIND:
        return None
    materialization_id = str(summary["official_materialization_id"])
    materialization_manifest = str(
        summary["official_materialization_manifest_sha256"]
    )
    materialization, records = _read_control_artifact(
        Path(official_derived_root) / materialization_id,
        expected_id=materialization_id,
        expected_manifest_sha256=materialization_manifest,
        code="official_media_context_invalid",
    )
    required = {
        MATERIALIZATION_DATABASE,
        "materialization-report.json",
        "verification-receipt.json",
    }
    if (
        not required.issubset(records)
        or any(
            name not in required
            and OFFICIAL_MEDIA_PATH.fullmatch(name) is None
            for name in records
        )
    ):
        raise _error(
            "official_media_context_invalid",
            "A2 official media context 范围无效",
        )
    return {
        "semantic_artifact_id": root.name,
        "materialization": materialization,
        "records": records,
    }


def _safe_pack_file(
    root: Path,
    relative_path: str,
    record: dict[str, Any],
) -> tuple[Path, os.stat_result]:
    path = root.joinpath(*Path(relative_path).parts)
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise _error(
            "official_media_pack_invalid",
            "A2 official media pack 不可读取",
        ) from exc
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_nlink != 1
        or metadata.st_size != record.get("size")
        or metadata.st_mtime_ns != record.get("mtime_ns")
        or path.resolve(strict=True).parent != (
            root / "cas" / "packs"
        ).resolve(strict=True)
    ):
        raise _error(
            "official_media_pack_invalid",
            "A2 official media pack metadata 无效",
        )
    return path, metadata


def resolve_official_media_bytes(
    database_path: Path,
    context: dict[str, Any],
    object_sha256: str,
) -> tuple[bytes, str]:
    validate_sha256(object_sha256, field="object_sha256")
    connection = _open_readonly(database_path)
    try:
        row = connection.execute(
            """
            SELECT object_size,pack_id,pack_offset,pack_length,
                   encoded_format
            FROM official_preferred_media
            WHERE object_sha256=?
              AND availability_status='renderable_static'
            LIMIT 1
            """,
            (object_sha256,),
        ).fetchone()
    finally:
        connection.close()
    if row is None:
        raise _error(
            "official_media_object_missing",
            "A2 official media object 不存在",
        )
    if (
        int(row["object_size"]) != int(row["pack_length"])
        or int(row["object_size"]) <= 0
        or int(row["pack_offset"]) < 0
    ):
        raise _error(
            "official_media_locator_invalid",
            "A2 official media locator 无效",
        )
    relative = f"cas/packs/pack-{int(row['pack_id']):06d}.bin"
    records = context["records"]
    record = records.get(relative)
    if not isinstance(record, dict):
        raise _error(
            "official_media_pack_invalid",
            "A2 official media pack 不在 Manifest",
        )
    path, before = _safe_pack_file(
        context["materialization"], relative, record
    )
    offset = int(row["pack_offset"])
    length = int(row["pack_length"])
    if offset + length > before.st_size:
        raise _error(
            "official_media_locator_invalid",
            "A2 official media locator 越界",
        )
    try:
        with path.open("rb") as stream:
            stream.seek(offset)
            payload = stream.read(length)
        after = path.lstat()
    except OSError as exc:
        raise _error(
            "official_media_read_failed",
            "A2 official media slice 读取失败",
        ) from exc
    if (
        len(payload) != length
        or (
            after.st_size,
            after.st_mtime_ns,
            after.st_ino,
        )
        != (
            before.st_size,
            before.st_mtime_ns,
            before.st_ino,
        )
        or hashlib.sha256(payload).hexdigest() != object_sha256
    ):
        raise _error(
            "official_media_hash_mismatch",
            "A2 official media slice hash 不一致",
        )
    content_type = {
        "avif": "image/avif",
        "bmp": "image/bmp",
        "jpeg": "image/jpeg",
        "png": "image/png",
        "gif": "image/gif",
        "webp": "image/webp",
    }.get(str(row["encoded_format"]))
    if content_type is None:
        raise _error(
            "official_media_format_invalid",
            "A2 official media format 无效",
        )
    return payload, content_type

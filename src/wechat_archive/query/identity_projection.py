from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
from pathlib import Path
from typing import Any, Iterable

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
from wechat_archive.analysis.verified_input import (
    load_verified_input_lock_receipt,
)
from wechat_archive.query.archive_version import (
    DEFAULT_IO_RATE_LIMIT_BPS,
    _OperationLock,
    _control_only_artifact,
    _copy_manifest_payload,
    _sqlite_uri,
)
from wechat_archive.query.navigator import prepare_local_query_cache
from wechat_archive.query.semantic_archive import (
    _read_summary,
    _verified_semantic_receipt,
)


IDENTITY_CONTRACT = "snapshot-local-identity-projection-v1"
IDENTITY_VERIFIER_VERSION = "snapshot-local-identity-verifier-v1"
PAYLOAD_FILES = {
    "identity-contract.json",
    "identity-summary.json",
    "identity.sqlite",
}
SELECTED_DATABASES = {
    "databases/db_storage/contact/contact.db": "contact.db",
    "databases/db_storage/contact/contact_fts.db": "contact_fts.db",
    "databases/db_storage/session/session.db": "session.db",
    "databases/db_storage/bizchat/bizchat.db": "bizchat.db",
}
NAME_LIMIT = 512


def _fail(code: str, message: str) -> None:
    raise RealDiscoveryError(code, message)


def _identifier(value: object) -> str:
    return (
        "identity-projection-"
        + hashlib.sha256(canonical_json(value)).hexdigest()[:32]
    )


def _clean_name(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        _fail(
            "identity_name_value_invalid",
            "WP-21-R2 名称字段编码无效",
        )
    if not value.strip():
        return None
    if len(value) > NAME_LIMIT or any(
        ord(character) < 32 and character not in "\t" for character in value
    ):
        return None
    return value


def _display_name(
    remark: str | None,
    nickname: str | None,
    alias: str | None,
) -> tuple[str | None, str | None]:
    for source, value in (
        ("remark", remark),
        ("nick_name", nickname),
        ("alias", alias),
    ):
        if value:
            return value, source
    return None, None


def _table_exists(connection: sqlite3.Connection, name: str) -> bool:
    return (
        connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
            (name,),
        ).fetchone()
        is not None
    )


def _open_readonly(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(_sqlite_uri(path), uri=True)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA query_only=ON")
    return connection


def _create_projection(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.executescript(
        """
        PRAGMA page_size=4096;
        PRAGMA journal_mode=DELETE;
        PRAGMA synchronous=FULL;
        CREATE TABLE metadata(
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE names(
            username TEXT PRIMARY KEY,
            contact_id INTEGER,
            subject_kind TEXT NOT NULL,
            remark TEXT,
            nick_name TEXT,
            alias TEXT,
            display_name TEXT,
            display_source TEXT,
            source_table TEXT NOT NULL,
            source_rowid INTEGER NOT NULL
        );
        CREATE TABLE name_aliases(
            username TEXT NOT NULL,
            alias_kind TEXT NOT NULL,
            alias_value TEXT NOT NULL,
            source_table TEXT NOT NULL,
            source_rowid INTEGER NOT NULL,
            PRIMARY KEY(username,alias_kind,alias_value)
        );
        CREATE TABLE rooms(
            room_id INTEGER PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            display_name TEXT,
            display_source TEXT,
            source_rowid INTEGER NOT NULL
        );
        CREATE TABLE group_members(
            room_id INTEGER NOT NULL,
            member_id INTEGER NOT NULL,
            room_username TEXT,
            member_username TEXT,
            display_name TEXT,
            display_source TEXT,
            resolution_status TEXT NOT NULL,
            source_rowid INTEGER NOT NULL,
            PRIMARY KEY(room_id,member_id)
        );
        CREATE TABLE session_evidence(
            username TEXT PRIMARY KEY,
            last_sender_display_name TEXT,
            source_rowid INTEGER NOT NULL
        );
        CREATE TABLE conversation_identity(
            conversation_id TEXT PRIMARY KEY,
            username TEXT,
            display_name TEXT,
            display_source TEXT,
            resolution_status TEXT NOT NULL
        );
        CREATE TABLE sender_identity(
            username TEXT PRIMARY KEY,
            display_name TEXT,
            display_source TEXT,
            message_count INTEGER NOT NULL,
            resolution_status TEXT NOT NULL
        );
        CREATE INDEX names_display ON names(display_name);
        CREATE INDEX aliases_value ON name_aliases(alias_value);
        CREATE INDEX members_room ON group_members(room_id,member_id);
        """
    )
    return connection


def _insert_aliases(
    output: sqlite3.Connection,
    *,
    username: str,
    source_table: str,
    source_rowid: int,
    values: Iterable[tuple[str, object]],
) -> int:
    inserted = 0
    for kind, raw in values:
        if raw is not None and not isinstance(raw, str):
            continue
        value = _clean_name(raw)
        if value is None:
            continue
        before = output.total_changes
        output.execute(
            """
            INSERT OR IGNORE INTO name_aliases(
                username,alias_kind,alias_value,source_table,source_rowid
            ) VALUES(?,?,?,?,?)
            """,
            (username, kind, value, source_table, source_rowid),
        )
        inserted += output.total_changes - before
    return inserted


def _load_contacts(
    source: sqlite3.Connection,
    output: sqlite3.Connection,
) -> dict[str, int]:
    counts = {
        "contact_row_count": 0,
        "stranger_row_count": 0,
        "contact_username_count": 0,
        "contact_display_name_count": 0,
        "contact_remark_count": 0,
        "contact_nickname_count": 0,
        "contact_alias_count": 0,
        "shadowed_stranger_count": 0,
        "name_alias_count": 0,
        "rejected_name_value_count": 0,
    }
    contact_ids: set[int] = set()
    for table, kind in (("contact", "contact"), ("stranger", "stranger")):
        if not _table_exists(source, table):
            if table == "contact":
                _fail(
                    "identity_contact_table_missing",
                    "WP-21-R2 contact 表缺失",
                )
            continue
        rows = source.execute(
            f"""
            SELECT rowid AS source_rowid,id,username,remark,nick_name,alias,
                   remark_pin_yin_initial,remark_quan_pin,
                   pin_yin_initial,quan_pin
            FROM {table} ORDER BY rowid
            """
        )
        for row in rows:
            counts[f"{kind}_row_count"] += 1
            username = _clean_name(row["username"])
            if (
                isinstance(row["username"], str)
                and row["username"].strip()
                and username is None
            ):
                counts["rejected_name_value_count"] += 1
            if username is None:
                continue
            contact_id = row["id"]
            if not isinstance(contact_id, int):
                _fail(
                    "identity_contact_id_invalid",
                    "WP-21-R2 contact ID 无效",
                )
            if kind == "contact" and contact_id in contact_ids:
                _fail(
                    "identity_contact_id_conflict",
                    "WP-21-R2 contact ID 冲突",
                )
            if kind == "contact":
                contact_ids.add(contact_id)
            remark = _clean_name(row["remark"])
            nickname = _clean_name(row["nick_name"])
            alias = _clean_name(row["alias"])
            for raw, cleaned in (
                (row["remark"], remark),
                (row["nick_name"], nickname),
                (row["alias"], alias),
            ):
                if (
                    isinstance(raw, str)
                    and raw.strip()
                    and cleaned is None
                ):
                    counts["rejected_name_value_count"] += 1
            display, display_source = _display_name(
                remark,
                nickname,
                alias,
            )
            try:
                output.execute(
                    """
                    INSERT INTO names(
                        username,contact_id,subject_kind,remark,nick_name,
                        alias,display_name,display_source,source_table,
                        source_rowid
                    ) VALUES(?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        username,
                        contact_id,
                        kind,
                        remark,
                        nickname,
                        alias,
                        display,
                        display_source,
                        table,
                        int(row["source_rowid"]),
                    ),
                )
            except sqlite3.IntegrityError:
                if kind == "stranger":
                    counts["shadowed_stranger_count"] += 1
                    continue
                _fail(
                    "identity_username_conflict",
                    "WP-21-R2 contact username 冲突",
                )
            counts["contact_username_count"] += 1
            counts["contact_display_name_count"] += int(display is not None)
            counts["contact_remark_count"] += int(remark is not None)
            counts["contact_nickname_count"] += int(nickname is not None)
            counts["contact_alias_count"] += int(alias is not None)
            counts["name_alias_count"] += _insert_aliases(
                output,
                username=username,
                source_table=table,
                source_rowid=int(row["source_rowid"]),
                values=(
                    ("remark", remark),
                    ("nick_name", nickname),
                    ("alias", alias),
                    ("remark_pinyin_initial", row["remark_pin_yin_initial"]),
                    ("remark_pinyin", row["remark_quan_pin"]),
                    ("nickname_pinyin_initial", row["pin_yin_initial"]),
                    ("nickname_pinyin", row["quan_pin"]),
                ),
            )
    return counts


def _load_rooms_and_members(
    source: sqlite3.Connection,
    output: sqlite3.Connection,
) -> dict[str, int]:
    counts = {
        "room_count": 0,
        "room_named_count": 0,
        "group_member_edge_count": 0,
        "group_member_username_resolved_count": 0,
        "group_member_named_count": 0,
        "group_member_unresolved_room_count": 0,
        "group_member_unresolved_contact_count": 0,
    }
    if not _table_exists(source, "chat_room") or not _table_exists(
        source, "chatroom_member"
    ):
        _fail(
            "identity_group_tables_missing",
            "WP-21-R2 群聊关系表缺失",
        )
    for row in source.execute(
        """
        SELECT rowid AS source_rowid,id,username
        FROM chat_room ORDER BY rowid
        """
    ):
        room_id = row["id"]
        username = _clean_name(row["username"])
        if not isinstance(room_id, int) or username is None:
            _fail(
                "identity_room_invalid",
                "WP-21-R2 群聊记录无效",
            )
        name = output.execute(
            "SELECT display_name,display_source FROM names WHERE username=?",
            (username,),
        ).fetchone()
        try:
            output.execute(
                "INSERT INTO rooms VALUES(?,?,?,?,?)",
                (
                    room_id,
                    username,
                    None if name is None else name[0],
                    None if name is None else name[1],
                    int(row["source_rowid"]),
                ),
            )
        except sqlite3.IntegrityError:
            _fail(
                "identity_room_conflict",
                "WP-21-R2 群聊 ID 或 username 冲突",
            )
        counts["room_count"] += 1
        counts["room_named_count"] += int(name is not None and name[0] is not None)
    for row in source.execute(
        """
        SELECT rowid AS source_rowid,room_id,member_id
        FROM chatroom_member ORDER BY rowid
        """
    ):
        room = output.execute(
            "SELECT username FROM rooms WHERE room_id=?",
            (row["room_id"],),
        ).fetchone()
        member = output.execute(
            """
            SELECT username,display_name,display_source
            FROM names WHERE contact_id=? AND subject_kind='contact'
            """,
            (row["member_id"],),
        ).fetchone()
        room_username = None if room is None else room[0]
        member_username = None if member is None else member[0]
        status = (
            "exact_contact_name"
            if member is not None and member[1] is not None
            else (
                "technical_username"
                if member_username is not None
                else "unresolved"
            )
        )
        try:
            output.execute(
                "INSERT INTO group_members VALUES(?,?,?,?,?,?,?,?)",
                (
                    row["room_id"],
                    row["member_id"],
                    room_username,
                    member_username,
                    None if member is None else member[1],
                    None if member is None else member[2],
                    status,
                    int(row["source_rowid"]),
                ),
            )
        except sqlite3.IntegrityError:
            _fail(
                "identity_group_member_conflict",
                "WP-21-R2 群成员关系冲突",
            )
        counts["group_member_edge_count"] += 1
        counts["group_member_username_resolved_count"] += int(
            member_username is not None
        )
        counts["group_member_named_count"] += int(
            member is not None and member[1] is not None
        )
        counts["group_member_unresolved_room_count"] += int(room is None)
        counts["group_member_unresolved_contact_count"] += int(member is None)
    return counts


def _load_contact_fts_aliases(
    source: sqlite3.Connection,
    output: sqlite3.Connection,
) -> dict[str, int]:
    counts = {
        "contact_fts_row_count": 0,
        "contact_fts_contact_matched_count": 0,
        "contact_fts_alias_count": 0,
        "group_member_fts_row_count": 0,
    }
    if _table_exists(source, "contact_fts_v5_content"):
        for row in source.execute(
            """
            SELECT rowid AS source_rowid,id,c0,c1
            FROM contact_fts_v5_content ORDER BY rowid
            """
        ):
            counts["contact_fts_row_count"] += 1
            name = output.execute(
                "SELECT username FROM names WHERE contact_id=?",
                (row["id"],),
            ).fetchone()
            if name is None:
                continue
            counts["contact_fts_contact_matched_count"] += 1
            counts["contact_fts_alias_count"] += _insert_aliases(
                output,
                username=name[0],
                source_table="contact_fts_v5_content",
                source_rowid=int(row["source_rowid"]),
                values=(("fts_opaque_c0", row["c0"]), ("fts_opaque_c1", row["c1"])),
            )
    if _table_exists(source, "chatroom_member_fts_v3_content"):
        counts["group_member_fts_row_count"] = int(
            source.execute(
                "SELECT count(*) FROM chatroom_member_fts_v3_content"
            ).fetchone()[0]
        )
    return counts


def _load_session_evidence(
    source: sqlite3.Connection,
    output: sqlite3.Connection,
) -> dict[str, int]:
    counts = {
        "session_evidence_count": 0,
        "session_last_sender_display_name_count": 0,
    }
    if not _table_exists(source, "SessionTable"):
        return counts
    for row in source.execute(
        """
        SELECT rowid AS source_rowid,username,last_sender_display_name
        FROM SessionTable ORDER BY rowid
        """
    ):
        username = _clean_name(row["username"])
        if username is None:
            continue
        display = _clean_name(row["last_sender_display_name"])
        try:
            output.execute(
                "INSERT INTO session_evidence VALUES(?,?,?)",
                (username, display, int(row["source_rowid"])),
            )
        except sqlite3.IntegrityError:
            _fail(
                "identity_session_conflict",
                "WP-21-R2 Session username 冲突",
            )
        counts["session_evidence_count"] += 1
        counts["session_last_sender_display_name_count"] += int(
            display is not None
        )
    return counts


def _load_bizchat(
    source: sqlite3.Connection,
    output: sqlite3.Connection,
) -> dict[str, int]:
    counts = {"bizchat_group_count": 0, "bizchat_name_inserted_count": 0}
    if not _table_exists(source, "chat_group"):
        return counts
    for row in source.execute(
        """
        SELECT rowid AS source_rowid,brand_user_name,chat_name
        FROM chat_group ORDER BY rowid
        """
    ):
        counts["bizchat_group_count"] += 1
        username = _clean_name(row["brand_user_name"])
        display = _clean_name(row["chat_name"])
        if username is None or display is None:
            continue
        output.execute(
            """
            INSERT OR IGNORE INTO names(
                username,contact_id,subject_kind,remark,nick_name,alias,
                display_name,display_source,source_table,source_rowid
            ) VALUES(?,NULL,'bizchat',NULL,?,NULL,?,'bizchat_chat_name',
                     'chat_group',?)
            """,
            (username, display, display, int(row["source_rowid"])),
        )
        counts["bizchat_name_inserted_count"] += int(
            output.execute("SELECT changes()").fetchone()[0]
        )
    return counts


def _load_semantic_identity(
    semantic: sqlite3.Connection,
    output: sqlite3.Connection,
) -> dict[str, int]:
    counts = {
        "conversation_count": 0,
        "conversation_username_count": 0,
        "conversation_named_count": 0,
        "group_conversation_count": 0,
        "group_conversation_named_count": 0,
        "distinct_sender_count": 0,
        "distinct_sender_named_count": 0,
        "sender_message_count": 0,
        "sender_message_named_count": 0,
    }
    for row in semantic.execute(
        "SELECT conversation_id,username FROM conversations ORDER BY conversation_id"
    ):
        name = (
            None
            if row["username"] is None
            else output.execute(
                """
                SELECT display_name,display_source
                FROM names WHERE username=?
                """,
                (row["username"],),
            ).fetchone()
        )
        status = (
            "exact_name"
            if name is not None and name[0] is not None
            else (
                "technical_username"
                if row["username"] is not None
                else "unresolved"
            )
        )
        output.execute(
            "INSERT INTO conversation_identity VALUES(?,?,?,?,?)",
            (
                row["conversation_id"],
                row["username"],
                None if name is None else name[0],
                None if name is None else name[1],
                status,
            ),
        )
        is_group = bool(
            isinstance(row["username"], str)
            and row["username"].endswith("@chatroom")
        )
        counts["conversation_count"] += 1
        counts["conversation_username_count"] += int(row["username"] is not None)
        counts["conversation_named_count"] += int(status == "exact_name")
        counts["group_conversation_count"] += int(is_group)
        counts["group_conversation_named_count"] += int(
            is_group and status == "exact_name"
        )
    for row in semantic.execute(
        """
        SELECT sender_username,count(*) AS message_count
        FROM messages
        WHERE sender_username IS NOT NULL
        GROUP BY sender_username
        ORDER BY sender_username
        """
    ):
        name = output.execute(
            "SELECT display_name,display_source FROM names WHERE username=?",
            (row["sender_username"],),
        ).fetchone()
        status = (
            "exact_name"
            if name is not None and name[0] is not None
            else "technical_username"
        )
        output.execute(
            "INSERT INTO sender_identity VALUES(?,?,?,?,?)",
            (
                row["sender_username"],
                None if name is None else name[0],
                None if name is None else name[1],
                int(row["message_count"]),
                status,
            ),
        )
        counts["distinct_sender_count"] += 1
        counts["distinct_sender_named_count"] += int(status == "exact_name")
        counts["sender_message_count"] += int(row["message_count"])
        counts["sender_message_named_count"] += (
            int(row["message_count"]) if status == "exact_name" else 0
        )
    return counts


def _logical_digest(connection: sqlite3.Connection) -> str:
    digest = hashlib.sha256()
    statements = (
        "SELECT * FROM names ORDER BY username",
        "SELECT * FROM name_aliases ORDER BY username,alias_kind,alias_value",
        "SELECT * FROM rooms ORDER BY room_id",
        "SELECT * FROM group_members ORDER BY room_id,member_id",
        "SELECT * FROM session_evidence ORDER BY username",
        "SELECT * FROM conversation_identity ORDER BY conversation_id",
        "SELECT * FROM sender_identity ORDER BY username",
    )
    for statement in statements:
        for row in connection.execute(statement):
            digest.update(canonical_json(list(row)))
            digest.update(b"\n")
    return digest.hexdigest()


def build_identity_database(
    *,
    contact_database: Path,
    contact_fts_database: Path,
    session_database: Path,
    bizchat_database: Path,
    semantic_database: Path,
    output_database: Path,
    metadata: dict[str, str],
) -> dict[str, Any]:
    """Build one deterministic private identity projection from local copies."""
    output = _create_projection(output_database)
    contact = _open_readonly(contact_database)
    contact_fts = _open_readonly(contact_fts_database)
    session = _open_readonly(session_database)
    bizchat = _open_readonly(bizchat_database)
    semantic = _open_readonly(semantic_database)
    try:
        output.executemany(
            "INSERT INTO metadata(key,value) VALUES(?,?)",
            sorted(metadata.items()),
        )
        counts: dict[str, int] = {}
        counts.update(_load_contacts(contact, output))
        counts.update(_load_rooms_and_members(contact, output))
        counts.update(_load_contact_fts_aliases(contact_fts, output))
        counts.update(_load_session_evidence(session, output))
        counts.update(_load_bizchat(bizchat, output))
        counts.update(_load_semantic_identity(semantic, output))
        output.commit()
        integrity = output.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            _fail(
                "identity_projection_integrity_failed",
                "WP-21-R2 Identity Projection 完整性失败",
            )
        digest = _logical_digest(output)
        output.execute("PRAGMA optimize")
        output.commit()
        return {**counts, "logical_digest_sha256": digest}
    finally:
        contact.close()
        contact_fts.close()
        session.close()
        bizchat.close()
        semantic.close()
        output.close()


def _copy_sources(
    materialization: Path,
    records: dict[str, dict[str, Any]],
    destination: Path,
    *,
    rate_limit_bps: int,
) -> int:
    copied = 0
    for relative, local_name in SELECTED_DATABASES.items():
        record = records.get(relative)
        if not isinstance(record, dict):
            _fail(
                "identity_materialization_scope_invalid",
                "WP-21-R2 Materialization 缺少名称来源数据库",
            )
        _copy_manifest_payload(
            materialization,
            relative,
            record,
            destination / local_name,
            rate_limit_bps=rate_limit_bps,
        )
        copied += int(record["size"])
    return copied


def _read_projection(
    artifact: Path,
    *,
    expected_manifest_sha256: str | None = None,
) -> tuple[Path, str, dict[str, dict[str, Any]], dict[str, Any]]:
    root, manifest_sha256, records = _control_only_artifact(
        artifact,
        expected_manifest_sha256=expected_manifest_sha256,
        code="identity_projection_invalid",
        public_message="WP-21-R2 Identity Projection 控制文件无效",
    )
    if set(records) != PAYLOAD_FILES:
        _fail(
            "identity_projection_scope_invalid",
            "WP-21-R2 Identity Projection 文件范围无效",
        )
    summary, _ = read_manifest_bound_canonical_json(
        root / "identity-summary.json",
        records["identity-summary.json"],
        code="identity_projection_summary_invalid",
        public_message="WP-21-R2 Identity Projection summary 无效",
    )
    if (
        not isinstance(summary, dict)
        or summary.get("artifact_id") != root.name
        or summary.get("identity_contract") != IDENTITY_CONTRACT
    ):
        _fail(
            "identity_projection_summary_invalid",
            "WP-21-R2 Identity Projection summary binding 无效",
        )
    return root, manifest_sha256, records, summary


def identity_projection_bindings(artifact: Path) -> dict[str, str]:
    root, manifest, _records, summary = _read_projection(artifact)
    return {
        "identity_projection_id": root.name,
        "identity_projection_manifest_sha256": manifest,
        "input_lock_id": str(summary["input_lock_id"]),
        "input_lock_manifest_sha256": str(
            summary["input_lock_manifest_sha256"]
        ),
        "materialization_id": str(summary["materialization_id"]),
        "materialization_manifest_sha256": str(
            summary["materialization_manifest_sha256"]
        ),
        "archive_version_id": str(summary["archive_version_id"]),
        "archive_version_manifest_sha256": str(
            summary["archive_version_manifest_sha256"]
        ),
    }


def _source_context(
    *,
    input_lock: Path,
    semantic_artifact: Path,
    materializations_root: Path,
    expected_semantic_manifest_sha256: str,
    semantic_runtime_root: Path,
) -> dict[str, Any]:
    input_root, input_manifest, _records, wrapper = (
        load_verified_input_lock_receipt(input_lock)
    )
    receipt = wrapper["receipt"]
    materialization_info = receipt["materialization"]
    if (
        materialization_info.get("complete") is not True
        or receipt["assertions"].get("database_materialization_complete")
        is not True
        or materialization_info.get("failed_count") != 0
        or materialization_info.get("partial_count") != 0
    ):
        _fail(
            "identity_input_lock_invalid",
            "WP-21-R2 input lock 未证明 Materialization 完整",
        )
    semantic_root, semantic_manifest, semantic_summary = _read_summary(
        semantic_artifact,
        expected_manifest_sha256=expected_semantic_manifest_sha256,
    )
    _verified_semantic_receipt(
        semantic_runtime_root,
        artifact_id=semantic_root.name,
        manifest_sha256=semantic_manifest,
    )
    materialization_id = str(materialization_info["artifact_id"])
    materialization_manifest = str(materialization_info["manifest_sha256"])
    materialization_root, actual_materialization_manifest, records = (
        _control_only_artifact(
            Path(materializations_root) / materialization_id,
            expected_manifest_sha256=materialization_manifest,
            code="identity_materialization_invalid",
            public_message="WP-21-R2 Materialization 控制文件无效",
        )
    )
    return {
        "input_lock": input_root,
        "input_lock_manifest_sha256": input_manifest,
        "materialization": materialization_root,
        "materialization_manifest_sha256": actual_materialization_manifest,
        "materialization_records": records,
        "semantic": semantic_root,
        "semantic_manifest_sha256": semantic_manifest,
        "semantic_summary": semantic_summary,
        "materialization_id": materialization_id,
    }


def build_identity_projection(
    *,
    input_lock: Path,
    semantic_artifact: Path,
    expected_semantic_manifest_sha256: str,
    materializations_root: Path,
    identity_projections_root: Path,
    staging_root: Path,
    local_scratch_root: Path,
    semantic_runtime_root: Path,
    identity_runtime_root: Path,
    code_commit: str,
    operation_id: str,
    io_rate_limit_bps: int = DEFAULT_IO_RATE_LIMIT_BPS,
) -> Path:
    validate_commit(code_commit, field="code_commit")
    validate_token(operation_id, field="operation_id")
    context = _source_context(
        input_lock=input_lock,
        semantic_artifact=semantic_artifact,
        materializations_root=materializations_root,
        expected_semantic_manifest_sha256=(
            expected_semantic_manifest_sha256
        ),
        semantic_runtime_root=semantic_runtime_root,
    )
    artifact_id = _identifier(
        {
            "identity_contract": IDENTITY_CONTRACT,
            "input_lock_id": context["input_lock"].name,
            "input_lock_manifest_sha256": context[
                "input_lock_manifest_sha256"
            ],
            "archive_version_id": context["semantic"].name,
            "archive_version_manifest_sha256": context[
                "semantic_manifest_sha256"
            ],
            "materialization_id": context["materialization_id"],
            "materialization_manifest_sha256": context[
                "materialization_manifest_sha256"
            ],
            "code_commit": code_commit,
        }
    )
    output_root = prepare_derived_root(
        identity_projections_root,
        forbidden_roots=(
            context["input_lock"],
            context["semantic"],
            context["materialization"],
        ),
    )
    staging_parent = prepare_derived_root(
        staging_root,
        forbidden_roots=(
            context["input_lock"],
            context["semantic"],
            context["materialization"],
        ),
    )
    local_parent = prepare_derived_root(
        local_scratch_root,
        forbidden_roots=(
            context["input_lock"],
            context["semantic"],
            context["materialization"],
        ),
    )
    staging = staging_parent / operation_id
    local = local_parent / operation_id
    if any(os.path.lexists(path) for path in (staging, local, output_root / artifact_id)):
        _fail(
            "identity_operation_conflict",
            "WP-21-R2 operation 或发布目标已存在",
        )
    runtime = Path(identity_runtime_root)
    runtime.mkdir(parents=True, exist_ok=True)
    with _OperationLock(runtime / "identity-projection.lock"):
        staging.mkdir()
        local.mkdir()
        sources = local / "sources"
        candidate = local / "candidate"
        sources.mkdir()
        candidate.mkdir()
        _copy_sources(
            context["materialization"],
            context["materialization_records"],
            sources,
            rate_limit_bps=io_rate_limit_bps,
        )
        semantic_cache = prepare_local_query_cache(
            context["semantic"],
            Path(semantic_runtime_root) / "query-cache",
            rate_limit_bps=io_rate_limit_bps,
        )
        metadata = {
            "identity_contract": IDENTITY_CONTRACT,
            "artifact_id": artifact_id,
            "input_lock_id": context["input_lock"].name,
            "input_lock_manifest_sha256": context[
                "input_lock_manifest_sha256"
            ],
            "materialization_id": context["materialization_id"],
            "materialization_manifest_sha256": context[
                "materialization_manifest_sha256"
            ],
            "archive_version_id": context["semantic"].name,
            "archive_version_manifest_sha256": context[
                "semantic_manifest_sha256"
            ],
            "code_commit": code_commit,
        }
        coverage = build_identity_database(
            contact_database=sources / "contact.db",
            contact_fts_database=sources / "contact_fts.db",
            session_database=sources / "session.db",
            bizchat_database=sources / "bizchat.db",
            semantic_database=semantic_cache,
            output_database=candidate / "identity.sqlite",
            metadata=metadata,
        )
        contract = {
            "schema_version": 1,
            "identity_contract": IDENTITY_CONTRACT,
            "display_precedence": ["remark", "nick_name", "alias"],
            "allowed_reads": sorted(SELECTED_DATABASES),
            "semantic_interpretation": "snapshot_local_identity_labels_v1",
            "opaque_fields_deferred": [
                "chat_room.ext_buffer",
                "contact.extra_buffer",
                "contact_fts_v5_content.c0",
                "contact_fts_v5_content.c1",
                "chatroom_member_fts_v3_content.c0_c1_c2",
            ],
        }
        summary = {
            "schema_version": 1,
            "artifact_kind": "identity_projection",
            "artifact_id": artifact_id,
            "identity_contract": IDENTITY_CONTRACT,
            "input_lock_id": context["input_lock"].name,
            "input_lock_manifest_sha256": context[
                "input_lock_manifest_sha256"
            ],
            "materialization_id": context["materialization_id"],
            "materialization_manifest_sha256": context[
                "materialization_manifest_sha256"
            ],
            "archive_version_id": context["semantic"].name,
            "archive_version_manifest_sha256": context[
                "semantic_manifest_sha256"
            ],
            "code_commit": code_commit,
            "selected_database_count": len(SELECTED_DATABASES),
            "selected_database_bytes": sum(
                int(context["materialization_records"][path]["size"])
                for path in SELECTED_DATABASES
            ),
            "semantic_interpretation": "snapshot_local_identity_labels_v1",
            **coverage,
        }
        write_json(candidate / "identity-contract.json", contract)
        write_json(candidate / "identity-summary.json", summary)
        for name in sorted(PAYLOAD_FILES):
            source = candidate / name
            stat_result = source.stat()
            record = {
                "path": name,
                "size": stat_result.st_size,
                "mtime_ns": stat_result.st_mtime_ns,
                "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            }
            _copy_manifest_payload(
                candidate,
                name,
                record,
                staging / name,
                rate_limit_bps=(
                    io_rate_limit_bps if name == "identity.sqlite" else None
                ),
            )
        manifest_sha256 = build_and_verify_staging_manifest(staging)
        verify_staging_manifest(
            staging,
            expected_manifest_sha256=manifest_sha256,
        )
        published = publish_staging_directory(
            staging,
            output_root / artifact_id,
            manifest_sha256=manifest_sha256,
        )
        shutil.rmtree(local)
        return published


def _database_digest(path: Path) -> tuple[str, str]:
    connection = _open_readonly(path)
    try:
        integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            _fail(
                "identity_projection_integrity_failed",
                "WP-21-R2 Identity Projection 完整性失败",
            )
        metadata = dict(connection.execute("SELECT key,value FROM metadata"))
        return _logical_digest(connection), canonical_json(metadata).decode("utf-8")
    finally:
        connection.close()


def verify_identity_projection(
    artifact: Path,
    *,
    input_locks_root: Path,
    materializations_root: Path,
    archive_versions_root: Path,
    semantic_runtime_root: Path,
    local_scratch_root: Path,
    io_rate_limit_bps: int = DEFAULT_IO_RATE_LIMIT_BPS,
) -> dict[str, Any]:
    root, manifest, records, summary = _read_projection(artifact)
    context = _source_context(
        input_lock=Path(input_locks_root) / summary["input_lock_id"],
        semantic_artifact=Path(archive_versions_root)
        / summary["archive_version_id"],
        materializations_root=materializations_root,
        expected_semantic_manifest_sha256=summary[
            "archive_version_manifest_sha256"
        ],
        semantic_runtime_root=semantic_runtime_root,
    )
    for key, expected in (
        ("input_lock_manifest_sha256", context["input_lock_manifest_sha256"]),
        (
            "materialization_manifest_sha256",
            context["materialization_manifest_sha256"],
        ),
        ("archive_version_manifest_sha256", context["semantic_manifest_sha256"]),
    ):
        if summary.get(key) != expected:
            _fail(
                "identity_projection_source_binding_invalid",
                "WP-21-R2 Identity Projection 来源绑定错误",
            )
    scratch_parent = prepare_derived_root(
        local_scratch_root,
        forbidden_roots=(root, context["materialization"], context["semantic"]),
    )
    scratch = scratch_parent / f"verify-{root.name}"
    if os.path.lexists(scratch):
        _fail(
            "identity_verifier_scratch_exists",
            "WP-21-R2 verifier scratch 已存在",
        )
    scratch.mkdir()
    sources = scratch / "sources"
    sources.mkdir()
    _copy_sources(
        context["materialization"],
        context["materialization_records"],
        sources,
        rate_limit_bps=io_rate_limit_bps,
    )
    semantic_cache = prepare_local_query_cache(
        context["semantic"],
        Path(semantic_runtime_root) / "query-cache",
        rate_limit_bps=io_rate_limit_bps,
    )
    _copy_manifest_payload(
        root,
        "identity.sqlite",
        records["identity.sqlite"],
        scratch / "published.sqlite",
        rate_limit_bps=io_rate_limit_bps,
    )
    metadata = {
        "identity_contract": IDENTITY_CONTRACT,
        "artifact_id": root.name,
        "input_lock_id": context["input_lock"].name,
        "input_lock_manifest_sha256": context["input_lock_manifest_sha256"],
        "materialization_id": context["materialization_id"],
        "materialization_manifest_sha256": context[
            "materialization_manifest_sha256"
        ],
        "archive_version_id": context["semantic"].name,
        "archive_version_manifest_sha256": context[
            "semantic_manifest_sha256"
        ],
        "code_commit": str(summary["code_commit"]),
    }
    expected = build_identity_database(
        contact_database=sources / "contact.db",
        contact_fts_database=sources / "contact_fts.db",
        session_database=sources / "session.db",
        bizchat_database=sources / "bizchat.db",
        semantic_database=semantic_cache,
        output_database=scratch / "expected.sqlite",
        metadata=metadata,
    )
    published_digest, published_metadata = _database_digest(
        scratch / "published.sqlite"
    )
    expected_digest, expected_metadata = _database_digest(
        scratch / "expected.sqlite"
    )
    if (
        published_digest != expected_digest
        or published_metadata != expected_metadata
        or any(summary.get(key) != value for key, value in expected.items())
    ):
        _fail(
            "identity_projection_verification_failed",
            "WP-21-R2 Identity Projection 独立重算不一致",
        )
    evidence = {
        **summary,
        "manifest_sha256": manifest,
        "verifier_conclusion": "success",
        "verifier_version": IDENTITY_VERIFIER_VERSION,
    }
    shutil.rmtree(scratch)
    return evidence


def mark_identity_projection_verified(
    runtime_root: Path,
    *,
    artifact_id: str,
    manifest_sha256: str,
) -> None:
    receipts = Path(runtime_root) / "verified"
    receipts.mkdir(parents=True, exist_ok=True)
    write_json(
        receipts / f"{artifact_id}.json",
        {
            "schema_version": 1,
            "artifact_id": artifact_id,
            "manifest_sha256": manifest_sha256,
            "state": "verified",
            "verifier_conclusion": "success",
            "verifier_version": IDENTITY_VERIFIER_VERSION,
        },
    )


def _verified_receipt(
    runtime_root: Path,
    *,
    artifact_id: str,
    manifest_sha256: str,
) -> None:
    try:
        raw = (
            Path(runtime_root)
            / "verified"
            / f"{artifact_id}.json"
        ).read_bytes()
        receipt = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        _fail(
            "identity_projection_not_verified",
            "WP-21-R2 Identity Projection 未独立验证",
        )
        raise AssertionError from exc
    if (
        canonical_json(receipt) != raw
        or receipt.get("artifact_id") != artifact_id
        or receipt.get("manifest_sha256") != manifest_sha256
        or receipt.get("state") != "verified"
        or receipt.get("verifier_conclusion") != "success"
    ):
        _fail(
            "identity_projection_not_verified",
            "WP-21-R2 Identity Projection verifier receipt 无效",
        )


def activate_identity_projection(
    artifact: Path,
    *,
    runtime_root: Path,
    active_pointer: Path,
    expected_archive_version_id: str,
    expected_archive_version_manifest_sha256: str,
) -> dict[str, str]:
    root, manifest, _records, summary = _read_projection(artifact)
    _verified_receipt(
        runtime_root,
        artifact_id=root.name,
        manifest_sha256=manifest,
    )
    if (
        summary.get("archive_version_id") != expected_archive_version_id
        or summary.get("archive_version_manifest_sha256")
        != expected_archive_version_manifest_sha256
    ):
        _fail(
            "identity_projection_activation_binding_invalid",
            "WP-21-R2 Identity Projection 与 active version 不匹配",
        )
    pointer = {
        "schema_version": 1,
        "identity_projection_id": root.name,
        "identity_projection_manifest_sha256": manifest,
        "archive_version_id": expected_archive_version_id,
        "archive_version_manifest_sha256": (
            expected_archive_version_manifest_sha256
        ),
        "identity_contract": IDENTITY_CONTRACT,
    }
    destination = Path(active_pointer)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".tmp")
    if os.path.lexists(temporary):
        temporary.unlink()
    write_json(temporary, pointer)
    os.replace(temporary, destination)
    return {
        "identity_projection_id": root.name,
        "identity_projection_manifest_sha256": manifest,
    }


def read_active_identity_projection(
    root: Path,
    *,
    runtime_root: Path,
    active_pointer: Path,
    archive_version_id: str,
    archive_version_manifest_sha256: str,
) -> Path:
    try:
        raw = Path(active_pointer).read_bytes()
        pointer = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        _fail(
            "active_identity_projection_invalid",
            "WP-21-R2 active Identity Projection pointer 无效",
        )
        raise AssertionError from exc
    if (
        canonical_json(pointer) != raw
        or pointer.get("identity_contract") != IDENTITY_CONTRACT
        or pointer.get("archive_version_id") != archive_version_id
        or pointer.get("archive_version_manifest_sha256")
        != archive_version_manifest_sha256
    ):
        _fail(
            "active_identity_projection_invalid",
            "WP-21-R2 active Identity Projection binding 无效",
        )
    artifact = Path(root) / pointer["identity_projection_id"]
    projection, manifest, _records, _summary = _read_projection(
        artifact,
        expected_manifest_sha256=pointer[
            "identity_projection_manifest_sha256"
        ],
    )
    _verified_receipt(
        runtime_root,
        artifact_id=projection.name,
        manifest_sha256=manifest,
    )
    return projection


def prepare_local_identity_cache(
    artifact: Path,
    cache_root: Path,
    *,
    rate_limit_bps: int = DEFAULT_IO_RATE_LIMIT_BPS,
) -> Path:
    root, manifest, records, summary = _read_projection(artifact)
    cache = Path(cache_root) / f"{root.name}-{manifest[:16]}"
    database = cache / "identity.sqlite"
    receipt_path = cache / "cache-receipt.json"
    complete = cache / "COMPLETE"
    expected = {
        "schema_version": 1,
        "identity_projection_id": root.name,
        "identity_projection_manifest_sha256": manifest,
        "archive_version_id": summary["archive_version_id"],
        "archive_version_manifest_sha256": summary[
            "archive_version_manifest_sha256"
        ],
        "identity_database_bytes": records["identity.sqlite"]["size"],
        "identity_database_sha256": records["identity.sqlite"]["sha256"],
    }
    if cache.exists():
        try:
            receipt = json.loads(receipt_path.read_bytes())
            completed = json.loads(complete.read_bytes())
            observed = hashlib.sha256(database.read_bytes()).hexdigest()
        except (OSError, json.JSONDecodeError) as exc:
            _fail(
                "identity_cache_invalid",
                "WP-21-R2 本地 Identity cache 无效",
            )
            raise AssertionError from exc
        if (
            receipt != expected
            or completed
            != {
                "schema_version": 1,
                "receipt_sha256": hashlib.sha256(
                    canonical_json(expected)
                ).hexdigest(),
            }
            or database.stat().st_size
            != records["identity.sqlite"]["size"]
            or observed != records["identity.sqlite"]["sha256"]
        ):
            _fail(
                "identity_cache_invalid",
                "WP-21-R2 本地 Identity cache 绑定错误",
            )
        return database
    cache.parent.mkdir(parents=True, exist_ok=True)
    staging = cache.with_name(cache.name + ".staging")
    if os.path.lexists(staging):
        _fail(
            "identity_cache_staging_exists",
            "WP-21-R2 本地 Identity cache staging 已存在",
        )
    staging.mkdir()
    _copy_manifest_payload(
        root,
        "identity.sqlite",
        records["identity.sqlite"],
        staging / "identity.sqlite",
        rate_limit_bps=rate_limit_bps,
    )
    write_json(staging / "cache-receipt.json", expected)
    write_json(
        staging / "COMPLETE",
        {
            "schema_version": 1,
            "receipt_sha256": hashlib.sha256(
                canonical_json(expected)
            ).hexdigest(),
        },
    )
    os.replace(staging, cache)
    return database


def lookup_names(
    database_path: Path,
    usernames: Iterable[str],
) -> dict[str, dict[str, Any]]:
    values = sorted({value for value in usernames if value})
    if not values:
        return {}
    connection = _open_readonly(database_path)
    try:
        result: dict[str, dict[str, Any]] = {}
        for offset in range(0, len(values), 500):
            batch = values[offset : offset + 500]
            placeholders = ",".join("?" for _ in batch)
            rows = connection.execute(
                f"""
                SELECT username,display_name,display_source,subject_kind
                FROM names WHERE username IN ({placeholders})
                """,
                batch,
            )
            for row in rows:
                result[row["username"]] = dict(row)
        return result
    finally:
        connection.close()


def search_identity_names(
    database_path: Path,
    query_text: str,
    *,
    limit: int = 100,
) -> list[dict[str, Any]]:
    if not isinstance(query_text, str) or not query_text.strip():
        _fail(
            "identity_query_request_invalid",
            "WP-21-R2 名称查询无效",
        )
    if not 1 <= limit <= 500:
        _fail(
            "identity_query_request_invalid",
            "WP-21-R2 名称查询范围无效",
        )
    escaped = (
        query_text.replace("\\", "\\\\")
        .replace("%", "\\%")
        .replace("_", "\\_")
    )
    pattern = f"%{escaped}%"
    connection = _open_readonly(database_path)
    try:
        rows = connection.execute(
            """
            SELECT DISTINCT n.username,n.display_name,n.display_source,
                            n.subject_kind
            FROM names n
            LEFT JOIN name_aliases a ON a.username=n.username
            WHERE n.display_name LIKE ? ESCAPE '\\'
               OR a.alias_value LIKE ? ESCAPE '\\'
            ORDER BY CASE WHEN n.display_name=? THEN 0 ELSE 1 END,
                     n.display_name,n.username
            LIMIT ?
            """,
            (pattern, pattern, query_text, limit),
        )
        return [dict(row) for row in rows]
    finally:
        connection.close()


def run_identity_query(
    artifact: Path,
    request: dict[str, Any],
    *,
    database_path: Path | None = None,
) -> dict[str, Any]:
    root, _manifest, _records, summary = _read_projection(artifact)
    mode = request.get("mode")
    path = root / "identity.sqlite" if database_path is None else Path(database_path)
    if mode == "summary":
        return {
            "schema_version": 1,
            "mode": "summary",
            "result_count": 1,
            "results": [
                {
                    key: value
                    for key, value in summary.items()
                    if key.endswith("_count")
                    or key
                    in {
                        "artifact_id",
                        "identity_contract",
                        "semantic_interpretation",
                    }
                }
            ],
        }
    if mode == "name_search":
        limit = request.get("limit", 100)
        if not isinstance(limit, int):
            _fail(
                "identity_query_request_invalid",
                "WP-21-R2 名称查询范围无效",
            )
        rows = search_identity_names(
            path,
            request.get("query_text"),
            limit=limit,
        )
        return {
            "schema_version": 1,
            "mode": "name_search",
            "result_count": len(rows),
            "results": rows,
        }
    _fail(
        "identity_query_request_invalid",
        "WP-21-R2 Identity query mode 无效",
    )
    raise AssertionError

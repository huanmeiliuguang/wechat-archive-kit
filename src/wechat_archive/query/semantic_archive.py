"""Snapshot-local message semantics and read-only query boundary."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
from collections.abc import Callable, Iterator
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
    verified_artifact,
    verify_staging_manifest,
    write_json,
)
from wechat_archive.query.archive_version import (
    DEFAULT_IO_RATE_LIMIT_BPS,
    _OperationLock,
    _control_only_artifact,
    _copy_manifest_payload,
    _decode_payload,
    _field_map,
    _load_context,
    _load_verified_receipt,
    _sqlite_uri,
)


SEMANTIC_CONTRACT = "snapshot-local-message-query-v1"
SEMANTIC_VERIFIER_VERSION = "snapshot-local-message-verifier-v1"
MESSAGE_TABLE = re.compile(r"^Msg_([0-9A-Fa-f]{32})$")
MESSAGE_DATABASE_SUFFIXES = {
    "db_storage/message/message_0.db",
    "db_storage/message/message_1.db",
    "db_storage/message/message_2.db",
    "db_storage/message/biz_message_0.db",
}
MESSAGE_REQUIRED_FIELDS = {
    "local_id",
    "server_id",
    "local_type",
    "real_sender_id",
    "create_time",
    "message_content",
}
PAYLOAD_FILES = {
    "archive-summary.json",
    "query-contract.json",
    "semantic-evidence.json",
    "query.sqlite",
}
PRIVATE_QUERY_MODES = {
    "search",
    "message",
    "timeline",
    "context",
    "media",
    "conversations",
}
STATUS_INTERVAL = 10_000


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _identifier(prefix: str, value: object) -> str:
    return (
        f"{prefix}-{hashlib.sha256(canonical_json(value)).hexdigest()[:32]}"
    )


def _semantic_version_id(
    *,
    authority_id: str,
    authority_manifest_sha256: str,
    contract_id: str,
    contract_manifest_sha256: str,
    neutral_version_id: str,
    neutral_version_manifest_sha256: str,
    code_commit: str,
) -> str:
    return _identifier(
        "archive-version-semantic",
        {
            "semantic_contract": SEMANTIC_CONTRACT,
            "authority_id": authority_id,
            "authority_manifest_sha256": authority_manifest_sha256,
            "production_contract_id": contract_id,
            "production_contract_manifest_sha256": contract_manifest_sha256,
            "neutral_archive_version_id": neutral_version_id,
            "neutral_archive_version_manifest_sha256": (
                neutral_version_manifest_sha256
            ),
            "code_commit": code_commit,
        },
    )


def _read_jsonl(
    root: Path,
    records: dict[str, dict[str, Any]],
    name: str,
) -> list[dict[str, Any]]:
    record = records.get(name)
    if not isinstance(record, dict):
        raise RealDiscoveryError(
            "semantic_contract_scope_invalid",
            "WP-21 semantic contract 文件范围无效",
        )
    path = resolve_safe_path(
        root / name,
        code="semantic_contract_path_unsafe",
        public_message="WP-21 semantic contract 路径不安全",
    )
    try:
        raw = path.read_bytes()
        metadata = path.stat()
    except OSError as exc:
        raise RealDiscoveryError(
            "semantic_contract_invalid",
            "WP-21 semantic contract 无法读取",
        ) from exc
    if (
        len(raw) != record.get("size")
        or metadata.st_mtime_ns != record.get("mtime_ns")
        or hashlib.sha256(raw).hexdigest() != record.get("sha256")
    ):
        raise RealDiscoveryError(
            "semantic_contract_invalid",
            "WP-21 semantic contract 与 Manifest 不一致",
        )
    result: list[dict[str, Any]] = []
    for line in raw.splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise RealDiscoveryError(
                "semantic_contract_invalid",
                "WP-21 semantic contract JSONL 无效",
            ) from exc
        if not isinstance(row, dict) or canonical_json(row) != line:
            raise RealDiscoveryError(
                "semantic_contract_invalid",
                "WP-21 semantic contract 记录非确定性",
            )
        result.append(row)
    return result


def _read_neutral_binding(
    artifact: Path,
    *,
    expected_manifest_sha256: str,
    archive_version_runtime_root: Path,
) -> dict[str, str]:
    root, manifest_sha256, records = _control_only_artifact(
        artifact,
        expected_manifest_sha256=expected_manifest_sha256,
        code="semantic_neutral_version_invalid",
        public_message="WP-21 中立 Archive Version 控制文件无效",
    )
    record = records.get("archive-summary.json")
    if not isinstance(record, dict):
        raise RealDiscoveryError(
            "semantic_neutral_version_invalid",
            "WP-21 中立 Archive Version 缺少 summary",
        )
    summary, _ = read_manifest_bound_canonical_json(
        root / "archive-summary.json",
        record,
        code="semantic_neutral_version_invalid",
        public_message="WP-21 中立 Archive Version summary 无效",
    )
    if (
        not isinstance(summary, dict)
        or summary.get("artifact_id") != root.name
        or summary.get("semantic_interpretation")
        != "neutral_candidates_only"
        or summary.get("active_version") is not False
    ):
        raise RealDiscoveryError(
            "semantic_neutral_version_invalid",
            "WP-21 中立 Archive Version binding 无效",
        )
    _load_verified_receipt(
        archive_version_runtime_root,
        artifact_id=root.name,
        manifest_sha256=manifest_sha256,
        code="semantic_neutral_version_not_verified",
        public_message="WP-21 中立 Archive Version 未独立验证",
    )
    return {
        "neutral_archive_version_id": root.name,
        "neutral_archive_version_manifest_sha256": manifest_sha256,
        "authority_id": str(summary.get("authority_id")),
        "authority_manifest_sha256": str(
            summary.get("authority_manifest_sha256")
        ),
        "production_contract_id": str(
            summary.get("production_contract_id")
        ),
        "production_contract_manifest_sha256": str(
            summary.get("production_contract_manifest_sha256")
        ),
    }


def _table_specs(context: dict[str, Any]) -> dict[str, dict[str, Any]]:
    tables = _read_jsonl(
        context["contract"],
        context["contract_records"],
        "table-scope-results.jsonl",
    )
    fields = _field_map(context)
    specs: dict[str, dict[str, Any]] = {}
    for table in tables:
        selector = table.get("table_selector")
        database = table.get("database_selector")
        name = table.get("table_name")
        if not all(
            isinstance(value, str) for value in (selector, database, name)
        ):
            raise RealDiscoveryError(
                "semantic_contract_invalid",
                "WP-21 table contract 字段无效",
            )
        mappings = fields.get(selector, [])
        by_name = {row.get("field_name"): row for row in mappings}
        if len(by_name) != len(mappings):
            raise RealDiscoveryError(
                "semantic_contract_invalid",
                "WP-21 table contract 字段重复",
            )
        match = MESSAGE_TABLE.fullmatch(name)
        kind: str | None = None
        if match is not None:
            if (
                database not in MESSAGE_DATABASE_SUFFIXES
                or table.get("outcome") != "normalized"
                or not MESSAGE_REQUIRED_FIELDS.issubset(by_name)
            ):
                raise RealDiscoveryError(
                    "semantic_message_scope_invalid",
                    "WP-21 Message 表族未通过受审查结构门禁",
                )
            kind = "message"
        elif name == "SessionTable":
            kind = "session"
        elif name == "Name2Id" and database in MESSAGE_DATABASE_SUFFIXES:
            kind = "sender_name"
        elif name == "ChatName2Id":
            kind = "resource_chat_name"
        elif name == "SenderName2Id":
            kind = "resource_sender_name"
        elif name == "MessageResourceInfo":
            kind = "resource_info"
        elif name == "MessageResourceDetail":
            kind = "resource_detail"
        if kind is None:
            continue
        specs[selector] = {
            "kind": kind,
            "database_selector": database,
            "table_name": name,
            "table_suffix": match.group(1).lower() if match else None,
            "row_count": table.get("row_count"),
            "fields": by_name,
        }
    if not any(item["kind"] == "message" for item in specs.values()):
        raise RealDiscoveryError(
            "semantic_message_scope_invalid",
            "WP-21 未找到受审查 Message 表族",
        )
    return specs


def _encoded(
    values: list[Any],
    spec: dict[str, Any],
    name: str,
) -> Any:
    mapping = spec["fields"].get(name)
    if not isinstance(mapping, dict):
        return None
    ordinal = mapping.get("ordinal")
    if not isinstance(ordinal, int) or not 0 <= ordinal < len(values):
        raise RealDiscoveryError(
            "semantic_payload_mapping_invalid",
            "WP-21 semantic payload 与字段映射不闭合",
        )
    encoded = values[ordinal]
    if encoded is None:
        return None
    if not isinstance(encoded, list) or not encoded:
        raise RealDiscoveryError(
            "semantic_payload_value_invalid",
            "WP-21 semantic payload 编码无效",
        )
    tag = encoded[0]
    if tag == "integer_v1" and len(encoded) == 2:
        if isinstance(encoded[1], int):
            return encoded[1]
    elif tag == "text_utf8_v1" and len(encoded) == 2:
        if isinstance(encoded[1], str):
            return encoded[1]
    elif tag in {"cas_v1", "binary_inline_v1"}:
        return None
    raise RealDiscoveryError(
        "semantic_payload_value_invalid",
        "WP-21 semantic payload 编码类型与合同不一致",
    )


def _rowid(raw: str) -> int:
    try:
        locator = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RealDiscoveryError(
            "semantic_locator_invalid",
            "WP-21 semantic locator 无效",
        ) from exc
    if (
        not isinstance(locator, dict)
        or locator.get("locator_kind") != "sqlite_rowid"
        or not isinstance(locator.get("rowid"), int)
    ):
        raise RealDiscoveryError(
            "semantic_locator_invalid",
            "WP-21 semantic rowid locator 无效",
        )
    return locator["rowid"]


def _normalize_epoch(value: Any) -> int | None:
    if not isinstance(value, int) or value <= 0:
        return None
    lower = 946_684_800
    upper = 4_102_444_800
    if lower <= value <= upper:
        return value
    if lower * 1_000 <= value <= upper * 1_000:
        return value // 1_000
    if lower * 1_000_000 <= value <= upper * 1_000_000:
        return value // 1_000_000
    return None


def _body_format(value: str | None) -> str:
    if not value:
        return "none"
    stripped = value.lstrip()
    if stripped.startswith("<") and stripped.rstrip().endswith(">"):
        return "structured_xml_candidate"
    return "plain_text_candidate"


def _create_database(path: Path) -> sqlite3.Connection:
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
        CREATE TABLE conversations(
            conversation_id TEXT PRIMARY KEY,
            table_suffix TEXT NOT NULL,
            username TEXT,
            session_occurrence_id TEXT,
            session_match_status TEXT NOT NULL,
            last_timestamp_raw INTEGER,
            last_timestamp_unix INTEGER,
            message_count INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE sender_names(
            database_selector TEXT NOT NULL,
            sender_id INTEGER NOT NULL,
            username TEXT NOT NULL,
            occurrence_id TEXT NOT NULL,
            PRIMARY KEY(database_selector, sender_id)
        );
        CREATE TABLE sessions(
            occurrence_id TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            username_hash TEXT NOT NULL,
            last_timestamp_raw INTEGER,
            last_timestamp_unix INTEGER
        );
        CREATE TABLE messages(
            message_seq INTEGER PRIMARY KEY,
            snapshot_local_message_id TEXT NOT NULL UNIQUE,
            conversation_id TEXT NOT NULL,
            database_selector TEXT NOT NULL,
            scope_unit_id TEXT NOT NULL,
            local_id INTEGER,
            server_id INTEGER,
            local_type INTEGER,
            type_label TEXT NOT NULL DEFAULT 'unknown',
            create_time_raw INTEGER,
            sent_at_unix INTEGER,
            sender_id_raw INTEGER,
            sender_username TEXT,
            body TEXT,
            body_format TEXT NOT NULL,
            direct_cas_ref_count INTEGER NOT NULL DEFAULT 0,
            resource_match_count INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE message_cas_refs(
            snapshot_local_message_id TEXT NOT NULL,
            object_sha256 TEXT NOT NULL,
            object_size INTEGER NOT NULL,
            ref_kind TEXT NOT NULL,
            field_selector TEXT,
            PRIMARY KEY(
                snapshot_local_message_id,object_sha256,ref_kind,field_selector
            )
        );
        CREATE TABLE resource_names(
            database_selector TEXT NOT NULL,
            name_kind TEXT NOT NULL,
            numeric_id INTEGER NOT NULL,
            username TEXT NOT NULL,
            PRIMARY KEY(database_selector,name_kind,numeric_id)
        );
        CREATE TABLE resource_messages(
            occurrence_id TEXT PRIMARY KEY,
            database_selector TEXT NOT NULL,
            message_id INTEGER,
            chat_id INTEGER,
            sender_id INTEGER,
            local_type INTEGER,
            create_time_raw INTEGER,
            local_id INTEGER,
            server_id INTEGER,
            chat_username TEXT,
            chat_hash TEXT,
            sender_username TEXT
        );
        CREATE TABLE resource_details(
            occurrence_id TEXT PRIMARY KEY,
            database_selector TEXT NOT NULL,
            message_id INTEGER,
            resource_id INTEGER,
            resource_type INTEGER,
            resource_size INTEGER
        );
        CREATE TABLE message_resource_links(
            snapshot_local_message_id TEXT NOT NULL,
            resource_occurrence_id TEXT NOT NULL,
            match_basis TEXT NOT NULL,
            PRIMARY KEY(snapshot_local_message_id,resource_occurrence_id)
        );
        """
    )
    connection.execute("BEGIN IMMEDIATE")
    return connection


def _finalize_database(connection: sqlite3.Connection) -> None:
    connection.commit()
    connection.create_function(
        "md5_utf8",
        1,
        lambda value: (
            hashlib.md5(value.encode("utf-8")).hexdigest()
            if isinstance(value, str)
            else None
        ),
        deterministic=True,
    )
    connection.executescript(
        """
        CREATE INDEX messages_server_id ON messages(server_id);
        CREATE INDEX messages_local_identity
        ON messages(conversation_id,local_id,create_time_raw,local_type);
        CREATE INDEX resource_messages_server_id
        ON resource_messages(server_id);
        CREATE INDEX resource_messages_local_identity
        ON resource_messages(
            chat_hash,local_id,create_time_raw,local_type
        );

        INSERT INTO conversations(
            conversation_id,table_suffix,session_match_status
        )
        SELECT DISTINCT conversation_id,conversation_id,'unresolved'
        FROM messages;

        UPDATE conversations
        SET username=(
                SELECT MIN(s.username) FROM sessions s
                WHERE s.username_hash=conversations.table_suffix
            ),
            session_occurrence_id=(
                SELECT MIN(s.occurrence_id) FROM sessions s
                WHERE s.username_hash=conversations.table_suffix
            ),
            last_timestamp_raw=(
                SELECT MIN(s.last_timestamp_raw) FROM sessions s
                WHERE s.username_hash=conversations.table_suffix
            ),
            last_timestamp_unix=(
                SELECT MIN(s.last_timestamp_unix) FROM sessions s
                WHERE s.username_hash=conversations.table_suffix
            ),
            session_match_status=CASE
                WHEN (
                    SELECT count(*) FROM sessions s
                    WHERE s.username_hash=conversations.table_suffix
                )=1 THEN 'exact_username_md5'
                WHEN (
                    SELECT count(*) FROM sessions s
                    WHERE s.username_hash=conversations.table_suffix
                )=0 THEN 'unmatched'
                ELSE 'ambiguous'
            END;

        UPDATE conversations
        SET message_count=(
            SELECT count(*) FROM messages m
            WHERE m.conversation_id=conversations.conversation_id
        );

        UPDATE messages
        SET sender_username=(
            SELECT s.username FROM sender_names s
            WHERE s.database_selector=messages.database_selector
              AND s.sender_id=messages.sender_id_raw
        );

        UPDATE resource_messages
        SET chat_username=(
                SELECT n.username FROM resource_names n
                WHERE n.database_selector=resource_messages.database_selector
                  AND n.name_kind='chat'
                  AND n.numeric_id=resource_messages.chat_id
            ),
            sender_username=(
                SELECT n.username FROM resource_names n
                WHERE n.database_selector=resource_messages.database_selector
                  AND n.name_kind='sender'
                  AND n.numeric_id=resource_messages.sender_id
            );
        UPDATE resource_messages
        SET chat_hash=md5_utf8(chat_username)
        WHERE chat_username IS NOT NULL;

        INSERT OR IGNORE INTO message_resource_links(
            snapshot_local_message_id,resource_occurrence_id,match_basis
        )
        SELECT m.snapshot_local_message_id,r.occurrence_id,
               'server_id_type_time_chat'
        FROM messages m JOIN resource_messages r
          ON r.server_id=m.server_id
         AND r.server_id IS NOT NULL AND r.server_id<>0
         AND r.local_type=m.local_type
         AND r.create_time_raw=m.create_time_raw
         AND r.chat_hash=m.conversation_id;

        INSERT OR IGNORE INTO message_resource_links(
            snapshot_local_message_id,resource_occurrence_id,match_basis
        )
        SELECT m.snapshot_local_message_id,r.occurrence_id,
               'local_id_type_time_chat'
        FROM messages m JOIN resource_messages r
          ON (r.server_id IS NULL OR r.server_id=0)
         AND r.local_id=m.local_id
         AND r.local_type=m.local_type
         AND r.create_time_raw=m.create_time_raw
         AND r.chat_hash=m.conversation_id;

        UPDATE messages
        SET direct_cas_ref_count=(
                SELECT count(*) FROM message_cas_refs c
                WHERE c.snapshot_local_message_id=
                      messages.snapshot_local_message_id
            ),
            resource_match_count=(
                SELECT count(*) FROM message_resource_links r
                WHERE r.snapshot_local_message_id=
                      messages.snapshot_local_message_id
            );

        UPDATE messages
        SET type_label=CASE
            WHEN direct_cas_ref_count>0 THEN 'direct_binary_reference'
            WHEN resource_match_count>0 THEN 'resource_metadata_reference'
            WHEN local_type=1 AND body_format='plain_text_candidate'
                THEN 'text'
            WHEN body_format='structured_xml_candidate'
                THEN 'structured_content'
            ELSE 'unknown'
        END;

        CREATE INDEX messages_conversation_time
        ON messages(conversation_id,sent_at_unix,message_seq);
        CREATE INDEX messages_sender ON messages(sender_username);
        CREATE INDEX message_resource_links_message
        ON message_resource_links(snapshot_local_message_id);
        CREATE VIRTUAL TABLE message_fts USING fts5(
            body,
            content='messages',
            content_rowid='message_seq',
            tokenize='trigram'
        );
        """
    )
    connection.execute("INSERT INTO message_fts(message_fts) VALUES('rebuild')")
    connection.commit()
    connection.execute("PRAGMA locking_mode=NORMAL")
    connection.execute("PRAGMA journal_mode=DELETE")
    connection.execute("PRAGMA synchronous=FULL")
    connection.execute("PRAGMA foreign_keys=ON")


def _iter_source_rows(
    connection: sqlite3.Connection,
) -> Iterator[tuple[Any, ...]]:
    yield from connection.execute(
        """
        SELECT rowid,occurrence_id,scope_unit_id,source_locator_json,
               payload_json
        FROM source_occurrences
        ORDER BY rowid
        """
    )


def _digest_database(
    connection: sqlite3.Connection,
    *,
    message_order: str = "snapshot_local_message_id",
    include_message_body: bool = True,
) -> tuple[str, str]:
    if message_order not in {
        "snapshot_local_message_id",
        "message_seq",
    }:
        raise ValueError("unsupported message digest order")
    if type(include_message_body) is not bool:
        raise ValueError("include_message_body must be boolean")
    body_selector = "body" if include_message_body else "NULL AS body"
    message_digest = hashlib.sha256()
    for row in connection.execute(
        f"""
        SELECT snapshot_local_message_id,conversation_id,local_id,server_id,
               local_type,create_time_raw,sent_at_unix,sender_id_raw,
               sender_username,{body_selector},body_format,
               direct_cas_ref_count,
               resource_match_count
        FROM messages ORDER BY {message_order}
        """
    ):
        message_digest.update(
            canonical_json(
                {
                    "snapshot_local_message_id": row[0],
                    "conversation_id": row[1],
                    "local_id": row[2],
                    "server_id": row[3],
                    "local_type": row[4],
                    "create_time_raw": row[5],
                    "sent_at_unix": row[6],
                    "sender_id_raw": row[7],
                    "sender_username_sha256": (
                        hashlib.sha256(row[8].encode("utf-8")).hexdigest()
                        if row[8] is not None
                        else None
                    ),
                    "body_sha256": (
                        hashlib.sha256(row[9].encode("utf-8")).hexdigest()
                        if row[9] is not None
                        else None
                    ),
                    "body_format": row[10],
                    "direct_cas_ref_count": row[11],
                    "resource_match_count": row[12],
                }
            )
        )
        message_digest.update(b"\n")
    conversation_digest = hashlib.sha256()
    for row in connection.execute(
        """
        SELECT conversation_id,username,session_match_status,
               last_timestamp_raw,last_timestamp_unix,message_count
        FROM conversations ORDER BY conversation_id
        """
    ):
        conversation_digest.update(
            canonical_json(
                {
                    "conversation_id": row[0],
                    "username_sha256": (
                        hashlib.sha256(row[1].encode("utf-8")).hexdigest()
                        if row[1] is not None
                        else None
                    ),
                    "session_match_status": row[2],
                    "last_timestamp_raw": row[3],
                    "last_timestamp_unix": row[4],
                    "message_count": row[5],
                }
            )
        )
        conversation_digest.update(b"\n")
    return message_digest.hexdigest(), conversation_digest.hexdigest()


def _database_evidence(
    connection: sqlite3.Connection,
    *,
    expected_message_count: int,
    expected_message_scope_count: int,
    message_digest_order: str = "snapshot_local_message_id",
    include_message_body_in_digest: bool = True,
) -> dict[str, Any]:
    scalar = lambda sql: int(connection.execute(sql).fetchone()[0])
    message_count = scalar("SELECT count(*) FROM messages")
    conversation_count = scalar("SELECT count(*) FROM conversations")
    fts_count = scalar("SELECT count(*) FROM message_fts")
    time_mapped = scalar(
        "SELECT count(*) FROM messages WHERE sent_at_unix IS NOT NULL"
    )
    body_nonempty = scalar(
        "SELECT count(*) FROM messages WHERE body IS NOT NULL AND body<>''"
    )
    sender_mapped = scalar(
        "SELECT count(*) FROM messages WHERE sender_username IS NOT NULL"
    )
    conversation_matched = scalar(
        "SELECT count(*) FROM conversations "
        "WHERE session_match_status='exact_username_md5'"
    )
    conversation_ambiguous = scalar(
        "SELECT count(*) FROM conversations "
        "WHERE session_match_status='ambiguous'"
    )
    resource_linked = scalar(
        "SELECT count(DISTINCT snapshot_local_message_id) "
        "FROM message_resource_links"
    )
    direct_cas_linked = scalar(
        "SELECT count(*) FROM messages WHERE direct_cas_ref_count>0"
    )
    timeline_consistent = scalar(
        """
        SELECT count(*) FROM conversations c
        WHERE c.session_match_status='exact_username_md5'
          AND c.last_timestamp_unix IS NOT NULL
          AND c.last_timestamp_unix >= COALESCE((
              SELECT max(m.sent_at_unix) FROM messages m
              WHERE m.conversation_id=c.conversation_id
          ),c.last_timestamp_unix)-86400
        """
    )
    type_1_count = scalar(
        "SELECT count(*) FROM messages WHERE local_type=1"
    )
    type_1_plain_body = scalar(
        "SELECT count(*) FROM messages "
        "WHERE local_type=1 AND body_format='plain_text_candidate'"
    )
    duplicate_resource_links = scalar(
        """
        SELECT count(*) FROM (
            SELECT resource_occurrence_id
            FROM message_resource_links
            GROUP BY resource_occurrence_id
            HAVING count(*)>1
        )
        """
    )
    if (
        message_count != expected_message_count
        or expected_message_scope_count <= 0
        or conversation_count <= 0
        or fts_count != message_count
        or body_nonempty <= 0
        or time_mapped * 100 < message_count * 99
        or conversation_matched <= 0
        or conversation_ambiguous != 0
        or duplicate_resource_links != 0
        or timeline_consistent * 100 < conversation_matched * 90
        or (
            type_1_count > 0
            and type_1_plain_body * 100 < type_1_count * 80
        )
    ):
        raise RealDiscoveryError(
            "semantic_evidence_gate_failed",
            "WP-21 真实业务语义证据门禁未闭合",
        )
    messages_sha256, conversations_sha256 = _digest_database(
        connection,
        message_order=message_digest_order,
        include_message_body=include_message_body_in_digest,
    )
    return {
        "message_scope_count": expected_message_scope_count,
        "message_count": message_count,
        "conversation_count": conversation_count,
        "conversation_exact_session_match_count": conversation_matched,
        "conversation_unmatched_count": (
            conversation_count - conversation_matched
        ),
        "conversation_ambiguous_count": conversation_ambiguous,
        "conversation_timeline_consistent_count": timeline_consistent,
        "conversation_timeline_inconsistent_count": (
            conversation_matched - timeline_consistent
        ),
        "time_mapped_count": time_mapped,
        "time_unmapped_count": message_count - time_mapped,
        "body_nonempty_count": body_nonempty,
        "body_empty_count": message_count - body_nonempty,
        "sender_mapped_count": sender_mapped,
        "sender_unmapped_count": message_count - sender_mapped,
        "resource_linked_message_count": resource_linked,
        "direct_cas_linked_message_count": direct_cas_linked,
        "local_type_1_count": type_1_count,
        "local_type_1_plain_body_count": type_1_plain_body,
        "resource_link_ambiguity_count": duplicate_resource_links,
        "messages_sha256": messages_sha256,
        "conversations_sha256": conversations_sha256,
        "semantic_interpretation": "snapshot_local_messages_v1",
    }


def _write_status(
    path: Path,
    *,
    operation_id: str,
    state: str,
    phase: str,
    authority_id: str,
    authority_manifest_sha256: str,
    neutral_archive_version_id: str,
    code_commit: str,
    started_at: str,
    completed_messages: int,
    artifact_id: str | None,
    manifest_sha256: str | None,
    error_code: str | None,
    io_rate_limit_bps: int | None,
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
            "neutral_archive_version_id": neutral_archive_version_id,
            "code_commit": code_commit,
            "completed_messages": completed_messages,
            "artifact_id": artifact_id,
            "manifest_sha256": manifest_sha256,
            "error_code": error_code,
            "io_rate_limit_bps": io_rate_limit_bps,
            "scratch_removed": scratch_removed,
            "stdout_log": "stdout.log",
            "stderr_log": "stderr.log",
        },
    )


def build_semantic_archive_version(
    authority_artifact: Path,
    contract_artifact: Path,
    neutral_archive_version: Path,
    *,
    expected_authority_manifest_sha256: str,
    expected_neutral_manifest_sha256: str,
    authority_runtime_root: Path,
    archive_version_runtime_root: Path,
    archive_versions_root: Path,
    staging_root: Path,
    local_scratch_root: Path,
    runtime_root: Path,
    code_commit: str,
    operation_id: str,
    io_rate_limit_bps: int | None = DEFAULT_IO_RATE_LIMIT_BPS,
    require_separate_volume: bool = True,
    clock: Callable[[], str] = _now,
    fail_after_messages: int | None = None,
) -> Path:
    try:
        validate_token(operation_id, field="operation_id")
        validate_commit(code_commit, field="code_commit")
        validate_sha256(
            expected_authority_manifest_sha256,
            field="expected_authority_manifest_sha256",
        )
        validate_sha256(
            expected_neutral_manifest_sha256,
            field="expected_neutral_manifest_sha256",
        )
    except ValueError as exc:
        raise RealDiscoveryError(
            "semantic_operation_binding_invalid",
            "WP-21 semantic operation binding 无效",
        ) from exc
    authority_path = resolve_safe_path(
        authority_artifact,
        code="semantic_authority_unsafe",
        public_message="WP-21 semantic Authority 路径不安全",
    )
    contract_path = resolve_safe_path(
        contract_artifact,
        code="semantic_contract_unsafe",
        public_message="WP-21 semantic Contract 路径不安全",
    )
    neutral_path = resolve_safe_path(
        neutral_archive_version,
        code="semantic_neutral_version_unsafe",
        public_message="WP-21 中立 Archive Version 路径不安全",
    )
    runtime = Path(runtime_root)
    runtime.mkdir(parents=True, exist_ok=True)
    runtime = resolve_safe_path(
        runtime,
        code="semantic_runtime_unsafe",
        public_message="WP-21 semantic runtime 路径不安全",
    )
    operation_runtime = runtime / operation_id
    operation_runtime.mkdir(exist_ok=True)
    for name in ("stdout.log", "stderr.log"):
        (operation_runtime / name).touch(exist_ok=True)
    status_path = operation_runtime / "status.json"
    started_at = clock()
    completed_messages = 0
    local_operation: Path | None = None
    staging: Path | None = None
    local_created = False
    staging_created = False
    with _OperationLock(runtime / "semantic-archive-version.lock"):
        _write_status(
            status_path,
            operation_id=operation_id,
            state="running",
            phase="binding",
            authority_id=authority_path.name,
            authority_manifest_sha256=expected_authority_manifest_sha256,
            neutral_archive_version_id=neutral_path.name,
            code_commit=code_commit,
            started_at=started_at,
            completed_messages=0,
            artifact_id=None,
            manifest_sha256=None,
            error_code=None,
            io_rate_limit_bps=io_rate_limit_bps,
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
            neutral = _read_neutral_binding(
                neutral_path,
                expected_manifest_sha256=expected_neutral_manifest_sha256,
                archive_version_runtime_root=archive_version_runtime_root,
            )
            exact_binding = {
                "authority_id": authority_path.name,
                "authority_manifest_sha256": context[
                    "authority_manifest_sha256"
                ],
                "production_contract_id": contract_path.name,
                "production_contract_manifest_sha256": context[
                    "contract_manifest_sha256"
                ],
            }
            for key, value in exact_binding.items():
                if neutral.get(key) != value:
                    raise RealDiscoveryError(
                        "semantic_neutral_binding_mismatch",
                        "WP-21 中立 Archive Version 来源绑定错误",
                    )
            specs = _table_specs(context)
            expected_message_count = sum(
                int(spec["row_count"])
                for spec in specs.values()
                if spec["kind"] == "message"
            )
            message_scope_count = sum(
                spec["kind"] == "message" for spec in specs.values()
            )
            archive_record = context["authority_records"].get("archive.db")
            if not isinstance(archive_record, dict):
                raise RealDiscoveryError(
                    "semantic_authority_scope_invalid",
                    "WP-21 Authority 缺少 archive.db",
                )
            version_id = _semantic_version_id(
                authority_id=exact_binding["authority_id"],
                authority_manifest_sha256=exact_binding[
                    "authority_manifest_sha256"
                ],
                contract_id=exact_binding["production_contract_id"],
                contract_manifest_sha256=exact_binding[
                    "production_contract_manifest_sha256"
                ],
                neutral_version_id=neutral_path.name,
                neutral_version_manifest_sha256=(
                    expected_neutral_manifest_sha256
                ),
                code_commit=code_commit,
            )
            derived = prepare_derived_root(
                archive_versions_root,
                forbidden_roots=(authority_path, contract_path, neutral_path),
            )
            staging_parent = prepare_derived_root(
                staging_root,
                forbidden_roots=(
                    authority_path,
                    contract_path,
                    neutral_path,
                    derived,
                ),
            )
            scratch_parent = prepare_derived_root(
                local_scratch_root,
                forbidden_roots=(
                    authority_path,
                    contract_path,
                    neutral_path,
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
                    "semantic_scratch_volume_not_isolated",
                    "WP-21 semantic scratch 必须与 Authority 分盘",
                )
            destination = derived / version_id
            staging = staging_parent / operation_id
            local_operation = scratch_parent / operation_id
            for path, code, message in (
                (
                    destination,
                    "semantic_version_already_exists",
                    "相同 binding 的 semantic Archive Version 已存在",
                ),
                (
                    staging,
                    "semantic_staging_exists",
                    "WP-21 semantic staging 已存在",
                ),
                (
                    local_operation,
                    "semantic_scratch_exists",
                    "WP-21 semantic scratch 已存在",
                ),
            ):
                if os.path.lexists(path):
                    raise RealDiscoveryError(code, message)
            local_source = local_operation / "source"
            local_candidate = local_operation / "candidate"
            local_source.mkdir(parents=True)
            local_created = True
            local_candidate.mkdir()
            local_authority = local_source / "archive.db"
            _write_status(
                status_path,
                operation_id=operation_id,
                state="running",
                phase="source_copy",
                authority_id=authority_path.name,
                authority_manifest_sha256=(
                    expected_authority_manifest_sha256
                ),
                neutral_archive_version_id=neutral_path.name,
                code_commit=code_commit,
                started_at=started_at,
                completed_messages=0,
                artifact_id=version_id,
                manifest_sha256=None,
                error_code=None,
                io_rate_limit_bps=io_rate_limit_bps,
            )
            _copy_manifest_payload(
                authority_path,
                "archive.db",
                archive_record,
                local_authority,
                rate_limit_bps=io_rate_limit_bps,
            )
            query_path = local_candidate / "query.sqlite"
            query = _create_database(query_path)
            source = sqlite3.connect(_sqlite_uri(local_authority), uri=True)
            source.execute("PRAGMA query_only=ON")
            message_occurrences: set[str] = set()
            try:
                query.executemany(
                    "INSERT INTO metadata(key,value) VALUES(?,?)",
                    (
                        ("archive_version_id", version_id),
                        ("semantic_contract", SEMANTIC_CONTRACT),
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
                        ("neutral_archive_version_id", neutral_path.name),
                        (
                            "neutral_archive_version_manifest_sha256",
                            expected_neutral_manifest_sha256,
                        ),
                        ("code_commit", code_commit),
                    ),
                )
                for (
                    source_sequence,
                    occurrence_id,
                    scope_unit_id,
                    locator_json,
                    payload_json,
                ) in _iter_source_rows(source):
                    spec = specs.get(scope_unit_id)
                    if spec is None:
                        continue
                    values = _decode_payload(payload_json)
                    if len(values) != len(spec["fields"]):
                        raise RealDiscoveryError(
                            "semantic_payload_mapping_invalid",
                            "WP-21 semantic payload 分母不闭合",
                        )
                    kind = spec["kind"]
                    database = spec["database_selector"]
                    if kind == "message":
                        body = _encoded(values, spec, "message_content")
                        if body is not None and not isinstance(body, str):
                            raise RealDiscoveryError(
                                "semantic_body_invalid",
                                "WP-21 message_content 编码无效",
                            )
                        create_time = _encoded(
                            values, spec, "create_time"
                        )
                        sent_at = _normalize_epoch(create_time)
                        query.execute(
                            """
                            INSERT INTO messages(
                                message_seq,snapshot_local_message_id,
                                conversation_id,database_selector,
                                scope_unit_id,local_id,server_id,local_type,
                                create_time_raw,sent_at_unix,sender_id_raw,
                                body,body_format
                            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
                            """,
                            (
                                source_sequence,
                                occurrence_id,
                                spec["table_suffix"],
                                database,
                                scope_unit_id,
                                _encoded(values, spec, "local_id"),
                                _encoded(values, spec, "server_id"),
                                _encoded(values, spec, "local_type"),
                                create_time,
                                sent_at,
                                _encoded(values, spec, "real_sender_id"),
                                body,
                                _body_format(body),
                            ),
                        )
                        message_occurrences.add(occurrence_id)
                        completed_messages += 1
                        if (
                            fail_after_messages is not None
                            and completed_messages >= fail_after_messages
                        ):
                            raise RealDiscoveryError(
                                "semantic_injected_failure",
                                "WP-21 semantic 合成故障已触发",
                            )
                        if completed_messages % STATUS_INTERVAL == 0:
                            _write_status(
                                status_path,
                                operation_id=operation_id,
                                state="running",
                                phase="semantic_extract",
                                authority_id=authority_path.name,
                                authority_manifest_sha256=(
                                    expected_authority_manifest_sha256
                                ),
                                neutral_archive_version_id=neutral_path.name,
                                code_commit=code_commit,
                                started_at=started_at,
                                completed_messages=completed_messages,
                                artifact_id=version_id,
                                manifest_sha256=None,
                                error_code=None,
                                io_rate_limit_bps=io_rate_limit_bps,
                            )
                    elif kind == "session":
                        username = _encoded(values, spec, "username")
                        if isinstance(username, str) and username:
                            query.execute(
                                """
                                INSERT INTO sessions VALUES(?,?,?,?,?)
                                """,
                                (
                                    occurrence_id,
                                    username,
                                    hashlib.md5(
                                        username.encode("utf-8")
                                    ).hexdigest(),
                                    _encoded(
                                        values, spec, "last_timestamp"
                                    ),
                                    _normalize_epoch(
                                        _encoded(
                                            values,
                                            spec,
                                            "last_timestamp",
                                        )
                                    ),
                                ),
                            )
                    elif kind == "sender_name":
                        username = _encoded(values, spec, "user_name")
                        if isinstance(username, str) and username:
                            query.execute(
                                "INSERT INTO sender_names VALUES(?,?,?,?)",
                                (
                                    database,
                                    _rowid(locator_json),
                                    username,
                                    occurrence_id,
                                ),
                            )
                    elif kind in {
                        "resource_chat_name",
                        "resource_sender_name",
                    }:
                        username = _encoded(values, spec, "user_name")
                        if isinstance(username, str) and username:
                            query.execute(
                                "INSERT INTO resource_names VALUES(?,?,?,?)",
                                (
                                    database,
                                    (
                                        "chat"
                                        if kind == "resource_chat_name"
                                        else "sender"
                                    ),
                                    _rowid(locator_json),
                                    username,
                                ),
                            )
                    elif kind == "resource_info":
                        query.execute(
                            """
                            INSERT INTO resource_messages
                            VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                            """,
                            (
                                occurrence_id,
                                database,
                                _encoded(values, spec, "message_id"),
                                _encoded(values, spec, "chat_id"),
                                _encoded(values, spec, "sender_id"),
                                _encoded(
                                    values, spec, "message_local_type"
                                ),
                                _encoded(
                                    values, spec, "message_create_time"
                                ),
                                _encoded(
                                    values, spec, "message_local_id"
                                ),
                                _encoded(
                                    values, spec, "message_svr_id"
                                ),
                                None,
                                None,
                                None,
                            ),
                        )
                    elif kind == "resource_detail":
                        query.execute(
                            "INSERT INTO resource_details VALUES(?,?,?,?,?,?)",
                            (
                                occurrence_id,
                                database,
                                _encoded(values, spec, "message_id"),
                                _encoded(values, spec, "resource_id"),
                                _encoded(values, spec, "type"),
                                _encoded(values, spec, "size"),
                            ),
                        )
                for (
                    occurrence_id,
                    object_sha256,
                    object_size,
                    ref_kind,
                    field_selector,
                ) in source.execute(
                    """
                    SELECT r.occurrence_id,r.object_sha256,o.object_size,
                           r.ref_kind,r.field_selector
                    FROM source_occurrence_cas_refs r
                    JOIN cas_objects o ON o.object_sha256=r.object_sha256
                    ORDER BY r.occurrence_id,r.object_sha256,
                             r.ref_kind,r.field_selector
                    """
                ):
                    if occurrence_id in message_occurrences:
                        query.execute(
                            "INSERT INTO message_cas_refs VALUES(?,?,?,?,?)",
                            (
                                occurrence_id,
                                object_sha256,
                                object_size,
                                ref_kind,
                                field_selector,
                            ),
                        )
                _write_status(
                    status_path,
                    operation_id=operation_id,
                    state="running",
                    phase="index_build",
                    authority_id=authority_path.name,
                    authority_manifest_sha256=(
                        expected_authority_manifest_sha256
                    ),
                    neutral_archive_version_id=neutral_path.name,
                    code_commit=code_commit,
                    started_at=started_at,
                    completed_messages=completed_messages,
                    artifact_id=version_id,
                    manifest_sha256=None,
                    error_code=None,
                    io_rate_limit_bps=io_rate_limit_bps,
                )
                _finalize_database(query)
                integrity = query.execute(
                    "PRAGMA integrity_check"
                ).fetchone()[0]
                foreign_keys = list(
                    query.execute("PRAGMA foreign_key_check")
                )
                if integrity != "ok" or foreign_keys:
                    raise RealDiscoveryError(
                        "semantic_query_integrity_failed",
                        "WP-21 semantic query SQLite 完整性失败",
                    )
                evidence = _database_evidence(
                    query,
                    expected_message_count=expected_message_count,
                    expected_message_scope_count=message_scope_count,
                )
            finally:
                source.close()
                query.close()
            summary = {
                "schema_version": 1,
                "artifact_kind": "semantic_archive_version",
                "artifact_id": version_id,
                "semantic_contract": SEMANTIC_CONTRACT,
                "verifier_version": SEMANTIC_VERIFIER_VERSION,
                "code_commit": code_commit,
                "operation_id": operation_id,
                "created_at": clock(),
                **exact_binding,
                "neutral_archive_version_id": neutral_path.name,
                "neutral_archive_version_manifest_sha256": (
                    expected_neutral_manifest_sha256
                ),
                **evidence,
                "query_database_bytes": query_path.stat().st_size,
                "active_version": False,
                "cross_snapshot_stable_identity": False,
                "media_payload_recovery_complete": False,
                "resource_isolation": (
                    "rate_limited_sequential_io_local_bulk_build"
                ),
                "io_rate_limit_bps": io_rate_limit_bps,
            }
            query_contract = {
                "schema_version": 1,
                "artifact_kind": "semantic_archive_version_contract",
                "artifact_id": version_id,
                "semantic_contract": SEMANTIC_CONTRACT,
                **exact_binding,
                "neutral_archive_version_id": neutral_path.name,
                "neutral_archive_version_manifest_sha256": (
                    expected_neutral_manifest_sha256
                ),
                "message_identity": "snapshot_local_occurrence_id",
                "conversation_identity": "snapshot_local_message_table_hash",
                "sender_mapping": "same_database_name2id_rowid",
                "time_mapping": "validated_unix_seconds_or_scaled_epoch",
                "media_mapping": (
                    "same_occurrence_cas_or_exact_resource_composite"
                ),
                "query_modes": sorted(PRIVATE_QUERY_MODES),
                "unknown_policy": "preserve_unknown_without_guessing",
                "active_version": False,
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
                    "artifact_id": version_id,
                    "messages_sha256": evidence["messages_sha256"],
                    "conversations_sha256": evidence[
                        "conversations_sha256"
                    ],
                    "sensitive_samples": "none",
                }
            )
            write_json(
                local_candidate / "archive-summary.json", summary
            )
            write_json(
                local_candidate / "query-contract.json", query_contract
            )
            write_json(
                local_candidate / "semantic-evidence.json",
                public_evidence,
            )
            local_manifest = build_and_verify_staging_manifest(
                local_candidate
            )
            verify_staging_manifest(
                local_candidate,
                expected_manifest_sha256=local_manifest,
            )
            records = {
                item["path"]: item
                for item in json.loads(
                    (local_candidate / "manifest.json").read_bytes()
                )["files"]
            }
            staging.mkdir()
            staging_created = True
            published_records = [
                _copy_manifest_payload(
                    local_candidate,
                    name,
                    records[name],
                    staging / name,
                    rate_limit_bps=io_rate_limit_bps,
                )
                for name in sorted(PAYLOAD_FILES, key=str.casefold)
            ]
            published_records.sort(key=lambda item: item["path"].casefold())
            manifest_bytes = write_json(
                staging / "manifest.json",
                {
                    "schema_version": 1,
                    "file_count": len(published_records),
                    "total_size": sum(
                        item["size"] for item in published_records
                    ),
                    "files": published_records,
                },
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
                authority_manifest_sha256=(
                    expected_authority_manifest_sha256
                ),
                neutral_archive_version_id=neutral_path.name,
                code_commit=code_commit,
                started_at=started_at,
                completed_messages=completed_messages,
                artifact_id=version_id,
                manifest_sha256=manifest_sha256,
                error_code=None,
                io_rate_limit_bps=io_rate_limit_bps,
            )
            return published
        except Exception as exc:
            cleanup_failed = False
            for target, owned in (
                (staging, staging_created),
                (local_operation, local_created),
            ):
                if target is None or not owned or not os.path.lexists(target):
                    continue
                try:
                    shutil.rmtree(target)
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
                neutral_archive_version_id=neutral_path.name,
                code_commit=code_commit,
                started_at=started_at,
                completed_messages=completed_messages,
                artifact_id=None,
                manifest_sha256=None,
                error_code=(
                    "semantic_failure_cleanup_failed"
                    if cleanup_failed
                    else str(getattr(exc, "code", "unclassified_error"))
                ),
                io_rate_limit_bps=io_rate_limit_bps,
                scratch_removed=not cleanup_failed,
            )
            raise


def _read_summary(
    artifact: Path,
    *,
    expected_manifest_sha256: str | None = None,
) -> tuple[Path, str, dict[str, Any]]:
    root, manifest_sha256, records = _control_only_artifact(
        artifact,
        expected_manifest_sha256=expected_manifest_sha256,
        code="semantic_artifact_invalid",
        public_message="WP-21 semantic Archive Version 控制文件无效",
    )
    if set(records) != PAYLOAD_FILES:
        raise RealDiscoveryError(
            "semantic_artifact_scope_invalid",
            "WP-21 semantic Archive Version 文件范围无效",
        )
    summary, _ = read_manifest_bound_canonical_json(
        root / "archive-summary.json",
        records["archive-summary.json"],
        code="semantic_summary_invalid",
        public_message="WP-21 semantic summary 无效",
    )
    interpretation = (
        summary.get("semantic_interpretation")
        if isinstance(summary, dict)
        else None
    )
    if (
        not isinstance(summary, dict)
        or summary.get("artifact_id") != root.name
        or summary.get("semantic_contract") != SEMANTIC_CONTRACT
        or interpretation
        not in {
            "snapshot_local_messages_v1",
            "composite_historical_candidate_v1",
        }
        or (
            interpretation == "composite_historical_candidate_v1"
            and (
                summary.get("artifact_kind")
                != "official_composite_archive_version"
                or summary.get("historical_backfill_complete") is not True
                or summary.get("semantic_coverage_complete") is not False
                or not isinstance(
                    summary.get("official_materialization_id"), str
                )
                or not isinstance(
                    summary.get("official_materialization_manifest_sha256"),
                    str,
                )
                or not isinstance(
                    summary.get("pc_archive_version_id"), str
                )
                or not isinstance(
                    summary.get("pc_archive_manifest_sha256"), str
                )
            )
        )
    ):
        raise RealDiscoveryError(
            "semantic_summary_invalid",
            "WP-21 semantic summary binding 无效",
        )
    return root, manifest_sha256, summary


def semantic_archive_bindings(artifact: Path) -> dict[str, str]:
    root, manifest_sha256, summary = _read_summary(artifact)
    return {
        "archive_version_id": root.name,
        "archive_version_manifest_sha256": manifest_sha256,
        "authority_id": str(summary["authority_id"]),
        "authority_manifest_sha256": str(
            summary["authority_manifest_sha256"]
        ),
        "production_contract_id": str(
            summary["production_contract_id"]
        ),
        "neutral_archive_version_id": str(
            summary["neutral_archive_version_id"]
        ),
        "neutral_archive_version_manifest_sha256": str(
            summary["neutral_archive_version_manifest_sha256"]
        ),
    }


def verify_semantic_archive_version(
    artifact: Path,
    *,
    expected_manifest_sha256: str | None = None,
    authority_artifact: Path | None = None,
    contract_artifact: Path | None = None,
    neutral_archive_version: Path | None = None,
    authority_runtime_root: Path | None = None,
    archive_version_runtime_root: Path | None = None,
    local_scratch_root: Path | None = None,
    io_rate_limit_bps: int | None = DEFAULT_IO_RATE_LIMIT_BPS,
) -> dict[str, Any]:
    root, manifest_sha256, summary = _read_summary(
        artifact,
        expected_manifest_sha256=expected_manifest_sha256,
    )
    source_tuple = (
        authority_artifact,
        contract_artifact,
        neutral_archive_version,
        authority_runtime_root,
        archive_version_runtime_root,
    )
    if any(value is not None for value in source_tuple):
        if not all(value is not None for value in source_tuple):
            raise ValueError("all source verification paths are required")
        context = _load_context(
            Path(authority_artifact),
            Path(contract_artifact),
            expected_authority_manifest_sha256=str(
                summary["authority_manifest_sha256"]
            ),
            authority_runtime_root=Path(authority_runtime_root),
        )
        neutral = _read_neutral_binding(
            Path(neutral_archive_version),
            expected_manifest_sha256=str(
                summary["neutral_archive_version_manifest_sha256"]
            ),
            archive_version_runtime_root=Path(
                archive_version_runtime_root
            ),
        )
        expected_bindings = {
            "authority_id": context["authority"].name,
            "authority_manifest_sha256": context[
                "authority_manifest_sha256"
            ],
            "production_contract_id": context["contract"].name,
            "production_contract_manifest_sha256": context[
                "contract_manifest_sha256"
            ],
            **neutral,
        }
        for key in (
            "authority_id",
            "authority_manifest_sha256",
            "production_contract_id",
            "production_contract_manifest_sha256",
            "neutral_archive_version_id",
            "neutral_archive_version_manifest_sha256",
        ):
            if summary.get(key) != expected_bindings.get(key):
                raise RealDiscoveryError(
                    "semantic_source_binding_mismatch",
                    "WP-21 semantic 来源 binding 复核失败",
                )
    database_path = root / "query.sqlite"
    verifier_scratch: Path | None = None
    if local_scratch_root is None:
        verified_root, verified_manifest, _records = verified_artifact(root)
        if verified_root != root or verified_manifest != manifest_sha256:
            raise RealDiscoveryError(
                "semantic_artifact_verification_failed",
                "WP-21 semantic Archive Version Manifest 复核失败",
            )
    else:
        _root, _manifest, records = _control_only_artifact(
            root,
            expected_manifest_sha256=manifest_sha256,
            code="semantic_artifact_invalid",
            public_message="WP-21 semantic Archive Version 控制文件无效",
        )
        for name in (
            "query-contract.json",
            "semantic-evidence.json",
        ):
            read_manifest_bound_canonical_json(
                root / name,
                records[name],
                code="semantic_artifact_verification_failed",
                public_message="WP-21 semantic 公共 payload 复核失败",
            )
        scratch_parent = prepare_derived_root(
            local_scratch_root,
            forbidden_roots=(root,),
        )
        verifier_scratch = (
            scratch_parent / f"verify-{root.name}"
        )
        if os.path.lexists(verifier_scratch):
            raise RealDiscoveryError(
                "semantic_verifier_scratch_exists",
                "WP-21 semantic verifier scratch 已存在",
            )
        verifier_scratch.mkdir()
        database_path = verifier_scratch / "query.sqlite"
        _copy_manifest_payload(
            root,
            "query.sqlite",
            records["query.sqlite"],
            database_path,
            rate_limit_bps=io_rate_limit_bps,
        )
    database = sqlite3.connect(
        _sqlite_uri(database_path), uri=True
    )
    database.execute("PRAGMA query_only=ON")
    try:
        integrity = database.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0]
        foreign_keys = list(database.execute("PRAGMA foreign_key_check"))
        if integrity != "ok" or foreign_keys:
            raise RealDiscoveryError(
                "semantic_query_integrity_failed",
                "WP-21 semantic query SQLite 完整性失败",
            )
        evidence = _database_evidence(
            database,
            expected_message_count=int(summary["message_count"]),
            expected_message_scope_count=int(
                summary["message_scope_count"]
            ),
        )
    finally:
        database.close()
        if verifier_scratch is not None:
            shutil.rmtree(verifier_scratch)
    keys = set(evidence)
    if any(summary.get(key) != evidence[key] for key in keys):
        raise RealDiscoveryError(
            "semantic_verifier_mismatch",
            "WP-21 semantic 独立 verifier 重算不一致",
        )
    return {
        "artifact_kind": "semantic-archive-version",
        "artifact_id": root.name,
        "manifest_sha256": manifest_sha256,
        **evidence,
        "verifier_conclusion": "success",
        "active_version": False,
        "operation_id": summary["operation_id"],
    }


def cleanup_semantic_version_scratch(
    scratch_root: Path,
    *,
    operation_id: str,
) -> None:
    try:
        validate_token(operation_id, field="operation_id")
    except ValueError as exc:
        raise RealDiscoveryError(
            "semantic_scratch_unsafe",
            "WP-21 semantic scratch operation ID 无效",
        ) from exc
    root = resolve_safe_path(
        scratch_root,
        code="semantic_scratch_unsafe",
        public_message="WP-21 semantic scratch 路径不安全",
    )
    target = root / operation_id
    if not os.path.lexists(target):
        return
    resolved = resolve_safe_path(
        target,
        code="semantic_scratch_unsafe",
        public_message="WP-21 semantic scratch 路径不安全",
    )
    if resolved.parent != root:
        raise RealDiscoveryError(
            "semantic_scratch_unsafe",
            "WP-21 semantic scratch 边界无效",
        )
    try:
        shutil.rmtree(resolved)
    except OSError as exc:
        raise RealDiscoveryError(
            "semantic_scratch_cleanup_failed",
            "WP-21 semantic scratch 清理失败",
        ) from exc


def mark_semantic_version_verified(
    runtime_root: Path,
    *,
    artifact_id: str,
    manifest_sha256: str,
) -> None:
    runtime = Path(runtime_root)
    runtime.mkdir(parents=True, exist_ok=True)
    receipts = runtime / "verified"
    receipts.mkdir(exist_ok=True)
    write_json(
        receipts / f"{artifact_id}.json",
        {
            "schema_version": 1,
            "artifact_id": artifact_id,
            "manifest_sha256": manifest_sha256,
            "state": "verified",
            "verifier_conclusion": "success",
            "verifier_version": SEMANTIC_VERIFIER_VERSION,
            "verified_at": _now(),
        },
    )


def _verified_semantic_receipt(
    runtime_root: Path,
    *,
    artifact_id: str,
    manifest_sha256: str,
) -> None:
    path = Path(runtime_root) / "verified" / f"{artifact_id}.json"
    try:
        receipt = json.loads(path.read_bytes())
    except (OSError, json.JSONDecodeError) as exc:
        raise RealDiscoveryError(
            "semantic_version_not_verified",
            "WP-21 semantic Archive Version 未独立验证",
        ) from exc
    if (
        not isinstance(receipt, dict)
        or receipt.get("artifact_id") != artifact_id
        or receipt.get("manifest_sha256") != manifest_sha256
        or receipt.get("state") != "verified"
        or receipt.get("verifier_conclusion") != "success"
    ):
        raise RealDiscoveryError(
            "semantic_version_not_verified",
            "WP-21 semantic Archive Version verifier receipt 无效",
        )


def activate_semantic_archive_version(
    artifact: Path,
    *,
    runtime_root: Path,
    active_pointer: Path,
) -> dict[str, str]:
    root, manifest_sha256, _summary = _read_summary(artifact)
    _verified_semantic_receipt(
        runtime_root,
        artifact_id=root.name,
        manifest_sha256=manifest_sha256,
    )
    pointer = {
        "schema_version": 1,
        "archive_version_id": root.name,
        "archive_version_manifest_sha256": manifest_sha256,
        "semantic_contract": SEMANTIC_CONTRACT,
    }
    destination = Path(active_pointer)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".tmp")
    if os.path.lexists(temporary):
        temporary.unlink()
    write_json(temporary, pointer)
    os.replace(temporary, destination)
    return {
        "archive_version_id": root.name,
        "archive_version_manifest_sha256": manifest_sha256,
    }


def read_active_semantic_archive(
    archive_versions_root: Path,
    *,
    runtime_root: Path,
    active_pointer: Path,
) -> Path:
    try:
        raw = Path(active_pointer).read_bytes()
        pointer = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        raise RealDiscoveryError(
            "active_semantic_version_invalid",
            "WP-21 active Archive Version pointer 无效",
        ) from exc
    if (
        not isinstance(pointer, dict)
        or canonical_json(pointer) != raw
        or pointer.get("semantic_contract") != SEMANTIC_CONTRACT
        or not isinstance(pointer.get("archive_version_id"), str)
        or not isinstance(
            pointer.get("archive_version_manifest_sha256"), str
        )
    ):
        raise RealDiscoveryError(
            "active_semantic_version_invalid",
            "WP-21 active Archive Version pointer binding 无效",
        )
    artifact = Path(archive_versions_root) / pointer["archive_version_id"]
    root, manifest_sha256, _summary = _read_summary(
        artifact,
        expected_manifest_sha256=pointer[
            "archive_version_manifest_sha256"
        ],
    )
    _verified_semantic_receipt(
        runtime_root,
        artifact_id=root.name,
        manifest_sha256=manifest_sha256,
    )
    return root


def _query_database(
    artifact: Path,
    query_database_path: Path | None = None,
) -> sqlite3.Connection:
    root, _manifest_sha256, _summary = _read_summary(artifact)
    database_path = (
        root / "query.sqlite"
        if query_database_path is None
        else Path(query_database_path)
    )
    connection = sqlite3.connect(
        _sqlite_uri(database_path), uri=True
    )
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA query_only=ON")
    return connection


def run_semantic_query(
    artifact: Path,
    request: dict[str, Any],
    *,
    runtime_root: Path | None = None,
    query_database_path: Path | None = None,
) -> dict[str, Any]:
    if runtime_root is not None:
        root, manifest_sha256, _summary = _read_summary(artifact)
        _verified_semantic_receipt(
            runtime_root,
            artifact_id=root.name,
            manifest_sha256=manifest_sha256,
        )
    mode = request.get("mode")
    if mode not in PRIVATE_QUERY_MODES:
        raise RealDiscoveryError(
            "semantic_query_request_invalid",
            "WP-21 semantic query mode 无效",
        )
    limit = request.get("limit", 50)
    if not isinstance(limit, int) or not 1 <= limit <= 200:
        raise RealDiscoveryError(
            "semantic_query_request_invalid",
            "WP-21 semantic query limit 无效",
        )
    connection = _query_database(artifact, query_database_path)
    try:
        rows: list[sqlite3.Row]
        if mode == "search":
            text = request.get("query_text")
            if not isinstance(text, str) or len(text.strip()) < 3:
                raise RealDiscoveryError(
                    "semantic_query_request_invalid",
                    "WP-21 搜索词至少需要 3 个字符",
                )
            phrase = '"' + text.replace('"', '""') + '"'
            rows = list(
                connection.execute(
                    """
                    SELECT m.snapshot_local_message_id,m.conversation_id,
                           m.sent_at_unix,m.local_type,m.type_label,
                           m.sender_username,m.body,m.body_format,
                           m.direct_cas_ref_count,m.resource_match_count
                    FROM message_fts f JOIN messages m
                      ON m.message_seq=f.rowid
                    WHERE message_fts MATCH ?
                    ORDER BY rank,m.sent_at_unix,m.message_seq
                    LIMIT ?
                    """,
                    (phrase, limit),
                )
            )
        elif mode == "message":
            message_id = request.get("message_id")
            if not isinstance(message_id, str):
                raise RealDiscoveryError(
                    "semantic_query_request_invalid",
                    "WP-21 message ID 无效",
                )
            rows = list(
                connection.execute(
                    "SELECT * FROM messages "
                    "WHERE snapshot_local_message_id=?",
                    (message_id,),
                )
            )
        elif mode == "timeline":
            conversation_id = request.get("conversation_id")
            if not isinstance(conversation_id, str):
                raise RealDiscoveryError(
                    "semantic_query_request_invalid",
                    "WP-21 conversation ID 无效",
                )
            rows = list(
                connection.execute(
                    """
                    SELECT * FROM (
                        SELECT snapshot_local_message_id,conversation_id,
                               sent_at_unix,local_type,type_label,
                               sender_username,body,body_format,
                               direct_cas_ref_count,resource_match_count,
                               message_seq
                        FROM messages WHERE conversation_id=?
                        ORDER BY sent_at_unix DESC,message_seq DESC LIMIT ?
                    )
                    ORDER BY sent_at_unix,message_seq
                    """,
                    (conversation_id, limit),
                )
            )
        elif mode == "context":
            message_id = request.get("message_id")
            before = request.get("before", 10)
            after = request.get("after", 10)
            if (
                not isinstance(message_id, str)
                or not isinstance(before, int)
                or not isinstance(after, int)
                or not 0 <= before <= 100
                or not 0 <= after <= 100
            ):
                raise RealDiscoveryError(
                    "semantic_query_request_invalid",
                    "WP-21 context request 无效",
                )
            target = connection.execute(
                """
                SELECT conversation_id,message_seq,
                       COALESCE(sent_at_unix,create_time_raw,0)
                FROM messages WHERE snapshot_local_message_id=?
                """,
                (message_id,),
            ).fetchone()
            if target is None:
                rows = []
            else:
                previous = list(
                    connection.execute(
                        """
                        SELECT * FROM messages
                        WHERE conversation_id=? AND (
                            COALESCE(sent_at_unix,create_time_raw,0)<?
                            OR (
                                COALESCE(sent_at_unix,create_time_raw,0)=?
                                AND message_seq<?
                            )
                        )
                        ORDER BY COALESCE(sent_at_unix,create_time_raw,0)
                                 DESC,message_seq DESC LIMIT ?
                        """,
                        (
                            target[0],
                            target[2],
                            target[2],
                            target[1],
                            before,
                        ),
                    )
                )
                current = list(
                    connection.execute(
                        "SELECT * FROM messages WHERE message_seq=?",
                        (target[1],),
                    )
                )
                following = list(
                    connection.execute(
                        """
                        SELECT * FROM messages
                        WHERE conversation_id=? AND (
                            COALESCE(sent_at_unix,create_time_raw,0)>?
                            OR (
                                COALESCE(sent_at_unix,create_time_raw,0)=?
                                AND message_seq>?
                            )
                        )
                        ORDER BY COALESCE(sent_at_unix,create_time_raw,0),
                                 message_seq LIMIT ?
                        """,
                        (
                            target[0],
                            target[2],
                            target[2],
                            target[1],
                            after,
                        ),
                    )
                )
                rows = list(reversed(previous)) + current + following
        elif mode == "media":
            message_id = request.get("message_id")
            if not isinstance(message_id, str):
                raise RealDiscoveryError(
                    "semantic_query_request_invalid",
                    "WP-21 media request 无效",
                )
            rows = list(
                connection.execute(
                    """
                    SELECT 'cas' AS relation_kind,object_sha256,
                           object_size,ref_kind,NULL AS match_basis
                    FROM message_cas_refs
                    WHERE snapshot_local_message_id=?
                    UNION ALL
                    SELECT 'resource_metadata',NULL,NULL,NULL,match_basis
                    FROM message_resource_links
                    WHERE snapshot_local_message_id=?
                    ORDER BY relation_kind
                    """,
                    (message_id, message_id),
                )
            )
        else:
            rows = list(
                connection.execute(
                    """
                    SELECT conversation_id,username,session_match_status,
                           last_timestamp_unix,message_count
                    FROM conversations
                    ORDER BY last_timestamp_unix DESC,conversation_id
                    LIMIT ?
                    """,
                    (limit,),
                )
            )
        return {
            "schema_version": 1,
            "mode": mode,
            "result_count": len(rows),
            "results": [dict(row) for row in rows],
        }
    finally:
        connection.close()

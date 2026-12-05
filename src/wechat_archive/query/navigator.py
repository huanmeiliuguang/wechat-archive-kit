"""Read-only archive navigation over a verified semantic Archive Version."""

from __future__ import annotations

from contextlib import closing

import copy
import hashlib
import json
import os
import sqlite3
import stat
import uuid
import shutil
from functools import lru_cache
from pathlib import Path
from typing import Any

from wechat_archive.analysis.real_artifact import (
    RealDiscoveryError,
    canonical_json,
    write_json,
)
from wechat_archive.query.archive_version import (
    DEFAULT_IO_RATE_LIMIT_BPS,
    _copy_manifest_payload,
)
from wechat_archive.query.semantic_archive import (
    _query_database,
    _read_summary,
)


NAVIGATION_QUERY_MODES = {
    "browse",
    "calendar",
    "navigator_conversations",
    "overview",
}


def prepare_live_query_cache(artifact: Path, cache_root: Path, *, journal_path: Path, rate_limit_bps=DEFAULT_IO_RATE_LIMIT_BPS) -> Path:
    """Mutable, rebuildable preview separate from the exact verified query copy."""
    from wechat_archive.capture.incremental_worker import (
        sync_lock, open_observation_journal, replay_observations,
    )
    root, manifest, _summary = _read_summary(artifact)
    live_root = Path(cache_root) / "live-v2" / f"{root.name}-{manifest[:16]}"
    target = live_root / "query.sqlite"
    live_root.mkdir(parents=True, exist_ok=True)
    if target.is_file():
        try:
            with closing(sqlite3.connect(f"{target.resolve().as_uri()}?mode=ro", uri=True)) as conn:
                bindings = dict(conn.execute("SELECT key,value FROM live_projection_state"))
        except sqlite3.OperationalError as exc:
            if getattr(exc, "sqlite_errorname", "") != "SQLITE_READONLY_ROLLBACK":
                raise
            # An interrupted writer may leave a hot journal. Only this private,
            # rebuildable view can be recovered, under the shared writer lock.
            with sync_lock(journal_path.with_suffix(".lock")):
                with closing(sqlite3.connect(target)) as conn:
                    bindings = dict(conn.execute("SELECT key,value FROM live_projection_state"))
        if bindings.get("base_manifest") != manifest or bindings.get("journal_path") != str(journal_path.resolve()):
            raise RealDiscoveryError("live_cache_binding_invalid", "实时视图绑定不一致，需重新构建")
        # Readers do not acquire the writer lock. JIT/background sync replays pending rows.
        return target
    with sync_lock(journal_path.with_suffix(".lock")):
        if not target.exists():
            # Verify bytes during a single copy from the immutable artifact. No second
            # 14GB exact cache is needed merely to seed a mutable preview.
            record = _query_manifest_record(root)
            if shutil.disk_usage(live_root).free < int(record["size"]) + 2 * 1024**3:
                raise RealDiscoveryError("live_cache_space_insufficient", "实时视图初始化磁盘空间不足")
            staging = live_root / f"query-{uuid.uuid4().hex}.staging"
            try:
                _copy_manifest_payload(root, "query.sqlite", record, staging, rate_limit_bps=rate_limit_bps)
                with closing(sqlite3.connect(staging)) as conn, conn:
                    conn.execute("CREATE TABLE live_projection_state(key TEXT PRIMARY KEY,value TEXT)")
                    conn.execute("INSERT INTO live_projection_state VALUES('base_manifest',?)", (manifest,))
                    conn.execute("INSERT INTO live_projection_state VALUES('journal_path',?)", (str(journal_path.resolve()),))
                os.replace(staging, target)
            finally:
                staging.unlink(missing_ok=True)
        with closing(sqlite3.connect(f"{target.resolve().as_uri()}?mode=ro", uri=True)) as conn, conn:
            bindings = dict(conn.execute("SELECT key,value FROM live_projection_state"))
            if bindings.get("base_manifest") != manifest or bindings.get("journal_path") != str(journal_path.resolve()):
                raise RealDiscoveryError("live_cache_binding_invalid", "实时视图绑定不一致，需重新构建")
        journal = open_observation_journal(journal_path)
        try:
            replay_observations(journal, target)
        finally:
            journal.close()
    return target


@lru_cache(maxsize=8)
def _business_conversations(database_path: str) -> frozenset[str]:
    with closing(sqlite3.connect(f"{Path(database_path).resolve().as_uri()}?mode=ro", uri=True)) as conn, conn:
        table = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='live_business_conversations'"
        ).fetchone()
        if table:
            return frozenset(
                str(row[0])
                for row in conn.execute(
                    "SELECT conversation_id FROM live_business_conversations"
                )
            )
        # Compatibility path for immutable/synthetic query databases. The live
        # preview creates and maintains the side index below, so this path is
        # not used during normal UI startup.
        return frozenset(
            str(row[0])
            for row in conn.execute(
                "SELECT DISTINCT conversation_id FROM messages NOT INDEXED "
                "WHERE database_selector LIKE '%biz_message%'"
            )
        )


def business_conversation_index_ready(database: Path) -> bool:
    """Return whether the rebuildable live view has its business index."""
    with closing(
        sqlite3.connect(f"{database.resolve().as_uri()}?mode=ro", uri=True)
    ) as conn:
        try:
            row = conn.execute(
                "SELECT value FROM live_projection_state "
                "WHERE key='business_index_ready'"
            ).fetchone()
        except sqlite3.OperationalError:
            return False
        return bool(row and row[0] == "1")


def ensure_business_conversation_index(database: Path) -> None:
    """Build the one-time business-conversation side index for the live view."""
    with closing(sqlite3.connect(database, timeout=120)) as conn, conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS live_business_conversations("
            "conversation_id TEXT PRIMARY KEY)"
        )
        conn.execute(
            "INSERT OR IGNORE INTO live_business_conversations(conversation_id) "
            "SELECT DISTINCT conversation_id FROM messages NOT INDEXED "
            "WHERE database_selector LIKE '%biz_message%'"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS live_projection_state("
            "key TEXT PRIMARY KEY,value TEXT)"
        )
        conn.execute(
            "INSERT OR REPLACE INTO live_projection_state "
            "VALUES('business_index_ready','1')"
        )
    _business_conversations.cache_clear()


def classified_conversations(
    database: Path,
    identity_database: Path | None,
    request: dict,
    policy,
    *,
    allow_business_scan: bool = True,
) -> dict:
    from wechat_archive.capture.ignore_policy import classify_conversation, CATEGORY_LABELS
    from wechat_archive.query.identity_projection import lookup_names
    with closing(sqlite3.connect(f"{database.resolve().as_uri()}?mode=ro", uri=True)) as conn, conn:
        conn.row_factory = sqlite3.Row
        rows = [dict(row) for row in conn.execute("SELECT * FROM conversations")]
        # The live UI defers the one-time base scan until after first paint.
        # Incremental business rows are maintained in the side index directly.
        ready = business_conversation_index_ready(database)
        official = (
            _business_conversations(str(database))
            if ready or allow_business_scan
            else frozenset()
        )
    names = lookup_names(identity_database, [r.get("username") or "" for r in rows]) if identity_database else {}
    classified = []
    for row in rows:
        name = names.get(row.get("username"), {})
        row.update({k: name[k] for k in ("display_name", "subject_kind") if k in name})
        row["has_biz_messages"] = row["conversation_id"] in official
        classified.append(classify_conversation(row, policy))
    counts = {key: sum(r["category"] == key for r in classified) for key in CATEGORY_LABELS}
    counts.update(all=len(rows), focus=sum(r["in_focus"] for r in classified), blocked=sum(r["hidden"] for r in classified))
    mode = str(request.get("filter", "focus"))
    query = str(request.get("q", "")).strip().casefold()
    rows = [r for r in classified if (mode == "all" or mode == "focus" and r["in_focus"] or mode == "blocked" and r["hidden"] or mode in CATEGORY_LABELS and r["category"] == mode)]
    if query:
        rows = [r for r in rows if query in (str(r["display_name"]) + " " + str(r.get("username") or "")).casefold()]
    sort = str(request.get("sort", "recent"))
    rows.sort(key=lambda r: (-(int(r.get("message_count") or 0)) if sort == "messages" else (1 if sort == "oldest" else -1) * int(r.get("last_timestamp_unix") or 0), r["conversation_id"]))
    limit = max(1, min(100, int(request.get("limit", 50))))
    offset = max(0, int(request.get("offset", 0)))
    return dict(schema_version=1, mode="navigator_conversations", filter=mode,
                classification_pending=not ready, counts=counts,
                total_count=len(rows), result_count=len(rows[offset:offset+limit]), limit=limit, offset=offset,
                has_more=offset+limit<len(rows), results=rows[offset:offset+limit])
_TYPE_LABELS = {
    "direct_binary_reference",
    "resource_metadata_reference",
    "structured_content",
    "text",
    "unknown",
}
_MEDIA_STATES = {"with_resource", "without_resource"}
_BODY_STATES = {"nonempty", "empty"}
_SORT_ORDERS = {"newest", "oldest", "relevance"}
_CONVERSATION_SORTS = {"recent", "messages", "oldest"}
_MAX_OFFSET = 10_000_000
_SHORT_QUERY_MAX_RANGE_SECONDS = 366 * 24 * 60 * 60


def _fail(message: str) -> None:
    raise RealDiscoveryError(
        "navigator_query_request_invalid",
        message,
    )


def _optional_text(
    request: dict[str, Any],
    key: str,
    *,
    maximum: int,
) -> str | None:
    value = request.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        _fail(f"WP-21-R1 {key} 无效")
    value = value.strip()
    if not value:
        return None
    if len(value) > maximum or "\x00" in value:
        _fail(f"WP-21-R1 {key} 无效")
    return value


def _optional_integer(
    request: dict[str, Any],
    key: str,
    *,
    minimum: int,
    maximum: int,
) -> int | None:
    value = request.get(key)
    if value is None:
        return None
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not minimum <= value <= maximum
    ):
        _fail(f"WP-21-R1 {key} 无效")
    return value


def _limit_and_offset(request: dict[str, Any]) -> tuple[int, int]:
    limit = request.get("limit", 50)
    offset = request.get("offset", 0)
    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or not 1 <= limit <= 200
        or isinstance(offset, bool)
        or not isinstance(offset, int)
        or not 0 <= offset <= _MAX_OFFSET
    ):
        _fail("WP-21-R1 limit/offset 无效")
    return limit, offset


def _choice(
    request: dict[str, Any],
    key: str,
    allowed: set[str],
) -> str | None:
    value = _optional_text(request, key, maximum=64)
    if value is not None and value not in allowed:
        _fail(f"WP-21-R1 {key} 无效")
    return value


def _artifact_cache_key(artifact: Path) -> tuple[str, str]:
    root, manifest_sha256, _summary = _read_summary(artifact)
    return str(root), manifest_sha256


def _query_manifest_record(root: Path) -> dict[str, Any]:
    try:
        manifest = json.loads((root / "manifest.json").read_bytes())
        records = {
            record["path"]: record for record in manifest["files"]
        }
        record = records["query.sqlite"]
    except (KeyError, OSError, TypeError, json.JSONDecodeError) as exc:
        raise RealDiscoveryError(
            "navigator_cache_source_invalid",
            "WP-21-R1 query.sqlite Manifest 记录无效",
        ) from exc
    if (
        not isinstance(record, dict)
        or not isinstance(record.get("size"), int)
        or not isinstance(record.get("mtime_ns"), int)
        or not isinstance(record.get("sha256"), str)
    ):
        raise RealDiscoveryError(
            "navigator_cache_source_invalid",
            "WP-21-R1 query.sqlite Manifest 记录无效",
        )
    return record


def _validated_cache(
    destination: Path,
    *,
    expected_receipt: dict[str, Any],
) -> Path | None:
    if not destination.exists():
        return None
    query_path = destination / "query.sqlite"
    receipt_path = destination / "cache-receipt.json"
    complete_path = destination / "COMPLETE"
    try:
        receipt_bytes = receipt_path.read_bytes()
        receipt = json.loads(receipt_bytes)
        complete_bytes = complete_path.read_bytes()
        complete = json.loads(complete_bytes)
        query_stat = query_path.lstat()
        with query_path.open("rb") as stream:
            query_sha256 = hashlib.file_digest(
                stream,
                "sha256",
            ).hexdigest()
    except (OSError, TypeError, json.JSONDecodeError) as exc:
        raise RealDiscoveryError(
            "navigator_cache_invalid",
            "WP-21-R1 本地查询缓存无效",
        ) from exc
    if (
        canonical_json(receipt) != receipt_bytes
        or receipt != expected_receipt
        or canonical_json(complete) != complete_bytes
        or complete
        != {
            "schema_version": 1,
            "receipt_sha256": hashlib.sha256(receipt_bytes).hexdigest(),
        }
        or not stat.S_ISREG(query_stat.st_mode)
        or query_path.is_symlink()
        or query_stat.st_size != expected_receipt["query_database_bytes"]
        or query_stat.st_mtime_ns
        != expected_receipt["local_query_mtime_ns"]
        or query_sha256 != expected_receipt["query_database_sha256"]
    ):
        raise RealDiscoveryError(
            "navigator_cache_invalid",
            "WP-21-R1 本地查询缓存无效",
        )
    return query_path


def prepare_local_query_cache(
    artifact: Path,
    cache_root: Path,
    *,
    rate_limit_bps: int | None = DEFAULT_IO_RATE_LIMIT_BPS,
) -> Path:
    """Create or reuse an exact, rate-limited F-volume query copy."""
    root, manifest_sha256, summary = _read_summary(artifact)
    record = _query_manifest_record(root)
    destination = Path(cache_root) / (
        f"{root.name}-{manifest_sha256[:16]}"
    )
    receipt_base = {
        "schema_version": 1,
        "cache_kind": "exact_semantic_query_copy",
        "archive_version_id": summary["artifact_id"],
        "archive_version_manifest_sha256": manifest_sha256,
        "query_database_bytes": record["size"],
        "query_database_sha256": record["sha256"],
        "rate_limit_bps": rate_limit_bps,
    }
    if destination.exists():
        try:
            existing = json.loads(
                (destination / "cache-receipt.json").read_bytes()
            )
        except (OSError, json.JSONDecodeError) as exc:
            raise RealDiscoveryError(
                "navigator_cache_invalid",
                "WP-21-R1 本地查询缓存无效",
            ) from exc
        local_mtime = existing.get("local_query_mtime_ns")
        existing_rate_limit = existing.get("rate_limit_bps")
        if (
            not isinstance(local_mtime, int)
            or (
                existing_rate_limit is not None
                and (
                    isinstance(existing_rate_limit, bool)
                    or not isinstance(existing_rate_limit, int)
                    or existing_rate_limit <= 0
                )
            )
        ):
            raise RealDiscoveryError(
                "navigator_cache_invalid",
                "WP-21-R1 本地查询缓存无效",
            )
        return _validated_cache(
            destination,
            expected_receipt={
                **receipt_base,
                # 限速只描述创建过程，不影响缓存内容身份；提高后仍应复用
                # 已通过完整哈希验证的旧缓存。
                "rate_limit_bps": existing_rate_limit,
                "local_query_mtime_ns": local_mtime,
            },
        ) or destination / "query.sqlite"

    cache_root = Path(cache_root)
    cache_root.mkdir(parents=True, exist_ok=True)
    staging = cache_root / (
        f".{destination.name}.staging-{os.getpid()}-{uuid.uuid4().hex}"
    )
    staging.mkdir()
    query_path = staging / "query.sqlite"
    try:
        copied = _copy_manifest_payload(
            root,
            "query.sqlite",
            record,
            query_path,
            rate_limit_bps=rate_limit_bps,
        )
        receipt = {
            **receipt_base,
            "local_query_mtime_ns": copied["mtime_ns"],
        }
        receipt_bytes = write_json(
            staging / "cache-receipt.json",
            receipt,
        )
        write_json(
            staging / "COMPLETE",
            {
                "schema_version": 1,
                "receipt_sha256": hashlib.sha256(
                    receipt_bytes
                ).hexdigest(),
            },
        )
        os.replace(staging, destination)
    except (OSError, RealDiscoveryError) as exc:
        if isinstance(exc, RealDiscoveryError):
            raise
        raise RealDiscoveryError(
            "navigator_cache_publish_failed",
            "WP-21-R1 本地查询缓存发布失败",
        ) from exc
    return _validated_cache(
        destination,
        expected_receipt=receipt,
    ) or destination / "query.sqlite"


@lru_cache(maxsize=8)
def _cached_overview(
    artifact_path: str,
    _manifest_sha256: str,
    query_database_path: str,
    database_mtime_ns: int = 0,
) -> dict[str, Any]:
    artifact = Path(artifact_path)
    _root, manifest_sha256, summary = _read_summary(artifact)
    connection = _query_database(artifact, Path(query_database_path))
    try:
        bounds = connection.execute(
            """
            SELECT min(sent_at_unix),max(sent_at_unix),
                   count(DISTINCT CASE
                       WHEN sent_at_unix IS NOT NULL
                       THEN strftime(
                           '%Y-%m',sent_at_unix,'unixepoch','+8 hours'
                       )
                   END)
            FROM messages
            """
        ).fetchone()
        counts = connection.execute(
            """
            SELECT count(*),
                   count(DISTINCT conversation_id),
                   coalesce(sum(CASE WHEN body IS NOT NULL AND body <> '' THEN 1 ELSE 0 END), 0),
                   coalesce(sum(CASE WHEN body IS NULL OR body = '' THEN 1 ELSE 0 END), 0),
                   coalesce(sum(CASE WHEN direct_cas_ref_count>0 OR resource_match_count>0 THEN 1 ELSE 0 END), 0)
            FROM messages
            """
        ).fetchone()
        type_counts = {
            str(row[0]): int(row[1])
            for row in connection.execute(
                """
                SELECT type_label,count(*)
                FROM messages
                GROUP BY type_label
                ORDER BY type_label
                """
            )
        }
    finally:
        connection.close()
    return {
        "archive_version_id": summary["artifact_id"],
        "archive_version_manifest_sha256": manifest_sha256,
        "message_count": int(counts[0]) if counts and counts[0] else int(summary["message_count"]),
        "conversation_count": int(counts[1]) if counts and counts[1] else int(summary["conversation_count"]),
        "body_nonempty_count": int(counts[2]) if counts else int(summary["body_nonempty_count"]),
        "body_empty_count": int(counts[3]) if counts else int(summary["body_empty_count"]),
        "resource_linked_message_count": int(counts[4]) if counts else int(
            summary["resource_linked_message_count"]
        ),
        "direct_cas_linked_message_count": int(
            summary["direct_cas_linked_message_count"]
        ),
        "sender_unmapped_count": int(summary["sender_unmapped_count"]),
        "conversation_unmatched_count": int(
            summary["conversation_unmatched_count"]
        ),
        "first_timestamp_unix": bounds[0],
        "last_timestamp_unix": bounds[1],
        "active_month_count": int(bounds[2] or 0),
        "type_counts": type_counts,
        "media_payload_recovery_complete": bool(
            summary["media_payload_recovery_complete"]
        ),
    }


@lru_cache(maxsize=8)
def _cached_calendar(
    artifact_path: str,
    _manifest_sha256: str,
    query_database_path: str,
    database_mtime_ns: int = 0,
) -> list[dict[str, Any]]:
    connection = _query_database(
        Path(artifact_path),
        Path(query_database_path),
    )
    try:
        rows = connection.execute(
            """
            SELECT strftime(
                       '%Y-%m',sent_at_unix,'unixepoch','+8 hours'
                   ) AS month,
                   count(*) AS message_count,
                   count(DISTINCT conversation_id) AS conversation_count,
                   sum(
                       CASE WHEN direct_cas_ref_count>0
                                  OR resource_match_count>0
                            THEN 1 ELSE 0 END
                   ) AS resource_message_count
            FROM messages
            WHERE sent_at_unix IS NOT NULL
            GROUP BY month
            ORDER BY month DESC
            """
        )
        return [dict(row) for row in rows]
    finally:
        connection.close()


def _run_browse(
    artifact: Path,
    request: dict[str, Any],
    query_database_path: Path,
) -> dict[str, Any]:
    limit, offset = _limit_and_offset(request)
    query_text = _optional_text(request, "query_text", maximum=256)
    conversation_id = _optional_text(
        request, "conversation_id", maximum=128
    )
    sender_username = _optional_text(
        request, "sender_username", maximum=256
    )
    start_at = _optional_integer(
        request, "start_at", minimum=1, maximum=4_102_444_800
    )
    end_at = _optional_integer(
        request, "end_at", minimum=1, maximum=4_102_444_800
    )
    type_label = _choice(request, "type_label", _TYPE_LABELS)
    media_state = _choice(request, "media_state", _MEDIA_STATES)
    body_state = _choice(request, "body_state", _BODY_STATES)
    sort_order = _choice(request, "sort", _SORT_ORDERS) or (
        "relevance" if query_text and len(query_text) >= 3 else "newest"
    )
    if start_at is not None and end_at is not None and start_at >= end_at:
        _fail("WP-21-R1 时间范围无效")
    filters_present = any(
        value is not None
        for value in (
            query_text,
            conversation_id,
            sender_username,
            start_at,
            end_at,
            type_label,
            media_state,
            body_state,
        )
    )
    if not filters_present:
        _fail("WP-21-R1 browse 至少需要一个查询条件")
    if query_text is not None and len(query_text) < 3:
        bounded_time = (
            start_at is not None
            and end_at is not None
            and end_at - start_at <= _SHORT_QUERY_MAX_RANGE_SECONDS
        )
        if conversation_id is None and not bounded_time:
            _fail("WP-21-R1 一至二字搜索需要会话或一年内时间范围")

    uses_fts = query_text is not None and len(query_text) >= 3
    from_sql = (
        "FROM message_fts f JOIN messages m ON m.message_seq=f.rowid "
        "JOIN conversations c ON c.conversation_id=m.conversation_id"
        if uses_fts
        else (
            "FROM messages m JOIN conversations c "
            "ON c.conversation_id=m.conversation_id"
        )
    )
    conditions: list[str] = []
    parameters: list[Any] = []
    if uses_fts:
        conditions.append("message_fts MATCH ?")
        parameters.append('"' + query_text.replace('"', '""') + '"')
    elif query_text is not None:
        escaped = (
            query_text.replace("\\", "\\\\")
            .replace("%", "\\%")
            .replace("_", "\\_")
        )
        conditions.append("m.body LIKE ? ESCAPE '\\'")
        parameters.append(f"%{escaped}%")
    if conversation_id is not None:
        conditions.append("m.conversation_id=?")
        parameters.append(conversation_id)
    if sender_username is not None:
        conditions.append("m.sender_username=?")
        parameters.append(sender_username)
    if start_at is not None:
        conditions.append("m.sent_at_unix>=?")
        parameters.append(start_at)
    if end_at is not None:
        conditions.append("m.sent_at_unix<?")
        parameters.append(end_at)
    if type_label is not None:
        conditions.append("m.type_label=?")
        parameters.append(type_label)
    if media_state == "with_resource":
        conditions.append(
            "(m.direct_cas_ref_count>0 OR m.resource_match_count>0)"
        )
    elif media_state == "without_resource":
        conditions.append(
            "m.direct_cas_ref_count=0 AND m.resource_match_count=0"
        )
    if body_state == "nonempty":
        conditions.append("m.body IS NOT NULL AND m.body<>''")
    elif body_state == "empty":
        conditions.append("(m.body IS NULL OR m.body='')")
    where_sql = " WHERE " + " AND ".join(conditions)
    order_sql = {
        "newest": "m.sent_at_unix DESC,m.message_seq DESC",
        "oldest": "m.sent_at_unix,m.message_seq",
        "relevance": (
            "rank,m.sent_at_unix DESC,m.message_seq DESC"
            if uses_fts
            else "m.sent_at_unix DESC,m.message_seq DESC"
        ),
    }[sort_order]
    select_sql = f"""
        SELECT m.snapshot_local_message_id,m.conversation_id,
               c.username AS conversation_username,m.sent_at_unix,
               m.local_type,m.type_label,m.sender_username,m.body,
               m.body_format,m.direct_cas_ref_count,
               m.resource_match_count,m.message_seq
        {from_sql}
        {where_sql}
        ORDER BY {order_sql}
        LIMIT ? OFFSET ?
    """
    count_sql = f"SELECT count(*) {from_sql} {where_sql}"
    connection = _query_database(artifact, query_database_path)
    try:
        total_count = int(
            connection.execute(count_sql, parameters).fetchone()[0]
        )
        rows = list(
            connection.execute(
                select_sql,
                [*parameters, limit, offset],
            )
        )
    except sqlite3.DatabaseError as exc:
        raise RealDiscoveryError(
            "navigator_query_failed",
            "WP-21-R1 查询执行失败",
        ) from exc
    finally:
        connection.close()
    return {
        "schema_version": 1,
        "mode": "browse",
        "result_count": len(rows),
        "total_count": total_count,
        "offset": offset,
        "limit": limit,
        "has_more": offset + len(rows) < total_count,
        "results": [dict(row) for row in rows],
    }


def _run_conversations(
    artifact: Path,
    request: dict[str, Any],
    query_database_path: Path,
) -> dict[str, Any]:
    limit, offset = _limit_and_offset(request)
    sort_order = (
        _choice(request, "sort", _CONVERSATION_SORTS) or "recent"
    )
    order_sql = {
        "recent": "last_timestamp_unix DESC,conversation_id",
        "messages": "message_count DESC,last_timestamp_unix DESC,conversation_id",
        "oldest": "last_timestamp_unix,conversation_id",
    }[sort_order]
    connection = _query_database(artifact, query_database_path)
    try:
        total_count = int(
            connection.execute("SELECT count(*) FROM conversations").fetchone()[
                0
            ]
        )
        rows = list(
            connection.execute(
                f"""
                SELECT conversation_id,username,session_match_status,
                       last_timestamp_unix,message_count
                FROM conversations
                ORDER BY {order_sql}
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            )
        )
    finally:
        connection.close()
    return {
        "schema_version": 1,
        "mode": "navigator_conversations",
        "sort": sort_order,
        "result_count": len(rows),
        "total_count": total_count,
        "offset": offset,
        "limit": limit,
        "has_more": offset + len(rows) < total_count,
        "results": [dict(row) for row in rows],
    }


def run_navigation_query(
    artifact: Path,
    request: dict[str, Any],
    *,
    query_database_path: Path | None = None,
) -> dict[str, Any]:
    """Run a bounded, read-only product query over an immutable semantic version."""
    mode = request.get("mode")
    if mode not in NAVIGATION_QUERY_MODES:
        _fail("WP-21-R1 navigation mode 无效")
    root, _manifest_sha256, _summary = _read_summary(artifact)
    database_path = (
        root / "query.sqlite"
        if query_database_path is None
        else Path(query_database_path)
    )
    if mode == "browse":
        return _run_browse(artifact, request, database_path)
    if mode == "navigator_conversations":
        return _run_conversations(artifact, request, database_path)
    artifact_path, manifest_sha256 = _artifact_cache_key(artifact)
    database_key = str(database_path)
    database_mtime = (
        database_path.stat().st_mtime_ns if database_path.is_file() else 0
    )
    if mode == "overview":
        return {
            "schema_version": 1,
            "mode": "overview",
            **copy.deepcopy(
                _cached_overview(
                    artifact_path,
                    manifest_sha256,
                    database_key,
                    database_mtime_ns=database_mtime,
                )
            ),
        }
    rows = copy.deepcopy(
        _cached_calendar(
            artifact_path,
            manifest_sha256,
            database_key,
            database_mtime_ns=database_mtime,
        )
    )
    return {
        "schema_version": 1,
        "mode": "calendar",
        "result_count": len(rows),
        "results": rows,
    }

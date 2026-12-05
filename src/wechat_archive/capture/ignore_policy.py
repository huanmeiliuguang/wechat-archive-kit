"""Conversation ignore and filter policy for incremental synchronization and query pruning.

Supports ignoring official accounts, promotional/advertising group chats,
and keyword-based filtering without altering WeChat raw files or base backups.
"""

from __future__ import annotations

import json
import logging
import threading
import os
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Sequence

logger = logging.getLogger(__name__)

_PROJECT_ROOT = Path(__file__).resolve().parents[3]
_LEGACY_POLICY_PATH = _PROJECT_ROOT / "runtime" / "incremental-state" / "ignore_policy.json"
DEFAULT_IGNORE_POLICY_PATH = _PROJECT_ROOT / "data" / "preferences" / "conversations.json"
OFFICIAL_ACCOUNTS_CACHE_PATH = _LEGACY_POLICY_PATH.with_name("official_accounts.json")
_POLICY_LOCK = threading.RLock()


KNOWN_OFFICIAL_ACCOUNTS = {
    "weixin",
    "fmessage",
    "medianote",
    "floatbottle",
    "qmessage",
    "qqmail",
    "filehelper",
    "newsapp",
    "tmessage",
    "qqfriend",
    "mphelper",
    "notifymessage",
    "weixinguanhaozhushou",
    "caixinwang",
    "cmb4008205555",
    "youyiku811016",
    "bjcyjoycity",
    "jinsuiqqcard",
    "mcdonalds888",
    "qqwanggou001",
}

_OFFICIAL_ACCOUNTS_CACHE: set[str] | None = None


def get_official_accounts_set() -> set[str]:
    """Return the set of known and cached official account identifiers."""
    global _OFFICIAL_ACCOUNTS_CACHE
    if _OFFICIAL_ACCOUNTS_CACHE is not None:
        return _OFFICIAL_ACCOUNTS_CACHE

    accounts = set(KNOWN_OFFICIAL_ACCOUNTS)
    if OFFICIAL_ACCOUNTS_CACHE_PATH.is_file():
        try:
            data = json.loads(OFFICIAL_ACCOUNTS_CACHE_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("version") == 2:
                accounts.update(str(x).lower().strip() for x in data.get("accounts", []) if x)
        except Exception as exc:
            logger.debug("Failed reading official accounts cache: %s", exc)

    _OFFICIAL_ACCOUNTS_CACHE = accounts
    return _OFFICIAL_ACCOUNTS_CACHE


def refresh_official_accounts(query_db_path: Path | str, force: bool = False) -> set[str]:
    """Scan query database for official accounts (e.g. from biz_message) and cache them."""
    global _OFFICIAL_ACCOUNTS_CACHE

    db = Path(query_db_path)
    if not db.is_file():
        return get_official_accounts_set()

    import sqlite3
    found: set[str] = set()
    try:
        conn = sqlite3.connect(f"{db.resolve().as_uri()}?mode=ro", uri=True)
        try:
            rows = conn.execute("""
                SELECT DISTINCT c.username FROM conversations c JOIN messages m
                ON m.conversation_id=c.conversation_id
                WHERE m.database_selector LIKE '%biz_message%'
            """).fetchall()
            found.update(str(row[0]).lower() for row in rows if row[0] and not str(row[0]).endswith("@chatroom"))
        finally:
            conn.close()
    except Exception as exc:
        logger.warning("Error querying official accounts from %s: %s", query_db_path, exc)

    accounts = set(KNOWN_OFFICIAL_ACCOUNTS)
    accounts.update(found)
    self_accounts = os.environ.get("WECHAT_ARCHIVE_SELF_ACCOUNTS", "")
    for item in self_accounts.split(","):
        cleaned = item.strip().lower()
        if cleaned:
            accounts.discard(cleaned)

    try:
        OFFICIAL_ACCOUNTS_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        sorted_list = sorted(accounts)
        tmp = OFFICIAL_ACCOUNTS_CACHE_PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps({"version":2,"accounts":sorted_list}, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(OFFICIAL_ACCOUNTS_CACHE_PATH)
    except Exception as exc:
        logger.warning("Failed to write official accounts cache: %s", exc)

    _OFFICIAL_ACCOUNTS_CACHE = accounts
    return accounts


def is_official_account(conversation_id: str = "", username: str = "") -> bool:
    """Check if conversation_id or username belongs to an official or system service account."""
    all_official = get_official_accounts_set()
    for val in (conversation_id, username):
        if not val:
            continue
        v = str(val).lower().strip()
        if v.startswith("gh_"):
            return True
        if v in all_official:
            return True
        if "@app" in v or v.startswith("newsapp"):
            return True
    return False


@dataclass
class IgnorePolicyData:
    version: int = 1
    ignore_all_official: bool = False
    ignored_conversation_ids: list[str] = field(default_factory=list)
    ignored_keywords: list[str] = field(default_factory=list)
    category_overrides: dict[str, str] = field(default_factory=dict)
    promotion_keywords: list[str] = field(default_factory=lambda: list(_PROMOTION_WORDS))


class IgnorePolicy:
    """Thread-safe manager for conversation ignore rules."""

    def __init__(self, policy_file_path: Path | str | None = None) -> None:
        self.policy_file = Path(policy_file_path or DEFAULT_IGNORE_POLICY_PATH)
        self._lock = _POLICY_LOCK
        self._data = IgnorePolicyData()
        self.load()

    def load(self) -> None:
        with self._lock:
            source = self.policy_file
            if source == DEFAULT_IGNORE_POLICY_PATH and not source.is_file():
                source = _LEGACY_POLICY_PATH
            if not source.is_file():
                return
            try:
                raw = json.loads(source.read_text(encoding="utf-8"))
                self._data = IgnorePolicyData(
                    version=int(raw.get("version", 1)),
                    ignore_all_official=bool(raw.get("ignore_all_official", False)),
                    ignored_conversation_ids=list(raw.get("ignored_conversation_ids", [])),
                    ignored_keywords=list(raw.get("ignored_keywords", [])),
                    category_overrides=dict(raw.get("category_overrides", {})),
                    promotion_keywords=list(raw.get("promotion_keywords", _PROMOTION_WORDS)),
                )
            except Exception as exc:
                logger.warning("Failed to load ignore policy from %s: %s", self.policy_file, exc)

    def save(self) -> None:
        with self._lock:
            self.policy_file.parent.mkdir(parents=True, exist_ok=True)
            temp_path = self.policy_file.with_suffix(f".tmp.{uuid.uuid4().hex}")
            payload = asdict(self._data)
            try:
                with temp_path.open("w", encoding="utf-8") as stream:
                    stream.write(json.dumps(payload, indent=2, ensure_ascii=False))
                    stream.flush()
                    os.fsync(stream.fileno())
                temp_path.replace(self.policy_file)
            except Exception as exc:
                logger.error("Failed to save ignore policy to %s: %s", self.policy_file, exc)
                if temp_path.exists():
                    temp_path.unlink(missing_ok=True)
                raise

    def is_ignored(
        self,
        conversation_id: str,
        username: str = "",
        display_name: str = "",
    ) -> bool:
        """Check if a conversation should be ignored / skipped."""
        with self._lock:
            cid = str(conversation_id).strip()
            uname = str(username).strip()
            dname = str(display_name).strip()

            # 1. Exact conversation ID match
            if cid in self._data.ignored_conversation_ids:
                return True

            # 2. Official accounts / subscription accounts (gh_* or known public accounts)
            if self._data.ignore_all_official:
                if is_official_account(cid, uname):
                    return True

            # 3. Keyword matching in display_name or username
            if self._data.ignored_keywords:
                search_target = f"{dname} {uname}".lower()
                for kw in self._data.ignored_keywords:
                    if kw.lower() in search_target:
                        return True

            return False

    def add_ignored_conversation(self, conversation_id: str) -> None:
        with self._lock:
            cid = str(conversation_id).strip()
            if cid and cid not in self._data.ignored_conversation_ids:
                self._data.ignored_conversation_ids.append(cid)
        self.save()

    def remove_ignored_conversation(self, conversation_id: str) -> None:
        with self._lock:
            cid = str(conversation_id).strip()
            if cid in self._data.ignored_conversation_ids:
                self._data.ignored_conversation_ids.remove(cid)
        self.save()

    def set_ignore_all_official(self, value: bool) -> None:
        with self._lock:
            self._data.ignore_all_official = bool(value)
        self.save()

    def set_ignored_keywords(self, keywords: Sequence[str]) -> None:
        with self._lock:
            self._data.ignored_keywords = [str(k).strip() for k in keywords if str(k).strip()]
        self.save()

    def as_dict(self) -> dict[str, Any]:
        with self._lock:
            return asdict(self._data)

    def set_promotion_keywords(self, keywords: Sequence[str]) -> None:
        if len(keywords) > 50 or any(len(str(k)) > 40 for k in keywords):
            raise ValueError("too_many_or_long_keywords")
        with self._lock:
            self.load()
            self._data.promotion_keywords = list(dict.fromkeys(str(k).strip() for k in keywords if str(k).strip()))
            self.save()

    def set_category(self, conversation_id: str, category: str) -> None:
        if not conversation_id or category not in {*CATEGORY_LABELS, "auto"}:
            raise ValueError("invalid_conversation_category")
        with self._lock:
            self.load()
            if category == "auto":
                self._data.category_overrides.pop(conversation_id, None)
            else:
                self._data.category_overrides[conversation_id] = category
            self.save()


CATEGORY_LABELS = {
    "direct": "联系人", "group": "普通群聊", "official": "公众号 / 订阅内容",
    "promotion": "广告 / 优惠群", "service": "系统与服务", "unknown": "待分类",
}
_SERVICE_ACCOUNTS = {"filehelper", "fmessage", "weixin", "qqmail", "mphelper", "notifymessage"}
_PROMOTION_WORDS = ("福利群", "优惠群", "折扣", "秒杀", "返利", "领券", "优惠券", "团购", "内购", "薅羊毛", "会员专属福利", "促销", "特价", "拼单", "拼团", "返现", "优惠", "红包群", "福利购", "特卖", "清仓", "好物推荐", "购物群", "代购群")


def classify_conversation(row: dict[str, Any], policy: IgnorePolicy) -> dict[str, Any]:
    """Explainable display-only classification; never a capture exclusion rule."""
    cid = str(row.get("conversation_id") or "")
    username = str(row.get("username") or "")
    name = str(row.get("display_name") or username or cid)
    data = policy.as_dict()
    override = data["category_overrides"].get(cid)
    reason = "来源身份未能确定"
    candidate = False
    if override in CATEGORY_LABELS:
        category, reason = override, "你手动设置的分类"
    elif username.lower() in _SERVICE_ACCOUNTS:
        category, reason = "service", "已知系统或服务账号"
    elif username.endswith("@chatroom") or row.get("subject_kind") == "room":
        word = next((word for word in data["promotion_keywords"] if word and word.casefold() in name.casefold()), None)
        category = "promotion" if word else "group"
        reason = f"群名包含“{word}”，建议复核" if word else "微信群聊身份"
        candidate = bool(word)
    elif row.get("has_biz_messages") or is_official_account(cid, username):
        category, reason = "official", "公众号标识或订阅消息来源"
    elif username:
        category, reason = "direct", "联系人身份"
    else:
        category = "unknown"
    hidden = policy.is_ignored(cid, username, name)
    return {
        **row, "display_name": name, "category": category,
        "category_label": CATEGORY_LABELS[category], "category_reason": reason,
        "category_candidate": candidate, "category_manual": bool(override),
        "hidden": hidden,
        "in_focus": not hidden and category in {"direct", "group", "unknown"},
    }


def prune_conversation_from_db(
    query_db_path: Path | str,
    conversation_id: str,
) -> dict[str, int]:
    """Prune all data for conversation_id from the query projection SQLite database."""
    import sqlite3

    db_path = Path(query_db_path)
    if not db_path.is_file():
        return {"deleted_messages": 0, "deleted_conversations": 0}

    conn = sqlite3.connect(db_path)
    try:
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM messages WHERE conversation_id = ?", (conversation_id,))
        row = cur.fetchone()
        msg_count = row[0] if row else 0

        # Delete dependent references
        cur.execute(
            "DELETE FROM message_cas_refs WHERE snapshot_local_message_id IN (SELECT snapshot_local_message_id FROM messages WHERE conversation_id = ?)",
            (conversation_id,),
        )
        cur.execute(
            "DELETE FROM message_resource_links WHERE snapshot_local_message_id IN (SELECT snapshot_local_message_id FROM messages WHERE conversation_id = ?)",
            (conversation_id,),
        )
        cur.execute(
            "DELETE FROM official_preferred_media WHERE snapshot_local_message_id IN (SELECT snapshot_local_message_id FROM messages WHERE conversation_id = ?)",
            (conversation_id,),
        )
        # Delete FTS index
        cur.execute(
            "DELETE FROM message_fts WHERE rowid IN (SELECT message_seq FROM messages WHERE conversation_id = ?)",
            (conversation_id,),
        )
        # Delete messages and conversation
        cur.execute("DELETE FROM messages WHERE conversation_id = ?", (conversation_id,))
        cur.execute("DELETE FROM conversations WHERE conversation_id = ?", (conversation_id,))
        deleted_convs = cur.rowcount
        conn.commit()
        return {
            "deleted_messages": msg_count,
            "deleted_conversations": deleted_convs,
        }
    finally:
        conn.close()

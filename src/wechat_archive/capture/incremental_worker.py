"""Incremental sync worker triggered by WAL mtime change detection.

Copies changed shards into private scratch space and records observations
before updating the rebuildable query view. Native IDs are not sync cursors.
"""

from __future__ import annotations

from contextlib import closing

import base64
from contextlib import contextmanager
import uuid
import hashlib
import json
import logging
import os
import shutil
import sqlite3
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from wechat_archive.capture.ignore_policy import IgnorePolicy

try:
    from sqlcipher3 import dbapi2 as sqlcipher
except ImportError:
    sqlcipher = None

logger = logging.getLogger(__name__)

DEFAULT_STATE_DIR = Path(__file__).resolve().parents[3] / "runtime" / "incremental-state"
DEFAULT_SCRATCH_DIR = Path(__file__).resolve().parents[3] / "runtime" / "scratch" / "incremental-sync"


def _sqlite_uri(path: Path | str, readonly: bool = True) -> str:
    resolved = Path(path).resolve()
    mode = "ro" if readonly else "rwc"
    return f"{resolved.as_uri()}?mode={mode}"


@dataclass
class DatabaseWatermark:
    last_local_id: int = 0
    last_create_time: int = 0
    message_count: int = 0
    table_watermarks: dict[str, int] = field(default_factory=dict)


@dataclass
class AccountWatermark:
    account_id: str
    last_mtime_ns: int = 0
    last_sync_time_unix: int = 0
    databases: dict[str, DatabaseWatermark] = field(default_factory=dict)


class WatermarkStore:
    """Thread-safe persistent store for incremental synchronization watermarks."""

    def __init__(self, state_file_path: Path | str) -> None:
        self.state_file = Path(state_file_path)
        self._lock = threading.Lock()
        self._accounts: dict[str, AccountWatermark] = {}
        self.load()

    def load(self) -> None:
        with self._lock:
            if not self.state_file.is_file():
                return
            try:
                data = json.loads(self.state_file.read_text(encoding="utf-8"))
                for acc_id, acc_data in data.get("accounts", {}).items():
                    dbs = {}
                    for db_name, db_info in acc_data.get("databases", {}).items():
                        dbs[db_name] = DatabaseWatermark(
                            last_local_id=int(db_info.get("last_local_id", 0)),
                            last_create_time=int(db_info.get("last_create_time", 0)),
                            message_count=int(db_info.get("message_count", 0)),
                            table_watermarks={
                                str(k): int(v)
                                for k, v in db_info.get("table_watermarks", {}).items()
                            },
                        )
                    self._accounts[acc_id] = AccountWatermark(
                        account_id=acc_id,
                        last_mtime_ns=int(acc_data.get("last_mtime_ns", 0)),
                        last_sync_time_unix=int(acc_data.get("last_sync_time_unix", 0)),
                        databases=dbs,
                    )
            except Exception as exc:
                logger.warning("Failed to load watermark state from %s: %s", self.state_file, exc)

    def save(self) -> None:
        with self._lock:
            self.state_file.parent.mkdir(parents=True, exist_ok=True)
            temp_path = self.state_file.with_suffix(".tmp")
            payload = {
                "version": 1,
                "updated_at_unix": int(time.time()),
                "accounts": {
                    acc_id: {
                        "account_id": acc.account_id,
                        "last_mtime_ns": acc.last_mtime_ns,
                        "last_sync_time_unix": acc.last_sync_time_unix,
                        "databases": {
                            db_name: asdict(db_wm)
                            for db_name, db_wm in acc.databases.items()
                        },
                    }
                    for acc_id, acc in self._accounts.items()
                },
            }
            try:
                temp_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
                temp_path.replace(self.state_file)
            except Exception as exc:
                logger.error("Failed to save watermark state to %s: %s", self.state_file, exc)
                if temp_path.exists():
                    temp_path.unlink(missing_ok=True)

    def get_account_watermark(self, account_id: str) -> AccountWatermark:
        with self._lock:
            if account_id not in self._accounts:
                self._accounts[account_id] = AccountWatermark(account_id=account_id)
            return self._accounts[account_id]

    def get_database_watermark(self, account_id: str, db_name: str) -> DatabaseWatermark | None:
        with self._lock:
            acc = self._accounts.get(account_id)
            if not acc:
                return None
            return acc.databases.get(db_name)

    def get_last_local_id(self, account_id: str, db_name: str) -> int:
        with self._lock:
            acc = self._accounts.get(account_id)
            if not acc:
                return 0
            db_wm = acc.databases.get(db_name)
            return db_wm.last_local_id if db_wm else 0

    def update_database_watermark(
        self,
        account_id: str,
        db_name: str,
        *,
        last_local_id: int,
        last_create_time: int,
        added_count: int = 0,
        mtime_ns: int = 0,
        table_watermarks: dict[str, int] | None = None,
        force: bool = False,
    ) -> None:
        with self._lock:
            if account_id not in self._accounts:
                self._accounts[account_id] = AccountWatermark(account_id=account_id)
            acc = self._accounts[account_id]
            if mtime_ns > acc.last_mtime_ns or force:
                acc.last_mtime_ns = mtime_ns
            acc.last_sync_time_unix = int(time.time())

            if db_name not in acc.databases:
                acc.databases[db_name] = DatabaseWatermark()
            db_wm = acc.databases[db_name]
            if force or last_local_id > db_wm.last_local_id:
                db_wm.last_local_id = last_local_id
            if force or last_create_time > db_wm.last_create_time:
                db_wm.last_create_time = last_create_time
            if table_watermarks:
                db_wm.table_watermarks.update(table_watermarks)
            if force and added_count == 0:
                pass
            else:
                db_wm.message_count += added_count

    def as_dict(self) -> dict[str, Any]:
        with self._lock:
            return {
                acc_id: {
                    "last_mtime_ns": acc.last_mtime_ns,
                    "last_sync_time_unix": acc.last_sync_time_unix,
                    "databases": {
                        db_name: asdict(db_wm)
                        for db_name, db_wm in acc.databases.items()
                    },
                }
                for acc_id, acc in self._accounts.items()
            }


def copy_db_triplet_safe(
    source_target_file: Path | str,
    destination_dir: Path | str,
    *,
    max_retries: int = 2,
    retry_delay: float = 0.01,
) -> Path | None:
    """Safely copy the (.db, .db-wal, .db-shm) triplet to a private scratch directory.

    Zero-interference: uses read-only shared access. Does not lock or alter live files.
    """
    target = Path(source_target_file)
    dst_dir = Path(destination_dir)
    dst_dir.mkdir(parents=True, exist_ok=True)

    # Determine base .db name regardless of whether caller passed .db or .db-wal
    filename = target.name
    if filename.lower().endswith(".db-wal"):
        base_name = filename[:-4]
    elif filename.lower().endswith(".db-shm"):
        base_name = filename[:-4]
    elif filename.lower().endswith(".db"):
        base_name = filename
    else:
        base_name = filename

    sources = [target.parent / f"{base_name}{ext}" for ext in ("", "-wal")]
    def meta(f):
        st = f.stat() if f.is_file() else None
        return (st.st_size, st.st_mtime_ns, st.st_ino) if st else None
    def digest_prefix(path, size):
        result = hashlib.sha256()
        with path.open("rb") as stream:
            remaining = size
            while remaining:
                block = stream.read(min(1024 * 1024, remaining))
                if not block:
                    raise OSError("source_truncated")
                result.update(block)
                remaining -= len(block)
        return result.digest()
    for attempt in range(max_retries + 1):
        try:
            before = [meta(f) for f in sources]
            started = time.monotonic()
            copied = 0
            for source, info in zip(sources, before):
                dest = dst_dir / source.name
                if info is None:
                    dest.unlink(missing_ok=True)
                    continue
                # Capture an exact bounded WAL prefix. Append-only WAL growth is safe;
                # checkpoint/reset is rejected by base identity and prefix verification.
                with source.open("rb") as inp, dest.open("wb") as out:
                    remaining = info[0]
                    while remaining:
                        block = inp.read(min(1024 * 1024, remaining))
                        if not block:
                            raise OSError("source_truncated")
                        out.write(block)
                        copied += len(block)
                        remaining -= len(block)
                        delay = copied / (32 * 1024 * 1024) - (time.monotonic() - started)
                        if delay > 0:
                            time.sleep(delay)
            if meta(sources[0]) != before[0]:
                raise OSError("source_checkpointed")
            for source, info in zip(sources, before):
                if info is None:
                    if source.exists():
                        raise OSError("source_wal_created")
                elif digest_prefix(source, info[0]) != digest_prefix(dst_dir / source.name, info[0]):
                    raise OSError("source_copy_mismatch")
            if meta(sources[0]) != before[0]:
                raise OSError("source_checkpointed")
            # SHM is a mutable index, rebuilt by SQLite only in this private directory.
            shm = target.parent / (base_name + "-shm")
            private_shm = dst_dir / shm.name
            if shm.is_file():
                shutil.copy2(shm, private_shm)
            else:
                private_shm.unlink(missing_ok=True)
            return dst_dir / base_name if before[0] is not None else None
        except OSError:
            if attempt < max_retries:
                time.sleep(retry_delay)
    raise RuntimeError("source_unstable_or_unreadable")


def _open_scratch_db(
    scratch_db_path: Path,
    key_material: bytes | None = None,
) -> tuple[Any, bool]:
    """Open scratch database either as SQLCipher (if encrypted/key provided) or standard sqlite3."""
    with scratch_db_path.open("rb") as source:
        plaintext = source.read(16) == b"SQLite format 3\x00"
    if not plaintext:
        if key_material is None or sqlcipher is None:
            raise RuntimeError("source_key_unavailable")
        try:
            from wechat_archive.experiments.pc_local_key import (
                derive_v4_page_keys,
                validate_v4_page1_hmac,
                _read_stable_page,
            )

            page = _read_stable_page(scratch_db_path)
            if validate_v4_page1_hmac(page.value, key_material):
                salt = bytes(page.value[:16])
                enc_key, _ = derive_v4_page_keys(key_material, salt)
                raw_hex = (enc_key + salt).hex()

                conn = sqlcipher.connect(f"file:{scratch_db_path.as_posix()}?mode=ro", uri=True)
                conn.execute(f"PRAGMA key = \"x'{raw_hex}'\"")
                conn.row_factory = sqlcipher.Row
                conn.text_factory = bytes
                return conn, True
            raise RuntimeError("source_key_mismatch")
        except Exception as exc:
            if isinstance(exc, RuntimeError):
                raise
            raise RuntimeError("source_cipher_open_failed") from exc

    uri = _sqlite_uri(scratch_db_path, readonly=True)
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only=ON")
    return conn, False


def extract_incremental_rows(
    scratch_db_path: Path | str,
    last_local_id: int = 0,
    *,
    key_material: bytes | None = None,
    table_watermarks: dict[str, int] | None = None,
    conv_timestamps: dict[str, int] | None = None,
    ignore_policy: IgnorePolicy | None = None,
) -> list[dict[str, Any]]:
    """Extract rows with local_id > last_local_id from isolated scratch database copy."""
    db_path = Path(scratch_db_path)
    if not db_path.is_file():
        return []

    try:
        conn, is_encrypted = _open_scratch_db(db_path, key_material=key_material)
        try:
            # Check for standard single message table first (mock / test fixtures)
            table_row = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('message', 'messages')"
            ).fetchone()

            if table_row:
                table_name = table_row[0]
                cols_info = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
                col_names = {c["name"].lower(): c["name"] for c in cols_info}

                id_col = col_names.get("local_id") or col_names.get("id") or col_names.get("localid") or "rowid"
                server_id_col = col_names.get("server_id") or col_names.get("serverid") or col_names.get("msgsvrid")
                type_col = col_names.get("local_type") or col_names.get("type")
                time_col = col_names.get("create_time") or col_names.get("createtime") or col_names.get("sent_at_unix")
                sender_col = col_names.get("sender_username") or col_names.get("sender") or col_names.get("talker")
                body_col = col_names.get("body") or col_names.get("content") or col_names.get("message_content")
                conv_col = col_names.get("conversation_id") or col_names.get("talker") or col_names.get("chat_username")

                effective_last_id = (
                    table_watermarks.get(table_name, last_local_id)
                    if table_watermarks is not None
                    else last_local_id
                )
                query = f'SELECT rowid AS __rowid__, * FROM "{table_name}" WHERE "{id_col}" > ? ORDER BY "{id_col}" ASC'
                rows = conn.execute(query, (effective_last_id,)).fetchall()

                results: list[dict[str, Any]] = []
                for r in rows:
                    l_id = int(r["__rowid__"] if id_col == "rowid" else r[id_col])
                    s_id = int(r[server_id_col]) if server_id_col and r[server_id_col] is not None else 0
                    l_type = int(r[type_col]) if type_col and r[type_col] is not None else 1
                    c_time = int(r[time_col]) if time_col and r[time_col] is not None else 0
                    sender_val = r[sender_col] if sender_col else None
                    body_val = r[body_col] if body_col else None
                    conv_val = r[conv_col] if conv_col else None

                    sender = sender_val.decode("utf-8", errors="replace") if isinstance(sender_val, bytes) else (str(sender_val) if sender_val is not None else "")
                    body = body_val.decode("utf-8", errors="replace") if isinstance(body_val, bytes) else (str(body_val) if body_val is not None else "")
                    conv = conv_val.decode("utf-8", errors="replace") if isinstance(conv_val, bytes) else (str(conv_val) if conv_val is not None else sender or "unknown")

                    results.append({
                        "local_id": l_id,
                        "server_id": s_id,
                        "local_type": l_type,
                        "create_time": c_time,
                        "sender_username": sender,
                        "sender_id_raw": None,
                        "body": body,
                        "conversation_id": conv,
                    })
                if results and table_watermarks is not None:
                    table_watermarks[table_name] = max(r["local_id"] for r in results)
                return results

            # Check for WeChat 4.x WCDB Msg_{hash} tables and Name2Id table
            name2id: dict[int, str] = {}
            has_name2id = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='Name2Id'"
            ).fetchone()
            if has_name2id:
                try:
                    for row in conn.execute("SELECT rowid, user_name FROM Name2Id").fetchall():
                        u_name = row[1]
                        if isinstance(u_name, bytes):
                            u_name = u_name.decode("utf-8", errors="replace")
                        name2id[int(row[0])] = str(u_name)
                except Exception as exc:
                    logger.debug("Failed to read Name2Id: %s", exc)

            hash_to_username: dict[str, str] = {
                hashlib.md5(uname.encode("utf-8")).hexdigest(): uname
                for uname in name2id.values()
            }

            msg_tables: list[str] = []
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg_%'"
            ).fetchall():
                t_val = r[0]
                t_str = t_val.decode("utf-8", errors="replace") if isinstance(t_val, bytes) else str(t_val)
                if not __import__("re").fullmatch(r"Msg_[0-9a-fA-F]{32}", t_str):
                    raise ValueError("unsupported_message_table")
                msg_tables.append(t_str)

            if not msg_tables:
                raise ValueError("unsupported_message_schema")

            extracted: list[dict[str, Any]] = []
            for t_name in msg_tables:
                table_hash = t_name[4:]  # strip 'Msg_'
                matched_username = hash_to_username.get(table_hash, table_hash)
                is_chatroom = matched_username.endswith("@chatroom")

                t_last_id = (
                    table_watermarks.get(t_name)
                    if table_watermarks is not None
                    else None
                )
                if t_last_id is not None:
                    t_max = conn.execute(
                        f"SELECT max(local_id) FROM {t_name}"
                    ).fetchone()[0]
                    if t_max is None or int(t_max) <= t_last_id:
                        continue
                    t_rows = conn.execute(
                        f"SELECT local_id, server_id, local_type, create_time, real_sender_id, message_content "
                        f"FROM {t_name} WHERE local_id > ? ORDER BY local_id ASC",
                        (t_last_id,),
                    ).fetchall()
                elif conv_timestamps is not None:
                    conv_cutoff = conv_timestamps.get(table_hash, 0)
                    t_max_row = conn.execute(
                        f"SELECT max(local_id), max(create_time) FROM {t_name}"
                    ).fetchone()
                    t_max_lid, t_max_time = t_max_row[0], t_max_row[1]
                    if t_max_lid is None:
                        continue
                    if table_watermarks is not None:
                        table_watermarks[t_name] = int(t_max_lid)
                    if t_max_time and t_max_time > conv_cutoff:
                        t_rows = conn.execute(
                            f"SELECT local_id, server_id, local_type, create_time, real_sender_id, message_content "
                            f"FROM {t_name} WHERE create_time > ? ORDER BY local_id ASC",
                            (conv_cutoff,),
                        ).fetchall()
                    else:
                        t_rows = []
                else:
                    t_max = conn.execute(
                        f"SELECT max(local_id) FROM {t_name}"
                    ).fetchone()[0]
                    if t_max is None or int(t_max) <= last_local_id:
                        continue
                    t_rows = conn.execute(
                        f"SELECT local_id, server_id, local_type, create_time, real_sender_id, message_content "
                        f"FROM {t_name} WHERE local_id > ? ORDER BY local_id ASC",
                        (last_local_id,),
                    ).fetchall()

                if t_rows and table_watermarks is not None:
                    table_watermarks[t_name] = max(int(r[0]) for r in t_rows)

                for r in t_rows:
                    l_id = int(r[0])
                    s_id = int(r[1]) if r[1] is not None else 0
                    l_type = int(r[2]) if r[2] is not None else 1
                    c_time = int(r[3]) if r[3] is not None else 0
                    real_s_id = int(r[4]) if r[4] is not None else None
                    raw_content = r[5]

                    # Resolve sender
                    sender_name = name2id.get(real_s_id, "") if real_s_id else ""

                    # Decode message content text
                    body: str | None = None
                    if isinstance(raw_content, bytes):
                        try:
                            body = raw_content.decode("utf-8")
                        except UnicodeDecodeError:
                            body = None
                    elif isinstance(raw_content, str):
                        body = raw_content

                    # If sender_name not resolved from real_sender_id in chatroom, parse from body prefix "{wxid}:\n"
                    if is_chatroom and body and ":\n" in body[:100]:
                        parts = body.split(":\n", 1)
                        if not sender_name:
                            sender_name = parts[0]

                    extracted.append({
                        "local_id": l_id,
                        "server_id": s_id,
                        "local_type": l_type,
                        "create_time": c_time,
                        "sender_username": sender_name,
                        "sender_id_raw": real_s_id,
                        "body": body,
                        "raw_content_b64": base64.b64encode(raw_content).decode("ascii") if isinstance(raw_content, bytes) else None,
                        "conversation_id": table_hash,
                        "conversation_username": matched_username,
                    })

            extracted.sort(key=lambda x: x["local_id"])
            return extracted
        finally:
            conn.close()
    except Exception as exc:
        raise RuntimeError("incremental_extract_failed") from exc


def observation_id(account_id: str, db_selector: str, row: Mapping[str, Any]) -> str:
    # An observed value, not a cross-snapshot stable Message ID. Edits are retained.
    payload = json.dumps([account_id, db_selector, dict(row)], ensure_ascii=False, sort_keys=True)
    return "live_" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def triplet_metadata(path: Path) -> str:
    result = []
    for suffix in ("", "-wal", "-shm"):
        f = path.with_name(path.name + suffix)
        st = f.stat() if f.is_file() else None
        result.append([suffix, st.st_size, st.st_mtime_ns] if st else [suffix, None, None])
    return json.dumps(result)


@contextmanager
def sync_lock(path: Path):
    """One writer across processes and UI threads; OS releases the lock on crash."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as stream:
        if stream.seek(0, 2) == 0:
            stream.write(b"0")
            stream.flush()
        stream.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise RuntimeError("sync_busy") from exc
        try:
            yield
        finally:
            stream.seek(0)
            if os.name == "nt":
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


def open_observation_journal(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA synchronous=FULL")
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS observations(
            seq INTEGER PRIMARY KEY, observation_id TEXT UNIQUE NOT NULL,
            account_id TEXT NOT NULL, db_selector TEXT NOT NULL, payload TEXT NOT NULL,
            source_hash TEXT NOT NULL, observed_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS sources(source_id TEXT PRIMARY KEY,fingerprint TEXT,observed_at INTEGER);
        CREATE TABLE IF NOT EXISTS sync_status(account_id TEXT PRIMARY KEY,status TEXT,checked_at INTEGER,details TEXT);
        CREATE TABLE IF NOT EXISTS journal_metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
    """)
    with conn:
        conn.execute("INSERT OR IGNORE INTO journal_metadata VALUES('identity',?)", (uuid.uuid4().hex,))
    return conn


def replay_observations(journal: sqlite3.Connection, target: Path) -> int:
    identity = journal.execute("SELECT value FROM journal_metadata WHERE key='identity'").fetchone()[0]
    maximum = journal.execute("SELECT coalesce(max(seq),0) FROM observations").fetchone()[0]
    with closing(sqlite3.connect(target, timeout=30)) as conn, conn:
        conn.execute("CREATE TABLE IF NOT EXISTS live_projection_state(key TEXT PRIMARY KEY,value TEXT)")
        row = conn.execute("SELECT value FROM live_projection_state WHERE key='journal_seq'").fetchone()
        last = int(row[0]) if row else 0
        previous = conn.execute("SELECT value FROM live_projection_state WHERE key='journal_identity'").fetchone()
        if (previous and previous[0] != identity) or last > maximum:
            raise RuntimeError("observation_journal_replaced_or_truncated")
        conn.execute("INSERT OR IGNORE INTO live_projection_state VALUES('journal_identity',?)", (identity,))
    inserted = 0
    while True:
        batch = journal.execute("SELECT seq,account_id,db_selector,payload FROM observations WHERE seq>? ORDER BY seq LIMIT 500", (last,)).fetchall()
        if not batch:
            break
        # Group consecutive account/shard rows for one database transaction.
        groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for seq, account, shard, payload in batch:
            groups.setdefault((account, shard), []).append(json.loads(payload))
        for (account, shard), rows in groups.items():
            inserted += apply_incremental_batch(target, account, shard, rows)
        last = batch[-1][0]
        with closing(sqlite3.connect(target, timeout=30)) as conn, conn:
            conn.execute("INSERT OR REPLACE INTO live_projection_state VALUES('journal_seq',?)", (str(last),))
    return inserted


def configured_worker(config, target: Path) -> IncrementalSyncWorker:
    return IncrementalSyncWorker(
        target_database_path=target, keyring_path=config.keyring_path,
        journal_path=config.workspace / "archive" / "realtime" / "observations.sqlite",
        state_file=config.workspace / "runtime" / "incremental-state" / "watermarks.json",
        scratch_dir=config.workspace / "staging" / "realtime",
    )


def synchronize_available_sources(config, target: Path) -> list[dict[str, Any]]:
    from wechat_archive.experiments.pc_local_key import discover_db_storage_directories
    worker = configured_worker(config, target)
    # Enumerate all configured account directories; preserve conflicts as separate observed values.
    accounts: dict[str, list[Path]] = {}
    try:
        discovered = discover_db_storage_directories()
    except Exception:
        return [{"status": "source_unavailable", "messages": 0}]
    for path in discovered:
        if path.resolve() not in accounts.setdefault(path.parent.name, []):
            accounts[path.parent.name].append(path.resolve())
    results = []
    for account, paths in accounts.items():
        # Capture each explicit discovered source independently; do not guess a main
        # account by mtime or silently discard the other directory.
        for source in sorted(paths):
            try:
                result = worker.process_account_change(account, source)
                results.append({"status": result.status, "messages": result.message_count, "elapsed_ms": result.elapsed_ms, "details": result.details})
            except Exception as exc:
                results.append({"status": "failed", "messages": 0, "error": str(exc) if str(exc) == "sync_busy" else type(exc).__name__})
    return results or [{"status": "source_unavailable", "messages": 0}]


def apply_incremental_batch(
    target_db_path: Path | str,
    account_id: str,
    db_selector: str,
    rows: Sequence[Mapping[str, Any]],
) -> int:
    """Atomically append incremental messages to target archive database with FTS5 maintenance."""
    if not rows:
        return 0

    target = Path(target_db_path)
    if not target.is_file():
        raise ValueError("target_database_missing")

    conn = sqlite3.connect(target, timeout=30)
    conn.row_factory = sqlite3.Row

    try:
        conn.execute("BEGIN IMMEDIATE TRANSACTION")

        # Inspect target table columns
        cols_info = conn.execute("PRAGMA table_info(messages)").fetchall()
        if not cols_info:
            raise ValueError("target_schema_invalid")

        target_cols = {c["name"] for c in cols_info}
        has_message_seq = "message_seq" in target_cols
        has_sender_id_raw = "sender_id_raw" in target_cols

        # Check if FTS virtual table exists
        fts_row = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='message_fts'"
        ).fetchone()
        has_fts = bool(fts_row)

        # Check if conversations table exists
        conv_cols_info = conn.execute("PRAGMA table_info(conversations)").fetchall()
        conv_cols = {c["name"] for c in conv_cols_info} if conv_cols_info else set()
        has_conversations = bool(conv_cols)

        inserted_count = 0
        max_seq = 0
        if has_message_seq:
            # Query max(rowid) via SQLite B-tree index (sub-millisecond) rather than full table scan on message_seq
            seq_row = conn.execute("SELECT coalesce(max(rowid), 0) FROM messages").fetchone()
            max_seq = int(seq_row[0]) if seq_row else 0

        # Pre-query existing conversations for fast lookup
        existing_convs: set[str] = set()
        if has_conversations:
            existing_convs = {
                r[0] for r in conn.execute("SELECT conversation_id FROM conversations").fetchall()
            }

        # Normalize database_selector format to match query.sqlite
        stored_selector = (
            f"db_storage/message/{db_selector}"
            if not db_selector.startswith("db_storage/")
            else db_selector
        )

        conv_updates: dict[str, dict[str, Any]] = {}
        business_conversation_ids: set[str] = set()

        for r in rows:
            max_seq += 1
            l_id = r["local_id"]
            msg_id = observation_id(account_id, db_selector, r)
            conv_id = r["conversation_id"]
            conv_user = r.get("conversation_username") or conv_id
            local_type = r["local_type"]
            sent_at = r["create_time"]
            sender = r["sender_username"]
            sender_id_raw = r.get("sender_id_raw")
            body = r["body"]

            # Replaying a native observation already in the frozen base is a no-op.
            if {"local_id", "sent_at_unix", "server_id", "body"} <= target_cols:
                existing = conn.execute(
                    "SELECT 1 FROM messages WHERE conversation_id=? AND local_id=? AND sent_at_unix=? AND server_id IS ? AND body IS ? LIMIT 1",
                    (conv_id, l_id, sent_at, r["server_id"], body),
                ).fetchone()
                if existing:
                    continue

            # Derive type_label and body_format
            if body:
                stripped = body.lstrip()
                if stripped.startswith("<") and stripped.rstrip().endswith(">"):
                    body_format = "structured_xml_candidate"
                    type_label = "structured_content"
                else:
                    body_format = "plain_text_candidate"
                    type_label = "text" if local_type == 1 else "unknown"
            else:
                body_format = "none"
                if local_type == 3:
                    type_label = "resource_metadata_reference"
                elif local_type == 47:
                    type_label = "unknown"
                else:
                    type_label = "unknown"

            # Dynamically construct INSERT based on columns present in target messages table
            fields: list[str] = []
            values: list[Any] = []

            def add_field(col_name: str, val: Any) -> None:
                if col_name in target_cols:
                    fields.append(col_name)
                    values.append(val)

            add_field("snapshot_local_message_id", msg_id)
            add_field("conversation_id", conv_id)
            add_field("database_selector", stored_selector)
            add_field("scope_unit_id", account_id)
            add_field("local_id", l_id)
            add_field("server_id", r["server_id"])
            add_field("local_type", local_type)
            add_field("type_label", type_label)
            add_field("create_time_raw", sent_at)
            add_field("sent_at_unix", sent_at)
            add_field("sender_id_raw", sender_id_raw)
            add_field("sender_username", sender)
            add_field("body", body)
            add_field("body_format", body_format)
            add_field("direct_cas_ref_count", 0)
            add_field("resource_match_count", 0)
            add_field("message_seq", max_seq)

            placeholders = ", ".join("?" for _ in fields)
            cols_str = ", ".join(fields)
            sql = f"INSERT OR IGNORE INTO messages({cols_str}) VALUES ({placeholders})"

            cur = conn.execute(sql, tuple(values))
            if cur.rowcount > 0:
                inserted_count += 1
                if "biz_message" in db_selector:
                    business_conversation_ids.add(conv_id)
                if conv_id not in conv_updates:
                    conv_updates[conv_id] = {
                        "username": conv_user,
                        "max_sent_at": sent_at,
                        "count": 0,
                    }
                conv_updates[conv_id]["count"] += 1
                if sent_at > conv_updates[conv_id]["max_sent_at"]:
                    conv_updates[conv_id]["max_sent_at"] = sent_at
                if has_fts and body:
                    conn.execute("INSERT INTO message_fts(rowid, body) VALUES (?, ?)", (max_seq, body))

        # Update conversations table with latest activity and message count
        if has_conversations:
            for cid, cinfo in conv_updates.items():
                update_set: list[str] = []
                update_vals: list[Any] = []
                if "last_timestamp_unix" in conv_cols:
                    update_set.append("last_timestamp_unix = max(coalesce(last_timestamp_unix, 0), ?)")
                    update_vals.append(cinfo["max_sent_at"])
                if "last_timestamp_raw" in conv_cols:
                    update_set.append("last_timestamp_raw = max(coalesce(last_timestamp_raw, 0), ?)")
                    update_vals.append(cinfo["max_sent_at"])
                if "message_count" in conv_cols:
                    update_set.append("message_count = coalesce(message_count, 0) + ?")
                    update_vals.append(cinfo["count"])

                cur = None
                if update_set:
                    update_vals.append(cid)
                    cur = conn.execute(
                        f"UPDATE conversations SET {', '.join(update_set)} WHERE conversation_id = ?",
                        update_vals,
                    )

                if cur is None or cur.rowcount == 0:
                    ins_cols: list[str] = ["conversation_id"]
                    ins_vals: list[Any] = [cid]
                    if "table_suffix" in conv_cols:
                        ins_cols.append("table_suffix")
                        ins_vals.append(cid)
                    if "username" in conv_cols:
                        ins_cols.append("username")
                        ins_vals.append(cinfo["username"])
                    if "session_match_status" in conv_cols:
                        ins_cols.append("session_match_status")
                        ins_vals.append("incremental_synced")
                    if "last_timestamp_raw" in conv_cols:
                        ins_cols.append("last_timestamp_raw")
                        ins_vals.append(cinfo["max_sent_at"])
                    if "last_timestamp_unix" in conv_cols:
                        ins_cols.append("last_timestamp_unix")
                        ins_vals.append(cinfo["max_sent_at"])
                    if "message_count" in conv_cols:
                        ins_cols.append("message_count")
                        ins_vals.append(cinfo["count"])
                    placeholders = ", ".join("?" for _ in ins_cols)
                    conn.execute(
                        f"INSERT OR IGNORE INTO conversations({', '.join(ins_cols)}) VALUES ({placeholders})",
                        ins_vals,
                    )

        if business_conversation_ids:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS live_business_conversations("
                "conversation_id TEXT PRIMARY KEY)"
            )
            conn.executemany(
                "INSERT OR IGNORE INTO live_business_conversations(conversation_id) VALUES (?)",
                [(cid,) for cid in business_conversation_ids],
            )

        conn.commit()
        if inserted_count and "biz_message" in db_selector:
            from wechat_archive.query.navigator import _business_conversations
            _business_conversations.cache_clear()
        return inserted_count
    except Exception as exc:
        conn.rollback()
        logger.error("incremental_batch_failed")
        raise
    finally:
        conn.close()


@dataclass(frozen=True)
class IncrementalSyncResult:
    account_id: str
    status: str
    detected_mtime_ns: int
    elapsed_ms: float
    message_count: int = 0
    details: str = ""


class IncrementalSyncWorker:
    """Handles incremental sync iterations for an account whose WAL has changed."""

    def __init__(
        self,
        *,
        state_file: Path | str | None = None,
        scratch_dir: Path | str | None = None,
        target_database_path: Path | str | None = None,
        keyring_path: Path | str | None = None,
        journal_path: Path | str | None = None,
        ignore_policy: IgnorePolicy | None = None,
        on_sync_finished: Callable[[IncrementalSyncResult], None] | None = None,
    ) -> None:
        self.state_file = Path(state_file or DEFAULT_STATE_DIR / "watermarks.json")
        self.scratch_dir = Path(scratch_dir or DEFAULT_SCRATCH_DIR)
        self.target_database_path = Path(target_database_path) if target_database_path else None
        self.keyring_path = Path(keyring_path) if keyring_path else None
        self.journal_path = Path(journal_path) if journal_path else self.state_file.with_name("observations.sqlite")
        self.ignore_policy = ignore_policy or IgnorePolicy()
        self.on_sync_finished = on_sync_finished
        self.watermark_store = WatermarkStore(self.state_file)
        self._cached_key: bytes | None = None

    def _get_key_material(self) -> bytes | None:
        if self._cached_key is not None:
            return self._cached_key
        if self.keyring_path and self.keyring_path.is_file():
            try:
                from wechat_archive.security.keyring import load_keyring
                _meta, secret = load_keyring(self.keyring_path)
                self._cached_key = bytes(secret)
                return self._cached_key
            except Exception as exc:
                raise RuntimeError("keyring_unavailable") from exc
        return None

    def process_account_change(
        self,
        account_id: str,
        db_storage_dir: Path | str,
        detected_mtime_ns: int = 0,
        target_database_path: Path | str | None = None,
    ) -> IncrementalSyncResult:
        """Executes the safe incremental synchronization step."""
        t0 = time.perf_counter()
        target_value = target_database_path or self.target_database_path
        if not target_value or not Path(target_value).is_file():
            raise ValueError("target_database_missing")
        target = Path(target_value)
        message_dir = Path(db_storage_dir) / "message"
        if not message_dir.is_dir():
            raise ValueError("source_message_directory_missing")
        if not account_id or account_id in (".", "..") or any(c in account_id for c in "/\\"):
            raise ValueError("invalid_account_id")
        errors = []
        added = 0
        scanned = 0
        self.journal_path.parent.mkdir(parents=True, exist_ok=True)
        with sync_lock(self.journal_path.with_suffix(".lock")):
            journal = open_observation_journal(self.journal_path)
            try:
                # Replay first: cache reconstruction/crash never loses durable observations.
                added += replay_observations(journal, target)
                db_files = sorted(f for f in message_dir.glob("*.db") if
                    (f.name.startswith(("message_", "biz_message_")) or f.name in ("message.db", "messages.db"))
                    and not f.name.startswith(("message_fts", "message_resource")))
                if not db_files:
                    errors.append("no_message_shards")
                for db_file in db_files:
                    source_id = hashlib.sha256(str(db_file.resolve()).encode()).hexdigest()
                    try:
                        fingerprint = triplet_metadata(db_file)
                        prev = journal.execute("SELECT fingerprint FROM sources WHERE source_id=?", (source_id,)).fetchone()
                        if prev and prev[0] == fingerprint:
                            scanned += 1
                            continue
                        self.scratch_dir.mkdir(parents=True, exist_ok=True)
                        with tempfile.TemporaryDirectory(prefix="capture-", dir=self.scratch_dir) as tmp:
                            copy = copy_db_triplet_safe(db_file, Path(tmp), max_retries=0)
                            if copy is None:
                                raise RuntimeError("source_copy_missing")
                            wal = copy.with_name(copy.name + "-wal")
                            if wal.is_file() and wal.stat().st_size:
                                with wal.open("rb") as stream:
                                    if stream.read(4) not in (b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83"):
                                        raise RuntimeError("invalid_wal_header")
                            conn, _ = _open_scratch_db(copy, self._get_key_material())
                            try:
                                checks = conn.execute("PRAGMA integrity_check").fetchall()
                                if len(checks) != 1 or checks[0][0] not in ("ok", b"ok"):
                                    raise RuntimeError("source_integrity_failed")
                            finally:
                                conn.close()
                            # Full changed-shard reconciliation. Native local_id is not a proven cursor.
                            rows = extract_incremental_rows(copy, last_local_id=-(2**63), key_material=self._get_key_material())
                            source_hash = hashlib.sha256()
                            for suffix in ("", "-wal"):
                                f = copy.with_name(copy.name + suffix)
                                if f.is_file():
                                    with f.open("rb") as stream:
                                        source_hash.update(hashlib.file_digest(stream, "sha256").digest())
                            with journal:
                                for row in rows:
                                    journal.execute("INSERT OR IGNORE INTO observations(observation_id,account_id,db_selector,payload,source_hash,observed_at) VALUES(?,?,?,?,?,?)",
                                        (observation_id(account_id, db_file.name, row), account_id, db_file.name,
                                         json.dumps(row, ensure_ascii=False, sort_keys=True), source_hash.hexdigest(), int(time.time())))
                                journal.execute("INSERT OR REPLACE INTO sources VALUES(?,?,?)", (source_id, fingerprint, int(time.time())))
                        added += replay_observations(journal, target)
                        scanned += 1
                        # Legacy JSON is advisory UI status only, never used as a data filter.
                        if rows:
                            self.watermark_store.update_database_watermark(account_id, db_file.name,
                                last_local_id=max(r["local_id"] for r in rows),
                                last_create_time=max(r["create_time"] for r in rows), added_count=0,
                                mtime_ns=detected_mtime_ns)
                    except Exception as exc:
                        code = str(exc) if str(exc) in {
                            "source_key_mismatch", "source_key_unavailable", "source_cipher_open_failed",
                            "source_unstable_or_unreadable", "source_integrity_failed", "invalid_wal_header",
                        } else type(exc).__name__
                        errors.append(code + ":" + db_file.name)
                self.watermark_store.save()
                status = "partial" if errors else "completed"
                with journal:
                    journal.execute("INSERT OR REPLACE INTO sync_status VALUES(?,?,?,?)",
                        (hashlib.sha256(str(message_dir.resolve()).encode()).hexdigest(), status, int(time.time()), json.dumps({"scanned": scanned, "errors": errors})))
            finally:
                journal.close()
        res = IncrementalSyncResult(account_id, status, detected_mtime_ns,
            round((time.perf_counter() - t0) * 1000, 2), added,
            json.dumps({"scanned": scanned, "errors": errors}))
        if self.on_sync_finished:
            self.on_sync_finished(res)
        return res

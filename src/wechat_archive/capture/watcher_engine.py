"""Lightweight background mtime watcher with debouncing and rate limiting.

Monitors WeChat WAL/SHM file changes to detect incoming and outgoing messages
with sub-second latency, without process injection or database locking.
"""

from __future__ import annotations

import hashlib
import logging
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Mapping, Sequence

logger = logging.getLogger(__name__)

# Monitored subdirectories in db_storage
MONITORED_BUCKETS = frozenset({
    "message",
    "session",
    "contact",
    "head_image",
    "bizchat",
    "sns",
    "general",
    "favorite",
})

MONITORED_EXTENSIONS = frozenset({".db-wal", ".db-shm", ".db"})


def scan_wal_mtime_ns(db_storage_dir: Path) -> int:
    """Best-effort fast scan of db_storage for latest WAL/DB modification timestamp.

    Restricts search to relevant buckets to keep stat cost under ~1ms.
    """
    try:
        base = str(db_storage_dir)
        if not os.path.isdir(base):
            return 0
    except Exception:
        return 0

    signature_parts = []
    max_ns = 0
    try:
        for root, dirs, files in os.walk(base):
            if root == base:
                dirs[:] = [d for d in dirs if d.lower() in MONITORED_BUCKETS]

            for filename in files:
                name_lower = filename.lower()
                # Prioritize write-ahead logs (.db-wal) which change on every message
                has_valid_ext = any(name_lower.endswith(ext) for ext in MONITORED_EXTENSIONS)
                if not has_valid_ext:
                    continue

                full_path = os.path.join(root, filename)
                try:
                    stat_res = os.stat(full_path)
                    mtime_ns = int(getattr(stat_res, "st_mtime_ns", 0) or 0)
                    if mtime_ns <= 0:
                        mtime_ns = int(float(getattr(stat_res, "st_mtime", 0.0) or 0.0) * 1_000_000_000)
                    signature_parts.append((os.path.relpath(full_path, base), stat_res.st_size, mtime_ns))
                    if mtime_ns > max_ns:
                        max_ns = mtime_ns
                except OSError:
                    continue
    except Exception:
        return 0

    return int.from_bytes(hashlib.sha256(repr(sorted(signature_parts)).encode()).digest()[:8], "big") if signature_parts else 0


@dataclass
class AccountWatchState:
    account_id: str
    db_storage_dir: Path
    last_mtime_ns: int = 0
    due_at: float = 0.0
    last_sync_end_at: float = 0.0
    is_syncing: bool = False
    first_dirty_at: float = 0.0


class DebounceStateMachine:
    """Deterministic debounce and rate-limiting state machine for multi-account watching."""

    def __init__(
        self,
        *,
        debounce_ms: int = 600,
        min_interval_ms: int = 1500,
    ) -> None:
        self.debounce_ms = max(0, debounce_ms)
        self.min_interval_ms = max(0, min_interval_ms)
        self._states: dict[str, AccountWatchState] = {}
        self._lock = threading.Lock()

    def register_account(self, account_id: str, db_storage_dir: Path) -> None:
        with self._lock:
            if account_id not in self._states:
                self._states[account_id] = AccountWatchState(
                    account_id=account_id,
                    db_storage_dir=db_storage_dir,
                )

    def unregister_account(self, account_id: str) -> None:
        with self._lock:
            self._states.pop(account_id, None)

    def mark_sync_completed(self, account_id: str, completed_at: float | None = None) -> None:
        finish_time = time.time() if completed_at is None else completed_at
        with self._lock:
            st = self._states.get(account_id)
            if st:
                st.is_syncing = False
                st.last_sync_end_at = finish_time

    def tick(
        self,
        now: float | None = None,
        mtime_scanner: Callable[[Path], int] = scan_wal_mtime_ns,
    ) -> list[AccountWatchState]:
        """Runs a scan tick across registered accounts and returns accounts due for sync."""
        current_time = time.time() if now is None else now
        due_accounts: list[AccountWatchState] = []

        with self._lock:
            for acc, st in self._states.items():
                if st.is_syncing:
                    continue

                mtime_ns = mtime_scanner(st.db_storage_dir)
                if mtime_ns > 0 and mtime_ns != st.last_mtime_ns:
                    st.last_mtime_ns = mtime_ns
                    # Debounce: delay due_at into the future
                    if not st.first_dirty_at:
                        st.first_dirty_at = current_time
                    st.due_at = min(current_time + self.debounce_ms / 1000.0, st.first_dirty_at + 5.0)

            for acc, st in self._states.items():
                if st.is_syncing:
                    continue
                if st.due_at <= 0 or st.due_at > current_time:
                    continue

                # Check minimum sync interval cooldown
                since_last = current_time - st.last_sync_end_at
                min_interval_sec = self.min_interval_ms / 1000.0
                if st.last_sync_end_at > 0 and since_last < min_interval_sec:
                    # Delay until cooldown has elapsed
                    st.due_at = current_time + (min_interval_sec - since_last)
                    continue

                # Ready to trigger
                st.due_at = 0.0
                st.first_dirty_at = 0.0
                st.is_syncing = True
                due_accounts.append(st)

        return due_accounts


class IncrementalWatcherService:
    """Threaded background watcher that dispatches sync tasks upon detected changes."""

    def __init__(
        self,
        accounts: Mapping[str, Path],
        on_change_callback: Callable[[str, Path], None],
        *,
        poll_interval_ms: int = 1000,
        debounce_ms: int = 600,
        min_interval_ms: int = 1500,
    ) -> None:
        self.accounts = dict(accounts)
        self.on_change_callback = on_change_callback
        self.poll_interval_ms = max(100, poll_interval_ms)
        self.state_machine = DebounceStateMachine(
            debounce_ms=debounce_ms,
            min_interval_ms=min_interval_ms,
        )
        for acc_id, path in self.accounts.items():
            self.state_machine.register_account(acc_id, path)

        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop,
            name="wechat-archive-mtime-watcher",
            daemon=True,
        )
        self._thread.start()
        logger.info(
            "IncrementalWatcherService started (accounts=%d, poll=%dms, debounce=%dms)",
            len(self.accounts),
            self.poll_interval_ms,
            self.state_machine.debounce_ms,
        )

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)
            self._thread = None
        logger.info("IncrementalWatcherService stopped")

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            t0 = time.perf_counter()
            try:
                due_accounts = self.state_machine.tick()
                for st in due_accounts:
                    if self._stop_event.is_set():
                        break
                    try:
                        self.on_change_callback(st.account_id, st.db_storage_dir)
                    except Exception as exc:
                        logger.exception("on_change_callback failed for %s: %s", st.account_id, exc)
                    finally:
                        self.state_machine.mark_sync_completed(st.account_id)
                        st.due_at = time.time() + 30.0
            except Exception as exc:
                logger.exception("Watcher tick loop error: %s", exc)

            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            sleep_sec = max(0.05, (float(self.poll_interval_ms) - elapsed_ms) / 1000.0)
            self._stop_event.wait(timeout=sleep_sec)

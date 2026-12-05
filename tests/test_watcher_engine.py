"""Unit tests for the incremental WAL mtime watcher engine."""

from __future__ import annotations

import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path

from wechat_archive.capture.watcher_engine import (
    DebounceStateMachine,
    IncrementalWatcherService,
    scan_wal_mtime_ns,
)


class TestWatcherEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="test_watcher_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_scan_wal_mtime_ns_ignores_unrelated_files(self) -> None:
        db_storage = self.temp_dir / "db_storage"
        msg_dir = db_storage / "message"
        msg_dir.mkdir(parents=True)
        other_dir = db_storage / "unrelated_cache"
        other_dir.mkdir(parents=True)

        # File in unrelated directory should be ignored
        unrelated_file = other_dir / "temp.db-wal"
        unrelated_file.write_bytes(b"test")

        # Irrelevant extension in message dir should be ignored
        txt_file = msg_dir / "log.txt"
        txt_file.write_bytes(b"log")

        self.assertEqual(scan_wal_mtime_ns(db_storage), 0)

        # Valid wal file in message directory should be detected
        wal_file = msg_dir / "message_0.db-wal"
        wal_file.write_bytes(b"wal data")
        mtime = scan_wal_mtime_ns(db_storage)
        self.assertGreater(mtime, 0)

    def test_continuous_changes_have_bounded_wait(self):
        sm = DebounceStateMachine()
        sm.register_account("synthetic", self.temp_dir)
        due = []
        for tick in range(1, 8):
            due.extend(sm.tick(now=float(tick), mtime_scanner=lambda _: tick))
        self.assertEqual(len(due), 1)

    def test_older_shard_change_not_hidden_by_newer_mtime(self):
        directory = self.temp_dir / "message"
        directory.mkdir()
        older = directory / "message_0.db"
        newer = directory / "message_1.db"
        older.write_bytes(b"a"); newer.write_bytes(b"b")
        os.utime(older, (100,100)); os.utime(newer, (1000,1000))
        before = scan_wal_mtime_ns(self.temp_dir)
        older.write_bytes(b"aa"); os.utime(older, (100,100))
        self.assertNotEqual(before, scan_wal_mtime_ns(self.temp_dir))

    def test_debounce_state_machine_logic(self) -> None:
        sm = DebounceStateMachine(debounce_ms=500, min_interval_ms=1000)
        account = "test_wxid_1"
        dummy_dir = self.temp_dir / "dummy"
        sm.register_account(account, dummy_dir)

        fake_time = 1000.0
        current_mtime = 1234567890

        # Tick 1: New mtime detected at t=1000.0
        due = sm.tick(now=fake_time, mtime_scanner=lambda _: current_mtime)
        self.assertEqual(due, [])  # Should not trigger immediately due to 500ms debounce

        # Tick 2: At t=1000.3 (300ms elapsed, still within 500ms debounce window)
        due = sm.tick(now=fake_time + 0.3, mtime_scanner=lambda _: current_mtime)
        self.assertEqual(due, [])

        # Tick 3: At t=1000.4, user sends another message! mtime updates
        new_mtime = current_mtime + 500
        due = sm.tick(now=fake_time + 0.4, mtime_scanner=lambda _: new_mtime)
        self.assertEqual(due, [])  # Debounce timer should be refreshed to t=1000.4 + 0.5 = 1000.9

        # Tick 4: At t=1000.7 (500ms from t=1000.2, but only 300ms from t=1000.4)
        due = sm.tick(now=fake_time + 0.7, mtime_scanner=lambda _: new_mtime)
        self.assertEqual(due, [])

        # Tick 5: At t=1001.0 (600ms after last change at 1000.4) -> Should trigger!
        due = sm.tick(now=fake_time + 1.0, mtime_scanner=lambda _: new_mtime)
        self.assertEqual(len(due), 1)
        self.assertEqual(due[0].account_id, account)
        self.assertTrue(due[0].is_syncing)

        # Tick 6: While syncing, tick should not trigger again
        due = sm.tick(now=fake_time + 1.1, mtime_scanner=lambda _: new_mtime)
        self.assertEqual(due, [])

        # Mark sync completed at t=1001.2
        sm.mark_sync_completed(account, completed_at=fake_time + 1.2)

        # Tick 7: New message at t=1001.3
        another_mtime = new_mtime + 500
        sm.tick(now=fake_time + 1.3, mtime_scanner=lambda _: another_mtime)

        # Tick 8: Debounce elapsed at t=1001.9, but cooldown (1000ms from 1001.2 = 1002.2) not met!
        due = sm.tick(now=fake_time + 1.9, mtime_scanner=lambda _: another_mtime)
        self.assertEqual(due, [])

        # Tick 9: At t=1002.3, cooldown passed -> Should trigger!
        due = sm.tick(now=fake_time + 2.3, mtime_scanner=lambda _: another_mtime)
        self.assertEqual(len(due), 1)
        self.assertEqual(due[0].account_id, account)

    def test_service_start_stop(self) -> None:
        called = []

        def dummy_callback(acc: str, path: Path) -> None:
            called.append(acc)

        service = IncrementalWatcherService(
            accounts={"acc1": self.temp_dir},
            on_change_callback=dummy_callback,
            poll_interval_ms=100,
            debounce_ms=50,
            min_interval_ms=100,
        )
        service.start()
        self.assertTrue(service._thread.is_alive())
        service.stop(timeout=2.0)
        self.assertIsNone(service._thread)


if __name__ == "__main__":
    unittest.main()

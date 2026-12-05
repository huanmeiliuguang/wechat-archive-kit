"""Unit tests for the incremental sync worker, watermark store, and JIT sync."""

from __future__ import annotations

from contextlib import closing

import json
import os
import shutil
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from wechat_archive.capture.incremental_worker import (
    AccountWatermark,
    DatabaseWatermark,
    IncrementalSyncResult,
    IncrementalSyncWorker,
    WatermarkStore,
    apply_incremental_batch,
    copy_db_triplet_safe,
    extract_incremental_rows,
)
from wechat_archive.query.agent_interface import get_conversation_context


class TestWatermarkStore(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="test_wm_"))
        self.state_file = self.temp_dir / "watermarks.json"

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_save_and_load(self) -> None:
        store = WatermarkStore(self.state_file)
        store.update_database_watermark(
            "wxid_alice",
            "message_0.db",
            last_local_id=100,
            last_create_time=1700000000,
            added_count=5,
            mtime_ns=123456789,
        )
        store.save()

        # Reload in a new store instance
        store2 = WatermarkStore(self.state_file)
        self.assertEqual(store2.get_last_local_id("wxid_alice", "message_0.db"), 100)
        acc = store2.get_account_watermark("wxid_alice")
        self.assertEqual(acc.last_mtime_ns, 123456789)
        self.assertIn("message_0.db", acc.databases)
        self.assertEqual(acc.databases["message_0.db"].message_count, 5)

    def test_update_monotonicity(self) -> None:
        store = WatermarkStore(self.state_file)
        store.update_database_watermark(
            "wxid_bob",
            "message_0.db",
            last_local_id=200,
            last_create_time=1700000500,
            mtime_ns=5000,
        )
        # Smaller local_id should not regress the watermark
        store.update_database_watermark(
            "wxid_bob",
            "message_0.db",
            last_local_id=150,
            last_create_time=1700000400,
            mtime_ns=4000,
        )
        self.assertEqual(store.get_last_local_id("wxid_bob", "message_0.db"), 200)

    def test_as_dict(self) -> None:
        store = WatermarkStore(self.state_file)
        store.update_database_watermark(
            "wxid_carol",
            "message_1.db",
            last_local_id=50,
            last_create_time=1700000100,
        )
        d = store.as_dict()
        self.assertIn("wxid_carol", d)
        self.assertIn("message_1.db", d["wxid_carol"]["databases"])


class TestCopyDbTripletSafe(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="test_copy_"))
        self.src_dir = self.temp_dir / "src"
        self.dst_dir = self.temp_dir / "dst"
        self.src_dir.mkdir()
        self.dst_dir.mkdir()

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_copy_triplet_full(self) -> None:
        db = self.src_dir / "message_0.db"
        wal = self.src_dir / "message_0.db-wal"
        shm = self.src_dir / "message_0.db-shm"

        db.write_bytes(b"DB_DATA_123")
        wal.write_bytes(b"WAL_DATA_456")
        shm.write_bytes(b"SHM_DATA_789")

        # Call with .db-wal path
        res = copy_db_triplet_safe(wal, self.dst_dir)
        self.assertIsNotNone(res)
        self.assertEqual(res.name, "message_0.db")

        # Verify all 3 files exist and match
        self.assertEqual((self.dst_dir / "message_0.db").read_bytes(), b"DB_DATA_123")
        self.assertEqual((self.dst_dir / "message_0.db-wal").read_bytes(), b"WAL_DATA_456")
        self.assertEqual((self.dst_dir / "message_0.db-shm").read_bytes(), b"SHM_DATA_789")


class TestExtractAndApplyIncremental(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="test_sync_"))
        self.scratch_db = self.temp_dir / "source_msg.db"
        self.target_db = self.temp_dir / "target_archive.db"

        # Setup source database
        s_conn = sqlite3.connect(self.scratch_db)
        s_conn.executescript(
            """
            CREATE TABLE message(
                local_id INTEGER PRIMARY KEY,
                server_id INTEGER,
                local_type INTEGER,
                create_time INTEGER,
                sender_username TEXT,
                body TEXT,
                conversation_id TEXT
            );
            """
        )
        msgs = [
            (1, 1001, 1, 1700000010, "alice", "Hello from Alice", "chat_alice"),
            (2, 1002, 1, 1700000020, "bob", "Hi there", "chat_bob"),
            (3, 1003, 1, 1700000030, "alice", "Second message", "chat_alice"),
            (4, 1004, 3, 1700000040, "carol", "", "chat_carol"),
            (5, 1005, 1, 1700000050, "alice", "Latest message", "chat_alice"),
        ]
        s_conn.executemany("INSERT INTO message VALUES(?,?,?,?,?,?,?)", msgs)
        s_conn.commit()
        s_conn.close()

        # Setup target archive database
        t_conn = sqlite3.connect(self.target_db)
        t_conn.executescript(
            """
            CREATE TABLE conversations(
                conversation_id TEXT PRIMARY KEY,
                username TEXT
            );
            CREATE TABLE messages(
                snapshot_local_message_id TEXT PRIMARY KEY,
                conversation_id TEXT NOT NULL,
                database_selector TEXT NOT NULL,
                scope_unit_id TEXT NOT NULL,
                local_id INTEGER,
                server_id INTEGER,
                local_type INTEGER,
                type_label TEXT NOT NULL DEFAULT 'unknown',
                create_time_raw INTEGER,
                sent_at_unix INTEGER,
                sender_username TEXT,
                body TEXT,
                body_format TEXT NOT NULL,
                direct_cas_ref_count INTEGER NOT NULL DEFAULT 0,
                resource_match_count INTEGER NOT NULL DEFAULT 0,
                message_seq INTEGER
            );
            CREATE VIRTUAL TABLE message_fts USING fts5(
                body,
                content='messages',
                content_rowid='message_seq'
            );
            """
        )
        t_conn.commit()
        t_conn.close()

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_extract_incremental_rows(self) -> None:
        all_rows = extract_incremental_rows(self.scratch_db, last_local_id=0)
        self.assertEqual(len(all_rows), 5)
        self.assertEqual(all_rows[0]["local_id"], 1)

        partial_rows = extract_incremental_rows(self.scratch_db, last_local_id=3)
        self.assertEqual(len(partial_rows), 2)
        self.assertEqual(partial_rows[0]["local_id"], 4)
        self.assertEqual(partial_rows[1]["local_id"], 5)

    def test_apply_incremental_batch_and_fts(self) -> None:
        rows = extract_incremental_rows(self.scratch_db, last_local_id=0)
        inserted = apply_incremental_batch(
            self.target_db,
            account_id="acc_1",
            db_selector="message_0.db",
            rows=rows,
        )
        self.assertEqual(inserted, 5)

        t_conn = sqlite3.connect(self.target_db)
        count = t_conn.execute("SELECT count(*) FROM messages").fetchone()[0]
        self.assertEqual(count, 5)

        # Verify idempotency: re-applying same batch should insert 0 new rows
        re_inserted = apply_incremental_batch(
            self.target_db,
            account_id="acc_1",
            db_selector="message_0.db",
            rows=rows,
        )
        self.assertEqual(re_inserted, 0)
        count_after = t_conn.execute("SELECT count(*) FROM messages").fetchone()[0]
        self.assertEqual(count_after, 5)

        # Verify FTS query
        fts_res = t_conn.execute(
            "SELECT count(*) FROM message_fts WHERE message_fts MATCH 'Alice'"
        ).fetchone()[0]
        self.assertGreaterEqual(fts_res, 1)
        t_conn.close()

    def test_cross_conversation_identity_and_count_idempotency(self):
        with closing(sqlite3.connect(self.target_db)) as conn, conn:
            conn.execute("ALTER TABLE conversations ADD COLUMN message_count INTEGER DEFAULT 0")
        rows = extract_incremental_rows(self.scratch_db)
        rows[1]["local_id"] = rows[0]["local_id"]
        self.assertEqual(apply_incremental_batch(self.target_db, "acc", "message_0.db", rows), 5)
        self.assertEqual(apply_incremental_batch(self.target_db, "acc", "message_0.db", rows), 0)
        with closing(sqlite3.connect(self.target_db)) as conn, conn:
            self.assertEqual(conn.execute("SELECT sum(message_count) FROM conversations").fetchone()[0], 5)



class TestWorkerEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="test_worker_e2e_"))
        self.db_storage = self.temp_dir / "db_storage"
        self.msg_dir = self.db_storage / "message"
        self.msg_dir.mkdir(parents=True)

        self.live_db = self.msg_dir / "message_0.db"
        conn = sqlite3.connect(self.live_db)
        conn.execute("CREATE TABLE message(local_id INTEGER PRIMARY KEY, body TEXT, sender_username TEXT, conversation_id TEXT)")
        conn.execute("INSERT INTO message VALUES(1, 'Initial message', 'user1', 'chat1')")
        conn.commit()
        conn.close()

        # Create dummy wal
        wal = self.msg_dir / "message_0.db-wal"
        wal.write_bytes(b"")

        self.target_db = self.temp_dir / "target.db"
        t_conn = sqlite3.connect(self.target_db)
        t_conn.execute(
            """
            CREATE TABLE messages(
                snapshot_local_message_id TEXT PRIMARY KEY,
                conversation_id TEXT NOT NULL,
                database_selector TEXT NOT NULL,
                scope_unit_id TEXT NOT NULL,
                local_id INTEGER,
                server_id INTEGER,
                local_type INTEGER,
                type_label TEXT,
                create_time_raw INTEGER,
                sent_at_unix INTEGER,
                sender_username TEXT,
                body TEXT,
                body_format TEXT,
                direct_cas_ref_count INTEGER,
                resource_match_count INTEGER,
                message_seq INTEGER
            )
            """
        )
        t_conn.commit()
        t_conn.close()

        self.state_file = self.temp_dir / "watermarks.json"
        self.scratch_dir = self.temp_dir / "scratch"
        self.worker = IncrementalSyncWorker(
            state_file=self.state_file,
            scratch_dir=self.scratch_dir,
            target_database_path=self.target_db,
        )

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_worker_process_account_change(self) -> None:
        res = self.worker.process_account_change(
            account_id="test_acc",
            db_storage_dir=self.db_storage,
            detected_mtime_ns=1000000,
        )
        self.assertEqual(res.status, "completed")
        self.assertEqual(res.message_count, 1)

        # Check target database has 1 message
        t_conn = sqlite3.connect(self.target_db)
        count = t_conn.execute("SELECT count(*) FROM messages").fetchone()[0]
        self.assertEqual(count, 1)
        t_conn.close()

        # Check watermark advanced
        wm = self.worker.watermark_store.get_last_local_id("test_acc", "message_0.db")
        self.assertEqual(wm, 1)

        # Second sync with no new messages
        res2 = self.worker.process_account_change(
            account_id="test_acc",
            db_storage_dir=self.db_storage,
            detected_mtime_ns=1000000,
        )
        self.assertEqual(res2.status, "completed")
        self.assertEqual(res2.message_count, 0)

    def test_invalid_wal_does_not_advance(self):
        self.live_db.with_name(self.live_db.name + "-wal").write_bytes(b"invalid wal")
        result = self.worker.process_account_change("test_acc", self.db_storage)
        self.assertEqual(result.status, "partial")
        self.assertEqual(self.worker.watermark_store.get_last_local_id("test_acc", "message_0.db"), 0)

    def test_missing_target_rejected_before_watermark(self):
        with self.assertRaisesRegex(ValueError, "target_database_missing"):
            self.worker.process_account_change("test_acc", self.db_storage, target_database_path=self.temp_dir / "absent.db")
        self.assertFalse(self.state_file.exists())

    def test_cache_rebuild_replays_durable_observations(self):
        self.worker.process_account_change("test_acc", self.db_storage)
        with closing(sqlite3.connect(self.target_db)) as conn, conn:
            conn.execute("DELETE FROM messages")
            conn.execute("DELETE FROM live_projection_state")
        result = self.worker.process_account_change("test_acc", self.db_storage)
        self.assertEqual(result.message_count, 1)

    def test_late_and_edited_records_are_preserved(self):
        self.worker.process_account_change("test_acc", self.db_storage)
        with closing(sqlite3.connect(self.live_db)) as conn, conn:
            conn.execute("UPDATE message SET body='Edited message' WHERE local_id=1")
            conn.execute("INSERT INTO message VALUES(0, 'Late older row', 'user1', 'chat1')")
        result = self.worker.process_account_change("test_acc", self.db_storage)
        self.assertEqual(result.status, "completed")
        self.assertEqual(result.message_count, 2)
        with closing(sqlite3.connect(self.target_db)) as conn, conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM messages").fetchone()[0], 3)

    def test_replaced_journal_does_not_silently_skip_observations(self):
        self.worker.process_account_change("test_acc", self.db_storage)
        with closing(sqlite3.connect(self.worker.journal_path)) as conn, conn:
            conn.execute("UPDATE journal_metadata SET value='replacement' WHERE key='identity'")
        with self.assertRaisesRegex(RuntimeError, "observation_journal_replaced_or_truncated"):
            self.worker.process_account_change("test_acc", self.db_storage)



class TestJITSyncIntegration(unittest.TestCase):
    def test_jit_sync_graceful_without_live_storage(self) -> None:
        temp_dir = Path(tempfile.mkdtemp(prefix="test_jit_"))
        try:
            q_db = temp_dir / "query.sqlite"
            conn = sqlite3.connect(q_db)
            conn.execute("CREATE TABLE conversations(conversation_id TEXT PRIMARY KEY, username TEXT)")
            conn.execute("CREATE TABLE messages(snapshot_local_message_id TEXT PRIMARY KEY, conversation_id TEXT, sent_at_unix INTEGER, local_type INTEGER, type_label TEXT, sender_username TEXT, body TEXT, direct_cas_ref_count INTEGER, resource_match_count INTEGER, message_seq INTEGER)")
            conn.execute("INSERT INTO conversations VALUES('conv1', 'user1')")
            conn.execute("INSERT INTO messages VALUES('m1', 'conv1', 1700000000, 1, 'text', 'user1', 'Hello JIT', 0, 0, 1)")
            conn.commit()
            conn.close()

            # Calling with jit_sync=True when no live db_storage exists should succeed gracefully
            ctx = get_conversation_context(
                target="user1",
                query_database_path=q_db,
                jit_sync=True,
            )
            self.assertEqual(ctx["conversation"]["name"], "user1")
            self.assertEqual(len(ctx["messages"]), 1)
            self.assertEqual(ctx["messages"][0]["content"], "Hello JIT")
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)


class TestWCDBExtract(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="test_wcdb_"))
        self.scratch_db = self.temp_dir / "message_0.db"

        # Create multi-table WCDB mock (Name2Id + Msg_{hash})
        conn = sqlite3.connect(self.scratch_db)
        conn.execute("CREATE TABLE Name2Id(user_name TEXT, is_session INTEGER)")
        conn.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(1, 'wxid_test1', 1)")
        conn.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(2, 'group1@chatroom', 1)")

        # md5('group1@chatroom') = 152ac5c754d612322608b4f81fba9ecf
        t_hash = "152ac5c754d612322608b4f81fba9ecf"
        conn.execute(
            f"""
            CREATE TABLE Msg_{t_hash}(
                local_id INTEGER PRIMARY KEY,
                server_id INTEGER,
                local_type INTEGER,
                create_time INTEGER,
                real_sender_id INTEGER,
                message_content TEXT
            )
            """
        )
        conn.execute(
            f"INSERT INTO Msg_{t_hash} VALUES(10, 10001, 1, 1780000000, 1, 'wxid_test1:\nHello in group')"
        )
        conn.execute(
            f"INSERT INTO Msg_{t_hash} VALUES(15, 10002, 1, 1780000010, 1, 'Second group message')"
        )
        conn.commit()
        conn.close()

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_extract_from_wcdb_layout(self) -> None:
        rows = extract_incremental_rows(self.scratch_db, last_local_id=0)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["local_id"], 10)
        self.assertEqual(rows[0]["sender_username"], "wxid_test1")
        self.assertEqual(rows[0]["body"], "wxid_test1:\nHello in group")
        self.assertEqual(rows[0]["conversation_username"], "group1@chatroom")

        partial = extract_incremental_rows(self.scratch_db, last_local_id=12)
        self.assertEqual(len(partial), 1)
        self.assertEqual(partial[0]["local_id"], 15)


if __name__ == "__main__":
    unittest.main()

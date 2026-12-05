"""Unit tests for conversation IgnorePolicy and pruning functionality."""

import sqlite3
import tempfile
import unittest
from pathlib import Path

from wechat_archive.capture.ignore_policy import (
    IgnorePolicy,
    is_official_account,
    prune_conversation_from_db,
)


class TestIgnorePolicy(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.policy_path = Path(self.temp_dir.name) / "ignore_policy.json"
        self.policy = IgnorePolicy(self.policy_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_default_policy(self):
        self.assertFalse(self.policy.is_ignored("conv_123", "user_abc"))
        d = self.policy.as_dict()
        self.assertEqual(d["version"], 1)
        self.assertFalse(d["ignore_all_official"])
        self.assertEqual(d["ignored_conversation_ids"], [])
        self.assertEqual(d["ignored_keywords"], [])

    def test_is_official_account(self):
        self.assertTrue(is_official_account("gh_12345678abcd"))
        self.assertTrue(is_official_account("conv_1", "gh_abcdef"))
        self.assertTrue(is_official_account("weixin"))
        self.assertTrue(is_official_account("filehelper"))
        self.assertTrue(is_official_account("fmessage"))
        self.assertTrue(is_official_account("caixinwang", "caixinwang"))
        self.assertTrue(is_official_account("cmb4008205555", "cmb4008205555"))
        self.assertTrue(is_official_account("youyiku811016", "youyiku811016"))
        self.assertTrue(is_official_account("mphelper"))
        self.assertFalse(is_official_account("demo_self_account", "demo_self_account"))
        self.assertFalse(is_official_account("demo_self_account_1234", "demo_self_account_1234"))
        self.assertFalse(is_official_account("wxid_personal_friend"))
        self.assertFalse(is_official_account("12345678@chatroom"))

    def test_add_and_remove_ignored_conversation(self):
        self.policy.add_ignored_conversation("ad_group_001")
        self.assertTrue(self.policy.is_ignored("ad_group_001"))
        self.assertFalse(self.policy.is_ignored("normal_group_002"))

        # Reload from disk to verify persistence
        reloaded = IgnorePolicy(self.policy_path)
        self.assertTrue(reloaded.is_ignored("ad_group_001"))

        # Remove
        self.policy.remove_ignored_conversation("ad_group_001")
        self.assertFalse(self.policy.is_ignored("ad_group_001"))

    def test_ignore_all_official(self):
        self.policy.set_ignore_all_official(True)
        self.assertTrue(self.policy.is_ignored("gh_official_news", "gh_official_news"))
        self.assertTrue(self.policy.is_ignored("weixin", "weixin"))
        self.assertFalse(self.policy.is_ignored("regular_user", "regular_user"))

        self.policy.set_ignore_all_official(False)
        self.assertFalse(self.policy.is_ignored("gh_official_news", "gh_official_news"))

    def test_ignored_keywords(self):
        self.policy.set_ignored_keywords(["推广", "优惠券", "福利群"])
        self.assertTrue(self.policy.is_ignored("group_1", display_name="京东内部优惠券群"))
        self.assertTrue(self.policy.is_ignored("group_2", display_name="每日福利群"))
        self.assertFalse(self.policy.is_ignored("group_3", display_name="研发讨论组"))

    def test_classification_is_explainable_reversible_and_display_only(self):
        from wechat_archive.capture.ignore_policy import classify_conversation
        row = dict(conversation_id="c", username="synthetic@chatroom", display_name="每日领券福利群")
        classified = classify_conversation(row, self.policy)
        self.assertEqual(classified["category"], "promotion")
        self.assertTrue(classified["category_candidate"])
        self.assertFalse(classified["in_focus"])
        self.assertFalse(self.policy.is_ignored("c"))
        self.policy.set_category("c", "group")
        self.assertTrue(classify_conversation(row, self.policy)["in_focus"])
        self.policy.add_ignored_conversation("c")
        self.assertFalse(classify_conversation(row, self.policy)["in_focus"])
        self.policy.remove_ignored_conversation("c")
        self.policy.set_category("c", "auto")
        self.assertEqual(classify_conversation(row, self.policy)["category"], "promotion")
        self.policy.set_promotion_keywords([])
        self.assertEqual(classify_conversation(row, self.policy)["category"], "group")

    def test_source_type_is_not_inferred_from_sender(self):
        from wechat_archive.capture.ignore_policy import classify_conversation
        friend = dict(conversation_id="friend", username="synthetic_person", display_name="朋友")
        subscription = dict(conversation_id="sub", username="legacy_public", has_biz_messages=True)
        self.assertEqual(classify_conversation(friend, self.policy)["category"], "direct")
        self.assertEqual(classify_conversation(subscription, self.policy)["category"], "official")
        self.assertEqual(classify_conversation(dict(conversation_id="s",username="filehelper"), self.policy)["category"], "service")



class TestPruneConversation(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_query.sqlite"
        self._init_synthetic_db(self.db_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def _init_synthetic_db(self, db_path: Path):
        conn = sqlite3.connect(db_path)
        conn.executescript("""
            CREATE TABLE conversations (
                conversation_id TEXT PRIMARY KEY,
                username TEXT,
                session_match_status TEXT,
                last_timestamp_unix INTEGER,
                message_count INTEGER
            );
            CREATE TABLE messages (
                message_seq INTEGER PRIMARY KEY,
                snapshot_local_message_id TEXT UNIQUE,
                conversation_id TEXT,
                database_selector TEXT,
                scope_unit_id TEXT,
                local_id INTEGER,
                server_id INTEGER,
                local_type INTEGER,
                type_label TEXT,
                create_time_raw INTEGER,
                sent_at_unix INTEGER,
                sender_id_raw TEXT,
                sender_username TEXT,
                body TEXT,
                body_format TEXT,
                direct_cas_ref_count INTEGER,
                resource_match_count INTEGER
            );
            CREATE VIRTUAL TABLE message_fts USING fts5(body, content='messages', content_rowid='message_seq');
            CREATE TABLE message_cas_refs (
                snapshot_local_message_id TEXT,
                object_sha256 TEXT,
                object_size INTEGER,
                ref_kind TEXT,
                field_selector TEXT
            );
            CREATE TABLE message_resource_links (
                snapshot_local_message_id TEXT,
                resource_occurrence_id TEXT,
                match_basis TEXT
            );
            CREATE TABLE official_preferred_media (
                snapshot_local_message_id TEXT,
                media_occurrence_id TEXT,
                availability_status TEXT,
                object_sha256 TEXT,
                encoded_format TEXT,
                width INTEGER,
                height INTEGER
            );

            -- Insert conversation A (target to prune)
            INSERT INTO conversations VALUES ('conv_prune', 'gh_promo', 'matched', 1700000000, 2);
            INSERT INTO messages VALUES (1, 'msg_p1', 'conv_prune', 'db', 'scope', 1, 101, 1, 'text', 1700000000, 1700000000, 'gh_promo', 'gh_promo', '促销大特惠', 'plain', 0, 0);
            INSERT INTO messages VALUES (2, 'msg_p2', 'conv_prune', 'db', 'scope', 2, 102, 3, 'image', 1700000001, 1700000001, 'gh_promo', 'gh_promo', '', 'plain', 1, 0);
            INSERT INTO message_fts(rowid, body) VALUES (1, '促销大特惠');
            INSERT INTO message_cas_refs VALUES ('msg_p2', 'sha256_fake', 1024, 'image', 'body');

            -- Insert conversation B (keep)
            INSERT INTO conversations VALUES ('conv_keep', 'friend_alice', 'matched', 1700000002, 1);
            INSERT INTO messages VALUES (3, 'msg_k1', 'conv_keep', 'db', 'scope', 3, 103, 1, 'text', 1700000002, 1700000002, 'friend_alice', 'friend_alice', '你好明天见', 'plain', 0, 0);
            INSERT INTO message_fts(rowid, body) VALUES (3, '你好明天见');
        """)
        conn.commit()
        conn.close()

    def test_prune_deletes_target_and_preserves_others(self):
        res = prune_conversation_from_db(self.db_path, "conv_prune")
        self.assertEqual(res["deleted_messages"], 2)
        self.assertEqual(res["deleted_conversations"], 1)

        conn = sqlite3.connect(self.db_path)
        # Check target is gone
        conv_rows = conn.execute("SELECT conversation_id FROM conversations").fetchall()
        self.assertEqual([r[0] for r in conv_rows], ["conv_keep"])

        msg_rows = conn.execute("SELECT snapshot_local_message_id FROM messages").fetchall()
        self.assertEqual([r[0] for r in msg_rows], ["msg_k1"])

        fts_rows = conn.execute("SELECT rowid, body FROM message_fts").fetchall()
        self.assertEqual(len(fts_rows), 1)
        self.assertEqual(fts_rows[0][0], 3)

        cas_rows = conn.execute("SELECT snapshot_local_message_id FROM message_cas_refs").fetchall()
        self.assertEqual(len(cas_rows), 0)
        conn.close()


if __name__ == "__main__":
    unittest.main()

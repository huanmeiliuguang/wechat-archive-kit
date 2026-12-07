"""Pure synthetic tests for Phase 2 full-archive policy generator & T+1 atomic incremental runner."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from wechat_archive.memory.phase2_policy import build_phase2_full_policy
from wechat_archive.memory.t1_incremental import run_t1_incremental


class Phase2SyntheticTests(unittest.TestCase):
    def test_phase2_policy_inherits_labels_and_excludes_noise(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            q_db = root / "query.sqlite"
            old_pol = root / "mvp_policy.json"
            new_pol = root / "phase2_full_policy.json"
            rev_html = root / "review.html"

            qcon = sqlite3.connect(q_db)
            qcon.executescript(
                """
                CREATE TABLE conversations(
                    conversation_id TEXT PRIMARY KEY,
                    username TEXT,
                    message_count INTEGER,
                    first_timestamp_unix INTEGER,
                    last_timestamp_unix INTEGER
                );
                CREATE TABLE messages(
                    snapshot_local_message_id TEXT PRIMARY KEY,
                    conversation_id TEXT,
                    sent_at_unix INTEGER,
                    sender_username TEXT,
                    body TEXT
                );
                """
            )
            qcon.executemany(
                "INSERT INTO conversations VALUES(?,?,?,?,?)",
                [
                    ("c_fh", "filehelper", 300, 1500000000, 1780000000),
                    ("c_fam", "wxid_family", 1200, 1500000000, 1780000000),
                    ("c_wm", "12345@chatroom", 800, 1600000000, 1780000000),
                    ("c_g2", "99999@chatroom", 50000, 1600000000, 1780000000),
                    ("c_g3", "88888@chatroom", 20000, 1600000000, 1780000000),
                    ("c_sys", "weixin", 500, 1600000000, 1780000000),
                    ("c_biz", "gh_123456", 500, 1600000000, 1780000000),
                ],
            )
            # Owner speaks across c_fam, c_wm (100 msgs), c_g2 (3 msgs), NEVER in c_g3!
            msg_rows = [
                ("m1", "c_fam", 1780000001, "wxid_owner", "hi"),
                ("m2", "c_fam", 1780000002, "wxid_family", "hi"),
            ]
            for i in range(100):
                msg_rows.append((f"m_wm_{i}", "c_wm", 1780000100 + i, "wxid_owner", "work"))
            for i in range(3):
                msg_rows.append((f"m_g2_{i}", "c_g2", 1780000200 + i, "wxid_owner", "reply"))
            qcon.executemany("INSERT INTO messages VALUES(?,?,?,?,?)", msg_rows)
            qcon.commit()
            qcon.close()

            old_pol.write_text(
                json.dumps(
                    {
                        "conversations": [
                            {"conversation_id": "c_fam", "alias_id": "P001", "domain": "personal_life", "sensitivity": "L3", "mvp_included": True},
                            {"conversation_id": "c_wm", "alias_id": "G001", "domain": "work-main", "sensitivity": "L2", "mvp_included": True},
                        ]
                    }
                ),
                encoding="utf-8",
            )

            rec = build_phase2_full_policy(
                query_db_path=q_db,
                identity_db_path=None,
                output_policy_path=new_pol,
                review_html_path=rev_html,
                inherit_policy_path=old_pol,
            )
            self.assertEqual(rec["lookback_days"], 0)
            self.assertEqual(rec["included_conversations"], 4)  # c_fh, c_fam, c_wm, c_g2
            self.assertEqual(rec["excluded_conversations"], 3)  # c_g3, c_sys, c_biz
            self.assertEqual(rec["l3_conversations_count"], 1)
            self.assertTrue(rev_html.is_file())

            pol = json.loads(new_pol.read_text(encoding="utf-8"))
            by_cid = {c["conversation_id"]: c for c in pol["conversations"]}
            self.assertEqual(by_cid["c_fam"]["sensitivity"], "L3")
            self.assertEqual(by_cid["c_wm"]["domain"], "work-main")
            self.assertFalse(by_cid["c_wm"]["g2_anchor_only"])
            self.assertTrue(by_cid["c_g2"]["g2_anchor_only"])

    def test_t1_incremental_gate_normal_and_fault_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_db = root / "obs_source.sqlite"
            delta_db = root / "delta-clean.sqlite"
            cold_db = root / "cold-query.sqlite"
            wm_path = root / "t1_watermark.json"
            pol_path = root / "policy.json"

            cold_db.write_bytes(b"IMMUTABLE_COLD_ARCHIVE_BYTES")
            pol_path.write_text(
                json.dumps(
                    {
                        "conversations": [
                            {"conversation_id": "c_wm", "alias_id": "G001", "category": "group", "tier": "G1_core", "domain": "work-main", "sensitivity": "L2", "mvp_included": True},
                        ]
                    }
                ),
                encoding="utf-8",
            )

            scon = sqlite3.connect(src_db)
            scon.executescript(
                """
                CREATE TABLE messages(
                    snapshot_local_message_id TEXT PRIMARY KEY,
                    conversation_id TEXT,
                    sent_at_unix INTEGER,
                    local_type INTEGER,
                    sender_username TEXT,
                    body TEXT
                );
                """
            )
            scon.executemany(
                "INSERT INTO messages VALUES(?,?,?,?,?,?)",
                [
                    ("d1", "c_wm", 1781000001, 1, "wxid_a", "wxid_a:\n本周评审结论：继续推进 Phase 2 增量方案"),
                    ("d2", "c_wm", 1781000002, 1, "wxid_b", "wxid_b:\n好的"),  # phatic -> dropped
                    ("d3", "c_wm", 1781000005, 1, "wxid_a", "wxid_a:\n附件合同预算确认为 45000 元"),
                ],
            )
            scon.commit()
            scon.close()

            # 1) Gate check: Weixin.exe running -> MUST abort with 0 writes and 0 watermark advance
            rec_abort = run_t1_incremental(
                source_observations_db=src_db,
                delta_clean_db=delta_db,
                policy_path=pol_path,
                watermark_path=wm_path,
                cold_query_db=cold_db,
                process_checker=lambda: ["Weixin.exe"],
            )
            self.assertEqual(rec_abort["status"], "aborted_weixin_running")
            self.assertFalse(rec_abort["watermark_advanced"])
            self.assertFalse(wm_path.exists())

            # 2) Fault-injection rollback drill: corrupt mid-batch MUST rollback DB & NOT advance watermark!
            rec_fault = run_t1_incremental(
                source_observations_db=src_db,
                delta_clean_db=delta_db,
                policy_path=pol_path,
                watermark_path=wm_path,
                cold_query_db=cold_db,
                process_checker=lambda: [],
                inject_corrupt_mid_batch=True,
            )
            self.assertTrue(rec_fault["status"].startswith("rolled_back:"))
            self.assertFalse(rec_fault["watermark_advanced"])
            self.assertTrue(rec_fault["cold_archive_unchanged"])
            self.assertFalse(wm_path.exists())

            # Confirm delta DB has 0 rows after rollback
            dcon = sqlite3.connect(delta_db)
            self.assertEqual(dcon.execute("SELECT COUNT(*) FROM clean_messages").fetchone()[0], 0)
            dcon.close()

            # 3) Normal run succeeds atomically and advances watermark
            rec_ok = run_t1_incremental(
                source_observations_db=src_db,
                delta_clean_db=delta_db,
                policy_path=pol_path,
                watermark_path=wm_path,
                cold_query_db=cold_db,
                process_checker=lambda: [],
            )
            self.assertEqual(rec_ok["status"], "ok")
            self.assertEqual(rec_ok["messages_ingested"], 2)
            self.assertEqual(rec_ok["episodes_created"], 1)
            self.assertTrue(rec_ok["watermark_advanced"])
            self.assertTrue(rec_ok["cold_archive_unchanged"])

            # 4) Idempotent second run ingests 0 new messages
            rec_idem = run_t1_incremental(
                source_observations_db=src_db,
                delta_clean_db=delta_db,
                policy_path=pol_path,
                watermark_path=wm_path,
                cold_query_db=cold_db,
                process_checker=lambda: [],
            )
            self.assertEqual(rec_idem["status"], "ok")
            self.assertEqual(rec_idem["messages_ingested"], 0)
            self.assertFalse(rec_idem["watermark_advanced"])


if __name__ == "__main__":
    unittest.main()

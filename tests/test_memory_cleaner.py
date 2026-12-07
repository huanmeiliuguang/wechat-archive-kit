"""Pure synthetic unit tests for WP-M1 cleaner, prefix guard, multimodal fusion, and Episode builder."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from wechat_archive.memory.cleaner import (
    build_cjk_bigram_search_text,
    parse_appmsg_xml,
    run_cleaner,
    strip_group_sender_prefix,
)
from wechat_archive.memory.receipt import emit_desensitized_receipt


class CleanerUnitTests(unittest.TestCase):
    def test_safe_group_prefix_stripping(self) -> None:
        # Valid wxid prefix in group -> stripped
        s1, stripped1 = strip_group_sender_prefix("wxid_abc123:\n明天开会", is_group=True)
        self.assertTrue(stripped1)
        self.assertEqual(s1, "明天开会")

        # Non-group -> never stripped
        s2, stripped2 = strip_group_sender_prefix("wxid_abc123:\n明天开会", is_group=False)
        self.assertFalse(stripped2)
        self.assertEqual(s2, "wxid_abc123:\n明天开会")

        # Legitimate colons (URL, time, YAML-like key) -> never stripped
        for raw in ("http:\n//example.com", "12:30 集合", "note:\n请查收附件", "summary:\n1.第一点"):
            out, flag = strip_group_sender_prefix(raw, is_group=True, sender_username="wxid_other")
            self.assertFalse(flag, msg=f"should not strip: {raw}")
            self.assertEqual(out, raw)

    def test_cjk_bigram_search_text(self) -> None:
        toks = build_cjk_bigram_search_text("明天去医院复查RTX3090发票2026")
        self.assertIn("医院", toks)
        self.assertIn("复查", toks)
        self.assertIn("发票", toks)
        self.assertIn("rtx3090", toks)
        self.assertIn("2026", toks)

    def test_parse_appmsg_xml(self) -> None:
        k1, t1 = parse_appmsg_xml("<msg><appmsg><title>报销明细.xlsx</title><fileext>xlsx</fileext><type>6</type></appmsg></msg>")
        self.assertEqual(k1, "file_attachment")
        self.assertIn("报销明细.xlsx", t1)

        k2, t2 = parse_appmsg_xml("<msg><appmsg><title>好的同意</title><refermsg><content>周三定稿方案B</content></refermsg></appmsg></msg>")
        self.assertEqual(k2, "quote_reply")
        self.assertIn("周三定稿方案B", t2)

    def test_end_to_end_synthetic_cleaner_and_g2_anchor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            qdb = root / "query.sqlite"
            mdb = root / "media.sqlite"
            out_db = root / "mvp-clean.sqlite"
            sample_html = root / "sample.html"
            policy_path = root / "mvp_policy.json"

            qcon = sqlite3.connect(qdb)
            qcon.executescript(
                """
                CREATE TABLE conversations(conversation_id TEXT PRIMARY KEY, username TEXT, message_count INTEGER, last_timestamp_unix INTEGER);
                CREATE TABLE messages(
                    message_seq INTEGER PRIMARY KEY,
                    snapshot_local_message_id TEXT UNIQUE,
                    conversation_id TEXT,
                    sent_at_unix INTEGER,
                    local_type INTEGER,
                    sender_username TEXT,
                    body TEXT
                );
                """
            )
            now = 1796000000
            qcon.executemany(
                "INSERT INTO conversations VALUES(?,?,?,?)",
                [
                    ("c-priv", "wxid_friend1", 4, now),
                    ("c-g2", "999@chatroom", 4, now),
                ],
            )
            qcon.executemany(
                "INSERT INTO messages VALUES(?,?,?,?,?,?,?)",
                [
                    (1, "m1", "c-priv", now - 200, 1, "wxid_owner1", "好的"),  # phatic -> drop
                    (2, "m2", "c-priv", now - 150, 1, "wxid_owner1", "下周把服务器迁到新方案，总预算一万元"),
                    (3, "m3", "c-priv", now - 100, 3, "wxid_friend1", "<msg><img/></msg>"),  # fused OCR
                    (4, "m4", "c-priv", now - 50, 47, "wxid_friend1", "<msg><emoji/></msg>"),  # sticker -> drop
                    (9, "m9", "c-priv", now - 40, 34, "wxid_friend1", "<msg><voicemsg/></msg>"),  # voice ASR!
                    # G2 large group: m5 far outside anchor, m6 owner anchor, m7 near anchor (+60s)
                    (5, "m5", "c-g2", now - 7200, 1, "wxid_stranger", "wxid_stranger:\n水群无关广告讨论很久以前"),
                    (6, "m6", "c-g2", now - 200, 1, "wxid_owner1", "wxid_owner1:\n我们决定采用方案B落地测试"),
                    (7, "m7", "c-g2", now - 140, 1, "wxid_colleague", "wxid_colleague:\n同意，明天就开始搭建环境"),
                    (8, "m8", "c-g2", now - 100, 1, "wxid_colleague", "wxid_colleague:\n血常规体检报告结果出来了"),  # auto L3 signal!
                ],
            )
            qcon.commit()
            qcon.close()

            mcon = sqlite3.connect(mdb)
            mcon.executescript(
                """
                CREATE TABLE link(mid TEXT, kind TEXT, h TEXT, source TEXT);
                CREATE TABLE result(kind TEXT, h TEXT, pipeline TEXT, body TEXT, output_sha256 TEXT);
                """
            )
            ocr_json = json.dumps(
                {
                    "vision": {
                        "config": {"model": "DeepSeek-V4.1-Flash-1017"},
                        "output": {"status": "ok", "outputs": [{"task": "ocr", "text": "电子发票 金额 3280.00元"}]},
                    }
                },
                ensure_ascii=False,
            )
            mcon.execute("INSERT INTO link VALUES('m3','image','h3','test')")
            mcon.execute("INSERT INTO result VALUES('image','h3','p1',?,'o3')", (ocr_json,))
            voice_json = json.dumps(
                {"asr": {"output": {"segments": [{"text": "明天三点去核对报销单"}]}}},
                ensure_ascii=False,
            )
            mcon.execute("INSERT INTO link VALUES('m9','voice','h9','test')")
            mcon.execute("INSERT INTO result VALUES('voice','h9','p1',?,'o9')", (voice_json,))
            mcon.commit()
            mcon.close()

            policy_path.write_text(
                json.dumps(
                    {
                        "schema_version": "memory-mvp-policy-v1",
                        "lookback_days": 365,
                        "conversations": [
                            {
                                "conversation_id": "c-priv",
                                "alias_id": "P001",
                                "category": "private_1on1",
                                "tier": "P1_core",
                                "domain": "work-main",
                                "sensitivity": "L2",
                                "mvp_included": True,
                                "g2_anchor_only": False,
                            },
                            {
                                "conversation_id": "c-g2",
                                "alias_id": "G001",
                                "category": "group",
                                "tier": "G2_large_anchor",
                                "domain": "work-others",
                                "sensitivity": "L2",
                                "mvp_included": True,
                                "g2_anchor_only": True,
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )

            receipt = run_cleaner(
                query_db_path=qdb,
                media_db_path=mdb,
                policy_path=policy_path,
                output_db_path=out_db,
                sample_html_path=sample_html,
            )
            serialized = emit_desensitized_receipt(receipt)
            self.assertNotIn("电子发票", serialized)
            self.assertEqual(receipt["clean_messages_kept"], 6)  # m2, m3, m9, m6, m7, m8
            self.assertEqual(receipt["g2_anchor_dropped"], 1)  # m5 dropped!
            self.assertEqual(receipt["media_fused_by_kind"]["image"], 1)
            self.assertEqual(receipt["media_fused_by_kind"]["voice"], 1)
            self.assertEqual(receipt["l3_keyword_auto_upgraded"], 1)  # m8 auto-upgraded to L3!
            self.assertEqual(receipt["total_episodes"], 2)

            # Verify FTS5 Chinese bigram search works!
            ccon = sqlite3.connect(out_db)
            hits = ccon.execute(
                "SELECT e.episode_id, e.sensitivity FROM episodes_fts f JOIN episodes e ON e.rowid = f.rowid WHERE episodes_fts MATCH ?",
                ("发票",),
            ).fetchall()
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0][1], "L2")
            ccon.close()


if __name__ == "__main__":
    unittest.main()

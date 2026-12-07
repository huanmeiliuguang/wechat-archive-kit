"""Pure synthetic unit tests for Phase 0 memory allowlist, receipt guard, and session picker."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from wechat_archive.memory.allowlist import (
    AllowlistError,
    InferenceAllowlist,
    is_local_trusted_host,
)
from wechat_archive.memory.receipt import (
    PrivacyGuardError,
    emit_desensitized_receipt,
    validate_desensitized_receipt,
)
from wechat_archive.memory.session_picker import (
    generate_local_picker,
    validate_mvp_policy,
)


class AllowlistTests(unittest.TestCase):
    def test_local_trusted_host_validation(self) -> None:
        self.assertTrue(is_local_trusted_host("127.0.0.1"))
        self.assertTrue(is_local_trusted_host("localhost"))
        self.assertTrue(is_local_trusted_host("192.168.10.57"))
        self.assertTrue(is_local_trusted_host("10.0.0.5"))
        self.assertTrue(is_local_trusted_host("100.103.68.111"))  # Tailscale CGNAT
        self.assertFalse(is_local_trusted_host("8.8.8.8"))
        self.assertFalse(is_local_trusted_host("api.openai.com"))
        self.assertFalse(is_local_trusted_host("example.internal"))

    def test_rejects_public_host_as_local_trusted(self) -> None:
        with self.assertRaises(AllowlistError):
            InferenceAllowlist.from_dict(
                {
                    "endpoints": [
                        {
                            "id": "bad-local",
                            "base_url": "https://api.example.com/v1",
                            "model": "demo",
                            "trust_zone": "local_trusted",
                            "priority": 1,
                            "capabilities": ["chat"],
                        }
                    ]
                }
            )

    def test_l3_never_routes_to_cloud_fallback(self) -> None:
        al = InferenceAllowlist.from_dict(
            {
                "cloud_fallback_enabled": True,
                "endpoints": [
                    {
                        "id": "local-spark",
                        "base_url": "http://192.168.10.57:8888/v1",
                        "model": "DeepSeek-V4.1-Flash-1017",
                        "trust_zone": "local_trusted",
                        "priority": 10,
                        "max_concurrency": 4,
                        "capabilities": ["distill", "chat"],
                    },
                    {
                        "id": "cloud-backup",
                        "base_url": "https://api.example.com/v1",
                        "model": "cloud-model",
                        "trust_zone": "cloud_fallback",
                        "priority": 90,
                        "max_concurrency": 2,
                        "capabilities": ["chat"],
                    },
                ],
            },
            hard_concurrency_caps={"local-spark": 4},
        )
        # Local healthy -> L3 uses local
        d1 = al.route(capability="chat", sensitivity="L3", allow_cloud_fallback=True, healthy_ids={"local-spark", "cloud-backup"})
        self.assertEqual(d1.mode, "inference")
        self.assertEqual(d1.endpoint.id, "local-spark")

        # Local down -> L3 MUST degrade to pure_retrieval_fallback (NEVER cloud)
        d2 = al.route(capability="chat", sensitivity="L3", allow_cloud_fallback=True, healthy_ids={"cloud-backup"})
        self.assertEqual(d2.mode, "pure_retrieval_fallback")
        self.assertIsNone(d2.endpoint)
        self.assertEqual(d2.reason, "l3_locked_local_unavailable")

        # Local down -> L2 with explicit cloud_fallback allowed uses cloud
        d3 = al.route(capability="chat", sensitivity="L2", allow_cloud_fallback=True, healthy_ids={"cloud-backup"})
        self.assertEqual(d3.mode, "inference")
        self.assertEqual(d3.endpoint.id, "cloud-backup")

        al = InferenceAllowlist.from_file(
            Path(__file__).resolve().parents[1] / "config" / "inference_allowlist.example.json",
            hard_concurrency_caps={"spark-cluster-ds1017": 4},
        )
        self.assertEqual(al.desensitized_summary()["enabled_local_trusted"], 1)

    def test_concurrency_cap_and_semaphore(self) -> None:
        with self.assertRaises(AllowlistError):
            InferenceAllowlist.from_dict(
                {
                    "endpoints": [
                        {
                            "id": "spark-ds",
                            "base_url": "http://192.168.10.57:8888/v1",
                            "model": "DeepSeek-V4.1-Flash-1017",
                            "trust_zone": "local_trusted",
                            "priority": 10,
                            "max_concurrency": 6,
                            "capabilities": ["distill"],
                        }
                    ]
                },
                hard_concurrency_caps={"spark-ds": 4},
            )

        al = InferenceAllowlist.from_dict(
            {
                "endpoints": [
                    {
                        "id": "spark-ds",
                        "base_url": "http://192.168.10.57:8888/v1",
                        "model": "DeepSeek-V4.1-Flash-1017",
                        "trust_zone": "local_trusted",
                        "priority": 10,
                        "max_concurrency": 2,
                        "capabilities": ["distill"],
                    }
                ]
            },
            hard_concurrency_caps={"spark-ds": 4},
        )
        with al.acquire_slot("spark-ds", blocking=False):
            with al.acquire_slot("spark-ds", blocking=False):
                with self.assertRaises(TimeoutError):
                    with al.acquire_slot("spark-ds", blocking=False):
                        pass


class ReceiptGuardTests(unittest.TestCase):
    def test_blocks_forbidden_keys_and_patterns(self) -> None:
        validate_desensitized_receipt({"stage": "ok", "count": 42, "tiers": {"P1": 10}})
        with self.assertRaises(PrivacyGuardError):
            validate_desensitized_receipt({"display_name": "Alice"})
        with self.assertRaises(PrivacyGuardError):
            validate_desensitized_receipt({"note": "found wxid_abc12345 in log"})
        with self.assertRaises(PrivacyGuardError):
            validate_desensitized_receipt({"room": "12345@chatroom"})
        with self.assertRaises(PrivacyGuardError):
            validate_desensitized_receipt({"key": "sk-1234567890abcdef"})
        with self.assertRaises(PrivacyGuardError):
            validate_desensitized_receipt({"long": "x" * 201})


class SessionPickerSyntheticTests(unittest.TestCase):
    def test_generate_picker_and_validate_policy_zero_pii_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            qdb = root / "query.sqlite"
            idb = root / "identity.sqlite"
            out_html = root / "session_picker_local_only.html"
            receipt_file = root / "receipt.json"

            qcon = sqlite3.connect(qdb)
            qcon.executescript(
                """
                CREATE TABLE conversations(conversation_id TEXT PRIMARY KEY, username TEXT, message_count INTEGER, last_timestamp_unix INTEGER);
                CREATE TABLE live_business_conversations(conversation_id TEXT PRIMARY KEY);
                CREATE TABLE messages(snapshot_local_message_id TEXT PRIMARY KEY, conversation_id TEXT, sent_at_unix INTEGER, sender_username TEXT);
                """
            )
            now = 1796000000
            qcon.executemany(
                "INSERT INTO conversations VALUES(?,?,?,?)",
                [
                    ("c-fh", "filehelper", 5, now),
                    ("c-p1", "wxid_friend01", 150, now),
                    ("c-g1", "111@chatroom", 250, now),
                    ("c-g0", "222@chatroom", 300, now),  # zero owner msgs -> excluded
                ],
            )
            rows = []
            for i in range(5):
                rows.append((f"m-fh-{i}", "c-fh", now - i * 60, "wxid_owner999"))
            for i in range(150):
                su = "wxid_owner999" if i % 2 == 0 else "wxid_friend01"
                rows.append((f"m-p1-{i}", "c-p1", now - i * 3600, su))
            for i in range(250):
                su = "wxid_owner999" if i % 4 == 0 else f"wxid_other{i % 5}"
                rows.append((f"m-g1-{i}", "c-g1", now - i * 3600, su))
            for i in range(300):
                rows.append((f"m-g0-{i}", "c-g0", now - i * 3600, f"wxid_stranger{i % 10}"))
            qcon.executemany("INSERT INTO messages VALUES(?,?,?,?)", rows)
            qcon.commit()
            qcon.close()

            icon = sqlite3.connect(idb)
            icon.executescript(
                """
                CREATE TABLE conversation_identity(conversation_id TEXT PRIMARY KEY, username TEXT, display_name TEXT);
                INSERT INTO conversation_identity VALUES('c-p1', 'wxid_friend01', '合成好友甲');
                INSERT INTO conversation_identity VALUES('c-g1', '111@chatroom', '合成核心小群');
                """
            )
            icon.commit()
            icon.close()

            receipt = generate_local_picker(
                query_db_path=qdb,
                identity_db_path=idb,
                output_html_path=out_html,
                min_private_msgs=100,
                min_group_msgs=200,
            )
            serialized = emit_desensitized_receipt(receipt, output_path=receipt_file)
            self.assertNotIn("合成好友甲", serialized)
            self.assertNotIn("wxid_", serialized)
            self.assertEqual(receipt["total_candidates_rendered"], 3)  # fh + p1 + g1 (g0 skipped)
            self.assertIn("合成好友甲", out_html.read_text(encoding="utf-8"))

            policy_path = root / "mvp_policy.json"
            policy_path.write_text(
                json.dumps(
                    {
                        "schema_version": "memory-mvp-policy-v1",
                        "lookback_days": 365,
                        "conversations": [
                            {
                                "conversation_id": "c-p1",
                                "alias_id": "P001",
                                "category": "private_1on1",
                                "tier": "P3_regular",
                                "domain": "personal_life",
                                "sensitivity": "L3",
                                "mvp_included": True,
                                "g2_anchor_only": False,
                                "estimated_mvp_msgs": 150,
                            },
                            {
                                "conversation_id": "c-fh",
                                "alias_id": "FH001",
                                "category": "filehelper",
                                "tier": "filehelper",
                                "domain": "engineering_dev",
                                "sensitivity": "L2",
                                "mvp_included": True,
                                "g2_anchor_only": False,
                                "estimated_mvp_msgs": 5,
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )
            pol_receipt = validate_mvp_policy(policy_path)
            pol_json = emit_desensitized_receipt(pol_receipt)
            self.assertEqual(pol_receipt["mvp_included_count"], 2)
            self.assertEqual(pol_receipt["total_l3_marked"], 1)
            self.assertNotIn("c-p1", pol_json)


if __name__ == "__main__":
    unittest.main()

"""Pure synthetic unit tests for WP-M3 local memory card distiller."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from wechat_archive.memory.cleaner import _init_clean_db, build_cjk_bigram_search_text
from wechat_archive.memory.distiller import run_distiller
from wechat_archive.memory.receipt import emit_desensitized_receipt


class DistillerSyntheticTests(unittest.TestCase):
    def test_distill_idempotency_l3_stickiness_and_conflict_queue(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_path = root / "mvp-clean.sqlite"
            cards_dir = root / "cards"
            sample_html = root / "cards_sample.html"
            conflicts_html = root / "conflicts.html"

            con = _init_clean_db(db_path)
            con.executemany(
                "INSERT INTO clean_messages VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [
                    ("m1", "c1", "P001", "private_1on1", "P1_core", "work-main", "L2", 1000, "2026-01-10 10:00", "owner_self", "我", "text", "方案选型定A", 0, 0, 0, "h1", "v1"),
                    ("m2", "c1", "P001", "private_1on1", "P1_core", "work-main", "L2", 2000, "2026-06-10 10:00", "owner_self", "我", "text", "方案选型改B", 0, 0, 0, "h2", "v1"),
                    ("m3", "c2", "P002", "private_1on1", "P1_core", "personal_life", "L3", 3000, "2026-07-01 09:00", "owner_self", "我", "text", "伴侣复查体检", 0, 1, 0, "h3", "v1"),
                ],
            )
            eps = [
                ("ep1", "c1", "P001", "private_1on1", "P1_core", "work-main", "L2", 0, 0, 1000, 1000, "2026-01-10", "2026-01-10", 1, 1, 0, 0, 0, 0, 25, '["m1"]', "我: 方案选型定A"),
                ("ep2", "c1", "P001", "private_1on1", "P1_core", "work-main", "L2", 0, 0, 2000, 2000, "2026-06-10", "2026-06-10", 1, 1, 0, 0, 0, 0, 25, '["m2"]', "我: 方案选型改B"),
                ("ep3", "c2", "P002", "private_1on1", "P1_core", "personal_life", "L3", 0, 0, 3000, 3000, "2026-07-01", "2026-07-01", 1, 1, 0, 0, 0, 0, 25, '["m3"]', "我: 伴侣复查体检"),
            ]
            for row in eps:
                con.execute(
                    "INSERT INTO episodes VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (*row, build_cjk_bigram_search_text(row[-1]), "v1"),
                )
            con.commit()
            con.close()

            def mock_llm(ep: dict) -> tuple[dict, str, int, int]:
                if ep["episode_id"] == "ep1":
                    return (
                        {"snr_tier": 3, "cards": [{"card_type": "decision", "entity_topic": "核心架构选型", "title": "采用方案A", "summary": "2026年1月确定采用方案A", "valid_from": "2026-01-10", "confidence": "high", "domain_hint": "work-main", "is_personal_l3": False}]},
                        "mock-ds", 100, 40,
                    )
                if ep["episode_id"] == "ep2":
                    return (
                        {"snr_tier": 3, "cards": [{"card_type": "decision", "entity_topic": "核心架构选型", "title": "改为方案B", "summary": "2026年6月改为方案B", "valid_from": "2026-06-10", "confidence": "high", "domain_hint": "work-main", "is_personal_l3": False}]},
                        "mock-ds", 100, 40,
                    )
                # Even if LLM mistakenly sets is_personal_l3=False on an L3 episode, sensitivity MUST remain L3!
                return (
                    {"snr_tier": 2, "cards": [{"card_type": "event", "entity_topic": "家庭日程", "title": "七月复查", "summary": "七月复查安排", "valid_from": "2026-07-01", "confidence": "high", "domain_hint": "personal_life", "is_personal_l3": False}]},
                    "mock-ds", 100, 40,
                )

            rec1 = run_distiller(
                db_path=db_path,
                cards_dir=cards_dir,
                llm_fn=mock_llm,
                sample_html_path=sample_html,
                conflicts_html_path=conflicts_html,
                max_workers=1,
            )
            serialized = emit_desensitized_receipt(rec1)
            self.assertNotIn("伴侣复查体检", serialized)
            self.assertEqual(rec1["cards_inserted_this_run"], 3)
            self.assertEqual(rec1["cards_by_sensitivity"]["L3"], 1)  # L3 stickiness verified!
            self.assertEqual(rec1["conflicts_queued_this_run"], 1)  # ep1 vs ep2 conflict queued non-destructively!
            self.assertEqual(rec1["mid_verified_ratio_pct"], 100.0)

            # Second run must be 100% idempotent (0 attempted, 0 duplicates)
            rec2 = run_distiller(db_path=db_path, cards_dir=cards_dir, llm_fn=mock_llm, max_workers=1)
            self.assertEqual(rec2["episodes_attempted"], 0)
            self.assertEqual(rec2["total_cards_in_db"], 3)


if __name__ == "__main__":
    unittest.main()

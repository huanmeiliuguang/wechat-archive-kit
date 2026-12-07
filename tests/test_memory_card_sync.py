"""Pure synthetic tests for WP-M3B human Markdown edit/delete sync & Go/No-Go #3 (<10s refresh)."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from wechat_archive.memory.ask_cli import search_memory_cards
from wechat_archive.memory.card_sync import sync_cards_from_markdown
from wechat_archive.memory.cleaner import _init_clean_db
from wechat_archive.memory.distiller import _write_card_markdown, ensure_memory_schema


class CardSyncSyntheticTests(unittest.TestCase):
    def test_human_edit_delete_add_and_conflict_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_path = root / "mvp-clean.sqlite"
            cards_dir = root / "cards"
            cards_dir.mkdir()

            con = _init_clean_db(db_path)
            ensure_memory_schema(con)

            # Seed two conflicting cards on the same topic
            c1 = {
                "card_id": "aaaa1111bbbb2222",
                "episode_id": "ep_1",
                "alias_id": "P001",
                "card_type": "decision",
                "entity_topic": "默认部署方案",
                "title": "旧结论：使用方案A",
                "summary": "早期讨论决定使用旧方案Alpha进行部署。",
                "domain": "work-main",
                "sensitivity": "L2",
                "valid_from": "2026-03-01",
                "valid_to": None,
                "status": "active",
                "superseded_by": None,
                "confidence": "high",
                "human_edited": 0,
                "source_message_ids_json": json.dumps(["m1"]),
                "mid_verification_status": "verified",
                "model": "ds",
                "distiller_version": "v1",
                "created_at": "2026-12-05T00:00:00Z",
                "markdown_relpath": "",
                "search_text": "默认 部署 方案 旧方案 alpha",
            }
            c2 = {
                **c1,
                "card_id": "cccc3333dddd4444",
                "episode_id": "ep_2",
                "title": "新结论：切换方案B",
                "summary": "最新评审改为使用方案Beta作为标准架构。",
                "valid_from": "2026-10-01",
                "source_message_ids_json": json.dumps(["m2"]),
                "search_text": "默认 部署 方案 方案 beta",
            }
            c1["markdown_relpath"] = _write_card_markdown(cards_dir, c1)
            c2["markdown_relpath"] = _write_card_markdown(cards_dir, c2)

            for c in (c1, c2):
                con.execute(
                    """
                    INSERT INTO memory_cards VALUES(
                        :card_id,:episode_id,:alias_id,:card_type,:entity_topic,:title,:summary,
                        :domain,:sensitivity,:valid_from,:valid_to,:status,:superseded_by,
                        :confidence,:human_edited,:source_message_ids_json,:mid_verification_status,
                        :model,:distiller_version,:created_at,:markdown_relpath,:search_text
                    )
                    """,
                    c,
                )
            con.execute(
                "INSERT INTO memory_conflicts VALUES('cf1','默认部署方案',?,?,'pending_review','2026-12-05T00:00:00Z')",
                (c1["card_id"], c2["card_id"]),
            )
            con.execute("INSERT INTO memory_cards_fts(memory_cards_fts) VALUES('rebuild')")
            con.commit()
            con.close()

            # 1) Human deletes old card c1 AND edits c2 summary + upgrades sensitivity to L3
            (cards_dir / c1["markdown_relpath"]).unlink()
            c2_path = cards_dir / c2["markdown_relpath"]
            edited_md = c2_path.read_text(encoding="utf-8")
            edited_md = edited_md.replace("sensitivity: L2", "sensitivity: L3")
            edited_md = edited_md.replace(
                "最新评审改为使用方案Beta作为标准架构。",
                "人工确认终版：全面切换为方案Gamma，废弃旧路线。",
            )
            c2_path.write_text(edited_md, encoding="utf-8")

            # 2) Human also creates a brand-new manual card in work-others/
            manual_dir = cards_dir / "work-others"
            manual_dir.mkdir(parents=True, exist_ok=True)
            (manual_dir / "manual_note.md").write_text(
                "---\n"
                "card_type: preference\n"
                "entity_topic: \"咖啡偏好\"\n"
                "domain: work-others\n"
                "sensitivity: L1\n"
                "valid_from: 2026-12-05\n"
                "status: active\n"
                "---\n\n"
                "# 日常手冲偏好\n\n"
                "偏好浅烘水洗耶加雪菲，不加糖奶。\n",
                encoding="utf-8",
            )

            receipt = sync_cards_from_markdown(db_path=db_path, cards_dir=cards_dir)
            self.assertTrue(receipt["sla_under_10s_passed"])
            self.assertEqual(receipt["deleted_cards"], 1)
            self.assertEqual(receipt["updated_human_edited_cards"], 1)
            self.assertEqual(receipt["added_manual_cards"], 1)
            self.assertEqual(receipt["conflicts_resolved"], 1)
            self.assertEqual(receipt["remaining_pending_conflicts"], 0)
            self.assertEqual(receipt["total_human_edited_cards"], 2)

            # 3) Verify old content ("Alpha" / "Beta") is NEVER recalled again!
            self.assertEqual(search_memory_cards(db_path=db_path, query="Alpha", max_sensitivity="L3"), [])
            self.assertEqual(search_memory_cards(db_path=db_path, query="Beta", max_sensitivity="L3"), [])

            # 4) Verify edited c2 is now L3 (blocked from L2, recalled in L3 with new "Gamma" text!)
            self.assertEqual(search_memory_cards(db_path=db_path, query="Gamma", max_sensitivity="L2"), [])
            hits_l3 = search_memory_cards(db_path=db_path, query="Gamma", max_sensitivity="L3")
            self.assertEqual([h["card_id"] for h in hits_l3], [c2["card_id"]])

            # 5) Verify manually authored card is searchable in work-others
            hits_manual = search_memory_cards(
                db_path=db_path, query="耶加雪菲", max_sensitivity="L2", allowed_domains=["work-others"]
            )
            self.assertEqual(len(hits_manual), 1)

            # 6) Verify idempotent second run changes nothing
            rec2 = sync_cards_from_markdown(db_path=db_path, cards_dir=cards_dir)
            self.assertEqual(rec2["added_manual_cards"], 0)
            self.assertEqual(rec2["updated_human_edited_cards"], 0)
            self.assertEqual(rec2["deleted_cards"], 0)


if __name__ == "__main__":
    unittest.main()

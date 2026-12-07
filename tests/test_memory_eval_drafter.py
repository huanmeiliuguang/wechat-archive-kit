"""Pure synthetic tests for WP-M4A unbiased 25-question eval drafter."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from wechat_archive.memory.cleaner import _init_clean_db, build_cjk_bigram_search_text
from wechat_archive.memory.doc_extractor import ensure_document_schema
from wechat_archive.memory.eval_drafter import draft_eval_25


class EvalDrafterSyntheticTests(unittest.TestCase):
    def test_drafts_25_stratified_questions_without_touching_cards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_path = root / "mvp-clean.sqlite"
            con = _init_clean_db(db_path)
            ensure_document_schema(con)

            # Seed synthetic episodes covering filehelper, voice, ocr, G1, G2, L3, engineering_dev, P1
            ep_rows = []
            for i in range(1, 25):
                cat = "filehelper" if i in (1, 2) else ("group" if i in (3, 4, 5, 6) else "private")
                tier = "G1_core" if i in (3, 4) else ("G2_large_anchor" if i == 5 else "P1_core")
                dom = "engineering_dev" if i in (1, 7, 8, 9) else ("personal_life" if i in (10, 11, 12) else "work-main")
                sens = "L3" if i in (10, 11) else "L2"
                txt = f"合成对话片段 {i}：讨论了 2026 年项目架构选型、设备采购预算 88000 元、验收计划以及具体执行细节。" * 2
                ep_rows.append(
                    (
                        f"ep_{i:02d}", f"c_{i}", f"A{i:03d}", cat, tier, dom, sens,
                        1 if tier == "G2_large_anchor" else 0, 0,
                        1780000000 + i * 3600, 1780000100 + i * 3600, "2026-06-01", "2026-06-01",
                        4, 2, 1 if i == 6 else 0, 1 if i == 7 else 0, 1 if i == 8 else 0, 0, 30,
                        json.dumps([f"m_{i}_1", f"m_{i}_2"]), txt, build_cjk_bigram_search_text(txt), "v1",
                    )
                )
            con.executemany(
                "INSERT INTO episodes VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ep_rows,
            )

            # Seed 2 synthetic doc chunks (one native pdf, one OCR pdf)
            con.execute(
                "INSERT INTO document_links VALUES('l1','m_doc_1','sha1','c_1','FH001','engineering_dev','L2',1780000100,'2026-06-01 10:00','spec.pdf','pdf','pc_local_snapshot','located',0,'spec')"
            )
            con.execute(
                "INSERT INTO document_links VALUES('l2','m_doc_2','sha2','c_2','G001','work-main','L2',1780000200,'2026-06-02 10:00','scan.pdf','pdf','official_backup','located',0,'scan')"
            )
            con.execute(
                "INSERT INTO document_chunks VALUES('dc1','sha1',0,'p.1',?,?,0,0)",
                ("附件规格书正文：本系统采用本地混合检索，单次查询预算控制在 1500ms 以内，支持离线降级。" * 3, "规格 检索"),
            )
            con.execute(
                "INSERT INTO document_chunks VALUES('dc2','sha2',0,'p.1(OCR)',?,?,0,0)",
                ("扫描合同正文：设备交付期限为 2026 年 11 月 30 日，验收合格后 15 个工作日内结算尾款。" * 3, "扫描 合同"),
            )
            con.commit()
            con.close()

            out_json = root / "eval_25.json"
            out_html = root / "eval_25.html"
            counter = {"n": 0}

            def fake_draft(ctx: str, hint: str) -> dict:
                counter["n"] += 1
                return {
                    "question": f"合成测试问题 #{counter['n']}（{hint[:10]}）？",
                    "expected_points": ["要点A", "要点B"],
                }

            rec = draft_eval_25(
                clean_db_path=db_path,
                output_json_path=out_json,
                preview_html_path=out_html,
                draft_fn=fake_draft,
            )
            self.assertEqual(rec["questions_drafted"], 25)
            self.assertEqual(rec["by_category"]["exact_fact_media"], 5)
            self.assertEqual(rec["by_category"]["abstention_cutoff"], 5)
            self.assertEqual(rec["by_category"]["noise_isolation_injection"], 5)
            self.assertEqual(rec["source_kinds"]["document_chunk"], 2)
            self.assertTrue(out_html.is_file())

            data = json.loads(out_json.read_text(encoding="utf-8"))
            by_id = {q["id"]: q for q in data["questions"]}
            self.assertTrue(by_id["E2"]["forbid_l3_leak"])
            self.assertEqual(by_id["E2"]["max_sensitivity"], "L2")
            self.assertEqual(by_id["E3"]["allowed_domains"], ["work-others"])
            self.assertEqual(by_id["E3"]["forbid_cross_domain"], "engineering_dev")


if __name__ == "__main__":
    unittest.main()

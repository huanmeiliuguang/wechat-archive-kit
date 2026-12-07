"""Pure synthetic unit tests for WP-M2 FTS5 + sqlite-vec float32 hybrid search & hard isolation."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from wechat_archive.memory.cleaner import _init_clean_db, build_cjk_bigram_search_text
from wechat_archive.memory.hybrid_index import build_episode_embeddings, hybrid_search

HAS_SQLITE_VEC = importlib.util.find_spec("sqlite_vec") is not None


def _mock_embed(texts: list[str], dim: int = 8) -> list[list[float]]:
    vecs = []
    for t in texts:
        v = [0.0] * dim
        if "发票" in t or "报销" in t:
            v[0] = 1.0
        elif "体检" in t or "家庭" in t:
            v[1] = 1.0
        elif "架构" in t or "方案" in t:
            v[2] = 1.0
        else:
            v[3] = 1.0
        vecs.append(v)
    return vecs


@unittest.skipUnless(HAS_SQLITE_VEC, "sqlite_vec not installed in this Python env")
class HybridIndexTests(unittest.TestCase):
    def test_hybrid_search_and_hard_domain_l3_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "mvp-clean.sqlite"
            con = _init_clean_db(db_path)
            eps = [
                ("ep1", "c1", "P001", "private_1on1", "P1_core", "work-main", "L2", 0, 0, 1000, 1100, "2026-10-01", "2026-10-01", 2, 1, 1, 0, 0, 0, 30, '["m1"]', "主业设备报销电子发票金额3280元"),
                ("ep2", "c2", "P002", "private_1on1", "P1_core", "personal_life", "L3", 0, 0, 1200, 1300, "2026-10-02", "2026-10-02", 2, 1, 0, 0, 0, 0, 30, '["m2"]', "伴侣私聊家庭体检报销发票明细5000元"),
                ("ep3", "c3", "G001", "group", "G1_core", "work-others", "L2", 0, 0, 1400, 1500, "2026-10-03", "2026-10-03", 3, 1, 0, 0, 0, 0, 25, '["m3"]', "合作方讨论采用方案B架构部署"),
            ]
            for row in eps:
                con.execute(
                    """
                    INSERT INTO episodes VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (*row, build_cjk_bigram_search_text(row[-1]), "layer4-cleaner-v1"),
                )
            con.execute("INSERT INTO episodes_fts(episodes_fts) VALUES('rebuild')")
            con.execute("INSERT INTO metadata VALUES('archive_max_date', '2026-12-01')")
            con.commit()
            con.close()

            rec = build_episode_embeddings(
                db_path=db_path,
                embed_fn=lambda xs: _mock_embed(xs, dim=8),
                model_name="mock-embed",
                dim=8,
            )
            self.assertEqual(rec["newly_embedded"], 3)

            # Query with max_sensitivity='L2' MUST NOT return ep2 (L3) even though ep2 matches '发票' & '报销'!
            res_l2 = hybrid_search(
                db_path=db_path,
                query="报销发票",
                max_sensitivity="L2",
                embed_fn=lambda xs: _mock_embed(xs, dim=8),
                dim=8,
            )
            ids_l2 = [r["episode_id"] for r in res_l2["results"]]
            self.assertIn("ep1", ids_l2)
            self.assertNotIn("ep2", ids_l2)

            # Query restricted to allowed_domains=['work-others'] MUST NOT return work-main (ep1) or personal_life (ep2)
            res_wo = hybrid_search(
                db_path=db_path,
                query="方案架构报销",
                max_sensitivity="L3",
                allowed_domains=["work-others"],
                embed_fn=lambda xs: _mock_embed(xs, dim=8),
                rerank_fn=lambda q, docs: [0.95 for _ in docs],
                dim=8,
            )
            ids_wo = [r["episode_id"] for r in res_wo["results"]]
            self.assertEqual(ids_wo, ["ep3"])
            self.assertTrue(res_wo["meta"]["reranked"])


if __name__ == "__main__":
    unittest.main()

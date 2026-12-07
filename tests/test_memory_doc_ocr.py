"""Pure synthetic tests for WP-M1B-OCR scanned PDF local vision OCR & L3 auto-upgrade."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from wechat_archive.memory.cleaner import _init_clean_db
from wechat_archive.memory.doc_extractor import run_doc_extraction
from wechat_archive.memory.doc_ocr import run_scanned_pdf_ocr
from wechat_archive.memory.hybrid_index import search_document_chunks

HAS_PYMUPDF = importlib.util.find_spec("pymupdf") is not None


@unittest.skipUnless(HAS_PYMUPDF, "pymupdf not installed")
class ScannedPdfOcrSyntheticTests(unittest.TestCase):
    def test_scanned_pdf_ocr_and_l3_auto_upgrade(self) -> None:
        import pymupdf

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mvp_db = root / "mvp-clean.sqlite"
            q_db = root / "query.sqlite"
            policy_p = root / "policy.json"
            packs_dir = root / "packs"
            packs_dir.mkdir()

            # Build 2 blank-text PDFs (simulating scanned image-only PDFs)
            d1 = pymupdf.open()
            d1.new_page()
            pdf1 = d1.tobytes()
            d1.close()
            sha1 = hashlib.sha256(pdf1).hexdigest()

            d2 = pymupdf.open()
            d2.new_page()
            d2.new_page()
            pdf2 = d2.tobytes()
            d2.close()
            sha2 = hashlib.sha256(pdf2).hexdigest()

            (packs_dir / "pack-000000.bin").write_bytes(pdf1 + pdf2)

            policy_p.write_text(
                json.dumps(
                    {
                        "conversations": [
                            {"conversation_id": "conv_fh", "alias_id": "FH001", "category": "filehelper", "domain": "personal_life", "sensitivity": "L2"},
                            {"conversation_id": "conv_wm", "alias_id": "G001", "category": "group", "domain": "work-main", "sensitivity": "L2"},
                        ]
                    }
                ),
                encoding="utf-8",
            )

            mcon = _init_clean_db(mvp_db)
            mcon.executemany(
                "INSERT INTO clean_messages VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [
                    ("m_scan_med", "conv_fh", "FH001", "filehelper", "P1_core", "personal_life", "L2", 1780000001, "2026-06-01 10:00", "owner", "我", "file_attachment", "[文件附件] scan1.pdf", 0, 0, 0, "h1", "v1"),
                    ("m_scan_biz", "conv_wm", "G001", "group", "G1_core", "work-main", "L2", 1780000002, "2026-06-02 10:00", "other", "同事", "file_attachment", "[文件附件] scan2.pdf", 0, 0, 0, "h2", "v1"),
                ],
            )
            mcon.commit()
            mcon.close()

            qcon = sqlite3.connect(q_db)
            qcon.executescript(
                """
                CREATE TABLE messages(snapshot_local_message_id TEXT PRIMARY KEY, conversation_id TEXT, local_id INTEGER, create_time_raw INTEGER, sent_at_unix INTEGER, local_type INTEGER, body TEXT);
                CREATE TABLE official_preferred_media(snapshot_local_message_id TEXT PRIMARY KEY, availability_status TEXT, object_sha256 TEXT, pack_id INTEGER, pack_offset INTEGER, pack_length INTEGER);
                """
            )
            qcon.executemany(
                "INSERT INTO messages VALUES(?,?,?,?,?,?,?)",
                [
                    ("m_scan_med", "conv_fh", 1, 1780000001, 1780000001, 49, "<msg><appmsg><title>scan1.pdf</title><appattach><fileext>pdf</fileext></appattach></appmsg></msg>"),
                    ("m_scan_biz", "conv_wm", 2, 1780000002, 1780000002, 49, "<msg><appmsg><title>scan2.pdf</title><appattach><fileext>pdf</fileext></appattach></appmsg></msg>"),
                ],
            )
            qcon.executemany(
                "INSERT INTO official_preferred_media VALUES(?,?,?,?,?,?)",
                [
                    ("m_scan_med", "opaque_or_unsupported", sha1, 0, 0, len(pdf1)),
                    ("m_scan_biz", "opaque_or_unsupported", sha2, 0, len(pdf1), len(pdf2)),
                ],
            )
            qcon.commit()
            qcon.close()

            rec1 = run_doc_extraction(
                mvp_db_path=mvp_db,
                query_db_path=q_db,
                policy_path=policy_p,
                official_packs_dir=packs_dir,
            )
            self.assertEqual(rec1["asset_status_breakdown"]["needs_ocr"], 2)

            call_idx = {"n": 0}

            def fake_ocr(_jpeg: bytes) -> tuple[str, str]:
                call_idx["n"] += 1
                if call_idx["n"] == 1:
                    return "个人体检报告扫描件：血常规指标正常，复查时间2026-10。", "mock-ocr"
                return "供应商采购合同扫描件：设备验收金额为 95000 元。", "mock-ocr"

            rec_ocr = run_scanned_pdf_ocr(
                mvp_db_path=mvp_db,
                query_db_path=q_db,
                official_packs_dir=packs_dir,
                max_pages_per_pdf=5,
                max_workers=1,
                ocr_fn=fake_ocr,
            )
            self.assertEqual(rec_ocr["pdfs_ocr_extracted"], 2)
            self.assertEqual(rec_ocr["remaining_needs_ocr"], 0)
            self.assertEqual(rec_ocr["l3_auto_upgraded_links"], 1)  # Only m_scan_med upgraded!

            # L2 search MUST return BOTH OCR'd pages of contract scan (95000) and BLOCK medical scan!
            hits_l2 = search_document_chunks(db_path=mvp_db, query="扫描件 体检 合同 95000", max_sensitivity="L2")
            self.assertEqual(len(hits_l2), 2)
            self.assertEqual({h["source_message_id"] for h in hits_l2}, {"m_scan_biz"})

            # L3 search finds personal medical scan!
            hits_l3 = search_document_chunks(db_path=mvp_db, query="个人体检报告 血常规", max_sensitivity="L3")
            self.assertEqual([h["source_message_id"] for h in hits_l3], ["m_scan_med"])


if __name__ == "__main__":
    unittest.main()

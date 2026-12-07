"""Synthetic zero-PII unit tests for WP-M5 v2 document triage and tiered retrieval filtering."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from wechat_archive.memory.doc_triage import deterministic_rule_triage, run_doc_triage
from wechat_archive.memory.hybrid_index import build_cjk_bigram_search_text, search_document_chunks


def _seed_synthetic_db(db_path: Path) -> None:
    con = sqlite3.connect(str(db_path))
    con.executescript(
        """
        CREATE TABLE clean_messages (
            mid TEXT PRIMARY KEY,
            sender_role TEXT,
            tier TEXT
        );
        CREATE TABLE document_assets (
            file_sha256 TEXT PRIMARY KEY,
            source_channel TEXT,
            ext TEXT,
            detected_format TEXT,
            byte_size INTEGER,
            page_or_sheet_count INTEGER,
            extract_status TEXT,
            char_count INTEGER,
            chunk_count INTEGER
        );
        CREATE TABLE document_links (
            link_id TEXT PRIMARY KEY,
            source_message_id TEXT,
            file_sha256 TEXT,
            conversation_id TEXT,
            alias_id TEXT,
            domain TEXT,
            sensitivity TEXT,
            sent_at_unix INTEGER,
            sent_time TEXT,
            file_title TEXT,
            file_ext TEXT,
            source_channel TEXT,
            locate_status TEXT,
            l3_auto_upgraded INTEGER,
            title_search_text TEXT
        );
        CREATE TABLE document_chunks (
            chunk_id TEXT PRIMARY KEY,
            file_sha256 TEXT,
            chunk_index INTEGER,
            page_or_sheet TEXT,
            chunk_text TEXT,
            search_text TEXT
        );
        CREATE VIRTUAL TABLE document_chunks_fts USING fts5(
            search_text,
            content='document_chunks',
            content_rowid='rowid'
        );
        """
    )
    con.execute("INSERT INTO clean_messages VALUES ('m1', 'owner', 'filehelper')")
    con.execute("INSERT INTO clean_messages VALUES ('m2', 'owner', 'P1_core')")

    # Doc 1: Veterinary compendium DOCX -> M3_reference_cold
    con.execute(
        "INSERT INTO document_assets VALUES ('sha_book', 'pc', '.docx', 'docx', 9000000, 120, 'extracted', 250000, 1)"
    )
    con.execute(
        "INSERT INTO document_links VALUES ('l1', 'm1', 'sha_book', 'c1', 'a1', 'engineering_dev', 'L2', 1700000001, '2025-01-01 10:00:00', '某专业外科学_全套资料_合订本.docx', '.docx', 'pc', 'located', 0, '')"
    )
    txt1 = "第一章 外科手术基础与本地算力检索对比"
    con.execute("INSERT INTO document_chunks VALUES ('chk_book', 'sha_book', 0, 'p.1', ?, ?)", (txt1, build_cjk_bigram_search_text(txt1)))

    # Doc 2: Primary business HR schedule -> M2_work_main_ops (NOT M1)
    con.execute(
        "INSERT INTO document_assets VALUES ('sha_hr', 'pc', '.xlsx', 'xlsx', 40000, 3, 'extracted', 4500, 1)"
    )
    con.execute(
        "INSERT INTO document_links VALUES ('l2', 'm2', 'sha_hr', 'c2', 'a2', 'engineering_dev', 'L2', 1700000002, '2026-03-01 10:00:00', '2026年3月团队排班与岗位补助表.xlsx', '.xlsx', 'pc', 'located', 0, '')"
    )
    txt2 = "2026年3月团队排班与岗位补助核算表"
    con.execute("INSERT INTO document_chunks VALUES ('chk_hr', 'sha_hr', 0, 's1', ?, ?)", (txt2, build_cjk_bigram_search_text(txt2)))

    # Doc 3: Personal authored design note -> LLM -> M1_personal_self
    con.execute(
        "INSERT INTO document_assets VALUES ('sha_note', 'pc', '.docx', 'docx', 20000, 4, 'extracted', 3200, 1)"
    )
    con.execute(
        "INSERT INTO document_links VALUES ('l3', 'm2', 'sha_note', 'c2', 'a2', 'engineering_dev', 'L2', 1700000003, '2026-05-01 10:00:00', '本地算力部署方案复盘.docx', '.docx', 'pc', 'located', 0, '')"
    )
    txt3 = "2026年本人本地算力集群部署复盘与外科手术检索测试"
    con.execute("INSERT INTO document_chunks VALUES ('chk_note', 'sha_note', 0, 'p.1', ?, ?)", (txt3, build_cjk_bigram_search_text(txt3)))

    con.execute("INSERT INTO document_chunks_fts(rowid, search_text) SELECT rowid, search_text FROM document_chunks")
    con.commit()
    con.close()


def test_v2_rules_separate_books_and_work_hr_ops() -> None:
    book = deterministic_rule_triage(
        extract_status="extracted",
        detected_format="docx",
        page_or_sheet_count=10,
        char_count=130000,
        file_title="深入理解分布式系统_全套架构资料_中文合订本.docx",
        ownership_signal="self_sent",
        head_text="目录 第一章",
    )
    assert book is not None and book[0] == "reference_reading" and book[1] == "M3_reference_cold"

    hr = deterministic_rule_triage(
        extract_status="extracted",
        detected_format="xlsx",
        page_or_sheet_count=2,
        char_count=8000,
        file_title="2025年社会保险与入职员工确认表.xlsx",
        ownership_signal="peer_sent_direct",
        head_text="姓名 参保基数",
    )
    assert hr is not None and hr[0] == "work_main_hr_admin" and hr[1] == "M2_work_main_ops"

    ops = deterministic_rule_triage(
        extract_status="extracted",
        detected_format="pdf",
        page_or_sheet_count=8,
        char_count=12000,
        file_title="某型号服务器设备彩页与报价单.pdf",
        ownership_signal="peer_sent_direct",
        head_text="设备参数 报价",
    )
    assert ops is not None and ops[0] == "work_main_procurement_ops" and ops[1] == "M2_work_main_ops"


def test_v2_triage_and_retrieval_filtering(tmp_path: Path) -> None:
    db = tmp_path / "synthetic.sqlite"
    _seed_synthetic_db(db)

    def _mock_llm(prompt: str):
        assert "本地算力部署方案复盘.docx" in prompt
        return (
            {"doc_category": "personal_authored", "brief_note": "本人编写的本地算力部署复盘", "confidence": 0.95},
            {"prompt_tokens": 120, "completion_tokens": 30},
        )

    rec = run_doc_triage(
        db_path=db,
        triage_fn=_mock_llm,
        reset=True,
        receipt_path=tmp_path / "receipt.json",
        sample_html_path=tmp_path / "sample_local_only.html",
    )
    assert rec["total_triaged"] == 3
    assert rec["rule_triaged_this_run"] == 2
    assert rec["llm_triaged_this_run"] == 1
    assert rec["by_memory_tier"]["M1_personal_self"]["docs"] == 1
    assert rec["by_memory_tier"]["M2_work_main_ops"]["docs"] == 1
    assert rec["by_memory_tier"]["M3_reference_cold"]["docs"] == 1

    # Default search excludes M3 book
    res_default = search_document_chunks(
        db_path=db,
        query="外科手术",
        max_sensitivity="L2",
        allowed_domains=["engineering_dev"],
        include_reference=False,
    )
    assert [r["file_sha256"] for r in res_default] == ["sha_note"]

    # Explicit include_reference recalls M3 book too
    res_all = search_document_chunks(
        db_path=db,
        query="外科手术",
        max_sensitivity="L2",
        allowed_domains=["engineering_dev"],
        include_reference=True,
    )
    assert {r["file_sha256"] for r in res_all} == {"sha_note", "sha_book"}


def test_custom_rules_config(tmp_path: Path) -> None:
    import json
    from wechat_archive.memory.doc_triage import load_custom_rules

    cfg_path = tmp_path / "triage_rules.json"
    cfg_path.write_text(
        json.dumps(
            {
                "work_branch_abbreviations": ["hq", "branch01"],
                "domain_book_keywords": ["临床指南"],
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    rules = load_custom_rules(cfg_path)
    hit_branch = deterministic_rule_triage(
        extract_status="extracted",
        detected_format="xlsx",
        page_or_sheet_count=2,
        char_count=3200,
        file_title="branch01_2025H1.xlsx",
        ownership_signal="peer_sent_direct",
        head_text="上半年运营汇总",
        custom_rules=rules,
    )
    assert hit_branch is not None and hit_branch[0] == "work_main_procurement_ops"

    hit_book = deterministic_rule_triage(
        extract_status="extracted",
        detected_format="pdf",
        page_or_sheet_count=180,
        char_count=90000,
        file_title="行业临床指南合订本.pdf",
        ownership_signal="group_peer_only",
        head_text="第一章 导论",
        custom_rules=rules,
    )
    assert hit_book is not None and hit_book[0] == "domain_reference_reading" and hit_book[1] == "M3_reference_cold"

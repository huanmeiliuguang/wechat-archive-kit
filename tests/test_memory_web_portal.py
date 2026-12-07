"""Synthetic unit & integration tests for Phase 3 pure-intranet web portal."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import threading
import urllib.error
import urllib.request

import pytest

from wechat_archive.memory.cleaner import build_cjk_bigram_search_text
from wechat_archive.memory.distiller import ensure_memory_schema
from wechat_archive.memory.web_portal import (
    MemoryPortalHTTPServer,
    PortalConfig,
    parse_bind_specs,
    validate_bind_host,
)


def _build_synthetic_portal_db(tmp_path: Path) -> tuple[Path, Path]:
    db_path = tmp_path / "archive-clean.sqlite"
    cards_dir = tmp_path / "cards"
    (cards_dir / "work-main").mkdir(parents=True, exist_ok=True)
    (cards_dir / "personal_life").mkdir(parents=True, exist_ok=True)

    con = sqlite3.connect(db_path)
    con.executescript(
        """
        CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT INTO metadata VALUES('archive_max_date', '2026-07-26');
        CREATE TABLE episodes(
            episode_id TEXT PRIMARY KEY,
            alias_id TEXT NOT NULL,
            category TEXT NOT NULL,
            tier TEXT NOT NULL,
            domain TEXT NOT NULL,
            sensitivity TEXT NOT NULL,
            start_ts INTEGER NOT NULL,
            end_ts INTEGER NOT NULL,
            start_date TEXT NOT NULL,
            end_date TEXT NOT NULL,
            message_count INTEGER NOT NULL,
            owner_msg_count INTEGER NOT NULL,
            g2_anchor_only INTEGER NOT NULL,
            cold_expand_minutes INTEGER NOT NULL,
            snr_prior_score INTEGER NOT NULL,
            source_message_ids_json TEXT NOT NULL,
            episode_text TEXT NOT NULL,
            search_text TEXT NOT NULL
        );
        CREATE VIRTUAL TABLE episodes_fts USING fts5(search_text, content='episodes', content_rowid='rowid');
        CREATE TABLE document_assets(
            file_sha256 TEXT PRIMARY KEY,
            byte_size INTEGER NOT NULL,
            detected_format TEXT NOT NULL,
            extraction_status TEXT NOT NULL,
            page_or_sheet_count INTEGER NOT NULL,
            char_count INTEGER NOT NULL,
            chunk_count INTEGER NOT NULL,
            extractor_version TEXT NOT NULL,
            extracted_at TEXT NOT NULL
        );
        CREATE TABLE document_links(
            link_id TEXT PRIMARY KEY,
            source_message_id TEXT NOT NULL,
            alias_id TEXT NOT NULL,
            domain TEXT NOT NULL,
            sensitivity TEXT NOT NULL,
            sent_at_unix INTEGER NOT NULL,
            sent_time TEXT NOT NULL,
            file_title TEXT NOT NULL,
            file_ext TEXT NOT NULL,
            source_channel TEXT NOT NULL,
            file_sha256 TEXT,
            locate_status TEXT NOT NULL
        );
        CREATE TABLE document_chunks(
            chunk_id TEXT PRIMARY KEY,
            file_sha256 TEXT NOT NULL,
            chunk_index INTEGER NOT NULL,
            page_or_sheet TEXT NOT NULL,
            chunk_text TEXT NOT NULL,
            search_text TEXT NOT NULL
        );
        CREATE VIRTUAL TABLE document_chunks_fts USING fts5(search_text, content='document_chunks', content_rowid='rowid');
        """
    )
    ensure_memory_schema(con)

    # Insert 3 domain/sensitivity isolated episodes
    ep_rows = [
        ("ep_wm_l2", "A1", "work_dm", "T1", "work-main", "L2", 1710000000, 1710000600, "2024-03-10", "2024-03-10",
         2, 1, 0, 0, 80, '["mid_wm_1"]', "主业项目2024年预算方案确定为120万元"),
        ("ep_wo_l2", "A2", "work_dm", "T1", "work-others", "L2", 1710000000, 1710000600, "2024-03-11", "2024-03-11",
         2, 1, 0, 0, 80, '["mid_wo_1"]', "其他业务独立报价方案2024年为999万元"),
        ("ep_pl_l3", "A3", "family_dm", "T1", "personal_life", "L3", 1710000000, 1710000600, "2024-03-12", "2024-03-12",
         2, 1, 0, 0, 90, '["mid_l3_1"]', "个人高敏体检方案与银行账户预算密级L3"),
    ]
    for row in ep_rows:
        con.execute(
            "INSERT INTO episodes VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (*row, build_cjk_bigram_search_text(row[-1])),
        )
    con.execute("INSERT INTO episodes_fts(episodes_fts) VALUES('rebuild')")

    # Insert 1 synthetic document chunk
    con.execute(
        "INSERT INTO document_assets VALUES('sha_doc_1', 1024, 'pdf', 'ok', 2, 100, 1, 'v1', '2026-12-06T00:00:00Z')"
    )
    con.execute(
        "INSERT INTO document_links VALUES('lnk1', 'mid_doc_1', 'A1', 'work-main', 'L2', 1710000000, '2024-03-10T10:00:00', '2024预算方案.pdf', 'pdf', 'official_backup', 'sha_doc_1', 'located')"
    )
    doc_txt = "附件正文：2024年度预算方案最终签批总额120万元。"
    con.execute(
        "INSERT INTO document_chunks VALUES('chk_1', 'sha_doc_1', 0, 'page_1', ?, ?)",
        (doc_txt, build_cjk_bigram_search_text(doc_txt)),
    )
    con.execute("INSERT INTO document_chunks_fts(document_chunks_fts) VALUES('rebuild')")

    # Write 1 Markdown card on disk and sync later via API
    (cards_dir / "work-main" / "card_wm_1.md").write_text(
        """---
card_id: "card_wm_1"
episode_id: "ep_wm_l2"
alias_id: "A1"
card_type: "decision"
entity_topic: "2024预算方案"
domain: "work-main"
sensitivity: "L2"
valid_from: "2024-03-10"
valid_to: null
status: "active"
confidence: "high"
source_message_ids: ["mid_wm_1"]
---

# 2024年预算方案拍板

主业项目2024年预算方案确定为120万元。
""",
        encoding="utf-8",
    )
    con.commit()
    con.close()
    return db_path, cards_dir


def test_bind_host_guard_fail_closed() -> None:
    assert validate_bind_host("127.0.0.1") == "127.0.0.1"
    assert validate_bind_host("localhost") == "127.0.0.1"
    assert validate_bind_host("192.168.1.24") == "192.168.1.24"
    assert validate_bind_host("100.118.240.112") == "100.118.240.112"

    for forbidden in ("0.0.0.0", "::", "8.8.8.8", "1.1.1.1", "example.com", ""):
        with pytest.raises(ValueError):
            validate_bind_host(forbidden)

    binds = parse_bind_specs(["127.0.0.1:18790", "100.118.240.112:18790"], "127.0.0.1", 18790)
    assert binds == [("127.0.0.1", 18790), ("100.118.240.112", 18790)]


def test_portal_health_sync_and_isolated_ask(tmp_path: Path) -> None:
    db_path, cards_dir = _build_synthetic_portal_db(tmp_path)
    cfg = PortalConfig(db_path=db_path, cards_dir=cards_dir, allowlist_path=None, allow_cloud_fallback=False)
    srv = MemoryPortalHTTPServer(("127.0.0.1", 0), cfg)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"
    try:
        # 1. GET / returns HTML with security headers
        with urllib.request.urlopen(base + "/") as resp:
            assert resp.status == 200
            assert resp.headers.get("X-Frame-Options") == "DENY"
            assert resp.headers.get("X-Content-Type-Options") == "nosniff"
            html = resp.read().decode("utf-8")
            assert "个人微信 15 年本地档案馆" in html

        # 2. POST /api/sync-cards indexes Markdown card into SQLite FTS5
        req = urllib.request.Request(base + "/api/sync-cards", data=b"{}", method="POST")
        with urllib.request.urlopen(req) as resp:
            sync_res = json.loads(resp.read().decode("utf-8"))
        assert sync_res["added_manual_cards"] == 1
        assert sync_res["total_active_cards"] == 1

        # 3. GET /health reflects counts & archive_max_date
        with urllib.request.urlopen(base + "/health") as resp:
            health = json.loads(resp.read().decode("utf-8"))
        assert health["status"] == "ok"
        assert health["archive_max_date"] == "2026-07-26"
        assert health["stats"]["cards_active_count"] == 1
        assert health["stats"]["doc_chunks_count"] == 1
        assert health["stats"]["episodes_count"] == 3

        # 4. POST /api/ask in work-main @ L2: zero work-others & zero L3 leak
        payload = json.dumps({
            "query": "2024年 预算 方案",
            "domains": ["work-main"],
            "max_sensitivity": "L2",
            "retrieval_only": True,
        }).encode("utf-8")
        req = urllib.request.Request(
            base + "/api/ask",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            ask_res = json.loads(resp.read().decode("utf-8"))
        assert ask_res["mode"] == "pure_retrieval_fallback"
        assert ask_res["archive_max_date"] == "2026-07-26"
        assert len(ask_res["cards"]) == 1
        assert len(ask_res["doc_chunks"]) == 1
        assert len(ask_res["episodes"]) == 1
        assert all(x["domain"] == "work-main" and x["sensitivity"] != "L3" for x in ask_res["episodes"])

        # 5. POST /api/ask with L3 unlocks personal_life L3 locally
        payload_l3 = json.dumps({
            "query": "体检 方案 预算",
            "domains": ["personal_life"],
            "max_sensitivity": "L3",
            "retrieval_only": True,
        }).encode("utf-8")
        req = urllib.request.Request(
            base + "/api/ask",
            data=payload_l3,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            l3_res = json.loads(resp.read().decode("utf-8"))
        assert l3_res["effective_sensitivity"] == "L3"
        assert any(e["episode_id"] == "ep_pl_l3" for e in l3_res["episodes"])

        # 6. Invalid sensitivity rejected with 400
        bad = json.dumps({"query": "test", "max_sensitivity": "L9"}).encode("utf-8")
        req = urllib.request.Request(
            base + "/api/ask",
            data=bad,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(req)
        assert exc_info.value.code == 400
    finally:
        srv.shutdown()
        srv.server_close()

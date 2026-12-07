"""Synthetic unit tests for local-only Chinese image caption + OCR enricher."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import sqlite3

import pytest

from wechat_archive.memory.cleaner import build_cjk_bigram_search_text
from wechat_archive.memory.image_zh_enricher import (
    VisionEndpoint,
    apply_enrichment_to_archive,
    format_combined_image_text,
    parse_endpoint_spec,
    parse_vision_json,
    run_image_enrichment,
)


def test_endpoint_guard_rejects_cloud_and_parses_local() -> None:
    ep = parse_endpoint_spec("q05=http://127.0.0.1:18897/v1|Qwen3.8-Flash-Next|8")
    assert ep.id == "q05"
    assert ep.concurrency == 8
    assert ep.api_key_env is None

    ep2 = parse_endpoint_spec("spark=http://198.51.100.10:8888/v1|DeepSeek-V4.1-Flash-1017|4|LOCAL_COMPUTE_API_KEY")
    assert ep2.api_key_env == "LOCAL_COMPUTE_API_KEY"

    with pytest.raises(ValueError):
        parse_endpoint_spec("bad=https://api.openai.com/v1|gpt-5|4")


def test_parse_vision_json_and_format() -> None:
    cap, ocr = parse_vision_json('<think>hidden</think>```json\n{"caption_zh": "电费缴费账单截图", "ocr_text": "本月电价0.58元/度"}\n```')
    assert cap == "电费缴费账单截图"
    assert ocr == "本月电价0.58元/度"
    assert format_combined_image_text(cap, ocr) == "[图片说明] 电费缴费账单截图 | OCR: 本月电价0.58元/度"

    cap2, ocr2 = parse_vision_json("一只橘猫在阳台晒太阳")
    assert cap2 == "一只橘猫在阳台晒太阳"
    assert ocr2 == ""
    assert format_combined_image_text(cap2, ocr2) == "[图片说明] 一只橘猫在阳台晒太阳"


def test_end_to_end_synthetic_enrichment_resume_and_apply(tmp_path: Path) -> None:
    PIL = pytest.importorskip("PIL.Image")

    # 1. Create synthetic raw image bytes in a pack file
    buf = io.BytesIO()
    PIL.new("RGB", (64, 64), color=(200, 180, 120)).save(buf, format="JPEG")
    img_bytes = buf.getvalue()
    img_hash = hashlib.sha256(img_bytes).hexdigest()
    pack_file = tmp_path / "pack-000001.bin"
    pack_file.write_bytes(b"HEADER" + img_bytes)

    # 2. Build read-only synthetic media-processed.sqlite
    media_db = tmp_path / "media-processed.sqlite"
    mcon = sqlite3.connect(media_db)
    mcon.executescript(
        """
        CREATE TABLE link(mid TEXT, kind TEXT, h TEXT);
        CREATE TABLE asset(kind TEXT, h TEXT, path TEXT, off INTEGER, n INTEGER);
        """
    )
    mcon.execute("INSERT INTO link VALUES('mid_img_1', 'image', ?)", (img_hash,))
    mcon.execute("INSERT INTO link VALUES('mid_img_2', 'image', ?)", (img_hash,))
    mcon.execute("INSERT INTO asset VALUES('image', ?, ?, 6, ?)", (img_hash, str(pack_file), len(img_bytes)))
    mcon.commit()
    mcon.close()
    media_hash_before = hashlib.sha256(media_db.read_bytes()).hexdigest()

    # 3. Build synthetic archive-clean.sqlite
    hot_db = tmp_path / "archive-clean.sqlite"
    hcon = sqlite3.connect(hot_db)
    hcon.executescript(
        """
        CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE clean_messages(
            mid TEXT PRIMARY KEY, conversation_id TEXT, alias_id TEXT, category TEXT,
            tier TEXT, domain TEXT, sensitivity TEXT, sent_at_unix INTEGER, sent_time TEXT,
            sender_role TEXT, sender_label TEXT, content_kind TEXT, clean_text TEXT,
            ephemeral_flag INTEGER, l3_signal_flag INTEGER, prefix_stripped INTEGER,
            raw_body_sha256 TEXT, cleaner_version TEXT
        );
        CREATE TABLE episodes(
            episode_id TEXT PRIMARY KEY, conversation_id TEXT, alias_id TEXT, category TEXT,
            tier TEXT, domain TEXT, sensitivity TEXT, g2_anchor_only INTEGER,
            cold_expand_minutes INTEGER, start_ts INTEGER, end_ts INTEGER, start_date TEXT,
            end_date TEXT, message_count INTEGER, owner_msg_count INTEGER, has_ocr INTEGER,
            has_voice INTEGER, has_file INTEGER, ephemeral_only INTEGER, snr_prior_score INTEGER,
            source_message_ids_json TEXT, episode_text TEXT, search_text TEXT, cleaner_version TEXT
        );
        CREATE VIRTUAL TABLE episodes_fts USING fts5(search_text, content='episodes', content_rowid='rowid');
        """
    )
    hcon.execute(
        "INSERT INTO clean_messages VALUES('mid_img_1','c1','A1','dm','P1_core','personal_life','L2',1710000000,'2024-03-10 10:00','other','好友','media_image','[图片识别] a paper with numbers',0,0,0,'h1','v1')"
    )
    hcon.execute(
        "INSERT INTO clean_messages VALUES('mid_img_2','c2','A2','dm','P1_core','work-main','L2',1710000100,'2024-03-10 10:01','other','同事','media_image','[图片识别] a paper with numbers',0,0,0,'h2','v1')"
    )
    ep1_txt = "[2024-03-10 10:00] 好友: [图片识别] a paper with numbers"
    hcon.execute(
        "INSERT INTO episodes VALUES('ep1','c1','A1','dm','P1_core','personal_life','L2',0,0,1710000000,1710000000,'2024-03-10','2024-03-10',1,0,1,0,0,0,50,?,?,?,'v1')",
        (json.dumps(["mid_img_1"]), ep1_txt, build_cjk_bigram_search_text(ep1_txt)),
    )
    ep2_txt = "[2024-03-10 10:01] 同事: [图片识别] a paper with numbers"
    hcon.execute(
        "INSERT INTO episodes VALUES('ep2','c2','A2','dm','P1_core','work-main','L2',0,0,1710000100,1710000100,'2024-03-10','2024-03-10',1,0,1,0,0,0,50,?,?,?,'v1')",
        (json.dumps(["mid_img_2"]), ep2_txt, build_cjk_bigram_search_text(ep2_txt)),
    )
    hcon.execute("INSERT INTO episodes_fts(episodes_fts) VALUES('rebuild')")
    hcon.commit()
    hcon.close()

    # 4. Run enrichment with fake local VLM (deduplicates 2 messages -> 1 call!)
    calls = []
    ep = VisionEndpoint(id="local-test", base_url="http://127.0.0.1:18897/v1", model="Qwen3.8-Flash-Next", concurrency=1)

    def fake_vlm(_ep: VisionEndpoint, _jpeg: bytes) -> tuple[str, str]:
        calls.append(1)
        return ("居民电费缴费单照片", "电价 0.58 元/度，银行卡号 6222")

    r1 = run_image_enrichment(
        hot_db_path=hot_db,
        media_db_path=media_db,
        endpoints=[ep],
        vision_fn=fake_vlm,
        progress_interval_sec=0,
    )
    assert r1["unique_target_hashes"] == 1
    assert r1["ok_this_run"] == 1
    assert len(calls) == 1

    # 5. Re-running is 100% idempotent (0 new VLM calls)
    r2 = run_image_enrichment(
        hot_db_path=hot_db,
        media_db_path=media_db,
        endpoints=[ep],
        vision_fn=fake_vlm,
        progress_interval_sec=0,
    )
    assert r2["pending_tasks"] == 0
    assert len(calls) == 1

    # 6. Apply enrichment to archive-clean.sqlite & verify FTS5 + domain-aware L3 upgrade
    app = apply_enrichment_to_archive(hot_db_path=hot_db, media_db_path=media_db)
    assert app["clean_messages_updated"] == 2
    assert app["episodes_rebuilt"] == 2
    assert app["remaining_florence_messages"] == 0
    assert app["l3_upgraded_messages"] == 1  # personal_life upgraded to L3, work-main stays L2
    assert app["l3_upgraded_episodes"] == 1

    hcon = sqlite3.connect(hot_db)
    hits = hcon.execute(
        "SELECT e.episode_id, e.sensitivity FROM episodes_fts JOIN episodes e ON e.rowid=episodes_fts.rowid WHERE episodes_fts MATCH '\"电价\"'"
    ).fetchall()
    hcon.close()
    assert sorted(hits) == [("ep1", "L3"), ("ep2", "L2")]

    # Cold media-processed.sqlite untouched byte-for-byte
    assert hashlib.sha256(media_db.read_bytes()).hexdigest() == media_hash_before

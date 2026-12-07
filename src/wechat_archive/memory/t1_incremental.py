"""Phase 2: T+1 WeChat cold-window (`Weixin.exe == 0`) atomic incremental delta pipeline.

Hard Safety Invariants:
- Precondition gate: refuses to execute if `Weixin.exe` / `WeChat.exe` / `WeChatAppEx.exe`
  is running (`status='aborted_weixin_running'`), zero DB reads, zero watermark advance.
- Cold archive immutability: records `(size, mtime_ns)` of `cold_query_db` before & after run
  and asserts zero byte/mtime modification.
- Atomic checkpointing: all new delta messages + episodes are committed in a single SQLite
  transaction to `delta-clean.sqlite`; `watermark.json` is atomically replaced (`tmp -> replace`)
  ONLY after SQLite commit succeeds. Any mid-batch corruption triggers rollback and leaves
  watermark unadvanced.
- Emits strictly zero-PII aggregate receipts via `emit_desensitized_receipt`.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import time
from typing import Any, Callable

from wechat_archive.memory.cleaner import (
    CLEANER_VERSION,
    RE_L3_PERSONAL_SENSITIVE,
    RE_ONLY_EMOJI,
    RE_OTP_DELIVERY,
    RE_PHATIC,
    RE_XML_START,
    _compute_snr_prior,
    _init_clean_db,
    build_cjk_bigram_search_text,
    parse_appmsg_xml,
    sha256_text,
    strip_group_sender_prefix,
)
from wechat_archive.memory.receipt import emit_desensitized_receipt

WEIXIN_PROCESS_NAMES = frozenset({"weixin.exe", "wechat.exe", "wechatappex.exe"})


def list_running_weixin_processes() -> list[str]:
    """Detect running WeChat/Weixin processes on Windows (returns empty list on non-Windows)."""
    if os.name != "nt":
        return []
    out = subprocess.check_output(
        ["tasklist", "/FO", "CSV", "/NH"],
        stderr=subprocess.DEVNULL,
        timeout=10,
    ).decode("utf-8", errors="replace")
    found: list[str] = []
    for line in out.splitlines():
        parts = [p.strip().strip('"') for p in line.split(",")]
        if parts and parts[0].lower() in WEIXIN_PROCESS_NAMES:
            found.append(parts[0])
    return sorted(set(found))


def _ensure_delta_db(db_path: Path) -> sqlite3.Connection:
    if not db_path.is_file():
        return _init_clean_db(db_path)
    con = sqlite3.connect(db_path)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    return con


def _load_watermark(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"version": 1, "last_sent_at_unix": 0, "last_observation_seq": 0, "runs_succeeded": 0}
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _save_watermark_atomic(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(path)


def run_t1_incremental(
    *,
    source_observations_db: Path | str,
    delta_clean_db: Path | str,
    policy_path: Path | str,
    watermark_path: Path | str,
    cold_query_db: Path | str | None = None,
    process_checker: Callable[[], list[str]] | None = None,
    inject_corrupt_mid_batch: bool = False,
) -> dict[str, Any]:
    """Run one T+1 cold-window incremental cleaning batch with atomic rollback safety."""
    t0 = time.time()
    checker = process_checker or list_running_weixin_processes
    running = checker()
    if running:
        return {
            "stage": "phase2_t1_incremental",
            "status": "aborted_weixin_running",
            "weixin_process_count": len(running),
            "watermark_advanced": False,
            "messages_ingested": 0,
            "episodes_created": 0,
            "elapsed_sec": round(time.time() - t0, 2),
        }

    cold_stat_before = None
    cold_p = Path(cold_query_db) if cold_query_db else None
    if cold_p and cold_p.is_file():
        st = cold_p.stat()
        cold_stat_before = (st.st_size, st.st_mtime_ns)

    wm_path = Path(watermark_path)
    wm = _load_watermark(wm_path)
    prev_seq = int(wm.get("last_observation_seq", 0))
    prev_ts = int(wm.get("last_sent_at_unix", 0))

    pol = json.loads(Path(policy_path).read_text(encoding="utf-8-sig"))
    pol_map = {
        str(c["conversation_id"]): c
        for c in pol.get("conversations", [])
        if c.get("mvp_included", True)
    }

    src_p = Path(source_observations_db).resolve()
    scon = sqlite3.connect(src_p.as_uri() + "?mode=ro&immutable=1", uri=True)
    try:
        tables = {r[0] for r in scon.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        # Support either `observations` (realtime journal) or `messages` (delta query db)
        rows: list[tuple[int, str, str, int, int, str, str]] = []
        if "messages" in tables:
            for r in scon.execute(
                """
                SELECT rowid, snapshot_local_message_id, conversation_id, sent_at_unix,
                       COALESCE(local_type, 1), COALESCE(sender_username, ''), COALESCE(body, '')
                FROM messages
                WHERE rowid > ?
                ORDER BY rowid ASC
                """,
                (prev_seq,),
            ):
                rows.append((int(r[0]), str(r[1]), str(r[2]), int(r[3] or 0), int(r[4] or 1), str(r[5]), str(r[6])))
        elif "observations" in tables:
            cols = {r[1] for r in scon.execute("PRAGMA table_info(observations)")}
            if {"observation_id", "conversation_id", "sent_at_unix", "body"}.issubset(cols):
                for r in scon.execute(
                    """
                    SELECT rowid, observation_id, conversation_id, sent_at_unix,
                           COALESCE(local_type, 1), COALESCE(sender_username, ''), COALESCE(body, '')
                    FROM observations
                    WHERE rowid > ?
                    ORDER BY rowid ASC
                    """,
                    (prev_seq,),
                ):
                    rows.append((int(r[0]), str(r[1]), str(r[2]), int(r[3] or 0), int(r[4] or 1), str(r[5]), str(r[6])))
            else:
                return {
                    "stage": "phase2_t1_incremental",
                    "status": "unsupported_observations_schema",
                    "watermark_advanced": False,
                    "messages_ingested": 0,
                    "episodes_created": 0,
                    "elapsed_sec": round(time.time() - t0, 2),
                }
        else:
            return {
                "stage": "phase2_t1_incremental",
                "status": "source_table_missing",
                "watermark_advanced": False,
                "messages_ingested": 0,
                "episodes_created": 0,
                "elapsed_sec": round(time.time() - t0, 2),
            }
    finally:
        scon.close()

    delta_con = _ensure_delta_db(Path(delta_clean_db))
    ingested = 0
    dropped = Counter()
    max_seq = prev_seq
    max_ts = prev_ts
    by_conv: dict[str, list[dict[str, Any]]] = {}

    try:
        delta_con.execute("BEGIN IMMEDIATE")
        for seq_id, mid, cid, ts, lt, sender_u, body in rows:
            max_seq = max(max_seq, seq_id)
            max_ts = max(max_ts, ts)
            c_cfg = pol_map.get(cid)
            if not c_cfg:
                dropped["untracked_conversation"] += 1
                continue
            if lt in (47, 10000, 10002, 50, 51, 52, 53):
                dropped["noise_type"] += 1
                continue

            is_group = c_cfg.get("category") == "group"
            raw_s = body.strip()
            stripped, was_stripped = strip_group_sender_prefix(
                raw_s, is_group=is_group, sender_username=sender_u
            )
            if RE_XML_START.match(stripped):
                kind, clean_text = parse_appmsg_xml(stripped)
            else:
                kind, clean_text = "text", stripped
            if not clean_text or RE_ONLY_EMOJI.match(clean_text) or RE_PHATIC.match(clean_text):
                dropped["empty_or_phatic"] += 1
                continue

            if inject_corrupt_mid_batch and ingested >= 1:
                raise RuntimeError("injected_corrupt_batch_fault")

            base_sens = str(c_cfg.get("sensitivity", "L2"))
            l3_hit = bool(RE_L3_PERSONAL_SENSITIVE.search(clean_text))
            eff_sens = "L3" if (base_sens == "L3" or l3_hit) else base_sens
            eph = 1 if RE_OTP_DELIVERY.search(clean_text) else 0
            sent_time = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M") if ts else "1970-01-01 00:00"

            rec = {
                "mid": mid,
                "conversation_id": cid,
                "alias_id": str(c_cfg.get("alias_id", "DELTA")),
                "category": str(c_cfg.get("category", "private_1on1")),
                "tier": str(c_cfg.get("tier", "P2_high")),
                "domain": str(c_cfg.get("domain", "unclassified")),
                "sensitivity": eff_sens,
                "sent_at_unix": ts,
                "sent_time": sent_time,
                "sender_role": "owner_self" if c_cfg.get("category") == "filehelper" else "other",
                "sender_label": "我" if c_cfg.get("category") == "filehelper" else f"对方_{c_cfg.get('alias_id', 'D')}",
                "content_kind": kind,
                "clean_text": clean_text,
                "ephemeral_flag": eph,
                "l3_signal_flag": 1 if l3_hit else 0,
                "prefix_stripped": 1 if was_stripped else 0,
                "raw_body_sha256": sha256_text(raw_s),
                "cleaner_version": CLEANER_VERSION,
            }
            delta_con.execute(
                """
                INSERT OR IGNORE INTO clean_messages VALUES(
                    :mid,:conversation_id,:alias_id,:category,:tier,:domain,:sensitivity,
                    :sent_at_unix,:sent_time,:sender_role,:sender_label,:content_kind,:clean_text,
                    :ephemeral_flag,:l3_signal_flag,:prefix_stripped,:raw_body_sha256,:cleaner_version
                )
                """,
                rec,
            )
            by_conv.setdefault(cid, []).append(rec)
            ingested += 1

        episodes_created = 0
        for cid, msgs in by_conv.items():
            if not msgs:
                continue
            first_m, last_m = msgs[0], msgs[-1]
            ep_id = "delta_" + hashlib.sha256(f"{cid}|{first_m['mid']}|{last_m['mid']}".encode("utf-8")).hexdigest()[:16]
            ep_text = "\n".join(f"[{m['sent_time']}] {m['sender_label']}: {m['clean_text']}" for m in msgs)
            ep_sens = "L3" if any(m["sensitivity"] == "L3" for m in msgs) else first_m["sensitivity"]
            ep_obj = {
                "episode_id": ep_id,
                "conversation_id": cid,
                "alias_id": first_m["alias_id"],
                "category": first_m["category"],
                "tier": first_m["tier"],
                "domain": first_m["domain"],
                "sensitivity": ep_sens,
                "g2_anchor_only": 0,
                "cold_expand_minutes": 0,
                "start_ts": first_m["sent_at_unix"],
                "end_ts": last_m["sent_at_unix"],
                "start_date": first_m["sent_time"][:10],
                "end_date": last_m["sent_time"][:10],
                "message_count": len(msgs),
                "owner_msg_count": sum(1 for m in msgs if m["sender_role"] == "owner_self"),
                "has_ocr": 0,
                "has_voice": 0,
                "has_file": 1 if any(m["content_kind"] == "file_attachment" for m in msgs) else 0,
                "ephemeral_only": 1 if all(m["ephemeral_flag"] == 1 for m in msgs) else 0,
                "source_message_ids_json": json.dumps([m["mid"] for m in msgs], ensure_ascii=False),
                "episode_text": ep_text,
                "search_text": build_cjk_bigram_search_text(ep_text),
                "cleaner_version": CLEANER_VERSION,
            }
            ep_obj["snr_prior_score"] = _compute_snr_prior(ep_obj)
            delta_con.execute(
                """
                INSERT OR REPLACE INTO episodes VALUES(
                    :episode_id,:conversation_id,:alias_id,:category,:tier,:domain,:sensitivity,
                    :g2_anchor_only,:cold_expand_minutes,:start_ts,:end_ts,:start_date,:end_date,
                    :message_count,:owner_msg_count,:has_ocr,:has_voice,:has_file,:ephemeral_only,
                    :snr_prior_score,:source_message_ids_json,:episode_text,:search_text,:cleaner_version
                )
                """,
                ep_obj,
            )
            episodes_created += 1

        if episodes_created > 0:
            delta_con.execute("INSERT INTO episodes_fts(episodes_fts) VALUES('rebuild')")
        delta_con.commit()

        # Advance watermark ONLY after SQLite COMMIT succeeded!
        wm_new = {
            "version": 1,
            "last_observation_seq": max_seq,
            "last_sent_at_unix": max_ts,
            "runs_succeeded": int(wm.get("runs_succeeded", 0)) + 1,
            "updated_at_utc": datetime.now(timezone.utc).isoformat(),
        }
        _save_watermark_atomic(wm_path, wm_new)
        status = "ok"
        watermark_advanced = (max_seq > prev_seq)
    except Exception as exc:
        delta_con.rollback()
        status = f"rolled_back:{type(exc).__name__}"
        watermark_advanced = False
        ingested = 0
        episodes_created = 0
    finally:
        delta_con.close()

    cold_unchanged = True
    if cold_p and cold_stat_before is not None:
        st_after = cold_p.stat()
        cold_unchanged = ((st_after.st_size, st_after.st_mtime_ns) == cold_stat_before)

    return {
        "stage": "phase2_t1_incremental",
        "status": status,
        "weixin_process_count": 0,
        "rows_scanned": len(rows),
        "messages_ingested": ingested,
        "episodes_created": episodes_created,
        "dropped_counts": dict(dropped),
        "watermark_prev_seq": prev_seq,
        "watermark_current_seq": max_seq if watermark_advanced else prev_seq,
        "watermark_advanced": watermark_advanced,
        "cold_archive_unchanged": cold_unchanged,
        "elapsed_sec": round(time.time() - t0, 2),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Phase 2 T+1 cold-window (Weixin.exe==0) atomic incremental runner.")
    parser.add_argument("--source-db", required=True)
    parser.add_argument("--delta-db", required=True)
    parser.add_argument("--policy", required=True)
    parser.add_argument("--watermark", required=True)
    parser.add_argument("--cold-query-db", default=None)
    parser.add_argument("--inject-fault", action="store_true")
    parser.add_argument("--receipt-out", default=None)
    args = parser.parse_args(argv)

    rec = run_t1_incremental(
        source_observations_db=args.source_db,
        delta_clean_db=args.delta_db,
        policy_path=args.policy,
        watermark_path=args.watermark,
        cold_query_db=args.cold_query_db,
        inject_corrupt_mid_batch=args.inject_fault,
    )
    print(emit_desensitized_receipt(rec, output_path=args.receipt_out))
    return 0 if rec["status"] == "ok" else 2


if __name__ == "__main__":
    raise SystemExit(main())

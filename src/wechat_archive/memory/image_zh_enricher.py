"""Local-only Chinese image caption + OCR enricher for Layer-4 `archive-clean.sqlite`.

Invariants:
- Original cold databases (`query.sqlite`, `media-processed.sqlite`) and raw media packs
  are opened strictly read-only (`mode=ro&immutable=1`) and NEVER modified.
- All vision endpoints must pass `is_local_trusted_host` (loopback, RFC1918 LAN, or
  Tailscale CGNAT IP only; fail-closed against any cloud/public endpoint).
- Checkpointed by unique `image_hash` in `image_zh_enrichment` inside `archive-clean.sqlite`
  so interrupted batches resume cleanly without duplicating model calls.
- Emits strictly desensitized aggregate progress and receipts (zero image text/PII).
"""

from __future__ import annotations

import argparse
import base64
from collections import Counter
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import queue
import re
import sqlite3
import sys
import threading
import time
from typing import Any, Callable, Sequence
from urllib.parse import urlparse
import urllib.request

from wechat_archive.memory.allowlist import is_local_trusted_host, load_secrets_subset
from wechat_archive.memory.cleaner import (
    RE_L3_PERSONAL_SENSITIVE,
    build_cjk_bigram_search_text,
)
from wechat_archive.memory.receipt import emit_desensitized_receipt

PROMPT_VERSION = "img-zh-caption-ocr-v1"
EXPLICIT_WORK_DOMAINS = frozenset({"work-main", "work-others", "work_company", "engineering_dev"})

RE_THINK = re.compile(r"<think>.*?</think>", re.S)
RE_FENCE = re.compile(r"```(?:json)?\s*(.*?)```", re.S | re.I)

SYSTEM_PROMPT = (
    "你是个人微信本地档案馆的图片中文说明与文字识别助手。"
    "请严格只输出一个合法 JSON 对象，不要输出任何额外解释或 Markdown 围栏，字段固定为：\n"
    '{"caption_zh": "10到40字的简洁中文场景说明，先说明图片类型与主体（如微信聊天截图、电费账单照片、商品照片、表格截图、日常照片等）", '
    '"ocr_text": "图中清晰可见的中文、数字、日期、金额、标题等关键文字；若图内无文字则输出空字符串"}'
)

USER_PROMPT = "请用中文描述这张图片的主要内容，并提取图中清晰可见的文字，按要求只输出 JSON。"


@dataclass(frozen=True)
class VisionEndpoint:
    id: str
    base_url: str
    model: str
    concurrency: int
    api_key_env: str | None = None

    def __post_init__(self) -> None:
        parsed = urlparse(self.base_url)
        if parsed.scheme not in {"http", "https"} or not is_local_trusted_host(parsed.hostname):
            raise ValueError(f"Refusing non-local vision endpoint {self.id!r}: {self.base_url!r}")
        if self.concurrency < 1:
            raise ValueError(f"concurrency must be >= 1 for {self.id!r}")


def parse_endpoint_spec(spec: str) -> VisionEndpoint:
    """Parse `id=url|model|concurrency[|api_key_env]` into a validated local VisionEndpoint."""
    if "=" not in spec:
        raise ValueError(f"invalid endpoint spec (missing '='): {spec!r}")
    eid, rest = spec.split("=", 1)
    parts = [p.strip() for p in rest.split("|")]
    if len(parts) not in (3, 4):
        raise ValueError(f"endpoint spec must have 3 or 4 pipe parts: {spec!r}")
    url, model, conc_s = parts[0], parts[1], parts[2]
    key_env = parts[3] if len(parts) == 4 and parts[3] else None
    return VisionEndpoint(
        id=eid.strip(),
        base_url=url.rstrip("/"),
        model=model,
        concurrency=int(conc_s),
        api_key_env=key_env,
    )


def ensure_enrichment_schema(con: sqlite3.Connection) -> None:
    con.executescript(
        """
        CREATE TABLE IF NOT EXISTS image_zh_enrichment(
            image_hash TEXT PRIMARY KEY,
            caption_zh TEXT NOT NULL,
            ocr_text TEXT NOT NULL,
            combined_text TEXT NOT NULL,
            model TEXT NOT NULL,
            status TEXT NOT NULL,
            prompt_version TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_img_zh_status ON image_zh_enrichment(status);
        """
    )


def parse_vision_json(raw_content: str) -> tuple[str, str]:
    """Parse `(caption_zh, ocr_text)` cleanly from a VLM reply, with plain-text fallback."""
    cleaned = RE_THINK.sub("", str(raw_content or "")).strip()
    m_fence = RE_FENCE.search(cleaned)
    if m_fence:
        cleaned = m_fence.group(1).strip()

    obj: dict[str, Any] | None = None
    try:
        loaded = json.loads(cleaned)
        if isinstance(loaded, dict):
            obj = loaded
    except Exception:
        s_idx = cleaned.find("{")
        e_idx = cleaned.rfind("}")
        if s_idx != -1 and e_idx > s_idx:
            try:
                loaded = json.loads(cleaned[s_idx : e_idx + 1])
                if isinstance(loaded, dict):
                    obj = loaded
            except Exception:
                obj = None

    if obj is not None:
        cap = str(obj.get("caption_zh") or obj.get("caption") or obj.get("description") or "").strip()
        ocr = str(obj.get("ocr_text") or obj.get("ocr") or obj.get("text") or "").strip()
        cap = re.sub(r"\s+", " ", cap)[:200]
        ocr = re.sub(r"\s+", " ", ocr)[:1000]
        return cap, ocr

    # Graceful fallback: treat short non-JSON text as caption
    plain = re.sub(r"\s+", " ", cleaned).strip()[:240]
    return plain, ""


def format_combined_image_text(caption_zh: str, ocr_text: str) -> str:
    cap = re.sub(r"\s+", " ", (caption_zh or "").strip())[:200]
    ocr = re.sub(r"\s+", " ", (ocr_text or "").strip())[:900]
    if cap and ocr:
        return f"[图片说明] {cap} | OCR: {ocr}"
    if cap:
        return f"[图片说明] {cap}"
    if ocr:
        return f"[图片OCR] {ocr}"
    return ""


def encode_image_for_vlm(raw_bytes: bytes, *, max_edge: int = 768, long_edge: int = 1280, quality: int = 82) -> bytes:
    """Normalize EXIF, convert to RGB JPEG, and resize for fast, legible Chinese OCR."""
    from PIL import Image, ImageOps

    with Image.open(io.BytesIO(raw_bytes)) as im:
        img = ImageOps.exif_transpose(im).convert("RGB")
        w, h = img.size
        ratio = max(w, h) / max(1, min(w, h))
        limit = long_edge if ratio >= 2.0 else max_edge
        if max(w, h) > limit:
            img.thumbnail((limit, limit), Image.Resampling.LANCZOS)
        out = io.BytesIO()
        img.save(out, format="JPEG", quality=quality, optimize=True)
        return out.getvalue()


def read_verified_asset_bytes(path_str: str, offset: int, size: int, expected_sha256: str) -> bytes:
    with open(path_str, "rb") as fh:
        fh.seek(int(offset))
        data = fh.read(int(size))
    if len(data) != int(size) or hashlib.sha256(data).hexdigest() != expected_sha256:
        raise ValueError("source_hash_mismatch")
    return data


def call_local_vision(
    ep: VisionEndpoint,
    jpeg_bytes: bytes,
    *,
    api_key: str | None = None,
    timeout: int = 90,
) -> tuple[str, str]:
    b64 = base64.b64encode(jpeg_bytes).decode("ascii")
    url = ep.base_url + ("/chat/completions" if ep.base_url.endswith("/v1") else "/v1/chat/completions")
    payload = {
        "model": ep.model,
        "temperature": 0.1,
        "max_tokens": 320,
        "chat_template_kwargs": {"thinking": False, "enable_thinking": False},
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": USER_PROMPT},
                    {"type": "image_url", "image_url": {"url": f"data:image/jpeg;base64,{b64}"}},
                ],
            },
        ],
    }
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = "Bearer " + api_key
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    content = str(data["choices"][0]["message"].get("content") or "")
    cap, ocr = parse_vision_json(content)
    if not cap and not ocr:
        raise ValueError("empty_vision_output")
    return cap, ocr


def collect_pending_image_tasks(
    *,
    hot_db_path: Path | str,
    media_db_path: Path | str,
    limit: int = 0,
) -> tuple[list[tuple[str, str, int, int]], dict[str, int]]:
    """Identify unique Florence `[图片识别]%` images in `archive-clean.sqlite` not yet enriched."""
    hcon = sqlite3.connect(Path(hot_db_path).resolve(), timeout=60.0)
    hcon.execute("PRAGMA busy_timeout=60000")
    ensure_enrichment_schema(hcon)
    target_mids = [
        str(r[0])
        for r in hcon.execute("SELECT mid FROM clean_messages WHERE clean_text LIKE '[图片识别]%'").fetchall()
    ]
    done_hashes = {
        str(r[0])
        for r in hcon.execute(
            "SELECT image_hash FROM image_zh_enrichment WHERE status IN ('ok', 'unreadable')"
        ).fetchall()
    }
    hcon.close()

    target_mid_set = set(target_mids)
    mcon = sqlite3.connect(Path(media_db_path).resolve().as_uri() + "?mode=ro&immutable=1", uri=True)
    uniq_hashes: set[str] = set()
    for mid, h in mcon.execute("SELECT mid, h FROM link WHERE kind='image'"):
        if str(mid) in target_mid_set:
            uniq_hashes.add(str(h))

    pending_hashes = sorted(uniq_hashes - done_hashes)
    if limit > 0:
        pending_hashes = pending_hashes[:limit]
    pending_set = set(pending_hashes)

    found: dict[str, tuple[str, str, int, int]] = {}
    if pending_set:
        for h, path, off, n in mcon.execute("SELECT h, path, off, n FROM asset WHERE kind='image'"):
            hs = str(h)
            if hs in pending_set:
                found[hs] = (hs, str(path), int(off or 0), int(n or 0))
    mcon.close()

    tasks = [found[h] for h in pending_hashes if h in found]
    missing_asset_rows = len(pending_hashes) - len(tasks)

    meta = {
        "target_florence_messages": len(target_mids),
        "unique_target_hashes": len(uniq_hashes),
        "already_enriched": len(done_hashes & uniq_hashes),
        "pending_tasks": len(tasks),
        "missing_asset_rows": missing_asset_rows,
    }
    return tasks, meta


def run_image_enrichment(
    *,
    hot_db_path: Path | str,
    media_db_path: Path | str,
    endpoints: Sequence[VisionEndpoint],
    secrets_path: Path | str | None = None,
    limit: int = 0,
    vision_fn: Callable[[VisionEndpoint, bytes], tuple[str, str]] | None = None,
    progress_interval_sec: float = 60.0,
) -> dict[str, Any]:
    """Run multi-endpoint local Chinese caption + OCR enrichment with resumable SQLite checkpoints."""
    t0 = time.time()
    if not endpoints:
        raise ValueError("at least one local VisionEndpoint is required")

    tasks, meta = collect_pending_image_tasks(
        hot_db_path=hot_db_path,
        media_db_path=media_db_path,
        limit=limit,
    )
    if not tasks:
        return {
            "stage": "image_zh_enrichment_run",
            **meta,
            "processed_this_run": 0,
            "ok_this_run": 0,
            "unreadable_this_run": 0,
            "errors_this_run": 0,
            "elapsed_sec": round(time.time() - t0, 2),
        }

    sec_p = Path(secrets_path) if secrets_path else (Path.home() / ".config/aaroncraft/secrets/secrets.env")
    wanted_keys = {ep.api_key_env for ep in endpoints if ep.api_key_env}
    secrets_map = load_secrets_subset(sec_p, wanted_keys) if wanted_keys else {}

    def _invoke(ep: VisionEndpoint, jpeg_bytes: bytes) -> tuple[str, str]:
        if vision_fn is not None:
            return vision_fn(ep, jpeg_bytes)
        return call_local_vision(ep, jpeg_bytes, api_key=secrets_map.get(ep.api_key_env or ""))

    work_q: queue.Queue[tuple[str, str, int, int] | None] = queue.Queue()
    for item in tasks:
        work_q.put(item)

    results_lock = threading.Lock()
    pending_writes: list[tuple[str, str, str, str, str, str, str, str]] = []
    stats = Counter()
    per_ep_ok = Counter()
    per_ep_err = Counter()

    con = sqlite3.connect(Path(hot_db_path).resolve(), timeout=60.0)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA busy_timeout=60000")
    ensure_enrichment_schema(con)

    def flush_writes(force: bool = False) -> None:
        with results_lock:
            if not pending_writes or (not force and len(pending_writes) < 25):
                return
            batch = list(pending_writes)
            pending_writes.clear()
        with con:
            con.executemany(
                """
                INSERT OR REPLACE INTO image_zh_enrichment
                (image_hash, caption_zh, ocr_text, combined_text, model, status, prompt_version, updated_at)
                VALUES(?,?,?,?,?,?,?,?)
                """,
                batch,
            )

    def worker(ep: VisionEndpoint) -> None:
        while True:
            try:
                row = work_q.get_nowait()
            except queue.Empty:
                return
            if row is None:
                return
            h, path_str, off, size = row
            now_iso = datetime.now(timezone.utc).isoformat()
            try:
                raw_bytes = read_verified_asset_bytes(path_str, off, size, h)
                jpeg_bytes = encode_image_for_vlm(raw_bytes)
            except Exception:
                with results_lock:
                    pending_writes.append((h, "", "", "", ep.model, "unreadable", PROMPT_VERSION, now_iso))
                    stats["unreadable"] += 1
                    stats["processed"] += 1
                continue

            last_exc: Exception | None = None
            cap, ocr = "", ""
            for attempt in range(3):
                try:
                    cap, ocr = _invoke(ep, jpeg_bytes)
                    last_exc = None
                    break
                except Exception as exc:
                    last_exc = exc
                    if attempt < 2:
                        time.sleep(1.5 * (attempt + 1))

            if last_exc is not None:
                with results_lock:
                    per_ep_err[ep.id] += 1
                    stats["errors"] += 1
                    stats["processed"] += 1
                continue

            combined = format_combined_image_text(cap, ocr)
            with results_lock:
                pending_writes.append((h, cap, ocr, combined, ep.model, "ok", PROMPT_VERSION, now_iso))
                per_ep_ok[ep.id] += 1
                stats["ok"] += 1
                stats["processed"] += 1

    threads: list[threading.Thread] = []
    for ep in endpoints:
        for _ in range(ep.concurrency):
            t = threading.Thread(target=worker, args=(ep,), daemon=True)
            t.start()
            threads.append(t)

    last_log = t0
    total = len(tasks)
    try:
        while any(t.is_alive() for t in threads):
            time.sleep(1.0)
            flush_writes(force=False)
            now = time.time()
            if progress_interval_sec > 0 and (now - last_log) >= progress_interval_sec:
                with results_lock:
                    done = stats["processed"]
                    ok_n = stats["ok"]
                    err_n = stats["errors"]
                    unr_n = stats["unreadable"]
                    ep_snap = dict(per_ep_ok)
                elapsed_min = max(0.01, (now - t0) / 60.0)
                rate = done / elapsed_min
                eta = (total - done) / rate if rate > 0 else 0.0
                sys.stderr.write(
                    json.dumps(
                        {
                            "progress": "image_zh_enrichment",
                            "done": done,
                            "total": total,
                            "pct": round(done * 100.0 / total, 1),
                            "ok": ok_n,
                            "unreadable": unr_n,
                            "errors": err_n,
                            "img_per_min": round(rate, 1),
                            "eta_min": round(eta, 1),
                            "per_endpoint_ok": ep_snap,
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
                sys.stderr.flush()
                last_log = now
        for t in threads:
            t.join()
        flush_writes(force=True)
    finally:
        con.close()

    elapsed = time.time() - t0
    return {
        "stage": "image_zh_enrichment_run",
        **meta,
        "processed_this_run": int(stats["processed"]),
        "ok_this_run": int(stats["ok"]),
        "unreadable_this_run": int(stats["unreadable"]),
        "errors_this_run": int(stats["errors"]),
        "per_endpoint_ok": dict(per_ep_ok),
        "per_endpoint_errors": dict(per_ep_err),
        "img_per_min": round(stats["processed"] / (elapsed / 60.0), 1) if elapsed > 0 else 0.0,
        "elapsed_sec": round(elapsed, 2),
    }


def apply_enrichment_to_archive(
    *,
    hot_db_path: Path | str,
    media_db_path: Path | str,
) -> dict[str, Any]:
    """Apply `image_zh_enrichment` to `clean_messages`, affected `episodes`, and rebuild `episodes_fts`."""
    t0 = time.time()
    con = sqlite3.connect(Path(hot_db_path).resolve(), timeout=60.0)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA busy_timeout=60000")
    ensure_enrichment_schema(con)

    enriched_by_hash = {
        str(r["image_hash"]): (str(r["combined_text"]), str(r["ocr_text"]))
        for r in con.execute(
            "SELECT image_hash, combined_text, ocr_text FROM image_zh_enrichment WHERE status='ok' AND combined_text != ''"
        ).fetchall()
    }
    if not enriched_by_hash:
        con.close()
        return {
            "stage": "image_zh_enrichment_apply",
            "enriched_hashes_available": 0,
            "clean_messages_updated": 0,
            "episodes_rebuilt": 0,
            "elapsed_sec": round(time.time() - t0, 2),
        }

    # Map all image mids in clean_messages to their image_hash via read-only media-processed.sqlite
    florence_rows = con.execute(
        "SELECT mid, domain, sensitivity FROM clean_messages WHERE clean_text LIKE '[图片识别]%'"
    ).fetchall()
    all_target_mids = [str(r["mid"]) for r in florence_rows]
    meta_by_mid = {str(r["mid"]): (str(r["domain"]), str(r["sensitivity"])) for r in florence_rows}

    mcon = sqlite3.connect(Path(media_db_path).resolve().as_uri() + "?mode=ro&immutable=1", uri=True)
    mid_to_hash: dict[str, str] = {}
    for mid, h in mcon.execute("SELECT mid, h FROM link WHERE kind='image'"):
        ms = str(mid)
        if ms in meta_by_mid:
            hs = str(h)
            if hs in enriched_by_hash:
                mid_to_hash[ms] = hs
    mcon.close()

    updated_mids: set[str] = set()
    l3_upgraded_msgs = 0
    msg_updates: list[tuple[str, int, str, str]] = []
    for mid, hs in mid_to_hash.items():
        combined, ocr_text = enriched_by_hash[hs]
        dom, sens = meta_by_mid[mid]
        l3_hit = 0
        new_sens = sens
        if ocr_text and dom not in EXPLICIT_WORK_DOMAINS and RE_L3_PERSONAL_SENSITIVE.search(ocr_text):
            l3_hit = 1
            if sens != "L3":
                new_sens = "L3"
                l3_upgraded_msgs += 1
        msg_updates.append((combined, l3_hit, new_sens, mid))
        updated_mids.add(mid)

    with con:
        con.executemany(
            """
            UPDATE clean_messages
            SET clean_text = ?,
                l3_signal_flag = CASE WHEN ? = 1 THEN 1 ELSE l3_signal_flag END,
                sensitivity = ?
            WHERE mid = ?
            """,
            msg_updates,
        )

    # Rebuild only episodes that reference at least one updated mid
    affected_episodes: list[tuple[str, list[str], str]] = []
    for r in con.execute("SELECT episode_id, source_message_ids_json, sensitivity FROM episodes WHERE has_ocr=1"):
        mids = json.loads(str(r["source_message_ids_json"]))
        if any(m in updated_mids for m in mids):
            affected_episodes.append((str(r["episode_id"]), [str(m) for m in mids], str(r["sensitivity"])))

    ep_updates: list[tuple[str, str, str, str]] = []
    l3_upgraded_eps = 0
    for ep_id, mids, cur_sens in affected_episodes:
        qmarks = ",".join("?" for _ in mids)
        mrows = {
            str(mr["mid"]): mr
            for mr in con.execute(
                f"SELECT mid, sent_time, sender_label, clean_text, sensitivity FROM clean_messages WHERE mid IN ({qmarks})",
                mids,
            ).fetchall()
        }
        lines = []
        ep_sens = cur_sens
        for m in mids:
            mr = mrows.get(m)
            if mr is None:
                continue
            lines.append(f"[{mr['sent_time']}] {mr['sender_label']}: {mr['clean_text']}")
            if str(mr["sensitivity"]) == "L3":
                ep_sens = "L3"
        if ep_sens == "L3" and cur_sens != "L3":
            l3_upgraded_eps += 1
        ep_text = "\n".join(lines)
        ep_updates.append((ep_text, build_cjk_bigram_search_text(ep_text), ep_sens, ep_id))

    now_iso = datetime.now(timezone.utc).isoformat()
    with con:
        con.executemany(
            "UPDATE episodes SET episode_text=?, search_text=?, sensitivity=? WHERE episode_id=?",
            ep_updates,
        )
        con.execute("INSERT INTO episodes_fts(episodes_fts) VALUES('rebuild')")
        con.execute("INSERT OR REPLACE INTO metadata VALUES('image_zh_enricher_version', ?)", (PROMPT_VERSION,))
        con.execute("INSERT OR REPLACE INTO metadata VALUES('image_zh_enriched_at_utc', ?)", (now_iso,))

    remaining_florence = int(
        con.execute("SELECT COUNT(*) FROM clean_messages WHERE clean_text LIKE '[图片识别]%'").fetchone()[0]
    )
    zh_explained = int(
        con.execute("SELECT COUNT(*) FROM clean_messages WHERE clean_text LIKE '[图片说明]%'").fetchone()[0]
    )
    con.close()

    return {
        "stage": "image_zh_enrichment_apply",
        "enriched_hashes_available": len(enriched_by_hash),
        "clean_messages_updated": len(msg_updates),
        "episodes_rebuilt": len(ep_updates),
        "l3_upgraded_messages": l3_upgraded_msgs,
        "l3_upgraded_episodes": l3_upgraded_eps,
        "total_zh_explained_messages": zh_explained,
        "remaining_florence_messages": remaining_florence,
        "elapsed_sec": round(time.time() - t0, 2),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Local-only Chinese image caption + OCR enricher.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    run_p = sub.add_parser("run")
    run_p.add_argument("--db", required=True)
    run_p.add_argument("--media-db", required=True)
    run_p.add_argument(
        "--endpoint",
        action="append",
        required=True,
        help="id=url|model|concurrency[|api_key_env] (local_trusted IP/loopback only)",
    )
    run_p.add_argument("--secrets", default=None)
    run_p.add_argument("--limit", type=int, default=0)
    run_p.add_argument("--apply", action="store_true", help="Automatically apply enrichment & rebuild FTS5 after run")
    run_p.add_argument("--receipt-out", default=None)

    app_p = sub.add_parser("apply")
    app_p.add_argument("--db", required=True)
    app_p.add_argument("--media-db", required=True)
    app_p.add_argument("--receipt-out", default=None)

    args = parser.parse_args(argv)
    if args.cmd == "run":
        eps = [parse_endpoint_spec(s) for s in args.endpoint]
        receipt = run_image_enrichment(
            hot_db_path=args.db,
            media_db_path=args.media_db,
            endpoints=eps,
            secrets_path=args.secrets,
            limit=args.limit,
        )
        if args.apply:
            receipt["apply_summary"] = apply_enrichment_to_archive(
                hot_db_path=args.db,
                media_db_path=args.media_db,
            )
        print(emit_desensitized_receipt(receipt, output_path=args.receipt_out))
        return 0

    if args.cmd == "apply":
        receipt = apply_enrichment_to_archive(hot_db_path=args.db, media_db_path=args.media_db)
        print(emit_desensitized_receipt(receipt, output_path=args.receipt_out))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

"""WP-M1B-OCR: Local allowlisted vision OCR for scanned/image-only PDFs (`needs_ocr`).

Invariants:
- Strictly routes ONLY to `local_trusted` endpoints from `InferenceAllowlist` (respects
  hard concurrency cap <= 4 on Spark cluster DS1017; supports 05/06 Qwen3.8-Flash-Next).
- Re-reads original PDF bytes strictly read-only from immutable archived sources
  (`official/derived/.../cas/packs` or `snapshots/.../msg/file/`) and verifies SHA-256
  matches `document_assets.file_sha256` before rendering pages.
- Caps pages per PDF (default 20 pages) and resizes page images to <= 1600px JPEG to keep
  VRAM/latency bounded and deterministic.
- Applies domain-aware `L3` sensitivity auto-upgrade on OCR'd text and updates
  `document_chunks` + `document_chunks_fts` idempotently.
- Emits strictly zero-PII aggregate receipts via `emit_desensitized_receipt`.
"""

from __future__ import annotations

import argparse
import base64
from collections import Counter
import concurrent.futures
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import queue
import re
import sqlite3
import threading
import time
from typing import Any, Callable
import urllib.request

from wechat_archive.memory.allowlist import InferenceAllowlist, load_secrets_subset
from wechat_archive.memory.cleaner import RE_L3_PERSONAL_SENSITIVE, build_cjk_bigram_search_text
from wechat_archive.memory.doc_extractor import (
    RE_L3_UNIVERSAL_DOC,
    _is_safe_regular_file,
    _normalize_whitespace,
    _parse_file_xml,
    _ro_immutable_uri,
    _should_upgrade_link_l3,
    chunk_document_sections,
    ensure_document_schema,
)
from wechat_archive.memory.receipt import emit_desensitized_receipt

DOC_OCR_VERSION = "layer4-doc-ocr-v1"
PDF_OCR_PROMPT = (
    "请忠实转录这张扫描文档页面中的所有可见中文、英文、数字、表格和印章文字。"
    "不要编造或补全模糊看不清的内容，表格按行用 | 分隔。只输出转录后的纯文本，不要额外解释。"
)


def render_pdf_pages_to_jpeg(
    pdf_bytes: bytes,
    *,
    max_pages: int = 20,
    dpi: int = 150,
    max_side: int = 1600,
) -> list[tuple[int, bytes]]:
    """Render up to `max_pages` pages of a scanned PDF into bounded JPEG bytes [(page_num, jpeg_bytes), ...]."""
    import pymupdf

    doc = pymupdf.open(stream=pdf_bytes, filetype="pdf")
    out: list[tuple[int, bytes]] = []
    try:
        total = min(int(doc.page_count), max_pages)
        zoom = dpi / 72.0
        for idx in range(total):
            page = doc.load_page(idx)
            rect = page.rect
            scale = zoom
            longest = max(rect.width, rect.height) * scale
            if longest > max_side and longest > 0:
                scale = scale * (max_side / longest)
            mat = pymupdf.Matrix(scale, scale)
            pix = page.get_pixmap(matrix=mat, alpha=False)
            jpeg_bytes = pix.tobytes("jpeg", jpg_quality=85)
            out.append((idx + 1, jpeg_bytes))
        return out
    finally:
        doc.close()


def _call_local_vision_ocr(
    *,
    allowlist: InferenceAllowlist,
    endpoint_id: str,
    api_key: str | None,
    jpeg_bytes: bytes,
    timeout: int = 120,
) -> tuple[str, str]:
    b64 = base64.b64encode(jpeg_bytes).decode("ascii")
    with allowlist.acquire_slot(endpoint_id) as ep_cfg:
        u = ep_cfg.base_url.rstrip("/")
        url = u + ("/chat/completions" if u.endswith("/v1") else "/v1/chat/completions")
        payload = {
            "model": ep_cfg.model,
            "temperature": 0,
            "max_tokens": 2048,
            "chat_template_kwargs": {"thinking": False, "enable_thinking": False},
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": PDF_OCR_PROMPT},
                        {"type": "image_url", "image_url": {"url": f"data:image/jpeg;base64,{b64}"}},
                    ],
                }
            ],
        }
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = "Bearer " + api_key
        body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        data = None
        for attempt in range(3):
            try:
                req = urllib.request.Request(url, data=body_bytes, headers=headers)
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                break
            except Exception:
                if attempt == 2:
                    raise
                time.sleep(2.0 * (attempt + 1))
        content = str(data["choices"][0]["message"]["content"] or "")
        cleaned = re.sub(r"<think>.*?</think>", "", content, flags=re.S).strip()
        return _normalize_whitespace(cleaned), str(data.get("model") or ep_cfg.model)


def _locate_pdf_bytes_by_sha(
    *,
    target_shas: dict[str, tuple[int, list[tuple[str, str, str]]]],
    query_db_path: Path,
    official_packs_dir: Path | None,
    pc_materialization_dir: Path | None,
    pc_snapshot_file_dir: Path | None,
) -> dict[str, bytes]:
    """Re-locate raw PDF bytes for target `file_sha256`s strictly from immutable archive sources.

    `target_shas`: {sha256: (byte_size, [(source_message_id, source_channel, file_title), ...])}
    """
    found: dict[str, bytes] = {}
    if not target_shas:
        return found

    # 1. Resolve official_backup pack slices via official_preferred_media(object_sha256)
    if official_packs_dir and official_packs_dir.is_dir():
        qcon = sqlite3.connect(_ro_immutable_uri(query_db_path), uri=True)
        try:
            shas = list(target_shas.keys())
            for i in range(0, len(shas), 400):
                chunk = shas[i : i + 400]
                qm = ",".join("?" for _ in chunk)
                for sha, pid, poff, plen in qcon.execute(
                    f"""
                    SELECT object_sha256, pack_id, pack_offset, pack_length
                    FROM official_preferred_media
                    WHERE object_sha256 IN ({qm}) AND pack_id IS NOT NULL
                    """,
                    chunk,
                ):
                    sha_s = str(sha)
                    if sha_s in found:
                        continue
                    pf = official_packs_dir / f"pack-{int(pid):06d}.bin"
                    if not pf.is_file() or int(plen) <= 0:
                        continue
                    with pf.open("rb") as fh:
                        fh.seek(int(poff))
                        data = fh.read(int(plen))
                    if hashlib.sha256(data).hexdigest() == sha_s:
                        found[sha_s] = data
        finally:
            qcon.close()

    remaining = {sha: links for sha, links in target_shas.items() if sha not in found}
    if not remaining:
        return found

    # 2. Resolve pc_local_snapshot files via hardlink.db (match by title OR exact byte_size!) + SHA-256 verification
    if pc_materialization_dir and pc_snapshot_file_dir and pc_materialization_dir.is_dir() and pc_snapshot_file_dir.is_dir():
        hl_db = pc_materialization_dir / "databases/db_storage/hardlink/hardlink.db"
        if hl_db.is_file():
            hcon = sqlite3.connect(_ro_immutable_uri(hl_db), uri=True)
            try:
                dir_map = {int(rid): str(uname) for rid, uname in hcon.execute("SELECT rowid, username FROM dir2id")}
                by_name: dict[str, list[tuple[str, int, int]]] = {}
                by_size: dict[int, list[tuple[str, int, int]]] = {}
                for fname, d1, d2, fsize in hcon.execute("SELECT file_name, dir1, dir2, file_size FROM file_hardlink_info_v4"):
                    rec = (str(fname), int(d1 or 0), int(d2 or 0))
                    if fname:
                        by_name.setdefault(str(fname).lower(), []).append(rec)
                    if fsize:
                        by_size.setdefault(int(fsize), []).append(rec)
            finally:
                hcon.close()

            for sha_s, (expected_size, links) in remaining.items():
                candidates: list[tuple[str, int, int]] = []
                seen_cands: set[tuple[str, int, int]] = set()
                for _mid, _ch, t in links:
                    if t:
                        for rec in by_name.get(t.lower(), []):
                            if rec not in seen_cands:
                                seen_cands.add(rec)
                                candidates.append(rec)
                if expected_size > 0:
                    for rec in by_size.get(expected_size, []):
                        if rec not in seen_cands:
                            seen_cands.add(rec)
                            candidates.append(rec)

                for fname, d1, d2 in candidates:
                    s_d1 = dir_map.get(d1, "")
                    s_d2 = dir_map.get(d2, "")
                    for cand in (
                        pc_snapshot_file_dir / s_d1 / fname,
                        pc_snapshot_file_dir / s_d2 / fname,
                        pc_snapshot_file_dir / s_d1 / s_d2 / fname,
                        pc_snapshot_file_dir / fname,
                    ):
                        if _is_safe_regular_file(cand, pc_snapshot_file_dir):
                            if expected_size > 0 and cand.stat().st_size != expected_size:
                                continue
                            data = cand.read_bytes()
                            if hashlib.sha256(data).hexdigest() == sha_s:
                                found[sha_s] = data
                                break
                    if sha_s in found:
                        break
    return found


def run_scanned_pdf_ocr(
    *,
    mvp_db_path: Path | str,
    query_db_path: Path | str,
    allowlist_path: Path | str | None = None,
    secrets_path: Path | str | None = None,
    endpoint_id: str | None = None,
    endpoint_pool: list[tuple[str, int]] | None = None,
    official_packs_dir: Path | str | None = None,
    pc_materialization_dir: Path | str | None = None,
    pc_snapshot_file_dir: Path | str | None = None,
    max_pages_per_pdf: int = 20,
    max_workers: int = 4,
    limit_pdfs: int = 0,
    ocr_fn: Callable[[bytes], tuple[str, str]] | None = None,
) -> dict[str, Any]:
    """Run local allowlisted vision OCR on all `needs_ocr` PDFs in `mvp-clean.sqlite` (supports multi-node pool)."""
    t0 = time.time()
    worker_bindings: list[tuple[str, Callable[[bytes], tuple[str, str]]]] = []
    chosen_model = "mock-local-ocr"

    if ocr_fn is not None:
        workers = max(1, min(4, int(max_workers)))
        for _ in range(workers):
            worker_bindings.append(("mock-local-ocr", ocr_fn))
    else:
        if not allowlist_path:
            raise ValueError("allowlist_path or ocr_fn is required")
        al = InferenceAllowlist.from_file(
            allowlist_path,
            hard_concurrency_caps={"spark-cluster-ds1017": 4},
        )
        sec_p = Path(secrets_path) if secrets_path else (Path.home() / ".config/aaroncraft/secrets/secrets.env")
        if endpoint_pool:
            pool_specs = endpoint_pool
        elif endpoint_id:
            pool_specs = [(endpoint_id, max(1, int(max_workers)))]
        else:
            dec = al.route(capability="chat", sensitivity="L3", allow_cloud_fallback=False)
            if dec.mode != "inference" or dec.endpoint is None:
                raise RuntimeError(f"no_local_trusted_ocr_endpoint: {dec.reason}")
            pool_specs = [(dec.endpoint.id, max(1, min(4, int(max_workers))))]

        models_used: list[str] = []
        for ep_id, req_slots in pool_specs:
            ep_cfg = al.get_endpoint(ep_id)
            if ep_cfg.trust_zone != "local_trusted" or not ep_cfg.enabled:
                raise RuntimeError(f"endpoint_not_local_trusted_or_disabled: {ep_id}")
            slots = max(1, min(int(req_slots), ep_cfg.max_concurrency))
            api_key = load_secrets_subset(sec_p, {ep_cfg.api_key_env}).get(ep_cfg.api_key_env) if ep_cfg.api_key_env else None
            models_used.append(f"{ep_cfg.id}:{ep_cfg.model}x{slots}")

            def _make_ocr(eid: str, akey: str | None) -> Callable[[bytes], tuple[str, str]]:
                return lambda jpeg: _call_local_vision_ocr(
                    allowlist=al, endpoint_id=eid, api_key=akey, jpeg_bytes=jpeg
                )

            fn = _make_ocr(ep_cfg.id, api_key)
            for _ in range(slots):
                worker_bindings.append((ep_cfg.id, fn))
        chosen_model = "+".join(models_used)
        workers = len(worker_bindings)

    con = sqlite3.connect(mvp_db_path, timeout=60.0)
    con.execute("PRAGMA busy_timeout=60000")
    ensure_document_schema(con)

    sql = "SELECT file_sha256, page_or_sheet_count, byte_size FROM document_assets WHERE extract_status='needs_ocr' ORDER BY page_or_sheet_count ASC"
    if limit_pdfs > 0:
        sql += f" LIMIT {int(limit_pdfs)}"
    pending = [(str(r[0]), int(r[1]), int(r[2])) for r in con.execute(sql).fetchall()]

    target_shas: dict[str, tuple[int, list[tuple[str, str, str]]]] = {}
    for sha, _pcnt, bsize in pending:
        links = [
            (str(r[0]), str(r[1]), str(r[2]))
            for r in con.execute(
                "SELECT source_message_id, source_channel, file_title FROM document_links WHERE file_sha256=?",
                (sha,),
            ).fetchall()
        ]
        target_shas[sha] = (bsize, links)

    located_bytes = _locate_pdf_bytes_by_sha(
        target_shas=target_shas,
        query_db_path=Path(query_db_path),
        official_packs_dir=Path(official_packs_dir) if official_packs_dir else None,
        pc_materialization_dir=Path(pc_materialization_dir) if pc_materialization_dir else None,
        pc_snapshot_file_dir=Path(pc_snapshot_file_dir) if pc_snapshot_file_dir else None,
    )

    stats = Counter()
    errors = Counter()
    pages_by_endpoint = Counter()

    for sha, _orig_pages, _bsize in pending:
        raw = located_bytes.get(sha)
        if raw is None:
            stats["bytes_not_relocated"] += 1
            continue
        try:
            rendered = render_pdf_pages_to_jpeg(raw, max_pages=max_pages_per_pdf)
        except Exception as exc:
            errors[f"render:{type(exc).__name__}"] += 1
            continue

        page_q: queue.Queue[tuple[int, bytes] | None] = queue.Queue()
        for item in rendered:
            page_q.put(item)
        active_bindings = worker_bindings[: max(1, min(len(worker_bindings), len(rendered)))]
        for _ in active_bindings:
            page_q.put(None)

        res_q: queue.Queue[tuple[str, int, str, str | None]] = queue.Queue()

        def _page_worker(ep_lbl: str, fn: Callable[[bytes], tuple[str, str]]) -> None:
            while True:
                it = page_q.get()
                if it is None:
                    return
                pnum, jpeg = it
                try:
                    txt, _mod = fn(jpeg)
                    res_q.put((ep_lbl, pnum, txt, None))
                except Exception as exc:
                    res_q.put((ep_lbl, pnum, "", type(exc).__name__))

        threads = [
            threading.Thread(target=_page_worker, args=(lbl, fn), daemon=True)
            for lbl, fn in active_bindings
        ]
        for th in threads:
            th.start()

        page_texts: list[tuple[int, str]] = []
        for _ in range(len(rendered)):
            ep_lbl, pnum, txt, err = res_q.get()
            stats["pages_attempted"] += 1
            pages_by_endpoint[ep_lbl] += 1
            if err:
                errors[f"{ep_lbl}:{err}"] += 1
            elif txt:
                page_texts.append((pnum, txt))
                stats["pages_with_text"] += 1
        for th in threads:
            th.join(timeout=5)
        now_iso = datetime.now(timezone.utc).isoformat()

        page_texts.sort(key=lambda x: x[0])
        sections = [(f"p.{pnum}(OCR)", txt) for pnum, txt in page_texts]
        chunks = chunk_document_sections(sections)
        total_chars = sum(len(t) for _, t in sections)

        l3_univ = False
        l3_pers = False
        chunk_rows = []
        for c_idx, (sec_label, c_text) in enumerate(chunks):
            c_u = bool(RE_L3_UNIVERSAL_DOC.search(c_text))
            c_p = bool(RE_L3_PERSONAL_SENSITIVE.search(c_text))
            if c_u:
                l3_univ = True
            if c_p:
                l3_pers = True
            chunk_id = f"doc_{sha[:16]}_{c_idx:04d}"
            chunk_rows.append(
                (
                    chunk_id,
                    sha,
                    c_idx,
                    sec_label,
                    c_text,
                    build_cjk_bigram_search_text(f"{sec_label} {c_text}"),
                    1 if c_u else 0,
                    1 if c_p else 0,
                )
            )

        new_status = "extracted_ocr" if chunk_rows else "ocr_empty"
        with con:
            con.execute("DELETE FROM document_chunks WHERE file_sha256=?", (sha,))
            if chunk_rows:
                con.executemany(
                    """
                    INSERT OR REPLACE INTO document_chunks(
                        chunk_id, file_sha256, chunk_index, page_or_sheet, chunk_text,
                        search_text, l3_universal_flag, l3_personal_flag
                    ) VALUES(?,?,?,?,?,?,?,?)
                    """,
                    chunk_rows,
                )
            con.execute(
                """
                UPDATE document_assets
                SET extract_status=?, char_count=?, chunk_count=?,
                    l3_universal_flag=?, l3_personal_flag=?, error_code=NULL,
                    extractor_version=?, extracted_at=?
                WHERE file_sha256=?
                """,
                (
                    new_status,
                    total_chars,
                    len(chunk_rows),
                    1 if l3_univ else 0,
                    1 if l3_pers else 0,
                    DOC_OCR_VERSION,
                    now_iso,
                    sha,
                ),
            )
            # Re-evaluate L3 sensitivity upgrade on all linked messages
            for link_id, dom, cur_sens in con.execute(
                "SELECT link_id, domain, sensitivity FROM document_links WHERE file_sha256=?", (sha,)
            ).fetchall():
                if _should_upgrade_link_l3(
                    domain=str(dom),
                    current_sensitivity=str(cur_sens),
                    l3_universal=l3_univ,
                    l3_personal=l3_pers,
                ):
                    con.execute(
                        "UPDATE document_links SET sensitivity='L3', l3_auto_upgraded=1 WHERE link_id=?",
                        (link_id,),
                    )
                    stats["l3_auto_upgraded_links"] += 1

        stats[f"pdf_{new_status}"] += 1
        stats["chunks_created"] += len(chunk_rows)
        stats["chars_extracted"] += total_chars

    con.execute("INSERT INTO document_chunks_fts(document_chunks_fts) VALUES('rebuild')")
    con.commit()
    remaining_needs_ocr = int(
        con.execute("SELECT COUNT(*) FROM document_assets WHERE extract_status='needs_ocr'").fetchone()[0]
    )
    con.close()

    elapsed = time.time() - t0
    return {
        "stage": "wp_m1b_scanned_pdf_ocr",
        "ocr_version": DOC_OCR_VERSION,
        "model": chosen_model,
        "workers": workers,
        "pdfs_queued": len(pending),
        "pdfs_relocated": len(located_bytes),
        "pdfs_ocr_extracted": int(stats["pdf_extracted_ocr"]),
        "pdfs_ocr_empty": int(stats["pdf_ocr_empty"]),
        "bytes_not_relocated": int(stats["bytes_not_relocated"]),
        "pages_attempted": int(stats["pages_attempted"]),
        "pages_with_text": int(stats["pages_with_text"]),
        "pages_by_endpoint": dict(sorted(pages_by_endpoint.items())),
        "chunks_created": int(stats["chunks_created"]),
        "chars_extracted": int(stats["chars_extracted"]),
        "l3_auto_upgraded_links": int(stats["l3_auto_upgraded_links"]),
        "remaining_needs_ocr": remaining_needs_ocr,
        "error_counts": dict(errors),
        "elapsed_sec": round(elapsed, 2),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="WP-M1B-OCR local vision OCR for scanned PDFs.")
    parser.add_argument("--mvp-db", required=True)
    parser.add_argument("--query-db", required=True)
    parser.add_argument("--allowlist", required=True)
    parser.add_argument("--secrets", default=None)
    parser.add_argument("--endpoint-id", default=None)
    parser.add_argument("--endpoint-pool", default=None)
    parser.add_argument("--official-packs-dir", default=None)
    parser.add_argument("--pc-materialization-dir", default=None)
    parser.add_argument("--pc-snapshot-file-dir", default=None)
    parser.add_argument("--max-pages", type=int, default=20)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--limit-pdfs", type=int, default=0)
    parser.add_argument("--receipt-out", default=None)
    args = parser.parse_args(argv)

    pool_arg = None
    if args.endpoint_pool:
        pool_arg = []
        for item in args.endpoint_pool.split(","):
            s = item.strip()
            if not s:
                continue
            eid, slots = (s.split(":", 1)[0].strip(), int(s.split(":", 1)[1])) if ":" in s else (s, 4)
            pool_arg.append((eid, slots))

    receipt = run_scanned_pdf_ocr(
        mvp_db_path=args.mvp_db,
        query_db_path=args.query_db,
        allowlist_path=args.allowlist,
        secrets_path=args.secrets,
        endpoint_id=args.endpoint_id,
        endpoint_pool=pool_arg,
        official_packs_dir=args.official_packs_dir,
        pc_materialization_dir=args.pc_materialization_dir,
        pc_snapshot_file_dir=args.pc_snapshot_file_dir,
        max_pages_per_pdf=args.max_pages,
        max_workers=args.workers,
        limit_pdfs=args.limit_pdfs,
    )
    print(emit_desensitized_receipt(receipt, output_path=args.receipt_out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

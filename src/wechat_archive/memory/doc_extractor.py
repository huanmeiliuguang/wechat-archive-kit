"""WP-M1B: Read-only archived document (PDF / Office / text) extractor, chunker & indexer.

Design & Security Invariants:
- Strictly reads ONLY immutable archived sources (never opens live WeChat directories and
  never opens raw snapshot SQLite DBs):
    * Channel A (`official_backup`): `official_preferred_media` slice from `cas/packs/pack-XXXXXX.bin`
      with strict SHA-256 verification against `object_sha256`.
    * Channel B (`pc_local_database`): decrypted materialized `message_{0..N}.db` (zstd-compressed
      `WCDB_CT_message_content=4` XML) + `hardlink.db` (`file_hardlink_info_v4` + `dir2id`),
      resolving regular files under immutable `snapshots/<id>/source/account-1/msg/file/` with
      strict path-containment and non-symlink checks.
- Content-hash (`file_sha256`) deduplication in `document_assets` + `document_chunks`, while
  preserving per-message provenance, domain (`work-main`/`work-others`/etc.), and `L3`
  sensitivity isolation in `document_links`.
- Fail-closed classification: scanned/image-only PDFs are flagged `needs_ocr`; encrypted/corrupt,
  legacy OLE2 (`.doc`/`.xls`), oversized, or unsupported binary files are explicitly tracked
  rather than silently dropped.
- Emits strictly zero-PII aggregate receipts via `emit_desensitized_receipt` (never prints
  filenames, titles, or document body text to stdout).
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import html
import io
import json
from pathlib import Path
import random
import re
import sqlite3
import stat
import time
from typing import Any, Iterable

from wechat_archive.memory.cleaner import (
    RE_L3_PERSONAL_SENSITIVE,
    build_cjk_bigram_search_text,
)
from wechat_archive.memory.receipt import emit_desensitized_receipt

DOC_EXTRACTOR_VERSION = "layer4-doc-extractor-v1"
MAX_DOC_BYTES_DEFAULT = 50 * 1024 * 1024  # 50 MiB safety cap per file
MAX_PDF_PAGES_DEFAULT = 200
MAX_XLSX_ROWS_PER_SHEET = 2000
MAX_TEXT_BYTES = 2 * 1024 * 1024
MAX_CHUNKS_PER_DOC = 150
CHUNK_TARGET_CHARS = 900
CHUNK_OVERLAP_CHARS = 120
SCANNED_PDF_MIN_CHARS = 30

# Always auto-upgrade to L3 regardless of domain (personal IDs / secrets / bank cards)
RE_L3_UNIVERSAL_DOC = re.compile(
    r"(?:身份证号|护照号|银行卡号|密码是|个人体检报告|资产合计|个人征信)"
)

RE_XML_TITLE = re.compile(r"<title>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</title>", re.S | re.I)
RE_XML_EXT = re.compile(r"<fileext>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</fileext>", re.S | re.I)
RE_XML_MD5 = re.compile(r"<md5>(?:<!\[CDATA\[)?([0-9a-fA-F]{32})(?:\]\]>)?</md5>", re.S | re.I)
RE_XML_TOTALLEN = re.compile(r"<totallen>(?:<!\[CDATA\[)?(\d+)(?:\]\]>)?</totallen>", re.S | re.I)

TEXT_EXTS = frozenset({"txt", "md", "markdown", "csv", "tsv", "json", "yaml", "yml", "log", "xml", "html", "htm", "ini", "cfg", "sql", "py", "js", "ts"})
OOXML_EXTS = frozenset({"docx", "xlsx", "pptx"})
LEGACY_OLE2_EXTS = frozenset({"doc", "xls", "ppt", "wps"})


@dataclass(frozen=True)
class ExtractedDocument:
    detected_format: str
    extract_status: str
    page_or_sheet_count: int
    sections: list[tuple[str, str]]
    char_count: int
    error_code: str | None = None


def _ro_immutable_uri(path: Path) -> str:
    return path.resolve().as_uri() + "?mode=ro&immutable=1"


def _is_safe_regular_file(path: Path, root: Path) -> bool:
    try:
        st = path.lstat()
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        attrs = getattr(st, "st_file_attributes", 0)
        if path.is_symlink() or bool(attrs & reparse_flag) or not stat.S_ISREG(st.st_mode):
            return False
        resolved = path.resolve(strict=True)
        resolved_root = root.resolve(strict=True)
        return resolved.is_relative_to(resolved_root)
    except OSError:
        return False


def _normalize_whitespace(text: str) -> str:
    text = text.replace("\x00", " ").replace("\r\n", "\n").replace("\r", "\n")
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in text.split("\n")]
    compact = "\n".join(ln for ln in lines if ln)
    return compact.strip()


def detect_format(data: bytes, ext: str) -> str:
    ext_l = (ext or "").strip().lower().lstrip(".")
    if data.startswith(b"%PDF"):
        return "pdf"
    if data.startswith(b"PK\x03\x04"):
        if ext_l in OOXML_EXTS:
            return ext_l
        # Inspect ZIP entries for OOXML markers when extension is absent
        try:
            import zipfile

            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                names = set(zf.namelist())
                if "word/document.xml" in names:
                    return "docx"
                if "xl/workbook.xml" in names:
                    return "xlsx"
                if "ppt/presentation.xml" in names:
                    return "pptx"
        except Exception:
            pass
        return "zip_archive"
    if data.startswith(b"\xd0\xcf\x11\xe0"):
        return ext_l if ext_l in LEGACY_OLE2_EXTS else "legacy_ole2"
    if data.startswith(b"\xff\xd8\xff") or data.startswith(b"\x89PNG\r\n\x1a\n") or data.startswith(b"GIF8"):
        return "image_binary"
    if data.startswith(b"Rar!") or data.startswith(b"7z\xbc\xaf") or data.startswith(b"MZ"):
        return "unsupported_binary"
    if ext_l in TEXT_EXTS:
        return "plain_txt"
    if ext_l == "pdf":
        return "pdf"
    if ext_l in OOXML_EXTS:
        return ext_l
    if ext_l in LEGACY_OLE2_EXTS:
        return ext_l
    return "unsupported_binary"


def _extract_pdf(data: bytes, *, max_pages: int = MAX_PDF_PAGES_DEFAULT) -> ExtractedDocument:
    try:
        import pymupdf
    except ImportError:
        return ExtractedDocument("pdf", "parser_missing", 0, [], 0, "pymupdf_not_installed")

    try:
        doc = pymupdf.open(stream=data, filetype="pdf")
    except Exception as exc:
        return ExtractedDocument("pdf", "encrypted_or_corrupt", 0, [], 0, type(exc).__name__)

    try:
        if doc.needs_pass:
            return ExtractedDocument("pdf", "encrypted_or_corrupt", int(doc.page_count), [], 0, "pdf_password_protected")
        total_pages = int(doc.page_count)
        sections: list[tuple[str, str]] = []
        total_chars = 0
        for idx in range(min(total_pages, max_pages)):
            page = doc.load_page(idx)
            raw = page.get_text("text") or ""
            cleaned = _normalize_whitespace(raw)
            if cleaned:
                sections.append((f"p.{idx + 1}", cleaned))
                total_chars += len(cleaned)
        if total_pages > 0 and total_chars < SCANNED_PDF_MIN_CHARS:
            return ExtractedDocument("pdf", "needs_ocr", total_pages, sections, total_chars, "low_text_scanned_pdf")
        if total_chars == 0:
            return ExtractedDocument("pdf", "empty_text", total_pages, [], 0)
        return ExtractedDocument("pdf", "extracted", total_pages, sections, total_chars)
    except Exception as exc:
        return ExtractedDocument("pdf", "encrypted_or_corrupt", 0, [], 0, type(exc).__name__)
    finally:
        doc.close()


def _extract_docx(data: bytes) -> ExtractedDocument:
    try:
        import docx
    except ImportError:
        return ExtractedDocument("docx", "parser_missing", 0, [], 0, "python_docx_not_installed")
    try:
        d = docx.Document(io.BytesIO(data))
        parts: list[str] = []
        for p in d.paragraphs:
            t = p.text.strip()
            if t:
                parts.append(t)
        for ti, tbl in enumerate(d.tables, start=1):
            rows_txt: list[str] = []
            for row in tbl.rows:
                cells = [c.text.strip().replace("\n", " ") for c in row.cells]
                if any(cells):
                    rows_txt.append(" | ".join(cells))
            if rows_txt:
                parts.append(f"[表格{ti}]\n" + "\n".join(rows_txt))
        body = _normalize_whitespace("\n".join(parts))
        if not body:
            return ExtractedDocument("docx", "empty_text", 1, [], 0)
        return ExtractedDocument("docx", "extracted", max(1, len(d.sections)), [("Body", body)], len(body))
    except Exception as exc:
        return ExtractedDocument("docx", "encrypted_or_corrupt", 0, [], 0, type(exc).__name__)


def _extract_xlsx(data: bytes, *, max_rows_per_sheet: int = MAX_XLSX_ROWS_PER_SHEET) -> ExtractedDocument:
    try:
        import openpyxl
    except ImportError:
        return ExtractedDocument("xlsx", "parser_missing", 0, [], 0, "openpyxl_not_installed")
    wb = None
    try:
        wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
        sheet_names = list(wb.sheetnames)
        sections: list[tuple[str, str]] = []
        total_chars = 0
        for sname in sheet_names[:40]:
            ws = wb[sname]
            rows_out: list[str] = []
            for r_idx, row in enumerate(ws.iter_rows(values_only=True)):
                if r_idx >= max_rows_per_sheet:
                    break
                vals = [str(v).strip() for v in row if v is not None and str(v).strip() != ""]
                if vals:
                    rows_out.append(" | ".join(vals[:30]))
            if rows_out:
                txt = _normalize_whitespace("\n".join(rows_out))
                if txt:
                    sections.append((f"Sheet:{sname[:40]}", txt))
                    total_chars += len(txt)
        if total_chars == 0:
            return ExtractedDocument("xlsx", "empty_text", len(sheet_names), [], 0)
        return ExtractedDocument("xlsx", "extracted", len(sheet_names), sections, total_chars)
    except Exception as exc:
        return ExtractedDocument("xlsx", "encrypted_or_corrupt", 0, [], 0, type(exc).__name__)
    finally:
        if wb is not None:
            try:
                wb.close()
            except Exception:
                pass


def _extract_pptx(data: bytes) -> ExtractedDocument:
    try:
        from pptx import Presentation
    except ImportError:
        return ExtractedDocument("pptx", "parser_missing", 0, [], 0, "python_pptx_not_installed")
    try:
        prs = Presentation(io.BytesIO(data))
        sections: list[tuple[str, str]] = []
        total_chars = 0
        for idx, slide in enumerate(prs.slides, start=1):
            parts: list[str] = []
            for shape in slide.shapes:
                if getattr(shape, "has_text_frame", False):
                    txt = shape.text_frame.text.strip()
                    if txt:
                        parts.append(txt)
                if getattr(shape, "has_table", False):
                    for row in shape.table.rows:
                        cells = [c.text.strip().replace("\n", " ") for c in row.cells]
                        if any(cells):
                            parts.append(" | ".join(cells))
            if slide.has_notes_slide and slide.notes_slide.notes_text_frame:
                nt = slide.notes_slide.notes_text_frame.text.strip()
                if nt:
                    parts.append("[备注] " + nt)
            cleaned = _normalize_whitespace("\n".join(parts))
            if cleaned:
                sections.append((f"Slide {idx}", cleaned))
                total_chars += len(cleaned)
        if total_chars == 0:
            return ExtractedDocument("pptx", "empty_text", len(prs.slides), [], 0)
        return ExtractedDocument("pptx", "extracted", len(prs.slides), sections, total_chars)
    except Exception as exc:
        return ExtractedDocument("pptx", "encrypted_or_corrupt", 0, [], 0, type(exc).__name__)


def _extract_plain_text(data: bytes) -> ExtractedDocument:
    sliced = data[:MAX_TEXT_BYTES]
    text = ""
    for enc in ("utf-8-sig", "utf-8", "gb18030"):
        try:
            text = sliced.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    if not text:
        text = sliced.decode("utf-8", errors="replace")
    cleaned = _normalize_whitespace(text)
    if not cleaned:
        return ExtractedDocument("plain_txt", "empty_text", 1, [], 0)
    return ExtractedDocument("plain_txt", "extracted", 1, [("Text", cleaned)], len(cleaned))


def extract_document_bytes(
    data: bytes,
    *,
    ext: str = "",
    max_bytes: int = MAX_DOC_BYTES_DEFAULT,
    max_pdf_pages: int = MAX_PDF_PAGES_DEFAULT,
) -> ExtractedDocument:
    """Extract structured sections from raw document bytes (fail-closed on unsupported/corrupt)."""
    if not data:
        return ExtractedDocument("empty", "empty_text", 0, [], 0)
    if len(data) > max_bytes:
        fmt = detect_format(data[:64], ext)
        return ExtractedDocument(fmt, "too_large", 0, [], 0, "exceeds_max_bytes")

    fmt = detect_format(data, ext)
    if fmt == "pdf":
        return _extract_pdf(data, max_pages=max_pdf_pages)
    if fmt == "docx":
        return _extract_docx(data)
    if fmt == "xlsx":
        return _extract_xlsx(data)
    if fmt == "pptx":
        return _extract_pptx(data)
    if fmt == "plain_txt":
        return _extract_plain_text(data)
    if fmt in LEGACY_OLE2_EXTS or fmt == "legacy_ole2":
        return ExtractedDocument(fmt, "legacy_ole2_unsupported", 0, [], 0, "legacy_ole2_binary")
    if fmt in ("zip_archive", "image_binary", "unsupported_binary"):
        return ExtractedDocument(fmt, "unsupported_binary", 0, [], 0, fmt)
    return ExtractedDocument(fmt, "unsupported_binary", 0, [], 0, fmt)


def chunk_document_sections(
    sections: list[tuple[str, str]],
    *,
    target_chars: int = CHUNK_TARGET_CHARS,
    overlap_chars: int = CHUNK_OVERLAP_CHARS,
    max_chunks: int = MAX_CHUNKS_PER_DOC,
) -> list[tuple[str, str]]:
    """Split extracted document sections into bounded retrieval chunks [(label, text), ...]."""
    chunks: list[tuple[str, str]] = []
    for label, text in sections:
        if len(chunks) >= max_chunks:
            break
        if len(text) <= target_chars:
            chunks.append((label, text))
            continue
        start = 0
        part_idx = 1
        n = len(text)
        while start < n and len(chunks) < max_chunks:
            end = min(n, start + target_chars)
            if end < n:
                # Prefer breaking on newline or sentence punctuation near boundary
                window = text[start + int(target_chars * 0.65) : end]
                cut_rel = max(window.rfind("\n"), window.rfind("。"), window.rfind(". "), window.rfind("；"))
                if cut_rel > 0:
                    end = start + int(target_chars * 0.65) + cut_rel + 1
            piece = text[start:end].strip()
            if piece:
                sub_label = label if part_idx == 1 and end >= n else f"{label}#{part_idx}"
                chunks.append((sub_label, piece))
                part_idx += 1
            if end >= n:
                break
            start = max(start + 1, end - overlap_chars)
    return chunks


def ensure_document_schema(con: sqlite3.Connection) -> None:
    con.executescript(
        """
        CREATE TABLE IF NOT EXISTS document_assets(
            file_sha256 TEXT PRIMARY KEY,
            source_channel TEXT NOT NULL,
            ext TEXT NOT NULL,
            detected_format TEXT NOT NULL,
            byte_size INTEGER NOT NULL,
            page_or_sheet_count INTEGER NOT NULL DEFAULT 0,
            extract_status TEXT NOT NULL,
            char_count INTEGER NOT NULL DEFAULT 0,
            chunk_count INTEGER NOT NULL DEFAULT 0,
            l3_universal_flag INTEGER NOT NULL DEFAULT 0,
            l3_personal_flag INTEGER NOT NULL DEFAULT 0,
            error_code TEXT,
            extractor_version TEXT NOT NULL,
            extracted_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS document_links(
            link_id TEXT PRIMARY KEY,
            source_message_id TEXT NOT NULL,
            file_sha256 TEXT,
            conversation_id TEXT NOT NULL,
            alias_id TEXT NOT NULL,
            domain TEXT NOT NULL,
            sensitivity TEXT NOT NULL,
            sent_at_unix INTEGER NOT NULL,
            sent_time TEXT NOT NULL,
            file_title TEXT NOT NULL,
            file_ext TEXT NOT NULL,
            source_channel TEXT NOT NULL,
            locate_status TEXT NOT NULL,
            l3_auto_upgraded INTEGER NOT NULL DEFAULT 0,
            title_search_text TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_dl_filter ON document_links(domain, sensitivity, sent_at_unix);
        CREATE INDEX IF NOT EXISTS idx_dl_sha ON document_links(file_sha256);
        CREATE INDEX IF NOT EXISTS idx_dl_mid ON document_links(source_message_id);

        CREATE TABLE IF NOT EXISTS document_chunks(
            chunk_id TEXT PRIMARY KEY,
            file_sha256 TEXT NOT NULL,
            chunk_index INTEGER NOT NULL,
            page_or_sheet TEXT NOT NULL,
            chunk_text TEXT NOT NULL,
            search_text TEXT NOT NULL,
            l3_universal_flag INTEGER NOT NULL DEFAULT 0,
            l3_personal_flag INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_dc_sha ON document_chunks(file_sha256, chunk_index);

        CREATE VIRTUAL TABLE IF NOT EXISTS document_chunks_fts USING fts5(
            search_text,
            content='document_chunks',
            content_rowid='rowid',
            tokenize='unicode61'
        );
        """
    )


def _should_upgrade_link_l3(*, domain: str, current_sensitivity: str, l3_universal: bool, l3_personal: bool) -> bool:
    if current_sensitivity == "L3":
        return False
    if l3_universal:
        return True
    # Only apply broad medical/clinical L3 keywords outside explicit work domains (avoid false positives on veterinary/work docs)
    if l3_personal and domain not in {"work-main", "work-others", "work_company", "engineering_dev"}:
        return True
    return False


def _parse_file_xml(xml_text: str) -> tuple[str, str, str, int]:
    tm = RE_XML_TITLE.search(xml_text or "")
    em = RE_XML_EXT.search(xml_text or "")
    mm = RE_XML_MD5.search(xml_text or "")
    lm = RE_XML_TOTALLEN.search(xml_text or "")
    title = html.unescape(tm.group(1)).strip() if tm else ""
    ext = html.unescape(em.group(1)).strip().lower().lstrip(".") if em else ""
    if not ext and title and "." in title:
        cand_ext = Path(title).suffix.lstrip(".").lower()
        if 1 <= len(cand_ext) <= 8:
            ext = cand_ext
    md5_val = mm.group(1).lower() if mm else ""
    totallen = int(lm.group(1)) if lm else 0
    return title, ext, md5_val, totallen


def _write_docs_spotcheck_html(
    *,
    con: sqlite3.Connection,
    out_path: Path,
    sample_size: int = 20,
) -> int:
    rows = con.execute(
        """
        SELECT dl.alias_id, dl.domain, dl.sensitivity, dl.sent_time, dl.file_title, dl.file_ext,
               dl.source_channel, dl.l3_auto_upgraded, da.file_sha256, da.detected_format,
               da.byte_size, da.page_or_sheet_count, da.extract_status, da.char_count, da.chunk_count
        FROM document_links dl
        JOIN document_assets da ON da.file_sha256 = dl.file_sha256
        WHERE da.extract_status IN ('extracted', 'needs_ocr')
        ORDER BY CASE da.extract_status WHEN 'extracted' THEN 0 ELSE 1 END, da.char_count DESC
        """
    ).fetchall()
    if not rows:
        return 0
    rng = random.Random(20261205)
    # Deduplicate by sha256 for varied spot-check
    seen_sha: set[str] = set()
    uniq_rows = []
    for r in rows:
        if r[8] not in seen_sha:
            seen_sha.add(r[8])
            uniq_rows.append(r)
    chosen = uniq_rows[: min(10, len(uniq_rows))]
    rest = uniq_rows[len(chosen) :]
    if rest and len(chosen) < sample_size:
        chosen.extend(rng.sample(rest, min(sample_size - len(chosen), len(rest))))

    blocks: list[str] = []
    for r in chosen:
        (alias_id, domain, sens, sent_time, title, ext, ch, auto_l3, sha, fmt, bsize, pages, status, chars, ccnt) = r
        chunks = con.execute(
            "SELECT page_or_sheet, chunk_text FROM document_chunks WHERE file_sha256=? ORDER BY chunk_index ASC LIMIT 2",
            (sha,),
        ).fetchall()
        preview = "\n---\n".join(f"[{p}] {t[:500]}" for p, t in chunks) if chunks else "(无抽取正文，标记为待 OCR)"
        kb = round(bsize / 1024, 1)
        l3_badge = " [AUTO-L3]" if auto_l3 else ""
        blocks.append(
            f"<div class='card sens-{html.escape(sens)}'>"
            f"<div class='meta'><b>{html.escape(title or '(无标题)')}</b> | {html.escape(ext or fmt)} | "
            f"{kb} KB | 页/表:{pages} | 状态:{html.escape(status)} | {chars}字 / {ccnt}切片 | "
            f"{html.escape(alias_id)} | {html.escape(domain)} | {html.escape(sens)}{l3_badge} | "
            f"{html.escape(ch)} | {html.escape(sent_time)} | sha:{sha[:12]}</div>"
            f"<pre>{html.escape(preview)}</pre>"
            f"</div>"
        )

    doc_html = (
        "<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'>"
        "<title>WP-M1B 文档解析抽检 (LOCAL ONLY)</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:1100px;margin:20px auto;background:#f8fafc;color:#0f172a}"
        ".card{background:#fff;border:1px solid #cbd5e1;border-radius:8px;padding:12px 16px;margin:12px 0}"
        ".sens-L3{border-left:5px solid #dc2626}.sens-L2{border-left:5px solid #2563eb}.sens-L1{border-left:5px solid #16a34a}"
        ".meta{font-size:13px;color:#334155;margin-bottom:8px}"
        "pre{white-space:pre-wrap;word-break:break-word;background:#f1f5f9;padding:10px;border-radius:6px;font-size:13px;line-height:1.5;max-height:360px;overflow:auto}"
        "</style></head><body>"
        f"<h1>WP-M1B PDF/Office 附件正文解析抽检（仅本机查看，共 {len(chosen)} 份）</h1>"
        + "\n".join(blocks)
        + "</body></html>"
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(doc_html, encoding="utf-8")
    return len(chosen)


def _ingest_asset_and_link(
    con: sqlite3.Connection,
    *,
    link_id: str,
    mid: str,
    conversation_id: str,
    alias_id: str,
    domain: str,
    sensitivity: str,
    sent_at_unix: int,
    sent_time: str,
    file_title: str,
    file_ext: str,
    source_channel: str,
    data: bytes | None,
    expected_sha256: str | None = None,
    locate_status: str = "located",
    max_bytes: int = MAX_DOC_BYTES_DEFAULT,
    max_pdf_pages: int = MAX_PDF_PAGES_DEFAULT,
    asset_cache: dict[str, tuple[bool, bool, str]],
    stats: dict[str, Counter[str]],
) -> None:
    now_iso = datetime.now(timezone.utc).isoformat()
    title_search = build_cjk_bigram_search_text(file_title)

    if data is None:
        con.execute(
            """
            INSERT OR REPLACE INTO document_links(
                link_id, source_message_id, file_sha256, conversation_id, alias_id, domain,
                sensitivity, sent_at_unix, sent_time, file_title, file_ext, source_channel,
                locate_status, l3_auto_upgraded, title_search_text
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                link_id, mid, None, conversation_id, alias_id, domain, sensitivity,
                sent_at_unix, sent_time, file_title, file_ext, source_channel,
                locate_status, 0, title_search,
            ),
        )
        stats["locate_status"][locate_status] += 1
        return

    actual_sha = hashlib.sha256(data).hexdigest()
    if expected_sha256 and actual_sha != expected_sha256:
        locate_status = "sha256_mismatch"
        con.execute(
            """
            INSERT OR REPLACE INTO document_links(
                link_id, source_message_id, file_sha256, conversation_id, alias_id, domain,
                sensitivity, sent_at_unix, sent_time, file_title, file_ext, source_channel,
                locate_status, l3_auto_upgraded, title_search_text
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                link_id, mid, None, conversation_id, alias_id, domain, sensitivity,
                sent_at_unix, sent_time, file_title, file_ext, source_channel,
                locate_status, 0, title_search,
            ),
        )
        stats["locate_status"][locate_status] += 1
        return

    if actual_sha in asset_cache:
        l3_univ, l3_pers, ex_status = asset_cache[actual_sha]
        stats["dedup_reused"][source_channel] += 1
    else:
        existing = con.execute(
            "SELECT l3_universal_flag, l3_personal_flag, extract_status FROM document_assets WHERE file_sha256=?",
            (actual_sha,),
        ).fetchone()
        if existing is not None:
            l3_univ, l3_pers, ex_status = bool(existing[0]), bool(existing[1]), str(existing[2])
            asset_cache[actual_sha] = (l3_univ, l3_pers, ex_status)
            stats["dedup_reused"][source_channel] += 1
        else:
            extracted = extract_document_bytes(
                data, ext=file_ext, max_bytes=max_bytes, max_pdf_pages=max_pdf_pages
            )
            chunks = (
                chunk_document_sections(extracted.sections)
                if extracted.extract_status == "extracted"
                else []
            )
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
                chunk_id = f"doc_{actual_sha[:16]}_{c_idx:04d}"
                chunk_rows.append(
                    (
                        chunk_id,
                        actual_sha,
                        c_idx,
                        sec_label,
                        c_text,
                        build_cjk_bigram_search_text(f"{sec_label} {c_text}"),
                        1 if c_u else 0,
                        1 if c_p else 0,
                    )
                )

            con.execute(
                """
                INSERT OR REPLACE INTO document_assets(
                    file_sha256, source_channel, ext, detected_format, byte_size,
                    page_or_sheet_count, extract_status, char_count, chunk_count,
                    l3_universal_flag, l3_personal_flag, error_code, extractor_version, extracted_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    actual_sha,
                    source_channel,
                    file_ext or extracted.detected_format,
                    extracted.detected_format,
                    len(data),
                    extracted.page_or_sheet_count,
                    extracted.extract_status,
                    extracted.char_count,
                    len(chunk_rows),
                    1 if l3_univ else 0,
                    1 if l3_pers else 0,
                    extracted.error_code,
                    DOC_EXTRACTOR_VERSION,
                    now_iso,
                ),
            )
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
            ex_status = extracted.extract_status
            asset_cache[actual_sha] = (l3_univ, l3_pers, ex_status)
            stats["asset_status"][ex_status] += 1
            stats["asset_format"][extracted.detected_format] += 1
            stats["totals"]["unique_assets"] += 1
            stats["totals"]["chunks_created"] += len(chunk_rows)
            stats["totals"]["total_chars"] += extracted.char_count

    auto_l3 = _should_upgrade_link_l3(
        domain=domain, current_sensitivity=sensitivity, l3_universal=l3_univ, l3_personal=l3_pers
    )
    eff_sens = "L3" if auto_l3 else sensitivity
    if auto_l3:
        stats["totals"]["l3_auto_upgraded"] += 1

    con.execute(
        """
        INSERT OR REPLACE INTO document_links(
            link_id, source_message_id, file_sha256, conversation_id, alias_id, domain,
            sensitivity, sent_at_unix, sent_time, file_title, file_ext, source_channel,
            locate_status, l3_auto_upgraded, title_search_text
        ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            link_id,
            mid,
            actual_sha,
            conversation_id,
            alias_id,
            domain,
            eff_sens,
            sent_at_unix,
            sent_time,
            file_title,
            file_ext,
            source_channel,
            locate_status,
            1 if auto_l3 else 0,
            title_search,
        ),
    )
    stats["locate_status"][locate_status] += 1
    stats["link_channel"][source_channel] += 1


def run_doc_extraction(
    *,
    mvp_db_path: Path | str,
    query_db_path: Path | str,
    policy_path: Path | str,
    official_packs_dir: Path | str | None = None,
    pc_materialization_dir: Path | str | None = None,
    pc_snapshot_file_dir: Path | str | None = None,
    spotcheck_html_path: Path | str | None = None,
    max_bytes: int = MAX_DOC_BYTES_DEFAULT,
) -> dict[str, Any]:
    """Discover, verify, extract, chunk, and index PDF/Office/text attachments for MVP conversations."""
    t0 = time.time()
    mvp_db = Path(mvp_db_path)
    q_db = Path(query_db_path)
    pol = json.loads(Path(policy_path).read_text(encoding="utf-8"))

    con = sqlite3.connect(mvp_db)
    qcon = sqlite3.connect(_ro_immutable_uri(q_db), uri=True)

    stats: dict[str, Counter[str]] = {
        "locate_status": Counter(),
        "asset_status": Counter(),
        "asset_format": Counter(),
        "link_channel": Counter(),
        "dedup_reused": Counter(),
        "totals": Counter(),
    }
    asset_cache: dict[str, tuple[bool, bool, str]] = {}

    try:
        ensure_document_schema(con)
        # Clear prior document_links for deterministic idempotent rebuild of MVP policy links
        # (keep already-extracted document_assets/chunks cached by sha256 unless schema empty)
        con.execute("DELETE FROM document_links")

        # ------------------------------------------------------------------
        # Channel A: official_backup packed-cas files (from clean_messages)
        # ------------------------------------------------------------------
        packs_dir = Path(official_packs_dir) if official_packs_dir else None
        cm_files = con.execute(
            """
            SELECT mid, conversation_id, alias_id, domain, sensitivity, sent_at_unix, sent_time
            FROM clean_messages
            WHERE content_kind = 'file_attachment'
            """
        ).fetchall()

        if cm_files:
            mids = [r[0] for r in cm_files]
            cm_meta = {r[0]: r for r in cm_files}
            opm_map: dict[str, tuple[str, str | None, int | None, int | None, int | None]] = {}
            xml_map: dict[str, str] = {}
            for i in range(0, len(mids), 500):
                chunk = mids[i : i + 500]
                qm = ",".join("?" for _ in chunk)
                for mid, body in qcon.execute(
                    f"SELECT snapshot_local_message_id, body FROM messages WHERE snapshot_local_message_id IN ({qm})",
                    chunk,
                ):
                    xml_map[str(mid)] = str(body or "")
                for mid, avail, sha, pid, poff, plen in qcon.execute(
                    f"""
                    SELECT snapshot_local_message_id, availability_status, object_sha256,
                           pack_id, pack_offset, pack_length
                    FROM official_preferred_media
                    WHERE snapshot_local_message_id IN ({qm})
                    """,
                    chunk,
                ):
                    opm_map[str(mid)] = (str(avail), sha, pid, poff, plen)

            with con:
                for mid in mids:
                    _m, cid, alias_id, domain, sens, ts, stime = cm_meta[mid]
                    title, ext, _md5, _tlen = _parse_file_xml(xml_map.get(mid, ""))
                    opm = opm_map.get(mid)
                    link_id = f"lnk_off_{hashlib.sha256(mid.encode('utf-8')).hexdigest()[:16]}"
                    if not opm:
                        _ingest_asset_and_link(
                            con,
                            link_id=link_id, mid=mid, conversation_id=cid, alias_id=alias_id,
                            domain=domain, sensitivity=sens, sent_at_unix=int(ts), sent_time=str(stime),
                            file_title=title, file_ext=ext, source_channel="official_backup",
                            data=None, locate_status="official_media_not_backed_up",
                            asset_cache=asset_cache, stats=stats,
                        )
                        continue
                    avail, expected_sha, pack_id, pack_offset, pack_length = opm
                    if avail == "renderable_static":
                        # Thumbnail / static image attachment already covered by multimodal OCR pipeline
                        stats["locate_status"]["skipped_renderable_image_thumb"] += 1
                        continue
                    if not packs_dir or pack_id is None or pack_offset is None or pack_length is None:
                        _ingest_asset_and_link(
                            con,
                            link_id=link_id, mid=mid, conversation_id=cid, alias_id=alias_id,
                            domain=domain, sensitivity=sens, sent_at_unix=int(ts), sent_time=str(stime),
                            file_title=title, file_ext=ext, source_channel="official_backup",
                            data=None, locate_status="official_pack_unavailable",
                            asset_cache=asset_cache, stats=stats,
                        )
                        continue
                    pack_file = packs_dir / f"pack-{int(pack_id):06d}.bin"
                    if not pack_file.is_file() or int(pack_length) <= 0:
                        _ingest_asset_and_link(
                            con,
                            link_id=link_id, mid=mid, conversation_id=cid, alias_id=alias_id,
                            domain=domain, sensitivity=sens, sent_at_unix=int(ts), sent_time=str(stime),
                            file_title=title, file_ext=ext, source_channel="official_backup",
                            data=None, locate_status="official_pack_file_missing",
                            asset_cache=asset_cache, stats=stats,
                        )
                        continue
                    if int(pack_length) > max_bytes:
                        # Avoid reading huge binary packs into RAM
                        stats["locate_status"]["skipped_exceeds_max_bytes"] += 1
                        continue
                    with pack_file.open("rb") as fh:
                        fh.seek(int(pack_offset))
                        payload = fh.read(int(pack_length))
                    _ingest_asset_and_link(
                        con,
                        link_id=link_id, mid=mid, conversation_id=cid, alias_id=alias_id,
                        domain=domain, sensitivity=sens, sent_at_unix=int(ts), sent_time=str(stime),
                        file_title=title, file_ext=ext, source_channel="official_backup",
                        data=payload, expected_sha256=expected_sha, locate_status="located_official_pack",
                        max_bytes=max_bytes, asset_cache=asset_cache, stats=stats,
                    )

        # ------------------------------------------------------------------
        # Channel B: pc_local_database (zstd XML + hardlink.db + snapshot msg/file/)
        # ------------------------------------------------------------------
        mat_dir = Path(pc_materialization_dir) if pc_materialization_dir else None
        snap_file_dir = Path(pc_snapshot_file_dir) if pc_snapshot_file_dir else None
        if mat_dir and snap_file_dir and mat_dir.is_dir() and snap_file_dir.is_dir():
            try:
                import zstandard as zstd

                dctx = zstd.ZstdDecompressor()
            except ImportError:
                dctx = None

            hl_db = mat_dir / "databases/db_storage/hardlink/hardlink.db"
            msg_dir = mat_dir / "databases/db_storage/message"
            if hl_db.is_file() and msg_dir.is_dir():
                hcon = sqlite3.connect(_ro_immutable_uri(hl_db), uri=True)
                try:
                    dir_map = {int(rid): str(uname) for rid, uname in hcon.execute("SELECT rowid, username FROM dir2id")}
                    fh_by_md5: dict[str, list[tuple[str, int, int, int]]] = {}
                    fh_by_name_size: dict[tuple[str, int], list[tuple[str, int, int, int]]] = {}
                    fh_by_name: dict[str, list[tuple[str, int, int, int]]] = {}
                    for md5, fname, d1, d2, fsize in hcon.execute(
                        "SELECT md5, file_name, dir1, dir2, file_size FROM file_hardlink_info_v4"
                    ):
                        rec = (str(fname), int(d1 or 0), int(d2 or 0), int(fsize or 0))
                        if md5:
                            fh_by_md5.setdefault(str(md5).lower(), []).append(rec)
                        if fname:
                            fn_l = str(fname).lower()
                            fh_by_name.setdefault(fn_l, []).append(rec)
                            if fsize:
                                fh_by_name_size.setdefault((fn_l, int(fsize)), []).append(rec)
                finally:
                    hcon.close()

                # Open materialized message_*.db read-only (NOTE: WeChat 4.x shards the same Msg_<hash> table across message_0/1/2.db!)
                msg_cons: list[sqlite3.Connection] = []
                table_to_dbs: dict[str, list[tuple[sqlite3.Connection, str]]] = {}
                for db_f in sorted(msg_dir.glob("message_*.db")):
                    if db_f.name in {"message_fts.db", "message_resource.db"}:
                        continue
                    mc = sqlite3.connect(_ro_immutable_uri(db_f), uri=True)
                    msg_cons.append(mc)
                    for (tname,) in mc.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg_%'"
                    ):
                        table_to_dbs.setdefault(tname.lower(), []).append((mc, tname))

                try:
                    max_ts = int(qcon.execute("SELECT MAX(sent_at_unix) FROM messages").fetchone()[0] or 0)
                    lookback_days = int(pol.get("lookback_days", 365))
                    cutoff = 0 if lookback_days <= 0 else max(0, max_ts - lookback_days * 86400)

                    with con:
                        for c_cfg in pol["conversations"]:
                            if "mvp_included" in c_cfg and not c_cfg.get("mvp_included"):
                                continue
                            cid = str(c_cfg["conversation_id"])
                            alias_id = str(c_cfg["alias_id"])
                            domain = str(c_cfg.get("domain") or "unclassified")
                            sens = str(c_cfg.get("sensitivity") or "L2")
                            min_ts = 0 if (c_cfg.get("category") == "filehelper" or cutoff == 0) else cutoff

                            # Index matching query.sqlite rows for this conversation (local_type=25769803825)
                            q_by_lid_ts: dict[tuple[int, int], tuple[str, int]] = {}
                            q_by_lid: dict[int, tuple[str, int]] = {}
                            for mid, lid, cts, sts in qcon.execute(
                                """
                                SELECT snapshot_local_message_id, local_id, create_time_raw, sent_at_unix
                                FROM messages
                                WHERE conversation_id = ? AND sent_at_unix >= ? AND local_type = 25769803825
                                """,
                                (cid, min_ts),
                            ):
                                if lid is not None and cts is not None:
                                    q_by_lid_ts[(int(lid), int(cts))] = (str(mid), int(sts or cts))
                                if lid is not None:
                                    q_by_lid[int(lid)] = (str(mid), int(sts or 0))

                            # Match Msg_<cid> or Msg_<md5(cid)> across ALL message_*.db shards!
                            cid_md5 = hashlib.md5(cid.encode("utf-8")).hexdigest().lower()
                            target_tbls = table_to_dbs.get(f"msg_{cid.lower()}") or table_to_dbs.get(f"msg_{cid_md5}") or []
                            if not target_tbls:
                                continue
                            seen_pc_keys: set[tuple[int, int]] = set()
                            for mc, tname in target_tbls:
                                for lid, cts, ct_flag, mcontent, ccontent in mc.execute(
                                    f"""
                                    SELECT local_id, create_time, WCDB_CT_message_content, message_content, compress_content
                                    FROM "{tname}"
                                    WHERE local_type = 25769803825 AND create_time >= ?
                                    """,
                                    (min_ts,),
                                ):
                                    if (int(lid), int(cts)) in seen_pc_keys:
                                        continue
                                    seen_pc_keys.add((int(lid), int(cts)))
                                    q_hit = q_by_lid_ts.get((int(lid), int(cts))) or q_by_lid.get(int(lid))
                                    mid = q_hit[0] if q_hit else f"pc_local:{cid[:12]}:{lid}:{cts}"
                                    sent_unix = q_hit[1] if q_hit else int(cts)
                                    sent_time = datetime.fromtimestamp(sent_unix, tz=timezone.utc).strftime("%Y-%m-%d %H:%M")

                                    xml_text = ""
                                    if isinstance(mcontent, bytes) and ct_flag == 4 and dctx is not None:
                                        try:
                                            xml_text = dctx.decompress(mcontent).decode("utf-8", errors="replace")
                                        except Exception:
                                            xml_text = ""
                                    elif isinstance(mcontent, str):
                                        xml_text = mcontent
                                    elif isinstance(ccontent, bytes) and dctx is not None:
                                        try:
                                            xml_text = dctx.decompress(ccontent).decode("utf-8", errors="replace")
                                        except Exception:
                                            xml_text = ""

                                    title, ext, md5_val, totallen = _parse_file_xml(xml_text)
                                    link_id = f"lnk_pc_{hashlib.sha256(mid.encode('utf-8')).hexdigest()[:16]}"

                                    fh_hits: list[tuple[str, int, int, int]] = []
                                    if md5_val and md5_val in fh_by_md5:
                                        fh_hits = fh_by_md5[md5_val]
                                    elif title and totallen and (title.lower(), totallen) in fh_by_name_size:
                                        fh_hits = fh_by_name_size[(title.lower(), totallen)]
                                    elif title and title.lower() in fh_by_name and len(fh_by_name[title.lower()]) == 1:
                                        fh_hits = fh_by_name[title.lower()]

                                    resolved_path: Path | None = None
                                    for fname, d1, d2, _fsize in fh_hits:
                                        s_d1 = dir_map.get(d1, "")
                                        s_d2 = dir_map.get(d2, "")
                                        for cand in (
                                            snap_file_dir / s_d1 / fname,
                                            snap_file_dir / s_d2 / fname,
                                            snap_file_dir / s_d1 / s_d2 / fname,
                                            snap_file_dir / fname,
                                        ):
                                            if _is_safe_regular_file(cand, snap_file_dir):
                                                resolved_path = cand
                                                break
                                        if resolved_path is not None:
                                            break

                                    if resolved_path is None:
                                        _ingest_asset_and_link(
                                            con,
                                            link_id=link_id, mid=mid, conversation_id=cid, alias_id=alias_id,
                                            domain=domain, sensitivity=sens, sent_at_unix=sent_unix, sent_time=sent_time,
                                            file_title=title, file_ext=ext, source_channel="pc_local_snapshot",
                                            data=None, locate_status="pc_snapshot_file_not_present",
                                            asset_cache=asset_cache, stats=stats,
                                        )
                                        continue

                                    fsize = resolved_path.stat().st_size
                                    if fsize > max_bytes:
                                        stats["locate_status"]["skipped_exceeds_max_bytes"] += 1
                                        continue
                                    payload = resolved_path.read_bytes()
                                    _ingest_asset_and_link(
                                        con,
                                        link_id=link_id, mid=mid, conversation_id=cid, alias_id=alias_id,
                                        domain=domain, sensitivity=sens, sent_at_unix=sent_unix, sent_time=sent_time,
                                        file_title=title or resolved_path.name,
                                        file_ext=ext or resolved_path.suffix.lstrip(".").lower(),
                                        source_channel="pc_local_snapshot",
                                        data=payload, locate_status="located_pc_snapshot",
                                        max_bytes=max_bytes, asset_cache=asset_cache, stats=stats,
                                    )
                finally:
                    for mc in msg_cons:
                        mc.close()

        # Rebuild FTS5 index over document_chunks
        con.execute("INSERT INTO document_chunks_fts(document_chunks_fts) VALUES('rebuild')")
        con.execute("INSERT OR REPLACE INTO metadata VALUES('doc_extractor_version', ?)", (DOC_EXTRACTOR_VERSION,))
        con.commit()

        spot_written = 0
        if spotcheck_html_path:
            spot_written = _write_docs_spotcheck_html(con=con, out_path=Path(spotcheck_html_path))

        # Final DB summary counts (strictly zero-PII aggregates)
        total_assets = int(con.execute("SELECT COUNT(*) FROM document_assets").fetchone()[0])
        total_chunks = int(con.execute("SELECT COUNT(*) FROM document_chunks").fetchone()[0])
        total_chars_db = int(con.execute("SELECT COALESCE(SUM(char_count), 0) FROM document_assets").fetchone()[0])
        total_links = int(con.execute("SELECT COUNT(*) FROM document_links").fetchone()[0])
        located_links = int(con.execute("SELECT COUNT(*) FROM document_links WHERE file_sha256 IS NOT NULL").fetchone()[0])
        status_breakdown = dict(
            con.execute("SELECT extract_status, COUNT(*) FROM document_assets GROUP BY extract_status").fetchall()
        )
        format_breakdown = dict(
            con.execute("SELECT detected_format, COUNT(*) FROM document_assets GROUP BY detected_format").fetchall()
        )
        domain_links = dict(
            con.execute("SELECT domain, COUNT(*) FROM document_links WHERE file_sha256 IS NOT NULL GROUP BY domain").fetchall()
        )
        sens_links = dict(
            con.execute("SELECT sensitivity, COUNT(*) FROM document_links WHERE file_sha256 IS NOT NULL GROUP BY sensitivity").fetchall()
        )
    finally:
        qcon.close()
        con.close()

    elapsed = time.time() - t0
    return {
        "stage": "wp_m1b_doc_extraction",
        "extractor_version": DOC_EXTRACTOR_VERSION,
        "total_links_scanned": total_links,
        "located_links": located_links,
        "unique_document_assets": total_assets,
        "total_document_chunks": total_chunks,
        "total_extracted_chars": total_chars_db,
        "l3_auto_upgraded_links": int(stats["totals"]["l3_auto_upgraded"]),
        "locate_status_breakdown": dict(stats["locate_status"]),
        "link_channel_breakdown": dict(stats["link_channel"]),
        "asset_status_breakdown": status_breakdown,
        "asset_format_breakdown": format_breakdown,
        "located_links_by_domain": domain_links,
        "located_links_by_sensitivity": sens_links,
        "spotcheck_docs_written": spot_written,
        "elapsed_sec": round(elapsed, 2),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="WP-M1B read-only archived PDF/Office document extractor.")
    parser.add_argument("--mvp-db", required=True)
    parser.add_argument("--query-db", required=True)
    parser.add_argument("--policy", required=True)
    parser.add_argument("--official-packs-dir", default=None)
    parser.add_argument("--pc-materialization-dir", default=None)
    parser.add_argument("--pc-snapshot-file-dir", default=None)
    parser.add_argument("--spotcheck-html", default=None)
    parser.add_argument("--receipt-out", default=None)
    args = parser.parse_args(argv)

    receipt = run_doc_extraction(
        mvp_db_path=args.mvp_db,
        query_db_path=args.query_db,
        policy_path=args.policy,
        official_packs_dir=args.official_packs_dir,
        pc_materialization_dir=args.pc_materialization_dir,
        pc_snapshot_file_dir=args.pc_snapshot_file_dir,
        spotcheck_html_path=args.spotcheck_html,
    )
    print(emit_desensitized_receipt(receipt, output_path=args.receipt_out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""WP-M1: Layer-4 normalization, dual-DB multimodal fusion, denoising, and Episode builder.

Invariants:
- Source databases (`query.sqlite`, `media-processed.sqlite`, `identity.sqlite`) are opened
  strictly via `mode=ro&immutable=1` and NEVER modified.
- Group `wxid_xxx:\n` prefix stripping uses a strict two-condition guard and records
  `raw_body_sha256` + `cleaner_version` on every cleaned row for full auditability.
- All receipts emitted to stdout pass through `emit_desensitized_receipt` (zero PII/text).
- Human spot-check HTML (`clean_sample_50_local_only.html`) is written ONLY to the local
  output directory for desktop review.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import html
import json
from pathlib import Path
import random
import re
import sqlite3
import time
from typing import Any

from wechat_archive.memory.receipt import emit_desensitized_receipt
from wechat_archive.memory.session_picker import _load_identity_map

CLEANER_VERSION = "layer4-cleaner-v1"

RE_GRP_PREFIX = re.compile(r"^([A-Za-z0-9_@.-]{4,40}):\r?\n")
RE_XML_START = re.compile(r"^\s*<\??(?:msg|appmsg|sysmsg|voipmsg)\b", re.IGNORECASE)
RE_TITLE = re.compile(r"<title>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</title>", re.S | re.I)
RE_DES = re.compile(r"<des>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</des>", re.S | re.I)
RE_URL = re.compile(r"<url>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</url>", re.S | re.I)
RE_FILEEXT = re.compile(r"<fileext>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</fileext>", re.S | re.I)
RE_SRC_NAME = re.compile(r"<sourcedisplayname>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</sourcedisplayname>", re.S | re.I)
RE_REFER_CONTENT = re.compile(r"<refermsg>.*?<content>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</content>.*?</refermsg>", re.S | re.I)

RE_ONLY_EMOJI = re.compile(r"^(?:\[[^\]]{1,12}\]|\s|[\U00010000-\U0010ffff\u2600-\u27bf\ufe0f])+$")
RE_PHATIC = re.compile(
    r"^(?:好|好的|好滴|好哒|好嘞|好吧|行|行吧|可以|嗯|嗯嗯|嗯呢|哦|哦哦|噢|收到|谢谢|感谢|多谢|"
    r"不客气|没事|没问题|哈哈|哈哈哈+|呵呵|嘿嘿|嘻嘻|ok|OK|Ok|yes|no|1|2|666|牛|赞|辛苦了|"
    r"早|早安|晚安|拜拜|再见|知道了|明白|明白啦|了解|太好了|没啥|没事儿|好呀|好呢|是的|对|对的|"
    r"对呀|嗯呐|嗷|喔|在吗|到了|马上|稍等)[!！。.~～?？,，\s]*$",
    re.IGNORECASE,
)
RE_OTP_DELIVERY = re.compile(
    r"(?:验证码|校验码|动态码|取件码|快递|包裹|运单号|已签收|派送中|丰巢|菜鸟驿站|驿站|"
    r"中通|圆通|顺丰|京东物流|申通|韵达|极兔|验证码为)"
)
RE_L3_PERSONAL_SENSITIVE = re.compile(
    r"(?:体检报告|血常规|CT报告|核磁|B超|病历|诊断证明|身份证号|护照号|银行卡号|密码是|验证码|转账凭证|房贷|存款|年薪|税前|资产合计)"
)
RE_ENTITY_SIGNAL = re.compile(r"(?:\d{4}[-/.年]\d{1,2}|¥|\$|万元|元|发票|合同|报价|方案|决定|确定|预约|地址)")

RE_CJK_RUN = re.compile(r"[\u3400-\u9fff]+")
RE_ALNUM_RUN = re.compile(r"[A-Za-z0-9_.-]+")


def _ro_immutable_uri(path: Path) -> str:
    return path.resolve().as_uri() + "?mode=ro&immutable=1"


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def build_cjk_bigram_search_text(text: str) -> str:
    """Produce lightweight Chinese bigrams + intact alphanumeric tokens for FTS5 unicode61.

    Gives high Chinese substring recall without FTS5 trigram index bloat.
    """
    tokens: list[str] = []
    for m in RE_CJK_RUN.finditer(text):
        run = m.group(0)
        if len(run) == 1:
            tokens.append(run)
        else:
            for i in range(len(run) - 1):
                tokens.append(run[i : i + 2])
    for m in RE_ALNUM_RUN.finditer(text):
        tok = m.group(0).lower().strip("._-")
        if len(tok) >= 2:
            tokens.append(tok)
    return " ".join(tokens)


def strip_group_sender_prefix(
    raw: str,
    *,
    is_group: bool,
    sender_username: str | None = None,
    known_senders: set[str] | None = None,
) -> tuple[str, bool]:
    """Safely strip leading `wxid_xxx:\\n` group prefix using two-condition verification.

    Never strips `http:`, `12:30`, or normal `key: value` text.
    """
    if not is_group or not raw:
        return raw, False
    m = RE_GRP_PREFIX.match(raw)
    if not m:
        return raw, False
    candidate = m.group(1)
    is_wxid = candidate.startswith("wxid_")
    is_known = bool(
        (sender_username and candidate == sender_username)
        or (known_senders and candidate in known_senders)
    )
    if not (is_wxid or is_known):
        return raw, False
    return raw[m.end() :], True


def parse_appmsg_xml(raw: str) -> tuple[str, str]:
    """Return (kind_tag, clean_text) for XML/appmsg payloads."""
    title_m = RE_TITLE.search(raw)
    des_m = RE_DES.search(raw)
    title_s = html.unescape(title_m.group(1)).strip() if title_m else ""
    des_s = html.unescape(des_m.group(1)).strip() if des_m else ""

    if "<refermsg>" in raw:
        ref_m = RE_REFER_CONTENT.search(raw)
        ref_s = html.unescape(ref_m.group(1)).strip()[:80] if ref_m else ""
        if ref_s and not ref_s.startswith("<"):
            return "quote_reply", f"{title_s} [引用: {ref_s}]".strip()
        return "quote_reply", title_s

    if "<wcpayinfo>" in raw or "微信转账" in raw or "微信红包" in raw:
        parts = [p for p in (title_s, des_s[:80]) if p]
        return "pay_redpacket", "[转账/红包] " + " | ".join(parts) if parts else "[转账/红包]"

    if "<attachid>" in raw or "<fileext>" in raw or "<type>6</type>" in raw:
        ext_m = RE_FILEEXT.search(raw)
        ext_s = ext_m.group(1).strip() if ext_m else ""
        label = f"[文件附件] {title_s}" + (f" (.{ext_s})" if ext_s and not title_s.lower().endswith("." + ext_s.lower()) else "")
        return "file_attachment", label.strip()

    if "<weappinfo>" in raw:
        src_m = RE_SRC_NAME.search(raw)
        src_s = html.unescape(src_m.group(1)).strip() if src_m else ""
        parts = [p for p in (src_s, title_s) if p]
        return "miniprogram", "[小程序] " + " - ".join(parts) if parts else ""

    if RE_URL.search(raw) or title_s or des_s:
        parts = [p for p in (title_s, des_s[:100]) if p]
        return "link_article", "[分享链接] " + " | ".join(parts) if parts else ""

    return "opaque_xml", ""


def _extract_media_texts(
    media_db_path: Path,
    target_mids: set[str],
    *,
    existing_con: sqlite3.Connection | None = None,
) -> dict[str, tuple[str, str]]:
    """Batch-load best OCR / ASR / Video text for target `mid`s from media-processed.sqlite.

    Returns {mid: (media_kind, clean_text)}.
    """
    if not target_mids:
        return {}
    if existing_con is None and not media_db_path.is_file():
        return {}

    mcon = existing_con if existing_con is not None else sqlite3.connect(_ro_immutable_uri(media_db_path), uri=True)
    try:
        mid_to_asset: dict[str, list[tuple[str, str]]] = defaultdict(list)
        all_hashes: set[tuple[str, str]] = set()
        mids_list = list(target_mids)
        for i in range(0, len(mids_list), 800):
            chunk = mids_list[i : i + 800]
            qmarks = ",".join("?" for _ in chunk)
            for mid, kind, h in mcon.execute(
                f"SELECT mid, kind, h FROM link WHERE mid IN ({qmarks})", chunk
            ):
                mid_to_asset[str(mid)].append((str(kind), str(h)))
                all_hashes.add((str(kind), str(h)))

        # Load results for matched hashes (prefer Chinese OCR model over Florence)
        best_by_kh: dict[tuple[str, str], tuple[int, str]] = {}
        hashes_by_kind: dict[str, list[str]] = defaultdict(list)
        for kind, h in all_hashes:
            hashes_by_kind[kind].append(h)

        for kind, hlist in hashes_by_kind.items():
            for i in range(0, len(hlist), 800):
                chunk = hlist[i : i + 800]
                qmarks = ",".join("?" for _ in chunk)
                for h, body in mcon.execute(
                    f"SELECT h, body FROM result WHERE kind=? AND h IN ({qmarks})",
                    [kind] + chunk,
                ):
                    text, rank = _parse_media_result_json(kind, body)
                    if not text:
                        continue
                    key = (kind, str(h))
                    prev = best_by_kh.get(key)
                    if prev is None or rank > prev[0]:
                        best_by_kh[key] = (rank, text)

        out: dict[str, tuple[str, str]] = {}
        for mid, kh_list in mid_to_asset.items():
            parts: list[str] = []
            primary_kind = kh_list[0][0]
            for kind, h in kh_list:
                got = best_by_kh.get((kind, h))
                if got:
                    parts.append(got[1])
                    primary_kind = kind
            if parts:
                out[mid] = (primary_kind, " ; ".join(dict.fromkeys(parts)))
        return out
    finally:
        if existing_con is None:
            mcon.close()


def _parse_media_result_json(kind: str, body: str) -> tuple[str, int]:
    """Return (clean_text, quality_rank) from a media-processed.sqlite result JSON."""
    try:
        d = json.loads(body)
    except Exception:
        return "", 0

    if kind == "image":
        vis = d.get("vision", {})
        model = str(vis.get("config", {}).get("model", "")).lower()
        status = str(vis.get("output", {}).get("status", "")).lower()
        outputs = vis.get("output", {}).get("outputs", [])
        ocr_parts: list[str] = []
        desc_parts: list[str] = []
        for o in outputs:
            task = str(o.get("task", "")).lower()
            txt = str(o.get("text", "")).strip()
            if not txt:
                continue
            if task == "ocr":
                ocr_parts.append(txt)
            else:
                desc_parts.append(txt)
        is_cn_ocr = ("deepseek" in model or "qwen" in model) and status not in {"empty", "unreadable", "error"}
        if is_cn_ocr and ocr_parts:
            return "[图片OCR] " + " ".join(ocr_parts)[:1200], 100
        if ocr_parts and desc_parts:
            return f"[图片识别] {' '.join(desc_parts)[:240]} | OCR: {' '.join(ocr_parts)[:400]}", 50
        if desc_parts:
            return "[图片描述] " + " ".join(desc_parts)[:240], 30
        if ocr_parts:
            return "[图片OCR] " + " ".join(ocr_parts)[:400], 40
        return "", 0

    if kind == "voice":
        aud = (d.get("asr") or d.get("audio") or {}).get("output", {})
        segs = aud.get("segments", [])
        txt = " ".join(str(s.get("text", "")).strip() for s in segs if isinstance(s, dict) and s.get("text")).strip()
        if not txt:
            txt = str(aud.get("text", "")).strip()
        return (f"[语音转写] {txt[:1200]}", 90) if txt else ("", 0)

    if kind == "video":
        parts: list[str] = []
        aud = (d.get("asr") or d.get("audio") or {}).get("output", {})
        segs = aud.get("segments", [])
        atxt = " ".join(str(s.get("text", "")).strip() for s in segs if isinstance(s, dict) and s.get("text")).strip()
        if atxt:
            parts.append("音频:" + atxt[:600])
        v_outs = (d.get("vision") or {}).get("output", {}).get("outputs", [])
        ftexts = [
            str(f.get("text") or f.get("description") or "").strip()
            for f in v_outs
            if isinstance(f, dict)
        ]
        ftexts = [t for t in ftexts if t][:4]
        if ftexts:
            parts.append("画面:" + " / ".join(ftexts)[:360])
        return ("[视频内容] " + " | ".join(parts), 80) if parts else ("", 0)

    return "", 0


def _detect_owner_username(qcon: sqlite3.Connection, priv_cids: list[str]) -> str | None:
    spread: Counter[str] = Counter()
    for cid in priv_cids[:8]:
        for (su,) in qcon.execute(
            "SELECT DISTINCT sender_username FROM messages "
            "WHERE conversation_id=? AND sender_username IS NOT NULL AND sender_username != '' LIMIT 6",
            (cid,),
        ):
            spread[str(su)] += 1
    return spread.most_common(1)[0][0] if spread else None


def _init_clean_db(db_path: Path) -> sqlite3.Connection:
    if db_path.exists():
        db_path.unlink()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(db_path)
    con.executescript(
        """
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=NORMAL;
        CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE clean_messages(
            mid TEXT PRIMARY KEY,
            conversation_id TEXT NOT NULL,
            alias_id TEXT NOT NULL,
            category TEXT NOT NULL,
            tier TEXT NOT NULL,
            domain TEXT NOT NULL,
            sensitivity TEXT NOT NULL,
            sent_at_unix INTEGER NOT NULL,
            sent_time TEXT NOT NULL,
            sender_role TEXT NOT NULL,
            sender_label TEXT NOT NULL,
            content_kind TEXT NOT NULL,
            clean_text TEXT NOT NULL,
            ephemeral_flag INTEGER NOT NULL DEFAULT 0,
            l3_signal_flag INTEGER NOT NULL DEFAULT 0,
            prefix_stripped INTEGER NOT NULL DEFAULT 0,
            raw_body_sha256 TEXT NOT NULL,
            cleaner_version TEXT NOT NULL
        );
        CREATE INDEX idx_cm_conv_time ON clean_messages(conversation_id, sent_at_unix);

        CREATE TABLE episodes(
            episode_id TEXT PRIMARY KEY,
            conversation_id TEXT NOT NULL,
            alias_id TEXT NOT NULL,
            category TEXT NOT NULL,
            tier TEXT NOT NULL,
            domain TEXT NOT NULL,
            sensitivity TEXT NOT NULL,
            g2_anchor_only INTEGER NOT NULL DEFAULT 0,
            cold_expand_minutes INTEGER NOT NULL DEFAULT 0,
            start_ts INTEGER NOT NULL,
            end_ts INTEGER NOT NULL,
            start_date TEXT NOT NULL,
            end_date TEXT NOT NULL,
            message_count INTEGER NOT NULL,
            owner_msg_count INTEGER NOT NULL,
            has_ocr INTEGER NOT NULL DEFAULT 0,
            has_voice INTEGER NOT NULL DEFAULT 0,
            has_file INTEGER NOT NULL DEFAULT 0,
            ephemeral_only INTEGER NOT NULL DEFAULT 0,
            snr_prior_score INTEGER NOT NULL,
            source_message_ids_json TEXT NOT NULL,
            episode_text TEXT NOT NULL,
            search_text TEXT NOT NULL,
            cleaner_version TEXT NOT NULL
        );
        CREATE INDEX idx_ep_filter ON episodes(domain, sensitivity, start_ts);
        CREATE INDEX idx_ep_conv ON episodes(conversation_id, start_ts);

        CREATE VIRTUAL TABLE episodes_fts USING fts5(
            search_text,
            content='episodes',
            content_rowid='rowid',
            tokenize='unicode61'
        );
        """
    )
    return con


def _compute_snr_prior(ep: dict[str, Any]) -> int:
    score = 0
    if ep["owner_msg_count"] > 0 or ep["category"] == "filehelper":
        score += 15
    if ep["tier"] in ("P1_core", "P2_high", "G1_core"):
        score += 10
    elif ep["tier"] == "G2_large_anchor":
        score += 6
    if ep["has_ocr"] or ep["has_voice"] or ep["has_file"]:
        score += 12
    if RE_ENTITY_SIGNAL.search(ep["episode_text"]):
        score += 5
    if ep["ephemeral_only"]:
        score = max(0, score - 20)
    return min(40, max(0, score))


def run_cleaner(
    *,
    query_db_path: Path | str,
    media_db_path: Path | str,
    policy_path: Path | str,
    output_db_path: Path | str,
    identity_db_path: Path | str | None = None,
    sample_html_path: Path | str | None = None,
    anchor_window_sec: int = 300,
    episode_gap_sec: int = 1800,
    max_episode_msgs: int = 25,
    max_episode_chars: int = 2500,
) -> dict[str, Any]:
    """Run WP-M1 cleaning, multimodal fusion, and Episode bundling; return zero-PII receipt."""
    t0 = time.time()
    qpath = Path(query_db_path).resolve()
    mpath = Path(media_db_path).resolve()
    ipath = Path(identity_db_path).resolve() if identity_db_path else None
    pol_data = json.loads(Path(policy_path).read_text(encoding="utf-8-sig"))
    lookback_days = int(pol_data.get("lookback_days", 365))

    mvp_convs = [c for c in pol_data.get("conversations", []) if c.get("mvp_included")]
    if not mvp_convs:
        raise ValueError("No mvp_included conversations in policy")

    qcon = sqlite3.connect(_ro_immutable_uri(qpath), uri=True)
    mcon = sqlite3.connect(_ro_immutable_uri(mpath), uri=True) if mpath.is_file() else None
    by_cid_name, by_uname_name = _load_identity_map(ipath)
    out_con = _init_clean_db(Path(output_db_path))

    try:
        max_ts = int(
            qcon.execute(
                "SELECT MAX(last_timestamp_unix) FROM conversations WHERE last_timestamp_unix < 2000000000"
            ).fetchone()[0]
            or 0
        )
        ts_cutoff = 0 if lookback_days <= 0 else max(0, max_ts - lookback_days * 86400)

        priv_cids = [
            str(r[0])
            for r in qcon.execute(
                "SELECT conversation_id FROM conversations "
                "WHERE COALESCE(username,'') NOT LIKE '%@chatroom' AND COALESCE(username,'') NOT LIKE 'gh_%' "
                "ORDER BY message_count DESC LIMIT 10"
            )
        ]
        owner_u = _detect_owner_username(qcon, priv_cids)
        owner_display = (by_uname_name.get(owner_u or "") or "我").strip()

        raw_counts = Counter()
        drop_reasons = Counter()
        kept_counts = Counter()
        prefix_stripped_cnt = 0
        l3_auto_flagged = 0
        ephemeral_flagged = 0
        media_fused_counts = Counter()

        sample_pairs: list[dict[str, Any]] = []
        episode_samples: list[dict[str, Any]] = []
        episodes_by_tier = Counter()
        episodes_by_domain = Counter()
        episodes_by_sens = Counter()
        total_episodes = 0
        total_clean_chars = 0
        g2_anchor_kept = 0
        g2_anchor_dropped = 0

        # Stream conversation-by-conversation so full 15-year archive runs in bounded RAM
        for c in mvp_convs:
            cid = str(c["conversation_id"])
            alias_id = str(c["alias_id"])
            cat = str(c["category"])
            tier = str(c["tier"])
            domain = str(c.get("domain", "unclassified"))
            base_sens = str(c.get("sensitivity", "L2"))
            is_group = cat == "group"
            is_fh = cat == "filehelper"
            g2_anchor_only = bool(c.get("g2_anchor_only", False))

            if is_fh or ts_cutoff == 0:
                rows = qcon.execute(
                    """
                    SELECT snapshot_local_message_id, sent_at_unix, local_type, sender_username, body
                    FROM messages
                    WHERE conversation_id = ?
                    ORDER BY sent_at_unix ASC, message_seq ASC
                    """,
                    (cid,),
                ).fetchall()
            else:
                rows = qcon.execute(
                    """
                    SELECT snapshot_local_message_id, sent_at_unix, local_type, sender_username, body
                    FROM messages
                    WHERE conversation_id = ? AND sent_at_unix >= ?
                    ORDER BY sent_at_unix ASC, message_seq ASC
                    """,
                    (cid, ts_cutoff),
                ).fetchall()
            raw_counts[tier] += len(rows)
            if not rows:
                continue

            media_candidate_mids = {
                str(mid) for mid, _ts, lt, _su, _body in rows if lt in (3, 34, 43, 62)
            }
            media_texts = _extract_media_texts(mpath, media_candidate_mids, existing_con=mcon)
            known_senders = {str(r[3]) for r in rows if r[3]}

            # For G2 large groups: compute anchor timestamps (owner message or @owner mention)
            anchor_ts_list: list[int] = []
            if g2_anchor_only:
                for _mid, ts, _lt, su, body in rows:
                    ts_i = int(ts or 0)
                    if not ts_i:
                        continue
                    is_owner_msg = owner_u and str(su or "") == owner_u
                    mentions_owner = bool(
                        owner_display
                        and len(owner_display) >= 2
                        and body
                        and f"@{owner_display}" in str(body)
                    )
                    if is_owner_msg or mentions_owner:
                        anchor_ts_list.append(ts_i)

            cleaned_for_conv: list[dict[str, Any]] = []
            # Two-pointer anchor membership check (O(N) since both rows and anchor_ts_list are sorted!)
            a_idx = 0
            for mid, ts, lt, su, body in rows:
                mid_s = str(mid)
                ts_i = int(ts or 0)
                su_s = str(su or "")
                raw_s = str(body or "")

                if g2_anchor_only:
                    while a_idx < len(anchor_ts_list) and anchor_ts_list[a_idx] < ts_i - anchor_window_sec:
                        a_idx += 1
                    in_window = a_idx < len(anchor_ts_list) and abs(anchor_ts_list[a_idx] - ts_i) <= anchor_window_sec
                    if not in_window:
                        g2_anchor_dropped += 1
                        drop_reasons["g2_outside_anchor"] += 1
                        continue
                    g2_anchor_kept += 1

                if lt == 47:
                    drop_reasons["sticker_47"] += 1
                    continue
                if lt in (10000, 10002):
                    drop_reasons["system_or_recall"] += 1
                    continue
                if lt in (50, 51, 52, 53):
                    drop_reasons["voip_call_record"] += 1
                    continue

                raw_hash = sha256_text(raw_s)
                stripped, was_stripped = strip_group_sender_prefix(
                    raw_s.strip(),
                    is_group=is_group,
                    sender_username=su_s,
                    known_senders=known_senders,
                )
                if was_stripped:
                    prefix_stripped_cnt += 1

                content_kind = "text"
                clean_text = ""

                if lt in (3, 34, 43, 62):
                    mt = media_texts.get(mid_s)
                    if mt:
                        content_kind = f"media_{mt[0]}"
                        clean_text = mt[1]
                        media_fused_counts[mt[0]] += 1
                    else:
                        drop_reasons["media_no_text"] += 1
                        continue
                elif lt == 49 or (lt and lt > 1000000) or RE_XML_START.match(stripped):
                    ck, parsed = parse_appmsg_xml(stripped)
                    if not parsed:
                        drop_reasons["empty_or_opaque_xml"] += 1
                        continue
                    content_kind = ck
                    clean_text = parsed
                else:
                    txt = stripped.strip()
                    if not txt:
                        drop_reasons["empty_body"] += 1
                        continue
                    if RE_ONLY_EMOJI.match(txt):
                        drop_reasons["emoji_only_text"] += 1
                        continue
                    if RE_PHATIC.match(txt):
                        drop_reasons["phatic_filler"] += 1
                        continue
                    if len(txt) <= 2 and not txt.isdigit():
                        drop_reasons["ultra_short_le2"] += 1
                        continue
                    clean_text = txt

                ephemeral = 1 if (content_kind == "text" and RE_OTP_DELIVERY.search(clean_text) and len(clean_text) <= 220) else 0
                if ephemeral:
                    ephemeral_flagged += 1

                l3_hit = 1 if (base_sens == "L3" or RE_L3_PERSONAL_SENSITIVE.search(clean_text)) else 0
                msg_sens = "L3" if l3_hit else base_sens
                if l3_hit and base_sens != "L3":
                    l3_auto_flagged += 1

                is_self = bool(owner_u and su_s == owner_u) or cat == "filehelper"
                sender_role = "owner_self" if is_self else ("group_external" if is_group else "contact_other")
                sender_label = (
                    "我"
                    if is_self
                    else (
                        by_uname_name.get(su_s)
                        or (by_cid_name.get(cid) if not is_group else None)
                        or (f"群成员_{sha256_text(su_s)[:6]}" if is_group else f"对方_{alias_id}")
                    )
                )
                sent_time = datetime.fromtimestamp(ts_i, timezone.utc).strftime("%Y-%m-%d %H:%M") if ts_i > 0 else ""

                row_obj = {
                    "mid": mid_s,
                    "conversation_id": cid,
                    "alias_id": alias_id,
                    "category": cat,
                    "tier": tier,
                    "domain": domain,
                    "sensitivity": msg_sens,
                    "sent_at_unix": ts_i,
                    "sent_time": sent_time,
                    "sender_role": sender_role,
                    "sender_label": sender_label,
                    "content_kind": content_kind,
                    "clean_text": clean_text,
                    "ephemeral_flag": ephemeral,
                    "l3_signal_flag": l3_hit,
                    "prefix_stripped": 1 if was_stripped else 0,
                    "raw_body_sha256": raw_hash,
                    "cleaner_version": CLEANER_VERSION,
                }
                cleaned_for_conv.append(row_obj)
                kept_counts[tier] += 1
                total_clean_chars += len(clean_text)

                if sample_html_path is not None and len(sample_pairs) < 200:
                    sample_pairs.append(
                        {
                            "alias_id": alias_id,
                            "tier": tier,
                            "sent_time": sent_time,
                            "sender_label": sender_label,
                            "content_kind": content_kind,
                            "prefix_stripped": was_stripped,
                            "raw_preview": raw_s[:220],
                            "clean_text": clean_text[:260],
                            "sensitivity": msg_sens,
                        }
                    )

            # Persist cleaned messages
            out_con.executemany(
                """
                INSERT OR REPLACE INTO clean_messages VALUES(
                    :mid,:conversation_id,:alias_id,:category,:tier,:domain,:sensitivity,
                    :sent_at_unix,:sent_time,:sender_role,:sender_label,:content_kind,:clean_text,
                    :ephemeral_flag,:l3_signal_flag,:prefix_stripped,:raw_body_sha256,:cleaner_version
                )
                """,
                cleaned_for_conv,
            )

            # Bundle into Episodes
            cur_msgs: list[dict[str, Any]] = []
            cur_chars = 0

            def flush_episode() -> None:
                nonlocal total_episodes
                if not cur_msgs:
                    return
                first_m, last_m = cur_msgs[0], cur_msgs[-1]
                ep_id = hashlib.sha256(
                    f"{cid}|{first_m['mid']}|{last_m['mid']}|{CLEANER_VERSION}".encode("utf-8")
                ).hexdigest()[:24]
                lines = [
                    f"[{m['sent_time']}] {m['sender_label']}: {m['clean_text']}"
                    for m in cur_msgs
                ]
                ep_text = "\n".join(lines)
                ep_sens = "L3" if any(m["sensitivity"] == "L3" for m in cur_msgs) else base_sens
                ep_obj = {
                    "episode_id": ep_id,
                    "conversation_id": cid,
                    "alias_id": alias_id,
                    "category": cat,
                    "tier": tier,
                    "domain": domain,
                    "sensitivity": ep_sens,
                    "g2_anchor_only": 1 if g2_anchor_only else 0,
                    "cold_expand_minutes": 30 if g2_anchor_only else 0,
                    "start_ts": first_m["sent_at_unix"],
                    "end_ts": last_m["sent_at_unix"],
                    "start_date": first_m["sent_time"][:10],
                    "end_date": last_m["sent_time"][:10],
                    "message_count": len(cur_msgs),
                    "owner_msg_count": sum(1 for m in cur_msgs if m["sender_role"] == "owner_self"),
                    "has_ocr": 1 if any(m["content_kind"] == "media_image" for m in cur_msgs) else 0,
                    "has_voice": 1 if any(m["content_kind"] == "media_voice" for m in cur_msgs) else 0,
                    "has_file": 1 if any(m["content_kind"] == "file_attachment" for m in cur_msgs) else 0,
                    "ephemeral_only": 1 if all(m["ephemeral_flag"] == 1 for m in cur_msgs) else 0,
                    "source_message_ids_json": json.dumps([m["mid"] for m in cur_msgs], ensure_ascii=False),
                    "episode_text": ep_text,
                    "search_text": build_cjk_bigram_search_text(ep_text),
                    "cleaner_version": CLEANER_VERSION,
                }
                ep_obj["snr_prior_score"] = _compute_snr_prior(ep_obj)
                out_con.execute(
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
                total_episodes += 1
                episodes_by_tier[tier] += 1
                episodes_by_domain[domain] += 1
                episodes_by_sens[ep_sens] += 1
                if sample_html_path is not None and len(episode_samples) < 40:
                    episode_samples.append(
                        {
                            "episode_id": ep_id,
                            "alias_id": alias_id,
                            "tier": tier,
                            "domain": domain,
                            "sensitivity": ep_sens,
                            "date_range": f"{ep_obj['start_date']} ~ {ep_obj['end_date']}",
                            "message_count": ep_obj["message_count"],
                            "snr_prior_score": ep_obj["snr_prior_score"],
                            "episode_text": ep_text[:900],
                        }
                    )
                cur_msgs.clear()

            for m in cleaned_for_conv:
                if cur_msgs:
                    gap = m["sent_at_unix"] - cur_msgs[-1]["sent_at_unix"]
                    if (
                        gap > episode_gap_sec
                        or len(cur_msgs) >= max_episode_msgs
                        or cur_chars + len(m["clean_text"]) > max_episode_chars
                    ):
                        flush_episode()
                        cur_chars = 0
                cur_msgs.append(m)
                cur_chars += len(m["clean_text"])
            flush_episode()
            out_con.commit()

        # Populate FTS5 index & metadata
        out_con.execute("INSERT INTO episodes_fts(episodes_fts) VALUES('rebuild')")
        max_date_str = datetime.fromtimestamp(max_ts, timezone.utc).strftime("%Y-%m-%d") if max_ts else "unknown"
        out_con.executemany(
            "INSERT OR REPLACE INTO metadata VALUES(?,?)",
            [
                ("cleaner_version", CLEANER_VERSION),
                ("archive_max_date", max_date_str),
                ("lookback_days", str(lookback_days)),
                ("built_at_utc", datetime.now(timezone.utc).isoformat()),
            ],
        )
        out_con.commit()
    finally:
        qcon.close()
        if mcon is not None:
            mcon.close()
        out_con.close()

    if sample_html_path is not None:
        rng = random.Random(42)
        picked_msgs = rng.sample(sample_pairs, min(50, len(sample_pairs)))
        picked_eps = rng.sample(episode_samples, min(15, len(episode_samples)))
        _write_clean_sample_html(Path(sample_html_path), picked_msgs, picked_eps, max_date=max_date_str)

    total_raw = sum(raw_counts.values())
    total_kept = sum(kept_counts.values())
    out_size = Path(output_db_path).stat().st_size if Path(output_db_path).is_file() else 0

    return {
        "stage": "wp_m1_clean_and_episodes",
        "cleaner_version": CLEANER_VERSION,
        "archive_max_date": max_date_str,
        "lookback_days": lookback_days,
        "mvp_conversations_processed": len(mvp_convs),
        "raw_messages_scanned": total_raw,
        "raw_by_tier": dict(sorted(raw_counts.items())),
        "clean_messages_kept": total_kept,
        "kept_by_tier": dict(sorted(kept_counts.items())),
        "compression_drop_pct": round(100.0 * (1.0 - total_kept / total_raw), 1) if total_raw else 0.0,
        "drop_reasons": dict(sorted(drop_reasons.items())),
        "g2_anchor_kept": g2_anchor_kept,
        "g2_anchor_dropped": g2_anchor_dropped,
        "group_prefix_stripped": prefix_stripped_cnt,
        "media_fused_by_kind": dict(sorted(media_fused_counts.items())),
        "ephemeral_messages_flagged": ephemeral_flagged,
        "l3_keyword_auto_upgraded": l3_auto_flagged,
        "total_episodes": total_episodes,
        "episodes_by_tier": dict(sorted(episodes_by_tier.items())),
        "episodes_by_domain": dict(sorted(episodes_by_domain.items())),
        "episodes_by_sensitivity": dict(sorted(episodes_by_sens.items())),
        "clean_text_mb": round(total_clean_chars / (1024 * 1024), 2),
        "output_db_mb": round(out_size / (1024 * 1024), 2),
        "elapsed_sec": round(time.time() - t0, 2),
    }


def _write_clean_sample_html(
    dest: Path,
    msg_samples: list[dict[str, Any]],
    ep_samples: list[dict[str, Any]],
    *,
    max_date: str,
) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    esc = lambda s: html.escape(str(s or ""))
    msg_rows = "\n".join(
        f"<tr><td><code>{esc(m['alias_id'])}</code><br/><small>{esc(m['tier'])} / {esc(m['sensitivity'])}</small></td>"
        f"<td>{esc(m['sent_time'])}<br/>{esc(m['sender_label'])}</td>"
        f"<td><code>{esc(m['content_kind'])}</code>{' [剥前缀]' if m['prefix_stripped'] else ''}</td>"
        f"<td><pre>{esc(m['raw_preview'])}</pre></td>"
        f"<td><pre>{esc(m['clean_text'])}</pre></td></tr>"
        for m in msg_samples
    )
    ep_cards = "\n".join(
        f"<div class='card'><h4>{esc(e['alias_id'])} | {esc(e['tier'])} | 域:{esc(e['domain'])} | 敏感:{esc(e['sensitivity'])} | "
        f"{esc(e['date_range'])} | {e['message_count']}条 | 先验分:{e['snr_prior_score']}</h4>"
        f"<pre>{esc(e['episode_text'])}</pre></div>"
        for e in ep_samples
    )
    doc = f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<title>WP-M1 清洗前后对照与 Episode 抽检（仅本机审阅）</title>
<style>
  body {{ font-family:-apple-system,"Microsoft YaHei UI",sans-serif; margin:20px; background:#f7f8fa; color:#17202a; }}
  table {{ width:100%; border-collapse:collapse; background:#fff; font-size:12px; }}
  th,td {{ border:1px solid #dce1e7; padding:6px 8px; vertical-align:top; }}
  th {{ background:#eef2f5; }}
  pre {{ white-space:pre-wrap; word-break:break-word; margin:0; font-family:inherit; }}
  .card {{ background:#fff; border:1px solid #dce1e7; border-radius:8px; padding:12px; margin:10px 0; }}
  .card h4 {{ margin:0 0 8px 0; font-size:13px; color:#1f6f54; }}
</style>
</head>
<body>
<h2>WP-M1 清洗前后对照与 Episode 抽检（截止 {esc(max_date)}，仅本机打开）</h2>
<h3>一、随机抽取 50 条清洗前后对照</h3>
<table>
  <thead><tr><th>会话/敏感</th><th>时间/发送方</th><th>类型</th><th>原始预览</th><th>清洗后正文</th></tr></thead>
  <tbody>{msg_rows}</tbody>
</table>
<h3>二、随机抽取 15 个聚合 Episode 片段</h3>
{ep_cards}
</body>
</html>
"""
    dest.write_text(doc, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="WP-M1 Layer-4 cleaner and Episode builder.")
    parser.add_argument("--query-db", required=True)
    parser.add_argument("--media-db", required=True)
    parser.add_argument("--identity-db", default=None)
    parser.add_argument("--policy", required=True)
    parser.add_argument("--output-db", required=True)
    parser.add_argument("--sample-html", default=None)
    parser.add_argument("--receipt-out", default=None)
    parser.add_argument("--anchor-window-sec", type=int, default=300)
    args = parser.parse_args(argv)

    receipt = run_cleaner(
        query_db_path=args.query_db,
        media_db_path=args.media_db,
        identity_db_path=args.identity_db,
        policy_path=args.policy,
        output_db_path=args.output_db,
        sample_html_path=args.sample_html,
        anchor_window_sec=args.anchor_window_sec,
    )
    print(emit_desensitized_receipt(receipt, output_path=args.receipt_out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

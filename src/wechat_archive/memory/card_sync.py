"""WP-M3B / Go-No-Go #3: Human-curated Markdown card -> SQLite incremental reconciliation.

Invariants:
- Markdown files under `cards_dir/` are the human-editable source of truth for curated cards.
- Any user modification to a card's frontmatter or body sets `human_edited = 1` so future
  automatic distillation passes NEVER overwrite human corrections.
- Deleting a Markdown card removes it from `memory_cards` and FTS5 immediately (< 10s SLA),
  ensuring deleted/corrected facts are never recalled again, and marks any linked pending
  `memory_conflicts` as `resolved`.
- Emits strictly zero-PII aggregate receipts via `emit_desensitized_receipt`.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import time
from typing import Any

from wechat_archive.memory.cleaner import build_cjk_bigram_search_text
from wechat_archive.memory.distiller import (
    DISTILLER_VERSION,
    VALID_CARD_TYPES,
    VALID_DOMAINS,
    ensure_memory_schema,
)
from wechat_archive.memory.receipt import emit_desensitized_receipt

VALID_SENSITIVITIES = frozenset({"L1", "L2", "L3"})
VALID_STATUSES = frozenset({"active", "superseded", "archived", "deleted"})

RE_FRONTMATTER = re.compile(r"^\ufeff?---\r?\n(.*?)\r?\n---\r?\n(.*)$", re.S)


def _parse_yaml_lite(raw_yaml: str) -> dict[str, Any]:
    """Parse frontmatter via PyYAML if installed, else safe stdlib line parser."""
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(raw_yaml)
        if isinstance(loaded, dict):
            return loaded
    except Exception:
        pass

    out: dict[str, Any] = {}
    for line in raw_yaml.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or ":" not in s:
            continue
        k, v = s.split(":", 1)
        key = k.strip()
        val = v.strip()
        if val in ("null", "None", "~", ""):
            out[key] = None
        elif val == "true":
            out[key] = True
        elif val == "false":
            out[key] = False
        elif (val.startswith('"') and val.endswith('"')) or (val.startswith("[") and val.endswith("]")):
            try:
                out[key] = json.loads(val)
            except Exception:
                out[key] = val.strip('"')
        else:
            out[key] = val.strip("'\"")
    return out


def parse_card_markdown(path: Path, cards_root: Path) -> dict[str, Any] | None:
    """Parse one Markdown/YAML memory card into a normalized dict (None if invalid)."""
    raw = path.read_text(encoding="utf-8-sig")
    m = RE_FRONTMATTER.match(raw)
    if not m:
        return None
    meta = _parse_yaml_lite(m.group(1))
    body = m.group(2).strip()

    # Extract `# Title` and summary body
    lines = body.splitlines()
    title = ""
    summary_lines: list[str] = []
    for ln in lines:
        if not title and ln.startswith("# "):
            title = ln[2:].strip()
        else:
            summary_lines.append(ln)
    summary = "\n".join(summary_lines).strip()
    if not title:
        title = str(meta.get("title") or path.stem).strip()
    if not summary:
        summary = str(meta.get("summary") or "").strip()
    if not title or not summary:
        return None

    rel = path.resolve().relative_to(cards_root.resolve()).as_posix()
    card_id = str(meta.get("card_id") or "").strip()
    if not card_id:
        card_id = hashlib.sha256(f"manual|{rel}".encode("utf-8")).hexdigest()[:16]

    ctype = str(meta.get("card_type") or "fact").strip()
    if ctype not in VALID_CARD_TYPES:
        ctype = "fact"

    domain = str(meta.get("domain") or "unclassified").strip()
    if domain not in VALID_DOMAINS:
        domain = "unclassified"

    sens = str(meta.get("sensitivity") or "L2").strip().upper()
    if sens not in VALID_SENSITIVITIES:
        sens = "L2"

    status = str(meta.get("status") or "active").strip().lower()
    if status not in VALID_STATUSES:
        status = "active"

    mids_raw = meta.get("source_message_ids")
    if isinstance(mids_raw, list):
        mids = [str(x) for x in mids_raw if str(x).strip()]
    elif isinstance(mids_raw, str) and mids_raw.strip():
        try:
            parsed = json.loads(mids_raw)
            mids = [str(x) for x in parsed] if isinstance(parsed, list) else [mids_raw.strip()]
        except Exception:
            mids = [mids_raw.strip()]
    else:
        mids = []

    valid_from = str(meta.get("valid_from") or datetime.now(timezone.utc).strftime("%Y-%m-%d")).strip()
    valid_to_raw = meta.get("valid_to")
    valid_to = None if valid_to_raw in (None, "", "null", "None") else str(valid_to_raw).strip()
    sup_raw = meta.get("superseded_by")
    superseded_by = None if sup_raw in (None, "", "null", "None") else str(sup_raw).strip()

    return {
        "card_id": card_id,
        "episode_id": str(meta.get("episode_id") or "manual").strip(),
        "alias_id": str(meta.get("alias_id") or "MANUAL").strip(),
        "card_type": ctype,
        "entity_topic": str(meta.get("entity_topic") or title[:20]).strip()[:60],
        "title": title[:120],
        "summary": summary[:2000],
        "domain": domain,
        "sensitivity": sens,
        "valid_from": valid_from,
        "valid_to": valid_to,
        "status": status,
        "superseded_by": superseded_by,
        "confidence": str(meta.get("confidence") or "high").strip().lower(),
        "human_edited": 1 if bool(meta.get("human_edited")) else 0,
        "source_message_ids_json": json.dumps(mids, ensure_ascii=False),
        "mid_verification_status": "human_curated" if not mids else "verified",
        "model": str(meta.get("model") or "human").strip(),
        "distiller_version": str(meta.get("distiller_version") or DISTILLER_VERSION).strip(),
        "markdown_relpath": rel,
        "search_text": build_cjk_bigram_search_text(
            f"{str(meta.get('entity_topic') or '')} {title} {summary}"
        ),
    }


def sync_cards_from_markdown(
    *,
    db_path: Path | str,
    cards_dir: Path | str,
) -> dict[str, Any]:
    """Reconcile Markdown memory cards on disk into SQLite + FTS5 (< 10s incremental refresh)."""
    t0 = time.time()
    cdir = Path(cards_dir).resolve()
    con = sqlite3.connect(db_path)
    con.row_factory = sqlite3.Row
    ensure_memory_schema(con)

    disk_cards: dict[str, dict[str, Any]] = {}
    parse_errors = 0
    if cdir.is_dir():
        for md_file in sorted(cdir.rglob("*.md")):
            try:
                parsed = parse_card_markdown(md_file, cdir)
            except Exception:
                parse_errors += 1
                continue
            if parsed is None:
                parse_errors += 1
                continue
            disk_cards[parsed["card_id"]] = parsed

    existing_rows = {
        str(r["card_id"]): dict(r)
        for r in con.execute("SELECT * FROM memory_cards").fetchall()
    }

    now_iso = datetime.now(timezone.utc).isoformat()
    added = 0
    updated_human = 0
    unchanged = 0
    deleted = 0
    conflicts_resolved = 0

    compare_fields = (
        "card_type",
        "entity_topic",
        "title",
        "summary",
        "domain",
        "sensitivity",
        "valid_from",
        "valid_to",
        "status",
        "superseded_by",
        "confidence",
        "source_message_ids_json",
        "markdown_relpath",
    )

    with con:
        # 1. Remove cards deleted from disk
        deleted_ids = [cid for cid in existing_rows if cid not in disk_cards]
        for cid in deleted_ids:
            con.execute("DELETE FROM memory_cards WHERE card_id=?", (cid,))
            cur = con.execute(
                """
                UPDATE memory_conflicts
                SET status = 'resolved'
                WHERE status = 'pending_review' AND (existing_card_id = ? OR new_card_id = ?)
                """,
                (cid, cid),
            )
            conflicts_resolved += cur.rowcount
            deleted += 1

        # 2. Insert manually added cards or update human-edited cards
        for cid, card in disk_cards.items():
            prev = existing_rows.get(cid)
            if prev is None:
                card["human_edited"] = 1
                card["created_at"] = now_iso
                con.execute(
                    """
                    INSERT INTO memory_cards VALUES(
                        :card_id,:episode_id,:alias_id,:card_type,:entity_topic,:title,:summary,
                        :domain,:sensitivity,:valid_from,:valid_to,:status,:superseded_by,
                        :confidence,:human_edited,:source_message_ids_json,:mid_verification_status,
                        :model,:distiller_version,:created_at,:markdown_relpath,:search_text
                    )
                    """,
                    card,
                )
                added += 1
                continue

            changed = any(prev.get(f) != card.get(f) for f in compare_fields)
            if not changed:
                unchanged += 1
                continue

            # Preserve sticky human_edited=1 whenever a user edits a card on disk
            con.execute(
                """
                UPDATE memory_cards
                SET card_type=:card_type, entity_topic=:entity_topic, title=:title,
                    summary=:summary, domain=:domain, sensitivity=:sensitivity,
                    valid_from=:valid_from, valid_to=:valid_to, status=:status,
                    superseded_by=:superseded_by, confidence=:confidence,
                    human_edited=1, source_message_ids_json=:source_message_ids_json,
                    markdown_relpath=:markdown_relpath, search_text=:search_text
                WHERE card_id=:card_id
                """,
                card,
            )
            updated_human += 1

            # If user marked this card superseded/archived/deleted, auto-resolve linked conflicts
            if card["status"] != "active":
                cur = con.execute(
                    """
                    UPDATE memory_conflicts
                    SET status = 'resolved'
                    WHERE status = 'pending_review' AND (existing_card_id = ? OR new_card_id = ?)
                    """,
                    (cid, cid),
                )
                conflicts_resolved += cur.rowcount

        # 3. Rebuild FTS5 index so edits/deletions take effect immediately
        con.execute("INSERT INTO memory_cards_fts(memory_cards_fts) VALUES('rebuild')")
        total_active = int(con.execute("SELECT COUNT(*) FROM memory_cards WHERE status='active'").fetchone()[0])
        total_human_edited = int(con.execute("SELECT COUNT(*) FROM memory_cards WHERE human_edited=1").fetchone()[0])
        pending_conflicts = int(
            con.execute("SELECT COUNT(*) FROM memory_conflicts WHERE status='pending_review'").fetchone()[0]
        )

    con.close()
    elapsed_ms = round((time.time() - t0) * 1000, 1)
    return {
        "stage": "wp_m3b_card_sync_from_markdown",
        "cards_scanned_on_disk": len(disk_cards),
        "parse_errors": parse_errors,
        "added_manual_cards": added,
        "updated_human_edited_cards": updated_human,
        "unchanged_cards": unchanged,
        "deleted_cards": deleted,
        "conflicts_resolved": conflicts_resolved,
        "total_active_cards": total_active,
        "total_human_edited_cards": total_human_edited,
        "remaining_pending_conflicts": pending_conflicts,
        "elapsed_ms": elapsed_ms,
        "sla_under_10s_passed": elapsed_ms < 10000.0,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Incremental sync of human-edited Markdown cards -> SQLite FTS5.")
    parser.add_argument("--db", required=True)
    parser.add_argument("--cards-dir", required=True)
    parser.add_argument("--receipt-out", default=None)
    args = parser.parse_args(argv)

    receipt = sync_cards_from_markdown(db_path=args.db, cards_dir=args.cards_dir)
    print(emit_desensitized_receipt(receipt, output_path=args.receipt_out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

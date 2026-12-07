"""Phase 2: 15-year full-archive policy generator & local-only L3 final-review HTML builder.

Privacy Invariant:
- Opens `query.sqlite` and `identity.sqlite` strictly via `mode=ro&immutable=1`.
- Real display names are written ONLY into the local-only HTML review page.
- Stdout / receipt emits ONLY strictly desensitized counts via `emit_desensitized_receipt`.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import html
import json
from pathlib import Path
import sqlite3
import time
from typing import Any

from wechat_archive.memory.receipt import emit_desensitized_receipt
from wechat_archive.memory.session_picker import (
    VALID_DOMAINS,
    VALID_SENSITIVITIES,
    _classify_conv,
    _detect_owner_username,
    _load_identity_map,
    _ro_immutable_uri,
)

EXCLUDED_CATEGORIES = frozenset({"system_service", "official_or_biz", "unmatched_other"})


def build_phase2_full_policy(
    *,
    query_db_path: Path | str,
    identity_db_path: Path | str | None,
    output_policy_path: Path | str,
    review_html_path: Path | str | None = None,
    inherit_policy_path: Path | str | None = None,
    min_private_msgs: int = 5,
    g1_max_msgs: int = 12000,
    g1_min_owner_share: float = 0.08,
    min_group_owner_msgs: int = 2,
) -> dict[str, Any]:
    """Build 15-year full-archive policy (`lookback_days=0`), inheriting prior user domain/L3 labels."""
    t0 = time.time()
    qpath = Path(query_db_path).resolve()
    ipath = Path(identity_db_path).resolve() if identity_db_path else None

    inherited: dict[str, dict[str, Any]] = {}
    if inherit_policy_path and Path(inherit_policy_path).is_file():
        old_pol = json.loads(Path(inherit_policy_path).read_text(encoding="utf-8-sig"))
        for c in old_pol.get("conversations", []):
            cid = str(c.get("conversation_id") or "")
            if cid:
                inherited[cid] = c

    by_cid_name, by_uname_name = _load_identity_map(ipath)
    qcon = sqlite3.connect(_ro_immutable_uri(qpath), uri=True)
    try:
        biz_cids = {
            str(r[0])
            for r in qcon.execute("SELECT conversation_id FROM conversations WHERE COALESCE(username,'') LIKE 'gh_%'")
        }
        all_convs = qcon.execute(
            """
            SELECT conversation_id, COALESCE(username, ''), COALESCE(message_count, 0),
                   COALESCE(last_timestamp_unix, 0)
            FROM conversations
            ORDER BY message_count DESC
            """
        ).fetchall()

        priv_cids = [
            str(r[0])
            for r in all_convs
            if not str(r[1]).endswith("@chatroom") and not str(r[1]).startswith("gh_") and str(r[1]) != "filehelper"
        ][:12]
        owner_u = _detect_owner_username(qcon, priv_cids)

        # Count owner messages per conversation efficiently using indexed sender_username!
        owner_counts: dict[str, int] = {}
        if owner_u:
            for cid_r, cnt_r in qcon.execute(
                "SELECT conversation_id, COUNT(*) FROM messages WHERE sender_username = ? GROUP BY conversation_id",
                (owner_u,),
            ):
                owner_counts[str(cid_r)] = int(cnt_r)
    finally:
        qcon.close()

    policy_convs: list[dict[str, Any]] = []
    review_rows: list[dict[str, Any]] = []
    tier_included = Counter()
    tier_excluded = Counter()
    msgs_included_by_tier = Counter()
    msgs_excluded_by_tier = Counter()
    inherited_applied = 0
    alias_counters = Counter()

    for cid_raw, uname_raw, msg_cnt_raw, last_ts in all_convs:
        cid = str(cid_raw)
        uname = str(uname_raw or "")
        msg_cnt = int(msg_cnt_raw or 0)
        if msg_cnt <= 0:
            continue
        cat = _classify_conv(cid, uname, biz_cids)
        owner_cnt = owner_counts.get(cid, 0)
        owner_share = (owner_cnt / msg_cnt) if msg_cnt > 0 else 0.0

        prior = inherited.get(cid)
        included = False
        g2_anchor_only = False
        tier = "excluded"

        if cat == "filehelper":
            tier = "filehelper"
            included = True
        elif cat in EXCLUDED_CATEGORIES:
            tier = f"excluded_{cat}"
            included = False
        elif cat == "private_1on1":
            if msg_cnt >= 500:
                tier = "P1_core"
            elif msg_cnt >= 100:
                tier = "P2_high"
            elif msg_cnt >= min_private_msgs:
                tier = "P3_medium"
            else:
                tier = "P4_tiny_excluded"
            included = (msg_cnt >= min_private_msgs) or bool(prior and prior.get("mvp_included"))
        elif cat == "wecom_external":
            tier = "W1_wecom" if msg_cnt >= min_private_msgs else "W_tiny_excluded"
            included = (msg_cnt >= min_private_msgs) or bool(prior and prior.get("mvp_included"))
        elif cat == "group":
            if owner_cnt < min_group_owner_msgs and not (prior and prior.get("mvp_included")):
                tier = "G3_noise_no_owner"
                included = False
            elif msg_cnt <= g1_max_msgs and (owner_share >= g1_min_owner_share or owner_cnt >= 40):
                tier = "G1_core"
                included = True
                g2_anchor_only = False
            else:
                tier = "G2_large_anchor"
                included = True
                g2_anchor_only = True

        # Respect explicit prior alias/domain/sensitivity
        prefix = {"filehelper": "FH", "private_1on1": "P", "wecom_external": "W", "group": "G"}.get(cat, "X")
        if prior and prior.get("alias_id"):
            alias_id = str(prior["alias_id"])
            inherited_applied += 1
        else:
            alias_counters[prefix] += 1
            alias_id = f"{prefix}{alias_counters[prefix]:04d}"

        default_domain = "engineering_dev" if cat == "filehelper" else ("work-main" if cat == "wecom_external" else "unclassified")
        domain = str(prior.get("domain")) if (prior and str(prior.get("domain")) in VALID_DOMAINS) else default_domain
        sens = str(prior.get("sensitivity")) if (prior and str(prior.get("sensitivity")) in VALID_SENSITIVITIES) else "L2"
        if prior and "g2_anchor_only" in prior and prior.get("mvp_included"):
            g2_anchor_only = bool(prior["g2_anchor_only"])

        entry = {
            "conversation_id": cid,
            "alias_id": alias_id,
            "category": cat,
            "tier": tier,
            "domain": domain,
            "sensitivity": sens,
            "mvp_included": included,
            "g2_anchor_only": g2_anchor_only,
            "total_messages": msg_cnt,
            "owner_messages": owner_cnt,
        }
        if included:
            policy_convs.append(entry)
            tier_included[tier] += 1
            msgs_included_by_tier[tier] += msg_cnt
            display_name = (by_cid_name.get(cid) or by_uname_name.get(uname) or alias_id).strip()
            last_dt = datetime.fromtimestamp(int(last_ts), tz=timezone.utc).strftime("%Y-%m-%d") if last_ts else "-"
            review_rows.append(
                {
                    **entry,
                    "display_name": display_name,
                    "last_date": last_dt,
                    "inherited": prior is not None,
                }
            )
        else:
            tier_excluded[tier] += 1
            msgs_excluded_by_tier[tier] += msg_cnt

    policy_obj = {
        "schema_version": "memory-policy-phase2-v1",
        "lookback_days": 0,  # 0 = full 15-year archive!
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "conversations": policy_convs,
    }
    out_p = Path(output_policy_path)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(policy_obj, ensure_ascii=False, indent=2), encoding="utf-8")

    review_written = 0
    if review_html_path:
        # Show all L3 + all inherited + top 180 by message count for fast 3-minute human review & export!
        top_review = sorted(
            review_rows,
            key=lambda r: (0 if r["sensitivity"] == "L3" else (1 if r["inherited"] else 2), -r["total_messages"]),
        )[:220]
        _write_phase2_review_html(Path(review_html_path), top_review, policy_obj)
        review_written = len(top_review)

    return {
        "stage": "phase2_build_full_policy",
        "lookback_days": 0,
        "total_conversations_scanned": len(all_convs),
        "included_conversations": len(policy_convs),
        "excluded_conversations": sum(tier_excluded.values()),
        "inherited_labels_applied": inherited_applied,
        "included_by_tier": dict(sorted(tier_included.items())),
        "excluded_by_tier": dict(sorted(tier_excluded.items())),
        "included_raw_msgs_by_tier": dict(sorted(msgs_included_by_tier.items())),
        "excluded_raw_msgs_by_tier": dict(sorted(msgs_excluded_by_tier.items())),
        "included_raw_msgs_total": sum(msgs_included_by_tier.values()),
        "l3_conversations_count": sum(1 for c in policy_convs if c["sensitivity"] == "L3"),
        "review_html_rows": review_written,
        "elapsed_sec": round(time.time() - t0, 2),
    }


def _write_phase2_review_html(dest: Path, rows: list[dict[str, Any]], full_policy: dict[str, Any]) -> None:
    esc = lambda s: html.escape(str(s or ""))
    # Embed full policy JSON safely so user can tweak top 220 rows and export updated phase2_full_policy.json
    safe_json = json.dumps(full_policy, ensure_ascii=False).replace("</", "<\\/")
    trs = []
    for r in rows:
        cid = esc(r["conversation_id"])
        dom_opts = "".join(
            f"<option value='{d}'{' selected' if r['domain']==d else ''}>{d}</option>"
            for d in ("personal_life", "work-main", "work-others", "engineering_dev", "creator_content", "unclassified")
        )
        sens_opts = "".join(
            f"<option value='{s}'{' selected' if r['sensitivity']==s else ''}>{s}</option>"
            for s in ("L1", "L2", "L3")
        )
        trs.append(
            f"<tr data-cid='{cid}' class='sens-{esc(r['sensitivity'])}'>"
            f"<td><input type='checkbox' class='inc' checked /></td>"
            f"<td><code>{esc(r['alias_id'])}</code></td>"
            f"<td><b>{esc(r['display_name'])}</b></td>"
            f"<td>{esc(r['tier'])}{' (仅锚点)' if r['g2_anchor_only'] else ''}</td>"
            f"<td>{r['total_messages']} (我:{r['owner_messages']})</td>"
            f"<td>{esc(r['last_date'])}</td>"
            f"<td><select class='dom'>{dom_opts}</select></td>"
            f"<td><select class='sens'>{sens_opts}</select></td>"
            f"</tr>"
        )
    doc = f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"/>
<title>Phase 2 全量 15 年会话域与 L3 终审页（仅本机）</title>
<style>
  body{{font-family:-apple-system,"Microsoft YaHei UI",sans-serif;margin:18px;background:#f8fafc;color:#0f172a}}
  .bar{{position:sticky;top:0;background:#fff;padding:12px;border-bottom:1px solid #cbd5e1;display:flex;gap:12px;align-items:center}}
  button{{background:#2563eb;color:#fff;border:none;padding:8px 16px;border-radius:6px;cursor:pointer;font-weight:600}}
  table{{width:100%;border-collapse:collapse;background:#fff;margin-top:12px;font-size:13px}}
  th,td{{border:1px solid #e2e8f0;padding:6px 8px;text-align:left}}
  th{{background:#f1f5f9}}
  tr.sens-L3{{background:#fef2f2}}
</style></head><body>
<div class="bar">
  <b>Phase 2 全量 15 年范围与 L3 隐私终审（共纳管 {len(full_policy['conversations'])} 个会话，下方展示全部 L3 / 已标注及最活跃前 {len(rows)} 个）</b>
  <button onclick="exportPolicy()">导出 phase2_full_policy.json</button>
</div>
<p>核对要点：1) 确认伴侣/家人私聊与个人医疗/财务会话均已标为 <code>L3</code>；2) 将主要工作群/私聊区分 <code>work-main</code> 与 <code>work-others</code>；3) 点击按钮导出覆盖 <code>phase2_full_policy.json</code>。</p>
<table><thead><tr><th>纳入</th><th>代号</th><th>本机名称</th><th>层级</th><th>消息数</th><th>最后活跃</th><th>工作/生活域</th><th>敏感级</th></tr></thead>
<tbody>{''.join(trs)}</tbody></table>
<script>
const BASE_POLICY = {safe_json};
function exportPolicy() {{
  const map = new Map(BASE_POLICY.conversations.map(c => [c.conversation_id, c]));
  document.querySelectorAll('tbody tr').forEach(tr => {{
    const cid = tr.dataset.cid;
    const obj = map.get(cid);
    if (!obj) return;
    obj.mvp_included = tr.querySelector('.inc').checked;
    obj.domain = tr.querySelector('.dom').value;
    obj.sensitivity = tr.querySelector('.sens').value;
  }});
  BASE_POLICY.conversations = Array.from(map.values()).filter(c => c.mvp_included);
  const blob = new Blob([JSON.stringify(BASE_POLICY, null, 2)], {{type: 'application/json'}});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'phase2_full_policy.json';
  a.click();
}}
</script></body></html>"""
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(doc, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build Phase 2 15-year full-archive policy & L3 review HTML.")
    parser.add_argument("--query-db", required=True)
    parser.add_argument("--identity-db", default=None)
    parser.add_argument("--out-policy", required=True)
    parser.add_argument("--review-html", default=None)
    parser.add_argument("--inherit-policy", default=None)
    parser.add_argument("--receipt-out", default=None)
    args = parser.parse_args(argv)

    rec = build_phase2_full_policy(
        query_db_path=args.query_db,
        identity_db_path=args.identity_db,
        output_policy_path=args.out_policy,
        review_html_path=args.review_html,
        inherit_policy_path=args.inherit_policy,
    )
    print(emit_desensitized_receipt(rec, output_path=args.receipt_out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

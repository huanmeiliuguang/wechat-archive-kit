"""Local-only offline HTML session picker & policy validator for Phase 0 MVP setup.

CRITICAL PRIVACY INVARIANT:
- `generate_local_picker` reads `query.sqlite` and `identity.sqlite` strictly via
  `mode=ro&immutable=1` and writes real display names ONLY into the local-only HTML
  file meant for the data owner's local desktop browser.
- The JSON receipt returned to stdout/caller NEVER contains real display names,
  usernames, wxids, or message bodies (enforced via `validate_desensitized_receipt`).
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import html
import json
from pathlib import Path
import sqlite3
from typing import Any

from wechat_archive.memory.receipt import emit_desensitized_receipt

SYS_EXACT = frozenset(
    {
        "weixin",
        "newsapp",
        "fmessage",
        "qqmail",
        "mphelper",
        "floatbottle",
        "medianote",
        "qmessage",
        "tmessage",
        "weibo",
        "qqsync",
        "shakeapp",
        "lbsapp",
        "feedsapp",
        "voipapp",
        "voicevoipapp",
        "officialaccounts",
        "notification_messages",
        "brandsessionholder",
        "brandservicesessionholder",
        "notifymessage",
        "opencustomerservice",
        "weixingame",
        "wxpay",
        "weixinreminder",
        "wechatpay",
        "service_notification",
    }
)

VALID_DOMAINS = frozenset(
    {
        "personal_life",
        "work-main",
        "work-others",
        "work_company",
        "engineering_dev",
        "creator_content",
        "unclassified",
    }
)
VALID_SENSITIVITIES = frozenset({"L1", "L2", "L3"})


def _ro_immutable_uri(path: Path) -> str:
    return path.resolve().as_uri() + "?mode=ro&immutable=1"


def _classify_conv(cid: str, uname: str | None, biz_cids: set[str]) -> str:
    u = (uname or "").strip()
    if u == "filehelper":
        return "filehelper"
    if u.endswith("@chatroom") or u.endswith("@im.chatroom"):
        return "group"
    if (
        u.startswith("gh_")
        or cid in biz_cids
        or u in ("officialaccounts", "brandsessionholder", "brandservicesessionholder")
    ):
        return "official_or_biz"
    if u.lower() in SYS_EXACT:
        return "system_service"
    if u.endswith("@openim"):
        return "wecom_external"
    if u == "" or u.startswith("unknown"):
        return "unmatched_other"
    return "private_1on1"


def _detect_owner_username(qcon: sqlite3.Connection, top_private_cids: list[str]) -> str | None:
    spread: Counter[str] = Counter()
    for cid in top_private_cids[:8]:
        for (su,) in qcon.execute(
            "SELECT DISTINCT sender_username FROM messages "
            "WHERE conversation_id=? AND sender_username IS NOT NULL AND sender_username != '' LIMIT 6",
            (cid,),
        ):
            spread[str(su)] += 1
    if not spread:
        return None
    return spread.most_common(1)[0][0]


def _load_identity_map(identity_db_path: Path | None) -> tuple[dict[str, str], dict[str, str]]:
    """Return (by_conversation_id, by_username) display name maps from identity.sqlite."""
    by_cid: dict[str, str] = {}
    by_uname: dict[str, str] = {}
    if identity_db_path is None or not identity_db_path.is_file():
        return by_cid, by_uname
    icon = sqlite3.connect(_ro_immutable_uri(identity_db_path), uri=True)
    try:
        tables = {
            r[0]
            for r in icon.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        if "conversation_identity" in tables:
            for cid, uname, dname in icon.execute(
                "SELECT conversation_id, username, display_name FROM conversation_identity"
            ):
                if cid and dname:
                    by_cid[str(cid)] = str(dname)
                if uname and dname and str(uname) not in by_uname:
                    by_uname[str(uname)] = str(dname)
        if "names" in tables:
            for uname, remark, nick, dname in icon.execute(
                "SELECT username, remark, nick_name, display_name FROM names"
            ):
                best = (remark or dname or nick or "").strip()
                if uname and best:
                    by_uname[str(uname)] = best
        if "rooms" in tables:
            for uname, dname in icon.execute("SELECT username, display_name FROM rooms"):
                if uname and dname and str(uname) not in by_uname:
                    by_uname[str(uname)] = str(dname)
    finally:
        icon.close()
    return by_cid, by_uname


def _cid_hash(cid: str) -> str:
    return hashlib.sha256(cid.encode("utf-8")).hexdigest()[:12]


def generate_local_picker(
    *,
    query_db_path: Path | str,
    output_html_path: Path | str,
    identity_db_path: Path | str | None = None,
    min_private_msgs: int = 100,
    min_group_msgs: int = 200,
    lookback_days: int = 365,
) -> dict[str, Any]:
    """Generate a local-only offline HTML session picker and return a desensitized receipt."""
    qpath = Path(query_db_path).resolve()
    ipath = Path(identity_db_path).resolve() if identity_db_path else None
    out_html = Path(output_html_path).resolve()

    qcon = sqlite3.connect(_ro_immutable_uri(qpath), uri=True)
    try:
        tables = {
            r[0]
            for r in qcon.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        biz_cids: set[str] = set()
        if "live_business_conversations" in tables:
            biz_cids = {
                str(r[0])
                for r in qcon.execute("SELECT conversation_id FROM live_business_conversations")
            }

        all_convs = qcon.execute(
            "SELECT conversation_id, username, message_count, last_timestamp_unix FROM conversations"
        ).fetchall()

        max_ts = 0
        classified: list[tuple[str, str, int, int, str]] = []
        for cid, uname, mcnt, last_ts in all_convs:
            cid_s = str(cid)
            uname_s = str(uname or "")
            mc = int(mcnt or 0)
            lt = int(last_ts or 0)
            if 946684800 < lt < 2000000000 and lt > max_ts:
                max_ts = lt
            cat = _classify_conv(cid_s, uname_s, biz_cids)
            classified.append((cid_s, uname_s, mc, lt, cat))

        ts_cutoff = max(0, max_ts - lookback_days * 86400)
        priv_sorted = sorted(
            [c for c in classified if c[4] == "private_1on1"],
            key=lambda x: x[2],
            reverse=True,
        )
        owner_u = _detect_owner_username(qcon, [c[0] for c in priv_sorted])

        by_cid_name, by_uname_name = _load_identity_map(ipath)

        # Fast index-driven aggregation:
        # 1) Owner messages per conversation (hits messages_sender index: only ~370k rows)
        owner_totals: dict[str, int] = {}
        owner_1y: dict[str, int] = {}
        if owner_u:
            for cid_r, tot_r, y1_r in qcon.execute(
                """
                SELECT conversation_id, COUNT(*),
                       SUM(CASE WHEN sent_at_unix >= ? THEN 1 ELSE 0 END)
                FROM messages
                WHERE sender_username = ?
                GROUP BY conversation_id
                """,
                (ts_cutoff, owner_u),
            ):
                owner_totals[str(cid_r)] = int(tot_r or 0)
                owner_1y[str(cid_r)] = int(y1_r or 0)

        # Select candidate conversations worth showing to the user in the local picker
        candidates: list[dict[str, Any]] = []
        for cid_s, uname_s, mc, lt, cat in classified:
            self_cnt = owner_totals.get(cid_s, 0)
            self_1y = owner_1y.get(cid_s, 0)
            if cat == "filehelper":
                keep = True
            elif cat == "private_1on1":
                keep = mc >= min_private_msgs
            elif cat == "wecom_external":
                keep = mc >= 30
            elif cat == "group":
                keep = mc >= min_group_msgs and self_cnt > 0
            else:
                keep = False
            if not keep:
                continue

            cnt = mc
            # 2) Covering-index query on messages_conversation_time(conversation_id, sent_at_unix)
            cnt_1y = int(
                qcon.execute(
                    "SELECT COUNT(*) FROM messages WHERE conversation_id = ? AND sent_at_unix >= ?",
                    (cid_s, ts_cutoff),
                ).fetchone()[0]
                or 0
            )
            self_ratio = (self_cnt / cnt) if cnt else 0.0

            tier = cat
            if cat == "group":
                if (self_cnt >= 100 and self_ratio >= 0.05) or (
                    self_cnt >= 30 and self_ratio >= 0.10
                ):
                    tier = "G1_core"
                elif self_cnt >= 20 or (self_cnt >= 5 and self_ratio >= 0.05):
                    tier = "G2_large_anchor"
                else:
                    continue
            elif cat == "private_1on1":
                if cnt >= 5000:
                    tier = "P1_core"
                elif cnt >= 1000:
                    tier = "P2_high"
                else:
                    tier = "P3_regular"

            local_label = (
                "文件传输助手 (filehelper)"
                if cat == "filehelper"
                else (by_cid_name.get(cid_s) or by_uname_name.get(uname_s) or f"[{tier}:{_cid_hash(cid_s)}]")
            )
            last_date = (
                datetime.fromtimestamp(lt, timezone.utc).strftime("%Y-%m-%d")
                if 946684800 < lt < 2000000000
                else ""
            )

            candidates.append(
                {
                    "conversation_id": cid_s,
                    "cid_hash": _cid_hash(cid_s),
                    "category": cat,
                    "tier": tier,
                    "local_label": local_label,
                    "total_msgs": cnt,
                    "self_msgs": self_cnt,
                    "self_ratio_pct": round(self_ratio * 100.0, 1),
                    "msgs_1y": cnt_1y,
                    "self_1y": self_1y,
                    "last_date": last_date,
                    "g2_anchor_only": tier == "G2_large_anchor",
                }
            )
    finally:
        qcon.close()

    # Sort by tier importance then 1y activity then total messages
    tier_order = {
        "filehelper": 0,
        "P1_core": 1,
        "P2_high": 2,
        "G1_core": 3,
        "G2_large_anchor": 4,
        "P3_regular": 5,
        "wecom_external": 6,
    }
    candidates.sort(
        key=lambda x: (tier_order.get(x["tier"], 9), -x["msgs_1y"], -x["self_msgs"], -x["total_msgs"])
    )

    # Assign stable anonymized alias IDs & smart default MVP pre-selections
    p_idx = g_idx = w_idx = 0
    default_p1 = default_g1 = default_g2 = 0
    for item in candidates:
        cat = item["category"]
        if cat == "filehelper":
            item["alias_id"] = "FH001"
            item["default_mvp"] = True
            item["default_domain"] = "engineering_dev"
            item["default_sensitivity"] = "L2"
        elif cat == "private_1on1":
            p_idx += 1
            item["alias_id"] = f"P{p_idx:03d}"
            pick = item["tier"] in ("P1_core", "P2_high") and item["msgs_1y"] >= 100 and default_p1 < 8
            if pick:
                default_p1 += 1
            item["default_mvp"] = pick
            item["default_domain"] = "unclassified"
            item["default_sensitivity"] = "L2"
        elif cat == "group":
            g_idx += 1
            item["alias_id"] = f"G{g_idx:03d}"
            pick = False
            if item["tier"] == "G1_core" and item["msgs_1y"] >= 50 and default_g1 < 3:
                pick = True
                default_g1 += 1
            elif item["tier"] == "G2_large_anchor" and item["self_1y"] >= 10 and default_g2 < 1:
                pick = True
                default_g2 += 1
            item["default_mvp"] = pick
            item["default_domain"] = "unclassified"
            item["default_sensitivity"] = "L2"
        else:
            w_idx += 1
            item["alias_id"] = f"W{w_idx:03d}"
            item["default_mvp"] = False
            item["default_domain"] = "work-main"
            item["default_sensitivity"] = "L2"

    max_date_str = (
        datetime.fromtimestamp(max_ts, timezone.utc).strftime("%Y-%m-%d")
        if max_ts
        else "unknown"
    )
    _write_picker_html(out_html, candidates, max_date=max_date_str, lookback_days=lookback_days)

    tier_counts = Counter(c["tier"] for c in candidates)
    default_mvp_items = [c for c in candidates if c["default_mvp"]]
    receipt = {
        "stage": "phase0_session_picker",
        "archive_max_date": max_date_str,
        "lookback_days": lookback_days,
        "owner_detected": bool(owner_u),
        "identity_db_loaded": bool(by_cid_name or by_uname_name),
        "total_candidates_rendered": len(candidates),
        "candidates_by_tier": dict(sorted(tier_counts.items())),
        "default_mvp_count": len(default_mvp_items),
        "default_mvp_estimated_msgs_1y": sum(
            c["total_msgs"] if c["category"] == "filehelper" else c["msgs_1y"]
            for c in default_mvp_items
        ),
        "output_html_exists": out_html.is_file(),
        "output_html_bytes": out_html.stat().st_size if out_html.is_file() else 0,
    }
    return receipt


def validate_mvp_policy(policy_path: Path | str) -> dict[str, Any]:
    """Validate an exported mvp_policy.json and return a strictly desensitized receipt."""
    data = json.loads(Path(policy_path).read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or data.get("schema_version") != "memory-mvp-policy-v1":
        raise ValueError("invalid policy schema_version")
    items = data.get("conversations")
    if not isinstance(items, list) or not items:
        raise ValueError("policy conversations list must be non-empty")

    by_tier: Counter[str] = Counter()
    by_domain: Counter[str] = Counter()
    by_sens: Counter[str] = Counter()
    mvp_count = 0
    l3_count = 0
    g2_anchor_count = 0
    est_msgs = 0

    seen: set[str] = set()
    for it in items:
        cid = str(it.get("conversation_id", "")).strip()
        if not cid or cid in seen:
            raise ValueError("missing or duplicate conversation_id in policy")
        seen.add(cid)
        dom = str(it.get("domain", "unclassified"))
        sens = str(it.get("sensitivity", "L3"))
        if dom not in VALID_DOMAINS:
            raise ValueError(f"invalid domain: {dom}")
        if sens not in VALID_SENSITIVITIES:
            raise ValueError(f"invalid sensitivity: {sens}")
        if sens == "L3":
            l3_count += 1
        if bool(it.get("mvp_included")):
            mvp_count += 1
            by_tier[str(it.get("tier", "unknown"))] += 1
            by_domain[dom] += 1
            by_sens[sens] += 1
            if bool(it.get("g2_anchor_only")):
                g2_anchor_count += 1
            est_msgs += int(it.get("estimated_mvp_msgs", 0))

    return {
        "stage": "phase0_policy_validation",
        "schema_version": data["schema_version"],
        "lookback_days": int(data.get("lookback_days", 365)),
        "total_policy_rows": len(items),
        "mvp_included_count": mvp_count,
        "total_l3_marked": l3_count,
        "mvp_by_tier": dict(sorted(by_tier.items())),
        "mvp_by_domain": dict(sorted(by_domain.items())),
        "mvp_by_sensitivity": dict(sorted(by_sens.items())),
        "mvp_g2_anchor_groups": g2_anchor_count,
        "estimated_mvp_raw_msgs": est_msgs,
    }


def _write_picker_html(
    dest: Path,
    candidates: list[dict[str, Any]],
    *,
    max_date: str,
    lookback_days: int,
) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    # Safely embed JSON for local-only browser use (escape </script>)
    data_json = json.dumps(candidates, ensure_ascii=False).replace("</", "<\\/")
    html_doc = f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<title>微信记忆 MVP 会话粗选与 L3 隐私标记（仅本机审阅）</title>
<style>
  :root {{ --bg:#f7f8fa; --card:#fff; --ink:#17202a; --muted:#5d6d7e; --border:#dce1e7; --accent:#1f6f54; --l3:#b03a2e; }}
  body {{ font-family:-apple-system,BlinkMacSystemFont,"Microsoft YaHei UI",sans-serif; background:var(--bg); color:var(--ink); margin:0; padding:20px; }}
  .wrap {{ max-width:1280px; margin:0 auto; }}
  .banner {{ background:#fff8e6; border:1px solid #f0d58c; padding:12px 16px; border-radius:8px; margin-bottom:16px; font-size:13px; }}
  .bar {{ display:flex; gap:10px; flex-wrap:wrap; align-items:center; background:var(--card); border:1px solid var(--border); padding:12px 16px; border-radius:8px; position:sticky; top:8px; z-index:10; box-shadow:0 2px 8px rgba(0,0,0,.04); }}
  .stat {{ font-size:13px; color:var(--muted); margin-right:auto; }}
  .stat strong {{ color:var(--ink); }}
  input[type=text] {{ padding:7px 10px; border:1px solid var(--border); border-radius:6px; width:220px; font-size:13px; }}
  select, button {{ padding:7px 11px; border:1px solid var(--border); border-radius:6px; background:#fff; font-size:13px; cursor:pointer; }}
  button.primary {{ background:var(--accent); color:#fff; border-color:var(--accent); font-weight:600; }}
  button.primary:hover {{ opacity:.92; }}
  table {{ width:100%; border-collapse:collapse; background:var(--card); margin-top:14px; border:1px solid var(--border); font-size:13px; }}
  th, td {{ padding:8px 10px; border-bottom:1px solid #edf0f3; text-align:left; }}
  th {{ background:#f1f4f7; position:sticky; top:66px; z-index:5; }}
  tr.is-l3 {{ background:#fdf2f2; }}
  .pill {{ display:inline-block; padding:2px 7px; border-radius:10px; font-size:11px; background:#eef2f5; color:#34495e; }}
  .pill.l3 {{ background:#fadbd8; color:var(--l3); font-weight:600; }}
  .num {{ text-align:right; font-variant-numeric:tabular-nums; }}
</style>
</head>
<body>
<div class="wrap">
  <h2>微信记忆 MVP 会话粗选与 L3 隐私标记（仅本机审阅，绝不上传）</h2>
  <div class="banner">
    <strong>操作说明：</strong>档案截止日期 <code>{html.escape(max_date)}</code>，MVP 默认时间窗近 <strong>{lookback_days} 天</strong>（<code>filehelper</code> 全量纳入）。<br/>
    1. 把<strong>伴侣/家人私聊、家庭群</strong>以及涉及个人体检医疗/证件/大额财务的会话标为 <strong>L3（硬锁本地）</strong>；<br/>
    2. 勾选你希望先跑 MVP 试点的会话（已预勾默认推荐：高频私聊 + 文件传输助手 + 3 个核心群 + 1 个大群锚点窗）；<br/>
    3. 点右上角 <strong>导出 mvp_policy.json</strong>，保存到仓库外本机工作目录（例如 <code>./work/memory/mvp_policy.json</code>，导出的 JSON 不含真实人名，仅保留会话 ID 与脱敏代号）。
  </div>
  <div class="bar">
    <div class="stat" id="stats">加载中...</div>
    <input id="search" type="text" placeholder="按名称 / 代号筛选..." />
    <select id="tierFilter">
      <option value="ALL">全部层级</option>
      <option value="MVP_ONLY">仅看已选 MVP</option>
      <option value="L3_ONLY">仅看已标 L3</option>
      <option value="filehelper">文件传输助手</option>
      <option value="P1_core">P1 超核心私聊</option>
      <option value="P2_high">P2 高频私聊</option>
      <option value="P3_regular">P3 常规私聊</option>
      <option value="G1_core">G1 核心高参与群</option>
      <option value="G2_large_anchor">G2 大群（仅锚点窗）</option>
      <option value="wecom_external">企微外部联系人</option>
    </select>
    <button class="primary" id="exportBtn">导出 mvp_policy.json</button>
  </div>
  <table>
    <thead>
      <tr>
        <th style="width:56px">MVP</th>
        <th style="width:68px">代号</th>
        <th style="width:120px">层级</th>
        <th>本机名称（不导出）</th>
        <th class="num">总消息</th>
        <th class="num">本人发言</th>
        <th class="num">近1年消息</th>
        <th style="width:92px">最近活跃</th>
        <th style="width:130px">归属域</th>
        <th style="width:130px">敏感等级</th>
      </tr>
    </thead>
    <tbody id="tbody"></tbody>
  </table>
</div>
<script>
const ROWS = {data_json};
const LOOKBACK_DAYS = {lookback_days};
const state = ROWS.map(r => ({{
  ...r,
  mvp_included: !!r.default_mvp,
  domain: r.default_domain || "unclassified",
  sensitivity: r.default_sensitivity || "L2"
}}));

function renderStats() {{
  const mvp = state.filter(r => r.mvp_included);
  const l3 = state.filter(r => r.sensitivity === "L3");
  const est = mvp.reduce((s, r) => s + (r.category === "filehelper" ? r.total_msgs : r.msgs_1y), 0);
  document.getElementById("stats").innerHTML =
    `候选共 <strong>${{state.length}}</strong> 个会话 ｜ 已选 MVP <strong>${{mvp.length}}</strong> 个（估算近1年原始消息 <strong>${{est.toLocaleString()}}</strong> 条）｜ 已标 L3 <strong>${{l3.length}}</strong> 个`;
}}

function render() {{
  const q = document.getElementById("search").value.trim().toLowerCase();
  const tf = document.getElementById("tierFilter").value;
  const tb = document.getElementById("tbody");
  tb.innerHTML = "";
  const frag = document.createDocumentFragment();
  state.forEach((r, idx) => {{
    if (tf === "MVP_ONLY" && !r.mvp_included) return;
    if (tf === "L3_ONLY" && r.sensitivity !== "L3") return;
    if (!["ALL","MVP_ONLY","L3_ONLY"].includes(tf) && r.tier !== tf) return;
    if (q && !(r.local_label.toLowerCase().includes(q) || r.alias_id.toLowerCase().includes(q))) return;
    const tr = document.createElement("tr");
    if (r.sensitivity === "L3") tr.className = "is-l3";
    tr.innerHTML = `
      <td><input type="checkbox" data-i="${{idx}}" class="chk-mvp" ${{r.mvp_included ? "checked" : ""}} /></td>
      <td><code>${{r.alias_id}}</code></td>
      <td><span class="pill ${{r.sensitivity==='L3'?'l3':''}}">${{r.tier}}</span></td>
      <td>${{r.local_label.replace(/[&<>]/g, c => ({{"&":"&amp;","<":"&lt;",">":"&gt;"}}[c]))}}</td>
      <td class="num">${{r.total_msgs.toLocaleString()}}</td>
      <td class="num">${{r.self_msgs.toLocaleString()}} (${{r.self_ratio_pct}}%)</td>
      <td class="num">${{r.msgs_1y.toLocaleString()}}</td>
      <td>${{r.last_date}}</td>
      <td>
        <select data-i="${{idx}}" class="sel-dom">
          <option value="unclassified" ${{r.domain==="unclassified"?"selected":""}}>未分类</option>
          <option value="personal_life" ${{r.domain==="personal_life"?"selected":""}}>personal_life</option>
          <option value="work-main" ${{r.domain==="work-main"?"selected":""}}>work-main</option>
          <option value="work-others" ${{r.domain==="work-others"?"selected":""}}>work-others</option>
          <option value="engineering_dev" ${{r.domain==="engineering_dev"?"selected":""}}>engineering_dev</option>
          <option value="creator_content" ${{r.domain==="creator_content"?"selected":""}}>creator_content</option>
        </select>
      </td>
      <td>
        <select data-i="${{idx}}" class="sel-sens">
          <option value="L2" ${{r.sensitivity==="L2"?"selected":""}}>L2 常规</option>
          <option value="L3" ${{r.sensitivity==="L3"?"selected":""}}>L3 个人隐私(锁本地)</option>
          <option value="L1" ${{r.sensitivity==="L1"?"selected":""}}>L1 通用</option>
        </select>
      </td>`;
    frag.appendChild(tr);
  }});
  tb.appendChild(frag);
  renderStats();
}}

document.getElementById("tbody").addEventListener("change", e => {{
  const i = Number(e.target.dataset.i);
  if (e.target.classList.contains("chk-mvp")) state[i].mvp_included = e.target.checked;
  if (e.target.classList.contains("sel-dom")) state[i].domain = e.target.value;
  if (e.target.classList.contains("sel-sens")) {{
    state[i].sensitivity = e.target.value;
    if (e.target.value === "L3" && state[i].domain === "unclassified") state[i].domain = "personal_life";
    render();
    return;
  }}
  renderStats();
}});
document.getElementById("search").addEventListener("input", render);
document.getElementById("tierFilter").addEventListener("change", render);

document.getElementById("exportBtn").addEventListener("click", () => {{
  const payload = {{
    schema_version: "memory-mvp-policy-v1",
    generated_at: new Date().toISOString(),
    lookback_days: LOOKBACK_DAYS,
    conversations: state
      .filter(r => r.mvp_included || r.sensitivity === "L3" || r.domain !== "unclassified")
      .map(r => ({{
        conversation_id: r.conversation_id,
        alias_id: r.alias_id,
        category: r.category,
        tier: r.tier,
        domain: r.domain,
        sensitivity: r.sensitivity,
        mvp_included: r.mvp_included,
        g2_anchor_only: r.g2_anchor_only,
        estimated_mvp_msgs: r.category === "filehelper" ? r.total_msgs : r.msgs_1y
      }}))
  }};
  const blob = new Blob([JSON.stringify(payload, null, 2)], {{type: "application/json;charset=utf-8"}});
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "mvp_policy.json";
  a.click();
  URL.revokeObjectURL(a.href);
}});

render();
</script>
</body>
</html>
"""
    dest.write_text(html_doc, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Local-only Phase 0 session picker & policy validator.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    gen = sub.add_parser("generate")
    gen.add_argument("--query-db", required=True)
    gen.add_argument("--identity-db", default=None)
    gen.add_argument("--output-html", required=True)
    gen.add_argument("--receipt-out", default=None)
    gen.add_argument("--lookback-days", type=int, default=365)

    val = sub.add_parser("validate-policy")
    val.add_argument("--policy", required=True)
    val.add_argument("--receipt-out", default=None)

    args = parser.parse_args(argv)
    if args.cmd == "generate":
        receipt = generate_local_picker(
            query_db_path=args.query_db,
            identity_db_path=args.identity_db,
            output_html_path=args.output_html,
            lookback_days=args.lookback_days,
        )
        print(emit_desensitized_receipt(receipt, output_path=args.receipt_out))
        return 0
    if args.cmd == "validate-policy":
        receipt = validate_mvp_policy(args.policy)
        print(emit_desensitized_receipt(receipt, output_path=args.receipt_out))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

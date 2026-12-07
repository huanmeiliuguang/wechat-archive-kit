"""Phase 3: Pure-intranet minimalist 24H personal memory Q&A web portal.

Architectural & Security Invariants:
- Zero generative LLM runs on the host (pure Python stdlib + read-only SQLite FTS5).
- Strict private bind guard: refuses `0.0.0.0`, `::`, public IPs, and arbitrary hostnames.
  Only loopback (`127.0.0.1`/`::1`/`localhost`), RFC1918 LAN, or Tailscale CGNAT IPs allowed.
- Domain (`work-main`, `work-others`, `personal_life`, `engineering_dev`, `creator_content`)
  and sensitivity (`L1`/`L2`/`L3`) filtering happen strictly pre-retrieval in SQL WHERE.
- `allow_cloud_fallback` is hard-defaulted to `False`; `L3` can never route to cloud.
- Graceful degradation: when Spark local cluster is offline/busy, transparently returns
  `pure_retrieval_fallback` with grounded cards, document chunks, and clean episodes.
- Zero-PII server logging: request logs emit only HTTP method, path, status, counts, and latency.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import date, datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
from pathlib import Path
import signal
import sqlite3
import sys
import threading
import time
from typing import Any, Sequence

from wechat_archive.memory.allowlist import InferenceAllowlist, is_local_trusted_host
from wechat_archive.memory.ask_cli import answer_query
from wechat_archive.memory.card_sync import sync_cards_from_markdown
from wechat_archive.memory.distiller import VALID_DOMAINS
from wechat_archive.memory.hybrid_index import SENSITIVITY_LEVEL

MAX_REQUEST_BODY_BYTES = 64 * 1024
MAX_QUERY_CHARS = 1000
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 18790


def validate_bind_host(host: str) -> str:
    """Fail-closed bind guard: allow only explicit loopback, LAN, or Tailscale IP."""
    cleaned = (host or "").strip()
    if not cleaned:
        raise ValueError("bind host must not be empty")
    if cleaned.lower() == "localhost":
        return "127.0.0.1"
    if not is_local_trusted_host(cleaned):
        raise ValueError(f"Refusing non-private bind host: {cleaned!r}")
    ip = ipaddress.ip_address(cleaned)
    if ip.is_unspecified or ip.is_multicast:
        raise ValueError(f"Refusing wildcard/unspecified bind host: {cleaned!r}")
    return str(ip)


def collect_archive_health(
    *,
    db_path: Path,
    cards_dir: Path | None,
    allowlist_path: Path | None,
) -> dict[str, Any]:
    """Read-only zero-PII database statistics, freshness/staleness, and allowlist status."""
    p = db_path.resolve()
    con = sqlite3.connect(p.as_uri() + "?mode=ro", uri=True, timeout=15.0)
    con.execute("PRAGMA query_only=ON")
    try:
        meta = dict(con.execute("SELECT key, value FROM metadata").fetchall())
        archive_max_date = meta.get("archive_max_date")
        stale_days: int | None = None
        if archive_max_date:
            try:
                max_d = date.fromisoformat(str(archive_max_date)[:10])
                stale_days = (datetime.now(timezone.utc).date() - max_d).days
            except ValueError:
                stale_days = None

        def _count(table: str, where: str = "") -> int:
            has = con.execute("SELECT 1 FROM sqlite_master WHERE name=?", (table,)).fetchone()
            if not has:
                return 0
            sql = f"SELECT COUNT(*) FROM {table}" + (f" WHERE {where}" if where else "")
            return int(con.execute(sql).fetchone()[0])

        stats = {
            "episodes_count": _count("episodes"),
            "cards_active_count": _count("memory_cards", "status='active'"),
            "cards_human_edited_count": _count("memory_cards", "human_edited=1"),
            "pending_conflicts_count": _count("memory_conflicts", "status='pending_review'"),
            "doc_assets_count": _count("document_assets"),
            "doc_chunks_count": _count("document_chunks"),
        }
    finally:
        con.close()

    al_summary: dict[str, Any] | None = None
    if allowlist_path and allowlist_path.is_file():
        al = InferenceAllowlist.from_file(
            allowlist_path,
            hard_concurrency_caps={"spark-cluster-ds1017": 4},
        )
        al_summary = al.desensitized_summary()

    return {
        "status": "ok",
        "archive_max_date": archive_max_date,
        "stale_days": stale_days,
        "stale_warning": (stale_days is not None and stale_days >= 14),
        "db_size_mb": round(p.stat().st_size / (1024 * 1024), 2),
        "cards_dir_configured": bool(cards_dir and cards_dir.is_dir()),
        "allowlist": al_summary,
        "stats": stats,
        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
    }


@dataclass
class PortalConfig:
    db_path: Path
    cards_dir: Path | None = None
    allowlist_path: Path | None = None
    secrets_path: Path | None = None
    embed_base_url: str | None = None
    rerank_base_url: str | None = None
    allow_cloud_fallback: bool = False


INDEX_HTML = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>个人微信本地记忆档案馆 · 纯内网只读检索</title>
<style>
  :root {
    --bg: #f6f7f9; --surface: #ffffff; --surface-2: #f0f2f6;
    --text: #14181f; --muted: #5a6475; --border: #dde2ea;
    --accent: #2563eb; --accent-soft: #eff6ff;
    --danger: #b91c1c; --danger-bg: #fef2f2; --danger-border: #fecaca;
    --warn: #92400e; --warn-bg: #fffbeb; --warn-border: #fde68a;
    --ok: #166534; --ok-bg: #f0fdf4; --ok-border: #bbf7d0;
    --radius: 10px;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0f131a; --surface: #171c26; --surface-2: #1f2633;
      --text: #e7ecf3; --muted: #98a4b8; --border: #2a3344;
      --accent: #60a5fa; --accent-soft: #172554;
      --danger: #fca5a5; --danger-bg: #3b1219; --danger-border: #7f1d1d;
      --warn: #fcd34d; --warn-bg: #36270e; --warn-border: #78350f;
      --ok: #86efac; --ok-bg: #0f2d1e; --ok-border: #14532d;
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 24px 16px 64px;
    background: var(--bg); color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
    line-height: 1.6;
  }
  .wrap { max-width: 960px; margin: 0 auto; }
  header {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
    gap: 12px; margin-bottom: 18px;
  }
  h1 { margin: 0; font-size: 20px; font-weight: 600; letter-spacing: -0.01em; }
  .badges { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  .pill {
    font-size: 12px; padding: 3px 10px; border-radius: 999px;
    border: 1px solid var(--border); background: var(--surface); color: var(--muted);
  }
  .pill.ok { color: var(--ok); background: var(--ok-bg); border-color: var(--ok-border); }
  .pill.warn { color: var(--warn); background: var(--warn-bg); border-color: var(--warn-border); }
  .card {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: var(--radius); padding: 16px; margin-bottom: 14px;
  }
  .query-row { display: flex; gap: 10px; }
  input[type="text"] {
    flex: 1; font-size: 15px; padding: 10px 14px; border-radius: 8px;
    border: 1px solid var(--border); background: var(--surface-2); color: var(--text);
    outline: none;
  }
  input[type="text"]:focus { border-color: var(--accent); background: var(--surface); }
  button {
    font-size: 14px; font-weight: 500; padding: 9px 16px; border-radius: 8px;
    border: 1px solid var(--border); background: var(--surface-2); color: var(--text);
    cursor: pointer; white-space: nowrap;
  }
  button.primary { background: var(--accent); color: #fff; border-color: var(--accent); }
  button:disabled { opacity: 0.55; cursor: not-allowed; }
  .controls {
    display: flex; flex-wrap: wrap; gap: 14px; margin-top: 12px;
    padding-top: 12px; border-top: 1px solid var(--border); font-size: 13px;
  }
  .ctrl-group { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
  .ctrl-label { color: var(--muted); font-weight: 500; margin-right: 4px; }
  label.chip {
    display: inline-flex; align-items: center; gap: 4px; padding: 3px 9px;
    border-radius: 6px; border: 1px solid var(--border); background: var(--surface-2);
    cursor: pointer; user-select: none;
  }
  select {
    font-size: 13px; padding: 4px 8px; border-radius: 6px;
    border: 1px solid var(--border); background: var(--surface-2); color: var(--text);
  }
  .banner {
    display: none; margin-top: 12px; padding: 10px 12px; border-radius: 8px; font-size: 13px;
    border: 1px solid var(--danger-border); background: var(--danger-bg); color: var(--danger);
  }
  .banner.show { display: block; }
  .meta-line { font-size: 12px; color: var(--muted); margin-bottom: 10px; display: flex; flex-wrap: wrap; gap: 12px; }
  .answer-body { white-space: pre-wrap; font-size: 15px; line-height: 1.7; }
  .tabs { display: flex; gap: 8px; margin-bottom: 12px; border-bottom: 1px solid var(--border); padding-bottom: 8px; }
  .tab { background: transparent; border-color: transparent; padding: 5px 12px; font-size: 13px; color: var(--muted); }
  .tab.active { background: var(--accent-soft); color: var(--accent); border-color: var(--accent); }
  .item {
    border: 1px solid var(--border); border-radius: 8px; padding: 11px 13px;
    margin-bottom: 10px; background: var(--surface-2);
  }
  .item-head {
    display: flex; flex-wrap: wrap; gap: 8px; align-items: center;
    font-size: 12px; color: var(--muted); margin-bottom: 6px;
  }
  .tag {
    padding: 1px 7px; border-radius: 4px; border: 1px solid var(--border);
    background: var(--surface); font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  }
  .tag.l3 { color: var(--danger); border-color: var(--danger-border); background: var(--danger-bg); }
  .item-title { font-weight: 600; font-size: 14px; margin-bottom: 4px; }
  .item-body { font-size: 13px; white-space: pre-wrap; word-break: break-word; }
  .empty { color: var(--muted); font-size: 13px; padding: 8px 0; }
  .footer-bar { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; margin-top: 8px; font-size: 12px; color: var(--muted); }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>个人微信 15 年本地档案馆</h1>
    </div>
    <div class="badges" id="healthBadges">
      <span class="pill">加载状态中...</span>
    </div>
  </header>

  <section class="card">
    <div class="query-row">
      <input id="qInput" type="text" placeholder="输入问题或关键词，例如：某项目 2024 年最终拍板的方案是什么？" autocomplete="off" />
      <button id="askBtn" class="primary">检索问答</button>
    </div>

    <div class="controls">
      <div class="ctrl-group" id="domainGroup">
        <span class="ctrl-label">业务域隔离:</span>
        <label class="chip"><input type="checkbox" value="work-main" checked /> work-main</label>
        <label class="chip"><input type="checkbox" value="work-others" /> work-others</label>
        <label class="chip"><input type="checkbox" value="personal_life" checked /> personal_life</label>
        <label class="chip"><input type="checkbox" value="engineering_dev" checked /> engineering_dev</label>
        <label class="chip"><input type="checkbox" value="creator_content" checked /> creator_content</label>
        <label class="chip"><input type="checkbox" value="unclassified" checked /> unclassified</label>
      </div>

      <div class="ctrl-group">
        <span class="ctrl-label">敏感级别:</span>
        <select id="sensSelect">
          <option value="L1">L1（仅公开低敏）</option>
          <option value="L2" selected>L2（默认日常工作/生活）</option>
          <option value="L3">L3（含隐私/财务/健康，锁死本地）</option>
        </select>
      </div>

      <div class="ctrl-group">
        <label class="chip"><input id="retrievalOnly" type="checkbox" /> 仅极速检索（不调模型）</label>
      </div>
    </div>

    <div id="l3Banner" class="banner">
      已启用 L3 敏感级别：可能召回健康、财务或高敏个人记录。系统已硬锁仅允许本地局域网推理，绝不外发云端。
    </div>

    <div class="footer-bar">
      <span id="statsLine">正在读取只读库统计...</span>
      <div>
        <button id="syncBtn" title="扫描本地 Markdown 活页卡改动并增量同步到 SQLite">同步 Markdown 卡片</button>
      </div>
    </div>
  </section>

  <section id="resultSection" class="card" style="display:none;">
    <div class="meta-line" id="resultMeta"></div>
    <div id="answerBox" class="answer-body"></div>
  </section>

  <section id="evidenceSection" class="card" style="display:none;">
    <div class="tabs">
      <button class="tab active" data-tab="cards" id="tabCards">活页记忆卡 (0)</button>
      <button class="tab" data-tab="docs" id="tabDocs">归档附件正文 (0)</button>
      <button class="tab" data-tab="episodes" id="tabEpisodes">原始清洁片段 (0)</button>
    </div>
    <div id="evidenceList"></div>
  </section>
</div>

<script>
(function() {
  const qInput = document.getElementById("qInput");
  const askBtn = document.getElementById("askBtn");
  const syncBtn = document.getElementById("syncBtn");
  const sensSelect = document.getElementById("sensSelect");
  const l3Banner = document.getElementById("l3Banner");
  const retrievalOnly = document.getElementById("retrievalOnly");
  const healthBadges = document.getElementById("healthBadges");
  const statsLine = document.getElementById("statsLine");
  const resultSection = document.getElementById("resultSection");
  const resultMeta = document.getElementById("resultMeta");
  const answerBox = document.getElementById("answerBox");
  const evidenceSection = document.getElementById("evidenceSection");
  const evidenceList = document.getElementById("evidenceList");

  let lastData = null;
  let activeTab = "cards";

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  sensSelect.addEventListener("change", () => {
    l3Banner.classList.toggle("show", sensSelect.value === "L3");
  });

  async function loadHealth() {
    try {
      const r = await fetch("/health");
      const d = await r.json();
      healthBadges.innerHTML = "";
      healthBadges.appendChild(el("span", "pill ok", "纯内网 · 零云端"));
      const maxDate = d.archive_max_date || "未知";
      const staleTxt = d.stale_days !== null ? `截止 ${maxDate}（距今 ${d.stale_days} 天）` : `截止 ${maxDate}`;
      healthBadges.appendChild(el("span", d.stale_warning ? "pill warn" : "pill", staleTxt));
      const localEp = d.allowlist ? d.allowlist.enabled_local_trusted : 0;
      healthBadges.appendChild(el("span", localEp > 0 ? "pill ok" : "pill warn",
        localEp > 0 ? `本地推理端点: ${localEp} 在线配置` : "纯检索模式"));

      const s = d.stats || {};
      statsLine.textContent =
        `活页卡 ${(s.cards_active_count || 0).toLocaleString()} 张 · ` +
        `附件正文 ${(s.doc_chunks_count || 0).toLocaleString()} 段 (${(s.doc_assets_count || 0).toLocaleString()} 份文档) · ` +
        `清洁片段 ${(s.episodes_count || 0).toLocaleString()} 段 · ` +
        `待复核冲突 ${(s.pending_conflicts_count || 0).toLocaleString()} 组`;
      syncBtn.disabled = !d.cards_dir_configured;
    } catch (e) {
      statsLine.textContent = "状态读取失败：" + e.message;
    }
  }

  function renderEvidence() {
    if (!lastData) return;
    evidenceList.innerHTML = "";
    const cards = lastData.cards || [];
    const docs = lastData.doc_chunks || [];
    const eps = lastData.episodes || [];

    document.getElementById("tabCards").textContent = `活页记忆卡 (${cards.length})`;
    document.getElementById("tabDocs").textContent = `归档附件正文 (${docs.length})`;
    document.getElementById("tabEpisodes").textContent = `原始清洁片段 (${eps.length})`;

    document.querySelectorAll(".tab").forEach(btn => {
      btn.classList.toggle("active", btn.dataset.tab === activeTab);
    });

    if (activeTab === "cards") {
      if (!cards.length) { evidenceList.appendChild(el("div", "empty", "当前域与敏感级别下无匹配活页记忆卡。")); return; }
      cards.forEach(c => {
        const box = el("div", "item");
        const head = el("div", "item-head");
        head.appendChild(el("span", "tag", `card:${c.card_id}`));
        head.appendChild(el("span", "tag", c.card_type));
        head.appendChild(el("span", "tag", c.domain));
        head.appendChild(el("span", c.sensitivity === "L3" ? "tag l3" : "tag", c.sensitivity));
        head.appendChild(el("span", "", `${c.valid_from}${c.valid_to ? " ~ " + c.valid_to : " 至今"}`));
        if (c.source_message_ids && c.source_message_ids.length) {
          head.appendChild(el("span", "tag", `mid:${c.source_message_ids.slice(0, 2).join(",")}`));
        }
        box.appendChild(head);
        box.appendChild(el("div", "item-title", c.title));
        box.appendChild(el("div", "item-body", c.summary));
        evidenceList.appendChild(box);
      });
    } else if (activeTab === "docs") {
      if (!docs.length) { evidenceList.appendChild(el("div", "empty", "当前域与敏感级别下无匹配归档附件正文。")); return; }
      docs.forEach(d => {
        const box = el("div", "item");
        const head = el("div", "item-head");
        head.appendChild(el("span", "tag", `doc:${String(d.file_sha256 || "").slice(0, 8)}:${d.page_or_sheet}`));
        head.appendChild(el("span", "tag", d.domain));
        head.appendChild(el("span", d.sensitivity === "L3" ? "tag l3" : "tag", d.sensitivity));
        head.appendChild(el("span", "", String(d.sent_time || "").slice(0, 10)));
        head.appendChild(el("span", "tag", `mid:${d.source_message_id}`));
        box.appendChild(head);
        box.appendChild(el("div", "item-title", d.file_title || "(未命名附件)"));
        box.appendChild(el("div", "item-body", d.chunk_text));
        evidenceList.appendChild(box);
      });
    } else {
      if (!eps.length) { evidenceList.appendChild(el("div", "empty", "当前域与敏感级别下无匹配对话片段。")); return; }
      eps.forEach(e => {
        const box = el("div", "item");
        const head = el("div", "item-head");
        head.appendChild(el("span", "tag", `ep:${e.episode_id}`));
        head.appendChild(el("span", "tag", e.domain));
        head.appendChild(el("span", e.sensitivity === "L3" ? "tag l3" : "tag", e.sensitivity));
        head.appendChild(el("span", "", `${e.start_date} ~ ${e.end_date} (${e.message_count} 条)`));
        box.appendChild(head);
        box.appendChild(el("div", "item-body", e.episode_text));
        evidenceList.appendChild(box);
      });
    }
  }

  document.querySelectorAll(".tab").forEach(btn => {
    btn.addEventListener("click", () => {
      activeTab = btn.dataset.tab;
      renderEvidence();
    });
  });

  async function runAsk() {
    const query = qInput.value.trim();
    if (!query) return;
    const domains = Array.from(document.querySelectorAll("#domainGroup input:checked")).map(i => i.value);
    if (!domains.length) { alert("请至少勾选一个业务域。"); return; }

    askBtn.disabled = true;
    askBtn.textContent = "检索中...";
    resultSection.style.display = "block";
    resultMeta.textContent = "正在执行三层只读预过滤检索...";
    answerBox.textContent = "";

    try {
      const resp = await fetch("/api/ask", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          query,
          domains,
          max_sensitivity: sensSelect.value,
          retrieval_only: retrievalOnly.checked,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        resultMeta.textContent = "请求错误";
        answerBox.textContent = data.error || `HTTP ${resp.status}`;
        return;
      }
      lastData = data;
      const modeLabel = data.mode === "inference"
        ? `本地推理 (${data.endpoint_id} / ${data.model})`
        : `纯检索降级 (${data.reason || "retrieval_only"})`;
      resultMeta.textContent =
        `模式: ${modeLabel} | 有效敏感上限: ${data.effective_sensitivity} | ` +
        `档案截止: ${data.archive_max_date || "未知"} | 耗时: ${data.elapsed_ms} ms`;

      if (data.answer) {
        answerBox.textContent = data.answer;
      } else {
        answerBox.textContent =
          `当前未调用生成模型（${data.reason || "已开启极速检索"}），已直接返回下方三层命中证据：` +
          `${(data.cards || []).length} 张活页卡、${(data.doc_chunks || []).length} 段附件正文、${(data.episodes || []).length} 段清洁对话。`;
      }
      evidenceSection.style.display = "block";
      if ((data.cards || []).length) activeTab = "cards";
      else if ((data.doc_chunks || []).length) activeTab = "docs";
      else activeTab = "episodes";
      renderEvidence();
    } catch (e) {
      resultMeta.textContent = "请求失败";
      answerBox.textContent = String(e);
    } finally {
      askBtn.disabled = false;
      askBtn.textContent = "检索问答";
    }
  }

  askBtn.addEventListener("click", runAsk);
  qInput.addEventListener("keydown", (e) => { if (e.key === "Enter") runAsk(); });

  syncBtn.addEventListener("click", async () => {
    syncBtn.disabled = true;
    syncBtn.textContent = "同步中...";
    try {
      const r = await fetch("/api/sync-cards", { method: "POST" });
      const d = await r.json();
      if (!r.ok) {
        alert("同步失败: " + (d.error || r.status));
      } else {
        alert(
          `Markdown 卡片同步完成（耗时 ${d.elapsed_ms} ms）：\\n` +
          `扫描 ${d.cards_scanned_on_disk} 张 | 新增 ${d.added_manual_cards} | 人工修订 ${d.updated_human_edited_cards} | 删除 ${d.deleted_cards}`
        );
        loadHealth();
      }
    } catch (e) {
      alert("同步异常: " + e.message);
    } finally {
      syncBtn.disabled = false;
      syncBtn.textContent = "同步 Markdown 卡片";
    }
  });

  loadHealth();
})();
</script>
</body>
</html>
"""


class MemoryPortalHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        config: PortalConfig,
        *,
        sync_lock: threading.Lock | None = None,
    ) -> None:
        safe_host = validate_bind_host(server_address[0])
        self.portal_config = config
        self.sync_lock = sync_lock or threading.Lock()
        super().__init__((safe_host, int(server_address[1])), _PortalRequestHandler)


class _PortalRequestHandler(BaseHTTPRequestHandler):
    server: MemoryPortalHTTPServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Suppress default Apache log formatting; emit explicit zero-PII structured logs instead.
        return

    def _emit_zero_pii_log(self, method: str, path: str, status: int, elapsed_ms: float, extra: str = "") -> None:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        line = f"[{ts}] {method} {path} status={status} elapsed_ms={elapsed_ms:.1f}"
        if extra:
            line += " " + extra
        sys.stderr.write(line + "\n")
        sys.stderr.flush()

    def _send_security_headers(self, content_type: str, content_len: int) -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(content_len))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
            "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        )

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self._send_security_headers("application/json; charset=utf-8", len(body))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status: int, html: str) -> None:
        body = html.encode("utf-8")
        self.send_response(status)
        self._send_security_headers("text/html; charset=utf-8", len(body))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length", "0").strip()
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ValueError("invalid Content-Length") from exc
        if length < 0 or length > MAX_REQUEST_BODY_BYTES:
            raise ValueError("request body too large")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def do_GET(self) -> None:
        t0 = time.time()
        path = self.path.split("?", 1)[0]
        cfg = self.server.portal_config
        try:
            if path in ("/", "/index.html"):
                self._send_html(HTTPStatus.OK, INDEX_HTML)
                self._emit_zero_pii_log("GET", path, 200, (time.time() - t0) * 1000)
                return
            if path == "/health":
                payload = collect_archive_health(
                    db_path=cfg.db_path,
                    cards_dir=cfg.cards_dir,
                    allowlist_path=cfg.allowlist_path,
                )
                self._send_json(HTTPStatus.OK, payload)
                self._emit_zero_pii_log("GET", path, 200, (time.time() - t0) * 1000)
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
            self._emit_zero_pii_log("GET", path, 404, (time.time() - t0) * 1000)
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": type(exc).__name__})
            self._emit_zero_pii_log("GET", path, 500, (time.time() - t0) * 1000, f"err={type(exc).__name__}")

    def do_POST(self) -> None:
        t0 = time.time()
        path = self.path.split("?", 1)[0]
        cfg = self.server.portal_config
        try:
            if path == "/api/ask":
                body = self._read_json_body()
                query = str(body.get("query") or "").strip()
                if not query or len(query) > MAX_QUERY_CHARS:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "query must be 1..1000 chars"})
                    self._emit_zero_pii_log("POST", path, 400, (time.time() - t0) * 1000)
                    return

                max_sens = str(body.get("max_sensitivity") or "L2").strip().upper()
                if max_sens not in SENSITIVITY_LEVEL:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid max_sensitivity"})
                    self._emit_zero_pii_log("POST", path, 400, (time.time() - t0) * 1000)
                    return

                raw_domains = body.get("domains")
                domains: list[str] | None = None
                if raw_domains is not None:
                    if not isinstance(raw_domains, list):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "domains must be a list"})
                        self._emit_zero_pii_log("POST", path, 400, (time.time() - t0) * 1000)
                        return
                    domains = [str(d).strip() for d in raw_domains if str(d).strip()]
                    invalid_doms = [d for d in domains if d not in VALID_DOMAINS]
                    if invalid_doms:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"invalid domains: {invalid_doms}"})
                        self._emit_zero_pii_log("POST", path, 400, (time.time() - t0) * 1000)
                        return

                retrieval_only = bool(body.get("retrieval_only", False))
                include_reference = bool(body.get("include_reference", False))
                use_cards = bool(body.get("use_cards", True))
                top_k_cards = max(0, min(12, int(body.get("top_k_cards", 6))))
                top_k_docs = max(0, min(8, int(body.get("top_k_docs", 4))))
                top_k_episodes = max(0, min(12, int(body.get("top_k_episodes", 6))))

                res = answer_query(
                    db_path=cfg.db_path,
                    query=query,
                    allowlist_path=cfg.allowlist_path,
                    secrets_path=cfg.secrets_path,
                    max_sensitivity=max_sens,
                    allowed_domains=domains,
                    embed_base_url=cfg.embed_base_url,
                    rerank_base_url=cfg.rerank_base_url,
                    use_cards=use_cards,
                    retrieval_only=retrieval_only,
                    include_reference=include_reference,
                    allow_cloud_fallback=cfg.allow_cloud_fallback,
                    top_k_cards=top_k_cards,
                    top_k_docs=top_k_docs,
                    top_k_episodes=top_k_episodes,
                )
                self._send_json(HTTPStatus.OK, res)
                self._emit_zero_pii_log(
                    "POST",
                    path,
                    200,
                    (time.time() - t0) * 1000,
                    f"mode={res.get('mode')} sens={res.get('effective_sensitivity')} "
                    f"cards={len(res.get('cards', []))} docs={len(res.get('doc_chunks', []))} eps={len(res.get('episodes', []))}",
                )
                return

            if path == "/api/sync-cards":
                if not cfg.cards_dir or not cfg.cards_dir.is_dir():
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "cards_dir_not_configured"})
                    self._emit_zero_pii_log("POST", path, 400, (time.time() - t0) * 1000)
                    return
                if not self.server.sync_lock.acquire(blocking=False):
                    self._send_json(HTTPStatus.CONFLICT, {"error": "card_sync_already_running"})
                    self._emit_zero_pii_log("POST", path, 409, (time.time() - t0) * 1000)
                    return
                try:
                    receipt = sync_cards_from_markdown(db_path=cfg.db_path, cards_dir=cfg.cards_dir)
                finally:
                    self.server.sync_lock.release()
                self._send_json(HTTPStatus.OK, receipt)
                self._emit_zero_pii_log(
                    "POST",
                    path,
                    200,
                    (time.time() - t0) * 1000,
                    f"scanned={receipt['cards_scanned_on_disk']} updated={receipt['updated_human_edited_cards']} deleted={receipt['deleted_cards']}",
                )
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
            self._emit_zero_pii_log("POST", path, 404, (time.time() - t0) * 1000)
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            self._emit_zero_pii_log("POST", path, 400, (time.time() - t0) * 1000)
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": type(exc).__name__})
            self._emit_zero_pii_log("POST", path, 500, (time.time() - t0) * 1000, f"err={type(exc).__name__}")


def parse_bind_specs(binds: Sequence[str], default_host: str, default_port: int) -> list[tuple[str, int]]:
    if not binds:
        return [(validate_bind_host(default_host), int(default_port))]
    out: list[tuple[str, int]] = []
    seen: set[tuple[str, int]] = set()
    for spec in binds:
        s = spec.strip()
        if ":" not in s:
            pair = (validate_bind_host(s), int(default_port))
        else:
            host_part, port_part = s.rsplit(":", 1)
            pair = (validate_bind_host(host_part.strip("[]")), int(port_part))
        if pair not in seen:
            seen.add(pair)
            out.append(pair)
    return out


def serve_portal(
    *,
    binds: Sequence[tuple[str, int]],
    config: PortalConfig,
) -> list[MemoryPortalHTTPServer]:
    sync_lock = threading.Lock()
    servers: list[MemoryPortalHTTPServer] = []
    for host, port in binds:
        srv = MemoryPortalHTTPServer((host, port), config, sync_lock=sync_lock)
        servers.append(srv)
    return servers


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pure-intranet minimalist 24H personal memory Q&A web portal (zero local LLM)."
    )
    parser.add_argument("--db", required=True, help="Path to archive-clean.sqlite")
    parser.add_argument("--cards-dir", default=None, help="Optional Markdown cards/ directory for one-click sync")
    parser.add_argument("--allowlist", default=None, help="Path to inference_allowlist.json (local_trusted only)")
    parser.add_argument("--secrets", default=None, help="Path to secrets.env (defaults to ~/.config/aaroncraft/secrets/secrets.env)")
    parser.add_argument("--embed-url", default=None, help="Optional local embedding endpoint")
    parser.add_argument("--rerank-url", default=None, help="Optional local rerank endpoint")
    parser.add_argument("--host", default=DEFAULT_HOST, help="Private bind IP (loopback/LAN/Tailscale only; refuses 0.0.0.0)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Listen port (default 18790)")
    parser.add_argument(
        "--bind",
        action="append",
        default=[],
        help="Repeatable HOST:PORT private bind spec (e.g. --bind 127.0.0.1:18790 --bind 100.x.x.x:18790)",
    )
    args = parser.parse_args(argv)

    binds = parse_bind_specs(args.bind, args.host, args.port)
    cfg = PortalConfig(
        db_path=Path(args.db).resolve(),
        cards_dir=Path(args.cards_dir).resolve() if args.cards_dir else None,
        allowlist_path=Path(args.allowlist).resolve() if args.allowlist else None,
        secrets_path=Path(args.secrets).resolve() if args.secrets else None,
        embed_base_url=args.embed_url,
        rerank_base_url=args.rerank_url,
        allow_cloud_fallback=False,
    )
    servers = serve_portal(binds=binds, config=cfg)

    stop_event = threading.Event()

    def _handle_sig(_signum: int, _frame: Any) -> None:
        stop_event.set()
        for s in servers:
            threading.Thread(target=s.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)

    threads: list[threading.Thread] = []
    for srv in servers:
        h, p = srv.server_address[:2]
        sys.stderr.write(f"[portal] listening on http://{h}:{p} (private-only, cloud_fallback=false)\n")
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.5}, daemon=True)
        t.start()
        threads.append(t)
    sys.stderr.flush()

    try:
        while not stop_event.is_set():
            time.sleep(0.5)
    finally:
        for s in servers:
            s.shutdown()
            s.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

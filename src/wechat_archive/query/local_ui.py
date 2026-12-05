"""Loopback-only read-only UI for the active semantic Archive Version."""

from __future__ import annotations

from contextlib import closing
import json
import logging
import os
import secrets
import sqlite3
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Sequence
from urllib.parse import parse_qs, urlparse

from wechat_archive.analysis.real_artifact import RealDiscoveryError
from wechat_archive.config import ArchiveConfig
from wechat_archive.query.navigator import (
    NAVIGATION_QUERY_MODES,
    classified_conversations,
    prepare_live_query_cache,
    run_navigation_query,
)
from wechat_archive.query.identity_projection import (
    lookup_names,
    prepare_local_identity_cache,
    read_active_identity_projection,
    run_identity_query,
)
from wechat_archive.query.media_link_projection import (
    read_active_media_link_projection,
    resolve_media_object,
    run_media_link_query,
)
from wechat_archive.query.official_composite_archive import (
    official_media_query,
    prepare_official_media_context,
    resolve_official_media_bytes,
)
from wechat_archive.query.semantic_archive import (
    _read_summary,
    read_active_semantic_archive,
    run_semantic_query,
)

logger = logging.getLogger(__name__)

LOCAL_UI_QUERY_CACHE_RATE_LIMIT_BPS = 32 * 1024 * 1024


def perform_sync(
    config: ArchiveConfig | None,
    query_database_path: Path | None,
) -> list[dict[str, Any]]:
    """Execute synchronization with concurrency guard."""
    if config is None or query_database_path is None:
        return [{"status": "source_unavailable", "messages": 0}]
    from wechat_archive.capture.incremental_worker import (
        synchronize_available_sources,
    )

    return synchronize_available_sources(config, Path(query_database_path))


class ExclusiveThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = False
    daemon_threads = False

    def server_bind(self) -> None:
        if os.name == "nt":
            import socket

            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                self.socket.setsockopt(
                    socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1
                )
        super().server_bind()


HTML = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>微信个人档案 · Clean UI</title>
<style>
[hidden] { display: none !important; }
.filter-tabs { flex-wrap: wrap; gap: 6px; }
.filter-tab { flex: 1 0 28%; }
.category-controls { display:flex; gap:8px; align-items:center; flex-wrap:wrap; }
.category-controls select { max-width:150px; padding:7px; border:1px solid var(--line); border-radius:8px; }
.category-hint { font-size:12px; color:var(--muted); padding:8px 16px; line-height:1.6; }
.sidebar { min-width:320px; }
.chat-actions { flex-wrap:wrap; }
@media(max-width:800px) { .sidebar { min-width:230px; } .chat-window-header { flex-direction:column; align-items:flex-start; } }

:root {
  color-scheme: light;
  --ink: #14211a;
  --muted: #5e6f65;
  --line: #e2e8e4;
  --paper: #f7faf8;
  --card: #ffffff;
  --green: #1f5f46;
  --green-hover: #174a36;
  --green-pale: #e8f3ee;
  --green-tint: #f0f7f3;
  --warn: #8a5a18;
  --warnbg: #fff8e8;
  --shadow-sm: 0 1px 3px rgba(18,40,28,0.04);
  --shadow-md: 0 8px 24px rgba(18,40,28,0.07);
  --shadow-lg: 0 16px 36px rgba(18,40,28,0.12);
  --radius-sm: 6px;
  --radius-md: 10px;
  --radius-lg: 14px;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--paper);
  color: var(--ink);
  font: 14px/1.5 system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei UI", sans-serif;
  height: 100vh;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}
button, input, select { font: inherit; }
button { cursor: pointer; border: 0; background: transparent; }

/* 顶栏 Header */
.top-nav {
  height: 58px;
  background: #173f30;
  color: #fff;
  padding: 0 20px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  flex-shrink: 0;
  border-bottom: 1px solid rgba(255,255,255,0.08);
}
.brand-group {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 220px;
}
.brand-group h1 {
  font-size: 16px;
  font-weight: 650;
  margin: 0;
  letter-spacing: 0.3px;
}
.coverage-badge {
  font-size: 12px;
  color: #c4dcd0;
  background: rgba(255,255,255,0.1);
  padding: 3px 8px;
  border-radius: 999px;
  white-space: nowrap;
}
.global-search-bar {
  flex: 1;
  max-width: 540px;
  position: relative;
  display: flex;
  align-items: center;
}
.global-search-bar input {
  width: 100%;
  padding: 8px 36px 8px 36px;
  border-radius: 20px;
  border: 1px solid rgba(255,255,255,0.18);
  background: rgba(255,255,255,0.12);
  color: #fff;
  font-size: 13.5px;
  outline: none;
  transition: all 0.2s;
}
.global-search-bar input:focus {
  background: #fff;
  color: var(--ink);
  border-color: #fff;
  box-shadow: 0 0 0 3px rgba(255,255,255,0.25);
}
.global-search-bar input::placeholder { color: #b0ccbe; }
.global-search-bar .search-icon {
  position: absolute;
  left: 12px;
  color: #b0ccbe;
  pointer-events: none;
}
.global-search-bar .kbd-hint {
  position: absolute;
  right: 12px;
  background: rgba(255,255,255,0.2);
  color: #fff;
  font-size: 11px;
  padding: 2px 5px;
  border-radius: 4px;
  pointer-events: none;
}
.nav-views {
  display: flex;
  gap: 6px;
}
.view-btn {
  padding: 6px 13px;
  border-radius: 8px;
  color: #d1e5db;
  font-size: 13px;
  font-weight: 500;
  transition: all 0.15s;
}
.view-btn:hover { background: rgba(255,255,255,0.12); color: #fff; }
.view-btn.active { background: #fff; color: var(--green); font-weight: 650; }
.sync-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 5px 12px;
  border-radius: 8px;
  background: rgba(255,255,255,0.14);
  color: #fff;
  font-size: 13px;
  font-weight: 500;
  transition: all 0.15s;
  border: 1px solid rgba(255,255,255,0.22);
  margin-right: 6px;
}
.sync-btn:hover { background: rgba(255,255,255,0.24); border-color: rgba(255,255,255,0.4); }
.sync-btn.syncing { opacity: 0.7; pointer-events: none; }
.sync-btn.syncing .sync-icon { display: inline-block; animation: spin 0.8s linear infinite; }
@keyframes spin { 100% { transform: rotate(360deg); } }

/* 主工作区 Layout */
.app-shell {
  flex: 1;
  display: flex;
  overflow: hidden;
}

/* 左侧：会话目录侧边栏 */
.sidebar {
  width: 360px;
  background: var(--card);
  border-right: 1px solid var(--line);
  display: flex;
  flex-direction: column;
  flex-shrink: 0;
}
.sidebar-header {
  padding: 14px 16px 10px;
  border-bottom: 1px solid var(--line);
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.sidebar-title-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.sidebar-title-row h2 {
  font-size: 15px;
  margin: 0;
  font-weight: 650;
}
.sidebar-search-row {
  display: flex;
  gap: 6px;
}
.sidebar-search-row input {
  flex: 1;
  padding: 6px 10px;
  border: 1px solid var(--line);
  border-radius: var(--radius-sm);
  font-size: 13px;
}
.sidebar-search-row button {
  padding: 6px 10px;
  background: var(--green-pale);
  color: var(--green);
  border-radius: var(--radius-sm);
  font-weight: 600;
  font-size: 12px;
}
.filter-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
  background: var(--paper);
  padding: 3px;
  border-radius: 8px;
}
.filter-tab {
  flex: 0 0 auto;
  white-space: nowrap;
  padding: 7px 8px;
  text-align: center;
  font-size: 12px;
  border-radius: 6px;
  color: var(--muted);
  font-weight: 500;
}
.filter-tab.active {
  background: #fff;
  color: var(--green);
  font-weight: 650;
  box-shadow: var(--shadow-sm);
}
.sort-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 12px;
  color: var(--muted);
}
.sort-chips {
  display: flex;
  gap: 4px;
}
.sort-chip {
  padding: 2px 7px;
  border-radius: 4px;
  font-size: 11.5px;
  color: var(--muted);
}
.sort-chip.active {
  background: var(--green-pale);
  color: var(--green);
  font-weight: 600;
}

.conversations-list {
  flex: 1;
  overflow-y: auto;
  padding: 8px;
}
.conv-card {
  display: flex;
  align-items: center;
  gap: 12px;
  width: 100%;
  padding: 10px 12px;
  border-radius: var(--radius-md);
  margin-bottom: 4px;
  text-align: left;
  transition: background 0.15s;
}
.conv-card:hover { background: var(--paper); }
.conv-card.active { background: var(--green-pale); }
.conv-avatar {
  width: 38px;
  height: 38px;
  border-radius: 50%;
  background: #d8e5df;
  color: var(--green);
  display: flex;
  align-items: center;
  justify-content: center;
  font-weight: 700;
  font-size: 15px;
  flex-shrink: 0;
}
.conv-card.group .conv-avatar {
  background: #dbe4ee;
  color: #274b70;
  border-radius: 10px;
}
.conv-details {
  flex: 1;
  min-width: 0;
}
.conv-top-line {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  margin-bottom: 2px;
}
.conv-name {
  font-weight: 600;
  font-size: 13.5px;
  color: var(--ink);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.conv-time {
  font-size: 11px;
  color: var(--muted);
  flex-shrink: 0;
  margin-left: 6px;
}
.conv-bottom-line {
  display: flex;
  justify-content: space-between;
  align-items: center;
}
.conv-snippet {
  font-size: 12px;
  color: var(--muted);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.conv-badge {
  font-size: 11px;
  background: rgba(0,0,0,0.06);
  color: var(--muted);
  padding: 1px 6px;
  border-radius: 10px;
  flex-shrink: 0;
  margin-left: 6px;
}
.sidebar-footer {
  padding: 8px 16px;
  border-top: 1px solid var(--line);
  display: flex;
  align-items: center;
  justify-content: space-between;
  background: #fff;
  font-size: 12px;
}
.ghost-btn {
  padding: 5px 10px;
  border: 1px solid var(--line);
  border-radius: var(--radius-sm);
  background: #fff;
  color: var(--ink);
  font-size: 12px;
  cursor: pointer;
  transition: all 0.15s;
}
.ghost-btn:disabled { opacity: 0.4; cursor: default; }
.danger-btn {
  color: #c93b2b !important;
  border-color: #f0c2bd !important;
  background: #fdf5f4 !important;
}
.danger-btn:hover {
  background: #fbe6e3 !important;
  border-color: #c93b2b !important;
}
.warning-btn {
  color: #b86200 !important;
  border-color: #f7d8a8 !important;
  background: #fff9ee !important;
}
.warning-btn:hover {
  background: #fef0d4 !important;
}
.media-pill {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  background: var(--paper);
  border: 1px solid var(--line);
  color: var(--muted);
  font-size: 11.5px;
  padding: 3px 8px;
  border-radius: 6px;
  user-select: none;
}

/* 右侧主视窗 */
.main-stage {
  flex: 1;
  display: flex;
  flex-direction: column;
  min-width: 0;
  background: #fff;
  overflow: hidden;
}

/* 会话聊天视窗 */
.chat-window {
  flex: 1;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}
.chat-window-header {
  height: 58px;
  border-bottom: 1px solid var(--line);
  padding: 0 24px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-shrink: 0;
  background: #fff;
}
.chat-info h2 {
  font-size: 16px;
  font-weight: 650;
  margin: 0;
  display: flex;
  align-items: center;
  gap: 8px;
}
.chat-meta {
  font-size: 12px;
  color: var(--muted);
  margin-top: 2px;
}
.chat-actions {
  display: flex;
  gap: 10px;
  align-items: center;
}
.agent-copy-btn {
  background: linear-gradient(135deg, #1f5f46, #2a7c5b);
  color: #fff;
  font-size: 13px;
  font-weight: 600;
  padding: 8px 16px;
  border-radius: 8px;
  display: flex;
  align-items: center;
  gap: 7px;
  box-shadow: 0 2px 8px rgba(31,95,70,0.25);
  transition: all 0.15s;
}
.agent-copy-btn:hover {
  background: linear-gradient(135deg, #184c37, #216349);
  transform: translateY(-1px);
  box-shadow: 0 4px 12px rgba(31,95,70,0.35);
}
.agent-copy-btn:active { transform: translateY(0); }

.chat-stream {
  flex: 1;
  overflow-y: auto;
  padding: 18px clamp(16px, 4vw, 40px);
  display: flex;
  flex-direction: column;
  gap: 12px;
  background: #f5f5f5;
}
.chat-placeholder {
  margin: auto;
  text-align: center;
  color: var(--muted);
  font-size: 14px;
}

/* 时间居中分隔线 */
.msg-time-divider {
  display: flex;
  justify-content: center;
  margin: 14px 0 6px;
  width: 100%;
}
.msg-time-divider span {
  background: rgba(0, 0, 0, 0.06);
  color: #999999;
  font-size: 11.5px;
  padding: 2px 8px;
  border-radius: 4px;
  user-select: none;
  letter-spacing: 0.2px;
}

/* 消息行布局 (双向对齐) */
.msg-row {
  display: flex;
  gap: 10px;
  align-items: flex-start;
  position: relative;
  width: 100%;
}
.msg-row.msg-peer {
  flex-direction: row;
  justify-content: flex-start;
}
.msg-row.msg-self {
  flex-direction: row-reverse;
  justify-content: flex-start;
}

/* 头像 */
.msg-avatar {
  width: 36px;
  height: 36px;
  border-radius: 4px;
  flex-shrink: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 13.5px;
  font-weight: 600;
  color: #fff;
  user-select: none;
  box-shadow: 0 1px 2px rgba(0,0,0,0.1);
}

/* 消息气泡外包裹区 */
.msg-content-wrap {
  display: flex;
  flex-direction: column;
  max-width: 68%;
  min-width: 0;
  position: relative;
}
.msg-peer .msg-content-wrap {
  align-items: flex-start;
}
.msg-self .msg-content-wrap {
  align-items: flex-end;
}

.msg-sender-name {
  font-size: 11.5px;
  color: #888888;
  margin-bottom: 3px;
  padding-left: 2px;
  line-height: 1.2;
  max-width: 100%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.msg-bubble-row {
  display: flex;
  align-items: center;
  gap: 8px;
  position: relative;
}
.msg-self .msg-bubble-row {
  flex-direction: row-reverse;
}

/* 气泡本体与微信原生尖角 */
.msg-bubble {
  position: relative;
  padding: 9px 13px;
  font-size: 14px;
  line-height: 1.55;
  word-break: break-word;
  border-radius: 4px;
  white-space: pre-wrap;
  box-shadow: 0 1px 2px rgba(0,0,0,0.06);
}
.msg-peer .msg-bubble {
  background: #ffffff;
  border: 1px solid #e5e5e5;
  color: #191919;
}
.msg-peer .msg-bubble::before {
  content: "";
  position: absolute;
  top: 12px;
  left: -6px;
  width: 0;
  height: 0;
  border-top: 5px solid transparent;
  border-bottom: 5px solid transparent;
  border-right: 6px solid #e5e5e5;
}
.msg-peer .msg-bubble::after {
  content: "";
  position: absolute;
  top: 12px;
  left: -4.5px;
  width: 0;
  height: 0;
  border-top: 5px solid transparent;
  border-bottom: 5px solid transparent;
  border-right: 5px solid #ffffff;
}

.msg-self .msg-bubble {
  background: #95ec69;
  border: 1px solid #85d85c;
  color: #000000;
}
.msg-self .msg-bubble::before {
  content: "";
  position: absolute;
  top: 12px;
  right: -6px;
  width: 0;
  height: 0;
  border-top: 5px solid transparent;
  border-bottom: 5px solid transparent;
  border-left: 6px solid #85d85c;
}
.msg-self .msg-bubble::after {
  content: "";
  position: absolute;
  top: 12px;
  right: -4.5px;
  width: 0;
  height: 0;
  border-top: 5px solid transparent;
  border-bottom: 5px solid transparent;
  border-left: 5px solid #95ec69;
}

/* 图片气泡 */
.msg-bubble.image-bubble {
  padding: 0;
  background: transparent !important;
  border: none !important;
  box-shadow: none;
}
.msg-bubble.image-bubble::before,
.msg-bubble.image-bubble::after {
  display: none;
}
.msg-media-preview {
  display: block;
  max-width: 280px;
  max-height: 320px;
  border-radius: 4px;
  cursor: zoom-in;
  object-fit: cover;
  box-shadow: 0 1px 3px rgba(0,0,0,0.12);
  transition: transform 0.15s ease, opacity 0.15s;
}
.msg-media-preview:hover {
  opacity: 0.94;
  transform: scale(1.01);
}
.msg-lazy-placeholder {
  width: 140px;
  height: 96px;
  background: #e7ece9;
  border: 1px dashed #cad5cf;
  border-radius: 4px;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 4px;
  color: #586d63;
  cursor: pointer;
  user-select: none;
  transition: all 0.15s;
}
.msg-lazy-placeholder:hover {
  background: #dde5e0;
  border-color: #b0c2b8;
  color: #2b4538;
}
.msg-lazy-placeholder .ph-icon {
  font-size: 22px;
  line-height: 1;
}
.msg-lazy-placeholder .ph-text {
  font-size: 11.5px;
  font-weight: 500;
}
.msg-bubble-muted {
  color: #888;
  font-size: 13px;
  background: #ebebeb !important;
  border-color: #dedede !important;
}
.msg-inline-img-btn {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  background: #ffffff;
  border: 1px solid #e0e0e0;
  color: #555;
  padding: 6px 12px;
  border-radius: 4px;
  font-size: 13px;
  cursor: pointer;
  box-shadow: 0 1px 2px rgba(0,0,0,0.05);
}
.msg-inline-img-btn:hover {
  background: #f0f0f0;
}

/* 悬停操作按钮 */
.msg-hover-actions {
  display: none;
  align-items: center;
  gap: 4px;
  background: #ffffff;
  border: 1px solid #e0e0e0;
  border-radius: 4px;
  box-shadow: 0 2px 8px rgba(0,0,0,0.12);
  padding: 2px 4px;
  flex-shrink: 0;
  z-index: 5;
}
.msg-bubble-row:hover .msg-hover-actions {
  display: flex;
}
.msg-hover-btn {
  background: none;
  border: none;
  padding: 3px 6px;
  font-size: 11px;
  color: #666;
  border-radius: 3px;
  cursor: pointer;
}
.msg-hover-btn:hover {
  background: #f0f0f0;
  color: var(--green);
}

/* 档案总览 & 组合查找视图 */
.panel-view {
  flex: 1;
  overflow-y: auto;
  padding: 24px clamp(16px, 5vw, 60px);
}
.overview-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 14px;
  margin: 16px 0;
}
.stat-card {
  background: #fff;
  border: 1px solid var(--line);
  border-radius: var(--radius-md);
  padding: 16px;
  box-shadow: var(--shadow-sm);
}
.stat-card strong {
  display: block;
  font-size: 24px;
  font-weight: 700;
  color: var(--green);
  margin-bottom: 2px;
}
.stat-card span { font-size: 13px; color: var(--muted); }
.quick-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
  margin-top: 14px;
}
.quick-action-card {
  border: 1px solid var(--line);
  background: #fff;
  border-radius: var(--radius-md);
  padding: 14px;
  text-align: left;
  transition: all 0.15s;
}
.quick-action-card:hover {
  border-color: #a3c9b7;
  background: var(--green-tint);
}
.quick-action-card strong { display: block; font-size: 14px; margin-bottom: 4px; }
.quick-action-card span { font-size: 12px; color: var(--muted); }

.months-grid {
  display: grid;
  grid-template-columns: repeat(6, minmax(0, 1fr));
  gap: 8px;
  margin-top: 12px;
}
.month-btn {
  border: 1px solid var(--line);
  background: #fff;
  border-radius: 8px;
  padding: 10px;
  text-align: left;
}
.month-btn:hover { background: var(--green-pale); }
.month-btn strong { display: block; font-size: 13px; }
.month-btn small { color: var(--muted); font-size: 11px; }

/* 组合查找表单 */
.search-form-card {
  background: #fff;
  border: 1px solid var(--line);
  border-radius: var(--radius-lg);
  padding: 20px;
  box-shadow: var(--shadow-sm);
  margin-bottom: 20px;
}
.form-row {
  display: grid;
  grid-template-columns: 2fr 1fr 1fr auto;
  gap: 10px;
  margin-bottom: 12px;
}
.form-filters-row {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 10px;
}
.primary-btn {
  background: var(--green);
  color: #fff;
  font-weight: 600;
  padding: 9px 18px;
  border-radius: 8px;
}
.primary-btn:hover { background: var(--green-hover); }

/* 原生灯箱 Lightbox */
.lightbox-modal {
  position: fixed;
  inset: 0;
  z-index: 9999;
  background: rgba(12, 22, 17, 0.88);
  backdrop-filter: blur(12px);
  display: flex;
  flex-direction: column;
  user-select: none;
}
.lightbox-modal[hidden] { display: none !important; }
.lightbox-topbar {
  height: 52px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 20px;
  color: #fff;
  background: rgba(0,0,0,0.35);
  flex-shrink: 0;
}
.lightbox-title { font-size: 14px; font-weight: 600; }
.lightbox-controls { display: flex; gap: 8px; }
.lightbox-btn {
  padding: 6px 12px;
  background: rgba(255,255,255,0.15);
  color: #fff;
  border-radius: 6px;
  font-size: 13px;
  font-weight: 500;
}
.lightbox-btn:hover { background: rgba(255,255,255,0.25); }
.lightbox-btn.close-btn { background: #b83d3d; }
.lightbox-btn.close-btn:hover { background: #d44848; }

.lightbox-content {
  flex: 1;
  display: flex;
  align-items: center;
  justify-content: center;
  overflow: hidden;
  cursor: grab;
}
.lightbox-content:active { cursor: grabbing; }
.lightbox-content img {
  max-width: 90vw;
  max-height: 85vh;
  object-fit: contain;
  transition: transform 0.08s ease-out;
  box-shadow: 0 20px 60px rgba(0,0,0,0.6);
  border-radius: 4px;
}

/* Toast 提示 */
.toast-msg {
  position: fixed;
  bottom: 28px;
  left: 50%;
  transform: translateX(-50%) translateY(30px);
  background: #14281f;
  color: #fff;
  padding: 10px 22px;
  border-radius: 999px;
  font-size: 13.5px;
  font-weight: 500;
  box-shadow: var(--shadow-lg);
  pointer-events: none;
  opacity: 0;
  transition: all 0.22s cubic-bezier(0.16, 1, 0.3, 1);
  z-index: 10000;
  display: flex;
  align-items: center;
  gap: 8px;
}
.toast-msg.show {
  opacity: 1;
  transform: translateX(-50%) translateY(0);
}

.chip {
  background: var(--green-pale);
  color: var(--green);
  border-radius: 999px;
  padding: 3px 9px;
  font-size: 12px;
}
.active-filters { display: flex; gap: 6px; flex-wrap: wrap; margin-top: 10px; }
.media-box {
  padding: 16px;
  background: var(--green-tint);
  border-radius: var(--radius-md);
  margin: 12px 0;
}
.media-box strong { display: block; }
.anchor { background: #fbf7e8; border-radius: 8px; }
.muted { color: var(--muted); }
.error { color: #b53838; font-size: 13px; margin-top: 8px; }
.empty { color: var(--muted); padding: 50px 10px; text-align: center; }
</style>
</head>
<body>

<header class="top-nav">
  <div class="brand-group">
    <h1>微信个人档案</h1>
    <span class="coverage-badge" id="coverage">正在读取覆盖范围…</span>
  </div>

  <div class="global-search-bar">
    <span class="search-icon">🔍</span>
    <input id="global-search" type="text" placeholder="全局搜索联系人、群聊或聊天内容..." maxlength="256" />
    <span class="kbd-hint">/</span>
  </div>

  <span id="live-status" class="muted" style="color:#e0eee5;font-size:12px" role="status">实时状态待检查</span>
  <div class="nav-views">
    <button class="sync-btn" id="btn-sync-now" title="立即从微信检测并增量同步最新消息"><span class="sync-icon">🔄</span> 立即同步</button>
    <button class="view-btn active" id="btn-view-chat">会话视窗</button>
    <button class="view-btn" id="btn-view-overview">档案总览</button>
    <button class="view-btn" id="btn-view-filter">组合查找</button>
  </div>
</header>

<div class="app-shell">
  <!-- 左栏：会话目录 -->
  <aside class="sidebar">
    <div class="sidebar-header">
      <div class="sidebar-title-row">
        <h2>会话目录</h2>
        <span class="muted" id="conversation-total"></span>
      </div>
      <div class="sidebar-search-row">
        <input id="conversation-name-query" maxlength="80" placeholder="快速定位联系人/群名..." />
        <button id="conversation-name-search">定位</button>
      </div>
      <div class="filter-tabs">
        <button class="filter-tab active" data-conv-filter="focus">日常</button>
        <button class="filter-tab" data-conv-filter="all">全部</button>
        <button class="filter-tab" data-conv-filter="direct">单聊</button>
        <button class="filter-tab" data-conv-filter="group">群聊</button>
        <button class="filter-tab" data-conv-filter="official">公众号 / 订阅</button>
        <button class="filter-tab" data-conv-filter="promotion">广告 / 优惠群</button>
        <button class="filter-tab" data-conv-filter="service">系统服务</button>
        <button class="filter-tab" data-conv-filter="unknown">待分类</button>
        <button class="filter-tab" data-conv-filter="blocked">已隐藏</button>
      </div>
      <div class="category-hint" id="category-summary">日常视图收起订阅内容、广告候选和已隐藏会话；全部记录仍可查阅。</div>
      <details style="padding:8px 0"><summary>调整筛选规则</summary>
        <label style="display:block;margin:8px 0;font-size:12px">广告群候选关键词（逗号分隔）
          <input id="promotion-keywords" aria-label="广告群候选关键词" style="width:100%;box-sizing:border-box" maxlength="1500" /></label>
        <button id="save-filter-rules" class="ghost-btn">保存规则</button>
        <p class="category-hint">只按群名生成候选，不删除记录。重要会话可手动改回普通群聊。</p>
      </details>
      <div class="sort-row">
        <span>排序</span>
        <div class="sort-chips">
          <button class="sort-chip active" data-conversation-sort="recent">最近</button>
          <button class="sort-chip" data-conversation-sort="messages">最多</button>
          <button class="sort-chip" data-conversation-sort="oldest">最早</button>
        </div>
      </div>
    </div>

    <div class="conversations-list" id="conversations">
      <div class="empty">正在加载会话…</div>
    </div>

    <div class="sidebar-footer">
      <button class="ghost-btn" id="conversation-prev" disabled>上一页</button>
      <span class="muted" id="conversation-page">1 / 1</span>
      <button class="ghost-btn" id="conversation-next">下一页</button>
    </div>
  </aside>

  <!-- 右栏：主工作区 -->
  <main class="main-stage">
    <!-- 视图 1：会话聊天流主视窗 -->
    <section class="chat-window" id="chat-window">
      <div class="chat-window-header">
        <div class="chat-info">
          <h2 id="current-chat-title">请从左侧选择会话</h2>
          <div class="chat-meta" id="current-chat-meta">从左侧目录点击联系人或群聊即可开始浏览</div>
        </div>
        <div class="chat-actions">
          <button class="ghost-btn" id="load-older" disabled>更早消息</button>
          <button class="ghost-btn warning-btn" id="btn-toggle-ignore" style="display:none" title="从日常视图隐藏；可在已隐藏分类恢复">隐藏会话</button>
          <label class="category-controls">分类
            <select id="conversation-category" aria-label="会话分类">
              <option value="auto">自动判断</option><option value="direct">联系人</option>
              <option value="group">普通群聊</option><option value="official">公众号 / 订阅</option>
              <option value="promotion">广告 / 优惠群</option><option value="service">系统服务</option>
              <option value="unknown">待分类</option>
            </select></label>
          <button class="agent-copy-btn" id="btn-copy-agent" title="一键格式化为 Agent Markdown 并复制到剪贴板">
            <span>📋</span> 复制给 Agent
          </button>
        </div>
      </div>

      <div class="chat-stream" id="chat-stream">
        <div class="chat-placeholder">👈 点击左侧任意联系人或群聊，浏览对话与图片。</div>
      </div>
    </section>

    <!-- 视图 2：档案总览面板 -->
    <section class="panel-view" id="overview-panel" hidden>
      <h2>档案总览</h2>
      <div class="overview-grid" id="stats"><div class="muted">点击总览加载统计…</div></div>
      <div class="quick-grid" id="quick-grid"></div>
      <h3 style="margin-top:24px;margin-bottom:8px">按月份进入</h3>
      <div class="months-grid" id="months"><div class="muted">点击总览加载月份…</div></div>
    </section>

    <!-- 视图 3：高级组合查找面板 -->
    <section class="panel-view" id="filter-panel" hidden>
      <h2>高级组合查找</h2>
      <div class="search-form-card">
        <form id="search-form">
          <div class="form-row">
            <input id="q" maxlength="256" placeholder="关键词可以留空" />
            <input id="start-date" type="date" aria-label="开始日期" />
            <input id="end-date" type="date" aria-label="结束日期" />
            <div style="display:flex;gap:8px">
              <button class="primary-btn" type="submit">查找</button>
              <button class="ghost-btn" type="button" id="reset-filters">重置</button>
            </div>
          </div>
          <div class="form-filters-row">
            <select id="conversation-filter" aria-label="会话">
              <option value="">全部会话</option>
            </select>
            <select id="type-filter" aria-label="消息类型">
              <option value="">全部类型</option>
              <option value="text">文字</option>
              <option value="resource_metadata_reference">媒体资源记录</option>
              <option value="structured_content">结构化内容</option>
              <option value="unknown">暂未解释</option>
              <option value="direct_binary_reference">直接二进制引用</option>
            </select>
            <select id="media-filter" aria-label="媒体状态">
              <option value="">全部媒体状态</option>
              <option value="with_resource">有媒体资源记录</option>
              <option value="without_resource">无媒体资源记录</option>
            </select>
            <select id="body-filter" aria-label="正文状态">
              <option value="">全部正文状态</option>
              <option value="nonempty">有可显示正文</option>
              <option value="empty">无可显示正文</option>
            </select>
          </div>
          <div class="active-filters" id="active-filters"></div>
          <div class="muted" style="font-size:12px;margin-top:10px">一至二字搜索需要同时限定一个会话，或选择不超过一年的日期范围。</div>
          <div class="error" id="error"></div>
        </form>
      </div>

      <div id="results-container">
        <div class="sidebar-title-row" style="margin-bottom:12px">
          <h3 id="result-title" style="margin:0">查找结果</h3>
          <div class="sidebar-footer" id="result-pager" hidden style="border:0;padding:0">
            <button class="ghost-btn" id="result-prev">上一页</button>
            <span class="muted" id="result-page"></span>
            <button class="ghost-btn" id="result-next">下一页</button>
          </div>
        </div>
        <div id="result-body"></div>
      </div>
    </section>
  </main>
</div>

<!-- 平滑灯箱 (Lightbox) -->
<div class="lightbox-modal" id="lightbox" hidden>
  <div class="lightbox-topbar">
    <div class="lightbox-title" id="lightbox-title">图片查看</div>
    <div class="lightbox-controls">
      <button class="lightbox-btn" id="lb-zoom-in">放大 +</button>
      <button class="lightbox-btn" id="lb-zoom-out">缩小 -</button>
      <button class="lightbox-btn" id="lb-zoom-reset">1:1</button>
      <a class="lightbox-btn" id="lb-download" download="image" target="_blank">下载原图</a>
      <button class="lightbox-btn close-btn" id="lb-close">关闭 ✕</button>
    </div>
  </div>
  <div class="lightbox-content" id="lightbox-content">
    <img id="lightbox-img" src="" alt="原图预览" />
  </div>
</div>

<!-- Toast 通知 -->
<div class="toast-msg" id="toast"></div>

<script>
const state = {
  conversationOffset: 0,
  conversationLimit: 50,
  conversationSort: 'recent',
  conversationFilter: 'focus',
  conversationTotal: 0,
  conversationNames: new Map(),
  currentConversationId: null,
  currentConversationName: null,
  currentConversationUsername: null,
  currentMessages: [],
  officialAccounts: new Set(),
  ignorePolicy: {
    ignore_all_official: false,
    ignored_conversation_ids: [],
    ignored_keywords: []
  },
  lastRows: [],
  lastParams: null,
  lastTotal: 0,
  resultOffset: 0,
  resultLimit: 50
};

const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
}[c]));
const count = v => Number(v || 0).toLocaleString('zh-CN');
const when = v => v ? new Date(Number(v) * 1000).toLocaleString('zh-CN') : '时间未知';
const day = v => v ? new Date(Number(v) * 1000).toLocaleDateString('zh-CN') : '未知';

function shortRef(value) {
  const text = String(value || '').replace(/@chatroom$/, '');
  return text.slice(-6) || '未知';
}

function formatChatTime(unix) {
  if (!unix) return '';
  const d = new Date(Number(unix) * 1000);
  const now = new Date();
  const isToday = d.toDateString() === now.toDateString();
  const isSameYear = d.getFullYear() === now.getFullYear();
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  if (isToday) return `${hh}:${mm}`;
  const m = d.getMonth() + 1;
  const day = d.getDate();
  if (isSameYear) return `${m}月${day}日 ${hh}:${mm}`;
  return `${d.getFullYear()}年${m}月${day}日 ${hh}:${mm}`;
}

const AVATAR_COLORS = [
  '#4a90e2', '#2a7c5b', '#f5a623', '#7ed321', '#9013fe',
  '#2e8b57', '#e67e22', '#16a085', '#34495e', '#d35400',
  '#1abc9c', '#8e44ad', '#2980b9', '#27ae60', '#c0392b'
];

function getAvatarBg(name) {
  const str = String(name || '');
  let hash = 0;
  for (let i = 0; i < str.length; i++) hash = (hash * 31 + str.charCodeAt(i)) >>> 0;
  return AVATAR_COLORS[hash % AVATAR_COLORS.length];
}

function getAvatarChar(name) {
  const text = String(name || '').trim();
  if (!text) return '?';
  return text.slice(0, 1).toUpperCase();
}

function isOfficialAccount(cid, username) {
  const c = String(cid || '').toLowerCase();
  const u = String(username || '').toLowerCase();
  if (c.startsWith('gh_') || u.startsWith('gh_') || c.includes('@app') || u.includes('@app')) return true;
  if (state.officialAccounts && (state.officialAccounts.has(c) || state.officialAccounts.has(u))) return true;
  const known = ['weixin', 'fmessage', 'medianote', 'floatbottle', 'qmessage', 'qqmail', 'filehelper', 'newsapp', 'tmessage', 'qqfriend', 'mphelper', 'notifymessage', 'caixinwang', 'cmb4008205555', 'youyiku811016', 'bjcyjoycity', 'jinsuiqqcard', 'mcdonalds888', 'qqwanggou001', 'weixinguanhaozhushou'];
  return known.includes(c) || known.includes(u);
}

function isGroupConversation(cid, username) {
  if (isOfficialAccount(cid, username)) return false;
  const c = String(cid || '');
  const u = String(username || '');
  return c.endsWith('@chatroom') || u.endsWith('@chatroom');
}

function isSelfMessage(r, convUsername) {
  // Only an explicit parser identity can label a message as mine.
  return r.is_self === true;
}

function isConversationIgnored(cid, username, displayName) {
  if (!state.ignorePolicy) return false;
  if ((state.ignorePolicy.ignored_conversation_ids || []).includes(cid)) return true;
  if (state.ignorePolicy.ignore_all_official && isOfficialAccount(cid, username)) return true;
  if ((state.ignorePolicy.ignored_keywords || []).length > 0) {
    const target = `${displayName || ''} ${username || ''}`.toLowerCase();
    for (const kw of state.ignorePolicy.ignored_keywords) {
      if (kw && target.includes(kw.toLowerCase())) return true;
    }
  }
  return false;
}

function conversationKind(cid, username) {
  if (isOfficialAccount(cid, username)) return '公众号';
  if (isGroupConversation(cid, username)) return '群聊';
  return '单聊';
}

function conversationLabel(username, id, displayName = null) {
  return displayName || `${conversationKind(id, username)} · ${shortRef(username || id)}`;
}

function typeLabel(value) {
  return ({
    text: '文字',
    resource_metadata_reference: '媒体资源记录',
    structured_content: '结构化内容',
    unknown: '暂未解释',
    direct_binary_reference: '直接二进制引用'
  })[value] || `类型 ${value ?? '未知'}`;
}

async function api(params) {
  const mutations = new Set(['sync_now', 'toggle_ignore_conversation', 'set_ignore_policy', 'set_category']);
  const response = mutations.has(params.mode)
    ? await fetch('/api', {method:'POST', headers:{'Content-Type':'application/json', 'X-Archive-Token': '__REQUEST_TOKEN__'}, body:JSON.stringify(params)})
    : await fetch('/api?' + new URLSearchParams(params));
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || 'query_failed');
  return payload;
}

function showToast(text) {
  const toast = $('#toast');
  toast.textContent = text;
  toast.classList.add('show');
  setTimeout(() => toast.classList.remove('show'), 2600);
}

function switchView(viewName) {
  $('#chat-window').hidden = viewName !== 'chat';
  $('#overview-panel').hidden = viewName !== 'overview';
  $('#filter-panel').hidden = viewName !== 'filter';
  $('#btn-view-chat').classList.toggle('active', viewName === 'chat');
  $('#btn-view-overview').classList.toggle('active', viewName === 'overview');
  $('#btn-view-filter').classList.toggle('active', viewName === 'filter');
}

let overviewLoaded = false;
async function loadOverview() {
  if (overviewLoaded) return;
  try {
    $('#coverage').textContent = '正在读取总览…';
    const overview = await api({ mode: 'overview' });
    renderOverview(overview);
    const calendar = await api({ mode: 'calendar' });
    renderMonths(calendar.results);
    overviewLoaded = true;
  } catch (err) {
    console.error('Overview error:', err);
    $('#coverage').textContent = '档案就绪';
  }
}

$('#btn-view-chat').onclick = () => switchView('chat');
$('#btn-view-overview').onclick = () => {
  switchView('overview');
  loadOverview();
};
$('#btn-view-filter').onclick = () => switchView('filter');

const syncBtn = $('#btn-sync-now');
if (syncBtn) {
  syncBtn.onclick = async () => {
    syncBtn.classList.add('syncing');
    syncBtn.innerHTML = '<span class="sync-icon">🔄</span> 同步中…';
    try {
      const res = await api({ mode: 'sync_now' });
      const added = res.results ? res.results.reduce((acc, r) => acc + (r.messages || 0), 0) : 0;
      const complete = res.results?.length && res.results.every(r => r.status === 'completed');
      showToast(complete ? `本次检测完成，新增 ${count(added)} 条；实时预览已更新` : '同步未完整完成，当前结果可能缺少最新消息。请查看档案状态。');
      await loadConversations();
      if (overviewLoaded) {
        try {
          const overview = await api({ mode: 'overview' });
          renderOverview(overview);
        } catch (_e) {}
      }
      if (state.currentConversationId) {
        await openConversationChat(state.currentConversationId, state.currentConversationName);
      }
    } catch (err) {
      showToast(`同步失败: ${err.message}`);
    } finally {
      syncBtn.classList.remove('syncing');
      syncBtn.innerHTML = '<span class="sync-icon">🔄</span> 立即同步';
    }
  };
}

// 渲染会话列表
function renderConversationCards(rows) {
  const container = $('#conversations');
  if (!rows.length) {
    container.innerHTML = '<div class="empty">暂无匹配会话。</div>';
    return;
  }
  container.innerHTML = rows.map(row => {
    const isGroup = isGroupConversation(row.conversation_id, row.username);
    const isIgnored = row.hidden;
    const kind = (row.category_label || '待分类') + (row.category_candidate ? ' · 候选' : '');
    const label = conversationLabel(row.username, row.conversation_id, row.display_name);
    const initial = (Array.from(label.trim())[0] || '会').toUpperCase();
    const isActive = row.conversation_id === state.currentConversationId;
    const ignoredBadge = isIgnored ? '<span style="background:#fee2e2;color:#991b1b;padding:1px 5px;border-radius:4px;font-size:10.5px;margin-right:4px">已隐藏</span>' : '';

    return `
      <button class="conv-card ${isGroup ? 'group' : ''} ${isActive ? 'active' : ''}" data-id="${esc(row.conversation_id)}" data-name="${esc(label)}" data-username="${esc(row.username || '')}" title="${esc(row.category_reason || '')}">
        <div class="conv-avatar">${esc(initial)}</div>
        <div class="conv-details">
          <div class="conv-top-line">
            <span class="conv-name">${esc(label)}</span>
            <span class="conv-time">${when(row.last_timestamp_unix).split(' ')[0]}</span>
          </div>
          <div class="conv-bottom-line">
            <span class="conv-snippet">${ignoredBadge}${kind}</span>
            <span class="conv-badge">${count(row.message_count)} 条</span>
          </div>
        </div>
      </button>
    `;
  }).join('');

  container.querySelectorAll('.conv-card').forEach(card => {
    card.onclick = () => {
      container.querySelectorAll('.conv-card').forEach(c => c.classList.remove('active'));
      card.classList.add('active');
      openConversationChat(card.dataset.id, card.dataset.name, card.dataset.username);
    };
  });
}

async function loadConversations() {
  const data = await api({
    mode: 'navigator_conversations',
    defer_business_scan: true,
    sort: state.conversationSort,
    filter: state.conversationFilter,
    offset: state.conversationOffset,
    limit: state.conversationLimit,
    q: $('#conversation-name-query').value.trim()
  });
  state.conversationTotal = data.total_count;
  if (data.counts) {
    document.querySelectorAll('[data-conv-filter]').forEach(btn => {
      if (!btn.dataset.label) btn.dataset.label = btn.textContent;
      btn.textContent = `${btn.dataset.label} ${count(data.counts[btn.dataset.convFilter] || 0)}`;
    });
    $('#category-summary').textContent = `当前 ${count(data.total_count)} 个 · 全部 ${count(data.counts.all)} 个。广告群为名称规则候选，可在会话中改类；隐藏不影响采集。`;
  }
  data.results.forEach(row => {
    state.conversationNames.set(row.conversation_id, {
      username: row.username || null,
      displayName: row.display_name || null
    });
  });

  $('#conversation-total').textContent = `${count(data.total_count)} 个`;
  $('#conversation-page').textContent = `${Math.floor(state.conversationOffset / state.conversationLimit) + 1} / ${Math.max(1, Math.ceil(data.total_count / state.conversationLimit))}`;
  $('#conversation-prev').disabled = state.conversationOffset === 0;
  $('#conversation-next').disabled = !data.has_more;

  renderConversationCards(data.results);
  updateConversationOptions(data.results);
}

function updateChatHeaderActions(convId) {
  const btnToggle = $('#btn-toggle-ignore');
  const categorySelect = $('#conversation-category');
  if (!convId) {
    btnToggle.style.display = 'none';
    categorySelect.disabled = true;
    return;
  }
  btnToggle.style.display = 'inline-flex';
  categorySelect.disabled = false;
  categorySelect.value = state.ignorePolicy?.category_overrides?.[convId] || 'auto';

  const isIgnored = (state.ignorePolicy?.ignored_conversation_ids || []).includes(convId);
  if (isIgnored) {
    btnToggle.innerHTML = '恢复显示';
    btnToggle.classList.remove('warning-btn');
    btnToggle.title = '恢复日常视图显示';
  } else {
    btnToggle.innerHTML = '隐藏会话';
    btnToggle.classList.add('warning-btn');
    btnToggle.title = '从日常视图隐藏，仍继续采集并可在已隐藏中恢复';
  }
}

// 打开会话主视窗并加载消息流
async function openConversationChat(convId, convName, convUsername = '') {
  state.currentConversationId = convId;
  state.currentConversationName = convName;
  const meta = state.conversationNames.get(convId);
  state.currentConversationUsername = convUsername || (meta && meta.username) || '';
  switchView('chat');
  updateChatHeaderActions(convId);

  $('#current-chat-title').textContent = convName;
  $('#current-chat-meta').textContent = `会话 ID: ${convId} · 正在加载消息…`;
  $('#chat-stream').innerHTML = '<div class="chat-placeholder">正在加载对话流…</div>';

  try {
    const data = await api({
      mode: 'browse',
      conversation_id: convId,
      limit: 50,
      offset: 0,
      sort: 'newest'
    });

    // 按时间正序排列展示
    const rows = [...data.results].reverse();
    state.currentMessages = rows;
    $('#load-older').disabled = !data.has_more;

    $('#current-chat-meta').textContent = `共 ${count(data.total_count)} 条 · 当前显示最近 ${rows.length} 条 · 历史档案与实时预览`;
    renderChatMessages(rows);
  } catch (err) {
    $('#chat-stream').innerHTML = `<div class="empty">加载会话消息失败: ${esc(err.message)}</div>`;
  }
}

$('#load-older').onclick = async () => {
  const first = state.currentMessages[0];
  if (!first) return;
  const button = $('#load-older');
  button.disabled = true;
  try {
    const data = await api({mode:'context', message_id:first.snapshot_local_message_id, before:50, after:0});
    const known = new Set(state.currentMessages.map(m => m.snapshot_local_message_id));
    const older = data.results.filter(m => !known.has(m.snapshot_local_message_id));
    const stream = $('#chat-stream');
    const previousHeight = stream.scrollHeight;
    state.currentMessages = [...older, ...state.currentMessages];
    renderChatMessages(state.currentMessages);
    stream.scrollTop = stream.scrollHeight - previousHeight;
    button.disabled = older.length < 50 || state.currentMessages.length >= 500;
    $('#current-chat-meta').textContent = `当前已加载 ${count(state.currentMessages.length)} 条 · 复制将包含这些消息`;
    if (!older.length) showToast('已到最早记录');
  } catch (err) { showToast('读取失败: ' + err.message); button.disabled = false; }
};

function loadSingleLazyImage(phEl) {
  const img = phEl.nextElementSibling;
  if (img && img.dataset.src) {
    const textEl = phEl.querySelector('.ph-text');
    if (textEl) textEl.textContent = '正在加载…';
    img.src = img.dataset.src;
    img.removeAttribute('data-src');
  }
}

function initLazyImages() {
  const stream = document.getElementById('chat-stream');
  if (!stream) return;
  const lazyImages = stream.querySelectorAll('img.msg-lazy-image[data-src]');
  if (!lazyImages.length) return;

  if (!('IntersectionObserver' in window)) {
    const toLoad = Array.from(lazyImages).slice(-3);
    toLoad.forEach(img => {
      img.src = img.dataset.src;
      img.removeAttribute('data-src');
    });
    return;
  }

  const observer = new IntersectionObserver((entries, obs) => {
    entries.forEach(entry => {
      if (entry.isIntersecting) {
        const img = entry.target;
        if (img.dataset.src) {
          img.src = img.dataset.src;
          img.removeAttribute('data-src');
        }
        obs.unobserve(img);
      }
    });
  }, { root: stream, rootMargin: '100px' });

  lazyImages.forEach(img => observer.observe(img));
}

// 渲染微信风聊天气泡与内联图片
function renderChatMessages(rows) {
  const stream = $('#chat-stream');
  if (!rows.length) {
    stream.innerHTML = '<div class="empty">该会话暂无消息记录。</div>';
    return;
  }

  const isGroup = isGroupConversation(state.currentConversationId, state.currentConversationUsername);
  let lastTime = 0;
  const parts = [];

  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    const sentAt = Number(r.sent_at_unix || 0);

    // 检查时间间隔 > 5 分钟 (300 秒) 或首条消息，插入居中时间分隔条
    if (sentAt && (i === 0 || sentAt - lastTime >= 300)) {
      parts.push(`<div class="msg-time-divider"><span>${esc(formatChatTime(sentAt))}</span></div>`);
      lastTime = sentAt;
    }

    const isSelf = isSelfMessage(r, state.currentConversationUsername);
    const sender = isSelf ? '我' : (r.sender_display_name || r.sender_username || '发送者未解析');
    const body = (r.body || '').trim();
    const hasMedia = Number(r.direct_cas_ref_count || 0) > 0 || Number(r.resource_match_count || 0) > 0 || r.local_type === 3;

    let mediaUrl = r.media_url || '';

    let bubbleHtml = '';
    if (mediaUrl) {
      bubbleHtml = `
        <div class="msg-bubble image-bubble">
          <div class="msg-lazy-placeholder" onclick="loadSingleLazyImage(this)">
            <span class="ph-icon">🖼️</span>
            <span class="ph-text">图片 (点击查看)</span>
          </div>
          <img class="msg-media-preview msg-lazy-image" data-src="${esc(mediaUrl)}" alt="聊天图片" style="display:none;" onload="this.style.display='block'; if(this.previousElementSibling) this.previousElementSibling.remove();" onerror="if(this.previousElementSibling) this.previousElementSibling.outerHTML='<span class=\\'media-pill\\'>📷 [图片已离线归档]</span>'; this.remove();" onclick="openLightbox('${esc(mediaUrl)}', '${esc(sender)} 的图片')" />
        </div>
      `;
    } else if (hasMedia) {
      bubbleHtml = `
        <div class="msg-bubble image-bubble">
          <div class="media-container-async" data-msgid="${esc(r.snapshot_local_message_id)}">
            <button class="msg-inline-img-btn" onclick="fetchAndDisplayMedia('${esc(r.snapshot_local_message_id)}', this)">📷 查看图片</button>
          </div>
        </div>
      `;
    } else if (body) {
      bubbleHtml = `<div class="msg-bubble">${esc(body)}</div>`;
    } else {
      bubbleHtml = `<div class="msg-bubble msg-bubble-muted">[${esc(typeLabel(r.type_label))}]</div>`;
    }

    // 群聊且非自己发出时，显示群友昵称
    const senderHeader = (!isSelf && isGroup) ? `<div class="msg-sender-name">${esc(sender)}</div>` : '';
    const avatarBg = isSelf ? '#07c160' : getAvatarBg(sender);
    const avatarChar = isSelf ? '我' : getAvatarChar(sender);

    parts.push(`
      <div class="msg-row ${isSelf ? 'msg-self' : 'msg-peer'}" id="msg-${esc(r.snapshot_local_message_id)}">
        <div class="msg-avatar" style="background-color: ${avatarBg};" title="${esc(sender)}">${esc(avatarChar)}</div>
        <div class="msg-content-wrap">
          ${senderHeader}
          <div class="msg-bubble-row">
            ${bubbleHtml}
            <div class="msg-hover-actions">
              <button class="msg-hover-btn" onclick="openContext('${esc(r.snapshot_local_message_id)}')">前后文</button>
              <button class="msg-hover-btn" onclick="openMedia('${esc(r.snapshot_local_message_id)}')">详情</button>
            </div>
          </div>
        </div>
      </div>
    `);
  }

  stream.innerHTML = parts.join('');
  stream.scrollTop = stream.scrollHeight;
  initLazyImages();
}

// 异步拉取媒体并直接内联展示
async function fetchAndDisplayMedia(msgId, triggerBtn) {
  const container = triggerBtn.parentElement;
  triggerBtn.textContent = '正在解码…';
  try {
    const data = await api({ mode: 'media_link', message_id: msgId });
    const decoded = (data.results || []).find(r => r.media_url);
    if (decoded && decoded.media_url) {
      container.innerHTML = `
        <img class="msg-media-preview" src="${esc(decoded.media_url)}" alt="聊天图片" loading="lazy" onclick="openLightbox('${esc(decoded.media_url)}', '聊天图片')" />
      `;
    } else {
      container.innerHTML = `<span class="media-pill muted">📷 [图片媒体已存档]</span>`;
    }
  } catch (err) {
    container.innerHTML = `<span class="media-pill muted">📷 [图片预览不可用]</span>`;
  }
}

// 隐藏/取消隐藏当前会话
$('#btn-toggle-ignore').onclick = async () => {
  if (!state.currentConversationId) return;
  const convId = state.currentConversationId;
  try {
    const res = await api({ mode: 'toggle_ignore_conversation', conversation_id: convId });
    state.ignorePolicy = res.policy;
    showToast(res.is_ignored ? '已隐藏，仍继续采集，可随时恢复' : '已恢复显示');
    updateChatHeaderActions(convId);
    await loadConversations();
  } catch (err) {
    showToast('操作失败: ' + err.message);
  }
};

$('#save-filter-rules').onclick = async () => {
  try {
    const result = await api({mode:'set_ignore_policy', promotion_keywords:$('#promotion-keywords').value});
    state.ignorePolicy = result;
    await loadConversations();
    showToast('筛选规则已更新');
  } catch (err) { showToast(err.message); }
};

$('#conversation-category').onchange = async (event) => {
  if (!state.currentConversationId) return;
  try {
    const result = await api({mode:'set_category', conversation_id:state.currentConversationId, category:event.target.value});
    state.ignorePolicy = result.policy;
    await loadConversations();
    showToast('分类已更新；选择“自动判断”可撤销');
  } catch (err) { showToast('分类保存失败: ' + err.message); }
};

// 人机协同按钮：[ 复制给 Agent 📋 ]
$('#btn-copy-agent').onclick = async () => {
  if (!state.currentConversationId) {
    showToast('请先选择一个会话');
    return;
  }
  const btn = $('#btn-copy-agent');
  const origText = btn.innerHTML;
  btn.innerHTML = '<span>⏳</span> 正在生成…';

  try {
    // 优先调用后端 agent_context 接口获取标准化 Prompt
    const res = await api({
      mode: 'agent_context',
      target: state.currentConversationId,
      limit: Math.max(1, state.currentMessages.length),
      message_ids: JSON.stringify(state.currentMessages.map(m => m.snapshot_local_message_id)),
      resolve_images: true
    });

    if (res.markdown) {
      await navigator.clipboard.writeText(res.markdown);
      showToast(`已复制给 Agent (${res.messages?.length || 0} 条消息) 📋`);
    } else {
      throw new Error('No markdown');
    }
  } catch (e) {
    // 降级使用当前视窗内可见消息拼接
    let mdLines = [`# 与${state.currentConversationName || '会话'}的对话`];
    state.currentMessages.forEach(m => {
      const timeStr = when(m.sent_at_unix);
      const sender = m.sender_display_name || m.sender_username || '未知';
      const body = (m.body || '').trim();
      if (body) {
        mdLines.push(`
**[${timeStr}] ${sender}:**
${body}`);
      }
    });
    const fallbackMd = mdLines.join('\\n');
    await navigator.clipboard.writeText(fallbackMd);
    showToast(`已复制当前会话 (${state.currentMessages.length} 条消息) 📋`);
  } finally {
    btn.innerHTML = origText;
  }
};

// 全局搜索快捷键
window.addEventListener('keydown', e => {
  if (e.key === '/' && document.activeElement !== $('#global-search') && document.activeElement.tagName !== 'INPUT') {
    e.preventDefault();
    $('#global-search').focus();
    $('#global-search').select();
  }
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    $('#global-search').focus();
    $('#global-search').select();
  }
  if (e.key === 'Escape' && !$('#lightbox').hidden) {
    closeLightbox();
  }
});

// 全局搜索回车
$('#global-search').onkeydown = e => {
  if (e.key === 'Enter') {
    const val = $('#global-search').value.trim();
    if (!val) return;
    switchView('filter');
    $('#q').value = val;
    runBrowse(0);
  }
};

// 侧边栏名称定位
$('#conversation-name-search').onclick = async () => {
  state.conversationOffset = 0;
  try { await loadConversations(); } catch (err) { showToast(err.message); }
};
$('#conversation-name-query').onkeydown = event => {
  if (event.key === 'Enter') $('#conversation-name-search').click();
};

// 过滤 Tab 切换
document.querySelectorAll('.filter-tab').forEach(tab => {
  tab.onclick = () => {
    document.querySelectorAll('.filter-tab').forEach(t => t.classList.remove('active'));
    tab.classList.add('active');
    state.conversationFilter = tab.dataset.convFilter;
    state.conversationOffset = 0;
    loadConversations();
  };
});

// 排序 Chip 切换
document.querySelectorAll('.sort-chip').forEach(chip => {
  chip.onclick = () => {
    document.querySelectorAll('.sort-chip').forEach(c => c.classList.remove('active'));
    chip.classList.add('active');
    state.conversationSort = chip.dataset.conversationSort;
    state.conversationOffset = 0;
    loadConversations();
  };
});

// 会话翻页
$('#conversation-prev').onclick = () => {
  state.conversationOffset = Math.max(0, state.conversationOffset - state.conversationLimit);
  loadConversations();
};
$('#conversation-next').onclick = () => {
  state.conversationOffset += state.conversationLimit;
  loadConversations();
};

// 原生灯箱 Lightbox 控制
let lbScale = 1;
function openLightbox(url, title = '图片查看') {
  const lb = $('#lightbox');
  const img = $('#lightbox-img');
  $('#lightbox-title').textContent = title;
  $('#lb-download').href = url;
  img.src = url;
  lbScale = 1;
  img.style.transform = `scale(${lbScale})`;
  lb.hidden = false;
}

function closeLightbox() {
  $('#lightbox').hidden = true;
  $('#lightbox-img').src = '';
}

$('#lb-close').onclick = closeLightbox;
$('#lb-zoom-in').onclick = () => { lbScale = Math.min(5, lbScale + 0.25); $('#lightbox-img').style.transform = `scale(${lbScale})`; };
$('#lb-zoom-out').onclick = () => { lbScale = Math.max(0.2, lbScale - 0.25); $('#lightbox-img').style.transform = `scale(${lbScale})`; };
$('#lb-zoom-reset').onclick = () => { lbScale = 1; $('#lightbox-img').style.transform = `scale(${lbScale})`; };

$('#lightbox-content').onwheel = e => {
  e.preventDefault();
  if (e.deltaY < 0) lbScale = Math.min(5, lbScale + 0.15);
  else lbScale = Math.max(0.2, lbScale - 0.15);
  $('#lightbox-img').style.transform = `scale(${lbScale})`;
};

// 保持既有高级筛选与测试兼容能力
function updateConversationOptions(rows) {
  const select = $('#conversation-filter');
  const selected = select.value;
  select.innerHTML = '<option value="">全部会话</option>' + rows.map(row =>
    `<option value="${esc(row.conversation_id)}">${esc(conversationLabel(row.username, row.conversation_id, row.display_name))}</option>`
  ).join('');
  if (selected && ![...select.options].some(o => o.value === selected)) {
    const opt = document.createElement('option');
    opt.value = selected;
    const known = state.conversationNames.get(selected) || {};
    opt.textContent = conversationLabel(known.username, selected, known.displayName);
    select.append(opt);
  }
  if (selected) select.value = selected;
}

function dateEpoch(value) {
  return value ? Math.floor(Date.parse(value + 'T00:00:00+08:00') / 1000) : null;
}

function browseParams(offset = 0) {
  const params = { mode: 'browse', limit: state.resultLimit, offset };
  const q = $('#q').value.trim();
  const conv = $('#conversation-filter').value;
  const start = dateEpoch($('#start-date').value);
  const end = dateEpoch($('#end-date').value);
  const type = $('#type-filter').value;
  const media = $('#media-filter').value;
  const body = $('#body-filter').value;
  if (q) params.query_text = q;
  if (conv) params.conversation_id = conv;
  if (start) params.start_at = start;
  if (end) params.end_at = end + 86400;
  if (type) params.type_label = type;
  if (media) params.media_state = media;
  if (body) params.body_state = body;
  return params;
}

function renderFilterChips(params) {
  const labels = [];
  if (params.query_text) labels.push(`关键词: ${params.query_text}`);
  if (params.conversation_id) {
    const known = state.conversationNames.get(params.conversation_id) || {};
    labels.push(conversationLabel(known.username, params.conversation_id, known.displayName));
  }
  if (params.start_at) labels.push(`从 ${day(params.start_at)}`);
  if (params.end_at) labels.push(`到 ${day(params.end_at - 1)}`);
  if (params.type_label) labels.push(typeLabel(params.type_label));
  if (params.media_state) labels.push(params.media_state === 'with_resource' ? '有媒体资源记录' : '无媒体资源记录');
  if (params.body_state) labels.push(params.body_state === 'nonempty' ? '有正文' : '无正文');
  $('#active-filters').innerHTML = labels.map(l => `<span class="chip">${esc(l)}</span>`).join('');
}

function renderMessages(rows, anchor = null) {
  if (!rows.length) return '<div class="empty">没有找到符合条件的消息。</div>';
  return rows.map(row => {
    const known = state.conversationNames.get(row.conversation_id) || {};
    const username = row.conversation_username ?? known.username;
    const conversationName = row.conversation_display_name ?? known.displayName;
    const media = Number(row.direct_cas_ref_count || 0) + Number(row.resource_match_count || 0);
    return `
      <article class="msg-row ${row.snapshot_local_message_id === anchor ? 'anchor' : ''}" style="margin-bottom:12px">
        <div class="msg-header">
          <span class="msg-sender">${esc(conversationLabel(username, row.conversation_id, conversationName))}</span>
          <span class="msg-time">${esc(when(row.sent_at_unix))}</span>
          <span class="conv-badge">${esc(typeLabel(row.type_label))}</span>
        </div>
        <div class="msg-bubble">${esc(row.body || '[无可显示正文]')}</div>
        <div class="msg-actions">
          <button class="msg-action-btn" onclick="openContext('${esc(row.snapshot_local_message_id)}')">查看前后文</button>
          ${media ? `<button class="msg-action-btn" onclick="openMedia('${esc(row.snapshot_local_message_id)}')">查看媒体状态</button>` : ''}
        </div>
      </article>
    `;
  }).join('');
}

async function runBrowse(offset = 0) {
  $('#error').textContent = '';
  const params = browseParams(offset);
  const filterKeys = Object.keys(params).filter(k => !['mode', 'limit', 'offset'].includes(k));
  if (!filterKeys.length) return;
  try {
    const data = await api(params);
    state.lastRows = data.results;
    state.lastParams = { ...params };
    state.lastTotal = data.total_count;
    state.resultOffset = offset;
    renderFilterChips(params);
    $('#result-title').textContent = `查找结果 · ${count(data.total_count)} 条`;
    $('#result-body').innerHTML = renderMessages(data.results);
    $('#result-pager').hidden = data.total_count <= state.resultLimit;
    $('#result-prev').disabled = offset === 0;
    $('#result-next').disabled = !data.has_more;
    $('#result-page').textContent = `${Math.floor(offset / state.resultLimit) + 1} / ${Math.max(1, Math.ceil(data.total_count / state.resultLimit))}`;
  } catch (err) {
    $('#error').textContent = err.message === 'navigator_query_request_invalid' ? '查询条件无效，请缩小范围。' : '查询失败，请稍后重试。';
  }
}

async function openContext(messageId) {
  try {
    const data = await api({ mode: 'context', message_id: messageId, before: 12, after: 12, limit: 50 });
    switchView('filter');
    $('#result-title').textContent = '消息前后文';
    $('#result-body').innerHTML = renderMessages(data.results, messageId);
    $('#result-pager').hidden = true;
  } catch (_e) {
    showToast('无法打开前后文');
  }
}

async function openMedia(messageId) {
  try {
    const data = await api({ mode: 'media', message_id: messageId, limit: 50 });
    const cas = data.results.filter(r => r.relation_kind === 'cas').length;
    const metadata = data.results.filter(r => r.relation_kind === 'resource_metadata').length;
    let mapped = null;
    try { mapped = await api({ mode: 'media_link', message_id: messageId }); } catch (_e) {}
    const mappedRows = mapped?.results || [];
    const exactStatuses = new Set(['exact_snapshot_file_link', 'exact_archive_object_link']);
    const exact = mappedRows.filter(r => exactStatuses.has(r.association_status));
    const decoded = exact.filter(r => r.decode_state === 'decoded_static_image');
    const unresolved = mappedRows.filter(r => !exactStatuses.has(r.association_status));
    const reasonLabels = {
      locator_token_unavailable: '资源定位标识缺失',
      hardlink_candidate_missing: '缺少 hardlink 映射',
      hardlink_candidate_ambiguous: 'hardlink 映射有歧义',
      snapshot_file_missing: 'Snapshot 文件缺失',
      snapshot_file_ambiguous: 'Snapshot 文件有歧义'
    };
    const unresolvedReasons = [...new Set(unresolved.map(r => reasonLabels[r.association_status] || '关联证据不足'))];
    const previews = decoded.map(r => `
      <div class="media-box">
        <strong>${r.association_status === 'exact_archive_object_link' ? 'Official 归档对象已验证且可显示' : 'Snapshot 文件已验证且可解码'}</strong>
        <span class="muted">${esc(r.encoded_format?.toUpperCase() || '图片')} · ${count(r.width)} × ${count(r.height)}</span>
        ${r.media_url ? `<img class="msg-media-preview" src="${esc(r.media_url)}" alt="已恢复图片" onclick="openLightbox('${esc(r.media_url)}', '归档媒体')">` : ''}
      </div>
    `).join('');

    switchView('filter');
    $('#result-title').textContent = '媒体状态';
    $('#result-body').innerHTML = `
      <div class="media-box">
        <strong>${decoded.length ? '已找到可查看的归档图片' : exact.length ? '已精确关联媒体对象，但当前格式不可显示' : '尚未精确关联媒体对象'}</strong>
        <span class="muted">精确关联 ${count(exact.length)} · 可显示 ${count(decoded.length)} · 直接归档引用 ${count(cas)} · 资源元数据 ${count(metadata)}</span>
        ${!exact.length && unresolvedReasons.length ? `<span class="muted"><br>未关联原因：${esc(unresolvedReasons.join('、'))}</span>` : ''}
      </div>
      ${previews}
      <p class="muted">“可显示”只证明当前归档中存在可还原图片字节；当前不宣称它必然是微信服务器原图。</p>
    `;
    $('#result-pager').hidden = true;
  } catch (_e) {
    showToast('无法读取媒体状态');
  }
}

function renderOverview(data) {
  $('#coverage').textContent = `覆盖 ${day(data.first_timestamp_unix)} — ${day(data.last_timestamp_unix)} · ${count(data.active_month_count)} 个活跃月`;
  $('#stats').innerHTML = [
    ['消息总数', data.message_count],
    ['总会话数', data.conversation_count],
    ['有正文消息', data.body_nonempty_count],
    ['媒体资源记录', data.resource_linked_message_count]
  ].map(([lbl, val]) => `<div class="stat-card"><strong>${count(val)}</strong><span>${esc(lbl)}</span></div>`).join('');

  const actions = [
    ['浏览有正文消息', data.body_nonempty_count, { body_state: 'nonempty' }],
    ['查看媒体资源记录', data.resource_linked_message_count, { media_state: 'with_resource' }],
    ['检查暂未解释内容', data.type_counts?.unknown || 0, { type_label: 'unknown' }]
  ];
  $('#quick-grid').innerHTML = actions.map(([lbl, val, params]) => `
    <button class="quick-action-card" data-quick='${esc(JSON.stringify(params))}'>
      <strong>${esc(lbl)}</strong>
      <span>${count(val)} 条记录</span>
    </button>
  `).join('');

  document.querySelectorAll('[data-quick]').forEach(btn => {
    btn.onclick = () => {
      const p = JSON.parse(btn.dataset.quick);
      if (p.body_state) $('#body-filter').value = p.body_state;
      if (p.media_state) $('#media-filter').value = p.media_state;
      if (p.type_label) $('#type-filter').value = p.type_label;
      switchView('filter');
      runBrowse(0);
    };
  });
}

function renderMonths(rows) {
  $('#months').innerHTML = rows.map(r => `
    <button class="month-btn" data-month="${esc(r.month)}">
      <strong>${esc(r.month)}</strong>
      <small>${count(r.message_count)} 条 · ${count(r.conversation_count)} 会话</small>
    </button>
  `).join('');
  document.querySelectorAll('[data-month]').forEach(btn => {
    btn.onclick = () => {
      const m = btn.dataset.month;
      const [year, part] = m.split('-').map(Number);
      const start = Math.floor((Date.UTC(year, part - 1, 1) - 8 * 3600 * 1000) / 1000);
      const end = Math.floor((Date.UTC(year, part, 1) - 8 * 3600 * 1000) / 1000);
      $('#start-date').value = m + '-01';
      $('#end-date').value = new Date((end - 86400) * 1000).toISOString().slice(0, 10);
      switchView('filter');
      runBrowse(0);
    };
  });
}

$('#search-form').onsubmit = e => { e.preventDefault(); runBrowse(0); };
$('#reset-filters').onclick = () => { $('#search-form').reset(); $('#active-filters').innerHTML = ''; };
$('#result-prev').onclick = () => runBrowse(Math.max(0, state.resultOffset - state.resultLimit));
$('#result-next').onclick = () => runBrowse(state.resultOffset + state.resultLimit);

// 启动初始化
async function start() {
  try {
    try {
      state.ignorePolicy = await api({ mode: 'get_ignore_policy' });
      const pk = $('#promotion-keywords');
      if (pk) pk.value = (state.ignorePolicy.promotion_keywords || []).join(', ');
      if (state.ignorePolicy && state.ignorePolicy.official_accounts) {
        state.officialAccounts = new Set(state.ignorePolicy.official_accounts.map(x => String(x).toLowerCase()));
      }
    } catch (_e) {}
    await loadConversations();
    $('#coverage').textContent = '档案就绪 · 点击总览加载统计';
  } catch (err) {
    console.error('Initialization error:', err);
    $('#coverage').textContent = '档案就绪';
  }
}
start();

async function refreshLiveStatus() {
  try {
    const result = await api({mode:'sync_status'});
    const states = result.states || [];
    const latest = states.length ? Math.min(...states.map(s => s.checked_at || 0)) : 0;
    const complete = states.length && states.every(s => s.status === 'completed') && (Date.now()/1000 - latest < 120);
    const readable = states.filter(s => s.status === 'completed').length;
    $('#live-status').textContent = complete ? `已检测 ${new Date(latest*1000).toLocaleTimeString()} · 实时预览` :
      (states.length ? `实时预览 · ${readable}/${states.length} 来源已同步，完整性未确认` : '首次实时同步进行中');
    $('#live-status').title = states.map(s => {
      let details = {}; try { details = JSON.parse(s.details || '{}'); } catch (_) {}
      return `${new Date(s.checked_at*1000).toLocaleTimeString()} · ${s.status} · ${(details.errors || []).join(', ')}`;
    }).join(' / ');
  } catch (_) { $('#live-status').textContent = '实时状态不可用'; }
}
refreshLiveStatus();
setInterval(refreshLiveStatus, 15000);
</script>
</body>
</html>"""


def make_handler(
    archive_versions_root: Path,
    *,
    runtime_root: Path,
    active_pointer: Path,
    query_database_path: Path | None = None,
    identity_artifact: Path | None = None,
    identity_database_path: Path | None = None,
    media_artifact: Path | None = None,
    official_media_context: dict[str, object] | None = None,
    bound_archive_id: str | None = None,
    policy_path: Path | str | None = None,
    config: ArchiveConfig | None = None,
) -> type[BaseHTTPRequestHandler]:
    server_token = secrets.token_urlsafe(32)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, _format: str, *args: object) -> None:
            return

        def _send(
            self,
            payload: bytes,
            *,
            content_type: str,
            status: HTTPStatus = HTTPStatus.OK,
            cache_control: str = "no-store",
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", cache_control)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; style-src 'unsafe-inline'; "
                "script-src 'unsafe-inline'; img-src 'self' data:; "
                "frame-ancestors 'none';",
            )
            try:
                self.end_headers()
                self.wfile.write(payload)
            except (
                ConnectionResetError,
                ConnectionAbortedError,
                BrokenPipeError,
                OSError,
            ):
                return

        def _check_csrf(self) -> bool:
            """Validate Host, Origin and X-Archive-Token for state-changing requests."""
            port = self.server.server_address[1]
            expected_host = f"127.0.0.1:{port}"
            expected_origin = f"http://127.0.0.1:{port}"

            host = self.headers.get("Host")
            if not host or host != expected_host:
                return False

            origin = self.headers.get("Origin")
            if not origin or origin != expected_origin:
                return False

            token = self.headers.get("X-Archive-Token")
            if not token or not secrets.compare_digest(token, server_token):
                return False

            return True

        def do_GET(self) -> None:  # noqa: N802
            port = self.server.server_address[1]
            expected_host = f"127.0.0.1:{port}"
            host = self.headers.get("Host")
            if not host or host != expected_host:
                self._send(
                    b'{"error":"forbidden"}',
                    content_type="application/json",
                    status=HTTPStatus.FORBIDDEN,
                )
                return

            parsed = urlparse(self.path)
            if parsed.path == "/":
                rendered_html = HTML.replace(
                    "'__REQUEST_TOKEN__'", f"'{server_token}'"
                )
                self._send(
                    rendered_html.encode("utf-8"),
                    content_type="text/html; charset=utf-8",
                )
                return
            if parsed.path.startswith("/media/"):
                if media_artifact is None:
                    self._send(
                        b'{"error":"media_projection_unavailable"}',
                        content_type="application/json",
                        status=HTTPStatus.NOT_FOUND,
                    )
                    return
                try:
                    object_id = parsed.path.removeprefix("/media/")
                    media_path, content_type = resolve_media_object(
                        media_artifact,
                        object_id,
                    )
                    self._send(
                        media_path.read_bytes(),
                        content_type=content_type,
                        cache_control="public, max-age=86400",
                    )
                except (OSError, RealDiscoveryError):
                    self._send(
                        b'{"error":"media_object_unavailable"}',
                        content_type="application/json",
                        status=HTTPStatus.NOT_FOUND,
                    )
                return
            if parsed.path.startswith("/official-media/"):
                if (
                    official_media_context is None
                    or query_database_path is None
                ):
                    self._send(
                        b'{"error":"official_media_unavailable"}',
                        content_type="application/json",
                        status=HTTPStatus.NOT_FOUND,
                    )
                    return
                try:
                    object_id = parsed.path.removeprefix("/official-media/")
                    payload, content_type = resolve_official_media_bytes(
                        query_database_path,
                        official_media_context,
                        object_id,
                    )
                    self._send(
                        payload,
                        content_type=content_type,
                        cache_control="public, max-age=86400",
                    )
                except (OSError, RealDiscoveryError, ValueError):
                    self._send(
                        b'{"error":"official_media_object_unavailable"}',
                        content_type="application/json",
                        status=HTTPStatus.NOT_FOUND,
                    )
                return
            if parsed.path.startswith("/dat-media"):
                values = parse_qs(parsed.query, keep_blank_values=True)
                raw_path = values.get("path", [""])[-1]
                if not raw_path:
                    self._send(
                        b'{"error":"path_required"}',
                        content_type="application/json",
                        status=HTTPStatus.BAD_REQUEST,
                    )
                    return
                # Arbitrary local file access via path parameter is disabled; media only via verified object associations
                self._send(
                    b'{"error":"dat_media_disabled"}',
                    content_type="application/json",
                    status=HTTPStatus.FORBIDDEN,
                )
                return
            if parsed.path != "/api":
                self._send(
                    b'{"error":"not_found"}',
                    content_type="application/json",
                    status=HTTPStatus.NOT_FOUND,
                )
                return
            values = parse_qs(parsed.query, keep_blank_values=True)
            request: dict[str, object] = {
                key: items[-1] for key, items in values.items()
            }
            mode = str(request.get("mode", ""))
            # GET mutation endpoints are strictly rejected with 405 Method Not Allowed
            if mode in (
                "sync_now",
                "prune_conversation",
                "toggle_ignore_conversation",
                "set_category",
                "set_ignore_policy",
            ):
                self._send(
                    b'{"error":"method_not_allowed"}',
                    content_type="application/json",
                    status=HTTPStatus.METHOD_NOT_ALLOWED,
                )
                return
            for key in (
                "after",
                "before",
                "end_at",
                "limit",
                "offset",
                "start_at",
            ):
                if key in request:
                    try:
                        request[key] = int(str(request[key]))
                    except ValueError:
                        request[key] = -1
            try:
                artifact = read_active_semantic_archive(
                    archive_versions_root,
                    runtime_root=runtime_root,
                    active_pointer=active_pointer,
                )
                if (
                    bound_archive_id is not None
                    and artifact.name != bound_archive_id
                ):
                    raise RealDiscoveryError(
                        "local_ui_restart_required",
                        "活动 Archive Version 已变化，请重启本地 UI",
                    )
                if mode == "agent_context":
                    target = str(request.get("target", ""))
                    if not target:
                        raise RealDiscoveryError(
                            "target_required",
                            "WP-22/WP-23 target 不能为空",
                        )
                    from wechat_archive.query.agent_interface import (
                        format_as_markdown,
                        get_conversation_context,
                    )

                    msg_ids_raw = request.get("message_ids")
                    parsed_msg_ids = None
                    if msg_ids_raw is not None:
                        if isinstance(msg_ids_raw, str):
                            try:
                                parsed_msg_ids = json.loads(msg_ids_raw)
                            except Exception:
                                parsed_msg_ids = [
                                    m.strip()
                                    for m in msg_ids_raw.split(",")
                                    if m.strip()
                                ]
                        elif isinstance(msg_ids_raw, (list, tuple)):
                            parsed_msg_ids = [str(m) for m in msg_ids_raw]

                    req_limit = request.get("limit")
                    if req_limit is not None and int(req_limit) > 0:
                        limit_val = max(1, min(500, int(req_limit)))
                    elif parsed_msg_ids:
                        limit_val = max(1, min(500, len(parsed_msg_ids)))
                    else:
                        limit_val = 100

                    ctx = get_conversation_context(
                        target,
                        start_time=request.get("start_time"),
                        end_time=request.get("end_time"),
                        limit=limit_val,
                        resolve_images=request.get("resolve_images")
                        not in ("false", "0", False),
                        query_database_path=query_database_path,
                        identity_database_path=identity_database_path,
                        media_artifact=media_artifact,
                        official_media_context=official_media_context,
                        config=config,
                        message_ids=parsed_msg_ids,
                    )
                    ctx["markdown"] = format_as_markdown(ctx)
                    result = {
                        "schema_version": 1,
                        "mode": "agent_context",
                        **ctx,
                    }
                elif mode == "sync_status":
                    journal_path = (
                        config.workspace
                        / "archive"
                        / "realtime"
                        / "observations.sqlite"
                        if config is not None
                        else runtime_root / "observations.sqlite"
                    )
                    states = []
                    if journal_path.is_file():
                        try:
                            with closing(
                                sqlite3.connect(
                                    f"{journal_path.resolve().as_uri()}?mode=ro",
                                    uri=True,
                                )
                            ) as jconn:
                                has_table = jconn.execute(
                                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='sync_status'"
                                ).fetchone()
                                if has_table:
                                    for srow in jconn.execute(
                                        "SELECT account_id, status, checked_at, details FROM sync_status"
                                    ).fetchall():
                                        states.append(
                                            {
                                                "account_id": srow[0],
                                                "status": srow[1],
                                                "checked_at": srow[2],
                                                "details": srow[3],
                                            }
                                        )
                        except Exception as exc:
                            logger.debug(
                                "Failed reading sync_status from journal: %s",
                                type(exc).__name__,
                            )

                    result = {
                        "schema_version": 1,
                        "mode": "sync_status",
                        "watermarks": {},
                        "states": states,
                    }
                elif mode == "get_ignore_policy":
                    from wechat_archive.capture.ignore_policy import (
                        IgnorePolicy,
                        get_official_accounts_set,
                    )

                    policy = IgnorePolicy(policy_path)
                    result = {
                        "schema_version": 1,
                        "mode": "get_ignore_policy",
                        "official_accounts": sorted(
                            list(get_official_accounts_set())
                        ),
                        **policy.as_dict(),
                    }
                elif mode == "navigator_conversations":
                    from wechat_archive.capture.ignore_policy import IgnorePolicy
                    from wechat_archive.query.navigator import (
                        ensure_business_conversation_index,
                    )

                    policy = IgnorePolicy(policy_path)
                    target_db = (
                        Path(query_database_path)
                        if query_database_path is not None
                        else artifact.root / "query.sqlite"
                    )
                    result = classified_conversations(
                        target_db,
                        Path(identity_database_path)
                        if identity_database_path is not None
                        else None,
                        request,
                        policy,
                        allow_business_scan=not bool(
                            request.get("defer_business_scan")
                        ),
                    )
                elif mode == "media_link":
                    message_id = str(request.get("message_id", ""))
                    official_result = (
                        official_media_query(
                            query_database_path,
                            message_id=message_id,
                        )
                        if query_database_path is not None
                        else {
                            "result_count": 0,
                            "results": [],
                        }
                    )
                    if (
                        media_artifact is None
                        and not official_result["results"]
                    ):
                        raise RealDiscoveryError(
                            "media_projection_unavailable",
                            "WP-21-R3 media projection 尚未激活",
                        )
                    pc_result = (
                        run_media_link_query(
                            media_artifact,
                            message_id=message_id,
                        )
                        if media_artifact is not None
                        else {"result_count": 0, "results": []}
                    )
                    rows = [
                        *pc_result["results"],
                        *official_result["results"],
                    ]
                    result = {
                        "schema_version": 1,
                        "mode": "media_link",
                        "result_count": len(rows),
                        "results": rows,
                        "original_role_verified": False,
                        "video_content_read": False,
                    }
                elif mode == "identity_search":
                    if (
                        identity_artifact is None
                        or identity_database_path is None
                        or query_database_path is None
                    ):
                        raise RealDiscoveryError(
                            "identity_projection_unavailable",
                            "WP-21-R2 Identity Projection 尚未激活",
                        )
                    identity_result = run_identity_query(
                        identity_artifact,
                        {
                            "mode": "name_search",
                            "query_text": request.get("query_text"),
                            "limit": request.get("limit", 100),
                        },
                        database_path=identity_database_path,
                    )
                    connection = sqlite3.connect(
                        f"{Path(query_database_path).as_uri()}?mode=ro",
                        uri=True,
                    )
                    connection.row_factory = sqlite3.Row
                    connection.execute("PRAGMA query_only=ON")
                    try:
                        rows = []
                        for name in identity_result["results"]:
                            for conversation in connection.execute(
                                """
                                SELECT conversation_id,username,
                                       last_timestamp_unix,message_count
                                FROM conversations WHERE username=?
                                ORDER BY last_timestamp_unix DESC
                                """,
                                (name["username"],),
                            ):
                                item = dict(conversation)
                                item["display_name"] = name["display_name"]
                                item["display_source"] = name[
                                    "display_source"
                                ]
                                rows.append(item)
                    finally:
                        connection.close()
                    result = {
                        "schema_version": 1,
                        "mode": "identity_search",
                        "result_count": len(rows),
                        "total_count": len(rows),
                        "results": rows,
                    }
                elif mode in NAVIGATION_QUERY_MODES:
                    result = run_navigation_query(
                        artifact,
                        request,
                        query_database_path=query_database_path,
                    )
                else:
                    result = run_semantic_query(
                        artifact,
                        request,
                        query_database_path=query_database_path,
                    )
                if identity_database_path is not None:
                    rows = result.get("results")
                    if isinstance(rows, list):
                        usernames = {
                            str(value)
                            for row in rows
                            if isinstance(row, dict)
                            for value in (
                                row.get("username"),
                                row.get("conversation_username"),
                                row.get("sender_username"),
                            )
                            if isinstance(value, str) and value
                        }
                        names = lookup_names(
                            identity_database_path,
                            usernames,
                        )
                        for row in rows:
                            if not isinstance(row, dict):
                                continue
                            conversation_username = row.get(
                                "conversation_username",
                                row.get("username"),
                            )
                            if isinstance(conversation_username, str):
                                name = names.get(conversation_username)
                                if name is not None:
                                    if "username" in row:
                                        row["display_name"] = name[
                                            "display_name"
                                        ]
                                    row["conversation_display_name"] = name[
                                        "display_name"
                                    ]
                                    row["conversation_display_source"] = name[
                                        "display_source"
                                    ]
                            sender = row.get("sender_username")
                            if isinstance(sender, str):
                                name = names.get(sender)
                                if name is not None:
                                    row["sender_display_name"] = name[
                                        "display_name"
                                    ]
                                    row["sender_display_source"] = name[
                                        "display_source"
                                    ]
                payload = json.dumps(
                    result,
                    ensure_ascii=False,
                    separators=(",", ":"),
                ).encode("utf-8")
                self._send(
                    payload,
                    content_type="application/json; charset=utf-8",
                )
            except RealDiscoveryError as exc:
                payload = json.dumps(
                    {"error": exc.code},
                    separators=(",", ":"),
                ).encode("ascii")
                self._send(
                    payload,
                    content_type="application/json",
                    status=HTTPStatus.BAD_REQUEST,
                )
            except Exception as exc:
                logger.error("UI request failed: %s", type(exc).__name__)
                payload = json.dumps(
                    {"error": "internal_error"},
                    separators=(",", ":"),
                ).encode("utf-8")
                self._send(
                    payload,
                    content_type="application/json; charset=utf-8",
                    status=HTTPStatus.INTERNAL_SERVER_ERROR,
                )

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path != "/api":
                self._send(
                    b'{"error":"not_found"}',
                    content_type="application/json",
                    status=HTTPStatus.NOT_FOUND,
                )
                return

            if not self._check_csrf():
                self._send(
                    b'{"error":"forbidden"}',
                    content_type="application/json",
                    status=HTTPStatus.FORBIDDEN,
                )
                return

            raw_cl = self.headers.get("Content-Length")
            if raw_cl is None:
                content_length = 0
            else:
                try:
                    content_length = int(raw_cl)
                except (ValueError, TypeError):
                    self._send(
                        b'{"error":"invalid_content_length"}',
                        content_type="application/json",
                        status=HTTPStatus.BAD_REQUEST,
                    )
                    return

            if content_length < 0:
                self._send(
                    b'{"error":"invalid_content_length"}',
                    content_type="application/json",
                    status=HTTPStatus.BAD_REQUEST,
                )
                return

            if content_length > 65536:
                self._send(
                    b'{"error":"payload_too_large"}',
                    content_type="application/json",
                    status=HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                )
                return

            try:
                body_bytes = (
                    self.rfile.read(content_length)
                    if content_length > 0
                    else b"{}"
                )
                request = (
                    json.loads(body_bytes.decode("utf-8"))
                    if body_bytes
                    else {}
                )
            except Exception:
                self._send(
                    b'{"error":"invalid_json"}',
                    content_type="application/json",
                    status=HTTPStatus.BAD_REQUEST,
                )
                return

            if not isinstance(request, dict):
                self._send(
                    b'{"error":"invalid_json"}',
                    content_type="application/json",
                    status=HTTPStatus.BAD_REQUEST,
                )
                return

            mode = str(request.get("mode", ""))
            try:
                from wechat_archive.capture.ignore_policy import IgnorePolicy

                policy = IgnorePolicy(policy_path)

                if mode == "sync_now":
                    results = perform_sync(config, query_database_path)
                    result = {
                        "schema_version": 1,
                        "mode": "sync_now",
                        "results": results,
                    }
                elif mode == "toggle_ignore_conversation":
                    conversation_id = str(
                        request.get("conversation_id", "")
                    ).strip()
                    if not conversation_id:
                        raise RealDiscoveryError(
                            "conversation_id_required",
                            "conversation_id 不能为空",
                        )
                    d = policy.as_dict()
                    is_currently_ignored = conversation_id in d.get(
                        "ignored_conversation_ids", []
                    )
                    if is_currently_ignored:
                        policy.remove_ignored_conversation(conversation_id)
                        now_ignored = False
                    else:
                        policy.add_ignored_conversation(conversation_id)
                        now_ignored = True
                    result = {
                        "schema_version": 1,
                        "mode": "toggle_ignore_conversation",
                        "conversation_id": conversation_id,
                        "is_ignored": now_ignored,
                        "policy": policy.as_dict(),
                    }
                elif mode == "set_ignore_policy":
                    if "ignore_all_official" in request:
                        val = str(request.get("ignore_all_official")).lower() in (
                            "1",
                            "true",
                            "yes",
                        )
                        policy.set_ignore_all_official(val)
                    if "ignored_keywords" in request:
                        kws = [
                            k.strip()
                            for k in str(
                                request.get("ignored_keywords", "")
                            ).split(",")
                            if k.strip()
                        ]
                        policy.set_ignored_keywords(kws)
                    if "promotion_keywords" in request:
                        raw_pk = request.get("promotion_keywords", "")
                        if isinstance(raw_pk, str):
                            kws = [
                                k.strip()
                                for k in raw_pk.split(",")
                                if k.strip()
                            ]
                        elif isinstance(raw_pk, list):
                            kws = [
                                str(k).strip() for k in raw_pk if str(k).strip()
                            ]
                        else:
                            kws = []
                        policy.set_promotion_keywords(kws)
                    result = {
                        "schema_version": 1,
                        "mode": "set_ignore_policy",
                        **policy.as_dict(),
                    }
                elif mode == "set_category":
                    conversation_id = str(
                        request.get("conversation_id", "")
                    ).strip()
                    if not conversation_id:
                        raise RealDiscoveryError(
                            "conversation_id_required",
                            "conversation_id 不能为空",
                        )
                    category = str(request.get("category", "")).strip()
                    policy.set_category(conversation_id, category)
                    result = {
                        "schema_version": 1,
                        "mode": "set_category",
                        "conversation_id": conversation_id,
                        "category": category,
                        "policy": policy.as_dict(),
                    }
                elif mode == "prune_conversation":
                    self._send(
                        b'{"error":"gone","message":"prune_conversation is permanently deprecated and removed"}',
                        content_type="application/json",
                        status=HTTPStatus.GONE,
                    )
                    return
                else:
                    self._send(
                        b'{"error":"invalid_mode"}',
                        content_type="application/json",
                        status=HTTPStatus.BAD_REQUEST,
                    )
                    return

                payload = json.dumps(
                    result,
                    ensure_ascii=False,
                    separators=(",", ":"),
                ).encode("utf-8")
                self._send(
                    payload,
                    content_type="application/json; charset=utf-8",
                )
            except RealDiscoveryError as exc:
                payload = json.dumps(
                    {"error": exc.code},
                    separators=(",", ":"),
                ).encode("ascii")
                self._send(
                    payload,
                    content_type="application/json",
                    status=HTTPStatus.BAD_REQUEST,
                )
            except Exception as exc:
                logger.error("POST request failed: %s", type(exc).__name__)
                payload = json.dumps(
                    {"error": "internal_error"},
                    separators=(",", ":"),
                ).encode("utf-8")
                self._send(
                    payload,
                    content_type="application/json; charset=utf-8",
                    status=HTTPStatus.INTERNAL_SERVER_ERROR,
                )

    return Handler


def serve_local_ui(
    archive_versions_root: Path,
    *,
    config: ArchiveConfig | None = None,
    runtime_root: Path,
    active_pointer: Path,
    identity_projections_root: Path,
    identity_runtime_root: Path,
    active_identity_pointer: Path,
    media_link_projections_root: Path,
    media_link_runtime_root: Path,
    active_media_link_pointer: Path,
    query_cache_root: Path | None = None,
    official_derived_root: Path | None = None,
    port: int = 8765,
    policy_path: Path | str | None = None,
) -> None:
    if not 1024 <= port <= 65535:
        raise ValueError("port must be between 1024 and 65535")
    artifact = read_active_semantic_archive(
        archive_versions_root,
        runtime_root=runtime_root,
        active_pointer=active_pointer,
    )
    target_cache_dir = (
        Path(runtime_root) / "query-cache"
        if query_cache_root is None
        else Path(query_cache_root)
    )
    journal_path = (
        config.workspace / "archive" / "realtime" / "observations.sqlite"
        if config is not None
        else runtime_root.parent / "archive" / "realtime" / "observations.sqlite"
    )
    query_database_path = prepare_live_query_cache(
        artifact,
        target_cache_dir,
        journal_path=journal_path,
        rate_limit_bps=LOCAL_UI_QUERY_CACHE_RATE_LIMIT_BPS,
    )
    _semantic_root, semantic_manifest, semantic_summary = _read_summary(
        artifact
    )
    child_archive_id = str(
        semantic_summary.get("pc_archive_version_id", artifact.name)
    )
    child_archive_manifest = str(
        semantic_summary.get(
            "pc_archive_manifest_sha256", semantic_manifest
        )
    )
    identity_artifact = read_active_identity_projection(
        identity_projections_root,
        runtime_root=identity_runtime_root,
        active_pointer=active_identity_pointer,
        archive_version_id=child_archive_id,
        archive_version_manifest_sha256=child_archive_manifest,
    )
    identity_database_path = prepare_local_identity_cache(
        identity_artifact,
        Path(identity_runtime_root) / "query-cache",
    )
    try:
        media_artifact = read_active_media_link_projection(
            media_link_projections_root,
            runtime_root=media_link_runtime_root,
            active_pointer=active_media_link_pointer,
            archive_version_id=child_archive_id,
            archive_version_manifest_sha256=child_archive_manifest,
        )
    except RealDiscoveryError:
        media_artifact = None
    official_media_context = (
        prepare_official_media_context(
            artifact,
            Path(official_derived_root),
        )
        if official_derived_root is not None
        else None
    )
    handler_cls = make_handler(
        archive_versions_root,
        runtime_root=runtime_root,
        active_pointer=active_pointer,
        query_database_path=query_database_path,
        identity_artifact=identity_artifact,
        identity_database_path=identity_database_path,
        media_artifact=media_artifact,
        official_media_context=official_media_context,
        bound_archive_id=artifact.name,
        policy_path=policy_path,
        config=config,
    )
    server = ExclusiveThreadingHTTPServer(("127.0.0.1", port), handler_cls)
    print(f"LOCAL-UI READY: http://127.0.0.1:{port}", flush=True)

    stop_event = threading.Event()
    bg_thread = None
    if config is not None and query_database_path is not None:
        from wechat_archive.query.navigator import ensure_business_conversation_index

        def bg_sync() -> None:
            if stop_event.wait(1):
                return
            try:
                ensure_business_conversation_index(query_database_path)
            except Exception:
                logger.exception("Failed to build business conversation index")
            while not stop_event.is_set():
                try:
                    perform_sync(config, query_database_path)
                except Exception:
                    pass
                if stop_event.wait(30):
                    break

        bg_thread = threading.Thread(
            target=bg_sync, name="local-ui-bg-sync", daemon=False
        )
        bg_thread.start()

    try:
        server.serve_forever()
    finally:
        stop_event.set()
        if bg_thread is not None:
            bg_thread.join()
        server.server_close()

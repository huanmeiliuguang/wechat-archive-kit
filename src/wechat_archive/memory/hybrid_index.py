"""WP-M2: Local FTS5 + sqlite-vec (float32) + Rerank hybrid retrieval with hard pre-filtering.

Design invariants:
- Full float32 vectors (512d) via `sqlite-vec` `vec0` (no INT8 recall loss).
- Domain & sensitivity (`L1`/`L2`/`L3`) filtering is strictly enforced in SQL WHERE
  BEFORE ranking or reranking (pre-retrieval isolation).
- Primary recall: Chinese-bigram FTS5 BM25 + structured metadata filters (weight 1.35).
- Secondary recall: `sqlite-vec` float32 cosine similarity (weight 1.0).
- Optional final pass: local `Qwen3-Reranker` over Top-20 fused candidates.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import struct
import time
from typing import Any, Callable, Sequence
import urllib.request

from wechat_archive.memory.allowlist import is_local_trusted_host
from wechat_archive.memory.cleaner import build_cjk_bigram_search_text
from wechat_archive.memory.receipt import emit_desensitized_receipt
from urllib.parse import urlparse

SENSITIVITY_LEVEL = {"L1": 1, "L2": 2, "L3": 3}
DEFAULT_DIM = 512
EMBED_QUERY_PREFIX = "Instruct: Given a personal chat archive search query, retrieve relevant conversation episodes\nQuery: "


def pack_float32(vec: Sequence[float]) -> bytes:
    return struct.pack(f"<{len(vec)}f", *vec)


def connect_with_vec(db_path: Path | str, *, read_only: bool = False) -> sqlite3.Connection:
    import sqlite_vec

    p = Path(db_path).resolve()
    if read_only:
        con = sqlite3.connect(p.as_uri() + "?mode=ro", uri=True, timeout=60.0)
        con.execute("PRAGMA query_only=ON")
    else:
        con = sqlite3.connect(p, timeout=60.0)
        con.execute("PRAGMA busy_timeout=60000")
    con.enable_load_extension(True)
    sqlite_vec.load(con)
    con.enable_load_extension(False)
    return con


def ensure_vec_schema(con: sqlite3.Connection, *, dim: int = DEFAULT_DIM) -> None:
    con.executescript(
        f"""
        CREATE TABLE IF NOT EXISTS episode_vec_map(
            vec_rowid INTEGER PRIMARY KEY AUTOINCREMENT,
            episode_id TEXT NOT NULL UNIQUE,
            model TEXT NOT NULL,
            dim INTEGER NOT NULL,
            embedded_at TEXT NOT NULL
        );
        CREATE VIRTUAL TABLE IF NOT EXISTS episodes_vec USING vec0(
            embedding float[{dim}] distance_metric=cosine
        );
        """
    )


def ensure_doc_vec_schema(con: sqlite3.Connection, *, dim: int = DEFAULT_DIM) -> None:
    con.executescript(
        f"""
        CREATE TABLE IF NOT EXISTS document_chunk_vec_map(
            vec_rowid INTEGER PRIMARY KEY AUTOINCREMENT,
            chunk_id TEXT NOT NULL UNIQUE,
            model TEXT NOT NULL,
            dim INTEGER NOT NULL,
            embedded_at TEXT NOT NULL
        );
        CREATE VIRTUAL TABLE IF NOT EXISTS document_chunks_vec USING vec0(
            embedding float[{dim}] distance_metric=cosine
        );
        """
    )


def _assert_local_endpoint(base_url: str) -> str:
    parsed = urlparse(base_url)
    if parsed.scheme not in {"http", "https"} or not is_local_trusted_host(parsed.hostname):
        raise ValueError(f"Refusing non-local embedding/rerank endpoint: {base_url}")
    return base_url.rstrip("/")


def call_local_embed(base_url: str, texts: list[str], *, dim: int = DEFAULT_DIM, timeout: int = 120) -> list[list[float]]:
    root = _assert_local_endpoint(base_url)
    url = root + ("/embeddings" if root.endswith("/v1") else "/v1/embeddings")
    payload = json.dumps({"input": texts, "dimensions": dim}, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    items = sorted(data["data"], key=lambda x: x["index"])
    return [it["embedding"] for it in items]


def call_local_rerank(base_url: str, query: str, documents: list[str], *, timeout: int = 60) -> list[float]:
    root = _assert_local_endpoint(base_url)
    url = root + ("/rerank" if root.endswith("/v1") else "/v1/rerank")
    payload = json.dumps({"query": query, "documents": documents}, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    items = sorted(data["results"], key=lambda x: x["index"])
    return [float(it["relevance_score"]) for it in items]


def build_episode_embeddings(
    *,
    db_path: Path | str,
    embed_base_url: str | None = None,
    embed_fn: Callable[[list[str]], list[list[float]]] | None = None,
    model_name: str = "Qwen/Qwen3-Embedding-0.6B",
    dim: int = DEFAULT_DIM,
    batch_size: int = 32,
) -> dict[str, Any]:
    """Incrementally embed all unembedded episodes into sqlite-vec float32 and return zero-PII receipt."""
    t0 = time.time()
    if embed_fn is None:
        if not embed_base_url:
            raise ValueError("embed_base_url or embed_fn is required")
        embed_fn = lambda batch: call_local_embed(embed_base_url, batch, dim=dim)

    con = connect_with_vec(db_path, read_only=False)
    try:
        ensure_vec_schema(con, dim=dim)
        pending = con.execute(
            """
            SELECT e.episode_id, e.episode_text
            FROM episodes e
            LEFT JOIN episode_vec_map m ON m.episode_id = e.episode_id
            WHERE m.episode_id IS NULL
            ORDER BY e.start_ts ASC
            """
        ).fetchall()

        already = int(con.execute("SELECT COUNT(*) FROM episode_vec_map").fetchone()[0])
        newly_embedded = 0
        now_iso = datetime.now(timezone.utc).isoformat()

        for i in range(0, len(pending), batch_size):
            batch = pending[i : i + batch_size]
            texts = [str(row[1])[:2000] for row in batch]
            vecs = embed_fn(texts)
            if len(vecs) != len(batch):
                raise RuntimeError("embedding_count_mismatch")
            with con:
                for (ep_id, _txt), vec in zip(batch, vecs):
                    if len(vec) != dim:
                        raise ValueError(f"expected dim={dim}, got {len(vec)}")
                    cur = con.execute(
                        "INSERT INTO episode_vec_map(episode_id, model, dim, embedded_at) VALUES(?,?,?,?)",
                        (str(ep_id), model_name, dim, now_iso),
                    )
                    vec_rowid = cur.lastrowid
                    con.execute(
                        "INSERT INTO episodes_vec(rowid, embedding) VALUES(?, ?)",
                        (vec_rowid, pack_float32(vec)),
                    )
                    newly_embedded += 1

        total_vec = int(con.execute("SELECT COUNT(*) FROM episode_vec_map").fetchone()[0])
        con.execute("INSERT OR REPLACE INTO metadata VALUES('embed_model', ?)", (model_name,))
        con.execute("INSERT OR REPLACE INTO metadata VALUES('embed_dim', ?)", (str(dim),))
        con.commit()
    finally:
        con.close()

    elapsed = time.time() - t0
    db_mb = round(Path(db_path).stat().st_size / (1024 * 1024), 2)
    return {
        "stage": "wp_m2_build_embeddings",
        "model": model_name,
        "dim": dim,
        "dtype": "float32",
        "already_embedded": already,
        "newly_embedded": newly_embedded,
        "total_embedded": total_vec,
        "episodes_per_sec": round(newly_embedded / elapsed, 1) if elapsed > 0 and newly_embedded else 0.0,
        "db_size_mb": db_mb,
        "elapsed_sec": round(elapsed, 2),
    }


def build_doc_chunk_embeddings(
    *,
    db_path: Path | str,
    embed_base_url: str | None = None,
    embed_fn: Callable[[list[str]], list[list[float]]] | None = None,
    model_name: str = "Qwen/Qwen3-Embedding-0.6B",
    dim: int = DEFAULT_DIM,
    batch_size: int = 32,
) -> dict[str, Any]:
    """Incrementally embed all unembedded document_chunks into sqlite-vec float32."""
    t0 = time.time()
    if embed_fn is None:
        if not embed_base_url:
            raise ValueError("embed_base_url or embed_fn is required")
        embed_fn = lambda batch: call_local_embed(embed_base_url, batch, dim=dim)

    con = connect_with_vec(db_path, read_only=False)
    try:
        has_docs = bool(con.execute("SELECT 1 FROM sqlite_master WHERE name='document_chunks'").fetchone())
        if not has_docs:
            return {
                "stage": "wp_m2_build_doc_embeddings",
                "model": model_name,
                "dim": dim,
                "dtype": "float32",
                "already_embedded": 0,
                "newly_embedded": 0,
                "total_embedded": 0,
                "elapsed_sec": round(time.time() - t0, 2),
            }
        ensure_doc_vec_schema(con, dim=dim)
        pending = con.execute(
            """
            SELECT c.chunk_id, c.page_or_sheet, c.chunk_text
            FROM document_chunks c
            LEFT JOIN document_chunk_vec_map m ON m.chunk_id = c.chunk_id
            WHERE m.chunk_id IS NULL
            ORDER BY c.rowid ASC
            """
        ).fetchall()

        already = int(con.execute("SELECT COUNT(*) FROM document_chunk_vec_map").fetchone()[0])
        newly_embedded = 0
        now_iso = datetime.now(timezone.utc).isoformat()

        for i in range(0, len(pending), batch_size):
            batch = pending[i : i + batch_size]
            texts = [f"[{row[1]}] {str(row[2])[:1800]}" for row in batch]
            vecs = embed_fn(texts)
            if len(vecs) != len(batch):
                raise RuntimeError("doc_embedding_count_mismatch")
            with con:
                for (chunk_id, _sec, _txt), vec in zip(batch, vecs):
                    if len(vec) != dim:
                        raise ValueError(f"expected dim={dim}, got {len(vec)}")
                    cur = con.execute(
                        "INSERT INTO document_chunk_vec_map(chunk_id, model, dim, embedded_at) VALUES(?,?,?,?)",
                        (str(chunk_id), model_name, dim, now_iso),
                    )
                    vec_rowid = cur.lastrowid
                    con.execute(
                        "INSERT INTO document_chunks_vec(rowid, embedding) VALUES(?, ?)",
                        (vec_rowid, pack_float32(vec)),
                    )
                    newly_embedded += 1

        total_vec = int(con.execute("SELECT COUNT(*) FROM document_chunk_vec_map").fetchone()[0])
        con.execute("INSERT OR REPLACE INTO metadata VALUES('doc_embed_model', ?)", (model_name,))
        con.commit()
    finally:
        con.close()

    elapsed = time.time() - t0
    db_mb = round(Path(db_path).stat().st_size / (1024 * 1024), 2)
    return {
        "stage": "wp_m2_build_doc_embeddings",
        "model": model_name,
        "dim": dim,
        "dtype": "float32",
        "already_embedded": already,
        "newly_embedded": newly_embedded,
        "total_embedded": total_vec,
        "chunks_per_sec": round(newly_embedded / elapsed, 1) if elapsed > 0 and newly_embedded else 0.0,
        "db_size_mb": db_mb,
        "elapsed_sec": round(elapsed, 2),
    }


def search_document_chunks(
    *,
    db_path: Path | str,
    query: str,
    max_sensitivity: str = "L2",
    allowed_domains: Sequence[str] | None = None,
    start_ts: int | None = None,
    end_ts: int | None = None,
    top_k: int = 5,
    fts_limit: int = 40,
    vec_limit: int = 30,
    fts_weight: float = 1.35,
    vec_weight: float = 1.0,
    embed_base_url: str | None = None,
    rerank_base_url: str | None = None,
    embed_fn: Callable[[list[str]], list[list[float]]] | None = None,
    rerank_fn: Callable[[str, list[str]], list[float]] | None = None,
    dim: int = DEFAULT_DIM,
    include_reference: bool = False,
) -> list[dict[str, Any]]:
    """Pre-filtered FTS5 + sqlite-vec float32 + optional Rerank search over archived document chunks."""
    allowed_sens = _sensitivity_allowed_list(max_sensitivity)
    filter_clauses = [
        "dl.file_sha256 IS NOT NULL",
        f"dl.sensitivity IN ({','.join('?' for _ in allowed_sens)})",
    ]
    filter_params: list[Any] = list(allowed_sens)
    if allowed_domains is not None:
        doms = list(allowed_domains)
        if not doms:
            return []
        filter_clauses.append(f"dl.domain IN ({','.join('?' for _ in doms)})")
        filter_params.extend(doms)
    if start_ts is not None:
        filter_clauses.append("dl.sent_at_unix >= ?")
        filter_params.append(int(start_ts))
    if end_ts is not None:
        filter_clauses.append("dl.sent_at_unix <= ?")
        filter_params.append(int(end_ts))
    where_sql = " AND ".join(filter_clauses)

    want_vec = embed_fn is not None or embed_base_url is not None
    if want_vec:
        con = connect_with_vec(db_path, read_only=True)
    else:
        p = Path(db_path).resolve()
        con = sqlite3.connect(p.as_uri() + "?mode=ro", uri=True)
        con.execute("PRAGMA query_only=ON")
    con.row_factory = sqlite3.Row
    try:
        has_tbl = con.execute("SELECT 1 FROM sqlite_master WHERE name='document_chunks_fts'").fetchone()
        if not has_tbl:
            return []

        has_triage = bool(con.execute("SELECT 1 FROM sqlite_master WHERE name='document_triage'").fetchone())
        triage_join_sql = "LEFT JOIN document_triage dt ON dt.file_sha256 = c.file_sha256" if has_triage else ""
        if has_triage and not include_reference:
            where_sql = f"{where_sql} AND (dt.memory_tier IS NULL OR dt.memory_tier != 'M3_reference_cold')"

        # 1. Primary FTS5 BM25 recall strictly pre-filtered by document_links domain/sensitivity
        fts_tokens = build_cjk_bigram_search_text(query).split()
        fts_ranks: dict[str, int] = {}
        if fts_tokens:
            uniq_toks = list(dict.fromkeys(fts_tokens))[:24]
            match_expr = " OR ".join(f'"{t.replace(chr(34), "")}"' for t in uniq_toks if t)
            if match_expr:
                rows = con.execute(
                    f"""
                    SELECT DISTINCT c.chunk_id, bm25(document_chunks_fts) AS rank_score
                    FROM document_chunks_fts
                    JOIN document_chunks c ON c.rowid = document_chunks_fts.rowid
                    JOIN document_links dl ON dl.file_sha256 = c.file_sha256
                    {triage_join_sql}
                    WHERE document_chunks_fts MATCH ? AND {where_sql}
                    ORDER BY rank_score ASC
                    LIMIT ?
                    """,
                    [match_expr] + filter_params + [fts_limit],
                ).fetchall()
                for idx, r in enumerate(rows, start=1):
                    fts_ranks[str(r["chunk_id"])] = idx

        # 2. Secondary sqlite-vec float32 KNN recall strictly intersected with SQL-filtered eligible chunks
        vec_ranks: dict[str, int] = {}
        has_vec = bool(con.execute("SELECT 1 FROM sqlite_master WHERE name='document_chunks_vec'").fetchone())
        if want_vec and has_vec:
            q_embed = (
                embed_fn([EMBED_QUERY_PREFIX + query])[0]
                if embed_fn is not None
                else call_local_embed(embed_base_url, [EMBED_QUERY_PREFIX + query], dim=dim)[0]
            )
            knn_k = max(vec_limit * 4, 120)
            knn_rows = con.execute(
                """
                SELECT m.chunk_id, v.distance
                FROM document_chunks_vec v
                JOIN document_chunk_vec_map m ON m.vec_rowid = v.rowid
                WHERE v.embedding MATCH ? AND k = ?
                ORDER BY v.distance ASC
                """,
                (pack_float32(q_embed), knn_k),
            ).fetchall()
            if knn_rows:
                knn_ids = [str(r["chunk_id"]) for r in knn_rows]
                qmarks = ",".join("?" for _ in knn_ids)
                allowed_ids = {
                    str(r["chunk_id"])
                    for r in con.execute(
                        f"""
                        SELECT DISTINCT c.chunk_id
                        FROM document_chunks c
                        JOIN document_links dl ON dl.file_sha256 = c.file_sha256
                        {triage_join_sql}
                        WHERE c.chunk_id IN ({qmarks}) AND {where_sql}
                        """,
                        knn_ids + filter_params,
                    ).fetchall()
                }
                rank_i = 0
                for cid in knn_ids:
                    if cid in allowed_ids:
                        rank_i += 1
                        vec_ranks[cid] = rank_i
                        if rank_i >= vec_limit:
                            break

        all_ids = set(fts_ranks) | set(vec_ranks)
        if not all_ids:
            return []

        rrf_k = 60.0
        fused: dict[str, float] = {}
        for cid in all_ids:
            sc = 0.0
            if cid in fts_ranks:
                sc += fts_weight / (rrf_k + fts_ranks[cid])
            if cid in vec_ranks:
                sc += vec_weight / (rrf_k + vec_ranks[cid])
            fused[cid] = sc

        top_cands = sorted(fused, key=lambda k: fused[k], reverse=True)[: max(top_k * 3, 15)]
        qmarks = ",".join("?" for _ in top_cands)
        # Fetch chunk + its most recent authorized link metadata (strictly adhering to where_sql!)
        rows = con.execute(
            f"""
            SELECT c.chunk_id, c.file_sha256, c.chunk_index, c.page_or_sheet, c.chunk_text,
                   dl.source_message_id, dl.alias_id, dl.domain, dl.sensitivity,
                   dl.sent_at_unix, dl.sent_time, dl.file_title, dl.file_ext, dl.source_channel
            FROM document_chunks c
            JOIN document_links dl ON dl.file_sha256 = c.file_sha256
            {triage_join_sql}
            WHERE c.chunk_id IN ({qmarks}) AND {where_sql}
            ORDER BY dl.sent_at_unix DESC
            """,
            top_cands + filter_params,
        ).fetchall()

        best_row_by_chunk: dict[str, sqlite3.Row] = {}
        for r in rows:
            cid = str(r["chunk_id"])
            if cid not in best_row_by_chunk:
                best_row_by_chunk[cid] = r

        ordered = [best_row_by_chunk[cid] for cid in top_cands if cid in best_row_by_chunk]
        if not ordered:
            return []

        rerank_scores: list[float] | None = None
        if rerank_fn is not None or rerank_base_url is not None:
            docs = [f"{r['file_title']} ({r['page_or_sheet']}): {r['chunk_text']}" for r in ordered]
            rerank_scores = (
                rerank_fn(query, docs)
                if rerank_fn is not None
                else call_local_rerank(rerank_base_url, query, docs)
            )
            paired = sorted(
                zip(ordered, rerank_scores),
                key=lambda x: (x[1], fused[str(x[0]["chunk_id"])]),
                reverse=True,
            )
            ordered = [p[0] for p in paired]
            rerank_scores = [p[1] for p in paired]

        out: list[dict[str, Any]] = []
        for idx, r in enumerate(ordered[:top_k]):
            cid = str(r["chunk_id"])
            out.append(
                {
                    "chunk_id": cid,
                    "file_sha256": str(r["file_sha256"]),
                    "page_or_sheet": str(r["page_or_sheet"]),
                    "chunk_text": str(r["chunk_text"]),
                    "source_message_id": str(r["source_message_id"]),
                    "alias_id": str(r["alias_id"]),
                    "domain": str(r["domain"]),
                    "sensitivity": str(r["sensitivity"]),
                    "sent_at_unix": int(r["sent_at_unix"]),
                    "sent_time": str(r["sent_time"]),
                    "file_title": str(r["file_title"]),
                    "file_ext": str(r["file_ext"]),
                    "source_channel": str(r["source_channel"]),
                    "fts_rank": fts_ranks.get(cid),
                    "vec_rank": vec_ranks.get(cid),
                    "rrf_score": round(fused[cid], 6),
                    "rerank_score": round(rerank_scores[idx], 4) if rerank_scores is not None else None,
                }
            )
        return out
    finally:
        con.close()


def _sensitivity_allowed_list(max_sensitivity: str) -> list[str]:
    lvl = SENSITIVITY_LEVEL.get(max_sensitivity)
    if lvl is None:
        raise ValueError(f"invalid max_sensitivity: {max_sensitivity}")
    return [k for k, v in SENSITIVITY_LEVEL.items() if v <= lvl]


def hybrid_search(
    *,
    db_path: Path | str,
    query: str,
    max_sensitivity: str = "L2",
    allowed_domains: Sequence[str] | None = None,
    start_ts: int | None = None,
    end_ts: int | None = None,
    top_k: int = 8,
    fts_limit: int = 60,
    vec_limit: int = 40,
    fts_weight: float = 1.35,
    vec_weight: float = 1.0,
    embed_base_url: str | None = None,
    rerank_base_url: str | None = None,
    embed_fn: Callable[[list[str]], list[list[float]]] | None = None,
    rerank_fn: Callable[[str, list[str]], list[float]] | None = None,
    dim: int = DEFAULT_DIM,
) -> dict[str, Any]:
    """Execute pre-filtered FTS5 + sqlite-vec float32 + optional local Rerank hybrid search."""
    t0 = time.time()
    allowed_sens = _sensitivity_allowed_list(max_sensitivity)

    filter_clauses = [f"e.sensitivity IN ({','.join('?' for _ in allowed_sens)})"]
    filter_params: list[Any] = list(allowed_sens)
    if allowed_domains is not None:
        doms = list(allowed_domains)
        if not doms:
            return {"results": [], "meta": {"elapsed_ms": 0.0, "total_candidates": 0, "max_sensitivity": max_sensitivity}}
        filter_clauses.append(f"e.domain IN ({','.join('?' for _ in doms)})")
        filter_params.extend(doms)
    if start_ts is not None:
        filter_clauses.append("e.end_ts >= ?")
        filter_params.append(int(start_ts))
    if end_ts is not None:
        filter_clauses.append("e.start_ts <= ?")
        filter_params.append(int(end_ts))
    where_sql = " AND ".join(filter_clauses)

    want_vec = embed_fn is not None or embed_base_url is not None
    if want_vec:
        con = connect_with_vec(db_path, read_only=True)
    else:
        p = Path(db_path).resolve()
        con = sqlite3.connect(p.as_uri() + "?mode=ro", uri=True)
        con.execute("PRAGMA query_only=ON")
    con.row_factory = sqlite3.Row
    try:
        # 1. Primary Recall: FTS5 Chinese-bigram BM25 with hard pre-filter
        fts_tokens = build_cjk_bigram_search_text(query).split()
        fts_ranks: dict[str, int] = {}
        if fts_tokens:
            # Use OR across unique bigram/alnum tokens for broad recall; BM25 ranks higher match overlap first
            uniq_toks = list(dict.fromkeys(fts_tokens))[:24]
            match_expr = " OR ".join(f'"{t.replace(chr(34), "")}"' for t in uniq_toks if t)
            if match_expr:
                rows = con.execute(
                    f"""
                    SELECT e.episode_id, bm25(episodes_fts) AS rank_score
                    FROM episodes_fts
                    JOIN episodes e ON e.rowid = episodes_fts.rowid
                    WHERE episodes_fts MATCH ? AND {where_sql}
                    ORDER BY rank_score ASC
                    LIMIT ?
                    """,
                    [match_expr] + filter_params + [fts_limit],
                ).fetchall()
                for idx, r in enumerate(rows, start=1):
                    fts_ranks[str(r["episode_id"])] = idx

        # 2. Secondary Recall: sqlite-vec float32 cosine KNN (filtered via eligible episode_id set!)
        vec_ranks: dict[str, int] = {}
        has_vec_table = bool(
            con.execute("SELECT 1 FROM sqlite_master WHERE name='episodes_vec'").fetchone()
        )
        if want_vec and has_vec_table:
            q_embed = (
                embed_fn([EMBED_QUERY_PREFIX + query])[0]
                if embed_fn is not None
                else call_local_embed(embed_base_url, [EMBED_QUERY_PREFIX + query], dim=dim)[0]
            )
            # Fetch raw KNN and intersect strictly with SQL-filtered eligible episodes (pre-filter enforced!)
            knn_k = max(vec_limit * 4, 160)
            knn_rows = con.execute(
                """
                SELECT m.episode_id, v.distance
                FROM episodes_vec v
                JOIN episode_vec_map m ON m.vec_rowid = v.rowid
                WHERE v.embedding MATCH ? AND k = ?
                ORDER BY v.distance ASC
                """,
                (pack_float32(q_embed), knn_k),
            ).fetchall()
            if knn_rows:
                knn_ids = [str(r["episode_id"]) for r in knn_rows]
                qmarks = ",".join("?" for _ in knn_ids)
                allowed_ids = {
                    str(r["episode_id"])
                    for r in con.execute(
                        f"SELECT e.episode_id FROM episodes e WHERE e.episode_id IN ({qmarks}) AND {where_sql}",
                        knn_ids + filter_params,
                    ).fetchall()
                }
                rank_i = 0
                for eid in knn_ids:
                    if eid in allowed_ids:
                        rank_i += 1
                        vec_ranks[eid] = rank_i
                        if rank_i >= vec_limit:
                            break

        # 3. Weighted Reciprocal Rank Fusion (FTS5 primary + Vector secondary)
        all_ids = set(fts_ranks) | set(vec_ranks)
        rrf_k = 60.0
        fused_scores: dict[str, float] = {}
        for eid in all_ids:
            sc = 0.0
            if eid in fts_ranks:
                sc += fts_weight / (rrf_k + fts_ranks[eid])
            if eid in vec_ranks:
                sc += vec_weight / (rrf_k + vec_ranks[eid])
            fused_scores[eid] = sc

        archive_max_date = None
        mrow = con.execute("SELECT value FROM metadata WHERE key='archive_max_date'").fetchone()
        if mrow:
            archive_max_date = str(mrow[0])

        top_candidates = sorted(fused_scores, key=lambda k: fused_scores[k], reverse=True)[: max(top_k * 3, 20)]
        if not top_candidates:
            return {
                "results": [],
                "meta": {
                    "archive_max_date": archive_max_date,
                    "elapsed_ms": round((time.time() - t0) * 1000, 1),
                    "fts_hits": len(fts_ranks),
                    "vec_hits": len(vec_ranks),
                    "reranked": False,
                    "max_sensitivity": max_sensitivity,
                    "allowed_domains": list(allowed_domains) if allowed_domains is not None else None,
                },
            }

        qmarks = ",".join("?" for _ in top_candidates)
        ep_map: dict[str, sqlite3.Row] = {
            str(r["episode_id"]): r
            for r in con.execute(
                f"SELECT * FROM episodes WHERE episode_id IN ({qmarks})", top_candidates
            ).fetchall()
        }

        ordered_rows = [ep_map[eid] for eid in top_candidates if eid in ep_map]

        # 4. Optional local Rerank
        rerank_scores: list[float] | None = None
        if rerank_fn is not None or rerank_base_url is not None:
            docs = [str(r["episode_text"]) for r in ordered_rows]
            rerank_scores = (
                rerank_fn(query, docs)
                if rerank_fn is not None
                else call_local_rerank(rerank_base_url, query, docs)
            )
            paired = sorted(
                zip(ordered_rows, rerank_scores),
                key=lambda x: (x[1], fused_scores[str(x[0]["episode_id"])]),
                reverse=True,
            )
            ordered_rows = [p[0] for p in paired]
            rerank_scores = [p[1] for p in paired]

        final_results: list[dict[str, Any]] = []
        for idx, r in enumerate(ordered_rows[:top_k]):
            eid = str(r["episode_id"])
            final_results.append(
                {
                    "episode_id": eid,
                    "alias_id": str(r["alias_id"]),
                    "category": str(r["category"]),
                    "tier": str(r["tier"]),
                    "domain": str(r["domain"]),
                    "sensitivity": str(r["sensitivity"]),
                    "start_date": str(r["start_date"]),
                    "end_date": str(r["end_date"]),
                    "start_ts": int(r["start_ts"]),
                    "end_ts": int(r["end_ts"]),
                    "message_count": int(r["message_count"]),
                    "owner_msg_count": int(r["owner_msg_count"]),
                    "g2_anchor_only": bool(r["g2_anchor_only"]),
                    "cold_expand_minutes": int(r["cold_expand_minutes"]),
                    "fts_rank": fts_ranks.get(eid),
                    "vec_rank": vec_ranks.get(eid),
                    "rrf_score": round(fused_scores[eid], 6),
                    "rerank_score": round(rerank_scores[idx], 4) if rerank_scores is not None else None,
                    "source_message_ids": json.loads(str(r["source_message_ids_json"])),
                    "episode_text": str(r["episode_text"]),
                }
            )

        return {
            "results": final_results,
            "meta": {
                "archive_max_date": archive_max_date,
                "elapsed_ms": round((time.time() - t0) * 1000, 1),
                "fts_hits": len(fts_ranks),
                "vec_hits": len(vec_ranks),
                "reranked": rerank_scores is not None,
                "max_sensitivity": max_sensitivity,
                "allowed_domains": list(allowed_domains) if allowed_domains is not None else None,
            },
        }
    finally:
        con.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="WP-M2 sqlite-vec float32 builder & benchmark.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    bld = sub.add_parser("build")
    bld.add_argument("--db", required=True)
    bld.add_argument("--embed-url", required=True)
    bld.add_argument("--model", default="Qwen/Qwen3-Embedding-0.6B")
    bld.add_argument("--dim", type=int, default=DEFAULT_DIM)
    bld.add_argument("--batch-size", type=int, default=32)
    bld.add_argument("--receipt-out", default=None)

    bld_docs = sub.add_parser("build-docs")
    bld_docs.add_argument("--db", required=True)
    bld_docs.add_argument("--embed-url", required=True)
    bld_docs.add_argument("--model", default="Qwen/Qwen3-Embedding-0.6B")
    bld_docs.add_argument("--dim", type=int, default=DEFAULT_DIM)
    bld_docs.add_argument("--batch-size", type=int, default=32)
    bld_docs.add_argument("--receipt-out", default=None)

    bench = sub.add_parser("bench-latency")
    bench.add_argument("--db", required=True)
    bench.add_argument("--embed-url", required=True)
    bench.add_argument("--rerank-url", default=None)
    bench.add_argument("--receipt-out", default=None)

    args = parser.parse_args(argv)
    if args.cmd == "build":
        receipt = build_episode_embeddings(
            db_path=args.db,
            embed_base_url=args.embed_url,
            model_name=args.model,
            dim=args.dim,
            batch_size=args.batch_size,
        )
        print(emit_desensitized_receipt(receipt, output_path=args.receipt_out))
        return 0
    if args.cmd == "build-docs":
        receipt = build_doc_chunk_embeddings(
            db_path=args.db,
            embed_base_url=args.embed_url,
            model_name=args.model,
            dim=args.dim,
            batch_size=args.batch_size,
        )
        print(emit_desensitized_receipt(receipt, output_path=args.receipt_out))
        return 0
    if args.cmd == "bench-latency":
        # Synthetic generic probes ONLY (zero personal content!) to verify P50/P95 & L3 pre-filter
        probes = [
            "报销 发票 金额",
            "方案 决定 预算",
            "快递 地址 预约",
            "模型 部署 显存",
            "体检 报告 复查",
        ]
        latencies = []
        l2_returned_l3 = 0
        l2_doc_returned_l3 = 0
        doc_hits_total = 0
        for q in probes:
            res = hybrid_search(
                db_path=args.db,
                query=q,
                max_sensitivity="L2",
                embed_base_url=args.embed_url,
                rerank_base_url=args.rerank_url,
                top_k=8,
            )
            latencies.append(res["meta"]["elapsed_ms"])
            l2_returned_l3 += sum(1 for r in res["results"] if r["sensitivity"] == "L3")
            dres = search_document_chunks(
                db_path=args.db,
                query=q,
                max_sensitivity="L2",
                embed_base_url=args.embed_url,
                rerank_base_url=args.rerank_url,
                top_k=5,
            )
            doc_hits_total += len(dres)
            l2_doc_returned_l3 += sum(1 for r in dres if r["sensitivity"] == "L3")
        latencies.sort()
        receipt = {
            "stage": "wp_m2_latency_and_isolation_check",
            "probes_run": len(probes),
            "rerank_enabled": bool(args.rerank_url),
            "p50_ms": latencies[len(latencies) // 2],
            "p95_ms": latencies[-1],
            "l2_query_leaked_l3_count": l2_returned_l3,
            "l2_doc_leaked_l3_count": l2_doc_returned_l3,
            "doc_hits_total": doc_hits_total,
            "isolation_passed": (l2_returned_l3 == 0 and l2_doc_returned_l3 == 0),
        }
        print(emit_desensitized_receipt(receipt, output_path=args.receipt_out))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

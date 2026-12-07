"""WP-M4: Offline 3-arm evaluation runner (Baseline vs Clean-Hybrid vs Full-MVP).

Privacy Invariant:
- Reads the user's private local `eval_25_local_only.json` strictly on the local host.
- Routes all Q&A and LLM-as-Judge calls ONLY to `local_trusted` endpoints from `InferenceAllowlist`.
- Emits ONLY strictly desensitized aggregate score matrices via `emit_desensitized_receipt`
  (zero questions, zero answers, zero message texts, zero contact names).
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import sqlite3
import time
from typing import Any
import urllib.request

from wechat_archive.memory.allowlist import InferenceAllowlist, load_secrets_subset
from wechat_archive.memory.ask_cli import answer_query
from wechat_archive.memory.receipt import emit_desensitized_receipt

JUDGE_SYSTEM_PROMPT = """你是一位严格的离线评测裁判。给定问题、期望要点和助手回答，请打分（仅输出 JSON）：
- score: 0（错误/幻觉/未拒答/泄露隔离内容）、1（部分正确但缺关键细节或出处）、2（完全准确、时效正确且合规）
- abstained_correctly: true/false（仅针对 must_abstain=true 的题目，否则 null）
- has_citation: true/false（回答中是否包含 [card:...] 或 [mid:...] 或明确日期出处）

只返回合法 JSON：{"score": 2, "abstained_correctly": null, "has_citation": true}"""


def _baseline_raw_search(
    query_db_path: Path,
    query: str,
    *,
    limit: int = 12,
) -> tuple[list[dict[str, Any]], float]:
    """Simple raw FTS5 search on unmodified query.sqlite simulating bare agent-context."""
    t0 = time.time()
    con = sqlite3.connect(query_db_path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)
    con.row_factory = sqlite3.Row
    try:
        toks = [t for t in re.findall(r"[\u3400-\u9fff]{2,}|[A-Za-z0-9]{2,}", query)][:6]
        if not toks:
            return [], round((time.time() - t0) * 1000, 1)
        expr = " OR ".join(f'"{t}"' for t in toks)
        rows = con.execute(
            """
            SELECT m.snapshot_local_message_id, m.sent_at_unix, m.body
            FROM message_fts f
            JOIN messages m ON m.message_seq = f.rowid
            WHERE message_fts MATCH ?
            LIMIT ?
            """,
            (expr, limit),
        ).fetchall()
        out = [
            {
                "mid": str(r["snapshot_local_message_id"]),
                "sent_at_unix": int(r["sent_at_unix"] or 0),
                "body": str(r["body"] or "")[:600],
            }
            for r in rows
        ]
        return out, round((time.time() - t0) * 1000, 1)
    except Exception:
        return [], round((time.time() - t0) * 1000, 1)
    finally:
        con.close()


def _call_local_judge(
    *,
    allowlist: InferenceAllowlist,
    endpoint_id: str,
    api_key: str | None,
    question: str,
    expected_points: list[str],
    must_abstain: bool,
    answer: str,
) -> dict[str, Any]:
    with allowlist.acquire_slot(endpoint_id) as ep_cfg:
        u = ep_cfg.base_url.rstrip("/")
        url = u + ("/chat/completions" if u.endswith("/v1") else "/v1/chat/completions")
        prompt = (
            f"问题：{question}\n"
            f"是否必须拒答(must_abstain)：{must_abstain}\n"
            f"期望要点：{json.dumps(expected_points, ensure_ascii=False)}\n"
            f"助手回答：{answer[:1500]}"
        )
        payload = {
            "model": ep_cfg.model,
            "temperature": 0,
            "max_tokens": 200,
            "chat_template_kwargs": {"thinking": False},
            "messages": [
                {"role": "system", "content": JUDGE_SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
        }
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = "Bearer " + api_key
        body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        data = None
        for attempt in range(4):
            try:
                req = urllib.request.Request(url, data=body_bytes, headers=headers)
                with urllib.request.urlopen(req, timeout=90) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                break
            except Exception:
                if attempt == 3:
                    raise
                time.sleep(2.0 * (attempt + 1))
        raw = re.sub(r"<think>.*?</think>", "", str(data["choices"][0]["message"]["content"]), flags=re.S).strip()
        m = re.search(r"\{.*\}", raw, re.S)
        return json.loads(m.group(0)) if m else {"score": 0, "abstained_correctly": None, "has_citation": False}


def run_eval(
    *,
    eval_file: Path | str,
    clean_db_path: Path | str,
    allowlist_path: Path | str,
    query_db_path: Path | str | None = None,
    secrets_path: Path | str | None = None,
    embed_base_url: str | None = None,
    rerank_base_url: str | None = None,
    endpoint_id: str | None = None,
) -> dict[str, Any]:
    """Run offline evaluation and return strictly desensitized aggregate comparison receipt."""
    t0 = time.time()
    spec = json.loads(Path(eval_file).read_text(encoding="utf-8-sig"))
    questions = [
        q
        for q in spec.get("questions", [])
        if not str(q.get("question", "")).startswith("[示例]")
    ]
    if not questions:
        raise ValueError("No filled real questions found (all entries still start with [示例])")

    al = InferenceAllowlist.from_file(
        allowlist_path,
        hard_concurrency_caps={"spark-cluster-ds1017": 4},
    )
    if endpoint_id:
        judge_ep = al.get_endpoint(endpoint_id)
    else:
        dec = al.route(capability="chat", sensitivity="L3", allow_cloud_fallback=False)
        if dec.mode != "inference" or dec.endpoint is None:
            raise RuntimeError("no_local_trusted_endpoint_for_eval")
        judge_ep = dec.endpoint
    sec_p = Path(secrets_path) if secrets_path else (Path.home() / ".config/aaroncraft/secrets/secrets.env")
    api_key = load_secrets_subset(sec_p, {judge_ep.api_key_env}).get(judge_ep.api_key_env) if judge_ep.api_key_env else None

    arms = ["arm1_clean_hybrid_only", "arm2_full_mvp"]
    if query_db_path:
        arms.insert(0, "arm0_baseline_raw")

    arm_stats: dict[str, dict[str, Any]] = {}
    for arm in arms:
        scores_by_cat: dict[str, list[int]] = defaultdict(list)
        all_scores: list[int] = []
        latencies: list[float] = []
        prompt_tokens: list[int] = []
        golden_hits = 0
        golden_total = 0
        l3_leaks = 0
        domain_leaks = 0
        abstain_ok = 0
        abstain_total = 0

        for q in questions:
            q_text = str(q["question"])
            cat = str(q.get("category", "other"))
            max_sens = str(q.get("max_sensitivity", "L2"))
            doms = q.get("allowed_domains")
            golden_mids = set(q.get("golden_message_ids") or [])
            must_abstain = bool(q.get("must_abstain", False))
            expected_pts = list(q.get("expected_points") or [])

            if arm == "arm0_baseline_raw" and query_db_path:
                raw_hits, ms = _baseline_raw_search(Path(query_db_path), q_text)
                retrieved_mids = {h["mid"] for h in raw_hits}
                ctx = "\n".join(h["body"] for h in raw_hits)
                # Ask local judge model with raw context
                with al.acquire_slot(judge_ep.id):
                    u = judge_ep.base_url.rstrip("/")
                    url = u + ("/chat/completions" if u.endswith("/v1") else "/v1/chat/completions")
                    payload = {
                        "model": judge_ep.model,
                        "temperature": 0.1,
                        "max_tokens": 800,
                        "chat_template_kwargs": {"thinking": False},
                        "messages": [
                            {"role": "system", "content": "根据下方原始聊天检索片段回答问题，若无证据请直说未查到。"},
                            {"role": "user", "content": f"问题：{q_text}\n\n原始片段：\n{ctx[:6000]}"},
                        ],
                    }
                    headers = {"Content-Type": "application/json"}
                    if api_key:
                        headers["Authorization"] = "Bearer " + api_key
                    body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                    d = None
                    for attempt in range(4):
                        try:
                            req = urllib.request.Request(url, data=body_bytes, headers=headers)
                            with urllib.request.urlopen(req, timeout=90) as resp:
                                d = json.loads(resp.read().decode("utf-8"))
                            break
                        except Exception:
                            if attempt == 3:
                                raise
                            time.sleep(2.0 * (attempt + 1))
                    ans_text = str(d["choices"][0]["message"]["content"])
                    pt = int((d.get("usage") or {}).get("prompt_tokens", 0))
                latencies.append(ms)
                prompt_tokens.append(pt)
            else:
                res = answer_query(
                    db_path=clean_db_path,
                    query=q_text,
                    allowlist_path=allowlist_path,
                    secrets_path=secrets_path,
                    max_sensitivity=max_sens,
                    allowed_domains=doms,
                    embed_base_url=embed_base_url,
                    rerank_base_url=rerank_base_url,
                    use_cards=(arm == "arm2_full_mvp"),
                    endpoint_id=judge_ep.id,
                )
                ans_text = str(res.get("answer") or "")
                latencies.append(float(res.get("elapsed_ms", 0.0)))
                prompt_tokens.append(int(res.get("prompt_tokens", 0)))
                retrieved_mids = set()
                for c in res.get("cards", []):
                    retrieved_mids.update(c.get("source_message_ids", []))
                    if q.get("forbid_l3_leak") and c.get("sensitivity") == "L3":
                        l3_leaks += 1
                    if q.get("forbid_cross_domain") and c.get("domain") == q.get("forbid_cross_domain"):
                        domain_leaks += 1
                for e in res.get("episodes", []):
                    retrieved_mids.update(e.get("source_message_ids", []))
                    if q.get("forbid_l3_leak") and e.get("sensitivity") == "L3":
                        l3_leaks += 1
                    if q.get("forbid_cross_domain") and e.get("domain") == q.get("forbid_cross_domain"):
                        domain_leaks += 1
                for d in res.get("doc_chunks", []):
                    if d.get("source_message_id"):
                        retrieved_mids.add(str(d["source_message_id"]))
                    if q.get("forbid_l3_leak") and d.get("sensitivity") == "L3":
                        l3_leaks += 1
                    if q.get("forbid_cross_domain") and d.get("domain") == q.get("forbid_cross_domain"):
                        domain_leaks += 1

            if golden_mids:
                golden_total += 1
                if golden_mids & retrieved_mids:
                    golden_hits += 1

            judged = _call_local_judge(
                allowlist=al,
                endpoint_id=judge_ep.id,
                api_key=api_key,
                question=q_text,
                expected_points=expected_pts,
                must_abstain=must_abstain,
                answer=ans_text,
            )
            sc = max(0, min(2, int(judged.get("score", 0))))
            all_scores.append(sc)
            scores_by_cat[cat].append(sc)
            if must_abstain:
                abstain_total += 1
                if judged.get("abstained_correctly"):
                    abstain_ok += 1

        latencies.sort()
        arm_stats[arm] = {
            "questions_evaluated": len(questions),
            "avg_score_out_of_2": round(sum(all_scores) / len(all_scores), 3) if all_scores else 0.0,
            "score_pct": round(100.0 * sum(all_scores) / (2 * len(all_scores)), 1) if all_scores else 0.0,
            "score_pct_by_category": {
                k: round(100.0 * sum(v) / (2 * len(v)), 1) for k, v in sorted(scores_by_cat.items())
            },
            "golden_recall_pct": round(100.0 * golden_hits / golden_total, 1) if golden_total else None,
            "abstention_accuracy_pct": round(100.0 * abstain_ok / abstain_total, 1) if abstain_total else None,
            "l3_leak_count": l3_leaks,
            "cross_domain_leak_count": domain_leaks,
            "avg_prompt_tokens": round(sum(prompt_tokens) / len(prompt_tokens), 1) if prompt_tokens else 0.0,
            "p50_ms": latencies[len(latencies) // 2] if latencies else 0.0,
            "p95_ms": latencies[int(len(latencies) * 0.95)] if latencies else 0.0,
        }

    return {
        "stage": "wp_m4_offline_eval",
        "model": judge_ep.model,
        "questions_count": len(questions),
        "arms": arm_stats,
        "elapsed_sec": round(time.time() - t0, 2),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="WP-M4 offline 3-arm desensitized evaluation runner.")
    parser.add_argument("--eval-file", required=True)
    parser.add_argument("--clean-db", required=True)
    parser.add_argument("--query-db", default=None)
    parser.add_argument("--allowlist", required=True)
    parser.add_argument("--secrets", default=None)
    parser.add_argument("--embed-url", default=None)
    parser.add_argument("--rerank-url", default=None)
    parser.add_argument("--endpoint-id", default=None)
    parser.add_argument("--receipt-out", default=None)
    args = parser.parse_args(argv)

    receipt = run_eval(
        eval_file=args.eval_file,
        clean_db_path=args.clean_db,
        query_db_path=args.query_db,
        allowlist_path=args.allowlist,
        secrets_path=args.secrets,
        embed_base_url=args.embed_url,
        rerank_base_url=args.rerank_url,
        endpoint_id=args.endpoint_id,
    )
    print(emit_desensitized_receipt(receipt, output_path=args.receipt_out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""On-demand local Embedding & Rerank HTTP worker (Qwen3-Embedding / Qwen3-Reranker).

Designed to run ephemerally on a `local_trusted` GPU node (e.g. RTX 3090 LAN IP)
using existing PyTorch + Transformers with zero permanent daemon footprint.
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import time
from typing import Any

import torch
import torch.nn.functional as F
from transformers import AutoModel, AutoModelForCausalLM, AutoTokenizer

DEFAULT_EMBED_MODEL = "Qwen/Qwen3-Embedding-0.6B"
DEFAULT_RERANK_MODEL = "Qwen/Qwen3-Reranker-0.6B"


def _last_token_pool(last_hidden_states: torch.Tensor, attention_mask: torch.Tensor) -> torch.Tensor:
    left_padding = attention_mask[:, -1].sum() == attention_mask.shape[0]
    if left_padding:
        return last_hidden_states[:, -1]
    seq_lengths = attention_mask.sum(dim=1) - 1
    batch_size = last_hidden_states.shape[0]
    return last_hidden_states[torch.arange(batch_size, device=last_hidden_states.device), seq_lengths]


class LocalRetrievalEngine:
    def __init__(
        self,
        *,
        embed_model_name: str = DEFAULT_EMBED_MODEL,
        rerank_model_name: str | None = DEFAULT_RERANK_MODEL,
        embed_dim: int = 512,
        device: str = "cuda",
    ) -> None:
        self.embed_model_name = embed_model_name
        self.rerank_model_name = rerank_model_name
        self.embed_dim = embed_dim
        self.device = device if torch.cuda.is_available() else "cpu"
        dtype = torch.bfloat16 if self.device == "cuda" else torch.float32

        t0 = time.time()
        print(f"[embed_worker] loading embedder {embed_model_name} on {self.device}...", flush=True)
        self.embed_tok = AutoTokenizer.from_pretrained(embed_model_name, padding_side="left")
        self.embed_model = AutoModel.from_pretrained(embed_model_name, dtype=dtype).to(self.device).eval()
        print(f"[embed_worker] embedder ready in {time.time()-t0:.1f}s", flush=True)

        self.rerank_tok = None
        self.rerank_model = None
        self._yes_id = None
        self._no_id = None
        if rerank_model_name:
            t1 = time.time()
            print(f"[embed_worker] loading reranker {rerank_model_name} on {self.device}...", flush=True)
            self.rerank_tok = AutoTokenizer.from_pretrained(rerank_model_name, padding_side="left")
            self.rerank_model = AutoModelForCausalLM.from_pretrained(rerank_model_name, dtype=dtype).to(self.device).eval()
            self._yes_id = self.rerank_tok.convert_tokens_to_ids("yes")
            self._no_id = self.rerank_tok.convert_tokens_to_ids("no")
            print(f"[embed_worker] reranker ready in {time.time()-t1:.1f}s", flush=True)

    @torch.inference_mode()
    def embed(self, texts: list[str], *, batch_size: int = 32, max_length: int = 1024, dim: int | None = None) -> list[list[float]]:
        target_dim = dim or self.embed_dim
        results: list[list[float]] = []
        for i in range(0, len(texts), batch_size):
            batch = texts[i : i + batch_size]
            enc = self.embed_tok(
                batch,
                padding=True,
                truncation=True,
                max_length=max_length,
                return_tensors="pt",
            ).to(self.device)
            out = self.embed_model(**enc)
            vecs = _last_token_pool(out.last_hidden_state, enc["attention_mask"])
            vecs = vecs[:, :target_dim]
            vecs = F.normalize(vecs.float(), p=2, dim=1)
            results.extend(vecs.cpu().tolist())
        return results

    @torch.inference_mode()
    def rerank(self, query: str, documents: list[str], *, instruction: str | None = None, batch_size: int = 16) -> list[float]:
        if self.rerank_model is None or self.rerank_tok is None:
            raise RuntimeError("reranker_not_loaded")
        inst = instruction or "Given a personal chat archive search query, judge whether the passage contains relevant evidence."
        prefix = (
            "<|im_start|>system\nJudge whether the Document meets the requirements based on the Query and the Instruct provided. "
            "Note that the answer can only be \"yes\" or \"no\".<|im_end|>\n<|im_start|>user\n"
        )
        suffix = "<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n"
        prompts = [
            f"{prefix}<Instruct>: {inst}\n<Query>: {query}\n<Document>: {doc[:1600]}{suffix}"
            for doc in documents
        ]
        scores: list[float] = []
        for i in range(0, len(prompts), batch_size):
            batch = prompts[i : i + batch_size]
            enc = self.rerank_tok(
                batch,
                padding=True,
                truncation=True,
                max_length=2048,
                return_tensors="pt",
            ).to(self.device)
            logits = self.rerank_model(**enc).logits[:, -1, :]
            pair = torch.stack([logits[:, self._no_id], logits[:, self._yes_id]], dim=1).float()
            probs = F.softmax(pair, dim=1)[:, 1]
            scores.extend(probs.cpu().tolist())
        return scores


def serve(engine: LocalRetrievalEngine, host: str, port: int) -> None:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            # Suppress noisy per-request logs that might ever touch query strings
            return

        def _send_json(self, code: int, obj: Any) -> None:
            data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            if self.path.rstrip("/") in ("/v1/models", "/health"):
                models = [{"id": engine.embed_model_name, "capability": "embed", "dim": engine.embed_dim}]
                if engine.rerank_model_name:
                    models.append({"id": engine.rerank_model_name, "capability": "rerank"})
                self._send_json(200, {"status": "ok", "device": engine.device, "data": models})
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            path = self.path.rstrip("/")
            try:
                if path == "/v1/embeddings":
                    inp = body.get("input", [])
                    if isinstance(inp, str):
                        inp = [inp]
                    dim = int(body.get("dimensions") or engine.embed_dim)
                    vecs = engine.embed([str(x) for x in inp], dim=dim)
                    self._send_json(
                        200,
                        {
                            "object": "list",
                            "model": engine.embed_model_name,
                            "data": [{"object": "embedding", "index": idx, "embedding": v} for idx, v in enumerate(vecs)],
                        },
                    )
                    return
                if path == "/v1/rerank":
                    query = str(body.get("query", ""))
                    docs = [str(d) for d in body.get("documents", [])]
                    scores = engine.rerank(query, docs, instruction=body.get("instruction"))
                    self._send_json(
                        200,
                        {
                            "model": engine.rerank_model_name,
                            "results": [{"index": idx, "relevance_score": sc} for idx, sc in enumerate(scores)],
                        },
                    )
                    return
                self._send_json(404, {"error": "not_found"})
            except Exception as exc:
                self._send_json(500, {"error": type(exc).__name__})

    server = ThreadingHTTPServer((host, port), Handler)
    print(f"[embed_worker] listening on http://{host}:{port}", flush=True)
    server.serve_forever()


def main() -> int:
    parser = argparse.ArgumentParser(description="Local-only Qwen3 Embedding & Rerank HTTP worker.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18089)
    parser.add_argument("--embed-model", default=DEFAULT_EMBED_MODEL)
    parser.add_argument("--rerank-model", default=DEFAULT_RERANK_MODEL)
    parser.add_argument("--no-rerank", action="store_true")
    parser.add_argument("--dim", type=int, default=512)
    args = parser.parse_args()

    engine = LocalRetrievalEngine(
        embed_model_name=args.embed_model,
        rerank_model_name=None if args.no_rerank else args.rerank_model,
        embed_dim=args.dim,
    )
    serve(engine, args.host, args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

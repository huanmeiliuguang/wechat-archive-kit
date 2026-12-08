"""Parallel image OCR across user-configured loopback-only SSH-forwarded local vision nodes."""
import argparse
import json
import os
import re
import socket
import sqlite3
import subprocess
import time
import urllib.error
import urllib.request
from collections import Counter
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from hashlib import sha256
from http.client import HTTPException
from pathlib import Path
from threading import Lock

import archive_media_ocr as o

DEFAULT_MODEL = "Qwen3.8-Flash-Next"
DEFAULT_REMOTE_PORT = 8897


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def load_nodes_config(config_path, model_override=None):
    raw = json.loads(Path(config_path).read_text(encoding="utf-8"))
    model = model_override or raw.get("model") or DEFAULT_MODEL
    nodes = {}
    for entry in raw.get("nodes", []):
        if not entry.get("enabled", True):
            continue
        port = int(entry["port"])
        if not (1024 <= port <= 65535):
            raise ValueError(f"invalid_loopback_port:{port}")
        if port in nodes:
            raise ValueError(f"duplicate_loopback_port:{port}")
        nodes[port] = {
            "port": port,
            "remote_port": int(entry.get("remote_port", DEFAULT_REMOTE_PORT)),
            "ssh_alias": str(entry["ssh_alias"]).strip(),
            "provider": str(entry.get("provider") or f"qwen-port-{port}").strip(),
            "capacity": max(1, int(entry.get("capacity", 8))),
        }
    if not nodes:
        raise ValueError("no_enabled_ocr_nodes")
    return model, nodes


def request_loopback(port, valid_ports, path, payload=None):
    if port not in valid_ports:
        raise ValueError(f"unconfigured_port:{port}")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    url = f"http://127.0.0.1:{port}/v1/{path}"
    raw = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(url, data=raw, headers={"Content-Type": "application/json"})
    with opener.open(req, timeout=180 if raw else 6) as response:
        return json.load(response)


def ensure_tunnel(node, valid_ports, model, tunnel_guard):
    port = node["port"]
    with tunnel_guard:
        try:
            ids = request_loopback(port, valid_ports, "models")
        except urllib.error.URLError:
            with socket.socket() as sock:
                if sock.connect_ex(("127.0.0.1", port)) == 0:
                    raise
            ssh_bin = "ssh.exe" if os.name == "nt" else "ssh"
            kwargs = {
                "stdin": subprocess.DEVNULL,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
            }
            if os.name == "nt":
                kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
            subprocess.Popen(
                [
                    ssh_bin,
                    "-N",
                    "-T",
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "StrictHostKeyChecking=yes",
                    "-o",
                    "ExitOnForwardFailure=yes",
                    "-o",
                    "ServerAliveInterval=30",
                    "-o",
                    "ServerAliveCountMax=3",
                    "-L",
                    f"127.0.0.1:{port}:127.0.0.1:{node['remote_port']}",
                    node["ssh_alias"],
                ],
                **kwargs,
            )
            time.sleep(2)
            ids = request_loopback(port, valid_ports, "models")
        if model not in [v["id"] for v in ids["data"]]:
            raise ValueError("unexpected_model")


def make_client(port, valid_ports, model, guard, metrics, peak):
    def invoke(payload):
        clean = {k: payload[k] for k in ("messages", "response_format", "temperature")}
        clean.update(model=model, max_tokens=4096)
        with guard:
            metrics["req", port] += 1
            metrics["active", port] += 1
            peak[port] = max(peak[port], metrics["active", port])
        try:
            reply = request_loopback(port, valid_ports, "chat/completions", clean)
            choice = reply["choices"][0]
            if not (choice["message"].get("content") or "").strip():
                with guard:
                    metrics["empty", port] += 1
                raise ValueError("empty_content")
            if reply.get("model") != model:
                raise ValueError("unexpected_model")
            return reply
        except urllib.error.HTTPError as error:
            with guard:
                metrics[str(error.code), port] += 1
            raise
        finally:
            with guard:
                metrics["active", port] -= 1

    return invoke


def grams(text):
    return {
        s[i:i + 4]
        for s in re.findall(r"[\u3400-\u9fff]+", re.sub(r"\s+", "", text))
        for i in range(len(s) - 3)
    }


def sample(nodes, model, reference_db, sample_dir, count=16):
    valid_ports = tuple(nodes.keys())
    tunnel_guards = {port: Lock() for port in valid_ports}
    guard = Lock()
    metrics = Counter()
    peak = Counter()

    ref_db = sqlite3.connect(Path(reference_db).resolve().as_uri() + "?mode=ro", uri=True)
    rows = ref_db.execute("select num,ref,deep,wire_sha from item order by num").fetchall()
    ref_db.close()
    rows = sorted(rows, key=lambda row: not bool(grams(row[1])))[:count]

    def test(pair):
        i, row = pair
        num, ref, deep, digest = row
        buf = (Path(sample_dir) / f"{num:02}.jpg").read_bytes()
        assert sha256(buf).hexdigest() == digest
        port = valid_ports[i % len(valid_ports)]
        tile = o.transcribe_tile(
            make_client(port, valid_ports, model, guard, metrics, peak),
            buf,
            False,
            model=model,
        )
        expected = grams(ref)
        return (
            len(expected),
            len(expected & grams(tile["text"])),
            len(expected & grams(json.loads(deep)["ocr"])),
            tile["status"],
        )

    for port in valid_ports:
        ensure_tunnel(nodes[port], valid_ports, model, tunnel_guards[port])

    start = time.monotonic()
    with ThreadPoolExecutor(4) as pool:
        jobs = [pool.submit(test, row) for row in enumerate(rows)]
        data = []
        for job in jobs:
            try:
                data.append(job.result())
            except Exception as ex:
                print(
                    "sample_error",
                    type(ex).__name__,
                    str(ex)[:55] if isinstance(ex, ValueError) else "",
                    flush=True,
                )
    summary = dict(
        ports=list(valid_ports),
        n=len(rows),
        valid=len(data),
        reference_images=sum(a > 0 for a, b, c, s in data),
        qwen_match_images=sum(b > 0 for a, b, c, s in data),
        baseline_match_images=sum(c > 0 for a, b, c, s in data),
        qwen_grams=sum(b for a, b, c, s in data),
        baseline_grams=sum(c for a, b, c, s in data),
        states=dict(Counter(s for a, b, c, s in data)),
        seconds=round(time.monotonic() - start, 1),
        http400=sum(metrics["400", p] for p in valid_ports),
        empty=sum(metrics["empty", p] for p in valid_ports),
    )
    summary["passed"] = (
        len(data) == count
        and not summary["http400"]
        and not summary["empty"]
        and summary["qwen_match_images"] >= summary["baseline_match_images"]
        and summary["qwen_grams"] >= 0.85 * summary["baseline_grams"]
    )
    print(json.dumps(summary), flush=True)
    return summary


def run(db_path, nodes, model):
    valid_ports = tuple(nodes.keys())
    capacity = {p: nodes[p]["capacity"] for p in valid_ports}
    tunnel_guards = {p: Lock() for p in valid_ports}
    guard = Lock()
    metrics = Counter()
    peak = Counter()

    revision = o.sha(Path(__file__).read_bytes() + o.PIPELINE.encode())
    db = o.connect(db_path)
    pools = {p: ThreadPoolExecutor(capacity[p]) for p in valid_ports}
    inflight = {}
    blocked_until = Counter()
    successes = Counter()
    start = time.monotonic()
    last_stat = start
    half_hour_recorded = False

    def reserve(count):
        # Leave head rows untouched for a co-running primary local OCR worker.
        db.execute("begin immediate")
        try:
            rows = db.execute(
                """select a.h,coalesce(b.path,a.path),coalesce(b.off,a.off),a.n,w.reason
                from image_ocr_work w indexed by image_ocr_queue
                join asset a on a.kind='image' and a.h=w.h left join batch_spool b on b.h=w.h
                where w.state='queued' and w.priority>=0 order by w.priority,w.h limit ? offset 48""",
                (count + 12,),
            ).fetchall()
            rows = rows[: max(0, len(rows) - 12)]
            db.executemany(
                "update image_ocr_work set state='processing_qwen' where h=? and state='queued'",
                [(r[0],) for r in rows],
            )
            db.commit()
            return rows
        except BaseException:
            db.rollback()
            raise

    def recognize(row, port):
        doc = o.process_image(
            row,
            make_client(port, valid_ports, model, guard, metrics, peak),
            model=model,
        )
        doc["vision"]["config"].update(
            model=model,
            provider=nodes[port]["provider"],
            pipeline_sha256=revision,
            pipeline_version="qwen38-ocr-v1",
        )
        return o.encode(doc)

    def write_stats(window=None):
        now = time.monotonic()
        with guard:
            stat = dict(
                window=window,
                started_epoch=round(time.time() - (now - start)),
                capacity=capacity,
                elapsed=round(now - start, 1),
                nodes={
                    p: dict(
                        done=successes[p],
                        requests=metrics["req", p],
                        timeouts=metrics["timeout", p],
                        peak=peak[p],
                        active=metrics["active", p],
                        empty=metrics["empty", p],
                        http400=metrics["400", p],
                    )
                    for p in valid_ports
                },
            )
        with (db_path.parent / "qwen-throughput.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps(stat) + "\n")
        print(json.dumps(stat), flush=True)

    with o.single_worker(db_path.parent, "qwen-dual"):
        with db:
            db.execute("update image_ocr_work set state='queued' where state='processing_qwen'")
        while True:
            for port in valid_ports:
                slots = capacity[port] - sum(p == port for p, h in inflight.values())
                if not slots or time.monotonic() < blocked_until[port] or (db_path.parent / "pause-qwen").exists():
                    continue
                if blocked_until[port]:
                    try:
                        ensure_tunnel(nodes[port], valid_ports, model, tunnel_guards[port])
                    except (OSError, ValueError):
                        blocked_until[port] = time.monotonic() + 30
                        continue
                    blocked_until[port] = 0
                for row in reserve(slots):
                    inflight[pools[port].submit(recognize, row, port)] = (port, row[0])
            if not inflight:
                if (
                    (db_path.parent / "pause-qwen").exists()
                    or not db.execute(
                        "select 1 from image_ocr_work where state='queued' and priority>=0 limit 1 offset 60"
                    ).fetchone()
                ):
                    break
                time.sleep(2)
                continue
            finished, _ = wait(inflight, timeout=3, return_when=FIRST_COMPLETED)
            for future in finished:
                port, h = inflight.pop(future)
                try:
                    body = future.result()
                except (ValueError, KeyError, TypeError, IndexError, OSError, HTTPException) as e:
                    if (
                        isinstance(e, TimeoutError)
                        or isinstance(getattr(e, "reason", None), TimeoutError)
                        or getattr(e, "code", None) in {408, 504}
                    ):
                        metrics["timeout", port] += 1
                    network = isinstance(e, (urllib.error.URLError, ConnectionError, TimeoutError, HTTPException))
                    blocked_until[port] = time.monotonic() + (15 if network else 0)
                    # Malformed replies fall back to the head of the queue for primary worker retry.
                    with db:
                        db.execute(
                            "update image_ocr_work set state='queued',priority=case when ? then priority else -1 end where h=? and state='processing_qwen'",
                            (network, h),
                        )
                    print("retry", port, type(e).__name__, getattr(e, "code", None), flush=True)
                    continue
                with db:
                    changed = db.execute(
                        "update image_ocr_work set state='done',pipeline=?,attempts=attempts+1,issue=null where h=? and state='processing_qwen'",
                        (revision, h),
                    ).rowcount
                    if changed:
                        db.execute(
                            "insert into result values(?,?,?,?,?)",
                            ("image", h, revision, body, o.sha(body.encode())),
                        )
                        successes[port] += 1
            if not half_hour_recorded and time.monotonic() - start >= 1800:
                write_stats("first_30_min")
                half_hour_recorded = True
            if time.monotonic() - last_stat >= 60:
                write_stats()
                last_stat = time.monotonic()
        write_stats()
    for pool in pools.values():
        pool.shutdown()
    db.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True, help="Path to derived working media.sqlite.")
    parser.add_argument("--nodes-config", type=Path, required=True, help="Path to local JSON node topology (see config/ocr_nodes.example.json).")
    parser.add_argument("--model", type=str, default=None, help="Override vision model ID from nodes config.")
    parser.add_argument("--reference-db", type=Path, default=None, help="Optional comparison.sqlite for pre-run sample gate.")
    parser.add_argument("--sample-dir", type=Path, default=None, help="Optional directory containing numbered sample JPEGs.")
    parser.add_argument("--sample-count", type=int, default=16)
    parser.add_argument("--run", action="store_true", help="Run parallel OCR queue after optional sample check.")
    args = parser.parse_args()

    db_path = args.database.resolve()
    if db_path.name != "media.sqlite" or not (db_path.parent / "migration.checked").is_file():
        raise SystemExit("expected derived working media database")

    model, nodes = load_nodes_config(args.nodes_config, model_override=args.model)
    passed = True
    if args.reference_db is not None:
        sample_dir = args.sample_dir or (db_path.parent / "ocr-sample")
        result = sample(nodes, model, args.reference_db, sample_dir, count=args.sample_count)
        with (db_path.parent / "qwen-sample-checks.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps(result) + "\n")
        passed = result["passed"]
    if args.run and passed:
        run(db_path, nodes, model)


if __name__ == "__main__":
    main()

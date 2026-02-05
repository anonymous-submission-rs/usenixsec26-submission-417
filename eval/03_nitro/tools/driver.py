#!/usr/bin/env python3
"""Bench driver for bridge_sim.

This script is intentionally dependency-free (stdlib only).

It connects to bridge_sim's driver port (length-prefixed JSON messages),
sends N sequential events, and prints latency / persistence statistics.

Example:
  python3 eval/03_nitro/tools/driver.py --bridge 127.0.0.1:5000 --n 2000 --out out.jsonl

Notes
- The "hot-path" latency printed as end_to_end_us is measured by the Bridge
  up to the moment TEENode returns Done. Persistence (writing the Encrypted
  State Log) is measured separately as persist_us.
"""

import argparse
import json
import os
import socket
import statistics
import struct
import time
import uuid


def send_msg(sock: socket.socket, obj: dict) -> None:
    b = json.dumps(obj).encode("utf-8")
    sock.sendall(struct.pack(">I", len(b)))
    sock.sendall(b)


def recv_msg(sock: socket.socket) -> dict:
    hdr = recvn(sock, 4)
    (n,) = struct.unpack(">I", hdr)
    body = recvn(sock, n)
    return json.loads(body.decode("utf-8"))


def recvn(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("socket closed")
        buf += chunk
    return buf


def pct(values, p: float) -> float:
    # p in [0,100]
    if not values:
        return float("nan")
    xs = sorted(values)
    k = (len(xs) - 1) * (p / 100.0)
    f = int(k)
    c = min(f + 1, len(xs) - 1)
    if f == c:
        return float(xs[f])
    return float(xs[f] + (xs[c] - xs[f]) * (k - f))


def summarize(name: str, xs, unit: str = "us"):
    if not xs:
        print(f"{name}: no samples")
        return
    print(
        f"{name}: n={len(xs)}  mean={statistics.mean(xs):.1f}{unit}  p50={pct(xs,50):.1f}  p95={pct(xs,95):.1f}  p99={pct(xs,99):.1f}  max={max(xs)}"
    )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bridge", default="127.0.0.1:5000")
    ap.add_argument("--n", type=int, default=200)
    ap.add_argument("--channel", default="ch-1")
    ap.add_argument("--amount-msat", type=int, default=100_000)
    ap.add_argument("--fee-msat", type=int, default=1_000)
    ap.add_argument("--purpose", default="bench")
    ap.add_argument("--warmup", type=int, default=50)
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    host, port_s = args.bridge.split(":")
    port = int(port_s)

    sock = socket.create_connection((host, port), timeout=10)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    results = []
    t_start = time.time()

    for i in range(args.n):
        trace_id = str(uuid.uuid4())
        msg = {
            "type": "drive",
            "trace_id": trace_id,
            "channel_id": args.channel,
            "seq": i+1,
            "amount_msat": args.amount_msat,
            "fee_msat": args.fee_msat,
            "purpose": args.purpose,
        }
        send_msg(sock, msg)
        rep = recv_msg(sock)
        if rep.get("type") != "result" or rep.get("trace_id") != trace_id:
            raise RuntimeError(f"unexpected reply: {rep}")
        results.append(rep)

    elapsed = time.time() - t_start
    sock.close()

    # Filter warmup
    core = results[args.warmup :] if args.warmup < len(results) else []

    # Hot-path latency
    e2e = [r["end_to_end_us"] for r in core]
    teenode = [r["teenode_us"] for r in core]
    rs = [r["rs_http_us"] for r in core]

    # Persistence
    persist_us = [r.get("persist_us", 0) for r in core]
    persist_bytes = [r.get("persist_bytes", 0) for r in core]
    fsync_us = [r.get("fsync_us", 0) for r in core if r.get("fsync_us", 0) > 0]
    fsync_count = sum(r.get("fsync_count", 0) for r in core)

    recovery_us = core[0].get("recovery_us") if core else None
    log_total_bytes = core[-1].get("log_total_bytes") if core else None

    print(f"Ran {args.n} events in {elapsed:.3f}s -> {args.n/elapsed:.1f} req/s")
    print(f"Warmup dropped: {args.warmup}, remaining: {len(core)}")
    if recovery_us is not None:
        print(f"Boot recovery_us (first sample): {recovery_us}us")
    if log_total_bytes is not None:
        print(f"Final log_total_bytes: {log_total_bytes} bytes")

    summarize("end_to_end_hotpath", e2e)
    summarize("teenode_internal", teenode)
    summarize("rs_http", rs)
    summarize("persist_us", persist_us)

    if persist_bytes:
        mean_b = statistics.mean(persist_bytes)
        print(
            f"persist_bytes: n={len(persist_bytes)}  mean={mean_b:.1f}B  p50={pct(persist_bytes,50):.1f}  p95={pct(persist_bytes,95):.1f}  p99={pct(persist_bytes,99):.1f}  max={max(persist_bytes)}"
        )

    if fsync_us:
        summarize("fsync_us (only when fsync happens)", fsync_us)
        print(f"fsync_count_total (post-warmup): {fsync_count}")
    else:
        print(f"fsync_count_total (post-warmup): {fsync_count}")

    if args.out:
        os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as f:
            for r in results:
                f.write(json.dumps(r) + "\n")
        print(f"Wrote JSONL to {args.out}")


if __name__ == "__main__":
    main()

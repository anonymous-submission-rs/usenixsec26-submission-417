#!/usr/bin/env python3
import argparse, json, statistics
from pathlib import Path

def quantile(xs, q):
    xs_sorted = sorted(xs)
    if not xs_sorted:
        return None
    # linear interpolation like numpy.quantile(method="linear")
    pos = (len(xs_sorted) - 1) * q
    lo = int(pos)
    hi = min(lo + 1, len(xs_sorted) - 1)
    if lo == hi:
        return float(xs_sorted[lo])
    frac = pos - lo
    return float(xs_sorted[lo] * (1 - frac) + xs_sorted[hi] * frac)

def summarize(xs):
    xs = list(xs)
    if not xs:
        return None
    return {
        "n": len(xs),
        "mean": float(statistics.fmean(xs)),
        "p50": quantile(xs, 0.50),
        "p95": quantile(xs, 0.95),
        "p99": quantile(xs, 0.99),
        "max": float(max(xs)),
    }

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--jsonl", required=True, help="Path to run.jsonl")
    ap.add_argument("--warmup", type=int, default=0, help="Number of initial events to drop")
    ap.add_argument("--out-json", default=None, help="Write summary JSON to this path")
    ap.add_argument("--out-md", default=None, help="Write summary Markdown to this path")
    args = ap.parse_args()

    lines = Path(args.jsonl).read_text(encoding="utf-8").splitlines()
    events = []
    for ln in lines:
        ln = ln.strip()
        if not ln:
            continue
        try:
            obj = json.loads(ln)
        except Exception:
            continue
        if obj.get("type") == "result" and obj.get("ok") is True:
            events.append(obj)

    events = events[args.warmup:]
    def col(k):
        return [e.get(k, 0) for e in events]

    summary = {
        "n": len(events),
        "end_to_end_hotpath_us": summarize(col("end_to_end_us")),
        "teenode_internal_us": summarize(col("teenode_us")),
        "rs_http_us": summarize(col("rs_http_us")),
        "persist_us": summarize(col("persist_us")),
        "persist_bytes": summarize(col("persist_bytes")),
        "fsync_us_only": summarize([e.get("fsync_us", 0) for e in events if e.get("fsync_us", 0) > 0]),
        "fsync_count_total_post_warmup": int(sum(e.get("fsync_count", 0) for e in events)),
        "log_total_bytes_final": int(events[-1].get("log_total_bytes", 0)) if events else 0,
    }

    if args.out_json:
        Path(args.out_json).write_text(json.dumps(summary, indent=2), encoding="utf-8")

    if args.out_md:
        def fmt_ms(us):
            return "-" if us is None else f"{us/1000:.2f} ms"
        def fmt_us(us):
            return "-" if us is None else f"{us:.0f} µs"
        e2e = summary["end_to_end_hotpath_us"] or {}
        rs = summary["rs_http_us"] or {}
        te = summary["teenode_internal_us"] or {}
        ps = summary["persist_us"] or {}
        fu = summary["fsync_us_only"] or {}
        md = []
        md.append("# Summary (from run.jsonl)\n")
        md.append(f"- events (post-warmup): {summary['n']}")
        md.append(f"- log_total_bytes_final: {summary['log_total_bytes_final']}\n")
        md.append("| metric | p50 | p95 | p99 | max |")
        md.append("|---|---:|---:|---:|---:|")
        md.append(f"| e2e | {fmt_ms(e2e.get('p50'))} | {fmt_ms(e2e.get('p95'))} | {fmt_ms(e2e.get('p99'))} | {fmt_ms(e2e.get('max'))} |")
        md.append(f"| rs_http | {fmt_ms(rs.get('p50'))} | {fmt_ms(rs.get('p95'))} | {fmt_ms(rs.get('p99'))} | {fmt_ms(rs.get('max'))} |")
        md.append(f"| teenode_internal | {fmt_us(te.get('p50'))} | {fmt_us(te.get('p95'))} | {fmt_us(te.get('p99'))} | {fmt_us(te.get('max'))} |")
        md.append(f"| persist | {fmt_ms(ps.get('p50'))} | {fmt_ms(ps.get('p95'))} | {fmt_ms(ps.get('p99'))} | {fmt_ms(ps.get('max'))} |")
        md.append(f"| fsync (only) | {fmt_ms(fu.get('p50'))} | {fmt_ms(fu.get('p95'))} | {fmt_ms(fu.get('p99'))} | {fmt_ms(fu.get('max'))} |")
        md.append("")
        md.append(f"- fsync_count_total_post_warmup: {summary['fsync_count_total_post_warmup']}")
        Path(args.out_md).write_text("\n".join(md) + "\n", encoding="utf-8")

    # Also print a short one-liner for convenience
    if summary["end_to_end_hotpath_us"]:
        print(f"e2e p50={summary['end_to_end_hotpath_us']['p50']:.1f}us p99={summary['end_to_end_hotpath_us']['p99']:.1f}us")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

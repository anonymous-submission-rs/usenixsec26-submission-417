#!/usr/bin/env python3
"""Generate Table 5 TSV from driver.log files (Nitro nodelay run).

This script intentionally parses the *final* `samples=... warmup=... elapsed_ms=... qps~...`
line (not early progress lines), to avoid mismatched elapsed_ms values.
"""
import re
from pathlib import Path

BASE = Path(__file__).resolve().parent
OUT = BASE / "table5_nitro_nodelay.tsv"
OUT_EXT = BASE / "table5_nitro_nodelay_ext.tsv"

def parse_one(flush: int):
    log = BASE / f"flush_{flush}" / "driver.log"
    txt = log.read_text(encoding="utf-8", errors="replace")

    m = re.search(r'^samples=(\d+)\s+warmup=(\d+)\s+elapsed_ms=(\d+)\s+qps~([0-9.]+)\s*$', txt, re.M)
    if not m:
        raise SystemExit(f"missing samples line in {log}")
    samples, warmup, elapsed_ms, qps = int(m.group(1)), int(m.group(2)), int(m.group(3)), float(m.group(4))

    m2 = re.search(r'^end_to_end_us\s+p50=(\d+)\s+p95=(\d+)\s+p99=(\d+)\s+max=(\d+)\s*$', txt, re.M)
    if not m2:
        raise SystemExit(f"missing end_to_end_us line in {log}")
    p50, p95, p99, mx = map(int, m2.groups())

    n_total = samples + warmup
    qps_calc = n_total / (elapsed_ms/1000.0)
    return (flush, n_total, samples, warmup, elapsed_ms, qps, qps_calc, p50, p95, p99, mx)

def main():
    rows = [parse_one(f) for f in (1,10,100)]
    # Write TSV (paper-friendly columns)
    with OUT.open("w", encoding="utf-8") as w:
        w.write("mode\tflush_every\tsamples\twarmup\telapsed_ms\tqps\tp50_us\tp95_us\tp99_us\tmax_us\n")
        for (flush, n_total, samples, warmup, elapsed_ms, qps, qps_calc, p50, p95, p99, mx) in rows:
            w.write(f"nitro_vsock_nodelay\t{flush}\t{samples}\t{warmup}\t{elapsed_ms}\t{qps:.1f}\t{p50}\t{p95}\t{p99}\t{mx}\n")

    # Write extended TSV (includes n_total and qps_calc)
    with OUT_EXT.open("w", encoding="utf-8") as w:
        w.write("mode\tflush_every\tn_total\tsamples\twarmup\telapsed_ms\tqps\tqps_calc\tp50_us\tp95_us\tp99_us\tmax_us\n")
        for (flush, n_total, samples, warmup, elapsed_ms, qps, qps_calc, p50, p95, p99, mx) in rows:
            w.write(f"nitro_vsock_nodelay\t{flush}\t{n_total}\t{samples}\t{warmup}\t{elapsed_ms}\t{qps:.1f}\t{qps_calc:.3f}\t{p50}\t{p95}\t{p99}\t{mx}\n")

    print(f"Wrote: {OUT}")
    print(f"Wrote: {OUT_EXT}")

if __name__ == "__main__":
    main()

#!/usr/bin/env python3

"""Summarize `driver_bench` CSV files.

The CSV is produced by `remote-signer/src/bin/driver_bench.rs` and has columns:
  trace_id,end_to_end_us,hashchain_us,rs_http_us,persist_us,fsync_count

This helper prints p50/p95/p99/max and mean (microseconds) for the key breakdown
fields.
"""

from __future__ import annotations

import argparse
import csv
import math
from pathlib import Path
from statistics import mean


def percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return float("nan")
    if p <= 0:
        return sorted_vals[0]
    if p >= 100:
        return sorted_vals[-1]
    k = (len(sorted_vals) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_vals[int(k)]
    d0 = sorted_vals[f] * (c - k)
    d1 = sorted_vals[c] * (k - f)
    return d0 + d1


def summarize(path: Path) -> None:
    end_to_end: list[float] = []
    hashchain: list[float] = []
    rs_http: list[float] = []
    persist: list[float] = []

    with path.open("r", newline="") as f:
        r = csv.DictReader(f)
        for row in r:
            end_to_end.append(float(row["end_to_end_us"]))
            hashchain.append(float(row["hashchain_us"]))
            rs_http.append(float(row["rs_http_us"]))
            persist.append(float(row["persist_us"]))

    end_to_end.sort()
    hashchain.sort()
    rs_http.sort()
    persist.sort()

    def line(name: str, vals: list[float]) -> str:
        return (
            f"{name:>14}  p50={percentile(vals,50):8.1f}  "
            f"p95={percentile(vals,95):8.1f}  p99={percentile(vals,99):8.1f}  "
            f"max={vals[-1]:8.1f}  mean={mean(vals):8.1f}"
        )

    print(f"\n== {path} ==")
    print(line("end_to_end", end_to_end))
    print(line("hashchain", hashchain))
    print(line("rs_http", rs_http))
    print(line("persist", persist))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("csv", nargs="+", type=Path)
    args = ap.parse_args()

    for p in args.csv:
        summarize(p)


if __name__ == "__main__":
    main()

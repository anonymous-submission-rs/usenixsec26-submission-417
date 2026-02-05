#!/usr/bin/env python3

"""Summarize `driver_bench` CSV + stdout logs into a Table-5-ready TSV.

This script is intentionally dependency-light (stdlib only) so it can run in
minimal artifact environments.

Expected inputs (per variant):
  - results/<prefix>_flush{N}.csv
  - results/driver_flush{N}.txt

The CSV format is produced by `remote-signer/src/bin/driver_bench.rs` and
contains per-request timing breakdown (microseconds) and a cumulative fsync
counter.

Output TSV columns (Table 5):
  flush, thr(req/s), E2E_p50(ms), E2E_p99(ms), RS_p50(ms), persist_p50(ms), fsync_cnt
"""

from __future__ import annotations

import argparse
import csv
import math
import re
from pathlib import Path


def _percentile_like_driver(sorted_vals: list[int], pct: float) -> int:
    """Match driver_bench's percentile definition.

    driver_bench uses:
      idx = round((len(vals)-1) * (pct/100))
    """

    if not sorted_vals:
        return 0
    rank = max(0.0, min(100.0, float(pct))) / 100.0
    idx = int(round((len(sorted_vals) - 1) * rank))
    idx = max(0, min(len(sorted_vals) - 1, idx))
    return sorted_vals[idx]


def _us_to_ms(us: int) -> float:
    return float(us) / 1000.0


def _parse_qps(driver_txt: Path) -> float:
    """Extract qps~X.Y from driver_bench stdout log."""

    if not driver_txt.exists():
        raise FileNotFoundError(driver_txt)

    qps: float | None = None
    pat = re.compile(r"qps~(?P<qps>[0-9]+(?:\.[0-9]+)?)")
    for line in driver_txt.read_text(errors="replace").splitlines():
        m = pat.search(line)
        if m:
            try:
                qps = float(m.group("qps"))
            except ValueError:
                continue

    if qps is None:
        raise ValueError(f"could not find 'qps~' in {driver_txt}")
    return qps


def _read_csv(csv_path: Path) -> dict[str, list[int] | int]:
    if not csv_path.exists():
        raise FileNotFoundError(csv_path)

    e2e: list[int] = []
    rs: list[int] = []
    persist: list[int] = []
    fsync: list[int] = []

    with csv_path.open("r", newline="") as f:
        r = csv.DictReader(f)
        for row in r:
            # Per-request (warmup already excluded by driver_bench).
            e2e.append(int(row["end_to_end_us"]))
            rs.append(int(row["rs_http_us"]))
            persist.append(int(row["persist_us"]))
            fsync.append(int(row["fsync_count"]))

    if not e2e:
        raise ValueError(f"no rows found in {csv_path}")

    e2e.sort()
    rs.sort()
    persist.sort()

    fsync_cnt = max(fsync) if fsync else 0

    return {
        "e2e": e2e,
        "rs": rs,
        "persist": persist,
        "fsync_cnt": fsync_cnt,
    }


def summarize_one(csv_path: Path, driver_txt: Path) -> dict[str, object]:
    d = _read_csv(csv_path)
    qps = _parse_qps(driver_txt)

    e2e = d["e2e"]
    rs = d["rs"]
    persist = d["persist"]

    e2e_p50 = _percentile_like_driver(e2e, 50.0)
    e2e_p99 = _percentile_like_driver(e2e, 99.0)
    rs_p50 = _percentile_like_driver(rs, 50.0)
    persist_p50 = _percentile_like_driver(persist, 50.0)

    return {
        "qps": qps,
        "e2e_p50_ms": _us_to_ms(e2e_p50),
        "e2e_p99_ms": _us_to_ms(e2e_p99),
        "rs_p50_ms": _us_to_ms(rs_p50),
        "persist_p50_ms": _us_to_ms(persist_p50),
        "fsync_cnt": int(d["fsync_cnt"]),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--results-dir",
        type=Path,
        default=Path("results"),
        help="Directory containing loopback/nitro CSV + driver logs (default: ./results)",
    )
    ap.add_argument(
        "--prefix",
        default="loopback",
        help="CSV filename prefix (default: loopback -> loopback_flush{N}.csv)",
    )
    ap.add_argument(
        "--flush",
        nargs="+",
        type=int,
        default=[1, 10, 100],
        help="flush-every variants (default: 1 10 100)",
    )
    ap.add_argument(
        "--out",
        type=Path,
        default=Path("results/table5.tsv"),
        help="Output TSV path (default: results/table5.tsv)",
    )
    args = ap.parse_args()

    out_rows: list[tuple[int, dict[str, object]]] = []

    for fval in args.flush:
        csv_path = args.results_dir / f"{args.prefix}_flush{fval}.csv"
        driver_txt = args.results_dir / f"driver_flush{fval}.txt"
        s = summarize_one(csv_path, driver_txt)
        out_rows.append((fval, s))

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", newline="") as f:
        f.write("flush\tthr(req/s)\tE2E_p50(ms)\tE2E_p99(ms)\tRS_p50(ms)\tpersist_p50(ms)\tfsync_cnt\n")
        for flush, s in out_rows:
            f.write(
                "\t".join(
                    [
                        str(flush),
                        f"{s['qps']:.1f}",
                        f"{s['e2e_p50_ms']:.3f}",
                        f"{s['e2e_p99_ms']:.3f}",
                        f"{s['rs_p50_ms']:.3f}",
                        f"{s['persist_p50_ms']:.3f}",
                        str(s["fsync_cnt"]),
                    ]
                )
                + "\n"
            )

    print(f"wrote TSV: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

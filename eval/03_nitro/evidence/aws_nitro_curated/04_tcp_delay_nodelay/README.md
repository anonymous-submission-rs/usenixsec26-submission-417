# TCP delay (Delayed ACK / Nagle) experiment (driver -> bridge TCP)

Goal: show that an apparent ~50ms/request stall in the Nitro setup was dominated by TCP behavior on the **client (driver_bench) -> bridge_sim** TCP stream, not by enclave overhead.

## Conditions

- `baseline_delay_on/`: TCP_NODELAY **disabled** (default TCP behavior)
  - Expected: ~20 req/s (≈50ms/req)
- `delay_off_nodelay_on/`: TCP_NODELAY **enabled**
  - Expected: hundreds of req/s (~880 req/s in this evidence)

## Evidence included

- `meta/driver_bench_nodelay.diff`
  - Single-line code change enabling `TcpStream::set_nodelay(true)` in `driver_bench`.
- `summary.tsv`
  - Side-by-side metrics extracted from the two driver logs.
- `bridge_logs/*`
  - `bridge_sim` readiness lines for both runs (sanity check).

## How to validate quickly

```bash
cat summary.tsv
```

## Interpretation

Because enabling TCP_NODELAY dramatically increases QPS while internal `end_to_end_us` remains ~1ms-scale, the ~50ms/request cap is attributed to TCP delayed ACK/Nagle interaction (measurement artifact), not enclave compute.

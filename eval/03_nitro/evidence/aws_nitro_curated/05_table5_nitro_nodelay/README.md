# Nitro Table 5 (vsock + TCP_NODELAY) — performance evidence

This directory contains the **Nitro Enclaves** performance measurements for the Table 5 workload, collected with `TCP_NODELAY` enabled on `driver_bench` to avoid TCP delayed ACK/Nagle artifacts on the driver->bridge TCP stream.

## Experiment parameters

- `N = 20000`, `warmup = 2000` (reported as `samples=18000 warmup=2000`)
- `retransmit-every = 0`
- Each variant performs clean start (state cleared), then **one** driver run.

## Files

- `table5_nitro_nodelay.tsv` — extracted table for paper
- `describe_enclaves.json` — PCR measurements for the running enclave at time of run
- `flush_1/`, `flush_10/`, `flush_100/` — per-variant logs and raw CSV samples

## Quick check (expected)

Each `flush_*/driver.log` should contain a `samples=` line and no `panic`.

## Note on timing fields

`qps~` is based on driver wall-clock time.  
`end_to_end_us` is reported by the bridge/enclave path and should not be interpreted as end-user wall-clock latency without the accompanying driver measurement context.

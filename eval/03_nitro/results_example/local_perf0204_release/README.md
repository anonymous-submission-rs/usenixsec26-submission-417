# Local loopback baseline (Table 5)

This folder contains the **local TCP loopback** baseline (Table 5) collected on a non-enclave setup.

Primary output:

- `table5_loopback.tsv` – the Table 5 values (flush=1/10/100).

Additional note:

- `driver_flush1.txt` is a raw excerpt from the benchmark output for `flush=1`.
  (The other flush variants were summarized into `table5_loopback.tsv`.)

Metric columns in `table5_loopback.tsv`:

- `flush` – `--flush-every` value.
- `thr(req/s)` – client-observed throughput (wall-clock).
- `E2E_p50(ms)`, `E2E_p99(ms)` – request end-to-end latency percentiles.
- `RS_p50(ms)` – signer HTTP time component (as reported by the bridge).
- `persist_p50(ms)` – persistence time component (as reported by the bridge).
- `fsync_cnt` – number of fsync-like events observed in the run (bridge-reported).

See also:

- `ARTIFACT_EVIDENCE_INDEX.md` for how this baseline relates to the Nitro-vsock measurements.

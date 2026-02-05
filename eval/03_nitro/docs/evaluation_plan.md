# Evaluation plan (what to measure, how to report)

This is a paper-oriented checklist to produce an Evaluation section that
avoids a “no prototype / no numbers” rejection.

It is tuned to a **feasibility + overhead** story:

- The Remote Signer verification set works (unit tests already cover fail-closed behavior).
- A real deployment topology (Bridge ↔ TEENode ↔ Remote Signer) runs and is measurable.
- The incremental cost of inserting a TEE path can be quantified.

See also:
- `eval/03_nitro/docs/top5_tee_tests.md` for the paper-facing *minimum* test suite
  (ranked 1–5, TEE-centric).
- `eval/03_nitro/docs/aws_nitro_runbook.md` for step-by-step deployment on Nitro Enclaves.

## Primary metric

**Authorization path latency** per state-advancing event:

```
(driver/plugin) → bridge → TEENode → bridge → RS → bridge → TEENode → bridge → (driver/plugin)
```

Report p50 / p95 / p99 and max.

This is the main “peer update smoothness” proxy, because commit-time authorization is on the L2 critical path.

## Breakdown metrics (per request)

Per request, log the following (microseconds):

- `end_to_end_us`: driver-side wall clock for one authorization round
- `teenode_us`: TEENode internal time (including hashchain + artifact construction)
- `build_artifacts_us`: TEENode subset (Exit Bundle, Policy Context, SigningPayload)
- `hashchain_us`: TEENode subset (hash-chain update)
- `rs_http_us`: Bridge wall clock around the RS HTTP call

Notes:
- `rs_http_us` includes network + serialization overhead.
- `rs_httpd` also returns an `X-RS-Duration-Us` header, which `bridge_sim` can use to isolate signer processing.

## Persistence metrics (host storage)

To back the “Encrypted State Log scales with operation” discussion:

- `persist_bytes`: bytes appended to the host-persisted state log per request
- `persist_us`: wall clock cost of handling persistence (append + optional fsync)
- `fsync_count`: number of fsync operations triggered by this request
- `fsync_us`: sum of fsync latency triggered by this request
- `log_total_bytes`: total state log size after this request

Run a sensitivity sweep for the flush policy:

- fsync every record (`--flush-every 1`)
- fsync every N records (e.g. 10 / 100)

## Recovery metrics (restart)

On TEENode boot, the Bridge replays the host-persisted state log bytes so the TEENode can reconstruct the ContinuityAnchor.
Measure:

- `recovery_us`: TEENode-reported time to replay + reconstruct the ContinuityAnchor

Run a sweep over log size:

- grow the log to different sizes (vary number of requests and/or record sizes)
- restart TEENode and measure `recovery_us`

## Experimental matrix

Minimum matrix (must-have):

1. **Non-TEE baseline**: TEENode as a normal host process + Bridge over TCP.
2. **TEE**: TEENode inside Nitro Enclave + Bridge over vsock.

Nice-to-have (if time permits):

3. Add AEAD over the Bridge↔TEENode framing (measure crypto overhead separately).
4. Add KMS attestation (measure cold-start cost; keep it off the hot path).
5. Enclave memory sweep (find the smallest enclave memory that does not crash for a fixed workload).

## Workloads

Use two workloads:

1. **Replay / microbench**: N synthetic state-advancing events (sequential). This is the default harness.
2. **Regtest shadow mode**: observe real CLN events and feed them into the authorizer pipeline (without gating CLN), to estimate real event mix.

## Reporting format

In the paper, include:

- Hardware (instance types), vCPU/RAM, enclave memory, storage type
- Network topology (same AZ vs cross AZ)
- Software versions (CLN, nitro-cli, Rust toolchain)
- Config knobs (N, warmup, log record sizes, snapshot cadence, flush policy)

Include:

- 1 figure: p50/p95/p99 latency comparison (baseline vs TEE)
- 1 table: breakdown components for each config
- 1 figure or table: recovery_us vs log_total_bytes (or vs number of requests)

## Guardrails (reviewer-proofing)

- Be explicit about what is and is not implemented.
- Don’t claim “Lightning throughput” from replay-only data.
- Do claim “authorization-path latency under deployment constraints (Nitro: no network, vsock only)”.
- Use the paper’s own limitation statement as motivation: recovery time scaling and TEE-induced latency are explicitly called out.

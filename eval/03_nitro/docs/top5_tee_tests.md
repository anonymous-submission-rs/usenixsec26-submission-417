# Top-5 “MUST” Tests (TEE-Centric)

This repository contains a **prototype harness** intended to be run either:

1. Locally (TCP) for quick iteration, and
2. On **AWS Nitro Enclaves** (vsock) for a realistic TEE evaluation.

The paper/claims this harness is meant to support are about **TEE-induced threats**
(host rollback/fork, bounded state continuity, and attested session binding).
Accordingly, these tests focus on the enclave boundary and do **not** require
connecting to a blockchain.

## Prereqs

### Build (local)

```bash
cargo build --release
```

### Build (Nitro)

For real Nitro attestation, build with the `nitro` feature (adds NSM attestation
doc retrieval on the enclave side and attestation verification on the signer side):

```bash
cargo build --release --features nitro
```

Notes for the artifact evaluation runs:

- Do not use Nitro debug modes (`--debug-mode` / `--attach-console`) when collecting RA/allowlist evidence.
  Those modes can zero/alter PCRs and undermine the allowlist story.
- All benchmark runs use 1-based commitment sequence numbers (seq starts at 1).

## Test 1 — Nitro attestation + channel binding + freshness (nonce)

**Goal:** Show that the signer only boots sessions from an allowlisted enclave
image (PCRs), binds the session to the attested channel id, and rejects replayed
attestation.

### What you run

* `rs_httpd` (outside enclave)
* `bridge_sim` (outside enclave)
* `teenode_sim` (inside enclave)

### What to configure

1) **Allowlist**: the signer still takes a string allowlist (`--allow-msi ...`).
In Nitro mode, `rs_httpd` derives the MSI string as:

```
nitro_sha256:<SHA256 of (PCR0, PCR1, PCR2, PCR8)> 
```

2) For the artifact submission runs, use a **signed EIF** so PCR8 is present/stable, then compute PCR values
   using `nitro-cli describe-eif`.
(See `aws_nitro_runbook.md`.)

### What to demonstrate

1. **Happy path**: correct EIF → boot succeeds.
2. **Wrong EIF**: change enclave contents (even a one-byte change), rebuild EIF
   → boot rejected due to allowlist mismatch.
3. **Channel binding**: change `attested_channel` field in the boot request
   (simulate host MITM) → boot rejected.
4. **Replay**: reuse a previously captured `nonce_hex` or previously captured
   attestation doc → boot rejected (single-use nonce pool).

### “Reject-proof” artifacts

* Log excerpt showing:
  * `/challenge` issuance
  * PCR values extracted
  * derived MSI string
  * acceptance/rejection outcomes

## Test 2 — Rollback attack detection (continuity anchor)

**Goal:** Show that if the host rolls back the TEENode’s persisted log, the signer
refuses to boot.

### Setup

1. Run a workload to generate a state log (`--state-log ...`).
2. Stop everything.
3. Replace the state log with an older snapshot (or truncate it).
4. Restart.

### Expected

Boot fails because the continuity anchor does not extend the signer’s stored head.

## Test 3 — Fork attack detection (epoch fencing)

**Goal:** Show that if the host runs two TEENodes from the same log in parallel,
only the latest booted one can get authorizations.

### Setup

1. Start TEENode A, boot, run a few events.
2. Start TEENode B using the same log, boot again.
3. Attempt to submit an authorization request from TEENode A (old epoch).

### Expected

Signer rejects TEENode A requests due to epoch mismatch.

## Test 4 — Performance (baseline vs Nitro-vsock)

**Goal:** Provide latency (p50/p95/p99) and throughput (qps) with and without
enclave transport.

### Tools

* `bridge_sim --driver-listen ...`
* `driver_bench --driver ... --n ... --out ...`

### Minimum report

* Baseline: all components on one host using TCP.
* Nitro: TEENode in enclave + vsock transport, rest outside.
* Report end-to-end latency percentiles and qps.

## Test 5 — Idempotent retransmission (signer caching)

**Goal:** Demonstrate deterministic idempotency when a request is submitted twice
(e.g., due to network ambiguity).

### How

Run `bridge_sim` with:

```bash
--retransmit-every 100
```

This simulates a retry by resubmitting the same request to the signer and asserts
the replies match bit-for-bit.

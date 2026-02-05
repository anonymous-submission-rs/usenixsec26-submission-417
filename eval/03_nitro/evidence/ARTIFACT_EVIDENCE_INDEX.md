# Artifact Evidence Index

This document maps the paper’s main security and performance claims to concrete
artifact evidence. It is intended as the entry point for reviewers evaluating
correctness, security properties, and reproducibility.

---

## How to read this index

- **Claim ID** corresponds to the IDs used in Table 3 (Section 5.4).
- **Validation scope** indicates whether the claim depends on TEE-specific trust
  boundaries and is therefore validated on AWS Nitro Enclaves, or whether it is
  validated via unit tests.
- Detailed logs, traces, and reproduction scripts are located under the
  referenced directories.

---

## A-series: Attestation and Fail-Closed Properties (TEE-dependent)

### A1 — RA allowlist enforcement
- **Validation**: Unit test + AWS Nitro Enclave execution
- **Evidence**:
  - `aws_nitro_curated/01_attestation_allowlist/`
    - `allowlist.json`
    - `describe_enclaves.json`
- **Claim**: Non-allowlisted RA measurements are rejected; only enclaves whose
  PCR values match the allowlist are accepted.

### A2 — ContinuityAnchor rollback resistance
- **Validation**: Unit test + AWS Nitro Enclave execution
- **Evidence**:
  - `aws_nitro_curated/03_fail_closed/state_rollback_rejected.log`
- **Claim**: Rollback or conflict in the persisted ContinuityAnchor is detected
  and rejected (fail-closed).

### A3 — Epoch fencing / anti-fork protection
- **Validation**: Unit test + AWS Nitro Enclave execution
- **Evidence**:
  - `aws_nitro_curated/03_fail_closed/fork_epoch_winner.log`
  - `aws_nitro_curated/03_fail_closed/fork_epoch_rejected.log`
- **Claim**: Concurrent forks result in a single valid execution; competing
  instances are rejected (fail-closed).

---

## U-series: Logic-Level Safety Properties (TEE-independent)

All U-series properties are independent of the TEE execution environment and
are validated via unit tests executed with `cargo test`.

### U1 — Payload–Policy reconstruction correctness
- **Validation**: Unit test
- **Evidence**:
  - `local_baseline/unit_tests/`
- **Claim**: Signing requests inconsistent with the reconstructed policy
  context are rejected (fail-closed).

### U2 — ExitBundle binding (anti-switcheroo)
- **Validation**: Unit test
- **Evidence**:
  - `local_baseline/unit_tests/`
- **Claim**: Payloads mismatched with the ExitBundle are rejected, preventing
  bait-and-switch attacks.

### U3 — Idempotent retransmission
- **Validation**: Unit test
- **Evidence**:
  - `local_baseline/unit_tests/`
- **Claim**: Repeated retransmissions with identical (channel, sequence, digest)
  are handled idempotently.

### U4 — Watchtower handoff gating
- **Validation**: Unit test
- **Evidence**:
  - `local_baseline/unit_tests/`
- **Claim**: Failure to acknowledge PenaltyKit handoff results in fail-closed
  behavior.

### U5 — Signer state persistence
- **Validation**: Unit test
- **Evidence**:
  - `local_baseline/unit_tests/`
- **Claim**: After signer restart, persisted state continues to reject rollback
  attempts using the stored ContinuityAnchor and last sequence number.

---

## N-series: Nitro Enclave Execution and Liveness

### N1 — Boot-to-run liveness
- **Validation**: AWS Nitro Enclave execution
- **Evidence**:
  - `aws_nitro_curated/02_boot/driver_after_boot.log`
- **Claim**: The enclave successfully completes the boot process and processes
  requests end-to-end without panic.

### N2 — Kill-enclave fail-closed behavior
- **Validation**: AWS Nitro Enclave execution
- **Evidence**:
  - `aws_nitro_curated/03_fail_closed/kill_enclave_rejected.log`
- **Claim**: Terminating the enclave causes subsequent signing requests to fail
  closed; no signatures are emitted.

---

## Performance and Measurement Artifacts

### P1 — TCP delay artifact diagnosis (delay on/off)
- **Evidence**:
  - `aws_nitro_curated/04_tcp_delay_nodelay/`
- **Claim**: The apparent ~50 ms/request throughput cap is caused by TCP delayed
  acknowledgment behavior, not by TEE execution. Enabling `TCP_NODELAY` removes
  this artifact.

### P2 — Nitro Table 5 (TCP_NODELAY enabled)
- **Evidence**:
  - `aws_nitro_curated/05_table5_nitro_nodelay/`
    - `table5_nitro_nodelay.tsv`
    - `SANITY.md`
- **Claim**: With the TCP artifact removed, performance measurements on AWS
  Nitro Enclaves are stable and reproducible across different flush frequencies.

---

## Provenance and Reproducibility

- **Environment and toolchain**:
  - `00_environment/run_*/toolchain.txt`
- **Source tree fingerprint**:
  - `00_environment/run_*/source_fingerprint.txt`
- **Input manifests**:
  - `00_environment/run_*/Cargo.lock`
- **Binary hashes**:
  - `00_environment/run_*/binaries.txt`
- **Nitro execution evidence**:
  - `00_environment/run_*/describe_enclaves.json`

These artifacts together provide sufficient information to reproduce the
experiments or validate the reported results under an equivalent environment.

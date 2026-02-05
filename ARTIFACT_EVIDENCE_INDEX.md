# Evidence index (local + AWS Nitro)

This repository bundle contains **(A) local-host results** and **(B) AWS Nitro Enclaves results** curated for artifact review.

The goal is to let a reviewer answer two questions quickly:

1) **Security / fail-closed:** Does the signer fail closed under rollback / fork / enclave kill? Is the boot gated by an allowlist derived from enclave measurements?
2) **Performance:** What is the loopback baseline (Table 5), and what is the Nitro-vsock performance under the same benchmark harness?

---

## A. Local-host artifacts

### A1. Unit tests (signer correctness + fail-closed traces)

- How to run:
  - `cargo test --workspace`
  - or `./scripts/reproduce.sh`

- Paper ↔ tests mapping:
  - `docs/test_threat_matrix.md`

The key fail-closed traces live under:
- `remote-signer/tests/fail_closed.rs`
- `remote-signer/tests/persistence_watchtower.rs`

### A2. Loopback (TCP) baseline performance (Table 5)

- Example output (captured run): `eval/03_nitro/results_example/local_perf0204_release/`
- Primary output:
  - `table5_loopback.tsv`

- Reproduction script (generates fresh output under `eval/03_nitro/out/`):
  - `./scripts/run_table5_loopback.sh`

This is the **local loopback** baseline used to compare against Nitro-vsock measurements.

### A3. Code-based quantitative comparison vs VLS

- Generated outputs (default): `eval/02_vls_comparison/output/generated/`
- Example output (captured run): `eval/02_vls_comparison/output/code_metrics/`
- Outputs:
  - `vls_code_metrics.json`
  - `vls_code_metrics.md`

Generation command (also run by `./scripts/reproduce.sh`):

- With vendored VLS snapshot (default):
  - `python3 scripts/compare_vls_code.py --vls third_party/vls_src`

- Or with an external VLS checkout:
  - `python3 scripts/compare_vls_code.py --vls <VLS_PATH>`

---

## B. AWS Nitro Enclaves artifacts (curated)

All Nitro evidence lives under:

- `eval/03_nitro/evidence/aws_nitro_curated/`

This folder is designed so **success logs** and **expected-failure logs** do not get mixed.

### B1. Allowlist / PCR match (normal connectivity)

- `eval/03_nitro/evidence/aws_nitro_curated/01_attestation_allowlist/`
  - `allowlist.json` (expected PCR values / MSI material)
  - `describe_enclaves.json` (measured PCR values from `nitro-cli`)
  - `verify_pcr_match.py` + `verify_pcr_match.out.txt` (machine-checkable match)

### B2. Boot case

- `eval/03_nitro/evidence/aws_nitro_curated/02_boot/`
  - `driver_after_boot.log` (booted path completes; this is the success criterion)

### B3. Fail-closed cases

- `eval/03_nitro/evidence/aws_nitro_curated/03_fail_closed/`
  - `kill_enclave_rejected.log`
  - `state_rollback_rejected.log`
  - `fork_epoch/fork_epoch_{winner,rejected}.log`

Note: In these tests, a connection failure / panic in the *driver* is expected and treated as **pass** (fail-closed).

### B4. TCP delay artifact (delay on/off comparison)

- `eval/03_nitro/evidence/aws_nitro_curated/04_tcp_delay_nodelay/`
  - `summary.tsv`
  - `meta/driver_bench_nodelay.diff` (single-line change enabling TCP_NODELAY)
  - `baseline_delay_on/` and `delay_off_nodelay_on/` (logs + CSVs)

This shows that the earlier ~50ms/request stall was dominated by client-side TCP behavior rather than enclave overhead.

### B5. Nitro Table 5 (nodelay)

- `eval/03_nitro/evidence/aws_nitro_curated/05_table5_nitro_nodelay/`
  - `table5_nitro_nodelay.tsv` (ready to paste into the paper)
  - `flush_1/`, `flush_10/`, `flush_100/` (driver/bridge/rs logs + CSV)

---

## Notes for reviewers

- `end_to_end_us` is **not** measured by the driver wall-clock; it is a value returned by the bridge (internal measurement). Use QPS (`qps~...`) for client-perceived throughput, and treat `end_to_end_us` as an internal timing component.
- The repository does **not** include build outputs (`target/`) to keep the bundle small and architecture-neutral.

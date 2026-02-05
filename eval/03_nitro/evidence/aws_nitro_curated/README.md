# Nitro Enclaves Artifact Evidence Bundle (curated)

This directory is a **curated** subset of the collected logs/files, organized for an artifact reviewer.
It focuses on the minimum evidence needed to support the paper's claims around:

- Remote attestation gating via PCR allowlist (fail-closed on mismatch)
- Successful boot + policy activation
- Fail-closed behavior under kill / rollback / fork
- TCP delayed ACK/Nagle artifact identification (delay on/off)
- Nitro Table 5 performance results under a valid measurement setup (delay off)

---

## Evidence map (where to look)

### 1) Normal connectivity + PCR allowlist match
- `01_attestation_allowlist/`
  - `allowlist.json` (expected PCRs)
  - `describe_enclaves.json` (measured PCRs)
  - `verify_pcr_match.out.txt` (machine-checked match result)

### 2) Boot case
- `02_boot/driver_after_boot.log` (success criteria: contains `samples=` and no `panic`)
- Related PCR allowlist/policy are in `01_attestation_allowlist/`

### 3) Fail-closed cases
- `03_fail_closed/`
  - `kill_enclave_rejected.log`
  - `state_rollback_rejected.log`
  - `fork_epoch/` (winner + rejected)

### 4) TCP delay on/off comparison (measurement artifact)
- `04_tcp_delay_nodelay/`
  - `summary.tsv` (side-by-side QPS/latency)
  - `meta/driver_bench_nodelay.diff` (single-line code change)

### 5) Delay-off performance test (Nitro Table 5)
- `05_table5_nitro_nodelay/`
  - `table5_nitro_nodelay.tsv`
  - `flush_{1,10,100}/driver.log` (each contains `samples=... qps~...`)

---

## Reviewer quick-start (5 minutes)

From this directory:

```bash
# 1) Confirm PCR allowlist match
cd 01_attestation_allowlist
python3 verify_pcr_match.py
cd ..

# 2) Confirm boot success
grep -n "samples=" 02_boot/driver_after_boot.log

# 3) Confirm fail-closed logs are indeed failures (expected)
grep -nE "panic|failed to fill whole buffer|Connection refused" 03_fail_closed/*.log 03_fail_closed/fork_epoch/*.log

# 4) Confirm TCP delay artifact experiment
cat 04_tcp_delay_nodelay/summary.tsv

# 5) Confirm Table 5 results exist
cat 05_table5_nitro_nodelay/table5_nitro_nodelay.tsv
```

---

## What was removed as "junk"

From the original collection, we removed macOS metadata (`__MACOSX/`, `.DS_Store`) and
older intermediate attempts (multiple `table5_nitro_*` and `nitro_smoke_*` directories) that could confuse reviewers.
The curated bundle keeps the strongest, self-consistent evidence set.

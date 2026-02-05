# Nitro Enclaves evaluation (end-to-end viability)

This directory collects everything related to the **end-to-end prototype** and **AWS Nitro Enclaves** evaluation.

## Directory map

- `docs/`
  - `aws_nitro_runbook.md`: step-by-step guide to run on AWS Nitro Enclaves
  - `prototype_wiring.md`: local TCP wiring (bridge ↔ teenode ↔ rs) and local sweeps
  - `top5_tee_tests.md`, `evaluation_plan.md`: test planning notes
- `scripts/`
  - `run_table5_loopback.sh`: local loopback Table-5 baseline (TCP)
  - `run_perf_sweep.sh`: local sweep helper (TCP)
  - `nitro_msi_from_pcrs.py`: helper to compute the allowlistable MSI string from PCRs
- `tools/`
  - `driver.py`: optional Python load generator
- `evidence/`
  - `aws_nitro_curated/`: curated logs/TSVs used as paper/artifact evidence

## Reproducibility

This repository is designed so that:

1. **Logic-only properties** are reproduced by unit tests (`eval/01_unit_tests/`).
2. **Nitro-specific viability** is reproduced by following `docs/aws_nitro_runbook.md`.

See the top-level `ARTIFACT_EVIDENCE_INDEX.md` for a single entry point.

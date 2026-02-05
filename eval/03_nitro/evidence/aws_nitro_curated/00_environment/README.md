# Environment + provenance (Nitro runs)

This directory captures **provenance information** for the Nitro-based measurements.
The intent is to make a run reproducible and auditable (toolchain versions, enclave measurements, and binary hashes).

## What’s here

- `ENVIRONMENT.md`, `PROVENANCE.md`: what should be recorded and why
- `collect_provenance.sh`: helper to capture provenance into a timestamped run directory
- `00_environment/run_*/`: captured outputs (system info, toolchain versions, input hashes, etc.)
- `meta_*.txt`: small “meta summaries” used when producing a paper-ready table

## How to capture (example)

From the repository root on the measurement machine:

```bash
bash eval/03_nitro/evidence/aws_nitro_curated/00_environment/collect_provenance.sh
```

This will create a new `00_environment/run_<timestamp>/` directory.

## Notes

- This repository does not ship AWS credentials or private keys.
- Any instance-specific identifiers are non-essential for verification; when in doubt, redact them before publishing.

See the top-level `ARTIFACT_EVIDENCE_INDEX.md` for where this evidence fits in the overall artifact.

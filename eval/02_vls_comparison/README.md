# VLS comparison (code-based complexity metrics)

This directory contains the scripts and optional example output for the **code-based** signer-side complexity comparison between:

- **VLS** (Validating Lightning Signer, vendored snapshot under `third_party/vls_src/`)
- **Proposed RS** (this repository, `remote-signer/`)

The goal is to quantify signer-side verification *implementation burden* (code to implement/audit/maintain), not runtime performance.

## What is measured

The comparison script reports:

- SLOC (non-empty, non-comment-only lines; heuristic)
- `fn` count (regex-based)
- verification-gate function count (heuristic: `check_*`, `verify_*`, `validate_*`, `policy_*`)

## How to run

From the repository root:

```bash
# Use the vendored VLS snapshot (default)
python3 scripts/compare_vls_code.py

# Or point to a different VLS checkout
python3 scripts/compare_vls_code.py --vls /path/to/validating-lightning-signer
```

Outputs are written to `eval/02_vls_comparison/output/generated/` by default.

An example output is included under `eval/02_vls_comparison/output/code_metrics/`.

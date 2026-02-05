# Code-based complexity metrics (RS vs VLS)

- RS source: `remote-signer/src`
  - Rust files: 5
  - SLOC: 892
  - fn_count: 47

  - check_fn_count: 7

- VLS source (requested): `/mnt/data/work/third_party/vls_src`
- VLS source (resolved): `/mnt/data/work/third_party/vls_src/validating-lightning-signer-0.14.0`

## VLS signer-scope metrics

- Roots measured:
  - `/mnt/data/work/third_party/vls_src/validating-lightning-signer-0.14.0/vls-core/src`
  - `/mnt/data/work/third_party/vls_src/validating-lightning-signer-0.14.0/vls-protocol-signer/src`
  - `/mnt/data/work/third_party/vls_src/validating-lightning-signer-0.14.0/vls-frontend/src`
- Rust files: 64
- SLOC: 31362
- fn_count: 1516
- check_fn_count: 127

## VLS repo-scope metrics (context)

- Rust files: 194
- SLOC: 52006
- fn_count: 2618
- check_fn_count: 138

## Reductions (RS vs VLS)

### Against VLS signer-scope

- SLOC reduction: 0.972 (97.2%)
- fn_count reduction: 0.969 (96.9%)
- check_fn_count reduction: 0.945 (94.5%)

### Against VLS repo-scope (context)

- SLOC reduction: 0.983 (98.3%)
- fn_count reduction: 0.982 (98.2%)
- check_fn_count reduction: 0.949 (94.9%)


# Provenance (code + environment)

## Code snapshot identifier
This repository was distributed as a ZIP archive (not a git checkout), so `git rev-parse HEAD` is unavailable.
Instead, we provide the SHA256 of the original release ZIP used in the experiments:

- release_zip: `Nitrousenixsec26_artifacts_remote_signer_v6_02041720.zip`
- release_zip_sha256: `43075f29b2a65863cb9ff75f76075b11132b5a7bbe8b5bb3c63f4d0ba8ca63cc`

## Dependency lockfile
- Cargo.lock (root) sha256: `db18e4453a0d55766c1df08d6812ef524c5162fdcc48d24f9fefd31c698cfc36`

## What reviewers should record when reproducing
On the reproduction machine, capture:
- `rustc --version`
- `cargo --version`
- `sha256sum target/release/{driver_bench,bridge_sim,rs_httpd,teenode_sim}`

A helper script is provided: `collect_provenance.sh`

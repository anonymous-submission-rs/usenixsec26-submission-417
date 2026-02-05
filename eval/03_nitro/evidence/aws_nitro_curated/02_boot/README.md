# Boot evidence (Nitro / attestation + policy gating)

This directory contains evidence that the system successfully performed the "boot" procedure (policy + attestation gating) and then processed requests.

## Files

- `driver_after_boot.log`
  - A successful `driver_bench` run *after* the boot procedure completed.
  - Success criteria: the log contains `samples=` and does **not** contain `panic` / `failed to fill whole buffer`.

- `boot_ok.json`
  - Captured HTTP response from the boot endpoint.
  - **Note:** This file is not a strong success indicator by itself; the artifact uses `driver_after_boot.log` as the success signal.

## Related material

- The allowlist / policy and PCR matching are documented in `../01_attestation_allowlist/`.

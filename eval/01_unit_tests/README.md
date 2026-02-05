# Unit tests (fail-closed verification core)

This directory documents the **logic-only** evaluation of the reference Remote Signer.
All tests run natively (no TEE required).

- Executable tests: `remote-signer/tests/`
- Human-readable mapping of paper-style attacks to tests: `eval/01_unit_tests/traces/`

## What this covers

The tests exercise signer-side invariants and **fail-closed** behavior under adversarial conditions:

- Continuity anchor rollback detection
- Attestation allowlist rejection (logic-level)
- PolicyContext ↔ SigningPayload agreement (mismatch rejection)
- Exit bundle binding / switcheroo rejection
- Watchtower handoff failures (must fail closed)
- Idempotent retransmission (same digest replays; conflicting retransmits rejected)

## How to run

From the repository root:

```bash
cargo test --workspace
```

To run only the fail-closed traces:

```bash
cargo test -p remote-signer --test fail_closed
```

To run persistence / watchtower tests:

```bash
cargo test -p remote-signer --test persistence_watchtower
```

## Notes

- Tests use **1-based commitment sequence numbers** (seq starts at 1).
- Some tests use temporary directories for file-backed state; no persistent files are required.

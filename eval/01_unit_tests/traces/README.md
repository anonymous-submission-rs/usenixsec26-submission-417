# Attack traces (human-readable)

The executable traces live in `remote-signer/tests/fail_closed.rs`. This directory provides a
short mapping from paper-style attacks to the concrete tests.

## Internal adversary traces (LSP Host)

- **Rollback detection (Continuity Anchor)**
  - `continuity_anchor_rollback_on_boot_fails`
  - Shows fail-closed when the TEENode (or host-controlled storage) presents a smaller
    (Record Height, Hash Chain head) than the signer previously accepted.

- **Epoch mismatch (fork/single-active violation)**
  - `epoch_mismatch_fails`
  - Shows fail-closed when requests are not bound to the currently active epoch.

- **Signing Payload mismatch (Policy Context agreement violation)**
  - `signing_payload_mismatch_fails`
  - Shows fail-closed when Signing Payload does not commit to the provided Policy Context.

- **I/O ambiguity (RS--TEENode transient disconnection)**
  - `idempotent_retransmission_ok`
  - `retransmission_same_seq_different_request_fails`
  - Demonstrates deterministic retransmission: same seq+same digest replays safely; same seq but
    different request is rejected.

- **Missed persistence (no signer-side catch-up)**
  - `seq_too_old_fails_as_missed_persistence`
  - Shows fail-closed when the TEENode requests an older per-channel sequence than what the signer
    has already authorized.

## External adversary traces (Counterparty Peer)

This artifact does not implement on-chain monitoring or full LN breach workflows. Instead we
exercise the signer-side requirement that breach-relevant data is handed off before releasing
private-key-derived outputs:

- `successful_authorize_stores_exit_bundle_and_handoffs_penalty_kit`

## Receiving endpoint (preimage)

- `preimage_release_requires_availability`
  - Shows that preimages are only released when available and after the same gating checks.

# Paper-to-Artifact Mapping: Threat Model / Table 2 → Tests

This document maps the **threat model and analysis table** in the paper
(**§3.3 Adversary Model**, **§5 Security Analysis**, **Table 2**) to concrete
tests in this artifact.

> Scope note: this artifact is a **Remote Signer reference**. It demonstrates
> signer-side **fail-closed** behavior under adversarial inputs. It does **not**
> implement a full TEENode, peer protocol logic, or on-chain broadcasting.

---

## Test suite locations

- `remote-signer/tests/fail_closed.rs`
- `remote-signer/tests/persistence_watchtower.rs`

---

## Table 2 rows → tests

### Internal adversary: Integrity attacks  (Table 2: ◦ (RA, AEAD) for G1)

**Relevant paper principles:** (P2) RA, (P1) Key Sovereignty

- `ra_not_allowlisted_fails`  (`fail_closed.rs`)
  - The signer rejects boot if the RA/MSI measurement is not allowlisted.
  - Control element modeled here: **RA**.
  - Note: **AEAD** on the host-persisted Encrypted State Log is treated as an
    environment assumption and is outside signer scope.

### Internal adversary: Freshness attacks (rollback)  (Table 2: ◦ (HashChain, Epoch) for G1)

**Relevant paper principles:** (P3) Continuity Anchor + Epoch

- `continuity_anchor_rollback_on_boot_fails`  (`fail_closed.rs`)
  - Presents an older Continuity Anchor at boot → `AnchorRollback`.

- `signer_restart_preserves_anchor_and_last_seq_rejects_rollback`  (`persistence_watchtower.rs`)
  - Simulates signer restart using `FileStore` and shows rollback is still rejected.
  - Also demonstrates that cached reply/idempotent semantics can survive restart
    because the signer persists `last_seq[channel]` and the last reply cache.

### Internal adversary: I/O manipulation

This artifact focuses on **signer-side gates** that remain meaningful even if
the host can delay/replay messages. In particular, it exercises:

- `payload_reconstruction_fails_on_mismatch`  (`fail_closed.rs`)
  - A Signing Payload with a tampered sighash is rejected (`SigningPayloadReconstructionMismatch`).
  - This corresponds to (P4) “Policy Context ↔ Signing Payload” agreement.

- `retransmission_is_idempotent`  (`fail_closed.rs`)
  - Same `(channel, seq)` + same request digest → cached reply is returned.
  - This corresponds to (P6) deterministic hand-off under transient disconnection.

### Internal adversary: Availability / liveness attacks  (Table 2: G1 N/A, G2 ◦ (Exit Bundle))

This artifact does not simulate LSP resource starvation/censorship directly.
Instead, it models the signer’s responsibility: **recovery-first gating**.

- `exit_bundle_payload_switcheroo_fails`  (`fail_closed.rs`)
  - Demonstrates the key “switcheroo” defense: even if an Exit Bundle is a valid
    tx graph with a payout-to-user, it is rejected unless its **Commitment** txid
    matches the payload-derived commitment txid (`ExitBundlePayloadMismatch`).

### External adversary / collusion: Breach response path  (Table 2: G2 ◦ (OL/Watchtower, Penalty Tx))

On-chain monitoring/broadcasting are out of scope for this signer reference.
We nevertheless model the signer’s contribution: **Penalty Kit hand-off must be
ACKed before releasing irreversible outputs**.

- `watchtower_failure_fails_closed`  (`fail_closed.rs`)
- `watchtower_handoff_failure_fails_closed`  (`persistence_watchtower.rs`)
  - If the watchtower client returns an error, the signer fails closed and does
    not advance `last_seq[channel]`.

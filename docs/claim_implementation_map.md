# Paper-to-Artifact Mapping: Design Principles → Reference Implementation

This document maps the **design principles** in the paper to concrete code locations
in this artifact’s reference implementation of the proposed **Remote Signer**.

Paper references are
- **§4.1 Design Principles**: (P1)–(P7)
- **§4.2 Design Overview**: “Remote Signer” subsection and the explicit **Commit-and-Revoke authorization** checklist.

Scope note: this artifact models ¥the signer-side verification gates and the fail-closed behavior. 

## Summary: where each principle lives in code

| Paper principle | What the paper claims | Where it is implemented (reference) |
|---|---|---|
| **(P1) Key Sovereignty** | Private keys live only in the Remote Signer; the TEENode never learns them. The signer may output signatures, revocation data, and (optionally) HTLC preimages. | `remote-signer/src/types.rs`: `PrivateKeys` and `AuthorizationReply` (signature + revocation + optional preimage). `remote-signer/src/signer.rs`: `sign_signing_payload`, `derive_revocation_data`, optional `preimage_hex` path. |
| **(P2) Software Sovereignty (Binary Integrity via RA)** | At boot/reconnect, verify RA against an allowlist and bind the session to an Attested Channel (AC). | `remote-signer/src/signer.rs`: `RemoteSigner::boot` (RA allowlist), `active_attested_channel`, `SignerError::RaNotAllowlisted`. `RemoteSigner::check_session` enforces AC binding (`SignerError::AttestedChannelMismatch`). |
| **(P3) State Sovereignty (Continuity Anchor + Epoch)** | Rollback is detected using a signer-held Continuity Anchor tied to the host-persisted Encrypted State Log; forking is prevented with a single-active, bound Epoch. | `remote-signer/src/types.rs`: `ContinuityAnchor { record_height, hash_chain_head }`. `remote-signer/src/signer.rs`: `boot` + `check_continuity_anchor` (rollback/conflict detection), `active_epoch` issuance (single-active), `check_session` (epoch enforcement). |
| **(P4) Semantic Verification & Policy Enforcement** | The signer avoids full protocol validation; instead it verifies semantic Policy Context and enforces user policy, plus “Policy Context ↔ Signing Payload” agreement. | `remote-signer/src/types.rs`: `PolicyContext`, `SigningPayload { policy_commitment, sighash }`. `remote-signer/src/signer.rs`: `check_policy_context` (user policy) and `check_payload_reconstruct_sighash` (policy commitment binding + SegWit-v0 sighash reconstruction from Policy Context). |
| **(P5) Watchtower Independence** | Breach-response material (Penalty Kit) is delivered via a path outside the LSP domain; signer requires an explicit ACK on hand-off (fail-closed on error). | `remote-signer/src/types.rs`: `PenaltyKit`. `remote-signer/src/watchtower.rs`: `WatchtowerClient`. `remote-signer/src/signer.rs`: `check_penalty_kit` (binding to channel+seq) and `watchtower.handoff_penalty_kit(...)` (ACKed hand-off; `SignerError::WatchtowerHandoffFailed`). |
| **(P6) Deterministic Hand-off under transient RS–TEE disconnection** | Same request must yield same signer output (idempotent); backward `seq < last_seq` is fail-closed (no signer-side catch-up). | `remote-signer/src/signer.rs`: `last_seq` state, `last_reply_cache`, `check_seq_and_maybe_retransmit` (cached reply; `SeqTooOld`, `SeqGap`, `RetransmissionDigestMismatch`). Digest input defined in `AuthorizationRequest::to_digest_input_bytes` in `types.rs`. |
| **(P7) Exit-to-L1 Guarantee (Exit Bundle availability)** | Before releasing irreversible private-key-derived outputs, signer must durably retain the Exit Bundle corresponding to the same request. The Exit Bundle’s *root commitment* must also correspond to the signed state transition (anti-switcheroo). | `remote-signer/src/types.rs`: `ExitBundle { txs: Vec<ExitTx{kind, tx_bytes}> }`. `remote-signer/src/store.rs`: `Store` (`FileStore` / `MemoryStore`). `remote-signer/src/signer.rs`: `check_exit_bundle_sufficiency` (binding + tx-graph + payout + **commitment-txid == reconstructed payload txid**) and `persist_state()` (Exit Bundle durability) with authorize() ordering: persist Exit Bundle → watchtower ACK → release outputs. |

---

## Mapping the paper’s “Commit-and-Revoke authorization” checklist to `authorize()`

In §4.2 (Remote Signer), the paper lists the per-request gates for state-advancing requests.
The reference implementation follows the same structure.

### Code path
- Entry point: `remote-signer/src/signer.rs` → `RemoteSigner::authorize(req)`

### Gate-by-gate mapping

1. **Session validity (P2, P3)**
   - Paper: request must arrive over the Attested Channel and carry the active bound Epoch.
   - Code: `check_session(&req)`
     - AC binding: `SignerError::AttestedChannelMismatch`
     - Epoch fencing: `SignerError::EpochMismatch`

2. **Continuity (P3)**
   - Paper: request must carry a Continuity Anchor consistent with the signer’s last accepted anchor.
   - Code: `check_continuity_anchor(&req.continuity_anchor)`
     - rollback: `SignerError::AnchorRollback`
     - same-height conflict: `SignerError::AnchorConflict`

3. **Per-channel monotonicity and deterministic retry (P3, P6)**
   - Paper: maintain `last_seq[channel]`; deterministic semantics for retries; reject backward seq.
   - Code: `check_seq_and_maybe_retransmit(&req)`
     - retry ok: returns cached reply iff request digest matches
     - backward: `SignerError::SeqTooOld` (modeled as “missed log persistence; fail-closed”)
     - gap: `SignerError::SeqGap`

   **Request digest (used to define “same request”)**
   - Digest input: `H(SigningPayload || PolicyContext || ExitBundle || PenaltyKit || ContinuityAnchor)`
   - Code: `AuthorizationRequest::to_digest_input_bytes()` in `remote-signer/src/types.rs`

4. **Semantic verification and user policy (P4)**
   - Paper: reconstruct/verify intent from Policy Context; enforce user policy.
   - Code:
     - `check_policy_context(&req.policy_context)` → `SignerError::PolicyViolation`
     - `check_payload_reconstruct_sighash(&req.signing_payload, &req.policy_context)` → binds Policy Context and verifies a concrete SegWit-v0 sighash; returns the reconstructed txid

5. **Recovery-first gating (P7) and Penalty Kit intake (P5)**
   - Paper: require Exit Bundle and Penalty Kit intake before releasing irreversible outputs.
   - Code:
    - `check_exit_bundle_sufficiency(&req.exit_bundle, &req.channel_id, req.seq, payload_txid)` → includes an anti-switcheroo check (`ExitBundlePayloadMismatch`) in addition to sufficiency checks
     - `check_penalty_kit(&req.penalty_kit, &req.channel_id, req.seq)` → `PenaltyKitMismatch`
     - then:
       - persist Exit Bundle: `stored_exit_bundle.insert(...)` + `persist_state()`
       - watchtower ACKed hand-off: `watchtower.handoff_penalty_kit(...)` (fails closed on error)

6. **Release of private-key-derived outputs (P1)**
   - Paper: only after all gates pass, release signatures / revocation data / optional preimages.
   - Code:
     - signature: `sign_signing_payload(...)`
     - revocation data: `derive_revocation_data(...)`
     - preimage: lookup in `private_keys.preimages` when `preimage_hash` is present

---

## Boot / reconnect mapping (`boot()`)

Paper: §4.2 “Boot and session establishment (P2, P3)”

- Entry point: `RemoteSigner::boot(report, attested_channel, anchor)`
- **RA allowlist (P2):** fail if MSI not allowlisted (`RaNotAllowlisted`).
- **Continuity Anchor check (P3):** fail on rollback (`AnchorRollback`) or same-height conflict (`AnchorConflict`), and persist the accepted anchor via `Store`.
- **Attested Channel binding (P2):** sets `active_attested_channel`.
- **Epoch issuance (P3):** generates and installs a new single-active epoch bound to the active session.


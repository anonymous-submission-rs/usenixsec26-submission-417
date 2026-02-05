# USENIX Security 2026 Artifacts (Reference Remote Signer)

This artifact package contains a **from-scratch** reference implementation of the proposed
Remote Signer verification set, plus fail-closed attack traces, reproducible tests, and
code-based static complexity comparison scripts (including an optional comparison against VLS).

The implementation is meant to instantiate the paper’s signer-side design principles
(§4.1 (P1)–(P7)) and the authorization checklist in §4.2. See `docs/` for explicit mappings.

**Scope note.** This is *not* a full Lightning implementation. It models only the signer-side
authorization gates discussed in the paper:

- RA allowlisting (Remote Attestation)
- AC binding (Attested Channel)
- Epoch fencing (single-active session)
- Continuity Anchor checks (Record Height + Hash Chain head)
- lightweight Policy Context checks
- Policy Context → Signing Payload agreement (policy commitment)
- Policy Context → simplified Tx reconstruction + segwit-v0 sighash agreement (no HTLC)
- per-channel commitment sequence monotonicity (`last_seq[channel]`)
- idempotent retransmission for transient disconnections
- Exit Bundle + Penalty Kit hand-offs (with ACK) before releasing irreversible outputs
- Exit Bundle sufficiency checks (tx-graph connectivity + terminal payout to the user scriptPubKey)
- Exit Bundle ↔ signed payload binding (anti-switcheroo: commitment-txid must match)

The goal is to provide a compact, testable reference of the *verification set* and the intended
**fail-closed** behavior under adversarial traces.

---

## Repository layout

- `remote-signer/` – Rust crate implementing the reference Remote Signer.
- `remote-signer/tests/` – attack traces as executable tests (rollback / payload mismatch / Exit Bundle switcheroo / retransmission safety / persistence, etc.).
- `eval/01_unit_tests/` – unit-test guide and paper-style trace mapping (`eval/01_unit_tests/traces/`).
- `scripts/reproduce.sh` – one-shot reproduction (tests + complexity compare).
- `eval/02_vls_comparison/` – code-based complexity comparison script + sample output.
- `third_party/vls_src/` – a vendored VLS source snapshot (used by the comparison script).
  You may replace this with a different snapshot by setting `VLS_PATH` in `scripts/reproduce.sh`.
- `eval/03_nitro/` – end-to-end prototype (local TCP and AWS Nitro Enclaves runbook) + curated evidence.
- `eval/03_nitro/out/` – generated performance outputs (created by local sweep/baseline scripts).

Additional documentation:
- `docs/claim_implementation_map.md` – mapping from paper **(P1–P7)** to concrete code.
- `docs/test_threat_matrix.md` – mapping from paper threat analysis table to tests.

---

## Quick start (native)

```bash
# from repository root
cargo test

# run the full reproduction (tests + complexity comparison)
./scripts/reproduce.sh
```

Expected outcome:
- All tests pass.
- `eval/02_vls_comparison/output/generated/vls_code_metrics.json` (and `.md`) are generated.


### Debug logging

Some binaries include optional debug traces. Set `RS_DEBUG=1` to enable them (default: off).

---

## Docker (reproducible)

```bash
docker build -t rs-artifacts .
docker run --rm rs-artifacts
```

The container runs `./scripts/reproduce.sh` and prints the result summary.

---

## What is being verified?

The signer holds **private keys**:
(i) signing keys used to authorize new commitments,
(ii) revocation key material used for breach recovery,
and, for receiving endpoints,
(iii) HTLC preimages.

Accordingly, the signer may output not only signatures but also revocation data and (when applicable)
HTLC preimages.

Before releasing any irreversible output derived from private keys, the signer requires intake of the
corresponding Exit Bundle and Penalty Kit for the same request. It then (i) verifies that the Exit Bundle’s
tagged **Commitment** transaction matches the payload-derived commitment (anti-switcheroo), (ii) stores the
Exit Bundle, and (iii) performs a Penalty Kit hand-off via a watchtower client (modeled as an ACKed call in
the reference).

---

## Persistence and watchtower ACK (artifact model)

The paper assumes the signer can **durably retain** rollback-detection and recovery data.
In this artifact we model that with a small `Store` trait:

- `MemoryStore` (default) keeps state in-memory for unit tests.
- `FileStore` stores JSON to disk with atomic rename. You can enable it by setting
  `RS_STATE_DIR` to a writable directory when running tests or the demo.

Similarly, Penalty Kit delivery is modeled via a `WatchtowerClient` trait. The default
implementation (`InMemoryWatchtower`) always returns `Ok(())`, but tests also include
a failing watchtower to demonstrate **fail-closed** behavior when the handoff cannot be ACKed.

## Notes on the VLS comparison

The comparison script measures **code-based** complexity for both implementations.
It reports:

- Rust SLOC (non-empty, non-comment lines)
- `fn_count` (regex-based count of `fn` items)
- `check_fn_count` (heuristic count of functions whose names start with `check_` / `verify_` / `validate_` / `policy_`)

To avoid an apples-to-oranges comparison, the script outputs two VLS scopes:

- **Signer-scope:** `vls-core/src`, `vls-protocol-signer/src`, and `vls-frontend/src` (preferred)
- **Repo-scope (context):** all Rust sources under the VLS repo root (with standard excludes)

The paper's claim should cite the signer-scope numbers and treat repo-scope as context.


---

## Prototype performance results

End-to-end prototype measurements (authorization-path latency + persistence overhead) are documented under `/eval/03_nitro/evidence/aws_nitro_curated/05_table5_nitro_nodelay/`.
Raw `*.tar.gz` artifacts should be uploaded to GitHub Release assets to avoid bloating the repo.

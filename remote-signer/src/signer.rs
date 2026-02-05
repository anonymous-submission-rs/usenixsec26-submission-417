use std::collections::{HashMap, HashSet};

use bitcoin::consensus::encode::deserialize;
use bitcoin::hashes::Hash;
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::{Amount, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};

use rand::{rngs::OsRng, RngCore};
use secp256k1::{ecdsa::Signature, Message, Secp256k1, SecretKey};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::store::{FileStore, MemoryStore, PersistedReply, PersistedState, Store};
use crate::types::*;
use crate::watchtower::{InMemoryWatchtower, WatchtowerClient};

/// The signer-side verification set, expressed as a small list of control elements.
///
/// This list is referenced by the bundled evaluation scripts to keep the measured
/// set of signer-side checks explicit and reproducible.
pub const VERIFICATION_SET: &[&str] = &[
    "RA",                   // Remote Attestation allowlisting
    "AC",                   // Attested Channel binding
    "Epoch",                // single-active fencing
    "ContinuityAnchor",     // rollback / fork detection across restarts
    "PolicyContext",        // lightweight semantic checks + user policy
    "PayloadPolicyBinding", // Policy Context → Signing Payload agreement
    "PayloadReconstruction", // Policy Context -> Bitcoin tx/sighash reconstruction (Level 1)
    "PerChannelSeq",        // last_seq[channel] monotonicity
    "IdempotentReply",      // deterministic retransmission at same seq
    "ExitBundle",           // Exit-to-L1 material must be present
    "ExitBundlePayloadBinding", // Exit Bundle root must correspond to the signed payload (anti-switcheroo)
    "ExitBundleSufficiency", // tx-graph connectivity + payout-to-user check
    "PenaltyKit",           // breach-recovery material hand-off
    "WatchtowerAck",        // fail-closed if penalty-kit handoff not ACKed
    "Preimage",             // optional (receiving endpoints)
];

#[derive(Clone, Debug)]
pub struct RemoteSignerConfig {
    pub attestation_allowlist: HashSet<String>,
    pub user_policy: UserPolicy,
    /// Fixed L1 payout script (e.g., P2WPKH scriptPubKey).
    /// Used by Exit Bundle sufficiency checks ("returns to my address").
    pub user_payout_script_pubkey: Vec<u8>,
    pub private_keys: PrivateKeys,
}

impl RemoteSignerConfig {
    pub fn for_tests() -> Self {
        let mut allowlist = HashSet::new();
        allowlist.insert("msi:test".to_string());

        let mut sk = [0u8; 32];
        let mut rk = [0u8; 32];
        // deterministic-ish test keys
        for (i, b) in sk.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(1);
        }
        for (i, b) in rk.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(101);
        }

        Self {
            attestation_allowlist: allowlist,
            user_policy: UserPolicy::default(),
            // Dummy P2WPKH scriptPubKey: OP_0 <20-byte>
            user_payout_script_pubkey: vec![0x00, 0x14, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11],
            private_keys: PrivateKeys::without_preimages(sk, rk),
        }
    }
}

/// Signer-side state.
///
/// - Holds private keys
/// - Tracks the latest accepted Continuity Anchor
/// - Tracks per-channel commitment sequence `last_seq[channel]`
/// - Caches last reply per channel to enable idempotent retransmission
/// - Durably stores Exit Bundles
/// - Hands off Penalty Kits to an (abstract) watchtower client
pub struct RemoteSigner {
    cfg: RemoteSignerConfig,

    // Session state (ephemeral, not persisted)
    active_attested_channel: Option<AttestedChannelId>,
    active_epoch: Option<Epoch>,

    // Persisted state
    last_anchor: Option<ContinuityAnchor>,
    last_seq: HashMap<String, u64>,
    last_reply_cache: HashMap<String, CachedReply>,
    stored_exit_bundle: HashMap<String, ExitBundle>,

    // Dependencies
    store: Box<dyn Store>,
    watchtower: Box<dyn WatchtowerClient>,

    // Instrumentation
    watchtower_handoffs: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CachedReply {
    seq: u64,
    digest: [u8; 32],
    reply: AuthorizationReply,
}

#[derive(Error, Debug, PartialEq, Eq)]
pub enum SignerError {
    #[error("RA failed: MSI not allowlisted")]
    RaNotAllowlisted,

    #[error("AC mismatch: request not bound to active attested channel")]
    AttestedChannelMismatch,

    #[error("Epoch mismatch: request not in active epoch")]
    EpochMismatch,

    #[error("Continuity Anchor rollback detected")]
    AnchorRollback,

    #[error("Continuity Anchor conflict at same record height")]
    AnchorConflict,

    #[error("Policy Context violation")]
    PolicyViolation,

    #[error("Signing Payload does not match Policy Context")]
    SigningPayloadMismatch,

    #[error("Signing Payload does not match reconstructed sighash")]
    SigningPayloadReconstructionMismatch,

    #[error("Sequence too old: missed Encrypted State Log persistence; fail-closed")]
    SeqTooOld,

    #[error("Sequence gap: non-contiguous advancement; fail-closed")]
    SeqGap,

    #[error("Retransmission mismatch: same seq but different request digest")]
    RetransmissionDigestMismatch,

    #[error("Exit Bundle missing, insufficient, or mismatched")]
    ExitBundleMismatch,

    #[error("Exit Bundle does not match the signed payload (commitment switcheroo)")]
    ExitBundlePayloadMismatch,

    #[error("Exit Bundle is insufficient: tx graph is invalid or no payout to user")]
    ExitBundleInsufficient,

    #[error("Invalid Bitcoin transaction encoding")]
    InvalidBitcoinTx,

    #[error("Penalty Kit missing or mismatched")]
    PenaltyKitMismatch,

    #[error("Requested HTLC preimage unavailable")]
    PreimageUnavailable,

    #[error("Signer persistence failure")]
    StoreFailure,

    #[error("Watchtower handoff failed")]
    WatchtowerHandoffFailed,
}

impl RemoteSigner {
    /// Construct a signer with default dependencies.
    ///
    /// - Persistence: in-memory by default. If `RS_STATE_DIR` is set, a FileStore is used.
    /// - Watchtower: in-memory client that always ACKs.
    pub fn new(cfg: RemoteSignerConfig) -> Self {
        let cfg_fallback = cfg.clone();
        // Choose store based on env var, but never fail construction for a default configuration.
        let store: Box<dyn Store> = match std::env::var("RS_STATE_DIR") {
            Ok(dir) => match FileStore::new(dir) {
                Ok(s) => Box::new(s),
                Err(_) => Box::new(MemoryStore::new()),
            },
            Err(_) => Box::new(MemoryStore::new()),
        };

        // Safe default watchtower: always succeeds.
        let watchtower: Box<dyn WatchtowerClient> = Box::new(InMemoryWatchtower::new());

        Self::with_store_and_watchtower(cfg, store, watchtower).unwrap_or_else(|_| {
            // Fall back to an entirely in-memory configuration.
            let store: Box<dyn Store> = Box::new(MemoryStore::new());
            let watchtower: Box<dyn WatchtowerClient> = Box::new(InMemoryWatchtower::new());
            Self::with_store_and_watchtower(cfg_fallback, store, watchtower)
                .expect("in-memory signer must construct")
        })
    }

    /// Construct with explicit dependencies (used by tests and reproducible scripts).
    pub fn with_store_and_watchtower(
        cfg: RemoteSignerConfig,
        store: Box<dyn Store>,
        watchtower: Box<dyn WatchtowerClient>,
    ) -> Result<Self, SignerError> {
        let persisted = store.load().map_err(|_| SignerError::StoreFailure)?;

        let mut last_reply_cache = HashMap::new();
        for (ch, pr) in persisted.last_reply {
            last_reply_cache.insert(
                ch,
                CachedReply {
                    seq: pr.seq,
                    digest: pr.digest,
                    reply: pr.reply,
                },
            );
        }

        Ok(Self {
            cfg,
            active_attested_channel: None,
            active_epoch: None,
            last_anchor: persisted.last_anchor,
            last_seq: persisted.last_seq,
            last_reply_cache,
            stored_exit_bundle: persisted.exit_bundles,
            store,
            watchtower,
            watchtower_handoffs: 0,
        })
    }

    /// Boot / (re-)admission.
    ///
    /// Verifies RA allowlist and binds the session to a new Epoch.
    /// The TEENode also provides its current Continuity Anchor.
    pub fn boot(
        &mut self,
        report: AttestationReport,
        attested_channel: AttestedChannelId,
        anchor: ContinuityAnchor,
    ) -> Result<Epoch, SignerError> {
        if !self.cfg.attestation_allowlist.contains(&report.msi) {
            return Err(SignerError::RaNotAllowlisted);
        }

        // Continuity Anchor must not roll back relative to what the signer has already accepted.
        if let Some(prev) = self.last_anchor {
            if anchor.record_height < prev.record_height {
                return Err(SignerError::AnchorRollback);
            }
            if anchor.record_height == prev.record_height && anchor.hash_chain_head != prev.hash_chain_head {
                return Err(SignerError::AnchorConflict);
            }
        }

        self.active_attested_channel = Some(attested_channel);

        // Issue new single-active epoch.
        let epoch = Epoch(random_u64());
        self.active_epoch = Some(epoch);

        // Accept the provided anchor as current and persist it.
        self.last_anchor = Some(anchor);
        self.persist_state().map_err(|_| SignerError::StoreFailure)?;

        Ok(epoch)
    }

    /// Authorize a state-advancing request.
    ///
    /// Fail-closed if any verification element is violated.
    pub fn authorize(&mut self, req: AuthorizationRequest) -> Result<AuthorizationReply, SignerError> {
        self.check_session(&req)?;
        self.check_continuity_anchor(&req.continuity_anchor)?;

        // Deterministic hand-off (P6): if this is a retry of the *same* request,
        // return the cached reply. Otherwise, ensure monotonic seq progression.
        match self.check_seq_and_maybe_retransmit(&req)? {
            SeqDecision::ProceedNew => {}
            SeqDecision::ReturnCached(reply) => return Ok(reply),
        }

        // Semantic verification + user policy (P4).
        self.check_policy_context(&req.policy_context)?;

        // Reconstruct the expected commitment transaction from Policy Context and verify
        // that its SegWit-v0 signature hash matches the requested Signing Payload.
        // The reconstructed transaction ID is used to bind recovery artifacts (Exit Bundle)
        // to the same state transition.
        let payload_txid = self.check_payload_reconstruct_sighash(&req.signing_payload, &req.policy_context)?;

        // Recovery-first gating (P7) and breach kit hand-off (P5).
        self.check_exit_bundle_sufficiency(&req.exit_bundle, &req.channel_id, req.seq, payload_txid)?;
        self.check_penalty_kit(&req.penalty_kit, &req.channel_id, req.seq)?;

        // (1) Durably store the Exit Bundle *before* releasing irreversible outputs.
        self.stored_exit_bundle.insert(req.channel_id.clone(), req.exit_bundle.clone());
        self.persist_state().map_err(|_| SignerError::StoreFailure)?;

        // (2) Hand off Penalty Kit (watchtower ACK is required; fail-closed on error).
        self.watchtower
            .handoff_penalty_kit(&req.penalty_kit)
            .map_err(|_| SignerError::WatchtowerHandoffFailed)?;
        self.watchtower_handoffs += 1;

        // (3) Produce outputs derived from private keys.
        let signature_der_hex = self.sign_signing_payload(&req.signing_payload);
        let revocation_data_hex = self.derive_revocation_data(&req.channel_id, req.seq);

        let preimage_hex = if let Some(h) = req.preimage_hash {
            let pre = self
                .cfg
                .private_keys
                .preimages
                .get(&h)
                .ok_or(SignerError::PreimageUnavailable)?;
            Some(hex::encode(pre))
        } else {
            None
        };

        let reply = AuthorizationReply {
            channel_id: req.channel_id.clone(),
            seq: req.seq,
            signature_der_hex,
            revocation_data_hex,
            preimage_hex,
        };

        // (4) Commit per-channel sequence *only after* all checks + hand-offs succeeded.
        self.last_seq.insert(req.channel_id.clone(), req.seq);

        // Cache for deterministic retransmission at (channel, seq) granularity.
        let digest = sha256(&req.to_digest_input_bytes());
        self.last_reply_cache.insert(
            req.channel_id.clone(),
            CachedReply {
                seq: req.seq,
                digest,
                reply: reply.clone(),
            },
        );

        // Persist updated signer state (anchor / last_seq / exit bundle / cached reply).
        self.persist_state().map_err(|_| SignerError::StoreFailure)?;

        Ok(reply)
    }

    pub fn last_seq(&self, channel_id: &str) -> Option<u64> {
        self.last_seq.get(channel_id).copied()
    }

    pub fn stored_exit_bundle(&self, channel_id: &str) -> Option<&ExitBundle> {
        self.stored_exit_bundle.get(channel_id)
    }

    pub fn watchtower_handoff_count(&self) -> usize {
        self.watchtower_handoffs
    }

    fn check_session(&self, req: &AuthorizationRequest) -> Result<(), SignerError> {
        match &self.active_attested_channel {
            Some(ac) if ac == &req.attested_channel => {}
            _ => return Err(SignerError::AttestedChannelMismatch),
        }

        match self.active_epoch {
            Some(ep) if ep == req.epoch => Ok(()),
            _ => Err(SignerError::EpochMismatch),
        }
    }

    fn check_continuity_anchor(&mut self, anchor: &ContinuityAnchor) -> Result<(), SignerError> {
        if let Some(prev) = self.last_anchor {
            if anchor.record_height < prev.record_height {
                return Err(SignerError::AnchorRollback);
            }
            if anchor.record_height == prev.record_height && anchor.hash_chain_head != prev.hash_chain_head {
                return Err(SignerError::AnchorConflict);
            }
        }

        // Update to newer anchor if provided.
        if self
            .last_anchor
            .map(|p| anchor.record_height > p.record_height)
            .unwrap_or(true)
        {
            self.last_anchor = Some(*anchor);
            // Persist anchor progression best-effort; if it fails, we will fail on the next state-changing step.
            self.persist_state().map_err(|_| SignerError::StoreFailure)?;
        }

        Ok(())
    }

    fn check_policy_context(&self, pc: &PolicyContext) -> Result<(), SignerError> {
        if pc.amount_msat > self.cfg.user_policy.max_amount_msat {
            return Err(SignerError::PolicyViolation);
        }
        if pc.fee_msat > self.cfg.user_policy.max_fee_msat {
            return Err(SignerError::PolicyViolation);
        }
        if let Some(allow) = &self.cfg.user_policy.allowed_purposes {
            if !allow.iter().any(|p| p == &pc.purpose) {
                return Err(SignerError::PolicyViolation);
            }
        }
        Ok(())
    }

    /// Verify that the Signing Payload matches the Policy Context.
    ///
    /// This performs two checks:
    /// (1) Policy Context -> Signing Payload binding via `policy_commitment`.
    /// (2) Reconstruct a simplified Bitcoin transaction from Policy Context and
    ///     verify the SegWit-v0 ECDSA sighash equals the payload's `sighash`.
    fn check_payload_reconstruct_sighash(
        &self,
        payload: &SigningPayload,
        pc: &PolicyContext,
    ) -> Result<bitcoin::Txid, SignerError> {
        // (1) Commitment binding.
        let pc_hash = sha256(&pc.to_bytes());
        if payload.policy_commitment != pc_hash {
            return Err(SignerError::SigningPayloadMismatch);
        }

        // This model only supports signing input 0 with SIGHASH_ALL.
        if payload.input_index != 0 {
            return Err(SignerError::SigningPayloadReconstructionMismatch);
        }
        if payload.sighash_type != 0x01 {
            return Err(SignerError::SigningPayloadReconstructionMismatch);
        }

        let user_spk = ScriptBuf::from_bytes(self.cfg.user_payout_script_pubkey.clone());
        let (tx, sighash) = reconstruct_tx_and_sighash(pc, &user_spk)
            .map_err(|e| match e {
                ReconstructError::InvalidTx => SignerError::InvalidBitcoinTx,
                ReconstructError::Policy => SignerError::PolicyViolation,
            })?;

        if payload.sighash != sighash {
            return Err(SignerError::SigningPayloadReconstructionMismatch);
        }

        // Return the reconstructed txid so that recovery artifacts (Exit Bundle)
        // can be cryptographically bound to the same state transition.
        Ok(tx.compute_txid())
    }

    /// Exit Bundle "Sufficiency" (Level 1):
    /// - All tx blobs parse as Bitcoin transactions.
    /// - They form a single connected spend graph (one root with external inputs).
    /// - At least one terminal output pays to the user's fixed payout script.
    fn check_exit_bundle_sufficiency(
        &self,
        eb: &ExitBundle,
        channel_id: &str,
        seq: u64,
        required_txid: bitcoin::Txid,
    ) -> Result<(), SignerError> {
        // Binding
        if eb.channel_id != channel_id || eb.seq != seq {
            return Err(SignerError::ExitBundleMismatch);
        }
        if eb.txs.is_empty() {
            return Err(SignerError::ExitBundleInsufficient);
        }

        // Require an explicit Commitment transaction entry.
        // This aligns with the paper text: the Exit Bundle is tied to the latest
        // commitment graph for Exit-to-L1 recovery.
        let mut commitment_idx: Option<usize> = None;
        for (i, etx) in eb.txs.iter().enumerate() {
            if etx.kind == ExitTxKind::Commitment {
                if commitment_idx.is_some() {
                    // Multiple commitments is ambiguous in this reference model.
                    return Err(SignerError::ExitBundleInsufficient);
                }
                commitment_idx = Some(i);
            }
        }
        let commitment_idx = commitment_idx.ok_or(SignerError::ExitBundleInsufficient)?;

        // Parse all txs.
        let mut txs: Vec<Transaction> = Vec::with_capacity(eb.txs.len());
        for etx in &eb.txs {
            let tx: Transaction = deserialize(&etx.tx_bytes).map_err(|_| SignerError::InvalidBitcoinTx)?;
            txs.push(tx);
        }

        // Anti-switcheroo binding: the Exit Bundle's tagged commitment tx must correspond
        // to the same state transition as the signed payload (modeled here as the
        // reconstructed commitment tx from Policy Context).
        let eb_commitment_txid = txs[commitment_idx].compute_txid();
        if eb_commitment_txid != required_txid {
            return Err(SignerError::ExitBundlePayloadMismatch);
        }

        // Index outputs produced inside the bundle.
        use std::collections::{HashMap as StdHashMap, HashSet as StdHashSet, VecDeque};
        let mut produced = StdHashMap::new(); // OutPoint -> producer tx index
        let mut txids = Vec::with_capacity(txs.len());
        for (i, tx) in txs.iter().enumerate() {
            let txid = tx.compute_txid();
            txids.push(txid);
            for (vout, _o) in tx.output.iter().enumerate() {
                let op = bitcoin::OutPoint { txid, vout: vout as u32 };
                produced.insert(op, i);
            }
        }

        // Determine roots: a root has at least one input referencing an OutPoint
        // not produced by any tx in this bundle.
        let mut roots: Vec<usize> = Vec::new();
        let mut spent = StdHashSet::new(); // OutPoint spent by some tx in bundle

        for (i, tx) in txs.iter().enumerate() {
            let mut has_external_input = false;
            for input in &tx.input {
                spent.insert(input.previous_output);
                if !produced.contains_key(&input.previous_output) {
                    has_external_input = true;
                }
            }
            if has_external_input {
                roots.push(i);
            }
        }

        if roots.len() != 1 {
            return Err(SignerError::ExitBundleInsufficient);
        }

        // The unique root must be the (tagged) commitment tx.
        if roots[0] != commitment_idx {
            return Err(SignerError::ExitBundleInsufficient);
        }

        // Build adjacency: producer -> spender edges.
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); txs.len()];
        for (spender_i, tx) in txs.iter().enumerate() {
            for input in &tx.input {
                if let Some(&producer_i) = produced.get(&input.previous_output) {
                    adj[producer_i].push(spender_i);
                }
            }
        }

        // Reachability from root.
        let root = roots[0];
        let mut q = VecDeque::new();
        let mut seen = vec![false; txs.len()];
        seen[root] = true;
        q.push_back(root);
        while let Some(i) = q.pop_front() {
            for &j in &adj[i] {
                if !seen[j] {
                    seen[j] = true;
                    q.push_back(j);
                }
            }
        }
        if seen.iter().any(|b| !*b) {
            return Err(SignerError::ExitBundleInsufficient);
        }

        // Require a terminal payout to the user address.
        let user_spk = self.cfg.user_payout_script_pubkey.as_slice();
        let mut has_terminal_payout = false;
        for (i, tx) in txs.iter().enumerate() {
            let txid = txids[i];
            for (vout, out) in tx.output.iter().enumerate() {
                let op = bitcoin::OutPoint { txid, vout: vout as u32 };
                if spent.contains(&op) {
                    continue; // not terminal
                }
                if out.value.to_sat() > 0 && out.script_pubkey.as_bytes() == user_spk {
                    has_terminal_payout = true;
                    break;
                }
            }
            if has_terminal_payout {
                break;
            }
        }

        if !has_terminal_payout {
            return Err(SignerError::ExitBundleInsufficient);
        }

        Ok(())
    }

    fn check_penalty_kit(&self, pk: &PenaltyKit, channel_id: &str, seq: u64) -> Result<(), SignerError> {
        if pk.channel_id != channel_id || pk.seq != seq {
            return Err(SignerError::PenaltyKitMismatch);
        }
        // Symmetric minimal check.
        if pk.data.is_empty() {
            return Err(SignerError::PenaltyKitMismatch);
        }
        Ok(())
    }

    fn check_seq_and_maybe_retransmit(
        &mut self,
        req: &AuthorizationRequest,
    ) -> Result<SeqDecision, SignerError> {
        let last = self.last_seq.get(&req.channel_id).copied().unwrap_or(0);

        if req.seq == last {
            // Possible retransmission: must match cached digest.
            if let Some(cache) = self.last_reply_cache.get(&req.channel_id) {
                let digest = sha256(&req.to_digest_input_bytes());
                if cache.seq == req.seq && cache.digest == digest {
                    return Ok(SeqDecision::ReturnCached(cache.reply.clone()));
                }
            }
            return Err(SignerError::RetransmissionDigestMismatch);
        }

        if req.seq == last + 1 {
            return Ok(SeqDecision::ProceedNew);
        }

        if req.seq < last {
            // Treat as missed durable log output (not a transient network failure).
            return Err(SignerError::SeqTooOld);
        }

        // req.seq > last + 1
        Err(SignerError::SeqGap)
    }

    fn sign_signing_payload(&self, payload: &SigningPayload) -> String {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&self.cfg.private_keys.signing_key).expect("valid signing key");

        // Sign the 32-byte sighash verified in `check_payload_reconstruct_sighash`.
        let msg = Message::from_digest_slice(&payload.sighash).expect("32-byte sighash");
        let sig: Signature = secp.sign_ecdsa(&msg, &sk);
        hex::encode(sig.serialize_der())
    }

    fn derive_revocation_data(&self, channel_id: &str, seq: u64) -> String {
        // Model revocation data as: H(revocation_key || channel_id || seq)
        let mut v = Vec::new();
        v.extend_from_slice(&self.cfg.private_keys.revocation_key);
        v.extend_from_slice(channel_id.as_bytes());
        v.extend_from_slice(&seq.to_be_bytes());
        hex::encode(sha256(&v))
    }

    fn persist_state(&self) -> Result<(), crate::store::StoreError> {
        let mut st = PersistedState::default();
        st.last_anchor = self.last_anchor;
        st.last_seq = self.last_seq.clone();
        st.exit_bundles = self.stored_exit_bundle.clone();

        let mut lr = HashMap::new();
        for (ch, cr) in &self.last_reply_cache {
            lr.insert(
                ch.clone(),
                PersistedReply {
                    seq: cr.seq,
                    digest: cr.digest,
                    reply: cr.reply.clone(),
                },
            );
        }
        st.last_reply = lr;

        self.store.save(&st)
    }
}

enum SeqDecision {
    ProceedNew,
    ReturnCached(AuthorizationReply),
}

#[derive(Debug)]
enum ReconstructError {
    /// Policy Context cannot yield a well-formed transaction (e.g., negative change).
    Policy,
    /// Transaction construction or sighash calculation failed.
    InvalidTx,
}

/// Reconstruct a *simplified* Bitcoin transaction from Policy Context and compute its
/// SegWit-v0 (BIP143) ECDSA signature hash.
///
/// Model: single-input, two-output transaction:
///  - output[0] = destination_script_pubkey, amount = amount_msat
///  - output[1] = user payout script (signer config), amount = input_amount - amount - fee
///
/// This function uses a simplified transaction model for signer-side reconstruction.
/// The full LN commitment/HTLC transaction family is out of scope for this crate.
fn reconstruct_tx_and_sighash(
    pc: &PolicyContext,
    user_payout_spk: &ScriptBuf,
) -> Result<(Transaction, [u8; 32]), ReconstructError> {
    let amount_sat = pc.amount_msat / 1000;
    let fee_sat = pc.fee_msat / 1000;
    let needed = amount_sat.saturating_add(fee_sat);
    if pc.input_amount_sat < needed {
        return Err(ReconstructError::Policy);
    }
    let change_sat = pc.input_amount_sat - needed;

    let txin = TxIn {
        previous_output: pc.input_outpoint,
        script_sig: ScriptBuf::new(),
        sequence: Sequence::MAX,
        witness: Witness::default(),
    };

    let dest_spk = ScriptBuf::from_bytes(pc.destination_script_pubkey.clone());

    let txout_dest = TxOut {
        value: Amount::from_sat(amount_sat),
        script_pubkey: dest_spk,
    };
    let txout_change = TxOut {
        value: Amount::from_sat(change_sat),
        script_pubkey: user_payout_spk.clone(),
    };

    let tx = Transaction {
        version: bitcoin::transaction::Version(2),
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![txin],
        output: vec![txout_dest, txout_change],
    };

    let script_code = ScriptBuf::from_bytes(pc.input_script_code.clone());
    let mut cache = SighashCache::new(&tx);
    let sighash = cache
        .p2wsh_signature_hash(
            0,
            script_code.as_script(),
            Amount::from_sat(pc.input_amount_sat),
            EcdsaSighashType::All,
        )
        .map_err(|_| ReconstructError::InvalidTx)?;
    let sighash_bytes: [u8; 32] = sighash.to_byte_array();

    Ok((tx, sighash_bytes))
}

fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    OsRng.fill_bytes(&mut b);
    u64::from_be_bytes(b)
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

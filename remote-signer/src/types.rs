use std::collections::BTreeMap;

use bitcoin::OutPoint;
use bitcoin::hashes::Hash;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Represents an attestation report (simplified).
///
/// In a real deployment this would contain vendor-specific evidence and
/// signatures. Here we only model the measured software identity (MSI).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationReport {
    /// Measured Software Identity (e.g., PCR digest / enclave measurement).
    pub msi: String,
}

/// Identifier for an attested channel (AC), e.g., RA-TLS session binding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestedChannelId(pub String);

/// Derive an Attested Channel identifier from a Nitro attestation `public_key`.
///
/// This function must be shared by both the enclave side (`teenode_sim`) and
/// the verifier side (`rs_httpd`) to prevent subtle string-format mismatches
/// (e.g., prefix drift) from breaking the attested-channel binding.
///
/// Format: `ac-nitro-<sha256(public_key)>`.
pub fn nitro_attested_channel_from_pubkey(pubkey_bytes: &[u8]) -> AttestedChannelId {
    let digest = Sha256::digest(pubkey_bytes);
    AttestedChannelId(format!("ac-nitro-{}", hex::encode(digest)))
}

/// Epoch is a signer-issued fence token ensuring single-active instance.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Epoch(pub u64);

/// Continuity Anchor exported from the TEENode and tied to the host-persisted
/// Encrypted State Log.
///
/// (Record Height, Hash Chain head)
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContinuityAnchor {
    pub record_height: u64,
    pub hash_chain_head: [u8; 32],
}

impl ContinuityAnchor {
    pub fn to_bytes(&self) -> [u8; 40] {
        let mut out = [0u8; 40];
        out[..8].copy_from_slice(&self.record_height.to_be_bytes());
        out[8..].copy_from_slice(&self.hash_chain_head);
        out
    }
}

/// High-level semantic context used for lightweight verification and user policy.
///
/// This is deliberately *not* a full LN state machine: it is the signer-visible
/// "Policy Context" abstraction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyContext {
    pub channel_id: String,
    pub amount_msat: u64,
    pub fee_msat: u64,
    pub purpose: String,

    /// Parameters needed to reconstruct a *simplified* Bitcoin transaction
    /// and its SegWit-v0 signature hash.
    ///
    /// This is a simplified model: it is not a full LN commitment/HTLC transaction family.
    /// The goal is to allow the signer to validate a concrete Bitcoin sighash derived
    /// from Policy Context, rather than treating the Signing Payload as opaque bytes.
    pub input_outpoint: OutPoint,
    pub input_amount_sat: u64,
    /// Script code used for SegWit-v0 sighash (e.g., P2PKH scriptCode for P2WPKH).
    pub input_script_code: Vec<u8>,
    /// Destination scriptPubKey (the "to" output).
    pub destination_script_pubkey: Vec<u8>,
}

impl PolicyContext {
    pub fn to_bytes(&self) -> Vec<u8> {
        // Canonical encoding (simple, deterministic):
        // len-prefixed strings + big-endian integers.
        let mut v = Vec::new();
        push_lp_string(&mut v, &self.channel_id);
        v.extend_from_slice(&self.amount_msat.to_be_bytes());
        v.extend_from_slice(&self.fee_msat.to_be_bytes());
        push_lp_string(&mut v, &self.purpose);

        // OutPoint (txid || vout)
        v.extend_from_slice(&self.input_outpoint.txid.to_byte_array());
        v.extend_from_slice(&self.input_outpoint.vout.to_be_bytes());

        v.extend_from_slice(&self.input_amount_sat.to_be_bytes());
        push_lp_bytes(&mut v, &self.input_script_code);
        push_lp_bytes(&mut v, &self.destination_script_pubkey);
        v
    }
}

/// The byte-level object the signer is asked to authorize.
///
/// We include a commitment to Policy Context to model "Policy Context -> Signing Payload" agreement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningPayload {
    /// Which input this payload signs (reference model uses input 0).
    pub input_index: u32,
    /// ECDSA sighash type as a u32 (e.g., SIGHASH_ALL = 0x01).
    pub sighash_type: u32,
    /// 32-byte signature hash to be signed.
    pub sighash: [u8; 32],
    /// Commitment to Policy Context.
    pub policy_commitment: [u8; 32],
}

impl SigningPayload {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&self.input_index.to_be_bytes());
        v.extend_from_slice(&self.sighash_type.to_be_bytes());
        v.extend_from_slice(&self.sighash);
        v.extend_from_slice(&self.policy_commitment);
        v
    }
}

/// Exit Bundle: minimal information required for Exit-to-L1 settlement.
///
/// The full system's Exit Bundle may contain multiple transaction types
/// (e.g., commitment / HTLC / sweep / anchor). To reduce ambiguity in the model,
/// we represent this bundle as a **tagged collection** of transactions
/// with explicit roles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExitTxKind {
    Commitment,
    Htlc,
    Sweep,
    Anchor,
    Other,
}

impl ExitTxKind {
    fn tag(self) -> u8 {
        match self {
            ExitTxKind::Commitment => 0,
            ExitTxKind::Htlc => 1,
            ExitTxKind::Sweep => 2,
            ExitTxKind::Anchor => 3,
            ExitTxKind::Other => 255,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitTx {
    pub kind: ExitTxKind,
    /// Full serialized Bitcoin transaction bytes.
    pub tx_bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitBundle {
    pub channel_id: String,
    pub seq: u64,
    pub txs: Vec<ExitTx>,
}

impl ExitBundle {
    pub fn to_bytes(&self) -> Vec<u8> {
        // Deterministic encoding used solely for request-digest computation.
        let mut v = Vec::new();
        push_lp_string(&mut v, &self.channel_id);
        v.extend_from_slice(&self.seq.to_be_bytes());
        v.extend_from_slice(&(self.txs.len() as u64).to_be_bytes());
        for tx in &self.txs {
            v.push(tx.kind.tag());
            push_lp_bytes(&mut v, &tx.tx_bytes);
        }
        v
    }
}

/// Penalty Kit: data required for breach recovery.
///
/// In the full system this would include revocation material and tx templates.
/// We model it as opaque bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PenaltyKit {
    pub channel_id: String,
    pub seq: u64,
    pub data: Vec<u8>,
}

impl PenaltyKit {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::new();
        push_lp_string(&mut v, &self.channel_id);
        v.extend_from_slice(&self.seq.to_be_bytes());
        v.extend_from_slice(&(self.data.len() as u64).to_be_bytes());
        v.extend_from_slice(&self.data);
        v
    }
}

/// A signer request corresponding to a state-advancing LN action.
///
/// The request can result in releasing one or more outputs derived from private keys:
/// signatures, revocation data, and (if configured) HTLC preimages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationRequest {
    pub attested_channel: AttestedChannelId,
    pub epoch: Epoch,
    pub continuity_anchor: ContinuityAnchor,

    /// Per-channel commitment sequence.
    pub channel_id: String,
    pub seq: u64,

    pub policy_context: PolicyContext,
    pub signing_payload: SigningPayload,

    /// Safety-critical hand-offs.
    pub exit_bundle: ExitBundle,
    pub penalty_kit: PenaltyKit,

    /// Optional: request HTLC preimage release for a given payment hash.
    pub preimage_hash: Option<[u8; 32]>,
}

impl AuthorizationRequest {
    pub fn to_digest_input_bytes(&self) -> Vec<u8> {
        // Digest input for idempotent retransmission.
        //
        // The digest intentionally excludes session-fencing tokens (Attested Channel and Epoch)
        // so that a TEENode can safely retry the same request after reconnecting and receiving
        // a fresh Epoch (e.g., after signer restart). Session validity is enforced separately by
        // `check_session`, while this digest protects against inconsistent replies for the same
        // per-channel sequence.
        let mut v = Vec::new();
        v.extend_from_slice(&self.signing_payload.to_bytes());
        v.extend_from_slice(&self.policy_context.to_bytes());
        v.extend_from_slice(&self.exit_bundle.to_bytes());
        v.extend_from_slice(&self.penalty_kit.to_bytes());
        v.extend_from_slice(&self.continuity_anchor.to_bytes());
        v
    }
}

/// Signer reply, potentially containing multiple outputs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationReply {
    pub channel_id: String,
    pub seq: u64,
    /// DER-encoded ECDSA signature over the hashed Signing Payload.
    pub signature_der_hex: String,
    /// Opaque revocation data (model).
    pub revocation_data_hex: String,
    /// Optional HTLC preimage bytes.
    pub preimage_hex: Option<String>,
}

/// User policy enforced by the signer (minimal model).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserPolicy {
    pub max_amount_msat: u64,
    pub max_fee_msat: u64,
    /// Optional allowlist of purposes.
    pub allowed_purposes: Option<Vec<String>>,
}

impl Default for UserPolicy {
    fn default() -> Self {
        Self {
            max_amount_msat: 10_000_000, // 0.01 BTC in msat (roughly) for tests
            max_fee_msat: 100_000,
            allowed_purposes: None,
        }
    }
}

/// Private keys held by the Remote Signer.
///
/// This models that the signer may output:
///  - signatures authorizing new commitments,
///  - revocation data for breach recovery,
///  - optionally HTLC preimages (e.g., receiving endpoints).
#[derive(Clone, Debug)]
pub struct PrivateKeys {
    pub signing_key: [u8; 32],
    pub revocation_key: [u8; 32],
    /// Map from payment hash -> preimage.
    pub preimages: BTreeMap<[u8; 32], [u8; 32]>,
}

impl PrivateKeys {
    pub fn without_preimages(signing_key: [u8; 32], revocation_key: [u8; 32]) -> Self {
        Self {
            signing_key,
            revocation_key,
            preimages: BTreeMap::new(),
        }
    }
}

fn push_lp_string(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    push_lp_bytes(out, b);
}

fn push_lp_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u64).to_be_bytes());
    out.extend_from_slice(b);
}

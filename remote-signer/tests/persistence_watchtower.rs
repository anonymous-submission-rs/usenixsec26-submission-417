use bitcoin::consensus::encode::{deserialize, serialize};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::hashes::Hash;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};

use remote_signer::{
    AttestationReport, AttestedChannelId, AuthorizationRequest, ContinuityAnchor, Epoch, ExitBundle, ExitTx, ExitTxKind,
    FailingWatchtower, FileStore, InMemoryWatchtower, MemoryStore, PenaltyKit, PolicyContext,
    RemoteSigner, RemoteSignerConfig, SignerError, SigningPayload,
};

fn anchor(height: u64) -> ContinuityAnchor {
    ContinuityAnchor {
        record_height: height,
        hash_chain_head: [height as u8; 32],
    }
}

fn dummy_outpoint() -> OutPoint {
    OutPoint {
        txid: Txid::all_zeros(),
        vout: 0,
    }
}

fn p2wpkh_script(pubkey_hash_byte: u8) -> Vec<u8> {
    let mut v = vec![0x00, 0x14];
    v.extend_from_slice(&[pubkey_hash_byte; 20]);
    v
}

fn p2pkh_script_code(pubkey_hash_byte: u8) -> Vec<u8> {
    let mut v = vec![0x76, 0xa9, 0x14];
    v.extend_from_slice(&[pubkey_hash_byte; 20]);
    v.extend_from_slice(&[0x88, 0xac]);
    v
}

fn policy_context(channel_id: &str, amount_msat: u64, fee_msat: u64, purpose: &str) -> PolicyContext {
    PolicyContext {
        channel_id: channel_id.to_string(),
        amount_msat,
        fee_msat,
        purpose: purpose.to_string(),
        input_outpoint: dummy_outpoint(),
        input_amount_sat: 50_000,
        input_script_code: p2pkh_script_code(0x22),
        destination_script_pubkey: p2wpkh_script(0x33),
    }
}

fn policy_commitment(pc: &PolicyContext) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(&pc.to_bytes());
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn reconstruct_tx_and_sighash(pc: &PolicyContext, user_payout_spk: &[u8]) -> ([u8; 32], Vec<u8>) {
    let amount_sat = pc.amount_msat / 1000;
    let fee_sat = pc.fee_msat / 1000;
    let change_sat = pc.input_amount_sat - (amount_sat + fee_sat);

    let txin = TxIn {
        previous_output: pc.input_outpoint,
        script_sig: ScriptBuf::new(),
        sequence: Sequence::MAX,
        witness: Witness::default(),
    };

    let txout_dest = TxOut {
        value: Amount::from_sat(amount_sat),
        script_pubkey: ScriptBuf::from_bytes(pc.destination_script_pubkey.clone()),
    };
    let txout_change = TxOut {
        value: Amount::from_sat(change_sat),
        script_pubkey: ScriptBuf::from_bytes(user_payout_spk.to_vec()),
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
        .p2wsh_signature_hash(0, script_code.as_script(), Amount::from_sat(pc.input_amount_sat), EcdsaSighashType::All)
        .expect("sighash");
    let sighash_bytes: [u8; 32] = sighash.to_byte_array();
    (sighash_bytes, serialize(&tx))
}

fn signing_payload(pc: &PolicyContext, user_payout_spk: &[u8]) -> (SigningPayload, Vec<u8>) {
    let (sighash, tx_bytes) = reconstruct_tx_and_sighash(pc, user_payout_spk);
    (
        SigningPayload {
            input_index: 0,
            sighash_type: 0x01,
            sighash,
            policy_commitment: policy_commitment(pc),
        },
        tx_bytes,
    )
}

fn exit_bundle(channel_id: &str, seq: u64, commitment_tx_bytes: Vec<u8>, user_spk: &[u8]) -> ExitBundle {
    let commitment_tx: Transaction = deserialize(&commitment_tx_bytes).expect("valid tx bytes");
    let commit_txid = commitment_tx.compute_txid();

    let sweep = Transaction {
        version: bitcoin::transaction::Version(2),
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: commit_txid, vout: 0 },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::default(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(1),
            script_pubkey: ScriptBuf::from_bytes(user_spk.to_vec()),
        }],
    };

    ExitBundle {
        channel_id: channel_id.to_string(),
        seq,
        txs: vec![
            ExitTx {
                kind: ExitTxKind::Commitment,
                tx_bytes: commitment_tx_bytes,
            },
            ExitTx {
                kind: ExitTxKind::Sweep,
                tx_bytes: serialize(&sweep),
            },
        ],
    }
}

fn penalty_kit(channel_id: &str, seq: u64) -> PenaltyKit {
    PenaltyKit {
        channel_id: channel_id.to_string(),
        seq,
        data: format!("PK({channel_id},{seq})").into_bytes(),
    }
}

fn req(
    ac: &str,
    epoch: Epoch,
    anchor: ContinuityAnchor,
    channel_id: &str,
    seq: u64,
    pc: PolicyContext,
    sp: SigningPayload,
    eb: ExitBundle,
) -> AuthorizationRequest {
    AuthorizationRequest {
        attested_channel: AttestedChannelId(ac.to_string()),
        epoch,
        continuity_anchor: anchor,
        channel_id: channel_id.to_string(),
        seq,
        policy_context: pc,
        signing_payload: sp,
        exit_bundle: eb,
        penalty_kit: penalty_kit(channel_id, seq),
        preimage_hash: None,
    }
}

#[test]
fn watchtower_handoff_failure_fails_closed() {
    let cfg = RemoteSignerConfig::for_tests();

    let store = Box::new(MemoryStore::new());
    let wt = Box::new(FailingWatchtower);

    let mut rs = RemoteSigner::with_store_and_watchtower(cfg, store, wt).unwrap();

    let epoch = rs
        .boot(
            AttestationReport {
                msi: "msi:test".to_string(),
            },
            AttestedChannelId("ac-1".to_string()),
            anchor(0),
        )
        .unwrap();

    let user_spk = RemoteSignerConfig::for_tests().user_payout_script_pubkey;
    let pc = policy_context("ch1", 10_000, 100, "pay");
    let (sp, tx_bytes) = signing_payload(&pc, &user_spk);
    let eb = exit_bundle("ch1", 1, tx_bytes, &user_spk);

    let err = rs
        .authorize(req("ac-1", epoch, anchor(0), "ch1", 1, pc, sp, eb))
        .unwrap_err();

    assert_eq!(err, SignerError::WatchtowerHandoffFailed);
    assert_eq!(rs.last_seq("ch1"), None);
    assert_eq!(rs.watchtower_handoff_count(), 0);
}

#[test]
fn signer_restart_preserves_anchor_and_last_seq_rejects_rollback() {
    let dir = tempfile::tempdir().unwrap();

    // First signer instance.
    let cfg = RemoteSignerConfig::for_tests();
    let store1 = Box::new(FileStore::new(dir.path()).unwrap());
    let wt1 = Box::new(InMemoryWatchtower::new());
    let mut rs1 = RemoteSigner::with_store_and_watchtower(cfg, store1, wt1).unwrap();

    let epoch1 = rs1
        .boot(
            AttestationReport {
                msi: "msi:test".to_string(),
            },
            AttestedChannelId("ac-1".to_string()),
            anchor(5),
        )
        .unwrap();

    let user_spk = RemoteSignerConfig::for_tests().user_payout_script_pubkey;
    let pc1 = policy_context("ch1", 10_000, 100, "pay1");
    let (sp1, tx_bytes1) = signing_payload(&pc1, &user_spk);
    let eb1 = exit_bundle("ch1", 1, tx_bytes1, &user_spk);

    let r1 = rs1
        .authorize(req(
            "ac-1",
            epoch1,
            anchor(5),
            "ch1",
            1,
            pc1.clone(),
            sp1.clone(),
            eb1.clone(),
        ))
        .unwrap();

    drop(rs1);

    // Second signer instance (simulated restart) loading the same persisted state.
    let cfg2 = RemoteSignerConfig::for_tests();
    let store2 = Box::new(FileStore::new(dir.path()).unwrap());
    let wt2 = Box::new(InMemoryWatchtower::new());
    let mut rs2 = RemoteSigner::with_store_and_watchtower(cfg2, store2, wt2).unwrap();

    // Boot with an older anchor -> fail-closed rollback detection.
    let err = rs2
        .boot(
            AttestationReport {
                msi: "msi:test".to_string(),
            },
            AttestedChannelId("ac-2".to_string()),
            anchor(4),
        )
        .unwrap_err();
    assert_eq!(err, SignerError::AnchorRollback);

    // Boot with the same anchor is accepted.
    let epoch2 = rs2
        .boot(
            AttestationReport {
                msi: "msi:test".to_string(),
            },
            AttestedChannelId("ac-1".to_string()),
            anchor(5),
        )
        .unwrap();

    // The persisted last_seq is loaded.
    assert_eq!(rs2.last_seq("ch1"), Some(1));

    // Retry the same request at seq=1 -> cached reply even after restart.
    let r1_retry = rs2
        .authorize(req("ac-1", epoch2, anchor(5), "ch1", 1, pc1, sp1, eb1))
        .unwrap();
    assert_eq!(r1, r1_retry);

    // Next seq works.
    let pc2 = policy_context("ch1", 20_000, 100, "pay2");
    let (sp2, tx_bytes2) = signing_payload(&pc2, &user_spk);
    let eb2 = exit_bundle("ch1", 2, tx_bytes2, &user_spk);
    let _ = rs2
        .authorize(req("ac-1", epoch2, anchor(5), "ch1", 2, pc2, sp2, eb2))
        .unwrap();

    assert_eq!(rs2.last_seq("ch1"), Some(2));
}

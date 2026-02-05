//! TEENode simulator for integration/performance prototyping.
//!
//! This binary is deliberately **not** a full Lightning state machine.
//! It acts as a *state witness / artifact generator* to exercise the paper’s
//! authorization path:
//!
//!   driver/plugin → Bridge → TEENode → Remote Signer → TEENode → Bridge → driver
//!
//! Key features (for the paper’s Evaluation goals):
//! - **Host-persisted Encrypted State Log model** with configurable sizes.
//! - **ContinuityAnchor replay on boot** (recovery time scales with log size).
//! - **RecordHeight decoupled from signing cadence** via periodic snapshot records.
//! - Optional **vsock** transport support (Linux-only) for Nitro Enclaves.
//!
//! Transport / framing
//! - Control messages are length-prefixed JSON frames: `[u32_be len][json bytes]`.
//! - After specific control messages, we stream raw byte frames:
//!   `[u32_be len][raw bytes]`.
//!
//! Boot handshake
//! 1) TEENode → Bridge: Hello { msi, attested_channel }
//! 2) Bridge → TEENode: Replay { total_bytes, chunk_bytes }
//!    then raw frames totalling total_bytes (state log bytes)
//! 3) TEENode → Bridge: Recovered { continuity_anchor, recovery_us }
//! 4) Bridge → TEENode: Booted { epoch }
//!
//! Per event
//! - Bridge → TEENode: Event
//! - TEENode → Bridge: AuthRequest
//! - Bridge → TEENode: AuthReply
//! - TEENode → Bridge: Done
//! - TEENode → Bridge: PersistRecord* + PersistDone
//!   (PersistRecord header JSON then raw record bytes frame)

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::Hash;
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use sha2::{Digest, Sha256};

#[cfg(feature = "nitro")]
use aws_nitro_enclaves_nsm_api::api::{Request, Response};
#[cfg(feature = "nitro")]
use aws_nitro_enclaves_nsm_api::driver::{nsm_exit, nsm_init, nsm_process_request};
#[cfg(feature = "nitro")]
use serde_bytes::ByteBuf;

use remote_signer::{
    AttestedChannelId, AuthorizationReply, AuthorizationRequest, ContinuityAnchor, Epoch, ExitBundle, ExitTx,
    ExitTxKind, PenaltyKit, PolicyContext, SigningPayload,
};

// --------- Message types (control plane) ---------

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Msg {
    Hello {
        msi: String,
        attested_channel: AttestedChannelId,
        #[serde(default)]
        nitro: bool,
    },
    NitroNonce {
        nonce_hex: String,
    },
    NitroAttestation {
        attestation_doc_hex: String,
    },
    Replay {
        total_bytes: u64,
        chunk_bytes: u32,
    },
    Recovered {
        continuity_anchor: ContinuityAnchor,
        recovery_us: u64,
    },
    Booted {
        epoch: Epoch,
    },

    Event {
        trace_id: String,
        channel_id: String,
        seq: u64,
        amount_msat: u64,
        fee_msat: u64,
        purpose: String,
    },

    AuthRequest {
        trace_id: String,
        req: AuthorizationRequest,
        teenode_us: u64,
        build_artifacts_us: u64,
        hashchain_us: u64,
    },
    AuthReply {
        trace_id: String,
        reply: AuthorizationReply,
        rs_http_us: u64,
    },
    Done {
        trace_id: String,
        ok: bool,
    },

    PersistRecord {
        trace_id: String,
        record_kind: LogRecordKind,
        record_height: u64,
        bytes_len: u32,
    },
    PersistDone {
        trace_id: String,
    },
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum LogRecordKind {
    Delta,
    Snapshot,
}

// --------- Connection abstraction (TCP / vsock) ---------

enum Conn {
    Tcp(TcpStream),
    #[cfg(target_os = "linux")]
    Vsock(std::fs::File),
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Conn::Tcp(s) => s.read(buf),
            #[cfg(target_os = "linux")]
            Conn::Vsock(f) => f.read(buf),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Conn::Tcp(s) => s.write(buf),
            #[cfg(target_os = "linux")]
            Conn::Vsock(f) => f.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Conn::Tcp(s) => s.flush(),
            #[cfg(target_os = "linux")]
            Conn::Vsock(f) => f.flush(),
        }
    }
}

#[cfg(target_os = "linux")]
mod vsock {
    use std::fs::File;
    use std::io;
    use std::mem::size_of;
    use std::os::unix::io::FromRawFd;

    const AF_VSOCK: i32 = 40;
    const SOCK_STREAM: i32 = 1;

    // See linux/vm_sockets.h
    const VMADDR_CID_ANY: u32 = u32::MAX;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockAddrVm {
        svm_family: u16,
        svm_reserved1: u16,
        svm_port: u32,
        svm_cid: u32,
        svm_zero: [u8; 4],
    }

    extern "C" {
        fn socket(domain: i32, typ: i32, protocol: i32) -> i32;
        fn bind(fd: i32, addr: *const SockAddrVm, addrlen: u32) -> i32;
        fn listen(fd: i32, backlog: i32) -> i32;
        fn accept(fd: i32, addr: *mut u8, addrlen: *mut u32) -> i32;
        fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const u8, optlen: u32) -> i32;
        fn close(fd: i32) -> i32;
    }

    // levels/options from Linux headers
    const SOL_SOCKET: i32 = 1;
    const SO_REUSEADDR: i32 = 2;

    pub struct VsockListener {
        fd: i32,
    }

    impl VsockListener {
        pub fn bind_any(port: u32) -> io::Result<Self> {
            unsafe {
                let fd = socket(AF_VSOCK, SOCK_STREAM, 0);
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }

                // best-effort reuse
                let opt: i32 = 1;
                let _ = setsockopt(
                    fd,
                    SOL_SOCKET,
                    SO_REUSEADDR,
                    &opt as *const _ as *const u8,
                    size_of::<i32>() as u32,
                );

                let addr = SockAddrVm {
                    svm_family: AF_VSOCK as u16,
                    svm_reserved1: 0,
                    svm_port: port,
                    svm_cid: VMADDR_CID_ANY,
                    svm_zero: [0u8; 4],
                };

                if bind(fd, &addr as *const SockAddrVm, size_of::<SockAddrVm>() as u32) < 0 {
                    let e = io::Error::last_os_error();
                    let _ = close(fd);
                    return Err(e);
                }

                if listen(fd, 128) < 0 {
                    let e = io::Error::last_os_error();
                    let _ = close(fd);
                    return Err(e);
                }

                Ok(Self { fd })
            }
        }

        pub fn accept(&self) -> io::Result<File> {
            unsafe {
                let mut addrlen: u32 = 0;
                let fd2 = accept(self.fd, std::ptr::null_mut(), &mut addrlen as *mut u32);
                if fd2 < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(File::from_raw_fd(fd2))
            }
        }
    }

    impl Drop for VsockListener {
        fn drop(&mut self) {
            unsafe {
                let _ = close(self.fd);
            }
        }
    }
}

// --------- Config ---------

#[derive(Clone, Debug)]
struct Config {
    msi: String,

    // log modeling
    delta_bytes: usize,
    snapshot_bytes: usize,
    snapshot_every: u64,

    // transport
    tcp_listen: Option<SocketAddr>,
    vsock_port: Option<u32>,

    // attestation
    nitro_attestation: bool,
}

fn main() {
    // Defaults: small log records so local runs are fast.
    let mut listen = Some("127.0.0.1:4000".to_string());
    let mut vsock_port: Option<u32> = None;

    let mut msi = "msi:test".to_string();
    let mut delta_bytes: usize = 256;
    let mut snapshot_bytes: usize = 16 * 1024;
    let mut snapshot_every: u64 = 50;

    // When true, TEENode will wait for a signer-provided nonce and then
    // obtain a real AWS Nitro Enclaves attestation document via /dev/nsm.
    let mut nitro_attestation: bool = false;

    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--listen" => {
                if let Some(v) = args.next() {
                    listen = Some(v);
                }
            }
            "--vsock-port" => {
                if let Some(v) = args.next() {
                    vsock_port = Some(v.parse::<u32>().expect("vsock port"));
                    listen = None; // prefer vsock
                }
            }
            "--msi" => {
                if let Some(v) = args.next() {
                    msi = v;
                }
            }
            "--delta-bytes" => {
                if let Some(v) = args.next() {
                    delta_bytes = v.parse::<usize>().expect("delta bytes");
                }
            }
            "--snapshot-bytes" => {
                if let Some(v) = args.next() {
                    snapshot_bytes = v.parse::<usize>().expect("snapshot bytes");
                }
            }
            "--snapshot-every" => {
                if let Some(v) = args.next() {
                    snapshot_every = v.parse::<u64>().expect("snapshot every");
                }
            }
            "--nitro-attestation" => {
                nitro_attestation = true;
            }
            "-h" | "--help" => {
                eprintln!(
                    "teenode_sim usage:\n  --listen HOST:PORT   (TCP mode, default)\n  --vsock-port PORT   (Linux-only; enclave mode)\n  --msi MSI_STRING\n  --nitro-attestation (use /dev/nsm to fetch an attestation doc)\n  --delta-bytes N\n  --snapshot-bytes N\n  --snapshot-every N\n"
                );
                std::process::exit(0);
            }
            other => {
                eprintln!("unknown arg: {other}");
                std::process::exit(2);
            }
        }
    }

    let cfg = Config {
        msi,
        delta_bytes,
        snapshot_bytes,
        snapshot_every,
        tcp_listen: listen.map(|s| s.parse().expect("listen addr")),
        vsock_port,
        nitro_attestation,
    };

    if let Some(addr) = cfg.tcp_listen {
        let listener = TcpListener::bind(addr).unwrap_or_else(|e| panic!("bind {addr} failed: {e}"));
        eprintln!("[teenode_sim] listening on tcp://{addr}");
        for stream in listener.incoming() {
            match stream {
                Ok(s) => {
                    eprintln!("[teenode_sim] bridge connected from {:?}", s.peer_addr().ok());
                    if let Err(e) = handle_conn(Conn::Tcp(s), cfg.clone()) {
                        eprintln!("[teenode_sim] conn error: {e}");
                    }
                }
                Err(e) => eprintln!("[teenode_sim] accept error: {e}"),
            }
        }
        return;
    }

    #[cfg(target_os = "linux")]
    {
        let port = cfg.vsock_port.expect("--vsock-port required");
        let listener = vsock::VsockListener::bind_any(port).unwrap_or_else(|e| panic!("vsock bind port {port} failed: {e}"));
        eprintln!("[teenode_sim] listening on vsock://*:{port}");
        loop {
            match listener.accept() {
                Ok(f) => {
                    eprintln!("[teenode_sim] bridge connected (vsock)");
                    if let Err(e) = handle_conn(Conn::Vsock(f), cfg.clone()) {
                        eprintln!("[teenode_sim] conn error: {e}");
                    }
                }
                Err(e) => eprintln!("[teenode_sim] vsock accept error: {e}"),
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("vsock mode requires Linux");
        std::process::exit(2);
    }
}

fn handle_conn(mut stream: Conn, cfg: Config) -> Result<(), String> {
    // Session-ish state.
    let (ac, nitro_pubkey): (AttestedChannelId, Option<Vec<u8>>) = if cfg.nitro_attestation {
        let pk = random_pubkey_bytes();
        (remote_signer::nitro_attested_channel_from_pubkey(&pk), Some(pk))
    } else {
        (AttestedChannelId(format!("ac-{}", random_u64())), None)
    };
    let mut epoch: Option<Epoch> = None;

    // Continuity anchor / hashchain state.
    // record_height is the *snapshot index* (may stay constant across many requests).
    let mut record_height: u64 = 0;
    let mut hash_head: [u8; 32] = [0u8; 32];

    // --- Boot handshake ---
    write_json_msg(
        &mut stream,
        &Msg::Hello {
            msi: cfg.msi.clone(),
            attested_channel: ac.clone(),
            nitro: cfg.nitro_attestation,
        },
    )?;

    // Expect replay plan, then raw log bytes.
    let msg = read_json_msg(&mut stream)?;
    let (total_bytes, chunk_bytes) = match msg {
        Msg::Replay {
            total_bytes,
            chunk_bytes,
        } => (total_bytes, chunk_bytes as usize),
        other => return Err(format!("expected replay, got {other:?}")),
    };

    let t_rec0 = Instant::now();
    if total_bytes > 0 {
        let mut remaining = total_bytes as usize;
        let mut replayer = LogReplayer::new();
        while remaining > 0 {
            let chunk = read_raw_frame(&mut stream)?;
            if chunk.is_empty() {
                return Err("replay: unexpected empty chunk".to_string());
            }
            if chunk.len() > chunk_bytes + 16 {
                // not fatal, but indicates mismatched chunking expectation
            }
            if chunk.len() > remaining {
                return Err("replay: received more bytes than advertised".to_string());
            }
            remaining -= chunk.len();
            replayer.feed(&chunk)?;
        }
        let (rh, hh) = replayer.finish()?;
        record_height = rh;
        hash_head = hh;
    }
    let recovery_us = t_rec0.elapsed().as_micros() as u64;

    write_json_msg(
        &mut stream,
        &Msg::Recovered {
            continuity_anchor: ContinuityAnchor {
                record_height,
                hash_chain_head: hash_head,
            },
            recovery_us,
        },
    )?;

    // Expect Booted.
    //
    // In nitro mode, Bridge will first send a signer-provided nonce so the
    // TEENode can fetch a *fresh* Nitro Enclaves attestation document.
    let mut msg = read_json_msg(&mut stream)?;
    if cfg.nitro_attestation {
        let nonce_hex = match msg {
            Msg::NitroNonce { nonce_hex } => nonce_hex,
            other => return Err(format!("expected nitro_nonce, got {other:?}")),
        };

        let nonce_bytes = hex::decode(&nonce_hex).map_err(|e| format!("bad nonce_hex: {e}"))?;
        let pk = nitro_pubkey.as_deref().ok_or_else(|| "missing nitro pubkey".to_string())?;
        let doc = nitro_get_attestation_doc(&nonce_bytes, pk)?;
        write_json_msg(
            &mut stream,
            &Msg::NitroAttestation {
                attestation_doc_hex: hex::encode(doc),
            },
        )?;

        msg = read_json_msg(&mut stream)?;
    }
    match msg {
        Msg::Booted { epoch: ep } => epoch = Some(ep),
        other => return Err(format!("expected booted, got {other:?}")),
    }

    // --- Event loop ---
    let mut event_idx: u64 = 0;
    loop {
        let msg = match read_json_msg(&mut stream) {
            Ok(m) => m,
            Err(e) if e == "eof" => return Ok(()),
            Err(e) => return Err(e),
        };

        match msg {
            Msg::Event {
                trace_id,
                channel_id,
                seq,
                amount_msat,
                fee_msat,
                purpose,
            } => {
                event_idx = event_idx.saturating_add(1);

                let t0 = Instant::now();

                // Generate log records for this state advance.
                let t_hc0 = Instant::now();

                // 1) Always a delta record.
                let delta_bytes = build_log_record(
                    LogRecordKind::Delta,
                    record_height,
                    cfg.delta_bytes,
                    &channel_id,
                    seq,
                );
                let _ = hashchain_step(hash_head, &delta_bytes); // cost-only; anchor advances on snapshot

                // 2) Periodic snapshot record -> bumps record_height.
                let mut maybe_snapshot: Option<Vec<u8>> = None;
                if cfg.snapshot_every > 0 && (event_idx % cfg.snapshot_every == 0) {
                    record_height = record_height.saturating_add(1);
                    let snap_bytes = build_log_record(
                        LogRecordKind::Snapshot,
                        record_height,
                        cfg.snapshot_bytes,
                        &channel_id,
                        seq,
                    );
                    hash_head = hashchain_step(hash_head, &snap_bytes);
                    maybe_snapshot = Some(snap_bytes);
                }

                let hashchain_us = t_hc0.elapsed().as_micros() as u64;

                // Build artifacts.
                let t_art0 = Instant::now();
                let pc = policy_context(&channel_id, amount_msat, fee_msat, &purpose);
                let user_payout_spk = default_user_payout_spk();
                let (sp, commitment_tx_bytes) = signing_payload(&pc, &user_payout_spk);
                let eb = exit_bundle(&channel_id, seq, commitment_tx_bytes, &user_payout_spk);
                let pk = penalty_kit(&channel_id, seq);
                let build_artifacts_us = t_art0.elapsed().as_micros() as u64;

                let req = AuthorizationRequest {
                    attested_channel: ac.clone(),
                    epoch: epoch.ok_or("missing epoch")?,
                    continuity_anchor: ContinuityAnchor {
                        record_height,
                        hash_chain_head: hash_head,
                    },
                    channel_id: channel_id.clone(),
                    seq,
                    policy_context: pc,
                    signing_payload: sp,
                    exit_bundle: eb,
                    penalty_kit: pk,
                    preimage_hash: None,
                };

                let teenode_us = t0.elapsed().as_micros() as u64;

                // Send request to Bridge.
                write_json_msg(
                    &mut stream,
                    &Msg::AuthRequest {
                        trace_id: trace_id.clone(),
                        req,
                        teenode_us,
                        build_artifacts_us,
                        hashchain_us,
                    },
                )?;

                // Wait for reply.
                let rmsg = read_json_msg(&mut stream)?;
                let (_reply, rs_http_us) = match rmsg {
                    Msg::AuthReply {
                        trace_id: rid,
                        reply,
                        rs_http_us,
                    } if rid == trace_id => (reply, rs_http_us),
                    other => return Err(format!("expected auth_reply, got {other:?}")),
                };

                // (Optional) TEENode would forward signature to CLN here.
                let _ = _reply;
                let _ = rs_http_us;

                write_json_msg(&mut stream, &Msg::Done { trace_id: trace_id.clone(), ok: true })?;

                // Persistence output is modeled as **post-auth** (async-ish):
                // Bridge records these bytes to host storage.
                // This lets the benchmark measure:
                //  - authorization latency (up to Done)
                //  - persistence cost (bytes + fsync) separately.

                // Delta
                write_json_msg(
                    &mut stream,
                    &Msg::PersistRecord {
                        trace_id: trace_id.clone(),
                        record_kind: LogRecordKind::Delta,
                        record_height: record_height, // latest snapshot index at this point
                        bytes_len: delta_bytes.len() as u32,
                    },
                )?;
                write_raw_frame(&mut stream, &delta_bytes)?;

                // Snapshot (if any)
                if let Some(snap) = maybe_snapshot {
                    write_json_msg(
                        &mut stream,
                        &Msg::PersistRecord {
                            trace_id: trace_id.clone(),
                            record_kind: LogRecordKind::Snapshot,
                            record_height,
                            bytes_len: snap.len() as u32,
                        },
                    )?;
                    write_raw_frame(&mut stream, &snap)?;
                }

                write_json_msg(&mut stream, &Msg::PersistDone { trace_id })?;
            }
            _ => return Err(format!("unexpected msg: {msg:?}")),
        }
    }
}

// --------- Framing helpers ---------

fn write_json_msg(stream: &mut Conn, msg: &Msg) -> Result<(), String> {
    let b = serde_json::to_vec(msg).map_err(|e| e.to_string())?;
    let len = (b.len() as u32).to_be_bytes();
    stream.write_all(&len).map_err(|e| e.to_string())?;
    stream.write_all(&b).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;
    Ok(())
}

fn read_json_msg(stream: &mut Conn) -> Result<Msg, String> {
    let mut lenb = [0u8; 4];
    match stream.read_exact(&mut lenb) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err("eof".to_string()),
        Err(e) => return Err(e.to_string()),
    }
    let len = u32::from_be_bytes(lenb) as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).map_err(|e| e.to_string())?;
    serde_json::from_slice(&buf).map_err(|e| e.to_string())
}

fn write_raw_frame(stream: &mut Conn, bytes: &[u8]) -> Result<(), String> {
    let len = (bytes.len() as u32).to_be_bytes();
    stream.write_all(&len).map_err(|e| e.to_string())?;
    stream.write_all(bytes).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;
    Ok(())
}

fn read_raw_frame(stream: &mut Conn) -> Result<Vec<u8>, String> {
    let mut lenb = [0u8; 4];
    stream.read_exact(&mut lenb).map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(lenb) as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).map_err(|e| e.to_string())?;
    Ok(buf)
}

// --------- Recovery / log replay ---------

struct LogReplayer {
    buf: Vec<u8>,
    record_height: u64,
    hash_head: [u8; 32],
}

impl LogReplayer {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            record_height: 0,
            hash_head: [0u8; 32],
        }
    }

    fn feed(&mut self, chunk: &[u8]) -> Result<(), String> {
        self.buf.extend_from_slice(chunk);
        self.drain()
    }

    fn finish(mut self) -> Result<(u64, [u8; 32]), String> {
        self.drain()?;
        if !self.buf.is_empty() {
            return Err(format!("replay: trailing {} bytes (partial record)", self.buf.len()));
        }
        Ok((self.record_height, self.hash_head))
    }

    fn drain(&mut self) -> Result<(), String> {
        const HDR: usize = 4 + 1 + 8 + 4; // magic + kind + record_height + payload_len
        loop {
            if self.buf.len() < HDR {
                return Ok(());
            }
            if &self.buf[0..4] != b"ESL1" {
                return Err("replay: bad magic".to_string());
            }
            let kind = self.buf[4];
            let rh = u64::from_be_bytes(self.buf[5..13].try_into().unwrap());
            let payload_len = u32::from_be_bytes(self.buf[13..17].try_into().unwrap()) as usize;
            let total = HDR + payload_len;
            if self.buf.len() < total {
                return Ok(());
            }
            let record = self.buf[0..total].to_vec();
            if kind == 1 { // Snapshot only
                self.hash_head = hashchain_step(self.hash_head, &record);
            }
            if rh > self.record_height {
                self.record_height = rh;
            }
            self.buf.drain(0..total);
        }
    }
}

// --------- Deterministic log record generation ---------

fn build_log_record(kind: LogRecordKind, record_height: u64, payload_len: usize, channel_id: &str, seq: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 1 + 8 + 4 + payload_len);
    out.extend_from_slice(b"ESL1");
    out.push(match kind {
        LogRecordKind::Delta => 0,
        LogRecordKind::Snapshot => 1,
    });
    out.extend_from_slice(&record_height.to_be_bytes());
    out.extend_from_slice(&(payload_len as u32).to_be_bytes());

    // Fill payload deterministically (so replay hashing is stable).
    let mut filled = 0usize;
    let mut ctr: u64 = 0;
    while filled < payload_len {
        let mut h = Sha256::new();
        h.update(channel_id.as_bytes());
        h.update(seq.to_be_bytes());
        h.update([out[4]]); // kind byte
        h.update(ctr.to_be_bytes());
        let block = h.finalize();
        let take = std::cmp::min(block.len(), payload_len - filled);
        out.extend_from_slice(&block[..take]);
        filled += take;
        ctr = ctr.wrapping_add(1);
    }

    out
}

fn hashchain_step(prev: [u8; 32], record_bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prev);
    h.update(record_bytes);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn random_pubkey_bytes() -> Vec<u8> {
    // NOTE: This is not a real public key (DER/SPKI), but it's sufficient
    // for channel-binding in the prototype: the bytes are included in the
    // attestation document, and both sides derive the same attested_channel id.
    let mut h = Sha256::new();
    h.update(random_u64().to_be_bytes());
    h.update(random_u64().to_be_bytes());
    h.update(random_u64().to_be_bytes());
    h.update(random_u64().to_be_bytes());
    h.finalize().to_vec()
}

#[cfg(feature = "nitro")]
fn nitro_get_attestation_doc(nonce: &[u8], pubkey_bytes: &[u8]) -> Result<Vec<u8>, String> {
    // Based on AWS Nitro Enclaves NSM API: request an attestation document via /dev/nsm.
    let fd = nsm_init();
    if fd < 0 {
        return Err("nsm_init failed (is /dev/nsm present?)".to_string());
    }

    let req = Request::Attestation {
        user_data: None,
        nonce: Some(ByteBuf::from(nonce.to_vec())),
        public_key: Some(ByteBuf::from(pubkey_bytes.to_vec())),
    };
    let resp = nsm_process_request(fd, req);
    nsm_exit(fd);

    match resp {
        Response::Attestation { document } => Ok(document),
        Response::Error(code) => Err(format!("nsm error: {code:?}")),
        other => Err(format!("unexpected nsm response: {other:?}")),
    }
}

#[cfg(not(feature = "nitro"))]
fn nitro_get_attestation_doc(_nonce: &[u8], _pubkey_bytes: &[u8]) -> Result<Vec<u8>, String> {
    Err("nitro attestation requested, but binary was built without --features nitro".to_string())
}

fn random_u64() -> u64 {
    // Good enough for session ids in a prototype.
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let n = t.as_nanos() as u64;
    n ^ (n.rotate_left(13)) ^ (n.rotate_right(7))
}

// --------- Artifact generation (mirrors the signer reference model) ---------

fn dummy_outpoint() -> OutPoint {
    OutPoint {
        txid: Txid::all_zeros(),
        vout: 0,
    }
}

fn default_user_payout_spk() -> Vec<u8> {
    // Same as RemoteSignerConfig::for_tests() default.
    let mut v = vec![0x00, 0x14];
    v.extend_from_slice(&[0x11; 20]);
    v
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
    let mut h = Sha256::new();
    h.update(pc.to_bytes());
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn reconstruct_tx_and_sighash(pc: &PolicyContext, user_payout_spk: &[u8]) -> ([u8; 32], Vec<u8>) {
    let amount_sat = pc.amount_msat / 1000;
    let fee_sat = pc.fee_msat / 1000;
    let change_sat = pc.input_amount_sat.saturating_sub(amount_sat + fee_sat);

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
        .p2wsh_signature_hash(
            0,
            script_code.as_script(),
            Amount::from_sat(pc.input_amount_sat),
            EcdsaSighashType::All,
        )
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
    let commitment_tx: Transaction = bitcoin::consensus::encode::deserialize(&commitment_tx_bytes).expect("valid tx bytes");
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

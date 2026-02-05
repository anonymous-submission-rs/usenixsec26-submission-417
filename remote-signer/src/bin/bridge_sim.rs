//! Bridge simulator for integration/performance prototyping.
//!
//! Role (matches the paper's “LSP Host / Bridge”):
//! - Connects to TEENode (TCP or **vsock**)
//! - On TEENode connect, replays the host-persisted Encrypted State Log bytes
//!   so the TEENode can reconstruct the ContinuityAnchor (recovery time ∝ log size).
//! - Forwards boot (RA allowlist) and authorization requests to the Remote Signer (HTTP)
//! - Forwards signer replies back to TEENode
//! - Persists TEENode-emitted log records to a host file with configurable fsync cadence
//! - Exposes a driver port (length-prefixed JSON) so a bench tool can inject events.
//!
//! This stays dependency-light: std + serde_json.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

use remote_signer::{
    AttestationReport, AttestedChannelId, AuthorizationReply, AuthorizationRequest, ContinuityAnchor, Epoch,
};

// --- Minimal Linux vsock (no external crate) ---
#[cfg(target_os = "linux")]
mod vsock {
    use std::fs::File;
    use std::io;
    use std::mem;
    use std::os::unix::io::{FromRawFd, RawFd};

    const AF_VSOCK: i32 = 40;
    const SOCK_STREAM: i32 = 1;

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
        fn connect(fd: i32, addr: *const SockAddrVm, addrlen: u32) -> i32;
        fn close(fd: i32) -> i32;
    }

    pub fn connect_stream(cid: u32, port: u32) -> io::Result<File> {
        unsafe {
            let fd = socket(AF_VSOCK, SOCK_STREAM, 0);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }

            let addr = SockAddrVm {
                svm_family: AF_VSOCK as u16,
                svm_reserved1: 0,
                svm_port: port,
                svm_cid: cid,
                svm_zero: [0u8; 4],
            };

            let rc = connect(fd, &addr as *const SockAddrVm, mem::size_of::<SockAddrVm>() as u32);
            if rc != 0 {
                let e = io::Error::last_os_error();
                let _ = close(fd);
                return Err(e);
            }

            Ok(File::from_raw_fd(fd as RawFd))
        }
    }
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

enum Conn {
    Tcp(TcpStream),
    #[cfg(target_os = "linux")]
    Vsock(File),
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

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
#[serde(tag = "type", rename_all = "snake_case")]
enum TMsg {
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
    Booted { epoch: Epoch },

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
    Done { trace_id: String, ok: bool },

    PersistRecord {
        trace_id: String,
        record_height: u64,
        #[serde(alias = "record_kind")]
        kind: String,
        bytes_len: u64,
    },
    PersistDone { trace_id: String },
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
#[serde(tag = "type", rename_all = "snake_case")]
enum DMsg {
    Drive {
        trace_id: String,
        channel_id: String,
        seq: u64,
        amount_msat: u64,
        fee_msat: u64,
        purpose: String,
    },
    Result {
        trace_id: String,
        ok: bool,

        // Hot-path
        end_to_end_us: u64,
        teenode_us: u64,
        build_artifacts_us: u64,
        hashchain_us: u64,
        rs_http_us: u64,

        // Boot / recovery
        recovery_us: u64,

        // Persistence (host storage)
        persist_bytes: u64,
        persist_us: u64,
        fsync_count: u64,
        fsync_us: u64,
        log_total_bytes: u64,
    },
}

struct LogWriter {
    f: File,
    flush_every: u64,
    record_count: u64,
    fsync_count: u64,
}

impl LogWriter {
    fn open(path: &str, flush_every: u64) -> std::io::Result<Self> {
        let f = OpenOptions::new().create(true).append(true).read(true).open(path)?;
        Ok(Self {
            f,
            flush_every: flush_every.max(1),
            record_count: 0,
            fsync_count: 0,
        })
    }

    fn len(&mut self) -> std::io::Result<u64> {
        let cur = self.f.seek(SeekFrom::Current(0))?;
        let end = self.f.seek(SeekFrom::End(0))?;
        self.f.seek(SeekFrom::Start(cur))?;
        Ok(end)
    }

    fn replay_into(&mut self, conn: &mut Conn, chunk_bytes: u32) -> Result<u64, String> {
        let total = self.len().map_err(|e| e.to_string())?;
        write_tmsg(conn, &TMsg::Replay {
            total_bytes: total,
            chunk_bytes,
        })?;

        // Stream the whole file in chunks (raw frames).
        self.f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        let t0 = Instant::now();
        let mut remaining = total;
        let mut buf = vec![0u8; chunk_bytes as usize];
        while remaining > 0 {
            let take = std::cmp::min(remaining as usize, buf.len());
            self.f.read_exact(&mut buf[..take]).map_err(|e| e.to_string())?;
            write_raw_frame(conn, &buf[..take])?;
            remaining -= take as u64;
        }
        Ok(t0.elapsed().as_micros() as u64)
    }

    fn append_record(&mut self, bytes: &[u8]) -> std::io::Result<(u64, bool, u64)> {
        self.f.write_all(bytes)?;
        self.record_count += 1;

        let mut fsync_us = 0u64;
        let mut did_fsync = false;
        if self.record_count % self.flush_every == 0 {
            let t0 = Instant::now();
            self.f.sync_data()?;
            fsync_us = t0.elapsed().as_micros() as u64;
            did_fsync = true;
            self.fsync_count += 1;
        }
        Ok((self.record_count, did_fsync, fsync_us))
    }
}

fn main() {
    // Args:
    //   --teenode tcp:127.0.0.1:4000
    //   --teenode vsock:16:4000
    //   --rs 127.0.0.1:3000
    //   --driver-listen 127.0.0.1:5000
    //   --state-log /var/lib/tee/state.log
    //   --flush-every 10
    //   --replay-chunk-bytes 65536

    let mut teenode = "tcp:127.0.0.1:4000".to_string();
    let mut rs = "127.0.0.1:3000".to_string();
    let mut driver_listen = "127.0.0.1:5000".to_string();
    let mut state_log = "./prototype_state.log".to_string();
    let mut flush_every: u64 = 10;
    let mut replay_chunk_bytes: u32 = 64 * 1024;
    let mut retransmit_every: Option<u64> = None;

    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--teenode" => {
                if let Some(v) = args.next() {
                    teenode = v;
                }
            }
            "--rs" => {
                if let Some(v) = args.next() {
                    rs = v;
                }
            }
            "--driver-listen" => {
                if let Some(v) = args.next() {
                    driver_listen = v;
                }
            }
            "--state-log" => {
                if let Some(v) = args.next() {
                    state_log = v;
                }
            }
            "--flush-every" => {
                if let Some(v) = args.next() {
                    flush_every = v.parse().unwrap_or(10);
                }
            }
            "--replay-chunk-bytes" => {
                if let Some(v) = args.next() {
                    replay_chunk_bytes = v.parse().unwrap_or(64 * 1024);
                }
            }
            "--retransmit-every" => {
                if let Some(v) = args.next() {
                    retransmit_every = Some(v.parse().expect("retransmit-every"));
                }
            }
            "-h" | "--help" => {
                eprintln!("bridge_sim usage:\n  --teenode tcp:HOST:PORT | vsock:CID:PORT\n  --rs HOST:PORT\n  --driver-listen HOST:PORT\n  --state-log PATH\n  --flush-every N\n  --replay-chunk-bytes N\n  --retransmit-every N (simulate idempotent retries)\n");
                std::process::exit(0);
            }
            other => {
                eprintln!("unknown arg: {other}");
                std::process::exit(2);
            }
        }
    }

    // --- Connect to TEENode ---
    let mut tconn = connect_teenode(&teenode);

    // --- Open log writer ---
    let mut logw = LogWriter::open(&state_log, flush_every)
        .unwrap_or_else(|e| panic!("failed to open state log {state_log}: {e}"));

    // Receive Hello.
    let hello = read_tmsg(&mut tconn).expect("hello");
    let (msi, ac, nitro) = match hello {
        TMsg::Hello {
            msi,
            attested_channel,
            nitro,
        } => (msi, attested_channel, nitro),
        other => panic!("expected hello, got {other:?}"),
    };

    // Replay persisted log to TEENode so it can reconstruct continuity.
    let _replay_send_us = logw
        .replay_into(&mut tconn, replay_chunk_bytes)
        .expect("replay");

    // TEENode reports recovered anchor + time.
    let recovered = read_tmsg(&mut tconn).expect("recovered");
    let (anchor, recovery_us) = match recovered {
        TMsg::Recovered { continuity_anchor, recovery_us } => (continuity_anchor, recovery_us),
        other => panic!("expected recovered, got {other:?}"),
    };

    // Boot remote signer over HTTP.
    let epoch = if nitro {
        // Nitro flow: freshness challenge -> enclave attestation doc -> /boot_nitro.
        let nonce_hex = rs_challenge(&rs).expect("rs challenge");
        write_tmsg(&mut tconn, &TMsg::NitroNonce { nonce_hex: nonce_hex.clone() }).expect("nonce");
        let att = read_tmsg(&mut tconn).expect("nitro attestation");
        let doc_hex = match att {
            TMsg::NitroAttestation { attestation_doc_hex } => attestation_doc_hex,
            other => panic!("expected nitro_attestation, got {other:?}"),
        };
        rs_boot_nitro(&rs, ac.clone(), anchor, nonce_hex, doc_hex).expect("rs boot nitro")
    } else {
        rs_boot(&rs, msi, ac.clone(), anchor).expect("rs boot")
    };
    write_tmsg(&mut tconn, &TMsg::Booted { epoch }).expect("booted");

    // Listen for driver and handle sequential requests.
    let dl: SocketAddr = driver_listen.parse().expect("driver listen addr");
    let listener = TcpListener::bind(dl).unwrap_or_else(|e| panic!("bind {dl} failed: {e}"));
    eprintln!(
        "[bridge_sim] ready. teenode={teenode} rs={rs} driver_listen={dl} state_log={state_log} flush_every={flush_every} recovery_us={recovery_us}"
    );

    for stream in listener.incoming() {
        match stream {
            Ok(mut dconn) => {
                dconn.set_nodelay(true).ok();
                if let Err(e) = handle_driver(
                    &mut dconn,
                    &mut tconn,
                    &rs,
                    &mut logw,
                    recovery_us,
                    retransmit_every,
                ) {
                    eprintln!("[bridge_sim] driver error: {e}");
                }
            }
            Err(e) => eprintln!("[bridge_sim] accept error: {e}"),
        }
    }
}

fn connect_teenode(spec: &str) -> Conn {
    if let Some(rest) = spec.strip_prefix("tcp:") {
        let mut s = TcpStream::connect(rest).unwrap_or_else(|e| panic!("failed to connect teenode {rest}: {e}"));
        s.set_nodelay(true).ok();
        Conn::Tcp(s)
    } else if let Some(rest) = spec.strip_prefix("vsock:") {
        #[cfg(target_os = "linux")]
        {
            // vsock:CID:PORT
            let mut it = rest.split(':');
            let cid: u32 = it
                .next()
                .and_then(|x| x.parse().ok())
                .unwrap_or_else(|| panic!("bad vsock spec: {spec}"));
            let port: u32 = it
                .next()
                .and_then(|x| x.parse().ok())
                .unwrap_or_else(|| panic!("bad vsock spec: {spec}"));
            let f = vsock::connect_stream(cid, port)
                .unwrap_or_else(|e| panic!("failed to connect vsock cid={cid} port={port}: {e}"));
            Conn::Vsock(f)
        }
        #[cfg(not(target_os = "linux"))]
        {
            panic!("vsock transport is only supported on linux")
        }
    } else {
        panic!("unknown teenode spec (use tcp:... or vsock:...): {spec}")
    }
}

fn handle_driver(
    dconn: &mut TcpStream,
    tconn: &mut Conn,
    rs: &str,
    logw: &mut LogWriter,
    recovery_us: u64,
    retransmit_every: Option<u64>,
) -> Result<(), String> {
    loop {
        let msg = match read_dmsg(dconn) {
            Ok(m) => m,
            Err(e) if e == "eof" => return Ok(()),
            Err(e) => return Err(e),
        };
        match msg {

            DMsg::Drive {
                trace_id,
                channel_id,
                seq,
                amount_msat,
                fee_msat,
                purpose,
            } => {

                if std::env::var("RS_DEBUG").is_ok() {
                    eprintln!(
                        "[bridge] drive trace_id={} ch={} seq={} amount_msat={} fee_msat={} purpose={}",
                        trace_id, channel_id, seq, amount_msat, fee_msat, purpose
                    );
                }
                let t0 = Instant::now();

                // Ask TEENode to build request.
                write_tmsg(
                    tconn,
                    &TMsg::Event {
                        trace_id: trace_id.clone(),
                        channel_id,
                        seq,
                        amount_msat,
                        fee_msat,
                        purpose,
                    },
                )?;




                let areq = read_tmsg(tconn)?;
                let (req, teenode_us, build_us, hc_us) = match areq {
                    TMsg::AuthRequest {
                        trace_id: rid,
                        req,
                        teenode_us,
                        build_artifacts_us,
                        hashchain_us,
                    } if rid == trace_id => (req, teenode_us, build_artifacts_us, hashchain_us),
                    other => return Err(format!("expected auth_request, got {other:?}")),
                };
                if std::env::var("RS_DEBUG").is_ok() {
                    eprintln!("[bridge] -> rs_authorize trace_id={} seq={}", trace_id, seq);
                }

                // Call RS authorize.
                //
                // If `--retransmit-every N` is set, we *simulate* a retry from the TEENode/bridge
                // boundary by sending the same request twice and asserting the second reply is
                // bit-for-bit identical (idempotency under retransmission).
                let should_retransmit = retransmit_every
                    .and_then(|n| if n > 0 { Some(n) } else { None })
                    .map(|n| seq % n == 0)
                    .unwrap_or(false);

                let (reply, rs_http_us) = if should_retransmit {
                    let (r1, t1) = rs_authorize(rs, req.clone())?;
                    let (r2, _t2) = rs_authorize(rs, req)?;
                    if r1 != r2 {
                        return Err("retransmit test failed: RS replies differed for identical request".to_string());
                    }
                    (r1, t1)
                } else {
                    rs_authorize(rs, req)?
                };
                write_tmsg(
                    tconn,
                    &TMsg::AuthReply {
                        trace_id: trace_id.clone(),
                        reply,
                        rs_http_us,
                    },
                )?;

                // Wait for TEENode done.
                let done = read_tmsg(tconn)?;
                let ok = match done {
                    TMsg::Done { trace_id: rid, ok } if rid == trace_id => ok,
                    other => return Err(format!("expected done, got {other:?}")),
                };

                // Hot-path latency ends here.
                let end_to_end_us = t0.elapsed().as_micros() as u64;

                // Persist records (host storage), but do not include this in end_to_end_us.
                let p0 = Instant::now();
                let mut persist_bytes: u64 = 0;
                let mut fsync_count: u64 = 0;
                let mut fsync_us: u64 = 0;

                loop {
                    let m = read_tmsg(tconn)?;
                    match m {
                        TMsg::PersistRecord {
                            trace_id: rid,
                            record_height: _rh,
                            kind: _kind,
                            bytes_len,
                        } if rid == trace_id => {
                            let raw = read_raw_frame(tconn)?;
                            if raw.len() as u64 != bytes_len {
                                return Err(format!("persist bytes len mismatch: header={bytes_len} actual={}", raw.len()));
                            }
                            persist_bytes += bytes_len;
                            let (_rec_count, did_fsync, this_fsync_us) = logw
                                .append_record(&raw)
                                .map_err(|e| e.to_string())?;
                            if did_fsync {
                                fsync_count += 1;
                                fsync_us += this_fsync_us;
                            }
                        }
                        TMsg::PersistDone { trace_id: rid } if rid == trace_id => break,
                        other => return Err(format!("expected persist_record/persist_done, got {other:?}")),
                    }
                }

                let persist_us = p0.elapsed().as_micros() as u64;
                let log_total_bytes = logw.len().map_err(|e| e.to_string())?;

                write_dmsg(
                    dconn,
                    &DMsg::Result {
                        trace_id,
                        ok,
                        end_to_end_us,
                        teenode_us,
                        build_artifacts_us: build_us,
                        hashchain_us: hc_us,
                        rs_http_us,
                        recovery_us,
                        persist_bytes,
                        persist_us,
                        fsync_count,
                        fsync_us,
                        log_total_bytes,
                    },
                )?;
            }
            _ => return Err(format!("unexpected driver msg: {msg:?}")),
        }
    }
}

// --- Framing helpers ---

fn write_tmsg(conn: &mut Conn, msg: &TMsg) -> Result<(), String> {
    let b = serde_json::to_vec(msg).map_err(|e| e.to_string())?;
    let len = (b.len() as u32).to_be_bytes();
    conn.write_all(&len).map_err(|e| e.to_string())?;
    conn.write_all(&b).map_err(|e| e.to_string())?;
    conn.flush().map_err(|e| e.to_string())?;
    Ok(())
}

fn read_tmsg(conn: &mut Conn) -> Result<TMsg, String> {
    let mut lenb = [0u8; 4];
    match conn.read_exact(&mut lenb) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err("eof".to_string()),
        Err(e) => return Err(e.to_string()),
    }
    let len = u32::from_be_bytes(lenb) as usize;
    let mut buf = vec![0u8; len];
    conn.read_exact(&mut buf).map_err(|e| e.to_string())?;
    serde_json::from_slice(&buf).map_err(|e| e.to_string())
}

fn write_raw_frame(conn: &mut Conn, bytes: &[u8]) -> Result<(), String> {
    let len = (bytes.len() as u32).to_be_bytes();
    conn.write_all(&len).map_err(|e| e.to_string())?;
    conn.write_all(bytes).map_err(|e| e.to_string())?;
    conn.flush().map_err(|e| e.to_string())?;
    Ok(())
}

fn read_raw_frame(conn: &mut Conn) -> Result<Vec<u8>, String> {
    let mut lenb = [0u8; 4];
    conn.read_exact(&mut lenb).map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(lenb) as usize;
    let mut buf = vec![0u8; len];
    conn.read_exact(&mut buf).map_err(|e| e.to_string())?;
    Ok(buf)
}

fn write_dmsg(stream: &mut TcpStream, msg: &DMsg) -> Result<(), String> {
    let b = serde_json::to_vec(msg).map_err(|e| e.to_string())?;
    let len = (b.len() as u32).to_be_bytes();
    stream.write_all(&len).map_err(|e| e.to_string())?;
    stream.write_all(&b).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;
    Ok(())
}

fn read_dmsg(stream: &mut TcpStream) -> Result<DMsg, String> {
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

// --- Minimal HTTP client (std only) ---

fn rs_boot(rs_addr: &str, msi: String, ac: AttestedChannelId, anchor: ContinuityAnchor) -> Result<Epoch, String> {
    #[derive(serde::Serialize)]
    struct BootReq {
        report: AttestationReport,
        attested_channel: AttestedChannelId,
        anchor: ContinuityAnchor,
    }
    let body = serde_json::to_vec(&BootReq {
        report: AttestationReport { msi },
        attested_channel: ac,
        anchor,
    })
    .map_err(|e| e.to_string())?;

    let (status, _hdrs, resp) = http_post_json(rs_addr, "/boot", &body)?;
    if status != 200 {
        return Err(format!(
            "rs boot failed status={status} body={}",
            String::from_utf8_lossy(&resp)
        ));
    }
    let ep: Epoch = serde_json::from_slice(&resp).map_err(|e| e.to_string())?;
    Ok(ep)
}

fn rs_challenge(rs_addr: &str) -> Result<String, String> {
    #[derive(serde::Deserialize)]
    struct ChallengeReply {
        nonce_hex: String,
    }
    let (status, _hdrs, resp) = http_get_json(rs_addr, "/challenge")?;
    if status != 200 {
        return Err(format!(
            "rs challenge failed status={status} body={}",
            String::from_utf8_lossy(&resp)
        ));
    }
    let r: ChallengeReply = serde_json::from_slice(&resp).map_err(|e| e.to_string())?;
    Ok(r.nonce_hex)
}

fn rs_boot_nitro(
    rs_addr: &str,
    ac: AttestedChannelId,
    anchor: ContinuityAnchor,
    nonce_hex: String,
    attestation_doc_hex: String,
) -> Result<Epoch, String> {
    #[derive(serde::Serialize)]
    struct BootNitroReq {
        attested_channel: AttestedChannelId,
        anchor: ContinuityAnchor,
        nonce_hex: String,
        attestation_doc_hex: String,
    }

    let body = serde_json::to_vec(&BootNitroReq {
        attested_channel: ac,
        anchor,
        nonce_hex,
        attestation_doc_hex,
    })
    .map_err(|e| e.to_string())?;

    let (status, _hdrs, resp) = http_post_json(rs_addr, "/boot_nitro", &body)?;
    if status != 200 {
        return Err(format!(
            "rs boot_nitro failed status={status} body={}",
            String::from_utf8_lossy(&resp)
        ));
    }
    let ep: Epoch = serde_json::from_slice(&resp).map_err(|e| e.to_string())?;
    Ok(ep)
}

fn rs_authorize(rs_addr: &str, req: AuthorizationRequest) -> Result<(AuthorizationReply, u64), String> {
    let body = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
    let t0 = Instant::now();
    let (status, hdrs, resp) = http_post_json(rs_addr, "/authorize", &body)?;
    let dur = t0.elapsed().as_micros() as u64;
    if status != 200 {
        return Err(format!(
            "rs authorize failed status={status} body={}",
            String::from_utf8_lossy(&resp)
        ));
    }
    let reply: AuthorizationReply = serde_json::from_slice(&resp).map_err(|e| e.to_string())?;
    // Prefer server-reported duration if available.
    let server_us = hdrs
        .iter()
        .find_map(|(k, v)| {
            if k.eq_ignore_ascii_case("x-rs-duration-us") {
                v.parse().ok()
            } else {
                None
            }
        })
        .unwrap_or(dur);
    Ok((reply, server_us))
}

fn http_post_json(rs_addr: &str, path: &str, body: &[u8]) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String> {
    let mut stream = TcpStream::connect(rs_addr).map_err(|e| e.to_string())?;
    stream.set_nodelay(true).ok();

    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {rs_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(body).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;

    // Read status line + headers.
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).map_err(|e| e.to_string())?;
    let status = parse_status(&status_line)?;

    let mut hdrs = Vec::new();
    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).map_err(|e| e.to_string())?;
        let l = line.trim_end_matches(['\r', '\n']);
        if l.is_empty() {
            break;
        }
        if let Some((k, v)) = l.split_once(':') {
            let k = k.trim().to_string();
            let v = v.trim().to_string();
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.parse::<usize>().map_err(|e| e.to_string())?;
            }
            hdrs.push((k, v));
        }
    }
    let mut resp = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut resp).map_err(|e| e.to_string())?;
    }
    Ok((status, hdrs, resp))
}

fn http_get_json(rs_addr: &str, path: &str) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String> {
    let mut stream = TcpStream::connect(rs_addr).map_err(|e| e.to_string())?;
    stream.set_nodelay(true).ok();

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {rs_addr}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;

    // Read status line + headers.
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).map_err(|e| e.to_string())?;
    let status = parse_status(&status_line)?;

    let mut hdrs = Vec::new();
    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).map_err(|e| e.to_string())?;
        let l = line.trim_end_matches(['\r', '\n']);
        if l.is_empty() {
            break;
        }
        if let Some((k, v)) = l.split_once(':') {
            let k = k.trim().to_string();
            let v = v.trim().to_string();
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.parse::<usize>().map_err(|e| e.to_string())?;
            }
            hdrs.push((k, v));
        }
    }
    let mut resp = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut resp).map_err(|e| e.to_string())?;
    }
    Ok((status, hdrs, resp))
}

fn parse_status(line: &str) -> Result<u16, String> {
    let mut it = line.split_whitespace();
    let _http = it.next().ok_or("bad status line")?;
    let code = it.next().ok_or("bad status line")?;
    code.parse::<u16>().map_err(|e| e.to_string())
}

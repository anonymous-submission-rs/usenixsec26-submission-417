//! Minimal HTTP server wrapper for the reference Remote Signer.
//!
//! The artifact package is intentionally a library + tests. For an end-to-end prototype
//! (Bridge ↔ Enclave ↔ Remote Signer), we need a tiny RPC surface.
//!
//! This binary exposes:
//! - `GET  /health`   -> 200 OK
//! - `POST /boot`     -> JSON `Epoch` (newtype u64)
//! - `POST /authorize`-> JSON `AuthorizationReply`
//!
//! **Design choice:** no external HTTP frameworks (hyper/axum/etc.).
//! We parse only what we need (HTTP/1.1, Content-Length) to keep the dependency surface small.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::time::Instant;

use rand::RngCore;
use sha2::{Digest, Sha256};

use remote_signer::{
    AttestationReport, AttestedChannelId, AuthorizationReply, AuthorizationRequest, ContinuityAnchor, Epoch,
    PrivateKeys, RemoteSigner, RemoteSignerConfig, UserPolicy,
};

#[cfg(feature = "nitro")]
use attestation_doc_validation::validate_and_parse_attestation_doc;

#[cfg(feature = "nitro")]
use aws_nitro_enclaves_nsm_api::api::AttestationDoc;

#[derive(Default)]
struct NoncePool {
    // nonce_hex -> issued_at_ms
    outstanding: HashMap<String, u64>,
}

impl NoncePool {
    fn purge_older_than(&mut self, max_age: Duration, now_ms: u64) {
        let max_age_ms = max_age.as_millis() as u64;
        self.outstanding
            .retain(|_, issued_ms| now_ms.saturating_sub(*issued_ms) <= max_age_ms);
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_else(|_| Duration::from_secs(0))
        .as_millis() as u64
}

fn random_nonce_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

#[cfg(feature = "nitro")]
fn nitro_msi_from_pcrs(doc: &AttestationDoc) -> String {
    // Compose a stable string from a subset of PCRs (0,1,2,8 when present).
    // We hash the concatenation to keep the allowlist surface small.
    let mut h = Sha256::new();
    for idx in [0usize, 1, 2, 8] {
        if let Some(v) = doc.pcrs.get(&idx) {
            h.update(&(idx as u32).to_be_bytes());
            h.update(&(v.len() as u32).to_be_bytes());
            h.update(v.as_ref());
        }
    }
    format!("nitro_sha256:{}", hex::encode(h.finalize()))
}

fn main() {
    // --- Args (minimal parsing) ---
    // Examples:
    //   cargo run -p remote-signer --bin rs_httpd -- \
    //     --listen 0.0.0.0:3000 \
    //     --state-dir /var/lib/rs \
    //     --payout-spk-hex-file /etc/rs/payout_spk.hex \
    //     --policy-json /etc/rs/policy.json \
    //     --allow-msi msi:test

    let mut listen = "0.0.0.0:3000".to_string();
    let mut state_dir: Option<String> = None;
    let mut payout_spk_hex_file: Option<PathBuf> = None;
    let mut policy_json: Option<PathBuf> = None;
    let mut allowlist: Vec<String> = Vec::new();

    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--listen" => {
                if let Some(v) = args.next() {
                    listen = v;
                }
            }
            "--state-dir" => {
                if let Some(v) = args.next() {
                    state_dir = Some(v);
                }
            }
            "--payout-spk-hex-file" => {
                if let Some(v) = args.next() {
                    payout_spk_hex_file = Some(PathBuf::from(v));
                }
            }
            "--policy-json" => {
                if let Some(v) = args.next() {
                    policy_json = Some(PathBuf::from(v));
                }
            }
            "--allow-msi" => {
                if let Some(v) = args.next() {
                    allowlist.push(v);
                }
            }
            "-h" | "--help" => {
                eprintln!("rs_httpd usage:\n  --listen HOST:PORT\n  --state-dir DIR (optional)\n  --payout-spk-hex-file FILE (optional)\n  --policy-json FILE (optional)\n  --allow-msi MSI (repeatable)\n");
                std::process::exit(0);
            }
            other => {
                eprintln!("unknown arg: {other}");
                std::process::exit(2);
            }
        }
    }

    if let Some(dir) = &state_dir {
        // The library looks at RS_STATE_DIR to select FileStore.
        std::env::set_var("RS_STATE_DIR", dir);
    }

    let mut cfg = RemoteSignerConfig::for_tests();

    // Optional config overrides.
    if !allowlist.is_empty() {
        cfg.attestation_allowlist = allowlist.into_iter().collect::<HashSet<_>>();
    }
    if let Some(p) = policy_json {
        let b = std::fs::read(&p).unwrap_or_else(|e| panic!("failed to read policy json {p:?}: {e}"));
        let pol: UserPolicy = serde_json::from_slice(&b)
            .unwrap_or_else(|e| panic!("failed to parse policy json {p:?}: {e}"));
        cfg.user_policy = pol;
    }
    if let Some(p) = payout_spk_hex_file {
        let s = std::fs::read_to_string(&p)
            .unwrap_or_else(|e| panic!("failed to read payout spk hex file {p:?}: {e}"));
        let spk = hex::decode(s.trim())
            .unwrap_or_else(|e| panic!("failed to decode payout spk hex in {p:?}: {e}"));
        cfg.user_payout_script_pubkey = spk;
    }

    // NOTE: For a real deployment, load keys from a secure source.
    // For prototyping, we keep the deterministic test keys.
    cfg.private_keys = PrivateKeys::without_preimages(cfg.private_keys.signing_key, cfg.private_keys.revocation_key);

    let signer = Arc::new(Mutex::new(RemoteSigner::new(cfg)));
    let nonce_pool = Arc::new(Mutex::new(NoncePool::default()));

    let addr: SocketAddr = listen.parse().expect("listen addr");
    let listener = TcpListener::bind(addr).unwrap_or_else(|e| panic!("bind {addr} failed: {e}"));
    eprintln!("[rs_httpd] listening on {addr}");

    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let signer = Arc::clone(&signer);
                let nonce_pool = Arc::clone(&nonce_pool);
                std::thread::spawn(move || {
                    if let Err(e) = handle_conn(signer, nonce_pool, s) {
                        eprintln!("[rs_httpd] conn error: {e}");
                    }
                });
            }
            Err(e) => eprintln!("[rs_httpd] accept error: {e}"),
        }
    }
}

fn handle_conn(
    signer: Arc<Mutex<RemoteSigner>>,
    nonce_pool: Arc<Mutex<NoncePool>>,
    mut stream: TcpStream,
) -> Result<(), String> {
    // One request per connection (simple). Client can reconnect.
    let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);

    let mut request_line = String::new();
    if reader.read_line(&mut request_line).map_err(|e| e.to_string())? == 0 {
        return Ok(());
    }
    let request_line = request_line.trim_end_matches(['\r', '\n']);
    let (method, path) = parse_request_line(request_line)?;

    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        let l = line.trim_end_matches(['\r', '\n']);
        if l.is_empty() {
            break;
        }
        let lower = l.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("content-length:") {
            content_length = v.trim().parse::<usize>().map_err(|e| e.to_string())?;
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).map_err(|e| e.to_string())?;
    }

    let t0 = Instant::now();

    let (status, resp_body_json) = match (method.as_str(), path.as_str()) {
        ("GET", "/health") => (200, serde_json::json!({"ok": true})),

        // A minimal freshness challenge used by the Nitro Enclaves prototype.
        // The nonce is single-use (best effort; in-memory) to make replays obvious in experiments.
        ("GET", "/challenge") => {
            let nonce_hex = random_nonce_hex(32);
            let now = now_ms();
            let mut pool = nonce_pool.lock().map_err(|_| "poison".to_string())?;
            pool.purge_older_than(Duration::from_secs(120), now);
            pool.outstanding.insert(nonce_hex.clone(), now);
            (200, serde_json::json!({"nonce_hex": nonce_hex}))
        }

        #[cfg(feature = "nitro")]
        ("POST", "/boot_nitro") => {
            #[derive(serde::Deserialize)]
            struct BootNitroReq {
                attested_channel: AttestedChannelId,
                anchor: ContinuityAnchor,
                nonce_hex: String,
                attestation_doc_hex: String,
            }

            let res: Result<Epoch, String> = (|| {
                let req: BootNitroReq = serde_json::from_slice(&body).map_err(|e| format!("bad json: {e}"))?;

                // Consume the nonce (single-use). If the nonce is missing, treat it as a replay.
                let nonce_hex = req.nonce_hex.trim().to_string();
                let nonce_bytes = hex::decode(&nonce_hex).map_err(|e| format!("bad nonce_hex: {e}"))?;
                {
                    let mut pool = nonce_pool.lock().map_err(|_| "poison".to_string())?;
                    pool.purge_older_than(Duration::from_secs(120), now_ms());
                    if pool.outstanding.remove(&nonce_hex).is_none() {
                        return Err("challenge nonce not found (expired/used)".to_string());
                    }
                }

                // Validate COSE signature + cert chain, then parse the signed payload.
                let doc_bytes = hex::decode(req.attestation_doc_hex.trim())
                    .map_err(|e| format!("bad attestation_doc_hex: {e}"))?;
                let doc = validate_and_parse_attestation_doc(&doc_bytes)
                    .map_err(|e| format!("nitro attestation verification failed: {e:?}"))?;

                // Freshness: the attestation document must bind the challenge nonce.
                match &doc.nonce {
                    Some(n) if n.as_ref() == nonce_bytes.as_slice() => {}
                    Some(_) => return Err("nitro attestation nonce mismatch".to_string()),
                    None => return Err("nitro attestation missing nonce".to_string()),
                }

                // Channel binding: attested_channel must be derived from the attested public_key.
                let pubkey = doc
                    .public_key
                    .as_ref()
                    .ok_or_else(|| "nitro attestation missing public_key".to_string())?;
                let expected_ac = remote_signer::nitro_attested_channel_from_pubkey(pubkey.as_ref());
                if expected_ac != req.attested_channel {
                    return Err(format!("attested_channel mismatch (expected {:?})", expected_ac));
                }

                // Optional sanity: reject very old documents (helps catch sloppy replays in eval).
                // The attestation doc timestamp is milliseconds since epoch.
                let now = now_ms();
                if now.saturating_sub(doc.timestamp) > 5 * 60 * 1000 {
                    return Err("nitro attestation document too old".to_string());
                }

                // Convert PCR set -> MSI string used by the existing RemoteSigner allowlist.
                let msi = nitro_msi_from_pcrs(&doc);

                let mut rs = signer.lock().map_err(|_| "poison".to_string())?;
                rs.boot(AttestationReport { msi }, req.attested_channel, req.anchor)
                    .map_err(|e| format!("{e}"))
            })();

            match res {
                Ok(epoch) => (200, serde_json::to_value(epoch).unwrap()),
                Err(e) => (400, serde_json::json!({"error": e})),
            }
        }

        ("POST", "/boot") => {
            #[derive(serde::Deserialize)]
            struct BootReq {
                report: AttestationReport,
                attested_channel: AttestedChannelId,
                anchor: ContinuityAnchor,
            }

            let req: BootReq = serde_json::from_slice(&body).map_err(|e| format!("bad json: {e}"))?;
            let mut rs = signer.lock().map_err(|_| "poison".to_string())?;
            match rs.boot(req.report, req.attested_channel, req.anchor) {
                Ok(epoch) => (200, serde_json::to_value(epoch).unwrap()),
                Err(e) => (400, serde_json::json!({"error": format!("{e}")})),
            }
        }

        ("POST", "/authorize") => {
            let req: AuthorizationRequest =
                serde_json::from_slice(&body).map_err(|e| format!("bad json: {e}"))?;
            let mut rs = signer.lock().map_err(|_| "poison".to_string())?;
            match rs.authorize(req) {
                Ok(reply) => (200, serde_json::to_value(reply).unwrap()),
                Err(e) => (400, serde_json::json!({"error": format!("{e}")})),
            }
        }

        _ => (404, serde_json::json!({"error": "not found"})),
    };

    let elapsed_us = t0.elapsed().as_micros();

    let resp_body = serde_json::to_vec(&resp_body_json).map_err(|e| e.to_string())?;
    write_response(&mut stream, status, &resp_body, elapsed_us)?;
    Ok(())
}

fn parse_request_line(line: &str) -> Result<(String, String), String> {
    let mut it = line.split_whitespace();
    let method = it.next().ok_or("bad request line")?.to_string();
    let path = it.next().ok_or("bad request line")?.to_string();
    Ok((method, path))
}

fn write_response(stream: &mut TcpStream, status: u16, body: &[u8], dur_us: u128) -> Result<(), String> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        _ => "OK",
    };
    let hdr = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nX-RS-Duration-Us: {dur_us}\r\n\r\n",
        body.len()
    );
    stream.write_all(hdr.as_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(body).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;
    Ok(())
}

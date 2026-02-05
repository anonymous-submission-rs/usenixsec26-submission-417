//! Driver-side load generator / latency recorder.
//!
//! Talks to `bridge_sim --driver-listen ...` using length-prefixed JSON framing.
//! Produces CSV for Table-5-style loopback baselines.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use bitcoin::hashes::Hash;
use remote_signer::PolicyContext;

fn mk_policy_context(channel_id: &str, purpose: &str, amount_msat: u64, fee_msat: u64) -> PolicyContext {
    // Minimal PolicyContext for benchmarking (no blockchain connection).
    let zero_txid = bitcoin::Txid::from_byte_array([0u8; 32]);
    let input_outpoint = bitcoin::OutPoint { txid: zero_txid, vout: 0 };

    // Keep scripts non-empty for the reference model.
    let dummy_script = vec![0x51u8]; // OP_TRUE

    if std::env::var("RS_DEBUG").is_ok() {
        eprintln!(
            "[driver_bench] mk_policy_context channel_id={} purpose={} amount_msat={} fee_msat={}",
            channel_id, purpose, amount_msat, fee_msat
        );
    }

    PolicyContext {
        channel_id: channel_id.to_string(),
        amount_msat,
        fee_msat,
        purpose: purpose.to_string(),
        input_outpoint,
        input_amount_sat: 1,
        input_script_code: dummy_script.clone(),
        destination_script_pubkey: dummy_script,
    }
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

fn write_json_frame<W: Write>(w: &mut W, msg: &DMsg) -> Result<(), String> {
    let buf = serde_json::to_vec(msg).map_err(|e| e.to_string())?;
    let len = buf.len() as u32;
    w.write_all(&len.to_be_bytes()).map_err(|e| e.to_string())?;
    w.write_all(&buf).map_err(|e| e.to_string())?;
    w.flush().map_err(|e| e.to_string())?;
    Ok(())
}

fn read_json_frame<R: Read>(r: &mut R) -> Result<DMsg, String> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).map_err(|e| e.to_string())?;
    serde_json::from_slice(&buf).map_err(|e| e.to_string())
}

fn percentile(sorted: &[u64], pct: f64) -> Option<u64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = pct.clamp(0.0, 100.0) / 100.0;
    let idx = ((sorted.len() - 1) as f64 * rank).round() as usize;
    sorted.get(idx).copied()
}

fn main() {
    let mut driver_addr = "127.0.0.1:9903".to_string();
    let mut n: u64 = 10_000;
    let mut warmup: u64 = 100;
    let mut timeout_ms: u64 = 30_000;
    let mut progress_every: u64 = 0; // 0 = disabled
    let mut out_csv: Option<String> = None;

    let mut amount_msat: u64 = 10_000;
    let mut fee_msat: u64 = 100;
    let mut purpose_pc: PolicyContext = mk_policy_context("chan-1", "commitment", amount_msat, fee_msat);

    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--driver" => {
                if let Some(v) = args.next() {
                    driver_addr = v;
                }
            }
            "--n" => {
                if let Some(v) = args.next() {
                    n = v.parse().expect("n");
                }
            }
            "--warmup" => {
                if let Some(v) = args.next() {
                    warmup = v.parse().expect("warmup");
                }
            }
            "--timeout-ms" => {
                if let Some(v) = args.next() {
                    timeout_ms = v.parse().expect("timeout-ms");
                }
            }
            "--progress-every" => {
                if let Some(v) = args.next() {
                    progress_every = v.parse().expect("progress-every");
                }
            }
            "--out" => {
                if let Some(v) = args.next() {
                    out_csv = Some(v);
                }
            }
            "--amount-msat" => {
                if let Some(v) = args.next() {
                    amount_msat = v.parse().expect("amount-msat");
                }
            }
            "--fee-msat" => {
                if let Some(v) = args.next() {
                    fee_msat = v.parse().expect("fee-msat");
                }
            }
            "--purpose" => {
                if let Some(v) = args.next() {
                    let p = match v.as_str() {
                        "commitment" => "commitment",
                        "htlc_success" => "htlc_success",
                        "htlc_timeout" => "htlc_timeout",
                        other => panic!("unknown purpose: {other}"),
                    };
                    purpose_pc = mk_policy_context("chan-1", p, amount_msat, fee_msat);
                }
            }
            "-h" | "--help" => {
                eprintln!(
                    "driver_bench usage:\n  --driver HOST:PORT\n  --n N\n  --warmup N\n  --timeout-ms MS\n  --progress-every N\n  --out PATH.csv\n  --amount-msat N\n  --fee-msat N\n  --purpose commitment|htlc_success|htlc_timeout\n"
                );
                return;
            }
            other => {
                eprintln!("unknown arg: {other}");
                std::process::exit(2);
            }
        }
    }

    let mut stream =
        TcpStream::connect(&driver_addr).unwrap_or_else(|e| panic!("connect {driver_addr} failed: {e}"));
    stream.set_nodelay(true).unwrap();
    stream.set_read_timeout(Some(Duration::from_millis(timeout_ms))).ok();

    // (trace_id, end_to_end_us, hashchain_us, rs_http_us, persist_us, fsync_count)
    let mut csv_rows: Vec<(String, u64, u64, u64, u64, u64)> = Vec::with_capacity(n as usize);
    let mut e2e: Vec<u64> = Vec::with_capacity(n as usize);

    let channel_id = "chan-1".to_string();

    let t_all0 = Instant::now();
    for i in 0..n {
        let trace_id = format!("t-{i}");

        if std::env::var("RS_DEBUG").is_ok() && i == 0 {
            eprintln!(
                "[driver_bench] first request: channel_id={} amount_msat={} fee_msat={}",
                channel_id, amount_msat, fee_msat
            );
        }

        let msg = DMsg::Drive {
            trace_id: trace_id.clone(),
            channel_id: channel_id.clone(),
            seq: i + 1, // 1-based
            amount_msat,
            fee_msat,
            purpose: purpose_pc.purpose.clone(),
        };
        write_json_frame(&mut stream, &msg).expect("send drive");

        let resp = read_json_frame(&mut stream).expect("read result");
        match resp {
            DMsg::Result {
                trace_id: rid,
                end_to_end_us,
                hashchain_us,
                rs_http_us,
                persist_us,
                fsync_count,
                ..
            } => {
                if rid != trace_id {
                    eprintln!("warning: trace_id mismatch: sent={trace_id} got={rid}");
                }
                if i >= warmup {
                    csv_rows.push((trace_id, end_to_end_us, hashchain_us, rs_http_us, persist_us, fsync_count));
                    e2e.push(end_to_end_us);
                }
            }
            other => panic!("unexpected reply: {other:?}"),
        }

        if progress_every > 0 && (i + 1) % progress_every == 0 {
            let elapsed = t_all0.elapsed();
            let qps = if elapsed.as_secs_f64() > 0.0 {
                ((i + 1) as f64) / elapsed.as_secs_f64()
            } else {
                0.0
            };
            eprintln!(
                "[driver_bench] progress i={} elapsed_ms={} qps~{:.1}",
                i + 1,
                elapsed.as_millis(),
                qps
            );
        }
    }

    let elapsed = t_all0.elapsed();

    if let Some(path) = out_csv {
        let mut f = std::fs::File::create(&path).unwrap_or_else(|e| panic!("create {path} failed: {e}"));
        writeln!(f, "trace_id,end_to_end_us,hashchain_us,rs_http_us,persist_us,fsync_count").ok();
        for (tid, e2e_us, hc_us, rs_us, p_us, fc) in &csv_rows {
            writeln!(f, "{tid},{e2e_us},{hc_us},{rs_us},{p_us},{fc}").ok();
        }
        eprintln!("wrote CSV: {path}");
    }

    e2e.sort_unstable();
    let n_samples = e2e.len();
    let p50 = percentile(&e2e, 50.0).unwrap_or(0);
    let p95 = percentile(&e2e, 95.0).unwrap_or(0);
    let p99 = percentile(&e2e, 99.0).unwrap_or(0);
    let max = e2e.last().copied().unwrap_or(0);

    let qps = if elapsed.as_secs_f64() > 0.0 { (n as f64) / elapsed.as_secs_f64() } else { 0.0 };
    println!("samples={} warmup={} elapsed_ms={} qps~{:.1}", n_samples, warmup, elapsed.as_millis(), qps);
    println!("end_to_end_us p50={} p95={} p99={} max={}", p50, p95, p99, max);
}

# Prototype wiring (Bridge ↔ TEENode ↔ Remote Signer)

This directory provides a **minimal end-to-end prototype harness** that connects:

`driver → bridge_sim → teenode_sim → rs_httpd → bridge_sim → driver`

It is intentionally *not* Lightning-integrated yet. The goal is to:

1) stand up real processes that communicate via the target topology,
2) measure latency breakdowns (p50/p95/p99) on the **authorization path**, and
3) quantify how **persistence policy** (flush cadence) affects tail latency.

---

## Experimental environment (reference run)

This prototype can run on any recent Linux or macOS host.
Reference loopback measurements use a single-machine TCP loopback (127.0.0.1).

---

## Components

All binaries live in `remote-signer/src/bin`:

1. `rs_httpd` — HTTP wrapper around `RemoteSigner`.
   - `GET /health` returns 200 OK.
   - `POST /boot` returns an `Epoch` after allowlist + continuity checks.
   - `POST /authorize` returns `AuthorizationReply`.

2. `teenode_sim` — TEENode simulator.
   - Listens on **TCP** (`--listen`) or **vsock** (`--vsock-port`, Linux-only).
   - In Nitro Enclaves mode, pass `--nitro-attestation` to obtain a real
     attestation document from `/dev/nsm` when the Bridge requests a nonce.
   - Emits an *Encrypted State Log* model:
     - **delta record** per event (273B),
     - **snapshot record** every `--snapshot-every` events (8482B),
     - hash-chain head advances on **snapshot** records.
   - On boot it can replay persisted log bytes (sent by Bridge) and reports `recovery_us`.
   - `--nitro-attestation` enables a real Nitro attestation doc fetch via `/dev/nsm`
     (requires `--features nitro` and running inside an enclave).

3. `bridge_sim` — Bridge simulator.
   - Connects to TEENode over TCP or vsock.
   - Talks to `rs_httpd` over HTTP.
   - Appends Encrypted State Log bytes to a host file (`--state-log`) with a configurable fsync cadence (`--flush-every`).
   - Exposes a driver port (length-prefixed JSON) for benchmarks.

Two load generators are provided:

* `eval/03_nitro/tools/driver.py` (JSONL output, quick-and-dirty)
* `driver_bench` (CSV output + built-in p50/p95/p99 summary)

For a reproducible CSV + built-in percentile summary, use:

```bash
cargo run -p remote-signer --bin driver_bench --release -- --driver 127.0.0.1:5000 --n 20000 --warmup 2000 --out run.csv
```

---

## CRITICAL: state reset rule (fail-closed safety)

This prototype intentionally fails closed when it detects state inconsistency.

**Always treat these two paths as a pair**:

- Remote Signer state directory: `/tmp/rs_state`
- Host Encrypted State Log file: `/tmp/teenode_state.log`

You must either:
- delete **both** (clean start), or
- keep **both** (resume the same run).

Deleting only one will trigger fail-closed errors (e.g., continuity anchor / sequence conflicts).

For repeatable benchmarks, prefer **clean start per run**.

---

## One-shot performance sweep (recommended)

Use the script below to avoid manual mistakes:

```bash
./eval/03_nitro/scripts/run_perf_sweep.sh
```

It runs `flush-every = 1, 10, 100` with `n=20000, warmup=2000` and saves artifacts under `eval/03_nitro/out/perf/`.

---

## Manual run (TCP mode)

### 0) Build once

```bash
cargo build -p remote-signer --bins --release
```

### 1) Clean start

```bash
for p in 3000 4000 5000; do
  pid="$(lsof -tiTCP:$p -sTCP:LISTEN 2>/dev/null || true)"
  if [ -n "$pid" ]; then kill -9 $pid; fi
done

rm -rf /tmp/rs_state
rm -f /tmp/teenode_state.log
rm -f /tmp/run.jsonl /tmp/driver_summary.txt /tmp/bridge.log
mkdir -p /tmp/rs_state
```

### 2) Start services (four terminals)

**Terminal 1 — Remote Signer HTTP**

```bash
export RS_STATE_DIR=/tmp/rs_state
./target/release/rs_httpd --listen 127.0.0.1:3000
```

**Terminal 2 — TEENode**

```bash
./target/release/teenode_sim   --listen 127.0.0.1:4000   --msi msi:test   --delta-bytes 256   --snapshot-every 50   --snapshot-bytes 8192
```

**Terminal 3 — Bridge** (example: flush-every=10)

```bash
RUST_BACKTRACE=1 ./target/release/bridge_sim   --teenode tcp:127.0.0.1:4000   --rs 127.0.0.1:3000   --driver-listen 127.0.0.1:5000   --state-log /tmp/teenode_state.log   --flush-every 10   --replay-chunk-bytes 65536   2>&1 | tee /tmp/bridge.log
```

**Terminal 4 — Driver**

```bash
python3 eval/03_nitro/tools/driver.py --bridge 127.0.0.1:5000 --n 20000 --warmup 2000 --out /tmp/run.jsonl | tee /tmp/driver_summary.txt
```

### 3) Save artifacts

```bash
ts=`date +%Y%m%d_%H%M%S`
run_dir="eval/03_nitro/out/perf/local_tcp_flush10_n20000_w2000_${ts}"
mkdir -p "$run_dir"

cp /tmp/run.jsonl "$run_dir/run.jsonl"
cp /tmp/driver_summary.txt "$run_dir/driver_summary.txt" 2>/dev/null || true
cp /tmp/bridge.log "$run_dir/bridge.log" 2>/dev/null || true
[ -f /tmp/teenode_state.log ] && cp /tmp/teenode_state.log "$run_dir/teenode_state.log"

shasum -a 256 "$run_dir/run.jsonl" > "$run_dir/sha256.txt"
```

---

## Failure debugging

If the driver fails with `EOFError: socket closed`, the real error is in the bridge log:

```bash
tail -n 80 /tmp/bridge.log
```

Common fail-closed reasons:
- sequence conflicts (rerunning driver without clean start),
- continuity anchor conflicts (state/log mismatch),
- watchtower/persistence failures (if enabled).

---

## Vsock mode (Linux-only)

This is the mode used on a Nitro Enclaves parent instance and inside the enclave.

**TEENode** (inside enclave):

```bash
teenode_sim --vsock-port 4000 --msi msi:allowlisted
```

**Bridge** (parent instance):

```bash
bridge_sim --teenode vsock:<ENCLAVE_CID>:4000 --rs <RS_IP>:3000 --driver-listen 127.0.0.1:5000 ...
```

(Where `<ENCLAVE_CID>` is the CID passed to `nitro-cli run-enclave`.)


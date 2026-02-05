#!/usr/bin/env bash
set -euo pipefail

# Avoid AppleDouble metadata in tar on macOS
export COPYFILE_DISABLE=1

# Measurement runs must keep debug logging off.
unset RS_DEBUG

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$ROOT_DIR"

OUTDIR="${ROOT_DIR}/eval/03_nitro/out/perf"
mkdir -p "$OUTDIR"

# Config (matches the paper evaluation runs)
N_EVENTS="${N_EVENTS:-20000}"
WARMUP="${WARMUP:-2000}"
DELTA_BYTES="${DELTA_BYTES:-256}"
SNAPSHOT_EVERY="${SNAPSHOT_EVERY:-50}"
SNAPSHOT_BYTES="${SNAPSHOT_BYTES:-8192}"
REPLAY_CHUNK_BYTES="${REPLAY_CHUNK_BYTES:-65536}"
FLUSH_VALUES=(${FLUSH_VALUES:-1 10 100})

RS_LISTEN="${RS_LISTEN:-127.0.0.1:3000}"
TEENODE_LISTEN="${TEENODE_LISTEN:-127.0.0.1:4000}"
DRIVER_LISTEN="${DRIVER_LISTEN:-127.0.0.1:5000}"
STATE_LOG="${STATE_LOG:-/tmp/teenode_state.log}"
RS_STATE_DIR="${RS_STATE_DIR:-/tmp/rs_state}"

kill_ports() {
  for p in 3000 4000 5000; do
    pid="$(lsof -tiTCP:${p} -sTCP:LISTEN 2>/dev/null || true)"
    if [ -n "$pid" ]; then
      echo "[sweep] killing port $p pid=$pid"
      kill -9 $pid || true
    fi
  done
}

clean_state() {
  rm -rf "$RS_STATE_DIR"
  rm -f "$STATE_LOG"
  rm -f /tmp/run.jsonl /tmp/driver_summary.txt /tmp/bridge.log
  mkdir -p "$RS_STATE_DIR"
}

build_release() {
  echo "[sweep] building release binaries..."
  cargo build -p remote-signer --bins --release
}

start_rs() {
  echo "[sweep] starting rs_httpd..."
  ./target/release/rs_httpd --listen "$RS_LISTEN" --state-dir "$RS_STATE_DIR" > /tmp/rs.log 2>&1 &
  echo $! > /tmp/rs.pid
}

start_teenode() {
  echo "[sweep] starting teenode_sim..."
  ./target/release/teenode_sim \
    --listen "$TEENODE_LISTEN" \
    --msi msi:test \
    --delta-bytes "$DELTA_BYTES" \
    --snapshot-every "$SNAPSHOT_EVERY" \
    --snapshot-bytes "$SNAPSHOT_BYTES" > /tmp/teenode.log 2>&1 &
  echo $! > /tmp/teenode.pid
}

start_bridge() {
  local flush_every="$1"
  echo "[sweep] starting bridge_sim (flush-every=$flush_every)..."
  RUST_BACKTRACE=1 ./target/release/bridge_sim \
    --teenode "tcp:$TEENODE_LISTEN" \
    --rs "$RS_LISTEN" \
    --driver-listen "$DRIVER_LISTEN" \
    --state-log "$STATE_LOG" \
    --flush-every "$flush_every" \
    --replay-chunk-bytes "$REPLAY_CHUNK_BYTES" > /tmp/bridge.log 2>&1 &
  echo $! > /tmp/bridge.pid
}

stop_all() {
  for f in /tmp/bridge.pid /tmp/teenode.pid /tmp/rs.pid; do
    if [ -f "$f" ]; then
      pid="$(cat "$f" || true)"
      if [ -n "$pid" ]; then
        kill -9 "$pid" 2>/dev/null || true
      fi
      rm -f "$f"
    fi
  done
  kill_ports
}

trap 'echo "[sweep] aborted"; stop_all' INT TERM

run_one() {
  local flush_every="$1"
  local ts
  ts="$(date +%Y%m%d_%H%M%S)"
  local run_id="local_tcp_flush${flush_every}_n${N_EVENTS}_w${WARMUP}_${ts}"
  local run_dir="${OUTDIR}/${run_id}"
  mkdir -p "$run_dir"

  echo "[sweep] === run: $run_id ==="
  kill_ports
  clean_state

  start_rs
  start_teenode
  start_bridge "$flush_every"

  echo "[sweep] running driver..."
  python3 eval/03_nitro/tools/driver.py --bridge "127.0.0.1:5000" --n "$N_EVENTS" --warmup "$WARMUP" --out /tmp/run.jsonl | tee /tmp/driver_summary.txt

  echo "[sweep] collecting artifacts..."
  cp /tmp/run.jsonl "$run_dir/run.jsonl"
  cp /tmp/driver_summary.txt "$run_dir/driver_summary.txt" || true
  cp /tmp/bridge.log "$run_dir/bridge.log" || true
  cp /tmp/rs.log "$run_dir/rs.log" || true
  cp /tmp/teenode.log "$run_dir/teenode.log" || true
  [ -f "$STATE_LOG" ] && cp "$STATE_LOG" "$run_dir/teenode_state.log" || true

  cat > "$run_dir/meta.txt" <<EOF
mode: local tcp loopback
rs_listen: $RS_LISTEN
teenode_listen: $TEENODE_LISTEN
bridge_driver_listen: $DRIVER_LISTEN
flush_every: $flush_every
delta_bytes: $DELTA_BYTES
snapshot_every: $SNAPSHOT_EVERY
snapshot_bytes: $SNAPSHOT_BYTES
driver_n: $N_EVENTS
driver_warmup: $WARMUP
EOF

  shasum -a 256 "$run_dir/run.jsonl" > "$run_dir/sha256.txt"

  # Optional: re-summarize from JSONL (independent check)
  python3 scripts/summarize_jsonl.py --jsonl "$run_dir/run.jsonl" --warmup "$WARMUP" --out-json "$run_dir/summary.json" --out-md "$run_dir/summary.md" >/dev/null || true

  tar -czf "${OUTDIR}/${run_id}.tar.gz" "$run_dir"
  echo "[sweep] wrote ${OUTDIR}/${run_id}.tar.gz"

  stop_all
}

build_release

for flush in "${FLUSH_VALUES[@]}"; do
  run_one "$flush"
done

echo "[sweep] done. See ${OUTDIR} and upload tarballs to GitHub Release assets."

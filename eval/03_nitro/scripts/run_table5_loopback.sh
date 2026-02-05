#!/usr/bin/env bash
set -euo pipefail

unset RS_DEBUG

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$ROOT_DIR"

DATE="${DATE:-$(date -I)}"
RESULTS_DIR="${ROOT_DIR}/eval/03_nitro/out/table5_loopback_${DATE}"
mkdir -p "$RESULTS_DIR"

N=20000
WARMUP=2000

RS_ADDR="127.0.0.1:3000"
TN_ADDR="127.0.0.1:7000"
DRIVER_ADDR="127.0.0.1:9903"

STATE_DIR="/tmp/rs_state"
STATE_LOG="/tmp/state.log"



wait_listen () {
  local port="$1"
  for _ in $(seq 1 50); do
    python3 - <<PY >/dev/null 2>&1 && return 0 || true
import socket
s = socket.socket()
s.settimeout(0.1)
try:
    s.connect(("127.0.0.1", int("$port")))
    s.close()
    raise SystemExit(0)
except Exception:
    raise SystemExit(1)
PY
    sleep 0.1
  done
  echo "port $port did not start listening" >&2
  exit 1
}

echo "[table5] building release binaries (including driver_bench)..."
cargo build -p remote-signer --release --bins --features bench >/dev/null

run_one () {
  local flush="$1"
  echo "=== flush-every=$flush ==="

  ./scripts/clean_tcp_env.sh
  rm -rf "$STATE_DIR" && mkdir -p "$STATE_DIR"
  rm -f "$STATE_LOG"

  ./target/release/rs_httpd \
    --listen "$RS_ADDR" --state-dir "$STATE_DIR" \
    >"${RESULTS_DIR}/rs_flush${flush}.log" 2>&1 &
  RS_PID=$!
  wait_listen 3000

  ./target/release/teenode_sim \
    --listen "$TN_ADDR" --msi msi:test \
    >"${RESULTS_DIR}/teenode_flush${flush}.log" 2>&1 &
  TN_PID=$!
  wait_listen 7000

  ./target/release/bridge_sim \
    --teenode "tcp:$TN_ADDR" \
    --rs "$RS_ADDR" \
    --driver-listen "$DRIVER_ADDR" \
    --state-log "$STATE_LOG" \
    --flush-every "$flush" \
    --retransmit-every 0 \
    >"${RESULTS_DIR}/bridge_flush${flush}.log" 2>&1 &
  BR_PID=$!
  wait_listen 9903

  ./target/release/driver_bench \
    --driver "$DRIVER_ADDR" \
    --n "$N" \
    --warmup "$WARMUP" \
    --timeout-ms 300000 \
    --progress-every 1000 \
    --out "${RESULTS_DIR}/loopback_flush${flush}.csv" \
    | tee "${RESULTS_DIR}/driver_flush${flush}.txt"

  kill "$BR_PID" "$TN_PID" "$RS_PID" 2>/dev/null || true
}

run_one 1
run_one 10
run_one 100

python3 scripts/summarize_table5_csv.py --results-dir "${RESULTS_DIR}" --prefix loopback --flush 1 10 100 --out "${RESULTS_DIR}/table5_loopback.tsv"

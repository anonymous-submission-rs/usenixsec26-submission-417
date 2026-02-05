#!/usr/bin/env bash
set -e

echo "[*] cleaning state files"

# --- state cleanup ---
rm -rf /tmp/rs_state
rm -f /tmp/state.log
rm -f /tmp/run.jsonl /tmp/run.csv /tmp/driver_summary.txt /tmp/bridge.log
mkdir -p /tmp/rs_state

echo "[*] killing listening processes (rs / teenode / bridge)"

# --- kill listening processes on known ports ---
for p in 3000 7000 9903; do
  pid="$(lsof -tiTCP:$p -sTCP:LISTEN 2>/dev/null || true)"
  if [ -n "$pid" ]; then
    echo "  - killing pid=$pid on port $p"
    kill $pid 2>/dev/null || kill -9 $pid
  fi
done

echo "[*] done"


#!/usr/bin/env bash
set -euo pipefail

OUT="${1:-provenance_runtime.txt}"

{
  echo "date_utc: $(date -u +'%Y-%m-%dT%H:%M:%SZ')"
  echo "uname: $(uname -a)"
  echo "---- /etc/os-release ----"
  cat /etc/os-release 2>/dev/null || true
  echo "---- tool versions ----"
  rustc --version 2>/dev/null || echo "rustc: (not found)"
  cargo --version 2>/dev/null || echo "cargo: (not found)"
  nitro-cli --version 2>/dev/null || echo "nitro-cli: (not found)"
  echo "---- lockfile ----"
  sha256sum Cargo.lock 2>/dev/null || echo "Cargo.lock: (not found)"
  echo "---- binaries (if built) ----"
  sha256sum target/release/driver_bench target/release/bridge_sim target/release/rs_httpd target/release/teenode_sim 2>/dev/null || true
} | tee "${OUT}"

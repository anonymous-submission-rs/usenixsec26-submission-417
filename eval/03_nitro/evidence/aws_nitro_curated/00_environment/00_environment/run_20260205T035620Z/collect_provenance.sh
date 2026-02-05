#!/usr/bin/env bash
set -euo pipefail

# Usage: ./scripts/collect_provenance.sh [OUTDIR]
OUTROOT="${1:-00_environment}"
RUN_TS="$(date -u +%Y%m%dT%H%M%SZ)"
RUN_DIR="${OUTROOT}/run_${RUN_TS}"
mkdir -p "${RUN_DIR}"

# Keep a copy of this script with the outputs (provenance-in-provenance)
cp -a "$0" "${RUN_DIR}/collect_provenance.sh" 2>/dev/null || true

# Helper: best-effort command capture
run_cmd() {
  local name="$1"; shift
  {
    echo "\$ $*"
    "$@"
  } > "${RUN_DIR}/${name}.txt" 2>&1 || {
    echo "\$ $* (FAILED)" > "${RUN_DIR}/${name}.txt"
    echo "FAILED: $*" >> "${RUN_DIR}/${name}.txt"
  }
}

# Basic system info
{
  echo "timestamp_utc: ${RUN_TS}"
  echo "hostname: $(hostname)"
  echo "user: $(whoami)"
  echo "cwd: $(pwd)"
  echo
  echo "uname:"
  uname -a || true
  echo
  echo "os-release:"
  cat /etc/os-release 2>/dev/null || true
  echo
  echo "cpuinfo (short):"
  lscpu 2>/dev/null | sed -n '1,40p' || true
  echo
  echo "meminfo (short):"
  free -h 2>/dev/null || true
} > "${RUN_DIR}/system.txt"

# Toolchain versions (what reviewers will ask)
{
  echo "rustc:"
  rustc --version 2>/dev/null || echo "N/A"
  echo
  echo "cargo:"
  cargo --version 2>/dev/null || echo "N/A"
  echo
  echo "rustup:"
  rustup --version 2>/dev/null || echo "N/A"
  echo
  echo "nitro-cli:"
  nitro-cli --version 2>/dev/null || echo "N/A"
  echo
  echo "jq:"
  jq --version 2>/dev/null || echo "N/A"
} > "${RUN_DIR}/toolchain.txt"

# Git commit if available; otherwise provide a source-tree fingerprint
{
  echo "git_rev:"
  if git rev-parse HEAD >/dev/null 2>&1; then
    git rev-parse HEAD
  else
    echo "N/A (not a git repo)"
  fi
  echo
  echo "source_tree_sha256_excluding_target_artifacts:"
  # Deterministic tar hash (excludes build outputs and large evidence dirs)
  tar --sort=name --mtime='UTC 1970-01-01' --owner=0 --group=0 --numeric-owner \
    --exclude='./target' \
    --exclude='./artifacts' \
    --exclude='./00_environment' \
    --exclude='./.git' \
    -cf - . | sha256sum
} > "${RUN_DIR}/source_fingerprint.txt"

# Copy & hash key build inputs
cp -a Cargo.lock "${RUN_DIR}/" 2>/dev/null || true
cp -a Cargo.toml "${RUN_DIR}/" 2>/dev/null || true
cp -a remote-signer/Cargo.toml "${RUN_DIR}/remote-signer.Cargo.toml" 2>/dev/null || true

{
  echo "sha256 of key inputs:"
  [[ -f Cargo.lock ]] && sha256sum Cargo.lock || echo "MISSING Cargo.lock"
  [[ -f Cargo.toml ]] && sha256sum Cargo.toml || echo "MISSING Cargo.toml"
  [[ -f remote-signer/Cargo.toml ]] && sha256sum remote-signer/Cargo.toml || echo "MISSING remote-signer/Cargo.toml"
} > "${RUN_DIR}/inputs_sha256.txt"

# Hash binaries (what reviewers will ask)
BIN_LIST=(
  target/release/driver_bench
  target/release/bridge_sim
  target/release/rs_httpd
  target/release/teenode_sim
)

{
  echo "sha256 of binaries:"
  for b in "${BIN_LIST[@]}"; do
    if [[ -f "$b" ]]; then
      sha256sum "$b"
    else
      echo "MISSING $b"
    fi
  done
  if [[ -f teenode.eif ]]; then
    echo
    echo "sha256 of teenode.eif:"
    sha256sum teenode.eif
  else
    echo
    echo "MISSING teenode.eif"
  fi

  echo
  echo "file(1) output:"
  for b in "${BIN_LIST[@]}"; do
    [[ -f "$b" ]] && file "$b" || true
  done
} > "${RUN_DIR}/binaries.txt"

# Optional: release zip SHA256 if present (best-effort)
{
  echo "release_archive_sha256 (best-effort):"
  shopt -s nullglob
  for z in "$HOME"/*Nitrousenixsec26*.zip "$PWD"/*Nitrousenixsec26*.zip; do
    echo "--- $z"
    sha256sum "$z"
  done
  shopt -u nullglob
} > "${RUN_DIR}/release_archive_sha256.txt"

# Nitro enclave status (best-effort; may require sudo)
{
  echo "nitro-cli describe-enclaves:"
  if command -v sudo >/dev/null 2>&1; then
    sudo nitro-cli describe-enclaves
  else
    nitro-cli describe-enclaves
  fi
} > "${RUN_DIR}/describe_enclaves.json" 2> "${RUN_DIR}/describe_enclaves.err" || true

# Instance metadata (best-effort)
{
  echo "instance-type:"
  curl -s http://169.254.169.254/latest/meta-data/instance-type || true
  echo
  echo "region:"
  curl -s http://169.254.169.254/latest/meta-data/placement/region || true
} > "${RUN_DIR}/instance_meta.txt"

# Final index (human-friendly)
{
  echo "Provenance bundle created:"
  echo "  ${RUN_DIR}"
  echo
  echo "Files:"
  ls -lah "${RUN_DIR}"
} > "${RUN_DIR}/INDEX.txt"

echo "OK: wrote ${RUN_DIR}"

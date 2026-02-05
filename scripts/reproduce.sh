#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "[reproduce] Running cargo test..."
cargo test --workspace

echo "[reproduce] Running code-based VLS comparison (optional)..."
VLS_PATH="${VLS_PATH:-}"
if [ -z "${VLS_PATH}" ] && [ -d "third_party/vls_src" ]; then
  VLS_PATH="third_party/vls_src"
fi
if [ -n "${VLS_PATH}" ]; then
  echo "[reproduce] Using VLS_PATH=${VLS_PATH}"
  python3 scripts/compare_vls_code.py --vls "${VLS_PATH}"
else
  echo "[reproduce] No VLS snapshot found. Emitting RS-only metrics."
  python3 scripts/compare_vls_code.py
fi

echo "[reproduce] Done. See eval/02_vls_comparison/output/generated/ for code-metrics output." 

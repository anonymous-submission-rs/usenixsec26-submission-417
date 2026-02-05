#!/usr/bin/env python3
"""Compatibility wrapper.

The canonical script lives at:
  eval/02_vls_comparison/scripts/compare_vls_code.py

This wrapper keeps the historical path (`scripts/compare_vls_code.py`) stable.
"""

import os
import runpy
from pathlib import Path

HERE = Path(__file__).resolve().parent
TARGET = (HERE.parent / "eval" / "02_vls_comparison" / "scripts" / "compare_vls_code.py").resolve()
if not TARGET.exists():
    raise SystemExit(f"missing script: {TARGET}")

os.chdir(HERE.parent)
runpy.run_path(str(TARGET), run_name="__main__")

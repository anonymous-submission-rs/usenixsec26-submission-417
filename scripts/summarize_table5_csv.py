#!/usr/bin/env python3
import os, runpy
from pathlib import Path
HERE = Path(__file__).resolve().parent
TARGET = (HERE.parent / 'eval' / '03_nitro' / 'scripts' / 'summarize_table5_csv.py').resolve()
os.chdir(HERE.parent)
runpy.run_path(str(TARGET), run_name='__main__')

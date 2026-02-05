#!/usr/bin/env python3
import json, sys
from pathlib import Path

def load_json(p: Path):
    with p.open("r", encoding="utf-8") as f:
        return json.load(f)

def main():
    base = Path(__file__).resolve().parent
    allowlist = load_json(base / "allowlist.json")
    encl = load_json(base / "describe_enclaves.json")
    pcrs_allow = allowlist["pcrs"]
    meas = encl[0]["Measurements"]
    # note: keys in allowlist are "0","1","2"
    pcrs_encl = {"0": meas["PCR0"], "1": meas["PCR1"], "2": meas["PCR2"]}

    ok = (allowlist["hash_alg"].lower() == "sha384") and (pcrs_allow == pcrs_encl)

    print("hash_alg_allowlist:", allowlist.get("hash_alg"))
    print("hash_alg_enclave  :", meas.get("HashAlgorithm"))
    for k in ["0","1","2"]:
        print(f"PCR{k} match:", pcrs_allow.get(k) == pcrs_encl.get(k))
    print("OVERALL_MATCH:", "YES" if ok else "NO")
    return 0 if ok else 1

if __name__ == "__main__":
    raise SystemExit(main())

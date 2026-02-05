#!/usr/bin/env python3

"""Compute the prototype's Nitro MSI allowlist string from PCR hex values.

The HTTP signer (`rs_httpd`) derives an MSI string as:

  nitro_sha256:SHA256( (pcr_index || pcr_len || pcr_bytes) for PCR0,1,2,8 )

This helper lets you reproduce that MSI string from PCR hex values
printed by `nitro-cli describe-eif` or from an attestation document.
"""

from __future__ import annotations

import argparse
import binascii
import hashlib
import sys


def _decode_hex(name: str, s: str) -> bytes:
    s = s.strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    try:
        return binascii.unhexlify(s)
    except binascii.Error as e:
        raise SystemExit(f"invalid hex for {name}: {e}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcr0", required=True, help="PCR0 hex")
    ap.add_argument("--pcr1", required=True, help="PCR1 hex")
    ap.add_argument("--pcr2", required=True, help="PCR2 hex")
    ap.add_argument("--pcr8", required=False, help="PCR8 hex (signed EIF)")
    args = ap.parse_args()

    pcrs: dict[int, bytes] = {
        0: _decode_hex("pcr0", args.pcr0),
        1: _decode_hex("pcr1", args.pcr1),
        2: _decode_hex("pcr2", args.pcr2),
    }
    if args.pcr8 is not None:
        pcrs[8] = _decode_hex("pcr8", args.pcr8)

    h = hashlib.sha256()
    for idx in (0, 1, 2, 8):
        if idx not in pcrs:
            continue
        b = pcrs[idx]
        h.update(int(idx).to_bytes(4, "big", signed=False))
        h.update(int(len(b)).to_bytes(4, "big", signed=False))
        h.update(b)

    print(f"nitro_sha256:{h.hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

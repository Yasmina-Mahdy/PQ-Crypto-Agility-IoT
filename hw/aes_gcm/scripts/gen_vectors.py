#!/usr/bin/env python3
"""
gen_vectors.py - AES-256-GCM vectors for the HDL testbenches.

Oracle: pyca/cryptography AESGCM (OpenSSL backend), independent of the
project's golden model.  Self-checks against NIST SP 800-38D TC13/TC14 as
recorded in golden/vectors.txt before emitting anything.

Output ($readmemh, one vector per line, 736 bits = 184 hex chars):
    KEY(256) | IV(96) | PT(128) | CT(128) | TAG(128)
A sidecar .txt lists the same vectors with a source column.

Scope: key=256, IV=96, AAD empty, PT=16 B, tag=128 (what the RTL supports).

Usage: python gen_vectors.py <out_dir> [--seed N] [--count N]
"""
import argparse
import os
import random
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# NIST SP 800-38D Test Case 13/14 (AES-256), as in golden/vectors.txt
NIST = [
    ("NIST SP800-38D TC14", "00" * 32, "00" * 12, "00" * 16,
     "cea7403d4d606b6e074ec5d3baf39d18", "d0d1c8a799996bf0265b98b5d48ab919"),
]
NIST_TC13_TAG = "530f8afbc74536b9a963b4f1c4cb738b"

# Deterministic non-zero vectors already used by the legacy TB
FIXED = [
    ("legacy-tb TC-NZ1",
     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
     "00" * 12, "00" * 16),
    ("legacy-tb TC-NZ2",
     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
     "000102030405060708090a0b", "000102030405060708090a0b0c0d0e0f"),
]


def enc(key_hex, iv_hex, pt_hex):
    out = AESGCM(bytes.fromhex(key_hex)).encrypt(
        bytes.fromhex(iv_hex), bytes.fromhex(pt_hex), None)
    return out[:-16].hex(), out[-16:].hex()


def self_check():
    for name, k, iv, pt, ct, tag in NIST:
        got_ct, got_tag = enc(k, iv, pt)
        if (got_ct, got_tag) != (ct, tag):
            sys.exit(f"oracle self-check FAILED on {name}")
    _, tag13 = enc("00" * 32, "00" * 12, "")
    if tag13 != NIST_TC13_TAG:
        sys.exit("oracle self-check FAILED on TC13")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out_dir")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--count", type=int, default=48)
    a = ap.parse_args()

    self_check()
    rng = random.Random(a.seed)
    rows = []
    for name, k, iv, pt, _, _ in NIST:
        rows.append((name, k, iv, pt))
    rows += FIXED
    for i in range(a.count):
        # non-zero keys only: zero-key-only testing hid bugs before
        key = rng.getrandbits(256) | (1 << 255 >> rng.randrange(256))
        rows.append((f"random seed={a.seed} #{i}",
                     f"{key:064x}", f"{rng.getrandbits(96):024x}",
                     f"{rng.getrandbits(128):032x}"))

    os.makedirs(a.out_dir, exist_ok=True)
    with open(os.path.join(a.out_dir, "vectors_enc.hex"), "w") as fh, \
         open(os.path.join(a.out_dir, "vectors_enc.txt"), "w") as ft:
        ft.write(f"# AES-256-GCM, IV=96, AAD empty, PT=16 B, tag=128\n"
                 f"# oracle: pyca/cryptography {__import__('cryptography').__version__}"
                 f" (self-checked vs NIST TC13/TC14)\n\n")
        for idx, (name, k, iv, pt) in enumerate(rows):
            ct, tag = enc(k, iv, pt)
            fh.write(k + iv + pt + ct + tag + "\n")
            ft.write(f"# [{idx}] SOURCE: {name}\nKEY: {k}\nIV : {iv}\n"
                     f"PT : {pt}\nAAD: (empty)\nCT : {ct}\nTAG: {tag}\n\n")
    print(f"wrote {len(rows)} vectors to {a.out_dir} (seed={a.seed})")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
import_kat.py - variable-length AES-256-GCM vectors for the HAL co-simulation.

Sources
  * NIST CAVP gcmtestvectors.zip: gcmEncryptExtIV256.rsp, gcmDecrypt256.rsp
  * Wycheproof testvectors_v1/aes_gcm_test.json
  * random vectors generated with pyca/cryptography (edge lengths around
    the 16-byte block boundary, non-zero keys)

Kept: key 256 bit, IV 96 bit, tag 128 bit; any AAD / message length
(byte aligned). Everything else is counted with the reason it was dropped.
Every kept 'valid' vector is re-computed with pyca/cryptography and must
match, which also checks this parser.

Output, one vector per line (empty field = '-'):
  SOURCE KEY IV AAD PT CT TAG EXPECT       EXPECT = valid | invalid

Usage: import_kat.py <cavp_dir> <wycheproof.json> <out.txt> [--seed N] [--random N]
"""
import argparse
import collections
import json
import os
import random
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def enc(key, iv, aad, pt):
    out = AESGCM(key).encrypt(iv, pt, aad if aad else None)
    return out[:-16], out[-16:]


def parse_rsp(path):
    """Yield (params, record) from a CAVP .rsp file."""
    params, rec = {}, None
    for raw in open(path, encoding="ascii", errors="strict"):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            if rec:
                yield dict(params), rec
                rec = None
            k, v = line[1:-1].split("=")
            params[k.strip()] = int(v)
            continue
        if line == "FAIL":
            rec["FAIL"] = True
            continue
        k, _, v = line.partition("=")
        k, v = k.strip(), v.strip()
        if k == "Count":
            if rec:
                yield dict(params), rec
            rec = {}
        rec[k] = v
    if rec:
        yield dict(params), rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cavp_dir")
    ap.add_argument("wycheproof")
    ap.add_argument("out")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--random", type=int, default=64)
    a = ap.parse_args()

    rows = []
    stats = collections.Counter()

    def keep(src, key, iv, aad, pt, ct, tag, expect):
        if expect == "valid":
            c, t = enc(key, iv, aad, pt)
            if (c, t) != (ct, tag):
                sys.exit(f"oracle disagrees with {src}")
        rows.append((src, key, iv, aad, pt, ct, tag, expect))
        stats[f"kept {src.split(':')[0]} {expect}"] += 1

    # ---------------- CAVP
    for fname, is_dec in (("gcmEncryptExtIV256.rsp", False), ("gcmDecrypt256.rsp", True)):
        tag = "CAVP-dec" if is_dec else "CAVP-enc"
        for p, r in parse_rsp(os.path.join(a.cavp_dir, fname)):
            if p["Keylen"] != 256:
                stats[f"drop {tag}: keylen {p['Keylen']}"] += 1; continue
            if p["IVlen"] != 96:
                stats[f"drop {tag}: IV not 96 bit"] += 1; continue
            if p["Taglen"] != 128:
                stats[f"drop {tag}: tag {p['Taglen']} bit (HAL emits 128)"] += 1; continue
            if p["PTlen"] % 8 or p["AADlen"] % 8:
                stats[f"drop {tag}: not byte aligned"] += 1; continue
            h = lambda k: bytes.fromhex(r.get(k, ""))
            src = f"{tag}:PT{p['PTlen']}/AAD{p['AADlen']}#{r['Count']}"
            keep(src, h("Key"), h("IV"), h("AAD"), h("PT") if not r.get("FAIL") else b"",
                 h("CT"), h("Tag"), "invalid" if r.get("FAIL") else "valid")

    # ---------------- Wycheproof
    wp = json.load(open(a.wycheproof, encoding="utf-8"))
    for g in wp["testGroups"]:
        for t in g["tests"]:
            if g["keySize"] != 256:
                stats[f"drop Wycheproof: keysize {g['keySize']}"] += 1; continue
            if g["ivSize"] != 96:
                stats[f"drop Wycheproof: IV {g['ivSize']} bit"] += 1; continue
            if g["tagSize"] != 128:
                stats[f"drop Wycheproof: tag {g['tagSize']} bit"] += 1; continue
            if t["result"] == "acceptable":
                stats["drop Wycheproof: result=acceptable"] += 1; continue
            h = lambda k: bytes.fromhex(t[k])
            expect = "valid" if t["result"] == "valid" else "invalid"
            keep(f"Wycheproof:tc{t['tcId']}", h("key"), h("iv"), h("aad"),
                 h("msg") if expect == "valid" else b"", h("ct"), h("tag"), expect)

    # ---------------- random (pyca oracle)
    rng = random.Random(a.seed)
    edges = [0, 1, 15, 16, 17, 31, 32, 33, 48, 63, 64, 65]
    for i in range(a.random):
        la = rng.choice(edges + [rng.randrange(0, 100)])
        lp = rng.choice(edges + [rng.randrange(0, 200)])
        key = rng.getrandbits(256).to_bytes(32, "big")
        if key == bytes(32):
            key = b"\x01" + key[1:]
        iv = rng.getrandbits(96).to_bytes(12, "big")
        aad = bytes(rng.getrandbits(8) for _ in range(la))
        pt = bytes(rng.getrandbits(8) for _ in range(lp))
        c, t = enc(key, iv, aad, pt)
        keep(f"random:seed{a.seed}#{i}:AAD{la}/PT{lp}", key, iv, aad, pt, c, t, "valid")

    fx = lambda b: b.hex() if b else "-"
    with open(a.out, "w", newline="\n") as fh:
        for src, key, iv, aad, pt, ct, tag, expect in rows:
            fh.write(" ".join([src, fx(key), fx(iv), fx(aad), fx(pt), fx(ct), fx(tag), expect]) + "\n")

    print(f"wrote {len(rows)} vectors to {a.out}")
    for k in sorted(stats):
        print(f"  {stats[k]:6d}  {k}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Emit reference vectors (python hashlib) for keccak_sw_test:  mode inhex outlen outhex"""
import hashlib, random
random.seed(1)
algs = [hashlib.sha3_224, hashlib.sha3_256, hashlib.sha3_384, hashlib.sha3_512,
        hashlib.shake_128, hashlib.shake_256]
lens = list(range(0, 300)) + [1000, 4096, 5000]
for m, a in enumerate(algs):
    for L in lens:
        msg = bytes(random.getrandbits(8) for _ in range(L))
        h = a(msg)
        out = h.digest() if m < 4 else h.digest(1016)
        print(m, msg.hex() or "-", len(out), out.hex())

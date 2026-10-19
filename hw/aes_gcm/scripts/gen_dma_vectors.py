#!/usr/bin/env python3
"""
gen_dma_vectors.py - pack variable-length vectors for tb_dma.v ($readmemh).

Input : build/vectors_var.txt from import_kat.py (CAVP, Wycheproof, random)
Output: dma_bytes.memh  8-bit words; per vector at its offset:
            KEY(32) | IV(12) pad(4) | AAD pad16 | PT pad16 | CT pad16 | TAG(16)
        dma_desc.memh   32-bit words, 4 per vector:
            offset, aad_len, msg_len, flags (bit0 = valid, i.e. tag must match)
        dma_desc.txt    vector index -> source

Subset: one vector per CAVP length group and kind (enc, dec valid, dec
invalid), every Wycheproof vector, every random vector.
"""
import os
import sys

src, outdir = sys.argv[1], sys.argv[2]
rows, seen = [], set()
for line in open(src):
    f = line.split()
    if len(f) != 8:
        continue
    name = f[0]
    if name.startswith("CAVP"):
        group = (name.split("#")[0], f[7])          # e.g. CAVP-enc:PT128/AAD0, valid
        if group in seen:
            continue
        seen.add(group)
    rows.append(f)

un = lambda h: b"" if h == "-" else bytes.fromhex(h)
pad = lambda b: b + bytes(-len(b) % 16)
image, desc, names = bytearray(), [], []
for name, key, iv, aad, pt, ct, tag, expect in rows:
    off = len(image)
    A, P, C = un(aad), un(pt), un(ct)
    if expect != "valid":
        P = bytes(len(C))          # no PT for invalid vectors: keep the layout fixed
    image += un(key) + un(iv) + bytes(4) + pad(A) + pad(P) + pad(C) + un(tag)
    desc += [off, len(A), len(C), 1 if expect == "valid" else 0]
    names.append(name)

os.makedirs(outdir, exist_ok=True)
with open(os.path.join(outdir, "dma_bytes.memh"), "w", newline="\n") as fh:
    fh.write("\n".join(f"{b:02x}" for b in image) + "\n")
with open(os.path.join(outdir, "dma_desc.memh"), "w", newline="\n") as fh:
    fh.write("\n".join(f"{w:08x}" for w in desc) + "\n")
with open(os.path.join(outdir, "dma_desc.txt"), "w", newline="\n") as fh:
    for i, n in enumerate(names):
        fh.write(f"{i} {n}\n")
print(f"{len(rows)} vectors, {len(image)} bytes "
      f"({sum(1 for r in rows if r[7] == 'valid')} valid, {sum(1 for r in rows if r[7] != 'valid')} invalid)")

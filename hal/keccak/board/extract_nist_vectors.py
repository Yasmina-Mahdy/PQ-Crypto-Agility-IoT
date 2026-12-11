#!/usr/bin/env python3
"""Extract the vector memory embedded in tb_sha3_nist.v into a raw little-endian uint64 file.

    python3 extract_nist_vectors.py ../../../../tb_sha3_nist.v nist_vectors.bin

The testbench stores every NIST CAVP (CAVS 19.0) vector in 'mem[i]=64'h...;' lines.
Word layout is documented at the top of tb_sha3_nist.v and decoded by keccak_nist_test.c.
"""
import re, struct, sys

src, dst = sys.argv[1], sys.argv[2]
pat = re.compile(r"\s*mem\[(\d+)\]=64'h([0-9a-fA-F]+);")
mem = {}
for line in open(src, encoding="utf-8", errors="replace"):
    m = pat.match(line)
    if m:
        mem[int(m.group(1))] = int(m.group(2), 16)
n = max(mem) + 1
missing = [i for i in range(n) if i not in mem]
if missing:
    sys.exit("missing words, first: %s" % missing[:5])
with open(dst, "wb") as f:
    f.write(struct.pack("<%dQ" % n, *(mem[i] for i in range(n))))
print("%d words (%d records, MCT base word %d) -> %s" % (n, mem[0], mem[1], dst))

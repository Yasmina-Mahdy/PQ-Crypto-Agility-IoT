#!/usr/bin/env python3
"""Keccak share of the cycles in each perf report of perf/ (written by perf.sh).

Symbols are attributed to the HAL file that defines them (nm on objects compiled from the same sources), so nothing in the HAL is
guessed from names; only liboqs' own Keccak is recognised by name:
  core      the permutation: liboqs KeccakP1600_Permute* / KeccakF1600*, and the HAL software permutation keccakf (keccak_sw.c)
  helpers   other liboqs Keccak/SHA-3 symbols (name contains keccak/sha3/shake, any case) and every other symbol of hal_keccak.c,
            keccak_sw.c, oqs_sha3_hw.c (callback glue, absorb/squeeze buffering)
  driver    every symbol of keccak_hw.c (the FPGA driver: start, wait/poll, cache maintenance, lock)
  libc      libc.so (memcpy, malloc, getenv ...): not attributable without call graphs; the driver's buffer copies are in here
  kernel    [kernel.kallsyms]
  other     the rest (ML-KEM / ML-DSA arithmetic, sampling, ...)
Output: keccak_share.csv next to this script.
"""
import csv
import glob
import os
import re
import subprocess

R = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(R, "../../.."))
OQS = os.path.expanduser("~/pq-deps/aarch64/liboqs/include")
FILES = {"helpers": ["hal_keccak/hal_keccak.c", "hal_keccak/keccak_sw.c", "hal_keccak/oqs_sha3_hw.c"],
         "driver": ["hal_keccak/keccak_hw.c"]}
SUFFIX = re.compile(r"\.(isra|part|constprop|cold)(\.\d+)?")


def norm(sym):
    return SUFFIX.sub("", sym.split("@")[0])


owner = {}
for cat, fl in FILES.items():
    for f in fl:
        o = "/tmp/classify_%s.o" % os.path.basename(f)
        subprocess.run(["gcc", "-O2", "-c", "-D_FILE_OFFSET_BITS=64", "-I" + REPO + "/hal", "-I" + REPO + "/hal_keccak", "-I" + OQS,
                        os.path.join(REPO, f), "-o", o], check=True, capture_output=True)
        for line in subprocess.run(["nm", "--defined-only", o], capture_output=True, text=True).stdout.splitlines():
            p = line.split()
            if len(p) == 3 and p[1].lower() == "t":
                owner[norm(p[2])] = cat
        os.remove(o)
owner["keccakf"] = "core"

rows = []
for f in sorted(glob.glob(os.path.join(R, "perf", "*.report.txt"))):
    cfg, op = os.path.basename(f)[:-len(".report.txt")].split("__")
    s = dict.fromkeys(["core", "helpers", "driver", "libc", "kernel", "other"], 0.0)
    for line in open(f):
        m = re.match(r"\s*([\d.]+)%\s+(\S+)\s+\[(.)\]\s+(.+?)\s*$", line)
        if not m:
            continue
        pc, dso, kind, sym = float(m.group(1)), m.group(2), m.group(3), m.group(4)
        base = norm(sym)
        if kind == "k":
            c = "kernel"
        elif re.match(r"KeccakP1600_Permute|KeccakF1600", base):
            c = "core"
        elif base in owner:
            c = owner[base]
        elif dso.startswith("libc"):
            c = "libc"
        elif re.search(r"keccak|sha3|shake", base, re.I):
            c = "helpers"
        else:
            c = "other"
        s[c] += pc
    rows.append(dict(config=cfg, op=op, **{k: round(v, 2) for k, v in s.items()},
                     keccak_core_plus_helpers=round(s["core"] + s["helpers"], 2),
                     keccak_incl_driver=round(s["core"] + s["helpers"] + s["driver"], 2)))

with open(os.path.join(R, "keccak_share.csv"), "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=list(rows[0]))
    w.writeheader()
    w.writerows(rows)
print(",".join(rows[0]))
for r in rows:
    print(",".join(str(v) for v in r.values()))

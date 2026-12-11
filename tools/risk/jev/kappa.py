#!/usr/bin/env python3
"""Cohen's kappa between labeller_a and labeller_b in a filled S3 file (or any CSV with those two columns).
  python3 kappa.py sets/s3_filled.csv
"""
import csv
import sys
from collections import Counter


def kappa(a, b):
    n = len(a)
    if n == 0:
        raise ValueError("no rows")
    po = sum(x == y for x, y in zip(a, b)) / n
    ca, cb = Counter(a), Counter(b)
    pe = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / (n * n)
    return 1.0 if pe == 1 else (po - pe) / (1 - pe), po, n


if __name__ == "__main__":
    rows = [r for r in csv.DictReader(open(sys.argv[1], encoding="utf-8")) if r.get("labeller_a") and r.get("labeller_b")]
    k, po, n = kappa([r["labeller_a"] for r in rows], [r["labeller_b"] for r in rows])
    print(f"rows={n} observed agreement={po:.3f} kappa={k:.3f}")

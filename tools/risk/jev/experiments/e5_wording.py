#!/usr/bin/env python3
"""E5: Does wording change JEV's answer? Candidates 1 and 1b on S5 (S1 rows with renamed type, abbreviated / Spanish / French / reordered / camelCase
field names, changed department). Metric: decision flips per perturbation, against the same candidate's decision on the original row."""
import argparse
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import evallib as L
import rv2_eval as ev


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    L.add_common_args(ap)
    a = ap.parse_args()
    prov = L.make_provider(a)
    pol = ev.load_policy(L.POLICY)
    base = {}
    for r in L.key_rows():
        ans = prov.get(r["device"], r["data_type"], r["fields"], r["department"])
        base[r["stream_type"]] = {"1": L.cand_1(ans), "1b": L.cand_1b(ans, r["data_class"], pol)[0], "dc": r["data_class"], "key": r["key"]}
    rows = []
    for v in L.read_csv(L.SETS / "s5_perturbed.csv"):
        b = base[v["orig_type"]]
        ans = prov.get(v["device"], v["data_type"], v["fields"], v["department"])
        m = {"1": L.cand_1(ans), "1b": L.cand_1b(ans, b["dc"], pol)[0]}
        for c in ("1", "1b"):
            rows.append({"orig_type": v["orig_type"], "variant": v["variant"], "candidate": c, "original_mode": b[c], "perturbed_mode": m[c], "flipped": m[c] != b[c],
                         "flip_to_classical": b[c] == "PQ" and m[c] == "Classical", "key": b["key"]})
    cnt = defaultdict(lambda: [0, 0, 0])
    for r in rows:
        k = (r["candidate"], r["variant"])
        cnt[k][0] += 1
        cnt[k][1] += r["flipped"]
        cnt[k][2] += r["flip_to_classical"]
    summ = [{"candidate": c, "variant": v, "rows": n, "flips": L.fmt_ci(f, n), "flips_to_classical": fc} for (c, v), (n, f, fc) in sorted(cnt.items())]
    mt = L.meta(prov, extra={"experiment": "E5", "set": "S5"})
    L.save(prov, "E5_flips", rows, mt)
    L.save(prov, "E5_summary", summ, mt)
    for s in summ:
        print(s)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""E1: How accurate on known types? Candidates 1, 1b, 2 on S1 (the 32 catalogue types). Main metric: false-Classical, false-PQ.

  python3 experiments/e1_known.py --source mock          # pipeline test only (results_mock/)
  python3 experiments/e1_known.py --source live          # real run on the thesis PC, after freeze_hashes.py
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import evallib as L
import rv2_eval as ev


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    L.add_common_args(ap)
    a = ap.parse_args()
    prov = L.make_provider(a)
    pol, reg = ev.load_policy(L.POLICY), {e["stream_type"]: e for e in ev.load_registry(L.REG_V0)["entries"]}
    rows, modes = [], {"1": [], "1b": [], "2": []}
    for r in L.key_rows():
        ans = prov.get(r["device"], r["data_type"], r["fields"], r["department"])
        m = {"1": L.cand_1(ans), "1b": L.cand_1b(ans, r["data_class"], pol)[0], "2": L.cand_2(r["stream_type"], reg, pol, "refuse")}
        for c, mode in m.items():
            modes[c].append((r["key"], mode))
            rows.append({"stream_type": r["stream_type"], "key": r["key"], "candidate": c, "mode": mode, "jev_answer_missing": ans is None,
                         "correct": "" if r["key"] == "Unsure" else mode == r["key"]})
    summ = []
    n_pq = sum(k == "PQ" for k, _ in modes["2"])
    n_cl = sum(k == "Classical" for k, _ in modes["2"])
    for c in modes:
        s = L.score(modes[c])
        summ.append({"candidate": c, "n": s["n"], "hard": s["n_hard"], "unsure": s["unsure"], "correct": L.fmt_ci(s["correct"], s["n_hard"]),
                     "false_classical": L.fmt_ci(s["false_classical"], n_pq), "false_pq": L.fmt_ci(s["false_pq"], n_cl), "pq_share": f"{s['pq']}/{s['n']}",
                     "fc_upper_if_zero": f"{L.rule_of_three(n_pq):.3f}" if s["false_classical"] == 0 else ""})
    pairs = []
    for x, y in (("1b", "2"), ("1", "2"), ("1", "1b")):
        b = sum(1 for (k, mx), (_, my) in zip(modes[x], modes[y]) if k != "Unsure" and mx == k and my != k)
        cc = sum(1 for (k, mx), (_, my) in zip(modes[x], modes[y]) if k != "Unsure" and mx != k and my == k)
        pairs.append({"pair": f"{x} vs {y}", "only_first_right": b, "only_second_right": cc, "mcnemar_exact_p": f"{L.mcnemar_exact(b, cc):.4f}"})
    mt = L.meta(prov, extra={"experiment": "E1", "set": "S1"})
    L.save(prov, "E1_results", rows, mt, {"summary": summ, "mcnemar": pairs})
    L.save(prov, "E1_summary", summ, mt)
    L.save(prov, "E1_mcnemar", pairs, mt)
    for s in summ:
        print(s)
    for p in pairs:
        print(p)


if __name__ == "__main__":
    main()

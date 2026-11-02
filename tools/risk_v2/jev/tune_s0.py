#!/usr/bin/env python3
"""Tune the JEV thresholds and the mapping on S0 ONLY (data/s0_labels.csv, the 49 rows). Nothing else may be used for tuning.

  python3 tune_s0.py --source live                 # needs the Open-Jev server; asks the 49 rows once and caches the raw answers
  python3 tune_s0.py --source cache --answers answers.json
  python3 tune_s0.py --source mock                 # pipeline smoke test only; the numbers mean nothing

For each (pq_prob, noul_hi) it reports, for candidate 1 (JEV rules, Z=15 margin 5) and candidate 1b (mapping then rho), the false-Classical and false-PQ counts
against S0's correct_mode. Pick thresholds, edit decision.py / mapping.py by hand if needed, then run freeze_hashes.py. This script never edits anything.
"""
import argparse
import itertools
import sys

import evallib as L
import rv2_eval as ev
from decision import Cfg


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source", choices=("mock", "live", "cache"), default="mock")
    ap.add_argument("--answers")
    a = ap.parse_args()
    prov = L.Provider(a.source, answers_file=a.answers)     # tuning on S0 is allowed before the freeze
    if a.source == "mock":
        print("** MOCK: keyword fake, not Jev. Numbers below are a pipeline check only. **")
    pol = ev.load_policy(L.POLICY)
    rows = L.read_csv(L.DATA / "s0_labels.csv")
    answers = [prov.get(r["device"], r["data_type"], r["fields"], r["department"]) for r in rows]
    # S0 rows carry no data_class; the declared class is inferred from the data type name only for the aggregation part (waveform/stream/telemetry -> recurring).
    def dclass(r):
        t = r["data_type"]
        return "telemetry" if any(k in t for k in ("stream", "waveform", "telemetry", "ping", "reading", "log")) else "event"
    print(f"{'pq_prob':>7} {'noul_hi':>7} | cand 1: FC FP | cand 1b: FC FP")
    for pp, nh in itertools.product((0.3, 0.4, 0.5, 0.6), (0.5, 0.7, 0.85)):
        cfg = Cfg(pq_prob=pp, noul_hi=nh)
        m1 = [(r["correct_mode"], L.cand_1(x, cfg)) for r, x in zip(rows, answers)]
        m1b = [(r["correct_mode"], L.cand_1b(x, dclass(r), pol, cfg)[0]) for r, x in zip(rows, answers)]
        s1, s2 = L.score(m1), L.score(m1b)
        print(f"{pp:>7} {nh:>7} | {s1['false_classical']:>9} {s1['false_pq']:>3} | {s2['false_classical']:>10} {s2['false_pq']:>3}")
    print(f"failed JEV calls: {prov.failures}")


if __name__ == "__main__":
    sys.exit(main())

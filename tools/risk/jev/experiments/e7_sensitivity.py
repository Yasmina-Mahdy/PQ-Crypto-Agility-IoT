#!/usr/bin/env python3
"""E7: How sensitive to policy? Candidates 1, 1b, 2 on S1 under: the 3 arrival-curve readings (optimistic = shipped, midpoint, pessimistic),
Z from 10 to 30 (candidate 1, margin 5), y = 0, 2, 5 (1b and 2). Reports decisions and the types that flip against the shipped policy.
The policy file itself is never edited: variants are built in memory from the lognormal parameters stored in its _arrival_model block."""
import argparse
import copy
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import evallib as L
import rv2_eval as ev
from decision import Cfg

READINGS = {"optimistic": (2.3211, 0.7379), "midpoint": (2.5148, 0.7257), "pessimistic": (2.6913, 0.667)}
OFFSET = 1.0   # survey offset d, assumed 1.0 year (policy _arrival_model)


def lognormal_cdf(t, mu, sigma):
    return 0.0 if t <= 0 else 0.5 * (1 + math.erf((math.log(t) - mu) / (sigma * math.sqrt(2))))


def policy_with_reading(pol, name):
    mu, sigma = READINGS[name]
    p = copy.deepcopy(pol)
    f0 = lognormal_cdf(OFFSET, mu, sigma)
    p["arrival_curve"] = [[s, 0.0 if s == 0 else (lognormal_cdf(s + OFFSET, mu, sigma) - f0) / (1 - f0)] for s, _ in pol["arrival_curve"]]
    p["policy_version"] = f"{pol['policy_version']}+{name}"
    p["_curve_t"] = [float(t) for t, _ in p["arrival_curve"]]
    p["_curve_f"] = [float(f) for _, f in p["arrival_curve"]]
    return p


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    L.add_common_args(ap)
    a = ap.parse_args()
    prov = L.make_provider(a)
    base = ev.load_policy(L.POLICY)
    reg = {e["stream_type"]: e for e in ev.load_registry(L.REG_V0)["entries"]}
    kr = L.key_rows()
    answers = {r["stream_type"]: prov.get(r["device"], r["data_type"], r["fields"], r["department"]) for r in kr}
    # sanity: the rebuilt optimistic reading must reproduce the shipped knots
    chk = policy_with_reading(base, "optimistic")
    worst = max(abs(x[1] - y[1]) for x, y in zip(chk["arrival_curve"], base["arrival_curve"]))
    settings = [("curve", n, None, None) for n in READINGS] + [("z", f"Z={z}", z, None) for z in (10, 15, 20, 25, 30)] + [("y", f"y={y}", None, y) for y in (0, 2, 5)]
    rows, summ, ref = [], [], {}
    for kind, label, z, y in settings:
        pol = policy_with_reading(base, label) if kind == "curve" else copy.deepcopy(base)
        if kind == "y":
            pol["y_years"] = y
        cfg = Cfg(z=z) if z else Cfg()
        res = {"1": [], "1b": [], "2": []}
        for r in kr:
            ans = answers[r["stream_type"]]
            m = {"1": L.cand_1(ans, cfg), "1b": L.cand_1b(ans, r["data_class"], pol, cfg)[0], "2": L.cand_2(r["stream_type"], reg, pol, "refuse")}
            for c in m:
                res[c].append((r["key"], m[c]))
                ref.setdefault((c, r["stream_type"]), m[c]) if (kind, label) == ("curve", "optimistic") else None
                rows.append({"setting_kind": kind, "setting": label, "candidate": c, "stream_type": r["stream_type"], "key": r["key"], "mode": m[c],
                             "flips_vs_shipped": ref.get((c, r["stream_type"]), m[c]) != m[c]})
        for c in res:
            s = L.score(res[c])
            summ.append({"setting_kind": kind, "setting": label, "candidate": c, "pq": s["pq"], "false_classical": s["false_classical"], "false_pq": s["false_pq"],
                         "flipped_types": ";".join(sorted(r["stream_type"] for r in rows if r["setting"] == label and r["candidate"] == c and r["flips_vs_shipped"]))})
    mt = L.meta(prov, extra={"experiment": "E7", "set": "S1", "optimistic_rebuild_max_knot_error": round(worst, 5)})
    L.save(prov, "E7_decisions", rows, mt)
    L.save(prov, "E7_summary", summ, mt)
    print(f"optimistic reading rebuilt from mu/sigma: max knot error vs shipped curve = {worst:.5f}")
    for s in summ:
        if s["candidate"] in ("2", "1b"):
            print(s)


if __name__ == "__main__":
    main()

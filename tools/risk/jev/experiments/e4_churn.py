#!/usr/bin/env python3
"""E4: What happens as churn grows? Candidates 2-refuse, 2-PQ, 3 H-trust, 3 H-strict and 1 on S2 (20 seeded draws x 10/25/50% of types
removed from registry_v0) and on S3 (all types unknown to the registry) when sets/s3_filled.csv exists.
Metrics per draw: false-Classical, false-PQ, refusals, PQ share, approvals (H-strict: JEV-Classical entries a person must confirm).
Aggregates: mean and spread (min..max) over the 20 draws per churn level."""
import argparse
import json
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import evallib as L
import rv2_eval as ev

CANDS = ("2-refuse", "2-PQ", "3-H-trust", "3-H-strict", "1")


def run_set(rows, reg, pol, prov):
    out = {c: [] for c in CANDS}
    appr = 0
    for r in rows:
        ans = prov.get(r["device"], r["data_type"], r["fields"], r["department"])
        out["2-refuse"].append((r["key"], L.cand_2(r["stream_type"], reg, pol, "refuse")))
        out["2-PQ"].append((r["key"], L.cand_2(r["stream_type"], reg, pol, "pq")))
        m, _ = L.cand_3(r, reg, pol, prov, strict=False)
        out["3-H-trust"].append((r["key"], m))
        m, ap = L.cand_3(r, reg, pol, prov, strict=True)
        out["3-H-strict"].append((r["key"], m))
        appr += ap
        out["1"].append((r["key"], L.cand_1(ans)))
    return out, appr


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    L.add_common_args(ap)
    a = ap.parse_args()
    prov = L.make_provider(a)
    pol = ev.load_policy(L.POLICY)
    full = {e["stream_type"]: e for e in ev.load_registry(L.REG_V0)["entries"]}
    rows = L.key_rows()
    draws = json.load(open(L.SETS / "s2_draws.json"))["draws"]
    per_draw = []
    for d in draws:
        reg = {t: e for t, e in full.items() if t not in set(d["removed"])}
        res, appr = run_set(rows, reg, pol, prov)
        for c in CANDS:
            s = L.score(res[c])
            per_draw.append({"set": "S2", "churn_pct": d["churn_pct"], "draw": d["draw"], "candidate": c, "n_removed": d["n_removed"], "false_classical": s["false_classical"],
                             "false_pq": s["false_pq"], "refused": s["refused"], "pq_share": round(s["pq"] / s["n"], 4), "unsure": s["unsure"],
                             "approvals": appr if c == "3-H-strict" else 0, "seed": d["seed"]})
    summ = []
    for pct in sorted({d["churn_pct"] for d in draws}):
        for c in CANDS:
            sel = [r for r in per_draw if r["churn_pct"] == pct and r["candidate"] == c]
            row = {"set": "S2", "churn_pct": pct, "candidate": c, "draws": len(sel)}
            for f in ("false_classical", "false_pq", "refused", "pq_share", "approvals"):
                v = [r[f] for r in sel]
                row[f + "_mean"] = round(statistics.mean(v), 3)
                row[f + "_min_max"] = f"{min(v)}..{max(v)}"
            summ.append(row)
    s3 = L.SETS / "s3_filled.csv"
    if s3.exists():
        s3rows = [{"stream_type": r["id"], "device": r["device"], "data_type": r["data_type"], "fields": r["fields"], "department": r["department"],
                   "data_class": r["data_class"], "key": r["labeller_a"] if r["labeller_a"] == r["labeller_b"] else "Unsure"} for r in L.read_csv(s3)]
        res, appr = run_set(s3rows, {}, pol, prov)
        for c in CANDS:
            s = L.score(res[c])
            summ.append({"set": "S3", "churn_pct": 100, "candidate": c, "draws": 1, "false_classical_mean": s["false_classical"], "false_pq_mean": s["false_pq"],
                         "refused_mean": s["refused"], "pq_share_mean": round(s["pq"] / s["n"], 4), "approvals_mean": appr if c == "3-H-strict" else 0})
    mt = L.meta(prov, seed="s2-<churn>-<draw> (see sets/s2_draws.json)", extra={"experiment": "E4", "sets": "S2" + (",S3" if s3.exists() else "")})
    L.save(prov, "E4_draws", per_draw, mt)
    L.save(prov, "E4_summary", summ, mt)
    for s in summ[:6]:
        print(s)


if __name__ == "__main__":
    main()

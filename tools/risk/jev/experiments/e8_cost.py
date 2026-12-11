#!/usr/bin/env python3
"""E8: What does it cost? PQ share per candidate on S1 and S2 (25% churn mean), delay at stream open, enrolment time per type.
PQ share is compared with the share the answer key itself requires. Delay at stream open: a registry hit is a table lookup plus rho; the Python
port timing below is NOT a gateway measurement (the C engine's measured figures are in PHASE_6.md). Enrolment time per type is the JEV call
latency and exists only for --source live (cache hits are not timed)."""
import argparse
import json
import statistics
import sys
import time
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
    kr = L.key_rows()
    n = len(kr)
    rows = [{"metric": "pq_share_required_by_key", "candidate": "key", "value": round(sum(r["key"] == "PQ" for r in kr) / n, 4), "n": n}]
    cand = {"1": [], "1b": [], "2": [], "3-H-trust": []}
    for r in kr:
        ans = prov.get(r["device"], r["data_type"], r["fields"], r["department"])
        cand["1"].append(L.cand_1(ans))
        cand["1b"].append(L.cand_1b(ans, r["data_class"], pol)[0])
        cand["2"].append(L.cand_2(r["stream_type"], reg, pol, "refuse"))
        cand["3-H-trust"].append(L.cand_3(r, reg, pol, prov, False)[0])
    for c, v in cand.items():
        rows.append({"metric": "pq_share_S1", "candidate": c, "value": round(sum(m == "PQ" for m in v) / n, 4), "n": n})
    draws = [d for d in json.load(open(L.SETS / "s2_draws.json"))["draws"] if d["churn_pct"] == 25]
    shares = {"2-refuse": [], "2-PQ": [], "3-H-trust": []}
    for d in draws:
        sub = {t: e for t, e in reg.items() if t not in set(d["removed"])}
        shares["2-refuse"].append(sum(L.cand_2(r["stream_type"], sub, pol, "refuse") == "PQ" for r in kr) / n)
        shares["2-PQ"].append(sum(L.cand_2(r["stream_type"], sub, pol, "pq") == "PQ" for r in kr) / n)
        shares["3-H-trust"].append(sum(L.cand_3(r, sub, pol, prov, False)[0] == "PQ" for r in kr) / n)
    for c, v in shares.items():
        rows.append({"metric": "pq_share_S2_25pct_mean", "candidate": c, "value": round(statistics.mean(v), 4), "n": len(v)})
    t0 = time.perf_counter()
    for _ in range(2000):
        for r in kr:
            e = reg[r["stream_type"]]
            ev.evaluate(pol, e["horizon"], e["reversibility"], e["aggregation"])
    us = (time.perf_counter() - t0) / (2000 * n) * 1e6
    rows.append({"metric": "registry_hit_decision_us_python_port_not_gateway", "candidate": "2/3", "value": round(us, 2), "n": 2000 * n})
    if prov.latencies:
        rows.append({"metric": "enrolment_jev_ms_mean", "candidate": "1/1b/3", "value": round(statistics.mean(prov.latencies), 1), "n": len(prov.latencies)})
        rows.append({"metric": "enrolment_jev_ms_max", "candidate": "1/1b/3", "value": round(max(prov.latencies), 1), "n": len(prov.latencies)})
    else:
        rows.append({"metric": "enrolment_jev_ms_mean", "candidate": "1/1b/3", "value": "n/a (no timed live calls: mock or cached)", "n": 0})
    mt = L.meta(prov, extra={"experiment": "E8", "sets": "S1,S2"})
    L.save(prov, "E8_cost", rows, mt)
    for r in rows:
        print(r)


if __name__ == "__main__":
    main()

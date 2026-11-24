#!/usr/bin/env python3
"""Summarise latency.csv (latency.sh): per (config, op) over the 5 runs:
median_us = median of the 5 run medians; p10_us / p90_us = median of the 5 run p10 / p90 (within-run spread);
run_min_us..run_max_us = smallest / largest run median (between-run spread); calls per op from the last run (identical in every run).
Output: latency_summary.csv"""
import csv
import os
import statistics as st

R = os.path.dirname(os.path.abspath(__file__))
groups = {}
for row in csv.reader(open(os.path.join(R, "latency.csv"))):
    if row[0] == "config":
        continue
    cfg, build, run = row[0], row[1], row[2]
    kv = {}
    for f in row[3:]:
        if "=" in f:
            k, v = f.split("=", 1)
            kv[k] = v
    op = row[4]
    groups.setdefault((cfg, build, op), []).append(kv)
out = []
for (cfg, build, op), runs in groups.items():
    med = [float(r["median_us"]) for r in runs]
    out.append(dict(config=cfg, build=build, op=op, n_per_run=runs[0]["n"], runs=len(runs),
                    median_us=round(st.median(med), 1), p10_us=round(st.median(float(r["p10_us"]) for r in runs), 1),
                    p90_us=round(st.median(float(r["p90_us"]) for r in runs), 1), run_min_us=round(min(med), 1), run_max_us=round(max(med), 1),
                    hw_calls_per_op=runs[-1].get("hw_calls_per_op", ""), sw_calls_per_op=runs[-1].get("sw_calls_per_op", ""),
                    hw_bytes_per_op=runs[-1].get("hw_bytes_per_op", ""), hw_fail=sum(int(r.get("hw_fail", 0)) for r in runs),
                    checks="pass" if all(r.get("final_check") == "pass" and r.get("failed_calls") == "0" for r in runs) else "FAIL"))
with open(os.path.join(R, "latency_summary.csv"), "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=list(out[0]))
    w.writeheader()
    w.writerows(out)
print(",".join(out[0]))
for r in out:
    print(",".join(str(v) for v in r.values()))

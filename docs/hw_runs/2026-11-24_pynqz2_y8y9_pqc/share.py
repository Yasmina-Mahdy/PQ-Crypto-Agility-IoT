#!/usr/bin/env python3
"""Keccak share from timed_share.csv (perf_pq_timed): share = corrected Keccak time per op / (op latency - timer overhead of the same calls). Median over the runs."""
import csv, os, statistics as st
R = os.path.dirname(os.path.abspath(__file__))
g = {}
for row in csv.reader(open(os.path.join(R, "timed_share.csv"))):
    if row[0] == "config": continue
    kv = dict(f.split("=", 1) for f in row[3:] if "=" in f)
    g.setdefault((row[0], row[4]), []).append(kv)
out = [["config", "op", "runs", "calls_per_op", "timer_pair_overhead_ns", "op_latency_timed_us", "keccak_us_raw", "keccak_us_corrected", "share_pct_corrected", "share_pct_raw"]]
for (c, op), L in sorted(g.items()):
    f = lambda k: st.median(float(x[k]) for x in L)
    ovh, calls, med = f("timer_pair_overhead_ns"), f("keccak_timed_calls_per_op"), f("median_us")
    raw, cor = f("keccak_time_raw_us_per_op"), f("keccak_time_corrected_us_per_op")
    out.append([c, op, len(L), round(calls, 1), round(ovh), round(med, 1), round(raw, 1), round(cor, 1), round(100 * cor / (med - calls * ovh / 1e3), 1), round(100 * raw / med, 1)])
with open(os.path.join(R, "keccak_share.csv"), "w", newline="") as fh: csv.writer(fh).writerows(out)
for r in out: print(",".join(map(str, r)))

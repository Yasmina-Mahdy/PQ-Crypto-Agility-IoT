#!/usr/bin/env python3
"""Combine X4 (enrolment latency) with X5 (arrival rate) into the amortised delay per stream open (figure F4).

    python3 tools/amortised_delay.py --latency results/X4/latency.csv --scenarios results/X5/scenarios/summary.csv \
        [--open-times results/X4/open_times.csv] --out results/X5/amortised.csv

latency.csv     run_id,host,cache,stage,ms        one row per stage per run; cache must be "off" for the rows used.
                The enrolment time of a run is the sum of its stages (or the row with stage == "total" if present).
open_times.csv  kind,host,ms                      kind in {known, escalating, unknown}: OPEN -> ACCEPT times (optional)
summary.csv     from gen_fleet_scenario.py

Added delay per open = share_unknown x t_enrol. Reported with a bootstrap 95% CI over the latency runs.
"""
import argparse, collections, csv, random, statistics


def pct(xs, q):
    xs = sorted(xs)
    if not xs:
        return float("nan")
    k = (len(xs) - 1) * q
    f, c = int(k), min(int(k) + 1, len(xs) - 1)
    return xs[f] + (xs[c] - xs[f]) * (k - f)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--latency", required=True); ap.add_argument("--scenarios", required=True)
    ap.add_argument("--open-times"); ap.add_argument("--out", required=True)
    ap.add_argument("--reps", type=int, default=5000); ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args()
    runs = collections.defaultdict(lambda: collections.defaultdict(float))
    totals = {}
    for r in csv.DictReader(open(a.latency, newline="")):
        if r["cache"].strip().lower() != "off":
            continue
        key = (r["host"], r["run_id"])
        if r["stage"] == "total":
            totals[key] = float(r["ms"])
        else:
            runs[key][r["stage"]] += float(r["ms"])
    per_host = collections.defaultdict(list)
    for key in set(runs) | set(totals):
        per_host[key[0]].append(totals.get(key, sum(runs[key].values())))
    known = collections.defaultdict(list)
    if a.open_times:
        for r in csv.DictReader(open(a.open_times, newline="")):
            known[(r["host"], r["kind"])].append(float(r["ms"]))
    rng = random.Random(a.seed)
    out = []
    for s in csv.DictReader(open(a.scenarios, newline="")):
        share = float(s["share_unknown"])
        for host, xs in sorted(per_host.items()):
            boots = sorted(share * statistics.mean(rng.choices(xs, k=len(xs))) for _ in range(a.reps))
            base = statistics.mean(known[(host, "known")]) if known[(host, "known")] else None
            add = share * statistics.mean(xs)
            out.append({"host": host, "churn_per_1000": s["churn_per_1000"], "share_unknown": share,
                        "n_latency_runs": len(xs), "t_enrol_p50_ms": round(pct(xs, .5), 1), "t_enrol_p95_ms": round(pct(xs, .95), 1),
                        "added_ms_per_open": round(add, 3), "ci_lo": round(boots[int(.025 * len(boots))], 3),
                        "ci_hi": round(boots[int(.975 * len(boots))], 3),
                        "known_open_mean_ms": round(base, 3) if base else "",
                        "added_pct_of_known_open": round(100 * add / base, 3) if base else ""})
    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0].keys())); w.writeheader(); w.writerows(out)
    for r in out:
        print(r)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Score systems' decisions against gold modes (X2, X3, X7, appendix model swaps).

Input CSVs (schemas also in EXPERIMENTS.md):
  gold.csv       type_id,name,category,gold_horizon,gold_reversibility,gold_aggregation,gold_mode,contested[,weight]
                 gold_mode in {classical,pq}, computed by the repo's oracle from the gold cell under the FROZEN policy.
                 contested in {0,1}. weight (optional) = records/s or bytes/s, for exposure weighting.
  decisions.csv  set,type_id,system,run,pred_horizon,pred_reversibility,pred_aggregation,pred_mode,abstained,latency_ms
                 one row per system x type x run. pred_* labels may be empty for systems that only emit a mode (J, M, B0, B1).

Scoring rule for repeated runs: the WORST run counts (a PQ-gold type is an error if any run said classical;
a classical-gold type counts as overuse if any run said pq). Contested types are scored in their own subset.

Outputs in --out DIR: scores.csv, pairwise.csv (McNemar vs --ref, Holm-adjusted), errors.csv, summary.md
"""
import argparse, collections, csv, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from stats_lib import wilson, clopper_pearson_upper, mcnemar_exact, holm


def read(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def worst_mode(modes, gold):
    modes = {m.strip().lower() for m in modes}
    if gold == "pq":
        return "classical" if "classical" in modes else "pq"
    return "pq" if "pq" in modes else "classical"


def score(gold, dec, systems, subset_name, keep):
    rows = []
    for s in systems:
        ids = [t for t in gold if keep(gold[t]) and (s, t) in dec]
        if not ids:
            continue
        n_pq = [t for t in ids if gold[t]["gold_mode"] == "pq"]
        n_cl = [t for t in ids if gold[t]["gold_mode"] == "classical"]
        fc = [t for t in n_pq if dec[(s, t)]["mode"] == "classical"]
        ov = [t for t in n_cl if dec[(s, t)]["mode"] == "pq"]
        lab = [t for t in ids if dec[(s, t)]["labels"]]
        exact = [t for t in lab if dec[(s, t)]["labels"] == gold[t]["cell"]]
        flips = [t for t in lab if dec[(s, t)]["labels"] != gold[t]["cell"] and dec[(s, t)]["mode"] != gold[t]["gold_mode"]]
        w_pq = sum(gold[t]["weight"] for t in n_pq)
        w_fc = sum(gold[t]["weight"] for t in fc)
        ab = [t for t in ids if dec[(s, t)]["abstained"]]
        lo, hi = wilson(len(fc), len(n_pq))
        lo2, hi2 = wilson(len(ov), len(n_cl))
        rows.append({
            "subset": subset_name, "system": s, "n_types": len(ids),
            "n_pq_gold": len(n_pq), "false_classical": len(fc),
            "fc_rate": round(len(fc) / len(n_pq), 4) if n_pq else "",
            "fc_wilson_lo": round(lo, 4) if n_pq else "", "fc_wilson_hi": round(hi, 4) if n_pq else "",
            "fc_upper95_one_sided": round(clopper_pearson_upper(len(fc), len(n_pq)), 4) if n_pq else "",
            "n_classical_gold": len(n_cl), "pq_overuse": len(ov),
            "overuse_rate": round(len(ov) / len(n_cl), 4) if n_cl else "",
            "ov_wilson_lo": round(lo2, 4) if n_cl else "", "ov_wilson_hi": round(hi2, 4) if n_cl else "",
            "label_exact_rate": round(len(exact) / len(lab), 4) if lab else "",
            "mode_flipping_label_errors": len(flips) if lab else "",
            "abstain_rate": round(len(ab) / len(ids), 4),
            "exposure_weighted_fc": round(w_fc / w_pq, 6) if w_pq else "",
        })
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--gold", required=True)
    ap.add_argument("--decisions", required=True, nargs="+")
    ap.add_argument("--ref", default="H", help="system the others are compared with (McNemar)")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    gold = {}
    for r in read(a.gold):
        gm = r["gold_mode"].strip().lower()
        if gm not in ("pq", "classical"):
            sys.exit(f"gold_mode must be pq or classical (type {r['type_id']}): got {gm!r}")
        gold[r["type_id"]] = {**r, "gold_mode": gm, "contested": r.get("contested", "0").strip() in ("1", "true", "yes"),
                              "cell": (r["gold_horizon"], r["gold_reversibility"], r["gold_aggregation"]),
                              "weight": float(r.get("weight") or 0) or 1.0}
    raw = collections.defaultdict(list)
    for path in a.decisions:
        for r in read(path):
            if r["type_id"] not in gold:
                sys.exit(f"decision for unknown type_id {r['type_id']} in {path}")
            raw[(r["system"], r["type_id"])].append(r)
    systems = sorted({s for s, _ in raw}, key=lambda s: (s != a.ref, s))
    dec = {}
    for (s, t), rs in raw.items():
        g = gold[t]["gold_mode"]
        labs = {(r["pred_horizon"], r["pred_reversibility"], r["pred_aggregation"]) for r in rs if r.get("pred_horizon")}
        # worst label = any run whose cell differs from gold counts as a label error
        cell = gold[t]["cell"] if labs == {gold[t]["cell"]} else (sorted(labs - {gold[t]["cell"]})[0] if labs else None)
        dec[(s, t)] = {"mode": worst_mode([r["pred_mode"] for r in rs], g), "labels": cell, "runs": len(rs),
                       "abstained": any(r.get("abstained", "0").strip() in ("1", "true", "yes") for r in rs)}

    cats = sorted({g["category"] for g in gold.values()})
    out = score(gold, dec, systems, "all-uncontested", lambda g: not g["contested"])
    out += score(gold, dec, systems, "contested", lambda g: g["contested"])
    for c in cats:
        out += score(gold, dec, systems, f"cat:{c}", lambda g, c=c: g["category"] == c and not g["contested"])
    with open(os.path.join(a.out, "scores.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0].keys()))
        w.writeheader(); w.writerows(out)

    # paired comparison vs ref on mode correctness, uncontested types both systems decided
    pair = []
    for s in systems:
        if s == a.ref:
            continue
        ids = [t for t in gold if not gold[t]["contested"] and (s, t) in dec and (a.ref, t) in dec]
        ok = lambda sys_, t: dec[(sys_, t)]["mode"] == gold[t]["gold_mode"]
        b = sum(1 for t in ids if not ok(a.ref, t) and ok(s, t))
        c = sum(1 for t in ids if ok(a.ref, t) and not ok(s, t))
        pair.append({"ref": a.ref, "system": s, "n_paired": len(ids), "ref_wrong_sys_right": b,
                     "ref_right_sys_wrong": c, "discordant": b + c, "mcnemar_p": round(mcnemar_exact(b, c), 5)})
    if pair:
        for r, p in zip(pair, holm([r["mcnemar_p"] for r in pair])):
            r["holm_p"] = round(p, 5)
        with open(os.path.join(a.out, "pairwise.csv"), "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(pair[0].keys()))
            w.writeheader(); w.writerows(pair)

    with open(os.path.join(a.out, "errors.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["system", "type_id", "name", "category", "contested", "gold_cell", "gold_mode", "pred_cell", "pred_mode", "kind"])
        for (s, t), d in sorted(dec.items()):
            g = gold[t]
            if d["mode"] != g["gold_mode"] or (d["labels"] and d["labels"] != g["cell"]):
                kind = ("FALSE_CLASSICAL" if g["gold_mode"] == "pq" and d["mode"] == "classical" else
                        "PQ_OVERUSE" if d["mode"] != g["gold_mode"] else "label_only")
                w.writerow([s, t, g["name"], g["category"], int(g["contested"]), "/".join(g["cell"]), g["gold_mode"],
                            "/".join(d["labels"]) if d["labels"] else "", d["mode"], kind])

    with open(os.path.join(a.out, "summary.md"), "w") as f:
        f.write("| system | n | PQ-gold | false-Classical | rate [Wilson 95%] | upper 95% | Classical-gold | PQ overuse | rate |\n|---|---|---|---|---|---|---|---|---|\n")
        for r in out:
            if r["subset"] == "all-uncontested":
                f.write(f"| {r['system']} | {r['n_types']} | {r['n_pq_gold']} | {r['false_classical']} | {r['fc_rate']} [{r['fc_wilson_lo']}, {r['fc_wilson_hi']}] | "
                        f"{r['fc_upper95_one_sided']} | {r['n_classical_gold']} | {r['pq_overuse']} | {r['overuse_rate']} |\n")
    print(open(os.path.join(a.out, "summary.md")).read())


if __name__ == "__main__":
    main()

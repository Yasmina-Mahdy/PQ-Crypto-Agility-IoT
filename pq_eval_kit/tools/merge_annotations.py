#!/usr/bin/env python3
"""Merge two blind annotations of SX (or S3) into agreement statistics and a gold-label draft.

    python3 tools/merge_annotations.py --a annot_arwa.csv --b annot_second.csv \
        --sx data/catalogue_v2/unknown_types_SX.json --out results/annotation

Inputs are copies of SX_blind_annotation.csv with horizon/reversibility/aggregation (and unsure) filled in.
Outputs:
  agreement.md     Cohen's kappa per axis, quadratic-weighted kappa for horizon, exact cell agreement,
                   agreement of each annotator with the PROPOSED labels (for information only)
  gold_cells.csv   type_id,name,category,gold_horizon,gold_reversibility,gold_aggregation,contested,source
                   contested=1 when the annotators disagree on any axis or either marked unsure.
                   gold_mode is NOT filled: run the repo oracle on these cells under the frozen policy (see PROMPT.md).
The repo's own kappa.py stays the reference for the paper; this script is a cross-check.
"""
import argparse, csv, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from stats_lib import cohen_kappa, weighted_kappa

H = ["ephemeral", "short-term", "long-term", "permanent"]
R = ["recoverable", "partial", "irreversible"]
A = ["one-off", "recurring"]
AX = [("horizon", H), ("reversibility", R), ("aggregation", A)]


def load(path):
    out = {}
    for r in csv.DictReader(open(path, newline="")):
        lab = {ax: r[ax].strip().lower() for ax, _ in AX}
        if any(lab[ax] not in vals for ax, vals in AX):
            sys.exit(f"{path}: row {r['id']} has an empty or invalid label {lab}")
        out[r["id"]] = {**lab, "unsure": r.get("unsure(y/n)", "").strip().lower() in ("y", "yes", "1")}
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--a", required=True); ap.add_argument("--b", required=True)
    ap.add_argument("--sx", required=True); ap.add_argument("--out", required=True)
    x = ap.parse_args()
    os.makedirs(x.out, exist_ok=True)
    A_, B_ = load(x.a), load(x.b)
    sx = {t["id"]: t for t in json.load(open(x.sx))["types"]}
    ids = sorted(set(A_) & set(B_) & set(sx))
    if len(ids) != len(sx):
        print(f"warning: {len(sx) - len(ids)} SX types are missing from one annotation", file=sys.stderr)

    lines = [f"# Annotation agreement (n = {len(ids)})", "", "| axis | Cohen's kappa | exact agreement |", "|---|---|---|"]
    for ax, vals in AX:
        a = [A_[i][ax] for i in ids]; b = [B_[i][ax] for i in ids]
        lines.append(f"| {ax} | {cohen_kappa(a, b):.3f} | {sum(p == q for p, q in zip(a, b)) / len(ids):.3f} |")
    lines.append(f"| horizon (quadratic-weighted) | {weighted_kappa([A_[i]['horizon'] for i in ids], [B_[i]['horizon'] for i in ids], H):.3f} | |")
    cell = lambda d: (d["horizon"], d["reversibility"], d["aggregation"])
    agree = [i for i in ids if cell(A_[i]) == cell(B_[i]) and not A_[i]["unsure"] and not B_[i]["unsure"]]
    lines += ["", f"Whole cell agreed and neither unsure: {len(agree)} / {len(ids)}",
              f"Contested (go to the contested bucket): {len(ids) - len(agree)}", "",
              "Agreement with the PROPOSED labels written with the kit (information only, not a result):"]
    for nm, d in (("A", A_), ("B", B_)):
        prop = sum(cell(d[i]) == (sx[i]["gold"]["horizon"], sx[i]["gold"]["reversibility"], sx[i]["gold"]["aggregation"]) for i in ids)
        lines.append(f"- annotator {nm}: {prop} / {len(ids)}")
    open(os.path.join(x.out, "agreement.md"), "w").write("\n".join(lines) + "\n")

    with open(os.path.join(x.out, "gold_cells.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["type_id", "name", "category", "gold_horizon", "gold_reversibility", "gold_aggregation", "contested", "source"])
        for i in ids:
            if i in agree:
                c, con, src = cell(A_[i]), 0, "both annotators"
            else:  # keep annotator A (data owner) as the label of record, flagged contested
                c, con, src = cell(A_[i]), 1, "annotator A, contested"
            w.writerow([i, sx[i]["name"], sx[i]["category"], *c, con, src])
    print("\n".join(lines))


if __name__ == "__main__":
    main()

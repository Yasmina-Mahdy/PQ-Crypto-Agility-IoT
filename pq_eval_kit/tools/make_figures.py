#!/usr/bin/env python3
"""Draw the paper figures from result CSVs (needs matplotlib; every figure is regenerated, never drawn by hand).

    python3 tools/make_figures.py --cellmap results/X8/cellmap.csv --scores results/X3/score/scores.csv \
        --variants results/appendix/variants.csv --amortised results/X5/amortised.csv --out results/figures

Any input may be omitted; its figure is skipped.
  cellmap.csv    horizon,reversibility,aggregation,rho,mode          (all 24 cells, from the oracle, frozen policy)
  scores.csv     from score_decisions.py (subset all-uncontested is used)
  variants.csv   variant,median_latency_ms,fc_rate,overuse_rate       (one row per JEV variant: adapter, base, quantized, keyword)
  amortised.csv  from amortised_delay.py
"""
import argparse, csv, math, os

H = ["ephemeral", "short-term", "long-term", "permanent"]
R = ["recoverable", "partial", "irreversible"]
A = ["one-off", "recurring"]


def rows(p):
    return list(csv.DictReader(open(p, newline=""))) if p else []


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cellmap"); ap.add_argument("--scores"); ap.add_argument("--variants"); ap.add_argument("--amortised")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        raise SystemExit("matplotlib is not installed; install it or draw from the CSVs with another tool")
    os.makedirs(a.out, exist_ok=True)
    made = []

    if a.cellmap:  # F1: 4 horizons x 6 (reversibility, aggregation) columns, colour = log(rho), text = mode
        cm = {(r["horizon"], r["reversibility"], r["aggregation"]): r for r in rows(a.cellmap)}
        cols = [(r, g) for r in R for g in A]
        grid = [[math.log10(float(cm[(h, r, g)]["rho"])) if (h, r, g) in cm else float("nan") for r, g in cols] for h in H]
        lim = max(1e-9, max(abs(v) for row in grid for v in row if v == v))
        fig, ax = plt.subplots(figsize=(8, 3.6))
        im = ax.imshow(grid, cmap="RdBu_r", vmin=-lim, vmax=lim, aspect="auto")
        for i, h in enumerate(H):
            for j, (r, g) in enumerate(cols):
                c = cm.get((h, r, g))
                if c:
                    v = grid[i][j]
                    ax.text(j, i, f"{c['mode'].upper()}\nρ={float(c['rho']):.2f}" + (" !" if abs(v) < math.log10(1.25) else ""),
                            ha="center", va="center", fontsize=7, color="white" if abs(v) > lim * 0.6 else "black")
        ax.set_xticks(range(6), [f"{r}\n{g}" for r, g in cols], fontsize=7)
        ax.set_yticks(range(4), H, fontsize=8)
        fig.colorbar(im, ax=ax, label="log10 ρ  (≥ 0 → PQ)")
        ax.set_title("Mode of each label cell under the frozen policy ( ! = within 25% of the threshold)", fontsize=9)
        fig.tight_layout(); fig.savefig(os.path.join(a.out, "F1_cell_mode_map.pdf")); fig.savefig(os.path.join(a.out, "F1_cell_mode_map.png"), dpi=200)
        made.append("F1")

    if a.scores:  # F2: safety vs cost
        sc = [r for r in rows(a.scores) if r["subset"] == "all-uncontested" and r["fc_rate"] != "" and r["overuse_rate"] != ""]
        fig, ax = plt.subplots(figsize=(5, 4))
        for r in sc:
            x, y = float(r["overuse_rate"]), float(r["fc_rate"])
            ax.errorbar(x, y, yerr=[[y - float(r["fc_wilson_lo"])], [float(r["fc_wilson_hi"]) - y]],
                        xerr=[[x - float(r["ov_wilson_lo"])], [float(r["ov_wilson_hi"]) - x]], fmt="o", capsize=3)
            ax.annotate(r["system"], (x, y), textcoords="offset points", xytext=(6, 4), fontsize=9)
        ax.set_xlabel("PQ overuse (share of Classical-gold types sent PQ)")
        ax.set_ylabel("False-Classical (share of PQ-gold types sent Classical)")
        ax.set_xlim(-0.03, 1.03); ax.set_ylim(-0.03, max(0.3, max((float(r["fc_wilson_hi"]) for r in sc), default=0) + 0.05))
        ax.set_title("Unknown types: safety vs cost (Wilson 95%)", fontsize=9)
        fig.tight_layout(); fig.savefig(os.path.join(a.out, "F2_safety_vs_cost.pdf")); fig.savefig(os.path.join(a.out, "F2_safety_vs_cost.png"), dpi=200)
        made.append("F2")

    if a.variants:  # F3: accuracy vs latency per JEV variant
        vs = rows(a.variants)
        fig, ax = plt.subplots(figsize=(5, 4))
        for key, mk, lab in (("fc_rate", "o", "false-Classical"), ("overuse_rate", "s", "PQ overuse")):
            ax.scatter([float(v["median_latency_ms"]) for v in vs], [float(v[key]) for v in vs], marker=mk, label=lab)
        for v in vs:
            ax.annotate(v["variant"], (float(v["median_latency_ms"]), float(v["fc_rate"])), textcoords="offset points", xytext=(5, 5), fontsize=8)
        ax.set_xscale("log"); ax.set_xlabel("Median enrolment time (ms, log)"); ax.set_ylabel("Error rate"); ax.legend(fontsize=8)
        ax.set_title("JEV variants: accuracy vs latency", fontsize=9)
        fig.tight_layout(); fig.savefig(os.path.join(a.out, "F3_accuracy_vs_latency.pdf")); fig.savefig(os.path.join(a.out, "F3_accuracy_vs_latency.png"), dpi=200)
        made.append("F3")

    if a.amortised:  # F4: added delay per open vs churn
        am = rows(a.amortised)
        fig, ax = plt.subplots(figsize=(5, 4))
        for host in sorted({r["host"] for r in am}):
            rs = sorted((r for r in am if r["host"] == host), key=lambda r: float(r["churn_per_1000"]))
            x = [float(r["churn_per_1000"]) for r in rs]
            y = [float(r["added_ms_per_open"]) for r in rs]
            ax.plot(x, y, marker="o", label=host)
            ax.fill_between(x, [float(r["ci_lo"]) for r in rs], [float(r["ci_hi"]) for r in rs], alpha=0.2)
        ax.set_xscale("log"); ax.set_yscale("log")
        ax.set_xlabel("New types per 1,000 stream opens"); ax.set_ylabel("Added delay per open (ms, mean)")
        ax.legend(fontsize=8); ax.set_title("JEV cost spread over all stream opens", fontsize=9)
        fig.tight_layout(); fig.savefig(os.path.join(a.out, "F4_amortised_delay.pdf")); fig.savefig(os.path.join(a.out, "F4_amortised_delay.png"), dpi=200)
        made.append("F4")
    print("figures:", ", ".join(made) or "none (no inputs given)")


if __name__ == "__main__":
    main()

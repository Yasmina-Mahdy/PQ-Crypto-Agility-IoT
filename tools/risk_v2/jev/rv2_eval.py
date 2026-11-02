#!/usr/bin/env python3
"""Python port of rv2_evaluate (risk_v2/src/core/rv2_core.c), used by the JEV evaluation scripts.

JEV classifies the data; the registry and rho decide the mode. This file is the "rho decides" part.
It must match the C engine exactly in mode; `--check-c` compares it with rv2_registry_report.
"""
import argparse
import datetime
import json
import math
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
DEFAULT_POLICY = REPO / "risk_v2" / "config" / "policy.json"
DEFAULT_REGISTRY = REPO / "risk_v2" / "config" / "registry" / "medical_catalogue.json"

HORIZONS = ("ephemeral", "short-term", "long-term", "permanent")
REVERSIBILITY = ("recoverable", "partial", "irreversible")
AGGREGATION = ("one-off", "recurring")
TIERS = ("low", "moderate", "high")


def load_policy(path=DEFAULT_POLICY):
    p = json.loads(Path(path).read_text(encoding="utf-8"))
    p["_curve_t"] = [float(t) for t, _ in p["arrival_curve"]]
    p["_curve_f"] = [float(f) for _, f in p["arrival_curve"]]
    return p


def curve_f(p, t):
    """Piecewise-linear F(t); 0 for t <= 0, last value beyond the last knot (rv2_curve_f)."""
    ts, fs = p["_curve_t"], p["_curve_f"]
    if t <= 0:
        return 0.0
    if t > ts[-1]:
        return fs[-1]
    for i in range(1, len(ts)):
        if t == ts[i]:
            return fs[i]
        if t < ts[i]:
            a, b = ts[i - 1], ts[i]
            return fs[i - 1] + (fs[i] - fs[i - 1]) * (t - a) / (b - a)
    return fs[-1]


def tier_of(reversibility, aggregation):
    tr = {"irreversible": 2, "partial": 1}.get(reversibility, 0)
    ta = 1 if aggregation == "recurring" else 0
    return TIERS[max(tr, ta)]


def now_years(p, today):
    epoch = datetime.date.fromisoformat(p["curve_epoch"])
    return (datetime.date.fromisoformat(today) - epoch).days / 365.25


def evaluate(p, horizon, reversibility, aggregation, now=0.0):
    """Returns the same intermediates as rv2_eval. Raises ValueError on an unknown label."""
    if horizon not in HORIZONS or reversibility not in REVERSIBILITY or aggregation not in AGGREGATION:
        raise ValueError(f"bad label: {horizon}/{reversibility}/{aggregation}")
    tier = tier_of(reversibility, aggregation)
    big_l = p["horizon_years"][horizon] + p["y_years"]
    f_now = curve_f(p, now)
    f_now_l = curve_f(p, now + big_l)
    saturated = f_now >= p["saturation_threshold"] or f_now >= 1.0
    p_q = f_now_l if saturated else (f_now_l - f_now) / (1.0 - f_now)
    p_q = min(max(p_q, 0.0), 1.0)
    q = p["q"][tier]
    rho = p_q / q
    return {"tier": tier, "L": big_l, "f_now": f_now, "f_now_l": f_now_l, "p_q": p_q, "q": q,
            "rho": rho, "saturated": saturated, "mode": "pq" if rho >= 1.0 else "classical",
            "policy_version": p["policy_version"]}


def load_registry(path=DEFAULT_REGISTRY):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def evaluate_registry(p, reg, now=0.0):
    return {e["stream_type"]: evaluate(p, e["horizon"], e["reversibility"], e["aggregation"], now)
            for e in reg["entries"]}


def run_c_report(binary, policy, registry, years):
    out = subprocess.run([binary, "--policy", str(policy), "--registry", str(registry), "--years", str(years)],
                         capture_output=True, text=True, check=True).stdout
    rows = {}
    for line in out.splitlines():
        m = re.match(r"^(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(pq|classical)\b", line)
        if m and m.group(1) != "stream_type":
            rows[m.group(1)] = (float(m.group(6)), m.group(7))
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--policy", default=str(DEFAULT_POLICY))
    ap.add_argument("--registry", default=str(DEFAULT_REGISTRY))
    ap.add_argument("--years", type=float, default=0.0, help="now, in years after curve_epoch")
    ap.add_argument("--check-c", metavar="RV2_REGISTRY_REPORT", help="compare with the C binary; exit 1 on any mode difference")
    a = ap.parse_args()
    p, reg = load_policy(a.policy), load_registry(a.registry)
    res = evaluate_registry(p, reg, a.years)
    print(f"policy {p['policy_version']} | registry {reg['registry_version']} | now {a.years:g} years")
    for name, r in res.items():
        print(f"{name:<34} {r['tier']:<9} rho={r['rho']:<10.4g} {r['mode']}")
    npq = sum(r["mode"] == "pq" for r in res.values())
    print(f"total {len(res)}: {npq} pq, {len(res) - npq} classical")
    if a.check_c:
        c = run_c_report(a.check_c, a.policy, a.registry, a.years)
        bad = [n for n, r in res.items() if n not in c or c[n][1] != r["mode"]
               or not math.isclose(c[n][0], r["rho"], rel_tol=2e-3, abs_tol=1e-4)]
        missing = [n for n in c if n not in res]
        if bad or missing:
            print(f"MISMATCH with C: {bad + missing}")
            sys.exit(1)
        print(f"MATCH: Python port agrees with C on mode (and rho to 4 significant digits) for all {len(res)} types")


if __name__ == "__main__":
    main()

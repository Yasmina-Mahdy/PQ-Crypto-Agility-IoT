#!/usr/bin/env python3
"""Regenerates the P1-8 test fixtures (tests/risk_v2/fixtures):

  registry_full_grid.json            24 synthetic types, one per horizon x reversibility x aggregation (fixture:true, so test mode only)
  policy_curve_{low,mid,high}.json   the shipped policy with three arrival curves (decision D-1): the lognormal readings recorded in
                                     policy.json "_arrival_model" -- low = the report's lower reading (F(10)=0.28), mid = the midpoint
                                     (0.385), high = the upper reading (0.49, the shipped curve). Knots go to year 80 so a test can use
                                     y up to 5 years and a clock up to 2035 without the engine refusing a too-short curve.

It does NOT touch risk_v2/config (the catalogue and policy.json are owned by the data owner; policy.json is hash-frozen).
Run from the repo root:  python tools/risk_v2/make_grid_fixtures.py
"""
import json
import math
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
FIX = REPO / "tests" / "risk_v2" / "fixtures"
HORIZONS = ("ephemeral", "short-term", "long-term", "permanent")
REVERSIBILITY = ("recoverable", "partial", "irreversible")
AGGREGATION = ("one-off", "recurring")
OFFSET = 1.0   # survey_offset_years_ASSUMED in policy.json
KNOTS = [0, 1, 2, 3, 5, 7, 10, 12, 15, 20, 25, 30, 40, 50, 60, 70, 80]
READINGS = {"low": (2.6913, 0.667, "lower reading"), "mid": (2.5148, 0.7257, "midpoint"), "high": (2.3211, 0.7379, "upper reading (the shipped curve)")}


def cdf(x, mu, sigma):
    return 0.5 * (1 + math.erf((math.log(x) - mu) / (sigma * math.sqrt(2)))) if x > 0 else 0.0


def curve(mu, sigma):
    d = cdf(OFFSET, mu, sigma)
    return [[t, round((cdf(t + OFFSET, mu, sigma) - d) / (1 - d), 4)] for t in KNOTS]


def entry(h, r, a):
    name = "grid-%s-%s-%s" % ({"ephemeral": "eph", "short-term": "short", "long-term": "long", "permanent": "perm"}[h], r[:3], "one" if a == "one-off" else "rec")
    return {
        "stream_type": name, "version": 1, "title": name, "description": "Synthetic grid type %s/%s/%s (test fixture)." % (h, r, a),
        "data_class": "telemetry", "horizon": h, "reversibility": r, "aggregation": a, "contains_patient_identifiers": False,
        "label_rationale": "Labelled %s/%s/%s because this synthetic fixture exists only to cover that cell of the label space; it is not a real stream type." % (h, r, a),
        "approved_by": "TEST FIXTURE", "approved_on": "2026-11-19", "review_by": "2030-01-01",
        "allowed_classes": ["*"], "initiator": "either", "standard_ref": None, "indicative_rate": None, "indicative_bytes": None,
        "status": "active", "fixture": True,
    }


def main():
    reg = {"registry_version": "grid-24-synthetic", "entries": [entry(h, r, a) for h in HORIZONS for r in REVERSIBILITY for a in AGGREGATION]}
    assert len(reg["entries"]) == 24
    (FIX / "registry_full_grid.json").write_text(json.dumps(reg, indent=1) + "\n", encoding="utf-8")
    base = json.loads((REPO / "risk_v2" / "config" / "policy.json").read_text(encoding="utf-8"))
    for key, (mu, sigma, label) in READINGS.items():
        p = dict(base)
        p["policy_version"] = "grid-curve-%s" % key
        p["arrival_curve"] = curve(mu, sigma)
        p["_arrival_model"] = {"source": "policy.json _arrival_model alternative reading '%s' (%s)" % (key, label), "params": {"mu": mu, "sigma": sigma},
                               "survey_offset_years_ASSUMED": OFFSET, "note": "test fixture; extended to year 80"}
        p["_notes"] = "Test fixture for the sensitivity grid (decision D-1). Not a policy to deploy."
        (FIX / ("policy_curve_%s.json" % key)).write_text(json.dumps(p, indent=1) + "\n", encoding="utf-8")
    print("wrote registry_full_grid.json and policy_curve_{low,mid,high}.json")


if __name__ == "__main__":
    main()

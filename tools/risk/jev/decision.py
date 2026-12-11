"""Fixed policy rules: Jev answers -> mode. Pure function, no model, no I/O.

Expected input `answers` (adapter must produce this from Open-Jev's output):
  {
    "data_kind": {"probs": {candidate_name: p, ...}, "confidence": float},
    "about_patient_health": p, "identifiable": p, "linkable": p,
    "individual_level": p, "free_form": p, "lifelong_sensitive": p,
  }
or None when there is no saved answer (Rule 1 -> PQ, fail closed).
"""
from dataclasses import dataclass, field

from questions import LEVEL_OF

YEARS = [0, 5, 20, 50]   # years data must stay secret, per level (POLICY)
Z = 15                   # years until a cryptographically relevant quantum computer (ASSUMPTION; sweep 10..30)
MARGIN = 5               # Mosca's Y (migration time). PQ if X + Y > Z  <=>  X > Z - MARGIN


@dataclass
class Cfg:
    years: list = field(default_factory=lambda: list(YEARS))
    z: float = Z
    margin: float = MARGIN
    pq_prob: float = 0.5           # Rule 3: PQ if P(data needs more secrecy years than Z - margin) >= this
    noul_hi: float = 0.70          # Rules 4', 5, 6, 7


def level_dist(choice_probs):
    """Sum candidate probabilities per level, renormalise. Returns 4 floats."""
    lv = [0.0] * 4
    for name, p in choice_probs.items():
        lv[LEVEL_OF[name]] += max(0.0, p)
    tot = sum(lv)
    return [x / tot for x in lv] if tot > 0 else [0.25] * 4


def decide(answers, cfg: Cfg = Cfg()):
    """Returns (mode, reasons[list[str]], info[dict]). Only ever moves toward PQ.

    v2.1 change (after the first real Open-Jev run): the old Rule 2 (confidence
    floor) and the "highest level with >= 20%" tail rule are replaced by one
    probability: how likely is it that this data must stay secret longer than
    Z - margin? Uncertainty is now priced in directly: a model torn between
    two low levels (e.g. "device status" vs "device settings") no longer
    forces PQ, but a model torn between a low and a high level still does.
    """
    if not answers:
        return "PQ", ["R1: no saved answer (fail closed)"], {}

    lv = level_dist(answers["data_kind"]["probs"])
    limit = cfg.z - cfg.margin
    p_need = sum(p for i, p in enumerate(lv) if cfg.years[i] > limit)
    info = {"level_probs": lv, "p_needs_pq": p_need}
    reasons = []

    if p_need >= cfg.pq_prob:
        reasons.append(f"R3: P(secret longer than Z-margin = {limit:g}y) = {p_need:.2f} >= {cfg.pq_prob} (Mosca)")
    if answers.get("free_form", 0) >= cfg.noul_hi and cfg.years[2] > limit:
        reasons.append("R5: free text/images/audio/video -> treated as at least level 2")
    if answers.get("lifelong_sensitive", 0) >= cfg.noul_hi and cfg.years[3] > limit:
        reasons.append("R6: lifelong-sensitive content -> level 3")

    about = answers.get("about_patient_health", 0)
    who = max(answers.get("identifiable", 0), answers.get("linkable", 0), answers.get("individual_level", 0))
    if about >= cfg.noul_hi and who >= cfg.noul_hi:
        reasons.append("R4': health data about an identifiable/linkable individual")
    if p_need < cfg.pq_prob and about >= cfg.noul_hi:
        reasons.append("R7: data_kind says low level but content is about patient health (inconsistent)")

    return ("PQ" if reasons else "Classical"), (reasons or ["no rule fired"]), info


if __name__ == "__main__":
    # smoke tests with hand-made probabilities (NOT real model output)
    def dk(**kw):
        base = {k: 0.01 for k in LEVEL_OF}
        base.update(kw)
        return {"probs": base, "confidence": 0.9}

    ping = {"data_kind": dk(**{"device and facility status": 0.9}), "about_patient_health": 0.02,
            "identifiable": 0.02, "linkable": 0.05, "individual_level": 0.1, "free_form": 0.01,
            "lifelong_sensitive": 0.01}
    vitals = {"data_kind": dk(**{"patient measurements and treatment": 0.9}), "about_patient_health": 0.97,
              "identifiable": 0.95, "linkable": 0.5, "individual_level": 0.9, "free_form": 0.02,
              "lifelong_sensitive": 0.05}
    bedping = dict(ping, linkable=0.9)                       # bed number, no health content
    mismatch = dict(ping, about_patient_health=0.9)          # R7
    assert decide(None)[0] == "PQ"
    assert decide(ping)[0] == "Classical"
    assert decide(vitals)[0] == "PQ"
    assert decide(bedping)[0] == "Classical"
    assert decide(mismatch)[0] == "PQ"
    uniform = {"data_kind": {"probs": {k: 0.125 for k in LEVEL_OF}, "confidence": 0.0}}
    assert decide(uniform)[0] == "PQ"                        # R2 / fail closed
    print("decision.py smoke tests OK")

"""JEV answers -> registry labels (horizon, reversibility, aggregation).

JEV classifies the data; the registry and rho decide the mode. This file only turns JEV's answers into labels;
it never computes a mode. It is tuned on S0 only (data/s0_labels.csv) and then FROZEN: freeze_hashes.py records
the SHA-256 of questions.py, decision.py, mapping.py before any run on S1-S5.

Every backup rule can only RAISE a label, never lower it.
"""
from decision import Cfg, level_dist

MAPPING_VERSION = "map-1"
HORIZON_OF_LEVEL = ("ephemeral", "short-term", "long-term", "permanent")
RECURRING_CLASSES = ("waveform", "telemetry", "numeric")


def horizon_level(answers, cfg=Cfg()):
    """Highest level L with P(level >= L) >= cfg.pq_prob (R3-style probability aggregation), then raise-only backups."""
    lv = level_dist(answers["data_kind"]["probs"])
    level = max(l for l in range(4) if sum(lv[l:]) >= cfg.pq_prob)
    why = [f"data_kind level probabilities {[round(x, 2) for x in lv]} -> level {level}"]
    hi = cfg.noul_hi
    about = answers.get("about_patient_health", 0)
    who = max(answers.get("identifiable", 0), answers.get("linkable", 0), answers.get("individual_level", 0))
    for name, cond, floor in (
        ("R5 free-form content", answers.get("free_form", 0) >= hi, 2),
        ("R6 lifelong-sensitive content", answers.get("lifelong_sensitive", 0) >= hi, 3),
        ("R4' health data about an identifiable/linkable individual", about >= hi and who >= hi, 3),
        ("R7 content is about patient health", about >= hi, 2),
    ):
        if cond and level < floor:
            level = floor
            why.append(f"{name} raises level to {floor}")
    return level, why, lv


def reversibility(answers, cfg=Cfg()):
    hi = cfg.noul_hi
    about = answers.get("about_patient_health", 0)
    linked = max(answers.get("identifiable", 0), answers.get("linkable", 0))
    if answers.get("lifelong_sensitive", 0) >= hi or (about >= hi and linked >= hi):
        return "irreversible"
    return "partial" if about >= hi else "recoverable"


def aggregation(data_class):
    return "recurring" if data_class in RECURRING_CLASSES else "one-off"


def to_labels(answers, data_class, cfg=Cfg()):
    level, why, lv = horizon_level(answers, cfg)
    top = max(answers["data_kind"]["probs"].items(), key=lambda kv: kv[1])
    return {"horizon": HORIZON_OF_LEVEL[level], "reversibility": reversibility(answers, cfg),
            "aggregation": aggregation(data_class),
            "contains_patient_identifiers": answers.get("identifiable", 0) >= cfg.noul_hi,
            "why": why, "top_candidate": top[0], "top_prob": top[1], "level_probs": lv}

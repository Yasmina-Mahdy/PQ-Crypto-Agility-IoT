"""Shared pieces for the E1-E8 experiment scripts.

JEV classifies the data; the registry and rho decide the mode. The candidates below differ only in WHO supplies the labels
and what happens to a type the registry does not know. Nothing here decides or edits a label in the answer key or the registry.

Hygiene enforced here:
  * tuning only on S0: a real (non-mock) run on S1-S5 refuses to start unless frozen.json exists and every hash in it still matches;
  * every results file gets the model, question-set, policy, registry and mapping versions and the seed (a .meta.json sidecar and
    columns in the CSV); MOCK runs are written under results_mock/ and carry source=MOCK in every row. A mock result is never a Jev result.
"""
import csv
import datetime
import hashlib
import json
import math
import os
import sys
import time
from pathlib import Path

import jev_adapter
import mapping
import rv2_eval as ev
from decision import Cfg, decide
from enroll_type import EnrolError, ask_jev
from evaluate import mock_answers
from questions import QUESTION_SET_VERSION

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
DATA, SETS = HERE / "data", HERE / "sets"
FROZEN = HERE / "frozen.json"
REG_V0 = REPO / "risk_v2/config/registry/registry_v0.json"
POLICY = REPO / "risk_v2/config/policy.json"
FROZEN_FILES = ["questions.py", "decision.py", "mapping.py", "jev_adapter.py", "data/answer_key_v1.csv", "sets/s1_known.csv", "sets/s2_draws.json",
                "sets/s5_perturbed.csv"]


def sha256(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


# ---------------------------------------------------------------- statistics
def wilson(k, n, z=1.96):
    """95% Wilson interval for k successes of n. Returns (low, high); (0, 1) when n == 0."""
    if n == 0:
        return 0.0, 1.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def fmt_ci(k, n):
    lo, hi = wilson(k, n)
    return f"{k}/{n} ({lo:.3f}-{hi:.3f})"


def mcnemar_exact(b, c):
    """Exact two-sided McNemar p-value from the discordant counts b, c."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def rule_of_three(n):
    return 3 / n if n else 1.0


# ---------------------------------------------------------------- data
def read_csv(path):
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def write_csv(path, rows, cols=None):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    cols = cols or list(rows[0].keys())
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, cols, lineterminator="\n", extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def key_rows():
    reg = {e["stream_type"]: e for e in ev.load_registry(REG_V0)["entries"]}
    out = []
    for k in read_csv(DATA / "answer_key_v1.csv"):
        out.append({"stream_type": k["stream_type"], "device": k["device"], "data_type": k["stream_type"].replace("-", "_"), "fields": k["fields"],
                    "department": k["department"], "data_class": reg[k["stream_type"]]["data_class"], "key": k["label"]})
    return out


# ---------------------------------------------------------------- freeze
def freeze():
    h = {f: sha256(HERE / f) for f in FROZEN_FILES}
    h["registry_v0.json"] = sha256(REG_V0)
    h["policy.json"] = sha256(POLICY)
    FROZEN.write_text(json.dumps({"frozen_on": datetime.date.today().isoformat(), "mapping_version": mapping.MAPPING_VERSION,
                                  "question_set": QUESTION_SET_VERSION, "sha256": h}, indent=1) + "\n")
    return h


def check_frozen():
    if not FROZEN.exists():
        return "frozen.json is missing: tune on S0 only, then run freeze_hashes.py before any run on S1-S5"
    cur = json.loads(FROZEN.read_text())["sha256"]
    bad = [f for f, h in cur.items() if sha256(REG_V0 if f == "registry_v0.json" else POLICY if f == "policy.json" else HERE / f) != h]
    return f"changed since freeze: {bad}" if bad else None


# ---------------------------------------------------------------- JEV answers
class Provider:
    """source: 'mock' (keyword fake, NOT Jev), 'live' (Open-Jev server, with an on-disk cache of raw answers), 'cache' (answers.json from jev_adapter)."""

    def __init__(self, source, cache_dir=None, answers_file=None, no_cache=False):
        self.source, self.no_cache = source, no_cache
        self.model = {"mock": "MOCK", "live": os.environ.get("JEV_MODEL", jev_adapter.JEV_MODEL), "cache": "cached"}[source]
        self.cache_dir = cache_dir or (HERE / "results" / "jev_cache")
        self.cached = json.load(open(answers_file)) if answers_file else {}
        self.latencies = []
        self.failures = 0

    def get(self, device, data_type, fields, dept):
        """-> answers dict, or None when JEV failed (candidates then fail toward PQ)."""
        fl = fields.split("|") if isinstance(fields, str) else list(fields)
        if self.source == "mock":
            return mock_answers({"data_type": data_type, "fields": "|".join(fl)})
        if self.source == "cache":
            return self.cached.get(f"{device}|{data_type}|{'|'.join(fl)}|{dept}")
        t0 = time.perf_counter()
        try:
            a, _, was_cached = ask_jev(device, data_type, fl, dept, None if self.no_cache else str(self.cache_dir), self.model)
        except EnrolError:
            self.failures += 1
            return None
        if not was_cached:
            self.latencies.append((time.perf_counter() - t0) * 1000)
        return a


# ---------------------------------------------------------------- candidates (each returns 'PQ', 'Classical' or 'Refused')
def mode_name(m):
    return "PQ" if m == "pq" else "Classical"


def cand_1(ans, cfg=None):
    """JEV with rules R1-R7 decides the mode (Z=15, margin 5)."""
    return decide(ans, cfg or Cfg())[0]


def cand_1b(ans, data_class, policy, cfg=None, now=0.0):
    """JEV labels through the mapping, then rho decides. JEV missing -> PQ-required (never Classical)."""
    if ans is None:
        return "PQ", None
    lab = mapping.to_labels(ans, data_class, cfg or Cfg())
    r = ev.evaluate(policy, lab["horizon"], lab["reversibility"], lab["aggregation"], now)
    return mode_name(r["mode"]), lab


def cand_2(stype, registry, policy, unknown, now=0.0):
    """Registry + rho. unknown: 'refuse' or 'pq'."""
    e = registry.get(stype)
    if e is None:
        return "Refused" if unknown == "refuse" else "PQ"
    return mode_name(ev.evaluate(policy, e["horizon"], e["reversibility"], e["aggregation"], now)["mode"])


def cand_3(row, registry, policy, prov, strict, now=0.0):
    """Registry + rho; an unknown type is enrolled by JEV (labels via the mapping). strict: a JEV-Classical entry waits for the data owner,
    modelled as the answer key's label (Unsure -> PQ); returns (mode, approvals_needed)."""
    e = registry.get(row["stream_type"])
    if e is not None:
        return mode_name(ev.evaluate(policy, e["horizon"], e["reversibility"], e["aggregation"], now)["mode"]), 0
    ans = prov.get(row["device"], row["data_type"], row["fields"], row["department"])
    m, _ = cand_1b(ans, row["data_class"], policy, now=now)
    if strict and m == "Classical":
        return ("Classical" if row["key"] == "Classical" else "PQ"), 1
    return m, 0


def score(rows_modes):
    """rows_modes: list of (key_label, mode). Returns the counts the experiments report."""
    c = {"n": 0, "n_hard": 0, "unsure": 0, "false_classical": 0, "false_pq": 0, "refused": 0, "pq": 0, "classical": 0, "correct": 0}
    for key, m in rows_modes:
        c["n"] += 1
        c["pq"] += m == "PQ"
        c["classical"] += m == "Classical"
        c["refused"] += m == "Refused"
        if key == "Unsure":
            c["unsure"] += 1
            continue
        c["n_hard"] += 1
        if m == "Refused":
            continue
        c["correct"] += m == key
        c["false_classical"] += key == "PQ" and m == "Classical"
        c["false_pq"] += key == "Classical" and m == "PQ"
    return c


# ---------------------------------------------------------------- provenance
def meta(prov, seed=None, extra=None):
    pol = ev.load_policy(POLICY)
    m = {"source": "MOCK" if prov.source == "mock" else prov.source, "model": prov.model, "question_set": QUESTION_SET_VERSION,
         "policy_version": pol["policy_version"], "registry_version": ev.load_registry(REG_V0)["registry_version"],
         "mapping_version": mapping.MAPPING_VERSION, "seed": seed, "date": datetime.date.today().isoformat(),
         "decision_py_sha256": sha256(HERE / "decision.py"), "mapping_py_sha256": sha256(HERE / "mapping.py"),
         "questions_py_sha256": sha256(HERE / "questions.py")}
    m.update(extra or {})
    return m


def out_dir(prov):
    return HERE / ("results_mock" if prov.source == "mock" else "results")


def save(prov, name, rows, mt, summary=None):
    """Writes <out>/<name>.csv (with provenance columns) and <name>.meta.json (+ summary)."""
    d = out_dir(prov)
    for r in rows:
        for k in ("source", "model", "question_set", "policy_version", "registry_version", "mapping_version", "seed"):
            r.setdefault(k, mt[k])
    write_csv(d / f"{name}.csv", rows)
    (d / f"{name}.meta.json").write_text(json.dumps({"meta": mt, "summary": summary or {}}, indent=1) + "\n")
    print(f"{name}: {len(rows)} rows -> {d / (name + '.csv')}  [{mt['source']}]")


def add_common_args(ap):
    ap.add_argument("--source", choices=("mock", "live", "cache"), default="mock", help="mock = keyword fake (pipeline test only); live = Open-Jev server; cache = answers.json")
    ap.add_argument("--answers", help="answers.json for --source cache")
    ap.add_argument("--no-cache", action="store_true", help="live: ignore the on-disk answer cache (E6)")


def make_provider(a):
    p = Provider(a.source, answers_file=a.answers, no_cache=getattr(a, "no_cache", False))
    if a.source != "mock":
        why = check_frozen()
        if why:
            sys.exit(f"refusing to run on S1-S5: {why}")
    else:
        print("** MOCK mode: keyword fake answers, NOT Jev. Output goes to results_mock/ and must not be reported. **")
    return p

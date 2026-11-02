"""Evaluate decision rules on labels.csv and sweep thresholds.

  python evaluate.py --mock                 # smoke test ONLY (keyword fake, not Jev)
  python evaluate.py --cache answers.json   # real run: answers cached from Open-Jev
  python evaluate.py --cache answers.json --sweep

answers.json = {"<device>|<data_type>|<fields>|<department>": <answers dict, see decision.py>}
Producing it needs jev_adapter.collect() written against the real Open-Jev API (not done here).
"""
import argparse, csv, itertools, json, sys
from decision import Cfg, decide
from questions import LEVEL_OF, build_description


def load_rows(path="labels.csv"):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def key(r):
    return f"{r['device']}|{r['data_type']}|{r['fields']}|{r['department']}"


def mock_answers(r):
    """Keyword fake so the pipeline can be exercised without the model. NOT a Jev substitute."""
    f, dt = r["fields"], r["data_type"]
    pat = any(k in f for k in ("patient", "infant", "pseudonym", "study_subject", "dicom", "ecg", "glucose",
                              "heart_rate", "spo2", "video", "audio", "free_text", "variant"))
    ident = any(k in f for k in ("patient_id", "patient_name", "infant_id"))
    p = {k: 0.01 for k in LEVEL_OF}
    if pat: p["patient measurements and treatment"] = 0.9
    elif any(k in f for k in ("badge", "staff", "user_id", "nurse")): p["staff and access records"] = 0.9
    elif "mean_" in f or "total_" in f: p["statistics without individuals"] = 0.9
    elif any(k in dt for k in ("config", "firmware", "update", "log", "calibration")): p["device settings and software"] = 0.9
    else: p["device and facility status"] = 0.9
    return {"data_kind": {"probs": p, "confidence": 0.9},
            "about_patient_health": 0.95 if pat else 0.03,
            "identifiable": 0.95 if ident else 0.03,
            "linkable": 0.9 if any(k in f for k in ("bed", "serial", "tag", "subject", "pseudonym")) else 0.05,
            "individual_level": 0.9 if (ident or pat) else 0.1,
            "free_form": 0.9 if any(k in f for k in ("free_text", "message_text", "video", "audio", "dicom")) else 0.02,
            "lifelong_sensitive": 0.9 if "variant" in f else 0.02}


def run(rows, answers_by_key, cfg):
    tp = tn = fp = fn = 0
    bad = []
    for r in rows:
        mode, reasons, _ = decide(answers_by_key.get(key(r)), cfg)
        want = r["correct_mode"]
        if mode == want:
            tp += want == "PQ"; tn += want == "Classical"
        else:
            if want == "PQ": fn += 1      # decided Classical but should be PQ: the costly error
            else: fp += 1                 # decided PQ but Classical was fine: wasted compute
            bad.append((key(r), want, mode, reasons))
    return dict(n=len(rows), correct=tp + tn, false_classical=fn, false_pq=fp), bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", default="labels.csv")
    ap.add_argument("--cache")
    ap.add_argument("--mock", action="store_true")
    ap.add_argument("--sweep", action="store_true")
    a = ap.parse_args()
    rows = load_rows(a.labels)
    if a.mock:
        ans = {key(r): mock_answers(r) for r in rows}
        print("** MOCK answers (keyword fake) - pipeline smoke test, not a Jev result **")
    elif a.cache:
        ans = json.load(open(a.cache))
    else:
        sys.exit("need --cache answers.json or --mock")

    res, bad = run(rows, ans, Cfg())
    print(res)
    for k, want, got, why in bad:
        print(f"  MISS {k}: want {want}, got {got} ({'; '.join(why)})")

    if a.sweep:  # split your rows into tune/held-out FIRST; sweep on tune only
        print("\nsweep: z, margin, pq_prob, noul_hi -> (false_classical, false_pq)")
        for z, m, pp, nh in itertools.product((10, 15, 20, 30), (3, 5, 8), (0.3, 0.4, 0.5, 0.6),
                                             (0.5, 0.7, 0.85)):
            r2, _ = run(rows, ans, Cfg(z=z, margin=m, pq_prob=pp, noul_hi=nh))
            print(f"  z={z:<2} m={m} pq_prob={pp} hi={nh} -> FC={r2['false_classical']} FP={r2['false_pq']}")


if __name__ == "__main__":
    main()

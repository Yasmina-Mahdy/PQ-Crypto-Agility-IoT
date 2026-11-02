"""Compare Jev (+ our rules) and the old method against the team's human labels.

  python compare_sessions.py --prepare
        reads session_types/label_session_types_filled.md, writes session_types/session_labels.csv
  python jev_adapter.py session_types/session_labels.csv          (writes answers.json)
  python compare_sessions.py --cache answers.json [--old session_types/old_decisions.csv]
        old_decisions.csv has two columns: stream_type,old_mode  (PQ or Classical)

Rows labelled Unsure are shown but left out of the scores.
"""
import argparse, csv, json, re
from collections import Counter
from decision import Cfg, decide
from questions import LEVEL_OF

MD = "session_types/label_session_types_filled.md"
CSV = "session_types/session_labels.csv"
KIND_TO_LEVEL = {"status": 0, "settings": 1, "statistics": 1, "staff": 2, "billing": 2,
                 "patient-measurements": 3, "patient-records": 3, "patient-identity-location": 3}


def prepare():
    rows = []
    for line in open(MD, encoding="utf-8"):
        c = [x.strip() for x in line.strip().strip("|").split("|")]
        if len(c) == 11 and c[0].isdigit():
            rows.append(dict(stream_type=c[1].strip("`"), device=c[4], fields=c[5].replace(", ", "|"),
                             department=c[6], label=c[7], kind=c[8], identifies=c[9], why=c[10]))
    with open(CSV, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["device", "data_type", "fields", "department", "correct_mode", "stream_type", "kind", "identifies", "why"])
        for r in rows:
            w.writerow([r["device"], r["stream_type"].replace("-", "_"), r["fields"], r["department"],
                        r["label"], r["stream_type"], r["kind"], r["identifies"], r["why"]])
    print(f"wrote {CSV}: {len(rows)} rows,", dict(Counter(r["label"] for r in rows)))


def key(r):
    return f"{r['device']}|{r['data_type']}|{r['fields']}|{r['department']}"


def table(title, pairs):
    """pairs: (label, decided). Costly error = label PQ but decided Classical."""
    c = Counter(pairs)
    n = sum(c.values())
    ok = c[("PQ", "PQ")] + c[("Classical", "Classical")]
    print(f"\n{title}: {ok}/{n} correct   "
          f"patient data left exposed (PQ->Classical): {c[('PQ','Classical')]}   "
          f"PQ when not needed (Classical->PQ): {c[('Classical','PQ')]}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--prepare", action="store_true")
    ap.add_argument("--cache")
    ap.add_argument("--old")
    a = ap.parse_args()
    if a.prepare:
        return prepare()
    rows = list(csv.DictReader(open(CSV, encoding="utf-8")))
    ans = json.load(open(a.cache))
    old = {}
    if a.old:
        old = {r["stream_type"]: r["old_mode"] for r in csv.DictReader(open(a.old))}
    cfg = Cfg()
    jev_pairs, old_pairs, kind_ok, kind_n = [], [], 0, 0
    print(f"{'session type':<34}{'human':<10}{'Jev+rules':<11}{'old':<10}Jev reasons")
    for r in rows:
        mode, why, info = decide(ans.get(key(r)), cfg)
        o = old.get(r["stream_type"], "-")
        lab = r["correct_mode"]
        flag = "" if lab == "Unsure" or lab == mode else "  <-- Jev differs"
        print(f"{r['stream_type']:<34}{lab:<10}{mode:<11}{o:<10}{'; '.join(w.split(':')[0] for w in why)}{flag}")
        if lab in ("PQ", "Classical"):
            jev_pairs.append((lab, mode))
            if o in ("PQ", "Classical"):
                old_pairs.append((lab, o))
            k = KIND_TO_LEVEL.get(r.get("kind", ""))
            if k is not None and info:
                kind_n += 1
                kind_ok += (max(range(4), key=lambda i: info["level_probs"][i]) == k)
    table("Jev + rules vs human labels", jev_pairs)
    if old_pairs:
        table("Old method  vs human labels", old_pairs)
    if kind_n:
        print(f"\nJev's most likely secrecy level matches the human 'kind': {kind_ok}/{kind_n}")


if __name__ == "__main__":
    main()

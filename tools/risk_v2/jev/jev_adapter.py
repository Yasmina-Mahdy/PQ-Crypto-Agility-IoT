"""Asks the running Open-Jev server the v2 questions for every row of labels.csv
and saves the answers in the shape decision.py expects.

  python jev_adapter.py                  # writes answers.json and raw_answers.json
  python evaluate.py --cache answers.json

Server address: JEV_URL (default http://127.0.0.1:8791/v1/systemone).
Rows whose call fails are left out of answers.json, so evaluate.py treats them
as "no saved answer" (Rule 1, fail closed to PQ) and the error is printed here.
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

from evaluate import key, load_rows
from questions import QUESTION_SET_VERSION, QUESTIONS, build_description

JEV_URL = os.environ.get("JEV_URL", "http://127.0.0.1:8791/v1/systemone")
JEV_MODEL = os.environ.get("JEV_MODEL", "jev-latest")
TIMEOUT_S = float(os.environ.get("JEV_TIMEOUT_S", "300"))


def ask(description: str) -> dict:
    """One call to the server. Returns its raw JSON response."""
    body = json.dumps({"model": JEV_MODEL, "state": description, "questions": QUESTIONS}).encode()
    req = urllib.request.Request(JEV_URL, data=body, method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"HTTP {e.code}: {e.read().decode(errors='replace')[:500]}") from None


def to_answers(raw: dict) -> dict:
    """Open-Jev response -> the dict documented at the top of decision.py."""
    a = raw["answers"]
    out = {"data_kind": {"probs": {k: float(v) for k, v in a["data_kind"]["probabilities"].items()},
                         "confidence": float(a["data_kind"].get("confidence", 0.0))}}
    for qid, q in QUESTIONS.items():
        if q["type"] == "noul":
            out[qid] = float(a[qid]["noul"])
    return out


def main():
    rows = load_rows(sys.argv[1] if len(sys.argv) > 1 else "labels.csv")
    answers, raw_all, failed = {}, {}, 0
    print(f"Server: {JEV_URL}   question set: {QUESTION_SET_VERSION}   rows: {len(rows)}\n")
    for i, r in enumerate(rows, 1):
        desc = build_description(r["device"], r["data_type"], r["fields"], r["department"])
        t0 = time.perf_counter()
        try:
            raw = ask(desc)
            ans = to_answers(raw)
        except Exception as err:
            failed += 1
            print(f"[{i:>2}] FAILED {r['data_type']}: {type(err).__name__}: {err}")
            continue
        ms = (time.perf_counter() - t0) * 1000
        answers[key(r)] = ans
        raw_all[key(r)] = {"description": desc, "response": raw}
        top = max(ans["data_kind"]["probs"].items(), key=lambda kv: kv[1])
        nouls = "  ".join(f"{q[:5]}={ans[q]:.2f}" for q in QUESTIONS if q != "data_kind")
        print(f"[{i:>2}] {r['device']}/{r['data_type']}  ({ms:.0f} ms)\n"
              f"     kind: {top[0]} {top[1]:.2f}  |  {nouls}")
    json.dump(answers, open("answers.json", "w"), indent=1)
    json.dump(raw_all, open("raw_answers.json", "w"), indent=1)
    print(f"\nSaved {len(answers)} answers to answers.json ({failed} failed).")
    print("Next: python evaluate.py --cache answers.json")


if __name__ == "__main__":
    main()

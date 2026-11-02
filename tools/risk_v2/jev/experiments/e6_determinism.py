#!/usr/bin/env python3
"""E6: Is it deterministic? All candidates on S1, 10 repeats; and again after a model change (--previous <earlier E6_answers json>).
Live runs bypass the on-disk cache (--no-cache is forced) so every repeat really calls the model. Metric: identical outputs (answers rounded to 6 d.p., decisions)."""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import evallib as L
import rv2_eval as ev


def snapshot(prov, pol, reg):
    snap = {}
    for r in L.key_rows():
        ans = prov.get(r["device"], r["data_type"], r["fields"], r["department"])
        rounded = None if ans is None else json.loads(json.dumps(ans), parse_float=lambda x: round(float(x), 6))
        snap[r["stream_type"]] = {"answers": rounded, "1": L.cand_1(ans), "1b": L.cand_1b(ans, r["data_class"], pol)[0],
                                  "2": L.cand_2(r["stream_type"], reg, pol, "refuse"), "3": L.cand_3(r, reg, pol, prov, False)[0]}
    return snap


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    L.add_common_args(ap)
    ap.add_argument("--repeats", type=int, default=10)
    ap.add_argument("--previous", help="E6_answers_<model>.json from an earlier model/version, to measure change after a model update")
    a = ap.parse_args()
    a.no_cache = a.source == "live"
    prov = L.make_provider(a)
    pol, reg = ev.load_policy(L.POLICY), {e["stream_type"]: e for e in ev.load_registry(L.REG_V0)["entries"]}
    snaps = [snapshot(prov, pol, reg) for _ in range(a.repeats)]
    rows = []
    for t in snaps[0]:
        same_ans = all(s[t]["answers"] == snaps[0][t]["answers"] for s in snaps)
        row = {"stream_type": t, "repeats": a.repeats, "answers_identical": same_ans}
        for c in ("1", "1b", "2", "3"):
            row[f"cand_{c}_identical"] = all(s[t][c] == snaps[0][t][c] for s in snaps)
        rows.append(row)
    summ = [{"output": k, "identical": L.fmt_ci(sum(bool(r[k]) for r in rows), len(rows))} for k in ("answers_identical", "cand_1_identical", "cand_1b_identical", "cand_2_identical", "cand_3_identical")]
    extra = {"experiment": "E6", "set": "S1", "repeats": a.repeats}
    if a.previous:
        prev = json.load(open(a.previous))
        flips = [t for t in snaps[0] if prev["snapshot"].get(t, {}).get("1b") != snaps[0][t]["1b"] or prev["snapshot"].get(t, {}).get("1") != snaps[0][t]["1"]]
        extra["previous_model"] = prev["meta"]["model"]
        summ.append({"output": f"decisions unchanged vs {prev['meta']['model']}", "identical": L.fmt_ci(len(snaps[0]) - len(flips), len(snaps[0]))})
    mt = L.meta(prov, extra=extra)
    d = L.out_dir(prov)
    d.mkdir(exist_ok=True)
    (d / f"E6_answers_{prov.model}.json").write_text(json.dumps({"meta": mt, "snapshot": snaps[0]}, indent=1))
    L.save(prov, "E6_determinism", rows, mt)
    L.save(prov, "E6_summary", summ, mt)
    for s in summ:
        print(s)


if __name__ == "__main__":
    main()

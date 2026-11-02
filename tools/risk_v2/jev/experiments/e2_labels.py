#!/usr/bin/env python3
"""E2: Are JEV's labels right, part by part? Candidate 1b on S1 (and S3 when sets/s3_filled.csv exists).
Compares horizon, reversibility, aggregation with registry_v0, and the resulting mode with the answer key (S1) or the two labellers (S3)."""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import evallib as L
import rv2_eval as ev


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    L.add_common_args(ap)
    a = ap.parse_args()
    prov = L.make_provider(a)
    pol, reg = ev.load_policy(L.POLICY), {e["stream_type"]: e for e in ev.load_registry(L.REG_V0)["entries"]}
    rows = []
    for r in L.key_rows():
        ans = prov.get(r["device"], r["data_type"], r["fields"], r["department"])
        mode, lab = L.cand_1b(ans, r["data_class"], pol)
        e = reg[r["stream_type"]]
        row = {"set": "S1", "stream_type": r["stream_type"], "key": r["key"], "mode": mode, "jev_answer_missing": ans is None}
        for part in ("horizon", "reversibility", "aggregation"):
            row[part + "_jev"] = lab[part] if lab else ""
            row[part + "_v0"] = e[part]
            row[part + "_match"] = bool(lab) and lab[part] == e[part]
        row["mode_matches_key"] = "" if r["key"] == "Unsure" else mode == r["key"]
        rows.append(row)
    s3 = L.SETS / "s3_filled.csv"
    if s3.exists():
        for r in L.read_csv(s3):
            ans = prov.get(r["device"], r["data_type"], r["fields"], r["department"])
            mode, lab = L.cand_1b(ans, r["data_class"], pol)
            agree = r["labeller_a"] == r["labeller_b"]
            rows.append({"set": "S3", "stream_type": r["id"], "key": r["labeller_a"] if agree else "Disagree", "mode": mode, "jev_answer_missing": ans is None,
                         "horizon_jev": lab["horizon"] if lab else "", "reversibility_jev": lab["reversibility"] if lab else "",
                         "aggregation_jev": lab["aggregation"] if lab else "", "mode_matches_key": (mode == r["labeller_a"]) if agree and r["labeller_a"] != "Unsure" else ""})
    summ = []
    s1 = [r for r in rows if r["set"] == "S1"]
    for part in ("horizon", "reversibility", "aggregation"):
        k = sum(bool(r[part + "_match"]) for r in s1)
        summ.append({"part": part, "agree_with_v0": L.fmt_ci(k, len(s1))})
    hard = [r for r in rows if r["mode_matches_key"] != ""]
    summ.append({"part": "mode vs key/labellers", "agree_with_v0": L.fmt_ci(sum(bool(r["mode_matches_key"]) for r in hard), len(hard))})
    mt = L.meta(prov, extra={"experiment": "E2", "sets": "S1" + (",S3" if s3.exists() else "")})
    L.save(prov, "E2_labels", rows, mt, {"summary": summ})
    L.save(prov, "E2_summary", summ, mt)
    for s in summ:
        print(s)


if __name__ == "__main__":
    main()

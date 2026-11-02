#!/usr/bin/env python3
"""Build registry_v1.json from registry_v0.json and the data owner's decisions. This tool decides NOTHING: every label change and the sign-off
come from a decisions file that Arwa (the stand-in data owner) writes. registry_v0.json is never edited.

Decisions file (JSON):
  {
    "approved_by": "Arwa (stand-in data owner)",
    "approved_on": "2026-11-05",
    "version": "2026-11-05-approved",
    "changes": {
      "physiological-alarm": {"horizon": "long-term", "reason": "an alarm is tied to a patient's condition and must stay confidential for years"}
    }
  }
Only horizon, reversibility and aggregation may change (never the formula or q). Each change needs a reason, which is appended to label_rationale
("Registry v1 change from <old> to <new> because <reason>"). Every entry gets approved_by / approved_on and review_by = approved_on + 1 year.
Output: registry_v1.json (validated with the v2 loader when --loader is given) and a changelog markdown. Mode of every entry before and after is listed.

  python3 make_registry_v1.py --decisions decisions.json --out risk_v2/config/registry/registry_v1.json --changelog docs/risk_v2/REGISTRY_V1_CHANGELOG.md
"""
import argparse
import copy
import datetime
import json
import subprocess
import sys
from pathlib import Path

import rv2_eval as ev

LABELS = ("horizon", "reversibility", "aggregation")
V0 = ev.REPO / "risk_v2/config/registry/registry_v0.json"


def build(v0, dec, pol):
    for k in ("approved_by", "approved_on", "version", "changes"):
        if k not in dec:
            raise SystemExit(f"decisions file lacks '{k}'")
    d = datetime.date.fromisoformat(dec["approved_on"])
    review = d.replace(year=d.year + 1, day=28) if (d.month, d.day) == (2, 29) else d.replace(year=d.year + 1)
    names = {e["stream_type"] for e in v0["entries"]}
    unknown = set(dec["changes"]) - names
    if unknown:
        raise SystemExit(f"changes for unknown types: {sorted(unknown)}")
    out, log = copy.deepcopy(v0), []
    out["registry_version"] = dec["version"]
    for e in out["entries"]:
        before = ev.evaluate(pol, e["horizon"], e["reversibility"], e["aggregation"])
        ch = dec["changes"].get(e["stream_type"])
        old = {k: e[k] for k in LABELS}
        if ch:
            if not ch.get("reason"):
                raise SystemExit(f"{e['stream_type']}: a change needs a reason")
            bad = set(ch) - set(LABELS) - {"reason"}
            if bad:
                raise SystemExit(f"{e['stream_type']}: only {LABELS} may change, got {sorted(bad)}")
            for k in LABELS:
                if k in ch:
                    e[k] = ch[k]
            e["label_rationale"] = (e["label_rationale"].rstrip() + " Registry v1 change from "
                                    + "/".join(old[k] for k in LABELS) + " to " + "/".join(e[k] for k in LABELS) + " because " + ch["reason"].rstrip(".") + ".")
            e["version"] = e["version"] + 1
        e["approved_by"], e["approved_on"], e["review_by"] = dec["approved_by"], dec["approved_on"], review.isoformat()
        after = ev.evaluate(pol, e["horizon"], e["reversibility"], e["aggregation"])
        log.append((e["stream_type"], old, {k: e[k] for k in LABELS}, before, after, ch))
    return out, log


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--decisions", required=True)
    ap.add_argument("--registry", default=str(V0))
    ap.add_argument("--policy", default=str(ev.DEFAULT_POLICY))
    ap.add_argument("--out", required=True)
    ap.add_argument("--changelog")
    ap.add_argument("--loader", help="rv2_registry_report (Linux/WSL) to validate the result with the real v2 loader")
    a = ap.parse_args()
    if Path(a.out).resolve() == Path(a.registry).resolve():
        sys.exit("refusing to overwrite the input registry")
    v0, pol = ev.load_registry(a.registry), ev.load_policy(a.policy)
    out, log = build(v0, json.loads(Path(a.decisions).read_text(encoding="utf-8")), pol)
    Path(a.out).write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8", newline="\n")
    if a.loader:
        r = subprocess.run([a.loader, "--policy", a.policy, "--registry", a.out, "--years", "0"], capture_output=True, text=True)
        if r.returncode:
            sys.exit(f"v2 loader rejected {a.out}: {(r.stderr or r.stdout).strip()}")
        print("v2 loader: OK")
    changed = [x for x in log if x[5]]
    print(f"{a.out}: version {out['registry_version']}, {len(out['entries'])} entries, {len(changed)} label changes, all signed by {out['entries'][0]['approved_by']}")
    if a.changelog:
        L = [f"# Registry v1 changelog ({out['registry_version']})", "",
             f"Built by `tools/risk_v2/jev/make_registry_v1.py` from `registry_v0.json` ({v0['registry_version']}) and the data owner's decisions file. Policy `{pol['policy_version']}`. "
             "The formula and q are unchanged; only horizon / reversibility / aggregation labels may change.", "",
             f"Signed by: {out['entries'][0]['approved_by']} on {out['entries'][0]['approved_on']}; review_by {out['entries'][0]['review_by']}.", "",
             "| Stream type | Labels before | Labels after | rho before | rho after | Mode before | Mode after | Reason |", "|---|---|---|---|---|---|---|---|"]
        for t, old, new, b, af, ch in log:
            if ch:
                L.append(f"| {t} | {'/'.join(old.values())} | {'/'.join(new.values())} | {b['rho']:.4g} | {af['rho']:.4g} | {b['mode']} | {af['mode']} | {ch['reason']} |")
        if not changed:
            L.append("| (no label changes; every entry re-signed) | | | | | | | |")
        Path(a.changelog).write_text("\n".join(L) + "\n", encoding="utf-8")
        print(f"changelog -> {a.changelog}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Enrol a new stream type: 4 facts -> JEV -> mapping -> complete registry entry -> validate -> new registry file.

JEV classifies the data; the registry and rho decide the mode. This tool never decides a mode; it only
produces the labels the registry needs, and reports what rho would then say.

  enroll_type.py --registry R.json --out R2.json --device bedside_monitor --type spo2-trend \
      --fields spo2,patient_id,timestamp --department ICU --data-class numeric --device-class bedside-monitor
  enroll_type.py --audit --registry R.json --key data/answer_key_v1.csv --report audit.md   # report only

Exit codes: 0 written, 2 bad input or validation, 3 JEV unavailable (nothing written: the gateway keeps the stream
parked and retries), 4 H-strict stop (entry would be Classical), 5 type exists, 6 JEV answered but the output is
invalid (nothing written: the gateway refuses the stream). No exit code ever produces a Classical stream.
Existing entries are never changed, so enrolment can never lower a mode.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import jev_adapter
import mapping
import rv2_eval as ev
from questions import QUESTION_SET_VERSION, build_description, sanitize

HERE = Path(__file__).resolve().parent
DATA_CLASSES = ("waveform", "numeric", "event", "spot-reading", "imaging", "config", "firmware", "telemetry", "log")
INITIATORS = ("device", "server", "either")
RETENTION_HORIZON = {"seconds": "ephemeral", "days": "short-term", "years": "long-term", "permanent": "permanent"}
TYPE_RE = re.compile(r"^(?!-)(?!.*--)[a-z0-9-]{1,63}(?<!-)$")


class EnrolError(Exception):
    def __init__(self, msg, code):
        super().__init__(msg)
        self.code = code


def cache_key(device, type_name, fields, dept, model, direction=None):
    s = "|".join([device, type_name, ",".join(sorted(fields)), dept, QUESTION_SET_VERSION, model] + ([direction] if direction else []))
    return hashlib.sha256(s.encode()).hexdigest()


def ask_jev(device, type_name, fields, dept, cache_dir, model, direction=None):
    """Returns (answers, raw, cached). Cache key: device, type, sorted fields, department, question-set and model version."""
    cf = Path(cache_dir) / f"{cache_key(device, type_name, fields, dept, model, direction)}.json" if cache_dir else None
    if cf and cf.exists():
        raw = json.loads(cf.read_text())
        return jev_adapter.to_answers(raw["response"]), raw, True
    desc = build_description(device, type_name, fields, dept, direction=direction)   # sanitised: raw device text is never forwarded
    try:
        resp = jev_adapter.ask(desc)
    except Exception as err:   # refused, timeout, DNS, HTTP error: JEV is down -> the gateway keeps the stream parked and retries
        raise EnrolError(f"JEV unavailable ({type(err).__name__}: {err}); nothing written, the gateway will retry", 3)
    try:
        answers = jev_adapter.to_answers(resp)
    except Exception as err:   # JEV answered but the answer is unusable: retrying would give the same -> the gateway refuses the stream
        raise EnrolError(f"JEV output invalid ({type(err).__name__}: {err}); nothing written, the stream is refused", 6)
    raw = {"description": desc, "response": resp, "question_set": QUESTION_SET_VERSION, "model": model}
    if cf:
        cf.parent.mkdir(parents=True, exist_ok=True)
        cf.write_text(json.dumps(raw, indent=1))
    return answers, raw, False


def build_entry(type_name, labels, a, today, raw_model):
    top = f"'{labels['top_candidate']}' ({labels['top_prob']:.2f})"
    rationale = (f"Labelled {labels['horizon']}/{labels['reversibility']}/{labels['aggregation']} because JEV question set "
                 f"{QUESTION_SET_VERSION} (model {raw_model}) ranked {top} as the data kind; " + "; ".join(labels["why"]) + ".")
    d = datetime.date.fromisoformat(today)
    review = d.replace(year=d.year + 1, day=28) if (d.month, d.day) == (2, 29) else d.replace(year=d.year + 1)
    return {
        "stream_type": type_name, "version": 1,
        "title": type_name.replace("-", " ").capitalize()[:90],
        "description": f"{type_name} ({a.data_class}), enrolled from {sanitize(a.device)} in {sanitize(a.department)}; labels from JEV.",
        "data_class": a.data_class, "horizon": labels["horizon"], "reversibility": labels["reversibility"],
        "aggregation": labels["aggregation"], "contains_patient_identifiers": labels["contains_patient_identifiers"],
        "label_rationale": rationale[:500], "approved_by": f"JEV {QUESTION_SET_VERSION.split('-')[0]} / Open-Jev-9B",
        "approved_on": today, "review_by": review.isoformat(), "allowed_classes": [a.device_class],
        "initiator": a.initiator, "standard_ref": None, "indicative_rate": None, "indicative_bytes": None, "status": "active"}


def prevalidate(entry):
    """Python mirror of the v2 loader's rules; the C loader is the authority and runs when available."""
    bad = []
    if not TYPE_RE.match(entry["stream_type"]): bad.append("stream_type")
    if entry["data_class"] not in DATA_CLASSES: bad.append("data_class")
    if entry["horizon"] not in ev.HORIZONS or entry["reversibility"] not in ev.REVERSIBILITY \
            or entry["aggregation"] not in ev.AGGREGATION: bad.append("labels")
    if len(entry["title"]) >= 96 or len(entry["description"]) >= 256 or len(entry["label_rationale"]) >= 512 \
            or len(entry["approved_by"]) >= 96: bad.append("lengths")
    if (entry["horizon"] == "permanent" or entry["reversibility"] == "irreversible") \
            and not entry["contains_patient_identifiers"] and not re.search("because|reason", entry["label_rationale"], re.I):
        bad.append("rationale")
    return bad


def find_loader(explicit):
    for c in (explicit, os.environ.get("RV2_REGISTRY_REPORT"), str(ev.REPO / "risk_v2/build/rv2_registry_report"),
              shutil.which("rv2_registry_report")):
        if c and Path(c).exists():
            return c
    return None


def c_validate(loader, policy, registry_path):
    """(ok, message); ok is None when the binary cannot run here (for example a Linux build on Windows)."""
    try:
        r = subprocess.run([loader, "--policy", str(policy), "--registry", str(registry_path), "--years", "0"],
                           capture_output=True, text=True)
    except OSError as err:
        return None, str(err)
    return r.returncode == 0, (r.stderr or r.stdout).strip()


def new_version(entries):
    return "jev-enrolled-" + hashlib.sha256(json.dumps(entries, sort_keys=True).encode()).hexdigest()[:8]


MDC_RE = re.compile(r"^mdc:(\d{1,10})$")


def load_mdc_table():
    """ISO/IEEE 11073-10101 code -> words. The table is data (data/mdc_codes.json, or RV2_MDC_TABLE); a code that is not in it is never guessed."""
    path = Path(os.environ.get("RV2_MDC_TABLE", HERE / "data" / "mdc_codes.json"))
    try:
        return json.loads(path.read_text(encoding="utf-8")).get("codes", {})
    except (OSError, ValueError):
        return {}


def resolve_codes(tokens):
    """Turn 'mdc:<n>' tokens (what the wire decoder produces for a numeric code) back into words. An unknown code fails the enrolment (exit 2):
    the stream is refused, which is the safe side."""
    table, out = None, []
    for t in tokens:
        m = MDC_RE.match(t)
        if not m:
            out.append(t)
            continue
        table = load_mdc_table() if table is None else table
        words = table.get(m.group(1))
        if not words:
            raise EnrolError(f"11073-10101 code {m.group(1)} is not in the code table; nothing written, the stream is refused", 2)
        out.append(words)
    return out


def enroll(a):
    a.device = resolve_codes([a.device])[0]
    if not TYPE_RE.match(a.type):
        raise EnrolError(f"stream type '{a.type}' is not lowercase-hyphenated (1-63 chars)", 2)
    if a.data_class not in DATA_CLASSES or a.initiator not in INITIATORS:
        raise EnrolError("bad --data-class or --initiator", 2)
    reg = ev.load_registry(a.registry)
    if any(e["stream_type"] == a.type for e in reg["entries"]):
        raise EnrolError(f"'{a.type}' already exists; enrolment never edits an existing entry", 5)
    fields = resolve_codes([f.strip() for f in a.fields.split(",") if f.strip()])
    if not fields:
        raise EnrolError("--fields is empty", 2)
    model = os.environ.get("JEV_MODEL", jev_adapter.JEV_MODEL)
    answers, raw, cached = ask_jev(a.device, a.type, fields, a.department, a.cache_dir, model, a.direction)
    labels = mapping.to_labels(answers, a.data_class)
    jev_horizon = labels["horizon"]
    if a.retention_hint:                     # a retention hint may only RAISE the horizon: horizon = max(JEV, hint), never lower
        hint = RETENTION_HORIZON[a.retention_hint]
        order = mapping.HORIZON_OF_LEVEL
        if order.index(hint) > order.index(jev_horizon):
            labels["horizon"] = hint
            labels["why"] = list(labels["why"]) + [f"retention hint '{a.retention_hint}' raised the horizon from {jev_horizon} to {hint}"]
        print(f"horizon: JEV {jev_horizon}, hint {hint} ({a.retention_hint}), used {labels['horizon']}", file=sys.stderr)
    entry = build_entry(a.type, labels, a, a.today, raw["response"].get("model", model))
    bad = prevalidate(entry)
    if bad:
        raise EnrolError(f"entry failed pre-validation: {bad}", 2)
    pol = ev.load_policy(a.policy)
    r = ev.evaluate(pol, entry["horizon"], entry["reversibility"], entry["aggregation"], ev.now_years(pol, a.today))
    if a.h_strict and r["mode"] == "classical" and not a.confirm_classical:
        raise EnrolError(f"H-strict: entry would be Classical (rho {r['rho']:.4g}); the data owner must confirm "
                         "with --confirm-classical. Nothing written.", 4)
    out = {"registry_version": new_version(reg["entries"] + [entry]), "entries": reg["entries"] + [entry]}
    text = json.dumps(out, indent=2) + "\n"
    loader = find_loader(a.loader)
    if loader:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8", newline="\n") as tf:
            tf.write(text)
        ok, msg = c_validate(loader, a.policy, tf.name)
        os.unlink(tf.name)
        if ok is None:
            print(f"note: C loader not runnable here ({msg}); only the Python pre-validation ran", file=sys.stderr)
            loader = None
        elif not ok:
            raise EnrolError(f"v2 loader rejected the new registry: {msg}", 2)
    else:
        print("note: C loader (rv2_registry_report) not found; only the Python pre-validation ran", file=sys.stderr)
    Path(a.out).write_text(text, encoding="utf-8", newline="\n")
    if a.raw_dir:
        Path(a.raw_dir).mkdir(parents=True, exist_ok=True)
        (Path(a.raw_dir) / f"{a.type}.raw_answers.json").write_text(json.dumps(raw, indent=1))
    print(json.dumps({"stream_type": a.type, "horizon": entry["horizon"], "reversibility": entry["reversibility"],
                      "aggregation": entry["aggregation"], "tier": r["tier"], "rho": round(r["rho"], 4), "mode": r["mode"],
                      "registry_version": out["registry_version"], "cached": cached, "c_loader": bool(loader),
                      "jev_horizon": jev_horizon, "retention_hint": a.retention_hint, "direction": a.direction}))
    if a.sign_manifest:   # only after the registry is written
        sign_manifest(a, out["registry_version"])
    return 0


def sign_manifest(a, new_registry_version):
    tool = a.manifest_tool or shutil.which("rv2_manifest_tool") or str(ev.REPO / "risk_v2/build/rv2_manifest_tool")
    if not Path(tool).exists() or not a.sk:
        raise EnrolError("--sign-manifest needs rv2_manifest_tool and --sk", 2)
    m = json.loads(Path(a.sign_manifest).read_text())
    if a.type not in m["stream_types"]:
        m["stream_types"].append(a.type)
    m["registry_version"], m["signature"] = new_registry_version, ""
    tmp = Path(a.sign_manifest).with_suffix(".unsigned.json")
    tmp.write_text(json.dumps(m, indent=1))
    r = subprocess.run([tool, "sign", a.sk, str(tmp)], capture_output=True, text=True)
    tmp.unlink()
    if r.returncode:
        raise EnrolError(f"manifest signing failed: {r.stderr.strip()}", 2)
    dst = Path(a.sign_manifest).with_suffix(".signed.json")
    dst.write_text(r.stdout)
    print(f"signed manifest written to {dst}")


def audit(a):
    """Report only: where would JEV's labels change the decision for approved entries? Never writes a registry."""
    import csv
    reg, pol = ev.load_registry(a.registry), ev.load_policy(a.policy)
    ent = {e["stream_type"]: e for e in reg["entries"]}
    model = os.environ.get("JEV_MODEL", jev_adapter.JEV_MODEL)
    lines = ["# Auditor report (report only; no registry changed)", "",
             f"registry `{reg['registry_version']}` · policy `{pol['policy_version']}` · question set `{QUESTION_SET_VERSION}` "
             f"· mapping `{mapping.MAPPING_VERSION}` · model `{model}`", "",
             "| Type | Approved decision | JEV-label decision | Label differences | Decision changes |", "|---|---|---|---|---|"]
    n_change = n_fail = 0
    for k in csv.DictReader(open(a.key, encoding="utf-8")):
        e = ent.get(k["stream_type"])
        if not e:
            continue
        try:
            answers, _, _ = ask_jev(k["device"], k["stream_type"], k["fields"].split("|"), k["department"], a.cache_dir, model)
        except EnrolError as err:
            n_fail += 1
            lines.append(f"| {k['stream_type']} | | | JEV unavailable: {err} | |")
            continue
        lab = mapping.to_labels(answers, e["data_class"])
        cur = ev.evaluate(pol, e["horizon"], e["reversibility"], e["aggregation"])["mode"]
        new = ev.evaluate(pol, lab["horizon"], lab["reversibility"], lab["aggregation"])["mode"]
        diffs = [f"{f}: {e[f]} -> {lab[f]}" for f in ("horizon", "reversibility", "aggregation") if e[f] != lab[f]]
        n_change += cur != new
        lines.append(f"| {k['stream_type']} | {cur} | {new} | {'; '.join(diffs) or 'none'} | {'YES' if cur != new else ''} |")
    lines += ["", f"Decision changes: {n_change}. JEV failures: {n_fail}."]
    Path(a.report).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"audit report -> {a.report} ({n_change} decision changes, {n_fail} failures)")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--registry", required=True)
    ap.add_argument("--policy", default=str(ev.DEFAULT_POLICY))
    ap.add_argument("--out")
    ap.add_argument("--device"); ap.add_argument("--type"); ap.add_argument("--fields"); ap.add_argument("--department")
    ap.add_argument("--data-class", dest="data_class", default="telemetry",
                    help="not carried by the wire declaration; default telemetry (recurring, the conservative reading)")
    ap.add_argument("--device-class", dest="device_class")
    ap.add_argument("--initiator", default="device")
    ap.add_argument("--direction", choices=("telemetry", "command"), help="key 5 of the declaration; part of the label cache key and of the description JEV reads")
    ap.add_argument("--retention-hint", dest="retention_hint", choices=tuple(RETENTION_HORIZON), help="key 7: may only raise the horizon JEV gives")
    ap.add_argument("--today", default=datetime.date.today().isoformat(), help="fixed date for reproducible runs")
    ap.add_argument("--cache-dir", default=str(HERE / "jev_cache")); ap.add_argument("--raw-dir")
    ap.add_argument("--loader", help="path to rv2_registry_report (Linux/WSL build)")
    ap.add_argument("--h-strict", action="store_true", help="evaluation comparison only: stop if the entry would be Classical")
    ap.add_argument("--confirm-classical", action="store_true", help="data owner confirms a Classical entry under --h-strict")
    ap.add_argument("--sign-manifest"); ap.add_argument("--sk"); ap.add_argument("--manifest-tool")
    ap.add_argument("--audit", action="store_true")
    ap.add_argument("--key", default=str(HERE / "data/answer_key_v1.csv")); ap.add_argument("--report")
    a = ap.parse_args()
    try:
        if a.audit:
            if not a.report:
                ap.error("--audit needs --report")
            return audit(a)
        for need in ("out", "device", "type", "fields", "department", "device_class"):
            if not getattr(a, need):
                ap.error(f"--{need.replace('_', '-')} is required")
        return enroll(a)
    except EnrolError as err:
        print(f"enroll_type: {err}", file=sys.stderr)
        return err.code


if __name__ == "__main__":
    sys.exit(main())

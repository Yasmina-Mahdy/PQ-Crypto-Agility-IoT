#!/usr/bin/env python3
"""Helper of scripts/sim_fleet.sh (P1-2).

  sim_fleet_report.py plan   --registry FILE --devices N --seed K      prints one line per device:  idx|device_id|class|known types|undefined spec
  sim_fleet_report.py report --dir DIR --devices N --servers M --today D --policy F --registry F [--assert]
                                                                       writes DIR/decisions.csv and DIR/summary.txt; with --assert exits 1 on a failed check

The oracle is tools/risk_v2/jev/rv2_eval.py (an independent Python port of the rho rule): every decision the gateway logged must equal what it computes
from the registry entry (base catalogue plus any registry-N.json JEV enrolled during the run) and the policy at the run's fixed date.
"""
import argparse
import csv
import json
import random
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tools" / "risk_v2" / "jev"))
import rv2_eval as ev  # noqa: E402

# Realistic declarations a device may send as "undefined": name:device:fields:department (the --open-undefined syntax of apps/server.c).
UNDEFINED = [
    "infusion-dose-trend:infusion pump:drug_name,rate,patient_id:Oncology",
    "ward-bed-occupancy:bed sensor:bed_id,occupied,patient_id:Ward",
    "oxygen-saturation-trend:bedside monitor:spo2,heart_rate,patient_id:ICU",
    "room-temperature-log:room sensor:room_id,temperature_c:Facilities",
    "fridge-temperature-trend:refrigerator sensor:fridge_id,temperature_c:Pharmacy",
    "nurse-call-events:call button:button_id,room_id,pressed:Ward",
]


def classes_and_types(reg):
    by_class = {}
    for e in reg["entries"]:
        if e.get("status") != "active" or e.get("initiator") not in ("device", "either"):
            continue
        for c in e["allowed_classes"]:
            if c != "*":
                by_class.setdefault(c, []).append(e["stream_type"])
    universal = [e["stream_type"] for e in reg["entries"] if e.get("status") == "active" and "*" in e["allowed_classes"] and e.get("initiator") in ("device", "either")]
    return by_class, universal


def plan(a):
    reg = json.loads(Path(a.registry).read_text(encoding="utf-8"))
    by_class, universal = classes_and_types(reg)
    classes = sorted(by_class)
    rnd = random.Random(a.seed)
    und = list(UNDEFINED)
    rnd.shuffle(und)
    for i in range(1, a.devices + 1):
        cls = classes[(i - 1) % len(classes)]                    # round-robin: every class is used while N >= number of classes
        pool = sorted(set(by_class[cls]))
        k = min(len(pool), rnd.choice((2, 3)))
        types = rnd.sample(pool, k)
        if universal and len(types) < 3:
            u = rnd.choice(universal)
            if u not in types:
                types.append(u)
        spec = und[(i - 1) % len(und)] if rnd.random() < 1 / 3 else "-"
        print(f"{i}|device-{i:02d}|{cls}|{','.join(types)}|{spec}")


def load_entries(d, base):
    entries = {e["stream_type"]: e for e in json.loads(Path(base).read_text(encoding="utf-8"))["entries"]}
    for f in sorted(Path(d, "jev").glob("registry-*.json"), key=lambda p: int(re.findall(r"\d+", p.stem)[0])):
        try:
            for e in json.loads(f.read_text(encoding="utf-8"))["entries"]:
                entries.setdefault(e["stream_type"], e)
        except Exception:
            pass
    return entries


def report(a):
    d = Path(a.dir)
    gw = (d / "gw.final.log").read_text(encoding="utf-8", errors="replace")
    pol = ev.load_policy(a.policy)
    now = ev.now_years(pol, a.today)
    entries = load_entries(d, a.registry)
    devs = {}
    for line in (d / "plan.txt").read_text().splitlines():
        idx, did, cls, types, und = line.split("|")
        devs[did] = {"idx": int(idx), "class": cls, "types": types.split(","), "und": und, "flows": {}}
    # session -> device
    sess = {m.group(1): m.group(2) for m in re.finditer(r"ev=session_open sess=(\d+) device=(\S+)", gw)}
    # device log: stream id -> (type, flow), and the time to ACCEPT
    for did, info in devs.items():
        log = (d / f"dev{info['idx']}.log").read_text(encoding="utf-8", errors="replace") if (d / f"dev{info['idx']}.log").exists() else ""
        info["open"] = {}
        for m in re.finditer(r"STREAM_OPEN id=(\d+) type=undefined \(proposed '([^']+)'", log):
            info["open"][int(m.group(1))] = (m.group(2), "B")
        for m in re.finditer(r"STREAM_OPEN id=(\d+) type=([a-z0-9-]+)\s*$", log, re.M):
            info["open"][int(m.group(1))] = (m.group(2), "A")
        info["accept_ms"] = {int(m.group(1)): int(m.group(2)) for m in re.finditer(r"STREAM_ACCEPT id=(\d+) \((\d+) ms after OPEN\)", log)}
        info["refused"] = {int(m.group(1)): m.group(2) for m in re.finditer(r"STREAM_REFUSE id=(\d+) reason=(\S+)", log)}
    rows, mismatches, checked = [], [], 0
    seen = set()
    for m in re.finditer(r"ev=stream_open sess=(\d+) stream=(\d+) type=(\S+) tier=(\S+) L=\S+ f_now=\S+ f_nowL=\S+ p_q=\S+ q=\S+ rho=(\S+) mode=(\S+) action=(\S+) reason=(\S+)", gw):
        sid, stream, typ, tier, rho, mode, action, reason = m.groups()
        did = sess.get(sid)
        if did not in devs or (did, typ) in seen:
            continue
        seen.add((did, typ))
        info = devs[did]
        flow = next((f for (t, f) in info["open"].values() if t == typ), "A")
        sid_dev = next((i for i, (t, f) in info["open"].items() if t == typ), None)
        t_acc = info["accept_ms"].get(sid_dev, "") if sid_dev else ""
        e = entries.get(typ)
        if e is None:
            mismatches.append(f"{did} {typ}: no registry entry to check against")
        else:
            want = ev.evaluate(pol, e["horizon"], e["reversibility"], e["aggregation"], now)
            checked += 1
            if want["mode"] != mode or abs(want["rho"] - float(rho)) > 1e-4 * max(1.0, want["rho"]):
                mismatches.append(f"{did} {typ}: gateway mode={mode} rho={rho}, oracle mode={want['mode']} rho={want['rho']:.6g}")
        rows.append({"device": did, "class": info["class"], "type": typ, "flow": flow, "rho": rho, "mode": mode,
                     "escalated": 1 if action == "escalate" else 0, "time_to_accept_ms": t_acc})
    rows.sort(key=lambda r: (r["device"], r["type"]))
    with open(d / "decisions.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["device", "class", "type", "flow", "rho", "mode", "escalated", "time_to_accept_ms"])
        w.writeheader()
        w.writerows(rows)

    # ---- summary
    n_conn = len(set(re.findall(r"device (device-\d+) connected", gw)))
    handshakes = len(re.findall(r"device device-\d+ connected", gw)) + len(re.findall(r"server-\d+ (?:PQ|classical) connection up", gw))
    esc = len(re.findall(r"a stream needs PQ -- escalating this device hop", gw))
    tick = len(re.findall(r"risk engine: device \S+ now needs PQ", gw))
    wear = len(re.findall(r": key wear limit reached", gw))
    age = len(re.findall(r": key age limit reached", gw))
    pq_dev = {m.group(1) for m in re.finditer(r"(device-\d+): rekeyed in \d+ ms -- KEM=PQ", gw)}
    rec_pq = len(re.findall(r"device-\d+ -> server-\d+ over the PQ connection \(device hop PQ", gw))
    rec_cl = len(re.findall(r"device-\d+ -> server-\d+ over the classical connection", gw))
    rec_up = len(re.findall(r"over the PQ connection \(device hop classical; upgraded to PQ\)", gw))
    synth_bytes = {}
    for did, info in devs.items():
        p = d / f"dev{info['idx']}.log"
        if not p.exists():
            continue
        last = {}
        for m in re.finditer(r"\[SYNTH\] (\S+)\s+sent (\d+) records, (\d+) bytes", p.read_text(encoding="utf-8", errors="replace")):
            last[m.group(1)] = (int(m.group(2)), int(m.group(3)))
        synth_bytes[did] = sum(b for (_, b) in last.values())
    b_pq = sum(b for did, b in synth_bytes.items() if did in pq_dev)
    b_cl = sum(b for did, b in synth_bytes.items() if did not in pq_dev)
    dropped = sorted(set(re.findall(r"device (device-\d+) disconnected", gw)))
    pq_on_classical = [dd for dd in sorted(pq_dev) if re.search(rf"{dd} -> server-\d+ over the classical connection", gw)]
    lines = [
        f"fleet: {a.devices} devices, {a.servers} servers, engine clock {a.today}",
        f"devices connected: {n_conn}; decisions logged: {len(rows)} ({sum(r['escalated'] for r in rows)} escalated, {sum(1 for r in rows if r['flow'] == 'B')} via JEV)",
        f"handshakes: {handshakes} (device hops + server connections)",
        f"rekeys by reason: stream escalation 0x03: {esc}; tick/reload escalation 0x03: {tick}; wear 0x04: {wear}; key age 0x04: {age}",
        f"device hops that ended PQ: {len(pq_dev)} of {n_conn}",
        f"records by mode (router log, device -> server): PQ hop {rec_pq}, classical hop (own connection) {rec_cl}, classical hop upgraded onto the PQ connection {rec_up}",
        f"bytes per mode (device-side stream totals, split by the device hop's final mode; an approximation): PQ {b_pq}, classical {b_cl}",
        "mean time to ACCEPT (ms): " + (str(round(sum(int(r["time_to_accept_ms"]) for r in rows if r["time_to_accept_ms"] != "") / max(1, sum(1 for r in rows if r["time_to_accept_ms"] != "")))) if any(r["time_to_accept_ms"] != "" for r in rows) else "n/a"),
    ]
    ok = True
    checks = []
    c1 = not dropped and n_conn == a.devices
    checks.append(("no session dropped, all devices connected", c1, f"dropped={dropped} connected={n_conn}/{a.devices}"))
    c2 = checked > 0 and not mismatches
    checks.append((f"every decision matches the oracle ({checked} checked)", c2, "; ".join(mismatches[:5])))
    c3 = not pq_on_classical and rec_pq + rec_cl + rec_up > 0
    checks.append(("every PQ stream ran only on PQ hops (no PQ device's data over a classical connection)", c3, f"offenders={pq_on_classical}"))
    for name, good, why in checks:
        lines.append(("PASS  " if good else "FAIL  ") + name + ("" if good else f"  ({why})"))
        ok &= good
    (d / "summary.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"decisions: {d / 'decisions.csv'}")
    if a.assert_ and not ok:
        print("sim-fleet: FAILED")
        return 1
    if a.assert_:
        print("sim-fleet: ALL PASSED")
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan"); p.add_argument("--registry", required=True); p.add_argument("--devices", type=int, required=True); p.add_argument("--seed", type=int, default=1)
    r = sub.add_parser("report"); r.add_argument("--dir", required=True); r.add_argument("--devices", type=int, required=True); r.add_argument("--servers", type=int, required=True)
    r.add_argument("--today", required=True); r.add_argument("--policy", required=True); r.add_argument("--registry", required=True)
    r.add_argument("--assert", dest="assert_", action="store_true")
    a = ap.parse_args()
    sys.exit(plan(a) or 0 if a.cmd == "plan" else report(a))


if __name__ == "__main__":
    main()

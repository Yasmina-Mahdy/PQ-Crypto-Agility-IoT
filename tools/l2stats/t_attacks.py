"""
#4 Attack statistics.

  repeat    every case of make test-l2-attacks (A0-A14), N times each with a different relay seed and
            start offset, judged by the same checker (scripts/l2_attacks_check.py): pass rate and the
            distribution of recovery times.
  position  each attack action (modify-once, forge-data, forge-epoch) at EVERY message of the
            handshake, both directions: does the session survive, get retried, or fail? Shows that no
            unprotected window is left once the keys exist.
  flood     STRESS: a sustained flood of forged frames toward the gateway (bad tag, untagged, wrong
            dst, new-epoch HELLOs) at 100 ... 100000 frames/s while a device exchanges echoes; a second
            device tries to connect during the flood. Measured: echoes during the flood, RTT, gateway
            CPU, rate actually achieved. LIMIT = the first rate where echoes drop below 95 %, the session
            is lost or the new device cannot connect.
"""
import os, random, re, signal, subprocess, sys, time
from common import (Results, Rig, AttackRig, Proc, Sampler, relay, relay_stats, summarize, log, device_metrics,
                    gw_session_facts, now)

UNDEF = AttackRig.UNDEF
CASES = [  # id, name, secs, relay args, device args, checker kind
    ("A0", "c0", 20, ["--action", "none"], [], "control"),
    ("A1", "p1", 30, ["--dir", "d2g", "--at", "KEY_EXCHANGE:1", "--action", "modify-once"], [], "prekey"),
    ("A2", "p2", 30, ["--dir", "g2d", "--at", "SERVER_HELLO:1", "--action", "forge-data"], [], "prekey"),
    ("A3", "h1", 20, ["--dir", "d2g", "--at", "SIGNED_CERTIFICATE:1", "--action", "modify-once"], [], "survive"),
    ("A4", "h2", 20, ["--dir", "g2d", "--at", "FINISHED:1", "--action", "forge-data"], [], "survive"),
    ("A5", "h3", 20, ["--dir", "d2g", "--at", "CERT_VERIFY:1", "--action", "forge-epoch"], [], "survive"),
    ("A6", "h3w", 20, ["--dir", "d2g", "--at", "SIGNED_CERTIFICATE:1", "--action", "forge-epoch"], [], "survive"),
    ("A7", "d1", 20, ["--dir", "d2g", "--at", "ENCRYPTED_PAYLOAD:3", "--action", "modify-once"], [], "survive"),
    ("A8", "d2", 20, ["--dir", "d2g", "--at", "ENCRYPTED_PAYLOAD:3", "--action", "forge-data"], [], "survive"),
    ("A9", "d3", 20, ["--dir", "d2g", "--at", "ENCRYPTED_PAYLOAD:3", "--action", "forge-epoch"], [], "survive"),
    ("A10", "d4", 20, ["--dir", "d2g", "--at", "ENCRYPTED_PAYLOAD:3", "--action", "drop", "--count", "3"], [], "survive"),
    ("A11", "d5", 40, ["--dir", "d2g", "--at", "ENCRYPTED_PAYLOAD:3", "--action", "modify-all", "--modify-secs", "10"], [], "dies"),
    ("A12", "r1", 30, ["--dir", "g2d", "--at", "REKEY_REQUEST:1", "--action", "modify-once"], ["--open-undefined", UNDEF], "rekey"),
    ("A13", "r2", 30, ["--dir", "d2g", "--at", "KEY_EXCHANGE:2", "--action", "forge-data"], ["--open-undefined", UNDEF], "rekey"),
    ("A14", "s1", 30, ["--action", "replay-old-on-restart"], [], "restart"),
]


def _restart(ar):
    """A14: kill -9 the device after ~4 s of data, restart it at once (same log file)."""
    def between(gw, rl, dev, out, name):
        rl.wait_for(r"PHASE data", 20)
        time.sleep(4)
        dev.signal(signal.SIGKILL)
        dev.wait(2)
        with open("%s/%s.events" % (out, name), "w") as f:
            f.write("T=%.3f RESTART\n" % now())
        p = Proc(dev.cmd_line, "%s/%s.dev.log" % (out, name), ar.env(), append=True)
        return [p]
    return between


def check(out, name, kind):
    r = subprocess.run([sys.executable, "scripts/l2_attacks_check.py", out, name, kind], stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT)
    rows = open(os.path.join(out, "summary.tsv")).read().strip().splitlines()
    f = rows[-1].split("\t")
    return {"pass": f[1] == "PASS", "handshakes": int(f[2]), "records": int(f[3]), "errors": int(f[4]),
            "recovery_s": float(f[5]) if f[5] not in ("-", "") else None, "what": f[6] if len(f) > 6 else "",
            "fails": [l.strip() for l in r.stdout.decode(errors="replace").splitlines() if "FAIL" in l]}


def repeat(a, R):
    ar = AttackRig()
    ar.start_mock(R.logs)
    N = 2 if a.quick else a.reps or 10
    pick = [c for c in CASES if not a.only_cases or c[0] in a.only_cases]
    rows, per = [], {}
    for rep in range(1, N + 1):
        out = "%s/rep%02d" % (R.logs, rep)
        os.makedirs(out, exist_ok=True)
        for cid, name, secs, rargs, dargs, kind in pick:
            rnd = random.Random(rep * 1000 + hash(cid) % 997)
            time.sleep(rnd.uniform(0, 0.5))                 # vary where in the timing the attack lands
            ar.run(out, name, secs, rargs + ["--seed", str(rep)], dargs,
                   between=_restart(ar) if cid == "A14" else None)
            c = check(out, name, kind)
            c.update({"case": cid, "rep": rep})
            rows.append(c)
            per.setdefault(cid, []).append(c)
            log("rep %d %s: %s, handshakes %d, recovery %s s%s" % (rep, cid, "PASS" if c["pass"] else "FAIL", c["handshakes"],
                c["recovery_s"], ("  " + "; ".join(c["fails"])) if c["fails"] else ""))
    ar.stop()
    summ = []
    for cid, *_ in pick:
        rs = per.get(cid, [])
        rec = summarize([r["recovery_s"] for r in rs if r["recovery_s"] is not None])
        summ.append({"case": cid, "runs": len(rs), "passed": sum(r["pass"] for r in rs),
                     "decryption_failures": sum(r["errors"] for r in rs), "rec_p50_s": rec.get("p50"),
                     "rec_p95_s": rec.get("p95"), "rec_max_s": rec.get("max"),
                     "handshakes_mean": summarize([r["handshakes"] for r in rs]).get("mean")})
    R.csv("repeat_runs.csv", [{k: v for k, v in r.items() if k != "fails"} for r in rows])
    R.csv("repeat_summary.csv", summ)
    R.tex("repeat.tex", "Attack cases repeated %d times each (different seeds and timing)." % N,
          ["Case", "Passed", "Decryption failures", "Recovery p50 s", "p95 s", "Max s", "Handshakes"],
          [[s["case"], "%d/%d" % (s["passed"], s["runs"]), s["decryption_failures"], s["rec_p50_s"], s["rec_p95_s"],
            s["rec_max_s"], s["handshakes_mean"]] for s in summ], label="tab:l2-att-repeat")
    R.summary["repeat"] = summ


def position(a, R):
    ar = AttackRig()
    out = R.logs + "/position"
    gw, rl, dev = ar.run(out, "ctl", 15, ["--action", "none"])
    targets = []
    for t, l in rl.lines:
        m = re.search(r"MSG dir=(\S+) type=(\S+) n=1 phase=(prekey|handshake)", l)
        if m and (m.group(1), m.group(2)) not in [(x[0], x[1]) for x in targets]:
            targets.append((m.group(1), m.group(2), m.group(3)))
    if a.quick:
        targets = targets[:4]
    log("position sweep over %d handshake messages: %s" % (len(targets), ", ".join("%s %s" % (d, t) for d, t, _ in targets)))
    rows = []
    for d, t, ph in targets:
        for action in ("modify-once", "forge-data", "forge-epoch"):
            name = "%s_%s_%s" % (d, t.lower(), action)
            gw, rl, dev = ar.run(out, name, 45, ["--dir", d, "--at", "%s:1" % t, "--action", action])
            f = gw_session_facts(gw, dev)
            fired = any(l.startswith("ATTACK") for _, l in rl.lines)
            t_att = next((tt for tt, l in rl.lines if l.startswith("ATTACK")), None)
            if not f["hc"]:
                outcome = "failed"
            elif len(f["hc"]) == 1 and not f["ends"]:
                outcome = "survived"
            else:
                outcome = "retried"
            after = [x for x in f["hc"] if t_att and x > t_att]
            rec = (after[0] - t_att) if (after and outcome == "retried") else None
            rows.append({"dir": d, "message": t, "phase": ph, "action": action, "fired": fired, "outcome": outcome,
                         "handshakes": len(f["hc"]), "decryption_failures": f["aead"], "retry_s": rec})
            log("%s %-18s %-12s -> %s%s%s" % (d, t, action, outcome if fired else "NOT FIRED",
                                               " (new handshake %.1f s after the attack)" % rec if rec else "",
                                             " (decryption failures %d!)" % f["aead"] if f["aead"] else ""))
    R.csv("position.csv", rows)
    R.tex("position.tex", "Attack at every handshake message (phase: before or after the frame keys); 45 s per run.",
          ["Dir", "Message", "Phase", "modify-once", "forge-data", "forge-epoch"],
          [[d, t, ph] + [next((r["outcome"] if r["fired"] else "not fired") for r in rows
                              if r["dir"] == d and r["message"] == t and r["action"] == ac) for ac in
                         ("modify-once", "forge-data", "forge-epoch")] for d, t, ph in targets], label="tab:l2-att-pos")
    R.summary["position"] = {"targets": len(targets), "decryption_failures": sum(r["decryption_failures"] for r in rows),
                             "outcomes": {o: sum(r["outcome"] == o for r in rows) for o in ("survived", "retried", "failed")}}


def flood(a, R):
    rig = Rig()
    rig.build(2)
    kinds = ["badtag", "untagged", "wrongdst", "hello"]
    rates = [100, 1000, 10000] if a.quick else [100, 300, 1000, 3000, 10000, 30000, 100000]
    after, secs = 3.0, (5.0 if a.quick else 10.0)
    rows, limits = [], []
    for kind in kinds:
        limit = None
        for rate in rates:
            out = "%s/flood_%s_%d" % (R.logs, kind, rate)
            gw = rig.start(out, "classical")
            smp = Sampler(gw.pid)
            rl = relay(out, rig.dev_sock(1), rig.G, ["--flood-rate", str(rate), "--flood-kind", kind,
                                                       "--flood-after", str(after), "--flood-secs", str(secs)])
            n = int((after + secs + 6) * 10)
            d = rig.device(1, ["--to", "server-1", "--count", str(n), "--interval", "100", "--stay", "3"], via=rl.rd, tag="dev1")
            fs = rl.wait_for(r"FLOOD START", 30)
            probe = None
            if fs:
                time.sleep(min(4.0, secs / 2))
                probe = rig.device(2, ["--count", "0", "--stay", "0"], tag="probe")    # a NEW device, straight to the gateway
                probe.wait(20)
            d.wait(n * 0.1 + 40)
            fe = rl.first(r"FLOOD STOP") or (fs + secs if fs else None)
            m = device_metrics(d)
            pm = device_metrics(probe) if probe else {"up": False, "hs_ms": None}
            smp.stop()
            rl.kill()
            R.csv("flood_cpu_%s_%d.csv" % (kind, rate), [{"t_s": t - (fs or t), "cpu_pct": c, "rss_kb": r, "threads": th}
                                                       for t, c, r, th in smp.samples])
            st = relay_stats(rl)
            fl = (st.get("flood") or [{}])[0]
            during = [k for k, t in m["sent_t"].items() if fs and fs <= t <= fe]
            before = [k for k, t in m["sent_t"].items() if fs and t < fs]
            e_during = [k for k in during if k in m["echo_t"]]
            rtt_d = [(m["echo_t"][k] - m["sent_t"][k]) * 1000 for k in e_during]
            rtt_b = [(m["echo_t"][k] - m["sent_t"][k]) * 1000 for k in before if k in m["echo_t"]]
            cpu = smp.stats(fs or 0, fe or 0)["cpu_pct"] if fs else {}
            row = {"kind": kind, "target_rate": rate, "achieved_rate": fl.get("achieved_rate"),
                   "echo_pct_during": 100.0 * len(e_during) / len(during) if during else None,
                   "rtt_p50_before_ms": summarize(rtt_b).get("p50"), "rtt_p95_during_ms": summarize(rtt_d).get("p95"),
                   "gw_cpu_mean_pct": cpu.get("mean"), "gw_cpu_max_pct": cpu.get("max"),
                   "gw_rss_max_kb": smp.stats()["rss_kb_max"], "session_lost": m["closed"] or not m["up"],
                   "new_device_ok": pm["up"], "new_device_hs_ms": pm["hs_ms"]}
            rows.append(row)
            bad = (row["echo_pct_during"] or 0) < 95 or row["session_lost"] or not row["new_device_ok"]
            log("flood %-8s %6d/s (achieved %s/s): echoes %.0f%%, RTT p95 %s ms, gateway CPU %s%%, new device %s%s" % (
                kind, rate, "%.0f" % row["achieved_rate"] if row["achieved_rate"] else "-", row["echo_pct_during"] or 0,
                "%.1f" % row["rtt_p95_during_ms"] if row["rtt_p95_during_ms"] else "-",
                "%.0f" % row["gw_cpu_mean_pct"] if row["gw_cpu_mean_pct"] is not None else "-",
                "ok" if row["new_device_ok"] else "REFUSED", "  <- LIMIT" if bad and limit is None else ""))
            rig.stop()
            if bad and limit is None:
                limit = rate
                break
        limits.append({"kind": kind, "first_degraded_rate": limit})
    R.csv("flood.csv", rows)
    R.csv("flood_limits.csv", limits)
    R.tex("flood.tex", "Flood of forged frames toward the gateway during an echo session.",
          ["Kind", "Target /s", "Achieved /s", "Echoes %", "RTT p95 ms", "GW CPU %", "New device"],
          [[r["kind"], r["target_rate"], r["achieved_rate"], r["echo_pct_during"], r["rtt_p95_during_ms"], r["gw_cpu_mean_pct"],
            "ok" if r["new_device_ok"] else "refused"] for r in rows], label="tab:l2-att-flood")
    R.summary["flood_limits"] = limits


def run(a):
    R = Results("attacks")
    a.only_cases = [x for x in a.only.split(",") if x.startswith("A")] if a.only else []
    subs = [x for x in a.only.split(",") if x in ("repeat", "position", "flood")] if a.only else []
    subs = subs or ["repeat", "position", "flood"]
    if "repeat" in subs:
        repeat(a, R)
    if "position" in subs:
        position(a, R)
    if "flood" in subs:
        flood(a, R)
    R.finish()

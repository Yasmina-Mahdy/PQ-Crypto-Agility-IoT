"""
#3 Robustness under a bad link: sweeps through the relay until handshakes stop succeeding.

For each device-hop mode (classical, pq) and each impairment (applied in both directions):
    loss    0, 5, 10, 20, ... 90 % of frames lost
    delay   one-way delay 0 ... 4000 ms
    jitter  extra uniform 0..J ms per frame (reorders frames), 2 % loss
each point runs K attempts of: connect, handshake, 5 echoed messages, disconnect (timeout per attempt).
Measured: handshake success rate, handshake time (relay: device's first frame -> both Finished),
messages echoed, echo RTT. A sweep stops after two consecutive points below 50 % success:
LIMIT = the last point with >= 90 % success, and the first point below 50 %.

rekey: the single-session gateway escalating a live session to PQ (JEV-labelled stream) under
0..50 % loss: does the rekey complete, and how long does it take.
"""
import time
from common import Results, Rig, AttackRig, relay, relay_stats, summarize, log, device_metrics, gw_session_facts

SWEEPS = {
    "loss":   ("loss %",   [0, 5, 10, 20, 30, 40, 50, 60, 70, 80, 90], lambda v: ["--loss", str(v)]),
    "delay":  ("delay ms", [0, 25, 50, 75, 100, 150, 250, 500, 1000, 1500, 2000, 3000, 4000],
               lambda v: ["--delay-ms", str(v)]),
    "jitter": ("jitter ms", [0, 25, 50, 100, 200, 500, 1000, 2000, 4000], lambda v: ["--jitter-ms", str(v), "--loss", "2"]),
}


def point(rig, out, mode, kind, v, args, K, tmo):
    rl = relay(out, rig.dev_sock(1), rig.G, args, tag="r_%s_%s" % (kind, v))
    ok = 0
    hs_dev, rtts, echoed, sent = [], [], 0, 0
    for k in range(K):
        d = rig.device(1, ["--to", "server-1", "--count", "5", "--interval", "200", "--stay", "4"], via=rl.rd,
                       tag="%s_%s_%02d" % (kind, v, k))
        if d.wait(tmo) is None:
            d.kill()
        m = device_metrics(d)
        d.kill()
        if m["up"]:
            ok += 1
            hs_dev.append(m["hs_ms"])
        rtts += m["rtt_ms"]
        echoed += m["echoed"]
        sent += m["sent"]
        time.sleep(0.3)
    rl.kill()
    st = relay_stats(rl)
    hs_rel = [s["duration_s"] * 1000 for s in st.get("sessions", [])]
    retx = sum(st.get(dn, {}).get("data_retx", 0) for dn in ("d2g", "g2d"))
    first = sum(st.get(dn, {}).get("data_first", 0) for dn in ("d2g", "g2d"))
    hs, rt = summarize(hs_rel), summarize(rtts)
    return {"mode": mode, "sweep": kind, "value": v, "attempts": K, "success": ok, "success_pct": 100.0 * ok / K,
            "hs_p50_ms": hs.get("p50"), "hs_p95_ms": hs.get("p95"), "hs_dev_p50_ms": summarize(hs_dev).get("p50"),
            "echoed": echoed, "sent": sent, "rtt_p50_ms": rt.get("p50"), "rtt_p95_ms": rt.get("p95"),
            "retx_per_segment": retx / first if first else None}


def run(a):
    R = Results("impair")
    only = set(a.only.split(",")) if a.only else {"loss", "delay", "jitter", "rekey"}
    K = 3 if a.quick else a.reps or 20
    rows, limits = [], []
    rig = Rig()
    rig.build(1)
    for mode in a.modes.split(","):
        for kind, (label, values, mk) in SWEEPS.items():
            if kind not in only:
                continue
            out = "%s/%s_%s" % (R.logs, mode, kind)
            rig.start(out, mode)
            below, last_good, first_bad = 0, None, None
            for v in (values[:6] if a.quick else values):
                tmo = 40 + (v / 1000.0 * 60 if kind == "delay" else 0) + (v / 1000.0 * 30 if kind == "jitter" else 0)
                r = point(rig, out, mode, kind, v, mk(v), K, tmo)
                rows.append(r)
                log("%s %s=%s: %d/%d handshakes, p50 %s ms, %d/%d echoed, retx/seg %s" % (
                    mode, kind, v, r["success"], K, "%.0f" % r["hs_p50_ms"] if r["hs_p50_ms"] else "-", r["echoed"], r["sent"],
                    "%.2f" % r["retx_per_segment"] if r["retx_per_segment"] is not None else "-"))
                if r["success_pct"] >= 90:
                    last_good = v
                if r["success_pct"] < 50:
                    first_bad = first_bad if first_bad is not None else v
                    below += 1
                    if below >= 2:
                        break
                else:
                    below = 0
            rig.stop()
            limits.append({"mode": mode, "sweep": kind, "last_ok_90pct": last_good, "first_below_50pct": first_bad})
            log("LIMIT %s %s: >= 90%% success up to %s; below 50%% from %s" % (mode, kind, last_good, first_bad))

    if "rekey" in only:
        ar = AttackRig()
        out = R.logs + "/rekey"
        ar.start_mock(out)
        for loss in ([0, 20] if a.quick else [0, 10, 20, 30, 40, 50]):
            ok, t_rk, hs_n = 0, [], []
            reps = 2 if a.quick else max(3, (a.reps or 20) // 4)
            for k in range(reps):
                name = "rk%d_%d" % (loss, k)
                gw, rl, dev = ar.run(out, name, 45, ["--loss", str(loss), "--seed", str(k + 1)],
                                     ["--open-undefined", ar.UNDEF])
                f = gw_session_facts(gw, dev)
                t_req = [t for t, l in rl.lines if "type=REKEY_REQUEST" in l]
                if f["rekeyed"]:
                    ok += 1
                    if t_req:
                        t_rk.append((f["rekeyed"][0] - t_req[0]) * 1000)
                hs_n.append(len(f["hc"]))
            s = summarize(t_rk)
            rows.append({"mode": "rekey-to-pq", "sweep": "loss", "value": loss, "attempts": reps, "success": ok,
                         "success_pct": 100.0 * ok / reps, "hs_p50_ms": s.get("p50"), "hs_p95_ms": s.get("p95"),
                         "handshakes_mean": summarize(hs_n).get("mean")})
            log("rekey under %d%% loss: %d/%d completed, request->keys active p50 %s ms" % (
                loss, ok, reps, "%.0f" % s["p50"] if s.get("p50") else "-"))
        ar.stop()

    R.csv("sweeps.csv", rows)
    R.csv("limits.csv", limits)
    for kind, (label, _, _) in SWEEPS.items():
        sel = [r for r in rows if r["sweep"] == kind and r["mode"] != "rekey-to-pq"]
        if sel:
            R.tex("sweep_%s.tex" % kind, "Handshakes and echoes under %s (%d attempts per point)." % (label, K),
                  ["Mode", label, "Success %", "HS p50 ms", "HS p95 ms", "Echoed", "RTT p95 ms", "Retx/seg"],
                  [[r["mode"], r["value"], r["success_pct"], r["hs_p50_ms"], r["hs_p95_ms"], "%d/%d" % (r["echoed"], r["sent"]),
                    r["rtt_p95_ms"], r["retx_per_segment"]] for r in sel], label="tab:l2-imp-%s" % kind)
    rk = [r for r in rows if r["mode"] == "rekey-to-pq"]
    if rk:
        R.tex("rekey_loss.tex", "Live rekey to PQ under loss (single-session gateway).",
              ["Loss %", "Completed", "Request to new keys p50 ms", "p95 ms"],
              [[r["value"], "%d/%d" % (r["success"], r["attempts"]), r["hs_p50_ms"], r["hs_p95_ms"]] for r in rk],
              label="tab:l2-imp-rekey")
    R.tex("limits.tex", "Breaking points found by the sweeps.", ["Mode", "Sweep", "90% success up to", "below 50% from"],
          [[l["mode"], l["sweep"], l["last_ok_90pct"], l["first_below_50pct"]] for l in limits], label="tab:l2-imp-limits")
    R.summary["limits"] = limits
    R.finish()

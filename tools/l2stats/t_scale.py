"""
#5 Scale: one router gateway, 3 echo servers, many devices (each its own certificate).

  ramp    STRESS: N = 1, 2, 4, ... devices start AT THE SAME TIME, each handshakes and sends 10 echoed
          messages; per mode (classical, pq). Measured: sessions up, handshake time p50/p95/max,
          echoes returned, RTT, time until all are up, gateway CPU and memory.
          LIMIT: the first N where < 95 % of sessions come up or the handshake p95 exceeds 30 s
          (the ramp stops there; --max-devices sets the ceiling).
  storm   N long-lived devices; all are killed at once and restarted at once (new epochs, their old
          sessions still on the gateway): time until 50 / 95 / 100 % are back, failures.
  mixed   risk engine instead of a fixed mode: half the fleet has a Classical-only manifest, half a PQ
          one. Round 1 (first contact) and round 2 (reconnect): which mode each device hop got.
  soak    N devices exchanging messages for M minutes: gateway memory growth (leak check, KB/min),
          RTT drift, messages lost.
"""
import os, re, signal, subprocess, time
from common import Results, Rig, Sampler, summarize, log, device_metrics, server_for, now, sh


def _fleet(rig, ids, args_for, tag):
    return {i: rig.device(i, args_for(i), tag="%s%03d" % (tag, i)) for i in ids}


def ramp(a, R, rig):
    rows, limits = [], []
    top = 8 if a.quick else a.max_devices
    Ns, n = [], 1
    while n <= top:
        Ns.append(n)
        n *= 2
    if Ns[-1] != top:
        Ns.append(top)
    rig.build(top)
    for mode in a.modes.split(","):
        limit = None
        for N in Ns:
            out = "%s/ramp_%s_%d" % (R.logs, mode, N)
            gw = rig.start(out, mode)
            smp = Sampler(gw.pid)
            t0 = now()
            fl = _fleet(rig, range(1, N + 1), lambda i: ["--to", server_for(i), "--count", "10", "--interval", "500",
                                                         "--stay", "5"], "d")
            deadline = t0 + 180
            for p in fl.values():
                p.wait(max(1, deadline - now()))
            ms = {i: device_metrics(p, t0) for i, p in fl.items()}
            for p in fl.values():
                p.kill()
            smp.stop()
            up = [m for m in ms.values() if m["up"]]
            hs = summarize([m["hs_ms"] for m in up])
            rtt = summarize([x for m in ms.values() for x in m["rtt_ms"]])
            sent = sum(m["sent"] for m in ms.values())
            echoed = sum(m["echoed"] for m in ms.values())
            g = smp.stats()
            row = {"mode": mode, "devices": N, "up": len(up), "up_pct": 100.0 * len(up) / N,
                   "hs_p50_ms": hs.get("p50"), "hs_p95_ms": hs.get("p95"), "hs_max_ms": hs.get("max"),
                   "all_up_s": (max(m["t_up"] for m in up) - t0) if up else None,
                   "echo_pct": 100.0 * echoed / sent if sent else 0, "rtt_p50_ms": rtt.get("p50"), "rtt_p95_ms": rtt.get("p95"),
                   "gw_cpu_mean_pct": g["cpu_pct"].get("mean"), "gw_cpu_max_pct": g["cpu_pct"].get("max"),
                   "gw_rss_max_kb": g["rss_kb_max"], "gw_threads_max": g["threads_max"],
                   "hs_failed": sum(m["failed"] for m in ms.values())}
            rows.append(row)
            bad = row["up_pct"] < 95 or (row["hs_p95_ms"] or 0) > 30000
            log("ramp %s N=%d: %d/%d up, handshake p50 %.0f p95 %.0f max %.0f ms, all up in %.1f s, echoes %.1f%%, "
                "gateway CPU max %.0f%%, RSS %d KB%s" % (mode, N, len(up), N, hs.get("p50", 0), hs.get("p95", 0),
                                                        hs.get("max", 0), row["all_up_s"] or -1, row["echo_pct"],
                                                        row["gw_cpu_max_pct"] or 0, row["gw_rss_max_kb"], "  <- LIMIT" if bad else ""))
            rig.stop()
            if bad:
                limit = N
                break
        limits.append({"mode": mode, "first_failing_N": limit, "largest_ok_N": max([r["devices"] for r in rows
                       if r["mode"] == mode and r["up_pct"] >= 95 and (r["hs_p95_ms"] or 0) <= 30000], default=None)})
    R.csv("ramp.csv", rows)
    R.csv("ramp_limits.csv", limits)
    R.tex("ramp.tex", "Devices connecting at the same time to one router gateway.",
          ["Mode", "Devices", "Up %", "HS p50 ms", "HS p95 ms", "All up s", "Echoes %", "GW CPU max %", "GW RSS MB"],
          [[r["mode"], r["devices"], r["up_pct"], r["hs_p50_ms"], r["hs_p95_ms"], r["all_up_s"], r["echo_pct"],
            r["gw_cpu_max_pct"], r["gw_rss_max_kb"] / 1024.0] for r in rows], label="tab:l2-scale-ramp")
    R.summary["ramp_limits"] = limits


def storm(a, R, rig):
    N = 4 if a.quick else a.storm_devices
    rig.build(N)
    rows = []
    for mode in a.modes.split(","):
        out = "%s/storm_%s" % (R.logs, mode)
        gw = rig.start(out, mode)
        smp = Sampler(gw.pid)
        args = lambda i: ["--to", server_for(i), "--count", "100000", "--interval", "1000", "--loop"]
        fl = _fleet(rig, range(1, N + 1), args, "s1_")
        t_end = now() + 60
        while now() < t_end and sum(1 for p in fl.values() if p.first("session up")) < N:
            time.sleep(0.2)
        first_up = sum(1 for p in fl.values() if p.first("session up"))
        time.sleep(3)
        for p in fl.values():                       # crash them all at once
            p.signal(signal.SIGKILL)
        for p in fl.values():
            p.kill()
        t_kill = now()
        fl2 = _fleet(rig, range(1, N + 1), args, "s2_")
        ups = []
        t_end = now() + 120
        while now() < t_end:
            ups = sorted(p.first("session up") for p in fl2.values() if p.first("session up"))
            if len(ups) >= N:
                break
            time.sleep(0.2)
        ups = [t - t_kill for t in ups]

        def at(frac):
            k = int(frac * N + 0.999) - 1
            return ups[k] if len(ups) > k >= 0 else None
        fails = sum(len(p.find(r"handshake FAILED")) for p in fl2.values())
        gw_fail = len(gw.find(r"handshake failed"))
        for p in fl2.values():
            p.kill()
        smp.stop()
        g = smp.stats()
        row = {"mode": mode, "devices": N, "first_round_up": first_up, "back": len(ups), "t50_s": at(.5), "t95_s": at(.95),
               "t100_s": at(1.0), "device_hs_failures": fails, "gateway_hs_failures": gw_fail,
               "gw_cpu_max_pct": g["cpu_pct"].get("max"), "gw_rss_max_kb": g["rss_kb_max"]}
        rows.append(row)
        log("storm %s N=%d: back %d/%d; 50%% in %s s, 95%% in %s s, all in %s s; handshake failures device %d / gateway %d" % (
            mode, N, len(ups), N, row["t50_s"] and "%.1f" % row["t50_s"], row["t95_s"] and "%.1f" % row["t95_s"],
            row["t100_s"] and "%.1f" % row["t100_s"], fails, gw_fail))
        rig.stop()
    R.csv("storm.csv", rows)
    R.tex("storm.tex", "Reconnect storm: every device killed and restarted at once.",
          ["Mode", "Devices", "Back", "50% s", "95% s", "100% s", "HS failures"],
          [[r["mode"], r["devices"], r["back"], r["t50_s"], r["t95_s"], r["t100_s"], r["device_hs_failures"]] for r in rows],
          label="tab:l2-scale-storm")
    R.summary["storm"] = rows


def mixed(a, R, rig):
    N = 4 if a.quick else 16
    rig.build(N)
    md = "%s/manifests" % rig.T
    for i in range(1, N + 1):
        types = '"device-heartbeat", "time-sync"' if i % 2 else '"device-heartbeat", "patient-vitals-numerics"'
        sh("sh scripts/rv2_test_manifest.sh %s device-%03d bedside-monitor '%s'" % (md, i, types))
    out = R.logs + "/mixed"
    rows = []
    rig.start(out, "engine", ["--manifest-dir", md, "--manifest-issuer-pk", md + "/issuer.pk", "--jev-work", out + "/jev"])
    for rnd in (1, 2):
        fl = _fleet(rig, range(1, N + 1), lambda i: ["--count", "0", "--stay", "0"], "m%d_" % rnd)
        for p in fl.values():
            p.wait(60)
        for i, p in fl.items():
            m = device_metrics(p)
            rows.append({"round": rnd, "device": i, "manifest": "classical" if i % 2 else "pq", "up": m["up"],
                         "kem": m["kem"], "hs_ms": m["hs_ms"]})
            p.kill()
        time.sleep(1.5)
    rig.stop()
    R.csv("mixed.csv", rows)
    summ = []
    for rnd in (1, 2):
        for man in ("classical", "pq"):
            sel = [r for r in rows if r["round"] == rnd and r["manifest"] == man]
            summ.append({"round": rnd, "manifest": man, "devices": len(sel), "up": sum(r["up"] for r in sel),
                         "got_pq": sum(1 for r in sel if r["kem"] == "PQ"), "got_classical": sum(1 for r in sel if r["kem"] == "classical"),
                         "hs_p50_ms": summarize([r["hs_ms"] for r in sel if r["hs_ms"]]).get("p50")})
            log("mixed round %d, %s manifests: %s" % (rnd, man, summ[-1]))
    R.tex("mixed.tex", "Mixed fleet under the risk engine: device-hop mode at first contact and on reconnect.",
          ["Round", "Manifest", "Devices", "Up", "Got PQ", "Got classical", "HS p50 ms"],
          [[s["round"], s["manifest"], s["devices"], s["up"], s["got_pq"], s["got_classical"], s["hs_p50_ms"]] for s in summ],
          label="tab:l2-scale-mixed")
    R.summary["mixed"] = summ


def soak(a, R, rig):
    N = 4 if a.quick else a.soak_devices
    mins = 1.0 if a.quick else a.soak_min
    rig.build(N)
    rows = []
    for mode in a.modes.split(",")[:1] if a.quick else a.modes.split(","):
        out = "%s/soak_%s" % (R.logs, mode)
        gw = rig.start(out, mode)
        smp = Sampler(gw.pid, period=1.0)
        n = int(mins * 60 * 5)
        fl = _fleet(rig, range(1, N + 1), lambda i: ["--to", server_for(i), "--count", str(n), "--interval", "200", "--stay", "5"], "k")
        t0 = now()
        for p in fl.values():
            p.wait(mins * 60 + 120)
        ms = {i: device_metrics(p) for i, p in fl.items()}
        for p in fl.values():
            p.kill()
        smp.stop()
        warm = [(t - t0) / 60.0 for t, *_ in smp.samples], [s[2] for s in smp.samples]
        pts = [(x, y) for x, y in zip(*warm) if x >= min(1.0, mins / 3)]
        slope = None
        if len(pts) > 3:
            mx = sum(p[0] for p in pts) / len(pts)
            my = sum(p[1] for p in pts) / len(pts)
            den = sum((p[0] - mx) ** 2 for p in pts)
            slope = sum((p[0] - mx) * (p[1] - my) for p in pts) / den if den else None
        def rtts(lo, hi):
            return [(m["echo_t"][k] - m["sent_t"][k]) * 1000 for m in ms.values() for k in m["sent_t"]
                    if lo <= k < hi and k in m["echo_t"]]
        rt_first, rt_last = rtts(0, n // 4), rtts(3 * n // 4, n)
        sent = sum(m["sent"] for m in ms.values())
        echoed = sum(m["echoed"] for m in ms.values())
        row = {"mode": mode, "devices": N, "minutes": mins, "messages": sent, "lost": sent - echoed,
               "rss_start_kb": smp.samples[0][2] if smp.samples else None, "rss_end_kb": smp.samples[-1][2] if smp.samples else None,
               "rss_slope_kb_per_min": slope, "rtt_p95_first_quarter_ms": summarize(rt_first).get("p95"),
               "rtt_p95_last_quarter_ms": summarize(rt_last).get("p95"), "gw_cpu_mean_pct": smp.stats()["cpu_pct"].get("mean")}
        rows.append(row)
        R.csv("soak_rss_%s.csv" % mode, [{"t_s": t - t0, "cpu_pct": c, "rss_kb": r, "threads": th} for t, c, r, th in smp.samples])
        log("soak %s: %d devices, %.0f min, %d messages, %d lost, RSS %s -> %s KB (slope %s KB/min)" % (
            mode, N, mins, sent, sent - echoed, row["rss_start_kb"], row["rss_end_kb"], slope and "%.1f" % slope))
        rig.stop()
    R.csv("soak.csv", rows)
    R.tex("soak.tex", "Soak: steady traffic, gateway memory and latency over time.",
          ["Mode", "Devices", "Min", "Messages", "Lost", "RSS start KB", "RSS end KB", "KB/min", "RTT p95 first/last"],
          [[r["mode"], r["devices"], r["minutes"], r["messages"], r["lost"], r["rss_start_kb"], r["rss_end_kb"],
            r["rss_slope_kb_per_min"], "%s / %s" % (r["rtt_p95_first_quarter_ms"] and "%.1f" % r["rtt_p95_first_quarter_ms"],
                                                    r["rtt_p95_last_quarter_ms"] and "%.1f" % r["rtt_p95_last_quarter_ms"])]
           for r in rows], label="tab:l2-scale-soak")
    R.summary["soak"] = rows


def run(a):
    R = Results("scale")
    rig = Rig()
    subs = [x for x in a.only.split(",") if x] if a.only else ["ramp", "storm", "mixed", "soak"]
    for s in subs:
        {"ramp": ramp, "storm": storm, "mixed": mixed, "soak": soak}[s](a, R, rig)
    R.finish()

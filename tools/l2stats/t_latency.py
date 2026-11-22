"""
#2 Latency and throughput of the real system (router gateway, echo servers, the ESP32's session code).

  a) handshake time distribution: R sequential handshakes per mode (classical, pq), measured on the
     device from process start to "session up";
  b) echo round trip device -> gateway -> server -> gateway -> device, per mode;
  c) STRESS -- message rate: one device sends as fast as the interval allows (100 ms ... 0 ms);
     LIMIT = the shortest interval at which >= 99 % of the echoes return with p95 < 1 s;
  d) STRESS -- message size: payload 8 ... 240 B (the client's limit) at a 10 ms interval.
"""
import time
from common import Results, Rig, summarize, log, device_metrics


def _rate_row(mode, label, m, t_first, t_last):
    span = (t_last - t_first) if (t_first and t_last and t_last > t_first) else None
    s = summarize(m["rtt_ms"])
    # delivered rate: echoes back per second, from the first send to the last echo -- what really
    # crossed the system (the device's "sent" lines only show it handed the record to its socket)
    last_echo = max(m["echo_t"].values()) if m["echo_t"] else None
    win = (last_echo - t_first) if (last_echo and t_first and last_echo > t_first) else None
    return {"mode": mode, "setting": label, "sent": m["sent"], "echoed": m["echoed"],
            "echo_pct": 100.0 * m["echoed"] / m["sent"] if m["sent"] else 0,
            "offered_rate_per_s": (m["sent"] - 1) / span if span else None,
            "send_rate_per_s": m["echoed"] / win if win else None,
            "rtt_p50_ms": s.get("p50"), "rtt_p95_ms": s.get("p95"), "rtt_max_ms": s.get("max"),
            "session_closed": m["closed"]}


def run(a):
    R = Results("latency")
    rig = Rig()
    rig.build(1)
    reps = 10 if a.quick else a.reps or 100
    msgs = 30 if a.quick else 300
    hs_rows, rtt_rows, rate_rows, size_rows, hs_raw = [], [], [], [], []
    for mode in ("classical", "pq"):
        out = "%s/%s" % (R.logs, mode)
        rig.start(out, mode)
        # a) handshakes
        ts, fails = [], 0
        for k in range(reps):
            d = rig.device(1, ["--count", "0", "--stay", "0"], tag="hs%03d" % k)
            d.wait(60)
            m = device_metrics(d)
            d.kill()
            if m["up"]:
                ts.append(m["hs_ms"])
                hs_raw.append({"mode": mode, "i": k, "hs_ms": m["hs_ms"]})
            else:
                fails += 1
            time.sleep(0.1)
        s = summarize(ts)
        hs_rows.append(dict(mode=mode, attempts=reps, failures=fails, **{k: s.get(k) for k in
                                                                       ("mean", "ci95", "p50", "p95", "p99", "max")}))
        log("%s handshake: p50 %.1f ms, p95 %.1f ms over %d (failures %d)" % (mode, s.get("p50", 0), s.get("p95", 0), s["n"], fails))

        # b) echo round trip, rotating over the 3 servers
        d = rig.device(1, ["--to", "server-1,server-2,server-3", "--count", str(msgs), "--interval", "50", "--stay", "3"],
                       tag="rtt")
        d.wait(msgs * 0.05 + 60)
        m = device_metrics(d)
        d.kill()
        s = summarize(m["rtt_ms"])
        rtt_rows.append(dict(mode=mode, sent=m["sent"], echoed=m["echoed"],
                             **{k: s.get(k) for k in ("mean", "ci95", "p50", "p95", "p99", "max")}))
        R.csv("rtt_raw_%s.csv" % mode, [{"rtt_ms": x} for x in m["rtt_ms"]])
        log("%s echo RTT: p50 %.2f ms, p95 %.2f ms (%d/%d echoed)" % (mode, s.get("p50", 0), s.get("p95", 0), m["echoed"], m["sent"]))

        # c) message-rate stress
        limit = None
        for iv in (100, 50, 20, 10, 5, 2, 1, 0):
            n = 100 if a.quick else 500
            d = rig.device(1, ["--to", "server-1", "--count", str(n), "--interval", str(iv), "--stay", "5"], tag="rate%d" % iv)
            d.wait(n * iv / 1000.0 + 90)
            m = device_metrics(d)
            d.kill()
            st = sorted(m["sent_t"].values())
            row = _rate_row(mode, "interval %d ms" % iv, m, st[0] if st else None, st[-1] if st else None)
            row["interval_ms"] = iv
            rate_rows.append(row)
            ok = row["echo_pct"] >= 99 and (row["rtt_p95_ms"] or 1e9) < 1000
            log("%s rate: interval %3d ms -> %.0f msg/s delivered, %.1f%% echoed, p95 %.1f ms%s" % (
                mode, iv, row["send_rate_per_s"] or 0, row["echo_pct"], row["rtt_p95_ms"] or -1, "" if ok else "  <- degraded"))
            if ok:
                limit = row
            time.sleep(1.0)
        if limit:
            R.summary["rate_limit_" + mode] = {"interval_ms": limit["interval_ms"], "msg_per_s": limit["send_rate_per_s"]}

        # d) message-size stress
        for size in (8, 32, 64, 128, 192, 240):
            n = 50 if a.quick else 200
            text = ("y" * size)[: max(1, size - 4)]
            d = rig.device(1, ["--to", "server-2", "--count", str(n), "--interval", "10", "--stay", "4", "--text", text],
                           tag="size%d" % size)
            d.wait(n * 0.01 + 60)
            m = device_metrics(d)
            d.kill()
            st = sorted(m["sent_t"].values())
            row = _rate_row(mode, "%d B" % size, m, st[0] if st else None, st[-1] if st else None)
            row["payload_bytes"] = size
            row["goodput_Bps"] = (row["send_rate_per_s"] or 0) * size
            size_rows.append(row)
            time.sleep(0.5)
        rig.stop()

    R.csv("handshake.csv", hs_rows)
    R.csv("handshake_raw.csv", hs_raw)
    R.csv("rtt.csv", rtt_rows)
    R.csv("rate_stress.csv", rate_rows)
    R.csv("size_stress.csv", size_rows)
    R.tex("handshake.tex", "Handshake time on the device (ESP32 session code on the PC/board), %d per mode." % reps,
          ["Mode", "n", "Failures", "Mean ms", "p50", "p95", "p99", "Max"],
          [[r["mode"], r["attempts"], r["failures"], r["mean"], r["p50"], r["p95"], r["p99"], r["max"]] for r in hs_rows],
          label="tab:l2-lat-hs")
    R.tex("rtt.tex", "Echo round trip device $\\rightarrow$ gateway $\\rightarrow$ server and back (%d messages)." % msgs,
          ["Mode", "Echoed", "Mean ms", "p50", "p95", "p99", "Max"],
          [[r["mode"], "%d/%d" % (r["echoed"], r["sent"]), r["mean"], r["p50"], r["p95"], r["p99"], r["max"]] for r in rtt_rows],
          label="tab:l2-lat-rtt")
    R.tex("rate_stress.tex", "Message-rate stress: one device, shrinking send interval.",
          ["Mode", "Interval ms", "Delivered/s", "Echoed %", "RTT p50", "RTT p95"],
          [[r["mode"], r["interval_ms"], r["send_rate_per_s"], r["echo_pct"], r["rtt_p50_ms"], r["rtt_p95_ms"]] for r in rate_rows],
          label="tab:l2-lat-rate")
    R.tex("size_stress.tex", "Message-size stress (10 ms interval).",
          ["Mode", "Payload B", "Delivered/s", "Echoed %", "RTT p95", "Goodput B/s"],
          [[r["mode"], r["payload_bytes"], r["send_rate_per_s"], r["echo_pct"], r["rtt_p95_ms"], r["goodput_Bps"]] for r in size_rows],
          label="tab:l2-lat-size")
    R.summary.update({"handshake": hs_rows, "rtt": rtt_rows})
    R.finish()

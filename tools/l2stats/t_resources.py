"""
#6 Hardware resource use: power, energy, CPU time, memory, temperature (router gateway).

Board power and temperatures come from /sys/class/hwmon (on the KR260: the SOM's INA260 power
monitor and the AMS temperature sensors); a machine without readable sensors (a PC) still gives
the CPU-time and memory figures. Everything runs on the measuring machine, so "board power" also
includes the simulated devices: the device CPU time is reported separately for that reason.

  a) idle: servers + gateway up, no device, --idle-secs (default 30 s): baseline power, temperature,
     gateway CPU and memory;
  b) handshakes, per mode: R devices connect one after the other (each: start, handshake, exit) for
     as long as it takes; per handshake: extra energy over idle, gateway CPU time, device CPU time
     (whole process, startup included -- see c) for the startup alone);
  c) device process startup alone: the device started with no gateway to talk to (--count 0 and a
     socket nobody answers) and killed after its identity is loaded -- the share of b)'s device CPU
     that is not the handshake;
  d) records, per mode: one device sends at 100 msg/s and 1000 msg/s for --load-secs each; per record:
     extra energy over idle, gateway CPU time;
  e) many devices, per mode: N devices (default 32 and 128) connected and each sending 1 msg/s, for
     --load-secs: board power, gateway CPU and memory in steady state.
"""
import os, time
from common import (Results, Rig, HwMon, summarize, log, device_metrics, proc_cpu_s, children_cpu_s,
                    server_for, env_var)


def _pw(hw, t0, t1):
    s = hw.power(t0, t1)
    return s.get("mean"), s.get("max")


def run(a):
    R = Results("resources")
    reps = 10 if a.quick else (a.reps or 50)
    idle_s = 8 if a.quick else float(env_var("L2STATS_IDLE_SECS", "30"))
    load_s = 8 if a.quick else float(env_var("L2STATS_LOAD_SECS", "30"))
    fleets = [8] if a.quick else [n for n in (32, 128) if n <= a.max_devices]
    rig = Rig()
    rig.build(max(fleets))
    hw = HwMon()
    log("power sensor: %s; temperature sensors: %d" % (hw.power_name if hw.has_power else "none (CPU/memory only)",
                                                        len(hw.temps)))
    modes = [m for m in a.modes.split(",") if m]
    idle_rows, hs_rows, rec_rows, fleet_rows, start_rows = [], [], [], [], []
    p_idle = None
    try:
        for mode in modes:
            out = "%s/%s" % (R.logs, mode)
            gw = rig.start(out, mode)

            # a) idle baseline, once per mode (same software; checks the baseline is stable)
            time.sleep(2)
            c0, t0 = proc_cpu_s(gw.pid), time.time()
            time.sleep(idle_s)
            t1, c1 = time.time(), proc_cpu_s(gw.pid)
            pm, px = _pw(hw, t0, t1)
            idle_rows.append({"mode": mode, "secs": round(t1 - t0, 1), "power_w_mean": pm, "power_w_max": px,
                              "gw_cpu_pct": 100.0 * (c1 - c0) / (t1 - t0), "temp_max_c": hw.temp_max(t0, t1)})
            if pm is not None:
                p_idle = pm if p_idle is None else min(p_idle, pm)
            log("%s idle: power %s W, gateway CPU %.2f %%" % (mode, "%.3f" % pm if pm else "n/a",
                                                               idle_rows[-1]["gw_cpu_pct"]))
            base = pm

            # b) back-to-back handshakes
            ok, c0g, c0d, t0 = 0, proc_cpu_s(gw.pid), children_cpu_s(), time.time()
            hs = []
            for k in range(reps):
                d = rig.device(1, ["--count", "0", "--stay", "0"], tag="hs%03d" % k)
                d.wait(60)
                m = device_metrics(d)
                d.kill()
                if m["up"]:
                    ok += 1
                    hs.append(m["hs_ms"])
            t1, c1g, c1d = time.time(), proc_cpu_s(gw.pid), children_cpu_s()
            pm, px = _pw(hw, t0, t1)
            e_extra = ((pm - base) * (t1 - t0) / ok) if (pm is not None and base is not None and ok) else None
            row = {"mode": mode, "handshakes": ok, "attempts": reps, "secs": round(t1 - t0, 2),
                   "hs_p50_ms": summarize(hs).get("p50"),
                   "power_w_mean": pm, "power_w_max": px, "power_over_idle_w": (pm - base) if pm and base else None,
                   "energy_per_hs_j": e_extra,
                   "gw_cpu_ms_per_hs": 1000.0 * (c1g - c0g) / ok if ok else None,
                   "dev_cpu_ms_per_hs": 1000.0 * (c1d - c0d) / ok if ok else None,
                   "temp_max_c": hw.temp_max(t0, t1)}
            hs_rows.append(row)
            log("%s handshakes: %d/%d in %.1f s, power %s W (+%s over idle), %s J each; CPU per handshake: "
                "gateway %.1f ms, device %.1f ms" % (
                    mode, ok, reps, t1 - t0, "%.3f" % pm if pm else "n/a",
                    "%.3f" % row["power_over_idle_w"] if row["power_over_idle_w"] is not None else "n/a",
                    "%.4f" % e_extra if e_extra is not None else "n/a",
                    row["gw_cpu_ms_per_hs"] or 0, row["dev_cpu_ms_per_hs"] or 0))

            # d) records at two rates
            for interval in (10, 1):
                n = max(10, int(load_s * 1000 / interval))
                d = rig.device(1, ["--to", "server-1", "--count", str(n), "--interval", str(interval), "--stay", "3"],
                               tag="rec%d" % interval)
                if d.wait_for(r"session up", 30) is None:
                    d.kill()
                    log("%s records @%d ms: device did not come up" % (mode, interval))
                    continue
                time.sleep(1.0)               # past the handshake
                c0g, c0d, t0 = proc_cpu_s(gw.pid), proc_cpu_s(d.pid), time.time()
                m0 = device_metrics(d)["echoed"]
                time.sleep(min(load_s, n * interval / 1000.0 * 0.8))
                t1, c1g, c1d = time.time(), proc_cpu_s(gw.pid), proc_cpu_s(d.pid)
                m1 = device_metrics(d)["echoed"]
                d.wait(n * interval / 1000.0 + 15)
                d.kill()
                recs = m1 - m0
                pm, px = _pw(hw, t0, t1)
                rec_rows.append({"mode": mode, "interval_ms": interval, "records": recs,
                                 "rate_per_s": recs / (t1 - t0), "power_w_mean": pm,
                                 "power_over_idle_w": (pm - base) if pm and base else None,
                                 "energy_per_record_mj": 1000.0 * (pm - base) * (t1 - t0) / recs
                                 if (pm and base and recs) else None,
                                 "gw_cpu_pct": 100.0 * (c1g - c0g) / (t1 - t0),
                                 "gw_cpu_us_per_record": 1e6 * (c1g - c0g) / recs if recs else None,
                                 "dev_cpu_us_per_record": 1e6 * (c1d - c0d) / recs if (recs and c1d is not None) else None,
                                 "temp_max_c": hw.temp_max(t0, t1)})
                r = rec_rows[-1]
                log("%s records every %d ms: %.0f/s echoed, power %s W, gateway CPU %.1f %% (%.0f us/record), "
                    "device %.0f us/record" % (mode, interval, r["rate_per_s"], "%.3f" % pm if pm else "n/a",
                                                r["gw_cpu_pct"], r["gw_cpu_us_per_record"] or 0,
                                                r["dev_cpu_us_per_record"] or 0))

            # e) many devices in steady state
            for N in fleets:
                devs = [rig.device(i, ["--to", server_for(i), "--count", str(int(load_s + 40)), "--interval", "1000",
                                       "--stay", "2"], tag="fleet%d_%03d" % (N, i)) for i in range(1, N + 1)]
                t_end = time.time() + 120
                up = 0
                while time.time() < t_end:
                    up = sum(1 for d in devs if d.first(r"session up") is not None)
                    if up == N:
                        break
                    time.sleep(0.5)
                time.sleep(3)
                c0g, t0 = proc_cpu_s(gw.pid), time.time()
                c0d = [proc_cpu_s(d.pid) for d in devs]
                time.sleep(load_s)
                t1, c1g = time.time(), proc_cpu_s(gw.pid)
                c1d = [proc_cpu_s(d.pid) for d in devs]
                dcpu = sum(b - a for a, b in zip(c0d, c1d) if a is not None and b is not None)
                rss = 0
                try:
                    with open("/proc/%d/status" % gw.pid) as f:
                        rss = next(int(l.split()[1]) for l in f if l.startswith("VmRSS:"))
                except (OSError, StopIteration):
                    pass
                pm, px = _pw(hw, t0, t1)
                fleet_rows.append({"mode": mode, "devices": N, "up": up, "power_w_mean": pm, "power_w_max": px,
                                   "power_over_idle_w": (pm - base) if pm and base else None,
                                   "gw_cpu_pct": 100.0 * (c1g - c0g) / (t1 - t0),
                                   "devices_cpu_pct": 100.0 * dcpu / (t1 - t0),
                                   "gw_rss_kb": rss, "temp_max_c": hw.temp_max(t0, t1)})
                for d in devs:
                    d.kill()
                r = fleet_rows[-1]
                log("%s %d devices (%d up), 1 msg/s each: power %s W, gateway CPU %.1f %%, all devices %.1f %%, "
                    "gateway RSS %d KB" % (mode, N, up, "%.3f" % pm if pm else "n/a", r["gw_cpu_pct"],
                                          r["devices_cpu_pct"], rss))
                time.sleep(8)                 # sessions close before the next step
            rig.stop()
            time.sleep(2)

        # c) device process startup alone (no gateway: identity load, socket, first hello)
        out = "%s/startup" % R.logs
        os.makedirs(out, exist_ok=True)
        rig.run = out
        rig.G = "%s/nobody.sock" % out
        c0 = children_cpu_s()
        n = 10 if a.quick else 30
        for k in range(n):
            d = rig.device(1, ["--count", "0", "--stay", "0"], tag="start%03d" % k)
            time.sleep(0.5)
            d.kill()
        start_rows.append({"runs": n, "dev_cpu_ms_per_start": 1000.0 * (children_cpu_s() - c0) / n})
        log("device process startup alone: %.1f ms CPU" % start_rows[-1]["dev_cpu_ms_per_start"])
    finally:
        rig.stop()
        hw.stop()

    R.csv("idle.csv", idle_rows)
    R.csv("handshakes.csv", hs_rows)
    R.csv("records.csv", rec_rows)
    R.csv("fleet.csv", fleet_rows)
    R.csv("startup.csv", start_rows)
    R.csv("hwmon_samples.csv", [{"t": s[0], "power_w": s[1], **s[2]} for s in hw.samples])

    def f(x, nd=2):
        return "--" if x is None else ("%.*f" % (nd, x))
    R.tex("handshakes.tex", "Resources per handshake (%d back-to-back handshakes per mode)." % reps,
          ["Mode", "Board power (W)", "Over idle (W)", "Energy / handshake (J)", "Gateway CPU (ms)", "Device CPU (ms)"],
          [[r["mode"], f(r["power_w_mean"]), f(r["power_over_idle_w"]), f(r["energy_per_hs_j"], 3),
            f(r["gw_cpu_ms_per_hs"], 1), f(r["dev_cpu_ms_per_hs"], 1)] for r in hs_rows], label="tab:res-hs")
    R.tex("records.tex", "Resources per record (one device).",
          ["Mode", "Interval (ms)", "Records/s", "Board power (W)", "Energy / record (mJ)", "Gateway CPU (us)"],
          [[r["mode"], r["interval_ms"], f(r["rate_per_s"], 0), f(r["power_w_mean"]), f(r["energy_per_record_mj"], 3),
            f(r["gw_cpu_us_per_record"], 0)] for r in rec_rows], label="tab:res-rec")
    R.tex("fleet.tex", "Steady state with many devices (1 msg/s each).",
          ["Mode", "Devices", "Board power (W)", "Over idle (W)", "Gateway CPU (%)", "Gateway RSS (MB)"],
          [[r["mode"], r["devices"], f(r["power_w_mean"]), f(r["power_over_idle_w"]), f(r["gw_cpu_pct"], 1),
            f(r["gw_rss_kb"] / 1024.0, 1)] for r in fleet_rows], label="tab:res-fleet")
    R.summary.update({"power_sensor": hw.power_name if hw.has_power else None, "idle": idle_rows,
                      "handshakes": hs_rows, "records": rec_rows, "fleet": fleet_rows, "startup": start_rows})
    R.finish()

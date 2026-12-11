"""
#7 The real device: an ESP32 (firmware/esp32_l2 firmware) over Wi-Fi to the gateway on the KR260.

The gateway must already be running (e.g. the router gateway on the board). The ESP32 is reset R
times through the serial port (RTS); each boot is followed for --secs seconds. From the ESP32's own
log (its millisecond timestamps, so the serial link adds no error) we take:
    association time, handshake time (first hello -> HANDSHAKE COMPLETE), the modes, RSSI,
    echo round trips (record sent -> its echo back), and memory: free heap after the handshake,
    lowest free heap ever, and the session task's unused stack (needs the firmware's "mem" log line,
    added with these tests -- reflash once).
To compare modes, start the gateway with --device-mode classical, run, then --device-mode pq, run.
Energy needs a USB power meter and is not measured here.

    make stats-l2-esp32 L2STATS_ARGS="--port /dev/ttyUSB0 --reps 30 --secs 40"
"""
import re, time
from common import Results, summarize, log

RX_T = re.compile(r"^[IWE] \((\d+)\) l2spike: (.*)$")


def boot(ser, secs, raw):
    ser.rts = True
    time.sleep(0.1)
    ser.rts = False
    t_end = time.time() + secs
    buf = b""
    while time.time() < t_end:
        buf += ser.read(4096)
    text = buf.decode(errors="replace")
    raw.write(text)
    ev = []
    for line in text.splitlines():
        m = RX_T.match(line.strip())
        if m:
            ev.append((int(m.group(1)), m.group(2)))
    return ev, text


def parse(ev, text):
    def t(pat):
        for ms, l in ev:
            if re.search(pat, l):
                return ms
        return None
    r = {"t_assoc_ms": t(r"associated with"), "t_hs_start_ms": t(r"starting the handshake"),
         "t_hs_done_ms": t(r"HANDSHAKE COMPLETE"), "failed": bool(t(r"handshake failed"))}
    r["hs_ms"] = (r["t_hs_done_ms"] - r["t_hs_start_ms"]) if r["t_hs_done_ms"] and r["t_hs_start_ms"] else None
    m = re.search(r"ServerHello received \(KEM: ([^)]+)\)", text)
    r["kem"] = m.group(1) if m else None
    m = re.search(r"signatures: (\S+)", text)
    r["sig"] = m.group(1) if m else None
    m = re.search(r"rssi: (-?\d+)", text)
    r["rssi"] = int(m.group(1)) if m else None
    sent = {int(m2.group(1)): ms for ms, l in ev for m2 in [re.search(r"sent encrypted record.*#(\d+)$", l)] if m2}
    echo = {int(m2.group(1)): ms for ms, l in ev for m2 in [re.search(r": echo: .*#(\d+)$", l)] if m2}
    r["rtt_ms"] = [echo[k] - sent[k] for k in sent if k in echo]
    r["sent"], r["echoed"] = len(sent), len(echo)
    mem = [re.search(r"mem after handshake: free heap (\d+) B, min free heap (\d+) B, stack high water (\d+) B", l)
           for _, l in ev]
    mem = [m for m in mem if m]
    if mem:
        r["heap_free_b"], r["heap_min_b"], r["stack_free_b"] = (int(x) for x in mem[0].groups())
    # time per handshake step (device_session.c, "timing:" line), microseconds
    m = re.search(r"timing: ((?:\w+ -?\d+ )+)us", text)
    if m:
        kv = m.group(1).split()
        for name, val in zip(kv[0::2], kv[1::2]):
            r["us_" + name] = int(val)
    later = [re.search(r"mem in session: free heap (\d+) B, min free heap (\d+) B", l) for _, l in ev]
    later = [m for m in later if m]
    if later:
        r["heap_min_session_b"] = int(later[-1].group(2))
    return r


def run(a):
    try:
        import serial
    except ImportError:
        raise SystemExit("pyserial missing: run with the ESP-IDF python (source activate_idf_v6.1.sh) or pip install pyserial")
    R = Results("esp32")
    reps = 3 if a.quick else a.reps or 30
    secs = 25 if a.quick else a.secs
    ser = serial.Serial()
    ser.port, ser.baudrate, ser.timeout = a.port, 115200, 0.2
    ser.dtr = False
    ser.rts = False
    ser.open()
    rows = []
    with open(R.logs + "/serial.log", "w") as raw:
        for k in range(reps):
            raw.write("\n===== boot %d =====\n" % k)
            ev, text = boot(ser, secs, raw)
            r = parse(ev, text)
            r["boot"] = k
            rows.append(r)
            log("boot %d: handshake %s ms (%s/%s), %d/%d echoed, RTT p50 %s ms, heap min %s B, stack free %s B" % (
                k, r["hs_ms"], r["kem"], r["sig"], r["echoed"], r["sent"],
                "%.0f" % summarize(r["rtt_ms"])["p50"] if r["rtt_ms"] else "-", r.get("heap_min_b"), r.get("stack_free_b")))
    ser.close()
    flat = [{k: v for k, v in r.items() if k != "rtt_ms"} for r in rows]
    R.csv("boots.csv", flat)
    hs = summarize([r["hs_ms"] for r in rows if r["hs_ms"]])
    rtt = summarize([x for r in rows for x in r["rtt_ms"]])
    assoc = summarize([r["t_assoc_ms"] for r in rows if r["t_assoc_ms"]])
    ok = sum(1 for r in rows if r["hs_ms"])
    modes = sorted({"%s / %s" % (r["kem"], r["sig"]) for r in rows if r["kem"]})
    summ = {"boots": reps, "handshakes_ok": ok, "modes": modes, "hs": hs, "rtt": rtt, "assoc": assoc,
            "heap_free_after_hs_b": summarize([r.get("heap_free_b") for r in rows if r.get("heap_free_b")]),
            "heap_min_b": summarize([r.get("heap_min_b") for r in rows if r.get("heap_min_b")]),
            "stack_free_b": summarize([r.get("stack_free_b") for r in rows if r.get("stack_free_b")]),
            "rssi": summarize([r["rssi"] for r in rows if r["rssi"] is not None])}
    R.tex("esp32.tex", "ESP32 over Wi-Fi to the KR260 gateway (%d boots; modes: %s)." % (reps, ", ".join(modes) or "?"),
          ["Metric", "n", "p50", "p95", "Max"],
          [["Wi-Fi association (ms after boot)", assoc.get("n"), assoc.get("p50"), assoc.get("p95"), assoc.get("max")],
           ["Handshake (ms)", hs.get("n"), hs.get("p50"), hs.get("p95"), hs.get("max")],
           ["Echo round trip (ms)", rtt.get("n"), rtt.get("p50"), rtt.get("p95"), rtt.get("max")],
           ["Free heap after handshake (B)", summ["heap_free_after_hs_b"].get("n"), summ["heap_free_after_hs_b"].get("p50"),
            None, None],
           ["Lowest free heap (B)", summ["heap_min_b"].get("n"), summ["heap_min_b"].get("p50"), None, summ["heap_min_b"].get("min")],
           ["Unused task stack (B)", summ["stack_free_b"].get("n"), summ["stack_free_b"].get("p50"), None,
            summ["stack_free_b"].get("min")]], label="tab:l2-esp32")
    steps = ["identity", "kem_keygen", "kem_decap", "kdf", "cert_verify", "sign", "verify", "finished", "crypto",
             "other", "total"]
    step_rows = []
    for st in steps:
        v = summarize([r["us_" + st] / 1000.0 for r in rows if r.get("us_" + st) is not None])
        if v.get("n"):
            step_rows.append({"step": st, "n": v["n"], "p50_ms": v.get("p50"), "p95_ms": v.get("p95"), "max_ms": v.get("max")})
    if step_rows:
        R.csv("steps.csv", step_rows)
        R.tex("steps.tex", "ESP32: time per handshake step (%s)." % (", ".join(modes) or "?"),
              ["Step", "n", "p50 (ms)", "p95 (ms)", "Max (ms)"],
              [[x["step"], x["n"], x["p50_ms"], x["p95_ms"], x["max_ms"]] for x in step_rows], label="tab:l2-esp32-steps")
        summ["steps"] = step_rows
        log("ESP32 steps (p50 ms): " + ", ".join("%s %.1f" % (x["step"], x["p50_ms"]) for x in step_rows))
    R.summary.update(summ)
    log("ESP32: %d/%d handshakes, p50 %s ms, p95 %s ms; RTT p50 %s ms" % (ok, reps, hs.get("p50"), hs.get("p95"), rtt.get("p50")))
    R.finish()

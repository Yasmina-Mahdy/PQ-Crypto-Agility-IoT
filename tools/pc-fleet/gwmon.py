"""
gwmon.py PID [PERIOD]  -- one JSON line per PERIOD (default 1 s) about the gateway process PID and its machine.

Runs where the gateway runs: on the board (fleet.py sends it over SSH: `sudo -n python3 -u - PID 1 < gwmon.py`,
root so /proc/PID/fd is readable) or locally for the veth dry run. Python 3 standard library only.

Fields: core<N>_busy_pct (machine, /proc/stat), gw_core<N>_pct (the gateway's CPU per core: each thread's CPU
time charged to the core it last ran on), gw_total_pct, gw_rss_kb, gw_threads, gw_fds (None if not readable),
fd_limit (the gateway's soft RLIMIT_NOFILE), threads_max (min of kernel.threads-max and pid_max), mem_avail_kb,
power_w (first hwmon power1_input, e.g. the KR260's INA260), temp_max_c. Ends when PID exits ({"gone": true}).
"""
import json, os, re, sys, time

pid = int(sys.argv[1])
period = float(sys.argv[2]) if len(sys.argv) > 2 else 1.0
ncpu = os.cpu_count() or 1
tck = os.sysconf("SC_CLK_TCK")


def rd(p):
    try:
        with open(p) as f:
            return f.read()
    except OSError:
        return None


def sysstat():
    out = {}
    for line in (rd("/proc/stat") or "").splitlines():
        m = re.match(r"^cpu(\d+) (.*)$", line)
        if m:
            v = list(map(int, m.group(2).split()))
            out[int(m.group(1))] = (sum(v), v[3] + v[4])
    return out


def threads():
    per = {}
    try:
        tids = os.listdir("/proc/%d/task" % pid)
    except OSError:
        return None
    for t in tids:
        s = rd("/proc/%d/task/%s/stat" % (pid, t))
        if s:
            p = s.rsplit(")", 1)[1].split()
            per[t] = (int(p[11]) + int(p[12]), int(p[36]))
    return per


def limits():
    fdl = None
    for line in (rd("/proc/%d/limits" % pid) or "").splitlines():
        if line.startswith("Max open files"):
            fdl = int(line.split()[3]) if line.split()[3].isdigit() else None
    tm = [int(x) for x in ((rd("/proc/sys/kernel/threads-max") or "").strip(), (rd("/proc/sys/kernel/pid_max") or "").strip())
          if x.isdigit()]
    return fdl, min(tm) if tm else None


power, temps = None, []
for h in sorted(os.listdir("/sys/class/hwmon")) if os.path.isdir("/sys/class/hwmon") else []:
    d = "/sys/class/hwmon/" + h
    if power is None and os.access(d + "/power1_input", os.R_OK):
        power = d + "/power1_input"
    temps += [d + "/" + f for f in sorted(os.listdir(d)) if re.match(r"^temp\d+_input$", f)]

fd_limit, threads_max = limits()
s0, g0, t0 = sysstat(), threads() or {}, time.time()
while True:
    time.sleep(period)
    s1, g1, t1 = sysstat(), threads(), time.time()
    if g1 is None:
        print(json.dumps({"t": t1, "gone": True}), flush=True)
        break
    dt = max(t1 - t0, 1e-6)
    row = {"t": round(t1, 3)}
    for c in range(ncpu):
        if c in s0 and c in s1:
            tot, idle = s1[c][0] - s0[c][0], s1[c][1] - s0[c][1]
            row["core%d_busy_pct" % c] = round(100.0 * (tot - idle) / tot, 1) if tot > 0 else 0.0
    gc = [0] * ncpu
    for t, (ticks, cpu) in g1.items():
        d = ticks - g0[t][0] if t in g0 else ticks
        if 0 <= cpu < ncpu:
            gc[cpu] += d
    for c in range(ncpu):
        row["gw_core%d_pct" % c] = round(100.0 * gc[c] / tck / dt, 1)
    row["gw_total_pct"] = round(sum(100.0 * x / tck / dt for x in gc), 1)
    st = rd("/proc/%d/status" % pid) or ""
    m = re.search(r"^VmRSS:\s+(\d+)", st, re.M)
    row["gw_rss_kb"] = int(m.group(1)) if m else None
    m = re.search(r"^Threads:\s+(\d+)", st, re.M)
    row["gw_threads"] = int(m.group(1)) if m else None
    try:
        row["gw_fds"] = len(os.listdir("/proc/%d/fd" % pid))
    except OSError:
        row["gw_fds"] = None
    row["fd_limit"], row["threads_max"] = fd_limit, threads_max
    m = re.search(r"^MemAvailable:\s+(\d+)", rd("/proc/meminfo") or "", re.M)
    row["mem_avail_kb"] = int(m.group(1)) if m else None
    p = rd(power) if power else None
    row["power_w"] = round(int(p) / 1e6, 3) if p and p.strip().isdigit() else None
    tv = [int(x) / 1e3 for x in (rd(f) for f in temps) if x and x.strip().lstrip("-").isdigit()]
    row["temp_max_c"] = max(tv) if tv else None
    print(json.dumps(row), flush=True)
    s0, g0, t0 = s1, g1, t1

#!/usr/bin/env python3
"""
fleet.py -- multi-session tests with the simulated devices on the PC and ONLY the gateway on the board.

Every device is its own process (tools/l2_device_pc.c, the ESP32's session code; identities and builds from build.py)
bound to its own macvlan port (mvd1 ... mvdN, mkports.sh), so the gateway sees N distinct MACs on its Ethernet port.
The 3 echo servers run on the PC too. On the board: the router gateway alone, started over SSH, sampled over SSH.

  python3 tools/pc-fleet/fleet.py e4    [--ramp 128,256,512,1024 | --max 4096] [--modes pq,classical]
  python3 tools/pc-fleet/fleet.py e8    --devices 512 [--minutes 30] [--mix] [--rekey-s 60]  (or --from-e4 RUN_DIR)
  python3 tools/pc-fleet/fleet.py scale --devices 512 [--minutes 10] [--churn-s 1]
  common:  --flavour small|fast  --parent enp3s0  --board ubuntu@192.168.0.145  [--local-gateway pcf-gw]

  e4     session ramp: N devices start at once, each handshakes, sends 10 echoed messages (500 ms apart), stays 5 s.
         N doubles from 128 (or --ramp). Stops at the first N that breaks: handshake success < 95 %, handshake p99
         > 5 s, the gateway died, the gateway logged a resource error, the board's MemAvailable < 150 MB, the
         gateway's fds >= 95 % of its RLIMIT_NOFILE or its threads >= 95 % of the kernel's limit (E4's conditions).
  e8     hold load: N devices with --loop sending 64 B every 250 ms (--mix: even devices 1478 B every 100 ms) for
         --minutes; optional console rekeys. RTT / RSS / fds / threads at the start vs the end.
  scale  churn: N devices with --loop, 64 B every 1 s; every --churn-s one random device is killed (SIGKILL or
         SIGTERM, 50/50) and restarted on the same port: reconnect handshake times, failures, gateway drift.

At each step the gateway is stopped with SIGTERM (it prints its crypto-path / HAL counters on the way out) and
started fresh for the next one. Per second: the gateway's per-core CPU, RSS, fds and threads and the board's
MemAvailable and power (gwmon.py over SSH, as root), the PC's per-core CPU, the devices' CPU and the link use on
--parent (bytes/s); a step whose link use goes above 80 % of the link speed is flagged (link_flag), as is a step
where the PC (not the gateway) was the bottleneck (rig_flag: PC CPU > 80 %).

The gateway on the board: BOARD_REPO/BOARD_RIG/gateway (the e2e suite's baseline build) with --l2 eth1 --aes-hw,
PQ_BOARD=kr260_combined, PQ_PKI_DIR=BOARD_RIG/pki. It must print verified=yes, the FPGA state file must say
"combined", no other gateway / server / device / benchmark may be running there, and the board rig's CA must be the
one the PC identities were signed with -- otherwise fleet.py stops before starting anything.

--local-gateway IFACE (dry run): the x86 gateway from build.py runs here on IFACE instead (no SSH, no --aes-hw,
no verified=yes / state-file checks).

Output: build/pc-fleet/runs/<test>-<date>/  summary.json, commands.txt, env.txt, board_preflight.txt, <test>*.csv,
per step board_<tag>.csv, pc_<tag>.csv, devices_<tag>.csv, logs/<tag>/ (gateway, servers, gwmon, every device).
"""
import argparse, json, math, os, random, re, selectors, shlex, signal, statistics, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
HUGE = "1000000000"
MAX_PAYLOAD = 1478


def now():
    return time.time()


def log(msg):
    print("[%s] %s" % (time.strftime("%H:%M:%S"), msg), flush=True)


def summarize(xs):
    xs = sorted(float(x) for x in xs if x is not None)
    n = len(xs)
    if n == 0:
        return {"n": 0}

    def q(p):
        k = (n - 1) * p
        f = math.floor(k)
        c = min(f + 1, n - 1)
        return xs[f] + (xs[c] - xs[f]) * (k - f)
    sd = statistics.stdev(xs) if n > 1 else 0.0
    return {"n": n, "mean": sum(xs) / n, "stdev": sd, "min": xs[0], "p50": q(.5), "p90": q(.9), "p95": q(.95),
            "p99": q(.99), "max": xs[-1]}


def avg(xs):
    xs = [x for x in xs if x is not None]
    return sum(xs) / len(xs) if xs else None


def mx(xs):
    xs = [x for x in xs if x is not None]
    return max(xs) if xs else None


def mn(xs):
    xs = [x for x in xs if x is not None]
    return min(xs) if xs else None


def server_for(i):
    return "server-%d" % ((i - 1) % 3 + 1)


def mac_for_port(i):
    return "02:50:46:00:%02x:%02x" % (i >> 8, i & 255)


# ── output ───────────────────────────────────────────────────────────────────
def _csvval(v):
    if v is None:
        return ""
    if isinstance(v, bool):
        return "1" if v else "0"
    if isinstance(v, float):
        return ("%.3f" % v) if abs(v) >= 1e5 else ("%.6g" % v)     # timestamps keep their milliseconds
    s = str(v)
    return '"%s"' % s.replace('"', "'") if any(c in s for c in ', \n') else s


class Out:
    def __init__(self, test, base):
        self.dir = os.path.abspath(os.path.join(base, "%s-%s" % (test, time.strftime("%Y%m%d-%H%M%S"))))
        self.logs = os.path.join(self.dir, "logs")
        os.makedirs(self.logs, exist_ok=True)
        self.summary = {"test": test, "started": time.strftime("%Y-%m-%d %H:%M:%S %z")}
        self.cmdf = open(os.path.join(self.dir, "commands.txt"), "a")
        log("results in %s" % self.dir)

    def cmd(self, what, argv):
        self.cmdf.write("# %s  %s\n%s\n" % (time.strftime("%H:%M:%S"), what,
                                           argv if isinstance(argv, str) else " ".join(shlex.quote(x) for x in argv)))
        self.cmdf.flush()

    def csv(self, name, rows, cols=None):
        if not rows:
            return
        if cols is None:
            cols = []
            for r in rows:
                cols += [k for k in r if k not in cols]
        with open(os.path.join(self.dir, name), "w") as f:
            f.write(",".join(cols) + "\n")
            for r in rows:
                f.write(",".join(_csvval(r.get(c)) for c in cols) + "\n")

    def text(self, name, s):
        with open(os.path.join(self.dir, name), "w") as f:
            f.write(s if s.endswith("\n") else s + "\n")

    def finish(self):
        self.summary["finished"] = time.strftime("%Y-%m-%d %H:%M:%S %z")
        with open(os.path.join(self.dir, "summary.json"), "w") as f:
            json.dump(self.summary, f, indent=1, default=str)
        log("done: %s" % self.dir)


# ── child processes with timestamped output (gateway, ssh, servers, gwmon) ──
_CHILDREN = []


class Child:
    def __init__(self, argv, logfile, env=None, stdin=False, on_line=None):
        self.argv, self.lines, self.on_line = argv, [], on_line
        self.lock = threading.Lock()
        self.f = open(logfile, "w")
        e = dict(os.environ)
        e.update(env or {})
        self.p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=e,
                                  stdin=subprocess.PIPE if stdin else subprocess.DEVNULL, start_new_session=True)
        self.th = threading.Thread(target=self._read, daemon=True)
        self.th.start()
        _CHILDREN.append(self)

    def _read(self):
        for b in iter(self.p.stdout.readline, b""):
            t = now()
            line = b.decode(errors="replace").rstrip("\n")
            with self.lock:
                self.lines.append((t, line))
            self.f.write("%.3f %s\n" % (t, line))
            self.f.flush()
            if self.on_line:
                self.on_line(t, line)

    def find(self, pat):
        rx = re.compile(pat)
        with self.lock:
            return [(t, l) for t, l in self.lines if rx.search(l)]

    def wait_for(self, pat, timeout):
        end = now() + timeout
        while now() < end:
            r = self.find(pat)
            if r:
                return r[0]
            if self.p.poll() is not None:
                time.sleep(0.2)
                r = self.find(pat)
                return r[0] if r else None
            time.sleep(0.05)
        return None

    def alive(self):
        return self.p.poll() is None

    def send(self, line):
        try:
            self.p.stdin.write((line + "\n").encode())
            self.p.stdin.flush()
            return True
        except (AttributeError, OSError, ValueError):
            return False

    def kill(self, grace=1.0):
        if self.p.poll() is None:
            try:
                os.killpg(self.p.pid, signal.SIGTERM)
                self.p.wait(timeout=grace)
            except (ProcessLookupError, PermissionError, subprocess.TimeoutExpired):
                try:
                    os.killpg(self.p.pid, signal.SIGKILL)
                    self.p.wait(timeout=3)
                except (ProcessLookupError, PermissionError, subprocess.TimeoutExpired):
                    pass
        self.th.join(timeout=2)
        if not self.f.closed:
            self.f.close()
        if self in _CHILDREN:
            _CHILDREN.remove(self)


# ── the device fleet: one process per device, one reader thread for all ──────
RX_N = re.compile(r"#(\d+)\s*$")
_FLEETS = []


class Fleet:
    """Devices on ports PREFIX1..PREFIXN. Parses each device's output as it arrives and keeps only what the tests
    need (handshake times, per-message send / echo times while pending, RTTs inside keep_rtt windows)."""

    def __init__(self, a, logdir, keep_rtt=None, args_for=None):
        self.a, self.logdir = a, logdir
        self.keep_rtt = keep_rtt or (lambda t: True)
        self.args_for = args_for
        self.rig = os.path.abspath(a.rig)
        self.env = dict(os.environ, PQ_PKI_DIR=os.path.join(self.rig, "pki"), PQ_LOG_BRIEF="1")
        self.sel = selectors.DefaultSelector()
        self.lock = threading.Lock()
        self.dev = {}                  # i -> state
        self.procs = {}                # i -> Popen (current generation)
        self.echo_per_s = {}           # int(second) -> echoes
        self.stop_ev = threading.Event()
        self.stopped = False
        self.th = threading.Thread(target=self._loop, daemon=True)
        self.th.start()
        _FLEETS.append(self)

    def bin(self, i):
        return os.path.join(self.rig, "device_dev%03d_%s" % (i, self.a.flavour))

    def port(self, i):
        if self.a.unix:                 # harness self-test without root: unix datagram sockets instead of ports
            return "unix:%s/d%04d.sock,%s/g.sock" % (self.a.unix, i, self.a.unix)
        return "%s%d" % (self.a.prefix, i)

    def argv(self, i):
        return [self.bin(i), self.port(i)] + self.args_for(i)

    def start(self, i):
        with self.lock:
            d = self.dev.setdefault(i, {"gen": -1, "mac": None, "launch": {}, "up": {}, "hs_ms": [], "kem": None,
                                        "sessions": 0, "failed": 0, "closed": 0, "bad": 0, "sent": 0, "echoed": 0,
                                        "pending": {}, "rtt": [], "exit": None})
            d["gen"] += 1
            gen = d["gen"]
        f = open(os.path.join(self.logdir, "d%04d_g%d.log" % (i, gen)), "w")
        p = subprocess.Popen(self.argv(i), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                             env=self.env, start_new_session=True)
        os.set_blocking(p.stdout.fileno(), False)
        t = now()
        with self.lock:
            d["launch"][gen] = t
            self.procs[i] = p
        self.sel.register(p.stdout, selectors.EVENT_READ, [i, gen, f, b"", 0])    # [.., read buffer, session no.]
        return p

    def _line(self, st, t, line):
        i, gen = st[0], st[1]
        d = self.dev[i]
        if "session up: KEM=" in line:
            d["sessions"] += 1
            st[4] += 1
            d["kem"] = line.split("KEM=")[1].split()[0]
            if gen not in d["up"]:
                d["up"][gen] = t
                d["hs_ms"].append((gen, (t - d["launch"][gen]) * 1000))
        elif "sent to " in line:
            m = RX_N.search(line)
            if m:
                d["pending"][(gen, st[4], int(m.group(1)))] = t
                d["sent"] += 1
        elif "<- from " in line and "echo:" in line:
            m = RX_N.search(line)
            if m:
                ts = d["pending"].pop((gen, st[4], int(m.group(1))), None)
                if ts is not None:
                    d["echoed"] += 1
                    s = int(t)
                    self.echo_per_s[s] = self.echo_per_s.get(s, 0) + 1
                    if self.keep_rtt(ts):
                        d["rtt"].append((ts, (t - ts) * 1000))
                if " BAD]" in line:
                    d["bad"] += 1
        elif "handshake FAILED" in line:
            d["failed"] += 1
        elif "session closed by the gateway" in line:
            d["closed"] += 1
        elif "[L2] " in line and " MAC " in line:
            d["mac"] = line.split(" MAC ")[1].split()[0].lower()

    def _loop(self):
        while not self.stop_ev.is_set():
            ev = self.sel.select(timeout=0.2) if self.sel.get_map() else (time.sleep(0.1) or [])
            for key, _ in ev:
                st = key.data
                try:
                    chunk = os.read(key.fd, 65536)
                except BlockingIOError:
                    continue
                except OSError:
                    chunk = b""
                t = now()
                if not chunk:
                    self.sel.unregister(key.fileobj)
                    key.fileobj.close()
                    if st[3]:
                        self._emit(st, t, st[3])
                    st[2].close()
                    continue
                buf = st[3] + chunk
                *lines, st[3] = buf.split(b"\n")
                for l in lines:
                    self._emit(st, t, l)

    def _emit(self, st, t, raw):
        line = raw.decode(errors="replace")
        st[2].write("%.3f %s\n" % (t, line))
        with self.lock:
            self._line(st, t, line)

    def alive(self):
        return sum(1 for p in self.procs.values() if p.poll() is None)

    def pids(self):
        return [p.pid for p in list(self.procs.values()) if p.poll() is None]

    def kill(self, i, sig=signal.SIGTERM, grace=2.0):
        p = self.procs.get(i)
        if p is None or p.poll() is not None:
            return
        try:
            os.killpg(p.pid, sig)
            p.wait(timeout=grace)
        except (ProcessLookupError, PermissionError):
            pass
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, signal.SIGKILL)
                p.wait(timeout=3)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                pass

    def wait_all(self, timeout):
        end = now() + timeout
        for p in list(self.procs.values()):
            try:
                p.wait(timeout=max(0.1, end - now()))
            except subprocess.TimeoutExpired:
                pass

    def stop(self):
        if self.stopped:
            return
        self.stopped = True
        if self in _FLEETS:
            _FLEETS.remove(self)
        for i, p in list(self.procs.items()):
            if p.poll() is None:
                try:
                    os.killpg(p.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
        end = now() + 5
        for i, p in list(self.procs.items()):
            try:
                p.wait(timeout=max(0.1, end - now()))
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        time.sleep(0.5)                 # let the reader drain
        self.stop_ev.set()
        self.th.join(timeout=5)
        for key in list(self.sel.get_map().values()):
            try:
                key.data[2].close()
                key.fileobj.close()
            except OSError:
                pass
        for i, p in self.procs.items():
            self.dev[i]["exit"] = p.poll()

    def metrics(self, t_stop=None, lost_grace=5.0):
        """Fleet totals. lost = sent more than lost_grace s before t_stop (default: now) and never echoed."""
        t_stop = t_stop or now()
        with self.lock:
            ds = list(self.dev.items())
            first_up = [d["up"].get(0) for _, d in ds]
            hs0 = [h for _, d in ds for g, h in d["hs_ms"] if g == 0]
            hs_re = [h for _, d in ds for g, h in d["hs_ms"] if g > 0]
            rtt = [r for _, d in ds for _, r in d["rtt"]]
            lost = sum(1 for _, d in ds for ts in d["pending"].values() if ts < t_stop - lost_grace)
            sent, echoed = sum(d["sent"] for _, d in ds), sum(d["echoed"] for _, d in ds)
            launches = [d["launch"].get(0) for _, d in ds]
        n = len(ds)
        up = sum(1 for x in first_up if x)
        h, r, hr = summarize(hs0), summarize(rtt), summarize(hs_re)
        t_first = mn(launches)
        return {"devices": n, "up": up, "up_pct": 100.0 * up / max(1, n),
                "hs_p50_ms": h.get("p50"), "hs_p90_ms": h.get("p90"), "hs_p99_ms": h.get("p99"), "hs_max_ms": h.get("max"),
                "all_up_s": (mx(first_up) - t_first) if up and t_first else None,
                "reconnects": hr.get("n", 0), "reconnect_hs_p50_ms": hr.get("p50"), "reconnect_hs_p99_ms": hr.get("p99"),
                "sent": sent, "echoed": echoed, "lost": lost, "corrupted": sum(d["bad"] for _, d in ds),
                "closed_by_gw": sum(d["closed"] for _, d in ds), "hs_failed": sum(d["failed"] for _, d in ds),
                "rtt_p50_ms": r.get("p50"), "rtt_p99_ms": r.get("p99"), "rtt_max_ms": r.get("max")}

    def device_rows(self):
        rows = []
        with self.lock:
            for i, d in sorted(self.dev.items()):
                hs = [h for g, h in d["hs_ms"] if g == 0]
                rows.append({"device": i, "port": "%s%d" % (self.a.prefix, i), "mac": d["mac"],
                             "generations": d["gen"] + 1, "up": bool(d["up"].get(0)), "hs_ms": hs[0] if hs else None,
                             "kem": d["kem"], "sessions": d["sessions"], "sent": d["sent"], "echoed": d["echoed"],
                             "pending": len(d["pending"]), "corrupted": d["bad"], "hs_failed": d["failed"],
                             "closed_by_gw": d["closed"], "exit": d["exit"]})
        return rows


# ── PC sampler: per-core CPU, the devices' CPU, link bytes/s ────────────────
class PcMon:
    def __init__(self, parent, link_mbps, fleet=None, period=1.0):
        self.parent, self.link_mbps, self.fleet, self.period = parent, link_mbps, fleet, period
        self.rows, self.ev = [], threading.Event()
        self.ncpu = os.cpu_count() or 1
        self.tck = os.sysconf("SC_CLK_TCK")
        self.th = threading.Thread(target=self._run, daemon=True)
        self.th.start()

    def _stat(self):
        out = {}
        with open("/proc/stat") as f:
            for line in f:
                m = re.match(r"^cpu(\d*) (.*)$", line)
                if m:
                    v = list(map(int, m.group(2).split()))
                    out[m.group(1) or "all"] = (sum(v), v[3] + v[4])
        return out

    def _bytes(self):
        b = "/sys/class/net/%s/statistics/" % self.parent
        try:
            return int(open(b + "rx_bytes").read()), int(open(b + "tx_bytes").read())
        except OSError:
            return None, None

    def _devcpu(self):
        tot = 0
        for pid in (self.fleet.pids() if self.fleet else []):
            try:
                with open("/proc/%d/stat" % pid) as f:
                    p = f.read().rsplit(")", 1)[1].split()
                tot += int(p[11]) + int(p[12])
            except (OSError, IndexError):
                pass
        return tot

    def _run(self):
        s0, b0, t0 = self._stat(), self._bytes(), now()
        c0 = {}
        while not self.ev.wait(self.period):
            s1, b1, t1 = self._stat(), self._bytes(), now()
            dt = max(t1 - t0, 1e-6)
            row = {"t": round(t1, 3)}
            busy = []
            for k in s1:
                if k in s0:
                    tot, idle = s1[k][0] - s0[k][0], s1[k][1] - s0[k][1]
                    v = 100.0 * (tot - idle) / tot if tot > 0 else 0.0
                    if k == "all":
                        row["pc_cpu_pct"] = round(v, 1)
                    else:
                        busy.append((int(k), v))
            for k, v in sorted(busy):
                row["pc_core%d_pct" % k] = round(v, 1)
            # the devices' CPU: per-pid deltas (a restarted device starts from 0)
            c1 = {}
            for pid in (self.fleet.pids() if self.fleet else []):
                try:
                    with open("/proc/%d/stat" % pid) as f:
                        p = f.read().rsplit(")", 1)[1].split()
                    c1[pid] = int(p[11]) + int(p[12])
                except (OSError, IndexError):
                    pass
            d = sum(v - c0.get(pid, 0) for pid, v in c1.items())
            row["devices_alive"] = len(c1)
            row["devices_cpu_pct"] = round(100.0 * d / self.tck / dt, 1)      # of one core
            if b0[0] is not None and b1[0] is not None:
                rx, tx = (b1[0] - b0[0]) * 8 / dt / 1e6, (b1[1] - b0[1]) * 8 / dt / 1e6
                row["link_rx_mbps"], row["link_tx_mbps"] = round(rx, 3), round(tx, 3)
                if self.link_mbps:
                    row["link_pct"] = round(100.0 * max(rx, tx) / self.link_mbps, 2)
            self.rows.append(row)
            s0, b0, t0, c0 = s1, b1, t1, c1

    def stop(self):
        self.ev.set()
        self.th.join(timeout=3)

    def summary(self, t0=0, t1=1e18):
        w = [r for r in self.rows if t0 <= r["t"] <= t1]
        if not w:
            return {}
        out = {"pc_cpu_avg_pct": avg(r.get("pc_cpu_pct") for r in w), "pc_cpu_peak_pct": mx(r.get("pc_cpu_pct") for r in w),
               "pc_core_peak_pct": mx(v for r in w for k, v in r.items() if k.startswith("pc_core")),
               "devices_cpu_avg_pct": avg(r.get("devices_cpu_pct") for r in w),
               "link_rx_peak_mbps": mx(r.get("link_rx_mbps") for r in w),
               "link_tx_peak_mbps": mx(r.get("link_tx_mbps") for r in w),
               "link_peak_pct": mx(r.get("link_pct") for r in w), "link_mbps": self.link_mbps}
        out["link_flag"] = bool(out["link_peak_pct"] and out["link_peak_pct"] > 80)
        out["rig_flag"] = bool(out["pc_cpu_peak_pct"] and out["pc_cpu_peak_pct"] > 80)
        return out


# ── gateway: local (dry run) or on the board over SSH ───────────────────────
RX_STATS = {
    "aes_fpga": (r"AES-GCM  on the FPGA: AXI-Lite enc (\d+) dec (\d+), DMA enc (\d+) dec (\d+)", lambda g: sum(map(int, g))),
    "aes_sw": (r"in software: (\d+) enc (\d+) dec \(HW sessions: \d+, (\d+) of them accelerator busy in this process, (\d+) "
               r"elsewhere\); SW sessions (\d+) enc (\d+) dec", lambda g: int(g[0]) + int(g[1]) + int(g[4]) + int(g[5])),
    "aes_busy_sw": (r"(\d+) of them accelerator busy in this process, (\d+) elsewhere", lambda g: int(g[0]) + int(g[1])),
    "aes_sw_backend": (r"software AES-GCM backend: (\S+);", lambda g: g[0]),
    "aes_q": (r"AES queue: hw (\d+) \(waited (\d+), avg wait ([\d.]+) us, max ([\d.]+) us\), busy->sw (\d+), small->sw (\d+)",
              lambda g: "hw=%s waited=%s avg_wait_us=%s max_wait_us=%s busy_sw=%s small_sw=%s" % g),
    "keccak": (r"SHA-3    on the FPGA: (\d+) calls \((\d+) bytes\), (\d+) failed; in software (\d+) \((\d+) accelerator busy\)",
               lambda g: "hw=%s bytes=%s failed=%s sw=%s busy=%s" % g),
    "keccak_q": (r"Keccak queue: hw (\d+) \(waited (\d+), avg wait ([\d.]+) us, max ([\d.]+) us\), busy->sw (\d+), small->sw (\d+)",
                 lambda g: "hw=%s waited=%s avg_wait_us=%s max_wait_us=%s busy_sw=%s small_sw=%s" % g),
    "lifetime_lock": (r"lifetime_lock[ =](\S.*?)\s*$", lambda g: g[0]),         # "lifetime_lock=off" since #28
    # since #28 (staging 9dbaa6e): why HW-eligible calls stayed in software
    "aes_sw_why": (r"HW sessions in software, why: below cut-off (\d+), busy (\d+), lock held elsewhere (\d+), "
                   r"failed/detached/unsupported (\d+)", lambda g: "cutoff=%s busy=%s lock_elsewhere=%s failed=%s" % g),
    "keccak_sw_why": (r"in software, why: below cut-off (\d+), busy or lock held elsewhere (\d+), failed (\d+), "
                      r"other .*? (\d+)$", lambda g: "cutoff=%s busy_or_lock=%s failed=%s other=%s" % g),
}
RX_FPGA_EVENTS = r"hal: hardware backend failed|re-prob|hal_keccak.*(fail|error|re-?prob|fallback)|KAT|known-answer|DMA.*(error|timeout|reset)"
RX_GW_TIMING = re.compile(r"\[TIMING\] router handshake (ok|FAILED) peer=(\S+) kem=(\S+) sig=(\S+) wall=([\d.]+) ms gateway-cpu=([\d.]+) ms")
RX_CONNECTED = re.compile(r"device (\S+) connected from (\S+) ")
RX_RESOURCE = r"Too many open files|Resource temporarily unavailable|Cannot allocate memory|cannot create thread|pthread_create|EMFILE|ENFILE|ENOMEM"
SSH = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=6"]


class Gateway:
    def __init__(self, a, out):
        self.a, self.out = a, out
        self.local = bool(a.local_gateway)
        self.gw = self.mon = None
        self.pid = None
        self.samples = []
        self.board_dir = "/tmp/pc-fleet-%s" % os.path.basename(out.dir)

    # ssh helpers
    def ssh(self, cmd, timeout=60):
        r = subprocess.run(SSH + [self.a.board, cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                           timeout=timeout, stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout

    def ssh_try(self, cmd, timeout):
        try:
            return self.ssh(cmd, timeout=timeout)
        except subprocess.TimeoutExpired:
            return 124, "ssh timeout"

    def reap(self, when, budget=120):
        """Make sure no gateway from BOARD_RIG runs on the board (retries while the board's link recovers)."""
        pat = "[" + self.a.board_rig[0] + "]" + self.a.board_rig[1:] + "/gateway --router"
        cmd = ("for s in TERM TERM KILL; do pgrep -f %s >/dev/null || { echo clean; exit 0; }; %s pkill -$s -f %s; "
               "sleep 3; done; pgrep -f %s >/dev/null && echo still || echo clean") % (
            shlex.quote(pat), self.a.board_sudo, shlex.quote(pat), shlex.quote(pat))
        end = now() + budget
        while True:
            rc, txt = self.ssh_try(cmd, 30)
            if "clean" in txt:
                return
            if now() > end:
                raise SystemExit("STOP: cannot make sure no gateway runs on the board (%s): %s" % (when, txt.strip()[-200:]))
            log("board not reachable or a gateway still runs (%s): retrying" % when)
            time.sleep(5)

    def servers_text(self):
        host = "127.0.0.1" if self.local else self.a.pc_ip
        return "".join("server-%d %s:%d\n" % (s, host, self.a.port0 + s) for s in (1, 2, 3))

    def gw_args(self, mode, servers, console):
        l2 = ("unix:%s/g.sock" % self.a.unix) if self.a.unix else self.a.local_gateway if self.local else self.a.board_l2
        args = ["--router", "--l2", l2, "--servers", servers,
                "--device-mode", mode, "--outbox", "64", "--keepalive", "30", "--idle-init", "60",
                "--l2-stations-cmd", "true"]
        if not self.local and not self.a.no_aes_hw:
            args.append("--aes-hw")
        if console:
            args.append("--console")
        return args + self.a.gw_extra

    def start(self, mode, tag, logdir, console=False):
        self.samples = []
        if self.local:
            rig = os.path.abspath(self.a.gw_rig or self.a.rig)
            sv = os.path.join(logdir, "servers.txt")
            with open(sv, "w") as f:
                f.write(self.servers_text())
            none = os.path.join(logdir, "fpga_state_none")
            with open(none, "w") as f:
                f.write("none\n")
            argv = [os.path.join(rig, "gateway")] + self.gw_args(mode, sv, console)
            env = {"PQ_PKI_DIR": os.path.join(rig, "pki"), "PQ_LOG_BRIEF": "1", "PQ_FPGA_STATE_FILE": none}
            self.out.cmd("gateway (local, %s)" % tag, " ".join("%s=%s" % kv for kv in env.items()) + " " + " ".join(argv))
            self.gw = Child(argv, os.path.join(logdir, "gw.log"), env, stdin=console)
            self.pid = self.gw.p.pid
        else:
            self.reap("before the step")
            rig = self.a.board_rig
            env = "PQ_BOARD=%s PQ_PKI_DIR=%s/pki PQ_LOG_BRIEF=1" % (shlex.quote(self.a.pq_board), shlex.quote(rig))
            inner = "ulimit -n %d; echo GWPID $$; exec env %s %s/gateway %s" % (
                self.a.board_nofile, env, shlex.quote(rig),
                " ".join(shlex.quote(x) for x in self.gw_args(mode, self.board_dir + "/servers.txt", console)))
            rc = "mkdir -p %s && printf %%s %s > %s/servers.txt && cd %s && exec %s sh -c %s" % (
                self.board_dir, shlex.quote(self.servers_text()), self.board_dir, shlex.quote(self.a.board_repo),
                self.a.board_sudo, shlex.quote(inner))
            argv = SSH + ([] if console else ["-n"]) + [self.a.board, rc]
            self.out.cmd("gateway (board, %s)" % tag, argv)
            self.gw = Child(argv, os.path.join(logdir, "gw.log"), stdin=console)
            r = self.gw.wait_for(r"^GWPID \d+", 30)
            if not r:
                raise RuntimeError("gateway did not start on the board; see %s/gw.log" % logdir)
            self.pid = int(r[1].split()[1])
        if not self.gw.wait_for("listening for devices", 30):
            raise RuntimeError("gateway did not come up; see %s/gw.log" % logdir)
        bl = self.gw.find(r"\[pq-baseline\] mode=")
        self.baseline = bl[0][1] if bl else "(no [pq-baseline] line)"
        if not self.local and not self.a.smoke and "verified=yes" not in self.baseline:
            self.stop()
            raise SystemExit("STOP: the board gateway is not the verified baseline build: %s" % self.baseline)
        # the monitor
        gwmon = os.path.join(HERE, "gwmon.py")
        if self.local:
            argv = [sys.executable, "-u", gwmon, str(self.pid), "1"]
            self.mon = Child(argv, os.path.join(logdir, "gwmon.log"), on_line=self._sample)
        else:
            argv = SSH + [self.a.board, "%s python3 -u - %d 1" % (self.a.board_sudo, self.pid)]
            self.mon = Child(argv, os.path.join(logdir, "gwmon.log"), stdin=True, on_line=self._sample)
            self.mon.p.stdin.write(open(gwmon, "rb").read())
            self.mon.p.stdin.close()
        self.out.cmd("gateway monitor (%s)" % tag, argv)
        time.sleep(0.5)
        return self.gw

    def _sample(self, t, line):
        if line.startswith("{"):
            try:
                d = json.loads(line)
            except ValueError:
                return
            if d.get("gone"):
                return
            d["board_t"], d["t"] = d.get("t"), round(t, 3)       # PC clock: the same as the device timestamps
            self.samples.append(d)

    def alive(self):
        return self.gw is not None and self.gw.alive()

    def console(self, line):
        return self.gw.send(line)

    def stop(self):
        """SIGTERM -> the gateway prints its crypto-path / HAL statistics and exits."""
        if self.gw is None:
            return {}
        if self.local:
            try:
                os.kill(self.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        else:
            self.ssh_try("%s kill -TERM %d" % (self.a.board_sudo, self.pid), 30)
        end = now() + 20
        while self.gw.alive() and now() < end:
            time.sleep(0.1)
        if self.gw.alive():
            log("gateway did not exit 20 s after SIGTERM: SIGKILL")
            if not self.local:
                self.ssh_try("%s kill -KILL %d" % (self.a.board_sudo, self.pid), 30)
        if not self.local:
            self.reap("after the step")                   # the SSH session may have died with the gateway still running
        time.sleep(0.5)
        self.gw.kill()
        if self.mon:
            self.mon.kill(grace=3)
        st = {"gw_exit": self.gw.p.returncode}
        with self.gw.lock:
            text = [l for _, l in self.gw.lines]
        for k, (rx, f) in RX_STATS.items():
            st[k] = None
            for l in text:
                m = re.search(rx, l)
                if m:
                    st[k] = f(m.groups())
        st["fpga_events"] = [l for l in text if re.search(RX_FPGA_EVENTS, l)][:20]
        st["timing"] = [RX_GW_TIMING.search(l).groups() for l in text if RX_GW_TIMING.search(l)]
        st["connected"] = [RX_CONNECTED.search(l).groups() for l in text if RX_CONNECTED.search(l)]
        st["resource_errors"] = [l for l in text if re.search(RX_RESOURCE, l)][:5]
        if not st["timing"] or st.get("aes_q") is None:
            log("note: this gateway printed no %s -- built without d25067a's gateway.c (router exit statistics, "
                "[TIMING] lines); those columns stay empty" % " / ".join(
                    x for x, miss in (("[TIMING] lines", not st["timing"]), ("exit HAL counters", st.get("aes_q") is None)) if miss))
        self.gw = None
        return st

    def summary(self, t0=0, t1=1e18):
        w = [r for r in self.samples if t0 <= r["t"] <= t1]
        if not w:
            return {}
        cores = sorted(int(k[4:-9]) for k in w[0] if re.match(r"^core\d+_busy_pct$", k))
        out = {"board_cores_avg_pct": "/".join("%.0f" % (avg(r.get("core%d_busy_pct" % c) for r in w) or 0) for c in cores),
               "board_cores_peak_pct": "/".join("%.0f" % (mx(r.get("core%d_busy_pct" % c) for r in w) or 0) for c in cores),
               "gw_cores_avg_pct": "/".join("%.0f" % (avg(r.get("gw_core%d_pct" % c) for r in w) or 0) for c in cores),
               "gw_cores_peak_pct": "/".join("%.0f" % (mx(r.get("gw_core%d_pct" % c) for r in w) or 0) for c in cores),
               "gw_cpu_avg_pct": avg(r.get("gw_total_pct") for r in w), "gw_cpu_peak_pct": mx(r.get("gw_total_pct") for r in w),
               "gw_rss_kb_start": w[0].get("gw_rss_kb"), "gw_rss_kb_end": w[-1].get("gw_rss_kb"),
               "gw_rss_kb_max": mx(r.get("gw_rss_kb") for r in w),
               "gw_threads_start": w[0].get("gw_threads"), "gw_threads_end": w[-1].get("gw_threads"),
               "gw_threads_max": mx(r.get("gw_threads") for r in w),
               "gw_fds_start": w[0].get("gw_fds"), "gw_fds_end": w[-1].get("gw_fds"), "gw_fds_max": mx(r.get("gw_fds") for r in w),
               "fd_limit": w[-1].get("fd_limit"), "threads_limit": w[-1].get("threads_max"),
               "mem_avail_kb_min": mn(r.get("mem_avail_kb") for r in w), "power_w_mean": avg(r.get("power_w") for r in w),
               "temp_max_c": mx(r.get("temp_max_c") for r in w),
               "board_core_saturated": any((r.get("core%d_busy_pct" % c) or 0) >= 95 for r in w for c in cores)}
        return out


def gw_cols(st):
    ok = [t for t in st.get("timing", []) if t[0] == "ok"]
    wall, cpu = summarize([float(t[4]) for t in ok]), summarize([float(t[5]) for t in ok])
    conn = st.get("connected", [])
    names = {}
    for name, mac in conn:
        names.setdefault(name, set()).add(mac.lower())
    macs = {m for s in names.values() for m in s}
    return {"gw_handshakes_ok": len(ok), "gw_handshakes_failed": sum(1 for t in st.get("timing", []) if t[0] != "ok"),
            "gw_hs_wall_p50_ms": wall.get("p50"), "gw_hs_wall_p99_ms": wall.get("p99"),
            "gw_hs_cpu_p50_ms": cpu.get("p50"), "gw_hs_cpu_p99_ms": cpu.get("p99"),
            "gw_devices_seen": len(names), "gw_distinct_macs": len(macs),
            "gw_names_with_several_macs": sum(1 for s in names.values() if len(s) > 1),
            "gw_exit": st.get("gw_exit"), "gw_resource_errors": " | ".join(st.get("resource_errors", [])),
            **{k: st.get(k) for k in ("aes_fpga", "aes_sw", "aes_busy_sw", "aes_sw_backend", "aes_q", "aes_sw_why", "keccak",
                                      "keccak_q", "keccak_sw_why", "lifetime_lock")},
            "fpga_events": len(st.get("fpga_events") or [])}


def mac_check(st, fleet):
    """Every device the gateway saw must come from the MAC its own port has (device-NNN -> port NNN)."""
    bad = []
    rows = {r["device"]: r for r in fleet.device_rows()}
    for name, mac in st.get("connected", []):
        m = re.match(r"^device-(\d+)$", name)
        if not m:
            bad.append("%s (not a fleet name) from %s" % (name, mac))
            continue
        r = rows.get(int(m.group(1)))
        if r is None or (r["mac"] or "").lower() != mac.lower():
            bad.append("%s from %s, its port has %s" % (name, mac, r and r["mac"]))
    return bad


# ── echo servers on the PC ──────────────────────────────────────────────────
class Servers:
    def __init__(self, a, out, logdir):
        rig = os.path.abspath(a.rig)
        none = os.path.join(logdir, "fpga_state_none_srv")
        with open(none, "w") as f:
            f.write("none\n")
        env = {"PQ_PKI_DIR": os.path.join(rig, "pki"), "PQ_LOG_BRIEF": "1", "KECCAK_BACKEND": "sw", "PQ_FPGA_STATE_FILE": none}
        self.p = []
        for s in (1, 2, 3):
            argv = [os.path.join(rig, "server_srv%d" % s), str(a.port0 + s), "--router", "--echo"]
            out.cmd("echo server %d" % s, argv)
            self.p.append(Child(argv, os.path.join(logdir, "srv%d.log" % s), env))
        for c in self.p:
            if not c.wait_for("listening on port", 10):
                raise RuntimeError("echo server did not start (port in use?): %s" % c.f.name)

    def stop(self):
        for c in self.p:
            c.kill()


# ── checks before anything starts ───────────────────────────────────────────
def check_pc(a, n):
    rig = os.path.abspath(a.rig)
    miss = [i for i in range(1, n + 1) if not os.path.exists(os.path.join(rig, "device_dev%03d_%s" % (i, a.flavour)))]
    if miss:
        raise SystemExit("no device binaries %d..%d (%s): python3 tools/pc-fleet/build.py --devices %d" % (
            miss[0], miss[-1], a.flavour, n))
    if a.unix:
        os.makedirs(a.unix, exist_ok=True)
        return {"ports": "unix", "parent": None}
    out = subprocess.run(["ip", "-d", "-o", "link", "show", "type", "macvlan"], stdout=subprocess.PIPE, text=True).stdout
    ports = {}
    for line in out.splitlines():
        m = re.match(r"^\d+: (%s\d+)@(\S+?): .* link/ether (\S+) .*macvlan mode (\S+)" % re.escape(a.prefix), line)
        if m:
            ports[m.group(1)] = (m.group(2), m.group(3).lower(), m.group(4), "state UP" in line or ",UP" in line)
    parent = a.local_gateway and a.dry_parent or a.parent
    bad = []
    for i in range(1, n + 1):
        p = ports.get("%s%d" % (a.prefix, i))
        if not p:
            bad.append("%s%d missing" % (a.prefix, i))
        elif p[0] != parent or p[2] != "private" or not p[3]:
            bad.append("%s%d: parent %s mode %s up %s" % (a.prefix, i, p[0], p[2], p[3]))
    if bad:
        raise SystemExit("ports not ready (%d problems, first: %s): sudo tools/pc-fleet/mkports.sh %d %s" % (
            len(bad), bad[0], n, parent))
    macs = [ports["%s%d" % (a.prefix, i)][1] for i in range(1, n + 1)]
    if len(set(macs)) != n:
        raise SystemExit("ports %s1..%d do not have distinct MACs" % (a.prefix, n))
    files = [os.path.join(rig, "device_dev%03d_%s" % (i, a.flavour)) for i in range(1, n + 1)]
    if a.local_gateway:
        files.append(os.path.join(os.path.abspath(a.gw_rig or a.rig), "gateway"))
    nocap = []
    for k in range(0, len(files), 500):
        o = subprocess.run(["getcap"] + files[k:k + 500], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True).stdout
        have = {l.split()[0] for l in o.splitlines() if "cap_net_raw" in l}
        nocap += [f for f in files[k:k + 500] if f not in have]
    if nocap:
        raise SystemExit("%d binaries lack cap_net_raw (first %s): sudo tools/pc-fleet/setcaps.sh" % (len(nocap), nocap[0]))
    return {"ports": n, "parent": parent, "macs_distinct": True}


def board_preflight(a, out, gw):
    rig = a.board_rig
    script = r"""
cd %(repo)s || exit 9
echo "== commit"; git log --oneline -1; git status --short | grep -v '^??' | head -20
echo "== head"; git rev-parse HEAD; git log -1 --format=%%ct
echo "== gwtime"; stat -c %%Y %(rig)s/gateway
echo "== state"; cat /run/pq_fpga_personality 2>&1
echo "== procs"; ps -eo pid,ppid,user,etime,args | awk -v me=$$ '$1 != me && $2 != me' | grep -E '[g]ateway|[s]erver_srv|[r]un\.py|[l]2_device|[d]evice_dev|[p]qbench|[p]q_benchmark|[h]w_concurrent' || true
echo "== gateway"; ls -la %(rig)s/gateway; sha256sum %(rig)s/gateway
echo "== ca"; sha256sum %(rig)s/pki/ca_pk_classical.bin %(rig)s/pki/ca_pk_pq.bin
echo "== iface"; ip -br link show %(l2)s; cat /sys/class/net/%(l2)s/speed 2>&1
echo "== sudo"; %(sudo)s true && echo sudo-ok
echo "== board"; uname -a; nproc; free -m; ulimit -n; sysctl kernel.threads-max kernel.pid_max 2>/dev/null
""" % {"repo": shlex.quote(a.board_repo), "rig": shlex.quote(rig), "l2": shlex.quote(a.board_l2), "sudo": a.board_sudo}
    out.cmd("board preflight", script)
    rc, txt = gw.ssh(script, timeout=60)
    out.text("board_preflight.txt", txt)
    sec = {}
    cur = None
    for line in txt.splitlines():
        if line.startswith("== "):
            cur = line[3:].strip()
            sec[cur] = []
        elif cur:
            sec[cur].append(line)
    probs = []
    head = (sec.get("head") or ["", ""]) + ["", ""]
    if a.expect_commit and head[0] != a.expect_commit:
        probs.append("board repo is at %s, expected %s (--expect-commit)" % (head[0][:12] or "?", a.expect_commit[:12]))
    try:
        if int((sec.get("gwtime") or ["0"])[0]) < int(head[1]):
            probs.append("board %s/gateway is older than the board's HEAD commit: rebuild it" % rig)
    except ValueError:
        probs.append("cannot read the board gateway's build time")
    state = " ".join(sec.get("state", [])).strip()
    if state != "combined":
        probs.append("FPGA state file says %r, not 'combined'" % state)
    procs = [l for l in sec.get("procs", []) if l.strip()]
    if procs:
        probs.append("other processes on the board: %s" % " | ".join(procs)[:400])
    if "sudo-ok" not in "\n".join(sec.get("sudo", [])):
        probs.append("'%s true' failed on the board (passwordless sudo needed for the gateway)" % a.board_sudo)
    ca = {l.split()[1].rsplit("/", 1)[-1]: l.split()[0] for l in sec.get("ca", []) if len(l.split()) == 2}
    local = json.load(open(os.path.join(os.path.abspath(a.rig), "build.json")))
    if ca.get("ca_pk_classical.bin") != local["ca_pk_classical_sha256"] or ca.get("ca_pk_pq.bin") != local["ca_pk_pq_sha256"]:
        probs.append("the board rig's CA is not the one the PC identities were signed with (board %s, PC %s)" % (
            ca, (local["ca_pk_classical_sha256"][:16], local["ca_pk_pq_sha256"][:16])))
    out.summary["board"] = {"commit": (sec.get("commit") or [""])[0], "head": head[0], "expected": a.expect_commit,
                            "state": state, "iface": sec.get("iface"),
                            "gateway": sec.get("gateway"), "board": sec.get("board")}
    fatal = [p for p in probs if a.force is False or "CA" in p or "sudo" in p or "expected" in p or "older" in p]
    for p in probs:
        log("board preflight: %s%s" % (p, "" if p in fatal else "  (--force: continuing)"))
    if rc != 0 or fatal:
        raise SystemExit("STOP: board preflight failed (%s); see %s/board_preflight.txt" % ("; ".join(fatal) or "ssh rc %d" % rc, out.dir))
    log("board preflight ok: %s, state %s" % (out.summary["board"]["commit"], state))


def record_env(a, out):
    def sh(c):
        return subprocess.run(c, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout.strip()
    parent = a.local_gateway and a.dry_parent or a.parent
    txt = "\n".join([
        "argv: " + " ".join(shlex.quote(x) for x in sys.argv),
        "pc commit: " + sh("git -C %s log --oneline -1" % shlex.quote(REPO)),
        "pc dirty: " + sh("git -C %s status --short | grep -v '^??' | head -20" % shlex.quote(REPO)),
        "build.json: " + sh("cat %s/build.json" % shlex.quote(os.path.abspath(a.rig))),
        "pc: " + sh("uname -a; nproc; free -m | head -2"),
        "parent %s: " % parent + sh("ip -br link show %s; cat /sys/class/net/%s/speed 2>&1; ethtool %s 2>/dev/null | "
                                    "grep -E 'Speed|Duplex'" % (parent, parent, parent)),
        "ulimit -n: " + sh("ulimit -n"),
        "env: " + sh("env | grep -E '^(PQ_|AES_|KECCAK_|OPENSSL_|L2STATS)' | sort"),
    ])
    out.text("env.txt", txt)
    out.summary["args"] = vars(a)
    out.summary["pc_commit"] = sh("git -C %s log --oneline -1" % shlex.quote(REPO))
    try:
        out.summary["build"] = json.load(open(os.path.join(os.path.abspath(a.rig), "build.json")))
    except OSError:
        pass


def link_speed(a):
    if a.link_mbps:
        return a.link_mbps
    parent = a.local_gateway and a.dry_parent or a.parent
    try:
        v = int(open("/sys/class/net/%s/speed" % parent).read())
        return v if v > 0 else None
    except (OSError, ValueError):
        return None


# ── one step: servers + gateway + fleet ─────────────────────────────────────
class Step:
    def __init__(self, a, out, gw, tag, mode, console=False, keep_rtt=None, args_for=None):
        self.a, self.out, self.gw, self.tag = a, out, gw, tag
        self.logdir = os.path.join(out.logs, tag)
        os.makedirs(self.logdir, exist_ok=True)
        self.srv = Servers(a, out, self.logdir)
        try:
            gw.start(mode, tag, self.logdir, console=console)
        except BaseException:
            self.srv.stop()
            raise
        self.fleet = Fleet(a, self.logdir, keep_rtt=keep_rtt, args_for=args_for)
        self.pc = PcMon(a.local_gateway and a.dry_parent or a.parent, link_speed(a), self.fleet)

    def launch(self, n):
        ex = self.fleet.argv(1)
        self.out.cmd("devices 1..%d (%s), e.g." % (n, self.tag), ex)
        t0 = now()
        for i in range(1, n + 1):
            if self.a.spread > 0:
                d = t0 + self.a.spread * (i - 1) / n - now()
                if d > 0:
                    time.sleep(d)
            self.fleet.start(i)
        return t0, now()

    def finish(self, t0, t1=None):
        t1 = t1 or now()
        self.fleet.stop()
        self.pc.stop()
        gws = self.gw.summary(t0, t1)
        try:
            st = self.gw.stop()
        finally:
            self.srv.stop()                               # also when the board cannot be reached (STOP)
        self.out.csv("board_%s.csv" % self.tag, self.gw.samples)
        self.out.csv("pc_%s.csv" % self.tag, self.pc.rows)
        self.out.csv("devices_%s.csv" % self.tag, self.fleet.device_rows())
        with open(os.path.join(self.out.dir, "gw_events_%s.txt" % self.tag), "w") as f:
            f.write("\n".join(st.get("fpga_events", []) + st.get("resource_errors", [])) + "\n")
        badmac = [] if self.a.unix else mac_check(st, self.fleet)
        if badmac:
            with open(os.path.join(self.out.dir, "mac_mismatch_%s.txt" % self.tag), "w") as f:
                f.write("\n".join(badmac) + "\n")
        return st, gws, self.pc.summary(t0, t1), badmac


def breaks(c, gws, st, gw_alive):
    br = []
    if c["up_pct"] < 95:
        br.append("handshake success %.1f%% < 95%%" % c["up_pct"])
    if (c["hs_p99_ms"] or 0) > 5000:
        br.append("handshake p99 %.0f ms > 5 s" % c["hs_p99_ms"])
    if not gw_alive:
        br.append("gateway died")
    if st.get("resource_errors"):
        br.append("gateway resource errors: %s" % st["resource_errors"][0])
    if gws.get("mem_avail_kb_min") is not None and gws["mem_avail_kb_min"] < 150 * 1024:
        br.append("board memory nearly exhausted (MemAvailable min %d MB)" % (gws["mem_avail_kb_min"] // 1024))
    if gws.get("gw_fds_max") and gws.get("fd_limit") and gws["gw_fds_max"] >= 0.95 * gws["fd_limit"]:
        br.append("gateway fds %d >= 95%% of its limit %d" % (gws["gw_fds_max"], gws["fd_limit"]))
    if gws.get("gw_threads_max") and gws.get("threads_limit") and gws["gw_threads_max"] >= 0.95 * gws["threads_limit"]:
        br.append("gateway threads %d >= 95%% of the kernel limit %d" % (gws["gw_threads_max"], gws["threads_limit"]))
    return br


# ── E4 ───────────────────────────────────────────────────────────────────────
def ramp_list(a):
    if a.ramp:
        return [int(x) for x in a.ramp.split(",") if x]
    Ns, n = [], a.start
    while n <= a.max:
        Ns.append(n)
        n *= 2
    return Ns


def e4(a, out, gw):
    Ns = ramp_list(a)
    check_pc(a, Ns[-1])
    rows, limits = [], []
    for mode in a.modes.split(","):
        why, last_ok, N = None, None, None
        for N in Ns:
            tag = "e4_%s_%d" % (mode, N)
            s = Step(a, out, gw, tag, mode, args_for=lambda i: ["--to", server_for(i), "--count", str(a.count), "--interval",
                                                                str(a.interval), "--stay", str(a.stay)])
            t0, t_launched = s.launch(N)
            s.fleet.wait_all(a.timeout)
            alive = gw.alive()
            st, gws, pcs, badmac = s.finish(t0)
            c = s.fleet.metrics()
            row = {"mode": mode, "devices": N, "flavour": a.flavour, **c, "launch_s": t_launched - t0, "gw_alive_at_end": alive,
                   **gw_cols(st), "mac_mismatch": len(badmac), **gws, **pcs}
            br = breaks(c, gws, st, alive)
            row["break"] = "; ".join(br)
            rows.append(row)
            out.csv("e4_ramp.csv", rows)
            log("E4 %-9s N=%4d: %d/%d up, hs p50 %.0f p99 %.0f ms, rtt p99 %.0f ms, gw cpu avg %.0f%% peak %.0f%% cores %s, "
                "RSS %s MB, fds %s, threads %s, MemAvail min %s MB; gw saw %d devices / %d MACs (%d mismatched); PC cpu peak "
                "%.0f%%, link peak %.1f%%%s%s%s" % (
                    mode, N, c["up"], N, c["hs_p50_ms"] or -1, c["hs_p99_ms"] or -1, c["rtt_p99_ms"] or -1,
                    gws.get("gw_cpu_avg_pct") or 0, gws.get("gw_cpu_peak_pct") or 0, gws.get("gw_cores_peak_pct"),
                    (gws.get("gw_rss_kb_max") or 0) // 1024, gws.get("gw_fds_max"), gws.get("gw_threads_max"),
                    (gws.get("mem_avail_kb_min") or 0) // 1024, row["gw_devices_seen"], row["gw_distinct_macs"],
                    len(badmac), pcs.get("pc_cpu_peak_pct") or 0, pcs.get("link_peak_pct") or 0,
                    "  LINK>80%" if pcs.get("link_flag") else "", "  PC>80%" if pcs.get("rig_flag") else "",
                    ("  <- BREAK: " + row["break"]) if br else ""))
            time.sleep(a.settle)
            if br:
                why = row["break"]
                break
            last_ok = N
        limits.append({"mode": mode, "flavour": a.flavour, "largest_ok": last_ok, "first_failing": N if why else None,
                       "reason": why or "none up to %d (top of the ramp)" % Ns[-1]})
    out.csv("e4_limits.csv", limits)
    out.summary["e4_limits"] = limits


# ── E8 (hold) and scale (churn) ─────────────────────────────────────────────
def hold(a, out, gw, name, N, mode, minutes, churn_s, rekey_s, args_for):
    check_pc(a, N)
    tag = "%s_%s_%d" % (name, mode, N)
    t_plan = now() + minutes * 60
    w = 300 if minutes >= 20 else 60
    t_start = now()
    keep = lambda ts: (t_start + 30 <= ts <= t_start + 30 + w) or ts >= t_plan - w
    s = Step(a, out, gw, tag, mode, console=rekey_s > 0, keep_rtt=keep, args_for=args_for)
    t0, _ = s.launch(N)
    t_end = t0 + minutes * 60
    rng = random.Random(8)
    kills, rk, why = [], 0, None
    next_churn, next_rekey = t0 + (churn_s or 1e18), t0 + (rekey_s or 1e18)
    while now() < t_end:
        time.sleep(0.2)
        if not gw.alive():
            why = "gateway died at +%.0f s" % (now() - t0)
            log("%s: %s" % (name, why))
            break
        t = now()
        if t >= next_churn:
            i = rng.randint(1, N)
            sig = signal.SIGKILL if rng.random() < 0.5 else signal.SIGTERM        # crash or orderly leave
            s.fleet.kill(i, sig)
            kills.append({"device": i, "t_kill": round(t, 3), "signal": sig.name, "gen": s.fleet.dev[i]["gen"] + 1})
            s.fleet.start(i)
            next_churn = t + churn_s
        if t >= next_rekey:
            gw.console("/rekey device-%03d" % rng.randint(1, N))
            rk += 1
            next_rekey = t + rekey_s
    t_stop = now()
    c = s.fleet.metrics(t_stop)
    alive = gw.alive()
    st, gws, pcs, badmac = s.finish(t0, t_stop)
    gwlog = open(os.path.join(s.logdir, "gw.log"), errors="replace").read()
    rekeyed, rk_fail = gwlog.count("rekeyed in"), gwlog.count("rekey FAILED")
    # RTT at the start vs the end
    with s.fleet.lock:
        rtt = [(ts, r) for d in s.fleet.dev.values() for ts, r in d["rtt"]]
    ra = summarize([r for ts, r in rtt if ts <= t0 + 30 + w])
    rb = summarize([r for ts, r in rtt if ts >= t_stop - w])
    # reconnects after a kill: time from the kill to the new generation's session up
    for k in kills:
        d = s.fleet.dev[k["device"]]
        up = d["up"].get(k["gen"])
        k["back_s"] = round(up - k["t_kill"], 3) if up else None
    back = summarize([k["back_s"] for k in kills if k["back_s"] is not None])
    gwt = [(float(x[4]), float(x[5])) for x in st.get("timing", []) if x[0] == "ok"]
    row = {"test": name, "mode": mode, "devices": N, "flavour": a.flavour, "minutes": round((t_stop - t0) / 60, 2),
           "churn_every_s": churn_s, "rekey_every_s": rekey_s, "restarts": len(kills),
           "restarts_back": back.get("n", 0), "back_p50_s": back.get("p50"), "back_p99_s": back.get("p99"),
           "back_max_s": back.get("max"), "rekeys_asked": rk, "rekeyed": rekeyed, "rekey_failed": rk_fail,
           "rtt_p50_start_ms": ra.get("p50"), "rtt_p99_start_ms": ra.get("p99"), "rtt_p50_end_ms": rb.get("p50"),
           "rtt_p99_end_ms": rb.get("p99"), "gw_alive_at_end": alive, "stopped_early": why or "",
           **{k: v for k, v in c.items() if not k.startswith("rtt_")}, **gw_cols(st), "mac_mismatch": len(badmac),
           **gws, **pcs}
    if len(gwt) >= 20:
        k = max(5, len(gwt) // 10)
        row.update({"gw_hs_wall_p50_start_ms": summarize([x[0] for x in gwt[:k]]).get("p50"),
                    "gw_hs_wall_p50_end_ms": summarize([x[0] for x in gwt[-k:]]).get("p50")})
    out.csv("%s_restarts_%s.csv" % (name, tag), kills)
    sec = sorted(s.fleet.echo_per_s.items())
    out.csv("rate_%s.csv" % tag, [{"t": t, "echoes": n} for t, n in sec])
    log("%s %s N=%d: %.1f min, %d restarts (back p50 %s s), %d rekeys (%d failed); records %d, echoed %d, lost %d, corrupted %d; "
        "RTT p99 %.1f -> %.1f ms; RSS %s -> %s KB; fds %s -> %s; threads %s -> %s; PC cpu peak %.0f%%, link peak %.1f%%%s" % (
            name, mode, N, row["minutes"], len(kills), back.get("p50"), rekeyed, rk_fail, c["sent"], c["echoed"], c["lost"],
            c["corrupted"], ra.get("p99", -1), rb.get("p99", -1), gws.get("gw_rss_kb_start"), gws.get("gw_rss_kb_end"),
            gws.get("gw_fds_start"), gws.get("gw_fds_end"), gws.get("gw_threads_start"), gws.get("gw_threads_end"),
            pcs.get("pc_cpu_peak_pct") or 0, pcs.get("link_peak_pct") or 0, "  LINK>80%" if pcs.get("link_flag") else ""))
    time.sleep(a.settle)
    return row


def devices_list(a):
    if a.devices:
        return [int(x) for x in str(a.devices).split(",") if x]
    if a.from_e4:
        import csv
        with open(os.path.join(a.from_e4, "e4_limits.csv")) as f:
            for r in csv.DictReader(f):
                if r["mode"] == "pq" and r["largest_ok"]:
                    return [max(4, int(int(r["largest_ok"]) * 0.85))]
    raise SystemExit("give --devices N (or --from-e4 RUN_DIR with an e4_limits.csv)")


def e8(a, out, gw):
    rows = []
    for N in devices_list(a):
        def args_for(i, mix=a.mix):
            big = mix and i % 2 == 0
            return ["--to", server_for(i), "--size", str(MAX_PAYLOAD if big else a.size), "--count", HUGE,
                    "--interval", str(100 if big else a.interval_hold), "--loop"]
        for mode in a.modes.split(","):
            rows.append(hold(a, out, gw, "e8", N, mode, a.minutes, 0, a.rekey_s, args_for))
            out.csv("e8_hold.csv", rows)


def scale(a, out, gw):
    rows = []
    for N in devices_list(a):
        args_for = lambda i: ["--to", server_for(i), "--size", str(a.size), "--count", HUGE, "--interval", "1000", "--loop"]
        for mode in a.modes.split(","):
            rows.append(hold(a, out, gw, "scale", N, mode, a.minutes, a.churn_s, 0, args_for))
            out.csv("scale_churn.csv", rows)


def default_pc_ip(a):
    host = a.board.split("@")[-1]
    try:
        o = subprocess.run(["ip", "-o", "route", "get", host], stdout=subprocess.PIPE, text=True).stdout
        m = re.search(r" src (\S+)", o)
        return m.group(1) if m else None
    except OSError:
        return None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("test", choices=["e4", "e8", "scale"])
    ap.add_argument("--flavour", default="small", choices=["small", "fast", "sodium"])
    ap.add_argument("--modes", default=None, help="gateway --device-mode list (e4: pq,classical; e8/scale: pq)")
    ap.add_argument("--rig", default=os.path.join(REPO, "build", "pc-fleet", "rig"))
    ap.add_argument("--out", default=os.path.join(REPO, "build", "pc-fleet", "runs"))
    ap.add_argument("--parent", default="enp3s0", help="the PC's port to the board (the macvlans' parent)")
    ap.add_argument("--prefix", default="mvd")
    ap.add_argument("--link-mbps", type=float, default=None, help="link speed (default /sys/class/net/PARENT/speed)")
    ap.add_argument("--port0", type=int, default=20100, help="echo servers on PORT0+1..3")
    ap.add_argument("--spread", type=float, default=0, help="start the step's devices evenly over this many seconds "
                    "(0: all at once)")
    ap.add_argument("--settle", type=float, default=5.0, help="pause between steps (s)")
    # board
    ap.add_argument("--board", default="ubuntu@192.168.0.145")
    ap.add_argument("--board-repo", default="PQ-Crypto-Agility-IoT")
    ap.add_argument("--board-rig", default="build/l2s/rig", help="relative to --board-repo")
    ap.add_argument("--board-l2", default="eth1")
    ap.add_argument("--board-sudo", default="sudo -n")
    ap.add_argument("--board-nofile", type=int, default=65536)
    ap.add_argument("--pq-board", default="kr260_combined")
    ap.add_argument("--no-aes-hw", action="store_true")
    ap.add_argument("--pc-ip", default=None, help="where the board reaches the echo servers (default: route to --board)")
    ap.add_argument("--gw-extra", default="", help="extra gateway arguments")
    ap.add_argument("--expect-commit", default="origin/main",
                    help="the board repo must be at this commit ('' = no check). Default origin/main. The fleet runs in "
                         "docs/paper were made at 3a25613 on the pre-2026-12-11 history (branch staging)")
    ap.add_argument("--force", action="store_true", help="continue past a non-'combined' state file / other processes")
    ap.add_argument("--smoke", action="store_true", help="skip the verified=yes check")
    # dry run
    ap.add_argument("--local-gateway", default=None, metavar="IFACE", help="run the x86 gateway here on IFACE (dry run)")
    ap.add_argument("--dry-parent", default="pcf-dev", help="with --local-gateway: the macvlans' parent")
    ap.add_argument("--gw-rig", default=None, help="with --local-gateway: the rig whose gateway (and pki) to run, e.g. "
                    "build/pc-fleet/staging/rig (build.py --ref origin/staging --out build/pc-fleet/staging)")
    ap.add_argument("--unix", default=None, metavar="DIR", help=argparse.SUPPRESS)   # self-test: unix sockets, no root
    # e4
    ap.add_argument("--ramp", default=None, help="comma list of N (default: --start doubling to --max)")
    ap.add_argument("--start", type=int, default=128)
    ap.add_argument("--max", type=int, default=4096)
    ap.add_argument("--count", type=int, default=10)
    ap.add_argument("--interval", type=int, default=500)
    ap.add_argument("--stay", type=int, default=5)
    ap.add_argument("--timeout", type=float, default=300)
    # e8 / scale
    ap.add_argument("--devices", default=None, help="N or a comma list")
    ap.add_argument("--from-e4", default=None, help="e8/scale: 85%% of the pq largest_ok in RUN_DIR/e4_limits.csv")
    ap.add_argument("--minutes", type=float, default=None, help="e8: 30, scale: 10")
    ap.add_argument("--size", type=int, default=64)
    ap.add_argument("--interval-hold", type=int, default=250)
    ap.add_argument("--mix", action="store_true", help="e8: even devices send 1478 B every 100 ms")
    ap.add_argument("--rekey-s", type=float, default=0)
    ap.add_argument("--churn-s", type=float, default=1.0)
    a = ap.parse_args()
    a.gw_extra = shlex.split(a.gw_extra)
    a.modes = a.modes or ("pq,classical" if a.test == "e4" else "pq")
    a.minutes = a.minutes if a.minutes is not None else (30 if a.test == "e8" else 10)
    if a.expect_commit and not a.local_gateway:
        r = subprocess.run(["git", "-C", REPO, "rev-parse", a.expect_commit + "^{commit}"], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, text=True)
        if r.returncode:
            raise SystemExit("--expect-commit %s: unknown here (git fetch?)" % a.expect_commit)
        a.expect_commit = r.stdout.strip()
    if a.local_gateway:
        a.smoke = True
    else:
        a.pc_ip = a.pc_ip or default_pc_ip(a)
        if not a.pc_ip:
            raise SystemExit("cannot tell the PC's address toward %s: give --pc-ip" % a.board)
    out = Out(a.test, a.out)
    record_env(a, out)
    gw = Gateway(a, out)
    if not a.local_gateway:
        board_preflight(a, out, gw)
    stop = {"sig": None}

    def on_sig(sig, frm):
        stop["sig"] = sig
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, on_sig)
    try:
        {"e4": e4, "e8": e8, "scale": scale}[a.test](a, out, gw)
    except KeyboardInterrupt:
        log("interrupted: stopping the gateway and the devices")
        out.summary["interrupted"] = True
    finally:
        for f in list(_FLEETS):
            f.stop()
        if gw.gw is not None:
            gw.stop()
        for c in list(_CHILDREN):
            c.kill()
        out.finish()


if __name__ == "__main__":
    main()

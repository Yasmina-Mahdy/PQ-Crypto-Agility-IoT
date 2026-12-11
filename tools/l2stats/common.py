"""
Shared helpers for the layer-2 / end-to-end statistics and stress tests (tools/l2stats, make stats-l2).

  Rig            builds (once, cached) a CA, the router gateway, 3 echo servers and N device
                 identities running the ESP32's session code (tools/l2_device_pc.c, wolfCrypt).
  AttackRig      the single-session gateway + apps/server.c device built by `make test-l2-attacks`.
  Proc           a child process whose output lines are timestamped as they arrive (wall clock,
                 the same clock as the relay's T= lines) and written to a log file.
  Sampler        CPU % and resident memory of a process, from /proc, every 0.25 s.
  summarize()    n, mean, stdev, 95 % CI of the mean, min, p50, p90, p95, p99, max.
  Results        one output directory per run: CSV, JSON and LaTeX tables, plus logs/.

Python 3 standard library only. Run from the repo root (the Makefile targets do).
"""
import json, math, os, re, shlex, signal, statistics, subprocess, sys, threading, time
from concurrent.futures import ThreadPoolExecutor

ROOT = os.getcwd()
RELAY = "tools/l2_mitm.py"


def now():
    return time.time()


def log(msg):
    print("[%s] %s" % (time.strftime("%H:%M:%S"), msg), flush=True)


# ── statistics ───────────────────────────────────────────────────────────────
def summarize(xs):
    xs = [float(x) for x in xs if x is not None]
    n = len(xs)
    if n == 0:
        return {"n": 0}
    s = sorted(xs)

    def q(p):
        k = (n - 1) * p
        f = math.floor(k)
        c = min(f + 1, n - 1)
        return s[f] + (s[c] - s[f]) * (k - f)
    mean = sum(s) / n
    sd = statistics.stdev(s) if n > 1 else 0.0
    return {"n": n, "mean": mean, "stdev": sd, "ci95": 1.96 * sd / math.sqrt(n) if n > 1 else 0.0,
            "min": s[0], "p50": q(.5), "p90": q(.9), "p95": q(.95), "p99": q(.99), "max": s[-1]}


def fmt(x, nd=1):
    if x is None:
        return "--"
    if isinstance(x, float):
        return ("%." + str(nd) + "f") % x
    return str(x)


# ── output ───────────────────────────────────────────────────────────────────
class Results:
    def __init__(self, test, base="build/l2stats"):
        self.dir = os.path.join(base, "%s-%s" % (test, time.strftime("%Y%m%d-%H%M%S")))
        self.logs = os.path.join(self.dir, "logs")
        os.makedirs(self.logs, exist_ok=True)
        self.summary = {"test": test, "started": time.strftime("%Y-%m-%d %H:%M:%S"), "host": os.uname().nodename,
                        "machine": os.uname().machine}
        log("results in %s" % self.dir)

    def csv(self, name, rows, cols=None):
        if not rows:
            return
        cols = cols or list(rows[0].keys())
        with open(os.path.join(self.dir, name), "w") as f:
            f.write(",".join(cols) + "\n")
            for r in rows:
                f.write(",".join(_csvval(r.get(c)) for c in cols) + "\n")

    def json(self, name, obj):
        with open(os.path.join(self.dir, name), "w") as f:
            json.dump(obj, f, indent=1, default=str)

    def tex(self, name, caption, header, rows, label=None):
        """A booktabs table, ready for \\input{} (needs \\usepackage{booktabs})."""
        cols = "l" + "r" * (len(header) - 1)
        out = ["\\begin{table}[t]", "\\centering", "\\caption{%s}" % caption]
        if label:
            out.append("\\label{%s}" % label)
        out += ["\\begin{tabular}{@{}%s@{}}" % cols, "\\toprule",
                " & ".join("\\textbf{%s}" % _tex(h) for h in header) + " \\\\", "\\midrule"]
        out += [" & ".join(_tex(fmt(c)) for c in r) + " \\\\" for r in rows]
        out += ["\\bottomrule", "\\end{tabular}", "\\end{table}", ""]
        with open(os.path.join(self.dir, name), "w") as f:
            f.write("\n".join(out))

    def finish(self):
        self.summary["finished"] = time.strftime("%Y-%m-%d %H:%M:%S")
        self.json("summary.json", self.summary)
        log("done: %s" % self.dir)


def _csvval(v):
    if v is None:
        return ""
    if isinstance(v, float):
        return "%.6g" % v
    s = str(v)
    return '"%s"' % s.replace('"', "'") if ("," in s or " " in s) else s


def _tex(s):
    return str(s).replace("%", "\\%").replace("_", "\\_").replace("&", "\\&").replace("#", "\\#")


# ── processes ────────────────────────────────────────────────────────────────
_ALL = []


def _cleanup():
    for p in list(_ALL):
        p.kill()


import atexit
atexit.register(_cleanup)


class Proc:
    """A child whose output lines are timestamped as they arrive (and written to logfile)."""

    def __init__(self, cmd, logfile, env=None, raw=False, append=False, stdin_pipe=False):
        self.cmd = cmd
        self.lines = []                       # (t, text)
        self.t_start = now()
        e = dict(os.environ)
        if env:
            e.update(env)
        self.f = open(logfile, "a" if append else "w")
        self.raw = raw                        # the relay prefixes its own T= stamps
        self.p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=e,
                                  stdin=subprocess.PIPE if stdin_pipe else subprocess.DEVNULL, start_new_session=True)
        self.pid = self.p.pid
        self.lock = threading.Lock()
        self.th = threading.Thread(target=self._read, daemon=True)
        self.th.start()
        _ALL.append(self)

    def _read(self):
        for b in iter(self.p.stdout.readline, b""):
            t = now()
            line = b.decode(errors="replace").rstrip("\n")
            if self.raw:
                m = re.match(r"^T=(\d+\.\d+) (.*)$", line)
                if m:
                    t, line = float(m.group(1)), m.group(2)
            with self.lock:
                self.lines.append((t, line))
            self.f.write("%.3f %s\n" % (t, line))
            self.f.flush()

    def find(self, pat, after=0.0):
        rx = re.compile(pat)
        with self.lock:
            return [(t, l) for t, l in self.lines if t >= after and rx.search(l)]

    def first(self, pat, after=0.0):
        r = self.find(pat, after)
        return r[0][0] if r else None

    def wait_for(self, pat, timeout, after=0.0):
        end = now() + timeout
        while now() < end:
            t = self.first(pat, after)
            if t is not None:
                return t
            if self.p.poll() is not None and self.first(pat, after) is None:
                time.sleep(0.05)
                return self.first(pat, after)
            time.sleep(0.02)
        return None

    def alive(self):
        return self.p.poll() is None

    def send(self, line):
        """A line on the child's stdin (Proc(..., stdin_pipe=True)); False if it is gone."""
        try:
            self.p.stdin.write((line + "\n").encode())
            self.p.stdin.flush()
            return True
        except (AttributeError, BrokenPipeError, OSError, ValueError):
            return False

    def wait(self, timeout=None):
        try:
            return self.p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return None

    def signal(self, sig):
        try:
            os.killpg(self.p.pid, sig)
        except (ProcessLookupError, PermissionError):
            pass

    def kill(self, grace=0.5):
        if self.p.poll() is None:
            self.signal(signal.SIGTERM)
            try:
                self.p.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                self.signal(signal.SIGKILL)
                try:
                    self.p.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
        self.th.join(timeout=1)
        if not self.f.closed:
            self.f.close()
        if self in _ALL:
            _ALL.remove(self)


class Sampler:
    """CPU % (of one core) and resident memory of pid, every `period` seconds."""

    def __init__(self, pid, period=0.25):
        self.pid, self.period = pid, period
        self.samples = []                      # (t, cpu_pct, rss_kb, threads)
        self.stop_ev = threading.Event()
        self.tck = os.sysconf("SC_CLK_TCK")
        self.th = threading.Thread(target=self._run, daemon=True)
        self.th.start()

    def _read(self):
        with open("/proc/%d/stat" % self.pid) as f:
            parts = f.read().rsplit(")", 1)[1].split()
        cpu = (int(parts[11]) + int(parts[12])) / self.tck
        rss = thr = 0
        with open("/proc/%d/status" % self.pid) as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    rss = int(line.split()[1])
                elif line.startswith("Threads:"):
                    thr = int(line.split()[1])
        return cpu, rss, thr

    def _run(self):
        try:
            last_t, (last_c, _, _) = now(), self._read()
            while not self.stop_ev.wait(self.period):
                t = now()
                c, rss, thr = self._read()
                self.samples.append((t, 100.0 * (c - last_c) / max(t - last_t, 1e-6), rss, thr))
                last_t, last_c = t, c
        except (FileNotFoundError, ProcessLookupError, IndexError, ValueError):
            pass

    def stop(self):
        self.stop_ev.set()
        self.th.join(timeout=2)

    def window(self, t0, t1):
        return [s for s in self.samples if t0 <= s[0] <= t1]

    def stats(self, t0=0.0, t1=1e18):
        w = self.window(t0, t1)
        return {"cpu_pct": summarize([s[1] for s in w]), "rss_kb_max": max([s[2] for s in w], default=0),
                "rss_kb_min": min([s[2] for s in w], default=0), "threads_max": max([s[3] for s in w], default=0)}


class HwMon:
    """Board power and temperatures from /sys/class/hwmon, every `period` seconds.
    Power: the first sensor with power1_input (on the KR260: the SOM's INA260, in microwatts).
    Temperatures: every temp*_input (millidegrees C), named <chip>.<label or tempN>.
    A machine without such sensors (e.g. a PC, whose RAPL counters need root) gives no samples."""

    def __init__(self, period=0.2):
        self.period = period
        self.power_path, self.temps = None, {}
        base = "/sys/class/hwmon"
        for h in sorted(os.listdir(base)) if os.path.isdir(base) else []:
            d = os.path.join(base, h)
            try:
                name = open(os.path.join(d, "name")).read().strip()
            except OSError:
                continue
            p = os.path.join(d, "power1_input")
            if self.power_path is None and os.access(p, os.R_OK):
                self.power_path, self.power_name = p, name
            for f in sorted(os.listdir(d)):
                m = re.match(r"^temp(\d+)_input$", f)
                if m and os.access(os.path.join(d, f), os.R_OK):
                    try:
                        lab = open(os.path.join(d, "temp%s_label" % m.group(1))).read().strip()
                    except OSError:
                        lab = "temp" + m.group(1)
                    self.temps["%s.%s" % (name, lab)] = os.path.join(d, f)
        self.samples = []                      # (t, watts or None, {temp name: deg C})
        self.stop_ev = threading.Event()
        self.th = threading.Thread(target=self._run, daemon=True)
        self.th.start()

    @property
    def has_power(self):
        return self.power_path is not None

    def _rd(self, path, scale):
        try:
            with open(path) as f:
                return int(f.read().strip()) / scale
        except (OSError, ValueError):
            return None

    def _run(self):
        while not self.stop_ev.is_set():
            w = self._rd(self.power_path, 1e6) if self.power_path else None
            t = {k: self._rd(p, 1e3) for k, p in self.temps.items()}
            self.samples.append((now(), w, t))
            self.stop_ev.wait(self.period)

    def stop(self):
        self.stop_ev.set()
        self.th.join(timeout=2)

    def window(self, t0, t1):
        return [s for s in self.samples if t0 <= s[0] <= t1]

    def power(self, t0, t1):
        return summarize([s[1] for s in self.window(t0, t1) if s[1] is not None])

    def temp_max(self, t0, t1):
        vals = [v for s in self.window(t0, t1) for v in s[2].values() if v is not None]
        return max(vals) if vals else None


def proc_cpu_s(pid):
    """CPU seconds (user + system) a live process has used so far; None if it is gone."""
    try:
        with open("/proc/%d/stat" % pid) as f:
            parts = f.read().rsplit(")", 1)[1].split()
        return (int(parts[11]) + int(parts[12])) / os.sysconf("SC_CLK_TCK")
    except (OSError, IndexError, ValueError):
        return None


def children_cpu_s():
    """CPU seconds used by every child process reaped so far (the devices, once they exit)."""
    import resource
    r = resource.getrusage(resource.RUSAGE_CHILDREN)
    return r.ru_utime + r.ru_stime


# ── build environment (the Makefile passes these, like test-router-load) ────
def env_var(name, default=""):
    return os.environ.get(name, default)


def sh(cmd, quiet=True, check=True):
    r = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE if quiet else None,
                       stderr=subprocess.STDOUT if quiet else None, stdin=subprocess.DEVNULL)
    if check and r.returncode != 0:
        out = r.stdout.decode(errors="replace")[-3000:] if quiet and r.stdout else ""
        raise RuntimeError("command failed (%d): %s\n%s" % (r.returncode, cmd[:300], out))
    return r.returncode


def _need(*names):
    miss = [n for n in names if n not in os.environ]
    if miss:
        sys.exit("missing build variables %s: run through the Makefile (make stats-l2 ...)" % ", ".join(miss))


class Rig:
    """Router gateway + 3 echo servers + up to N device identities (ESP32 session code, PQ-capable).
    Built under build/l2s/rig and reused across runs (the CA and every identity are kept)."""

    def __init__(self, base="build/l2s/rig", port0=None):
        _need("CC", "CFLAGS", "INCLUDES", "SERVER_INCLUDES", "LIBDIRS", "LDFLAGS", "CRYPTO_SRCS", "RISK_SRCS",
              "TRUST_CORE_SRCS", "TRUST_ANCHOR_SRC", "TRUST_PORT_SRC", "TRUST_CAPI_SRCS", "L2_SRCS", "WOLFSSL_ROOT")
        self.T = base
        self.pki, self.gen = base + "/pki", base + "/gen"
        self.port0 = port0 or int(env_var("L2STATS_PORT", "20100"))
        os.makedirs(self.T, exist_ok=True)
        self.e = {k: env_var(k) for k in ("CC", "CFLAGS", "INCLUDES", "SERVER_INCLUDES", "LIBDIRS", "LDFLAGS",
                                           "CRYPTO_SRCS", "RISK_SRCS", "TRUST_CORE_SRCS", "TRUST_ANCHOR_SRC",
                                           "TRUST_PORT_SRC", "TRUST_CAPI_SRCS", "L2_SRCS", "WOLFSSL_ROOT", "CA_ENV")}
        self.procs = []

    # build ────────────────────────────────────────────────────────────────
    def _enroll(self, node, cn):
        if os.path.exists("%s/%s/node_cert.h" % (self.gen, node)):
            return
        e = self.e
        sh("./ca_tool keygen --node %s --cn %s --pki-dir %s" % (node, cn, self.pki))
        sh("env %s ./ca_tool sign %s/%s.csr --pki-dir %s --assume-yes" % (e["CA_ENV"], self.pki, node, self.pki))
        sh("./ca_tool embed --node %s --cn %s --pki-dir %s --gen-dir %s" % (node, cn, self.pki, self.gen))

    def build(self, ndev):
        e, T = self.e, self.T
        if not os.path.exists(self.pki + "/ca_pk_classical.bin"):
            log("rig: new CA in %s" % self.pki)
            sh("env %s ./ca_tool init --pki-dir %s --no-passphrase" % (e["CA_ENV"], self.pki))
        self._enroll("gateway", "Gateway-Node-01")
        for s in (1, 2, 3):
            self._enroll("srv%d" % s, "server-%d" % s)
        common = "%s %s %s %s %s %s" % (e["L2_SRCS"], e["CRYPTO_SRCS"], e["TRUST_CORE_SRCS"], e["TRUST_ANCHOR_SRC"],
                                        e["TRUST_PORT_SRC"], e["TRUST_CAPI_SRCS"])
        if not os.path.exists(T + "/gateway") or os.environ.get("L2STATS_REBUILD"):
            log("rig: building the gateway and 3 servers")
            sh("%s %s %s -I%s -I%s/gateway -o %s/gateway apps/gateway.c %s %s %s %s" % (
                e["CC"], e["CFLAGS"], e["INCLUDES"], self.gen, self.gen, T, common, e["RISK_SRCS"], e["LIBDIRS"], e["LDFLAGS"]))
            for s in (1, 2, 3):
                sh("%s %s %s -I%s -I%s/srv%d -o %s/server_srv%d apps/server.c %s %s %s %s" % (
                    e["CC"], e["CFLAGS"], e["SERVER_INCLUDES"], self.gen, self.gen, s, T, s, common, e["RISK_SRCS"],
                    e["LIBDIRS"], e["LDFLAGS"]))
        self._build_device_objs()
        stale = (os.environ.get("L2STATS_REBUILD") or getattr(self, "_relink_all", False)) \
            and not getattr(self, "_relinked", False)
        # a device binary older than the compiled session code (e.g. after switching L2STATS_DEVICE_SODIUM, or a
        # source change) would run the old code: relink it
        objs = os.path.getmtime(self._odir() + "/.done")
        need = [i for i in range(1, ndev + 1) if stale or not os.path.exists(self.dev_bin(i))
                or os.path.getmtime(self.dev_bin(i)) < objs]
        self._relinked = True
        if need:
            log("rig: enrolling and linking %d device identities (%d..%d)" % (len(need), need[0], need[-1]))
            for i in need:
                self._enroll("dev%03d" % i, "device-%03d" % i)
            with ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as ex:
                list(ex.map(self._link_dev, need))
        with open(T + "/servers.txt", "w") as f:
            for s in (1, 2, 3):
                f.write("server-%d 127.0.0.1:%d\n" % (s, self.port0 + s))

    # The device's classical crypto (X25519 / Ed25519), L2STATS_DEVICE_FLAVOUR:
    #   sodium  (default) libsodium's ref10, as the ESP32 built with CONFIG_DEVICE_CLASSICAL_SODIUM; wolfCrypt -O1 otherwise
    #   small   the ESP32's wolfCrypt build: CURVE25519_SMALL, ED25519_SMALL, fe/ge_low_mem, GCM_SMALL, -O1
    #           (also selected by the older L2STATS_DEVICE_SODIUM=0)
    #   fast    wolfCrypt without the _SMALL options: fe/ge_operations, normal GCM, -O2 (no ESP32 builds like this)
    FLAVOUR = env_var("L2STATS_DEVICE_FLAVOUR", "") or ("sodium" if env_var("L2STATS_DEVICE_SODIUM", "1") != "0" else "small")
    SODIUM = FLAVOUR == "sodium"

    def _odir(self):
        return self.T + ("/obj" if self.FLAVOUR == "sodium" else "/obj_" + self.FLAVOUR)

    def _devflags(self):
        w = self.e["WOLFSSL_ROOT"]
        inc = ""
        if self.FLAVOUR == "fast":            # the repo's user_settings.h, minus the size options
            d = os.path.abspath(self.T + "/fast_inc")
            os.makedirs(d, exist_ok=True)
            with open(d + "/user_settings.h", "w") as fh:
                fh.write('#include "%s/wolfcrypt_min/user_settings.h"\n#undef CURVE25519_SMALL\n#undef ED25519_SMALL\n'
                         '#undef GCM_SMALL\n#define GCM_TABLE_4BIT\n' % os.path.abspath("."))
            inc = "-I%s " % d
        f = ("-std=c11 %s -w -D_GNU_SOURCE -DWOLFSSL_USER_SETTINGS -DDEVICE_PQ_KEM -DDEVICE_PQ_SIG %s-I. "
             "-I./session-management -I./Crypto/include -I./risk/include -I./firmware/esp32_console/components/wolfcrypt_min/include "
             "-I./wolfcrypt_min -I%s" % ("-O2" if self.FLAVOUR == "fast" else "-O1", inc, w))
        if self.SODIUM:
            f += " -DDEVICE_CLASSICAL_SODIUM -Iextern/libsodium/install/include"
        return f

    def _build_device_objs(self):
        od = self._odir()
        flavour = self.FLAVOUR
        try:
            built = open(od + "/.done").read().strip() or "wolfcrypt"
        except OSError:
            built = None
        if built == flavour and not os.environ.get("L2STATS_REBUILD"):
            return
        self._relink_all = True           # the objects change: every device binary must be relinked
        log("rig: compiling the device's session code (%s)" % {
            "sodium": "wolfCrypt -O1 + libsodium X25519/Ed25519", "small": "wolfCrypt -O1, small curve code (ESP32-like)",
            "fast": "wolfCrypt -O2, fe/ge_operations, no _SMALL"}[self.FLAVOUR])
        os.makedirs(od, exist_ok=True)
        w = self.e["WOLFSSL_ROOT"]
        wc = [l.strip() for l in open("wolfcrypt_min/sources.txt") if re.match(r"^[a-z0-9_]+$", l.strip())]
        if self.FLAVOUR == "fast":
            wc = [{"fe_low_mem": "fe_operations", "ge_low_mem": "ge_operations"}.get(n, n) for n in wc]
        files = ["session-management/device_session.c", "risk/src/wire/rv2_wire_codec.c", "Crypto/src/crypto_api_wolf.c",
                 "session-management/l2_link.c", "session-management/l2_stream.c", "trust/src/cert_verify.c",
                 "trust/src/trust_backend_wolfssl.c"] + self.e["TRUST_CORE_SRCS"].split() + self.e["TRUST_PORT_SRC"].split() \
            + ["%s/wolfcrypt/src/%s.c" % (w, n) for n in wc]
        self._enroll("dev001", "device-001")
        fl = self._devflags()

        def cc(f):
            sh("%s %s -I%s -I%s/dev001 -c %s -o %s/%s.o" % (self.e["CC"], fl, self.gen, self.gen, f, od, f.replace("/", "_")))
        with ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as ex:
            list(ex.map(cc, files))
        with open(od + "/.done", "w") as f:
            f.write(flavour)

    def _link_dev(self, i):
        sh("%s %s -I%s -I%s/dev%03d -o %s tools/l2_device_pc.c %s %s/*.o %s -lm -lpthread" % (
            self.e["CC"], self._devflags(), self.gen, self.gen, i, self.dev_bin(i), self.e["TRUST_ANCHOR_SRC"], self._odir(),
            "extern/libsodium/install/lib/libsodium.a" if self.SODIUM else ""))

    def dev_bin(self, i):
        return "%s/device_dev%03d%s" % (self.T, i, "" if self.FLAVOUR == "sodium" else "_" + self.FLAVOUR)

    # run ──────────────────────────────────────────────────────────────────
    def env(self):
        return {"PQ_PKI_DIR": self.pki, "PQ_LOG_BRIEF": "1"}

    def srv_env(self, outdir):
        """The echo servers never touch the FPGA: with the lifetime lock (kr260_combined) the first process to use an
        engine keeps it, and that must be the gateway. A state file saying "none" keeps both HALs in software."""
        none = os.path.abspath(outdir + "/fpga_state_none")
        with open(none, "w") as f:
            f.write("none\n")
        e = self.env()
        e.update({"KECCAK_BACKEND": "sw", "PQ_FPGA_STATE_FILE": none})
        return e

    def start(self, outdir, mode="classical", extra=None, tag="gw", gw_env=None, console=False):
        """Servers + router gateway. mode: classical | pq | engine (risk engine with manifests in extra).
        gw_env: extra environment for the gateway only."""
        self.run = outdir
        os.makedirs(outdir, exist_ok=True)
        self.G = "%s/g.sock" % outdir
        se = self.srv_env(outdir)
        for s in (1, 2, 3):
            self.procs.append(Proc(["%s/server_srv%d" % (self.T, s), str(self.port0 + s), "--router", "--echo"],
                                   "%s/srv%d.log" % (outdir, s), se))
        args = ["%s/gateway" % self.T, "--router", "--l2", "unix:" + self.G, "--servers", self.T + "/servers.txt",
                "--outbox", "64", "--keepalive", "30", "--idle-init", "60", "--l2-stations-cmd", "true"]
        if mode in ("classical", "pq"):
            args += ["--device-mode", mode]
        args += extra or []
        if console:
            args.append("--console")
        ge = self.env()
        ge.update(gw_env or {})
        self.gw = Proc(args, "%s/%s.log" % (outdir, tag), ge, stdin_pipe=console)
        self.procs.append(self.gw)
        if self.gw.wait_for("listening for devices", 20) is None:
            raise RuntimeError("gateway did not start; see %s/%s.log" % (outdir, tag))
        time.sleep(0.3)
        return self.gw

    def device(self, i, args, via=None, tag=None):
        """Device i (1-based). via: (relay_dev_path) to go through a relay; else straight to the gateway."""
        sock = "%s/d%03d.sock" % (self.run, i)
        peer = via or self.G
        p = Proc(["%s" % self.dev_bin(i), "unix:%s,%s" % (sock, peer)] + args,
                 "%s/%s.log" % (self.run, tag or "dev%03d" % i), self.env())
        self.procs.append(p)
        return p

    def dev_sock(self, i):
        return "%s/d%03d.sock" % (self.run, i)

    def stop(self):
        for p in reversed(self.procs):
            p.kill()
        self.procs = []


def server_for(i):
    return "server-%d" % ((i - 1) % 3 + 1)


def relay(outdir, dev_sock, gw_sock, args, tag="relay"):
    rd, rg = "%s/%s.rd" % (outdir, tag), "%s/%s.rg" % (outdir, tag)
    stats = "%s/%s.stats.json" % (outdir, tag)
    p = Proc([sys.executable, "-u", RELAY, "--dev-sock", dev_sock, "--relay-dev", rd, "--relay-gw", rg,
              "--gw-sock", gw_sock, "--stats-file", stats] + args, "%s/%s.log" % (outdir, tag), raw=True)
    p.rd, p.stats_file = rd, stats
    if p.wait_for("RELAY up", 5) is None:
        raise RuntimeError("relay did not start: %s/%s.log" % (outdir, tag))
    return p


def relay_stats(p):
    try:
        with open(p.stats_file) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


# ── device log parsing (tools/l2_device_pc.c) ───────────────────────────────
RX_UP = r"session up: KEM=(\S+) SIG=(\S+)"
RX_SENT = r"sent to (\S+): .*#(\d+)$"
RX_ECHO = r"<- from (\S+) .*echo: .*#(\d+)$"


def device_metrics(p, t_ref=None):
    """Handshake time (from t_ref, default process start) and per-message echo round trips."""
    t0 = t_ref if t_ref is not None else p.t_start
    up = p.find(RX_UP)
    sent = {int(re.search(RX_SENT, l).group(2)): t for t, l in p.find(RX_SENT)}
    echo = {int(re.search(RX_ECHO, l).group(2)): t for t, l in p.find(RX_ECHO)}
    rtts = [(echo[k] - sent[k]) * 1000 for k in sent if k in echo]
    return {"up": bool(up), "hs_ms": (up[0][0] - t0) * 1000 if up else None,
            "kem": re.search(RX_UP, up[0][1]).group(1) if up else None,
            "failed": bool(p.find(r"handshake FAILED")), "closed": bool(p.find(r"session closed by the gateway")),
            "sent": len(sent), "echoed": len(echo), "rtt_ms": rtts, "t_up": up[0][0] if up else None,
            "sent_t": sent, "echo_t": echo}


# ── single-session gateway rig (test-l2-attacks build) ──────────────────────
class AttackRig:
    """The real single-session gateway and the apps/server.c device, as built by make test-l2-attacks."""
    T = "build/test-l2-attacks"
    UNDEF = "oxygen-saturation-trend:bedside monitor:spo2,heart_rate,patient_id:ICU"

    def _stale(self):
        """The binaries are older than the sources they are built from (e.g. after a git pull):
        reusing them would measure the old code."""
        try:
            built = min(os.path.getmtime(self.T + "/gateway"), os.path.getmtime(self.T + "/device"))
        except OSError:
            return True
        srcs = ["apps/gateway.c", "apps/server.c"] + [os.path.join(d, f) for d in ("session-management", "risk/src/wire")
                                            if os.path.isdir(d) for f in os.listdir(d) if f.endswith((".c", ".h"))]
        return any(os.path.exists(s) and os.path.getmtime(s) > built for s in srcs)

    def __init__(self, mock_port=None):
        if not os.path.exists(self.T + "/gateway") or not os.path.exists(self.T + "/device") \
                or os.environ.get("L2STATS_REBUILD") or self._stale():
            log("attack rig: building it with CASES=none make test-l2-attacks")
            sh("CASES=none make test-l2-attacks", quiet=True)
        self.mock_port = mock_port or int(env_var("L2STATS_MOCK_PORT", "18794"))
        self.mock = None
        self.risk = ["--manifest-issuer-pk", self.T + "/issuer.pk", "--jev-script", "tools/risk/jev/enroll_type.py",
                     "--jev-python", "python3", "--jev-retry", "1"]

    def env(self):
        return {"PQ_PKI_DIR": self.T + "/pki", "PQ_LOG_BRIEF": "1", "PYTHONDONTWRITEBYTECODE": "1",
                "JEV_URL": "http://127.0.0.1:%d/v1/systemone" % self.mock_port}

    def start_mock(self, outdir):
        if self.mock and self.mock.alive():
            return
        os.makedirs(outdir, exist_ok=True)
        self.mock = Proc([sys.executable, "tools/risk/jev/mock_jev_server.py", "--port", str(self.mock_port)],
                         outdir + "/mock.log")
        time.sleep(0.8)

    def run(self, outdir, name, secs, relay_args, dev_args=(), between=None):
        """gateway + relay + device for `secs` (same commands as scripts/test_l2_attacks.sh).
        Logs: NAME.gw.log, NAME.dev.log (timestamped), NAME.mitm.log (relay T= lines).
        between(gw, relay, dev): optional callback run while they are up (e.g. kill + restart)."""
        os.makedirs(outdir, exist_ok=True)
        G, D, RD, RG = ("%s/%s.%s" % (outdir, name, x) for x in ("g", "d", "rd", "rg"))
        for p in (G, D, RD, RG):
            if os.path.exists(p):
                os.unlink(p)
        gw = Proc([self.T + "/gateway", "--l2", "unix:" + G, "--reconnect", "--manifest", self.T + "/device.json"]
                  + self.risk + ["--jev-work", "%s/jev_%s" % (outdir, name)], "%s/%s.gw.log" % (outdir, name), self.env())
        stats = "%s/%s.stats.json" % (outdir, name)
        rl = Proc([sys.executable, "-u", RELAY, "--dev-sock", D, "--relay-dev", RD, "--relay-gw", RG, "--gw-sock", G,
                   "--stats-file", stats] + list(relay_args), "%s/%s.mitm.raw" % (outdir, name), raw=True)
        time.sleep(1.0)
        dev_cmd = [self.T + "/device", "--l2", "unix:%s,%s" % (D, RD), "--reconnect", "--open-stream", "device-heartbeat",
                   "--synth", "--synth-speed", "5"] + list(dev_args)
        dev = Proc(dev_cmd, "%s/%s.dev.log" % (outdir, name), self.env())
        dev.cmd_line = dev_cmd
        t_end = now() + secs
        extra = (between(gw, rl, dev, outdir, name) or []) if between else []
        while now() < t_end:
            time.sleep(0.2)
        for p in list(extra) + [dev, rl, gw]:
            p.kill()
        # the checker reads NAME.mitm.log with T= lines
        with open("%s/%s.mitm.log" % (outdir, name), "w") as f:
            for t, l in rl.lines:
                f.write("T=%.3f %s\n" % (t, l))
        return gw, rl, dev

    def stop(self):
        if self.mock:
            self.mock.kill()


def gw_session_facts(gw, dev=None):
    """From a single-session gateway log: handshakes, ends, records, decryption failures."""
    hc = [t for t, _ in gw.find(r"HANDSHAKE COMPLETE")]
    ends = [t for t, _ in gw.find(r"Reconnecting in")]
    recs = [t for t, _ in gw.find(r"\[GW\] ← stream \d+ \(seq=")]
    aead = len(gw.find("aead_decrypt failed")) + (len(dev.find("aead_decrypt failed")) if dev else 0)
    replay = len(gw.find(r"record seq != expected")) + (len(dev.find(r"record seq != expected")) if dev else 0)
    rekeyed = [t for t, _ in gw.find(r"New session keys active")]
    return {"hc": hc, "ends": ends, "recs": recs, "aead": aead, "replay": replay, "rekeyed": rekeyed}

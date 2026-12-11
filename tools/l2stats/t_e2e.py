"""
#8 End-to-end runs E1-E8 on the unaccelerated software baseline (requests of 23 Nov). Router gateway, 3 echo servers and
the ESP32's session code built for the host ("local rig": device and gateway on ONE machine over unix sockets, not the
real Ethernet link). Run on the KR260 as root with the combined bitstream:

    sudo env PQ_BOARD=kr260_combined make stats-l2 STATS=e2e PQ_OPENSSL_PREFIX=... PQ_LIBOQS_PREFIX=... \
         L2STATS_ARGS="--only preflight,e2,e1,e3,e5,e7,e4,e8"

Sub-tests (--only):
  preflight  build/baseline evidence: commit, verified=yes, liboqs flags, ldd, CPU-crypto instruction scan, state file,
             processes on the board, limits
  e1         record sizes around the FPGA cut-off: 256 ... 1500 B records, 1 and 16 devices, FPGA off / on;
             latency pass (20 ms interval) and goodput pass (back to back); 16 / 64 KB bulk messages
  e2         handshake: device vs gateway share; device builds small (ESP32-like), sodium (rig default), fast (-O2)
  e3         handshake p50/p99 and record latency, 1 and 16 devices, FPGA off / on
  e4         maximum number of simultaneous sessions (ramp until < 95 % up, p99 > 5 s, or the gateway fails)
  e5         16 / 128 devices, PQ_HW_QUEUE=1 / 0, small and large records: correctness, latency, queue counters
  e7         FPGA fault (AXI DMA reset from a second process) under live traffic
  e8         soak (mixed records, periodic rekeys, churn) and stress (85 % of the E4 maximum)
  (E6 = the per-core CPU log, recorded during every sub-test: cpu_*.csv)

"FPGA off" = the gateway runs without --aes-hw, with PQ_FPGA_STATE_FILE naming a private file that says "none" (both
HALs then stay in software; the bitstream and /run/pq_fpga_personality are not touched) and KECCAK_MIN_HW_BYTES=1e9.
The AES cut-off (1360 B incl. AAD) is compiled in (PQ_HWQ_KR260_COMBINED_AES_MIN_BYTES): no environment override.
"FPGA on" = --aes-hw with the state file "combined" (router records stay in software without --aes-hw).
"""
import math, os, random, re, signal, subprocess, threading, time
from common import Results, Rig, HwMon, summarize, log, device_metrics, server_for, now, sh

SIZES = [256, 512, 750, 1000, 1351, 1500]     # record plaintext on the device hop (what the device's AES-GCM seals)
HDR_TO = 14                                    # route header toward "server-N": 6 + 8
MAX_PAYLOAD = 1478                             # largest payload whose echo still fits 1500 B on every hop
HUGE = "1000000000"


def payload_for(rec):
    return max(8, min(rec - HDR_TO, MAX_PAYLOAD))


def hops(p):
    """AES-GCM sizes (plaintext) of one echo on the gateway's four operations."""
    return {"dev_to_gw": p + 14, "gw_to_srv": p + 16, "srv_to_gw": p + 22, "gw_to_dev": p + 20}


# ── configuration ────────────────────────────────────────────────────────────
def fpga_cfg(R, on, more=None):
    env, args = {}, []
    if on:
        args = ["--aes-hw"]
    else:
        none = os.path.abspath(R.dir + "/fpga_state_none")
        with open(none, "w") as f:
            f.write("none\n")
        env = {"PQ_FPGA_STATE_FILE": none, "KECCAK_MIN_HW_BYTES": "1000000000"}
    env.update(more or {})
    return env, args


def fname(on):
    return "fpga_on" if on else "fpga_off"


# ── gateway: baseline check, final statistics, per-handshake timing ──────────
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
    "lifetime_lock": (r"lifetime_lock (.*)$", lambda g: g[0]),
}
RX_FPGA_EVENTS = r"hal: hardware backend failed|re-prob|hal_keccak.*(fail|error|re-?prob|fallback)|KAT|known-answer|DMA.*(error|timeout|reset)"
RX_GW_TIMING = r"\[TIMING\] router handshake (ok|FAILED) peer=(\S+) kem=(\S+) sig=(\S+) wall=([\d.]+) ms gateway-cpu=([\d.]+) ms"
RX_DEV_TIMING = (r"timing: identity (\d+) kem_keygen (\d+) kem_decap (\d+) kdf (\d+) cert_verify (\d+) sign (\d+) verify (\d+) "
                 r"finished (\d+) crypto (\d+) other (\d+) total (\d+) us")


def check_baseline(gw):
    l = gw.find(r"\[pq-baseline\] mode=")
    line = l[0][1] if l else "(no [pq-baseline] line)"
    if "verified=yes" not in line and os.environ.get("L2STATS_SMOKE") != "1":    # L2STATS_SMOKE=1: harness test on a PC
        raise SystemExit("STOP: the gateway is not the verified baseline build: %s" % line)
    return line


def gw_finish(rig, gw):
    """SIGTERM -> the gateway prints its crypto-path statistics and exits; then the rest of the rig stops."""
    gw.signal(signal.SIGTERM)
    gw.wait(10)
    time.sleep(0.3)
    st = {"gw_exit": gw.p.poll()}
    with gw.lock:
        text = [l for _, l in gw.lines]
    for k, (rx, f) in RX_STATS.items():
        st[k] = None
        for l in text:
            m = re.search(rx, l)
            if m:
                st[k] = f(m.groups())
    st["fpga_events"] = [l for l in text if re.search(RX_FPGA_EVENTS, l)][:20]
    st["timing"] = [re.search(RX_GW_TIMING, l).groups() for l in text if re.search(RX_GW_TIMING, l)]
    rig.stop()
    return st


def gw_timing(st, kem=None):
    ok = [t for t in st["timing"] if t[0] == "ok" and (kem is None or t[2] == kem)]
    return summarize([float(t[4]) for t in ok]), summarize([float(t[5]) for t in ok])


def stats_cols(st):
    return {k: st.get(k) for k in ("aes_fpga", "aes_sw", "aes_busy_sw", "aes_sw_backend", "aes_q", "keccak", "keccak_q",
                                   "lifetime_lock")} | {"fpga_events": len(st.get("fpga_events") or [])}


# ── E6: per-core CPU, gateway per core, memory, fds, threads, power ──────────
class Mon:
    """Every `period` s: board per-core busy % (/proc/stat), the gateway's CPU per core (each thread's CPU time charged to
    the core it last ran on), gateway RSS / threads / fds, MemAvailable, board power. Also runs `mpstat -P ALL 1` to a
    file as the raw record."""

    def __init__(self, pid, outdir, tag, period=1.0):
        self.pid, self.period, self.tag, self.outdir = pid, period, tag, outdir
        self.ncpu = os.cpu_count() or 4
        self.tck = os.sysconf("SC_CLK_TCK")
        self.rows = []
        self.ev = threading.Event()
        self.hw = HwMon(period=1.0)
        try:
            self.mp = subprocess.Popen(["mpstat", "-P", "ALL", "1"], stdout=open("%s/mpstat_%s.txt" % (outdir, tag), "w"),
                                       stderr=subprocess.DEVNULL, env=dict(os.environ, LC_ALL="C"))
        except OSError:
            self.mp = None
        self.th = threading.Thread(target=self._run, daemon=True)
        self.th.start()

    def _sys(self):
        out = {}
        with open("/proc/stat") as f:
            for line in f:
                m = re.match(r"^cpu(\d+) (.*)$", line)
                if m:
                    v = list(map(int, m.group(2).split()))
                    out[int(m.group(1))] = (sum(v), v[3] + v[4])
        return out

    def _gw(self):
        per = {}
        try:
            for t in os.listdir("/proc/%d/task" % self.pid):
                try:
                    with open("/proc/%d/task/%s/stat" % (self.pid, t)) as f:
                        p = f.read().rsplit(")", 1)[1].split()
                    per[t] = (int(p[11]) + int(p[12]), int(p[36]))
                except (OSError, IndexError, ValueError):
                    pass
        except OSError:
            return None
        return per

    def _misc(self):
        rss = thr = fds = 0
        try:
            with open("/proc/%d/status" % self.pid) as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        rss = int(line.split()[1])
                    elif line.startswith("Threads:"):
                        thr = int(line.split()[1])
            fds = len(os.listdir("/proc/%d/fd" % self.pid))
        except OSError:
            pass
        avail = 0
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    avail = int(line.split()[1])
        return rss, thr, fds, avail

    def _run(self):
        s0, g0, t0 = self._sys(), self._gw() or {}, now()
        while not self.ev.wait(self.period):
            s1, g1, t1 = self._sys(), self._gw(), now()
            if g1 is None:
                break
            dt = max(t1 - t0, 1e-6)
            row = {"t": round(t1, 3)}
            for c in range(self.ncpu):
                if c in s0 and c in s1:
                    tot, idle = s1[c][0] - s0[c][0], s1[c][1] - s0[c][1]
                    row["core%d_busy_pct" % c] = 100.0 * (tot - idle) / tot if tot > 0 else 0.0
            gc = [0.0] * self.ncpu
            for t, (ticks, cpu) in g1.items():
                d = ticks - g0.get(t, (ticks, cpu))[0] if t in g0 else ticks
                if 0 <= cpu < self.ncpu:
                    gc[cpu] += d
            for c in range(self.ncpu):
                row["gw_core%d_pct" % c] = 100.0 * gc[c] / self.tck / dt
            row["gw_total_pct"] = sum(row["gw_core%d_pct" % c] for c in range(self.ncpu))
            row["gw_rss_kb"], row["gw_threads"], row["gw_fds"], row["mem_avail_kb"] = self._misc()
            self.rows.append(row)
            s0, g0, t0 = s1, g1, t1

    def stop(self, R=None):
        self.ev.set()
        self.th.join(timeout=3)
        self.hw.stop()
        if self.mp:
            self.mp.terminate()
            try:
                self.mp.wait(3)
            except subprocess.TimeoutExpired:
                self.mp.kill()
        if R is not None and self.rows:
            R.csv("cpu_%s.csv" % self.tag, self.rows)

    def window(self, t0=0, t1=1e18):
        return [r for r in self.rows if t0 <= r["t"] <= t1]

    def summary(self, t0=0, t1=1e18):
        w = self.window(t0, t1)
        if not w:
            return {}
        out = {}
        for c in range(self.ncpu):
            b = [r.get("core%d_busy_pct" % c, 0) for r in w]
            g = [r["gw_core%d_pct" % c] for r in w]
            out["core%d_avg" % c], out["core%d_peak" % c] = sum(b) / len(b), max(b)
            out["gw_core%d_avg" % c], out["gw_core%d_peak" % c] = sum(g) / len(g), max(g)
        gt = [r["gw_total_pct"] for r in w]
        out.update({"gw_cpu_avg_pct": sum(gt) / len(gt), "gw_cpu_peak_pct": max(gt),
                    "gw_rss_kb_start": w[0]["gw_rss_kb"], "gw_rss_kb_end": w[-1]["gw_rss_kb"],
                    "gw_rss_kb_max": max(r["gw_rss_kb"] for r in w), "gw_threads_max": max(r["gw_threads"] for r in w),
                    "gw_fds_max": max(r["gw_fds"] for r in w), "mem_avail_kb_min": min(r["mem_avail_kb"] for r in w),
                    "saturated_core": any(r.get("core%d_busy_pct" % c, 0) >= 95 for r in w for c in range(self.ncpu))})
        p = self.hw.power(t0, t1)
        out["power_w_mean"] = p.get("mean")
        return out


def mem_avail_kb():
    with open("/proc/meminfo") as f:
        for line in f:
            if line.startswith("MemAvailable:"):
                return int(line.split()[1])
    return 0


def cpu_cols(s):
    """Compact per-core columns for a result row."""
    if not s:
        return {}
    n = len([k for k in s if re.match(r"^core\d+_avg$", k)])
    return {"cores_avg_pct": "/".join("%.0f" % s["core%d_avg" % c] for c in range(n)),
            "cores_peak_pct": "/".join("%.0f" % s["core%d_peak" % c] for c in range(n)),
            "gw_cores_avg_pct": "/".join("%.0f" % s["gw_core%d_avg" % c] for c in range(n)),
            "gw_cores_peak_pct": "/".join("%.0f" % s["gw_core%d_peak" % c] for c in range(n)),
            "gw_cpu_avg_pct": s["gw_cpu_avg_pct"], "gw_cpu_peak_pct": s["gw_cpu_peak_pct"],
            "gw_rss_kb_max": s["gw_rss_kb_max"], "gw_threads_max": s["gw_threads_max"], "gw_fds_max": s["gw_fds_max"],
            "mem_avail_kb_min": s["mem_avail_kb_min"], "power_w_mean": s.get("power_w_mean")}


# ── devices ──────────────────────────────────────────────────────────────────
def fleet(rig, ids, args_for, tag):
    return {i: rig.device(i, args_for(i), tag="%s%03d" % (tag, i)) for i in ids}


def wait_fleet(fl, secs):
    end = now() + secs
    for p in fl.values():
        p.wait(max(0.1, end - now()))
    for p in fl.values():
        p.kill()


def collect(fl, payload=0):
    ms = {i: device_metrics(p) for i, p in fl.items()}
    bad = sum(len(p.find(r"len=\d+ BAD")) for p in fl.values())
    sent = sum(m["sent"] for m in ms.values())
    echoed = sum(m["echoed"] for m in ms.values())
    rtt = summarize([x for m in ms.values() for x in m["rtt_ms"]])
    up = [m for m in ms.values() if m["up"]]
    hs = summarize([m["hs_ms"] for m in up])
    st = [t for m in ms.values() for t in m["sent_t"].values()]
    et = [t for m in ms.values() for t in m["echo_t"].values()]
    span = (max(et) - min(st)) if st and et and max(et) > min(st) else None
    dt = [[int(x) for x in re.search(RX_DEV_TIMING, l).groups()] for p in fl.values() for _, l in p.find(RX_DEV_TIMING)]
    return {"devices": len(fl), "up": len(up), "up_pct": 100.0 * len(up) / max(1, len(fl)), "sent": sent, "echoed": echoed,
            "lost": sent - echoed, "corrupted": bad, "closed": sum(m["closed"] for m in ms.values()),
            "hs_failed": sum(m["failed"] for m in ms.values()),
            "hs_p50_ms": hs.get("p50"), "hs_p99_ms": hs.get("p99"), "hs_max_ms": hs.get("max"),
            "rtt_p50_ms": rtt.get("p50"), "rtt_p99_ms": rtt.get("p99"), "rtt_max_ms": rtt.get("max"),
            "goodput_MBps": (echoed * payload / span / 1e6) if span and payload else None,
            "echo_per_s": echoed / span if span else None, "_dev_timing": dt, "_hs": [m["hs_ms"] for m in up]}


def pub(d):
    return {k: v for k, v in d.items() if not k.startswith("_")}


# ── preflight ────────────────────────────────────────────────────────────────
def preflight(a, R, rig):
    rig.build(1)
    out = []

    def run(title, cmd):
        r = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        out.append("$ %s   # %s\n%s" % (cmd, title, r.stdout.rstrip()))
        return r.stdout
    gwb = rig.T + "/gateway"
    run("commit", "git log --oneline -1; git status --short | grep -v '^??' | head -20")
    run("build variables", "echo CFLAGS=$CFLAGS; echo LDFLAGS=$LDFLAGS; echo LIBDIRS=$LIBDIRS; echo INCLUDES=$INCLUDES")
    run("environment", "env | grep -E '^(PQ_|AES_|KECCAK_|OPENSSL_|L2STATS)' | sort")
    run("ldd: libcrypto and liboqs must not come from /usr/lib (absent = static from the prefixes)", "ldd %s" % gwb)
    run("software AES-GCM / SHA-3 symbols", "nm %s | grep -E ' (hal_aes_gcm_sw_encrypt|EVP_aes_256_gcm|oqs_sha3_hw_install|"
        "OQS_SHA3_set_callbacks|keccak_sw_[a-z_]+)$' | head" % gwb)
    o = run("CPU crypto instructions (strict: nothing allowed; see the allow-list check below)",
            "bash tools/check_no_cpu_crypto.sh --allow '^NEVER$' %s | awk '/VIOLATION/{print $2}' | sort | uniq -c | "
            "sort -rn | head -80; true" % gwb)
    # every function with crypto instructions must be one the baseline never runs: OpenSSL's ARMv8 code (masked by
    # OPENSSL_armcap=0x1, verified at start-up), libsodium's AES-GCM (not called: the HAL's SW AES is OpenSSL),
    # liboqs UOV (not used) and the CPU-feature probes
    allow = (r"^(aes_v8_|_?vpsm4_|sm4_v8_|sha(1|256|512)_block_armv8|gcm_(init|gmult|ghash)_v8|aes_gcm_(enc|dec)_|"
             r"unroll8_eor3_|ossl_hwsm3|_armv8_|ChaCha20_ctr32_sve|ChaCha20_|poly1305_|keccak1600_|SHA3_|KeccakF1600|"
             r"pqov_|gf256mat_|crypto_aead_aes256gcm_|encrypt$|decrypt$|encrypt_detached|decrypt_detached|expand_key|"
             r"pfx_|ndx?_|nd_|\.)")
    run("instructions outside the allow-list (must be empty)",
        "bash tools/check_no_cpu_crypto.sh --allow '^NEVER$' %s | awk '/VIOLATION/{print $2}' | sort -u | "
        "grep -Ev '%s' ; echo '(end)'" % (gwb, allow))
    run("libsodium AES-GCM callers in the gateway sources (only hal/aes_gcm_sw.c's test hook may name it)",
        "grep -ln crypto_aead_aes256gcm apps/gateway.c session-management/*.c Crypto/src/*.c hal/*.c | grep -v aes_gcm_sw.c; echo '(end)'")
    run("FPGA state file", "cat /run/pq_fpga_personality; ls -la /run/pq_fpga_personality")
    run("PL clock", "cat /sys/kernel/debug/clk/pl0_ref/clk_rate 2>/dev/null || true")
    run("processes using crypto on the board (must be none but ours)",
        "ps -eo pid,user,etime,args | grep -Ei 'gateway|server|bench|pqbench|l2_device|device_dev|hw_concurrent|keccak|aes' "
        "| grep -v grep || true")
    run("limits", "ulimit -n; ulimit -u; sysctl net.unix.max_dgram_qlen kernel.threads-max kernel.pid_max vm.max_map_count")
    run("board", "uname -a; nproc; free -m")
    # a gateway start: verified=yes and the liboqs build line
    env, args = fpga_cfg(R, True)
    gw = rig.start(R.logs + "/preflight", "pq", extra=args, gw_env=env)
    line = check_baseline(gw)
    oqs = gw.find(r"\[pq-baseline\] liboqs")
    st = gw_finish(rig, gw)
    out.append("gateway start-up:\n  %s\n  %s\nexit statistics: %s" % (line, oqs[0][1] if oqs else "(no liboqs line)",
                                                                       stats_cols(st)))
    if os.environ.get("L2STATS_SMOKE") != "1" and (not oqs or re.search(r"OQS_USE_ARM_(AES|SHA2|SHA3)_INSTRUCTIONS=ON", oqs[0][1])):
        raise SystemExit("STOP: liboqs build line missing or ARM AES/SHA2/SHA3 ON: %s" % (oqs[0][1] if oqs else ""))
    if st.get("aes_sw_backend") != "openssl" and os.environ.get("L2STATS_SMOKE") != "1":
        raise SystemExit("STOP: software AES-GCM backend is %s, not openssl" % st.get("aes_sw_backend"))
    with open(R.dir + "/preflight.txt", "w") as f:
        f.write("\n\n".join(out) + "\n")
    R.summary["preflight"] = {"baseline": line, "liboqs": oqs[0][1] if oqs else None, "sw_aes": st.get("aes_sw_backend"),
                              "lifetime_lock": st.get("lifetime_lock")}
    log("preflight: %s | sw AES %s | %s" % (line, st.get("aes_sw_backend"), st.get("lifetime_lock")))


# ── E1 ───────────────────────────────────────────────────────────────────────
def e1(a, R, rig):
    rig.build(16)
    rows, bulk = [], []
    for ndev in (1, 16):
        for on in (False, True):
            for rec in SIZES:
                P = payload_for(rec)
                env, args = fpga_cfg(R, on)
                tag = "e1_%ddev_%s_%d" % (ndev, fname(on), rec)
                gw = rig.start("%s/%s" % (R.logs, tag), "pq", extra=args, gw_env=env)
                check_baseline(gw)
                mon = Mon(gw.pid, "%s/%s" % (R.logs, tag), tag)
                res = []
                for pas, iv, cnt in (("latency", 20, 200 if ndev == 1 else 100), ("goodput", 0, 300 if ndev == 1 else 100)):
                    t0 = now()
                    fl = fleet(rig, range(1, ndev + 1), lambda i: ["--to", server_for(i), "--size", str(P), "--count", str(cnt),
                                                                   "--interval", str(iv), "--stay", "6"], pas[0])
                    wait_fleet(fl, cnt * iv / 1000.0 + 120)
                    c = collect(fl, P)
                    res.append((pas, c, mon.summary(t0, now())))
                mon.stop(R)
                st = gw_finish(rig, gw)
                for pas, c, cs in res:
                    row = {"devices": ndev, "fpga": fname(on), "record_B": rec, "payload_B": P, "dev_hop_record_B": P + HDR_TO,
                           "pass": pas, **pub(c), **cpu_cols(cs), **stats_cols(st), "hal_counts_cover": "both passes + handshakes"}
                    rows.append(row)
                    log("E1 %2d dev %-8s %4d B %-8s: %d/%d echoed, %d bad, RTT p50 %.2f p99 %.2f ms, %.3f MB/s, gw CPU %.0f%%, "
                        "AES fpga %s sw %s" % (ndev, fname(on), rec, pas, c["echoed"], c["sent"], c["corrupted"],
                                               c["rtt_p50_ms"] or -1, c["rtt_p99_ms"] or -1, c["goodput_MBps"] or 0,
                                               cs.get("gw_cpu_avg_pct", 0), st["aes_fpga"], st["aes_sw"]))
            # bulk: the API does not split; a 16 / 64 KB message = back-to-back maximum records
            env, args = fpga_cfg(R, on)
            tag = "e1bulk_%ddev_%s" % (ndev, fname(on))
            gw = rig.start("%s/%s" % (R.logs, tag), "pq", extra=args, gw_env=env)
            for kb in (16, 64):
                nrec = math.ceil(kb * 1024 / MAX_PAYLOAD)
                for rep in range(5):
                    fl = fleet(rig, range(1, ndev + 1), lambda i: ["--to", server_for(i), "--size", str(MAX_PAYLOAD), "--count",
                                                                   str(nrec), "--interval", "0", "--stay", "6"], "b%d_%d_" % (kb, rep))
                    wait_fleet(fl, 120)
                    for i, p in fl.items():
                        m = device_metrics(p)
                        st_ = list(m["sent_t"].values())
                        et = list(m["echo_t"].values())
                        ok = m["echoed"] == nrec and not p.find(r"len=\d+ BAD")
                        t = (max(et) - min(st_)) if ok else None
                        bulk.append({"devices": ndev, "fpga": fname(on), "message_KB": kb, "records": nrec, "rep": rep, "dev": i,
                                     "complete": ok, "echoed": m["echoed"], "time_ms": t * 1000 if t else None,
                                     "goodput_MBps": nrec * MAX_PAYLOAD / t / 1e6 if t else None})
            st = gw_finish(rig, gw)
            for b in bulk:
                if b["devices"] == ndev and b["fpga"] == fname(on) and "aes_fpga" not in b:
                    b.update({"aes_fpga": st["aes_fpga"], "aes_sw": st["aes_sw"]})
    R.csv("e1_records.csv", rows)
    R.csv("e1_bulk.csv", bulk)
    agg = []
    for ndev in (1, 16):
        for on in (False, True):
            for kb in (16, 64):
                bs = [b for b in bulk if b["devices"] == ndev and b["fpga"] == fname(on) and b["message_KB"] == kb]
                t = summarize([b["time_ms"] for b in bs if b["time_ms"]])
                g = summarize([b["goodput_MBps"] for b in bs if b["goodput_MBps"]])
                agg.append({"devices": ndev, "fpga": fname(on), "message_KB": kb, "complete": sum(b["complete"] for b in bs),
                            "of": len(bs), "time_p50_ms": t.get("p50"), "time_p99_ms": t.get("p99"),
                            "goodput_p50_MBps_per_device": g.get("p50")})
    R.csv("e1_bulk_summary.csv", agg)
    R.summary["e1"] = {"hops_for_payload": {str(payload_for(r)): hops(payload_for(r)) for r in SIZES}}


# ── E2 ───────────────────────────────────────────────────────────────────────
STEPS = ["identity", "kem_keygen", "kem_decap", "kdf", "cert_verify", "sign", "verify", "finished", "crypto", "other", "total"]


def e2(a, R, rig):
    reps = 20 if a.quick else (a.reps or 100)
    rows, steps = [], []
    for flav in ("small", "sodium", "fast"):
        rig.FLAVOUR, rig.SODIUM = flav, flav == "sodium"
        rig.build(1)
        for mode in ("classical", "pq"):
            env, args = fpga_cfg(R, True)
            tag = "e2_%s_%s" % (flav, mode)
            gw = rig.start("%s/%s" % (R.logs, tag), mode, extra=args, gw_env=env)
            check_baseline(gw)
            hs, dts, fails = [], [], 0
            for k in range(reps):
                d = rig.device(1, ["--count", "0", "--stay", "0"], tag="hs%03d" % k)
                d.wait(60)
                c = collect({1: d})
                d.kill()
                if c["up"]:
                    hs += c["_hs"]
                    dts += c["_dev_timing"]
                else:
                    fails += 1
                time.sleep(0.05)
            st = gw_finish(rig, gw)
            gw_wall, gw_cpu = gw_timing(st)
            s = summarize(hs)
            row = {"device_build": flav, "mode": mode, "n": len(hs), "failures": fails,
                   "device_hs_p50_ms": s.get("p50"), "device_hs_p99_ms": s.get("p99"),
                   "gw_wall_p50_ms": gw_wall.get("p50"), "gw_wall_p99_ms": gw_wall.get("p99"),
                   "gw_cpu_p50_ms": gw_cpu.get("p50"), "gw_cpu_p99_ms": gw_cpu.get("p99")}
            for j, name in enumerate(STEPS):
                v = summarize([t[j] / 1000.0 for t in dts])
                row["dev_%s_p50_ms" % name] = v.get("p50")
                steps.append({"device_build": flav, "mode": mode, "step": name, "p50_ms": v.get("p50"), "p99_ms": v.get("p99")})
            row.update({"keccak": st["keccak"], "lifetime_lock": st["lifetime_lock"]})
            rows.append(row)
            log("E2 %-6s %-9s: device hs p50 %.1f ms (device crypto %.1f, other %.1f), gateway wall %.1f cpu %.2f ms" % (
                flav, mode, s.get("p50", 0), row["dev_crypto_p50_ms"] or 0, row["dev_other_p50_ms"] or 0,
                gw_wall.get("p50", 0), gw_cpu.get("p50", 0)))
    rig.FLAVOUR, rig.SODIUM = "sodium", True
    R.csv("e2_handshake.csv", rows)
    R.csv("e2_steps.csv", steps)


# ── E3 ───────────────────────────────────────────────────────────────────────
def e3(a, R, rig):
    rig.build(16)
    reps1 = 20 if a.quick else 100
    rounds16 = 3 if a.quick else 10
    hs_rows, rec_rows = [], []
    for on in (False, True):
        for mode in ("classical", "pq"):
            env, args = fpga_cfg(R, on)
            tag = "e3_%s_%s" % (fname(on), mode)
            gw = rig.start("%s/%s" % (R.logs, tag), mode, extra=args, gw_env=env)
            check_baseline(gw)
            mon = Mon(gw.pid, "%s/%s" % (R.logs, tag), tag)
            res = {}
            for ndev, rounds in ((1, reps1), (16, rounds16)):
                hs, fails = [], 0
                for k in range(rounds):
                    fl = fleet(rig, range(1, ndev + 1), lambda i: ["--count", "0", "--stay", "0"], "h%d_%d_" % (ndev, k))
                    wait_fleet(fl, 90)
                    c = collect(fl)
                    hs += c["_hs"]
                    fails += ndev - c["up"]
                    time.sleep(0.1)
                res[ndev] = (summarize(hs), fails)
            for ndev in (1, 16):
                for P in (64, MAX_PAYLOAD):
                    t0 = now()
                    fl = fleet(rig, range(1, ndev + 1), lambda i: ["--to", server_for(i), "--size", str(P), "--count", "100",
                                                                   "--interval", "20", "--stay", "5"], "r%d_%d_" % (ndev, P))
                    wait_fleet(fl, 120)
                    c = collect(fl, P)
                    cs = mon.summary(t0, now())
                    rec_rows.append({"fpga": fname(on), "mode": mode, "devices": ndev, "payload_B": P, **pub(c), **cpu_cols(cs)})
            mon.stop(R)
            st = gw_finish(rig, gw)
            gw_wall, gw_cpu = gw_timing(st)
            for ndev in (1, 16):
                s, fails = res[ndev]
                hs_rows.append({"fpga": fname(on), "mode": mode, "devices": ndev, "n": s.get("n"), "failures": fails,
                                "hs_p50_ms": s.get("p50"), "hs_p99_ms": s.get("p99"), "hs_max_ms": s.get("max"),
                                "gw_wall_p50_ms_all": gw_wall.get("p50"), "gw_cpu_p50_ms_all": gw_cpu.get("p50"),
                                "gw_cpu_p99_ms_all": gw_cpu.get("p99"), **stats_cols(st)})
                log("E3 %-8s %-9s %2d dev: handshake p50 %.1f p99 %.1f ms (%d failed); gateway cpu p50 %.2f ms" % (
                    fname(on), mode, ndev, s.get("p50", 0), s.get("p99", 0), fails, gw_cpu.get("p50", 0)))
    R.csv("e3_handshake.csv", hs_rows)
    R.csv("e3_records.csv", rec_rows)


# ── E4 ───────────────────────────────────────────────────────────────────────
RX_RESOURCE = r"Too many open files|Resource temporarily unavailable|Cannot allocate memory|cannot create thread|pthread_create|EMFILE|ENFILE|ENOMEM"


def e4(a, R, rig, modes=("pq", "classical")):
    Ns, n = [], 128
    top = 16 if a.quick else a.e4_max
    if a.quick:
        Ns = [4, 8, 16]
    else:
        while n <= top:
            Ns.append(n)
            n *= 2
    rows, limits = [], []
    for mode in modes:
        why, last_ok = None, None
        for N in Ns:
            rig.build(N)
            avail0 = mem_avail_kb()
            env, args = fpga_cfg(R, True)
            tag = "e4_%s_%d" % (mode, N)
            gw = rig.start("%s/%s" % (R.logs, tag), mode, extra=args, gw_env=env)
            mon = Mon(gw.pid, "%s/%s" % (R.logs, tag), tag)
            t0 = now()
            fl = fleet(rig, range(1, N + 1), lambda i: ["--to", server_for(i), "--count", "10", "--interval", "500",
                                                       "--stay", "5"], "d")
            t_launched = now()
            wait_fleet(fl, 300)
            c = collect(fl, 0)
            cs = mon.summary(t0, now())
            gw_alive = gw.alive()
            mon.stop(R)
            st = gw_finish(rig, gw)
            gw_wall, gw_cpu = gw_timing(st)
            with gw.lock:
                res_err = [l for _, l in gw.lines if re.search(RX_RESOURCE, l)][:5]
            row = {"mode": mode, "devices": N, **pub(c), "launch_s": t_launched - t0, "gw_alive_at_end": gw_alive,
                   "gw_hs_wall_p50_ms": gw_wall.get("p50"), "gw_hs_wall_p99_ms": gw_wall.get("p99"),
                   "gw_hs_cpu_p50_ms": gw_cpu.get("p50"), "gw_hs_cpu_p99_ms": gw_cpu.get("p99"),
                   **cpu_cols(cs), "mem_avail_kb_before": avail0, "gw_resource_errors": " | ".join(res_err),
                   "keccak": st["keccak"], "keccak_q": st["keccak_q"], "aes_q": st["aes_q"]}
            rows.append(row)
            br = []
            if c["up_pct"] < 95:
                br.append("handshake success %.1f%% < 95%%" % c["up_pct"])
            if (c["hs_p99_ms"] or 0) > 5000:
                br.append("handshake p99 %.0f ms > 5 s" % c["hs_p99_ms"])
            if not gw_alive:
                br.append("gateway died")
            if res_err:
                br.append("gateway resource errors: %s" % res_err[0])
            if cs.get("mem_avail_kb_min", 1e9) < 150 * 1024:
                br.append("board memory nearly exhausted (MemAvailable min %d MB)" % (cs["mem_avail_kb_min"] // 1024))
            row["break"] = "; ".join(br)
            log("E4 %-9s N=%4d: %d/%d up, hs p50 %.0f p99 %.0f ms, rtt p99 %.0f ms, gw cpu avg %.0f%% peak %.0f%% cores %s, RSS %d MB, "
                "fds %d, threads %d, MemAvail min %d MB%s" % (
                    mode, N, c["up"], N, c["hs_p50_ms"] or -1, c["hs_p99_ms"] or -1, c["rtt_p99_ms"] or -1,
                    cs.get("gw_cpu_avg_pct", 0), cs.get("gw_cpu_peak_pct", 0), cpu_cols(cs).get("cores_peak_pct"),
                    cs.get("gw_rss_kb_max", 0) // 1024, cs.get("gw_fds_max", 0), cs.get("gw_threads_max", 0),
                    cs.get("mem_avail_kb_min", 0) // 1024, ("  <- BREAK: " + row["break"]) if br else ""))
            time.sleep(5)
            if br:
                why = row["break"]
                break
            last_ok = N
        limits.append({"mode": mode, "largest_ok": last_ok, "first_failing": N if why else None, "reason": why or
                       "none up to %d (ceiling --e4-max)" % Ns[-1]})
    R.csv("e4_ramp.csv", rows)
    R.csv("e4_limits.csv", limits)
    R.summary["e4_limits"] = limits
    return limits


# ── E5 ───────────────────────────────────────────────────────────────────────
def e5(a, R, rig):
    rows = []
    for ndev in ((4, 16) if a.quick else (16, 128)):
        rig.build(ndev)
        for q in ("1", "0"):
            for P in (64, MAX_PAYLOAD):
                env, args = fpga_cfg(R, True, {"PQ_HW_QUEUE": q})
                tag = "e5_%d_q%s_%d" % (ndev, q, P)
                gw = rig.start("%s/%s" % (R.logs, tag), "pq", extra=args, gw_env=env)
                check_baseline(gw)
                mon = Mon(gw.pid, "%s/%s" % (R.logs, tag), tag)
                t0 = now()
                cnt = 100 if ndev <= 16 else 40
                fl = fleet(rig, range(1, ndev + 1), lambda i: ["--to", server_for(i), "--size", str(P), "--count", str(cnt),
                                                              "--interval", "20", "--stay", "6"], "d")
                wait_fleet(fl, 240)
                c = collect(fl, P)
                cs = mon.summary(t0, now())
                mon.stop(R)
                st = gw_finish(rig, gw)
                gw_wall, gw_cpu = gw_timing(st)
                rows.append({"devices": ndev, "PQ_HW_QUEUE": q, "payload_B": P, **pub(c), "gw_hs_cpu_p50_ms": gw_cpu.get("p50"),
                             **cpu_cols(cs), **stats_cols(st)})
                log("E5 %3d dev q=%s %4d B: %d/%d echoed, %d corrupted, hs p50 %.0f p99 %.0f, rtt p50 %.1f p99 %.1f; AES q %s; Keccak q %s" % (
                    ndev, q, P, c["echoed"], c["sent"], c["corrupted"], c["hs_p50_ms"] or -1, c["hs_p99_ms"] or -1,
                    c["rtt_p50_ms"] or -1, c["rtt_p99_ms"] or -1, st["aes_q"], st["keccak_q"]))
    R.csv("e5_queue.csv", rows)


# ── E7 ───────────────────────────────────────────────────────────────────────
# AXI DMA bases per board preset (hal/board_config.h). A write to another board's address can hang the bus, so an
# unknown PQ_BOARD refuses E7 instead of guessing.
DMA_BASES = {"kr260_combined": (0xA0010000, 0xA0020000), "pynqz2": (0x40400000, 0x40410000)}
AES_DMA, KECCAK_DMA = DMA_BASES.get(os.environ.get("PQ_BOARD", ""), (None, None))


def dma_reset(base):
    """Soft-reset both channels of an AXI DMA (DMACR.Reset, bit 2) from outside the gateway: aborts a transfer in flight."""
    for off in (0x00, 0x30):
        sh("devmem 0x%08X 32 0x4" % (base + off))


def e7(a, R, rig):
    if AES_DMA is None:
        log("E7 skipped: no DMA addresses for PQ_BOARD=%r (known: %s)" % (os.environ.get("PQ_BOARD", ""), ", ".join(DMA_BASES)))
        return
    rig.build(16)
    rows = []
    # phase A: AES DMA reset twice while 16 devices stream maximum records
    env, args = fpga_cfg(R, True)
    tag = "e7_aes"
    gw = rig.start("%s/%s" % (R.logs, tag), "pq", extra=args, gw_env=env)
    check_baseline(gw)
    mon = Mon(gw.pid, "%s/%s" % (R.logs, tag), tag)
    dur = 20 if a.quick else 60
    fl = fleet(rig, range(1, 17), lambda i: ["--to", server_for(i), "--size", str(MAX_PAYLOAD), "--count", str(dur * 100),
                                             "--interval", "10", "--stay", "6"], "d")
    t0 = now()
    faults = []
    for at in ((dur * 0.3, dur * 0.65) if not a.quick else (dur * 0.5,)):
        while now() < t0 + at:
            time.sleep(0.05)
        faults.append(now())
        dma_reset(AES_DMA)
        log("E7: AES DMA reset at +%.1f s" % (faults[-1] - t0))
    wait_fleet(fl, dur + 120)
    c = collect(fl, MAX_PAYLOAD)
    mon.stop(R)
    st = gw_finish(rig, gw)
    et = sorted(t for p in fl.values() for t in device_metrics(p)["echo_t"].values())
    bins = {}
    for t in et:
        bins[int(t - t0)] = bins.get(int(t - t0), 0) + 1
    R.csv("e7_aes_throughput_per_s.csv", [{"second": s, "echoes": bins.get(s, 0)} for s in range(0, int(dur) + 8)])
    pre = sorted(bins.get(s, 0) for s in range(2, int(faults[0] - t0)))
    base = pre[len(pre) // 2] if pre else 0
    dips = []
    for f in faults:
        s0 = int(f - t0)
        k = s0
        while k < s0 + 60 and bins.get(k, 0) < 0.8 * base:
            k += 1
        dips.append(k - s0)
    with gw.lock:
        hal_lines = [l for _, l in gw.lines if re.search(r"hal|keccak|DMA|fpga|FPGA", l)][:40]
    with open(R.dir + "/e7_aes_gateway_log_excerpt.txt", "w") as f:
        f.write("\n".join(hal_lines) + "\n")
    rows.append({"phase": "AES DMA reset under 16 x %d B records" % MAX_PAYLOAD, "faults": len(faults),
                 "baseline_echo_per_s": base, "dip_s_each": "/".join(map(str, dips)), **pub(c), **stats_cols(st)})
    log("E7 AES: %d faults, dips %s s, %d/%d echoed, %d corrupted, %d sessions closed, events: %s" % (
        len(faults), dips, c["echoed"], c["sent"], c["corrupted"], c["closed"], st["fpga_events"][:4]))
    # phase B: Keccak DMA reset while 16 devices keep reconnecting (PQ handshakes)
    tag = "e7_keccak"
    gw = rig.start("%s/%s" % (R.logs, tag), "pq", extra=args, gw_env=env)
    fl = fleet(rig, range(1, 17), lambda i: ["--to", server_for(i), "--size", "64", "--count", "3", "--interval", "50",
                                             "--stay", "1", "--loop"], "k")
    t0 = now()
    dur_b = 15 if a.quick else 40
    while now() < t0 + dur_b * 0.4:
        time.sleep(0.05)
    dma_reset(KECCAK_DMA)
    tf = now()
    log("E7: Keccak DMA reset at +%.1f s" % (tf - t0))
    while now() < t0 + dur_b:
        time.sleep(0.2)
    n_hs = sum(len(p.find(r"session up")) for p in fl.values())
    fails = sum(len(p.find(r"handshake FAILED")) for p in fl.values())
    corrupt = sum(len(p.find(r"len=\d+ BAD")) for p in fl.values())
    after = sum(len(p.find(r"session up", tf + 2)) for p in fl.values())
    for p in fl.values():
        p.kill()
    st = gw_finish(rig, gw)
    with gw.lock:
        kl = [l for _, l in gw.lines if re.search(r"hal|keccak|Keccak|DMA", l)][:40]
    with open(R.dir + "/e7_keccak_gateway_log_excerpt.txt", "w") as f:
        f.write("\n".join(kl) + "\n")
    rows.append({"phase": "Keccak DMA reset during reconnecting PQ handshakes", "faults": 1, "handshakes": n_hs,
                 "hs_failed": fails, "corrupted": corrupt, "handshakes_from_2s_after_fault": after, **stats_cols(st)})
    log("E7 Keccak: %d handshakes, %d failed, %d after the fault; keccak %s; events %s" % (
        n_hs, fails, after, st["keccak"], st["fpga_events"][:4]))
    R.csv("e7_fault.csv", rows)


# ── E8 ───────────────────────────────────────────────────────────────────────
def _parse_log(path):
    """(sent{n: t}, echo{n: t}, bad, up_t list) from a device log file (Proc writes '%.3f <line>')."""
    sent, echo, bad, ups, closed = {}, {}, 0, [], 0
    rs, re_ = re.compile(r"sent to \S+: .*#(\d+)$"), re.compile(r"<- from \S+ .*echo: .*#(\d+)$")
    sess = 0
    with open(path, errors="replace") as f:
        for line in f:
            t, _, l = line.partition(" ")
            try:
                t = float(t)
            except ValueError:
                continue
            if "session up" in l:
                sess += 1
                ups.append(t)
            m = rs.search(l)
            if m:
                sent[(sess, int(m.group(1)))] = t
                continue
            m = re_.search(l)
            if m:
                echo[(sess, int(m.group(1)))] = t
                if " BAD]" in l:
                    bad += 1
            if "session closed" in l:
                closed += 1
    return sent, echo, bad, ups, closed


def _period(name, rig, R, mode, N, minutes, churn_s, rekey_s, mix=True):
    env, args = fpga_cfg(R, True)
    tag = "e8_%s" % name
    out = "%s/%s" % (R.logs, tag)
    rig.build(N)
    gw = rig.start(out, mode, extra=args, gw_env=env, console=True)
    check_baseline(gw)
    mon = Mon(gw.pid, out, tag)

    def args_for(i):
        big = mix and i % 2 == 0
        return ["--to", server_for(i), "--size", str(MAX_PAYLOAD if big else 64), "--count", HUGE,
                "--interval", "100" if big else "250", "--loop"]
    procs = {}          # i -> list of Proc (restarts)
    kills = []          # (i, t_kill)

    def start(i, gen):
        p = rig.device(i, args_for(i), tag="%s_d%03d_g%d" % (name, i, gen))
        procs.setdefault(i, []).append(p)
    for i in range(1, N + 1):
        start(i, 0)
    t0 = now()
    t_end = t0 + minutes * 60
    next_churn, next_rekey, gen, rk = t0 + churn_s, t0 + rekey_s, {}, 0
    rng = random.Random(8)
    while now() < t_end:
        time.sleep(0.5)
        if not gw.alive():
            log("E8 %s: GATEWAY DIED at +%.0f s" % (name, now() - t0))
            break
        t = now()
        if churn_s and t >= next_churn:
            i = rng.randint(1, N)
            p = procs[i][-1]
            p.signal(signal.SIGKILL if rng.random() < 0.5 else signal.SIGTERM)   # crash or orderly leave
            p.kill()
            kills.append((i, t))
            gen[i] = gen.get(i, 0) + 1
            start(i, gen[i])
            next_churn = t + churn_s
        if rekey_s and t >= next_rekey:
            i = rng.randint(1, N)
            gw.send("/rekey device-%03d" % i)
            rk += 1
            next_rekey = t + rekey_s
        # the device Procs keep every line in memory: drop them, the log files keep the record
        for lst in procs.values():
            for p in lst:
                with p.lock:
                    if len(p.lines) > 2000:
                        del p.lines[:-200]
    t_stop = now()
    for lst in procs.values():
        for p in lst:
            p.kill()
    cs_all = mon.summary(t0, t_stop)
    w = 300 if minutes >= 20 else 60
    cs_a, cs_b = mon.summary(t0 + 30, t0 + 30 + w), mon.summary(t_stop - w, t_stop)
    mon.stop(R)
    st = gw_finish(rig, gw)
    with gw.lock:
        rekeyed = sum(1 for _, l in gw.lines if "rekeyed in" in l)
        rk_fail = sum(1 for _, l in gw.lines if "rekey FAILED" in l)
        res_err = [l for _, l in gw.lines if re.search(RX_RESOURCE, l)][:5]
    # records: lost = sent more than 5 s before the device's process ended (killed or stopped) and never echoed
    sent_n = echo_n = lost = bad = closed = 0
    rtt_a, rtt_b, hs_a, hs_b = [], [], [], []
    for i, lst in procs.items():
        for p in lst:
            s, e, b, ups, cl = _parse_log(p.f.name)
            t_dead = p.lines[-1][0] if p.lines else t_stop
            end = min(t_stop, max([t for t in list(s.values()) + list(e.values())], default=t_stop))
            for k, ts in s.items():
                if ts < end - 5:
                    sent_n += 1
                    if k in e:
                        echo_n += 1
                    else:
                        lost += 1
                if k in e:
                    r = (e[k] - ts) * 1000
                    if ts < t0 + 30 + w:
                        rtt_a.append(r)
                    elif ts > t_stop - w:
                        rtt_b.append(r)
            bad += b
            closed += cl
    gwt = [(float(x[4]), float(x[5])) for x in st["timing"] if x[0] == "ok"]
    ra, rb = summarize(rtt_a), summarize(rtt_b)
    row = {"period": name, "mode": mode, "devices": N, "minutes": round((t_stop - t0) / 60, 1), "churn_every_s": churn_s,
           "rekey_every_s": rekey_s, "restarts": len(kills), "rekeys_asked": rk, "rekeyed": rekeyed, "rekey_failed": rk_fail,
           "records_counted": sent_n, "echoed": echo_n, "lost": lost, "corrupted": bad, "sessions_closed_by_gw": closed,
           "rtt_p50_start_ms": ra.get("p50"), "rtt_p99_start_ms": ra.get("p99"),
           "rtt_p50_end_ms": rb.get("p50"), "rtt_p99_end_ms": rb.get("p99"),
           "gw_hs_wall_p50_ms": summarize([x[0] for x in gwt]).get("p50"), "gw_handshakes": len(gwt),
           "gw_hs_failed": sum(1 for x in st["timing"] if x[0] != "ok"),
           "gw_rss_kb_start": cs_a.get("gw_rss_kb_start"), "gw_rss_kb_end": cs_b.get("gw_rss_kb_end"),
           "gw_rss_kb_max": cs_all.get("gw_rss_kb_max"),
           "gw_threads_start": (mon.window(t0 + 30, t0 + 60) or [{}])[0].get("gw_threads"),
           "gw_threads_end": (mon.window(t_stop - 30, t_stop) or [{}])[-1].get("gw_threads"),
           "gw_fds_start": (mon.window(t0 + 30, t0 + 60) or [{}])[0].get("gw_fds"),
           "gw_fds_end": (mon.window(t_stop - 30, t_stop) or [{}])[-1].get("gw_fds"),
           "gw_alive_at_end": st["gw_exit"] == 0, "gw_resource_errors": " | ".join(res_err),
           **cpu_cols(cs_all), **stats_cols(st)}
    # handshake start vs end, from the gateway's own timing lines (ordered)
    if len(gwt) >= 20:
        k = max(5, len(gwt) // 10)
        row.update({"gw_hs_wall_p50_start_ms": summarize([x[0] for x in gwt[:k]]).get("p50"),
                    "gw_hs_wall_p99_start_ms": summarize([x[0] for x in gwt[:k]]).get("p99"),
                    "gw_hs_wall_p50_end_ms": summarize([x[0] for x in gwt[-k:]]).get("p50"),
                    "gw_hs_wall_p99_end_ms": summarize([x[0] for x in gwt[-k:]]).get("p99")})
    with open("%s/e8_%s_fpga_events.txt" % (R.dir, name), "w") as f:
        f.write("\n".join(st["fpga_events"]) + "\n")
    log("E8 %s: %d min, %d devices, %d restarts, %d rekeys (%d failed): records %d, lost %d, corrupted %d; RTT p99 %.1f -> %.1f ms; "
        "RSS %s -> %s KB; fds %s -> %s; threads %s -> %s" % (
            name, minutes, N, len(kills), rekeyed, rk_fail, sent_n, lost, bad, ra.get("p99", -1), rb.get("p99", -1),
            row["gw_rss_kb_start"], row["gw_rss_kb_end"], row["gw_fds_start"], row["gw_fds_end"], row["gw_threads_start"],
            row["gw_threads_end"]))
    return row


def e8(a, R, rig):
    rows = []
    soak_n = 8 if a.quick else a.soak_devices
    rows.append(_period("soak", rig, R, "pq", soak_n, 2 if a.quick else a.soak_min, 10 if a.quick else 20, 15 if a.quick else 60))
    lim = R.summary.get("e4_limits") or []
    top = next((l["largest_ok"] for l in lim if l["mode"] == "pq" and l["largest_ok"]), None) or a.stress_devices
    n = max(4, int(top * 0.85))
    rows.append(_period("stress", rig, R, "pq", n, 2 if a.quick else a.stress_min, 0, 0, mix=False))
    R.csv("e8_soak_stress.csv", rows)


def run(a):
    R = Results("e2e")
    rig = Rig()
    only = [x for x in (a.only or "preflight,e2,e1,e3,e5,e7,e4,e8").split(",") if x]
    R.summary["only"] = only
    R.summary["env"] = {k: v for k, v in os.environ.items() if re.match(r"^(PQ_|AES_|KECCAK_|OPENSSL_|L2STATS)", k)}
    R.summary["commit"] = subprocess.run("git log --oneline -1", shell=True, stdout=subprocess.PIPE, text=True).stdout.strip()
    if os.environ.get("PQ_ACCEL"):
        raise SystemExit("STOP: PQ_ACCEL is set (it skips the baseline check)")
    fns = {"preflight": preflight, "e1": e1, "e2": e2, "e3": e3, "e4": e4, "e5": e5, "e7": e7, "e8": e8}
    for k in only:
        log("── %s ──" % k)
        try:
            fns[k](a, R, rig)
        finally:
            rig.stop()
        R.json("summary_partial.json", R.summary)
    R.finish()

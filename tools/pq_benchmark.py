#!/usr/bin/env python3
"""
W10 benchmark: AES-256-GCM (libsodium, wolfCrypt, OpenSSL, AXI-Lite, DMA poll, DMA IRQ), Keccak, ML-KEM-768 / ML-DSA-65.

======================================================================================================================
QUEUE MODE (--queue): the multi-session run with the bounded-wait hardware queue ON (docs/hardware/hw_queue.md). The normal benchmark forces
PQ_HW_QUEUE=0 so its rows are the raw hardware; `--queue` is the explicit opt-in. It runs only the session sweep (sections aes_grid and
keccak) with the backends hw_queue / keccak_hw_queue, which call the HAL entry points directly (no benchmark mutex in front) so the HAL
queue decides, with the thresholds of the board config (hal/board_config.h PQ_HWQ_*, written by tools/calibrate_thresholds.py). A board
whose engine is not calibrated is skipped with that reason (the queue would stay off). Rows: tier=hardware, mode=queue, plus the counters
of the timed window (hardware share, waited calls, fallbacks, below-threshold calls, average / max wait, ops/s) and the thresholds used.
    sudo python3 tools/pq_benchmark.py --board kr260 --queue --bitstream path/to/the_loaded.bit
PC dry run (AES only, stand-in engine, made-up thresholds, not a result):  python3 tools/pq_benchmark.py --board pc --queue --quick

HOW TO RUN IT (written for B, who runs the full matrix on the KR260 on Sunday)
======================================================================================================================
What it needs (on the board you measure, or on the PC for a dry run):
  - python3 (3.8+), gcc, OpenSSL headers + libcrypto (libssl-dev), pthreads.
  - libsodium and liboqs built: this repo's extern/libsodium + extern/liboqs (the same ones `bash tools/run_all_checks.sh`
    uses), OR the board prefixes made by tools/build_deps_armv7.sh ($PQ_DEPS, default ~/pq-deps/armv7, with
    {libsodium,liboqs,wolfssl}/{include,lib}). Override with SODIUM_DIR / OQS_DIR / WOLFSSL_DIR (a dir that has include/ and
    lib/ or, for the repo layout, the extern path). wolfSSL and liboqs are optional: missing -> those rows are skipped.
  - The `openssl` command line tool (for the `openssl speed` anchor).
  - For hardware rows: root, /dev/mem, the bitstream already loaded, /dev/udmabuf*. The tool builds itself on first run
    (build/pqbench/pqbench), no make needed. It never imports or starts PYNQ and never loads a bitstream.

KR260 (B, Sunday). Load the bitstream first with the usual script (scripts/fpga_swap.sh writes the state file the HALs
read: /run/pq_fpga_personality). Then, from the repo root, ONE command per bitstream (it sets PQ_BOARD=kr260 itself):
    sudo python3 tools/pq_benchmark.py --board kr260 --bitstream path/to/the_loaded.bit
  AES bitstream loaded  -> AXI-Lite and DMA poll rows are filled in, Keccak rows are skipped (state file says "aes").
  Keccak bitstream      -> the other way round.   Combined bitstream -> both: use --board kr260_combined (preset with the
  KR260 combined addresses: AES 0xA0000000/0xA0010000, Keccak DMA 0xA0020000, Keccak core 0xA0030000). --keccak-dma-base /
  --keccak-ip-base still override the Keccak addresses of any preset (e.g. single-design kr260).
  Now that the W7 interrupt path is in the HAL, the DMA IRQ rows fill in with the SAME command once a .dtbo with the UIO node exists (no code change; see
  `--list-backends` for what is detected). Use --out DIR to keep two bitstreams' results apart (default
  docs/hw_runs/<date>_kr260; an existing folder gets a _2, _3 ... suffix). sudo makes the output files root-owned:
  `sudo chown -R $USER docs/hw_runs` afterwards.

PYNQ-Z2. The overlay is B's COMBINED bitstream (AES core 0x43C00000, Keccak core 0x43C10000; the old AES-only
aes_gcm_pynq_wrapper.bit is retired). It is loaded ONLY with tools/load_overlay.py, which reads fclk0 AND fclk1 back in the
same process and refuses a wrong clock. Save that output (<combined .bit from B> / <combined .dtbo from B> = B's file names):
    sudo XILINX_XRT=/usr /usr/local/share/pynq-venv/bin/python3 tools/load_overlay.py --board pynqz2 --bit <combined .bit from B> --dtbo <combined .dtbo from B> | tee ~/results/overlay.log
    sudo python3 tools/pq_benchmark.py --board pynqz2 --overlay-log ~/results/overlay.log --bitstream <combined .bit from B>
  (or --fclk0-mhz 100.0 --fclk1-mhz 58.823529; both are recorded in metadata.json). Nothing may start PYNQ after the overlay is loaded; this tool does not, and fclk0/fclk1 are taken ONLY
  from that log / options ("not provided" otherwise). PQ_BOARD=pynqz2 is set for every child by the tool (sudo would drop
  it if you set it yourself; you do not need to).

PC dry run (no hardware, /dev/mem never opened, results are NOT results):
    python3 tools/pq_benchmark.py --board pc --quick          # ~1 minute, folder docs/hw_runs/<date>_pc_dryrun
  --board is required (no default, so PQ_BOARD cannot be forgotten). --list-backends prints every backend as available or
  skipped with the reason and runs nothing. --only aes_grid,openssl_speed,aes_sweeps,keccak,pq runs some sections.
  --validate DIR checks an existing run folder (CSV schema, no empty values, median within min/max, metadata complete).

What gets skipped, and why (decided by real checks at run time, nothing is hardcoded per board):
  libsodium AES     crypto_aead_aes256gcm_is_available()==0  (PYNQ-Z2 Cortex-A9: no AES instructions)
  openssl_scalar    not an ARM CPU (it runs OPENSSL_armcap=0, ARM only)
  AXI-Lite / DMA    board=pc, host not an ARM board, state file names another design, or hal_aes_gcm_hw_probe() fails
  DMA IRQ           board=pc (the interrupt path is tested against a fake UIO device in ctest instead), or no UIO device with the
                    board's aes_uio name in /sys/class/uio (no .dtbo; AES_GCM_UIO overrides the name)
  Keccak hardware   state file says another design / Keccak self-test fails; on the PYNQ-Z2 also "no Keccak addresses"
                    (the pynqz2 / kr260_combined presets have them; a preset with none needs --keccak-dma-base/--keccak-ip-base)
  hardware-on KEM/DSA  needs the Keccak hardware above (liboqs SHA-3 callbacks -> Keccak HAL)
A skip never fails the run; exit code is 0 unless the tool itself breaks. skipped.csv lists every skip with its reason.

Output (docs/hw_runs/<date>_<board>/): raw.csv (one row per repeat), summary.csv (median/min/max/n per cell, speedup vs the
baseline), skipped.csv, baseline_check.csv, metadata.json, README.md, run.log (HAL/stderr output).
Expected run time of the default full matrix (5 repeats x 0.3 s windows, everything is time-boxed): measured on the PC with 3
AES backends 7.3 minutes (`--board pc`, full default). The KR260 has up to 7 AES backends + 4 Keccak backends + the ARM-only
scalar and `openssl speed` variants: plan on 15-20 minutes per bitstream (estimate, not measured). --quick: about 5 seconds on
the PC. Hardware cells at 32 sessions / 64 KiB are serialised, so they take longer than the window (every session does at least
one call).
Session counts: the AES grid runs sessions {1, 2, 4, 8, 16, 32} by default (--sessions 1,4,16 overrides: positive integers up to 64,
sorted and de-duplicated, anything else is refused; --quick keeps its 1 and 4). One session = one thread with its own key, IV seed and
counter; all sessions share the one AES engine (hardware calls queue on a mutex, they do not spin). The `openssl speed` anchor stays at
1 and 2 sessions (-multi N starts N processes); other session counts compare with the in-harness OpenSSL row. Time of the AES grid =
backends x sizes x sessions x repeats x (window 0.3 s + ~0.05 s setup): on the PYNQ-Z2 (6 AES backends, 7 sizes, 5 repeats) about
441 s with six session counts against 147 s with {1, 2}, i.e. the extra session counts add ~5 minutes to the 15-20 minutes of a full
board run (a 32-session AXI-Lite cell at 64 KiB needs 32 x 16 ms = 0.5 s per repeat because every session makes at least one call:
+1 s per cell, negligible). Cost drivers: --repeats (5), --seconds (0.3), the number of sizes and of session counts.

How one measurement works: see tools/pqbench/pqbench.c (header comment) and the README.md written into every run folder.
"""
import argparse, resource, csv, datetime, glob, hashlib, json, os, platform, re, shutil, statistics, subprocess, sys, time

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
BUILD_DIR = os.path.join(REPO, "build", "pqbench")
BIN = os.path.join(BUILD_DIR, "pqbench")
BIN_ACCEL = os.path.join(BUILD_DIR, "pqbench_accel")      # same harness linked with the DEFAULT liboqs: the secondary liboqs_sw_accel rows
TOOL_VERSION = "1"
SECTIONS = ["aes_grid", "openssl_speed", "aes_sweeps", "keccak", "pq"]
FULL_SIZES = [16, 64, 256, 1024, 4096, 16384, 65536]
FULL_SESSIONS = [1, 2, 4, 8, 16, 32]      # the plan's matrix; default of a full run
MAX_SESSIONS = 64                           # sanity bound: one thread per session (the boards have 2 cores)


def parse_sessions(text):
    """--sessions 1,4,16 -> [1, 4, 16]. Positive integers only, at most MAX_SESSIONS; the list is sorted and de-duplicated."""
    out = set()
    for tok in text.split(","):
        tok = tok.strip()
        if not re.fullmatch(r"[0-9]+", tok):
            raise ValueError("%r is not a positive integer" % tok)
        v = int(tok)
        if v < 1 or v > MAX_SESSIONS:
            raise ValueError("%d is outside 1..%d" % (v, MAX_SESSIONS))
        out.add(v)
    return sorted(out)
AES_BACKENDS = ["libsodium", "wolfcrypt", "openssl", "openssl_accel", "openssl_scalar", "axi_lite", "dma_poll", "dma_irq"]
QUEUE_AES, QUEUE_KECCAK = "hw_queue", "keccak_hw_queue"      # --queue only: HAL entry points with the bounded-wait queue ON
QUEUE_SECTIONS = ["aes_grid", "keccak"]
# ---- software baseline (docs/hardware/SW_BASELINE.md): the results LEAD with the UNACCELERATED software rows (no dedicated CPU AES/PMULL/SHA
# instructions, NEON on); accelerated software rows are secondary. `tier` says which a row is.
AES_ENV = {"openssl_accel": {"PQ_ACCEL": "1"}, "openssl_scalar": {"OPENSSL_armcap": "0", "PQ_ACCEL": "1"}}   # everything else runs in baseline mode
BASELINE_SPEED_ENV = {"OPENSSL_armcap": "0x1"}      # `openssl speed` anchor of the baseline row (ARM); on x86 the PC mask of hal/sw_baseline.c
X86_BASELINE_ENV = {"OPENSSL_ia32cap": "~0x200000200000000:~0x60020000000:~0x100000000"}
TIERS = {"openssl": "baseline", "keccak_sw": "baseline", "openssl_speed": "baseline", "liboqs_sw": "baseline",
         "libsodium": "accelerated", "openssl_accel": "accelerated", "openssl_speed_accel": "accelerated", "liboqs_sw_accel": "accelerated",
         "axi_lite": "hardware", "dma_poll": "hardware", "dma_irq": "hardware", "keccak_hw": "hardware", "keccak_hw_async": "hardware",
         "liboqs_keccak_hw": "hardware", "hw_queue": "hardware", "keccak_hw_queue": "hardware"}                  # anything else (wolfcrypt, openssl_scalar, keccak_openssl, ...) = "other"
SWEEP_VARIANTS = "enc:0:a,dec:0:a,enc:16:a,enc:64:a,enc:0:u"      # dir:aad_bytes:alignment (a = 64-byte aligned, u = +1 byte)
RAW_COLS = ["board", "section", "op", "tier", "backend", "backend_detail", "algorithm", "direction", "size_bytes", "aad_bytes", "sessions",
            "alignment", "window_s", "repeat", "repeats", "value", "unit", "lat_p50_us", "lat_p99_us", "cpu_fraction", "ops",
            "wall_s", "check", "sw_backend", "note", "dry_run"]
C_COLS = ["op", "backend", "backend_detail", "algorithm", "direction", "size_bytes", "aad_bytes", "sessions", "alignment", "window_s",
          "repeat", "value", "unit", "lat_p50_us", "lat_p99_us", "cpu_fraction", "ops", "wall_s", "check", "sw_backend", "note"]
SUMMARY_COLS = ["board", "section", "op", "tier", "backend", "backend_detail", "algorithm", "direction", "size_bytes", "aad_bytes", "sessions",
                "alignment", "window_s", "unit", "median", "min", "max", "n", "lat_p50_us", "lat_p99_us", "cpu_fraction",
                "baseline_source", "baseline_value", "speedup_vs_baseline", "sw_backend", "dry_run"]
# --queue runs add these columns (after the normal ones) to raw.csv / summary.csv; the default schema is unchanged.
Q_COLS = ["mode", "hw_share", "hw_calls", "waited_calls", "fallbacks", "below_threshold_calls", "avg_wait_us", "max_wait_us", "ops_per_s",
          "thr_min_bytes", "thr_hw_fixed_ns", "thr_hw_ns_per_kib", "thr_sw_fixed_ns", "thr_sw_ns_per_kib", "thr_max_wait_us"]
Q_MAX = ("max_wait_us",)                                    # summarised as the maximum over the repeats, everything else as the median
Q_CONST = ("mode", "thr_min_bytes", "thr_hw_fixed_ns", "thr_hw_ns_per_kib", "thr_sw_fixed_ns", "thr_sw_ns_per_kib", "thr_max_wait_us")
SKIP_COLS = ["section", "op", "backend", "algorithm", "size_bytes", "sessions", "reason"]
BASE_COLS = ["variant", "size_bytes", "sessions", "harness_openssl_MBps", "openssl_speed_MBps", "gap_pct", "tolerance_pct",
             "baseline_used", "baseline_MBps"]
META_KEYS = ["tool_version", "dry_run", "board", "date", "git_commit", "git_dirty", "bitstream_sha256", "uname_r", "cpu_model",
             "library_versions", "compiler", "baseline", "repeats", "window_s", "env", "commands", "fclk0", "hal_sw_aes_backend",
             "hw_lock_note", "backends", "baseline_tolerance_pct", "sections", "elapsed_s", "measurement_notes"]


def say(*a):
    print(*a, flush=True)


# ---------------------------------------------------------------------------------------------------------- build
def find_deps():
    home = os.path.expanduser("~")
    pq = os.environ.get("PQ_DEPS", os.path.join(home, "pq-deps", "armv7"))

    def pick(env, cands, probe):
        e = os.environ.get(env)
        if e:
            cands = [e] + list(cands)
        for c in cands:
            r = probe(c)
            if r:
                return r
        return None

    def sodium(d):
        for inc, lib in ((d + "/include", d + "/lib/libsodium.a"), (d + "/src/libsodium/include", d + "/src/libsodium/.libs/libsodium.a"),
                         (d + "/include", d + "/.libs/libsodium.a")):
            if os.path.exists(lib) and os.path.exists(inc + "/sodium.h"):
                return inc, lib
    def wolf(d):
        for inc, lib in ((d + "/include", d + "/lib/libwolfssl.a"), (d + "/install/include", d + "/install/lib/libwolfssl.a")):
            if os.path.exists(lib) and os.path.exists(inc + "/wolfssl/wolfcrypt/aes.h"):
                return inc, lib
    def oqs(d):
        for inc, lib in ((d + "/include", d + "/lib/liboqs.a"), (d + "/build/include", d + "/build/lib/liboqs.a")):
            if os.path.exists(lib) and os.path.exists(inc + "/oqs/oqs.h"):
                return inc, lib
    return (pick("SODIUM_DIR", [REPO + "/extern/libsodium", pq + "/libsodium"], sodium),
            pick("WOLFSSL_DIR", [REPO + "/extern/wolfssl", pq + "/wolfssl"], wolf),
            pick("OQS_DIR", [REPO + "/extern/liboqs", pq + "/liboqs"], oqs))


def baseline_deps():
    """The unaccelerated OpenSSL / liboqs prefixes of tools/build_openssl.sh and tools/build_liboqs.sh:
    $PQ_DEPS/<arch>/{openssl,liboqs} (PQ_DEPS default ~/pq-deps; PQ_ARCH overrides the arch dir; OPENSSL_BASELINE_DIR / OQS_BASELINE_DIR override)."""
    arch = os.environ.get("PQ_ARCH") or {"arm64": "aarch64", "armv7l": "armv7"}.get(platform.machine(), platform.machine())
    root = os.path.join(os.environ.get("PQ_DEPS", os.path.expanduser("~/pq-deps")), arch)
    ossl = os.environ.get("OPENSSL_BASELINE_DIR", root + "/openssl")
    oqs = os.environ.get("OQS_BASELINE_DIR", root + "/liboqs")
    return (ossl if os.path.exists(ossl + "/lib/libcrypto.a") and os.path.exists(ossl + "/include/openssl/evp.h") else None,
            oqs if os.path.exists(oqs + "/lib/liboqs.a") and os.path.exists(oqs + "/include/oqs/oqs.h") else None)


def build(force=False):
    srcs = [REPO + "/tools/pqbench/pqbench.c"] + sorted(glob.glob(REPO + "/hal/*.[ch]") + glob.glob(REPO + "/hal/keccak/*.[ch]"))
    if (not force and os.path.exists(BIN) and not os.environ.get("PQBENCH_REBUILD")
            and os.path.getmtime(BIN) >= max(os.path.getmtime(s) for s in srcs)):
        return
    b_ossl, b_oqs = baseline_deps()
    sod, wolfd, oqsd = find_deps()
    if not sod:
        sys.exit("pq_benchmark: libsodium not found (build extern/libsodium, or set SODIUM_DIR / PQ_DEPS)")
    os.makedirs(BUILD_DIR, exist_ok=True)
    cmd = ["gcc", "-O2", "-Wall", "-D_FILE_OFFSET_BITS=64", "-DHAL_SW_AES_OPENSSL", "-I" + REPO + "/hal", "-I" + REPO + "/hal/keccak", "-I" + sod[0]]
    c_files = [REPO + "/tools/pqbench/pqbench.c"] + [REPO + "/hal/" + f for f in
              ("hal.c", "aes_gcm_sw.c", "aes_gcm_sw_openssl.c", "aes_gcm_hw.c", "aes_gcm_dma.c")] + \
              [REPO + "/hal/keccak/" + f for f in ("hal_keccak.c", "keccak_hw.c", "keccak_sw.c")]
    libs = []
    cmd_accel, libs_accel, oqsd_accel = None, None, oqsd         # the secondary binary: default liboqs, system OpenSSL
    if b_ossl:                                                   # baseline OpenSSL: static (its capability word can then be verified)
        cmd += ["-I" + b_ossl + "/include", "-DPQ_BASELINE_STRICT=1"]
    if b_oqs:                                                    # baseline liboqs (NEON on, ARM AES/SHA2/SHA3 off); default one -> BIN_ACCEL
        oqsd = (b_oqs + "/include", b_oqs + "/lib/liboqs.a")
    if wolfd:
        cmd += ["-DHAVE_WOLFSSL", "-I" + wolfd[0]]; libs.append(wolfd[1])
    if oqsd:
        cmd += ["-DHAVE_OQS", "-I" + oqsd[0]]
        if os.path.exists(oqsd[0] + "/oqs/sha3_ops.h"):
            cmd += ["-DHAVE_OQS_SHA3_CB"]; c_files.append(REPO + "/hal/keccak/oqs_sha3_hw.c")
        libs.append(oqsd[1])
    cmd_accel = list(cmd) if (b_oqs and oqsd_accel) else None
    if cmd_accel:                                                # same flags, the default liboqs headers/library, default OpenSSL
        cmd_accel = [c for c in cmd_accel if not c.startswith("-I" + b_oqs) and c != "-DPQ_BASELINE_STRICT=1" and not (b_ossl and c == "-I" + b_ossl + "/include")]
        cmd_accel += ["-I" + oqsd_accel[0]]
        libs_accel = [l for l in libs if l != oqsd[1]] + [oqsd_accel[1]]
    cmd += c_files + libs + [sod[1]] + ([b_ossl + "/lib/libcrypto.a", "-ldl"] if b_ossl else ["-lcrypto"]) + ["-lpthread", "-lm", "-o", BIN]
    say("[build] " + " ".join(os.path.relpath(c, REPO) if c.startswith(REPO) else c for c in cmd[:3]) + " ... -> build/pqbench/pqbench"
        + ("" if wolfd else "  (wolfSSL not found: wolfCrypt rows will be skipped)") + ("" if oqsd else "  (liboqs not found: KEM/DSA rows skipped)"))
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(r.stderr)
        sys.exit("pq_benchmark: building tools/pqbench/pqbench.c failed (is OpenSSL dev installed? libssl-dev)")
    if not b_ossl or not b_oqs:
        say("[build] WARNING: unaccelerated deps missing (%s): run tools/build_openssl.sh / tools/build_liboqs.sh. The AES rows are still masked "
            "(hal/sw_baseline.c) but are NOT verified; liboqs rows are labelled accelerated." % ", ".join(n for n, v in (("openssl", b_ossl), ("liboqs", b_oqs)) if not v))
    if cmd_accel:
        ca = cmd_accel + c_files + libs_accel + [sod[1], "-lcrypto", "-lpthread", "-lm", "-o", BIN_ACCEL]
        r = subprocess.run(ca, capture_output=True, text=True)
        if r.returncode != 0:
            sys.stderr.write(r.stderr)
            say("[build] WARNING: the secondary (default liboqs) binary did not build: liboqs_sw_accel rows will be skipped")
    elif os.path.exists(BIN_ACCEL):
        os.remove(BIN_ACCEL)


# ---------------------------------------------------------------------------------------------------------- children
BOARDS = ["pc", "kr260", "kr260_combined", "pynqz2"]      # the PQ_BOARD presets of hal/board_config.h, plus pc (dry run)


class Ctx:
    pass


def child_env(ctx, extra=None):
    env = dict(os.environ)
    env.pop("OPENSSL_armcap", None)                       # normal rows must really be normal ...
    env.pop("OPENSSL_ia32cap", None)
    env.pop("PQ_ACCEL", None)                             # ... = the unaccelerated baseline (hal/sw_baseline.c masks and verifies it); only AES_ENV rows lift it
    if ctx.board == "pc":
        env.pop("PQ_BOARD", None)
    else:
        env["PQ_BOARD"] = ctx.board
    for k, v in (("KECCAK_DMA_BASE", ctx.args.keccak_dma_base), ("KECCAK_IP_BASE", ctx.args.keccak_ip_base)):
        if v:
            env[k] = v
    if ctx.queue:
        env.pop("PQ_HW_QUEUE", None)                      # the queue run must not inherit a PQ_HW_QUEUE=0 from the shell
    if extra:
        env.update(extra)
    return env


def run_child(ctx, args, extra_env=None, timeout=7200, binary=None):
    cmd = [binary or BIN] + args
    ctx.commands.append("".join("%s=%s " % kv for kv in (extra_env or {}).items()) + " ".join(
        ["PQ_BOARD=" + ctx.board if ctx.board != "pc" else ""] + [os.path.relpath(binary or BIN, REPO)] + args).strip())
    ctx.log.write("\n$ " + ctx.commands[-1] + "\n"); ctx.log.flush()
    try:
        p = subprocess.run(cmd, env=child_env(ctx, extra_env), stdout=subprocess.PIPE, stderr=ctx.log, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return [], [], -999, ""
    rows, skips = [], []
    for line in p.stdout.splitlines():
        if line.startswith("ROW,"):
            f = line.split(",")[1:]
            if len(f) == len(C_COLS) + (len(Q_COLS) if ctx.queue else 0):
                rows.append(dict(zip(C_COLS + (Q_COLS if ctx.queue else []), f)))
        elif line.startswith("SKIP,"):
            f = line.split(",", 6)[1:]
            if len(f) == 6:
                skips.append(dict(zip(["op", "backend", "algorithm", "size_bytes", "sessions", "reason"], f)))
    return rows, skips, p.returncode, p.stdout


def list_backends(ctx):
    p = subprocess.run([BIN, "list", "--board", ctx.board] + (["--queue"] if ctx.queue else []), env=child_env(ctx), capture_output=True, text=True, timeout=600)
    ctx.commands.append(("PQ_BOARD=%s " % ctx.board if ctx.board != "pc" else "") + os.path.relpath(BIN, REPO) + " list --board " + ctx.board + (" --queue" if ctx.queue else ""))
    if p.returncode != 0:
        sys.exit("pq_benchmark: `pqbench list` failed:\n" + p.stderr)
    ctx.log.write("\n$ " + ctx.commands[-1] + "\n" + p.stderr); ctx.log.flush()
    info, back = {}, {}
    for line in p.stdout.splitlines():
        f = line.split(",", 5)
        if f[0] == "INFO":
            info[f[1]] = f[2]
        elif f[0] == "BACKEND" and len(f) == 6:
            back[(f[1], f[2])] = {"available": f[3] == "1", "reason": f[4], "detail": f[5]}
    return info, back


def speed_support():
    exe = shutil.which("openssl")
    if not exe:
        return False, "no openssl command line tool in PATH", ""
    try:
        h = subprocess.run([exe, "speed", "-help"], capture_output=True, text=True)
        ver = subprocess.run([exe, "version"], capture_output=True, text=True).stdout.strip()
    except OSError as e:
        return False, str(e), ""
    t = h.stdout + h.stderr
    for opt in ("-bytes", "-seconds", "-multi", "-evp"):
        if opt not in t:
            return False, "installed openssl (%s) does not accept `speed %s`" % (ver, opt), ver
    return True, "", ver


def arm_cpu():
    return platform.machine().lower().startswith(("arm", "aarch64"))


# ---------------------------------------------------------------------------------------------------------- sections
def add_rows(ctx, section, rows):
    for r in rows:
        r["note"] = r.get("note") or "none"
        r.update(board=ctx.board, section=section, repeats=ctx.repeats, dry_run="yes" if ctx.dry else "no")
        ctx.raw.append(r)


def add_skip(ctx, section, op, backend, algorithm, size, sessions, reason):
    key = (section, op, backend, algorithm, str(size), str(sessions), reason)
    if key not in ctx.skip_seen:
        ctx.skip_seen.add(key)
        ctx.skips.append(dict(zip(SKIP_COLS, key)))


def run_backend(ctx, section, op, backend, args, extra_env=None, label=None, binary=None):
    t0 = time.time()
    rows, skips, rc, _ = run_child(ctx, args, extra_env, binary=binary)
    add_rows(ctx, section, rows)
    for s in skips:
        add_skip(ctx, section, s["op"], s["backend"], s["algorithm"], s["size_bytes"] if s["size_bytes"] != "-1" else "all",
                 s["sessions"] if s["sessions"] != "0" else "all", s["reason"])
    if rc != 0:
        why = "benchmark process died (exit %s%s); the cells it had not finished are missing" % (rc, ", timeout" if rc == -999 else "")
        add_skip(ctx, section, op, backend, "", "all", "all", why)
        say("   WARNING: %s %s: %s" % (op, backend, why))
    say("   %-16s %3d rows, %d skipped cells, %.0f s" % (label or backend, len(rows), len(skips), time.time() - t0))


def avail(ctx, op, name):
    return ctx.back.get((op, name), {"available": False, "reason": "backend not known to pqbench", "detail": ""})


def section_aes(ctx, section, sizes, sessions, variants):
    say("== %s: AES-256-GCM, sizes %s, sessions %s, variants %s%s" % (section, sizes, sessions, variants, ", QUEUE ON" if ctx.queue else ""))
    for b in ([QUEUE_AES] if ctx.queue else AES_BACKENDS):
        a = avail(ctx, "aes", b)
        if not a["available"]:
            add_skip(ctx, section, "aes", b, "AES-256-GCM", "all", "all", a["reason"])
            say("   %-16s skipped: %s" % (b, a["reason"]))
            continue
        args = ["run", "--board", ctx.board, "--op", "aes", "--backend", b, "--sizes", ",".join(map(str, sizes)), "--sessions",
                ",".join(map(str, sessions)), "--variants", variants, "--seconds", str(ctx.seconds), "--repeats", str(ctx.repeats)]
        if ctx.queue:
            args.append("--queue")
        if b == "dma_irq" and getattr(ctx.args, "poll_mode", None):
            for mode in ctx.args.poll_mode:                  # --poll-mode: one pass per poll-window strategy, rows named dma_irq:<mode>
                n0 = len(ctx.raw)
                run_backend(ctx, section, "aes", b, args, {"PQ_POLL_MODE": mode}, label="dma_irq:" + mode)
                for r in ctx.raw[n0:]:
                    r["backend"] = "dma_irq:" + mode
            continue
        run_backend(ctx, section, "aes", b, args, AES_ENV.get(b))


def parse_speed(out):
    v = None
    for line in out.splitlines():
        m = re.match(r"^\+F:\d+:[^:]+:([0-9.eE+]+)$", line.strip())     # last "+F:" line (the total in -multi mode)
        if m:
            v = float(m.group(1))
    return v


def section_speed(ctx, sizes):
    say("== openssl_speed: `openssl speed -seconds 1 -bytes N -evp aes-256-gcm`, 1 process and -multi 2")
    ok, why, ver = speed_support()
    ctx.speed_version = ver
    variants = [("openssl_speed", False), ("openssl_speed_accel", "accel")] + ([("openssl_speed_scalar", True)] if arm_cpu() else [])
    if not arm_cpu():
        add_skip(ctx, "openssl_speed", "aes", "openssl_speed_scalar", "AES-256-GCM", "all", "all", "not an ARM CPU (%s): OPENSSL_armcap only applies to ARM" % platform.machine())
    if not ok:
        for name, _ in variants:
            add_skip(ctx, "openssl_speed", "aes", name, "AES-256-GCM", "all", "all", why)
        say("   skipped: " + why)
        return
    for name, scalar in variants:
        n0 = len(ctx.raw)
        for size in sizes:
            for sess in (1, 2):                          # the anchor stays at 1 and 2 (-multi N = N processes); other counts use the in-harness OpenSSL row
                for rep in range(1, ctx.repeats + 1):
                    cmd = ["openssl", "speed", "-mr", "-seconds", "1", "-bytes", str(size), "-evp", "aes-256-gcm"] + (["-multi", "2"] if sess == 2 else [])
                    env = dict(os.environ)
                    env.pop("OPENSSL_armcap", None); env.pop("OPENSSL_ia32cap", None)
                    if scalar == "accel":
                        pass                                        # default CPU detection: secondary, ACCELERATED row
                    elif scalar:
                        env["OPENSSL_armcap"] = "0"
                    else:                                           # the baseline anchor: same mask as the harness row (NEON only / x86 PC mask)
                        env.update(BASELINE_SPEED_ENV if arm_cpu() else X86_BASELINE_ENV)
                    ctx.commands.append(("OPENSSL_armcap=0 " if scalar is True else "") + ("OPENSSL_armcap=0x1 " if scalar is False and arm_cpu() else "") + ("OPENSSL_ia32cap=%s " % X86_BASELINE_ENV["OPENSSL_ia32cap"] if scalar is False and not arm_cpu() else "") + " ".join(cmd) + (" (x%d repeats)" % ctx.repeats if rep == 1 else ""))
                    if rep > 1:
                        ctx.commands.pop()
                    ru0, w0 = resource.getrusage(resource.RUSAGE_CHILDREN), time.monotonic()
                    p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=300)
                    ru1, w1 = resource.getrusage(resource.RUSAGE_CHILDREN), time.monotonic()
                    cpu_frac = ((ru1.ru_utime - ru0.ru_utime) + (ru1.ru_stime - ru0.ru_stime)) / max(w1 - w0, 1e-9)   # children's CPU / wall (-multi 2: up to 2)
                    v = parse_speed(p.stdout)
                    if p.returncode != 0 or v is None:
                        add_skip(ctx, "openssl_speed", "aes", name, "AES-256-GCM", size, sess, "openssl speed failed or output not parsed (rc=%s)" % p.returncode)
                        break
                    ctx.raw.append(dict(board=ctx.board, section="openssl_speed", op="aes", backend=name,
                                        backend_detail=ver + (" OPENSSL_armcap=0" if scalar is True else " (default CPU detection: ACCELERATED, secondary)" if scalar == "accel" else " (baseline mask)") + (" -multi 2" if sess == 2 else ""),
                                        algorithm="AES-256-GCM", direction="enc", size_bytes=size, aad_bytes=0, sessions=sess,
                                        alignment="n/a", window_s=1.0, repeat=rep, repeats=ctx.repeats, value="%.6g" % (v / 1e6), unit="MB/s",
                                        lat_p50_us="n/a", lat_p99_us="n/a", cpu_fraction="%.3f" % cpu_frac, ops="n/a", wall_s=1.0,
                                        check="n/a (external tool)", sw_backend=ctx.info.get("hal_sw_aes_backend", "?"), note="openssl speed -mr",
                                        dry_run="yes" if ctx.dry else "no"))
                    ctx.raw[-1] = {k: str(v) for k, v in ctx.raw[-1].items()}
        say("   %-22s %d rows" % (name, len(ctx.raw) - n0))


def section_keccak(ctx, sizes, sessions):
    say("== keccak: SHA3-256 and SHAKE128 raw hashes (32-byte output), sizes %s, sessions %s" % (sizes, sessions))
    for b in ((QUEUE_KECCAK,) if ctx.queue else ("keccak_sw", "keccak_openssl", "keccak_hw", "keccak_hw_async")):
        a = avail(ctx, "keccak", b)
        if not a["available"]:
            add_skip(ctx, "keccak", "keccak", b, "SHA3-256+SHAKE128", "all", "all", a["reason"])
            say("   %-16s skipped: %s" % (b, a["reason"]))
            continue
        run_backend(ctx, "keccak", "keccak", b, ["run", "--board", ctx.board, "--op", "keccak", "--backend", b, "--sizes", ",".join(map(str, sizes)),
                    "--sessions", ",".join(map(str, sessions)), "--seconds", str(ctx.seconds), "--repeats", str(ctx.repeats)] + (["--queue"] if ctx.queue else []))


def section_pq(ctx):
    say("== pq: ML-KEM-768 (keygen/encaps/decaps) and ML-DSA-65 (keygen/sign/verify), liboqs %s" % ctx.info.get("liboqs", "?"))
    for op in ("kem", "sig"):
        for b in ("liboqs_sw", "liboqs_keccak_hw"):
            a = avail(ctx, op, b)
            alg = "ML-KEM-768" if op == "kem" else "ML-DSA-65"
            if not a["available"]:
                add_skip(ctx, "pq", op, b, alg, "all", "all", a["reason"])
                say("   %-4s %-18s skipped: %s" % (op, b, a["reason"]))
                continue
            run_backend(ctx, "pq", op, b, ["run", "--board", ctx.board, "--op", op, "--backend", b, "--seconds", str(ctx.seconds),
                        "--repeats", str(ctx.repeats)], label=op + " " + b)
        alg = "ML-KEM-768" if op == "kem" else "ML-DSA-65"
        if os.path.exists(BIN_ACCEL):                       # secondary: the default (accelerated) liboqs, OpenSSL default CPU detection
            run_backend(ctx, "pq", op, "liboqs_sw_accel", ["run", "--board", ctx.board, "--op", op, "--backend", "liboqs_sw_accel",
                        "--seconds", str(ctx.seconds), "--repeats", str(ctx.repeats)], {"PQ_ACCEL": "1"}, label=op + " liboqs_sw_accel", binary=BIN_ACCEL)
        else:
            add_skip(ctx, "pq", op, "liboqs_sw_accel", alg, "all", "all", "no second binary: the default liboqs was not found or the baseline liboqs is missing (then liboqs_sw is already the default build)")


# ---------------------------------------------------------------------------------------------------------- aggregation
def baseline_meta(ctx):
    """Capabilities / build info of the baseline process and of the secondary (accelerated) liboqs binary, for metadata.json."""
    b_ossl, b_oqs = baseline_deps()
    m = {"rule": "software baseline = NO dedicated CPU AES/PMULL/SHA-1/SHA-256 instructions (NEON on): OpenSSL runs with OPENSSL_armcap=0x1 "
                 "(x86 PC: OPENSSL_ia32cap mask), set and verified at process start by hal/sw_baseline.c; liboqs from tools/build_liboqs.sh. "
                 "tier=accelerated rows are secondary.",
         "process": ctx.info.get("baseline", "?"), "openssl_prefix": b_ossl or "not found (system OpenSSL; mask set, capability word NOT verified)",
         "liboqs_prefix": b_oqs or "not found (default liboqs: liboqs_sw is labelled accelerated)",
         "liboqs_build": ctx.info.get("liboqs_build", "?"), "liboqs_is_baseline_build": ctx.info.get("liboqs_baseline", "?"),
         "libsodium": "ACCELERATED row only (uses CPU AES where present); not part of the baseline AES path",
         "software_keccak": "hal/keccak/keccak_sw.c, plain C (no intrinsics, no inline asm)"}
    if os.path.exists(BIN_ACCEL):
        try:
            p = subprocess.run([BIN_ACCEL, "list", "--board", ctx.board], env=dict(child_env(ctx), PQ_ACCEL="1"), capture_output=True, text=True, timeout=600)
            for line in p.stdout.splitlines():
                f = line.split(",", 2)
                if f[0] == "INFO" and f[1] in ("baseline", "liboqs_build"):
                    m["secondary_" + f[1]] = f[2]
        except (OSError, subprocess.TimeoutExpired):
            pass
    return m


def tier_of(ctx, backend):
    """baseline | accelerated | hardware | other. liboqs_sw is the baseline only when the linked liboqs really is the unaccelerated build."""
    if backend == "liboqs_sw" and ctx.info.get("liboqs_baseline") != "yes":
        return "accelerated"
    return TIERS.get(backend, "other")


def fnum(x):
    return float(x)


def aggregate(ctx):
    groups = {}
    for r in ctx.raw:
        k = tuple(r[c] for c in ("section", "op", "backend", "algorithm", "direction", "size_bytes", "aad_bytes", "sessions", "alignment"))
        groups.setdefault(k, []).append(r)
    summ = {}
    for k, rs in groups.items():
        v = [fnum(r["value"]) for r in rs]
        def med(col):
            xs = [fnum(r[col]) for r in rs if r[col] not in ("n/a", "")]
            return "%.6g" % statistics.median(xs) if xs else "n/a"
        r0 = rs[0]
        summ[k] = dict(board=ctx.board, section=k[0], op=k[1], tier=r0["tier"], backend=k[2], backend_detail=r0["backend_detail"], algorithm=k[3], direction=k[4],
                       size_bytes=k[5], aad_bytes=k[6], sessions=k[7], alignment=k[8], window_s=r0["window_s"], unit=r0["unit"],
                       median="%.6g" % statistics.median(v), min="%.6g" % min(v), max="%.6g" % max(v), n=len(v), lat_p50_us=med("lat_p50_us"),
                       lat_p99_us=med("lat_p99_us"), cpu_fraction=med("cpu_fraction"), baseline_source="n/a", baseline_value="n/a",
                       speedup_vs_baseline="n/a", sw_backend=r0["sw_backend"], dry_run=r0["dry_run"])
        if ctx.queue:
            for c in Q_COLS:
                if c in Q_CONST:
                    summ[k][c] = r0[c]
                else:
                    xs = [fnum(r[c]) for r in rs]
                    summ[k][c] = "%.6g" % (max(xs) if c in Q_MAX else statistics.median(xs))
    return summ


def baselines(ctx, summ):
    """baseline_check.csv + the baseline used for every AES row. Rule: where `openssl speed` and the in-harness OpenSSL row
    agree within the tolerance the baseline is `openssl speed`; where they disagree it is the in-harness OpenSSL row."""
    tol = ctx.args.baseline_tolerance
    rows, used = [], {}
    def get(section, backend, size, sess, dr="enc", aad="0", al="aligned64"):
        s = summ.get((section, "aes", backend, "AES-256-GCM", dr, str(size), aad, str(sess), al))
        return float(s["median"]) if s else None
    for variant, hb, sb in (("normal", "openssl", "openssl_speed"), ("scalar", "openssl_scalar", "openssl_speed_scalar")):
        for size in sorted({int(k[5]) for k in summ if k[0] == "openssl_speed" and k[2] == sb}):
            for sess in sorted({int(k[7]) for k in summ if k[0] == "openssl_speed"}):    # the sessions the anchor was measured at
                h, s = get("aes_grid", hb, size, sess), get("openssl_speed", sb, size, sess, al="n/a")
                if h is None or s is None:
                    continue
                gap = (h - s) / s * 100.0
                use_speed = abs(gap) <= tol
                base = s if use_speed else h
                used[(variant, size, sess)] = ("openssl_speed" if use_speed else "harness_openssl", base)
                rows.append(dict(variant=variant, size_bytes=size, sessions=sess, harness_openssl_MBps="%.6g" % h, openssl_speed_MBps="%.6g" % s,
                                 gap_pct="%.2f" % gap, tolerance_pct=tol, baseline_used=used[(variant, size, sess)][0], baseline_MBps="%.6g" % base))
    for k, s in summ.items():
        sec, op, be, alg, dr, size, aad, sess, al = k
        base = None
        if op == "aes":
            u = used.get(("normal", int(size), int(sess))) if (sec in ("aes_grid", "openssl_speed") and dr == "enc" and aad == "0") else None
            if u:
                base = u
            else:
                h = summ.get((sec if sec != "openssl_speed" else "aes_grid", "aes", "openssl", alg, dr, size, aad, sess, al if al != "n/a" else "aligned64"))
                if h:
                    base = ("harness_openssl" + ("" if sec != "openssl_speed" else " (aligned, same size)"), float(h["median"]))
        elif op == "keccak":
            h = summ.get((sec, op, "keccak_sw", alg, dr, size, aad, sess, al))
            base = ("keccak_sw", float(h["median"])) if h else None
        elif op in ("kem", "sig"):
            h = summ.get((sec, op, "liboqs_sw", alg, dr, size, aad, sess, al))
            base = ("liboqs_sw", float(h["median"])) if h else None
        if base and base[1] > 0:
            s["baseline_source"], s["baseline_value"], s["speedup_vs_baseline"] = base[0], "%.6g" % base[1], "%.4g" % (float(s["median"]) / base[1])
    return rows


# ---------------------------------------------------------------------------------------------------------- metadata
def sh(cmd, default="unknown"):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, cwd=REPO, timeout=30)
        return r.stdout.strip() if r.returncode == 0 else default
    except Exception:
        return default


def cpu_model():
    m = sh(["lscpu"], "")
    for line in m.splitlines():
        if line.startswith("Model name:"):
            return line.split(":", 1)[1].strip() + " (%d cpus)" % (os.cpu_count() or 0)
    try:
        t = open("/proc/cpuinfo").read()
        for key in ("model name", "Hardware", "Processor"):
            mm = re.search(r"^%s\s*:\s*(.+)$" % key, t, re.M)
            if mm:
                return mm.group(1) + " (%d cpus)" % (os.cpu_count() or 0)
    except OSError:
        pass
    return platform.processor() or platform.machine()


def read_fclk0(args):
    if args.fclk0_mhz is not None:
        return {"value_mhz": args.fclk0_mhz, "source": "--fclk0-mhz (given by the operator)"}
    if args.overlay_log:
        t = open(args.overlay_log, errors="replace").read()
        m = re.findall(r"fclk0\s*MHz\s*[:=]?\s*([0-9]+(?:\.[0-9]+)?)", t, re.I)
        if m:
            return {"value_mhz": float(m[-1]), "source": "--overlay-log " + os.path.basename(args.overlay_log) + " (output of load_overlay.py)"}
        return {"value_mhz": "not provided", "source": "--overlay-log %s has no 'fclk0 MHz <value>' line" % os.path.basename(args.overlay_log)}
    return {"value_mhz": "not provided", "source": "neither --overlay-log nor --fclk0-mhz given"}


def read_fclk1(args):
    """Second PL clock (Keccak) of a combined bitstream, from the 'fclk1 MHz <value>' line tools/load_overlay.py prints
    (or --fclk1-mhz). Same rules as fclk0; a log from the old single-clock loader simply has no such line."""
    if args.fclk1_mhz is not None:
        return {"value_mhz": args.fclk1_mhz, "source": "--fclk1-mhz (given by the operator)"}
    if args.overlay_log and os.path.exists(args.overlay_log):
        with open(args.overlay_log, errors="replace") as f:
            t = f.read()
        m = re.findall(r"fclk1\s*MHz\s*[:=]?\s*([0-9]+(?:\.[0-9]+)?)", t, re.I)
        if m:
            return {"value_mhz": float(m[-1]), "source": "--overlay-log " + os.path.basename(args.overlay_log) + " (output of load_overlay.py)"}
        return {"value_mhz": "not provided", "source": "--overlay-log %s has no 'fclk1 MHz <value>' line (old single-clock loader?)" % os.path.basename(args.overlay_log)}
    return {"value_mhz": "not provided", "source": "neither --overlay-log nor --fclk1-mhz given"}


def write_csv(path, cols, rows):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def make_readme(ctx, outdir, summ, meta):
    L = []
    if ctx.dry:
        L += ["# DRY RUN on the PC: NOT A RESULT", "",
              "`--board pc`: hardware backends were skipped, `/dev/mem` was never opened, and this machine (%s) is not the target. The numbers" % meta["cpu_model"],
              "only show the file formats and that the tool works. Do not quote them. Every row has `dry_run=yes`.", ""]
    else:
        L += ["# Benchmark run: %s, %s" % (ctx.board, meta["date"]), ""]
    L += ["Written by `tools/pq_benchmark.py` (measurement engine `tools/pqbench/pqbench.c`). Command lines, versions, environment and",
          "fclk0/fclk1 are in `metadata.json`; HAL/stderr output in `run.log`.", "",
          "- `raw.csv` one row per repeat. `summary.csv` median/min/max/n per cell + speedup vs the baseline. `skipped.csv` every skipped",
          "  backend or cell with its reason. `baseline_check.csv` in-harness OpenSSL vs `openssl speed` (see below).",
          "- Method: key and buffers set up once, uncounted warm-up, timed loop of %.2f s, fresh IV every call, encrypt + 16-byte tag out" % ctx.seconds,
          "  (hardware calls include copy in, DMA start, wait, copy out, tag read). MB/s = bytes / elapsed, MB = 1,000,000 bytes. %d repeats;" % ctx.repeats,
          "  output checked against OpenSSL once per cell, outside the timed loop. Sessions = threads with their own key running at the same",
          "  time; total MB/s = all bytes / wall time. Hardware calls are serialised (see `hw_lock_note` in the metadata).",
          "- Baseline rule: where `openssl speed` and the in-harness OpenSSL row agree within %s%%, the baseline is `openssl speed`; otherwise the" % ctx.args.baseline_tolerance,
          "  in-harness OpenSSL row. Software AES backend of the HAL on this board: **%s**." % meta["hal_sw_aes_backend"],
          "- **Software baseline (docs/hardware/SW_BASELINE.md): the results lead with the UNACCELERATED software rows** (`tier=baseline`: OpenSSL AES-GCM, our",
          "  software Keccak, liboqs built without CPU crypto instructions; NEON on, no dedicated AES/PMULL/SHA instructions). `tier=accelerated` rows",
          "  (libsodium AES, default OpenSSL = `openssl_accel`, default liboqs = `liboqs_sw_accel`) are SECONDARY. `tier=hardware` = the FPGA paths.",
          "  Speedups are against the baseline rows. Baseline in this run: `%s`" % (meta["baseline"].get("process", "?")),
          "  (OpenSSL baseline prefix: %s; liboqs baseline prefix: %s; liboqs build: %s)." % (meta["baseline"].get("openssl_prefix"), meta["baseline"].get("liboqs_prefix"), meta["baseline"].get("liboqs_build")), ""]
    if ctx.queue:
        L += ["- **QUEUE RUN (`--queue`)**: the bounded-wait hardware queue was ON (hal/hw_queue.h), with the thresholds of the board config",
              "  (`thr_*` columns; docs/hardware/hw_queue.md). All rows are `tier=hardware, mode=queue`. Per row: `hw_share` = calls the hardware served /",
              "  (served + fallbacks + below threshold), `waited_calls`, `fallbacks` (busy and not worth waiting, or the cap ran out),",
              "  `below_threshold_calls` (software by size), `avg_wait_us` / `max_wait_us`, `ops_per_s`; `value` = MB/s; `cpu_fraction` as usual.",
              "  These are NOT raw-hardware calibration rows: never feed this folder to tools/calibrate_thresholds.py.", ""]
    base = [r for r in summ.values() if r["section"] == "aes_grid" and r["sessions"] == "1" and r["size_bytes"] in ("1024", "4096", "65536")]
    if base:
        L += ["## AES-256-GCM encrypt, 1 session (MB/s, median); baseline rows first", "", "| tier | backend | size | MB/s | min..max | speedup vs baseline |", "|---|---|---|---|---|---|"]
        order = {"baseline": 0, "hardware": 1, "accelerated": 2}
        for r in sorted(base, key=lambda r: (int(r["size_bytes"]), order.get(r["tier"], 3), r["backend"])):
            L.append("| %s | %s | %s | %s | %s..%s | %s |" % (r["tier"], r["backend"], r["size_bytes"], r["median"], r["min"], r["max"], r["speedup_vs_baseline"]))
        L.append("")
    L += ["## Skipped (%d entries, see skipped.csv)" % len(ctx.skips), ""]
    seen = set()
    for s in ctx.skips:
        k = (s["op"], s["backend"], s["reason"])
        if k not in seen and len(seen) < 12:
            seen.add(k); L.append("- %s / %s: %s" % (s["op"], s["backend"], s["reason"]))
    open(os.path.join(outdir, "README.md"), "w").write("\n".join(L) + "\n")


# ---------------------------------------------------------------------------------------------------------- validation
def validate(d):
    errs = []
    def rd(name):
        p = os.path.join(d, name)
        if not os.path.exists(p):
            errs.append("missing file " + name); return [], []
        with open(p, newline="") as f:
            r = csv.DictReader(f)
            return r.fieldnames or [], list(r)
    for name, cols in (("raw.csv", RAW_COLS), ("summary.csv", SUMMARY_COLS), ("skipped.csv", SKIP_COLS), ("baseline_check.csv", BASE_COLS)):
        hdr, rows = rd(name)
        if name in ("raw.csv", "summary.csv") and hdr == cols + Q_COLS:      # a --queue run: extra columns, and every row must say mode=queue, tier=hardware
            cols = cols + Q_COLS
            for i, r in enumerate(rows):
                if r.get("mode") != "queue" or r.get("tier") != "hardware":
                    errs.append("%s row %d: a --queue row must have mode=queue and tier=hardware" % (name, i + 2))
        if hdr != cols:
            errs.append("%s: columns %s != expected" % (name, hdr))
        for i, r in enumerate(rows):
            for c in cols:
                v = r.get(c)
                if v is None or v.strip() == "" or v.strip().lower() in ("nan", "inf", "-inf"):
                    errs.append("%s row %d: empty/NaN %s" % (name, i + 2, c)); break
        if name == "raw.csv" and not rows:
            errs.append("raw.csv has no rows")
        if name == "summary.csv":
            for i, r in enumerate(rows):
                try:
                    lo, md, hi = float(r["min"]), float(r["median"]), float(r["max"])
                    if not (lo <= md <= hi) or int(r["n"]) < 1:
                        errs.append("summary.csv row %d: median not within min/max" % (i + 2))
                except ValueError:
                    errs.append("summary.csv row %d: non-numeric statistics" % (i + 2))
        if name == "skipped.csv":
            for i, r in enumerate(rows):
                if len(r.get("reason", "")) < 5:
                    errs.append("skipped.csv row %d: no reason" % (i + 2))
    try:
        m = json.load(open(os.path.join(d, "metadata.json")))
        for k in META_KEYS:
            if k not in m or m[k] in (None, "", [], {}):
                errs.append("metadata.json: missing/empty " + k)
    except Exception as e:
        errs.append("metadata.json: " + str(e))
    if not os.path.exists(os.path.join(d, "README.md")):
        errs.append("missing README.md")
    return errs


# ---------------------------------------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="W10 benchmark (see the usage note at the top of this file)", formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--board", required=False, choices=BOARDS, help="REQUIRED, no default: pc (dry run) | kr260 (single-design bitstreams) | kr260_combined (AES+Keccak in one bitstream) | pynqz2 (combined)")
    ap.add_argument("--repeats", type=int, default=5)
    ap.add_argument("--seconds", type=float, default=0.3, help="timed window per measurement (default 0.3)")
    ap.add_argument("--quick", action="store_true", help="1 repeat, short window, fewer sizes: for dry runs")
    ap.add_argument("--only", help="comma list of sections: " + ",".join(SECTIONS))
    ap.add_argument("--list-backends", action="store_true", help="print every backend as available or skipped (+reason), run nothing")
    ap.add_argument("--bitstream", help="path of the loaded .bit (its sha256 goes into the metadata)")
    ap.add_argument("--overlay-log", help="saved output of tools/load_overlay.py (fclk0 and fclk1 are read from it, never from PYNQ)")
    ap.add_argument("--fclk0-mhz", type=float, help="fclk0 as printed by tools/load_overlay.py")
    ap.add_argument("--fclk1-mhz", type=float, help="fclk1 as printed by tools/load_overlay.py (combined bitstream, Keccak clock)")
    ap.add_argument("--baseline-tolerance", type=float, default=5.0, help="percent: harness OpenSSL vs `openssl speed` (default 5)")
    ap.add_argument("--keccak-dma-base", help="Keccak AXI DMA base address (hex); sets KECCAK_DMA_BASE")
    ap.add_argument("--keccak-ip-base", help="Keccak core base address (hex); sets KECCAK_IP_BASE")
    ap.add_argument("--poll-mode", help="dma_irq rows once per poll-window strategy (hal/pollwin.h): comma list of fixed,wakecost,predict,sleeppoll,adaptive,poll,irq or 'all'; rows are named dma_irq:<mode>")
    ap.add_argument("--sizes", help="override the message sizes (comma list, bytes) of the AES grid, speed anchor and Keccak")
    ap.add_argument("--sessions", help="session counts of the AES grid, comma list of positive integers up to %d, sorted and de-duplicated; default (full run) %s, --quick 1,4" % (MAX_SESSIONS, ",".join(map(str, FULL_SESSIONS))))
    ap.add_argument("--out", help="output folder (default docs/hw_runs/<date>_<board>, pc: <date>_pc_dryrun)")
    ap.add_argument("--validate", metavar="DIR", help="check an existing run folder and exit")
    ap.add_argument("--smoke", action="store_true", help="tiny pc run into a temp folder + validation (used by run_all_checks.sh)")
    ap.add_argument("--queue", action="store_true", help="session sweep with the bounded-wait hardware queue ON (board-config thresholds); rows tier=hardware, mode=queue with queue counters. Default: queue off. See docs/hardware/hw_queue.md")
    ap.add_argument("--no-build", action="store_true")
    args = ap.parse_args()
    if args.poll_mode:                                        # validated here, so a typo stops the run before any hardware is touched
        known = ["fixed", "wakecost", "predict", "sleeppoll", "adaptive", "poll", "irq"]
        args.poll_mode = known if args.poll_mode == "all" else [m.strip() for m in args.poll_mode.split(",") if m.strip()]
        bad = [m for m in args.poll_mode if m not in known]
        if bad or not args.poll_mode:
            ap.error("--poll-mode: unknown strategy %s (known: %s, or all)" % (",".join(bad) or "(empty)", ",".join(known)))

    if args.validate:
        e = validate(args.validate)
        say("OK: %s is valid" % args.validate if not e else "INVALID:\n  " + "\n  ".join(e))
        return 0 if not e else 1
    if args.smoke:
        args.board = "pc"
    if not args.board:
        ap.error("--board is required (%s); there is no default so that nobody forgets it" % " | ".join(BOARDS))

    ctx = Ctx()
    ctx.args, ctx.board, ctx.dry = args, args.board, args.board == "pc"
    ctx.queue = bool(args.queue)
    ctx.repeats, ctx.seconds = args.repeats, args.seconds
    sizes, sessions, ksizes, ksess, sweep_sizes, speed_sizes = FULL_SIZES, FULL_SESSIONS, FULL_SIZES, [1, 4], [1024, 65536], FULL_SIZES
    if args.quick or args.smoke:
        ctx.repeats, ctx.seconds = 1, 0.05
        sizes, sessions, ksizes, ksess, sweep_sizes, speed_sizes = [64, 4096], [1, 4], [64, 4096], [1, 4], [1024], [4096]
    if args.smoke:
        # --sessions parsing: sorted, de-duplicated, bounded; bad input refused (part of the suite's smoke test)
        assert parse_sessions("32,1,4,4,2") == [1, 2, 4, 32] and parse_sessions("16") == [16] and parse_sessions(" 1 , 8 ") == [1, 8]
        for bad in ("", "0", "-1", "1.5", "a", "1,,2", str(MAX_SESSIONS + 1)):
            try:
                parse_sessions(bad)
            except ValueError:
                continue
            sys.exit("pq_benchmark --smoke: parse_sessions accepted %r" % bad)
        assert FULL_SESSIONS == [1, 2, 4, 8, 16, 32]
        args.board = ctx.board = "pc"; ctx.dry = True
        ctx.seconds = 0.02
        sizes, sessions, ksizes, ksess, sweep_sizes = [64], [1], [64], [1], [1024]
    if args.sizes:
        sizes = ksizes = speed_sizes = [int(x) for x in args.sizes.split(",")]
    if args.sessions:
        try:
            sessions = parse_sessions(args.sessions)
        except ValueError as e:
            ap.error("--sessions: %s" % e)
    if ctx.queue:
        ksess = sessions                                      # the queue sweep uses the same session counts for AES and Keccak
    only = (QUEUE_SECTIONS if ctx.queue else SECTIONS) if not args.only else [s.strip() for s in args.only.split(",")]
    for s in only:
        if s not in SECTIONS:
            ap.error("unknown section %s (choose from %s)" % (s, ",".join(SECTIONS)))
        if ctx.queue and s not in QUEUE_SECTIONS:
            ap.error("--queue only runs the session sweep: --only may name %s" % ",".join(QUEUE_SECTIONS))

    date = datetime.date.today().isoformat()
    if args.smoke:
        import tempfile
        outdir = args.out or tempfile.mkdtemp(prefix="pqbench_smoke_")
    else:
        outdir = args.out or os.path.join(REPO, "docs", "hw_runs", "%s_%s" % (date, "pc_dryrun" if ctx.dry else ctx.board))
        if not args.list_backends:
            base, i = outdir, 1
            while os.path.exists(outdir) and os.listdir(outdir):
                i += 1; outdir = "%s_%d" % (base, i)
    if not args.no_build:
        build()
    if not os.path.exists(BIN):
        sys.exit("pq_benchmark: %s not built" % BIN)
    sha = "none"
    if args.bitstream:
        if not os.path.isfile(args.bitstream):
            sys.exit("pq_benchmark: --bitstream %s not found" % args.bitstream)
        sha = hashlib.sha256(open(args.bitstream, "rb").read()).hexdigest()
    ctx.commands, ctx.raw, ctx.skips, ctx.skip_seen, ctx.speed_version = [], [], [], set(), ""
    os.makedirs(outdir, exist_ok=True) if not args.list_backends else None
    ctx.log = open(os.path.join(outdir, "run.log"), "w") if not args.list_backends else open(os.devnull, "w")
    fclk = read_fclk0(args)
    fclk1 = read_fclk1(args)
    if ctx.board != "pc" and fclk["value_mhz"] == "not provided":
        say("NOTE: fclk0 not provided (--overlay-log / --fclk0-mhz): recorded as 'not provided'.")
    if ctx.board in ("pynqz2", "kr260_combined") and fclk1["value_mhz"] == "not provided":
        say("NOTE: fclk1 not provided (--overlay-log / --fclk1-mhz): recorded as 'not provided'.")
    ctx.info, ctx.back = list_backends(ctx)
    say("Board: %s%s | machine %s | HAL software AES backend: %s | libsodium %s | OpenSSL %s | wolfSSL %s | liboqs %s" % (
        ctx.board, " (DRY RUN, not a result)" if ctx.dry else "", ctx.info.get("machine"), ctx.info.get("hal_sw_aes_backend"), ctx.info.get("libsodium"),
        ctx.info.get("openssl_runtime"), ctx.info.get("wolfssl"), ctx.info.get("liboqs")))
    spd_ok, spd_why, spd_ver = speed_support()
    if args.list_backends:
        for (op, name), a in sorted(ctx.back.items(), key=lambda kv: (kv[0][0] != "aes", kv[0])):
            say("  %-7s %-18s %s" % (op, name, "available" if a["available"] else "SKIPPED: " + a["reason"]))
        say("  %-7s %-18s %s" % ("aes", "openssl_speed", "available (%s)" % spd_ver if spd_ok else "SKIPPED: " + spd_why))
        return 0
    t0 = time.time()
    if "aes_grid" in only:
        section_aes(ctx, "aes_grid", sizes, sessions, "enc:0:a")
    if "openssl_speed" in only:
        section_speed(ctx, speed_sizes)
    if "aes_sweeps" in only:
        section_aes(ctx, "aes_sweeps", sweep_sizes, [1], SWEEP_VARIANTS)
    if "keccak" in only:
        section_keccak(ctx, ksizes, ksess)
    if "pq" in only:
        section_pq(ctx)
    ctx.log.close()

    for r in ctx.raw:
        r["tier"] = tier_of(ctx, r["backend"])
    summ = aggregate(ctx)
    base_rows = baselines(ctx, summ)
    qc = Q_COLS if ctx.queue else []
    write_csv(os.path.join(outdir, "raw.csv"), RAW_COLS + qc, ctx.raw)
    write_csv(os.path.join(outdir, "summary.csv"), SUMMARY_COLS + qc, list(summ.values()))
    write_csv(os.path.join(outdir, "skipped.csv"), SKIP_COLS, ctx.skips)
    write_csv(os.path.join(outdir, "baseline_check.csv"), BASE_COLS, base_rows)
    envkeys = ["PQ_BOARD", "OPENSSL_armcap", "KECCAK_DMA_BASE", "KECCAK_IP_BASE", "KECCAK_UDMABUF", "AES_GCM_UDMABUF", "AES_GCM_DMA_CACHED",
               "AES_GCM_DMA_MIN_BYTES", "PQ_FPGA_STATE_FILE", "PQ_ID_CHECK", "KECCAK_BACKEND", "KECCAK_MIN_HW_BYTES", "KECCAK_SQUEEZE_LANES"]
    envrec = {k: child_env(ctx).get(k, "unset") for k in envkeys}
    envrec["OPENSSL_armcap"] = "0x1 (NEON only, set by hal/sw_baseline.c) for every baseline row; PQ_ACCEL=1 + default for openssl_accel / liboqs_sw_accel / openssl_speed_accel; PQ_ACCEL=1 + 0 for openssl_scalar / openssl_speed_scalar"
    envrec["PQ_ACCEL"] = "unset for baseline rows; 1 for the secondary accelerated OpenSSL/liboqs rows"
    envrec["note"] = "PQ_BOARD is set by the tool for every child process of --board kr260|kr260_combined|pynqz2 and removed for pc"
    meta = dict(
        tool_version=TOOL_VERSION,
        dry_run="YES: --board pc dry run, hardware skipped, NOT a result" if ctx.dry else "no",
        board=ctx.board, date=date,
        git_commit=sh(["git", "rev-parse", "HEAD"]),
        git_dirty=(sh(["git", "status", "--porcelain", "--untracked-files=no"], "unknown") != "") if sh(["git", "rev-parse", "HEAD"]) != "unknown" else "unknown (not a git checkout)",
        bitstream_sha256=sha, uname_r=platform.release(), cpu_model=cpu_model(),
        library_versions={k: ctx.info.get(k) for k in ("libsodium", "openssl_runtime", "openssl_headers", "wolfssl", "liboqs")} | {"openssl_speed_tool": ctx.speed_version or spd_ver or "not found"},
        baseline=baseline_meta(ctx),
        compiler="gcc (pqbench built with): " + str(ctx.info.get("compiler")) + " | " + (sh(["gcc", "--version"]).splitlines() or ["?"])[0],
        repeats=ctx.repeats, window_s=ctx.seconds, env=envrec, commands=ctx.commands, fclk0=fclk, fclk1=fclk1,
        hal_sw_aes_backend=ctx.info.get("hal_sw_aes_backend"),
        hw_lock_note=("--queue run: the benchmark takes NO lock of its own; session threads call the HAL entry points and the HAL's bounded-wait queue "
                      "(hal/hw_queue.h) decides who waits, who goes to software; PQ_HW_QUEUE is not set to 0. Thresholds are the board config's (columns thr_*)."
                      if ctx.queue else "Hardware calls (AES AXI-Lite/DMA, Keccak) from several session threads are serialised: a blocking mutex in the benchmark "
                     "in front of the HAL's own non-blocking lock (hal_hw_lock_try: in-process mutex + flock /run/aes_gcm_hw.lock). The HAL itself "
                     "never sees contention, so it never falls back to software; waiting time is part of the per-op latency."),
        backends={"%s/%s" % k: {"available": v["available"], "reason": v["reason"] or "n/a", "detail": v["detail"]} for k, v in ctx.back.items()},
        baseline_tolerance_pct=args.baseline_tolerance, sections=only, elapsed_s=round(time.time() - t0, 1),
        measurement_notes=["latency = time between two consecutive clock reads (one read per call), p50/p99 over all calls of all sessions",
                           "cpu_fraction = process CPU time / wall time over the timed window (can exceed 1 with several sessions); for the openssl_speed rows: CPU time of the `openssl speed` child process(es) / wall time of that run",
                           "decrypt rows decrypt one fixed valid packet (a fixed IV does not change the cost); encrypt rows use a fresh IV per call",
                           "libsodium row uses beforenm/afternm (key schedule once), the HAL software path does not",
                           "n/a = not applicable (e.g. no latency from `openssl speed`)"])
    json.dump(meta, open(os.path.join(outdir, "metadata.json"), "w"), indent=2)
    make_readme(ctx, outdir, summ, meta)
    errs = validate(outdir)
    say("\nWrote %s  (%d raw rows, %d summary cells, %d skipped entries, %.0f s)" % (os.path.relpath(outdir, REPO) if outdir.startswith(REPO) else outdir,
        len(ctx.raw), len(summ), len(ctx.skips), time.time() - t0))
    if args.smoke and not errs and not args.out:
        shutil.rmtree(outdir, ignore_errors=True)
    if errs:
        say("SELF-CHECK FAILED:\n  " + "\n  ".join(errs))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

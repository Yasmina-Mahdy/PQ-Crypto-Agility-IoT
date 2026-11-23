#!/usr/bin/env python3
"""
calibrate_thresholds.py -- from a tools/pq_benchmark.py summary.csv, work out for each board and engine (AES-GCM, Keccak) the
hardware queue settings the HAL needs (hal/hw_queue.h) and, optionally, write them into hal/board_config.h.

  python3 tools/calibrate_thresholds.py docs/hw_runs/<run>/summary.csv                     # print the table
  python3 tools/calibrate_thresholds.py SUMMARY --patch-out calib.patch                    # + a patch (git apply / patch -p1)
  python3 tools/calibrate_thresholds.py SUMMARY --apply                                    # + edit hal/board_config.h in place
  python3 tools/calibrate_thresholds.py SUMMARY --primary-aes NAME --primary-keccak NAME   # name the PRIMARY software row

What it computes, per board and engine, from the single-session rows (sessions=1: the latency of one call, no queueing in it):
  time of one call = size / throughput (MB/s), for the hardware and for the PRIMARY software row.
  * MIN_BYTES   the crossover: the smallest size from which the hardware is faster than the PRIMARY (unaccelerated) software
                for every larger measured size, linearly interpolated between the two benchmark sizes around it and rounded up
                to 16 bytes. 0 = the hardware wins even at the smallest size; 4294967295 = it never wins (always software).
  * HW_/SW_ FIXED_NS, NS_PER_KIB   least-squares line  time = fixed + per_kib * size / 1024  (fitted to relative error, so the
                small sizes count as much as the 64 KiB ones). The HAL uses them to decide whether waiting for a busy engine pays.
  * MAX_WAIT_US the hard cap on any wait (--max-wait-us, default 2000).
The hardware time at a size is the best of the hardware backends measured there (AES: axi_lite, dma_poll, dma_irq; the HAL
picks AXI-Lite for small and DMA for large messages; Keccak: keccak_hw). Override with --hw-aes / --hw-keccak.

PRIMARY software row = the unaccelerated software baseline, NOT the best software (libsodium with the CPU's AES instructions
is never used as the reference: the thesis claim is "hardware vs. no acceleration"). It is found, in this order, as: the rows
flagged in a `primary` column (if the CSV has one), else the rows with tier == "baseline" (the benchmark's `tier` column; PRIMARY_PREFS order breaks a tie between several), else the first backend of PRIMARY_PREFS present. There is no silent
fallback to another software row: when none is found the tool stops and lists the backends it saw (name one with --primary-aes /
--primary-keccak). The default AES list ends with openssl_scalar (OpenSSL with the ARM CPU features switched off), the
unaccelerated row older runs already contain; Keccak's keccak_sw is the portable C sponge, unaccelerated by construction.

Boards are the `board` column of the file; only presets of hal/board_config.h (kr260, kr260_combined, pynqz2) can be written;
others (pc) are reported and skipped. An engine with no hardware rows in the file (a single-design run) is left alone.
Exit code: 0 ok, 2 bad input / nothing calibrated.
"""
import argparse, collections, csv, difflib, math, os, re, sys

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
CONFIG = os.path.join(REPO, "hal", "board_config.h")
NEVER = 4294967295
PRESETS = {"kr260": "KR260", "kr260_combined": "KR260_COMBINED", "pynqz2": "PYNQZ2"}
ENGINES = {
    # op column, summary section, hardware backends, PRIMARY software candidates (first present wins)
    "AES":    dict(op="aes", sections=("aes_grid",), hw=["axi_lite", "dma_poll", "dma_irq"],
                   prefs=["sw_unaccel", "aes_sw_unaccel", "sw_primary", "openssl_scalar"], alg="AES-256-GCM", direction="enc"),
    "KECCAK": dict(op="keccak", sections=("keccak",), hw=["keccak_hw"],
                   prefs=["keccak_sw_unaccel", "sw_unaccel", "sw_primary", "keccak_sw"], alg="SHA3-256", direction="hash"),
}
FIELDS = ["MIN_BYTES", "HW_FIXED_NS", "HW_NS_PER_KIB", "SW_FIXED_NS", "SW_NS_PER_KIB", "MAX_WAIT_US"]


class Fail(Exception):
    pass


def read_rows(path):
    try:
        with open(path, newline="") as f:
            rows = list(csv.DictReader(f))
    except OSError as e:
        raise Fail("cannot read %s: %s" % (path, e))
    need = {"board", "section", "op", "backend", "algorithm", "direction", "size_bytes", "aad_bytes", "sessions", "unit", "median"}
    if not rows or not need <= set(rows[0]):
        raise Fail("%s is not a pq_benchmark summary.csv (missing columns: %s)" % (path, ", ".join(sorted(need - set(rows[0] if rows else [])))))
    return rows


def times_us(rows, eng, board, backend_set, args, primary_flag=False, tier=None):
    """{backend: {size: us per call}} from the single-session throughput rows."""
    e = ENGINES[eng]
    out = collections.defaultdict(dict)
    for r in rows:
        if r["board"] != board or r["op"] != e["op"] or r["section"] not in e["sections"]:
            continue
        if r["algorithm"] != e["alg"] or r["direction"] != e["direction"] or r["sessions"] != str(args.sessions):
            continue
        if eng == "AES" and (r["aad_bytes"] != "0" or r.get("alignment", "aligned64") != args.alignment):
            continue
        if primary_flag:
            if str(r.get("primary", "")).strip().lower() not in ("1", "yes", "true", "y"):
                continue
        elif tier is not None:
            if str(r.get("tier", "")).strip().lower() != tier:
                continue
        elif r["backend"] not in backend_set:
            continue
        if r["unit"] != "MB/s":
            raise Fail("%s row %s/%s has unit %r, expected MB/s" % (board, r["backend"], r["size_bytes"], r["unit"]))
        try:
            mbps, size = float(r["median"]), int(r["size_bytes"])
        except ValueError:
            continue
        if mbps > 0 and size > 0:
            out[r["backend"]][size] = size / mbps          # bytes / (MB/s) = microseconds
    return out


def find_primary(rows, eng, board, args):
    want = getattr(args, "primary_" + eng.lower())
    flagged = times_us(rows, eng, board, None, args, primary_flag=True) if "primary" in rows[0] else {}
    if want:
        t = times_us(rows, eng, board, {want}, args)
        if not t:
            raise Fail("%s/%s: no single-session rows for the named primary software backend %r" % (board, eng, want))
        return want, t[want]
    if flagged:
        name = sorted(flagged)[0]
        return name, flagged[name]
    names = ENGINES[eng]["prefs"]
    if "tier" in rows[0]:                       # the benchmark's own tier column (tier == "baseline") beats any name-based guess
        base = times_us(rows, eng, board, None, args, tier="baseline")
        if base:
            name = next((n for n in names if n in base), sorted(base)[0])
            return name, base[name]
    t = times_us(rows, eng, board, set(names), args)
    for n in names:
        if n in t:
            return n, t[n]
    seen = sorted({r["backend"] for r in rows if r["board"] == board and r["op"] == ENGINES[eng]["op"]})
    raise Fail("%s/%s: no PRIMARY (unaccelerated) software row (looked for %s). Backends in the file: %s. Name one with --primary-%s."
               % (board, eng, ", ".join(names), ", ".join(seen) or "none", eng.lower()))


def best_hw(rows, eng, board, args):
    hw = set((args.hw_aes if eng == "AES" else args.hw_keccak).split(","))
    t = times_us(rows, eng, board, hw, args)
    if not t:
        return None, {}
    sizes = sorted(set().union(*[set(v) for v in t.values()]))
    best, who = {}, {}
    for s in sizes:
        c = [(v[s], b) for b, v in t.items() if s in v]
        best[s], who[s] = min(c)
    return who, best


def crossover(hw, sw):
    """(min_bytes, note). Hardware used from min_bytes up; it must also win at every larger measured size."""
    sizes = sorted(set(hw) & set(sw))
    if len(sizes) < 2:
        raise Fail("need at least two sizes measured for both the hardware and the primary software row (have %d)" % len(sizes))
    d = [hw[s] - sw[s] for s in sizes]                      # < 0: hardware faster
    if d[-1] >= 0:
        return NEVER, "hardware is not faster than the primary software at any measured size (largest %d B: %.2f vs %.2f us)" % (sizes[-1], hw[sizes[-1]], sw[sizes[-1]])
    last_loss = max((i for i, x in enumerate(d) if x >= 0), default=None)
    note = ""
    if last_loss and any(x < 0 for x in d[:last_loss]):
        note = "not monotone: the hardware also wins at a smaller size than the crossover; the largest-size rule was used"
    if last_loss is None:
        return 0, note or "hardware is faster at every measured size"
    s0, s1, d0, d1 = sizes[last_loss], sizes[last_loss + 1], d[last_loss], d[last_loss + 1]
    x = s0 + (s1 - s0) * d0 / (d0 - d1)
    return int(math.ceil(x / 16.0) * 16), note


def fit(t):
    """Weighted least squares time = a + b*size with weight 1/time^2 (relative error). Returns (a_us, b_us_per_byte, max_rel_err)."""
    pts = sorted(t.items())
    w = [1.0 / (y * y) for _, y in pts]
    sw, sx, sy = sum(w), sum(wi * x for wi, (x, _) in zip(w, pts)), sum(wi * y for wi, (_, y) in zip(w, pts))
    sxx, sxy = sum(wi * x * x for wi, (x, _) in zip(w, pts)), sum(wi * x * y for wi, (x, y) in zip(w, pts))
    den = sw * sxx - sx * sx
    b = (sw * sxy - sx * sy) / den
    a = (sy - b * sx) / sw
    if a < 0:                                              # a negative fixed cost is noise: refit through the origin
        a = 0.0
        b = sxy / sxx
    if b < 0:
        b = 0.0
        a = sy / sw
    err = max(abs(a + b * x - y) / y for x, y in pts)
    return a, b, err


def calibrate(rows, board, eng, args):
    who, hw = best_hw(rows, eng, board, args)
    if not hw:
        return None
    pname, sw = find_primary(rows, eng, board, args)
    mn, note = crossover(hw, sw)
    ha, hb, he = fit(hw)
    sa, sb, se = fit(sw)
    v = dict(MIN_BYTES=mn, HW_FIXED_NS=max(1, int(round(ha * 1000))), HW_NS_PER_KIB=int(round(hb * 1024 * 1000)),
             SW_FIXED_NS=int(round(sa * 1000)), SW_NS_PER_KIB=int(round(sb * 1024 * 1000)), MAX_WAIT_US=args.max_wait_us)
    return dict(board=board, engine=eng, primary=pname, values=v, note=note, hw_paths=sorted(set(who.values())),
                fit_err=(he, se), hw=hw, sw=sw)


def render_config(text, results, config):
    out = text
    for res in results:
        pre = "PQ_HWQ_%s_%s_" % (PRESETS[res["board"]], res["engine"])
        for f in FIELDS:
            pat = re.compile(r"^(#define\s+%s%s\s+)(\d+)(UL)?\s*$" % (re.escape(pre), f), re.M)
            if len(pat.findall(out)) != 1:
                raise Fail("%s: expected exactly one '#define %s%s <n>UL' line" % (config, pre, f))
            out = pat.sub(lambda m: "%s%d%s" % (m.group(1), res["values"][f], "UL"), out)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("summary")
    ap.add_argument("--board", action="append", help="only this board (repeatable); default every board in the file")
    ap.add_argument("--engine", choices=["aes", "keccak", "both"], default="both")
    ap.add_argument("--primary-aes"); ap.add_argument("--primary-keccak")
    ap.add_argument("--hw-aes", default=",".join(ENGINES["AES"]["hw"])); ap.add_argument("--hw-keccak", default=",".join(ENGINES["KECCAK"]["hw"]))
    ap.add_argument("--sessions", type=int, default=1, help="session count of the rows used (default 1: one call's own time)")
    ap.add_argument("--alignment", default="aligned64")
    ap.add_argument("--max-wait-us", type=int, default=2000, help="hard cap on one wait, microseconds (default 2000)")
    ap.add_argument("--config", default=CONFIG, help="board_config.h to read (default: the repo's)")
    ap.add_argument("--patch-out", help="write a unified diff of board_config.h to this file")
    ap.add_argument("--apply", action="store_true", help="edit board_config.h in place")
    a = ap.parse_args(argv)
    config = a.config
    try:
        if a.max_wait_us < 0:
            raise Fail("--max-wait-us must be >= 0")
        rows = read_rows(a.summary)
        boards = a.board or sorted({r["board"] for r in rows})
        engines = ["AES", "KECCAK"] if a.engine == "both" else [a.engine.upper()]
        results, skipped = [], []
        for b in boards:
            if b not in PRESETS:
                skipped.append("%s: not a preset of board_config.h (%s), nothing to write" % (b, ", ".join(PRESETS)))
                continue
            for eng in engines:
                r = calibrate(rows, b, eng, a)
                if r is None:
                    skipped.append("%s/%s: no hardware rows in the file, left as it is" % (b, eng))
                else:
                    results.append(r)
        if not results:
            raise Fail("nothing calibrated. " + " ".join(skipped))
    except Fail as e:
        print("calibrate_thresholds: %s" % e, file=sys.stderr)
        return 2
    print("%-15s %-7s %-16s %-24s %12s  %s" % ("board", "engine", "primary sw row", "hardware path(s) used", "crossover B", "model hw / sw (fixed us + us per KiB)"))
    for r in results:
        v = r["values"]
        cross = "never" if v["MIN_BYTES"] == NEVER else str(v["MIN_BYTES"])
        print("%-15s %-7s %-16s %-24s %12s  hw %.2f+%.2f  sw %.2f+%.2f  (fit err %.0f%% / %.0f%%)" % (
            r["board"], r["engine"], r["primary"], ",".join(r["hw_paths"]), cross, v["HW_FIXED_NS"] / 1000, v["HW_NS_PER_KIB"] / 1000,
            v["SW_FIXED_NS"] / 1000, v["SW_NS_PER_KIB"] / 1000, r["fit_err"][0] * 100, r["fit_err"][1] * 100))
        if r["note"]:
            print("   note: %s" % r["note"])
    for s in skipped:
        print("skipped:", s)
    try:
        with open(config) as f:
            old = f.read()
        new = render_config(old, results, config)
    except (Fail, OSError) as e:
        print("calibrate_thresholds: %s" % e, file=sys.stderr)
        return 2
    label = "hal/board_config.h"                       # repo-relative, so the patch applies with `git apply` from the repo root
    diff = "".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True), "a/" + label, "b/" + label, n=1))
    if a.patch_out:
        with open(a.patch_out, "w") as f:
            f.write(diff)
        print("patch written to %s (%s)" % (a.patch_out, "no change" if not diff else "git apply it from the repo root"))
    if a.apply:
        with open(config, "w") as f:
            f.write(new)
        print("%s updated" % config)
    return 0


if __name__ == "__main__":
    sys.exit(main())

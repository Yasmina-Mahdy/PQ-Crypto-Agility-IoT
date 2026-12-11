#!/usr/bin/env python3
"""Numbers behind the KR260 tuning runs in docs/hw_runs/: poll-window choice (rule b), uncached cut-off (rule c), model fit (rule d).
   python3 tools/analyze_kr260_tuning.py docs/hw_runs/2026-11-23_kr260_combined"""
import csv, math, re, sys
P = sys.argv[1] if len(sys.argv) > 1 else "docs/hw_runs/2026-11-23_kr260_combined"
RANGES = [("<4 KB", [16, 64, 256, 1024], 1.05), ("4-16 KB", [4096, 16384], 1.10), (">16 KB", [65536], 1.10)]

def poll_window():
    rows = [r for r in csv.DictReader(open(P + "_pollwin_grid/summary.csv"))
            if r["backend"].startswith("dma_irq:") and r["direction"] == "enc" and r["aad_bytes"] == "0"]
    for sess in ("1", "4"):
        d = {}
        for r in rows:
            if r["sessions"] == sess:
                d[(r["backend"][8:], int(r["size_bytes"]))] = (float(r["lat_p50_us"]), float(r["cpu_fraction"]))
        modes = sorted({m for m, _ in d})
        print("\n### Poll window, sessions=%s (latency p50 us / cpu_fraction; ratio = latency vs `poll`)" % sess)
        print("| mode | " + " | ".join(str(s) for _, ss, _ in RANGES for s in ss) + " |")
        print("|---|" + "---|" * sum(len(ss) for _, ss, _ in RANGES))
        for m in modes:
            print("| %s | " % m + " | ".join("%.1f / %.3f" % d[(m, s)] for _, ss, _ in RANGES for s in ss) + " |")
        print("\n| range | limit | " + " | ".join(modes) + " | winner |")
        print("|---|---|" + "---|" * (len(modes) + 1))
        for name, ss, lim in RANGES:
            cells, ok = [], {}
            for m in modes:
                worst = max(d[(m, s)][0] / d[("poll", s)][0] for s in ss)
                cpu = sum(d[(m, s)][1] for s in ss) / len(ss)
                good = worst <= lim
                cells.append("%.2fx cpu %.3f%s" % (worst, cpu, "" if good else " X"))
                if good: ok[m] = cpu
            best = min(ok.values())
            tied = sorted(m for m, c in ok.items() if c <= best + 0.01)
            print("| %s | %.0f%% | %s | %s |" % (name, (lim - 1) * 100, " | ".join(cells), "tie within 0.01 cpu: " + ",".join(tied)))

def uncached():
    def load(v):
        out = {}
        for line in open(P + "_percall/summary.txt").read().split("== ")[1:]:
            name, body = line.split("\n", 1)
            for l in body.splitlines()[1:]:
                f = l.split()
                if len(f) > 3: out[(name.strip(), f[0], int(f[1]))] = float(f[2])
        return out
    d = load(0)
    print("\n### Uncached alias (variants 05_owner_user = cached + user maintenance, 06_owner_user_alias2048 = alias below 2048 B), median us")
    print("| engine | bytes | cached+user | alias | alias/cached |"); print("|---|---|---|---|---|")
    for e in ("aes", "keccak"):
        for b in (16, 64, 256, 1024):
            c, a = d[("05_owner_user", e, b)], d[("06_owner_user_alias2048", e, b)]
            print("| %s | %d | %.3f | %.3f | %.3f |" % (e, b, c, a, a / c))

def model():
    prof = {}
    for l in open(P + "_pollwin_grid/run.log", errors="replace"):
        m = re.match(r"dma_profile\[dma_poll enc (\d+) B x1\].*?copy_in=([\d.]+) us.*?sync=([\d.]+) us.*?wait=([\d.]+) us", l)
        if m:
            prof[int(m.group(1))] = (float(m.group(4)), float(m.group(2)), float(m.group(3)))
    (w1, ci1, sy1), (w2, ci2, sy2) = prof[16384], prof[65536]
    blocks = (65536 - 16384) / 16
    cyc = (w2 - w1) / blocks * 100.0
    setup = w1 - (w2 - w1) / blocks * (16384 / 16 + 1)
    print("\n### AES model fit (PQ_DMA_PROFILE wait, dma_poll enc, 1 session)\nwait(16 KiB)=%.2f us, wait(64 KiB)=%.2f us -> %.4f us/block = %.2f cycles/block at 100 MHz (RTL floor 1.0; old model 3.0); intercept (setup) %.2f us (old 3.0)" % (w1, w2, (w2 - w1) / blocks, cyc, setup))
    k = {}
    for r in csv.DictReader(open(P + "_keccak_small/summary.csv")):          # first row per size (SHA3-256), 1 session
        if r["backend"] == "keccak_hw" and r["sessions"] == "1":
            k.setdefault(int(r["size_bytes"]), float(r["size_bytes"]) / float(r["median"]))
    kb = (65536 - 16384) / 136
    slope = (k[65536] - k[16384]) / kb
    cpy = (ci2 - ci1) / kb
    syn = (sy2 - sy1) / kb / 4.0   # AES syncs 4 x the size (sync_bytes = 4 x 64 KiB), Keccak cleans the input once
    job = slope - cpy - syn
    print("\n### Keccak model fit (keccak_hw call time, 1 session)\ncall(16 KiB)=%.2f us, call(64 KiB)=%.2f us -> %.4f us per 136 B block; minus copy-in slope %.4f and cache-clean slope %.4f (both from the AES profile, same buffer path) = %.4f us/block = %.1f cycles at 250 MHz (RTL: serial 45, overlapped 27; old model 45)" % (k[16384], k[65536], slope, cpy, syn, job, job * 250.0))

poll_window(); uncached(); model()

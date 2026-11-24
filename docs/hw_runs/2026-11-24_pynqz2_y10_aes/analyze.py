#!/usr/bin/env python3
"""Y10 analysis: medians over the 3 reps of the per-call median latency; MB/s = size / median latency; fixed overhead = latency at 16 B;
slope = (lat(65536) - lat(4096)) / (61440 B); crossover = size where the hardware median latency drops below the software one (linear interpolation between the measured sizes)."""
import csv, glob, os, statistics as st
R = os.path.dirname(os.path.abspath(__file__))
P = [("sw_openssl", "software OpenSSL 3.5.5"), ("dma_fast_copy", "DMA, fast copy (default)"), ("dma_word_copy", "DMA, word-wise copy (F2)"), ("axi_lite", "AXI-Lite"), ("dma_cached", "DMA, cached buffer (extra)")]
d = {}
for k, _ in P:
    for r in csv.reader(l for l in open(os.path.join(R, k + ".csv")) if not l.startswith("#") and not l.startswith("path")):
        d.setdefault((k, r[1], int(r[2])), []).append(r)
sizes = sorted({s for (_, _, s) in d}); out = []
def lat(k, dr, s): return st.median(float(x[5]) for x in d[(k, dr, s)])
def cpu(k, dr, s): return st.median(float(x[11]) for x in d[(k, dr, s)])
def cpuop(k, dr, s): return st.median(float(x[10]) for x in d[(k, dr, s)])
for dr, DN in (("enc", "ENCRYPT"), ("dec", "DECRYPT")):
    out.append("### %s: median latency per call in us (tag included), MB/s = size / latency\n" % DN)
    out.append("| size B | " + " | ".join(n for _, n in P) + " |\n|---|" + "---|" * len(P))
    for s in sizes:
        out.append("| %d | " % s + " | ".join("%.1f us / %.2f MB/s" % (lat(k, dr, s), s / lat(k, dr, s)) for k, _ in P) + " |")
    out.append("")
    out.append("Spread (p10-p90 of the per-call latency, median over reps) at 64 KiB: " + "; ".join("%s %.0f-%.0f us" % (n, st.median(float(x[6]) for x in d[(k, dr, 65536)]), st.median(float(x[7]) for x in d[(k, dr, 65536)])) for k, n in P) + "\n")
    out.append("Fixed per-call overhead (latency at 16 B), slope (us per KiB, 4 KiB -> 64 KiB), crossover vs software (smallest measured size from which hardware is faster, interpolated), speed-up at 64 KiB:\n")
    out.append("| path | fixed us | slope us/KiB | crossover vs software | speed-up at 64 KiB (sw / hw latency) | speed-up at 1500 B |\n|---|---|---|---|---|---|")
    for k, n in P:
        slope = (lat(k, dr, 65536) - lat(k, dr, 4096)) / 60.0
        if k == "sw_openssl": cx = "reference"
        else:
            diff = [lat(k, dr, x) - lat("sw_openssl", dr, x) for x in sizes]      # < 0: hardware faster
            def cross(i):                                                           # size between sizes[i] and sizes[i+1] where diff changes sign
                a, b = sizes[i], sizes[i + 1]; return round(a + (b - a) * diff[i] / (diff[i] - diff[i + 1]))
            if all(x < 0 for x in diff): cx = "hardware faster at every measured size (16 B to 64 KiB)"
            elif all(x > 0 for x in diff): cx = "software faster at every measured size"
            elif diff[0] < 0:
                up = next(i for i in range(len(sizes) - 1) if diff[i] < 0 <= diff[i + 1])
                cx = "hardware faster ONLY below about %d B; software is faster from %d B up" % (cross(up), sizes[up + 1])
            else:
                lo = next(i for i in range(len(sizes) - 1) if diff[i] >= 0 > diff[i + 1])
                cx = "software faster below about %d B (hardware slower at %d B); hardware faster from %d B up" % (cross(lo), sizes[lo], sizes[lo + 1])
        out.append("| %s | %.1f | %.1f | %s | %.2fx | %.2fx |" % (n, lat(k, dr, 16), slope, cx, lat("sw_openssl", dr, 65536) / lat(k, dr, 65536), lat("sw_openssl", dr, 1500) / lat(k, dr, 1500)))
    out.append("")
out.append("### CPU time per MB processed (user + system, getrusage over the timed loop), ms per MB; per call in us\n")
out.append("| path | dir | 4096 B ms/MB | 64 KiB ms/MB | 64 KiB cpu us/call | 64 KiB wall us/call | cpu / wall |\n|---|---|---|---|---|---|---|")
for k, n in P:
    for dr in ("enc", "dec"):
        out.append("| %s | %s | %.1f | %.1f | %.0f | %.0f | %.0f %% |" % (n, dr, cpu(k, dr, 4096), cpu(k, dr, 65536), cpuop(k, dr, 65536), lat(k, dr, 65536), 100 * cpuop(k, dr, 65536) / lat(k, dr, 65536)))
open(os.path.join(R, "tables.md"), "w").write("\n".join(out) + "\n"); print("\n".join(out))

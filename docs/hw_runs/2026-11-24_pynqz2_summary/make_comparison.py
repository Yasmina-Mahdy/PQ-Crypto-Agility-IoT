#!/usr/bin/env python3
"""Builds COMPARISON.md from the run folders of both boards. Usage: make_comparison.py KR260_HW_RUNS_DIR PYNQ_HW_RUNS_DIR OUT.md
KR260 runs are the ones of 2026-11-23/24 on staging 284243e/252177f (baseline = static OpenSSL / liboqs, aarch64); PYNQ runs are 2026-11-24 on staging fe2aecf (armv7)."""
import csv, os, sys, statistics as st
KR, PY, OUT = sys.argv[1:4]
def rd(base, path): return list(csv.DictReader(l for l in open(os.path.join(base, path)) if not l.startswith("#")))
L = []
def tbl(head, rows):
    L.append("| " + " | ".join(head) + " |"); L.append("|" + "---|" * len(head))
    for r in rows: L.append("| " + " | ".join(str(x) for x in r) + " |")
    L.append("")
L.append("# KR260 vs PYNQ-Z2: what the FPGA gives on a big and on a small CPU (2026-11-24)\n")
L.append("KR260 = Kria K26, 4x Cortex-A53 ~1.3 GHz, aarch64, PL: AES 100 MHz + Keccak 250 MHz. PYNQ-Z2 = 2x Cortex-A9 650 MHz, armv7, 512 MB, PL: AES 100 MHz + Keccak 58.82 MHz, 78 % of the LUTs. Both: combined AES-GCM + Keccak bitstream, polling (the PYNQ image has no UIO nodes, so no interrupt path), the unaccelerated software baseline (static OpenSSL 3.5.5, liboqs 0.15.0 with ARM AES/SHA off; no NEON liboqs on armv7). Speed-up = software / hardware (>1 means the FPGA is faster). Each table names the run folders (under docs/hw_runs/) that its numbers come from. Methods differ slightly between boards where noted; read the notes under each table before comparing across boards.\n")
# ---------------- AES
L.append("## 1. AES-256-GCM: throughput, latency, CPU per MB, crossover\n")
ka = rd(KR, "2026-11-24_kr260_c_aes_decrypt/summary.csv")
def kv(b, d, s, col="MBps_median"): return float([x for x in ka if x["backend"] == b and x["direction"] == d and int(x["size_bytes"]) == s][0][col])
yy = {}
for k in ("sw_openssl", "dma_fast_copy", "dma_word_copy", "axi_lite"):
    for r in csv.reader(l for l in open(os.path.join(PY, "2026-11-24_pynqz2_y10_aes", k + ".csv")) if not l.startswith("#") and not l.startswith("path")):
        yy.setdefault((k, r[1], int(r[2])), []).append(r)
def pv(k, d, s): return st.median(float(x[5]) for x in yy[(k, d, s)])      # per-call median latency us
# like-for-like: the SAME tool (pqbench, tools/pq_benchmark.py) on both boards; PYNQ Y5 has encrypt only
y5 = {(x["backend"], int(x["size_bytes"])): x for x in rd(PY, "2026-11-24_pynqz2_y5_benchmark/main/summary.csv") if x["section"] == "aes_grid" and x["sessions"] == "1" and x["direction"] == "enc"}
L.append("### 1a. Like-for-like across boards: pqbench, 1 session, ENCRYPT, hardware forced, software = static OpenSSL 3.5.5 baseline (armcap 0x1)\n")
rows = []; lat = []
for s in (16, 64, 256, 1024, 4096, 65536):
    ks, kh = kv("openssl", "enc", s), kv("dma_poll", "enc", s)
    ps, ph = float(y5[("openssl", s)]["median"]), float(y5[("dma_poll", s)]["median"])
    pa = float(y5[("axi_lite", s)]["median"])
    rows.append([s, "%.2f" % ks, "%.2f" % kh, "%.2fx" % (kh / ks), "%.2f" % ps, "%.2f" % ph, "%.2fx" % (ph / ps), "%.2f (%.2fx)" % (pa, pa / ps)])
    lat.append([s, "%.1f / %.1f" % (kv("openssl", "enc", s, "lat_p50_us_median"), kv("dma_poll", "enc", s, "lat_p50_us_median")), "%.1f / %.1f" % (float(y5[("openssl", s)]["lat_p50_us"]), float(y5[("dma_poll", s)]["lat_p50_us"]))])
tbl(["size B", "KR260 software MB/s", "KR260 FPGA DMA poll MB/s", "KR260 speed-up", "PYNQ software MB/s", "PYNQ FPGA DMA poll MB/s (fast copy)", "PYNQ speed-up", "PYNQ AXI-Lite MB/s (vs software)"], rows)
L.append("Per-call latency p50, microseconds, software / FPGA DMA (same tool):\n")
tbl(["size B", "KR260 sw / FPGA", "PYNQ sw / FPGA"], lat)
xs = [s for s in (16, 64, 256, 1024, 4096, 65536) if float(y5[("dma_poll", s)]["median"]) > float(y5[("openssl", s)]["median"])]
L.append("In this like-for-like view the PYNQ FPGA (DMA) is %s than the software baseline from %d B up; the KR260's DMA path wins from 256 B. The KR260 speed-up at 64 KiB (%.1fx) is about twice the PYNQ's (%.1fx): the KR260's FPGA moves 604 MB/s, the PYNQ's %.0f MB/s (its AXI side and CPU copies are slower), while the A9's software AES (%.1f MB/s) is %.1fx slower than the A53's (%.1f MB/s).\n" % ("faster" if xs else "slower", xs[0] if xs else 0, kv("dma_poll", "enc", 65536) / kv("openssl", "enc", 65536), float(y5[("dma_poll", 65536)]["median"]) / float(y5[("openssl", 65536)]["median"]), float(y5[("dma_poll", 65536)]["median"]), float(y5[("openssl", 65536)]["median"]), kv("openssl", "enc", 65536) / float(y5[("openssl", 65536)]["median"]), kv("openssl", "enc", 65536)))
L.append("### 1b. PYNQ through the HAL entry points (aes_y10, encrypt AND decrypt): the path the gateway uses\n")
L.append("NOT comparable to the KR260 table above: here the software row is the HAL's software backend, which sets up an OpenSSL context per call (39.5 us per 16 B call here against 8.9 us in pqbench on the same board), so the FPGA looks better at small sizes than in 1a. No equivalent measurement exists for the KR260.\n")
rows = []
for d, dn in (("enc", "encrypt"), ("dec", "decrypt")):
    for s in (16, 256, 1500, 4096, 65536):
        ps, ph = s / pv("sw_openssl", d, s), s / pv("dma_fast_copy", d, s)
        rows.append([dn, s, "%.2f" % ps, "%.2f" % ph, "%.2fx" % (ph / ps), "%.1f / %.1f" % (pv("sw_openssl", d, s), pv("dma_fast_copy", d, s)), "%.2f" % (s / pv("dma_word_copy", d, s)), "%.2f" % (s / pv("axi_lite", d, s))])
tbl(["dir", "size B", "PYNQ software MB/s", "PYNQ DMA fast copy MB/s", "speed-up", "latency sw / FPGA us", "DMA word-wise copy MB/s", "AXI-Lite MB/s"], rows)
kc = {r["label"]: r for r in rd(KR, "2026-11-24_kr260_aes_cpu_power/summary.csv")}
cp = lambda k, s: st.median(float(x[11]) for x in yy[(k, "enc", s)])
cx = []
for dn in ("enc", "dec"):
    xs = [s for s in (16, 64, 256, 1024, 1500, 4096, 65536) if kv("dma_poll", dn, s) > kv("openssl", dn, s)]
    cx.append("%s: FPGA faster from %d B up (slower below)" % (dn, xs[0]) if xs and xs[0] != 16 else "%s: FPGA faster at every size" % dn)
L.append("CPU per MB at 64 KiB (user+sys, encrypt): KR260 software %.2f ms/MB, FPGA DMA poll %.2f ms/MB (%.1fx less); PYNQ software %.1f ms/MB, FPGA DMA fast copy %.1f ms/MB (%.1fx less), DMA word-wise copy %.1f ms/MB, AXI-Lite %.1f ms/MB (more than software). On both boards the CPU is busy during the hardware job (polling): cpu/wall 100 %%.\n" % (
    float(kc["sw_openssl_baseline"]["cpu_s_per_MB"]) * 1e3, float(kc["hw_dma_poll"]["cpu_s_per_MB"]) * 1e3, float(kc["sw_openssl_baseline"]["cpu_s_per_MB"]) / float(kc["hw_dma_poll"]["cpu_s_per_MB"]),
    cp("sw_openssl", 65536), cp("dma_fast_copy", 65536), cp("sw_openssl", 65536) / cp("dma_fast_copy", 65536), cp("dma_word_copy", 65536), cp("axi_lite", 65536)))
L.append("Crossover (FPGA DMA vs software): KR260 (pqbench): %s. PYNQ pqbench (1a): see the table, the DMA wins from %s. PYNQ via the HAL (1b): DMA with the fast copy wins at every size measured (16 B to 64 KiB, because the HAL's software path pays about 30 us more per call than pqbench's); the word-wise copy also wins at every size but only 2.2x at 64 KiB; **AXI-Lite wins only below about 170 B and is 2.9x SLOWER than software at 64 KiB (3.7 vs 11 MB/s)**; the cached DMA mode loses below about 80 B. The calibrated PYNQ AES cut-off (208 B) came from the pqbench row (1a view).\n" % ("; ".join(cx), "%d B up" % xs[0] if xs else "no size"))
L.append("Sources: KR260 `2026-11-24_kr260_c_aes_decrypt` (pqbench, 5 x 0.3 s per cell, pinned core 2, baseline = OpenSSL with OPENSSL_armcap=0x1), `2026-11-24_kr260_aes_cpu_power` (CPU per MB). PYNQ 1a: `2026-11-24_pynqz2_y5_benchmark/main` (the same pqbench tool, 5 x 0.3 s, KECCAK_MIN_HW_BYTES=0, hardware forced). PYNQ 1b and CPU per MB: `2026-11-24_pynqz2_y10_aes` (aes_y10: per-call timing of the HAL software / DMA / AXI-Lite entry points, 3 reps, pinned core 1). CPU per MB for the KR260 is pqbench cpu_fraction / MB/s; for the PYNQ getrusage over the loop.\n")
# ---------------- PQC
L.append("## 2. Keccak / ML-KEM-768 / ML-DSA-65 per operation (liboqs baseline, microseconds, median of 5 run medians)\n")
def pq(base, path): return {(x["config"], x["op"]): x for x in rd(base, path)}
k_sw = pq(KR, "2026-11-24_kr260_pqc/latency_summary.csv"); k_def = pq(KR, "2026-11-24_kr260_c_pqc_288/latency_summary.csv")
p_all = pq(PY, "2026-11-24_pynqz2_y8y9_pqc/latency_summary.csv")
rows = []
for op, n in (("kem_keygen", "ML-KEM-768 keygen"), ("kem_encaps", "ML-KEM-768 encaps"), ("kem_decaps", "ML-KEM-768 decaps"), ("sig_keygen", "ML-DSA-65 keygen"), ("sig_sign", "ML-DSA-65 sign"), ("sig_verify", "ML-DSA-65 verify")):
    a, b, c = float(k_sw[("sw_liboqs_native", op)]["median_us"]), float(k_def[("hw_default", op)]["median_us"]), float(k_sw[("hw_forced", op)]["median_us"])
    e, f, g = float(p_all[("sw_liboqs_native", op)]["median_us"]), float(p_all[("hw_calibrated_default", op)]["median_us"]), float(p_all[("hw_forced", op)]["median_us"])
    rows.append([n, "%.0f" % a, "%.0f (%.2fx)" % (b, a / b), "%.0f (%.2fx)" % (c, a / c), "%.0f" % e, "%.0f (%.2fx)" % (f, e / f), "%.0f (%.2fx)" % (g, e / g), "%.1fx" % (e / a)])
tbl(["operation", "KR260 software", "KR260 default (288 B cut-off) (speed-up)", "KR260 forced HW (speed-up)", "PYNQ software", "PYNQ default (0 B cut-off) (speed-up)", "PYNQ forced HW (speed-up)", "PYNQ sw / KR260 sw"], rows)
L.append("Keccak share of the operation: KR260 (perf cycles, liboqs native, `2026-11-24_kr260_pqc` / `_c_pqc_288`): ML-KEM-768 57-61 %, ML-DSA-65 11-33 % (reference numbers of the brief). PYNQ (direct timing of the HAL Keccak calls with the timer overhead subtracted, HAL software routing, `2026-11-24_pynqz2_y8y9_pqc/keccak_share.csv`): ML-KEM 55-63 %, ML-DSA 46-67 % - a different method (no perf on the PYNQ; liboqs' own Keccak cannot be wrapped), so only roughly comparable. With the FPGA on the CPU spends 37-50 % (ML-KEM) and 24-47 % (ML-DSA) of the operation inside the HAL Keccak call (copies, start, wait).\n")
L.append("Reading: on the KR260 the default routing (288 B cut-off) is about neutral (0.98-1.08x); forced hardware makes ML-KEM keygen/encaps 6 % slower (0.94x) and saves 11 % on ML-DSA keygen/verify and 4 % on sign, as the brief's reference numbers say (~10 % saved on ML-DSA, ~7 % slower ML-KEM). On the PYNQ's slow A9 the software Keccak is so slow that the FPGA wins everywhere: ML-KEM 1.38-1.44x, ML-DSA keygen/verify 1.67x, sign 1.3x (wide spread). Per-call: the hardware Keccak call takes 13.4 us (16 B) to 68 us (4 KiB) against software 18.8 us to 541 us on the PYNQ (`2026-11-24_pynqz2_y8y9_pqc/percall_default.csv`).\n")
# ---------------- FPGA cost
L.append("## 3. FPGA cost (whole combined design, Vivado 2022.1 reports in the repo; power not measured on the PYNQ)\n")
tbl(["", "KR260 (xck26)", "PYNQ-Z2 (xc7z020)"], [["LUT", "40,881 / 117,120 = 34.9 %", "41,496 / 53,200 = 78.0 %"], ["FF", "32,712 = 14.0 %", "30,098 / 106,400 = 28.3 %"], ["BRAM tiles", "8 = 5.6 %", "8 = 5.7 %"], ["DSP", "0", "0"],
    ["clocks achieved (AES / Keccak)", "99.999999 / 249.999998 MHz", "100.000000 / 58.823529 MHz"], ["worst slack WNS (AES clock / Keccak clock)", "+3.264 / +0.438 ns", "+0.388 / +1.249 ns"], ["power", "board 3.62 W idle with the design (INA260), not FPGA-only", "not measured (no sensor)"]])
L.append("Sources: `2026-11-24_kr260_fpga_cost`, `2026-11-24_pynqz2_y11_fpga_cost` (bitstream sha256 checked against the loaded file). The same RTL uses 2.2x the share of the PYNQ's LUTs, and its AES clock has only 0.39 ns of slack.\n")
# ---------------- e2e
L.append("## 4. End to end through the gateway, ONE device, LOCAL RIG (device, echo servers and gateway on the same board)\n")
def e3(base, path): return {(x["fpga"], x["mode"]): x for x in rd(base, path)}
ke, pe = e3(KR, "2026-11-24_kr260_c_e2e_single/e3_handshake.csv"), e3(PY, "2026-11-24_pynqz2_y12_e2e_single/e2e_results/e3_handshake.csv")
rows = []
for m in ("classical", "pq"):
    kon, koff, pon, poff = ke[("fpga_on", m)], ke[("fpga_off", m)], pe[("fpga_on", m)], pe[("fpga_off", m)]
    rows.append([m + " handshake p50 / p99 ms (device side)", "%.1f / %.1f" % (float(kon["hs_p50_ms"]), float(kon["hs_p99_ms"])), "%.1f / %.1f" % (float(koff["hs_p50_ms"]), float(koff["hs_p99_ms"])), "%.2fx" % (float(koff["hs_p50_ms"]) / float(kon["hs_p50_ms"])),
                 "%.1f / %.1f" % (float(pon["hs_p50_ms"]), float(pon["hs_p99_ms"])), "%.1f / %.1f" % (float(poff["hs_p50_ms"]), float(poff["hs_p99_ms"])), "%.2fx" % (float(poff["hs_p50_ms"]) / float(pon["hs_p50_ms"]))])
    rows.append([m + " gateway CPU per handshake p50 ms", kon["gw_cpu_p50_ms_all"][:5], koff["gw_cpu_p50_ms_all"][:5], "%.2fx" % (float(koff["gw_cpu_p50_ms_all"]) / float(kon["gw_cpu_p50_ms_all"])), pon["gw_cpu_p50_ms_all"][:5], poff["gw_cpu_p50_ms_all"][:5], "%.2fx" % (float(poff["gw_cpu_p50_ms_all"]) / float(pon["gw_cpu_p50_ms_all"]))])
k1 = {(x["pass"], x["fpga"], x["record_B"]): x for x in rd(KR, "2026-11-24_kr260_c_e2e_single/e1_records.csv")}
p1 = {(x["pass"], x["fpga"], x["record_B"]): x for x in rd(PY, "2026-11-24_pynqz2_y12_e2e_single/e2e_results/e1_records.csv")}
for lab, key, col in (("E1 1500 B record RTT p50 ms (latency pass)", "latency", "rtt_p50_ms"), ("E1 1500 B gateway CPU avg % (latency pass)", "latency", "gw_cpu_avg_pct"), ("E1 1500 B echoes/s (goodput pass)", "goodput", "echo_per_s")):
    a, b, c, d = (float(k1[(key, "fpga_on", "1500")][col]), float(k1[(key, "fpga_off", "1500")][col]), float(p1[(key, "fpga_on", "1500")][col]), float(p1[(key, "fpga_off", "1500")][col]))
    rows.append([lab, "%.2f" % a, "%.2f" % b, "%.2fx" % (b / a), "%.2f" % c, "%.2f" % d, "%.2fx" % (d / c)])
tbl(["metric", "KR260 FPGA on", "KR260 FPGA off", "KR260 speed-up (off / on)", "PYNQ FPGA on", "PYNQ FPGA off", "PYNQ speed-up (off / on)"], rows)
L.append("Sources: KR260 `2026-11-24_kr260_c_e2e_single`; PYNQ `2026-11-24_pynqz2_y12_e2e_single`. FPGA on = AES via the HAL (--aes-hw) + Keccak on the FPGA with each board's cut-offs (KR260 64 B / 288 B, PYNQ 208 B / 0 B), queue on; off = software AES and Keccak. Local rig: the simulated device competes for the same cores. Different local patches/staging commits (KR260 284243e, PYNQ fe2aecf). The PQ handshake speed-up is bigger on the PYNQ (1.50x p50, gateway CPU 2.6x) than on the KR260 (1.10x p50, 1.42x gateway CPU); the classical handshake is unchanged on both.\n")
# ---------------- E4
L.append("## 5. Multi-session limit (E4 ramp, local rig, devices share the cores with the gateway)\n")
kl = {x["mode"]: x for x in rd(KR, "2026-11-23_e2e_e1_e8/e4_limits.csv")}
pl = {f: {x["mode"]: x for x in rd(PY, "2026-11-24_pynqz2_y13_e4_ramp/e4_fpga_%s/e4_limits.csv" % f)} for f in ("on", "off")}
rows = []
for m in ("pq", "classical"):
    rows.append([m, "%s (fails at %s: %s)" % (kl[m]["largest_ok"], kl[m]["first_failing"], kl[m]["reason"]), "not run", "%s (fails at %s: %s)" % (pl["on"][m]["largest_ok"], pl["on"][m]["first_failing"], pl["on"][m]["reason"]), "%s (fails at %s: %s)" % (pl["off"][m]["largest_ok"], pl["off"][m]["first_failing"], pl["off"][m]["reason"])])
tbl(["handshakes", "KR260 FPGA on: largest fleet OK", "KR260 FPGA off", "PYNQ FPGA on: largest fleet OK", "PYNQ FPGA off: largest fleet OK"], rows)
L.append("Sources: KR260 `2026-11-23_e2e_e1_e8` (full E1-E8 suite of 2026-11-23, FPGA on, ramp from 128; an earlier staging/HAL build than the add-on session); PYNQ `2026-11-24_pynqz2_y13_e4_ramp` (ramp from 4, FPGA on and off). Break rule in both: success < 95 % or handshake p99 > 5 s (or resource errors / memory). The KR260 FPGA-off ramp was not run. The KR260 limit is 256 devices (4 cores), the PYNQ 64 (2 cores at half the clock) for FPGA on; on the PYNQ the FPGA doubles the PQ limit (32 -> 64) and leaves the classical limit unchanged (64). The ramp steps are powers of two, so each 'largest OK' is within a factor of two of the true limit. Memory was never limiting on the PYNQ (MemAvailable >= 311 MB).\n")
L.append("## 6. Not run / not measured\n\n- PYNQ interrupt (UIO) path: not available on this image; polling only. PYNQ power: not measured. KR260 E4 with the FPGA off: not run. PYNQ: E2, E5-E8, the real-ESP32 test and the poll-mode sweep were not run. Cut-offs were calibrated once (Y6) against the pqbench OpenSSL row and not re-derived against the HAL software row (see section 1).\n")
open(OUT, "w").write("\n".join(L) + "\n"); print("wrote", OUT, len(L), "lines")

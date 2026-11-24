# PYNQ-Z2: all tests, all results, software vs hardware (session of 2026-11-24)

Board: PYNQ-Z2, Zynq-7020, 2x Cortex-A9 650 MHz (fixed, no cpufreq), armv7, 512 MB, kernel 6.6.10-xilinx, no AES/PMULL/SHA instructions. Design: our COMBINED AES-GCM + Keccak bitstream `pq_combined_z2.bit` (sha256 058509b7244d63260b849b11ea34648dcf07b1fd88c1587a81c21addc8d9f9ef), loaded only with tools/load_overlay.py; FCLK0 100.000000 MHz (AES), FCLK1 58.823529 MHz (Keccak). Polling only: this image creates no UIO devices, so there is no interrupt path. Software baseline = static OpenSSL 3.5.5 (NEON on, armcap 0x1, `verified=yes`) and liboqs 0.15.0 (no NEON on armv7, ARM AES/SHA2/SHA3 off), built on the board. Code: staging 198cb09 (bring-up), 2ea1b72 (PR #31 + #33), fe2aecf (PR #34, the build used for Y6-Y13). Every hardware command ran as `sudo env PQ_BOARD=pynqz2 ...`, one process at a time. Per-step details and raw data: the run folders `docs/hw_runs/2026-11-24_pynqz2_*` (listed in docs/hw_runs/MANIFEST.txt); the KR260 side-by-side is in section 7 (COMPARISON.md).

## 1. Software vs hardware at a glance (PYNQ-Z2)

Speed-up = software / hardware; >1 means the FPGA is faster. Every row names the run folder it comes from.

| area | software | hardware (FPGA) | result | source |
|---|---|---|---|---|
| AES-256-GCM 64 KiB encrypt, same tool as the KR260 (pqbench, DMA fast copy) | 10.1 MB/s | 127.3 MB/s | **12.6x** | y5_benchmark |
| AES-256-GCM 64 KiB through the HAL entry points (encrypt / decrypt) | 11.0 / 11.1 MB/s | 118.7 / 112.0 MB/s | **10.8x / 10.1x** | y10_aes |
| AES CPU time per MB at 64 KiB (user+sys; the CPU polls, so cpu = wall) | 91 ms/MB | 8.5 ms/MB | **10.7x less** | y10_aes |
| AES, small messages (pqbench) | 16 B: 1.79 MB/s; 64 B: 4.66 | 0.63; 2.49 | **FPGA slower below 256 B** (wins from 256 B: 1.18x, 1 KiB 3.1x, 4 KiB 7.3x) | y5_benchmark |
| AES, small messages (HAL path: software sets up OpenSSL per call, ~39 us at 16 B) | 16 B: 39.5 us | 16.7 us | FPGA faster from 16 B (2.4x) | y10_aes |
| AES over AXI-Lite (no DMA) | 11.0 MB/s at 64 KiB | 3.7 MB/s | **FPGA SLOWER (0.34x) above about 170 B**; only faster below | y10_aes |
| AES DMA with the old word-wise copy (F2) | 11.0 MB/s | 24.3 MB/s | 2.2x (the fast copy is 4.9x better than this) | y10_aes, dma-diag, dma-copy |
| Keccak (SHA3-256 etc.) raw hashing, 4 KiB message | 9.12 MB/s | 55.97 MB/s | **6.1x**; at 16 B 1.2x | y5_benchmark |
| ML-KEM-768 keygen / encaps / decaps | 1233 / 1358 / 1692 us | 858 / 984 / 1177 us | **1.44x / 1.38x / 1.44x** | y8y9_pqc |
| ML-DSA-65 keygen / sign / verify | 4800 / 12620 / 4777 us | 2862 / 9659 / 2858 us | **1.68x / 1.31x / 1.67x** | y8y9_pqc |
| Keccak share of an operation (software HAL routing, direct timing) | ML-KEM 55-63 %, ML-DSA 46-67 % | with FPGA: ML-KEM 37-50 %, ML-DSA 24-47 % of the time inside the HAL Keccak call | | y8y9_pqc |
| End to end, PQ handshake, 1 device, local rig | p50 166 ms, gateway CPU 69 ms | p50 110 ms, gateway CPU 26 ms | **1.50x**, gateway CPU **2.6x** less | y12_e2e_single |
| End to end, classical handshake | 46 ms | 45 ms | no change | y12_e2e_single |
| End to end, records 256-1500 B, 1 device | RTT p50 3.6-8.2 ms | 3.4-7.7 ms | RTT -5..-7 %, gateway CPU (latency pass) -29..-40 %, throughput about equal | y12_e2e_single |
| Session ramp (E4), local rig, largest fleet that passed | PQ 32, classical 64 | PQ 64 (marginal, see section 8), classical 64 | PQ limit about 2x higher; classical unchanged | y13_e4_ramp, followup |
| FPGA resources | - | 78.0 % of the LUTs, 28.3 % FF, 5.7 % BRAM, 0 DSP; timing met (WNS +0.388 / +1.249 ns) | power not measured | y11_fpga_cost |

## 2. Test inventory (what was run, how much, result)

| step / folder | test | amount | result |
|---|---|---|---|
| y1_bringup | bitstream load + clocks + addresses (.hwh == preset), AES KAT, Keccak board test (forced) | hal_hw_test 20 1; keccak_board_test stages 0-7 (270 mode/length vectors, 30 squeeze lengths, up to 1 MiB, 48 async jobs) | pass: AES 88/88 both paths; Keccak all stages. UIO: none on this image |
| y2_libs / y3_build | baseline libraries on the board, staging build, scans | OpenSSL 3.5.5 27 min, liboqs 0.15.0 54 min; gateway, server, device_pc, HAL tests, pqbench, l2 rig built; `verified=yes` | pass; two build-script bugs found and fixed (PR #31); no crypto instructions seen by the scan (blind to OpenSSL's raw-encoded ARMv8 routines, which are unreachable: armcap_P=0); perf not installed |
| dma-diag | why DMA AES read 24 vs 135 MB/s | 4 HAL trees (cc75a49, its parent, 5a2bfff, head) x 3 reps + cached/profile variants; Keccak interaction (never / idle / busy) x uncached / cached | cause: commit 5a2bfff's 32-bit word-wise buffer copy; idle Keccak engine costs 0 % (uncached) / 4 % (cached), a busy one 8 % / 48 % |
| dma-copy | memcpy copy correctness on the real mapping; copy-mode switch | 707,070 + 471,380 x 3 checks (sizes 1-256, 1500, 4096, 65536; offsets 0-7; CPU-side 0-3; 200-300 seeds; tampered tags) | 0 mismatches, no bus error; fast copy 134.8 MB/s vs word-wise 24.3 at 64 KiB; PR #33 |
| y0_merge_rebuild | PR #31 + #33 merged, rebuilt | staging 2ea1b72 | pass, verified=yes |
| y4_correctness | hal_hw_test 200 1; Keccak forced; hw_concurrent_test 10 s; DMA sweep with fast copy | 808+808 vectors; 8 Keccak stages; 6,000 AES/Keccak calls overlapped (AES 20 % overlap); sweeps 8,190 + 16,380 checks (257-65536 B, 100 and 60 seeds) | 0 mismatches everywhere |
| y5_benchmark | full pqbench, sessions 1,2, Keccak forced, + AES rows with word-wise copy | 5 repeats x 0.3 s; 1,580 raw rows, 316 summary cells (main); 645 s | valid; libsodium AES and dma_irq skipped (no AES insns / no UIO) |
| y6_calibration | cut-offs from Y5; test fix; PR #34 | AES 208 B, Keccak 0 B; run_all_checks 70/70; board rebuilt from merged staging fe2aecf, KATs 88/88 and Keccak pass | done; the preset is now calibrated, which turns the HAL queue on by default (section 8) |
| y8y9_pqc | ML-KEM-768 / ML-DSA-65 in 4 routings; Keccak share; per-call breakdown | 120 latency runs (5 runs x 6 ops x 4 routings, 3000/1000/500/1000 iterations), 36 timed share runs, percall 2000 calls x 8 sizes | 0 failed calls, all results checked, hw_fail 0, hw_busy 0 |
| y10_aes | AES encrypt + decrypt, 5 variants | 9 sizes x 2 directions x 3 reps x 5 variants (270 timed cells), 81 known-answer checks per variant | 0 mismatches |
| y11_fpga_cost | utilization/timing from the repo reports | bitstream sha256 compared with the loaded file | 78 % LUT; power not measured |
| y12_e2e_single | E1 record sizes, E3 handshakes, FPGA on/off | 6 sizes x 2 passes (200 paced + 300 back-to-back records) x on/off; 100 handshakes x classical/PQ x on/off | 0 lost, 0 corrupted, 0 handshake failures |
| y13_e4_ramp | E4 ramp from 4 devices, FPGA on/off | 23 steps (devices 4-128), each 1 handshake + 10 records per device | limits in section 1; memory never limiting |
| followup | known-answer repeats, queue ON/OFF reruns, cut-off analyses | hal_hw_test 20 1 x5, Keccak forced x5, hal_hw_test 200 x1; 4 rig reruns | all pass; see its README |

Known-answer / correctness totals this session: no wrong ciphertext, tag or hash and no bus error in any test; the one 'known-answer failure' logged after Y12 was a bug in my script (section 8).

## 3. AES-256-GCM, software vs hardware (Y10: HAL entry points, encrypt AND decrypt)

#### ENCRYPT: median latency per call in us (tag included), MB/s = size / latency

| size B | software OpenSSL 3.5.5 | DMA, fast copy (default) | DMA, word-wise copy (F2) | AXI-Lite | DMA, cached buffer (extra) |
|---|---|---|---|---|---|
| 16 | 39.5 us / 0.40 MB/s | 16.7 us / 0.96 MB/s | 17.2 us / 0.93 MB/s | 14.7 us / 1.09 MB/s | 45.0 us / 0.36 MB/s |
| 64 | 44.4 us / 1.44 MB/s | 17.4 us / 3.69 MB/s | 19.1 us / 3.36 MB/s | 27.5 us / 2.33 MB/s | 45.8 us / 1.40 MB/s |
| 128 | 51.8 us / 2.47 MB/s | 17.7 us / 7.22 MB/s | 21.7 us / 5.90 MB/s | 44.6 us / 2.87 MB/s | 46.7 us / 2.74 MB/s |
| 256 | 63.0 us / 4.06 MB/s | 18.4 us / 13.88 MB/s | 26.7 us / 9.59 MB/s | 78.8 us / 3.25 MB/s | 48.4 us / 5.29 MB/s |
| 512 | 85.5 us / 5.99 MB/s | 21.4 us / 23.91 MB/s | 38.1 us / 13.44 MB/s | 147.1 us / 3.48 MB/s | 53.5 us / 9.57 MB/s |
| 1024 | 130.2 us / 7.87 MB/s | 24.5 us / 41.78 MB/s | 58.3 us / 17.57 MB/s | 283.9 us / 3.61 MB/s | 60.3 us / 16.98 MB/s |
| 1500 | 174.9 us / 8.58 MB/s | 27.3 us / 54.97 MB/s | 77.1 us / 19.46 MB/s | 412.1 us / 3.64 MB/s | 67.0 us / 22.40 MB/s |
| 4096 | 400.9 us / 10.22 MB/s | 46.0 us / 89.02 MB/s | 181.8 us / 22.54 MB/s | 1104.2 us / 3.71 MB/s | 105.6 us / 38.77 MB/s |
| 65536 | 5971.9 us / 10.97 MB/s | 552.0 us / 118.72 MB/s | 2692.0 us / 24.34 MB/s | 17619.5 us / 3.72 MB/s | 1151.4 us / 56.92 MB/s |

Spread (p10-p90 of the per-call latency, median over reps) at 64 KiB: software OpenSSL 3.5.5 5936-5995 us; DMA, fast copy (default) 552-554 us; DMA, word-wise copy (F2) 2691-2719 us; AXI-Lite 17588-17650 us; DMA, cached buffer (extra) 1150-1182 us

Fixed per-call overhead (latency at 16 B), slope (us per KiB, 4 KiB -> 64 KiB), crossover vs software (smallest measured size from which hardware is faster, interpolated), speed-up at 64 KiB:

| path | fixed us | slope us/KiB | crossover vs software | speed-up at 64 KiB (sw / hw latency) | speed-up at 1500 B |
|---|---|---|---|---|---|
| software OpenSSL 3.5.5 | 39.5 | 92.9 | reference | 1.00x | 1.00x |
| DMA, fast copy (default) | 16.7 | 8.4 | hardware faster at every measured size (16 B to 64 KiB) | 10.82x | 6.41x |
| DMA, word-wise copy (F2) | 17.2 | 41.8 | hardware faster at every measured size (16 B to 64 KiB) | 2.22x | 2.27x |
| AXI-Lite | 14.7 | 275.3 | hardware faster ONLY below about 168 B; software is faster from 256 B up | 0.34x | 0.42x |
| DMA, cached buffer (extra) | 45.0 | 17.4 | software faster below about 78 B (hardware slower at 64 B); hardware faster from 128 B up | 5.19x | 2.61x |

#### DECRYPT: median latency per call in us (tag included), MB/s = size / latency

| size B | software OpenSSL 3.5.5 | DMA, fast copy (default) | DMA, word-wise copy (F2) | AXI-Lite | DMA, cached buffer (extra) |
|---|---|---|---|---|---|
| 16 | 40.6 us / 0.39 MB/s | 16.9 us / 0.94 MB/s | 17.5 us / 0.91 MB/s | 14.8 us / 1.08 MB/s | 46.0 us / 0.35 MB/s |
| 64 | 45.4 us / 1.41 MB/s | 17.6 us / 3.63 MB/s | 19.6 us / 3.26 MB/s | 27.7 us / 2.31 MB/s | 46.9 us / 1.37 MB/s |
| 128 | 52.7 us / 2.43 MB/s | 18.0 us / 7.10 MB/s | 22.3 us / 5.73 MB/s | 44.8 us / 2.86 MB/s | 48.1 us / 2.66 MB/s |
| 256 | 64.0 us / 4.00 MB/s | 18.8 us / 13.63 MB/s | 27.9 us / 9.18 MB/s | 79.0 us / 3.24 MB/s | 50.4 us / 5.08 MB/s |
| 512 | 86.4 us / 5.92 MB/s | 21.8 us / 23.48 MB/s | 40.2 us / 12.73 MB/s | 147.4 us / 3.47 MB/s | 56.2 us / 9.11 MB/s |
| 1024 | 130.8 us / 7.83 MB/s | 25.3 us / 40.51 MB/s | 62.1 us / 16.48 MB/s | 284.1 us / 3.60 MB/s | 65.0 us / 15.77 MB/s |
| 1500 | 175.5 us / 8.55 MB/s | 28.3 us / 53.00 MB/s | 82.6 us / 18.15 MB/s | 412.6 us / 3.64 MB/s | 73.1 us / 20.53 MB/s |
| 4096 | 400.0 us / 10.24 MB/s | 48.3 us / 84.77 MB/s | 196.4 us / 20.86 MB/s | 1105.6 us / 3.70 MB/s | 121.5 us / 33.71 MB/s |
| 65536 | 5908.1 us / 11.09 MB/s | 585.1 us / 112.02 MB/s | 2919.5 us / 22.45 MB/s | 17606.7 us / 3.72 MB/s | 1393.2 us / 47.04 MB/s |

Spread (p10-p90 of the per-call latency, median over reps) at 64 KiB: software OpenSSL 3.5.5 5879-5921 us; DMA, fast copy (default) 585-587 us; DMA, word-wise copy (F2) 2918-2947 us; AXI-Lite 17577-17633 us; DMA, cached buffer (extra) 1391-1424 us

Fixed per-call overhead (latency at 16 B), slope (us per KiB, 4 KiB -> 64 KiB), crossover vs software (smallest measured size from which hardware is faster, interpolated), speed-up at 64 KiB:

| path | fixed us | slope us/KiB | crossover vs software | speed-up at 64 KiB (sw / hw latency) | speed-up at 1500 B |
|---|---|---|---|---|---|
| software OpenSSL 3.5.5 | 40.6 | 91.8 | reference | 1.00x | 1.00x |
| DMA, fast copy (default) | 16.9 | 8.9 | hardware faster at every measured size (16 B to 64 KiB) | 10.10x | 6.20x |
| DMA, word-wise copy (F2) | 17.5 | 45.4 | hardware faster at every measured size (16 B to 64 KiB) | 2.02x | 2.12x |
| AXI-Lite | 14.8 | 275.0 | hardware faster ONLY below about 172 B; software is faster from 256 B up | 0.34x | 0.43x |
| DMA, cached buffer (extra) | 46.0 | 21.2 | software faster below about 79 B (hardware slower at 64 B); hardware faster from 128 B up | 4.24x | 2.40x |

#### CPU time per MB processed (user + system, getrusage over the timed loop), ms per MB; per call in us

| path | dir | 4096 B ms/MB | 64 KiB ms/MB | 64 KiB cpu us/call | 64 KiB wall us/call | cpu / wall |
|---|---|---|---|---|---|---|
| software OpenSSL 3.5.5 | enc | 98.7 | 91.1 | 5968 | 5972 | 100 % |
| software OpenSSL 3.5.5 | dec | 98.5 | 90.1 | 5903 | 5908 | 100 % |
| DMA, fast copy (default) | enc | 11.6 | 8.5 | 555 | 552 | 101 % |
| DMA, fast copy (default) | dec | 12.2 | 9.0 | 589 | 585 | 101 % |
| DMA, word-wise copy (F2) | enc | 44.9 | 41.2 | 2701 | 2692 | 100 % |
| DMA, word-wise copy (F2) | dec | 48.4 | 44.7 | 2929 | 2920 | 100 % |
| AXI-Lite | enc | 270.4 | 268.9 | 17621 | 17620 | 100 % |
| AXI-Lite | dec | 270.9 | 268.7 | 17609 | 17607 | 100 % |
| DMA, cached buffer (extra) | enc | 26.3 | 17.7 | 1158 | 1151 | 101 % |
| DMA, cached buffer (extra) | dec | 30.2 | 21.4 | 1401 | 1393 | 101 % |

### Plain reading
- **DMA with the fast copy beats software at every size measured, from 16 B up**: 16.7 vs 39.5 us at 16 B (2.4x), 10.8x at 64 KiB (118.7 vs 11.0 MB/s encrypt). Decrypt is within 3-6 % of encrypt on every path.
- **AXI-Lite wins only for tiny messages**: faster than software up to about 170 B (14.7 vs 39.5 us at 16 B) and then LOSES: at 1500 B it is 2.4x slower than software, at 64 KiB 2.9x slower (3.7 MB/s vs 11 MB/s). Do not route anything above ~170 B through AXI-Lite on this board.
- **The word-wise copy (F2) costs a factor 4.9 at 64 KiB** (2692 vs 552 us); it still beats software 2.2x. The cached buffer mode is in between (1151 us) and is slower than the fast copy at every size; below about 80 B it is slower than software.
- **Fixed per-call overhead** (latency at 16 B): software 39.5 us (per-call EVP context and key schedule), DMA fast 16.7, AXI-Lite 14.7, DMA cached 45.0. Slope (4 KiB -> 64 KiB): software 93 us/KiB, DMA fast 8.4, DMA word-wise 41.8, AXI-Lite 275, cached 17.4.
- **CPU per MB at 64 KiB** (user+sys): software 91 ms/MB, DMA fast 8.5 ms/MB (10.7x less), DMA word-wise 41 ms/MB, AXI-Lite 269 ms/MB (3x MORE than software), cached 17.7. CPU time equals wall time on every path (101 %): the hardware paths busy-wait/copy, the CPU is not free during the job (polling, no interrupts).
- Caveats: this driver pins to core 1 and times every call; the 64 KiB fast-copy figure here (118.7 MB/s) is 12 % below the 134.8 MB/s of the earlier hal_hw_test run (unpinned, whole-loop time) - the cause was not investigated. The 208 B AES cut-off of the Y6 calibration was derived against the benchmark's OpenSSL row (fixed cost about 7.5 us); the HAL's own software path costs 39.5 us per call at 16 B, against which the DMA hardware wins even at 16 B, so the 208 B cut-off is conservative for small records. Not re-calibrated here.

### Like-for-like with the KR260 (pqbench, encrypt, hardware forced): see COMPARISON.md section 1a (embedded in section 7).

## 4. Keccak and post-quantum crypto, software vs hardware

### 4.1 Raw Keccak hashing (pqbench, Y5, 1 session)

| message B | software (HAL portable C) MB/s | liboqs-style OpenSSL SHA-3 MB/s | FPGA Keccak MB/s | FPGA / software |
|---|---|---|---|---|
| 16 | 0.84 | 0.53 | 1.03 | 1.22x |
| 64 | 3.33 | 2.13 | 3.99 | 1.20x |
| 256 | 6.93 | 6.20 | 12.54 | 1.81x |
| 1024 | 8.19 | 10.61 | 34.28 | 4.19x |
| 4096 | 9.12 | 13.75 | 55.97 | 6.14x |
| 16384 | 8.89 | 14.08 | 65.76 | 7.40x |
| 65536 | 8.82 | 13.84 | 60.68 | 6.88x |

### Latency per operation, microseconds: median of the 5 run medians (within-run p10 - p90), speed-up = native / routing

| operation | software native | software HAL Keccak | calibrated default | forced hardware | speed-up default vs native | speed-up default vs HAL-sw |
|---|---|---|---|---|---|---|
| ML-KEM-768 keygen | 1232.6 (1230.6-1272.7) | 1173.2 (1168.8-1206.0) | 858.2 (855.2-897.5) | 845.8 (842.5-884.6) | 1.44x | 1.37x |
| ML-KEM-768 encaps | 1358.2 (1356.3-1391.4) | 1297.3 (1293.3-1324.7) | 984.4 (981.0-1008.1) | 972.4 (968.8-988.3) | 1.38x | 1.32x |
| ML-KEM-768 decaps | 1691.6 (1689.2-1727.0) | 1618.0 (1611.7-1645.1) | 1176.9 (1173.8-1208.2) | 1166.4 (1162.9-1197.0) | 1.44x | 1.37x |
| ML-DSA-65 keygen | 4799.8 (4765.1-4903.7) | 4524.5 (4502.2-4549.6) | 2861.9 (2854.9-2901.4) | 2834.2 (2827.3-2874.3) | 1.68x | 1.58x |
| ML-DSA-65 sign | 12619.8 (6565.3-28797.6) | 12175.7 (6292.1-27045.3) | 9659.2 (4618.7-21607.8) | 8959.1 (4583.1-21939.4) | 1.31x | 1.26x |
| ML-DSA-65 verify | 4776.8 (4745.4-4813.6) | 4536.1 (4513.3-4560.2) | 2858.5 (2853.1-2899.1) | 2840.8 (2834.3-2880.9) | 1.67x | 1.59x |

ML-DSA sign has a wide within-run spread (rejection sampling: p10 about half and p90 about twice the median); its between-run medians are 12235.1-13057.3 us (native) and 9263.2-10014.9 us (default). All 120 latency runs: result checks pass, failed_calls 0.

### Keccak calls per operation (HAL statistics over the timed loop)

| operation | HAL software routing: sw calls | calibrated default: hw / sw calls | forced: hw / sw calls |
|---|---|---|---|
| ML-KEM-768 keygen | 19.28 | 19.00 / 0.26 | 19.00 / 0.32 |
| ML-KEM-768 encaps | 19.00 | 19.00 / 0.00 | 19.00 / 0.00 |
| ML-KEM-768 decaps | 20.00 | 20.00 / 0.00 | 20.00 / 0.00 |
| ML-DSA-65 keygen | 43.00 | 43.00 / 0.00 | 43.00 / 0.00 |
| ML-DSA-65 sign | 67.52 | 67.76 / 0.00 | 67.46 / 0.00 |
| ML-DSA-65 verify | 34.00 | 34.00 / 0.00 | 34.00 / 0.00 |

(One call = one HAL hash/absorb-finalize-squeeze unit. hw_fail=0 and hw_busy=0 in all 90 HAL-routed latency runs (counted from latency.csv). ML-KEM keygen shows 0.26-0.32 software calls per operation even when the FPGA is on; the cause (a squeeze or small message the HAL serves in software) was not investigated.)

### Keccak share of the operation, by DIRECT TIMING of the HAL Keccak calls (no perf on this board)

`perf_pq_timed` wraps hal_keccak_hash/absorb/finalize/squeeze (`ktime.c`, `-Wl,--wrap`) with two CLOCK_MONOTONIC reads per call. One bracket costs about 2.7 us on this board (clock_gettime is a system call), measured at start-up and subtracted: share = (raw Keccak time - calls x overhead) / (timed op latency - calls x overhead). Timed runs: N/3 iterations, 2 runs; their latencies are NOT the latencies above (the brackets slow the operation). Keccak done inside liboqs's own code (native routing) cannot be wrapped, so there is no direct share for `sw_liboqs_native`; the HAL-software routing runs the same Keccak work in portable C and is the closest figure. For the hardware rows the share is the time the CPU spends inside the HAL Keccak call (copy in, start, wait, copy out), not the engine alone.

| operation | HAL software Keccak: share (calls/op) | calibrated default: share | forced hardware: share |
|---|---|---|---|
| ML-KEM-768 keygen | 62.9 % (37.4) | 49.8 % | 49.8 % |
| ML-KEM-768 encaps | 56.6 % (37.1) | 41.8 % | 41.2 % |
| ML-KEM-768 decaps | 55.2 % (38.1) | 37.5 % | 37.0 % |
| ML-DSA-65 keygen | 67.3 % (167.4) | 47.2 % | 46.7 % |
| ML-DSA-65 sign | 46.0 % (269.5) | 24.3 % | 24.6 % |
| ML-DSA-65 verify | 62.9 % (134.1) | 40.3 % | 39.9 % |

KR260 reference (perf, liboqs native): ML-KEM 57-61 %, ML-DSA 11-33 %. Here the software-Keccak share on the A9 is 55-63 % (ML-KEM) and 46-67 % (ML-DSA), measured a different way.


### Hardware-path breakdown, once, default settings (tools/percall_bench, `percall_default.csv`, `percall_profile.csv/.err`; 2000 calls per size, core 1)
Keccak (SHA3-256, 4 output lanes), median microseconds per call; `driver` = keccak_hw_run, `hal` = hal_keccak_hash (queue, statistics on top), `sw` = the HAL's portable-C Keccak on the A9:

| bytes | driver | hal | software | sw / driver | register reads per call |
|---|---|---|---|---|---|
| 16 | 13.385 | 14.621 | 18.775 | 1.40x | 3.02 |
| 64 | 14.031 | 15.175 | 19.040 | 1.36x | 3.02 |
| 136 | 16.665 | 17.945 | 36.049 | 2.16x | 4.00 |
| 256 | 17.908 | 19.170 | 36.801 | 2.06x | 4.00 |
| 512 | 20.431 | 21.767 | 71.337 | 3.49x | 4.00 |
| 1024 | 26.960 | 28.117 | 140.575 | 5.21x | 7.44 |
| 2048 | 40.961 | 42.148 | 280.010 | 6.84x | 16.69 |
| 4096 | 68.259 | 69.508 | 541.349 | 7.93x | 33.94 |

Where the driver's time goes (KECCAK_PROFILE=1, average over 18,000 calls of all sizes 16-4096 B, us per call): checks + copy-in 12.2, register start 2.5, wait 6.6, finish + copy-out 3.3, plus lock/unlock (two flock system calls) 8.5 outside those phases.
The engine's own compute is small: the RTL model is 28 clock cycles per 136 B block at 58.82 MHz = 0.48 us per block (0.0035 us per byte), i.e. about 2 us for a 4 KiB message; the measured wait (6.6 us average) also contains the DMA transfer of the message and result and register polling at 100 MHz AXI-Lite reads.
So per call the FPGA path costs roughly 13 us fixed (copies, start, lock, 2 flocks) + about 12 us per KiB, against software 19 us at 16 B and 132 us per KiB: the FPGA wins from 16 B on (13.4 vs 18.8 us), by 8x at 4 KiB. The ML-KEM/ML-DSA gain is smaller than that because most hash calls are short (about 38 calls per ML-KEM op) and liboqs does the rest of the work on the CPU.
AES (hal_aes_gcm_dma_encrypt, fast copy, queue off) for reference: 23.7 us at 16 B ... 50.4 us at 4 KiB median per call, 25 register writes and 3 reads per call (this tool only reports the AES driver call; the full AES study is Y10).

### Keccak calls per operation (HAL statistics over the timed loop)

| operation | HAL software routing: sw calls | calibrated default: hw / sw calls | forced: hw / sw calls |
|---|---|---|---|
| ML-KEM-768 keygen | 19.28 | 19.00 / 0.26 | 19.00 / 0.32 |
| ML-KEM-768 encaps | 19.00 | 19.00 / 0.00 | 19.00 / 0.00 |
| ML-KEM-768 decaps | 20.00 | 20.00 / 0.00 | 20.00 / 0.00 |
| ML-DSA-65 keygen | 43.00 | 43.00 / 0.00 | 43.00 / 0.00 |
| ML-DSA-65 sign | 67.52 | 67.76 / 0.00 | 67.46 / 0.00 |
| ML-DSA-65 verify | 34.00 | 34.00 / 0.00 | 34.00 / 0.00 |

(One call = one HAL hash/absorb-finalize-squeeze unit. hw_fail=0 and hw_busy=0 in all 90 HAL-routed latency runs (counted from latency.csv). ML-KEM keygen shows 0.26-0.32 software calls per operation even when the FPGA is on; the cause (a squeeze or small message the HAL serves in software) was not investigated.)

### Keccak share of the operation, by DIRECT TIMING of the HAL Keccak calls (no perf on this board)

`perf_pq_timed` wraps hal_keccak_hash/absorb/finalize/squeeze (`ktime.c`, `-Wl,--wrap`) with two CLOCK_MONOTONIC reads per call. One bracket costs about 2.7 us on this board (clock_gettime is a system call), measured at start-up and subtracted: share = (raw Keccak time - calls x overhead) / (timed op latency - calls x overhead). Timed runs: N/3 iterations, 2 runs; their latencies are NOT the latencies above (the brackets slow the operation). Keccak done inside liboqs's own code (native routing) cannot be wrapped, so there is no direct share for `sw_liboqs_native`; the HAL-software routing runs the same Keccak work in portable C and is the closest figure. For the hardware rows the share is the time the CPU spends inside the HAL Keccak call (copy in, start, wait, copy out), not the engine alone.

| operation | HAL software Keccak: share (calls/op) | calibrated default: share | forced hardware: share |
|---|---|---|---|
| ML-KEM-768 keygen | 62.9 % (37.4) | 49.8 % | 49.8 % |
| ML-KEM-768 encaps | 56.6 % (37.1) | 41.8 % | 41.2 % |
| ML-KEM-768 decaps | 55.2 % (38.1) | 37.5 % | 37.0 % |
| ML-DSA-65 keygen | 67.3 % (167.4) | 47.2 % | 46.7 % |
| ML-DSA-65 sign | 46.0 % (269.5) | 24.3 % | 24.6 % |
| ML-DSA-65 verify | 62.9 % (134.1) | 40.3 % | 39.9 % |

KR260 reference (perf, liboqs native): ML-KEM 57-61 %, ML-DSA 11-33 %. Here the software-Keccak share on the A9 is 55-63 % (ML-KEM) and 46-67 % (ML-DSA), measured a different way.


### Hardware-path breakdown, once, default settings (tools/percall_bench, `percall_default.csv`, `percall_profile.csv/.err`; 2000 calls per size, core 1)
Keccak (SHA3-256, 4 output lanes), median microseconds per call; `driver` = keccak_hw_run, `hal` = hal_keccak_hash (queue, statistics on top), `sw` = the HAL's portable-C Keccak on the A9:

| bytes | driver | hal | software | sw / driver | register reads per call |
|---|---|---|---|---|---|
| 16 | 13.385 | 14.621 | 18.775 | 1.40x | 3.02 |
| 64 | 14.031 | 15.175 | 19.040 | 1.36x | 3.02 |
| 136 | 16.665 | 17.945 | 36.049 | 2.16x | 4.00 |
| 256 | 17.908 | 19.170 | 36.801 | 2.06x | 4.00 |
| 512 | 20.431 | 21.767 | 71.337 | 3.49x | 4.00 |
| 1024 | 26.960 | 28.117 | 140.575 | 5.21x | 7.44 |
| 2048 | 40.961 | 42.148 | 280.010 | 6.84x | 16.69 |
| 4096 | 68.259 | 69.508 | 541.349 | 7.93x | 33.94 |

Where the driver's time goes (KECCAK_PROFILE=1, average over 18,000 calls of all sizes 16-4096 B, us per call): checks + copy-in 12.2, register start 2.5, wait 6.6, finish + copy-out 3.3, plus lock/unlock (two flock system calls) 8.5 outside those phases.
The engine's own compute is small: the RTL model is 28 clock cycles per 136 B block at 58.82 MHz = 0.48 us per block (0.0035 us per byte), i.e. about 2 us for a 4 KiB message; the measured wait (6.6 us average) also contains the DMA transfer of the message and result and register polling at 100 MHz AXI-Lite reads.
So per call the FPGA path costs roughly 13 us fixed (copies, start, lock, 2 flocks) + about 12 us per KiB, against software 19 us at 16 B and 132 us per KiB: the FPGA wins from 16 B on (13.4 vs 18.8 us), by 8x at 4 KiB. The ML-KEM/ML-DSA gain is smaller than that because most hash calls are short (about 38 calls per ML-KEM op) and liboqs does the rest of the work on the CPU.
AES (hal_aes_gcm_dma_encrypt, fast copy, queue off) for reference: 23.7 us at 16 B ... 50.4 us at 4 KiB median per call, 25 register writes and 3 reads per call (this tool only reports the AES driver call; the full AES study is Y10).

## 5. End to end and multi-session (local rig)

### Y12: end-to-end through the gateway, ONE device, LOCAL RIG, FPGA on vs off, PYNQ-Z2 (2026-11-24)

**Local rig**: the gateway, 3 echo servers and 1 simulated device (tools/l2_device_pc.c, libsodium flavour) all run on the PYNQ-Z2 and share its 2 Cortex-A9 cores, linked by AF_UNIX sockets; no real network, no ESP32. Numbers include the simulated device's own CPU time on the same board.

Tree: origin/staging fe2aecf (HAL with the pynqz2 cut-offs AES 208 B / Keccak 0 B, hardware queue ON by default) + the same two LOCAL, UNPUSHED patches the KR260 run used (e2e suite t_e2e.py, gateway exit statistics and [TIMING] line, device --size; L2STATS_E_DEVS) + two more local E4 switches used only in Y13; tree commit 413b452 on local branch y12/e2e-local-on-staging (not on staging). `y12_run_script.sh` = the script, `e2e_results/preflight.txt` = build variables, symbols and the strict crypto-instruction scan.
Start-up line of the rig gateway (every run): `[pq-baseline] mode=baseline arch=arm OPENSSL_armcap=0x1 armcap_P=0x0 verified=yes openssl="OpenSSL 3.5.5 27 Jan 2026"`, liboqs 0.15.0 with ARM AES/SHA2/SHA3 off, software AES backend OpenSSL, PQ_BOARD=pynqz2, combined bitstream sha256 058509b7... (state file `combined`), FPGA queue on, lifetime_lock=off (pynqz2 preset). The per-run exit counters are in `e2e_results/e1_records.csv` / `e3_handshake.csv` (aes_fpga, aes_sw, keccak hw/sw, aes_q, keccak_q) and in `e2e_results/logs.tar.xz` (gw.log of every run, full `crypto paths` blocks).
FPGA on = gateway `--aes-hw` (AES records go through the HAL: calibrated cut-off 208 B, DMA fast copy) and Keccak on the FPGA (cut-off 0 B); FPGA off = no --aes-hw, a private state file `none`, KECCAK_MIN_HW_BYTES=1000000000 (software AES and software Keccak). Run 18:55-19:21 UTC, exit 0; first attempt failed instantly (sudo resolved `~` to /root), rerun is the one reported.

### E1: record size sweep (plaintext 256-1500 B, payload = record - 14), 1 device. `latency` pass = 200 records paced at 20 ms (so ~50 echoes/s by design); `goodput` pass = 300 records back to back. 0 lost, 0 corrupted in every pass.

| record B | FPGA | latency pass RTT p50 / p99 ms | goodput pass echoes/s | goodput MB/s | gateway CPU avg % (latency / goodput pass) | AES records on FPGA / in software (goodput pass) |
|---|---|---|---|---|---|---|
| 256 | ON | 3.43 / 98.0 | 396.2 | 0.096 | 3.8 / 7.3 | 1954 / 46 |
| 256 | OFF | 3.64 / 169.0 | 411.7 | 0.100 | 5.6 / 6.4 | 0 / 2000 |
| 512 | ON | 4.22 / 113.3 | 293.8 | 0.146 | 4.1 / 6.4 | 2000 / 0 |
| 512 | OFF | 4.50 / 199.6 | 264.1 | 0.132 | 6.0 / 9.0 | 0 / 2000 |
| 750 | ON | 4.92 / 98.9 | 230.5 | 0.170 | 4.1 / 7.3 | 2000 / 0 |
| 750 | OFF | 5.19 / 198.3 | 209.0 | 0.154 | 5.8 / 10.0 | 0 / 2000 |
| 1000 | ON | 5.68 / 107.8 | 194.3 | 0.192 | 4.1 / 8.5 | 2000 / 0 |
| 1000 | OFF | 5.96 / 174.2 | 180.6 | 0.178 | 6.1 / 9.5 | 0 / 2000 |
| 1351 | ON | 7.27 / 142.4 | 147.4 | 0.197 | 4.8 / 9.1 | 2000 / 0 |
| 1351 | OFF | 7.77 / 177.6 | 139.6 | 0.187 | 7.2 / 11.0 | 0 / 2000 |
| 1500 | ON | 7.66 / 100.5 | 132.7 | 0.196 | 4.9 / 9.0 | 2000 / 0 |
| 1500 | OFF | 8.17 / 234.3 | 132.1 | 0.195 | 8.0 / 11.9 | 0 / 2000 |

Read (single device, so the gateway is far from saturated): the FPGA lowers the latency-pass RTT p50 by 5-7 % at every size (1500 B: 7.66 vs 8.17 ms; 256 B: 3.43 vs 3.64 ms) and the gateway CPU in the latency pass by 29-40 % at every size (1500 B: 4.9 vs 8.0 %). In the back-to-back goodput pass the effect on throughput is small and mixed: echoes/s +5 to +11 % at 512-1351 B (e.g. 750 B: 231 vs 209), +0.5 % at 1500 B (132.7 vs 132.1), -4 % at 256 B; gateway CPU -10 to -30 % from 512 B up but +14 % at 256 B (7.3 vs 6.4 %). So with one device the rig is limited by the device simulator, the echo server and the per-record protocol work, not by the gateway's AES; the FPGA mainly saves gateway CPU. The tail RTT p99 is large in both modes (23-230 ms) on the shared 2-core board. At 256 B the FPGA-on run served 46 AES records in software (1954 on the FPGA); the cause was not verified (the 208 B AES cut-off is not it: a 256 B record is above it, and in the sample gateway log the HAL's 'below cut-off' counter read 0).

### E3: handshake, 100 handshakes, 1 device

| mode | FPGA | failures | handshake p50 / p99 / max ms (device side) | gateway CPU per handshake p50 / p99 ms | Keccak calls (FPGA hw / software), whole run |
|---|---|---|---|---|---|
| pq | ON | 0 | 110.4 / 421.8 / 422.6 | 26.1 / 58.8 | hw=17367 bytes=2136936 failed=0 sw=32 busy=0 |
| pq | OFF | 0 | 165.9 / 480.9 / 505.7 | 68.9 / 130.2 | hw=0 bytes=0 failed=0 sw=18095 busy=0 |
| classical | ON | 0 | 45.3 / 71.7 / 73.1 | 11.7 / 12.2 | hw=1533 bytes=168917 failed=0 sw=0 busy=0 |
| classical | OFF | 0 | 46.4 / 220.3 / 1355.0 | 11.7 / 12.1 | hw=0 bytes=0 failed=0 sw=1545 busy=0 |

Read: the classical handshake is unchanged (45.3 vs 46.4 ms p50; gateway CPU 11.7 ms either way). The PQ handshake is 1.50x faster at p50 with the FPGA (110.4 vs 165.9 ms) and the gateway's own CPU per handshake drops 2.6x (26.1 vs 68.9 ms p50); p99 481 -> 422 ms. This is the Keccak offload (17,367 FPGA calls vs 18,095 software calls over 100 handshakes); the device's own PQ work (software, same cores) is the rest of the handshake time.

Not run here: E2, E5-E8 (not requested). CPU per core samples are in cpu_*.csv. Power: not measured (no sensor).

### Y13: E4 session ramp, local rig, PYNQ-Z2 (2026-11-24)

**Local rig, scaled for the PYNQ-Z2.** Every device is its own process on the same 2-core board as the gateway, the 3 echo servers and the harness, so the limit below is the rig's (the whole board's), not the gateway's alone. Tree: staging fe2aecf + local-only e2e patches (commit 413b452 + 5ec07f2 + the swap-check commit; local branch y12/e2e-local-on-staging, not on staging). `y13.sh`/`run_ramp.sh`: `make stats-l2 STATS=e2e L2STATS_ARGS="--only e4 --e4-max 512"`, L2STATS_E4_START=4 (doubling 4, 8, 16, ...), L2STATS_E4_MEM_MB=50, swap check, PQ_BOARD=pynqz2, combined bitstream sha256 058509b7..., gateway start-up `verified=yes` (static OpenSSL 3.5.5, liboqs 0.15.0). Each step: N devices handshake once (PQ, then classical, as separate ramps) and send 10 echo records at 500 ms; success must be >= 95 %. Break conditions: success < 95 %, handshake p99 > 5 s, gateway died or resource errors (fds / threads / memory), MemAvailable < 50 MB, swap growth > 64 MB in a step. FPGA on = `--aes-hw` + Keccak on the FPGA (preset cut-offs, queue on); FPGA off = software AES and software Keccak (private state file `none`, KECCAK_MIN_HW_BYTES=1e9). Run 19:21-19:36 UTC, both ramps exit 0. Memory and swap were never close to the limits.

### Limits

- FPGA ON, pq handshakes: largest fleet that passed **64**, first failing 128 (handshake p99 14532 ms > 5 s)
- FPGA ON, classical handshakes: largest fleet that passed **64**, first failing 128 (handshake p99 8289 ms > 5 s)
- FPGA OFF, pq handshakes: largest fleet that passed **32**, first failing 64 (handshake p99 6087 ms > 5 s)
- FPGA OFF, classical handshakes: largest fleet that passed **64**, first failing 128 (handshake p99 8528 ms > 5 s)

(Fleet sizes are powers of two from 4, so 'largest OK' is a lower bound within a factor of two; the true limit lies between it and the first failing size.)

### Per step

| handshakes | FPGA | devices | up | hs p50 / p99 ms | record RTT p99 ms | gateway CPU avg % | board per-core CPU, avg (core0/core1) / peak (core0/core1) % | gateway RSS MB | threads | board MemAvail min MB | swap growth MB | Keccak calls hw / sw (whole step) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| pq | ON | 4 | 4 (100 %) | 195 / 469 | 226 | 3.0 | 9/8 / 54/56 | 7 | 18 | 395 | 0 | hw=2745 bytes=326981 failed=0 sw=27 busy=6 |
| pq | ON | 8 | 8 (100 %) | 573 / 914 | 529 | 5.4 | 16/17 / 95/98 | 8 | 26 | 390 | 0 | hw=3005 bytes=345089 failed=0 sw=96 busy=96 |
| pq | ON | 16 | 16 (100 %) | 939 / 1499 | 794 | 9.7 | 22/22 / 99/100 | 10 | 42 | 386 | 0 | hw=4232 bytes=495344 failed=0 sw=200 busy=192 |
| pq | ON | 32 | 32 (100 %) | 1274 / 1732 | 1341 | 18.1 | 38/35 / 100/100 | 14 | 74 | 367 | 0 | hw=6295 bytes=756481 failed=0 sw=795 busy=754 |
| pq | ON | 64 | 64 (100 %) | 3280 / 4589 | 4177 | 27.6 | 58/57 / 100/100 | 23 | 138 | 356 | 0 | hw=10258 bytes=1208670 failed=0 sw=1174 busy=1159 |
| pq | ON | 128 | 128 (100 %) | 11072 / 14532 | 7883 | 36.1 | 80/80 / 100/100 | 38 | 233 | 311 | 1 | hw=19647 bytes=2368536 failed=0 sw=2344 busy=2312 |
| classical | ON | 4 | 4 (100 %) | 160 / 294 | 170 | 1.7 | 7/6 / 33/37 | 6 | 18 | 373 | 0 | hw=1638 bytes=187067 failed=0 sw=12 busy=0 |
| classical | ON | 8 | 8 (100 %) | 164 / 325 | 230 | 3.2 | 11/9 / 53/45 | 7 | 26 | 372 | 0 | hw=1722 bytes=201587 failed=0 sw=12 busy=0 |
| classical | ON | 16 | 16 (100 %) | 261 / 474 | 272 | 6.0 | 16/15 / 78/82 | 9 | 42 | 368 | 0 | hw=1645 bytes=188277 failed=0 sw=0 busy=0 |
| classical | ON | 32 | 32 (100 %) | 646 / 948 | 602 | 13.5 | 30/31 / 98/96 | 12 | 74 | 361 | 0 | hw=1561 bytes=173757 failed=0 sw=0 busy=0 |
| classical | ON | 64 | 64 (100 %) | 2071 / 2936 | 2022 | 25.6 | 55/54 / 98/98 | 18 | 138 | 351 | 0 | hw=1575 bytes=176177 failed=0 sw=12 busy=0 |
| classical | ON | 128 | 128 (100 %) | 6026 / 8289 | 7998 | 34.2 | 77/76 / 99/99 | 31 | 237 | 317 | 0 | hw=1757 bytes=207637 failed=0 sw=24 busy=0 |
| pq | OFF | 4 | 4 (100 %) | 482 / 527 | 3112 | 6.4 | 18/17 / 100/100 | 7 | 18 | 379 | 0 | hw=0 bytes=0 failed=0 sw=2553 busy=0 |
| pq | OFF | 8 | 8 (100 %) | 567 / 844 | 618 | 10.2 | 16/16 / 100/100 | 8 | 26 | 376 | 0 | hw=0 bytes=0 failed=0 sw=3432 busy=0 |
| pq | OFF | 16 | 16 (100 %) | 1178 / 1440 | 1070 | 15.9 | 24/24 / 100/100 | 10 | 42 | 372 | 0 | hw=0 bytes=0 failed=0 sw=4520 busy=0 |
| pq | OFF | 32 | 32 (100 %) | 1585 / 2241 | 1669 | 27.3 | 38/39 / 100/100 | 14 | 74 | 362 | 0 | hw=0 bytes=0 failed=0 sw=7540 busy=0 |
| pq | OFF | 64 | 64 (100 %) | 4255 / 6087 | 5396 | 37.9 | 59/60 / 100/100 | 23 | 138 | 355 | 0 | hw=0 bytes=0 failed=0 sw=11871 busy=0 |
| classical | OFF | 4 | 4 (100 %) | 138 / 164 | 175 | 2.0 | 5/6 / 35/30 | 6 | 18 | 388 | 0 | hw=0 bytes=0 failed=0 sw=1722 busy=0 |
| classical | OFF | 8 | 8 (100 %) | 171 / 261 | 352 | 3.3 | 11/10 / 48/50 | 7 | 26 | 386 | 0 | hw=0 bytes=0 failed=0 sw=1505 busy=0 |
| classical | OFF | 16 | 16 (100 %) | 371 / 554 | 483 | 6.1 | 14/15 / 83/80 | 9 | 42 | 375 | 0 | hw=0 bytes=0 failed=0 sw=1517 busy=0 |
| classical | OFF | 32 | 32 (100 %) | 849 / 1154 | 984 | 13.2 | 30/29 / 97/96 | 12 | 74 | 364 | 0 | hw=0 bytes=0 failed=0 sw=1624 busy=0 |
| classical | OFF | 64 | 64 (100 %) | 1998 / 2671 | 1743 | 25.4 | 53/55 / 97/98 | 18 | 138 | 353 | 0 | hw=0 bytes=0 failed=0 sw=1629 busy=0 |
| classical | OFF | 128 | 128 (100 %) | 6258 / 8528 | 6504 | 34.7 | 75/75 / 99/99 | 31 | 248 | 315 | 0 | hw=0 bytes=0 failed=0 sw=1832 busy=0 |

AES counters (FPGA vs software records) and the full `crypto paths` exit blocks are in each ramp's `logs.tar.xz` (gw.log per step); `aes_q` / `keccak_q` queue statistics are in e4_ramp.csv. Power: not measured.

### Reading (local rig; the limit is the whole board's, 2 cores shared with 3 echo servers and one process per device)
- **PQ handshakes: the FPGA moves the limit from 32 to 64 devices** (largest fleet that passed; the next power of two failed on handshake p99 > 5 s: 6.1 s without the FPGA at 64, 14.5 s with it at 128). At the same fleet size the FPGA lowers the PQ handshake p50/p99: 32 devices 1274/1732 ms vs 1585/2241 ms; 64 devices 3280/4589 ms vs 4255/6087 ms (about -23 % / -25 %). The difference between the two ramps is the Keccak offload (and AES): per-step Keccak counters are in the table (FPGA off: all hashing in software; FPGA on: hardware, with the busy fallbacks noted below).
- **Classical handshakes: no difference** (limit 64 in both; p50 2071 vs 1998 ms at 64 devices). Likely because a classical handshake has little Keccak work and the device processes' CPU dominates the shared cores (not verified separately).
- **The limit is CPU, not memory**: both cores sit at 98-100 % from 16 devices up; board MemAvailable stayed above 311 MB (never near the 50 MB floor), the gateway used 7-38 MB RSS and 18-248 threads, swap growth at most 1 MB, no resource errors, the gateway never died, every fleet that started came up (100 % up at every step including the failing ones: the failing criterion is the handshake p99, not lost devices).
- **With the FPGA on and many PQ handshakes at once the Keccak engine is contended**: at 128 PQ devices 2,312 Keccak calls were served in software because the engine was busy (hw=19,647), i.e. the single engine becomes a queue; at 64 and below the busy count is small.
- Caveats: a fleet of N powers of two only brackets the limit within 2x; each step is one run (no repetitions); the first FPGA-off PQ step (4 devices) shows an odd record RTT p99 of 3.1 s (a first-step warm-up effect, not investigated).

## 6. FPGA cost

### PYNQ-Z2 combined design: FPGA cost, 2026-11-24 (Y11)

Source: the existing Vivado reports in the repo (no new build): hw/reports/utilization.rpt and timing_summary.rpt (copies here), Vivado 2022.1, project merged / top merged_wrapper, device xc7z020clg400-1, bitstream built 2026-11-21 09:51 (hw/release/MANIFEST.txt section 1, which lists these reports as the reports of this build).
Bitstream check: sha256 of hw/release/pynq_z2/pq_combined_z2.bit = 058509b7244d63260b849b11ea34648dcf07b1fd88c1587a81c21addc8d9f9ef = MANIFEST.txt = the file loaded on the board (~/pq-bit/pq_combined_z2.bit, checked today). The reports themselves carry no bitstream hash; their tie to the bitstream is the manifest.
Whole combined design (AES-GCM + Keccak + 2 AXI DMAs + SmartConnect/interconnect + PS7 glue); the report has no per-core split.

| Resource | Used | Available (XC7Z020) | % |
|---|---|---|---|
| Slice LUTs | 41,496 | 53,200 | 78.00 |
| - LUT as logic | 39,609 | 53,200 | 74.45 |
| - LUT as memory | 1,887 | 17,400 | 10.84 |
| Slice registers (FF) | 30,098 | 106,400 | 28.29 |
| F7 / F8 muxes | 3,634 / 1,697 | 26,600 / 13,300 | 13.66 / 12.76 |
| Block RAM tiles | 8 (6 RAMB36 + 4 RAMB18) | 140 | 5.71 |
| DSP48 | 0 | 220 | 0 |

| Clock | Target | Achieved on the board | WNS | WHS |
|---|---|---|---|---|
| clk_fpga_0 (AES-GCM, AXI) | 100 MHz | 100.000000 MHz (load_overlay.py, FCLK0) | +0.388 ns | +0.013 ns |
| clk_fpga_1 (Keccak) | 60 MHz requested, IO PLL 1000/17 | 58.823529 MHz (load_overlay.py, FCLK1) | +1.249 ns | +0.032 ns |

All user timing constraints met ("All user specified timing constraints are met"). Fmax implied by the setup slack, 1 / (period - WNS): AES clock about 104 MHz, Keccak clock about 63.5 MHz (an estimate from slack only, not a measured maximum). The AES clock has only 0.39 ns of slack: no room to raise it.
CDC report: 29 x CDC-3 safe, 2 x CDC-11 "Critical" on the reset interconnect, judged benign by the designer (hw/release/MANIFEST.txt).
Power: **not measured** (the PYNQ-Z2 has no power sensor; no power report is in the repo).

## 7. KR260 vs PYNQ-Z2 comparison (COMPARISON.md, embedded)

### KR260 vs PYNQ-Z2: what the FPGA gives on a big and on a small CPU (2026-11-24)

KR260 = Kria K26, 4x Cortex-A53 ~1.3 GHz, aarch64, PL: AES 100 MHz + Keccak 250 MHz. PYNQ-Z2 = 2x Cortex-A9 650 MHz, armv7, 512 MB, PL: AES 100 MHz + Keccak 58.82 MHz, 78 % of the LUTs. Both: combined AES-GCM + Keccak bitstream, polling (the PYNQ image has no UIO nodes, so no interrupt path), the unaccelerated software baseline (static OpenSSL 3.5.5, liboqs 0.15.0 with ARM AES/SHA off; no NEON liboqs on armv7). Speed-up = software / hardware (>1 means the FPGA is faster). Each table names the run folders (under docs/hw_runs/) that its numbers come from. Methods differ slightly between boards where noted; read the notes under each table before comparing across boards.

### 1. AES-256-GCM: throughput, latency, CPU per MB, crossover

#### 1a. Like-for-like across boards: pqbench, 1 session, ENCRYPT, hardware forced, software = static OpenSSL 3.5.5 baseline (armcap 0x1)

| size B | KR260 software MB/s | KR260 FPGA DMA poll MB/s | KR260 speed-up | PYNQ software MB/s | PYNQ FPGA DMA poll MB/s (fast copy) | PYNQ speed-up | PYNQ AXI-Lite MB/s (vs software) |
|---|---|---|---|---|---|---|---|
| 16 | 7.62 | 3.26 | 0.43x | 1.79 | 0.63 | 0.35x | 0.71 (0.40x) |
| 64 | 16.20 | 13.06 | 0.81x | 4.66 | 2.49 | 0.53x | 1.80 (0.39x) |
| 256 | 24.76 | 46.48 | 1.88x | 8.03 | 9.48 | 1.18x | 2.93 (0.37x) |
| 1024 | 28.97 | 151.72 | 5.24x | 10.33 | 31.65 | 3.06x | 3.41 (0.33x) |
| 4096 | 30.06 | 348.50 | 11.59x | 10.89 | 79.05 | 7.26x | 3.42 (0.31x) |
| 65536 | 28.44 | 604.23 | 21.25x | 10.12 | 127.31 | 12.58x | 3.24 (0.32x) |

Per-call latency p50, microseconds, software / FPGA DMA (same tool):

| size B | KR260 sw / FPGA | PYNQ sw / FPGA |
|---|---|---|
| 16 | 2.1 / 4.8 | 8.9 / 25.2 |
| 64 | 3.9 / 4.8 | 13.7 / 25.5 |
| 256 | 10.2 / 5.4 | 31.7 / 26.8 |
| 1024 | 34.9 / 6.6 | 98.1 / 32.1 |
| 4096 | 133.8 / 11.6 | 367.2 / 51.4 |
| 65536 | 2137.6 / 106.7 | 5966.6 / 499.3 |

In this like-for-like view the PYNQ FPGA (DMA) is faster than the software baseline from 256 B up; the KR260's DMA path wins from 256 B. The KR260 speed-up at 64 KiB (21.2x) is about twice the PYNQ's (12.6x): the KR260's FPGA moves 604 MB/s, the PYNQ's 127 MB/s (its AXI side and CPU copies are slower), while the A9's software AES (10.1 MB/s) is 2.8x slower than the A53's (28.4 MB/s).

#### 1b. PYNQ through the HAL entry points (aes_y10, encrypt AND decrypt): the path the gateway uses

NOT comparable to the KR260 table above: here the software row is the HAL's software backend, which sets up an OpenSSL context per call (39.5 us per 16 B call here against 8.9 us in pqbench on the same board), so the FPGA looks better at small sizes than in 1a. No equivalent measurement exists for the KR260.

| dir | size B | PYNQ software MB/s | PYNQ DMA fast copy MB/s | speed-up | latency sw / FPGA us | DMA word-wise copy MB/s | AXI-Lite MB/s |
|---|---|---|---|---|---|---|---|
| encrypt | 16 | 0.40 | 0.96 | 2.37x | 39.5 / 16.7 | 0.93 | 1.09 |
| encrypt | 256 | 4.06 | 13.88 | 3.42x | 63.0 / 18.4 | 9.59 | 3.25 |
| encrypt | 1500 | 8.58 | 54.97 | 6.41x | 174.9 / 27.3 | 19.46 | 3.64 |
| encrypt | 4096 | 10.22 | 89.02 | 8.71x | 400.9 / 46.0 | 22.54 | 3.71 |
| encrypt | 65536 | 10.97 | 118.72 | 10.82x | 5971.9 / 552.0 | 24.34 | 3.72 |
| decrypt | 16 | 0.39 | 0.94 | 2.40x | 40.6 / 16.9 | 0.91 | 1.08 |
| decrypt | 256 | 4.00 | 13.63 | 3.41x | 64.0 / 18.8 | 9.18 | 3.24 |
| decrypt | 1500 | 8.55 | 53.00 | 6.20x | 175.5 / 28.3 | 18.15 | 3.64 |
| decrypt | 4096 | 10.24 | 84.77 | 8.28x | 400.0 / 48.3 | 20.86 | 3.70 |
| decrypt | 65536 | 11.09 | 112.02 | 10.10x | 5908.1 / 585.1 | 22.45 | 3.72 |

CPU per MB at 64 KiB (user+sys, encrypt): KR260 software 39.49 ms/MB, FPGA DMA poll 1.65 ms/MB (23.9x less); PYNQ software 91.1 ms/MB, FPGA DMA fast copy 8.5 ms/MB (10.7x less), DMA word-wise copy 41.2 ms/MB, AXI-Lite 268.9 ms/MB (more than software). On both boards the CPU is busy during the hardware job (polling): cpu/wall 100 %.

Crossover (FPGA DMA vs software): KR260 (pqbench): enc: FPGA faster from 256 B up (slower below); dec: FPGA faster from 256 B up (slower below). PYNQ pqbench (1a): see the table, the DMA wins from 256 B up. PYNQ via the HAL (1b): DMA with the fast copy wins at every size measured (16 B to 64 KiB, because the HAL's software path pays about 30 us more per call than pqbench's); the word-wise copy also wins at every size but only 2.2x at 64 KiB; **AXI-Lite wins only below about 170 B and is 2.9x SLOWER than software at 64 KiB (3.7 vs 11 MB/s)**; the cached DMA mode loses below about 80 B. The calibrated PYNQ AES cut-off (208 B) came from the pqbench row (1a view).

Sources: KR260 `2026-11-24_kr260_c_aes_decrypt` (pqbench, 5 x 0.3 s per cell, pinned core 2, baseline = OpenSSL with OPENSSL_armcap=0x1), `2026-11-24_kr260_aes_cpu_power` (CPU per MB). PYNQ 1a: `2026-11-24_pynqz2_y5_benchmark/main` (the same pqbench tool, 5 x 0.3 s, KECCAK_MIN_HW_BYTES=0, hardware forced). PYNQ 1b and CPU per MB: `2026-11-24_pynqz2_y10_aes` (aes_y10: per-call timing of the HAL software / DMA / AXI-Lite entry points, 3 reps, pinned core 1). CPU per MB for the KR260 is pqbench cpu_fraction / MB/s; for the PYNQ getrusage over the loop.

### 2. Keccak / ML-KEM-768 / ML-DSA-65 per operation (liboqs baseline, microseconds, median of 5 run medians)

| operation | KR260 software | KR260 default (288 B cut-off) (speed-up) | KR260 forced HW (speed-up) | PYNQ software | PYNQ default (0 B cut-off) (speed-up) | PYNQ forced HW (speed-up) | PYNQ sw / KR260 sw |
|---|---|---|---|---|---|---|---|
| ML-KEM-768 keygen | 106 | 106 (1.01x) | 113 (0.94x) | 1233 | 858 (1.44x) | 846 (1.46x) | 11.6x |
| ML-KEM-768 encaps | 116 | 116 (1.01x) | 123 (0.94x) | 1358 | 984 (1.38x) | 972 (1.40x) | 11.7x |
| ML-KEM-768 decaps | 137 | 128 (1.08x) | 135 (1.02x) | 1692 | 1177 (1.44x) | 1166 (1.45x) | 12.3x |
| ML-DSA-65 keygen | 826 | 841 (0.98x) | 743 (1.11x) | 4800 | 2862 (1.68x) | 2834 (1.69x) | 5.8x |
| ML-DSA-65 sign | 3634 | 3662 (0.99x) | 3495 (1.04x) | 12620 | 9659 (1.31x) | 8959 (1.41x) | 3.5x |
| ML-DSA-65 verify | 931 | 938 (0.99x) | 836 (1.11x) | 4777 | 2858 (1.67x) | 2841 (1.68x) | 5.1x |

Keccak share of the operation: KR260 (perf cycles, liboqs native, `2026-11-24_kr260_pqc` / `_c_pqc_288`): ML-KEM-768 57-61 %, ML-DSA-65 11-33 % (reference numbers of the brief). PYNQ (direct timing of the HAL Keccak calls with the timer overhead subtracted, HAL software routing, `2026-11-24_pynqz2_y8y9_pqc/keccak_share.csv`): ML-KEM 55-63 %, ML-DSA 46-67 % - a different method (no perf on the PYNQ; liboqs' own Keccak cannot be wrapped), so only roughly comparable. With the FPGA on the CPU spends 37-50 % (ML-KEM) and 24-47 % (ML-DSA) of the operation inside the HAL Keccak call (copies, start, wait).

Reading: on the KR260 the default routing (288 B cut-off) is about neutral (0.98-1.08x); forced hardware makes ML-KEM keygen/encaps 6 % slower (0.94x) and saves 11 % on ML-DSA keygen/verify and 4 % on sign, as the brief's reference numbers say (~10 % saved on ML-DSA, ~7 % slower ML-KEM). On the PYNQ's slow A9 the software Keccak is so slow that the FPGA wins everywhere: ML-KEM 1.38-1.44x, ML-DSA keygen/verify 1.67x, sign 1.3x (wide spread). Per-call: the hardware Keccak call takes 13.4 us (16 B) to 68 us (4 KiB) against software 18.8 us to 541 us on the PYNQ (`2026-11-24_pynqz2_y8y9_pqc/percall_default.csv`).

### 3. FPGA cost (whole combined design, Vivado 2022.1 reports in the repo; power not measured on the PYNQ)

|  | KR260 (xck26) | PYNQ-Z2 (xc7z020) |
|---|---|---|
| LUT | 40,881 / 117,120 = 34.9 % | 41,496 / 53,200 = 78.0 % |
| FF | 32,712 = 14.0 % | 30,098 / 106,400 = 28.3 % |
| BRAM tiles | 8 = 5.6 % | 8 = 5.7 % |
| DSP | 0 | 0 |
| clocks achieved (AES / Keccak) | 99.999999 / 249.999998 MHz | 100.000000 / 58.823529 MHz |
| worst slack WNS (AES clock / Keccak clock) | +3.264 / +0.438 ns | +0.388 / +1.249 ns |
| power | board 3.62 W idle with the design (INA260), not FPGA-only | not measured (no sensor) |

Sources: `2026-11-24_kr260_fpga_cost`, `2026-11-24_pynqz2_y11_fpga_cost` (bitstream sha256 checked against the loaded file). The same RTL uses 2.2x the share of the PYNQ's LUTs, and its AES clock has only 0.39 ns of slack.

### 4. End to end through the gateway, ONE device, LOCAL RIG (device, echo servers and gateway on the same board)

| metric | KR260 FPGA on | KR260 FPGA off | KR260 speed-up (off / on) | PYNQ FPGA on | PYNQ FPGA off | PYNQ speed-up (off / on) |
|---|---|---|---|---|---|---|
| classical handshake p50 / p99 ms (device side) | 33.4 / 38.3 | 33.5 / 36.8 | 1.00x | 45.3 / 71.7 | 46.4 / 220.3 | 1.03x |
| classical gateway CPU per handshake p50 ms | 3.84 | 3.84 | 1.00x | 11.74 | 11.74 | 1.00x |
| pq handshake p50 / p99 ms (device side) | 52.8 / 89.6 | 58.1 / 89.5 | 1.10x | 110.4 / 421.8 | 165.9 / 480.9 | 1.50x |
| pq gateway CPU per handshake p50 ms | 13.10 | 18.60 | 1.42x | 26.07 | 68.92 | 2.64x |
| E1 1500 B record RTT p50 ms (latency pass) | 3.13 | 3.35 | 1.07x | 7.66 | 8.17 | 1.07x |
| E1 1500 B gateway CPU avg % (latency pass) | 1.90 | 2.59 | 1.37x | 4.87 | 8.05 | 1.65x |
| E1 1500 B echoes/s (goodput pass) | 331.72 | 331.63 | 1.00x | 132.74 | 132.13 | 1.00x |

Sources: KR260 `2026-11-24_kr260_c_e2e_single`; PYNQ `2026-11-24_pynqz2_y12_e2e_single`. FPGA on = AES via the HAL (--aes-hw) + Keccak on the FPGA with each board's cut-offs (KR260 64 B / 288 B, PYNQ 208 B / 0 B), queue on; off = software AES and Keccak. Local rig: the simulated device competes for the same cores. Different local patches/staging commits (KR260 284243e, PYNQ fe2aecf). The PQ handshake speed-up is bigger on the PYNQ (1.50x p50, gateway CPU 2.6x) than on the KR260 (1.10x p50, 1.42x gateway CPU); the classical handshake is unchanged on both.

### 5. Multi-session limit (E4 ramp, local rig, devices share the cores with the gateway)

| handshakes | KR260 FPGA on: largest fleet OK | KR260 FPGA off | PYNQ FPGA on: largest fleet OK | PYNQ FPGA off: largest fleet OK |
|---|---|---|---|---|
| pq | 256 (fails at 512: handshake p99 9784 ms > 5 s) | not run | 64 (fails at 128: handshake p99 14532 ms > 5 s) | 32 (fails at 64: handshake p99 6087 ms > 5 s) |
| classical | 256 (fails at 512: handshake p99 8282 ms > 5 s) | not run | 64 (fails at 128: handshake p99 8289 ms > 5 s) | 64 (fails at 128: handshake p99 8528 ms > 5 s) |

Sources: KR260 `2026-11-23_e2e_e1_e8` (full E1-E8 suite of 2026-11-23, FPGA on, ramp from 128; an earlier staging/HAL build than the add-on session); PYNQ `2026-11-24_pynqz2_y13_e4_ramp` (ramp from 4, FPGA on and off). Break rule in both: success < 95 % or handshake p99 > 5 s (or resource errors / memory). The KR260 FPGA-off ramp was not run. The KR260 limit is 256 devices (4 cores), the PYNQ 64 (2 cores at half the clock) for FPGA on; on the PYNQ the FPGA doubles the PQ limit (32 -> 64) and leaves the classical limit unchanged (64). The ramp steps are powers of two, so each 'largest OK' is within a factor of two of the true limit. Memory was never limiting on the PYNQ (MemAvailable >= 311 MB).

### 6. Not run / not measured

- PYNQ interrupt (UIO) path: not available on this image; polling only. PYNQ power: not measured. KR260 E4 with the FPGA off: not run. PYNQ: E2, E5-E8, the real-ESP32 test and the poll-mode sweep were not run. Cut-offs were calibrated once (Y6) against the pqbench OpenSSL row and not re-derived against the HAL software row (see section 1).



## 8. Corrections, caveats and what was not run

**Corrections found in the follow-up checks (details in README.md of this folder):**
1. The "known-answer failure" after Y12 was a bug in my Y12 script (it overwrote the test-binary path variable `B`), so the test never ran. My earlier explanation (a rig process still holding the engine lock) was wrong; no lock holder or leftover process was found in any of 4 new rig runs, and the KAT passed 88/88 + 88/88 right after each. All known-answer and correctness tests of the session (Y4, sweeps, Y10, repeats) passed with 0 mismatches.
2. The hardware queue is ON by default on pynqz2 since PR #34, because the preset became "calibrated"; the plan said the queue stays off and I did not ask before merging. All Y5, Y10 and Y4 numbers are queue-off; Y12, Y13 and the Y9 "calibrated default" rows are queue-on (table in README.md section 2). Queue ON vs OFF made no clear difference in E3 or in one E4 step.
3. The Y13 result "PQ limit 64 with the FPGA, 32 without" is marginal at 64: the same 64-device PQ step gave handshake p99 4.59 s, 4.74 s and 5.13 s (the break rule is 5 s). What is solid: the FPGA-off run failed at 64 (6.09 s) and the FPGA-on runs were about 25 % lower at the same fleet size. Powers of two bracket each limit within a factor 2 and every step is a single run.
4. The AES cut-off of 208 B is conservative for the gateway: against the HAL's own software path the calibration tool gives 0 B. (Against the pqbench OpenSSL row, the one used for Y6, 208 B.)
5. The e2e suite is local-only patches (not on staging); they were not saved in the Y12/Y13 folders at first and are now (`local_patches/`).
6. The overnight log's Y14 row said 19:45-20:05; the real window was about 19:37-19:43 UTC (board clock). Corrected in this commit.

**Other caveats.** End-to-end and E4 numbers are a LOCAL RIG: gateway, echo servers and the simulated devices share the board's 2 cores, so they show the gateway's cost relative to that, not a deployed system's capacity. The FPGA paths poll, so the CPU is not free during a hardware job (cpu = wall time on every path). Y10 pins to core 1 and times each call (118.7 MB/s at 64 KiB vs 134.8 MB/s for the unpinned whole-loop figure; the cause of the 12 % was not investigated). The Keccak share on the PYNQ is measured by wrapping the HAL calls (timer overhead subtracted), not by perf, so it is only roughly comparable with the KR260's perf figures. With the queue on, waits of up to 53 ms were recorded although the cap is 2 ms.

**Not run / not measured:** the interrupt (UIO) path (this image has no UIO nodes); PYNQ power (no sensor); E2, E5-E8, the real-ESP32 test and the poll-mode sweep on the PYNQ; the KR260 E4 ramp with the FPGA off; a cut-off calibration against the HAL software path (only computed, not applied); AES messages below 16 B; a 'queue on' benchmark of the queue itself (`pq_benchmark.py --queue`); repetitions of the E1/E3/E4 runs beyond the follow-up reruns.

# KR260 vs PYNQ-Z2: what the FPGA gives on a big and on a small CPU (2026-11-24)

KR260 = Kria K26, 4x Cortex-A53 ~1.3 GHz, aarch64, PL: AES 100 MHz + Keccak 250 MHz. PYNQ-Z2 = 2x Cortex-A9 650 MHz, armv7, 512 MB, PL: AES 100 MHz + Keccak 58.82 MHz, 78 % of the LUTs. Both: combined AES-GCM + Keccak bitstream, polling (the PYNQ image has no UIO nodes, so no interrupt path), the unaccelerated software baseline (static OpenSSL 3.5.5, liboqs 0.15.0 with ARM AES/SHA off; no NEON liboqs on armv7). Speed-up = software / hardware (>1 means the FPGA is faster). Each table names the run folders (under docs/hw_runs/) that its numbers come from. Methods differ slightly between boards where noted; read the notes under each table before comparing across boards.

## 1. AES-256-GCM: throughput, latency, CPU per MB, crossover

### 1a. Like-for-like across boards: pqbench, 1 session, ENCRYPT, hardware forced, software = static OpenSSL 3.5.5 baseline (armcap 0x1)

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

### 1b. PYNQ through the HAL entry points (aes_y10, encrypt AND decrypt): the path the gateway uses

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

## 2. Keccak / ML-KEM-768 / ML-DSA-65 per operation (liboqs baseline, microseconds, median of 5 run medians)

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

## 3. FPGA cost (whole combined design, Vivado 2022.1 reports in the repo; power not measured on the PYNQ)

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

## 4. End to end through the gateway, ONE device, LOCAL RIG (device, echo servers and gateway on the same board)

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

## 5. Multi-session limit (E4 ramp, local rig, devices share the cores with the gateway)

| handshakes | KR260 FPGA on: largest fleet OK | KR260 FPGA off | PYNQ FPGA on: largest fleet OK | PYNQ FPGA off: largest fleet OK |
|---|---|---|---|---|
| pq | 256 (fails at 512: handshake p99 9784 ms > 5 s) | not run | 64 (fails at 128: handshake p99 14532 ms > 5 s) | 32 (fails at 64: handshake p99 6087 ms > 5 s) |
| classical | 256 (fails at 512: handshake p99 8282 ms > 5 s) | not run | 64 (fails at 128: handshake p99 8289 ms > 5 s) | 64 (fails at 128: handshake p99 8528 ms > 5 s) |

Sources: KR260 `2026-11-23_e2e_e1_e8` (full E1-E8 suite of 2026-11-23, FPGA on, ramp from 128; an earlier staging/HAL build than the add-on session); PYNQ `2026-11-24_pynqz2_y13_e4_ramp` (ramp from 4, FPGA on and off). Break rule in both: success < 95 % or handshake p99 > 5 s (or resource errors / memory). The KR260 FPGA-off ramp was not run. The KR260 limit is 256 devices (4 cores), the PYNQ 64 (2 cores at half the clock) for FPGA on; on the PYNQ the FPGA doubles the PQ limit (32 -> 64) and leaves the classical limit unchanged (64). The ramp steps are powers of two, so each 'largest OK' is within a factor of two of the true limit. Memory was never limiting on the PYNQ (MemAvailable >= 311 MB).

## 6. Not run / not measured

- PYNQ interrupt (UIO) path: not available on this image; polling only. PYNQ power: not measured. KR260 E4 with the FPGA off: not run. PYNQ: E2, E5-E8, the real-ESP32 test and the poll-mode sweep were not run. Cut-offs were calibrated once (Y6) against the pqbench OpenSSL row and not re-derived against the HAL software row (see section 1).


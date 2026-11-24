# Y8+Y9: ML-KEM-768 / ML-DSA-65 on the PYNQ-Z2, software vs FPGA Keccak (2026-11-24)

Build: staging fe2aecf on the board (static liboqs 0.15.0 armv7 baseline: no NEON on armv7, ARM AES/SHA2/SHA3 off, no OpenSSL; HAL Keccak driver as the gateway uses it). Combined bitstream sha256 058509b7..., FCLK1 58.823529 MHz. Driver `perf_pq.c` (one operation in a loop, result checked before and after), pinned to core 1 (`taskset -c 1`), `sudo env PQ_BOARD=pynqz2`. Per cell: 5 runs; iterations per run 3000 (ML-KEM), 1000 (ML-DSA keygen/verify), 500 (ML-DSA sign), 20 warm-up. Scripts: y89.sh, build.sh, summarize_latency.py, share.py.

Routings: `sw_liboqs_native` = liboqs' own Keccak (the unaccelerated baseline); `sw_hal_keccak_sw` = liboqs SHA-3 -> HAL callbacks with KECCAK_BACKEND=sw (HAL's portable-C Keccak: the gateway with the FPGA off); `hw_calibrated_default` = HAL callbacks, pynqz2 preset as merged (Keccak cut-off 0 B, queue default); `hw_forced` = KECCAK_MIN_HW_BYTES=0 PQ_HW_QUEUE=0. With the 0 B cut-off the calibrated default and forced hardware route every call to the FPGA, so they differ only by the queue code path (the two rows agree within 1-7 %).

## Latency per operation, microseconds: median of the 5 run medians (within-run p10 - p90), speed-up = native / routing

| operation | software native | software HAL Keccak | calibrated default | forced hardware | speed-up default vs native | speed-up default vs HAL-sw |
|---|---|---|---|---|---|---|
| ML-KEM-768 keygen | 1232.6 (1230.6-1272.7) | 1173.2 (1168.8-1206.0) | 858.2 (855.2-897.5) | 845.8 (842.5-884.6) | 1.44x | 1.37x |
| ML-KEM-768 encaps | 1358.2 (1356.3-1391.4) | 1297.3 (1293.3-1324.7) | 984.4 (981.0-1008.1) | 972.4 (968.8-988.3) | 1.38x | 1.32x |
| ML-KEM-768 decaps | 1691.6 (1689.2-1727.0) | 1618.0 (1611.7-1645.1) | 1176.9 (1173.8-1208.2) | 1166.4 (1162.9-1197.0) | 1.44x | 1.37x |
| ML-DSA-65 keygen | 4799.8 (4765.1-4903.7) | 4524.5 (4502.2-4549.6) | 2861.9 (2854.9-2901.4) | 2834.2 (2827.3-2874.3) | 1.68x | 1.58x |
| ML-DSA-65 sign | 12619.8 (6565.3-28797.6) | 12175.7 (6292.1-27045.3) | 9659.2 (4618.7-21607.8) | 8959.1 (4583.1-21939.4) | 1.31x | 1.26x |
| ML-DSA-65 verify | 4776.8 (4745.4-4813.6) | 4536.1 (4513.3-4560.2) | 2858.5 (2853.1-2899.1) | 2840.8 (2834.3-2880.9) | 1.67x | 1.59x |

ML-DSA sign has a wide within-run spread (rejection sampling: p10 about half and p90 about twice the median); its between-run medians are 12235.1-13057.3 us (native) and 9263.2-10014.9 us (default). All 120 latency runs: result checks pass, failed_calls 0.

## Keccak calls per operation (HAL statistics over the timed loop)

| operation | HAL software routing: sw calls | calibrated default: hw / sw calls | forced: hw / sw calls |
|---|---|---|---|
| ML-KEM-768 keygen | 19.28 | 19.00 / 0.26 | 19.00 / 0.32 |
| ML-KEM-768 encaps | 19.00 | 19.00 / 0.00 | 19.00 / 0.00 |
| ML-KEM-768 decaps | 20.00 | 20.00 / 0.00 | 20.00 / 0.00 |
| ML-DSA-65 keygen | 43.00 | 43.00 / 0.00 | 43.00 / 0.00 |
| ML-DSA-65 sign | 67.52 | 67.76 / 0.00 | 67.46 / 0.00 |
| ML-DSA-65 verify | 34.00 | 34.00 / 0.00 | 34.00 / 0.00 |

(One call = one HAL hash/absorb-finalize-squeeze unit. hw_fail=0 and hw_busy=0 in all 90 HAL-routed latency runs (counted from latency.csv). ML-KEM keygen shows 0.26-0.32 software calls per operation even when the FPGA is on; the cause (a squeeze or small message the HAL serves in software) was not investigated.)

## Keccak share of the operation, by DIRECT TIMING of the HAL Keccak calls (no perf on this board)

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


## Hardware-path breakdown, once, default settings (tools/percall_bench, `percall_default.csv`, `percall_profile.csv/.err`; 2000 calls per size, core 1)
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

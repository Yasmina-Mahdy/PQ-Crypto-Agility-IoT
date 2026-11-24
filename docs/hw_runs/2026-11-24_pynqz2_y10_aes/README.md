# Y10 AES-256-GCM per path, encrypt and decrypt, PYNQ-Z2, 2026-11-24

Build: staging fe2aecf on the board; `aes_y10.c` (this folder) linked with static OpenSSL 3.5.5 (baseline mask armcap=0x1, `verified=yes` at start-up) and the HAL as the gateway uses it. Combined bitstream sha256 058509b7..., FCLK0 100 MHz. Every run `sudo env PQ_BOARD=pynqz2 PQ_HW_QUEUE=0 ... taskset -c 1`, one process at a time, 3 repetitions; per call 3000 (<=256 B), 1500 (<=1500 B), 600 (4 KiB), 40-120 (64 KiB) calls, each timed with CLOCK_MONOTONIC; table = median over the reps of the per-call median. Routing: `sw` = hal_aes_gcm_sw_* (OpenSSL EVP, per call), `axi` = hal_aes_gcm_hw_* (AXI-Lite), `dma` = hal_aes_gcm_dma_* called directly (so hal.c's size threshold does not decide the path); the DMA copy mode: default = fast memcpy (`dma_fast_copy`), `AES_GCM_DMA_COPY=word` = the old F2 copy (`dma_word_copy`), `AES_GCM_DMA_CACHED=1` = cached buffer mode (extra row). Polling only (no interrupt path on this image).
There is NO "accelerated software" row: the Cortex-A9 has no AES/PMULL/SHA instructions (armcap_P=0x0 verified), so OpenSSL here is the only software path; NEON is on.
Known-answer tests: before any timing every path runs 81 checks (3 random key/IV/message sets for each of the 9 sizes x 3 checks: ciphertext||tag identical to an independent OpenSSL EVP computation, decrypt of the reference gives the plaintext, a flipped tag bit gives CRYPTO_ERR_AUTH) and every timing loop re-checks its last result: 0 mismatches in all 5 runs of 3 reps (a mismatch would exit 3). Files: <path>.csv raw rows (path,dir,size,rep,iter,median/p10/p90 latency, MB/s, cpu), tables.md (these tables), analyze.py, run_y10.sh, env.txt, precheck*.txt.

### ENCRYPT: median latency per call in us (tag included), MB/s = size / latency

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

### DECRYPT: median latency per call in us (tag included), MB/s = size / latency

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

### CPU time per MB processed (user + system, getrusage over the timed loop), ms per MB; per call in us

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

## Plain reading
- **DMA with the fast copy beats software at every size measured, from 16 B up**: 16.7 vs 39.5 us at 16 B (2.4x), 10.8x at 64 KiB (118.7 vs 11.0 MB/s encrypt). Decrypt is within 3-6 % of encrypt on every path.
- **AXI-Lite wins only for tiny messages**: faster than software up to about 170 B (14.7 vs 39.5 us at 16 B) and then LOSES: at 1500 B it is 2.4x slower than software, at 64 KiB 2.9x slower (3.7 MB/s vs 11 MB/s). Do not route anything above ~170 B through AXI-Lite on this board.
- **The word-wise copy (F2) costs a factor 4.9 at 64 KiB** (2692 vs 552 us); it still beats software 2.2x. The cached buffer mode is in between (1151 us) and is slower than the fast copy at every size; below about 80 B it is slower than software.
- **Fixed per-call overhead** (latency at 16 B): software 39.5 us (per-call EVP context and key schedule), DMA fast 16.7, AXI-Lite 14.7, DMA cached 45.0. Slope (4 KiB -> 64 KiB): software 93 us/KiB, DMA fast 8.4, DMA word-wise 41.8, AXI-Lite 275, cached 17.4.
- **CPU per MB at 64 KiB** (user+sys): software 91 ms/MB, DMA fast 8.5 ms/MB (10.7x less), DMA word-wise 41 ms/MB, AXI-Lite 269 ms/MB (3x MORE than software), cached 17.7. CPU time equals wall time on every path (101 %): the hardware paths busy-wait/copy, the CPU is not free during the job (polling, no interrupts).
- Caveats: this driver pins to core 1 and times every call; the 64 KiB fast-copy figure here (118.7 MB/s) is 12 % below the 134.8 MB/s of the earlier hal_hw_test run (unpinned, whole-loop time) - the cause was not investigated. The 208 B AES cut-off of the Y6 calibration was derived against the benchmark's OpenSSL row (fixed cost about 7.5 us); the HAL's own software path costs 39.5 us per call at 16 B, against which the DMA hardware wins even at 16 B, so the 208 B cut-off is conservative for small records. Not re-calibrated here.

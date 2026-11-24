# PYNQ-Z2: why HW DMA AES at 64 KiB reads ~24 MB/s (Nov 19 smoke run: ~131 MB/s), 2026-11-24

Report only; no defaults changed. Board idle, PYNQ combined bitstream loaded (sha256 058509b7…), PQ_BOARD=pynqz2 via `sudo env`, one process at a time,
no PYNQ process started after the load. Staging commit 198cb09. Raw logs: `raw/`, `raw_keccak/`; scripts: `run_matrix.sh`, `run_keccak_matrix.sh`; test program `dma_keccak_diag.c`.

## Answer
**Cause: commit 5a2bfff "aligned word-sized accesses on the AES DMA buffer (audit F2)" (hal/dma_buf.h).** It replaced `memcpy`/`memset` on the uncached
(O_SYNC, write-combine) DMA buffer by one aligned 32-bit volatile load or store per word. Nothing else changed the rate:
the old HAL source (cc75a49, the smoke run's code; and 5a2bfff's parent) run on TODAY's combined bitstream with only the AES core address changed
(0x40000000 -> 0x43C00000, the one number that differs in the preset) gives **135 MB/s at 64 KiB**; 5a2bfff alone drops it to **24 MB/s**.
24 MB/s is therefore NOT the true number for this design: the hardware wait is ~86 us per 64 KiB (see profile), the CPU copies are the limit.
The same uncached-copy cost is documented for the KR260 in the HAL comment (k11: "64 KB encrypt about 2372 us uncached, about 130 us" cached).

## 1. Board state
Idle (load 0.00, no build/benchmark process; only sshd/top). CPU: no cpufreq driver, fixed; ARM PLL 1300 MHz, cpu_div 650 MHz (clk_summary), BogoMIPS 325 = 650 MHz.
Die temperature 44.7 C before, see `board_state.txt` after. udmabuf0 1 MiB sync_mode 2 (write-combine), udmabuf1 4 MiB sync_mode 1. fpga0 operating, state `combined`.
(Side note: the kernel clock tree still lists fclk1 as 142.857 MHz; load_overlay.py read 58.823529 MHz from the PS registers via pynq.Clocks, which is what counts.
The kernel tree does not see register writes made by PYNQ. Not relevant to AES, which is on fclk0 = 100 MHz.)

## 2. Smoke run vs now
| | Nov 19 smoke run (131 MB/s) | now (24 MB/s) |
|---|---|---|
| tool | hal_hw_test (throughput(): same code, `git diff` only touches the sizes of my bench) | same |
| message / iterations | 64 KiB, 50 iterations | 64 KiB, 50 (hal_hw_test) / 200 (bench) |
| polling | register polling, no IRQ | same (no UIO device on this image either) |
| buffer | /dev/udmabuf0 1 MiB, O_SYNC, sync_mode 2, "uncached write-combine" | same |
| bitstream | AES-only aes_gcm_pynq_wrapper.bit (core 0x40000000, DMA 0x40400000) | combined (core 0x43C00000, same DMA 0x40400000) |
| HAL source | cc75a49: `memcpy`/`memset` on the buffer | 198cb09: `pq_dmabuf_write/read/zero`, 32-bit accesses (5a2bfff) |
| build | `gcc -O2 -Wall -D_FILE_OFFSET_BITS=64 -DHAVE_SODIUM`, dynamic system libcrypto 3.0.2, libsodium static, default FPU | same line for every binary in this test |
The old AES-only bitstream was NOT reloaded (load_overlay.py only accepts the combined design; instruction was to use the PYNQ combined bitstream). Instead the
old code was run on the combined bitstream, which separates "bitstream" from "HAL code".

## 3. Throughput, MB/s, encrypt, no AAD, mean of 3 runs (every run 88/88 on AXI-Lite and DMA)
HW DMA (polling):
| build | 1 KiB | 4 KiB | 64 KiB |
|---|---|---|---|
| old HAL cc75a49 (smoke code), memcpy, uncached | 54.99 | 104.50 | **135.39** |
| old HAL 5a2bfff^ (parent), memcpy, uncached | 54.55 | 104.01 | 135.27 |
| 5a2bfff (32-bit word copies), uncached | 18.96 | 22.88 | 24.23 |
| staging 198cb09 default (uncached) | 18.03 | 22.66 | 24.29 |
| staging 198cb09, AES_GCM_DMA_CACHED=1 | 17.53 | 40.11 | 58.88 (61.3 in the 6-rep Keccak-"never" runs) |
HW AXI-Lite: 3.85/3.92/3.91 (cc75a49), 3.81/3.88/3.88 (parent), 3.80/3.88/3.88 (5a2bfff), 3.63/3.68/3.69 (staging; both modes). Software OpenSSL 3.0.2: 12.2 / 15.0 / 15.8 in all builds.
Spread between the 3 runs of one config is under 1 % (outlier: staging cached 64 KiB, one run 53.5), so the 5.6x gap is not noise.
(AXI-Lite on staging is 6 % below the old code at all sizes; separate, small, not investigated. Cached mode at 1 KiB is slightly slower than uncached because of the sync system calls.)

Profile, 64 KiB only (PQ_DMA_PROFILE=1, `raw_keccak/profile64k_cached*.log`), per call:
| phase | uncached default | cached |
|---|---|---|
| total | 2716 us (24.1 MB/s) | 1092 us (60.0 MB/s) |
| copy_in | 446 (16 %) | 76 (7 %) |
| wait (hardware) | **86 (3 %)** | **85 (8 %)** |
| copy_out | **1936 (71 %)** | 132 (12 %) |
| wipe | 229 (8 %) | 21 (2 %) |
| sync (3 sysfs cache-maintenance calls, 262 KB) | 3 | **762 (70 %)** |
Uncached: 95 % of the time is the CPU touching the uncached buffer with single 32-bit accesses (reads are the worst: 1.9 ms for 64 KiB). Cached: the kernel cache
maintenance behind u-dma-buf sync_for_* dominates. The DMA + AES core itself needs only ~85 us per 64 KiB in both.

## 4. Does the Keccak engine in the same design change the AES DMA rate? (64 KiB, 6 reps each, `raw_keccak/`)
| Keccak state | uncached AES DMA | cached AES DMA |
|---|---|---|
| never opened by the process | 24.29 | 61.31 |
| opened, one hash done, then idle | 24.29 (no change) | 58.92 (-3.9 %, 6/6 reps below, cause not identified) |
| busy: second thread hashing 64 KiB SHA3-256 on the engine back to back (hw_fail 0, 524/299 hashes per rep) | 22.30 (-8 %) | 31.80 (-48 %) |
An idle Keccak engine does not slow AES. A BUSY one does, most in cached mode. The AES hardware wait itself was not re-profiled under load, so I cannot say
whether the loss is the shared DDR / interconnect or CPU-side contention (both engines' cache maintenance goes through the same kernel L2 operations, and the other
core is busy copying). It matters for Prompt B only if both engines are driven at once.

## 5. Causes, ranked
1. **5a2bfff 32-bit word-at-a-time copies on the uncached buffer (proven).** A/B with everything else equal: 135 -> 24 MB/s; profile: copy_in+copy_out+wipe = 2.6 ms of 2.7 ms.
   `memcpy` on the PYNQ's write-combine (Normal non-cacheable) mapping uses burst/multi-word loads and stores, which the Cortex-A9 handles ~5x faster than single
   loads. The F2 audit item was a KR260 (aarch64 Device-memory / DC ZVA / unaligned) concern; on armv7 the write-combine mapping is not Device memory.
2. Bitstream (AES-only vs combined): ruled out; old code on the combined bitstream = 135 MB/s.
3. Clocks, CPU frequency, governor, temperature, background load, polling mode, build flags: ruled out (650 MHz fixed, 44.7 C, idle, same flags).
4. Keccak engine idle: ruled out (0 % / -4 %); busy Keccak: real but secondary, only when both engines run.
Options for Prompt B (NOT done here): report the 24 MB/s as the staging default and the cached-mode 59-61 MB/s, and/or let the pynqz2 preset use word-wise `memcpy`-style copies
(or cached mode, which the preset does not select; it defaults to cached only on kr260_combined). Whether the old fast copy is safe on every armv7 mapping needs the author
of 5a2bfff to confirm.

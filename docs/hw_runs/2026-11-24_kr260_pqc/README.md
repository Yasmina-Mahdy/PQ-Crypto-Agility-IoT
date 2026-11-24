# KR260 ML-KEM-768 / ML-DSA-65: software baseline vs Keccak FPGA, 2026-11-24 (steps 2-3)

Commit 252177f, PQ_BOARD=kr260_combined, combined bitstream. Driver: perf_pq.c (this folder; one liboqs operation in a loop, result checked
before and after, links liboqs and the HAL unchanged), built by build.sh: `perf_pq_baseline` = liboqs 0.15.0 from ~/pq-deps/aarch64/liboqs
(NEON on, ARM AES/SHA2/SHA3 off, no OpenSSL), `perf_pq_accel` = the repo default liboqs (extern/liboqs/build: OQS_DIST_BUILD=1, generic
target, OpenSSL SHA-2) = "default distribution liboqs", a SECONDARY row. The Cortex-A53 has no SHA-3 instructions (/proc/cpuinfo: aes pmull
sha1 sha2 crc32), so no CPU-accelerated Keccak exists on this board.

Routings (latency.sh, perf.sh):
- `sw_liboqs_native` liboqs' own Keccak (XKCP KeccakP1600), no callbacks: the unaccelerated software baseline.
- `sw_hal_keccak_sw` liboqs SHA-3 -> HAL callbacks, KECCAK_BACKEND=sw (HAL portable C keccakf): the gateway with the FPGA off.
- `hw_default` HAL callbacks, default routing (256 B cut-off, lifetime lock on, memory poll on).
- `hw_forced` KECCAK_MIN_HW_BYTES=0 **and PQ_HW_QUEUE=0**: KECCAK_MIN_HW_BYTES=0 alone still leaves the queue's own 256 B floor
  (PQ_HWQ_KR260_COMBINED_KECCAK_MIN_BYTES), so nothing changed without PQ_HW_QUEUE=0.

Latency: latency.csv (raw, 5 runs per cell, 3000 iterations ML-KEM / 1000 ML-DSA, 20 warm-up, pinned to core 2), latency_summary.csv
(summarize_latency.py: median of run medians, within-run p10/p90, between-run min..max, hw/sw Keccak calls per op).
Profile: perf/ (`perf record -e cycles -F 4000`, user+kernel, /usr/lib/linux-tools/6.8.0-1029-xilinx/perf 6.8.12, text reports
`perf report --stdio --no-children -g none --sort dso,sym`), keccak_share.csv (classify.py: core = permutation, helpers = other
Keccak/SHA-3 code incl. HAL glue, driver = keccak_hw.c, libc, kernel, other).

Earlier profile (54.1% ML-KEM / 53.0% ML-DSA, 58.3/57.1 incl. helpers): its command and build are not recorded anywhere in the repo. The
symbol name KeccakP1600 points to liboqs' own XKCP Keccak, not the HAL one. This run reproduces ML-KEM roughly (permutation 56-61%, 64-69%
incl. helpers) but not ML-DSA (11-33% depending on the operation): that build cannot be identified.

# KR260 AES-256-GCM software encrypt AND decrypt at every size, 2026-11-24 afternoon (Part C2)

Board worktree ~/w/stg1124b at origin/staging eb201d6, PQ_BOARD=kr260_combined, run as the NORMAL USER (no sudo: see STATUS.md in
2026-11-24_kr260_session_b_status); software rows only, which never touch the FPGA. Commands: COMMANDS.txt (pqbench run, 1 session, sizes 16,
64, 256, 1024, 1500, 4096, 65536 B, variants enc:0:a and dec:0:a, 5 repeats of 0.3 s, pinned to core 2). Raw: pqbench_<backend>.csv/.err;
summary.csv = median MB/s over the 5 repeats with min..max, and the median of the per-repeat p50 / p99 call latency. Every cell's output was
checked against OpenSSL (check=pass, 210/210 rows).
- `openssl` = BASELINE: static OpenSSL 3.5.5, OPENSSL_armcap=0x1, `verified=yes` (armcap_P=0x0) printed by this run.
- `openssl_accel` = ACCELERATED software (secondary): same OpenSSL with the CPU's AES/PMULL instructions (PQ_ACCEL=1).
- `libsodium` = ACCELERATED software (secondary): libsodium 1.0.23 AES-GCM with the CPU's AES instructions.

Encrypt is measured again here so that decrypt can be compared with encrypt from the SAME run. This run's encrypt rows are 13-44 % faster
for the baseline (e.g. 64 KiB 28.4 vs 23.9 MB/s, 16 B 7.4 vs 5.1 MB/s) than the morning's pq_benchmark run (2026-11-24_kr260_bench), with
the same build and verified=yes; the board has no cpufreq interface (fixed clock). Differences between the runs: normal user instead of root,
pqbench called directly instead of through pq_benchmark.py, pinned to core 2. The cause is not established; compare rows within one run.
Hardware decrypt (DMA polling, interrupts) was NOT re-measured (needs root); DMA polling decrypt at every size exists, profiled, in
2026-11-24_kr260_aes_profile.

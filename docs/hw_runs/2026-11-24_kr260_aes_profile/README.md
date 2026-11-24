# KR260 AES-256-GCM DMA per-phase profile, 2026-11-24 (step 4)

Commit 252177f, PQ_BOARD=kr260_combined, lifetime lock on, DMA backend polling, forced to hardware at every size (pqbench sets PQ_HW_QUEUE=0).
Command: COMMAND.txt (pqbench run, PQ_DMA_PROFILE=1, encrypt and decrypt, 16..65536 B, 3 repeats of 0.5 s, core 2). Per-phase averages per
size and direction: profile_stderr.txt (`dma_profile[...]` lines: setup, copy_in, cache sync, wait, copy_out, wipe, bookkeeping, register
reads/writes). Throughput / latency rows: pqbench_dma_poll_profile.csv (profiling adds a little time per call; use 2026-11-24_kr260_bench
for the unprofiled numbers).
Correctness (known-answer tests): hal_hw_test 200 seeds 1-3 in 2026-11-24_kr260_lifetime_lock (NIST TC13/TC14 on AXI-Lite and DMA, every
ciphertext and tag compared with OpenSSL: 808 pass / 0 fail per path per seed); every pqbench cell checked against OpenSSL (check=pass).

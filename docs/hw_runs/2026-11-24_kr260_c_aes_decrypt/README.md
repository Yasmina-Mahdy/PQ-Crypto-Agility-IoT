# KR260 AES-256-GCM encrypt AND decrypt at every size, software and hardware rows from ONE run, 2026-11-24 add-on (Part C2)

staging 284243e, PQ_BOARD=kr260_combined, combined bitstream (env.txt), root, pinned to core 2, one pqbench binary for every row (c2.sh,
COMMANDS.txt): 1 session, 16..65536 B, encrypt (enc:0:a) and decrypt (dec:0:a), 5 repeats of 0.3 s each; pqbench forces PQ_HW_QUEUE=0 (the
hardware rows run at every size). 350/350 cells checked against OpenSSL (check=pass). summary.csv: median MB/s with min..max over the 5
repeats, median p50 / p99 call latency, median cpu_fraction.
Rows: openssl = BASELINE (static OpenSSL 3.5.5, OPENSSL_armcap=0x1, verified=yes); openssl_accel = ACCELERATED software (PQ_ACCEL=1, CPU
AES/PMULL); libsodium = ACCELERATED software; dma_poll = FPGA, DMA, polling; dma_irq = FPGA, DMA, interrupt backend with its default poll mode.
Note on the baseline: this run's baseline OpenSSL (root, pinned) matches the afternoon user run (2026-11-24_kr260_aes_sw_decrypt), not the
morning harness run; see 2026-11-24_kr260_c_baseline_mismatch for why. With these numbers the DMA path loses to the baseline at 64 B
(13.06 vs 16.20 MB/s encrypt) and wins from 256 B (46.5 vs 24.8).

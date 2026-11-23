# Benchmark run: kr260_combined, 2026-11-23

Written by `tools/pq_benchmark.py` (measurement engine `tools/pqbench/pqbench.c`). Command lines, versions, environment and
fclk0/fclk1 are in `metadata.json`; HAL/stderr output in `run.log`.

- `raw.csv` one row per repeat. `summary.csv` median/min/max/n per cell + speedup vs the baseline. `skipped.csv` every skipped
  backend or cell with its reason. `baseline_check.csv` in-harness OpenSSL vs `openssl speed` (see below).
- Method: key and buffers set up once, uncounted warm-up, timed loop of 0.30 s, fresh IV every call, encrypt + 16-byte tag out
  (hardware calls include copy in, DMA start, wait, copy out, tag read). MB/s = bytes / elapsed, MB = 1,000,000 bytes. 5 repeats;
  output checked against OpenSSL once per cell, outside the timed loop. Sessions = threads with their own key running at the same
  time; total MB/s = all bytes / wall time. Hardware calls are serialised (see `hw_lock_note` in the metadata).
- Baseline rule: where `openssl speed` and the in-harness OpenSSL row agree within 5.0%, the baseline is `openssl speed`; otherwise the
  in-harness OpenSSL row. Software AES backend of the HAL on this board: **openssl**.
- **Software baseline (docs/SW_BASELINE.md): the results lead with the UNACCELERATED software rows** (`tier=baseline`: OpenSSL AES-GCM, our
  software Keccak, liboqs built without CPU crypto instructions; NEON on, no dedicated AES/PMULL/SHA instructions). `tier=accelerated` rows
  (libsodium AES, default OpenSSL = `openssl_accel`, default liboqs = `liboqs_sw_accel`) are SECONDARY. `tier=hardware` = the FPGA paths.
  Speedups are against the baseline rows. Baseline in this run: `mode=baseline arch=arm OPENSSL_armcap=0x1 armcap_P=0x0 verified=yes openssl="OpenSSL 3.5.5 27 Jan 2026"`
  (OpenSSL baseline prefix: /home/ubuntu/pq-deps/aarch64/openssl; liboqs baseline prefix: /home/ubuntu/pq-deps/aarch64/liboqs; liboqs build: DIST_BUILD=off OPENSSL=off ARM_NEON=ON ARM_AES=off ARM_SHA2=off ARM_SHA3=off X86_AES=off X86_SHA2=off).

## Skipped (0 entries, see skipped.csv)


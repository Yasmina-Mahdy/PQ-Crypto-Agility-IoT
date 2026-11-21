# Benchmark run: kr260_combined, 2026-11-21

Written by `tools/pq_benchmark.py` (measurement engine `tools/pqbench/pqbench.c`). Command lines, versions, environment and
fclk0/fclk1 are in `metadata.json`; HAL/stderr output in `run.log`.

- `raw.csv` one row per repeat. `summary.csv` median/min/max/n per cell + speedup vs the baseline. `skipped.csv` every skipped
  backend or cell with its reason. `baseline_check.csv` in-harness OpenSSL vs `openssl speed` (see below).
- Method: key and buffers set up once, uncounted warm-up, timed loop of 0.05 s, fresh IV every call, encrypt + 16-byte tag out
  (hardware calls include copy in, DMA start, wait, copy out, tag read). MB/s = bytes / elapsed, MB = 1,000,000 bytes. 1 repeats;
  output checked against OpenSSL once per cell, outside the timed loop. Sessions = threads with their own key running at the same
  time; total MB/s = all bytes / wall time. Hardware calls are serialised (see `hw_lock_note` in the metadata).
- Baseline rule: where `openssl speed` and the in-harness OpenSSL row agree within 5.0%, the baseline is `openssl speed`; otherwise the
  in-harness OpenSSL row. Software AES backend of the HAL on this board: **libsodium**.

## AES-256-GCM encrypt, 1 session (MB/s, median)

| backend | size | MB/s | min..max | speedup vs baseline |
|---|---|---|---|---|
| axi_lite | 4096 | 5.64176 | 5.64176..5.64176 | 0.01337 |
| dma_irq | 4096 | 22.2703 | 22.2703..22.2703 | 0.05276 |
| dma_poll | 4096 | 24.3848 | 24.3848..24.3848 | 0.05777 |
| libsodium | 4096 | 445.009 | 445.009..445.009 | 1.054 |
| openssl | 4096 | 422.09 | 422.09..422.09 | 1 |
| openssl_scalar | 4096 | 24.4213 | 24.4213..24.4213 | 0.05786 |

## Skipped (2 entries, see skipped.csv)

- aes / wolfcrypt: wolfSSL not found at build time (no libwolfssl.a / headers)

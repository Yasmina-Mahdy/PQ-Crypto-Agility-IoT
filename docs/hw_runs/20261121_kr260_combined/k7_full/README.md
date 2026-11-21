# Benchmark run: kr260_combined, 2026-11-21

Written by `tools/pq_benchmark.py` (measurement engine `tools/pqbench/pqbench.c`). Command lines, versions, environment and
fclk0/fclk1 are in `metadata.json`; HAL/stderr output in `run.log`.

- `raw.csv` one row per repeat. `summary.csv` median/min/max/n per cell + speedup vs the baseline. `skipped.csv` every skipped
  backend or cell with its reason. `baseline_check.csv` in-harness OpenSSL vs `openssl speed` (see below).
- Method: key and buffers set up once, uncounted warm-up, timed loop of 0.30 s, fresh IV every call, encrypt + 16-byte tag out
  (hardware calls include copy in, DMA start, wait, copy out, tag read). MB/s = bytes / elapsed, MB = 1,000,000 bytes. 5 repeats;
  output checked against OpenSSL once per cell, outside the timed loop. Sessions = threads with their own key running at the same
  time; total MB/s = all bytes / wall time. Hardware calls are serialised (see `hw_lock_note` in the metadata).
- Baseline rule: where `openssl speed` and the in-harness OpenSSL row agree within 5.0%, the baseline is `openssl speed`; otherwise the
  in-harness OpenSSL row. Software AES backend of the HAL on this board: **libsodium**.

## AES-256-GCM encrypt, 1 session (MB/s, median)

| backend | size | MB/s | min..max | speedup vs baseline |
|---|---|---|---|---|
| axi_lite | 1024 | 6.58293 | 6.58201..6.59757 | 0.02665 |
| dma_irq | 1024 | 18.9063 | 16.3452..18.923 | 0.07654 |
| dma_poll | 1024 | 20.7028 | 20.695..20.7118 | 0.08381 |
| libsodium | 1024 | 384.666 | 384.411..384.706 | 1.557 |
| openssl | 1024 | 247.014 | 246.931..247.087 | 1 |
| openssl_scalar | 1024 | 24.4058 | 24.4014..24.4128 | 0.0988 |
| axi_lite | 4096 | 6.72701 | 6.72192..6.73464 | 0.01573 |
| dma_irq | 4096 | 24.6784 | 24.5668..24.6904 | 0.05769 |
| dma_poll | 4096 | 25.4785 | 25.3658..25.5018 | 0.05956 |
| libsodium | 4096 | 446.47 | 446.399..446.5 | 1.044 |
| openssl | 4096 | 427.788 | 427.67..428.007 | 1 |
| openssl_scalar | 4096 | 25.5129 | 25.494..25.5207 | 0.05964 |
| axi_lite | 65536 | 6.41351 | 6.41185..6.41669 | 0.01144 |
| dma_irq | 65536 | 25.715 | 25.7089..25.7171 | 0.04588 |
| dma_poll | 65536 | 25.7957 | 25.7939..25.8021 | 0.04603 |
| libsodium | 65536 | 452.334 | 451.539..452.524 | 0.8071 |
| openssl | 65536 | 546.848 | 546.833..546.882 | 0.9757 |
| openssl_scalar | 65536 | 24.33 | 24.3123..24.3517 | 0.04341 |

## Skipped (2 entries, see skipped.csv)

- aes / wolfcrypt: wolfSSL not found at build time (no libwolfssl.a / headers)

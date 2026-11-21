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
| axi_lite | 1024 | 6.58195 | 6.57523..6.58505 | 0.02702 |
| dma_irq | 1024 | 13.2257 | 11.8355..15.6972 | 0.0543 |
| dma_poll | 1024 | 20.7303 | 20.6765..20.7387 | 0.08511 |
| libsodium | 1024 | 384.564 | 384.434..384.655 | 1.579 |
| openssl | 1024 | 243.558 | 243.43..243.634 | 1 |
| openssl_scalar | 1024 | 24.3879 | 24.3534..24.3924 | 0.1001 |
| axi_lite | 4096 | 6.72442 | 6.71854..6.72763 | 0.01589 |
| dma_irq | 4096 | 18.915 | 17.9307..21.9898 | 0.04469 |
| dma_poll | 4096 | 25.5126 | 25.4912..25.5209 | 0.06027 |
| libsodium | 4096 | 446.544 | 446.449..446.78 | 1.055 |
| openssl | 4096 | 423.284 | 423.169..423.371 | 1 |
| openssl_scalar | 4096 | 25.493 | 25.4859..25.5021 | 0.06023 |
| axi_lite | 65536 | 6.4155 | 6.40495..6.42052 | 0.01174 |
| dma_irq | 65536 | 24.988 | 24.8949..25.3719 | 0.04573 |
| dma_poll | 65536 | 25.7932 | 25.7401..25.8021 | 0.04721 |
| libsodium | 65536 | 453.093 | 453.025..453.428 | 0.8292 |
| openssl | 65536 | 546.394 | 546.231..546.544 | 1 |
| openssl_scalar | 65536 | 24.3557 | 24.319..24.3696 | 0.04458 |

## Skipped (1 entries, see skipped.csv)

- aes / wolfcrypt: wolfSSL not found at build time (no libwolfssl.a / headers)

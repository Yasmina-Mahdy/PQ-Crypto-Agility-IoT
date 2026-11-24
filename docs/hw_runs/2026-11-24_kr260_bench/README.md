# Benchmark run: kr260_combined, 2026-11-24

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
  Speedups are against the baseline rows. Baseline in this run: `mode=baseline arch=arm OPENSSL_armcap=0x1 verified=no openssl="OpenSSL 3.0.13 30 Jan 2024"`
  (OpenSSL baseline prefix: not found (system OpenSSL; mask set, capability word NOT verified); liboqs baseline prefix: not found (default liboqs: liboqs_sw is labelled accelerated); liboqs build: DIST_BUILD=ON OPENSSL=ON ARM_NEON=off ARM_AES=off ARM_SHA2=off ARM_SHA3=off X86_AES=off X86_SHA2=off).

## AES-256-GCM encrypt, 1 session (MB/s, median); baseline rows first

| tier | backend | size | MB/s | min..max | speedup vs baseline |
|---|---|---|---|---|---|
| baseline | openssl | 1024 | 23.9581 | 23.9502..23.9628 | 1 |
| hardware | axi_lite | 1024 | 6.85684 | 6.84986..6.86244 | 0.2862 |
| hardware | dma_irq | 1024 | 83.2388 | 51.2211..83.7915 | 3.474 |
| hardware | dma_poll | 1024 | 151.372 | 151.206..151.464 | 6.318 |
| accelerated | libsodium | 1024 | 387.553 | 387.071..387.663 | 16.18 |
| accelerated | openssl_accel | 1024 | 246.81 | 246.693..246.908 | 10.3 |
| other | openssl_scalar | 1024 | 24.3882 | 24.3795..24.4058 | 1.018 |
| baseline | openssl | 4096 | 25.0255 | 25.0213..25.0319 | 0.9751 |
| hardware | axi_lite | 4096 | 6.80581 | 6.80033..6.80971 | 0.2652 |
| hardware | dma_irq | 4096 | 221.271 | 161.469..223.523 | 8.621 |
| hardware | dma_poll | 4096 | 348.848 | 348.793..349.01 | 13.59 |
| accelerated | libsodium | 4096 | 446.72 | 446.63..446.777 | 17.41 |
| accelerated | openssl_accel | 4096 | 427.625 | 427.58..427.688 | 16.66 |
| other | openssl_scalar | 4096 | 25.5242 | 25.5168..25.5282 | 0.9945 |
| baseline | openssl | 65536 | 23.8766 | 23.8722..23.8829 | 1 |
| hardware | axi_lite | 65536 | 6.331 | 6.31053..6.43375 | 0.2652 |
| hardware | dma_irq | 65536 | 576.246 | 535.216..576.795 | 24.13 |
| hardware | dma_poll | 65536 | 604.651 | 604.3..604.866 | 25.32 |
| accelerated | libsodium | 65536 | 448.555 | 445.433..449.224 | 18.79 |
| accelerated | openssl_accel | 65536 | 546.905 | 546.6..547.176 | 22.91 |
| other | openssl_scalar | 65536 | 24.3236 | 24.3072..24.3506 | 1.019 |

## Skipped (4 entries, see skipped.csv)

- aes / wolfcrypt: wolfSSL not found at build time (no libwolfssl.a / headers)
- kem / liboqs_sw_accel: no second binary: the default liboqs was not found or the baseline liboqs is missing (then liboqs_sw is already the default build)
- sig / liboqs_sw_accel: no second binary: the default liboqs was not found or the baseline liboqs is missing (then liboqs_sw is already the default build)

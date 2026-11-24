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
  Speedups are against the baseline rows. Baseline in this run: `mode=baseline arch=arm OPENSSL_armcap=0x1 armcap_P=0x0 verified=yes openssl="OpenSSL 3.5.5 27 Jan 2026"`
  (OpenSSL baseline prefix: not found (system OpenSSL; mask set, capability word NOT verified); liboqs baseline prefix: not found (default liboqs: liboqs_sw is labelled accelerated); liboqs build: DIST_BUILD=off OPENSSL=off ARM_NEON=ON ARM_AES=off ARM_SHA2=off ARM_SHA3=off X86_AES=off X86_SHA2=off).

## AES-256-GCM encrypt, 1 session (MB/s, median); baseline rows first

| tier | backend | size | MB/s | min..max | speedup vs baseline |
|---|---|---|---|---|---|
| baseline | openssl | 1024 | 29.0162 | 28.998..29.028 | 1 |
| hardware | axi_lite | 1024 | 6.83285 | 6.83043..6.84425 | 0.2355 |
| hardware | dma_irq | 1024 | 80.3728 | 80.2043..80.5026 | 2.77 |
| hardware | dma_poll | 1024 | 153.118 | 153.003..154.154 | 5.277 |
| accelerated | libsodium | 1024 | 388.076 | 387.069..388.224 | 13.37 |
| accelerated | openssl_accel | 1024 | 335.481 | 334.894..336.15 | 11.56 |
| other | openssl_scalar | 1024 | 25.4416 | 25.4323..25.4468 | 0.8768 |
| baseline | openssl | 65536 | 28.44 | 28.4261..28.4856 | 1 |
| hardware | axi_lite | 65536 | 6.44071 | 6.42876..6.44285 | 0.2265 |
| hardware | dma_irq | 65536 | 574.906 | 572.63..575.695 | 20.21 |
| hardware | dma_poll | 65536 | 604.944 | 602.574..605.206 | 21.27 |
| accelerated | libsodium | 65536 | 451.993 | 451.538..452.042 | 15.89 |
| accelerated | openssl_accel | 65536 | 552.247 | 552.212..552.403 | 19.42 |
| other | openssl_scalar | 65536 | 24.5195 | 24.4956..24.5341 | 0.8621 |

## Skipped (1 entries, see skipped.csv)

- aes / wolfcrypt: wolfSSL not found at build time (no libwolfssl.a / headers)

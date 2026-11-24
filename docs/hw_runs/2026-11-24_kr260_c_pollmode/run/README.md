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
| baseline | openssl | 1024 | 29.0011 | 29.0007..29.038 | 1 |
| hardware | axi_lite | 1024 | 6.83521 | 6.83379..6.84472 | 0.2357 |
| hardware | dma_poll | 1024 | 130.724 | 130.603..130.849 | 4.508 |
| accelerated | libsodium | 1024 | 386.967 | 386.601..388.119 | 13.34 |
| accelerated | openssl_accel | 1024 | 346.236 | 346.011..347.474 | 11.94 |
| other | dma_irq:adaptive | 1024 | 46.5935 | 46.5728..46.9562 | 1.607 |
| other | dma_irq:fixed | 1024 | 62.8485 | 46.8329..67.829 | 2.167 |
| other | dma_irq:irq | 1024 | 43.0366 | 38.6916..43.2289 | 1.484 |
| other | dma_irq:poll | 1024 | 67.8448 | 67.3947..68.3602 | 2.339 |
| other | dma_irq:predict | 1024 | 47.0235 | 46.899..47.3566 | 1.621 |
| other | dma_irq:sleeppoll | 1024 | 68.2904 | 67.9779..68.3813 | 2.355 |
| other | dma_irq:wakecost | 1024 | 68.3713 | 68.2035..68.437 | 2.358 |
| other | openssl_scalar | 1024 | 25.4559 | 25.4517..25.4636 | 0.8778 |
| baseline | openssl | 4096 | 30.0368 | 29.9766..30.0602 | 1 |
| hardware | axi_lite | 4096 | 6.81462 | 6.80591..6.82056 | 0.2269 |
| hardware | dma_poll | 4096 | 324.036 | 323.826..324.179 | 10.79 |
| accelerated | libsodium | 4096 | 445.343 | 445.019..445.968 | 14.83 |
| accelerated | openssl_accel | 4096 | 488.467 | 487.858..488.681 | 16.26 |
| other | dma_irq:adaptive | 4096 | 151.858 | 151.555..152.457 | 5.056 |
| other | dma_irq:fixed | 4096 | 226.523 | 225.987..227.216 | 7.542 |
| other | dma_irq:irq | 4096 | 103.878 | 93.8308..110.808 | 3.458 |
| other | dma_irq:poll | 4096 | 154.032 | 153.829..226.524 | 5.128 |
| other | dma_irq:predict | 4096 | 224.963 | 152.903..225.747 | 7.49 |
| other | dma_irq:sleeppoll | 4096 | 225.348 | 224.74..225.748 | 7.502 |
| other | dma_irq:wakecost | 4096 | 223.951 | 223.632..225.107 | 7.456 |
| other | openssl_scalar | 4096 | 26.1002 | 26.0753..26.1065 | 0.8689 |
| baseline | openssl | 65536 | 28.3981 | 27.9951..28.4508 | 1 |
| hardware | axi_lite | 65536 | 6.43269 | 6.42243..6.43516 | 0.2265 |
| hardware | dma_poll | 65536 | 597.715 | 595.412..598.211 | 21.05 |
| accelerated | libsodium | 65536 | 452.104 | 449.468..452.143 | 15.92 |
| accelerated | openssl_accel | 65536 | 552.412 | 552.28..552.506 | 19.45 |
| other | dma_irq:adaptive | 65536 | 519.75 | 503.378..526.634 | 18.3 |
| other | dma_irq:fixed | 65536 | 567.648 | 565.293..568.217 | 19.99 |
| other | dma_irq:irq | 65536 | 461.286 | 428.908..463.287 | 16.24 |
| other | dma_irq:poll | 65536 | 568.196 | 528.054..569.053 | 20.01 |
| other | dma_irq:predict | 65536 | 527.039 | 526.165..527.332 | 18.56 |
| other | dma_irq:sleeppoll | 65536 | 568.209 | 567.693..568.794 | 20.01 |
| other | dma_irq:wakecost | 65536 | 426.585 | 410.826..456.858 | 15.02 |
| other | openssl_scalar | 65536 | 24.5281 | 24.5204..24.554 | 0.8637 |

## Skipped (1 entries, see skipped.csv)

- aes / wolfcrypt: wolfSSL not found at build time (no libwolfssl.a / headers)

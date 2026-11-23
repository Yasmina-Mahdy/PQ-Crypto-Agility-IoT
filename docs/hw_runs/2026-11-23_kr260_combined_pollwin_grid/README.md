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

## AES-256-GCM encrypt, 1 session (MB/s, median); baseline rows first

| tier | backend | size | MB/s | min..max | speedup vs baseline |
|---|---|---|---|---|---|
| baseline | openssl | 1024 | 28.9994 | 28.9916..29.0151 | 1 |
| hardware | axi_lite | 1024 | 6.61722 | 6.60543..6.62743 | 0.2282 |
| hardware | dma_poll | 1024 | 20.2751 | 20.2028..20.2788 | 0.6992 |
| accelerated | libsodium | 1024 | 387.795 | 387.754..387.96 | 13.37 |
| accelerated | openssl_accel | 1024 | 346.805 | 345.839..347.379 | 11.96 |
| other | dma_irq:adaptive | 1024 | 17.2485 | 17.1996..17.5118 | 0.5948 |
| other | dma_irq:fixed | 1024 | 18.0882 | 18.0124..18.1399 | 0.6237 |
| other | dma_irq:irq | 1024 | 14.5127 | 10.7895..15.1386 | 0.5004 |
| other | dma_irq:poll | 1024 | 18.0445 | 18.0378..18.0531 | 0.6222 |
| other | dma_irq:predict | 1024 | 18.0594 | 15.8055..18.153 | 0.6228 |
| other | dma_irq:sleeppoll | 1024 | 17.9911 | 15.7655..18.1302 | 0.6204 |
| other | dma_irq:wakecost | 1024 | 18.0965 | 18.0838..18.2003 | 0.624 |
| other | openssl_scalar | 1024 | 25.3929 | 25.377..25.4094 | 0.8756 |
| baseline | openssl | 4096 | 30.014 | 30.0114..30.0212 | 1 |
| hardware | axi_lite | 4096 | 6.76259 | 6.74175..6.76524 | 0.2253 |
| hardware | dma_poll | 4096 | 198.778 | 197.421..198.935 | 6.623 |
| accelerated | libsodium | 4096 | 447.019 | 445.319..447.102 | 14.89 |
| accelerated | openssl_accel | 4096 | 487.43 | 487.33..488.319 | 16.24 |
| other | dma_irq:adaptive | 4096 | 157.54 | 157.313..158.172 | 5.249 |
| other | dma_irq:fixed | 4096 | 160.755 | 160.619..161.401 | 5.356 |
| other | dma_irq:irq | 4096 | 66.0812 | 63.254..98.7728 | 2.202 |
| other | dma_irq:poll | 4096 | 162.103 | 161.292..162.387 | 5.401 |
| other | dma_irq:predict | 4096 | 120.444 | 119.327..120.65 | 4.013 |
| other | dma_irq:sleeppoll | 4096 | 161.636 | 120.651..161.762 | 5.385 |
| other | dma_irq:wakecost | 4096 | 162.396 | 160.314..162.729 | 5.411 |
| other | openssl_scalar | 4096 | 25.9214 | 25.8724..26.0025 | 0.8636 |
| baseline | openssl | 65536 | 28.4269 | 28.3965..28.4316 | 1 |
| hardware | axi_lite | 65536 | 6.44795 | 6.44279..6.45094 | 0.2268 |
| hardware | dma_poll | 65536 | 479.703 | 478.512..480.566 | 16.87 |
| accelerated | libsodium | 65536 | 446.539 | 446.057..446.676 | 15.71 |
| accelerated | openssl_accel | 65536 | 551.607 | 551.086..552.186 | 19.4 |
| other | dma_irq:adaptive | 65536 | 522.331 | 520.776..527.377 | 18.37 |
| other | dma_irq:fixed | 65536 | 531.949 | 495.602..533.014 | 18.71 |
| other | dma_irq:irq | 65536 | 434.965 | 406.932..436.073 | 15.3 |
| other | dma_irq:poll | 65536 | 532.687 | 531.89..532.817 | 18.74 |
| other | dma_irq:predict | 65536 | 497.886 | 497.696..532.472 | 17.51 |
| other | dma_irq:sleeppoll | 65536 | 427.714 | 413.806..429.594 | 15.05 |
| other | dma_irq:wakecost | 65536 | 429.098 | 412.489..434.616 | 15.09 |
| other | openssl_scalar | 65536 | 24.5336 | 24.5306..24.5401 | 0.863 |

## Skipped (1 entries, see skipped.csv)

- aes / wolfcrypt: wolfSSL not found at build time (no libwolfssl.a / headers)

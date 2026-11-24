# Benchmark run: pynqz2, 2026-11-24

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
  (OpenSSL baseline prefix: /home/xilinx/pq-deps/armv7/openssl; liboqs baseline prefix: /home/xilinx/pq-deps/armv7/liboqs; liboqs build: DIST_BUILD=off OPENSSL=off ARM_NEON=off ARM_AES=off ARM_SHA2=off ARM_SHA3=off X86_AES=off X86_SHA2=off).

## AES-256-GCM encrypt, 1 session (MB/s, median); baseline rows first

| tier | backend | size | MB/s | min..max | speedup vs baseline |
|---|---|---|---|---|---|
| baseline | openssl | 1024 | 10.331 | 10.324..10.3477 | 1 |
| hardware | axi_lite | 1024 | 3.41363 | 3.41102..3.41751 | 0.3304 |
| hardware | dma_poll | 1024 | 31.6506 | 31.5904..31.6907 | 3.064 |
| accelerated | openssl_accel | 1024 | 10.3357 | 10.3341..10.3485 | 1 |
| other | openssl_scalar | 1024 | 8.31678 | 8.31037..8.37151 | 0.805 |
| other | wolfcrypt | 1024 | 4.54484 | 4.5447..4.54958 | 0.4399 |
| baseline | openssl | 4096 | 10.893 | 10.8897..10.9043 | 1 |
| hardware | axi_lite | 4096 | 3.41775 | 3.41477..3.42075 | 0.3138 |
| hardware | dma_poll | 4096 | 79.0465 | 78.9783..79.152 | 7.257 |
| accelerated | openssl_accel | 4096 | 10.9016 | 10.8938..10.912 | 1.001 |
| other | openssl_scalar | 4096 | 8.49945 | 8.48859..8.50398 | 0.7803 |
| other | wolfcrypt | 4096 | 4.48668 | 4.48418..4.49059 | 0.4119 |
| baseline | openssl | 65536 | 10.1162 | 10.1086..10.1254 | 1 |
| hardware | axi_lite | 65536 | 3.2393 | 3.23674..3.24072 | 0.3202 |
| hardware | dma_poll | 65536 | 127.312 | 126.902..127.429 | 12.58 |
| accelerated | openssl_accel | 65536 | 10.1093 | 10.1012..10.1162 | 0.9993 |
| other | openssl_scalar | 65536 | 8.24156 | 8.23458..8.24308 | 0.8147 |
| other | wolfcrypt | 65536 | 4.23582 | 4.23365..4.23961 | 0.4187 |

## Skipped (4 entries, see skipped.csv)

- aes / libsodium: crypto_aead_aes256gcm_is_available()==0: this CPU has no AES/PCLMUL instructions
- aes / dma_irq: no UIO device named "aes_dma" in /sys/class/uio (present: uio1=fabric uio0=audio-codec-ctrl); /sys/class/uio has 2 node(s): uio1=fabric uio0=audio-codec-ctrl (the .dtbo must give the AES DMA interrupt node linux;uio-name = "aes_dma"; or set AES_GCM_UIO)

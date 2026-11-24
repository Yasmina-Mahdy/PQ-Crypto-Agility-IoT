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
| baseline | openssl | 1024 | 10.3375 | 10.3302..10.3439 | 1 |
| hardware | axi_lite | 1024 | 3.41547 | 3.41289..3.41896 | 0.3304 |
| hardware | dma_poll | 1024 | 15.1794 | 15.1685..15.191 | 1.468 |
| accelerated | openssl_accel | 1024 | 10.3401 | 10.3373..10.348 | 1 |
| other | openssl_scalar | 1024 | 8.31908 | 8.3148..8.32481 | 0.8047 |
| other | wolfcrypt | 1024 | 4.54216 | 4.5193..4.54742 | 0.4394 |
| baseline | openssl | 4096 | 10.9183 | 10.9039..10.9281 | 1 |
| hardware | axi_lite | 4096 | 3.41477 | 3.40095..3.42016 | 0.3128 |
| hardware | dma_poll | 4096 | 21.1886 | 21.1699..21.1965 | 1.941 |
| accelerated | openssl_accel | 4096 | 10.8858 | 10.8763..10.9003 | 0.997 |
| other | openssl_scalar | 4096 | 8.49605 | 8.48851..8.50137 | 0.7781 |
| other | wolfcrypt | 4096 | 4.48359 | 4.47741..4.48689 | 0.4106 |
| baseline | openssl | 65536 | 10.1163 | 10.1068..10.1187 | 1 |
| hardware | axi_lite | 65536 | 3.2402 | 3.23764..3.24196 | 0.3203 |
| hardware | dma_poll | 65536 | 22.3849 | 22.3717..22.3932 | 2.213 |
| accelerated | openssl_accel | 65536 | 10.1123 | 10.1054..10.1133 | 0.9996 |
| other | openssl_scalar | 65536 | 8.24021 | 8.23155..8.24687 | 0.8145 |
| other | wolfcrypt | 65536 | 4.23671 | 4.23417..4.24049 | 0.4188 |

## Skipped (2 entries, see skipped.csv)

- aes / libsodium: crypto_aead_aes256gcm_is_available()==0: this CPU has no AES/PCLMUL instructions
- aes / dma_irq: no UIO device named "aes_dma" in /sys/class/uio (present: uio1=fabric uio0=audio-codec-ctrl); /sys/class/uio has 2 node(s): uio1=fabric uio0=audio-codec-ctrl (the .dtbo must give the AES DMA interrupt node linux;uio-name = "aes_dma"; or set AES_GCM_UIO)

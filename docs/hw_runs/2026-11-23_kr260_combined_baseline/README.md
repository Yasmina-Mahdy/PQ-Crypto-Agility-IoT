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
| baseline | openssl | 1024 | 29.0081 | 28.9948..29.0081 | 1 |
| hardware | axi_lite | 1024 | 6.62331 | 6.61854..6.6257 | 0.2283 |
| hardware | dma_irq | 1024 | 18.6597 | 16.1034..18.6759 | 0.6433 |
| hardware | dma_poll | 1024 | 20.7564 | 20.6634..20.772 | 0.7155 |
| accelerated | libsodium | 1024 | 386.035 | 386.013..386.083 | 13.31 |
| accelerated | openssl_accel | 1024 | 341.844 | 340.271..342.175 | 11.78 |
| other | openssl_scalar | 1024 | 25.4034 | 25.3836..25.4135 | 0.8757 |
| baseline | openssl | 4096 | 29.9792 | 29.9542..29.9812 | 1 |
| hardware | axi_lite | 4096 | 6.7565 | 6.7381..6.76332 | 0.2254 |
| hardware | dma_irq | 4096 | 168.943 | 167.946..169.32 | 5.635 |
| hardware | dma_poll | 4096 | 213.263 | 213.253..213.719 | 7.114 |
| accelerated | libsodium | 4096 | 446.886 | 446.752..446.944 | 14.91 |
| accelerated | openssl_accel | 4096 | 485.799 | 485.255..486.052 | 16.2 |
| other | openssl_scalar | 4096 | 25.9608 | 25.8746..25.9759 | 0.866 |
| baseline | openssl | 65536 | 28.4313 | 28.3669..28.4357 | 1 |
| hardware | axi_lite | 65536 | 6.44489 | 6.41404..6.44791 | 0.2267 |
| hardware | dma_irq | 65536 | 540.833 | 503.594..541.001 | 19.02 |
| hardware | dma_poll | 65536 | 486.094 | 483.8..486.273 | 17.1 |
| accelerated | libsodium | 65536 | 448.408 | 448.095..449.929 | 15.77 |
| accelerated | openssl_accel | 65536 | 550.961 | 550.8..551.165 | 19.38 |
| other | openssl_scalar | 65536 | 24.5407 | 24.5364..24.5562 | 0.8632 |

## Skipped (28 entries, see skipped.csv)

- aes / wolfcrypt: wolfSSL not found at build time (no libwolfssl.a / headers)
- keccak / keccak_hw: not all calls ran on the FPGA (hw_calls=0 sw_calls=145450 hw_fail=0 hw_busy=0); numbers would not be hardware numbers; cell discarded
- keccak / keccak_hw: not all calls ran on the FPGA (hw_calls=0 sw_calls=77657 hw_fail=0 hw_busy=0); numbers would not be hardware numbers; cell discarded
- keccak / keccak_hw: not all calls ran on the FPGA (hw_calls=0 sw_calls=142329 hw_fail=0 hw_busy=0); numbers would not be hardware numbers; cell discarded
- keccak / keccak_hw: not all calls ran on the FPGA (hw_calls=0 sw_calls=74040 hw_fail=0 hw_busy=0); numbers would not be hardware numbers; cell discarded
- keccak / keccak_hw: not all calls ran on the FPGA (hw_calls=0 sw_calls=76823 hw_fail=0 hw_busy=0); numbers would not be hardware numbers; cell discarded
- keccak / keccak_hw: not all calls ran on the FPGA (hw_calls=0 sw_calls=52276 hw_fail=0 hw_busy=0); numbers would not be hardware numbers; cell discarded
- keccak / keccak_hw: not all calls ran on the FPGA (hw_calls=0 sw_calls=146308 hw_fail=0 hw_busy=0); numbers would not be hardware numbers; cell discarded
- keccak / keccak_hw: not all calls ran on the FPGA (hw_calls=0 sw_calls=78012 hw_fail=0 hw_busy=0); numbers would not be hardware numbers; cell discarded
- keccak / keccak_hw: not all calls ran on the FPGA (hw_calls=0 sw_calls=141967 hw_fail=0 hw_busy=0); numbers would not be hardware numbers; cell discarded
- keccak / keccak_hw: not all calls ran on the FPGA (hw_calls=0 sw_calls=75417 hw_fail=0 hw_busy=0); numbers would not be hardware numbers; cell discarded
- keccak / keccak_hw: not all calls ran on the FPGA (hw_calls=0 sw_calls=76738 hw_fail=0 hw_busy=0); numbers would not be hardware numbers; cell discarded

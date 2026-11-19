# DRY RUN on the PC: NOT A RESULT

`--board pc`: hardware backends were skipped, `/dev/mem` was never opened, and this machine (13th Gen Intel(R) Core(TM) i9-13900F (32 cpus)) is not the target. The numbers
only show the file formats and that the tool works. Do not quote them. Every row has `dry_run=yes`.

Written by `tools/pq_benchmark.py` (measurement engine `tools/pqbench/pqbench.c`). Command lines, versions, environment and
fclk0 are in `metadata.json`; HAL/stderr output in `run.log`.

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
| libsodium | 4096 | 7501.93 | 7501.93..7501.93 | 1.059 |
| openssl | 4096 | 7081.7 | 7081.7..7081.7 | 1 |
| wolfcrypt | 4096 | 87.1463 | 87.1463..87.1463 | 0.01231 |

## Skipped (13 entries, see skipped.csv)

- aes / openssl_scalar: not an ARM CPU (x86_64): OPENSSL_armcap only applies to ARM
- aes / axi_lite: board=pc: dry run; hardware backends are skipped and /dev/mem is never opened
- aes / dma_poll: board=pc: dry run; hardware backends are skipped and /dev/mem is never opened
- aes / dma_irq: DMA path not usable: board=pc: dry run; hardware backends are skipped and /dev/mem is never opened
- aes / openssl_speed_scalar: not an ARM CPU (x86_64): OPENSSL_armcap only applies to ARM
- keccak / keccak_hw: board=pc: dry run; hardware backends are skipped and /dev/mem is never opened
- keccak / keccak_hw_async: board=pc: dry run; hardware backends are skipped and /dev/mem is never opened
- kem / liboqs_keccak_hw: hardware-on needs the Keccak hardware: board=pc: dry run; hardware backends are skipped and /dev/mem is never opened
- sig / liboqs_keccak_hw: hardware-on needs the Keccak hardware: board=pc: dry run; hardware backends are skipped and /dev/mem is never opened

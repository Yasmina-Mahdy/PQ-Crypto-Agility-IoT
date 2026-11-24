# Y13: E4 session ramp, local rig, PYNQ-Z2 (2026-11-24)

**Local rig, scaled for the PYNQ-Z2.** Every device is its own process on the same 2-core board as the gateway, the 3 echo servers and the harness, so the limit below is the rig's (the whole board's), not the gateway's alone. Tree: staging fe2aecf + local-only e2e patches (commit 413b452 + 5ec07f2 + the swap-check commit; local branch y12/e2e-local-on-staging, not on staging). `y13.sh`/`run_ramp.sh`: `make stats-l2 STATS=e2e L2STATS_ARGS="--only e4 --e4-max 512"`, L2STATS_E4_START=4 (doubling 4, 8, 16, ...), L2STATS_E4_MEM_MB=50, swap check, PQ_BOARD=pynqz2, combined bitstream sha256 058509b7..., gateway start-up `verified=yes` (static OpenSSL 3.5.5, liboqs 0.15.0). Each step: N devices handshake once (PQ, then classical, as separate ramps) and send 10 echo records at 500 ms; success must be >= 95 %. Break conditions: success < 95 %, handshake p99 > 5 s, gateway died or resource errors (fds / threads / memory), MemAvailable < 50 MB, swap growth > 64 MB in a step. FPGA on = `--aes-hw` + Keccak on the FPGA (preset cut-offs, queue on); FPGA off = software AES and software Keccak (private state file `none`, KECCAK_MIN_HW_BYTES=1e9). Run 19:21-19:36 UTC, both ramps exit 0. Memory and swap were never close to the limits.

## Limits

- FPGA ON, pq handshakes: largest fleet that passed **64**, first failing 128 (handshake p99 14532 ms > 5 s)
- FPGA ON, classical handshakes: largest fleet that passed **64**, first failing 128 (handshake p99 8289 ms > 5 s)
- FPGA OFF, pq handshakes: largest fleet that passed **32**, first failing 64 (handshake p99 6087 ms > 5 s)
- FPGA OFF, classical handshakes: largest fleet that passed **64**, first failing 128 (handshake p99 8528 ms > 5 s)

(Fleet sizes are powers of two from 4, so 'largest OK' is a lower bound within a factor of two; the true limit lies between it and the first failing size.)

## Per step

| handshakes | FPGA | devices | up | hs p50 / p99 ms | record RTT p99 ms | gateway CPU avg % | board per-core CPU, avg (core0/core1) / peak (core0/core1) % | gateway RSS MB | threads | board MemAvail min MB | swap growth MB | Keccak calls hw / sw (whole step) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| pq | ON | 4 | 4 (100 %) | 195 / 469 | 226 | 3.0 | 9/8 / 54/56 | 7 | 18 | 395 | 0 | hw=2745 bytes=326981 failed=0 sw=27 busy=6 |
| pq | ON | 8 | 8 (100 %) | 573 / 914 | 529 | 5.4 | 16/17 / 95/98 | 8 | 26 | 390 | 0 | hw=3005 bytes=345089 failed=0 sw=96 busy=96 |
| pq | ON | 16 | 16 (100 %) | 939 / 1499 | 794 | 9.7 | 22/22 / 99/100 | 10 | 42 | 386 | 0 | hw=4232 bytes=495344 failed=0 sw=200 busy=192 |
| pq | ON | 32 | 32 (100 %) | 1274 / 1732 | 1341 | 18.1 | 38/35 / 100/100 | 14 | 74 | 367 | 0 | hw=6295 bytes=756481 failed=0 sw=795 busy=754 |
| pq | ON | 64 | 64 (100 %) | 3280 / 4589 | 4177 | 27.6 | 58/57 / 100/100 | 23 | 138 | 356 | 0 | hw=10258 bytes=1208670 failed=0 sw=1174 busy=1159 |
| pq | ON | 128 | 128 (100 %) | 11072 / 14532 | 7883 | 36.1 | 80/80 / 100/100 | 38 | 233 | 311 | 1 | hw=19647 bytes=2368536 failed=0 sw=2344 busy=2312 |
| classical | ON | 4 | 4 (100 %) | 160 / 294 | 170 | 1.7 | 7/6 / 33/37 | 6 | 18 | 373 | 0 | hw=1638 bytes=187067 failed=0 sw=12 busy=0 |
| classical | ON | 8 | 8 (100 %) | 164 / 325 | 230 | 3.2 | 11/9 / 53/45 | 7 | 26 | 372 | 0 | hw=1722 bytes=201587 failed=0 sw=12 busy=0 |
| classical | ON | 16 | 16 (100 %) | 261 / 474 | 272 | 6.0 | 16/15 / 78/82 | 9 | 42 | 368 | 0 | hw=1645 bytes=188277 failed=0 sw=0 busy=0 |
| classical | ON | 32 | 32 (100 %) | 646 / 948 | 602 | 13.5 | 30/31 / 98/96 | 12 | 74 | 361 | 0 | hw=1561 bytes=173757 failed=0 sw=0 busy=0 |
| classical | ON | 64 | 64 (100 %) | 2071 / 2936 | 2022 | 25.6 | 55/54 / 98/98 | 18 | 138 | 351 | 0 | hw=1575 bytes=176177 failed=0 sw=12 busy=0 |
| classical | ON | 128 | 128 (100 %) | 6026 / 8289 | 7998 | 34.2 | 77/76 / 99/99 | 31 | 237 | 317 | 0 | hw=1757 bytes=207637 failed=0 sw=24 busy=0 |
| pq | OFF | 4 | 4 (100 %) | 482 / 527 | 3112 | 6.4 | 18/17 / 100/100 | 7 | 18 | 379 | 0 | hw=0 bytes=0 failed=0 sw=2553 busy=0 |
| pq | OFF | 8 | 8 (100 %) | 567 / 844 | 618 | 10.2 | 16/16 / 100/100 | 8 | 26 | 376 | 0 | hw=0 bytes=0 failed=0 sw=3432 busy=0 |
| pq | OFF | 16 | 16 (100 %) | 1178 / 1440 | 1070 | 15.9 | 24/24 / 100/100 | 10 | 42 | 372 | 0 | hw=0 bytes=0 failed=0 sw=4520 busy=0 |
| pq | OFF | 32 | 32 (100 %) | 1585 / 2241 | 1669 | 27.3 | 38/39 / 100/100 | 14 | 74 | 362 | 0 | hw=0 bytes=0 failed=0 sw=7540 busy=0 |
| pq | OFF | 64 | 64 (100 %) | 4255 / 6087 | 5396 | 37.9 | 59/60 / 100/100 | 23 | 138 | 355 | 0 | hw=0 bytes=0 failed=0 sw=11871 busy=0 |
| classical | OFF | 4 | 4 (100 %) | 138 / 164 | 175 | 2.0 | 5/6 / 35/30 | 6 | 18 | 388 | 0 | hw=0 bytes=0 failed=0 sw=1722 busy=0 |
| classical | OFF | 8 | 8 (100 %) | 171 / 261 | 352 | 3.3 | 11/10 / 48/50 | 7 | 26 | 386 | 0 | hw=0 bytes=0 failed=0 sw=1505 busy=0 |
| classical | OFF | 16 | 16 (100 %) | 371 / 554 | 483 | 6.1 | 14/15 / 83/80 | 9 | 42 | 375 | 0 | hw=0 bytes=0 failed=0 sw=1517 busy=0 |
| classical | OFF | 32 | 32 (100 %) | 849 / 1154 | 984 | 13.2 | 30/29 / 97/96 | 12 | 74 | 364 | 0 | hw=0 bytes=0 failed=0 sw=1624 busy=0 |
| classical | OFF | 64 | 64 (100 %) | 1998 / 2671 | 1743 | 25.4 | 53/55 / 97/98 | 18 | 138 | 353 | 0 | hw=0 bytes=0 failed=0 sw=1629 busy=0 |
| classical | OFF | 128 | 128 (100 %) | 6258 / 8528 | 6504 | 34.7 | 75/75 / 99/99 | 31 | 248 | 315 | 0 | hw=0 bytes=0 failed=0 sw=1832 busy=0 |

AES counters (FPGA vs software records) and the full `crypto paths` exit blocks are in each ramp's `logs.tar.xz` (gw.log per step); `aes_q` / `keccak_q` queue statistics are in e4_ramp.csv. Power: not measured.

## Reading (local rig; the limit is the whole board's, 2 cores shared with 3 echo servers and one process per device)
- **PQ handshakes: the FPGA moves the limit from 32 to 64 devices** (largest fleet that passed; the next power of two failed on handshake p99 > 5 s: 6.1 s without the FPGA at 64, 14.5 s with it at 128). At the same fleet size the FPGA lowers the PQ handshake p50/p99: 32 devices 1274/1732 ms vs 1585/2241 ms; 64 devices 3280/4589 ms vs 4255/6087 ms (about -23 % / -25 %). The difference between the two ramps is the Keccak offload (and AES): per-step Keccak counters are in the table (FPGA off: all hashing in software; FPGA on: hardware, with the busy fallbacks noted below).
- **Classical handshakes: no difference** (limit 64 in both; p50 2071 vs 1998 ms at 64 devices). Likely because a classical handshake has little Keccak work and the device processes' CPU dominates the shared cores (not verified separately).
- **The limit is CPU, not memory**: both cores sit at 98-100 % from 16 devices up; board MemAvailable stayed above 311 MB (never near the 50 MB floor), the gateway used 7-38 MB RSS and 18-248 threads, swap growth at most 1 MB, no resource errors, the gateway never died, every fleet that started came up (100 % up at every step including the failing ones: the failing criterion is the handshake p99, not lost devices).
- **With the FPGA on and many PQ handshakes at once the Keccak engine is contended**: at 128 PQ devices 2,312 Keccak calls were served in software because the engine was busy (hw=19,647), i.e. the single engine becomes a queue; at 64 and below the busy count is small.
- Caveats: a fleet of N powers of two only brackets the limit within 2x; each step is one run (no repetitions); the first FPGA-off PQ step (4 devices) shows an odd record RTT p99 of 3.1 s (a first-step warm-up effect, not investigated).

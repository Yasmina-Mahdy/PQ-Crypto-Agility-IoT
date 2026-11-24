# Y12: end-to-end through the gateway, ONE device, LOCAL RIG, FPGA on vs off, PYNQ-Z2 (2026-11-24)

**Local rig**: the gateway, 3 echo servers and 1 simulated device (tools/l2_device_pc.c, libsodium flavour) all run on the PYNQ-Z2 and share its 2 Cortex-A9 cores, linked by AF_UNIX sockets; no real network, no ESP32. Numbers include the simulated device's own CPU time on the same board.

Tree: origin/staging fe2aecf (HAL with the pynqz2 cut-offs AES 208 B / Keccak 0 B, hardware queue ON by default) + the same two LOCAL, UNPUSHED patches the KR260 run used (e2e suite t_e2e.py, gateway exit statistics and [TIMING] line, device --size; L2STATS_E_DEVS) + two more local E4 switches used only in Y13; tree commit 413b452 on local branch y12/e2e-local-on-staging (not on staging). `y12_run_script.sh` = the script, `e2e_results/preflight.txt` = build variables, symbols and the strict crypto-instruction scan.
Start-up line of the rig gateway (every run): `[pq-baseline] mode=baseline arch=arm OPENSSL_armcap=0x1 armcap_P=0x0 verified=yes openssl="OpenSSL 3.5.5 27 Jan 2026"`, liboqs 0.15.0 with ARM AES/SHA2/SHA3 off, software AES backend OpenSSL, PQ_BOARD=pynqz2, combined bitstream sha256 058509b7... (state file `combined`), FPGA queue on, lifetime_lock=off (pynqz2 preset). The per-run exit counters are in `e2e_results/e1_records.csv` / `e3_handshake.csv` (aes_fpga, aes_sw, keccak hw/sw, aes_q, keccak_q) and in `e2e_results/logs.tar.xz` (gw.log of every run, full `crypto paths` blocks).
FPGA on = gateway `--aes-hw` (AES records go through the HAL: calibrated cut-off 208 B, DMA fast copy) and Keccak on the FPGA (cut-off 0 B); FPGA off = no --aes-hw, a private state file `none`, KECCAK_MIN_HW_BYTES=1000000000 (software AES and software Keccak). Run 18:55-19:21 UTC, exit 0; first attempt failed instantly (sudo resolved `~` to /root), rerun is the one reported.

## E1: record size sweep (plaintext 256-1500 B, payload = record - 14), 1 device. `latency` pass = 200 records paced at 20 ms (so ~50 echoes/s by design); `goodput` pass = 300 records back to back. 0 lost, 0 corrupted in every pass.

| record B | FPGA | latency pass RTT p50 / p99 ms | goodput pass echoes/s | goodput MB/s | gateway CPU avg % (latency / goodput pass) | AES records on FPGA / in software (goodput pass) |
|---|---|---|---|---|---|---|
| 256 | ON | 3.43 / 98.0 | 396.2 | 0.096 | 3.8 / 7.3 | 1954 / 46 |
| 256 | OFF | 3.64 / 169.0 | 411.7 | 0.100 | 5.6 / 6.4 | 0 / 2000 |
| 512 | ON | 4.22 / 113.3 | 293.8 | 0.146 | 4.1 / 6.4 | 2000 / 0 |
| 512 | OFF | 4.50 / 199.6 | 264.1 | 0.132 | 6.0 / 9.0 | 0 / 2000 |
| 750 | ON | 4.92 / 98.9 | 230.5 | 0.170 | 4.1 / 7.3 | 2000 / 0 |
| 750 | OFF | 5.19 / 198.3 | 209.0 | 0.154 | 5.8 / 10.0 | 0 / 2000 |
| 1000 | ON | 5.68 / 107.8 | 194.3 | 0.192 | 4.1 / 8.5 | 2000 / 0 |
| 1000 | OFF | 5.96 / 174.2 | 180.6 | 0.178 | 6.1 / 9.5 | 0 / 2000 |
| 1351 | ON | 7.27 / 142.4 | 147.4 | 0.197 | 4.8 / 9.1 | 2000 / 0 |
| 1351 | OFF | 7.77 / 177.6 | 139.6 | 0.187 | 7.2 / 11.0 | 0 / 2000 |
| 1500 | ON | 7.66 / 100.5 | 132.7 | 0.196 | 4.9 / 9.0 | 2000 / 0 |
| 1500 | OFF | 8.17 / 234.3 | 132.1 | 0.195 | 8.0 / 11.9 | 0 / 2000 |

Read (single device, so the gateway is far from saturated): the FPGA lowers the latency-pass RTT p50 by 5-7 % at every size (1500 B: 7.66 vs 8.17 ms; 256 B: 3.43 vs 3.64 ms) and the gateway CPU in the latency pass by 29-40 % at every size (1500 B: 4.9 vs 8.0 %). In the back-to-back goodput pass the effect on throughput is small and mixed: echoes/s +5 to +11 % at 512-1351 B (e.g. 750 B: 231 vs 209), +0.5 % at 1500 B (132.7 vs 132.1), -4 % at 256 B; gateway CPU -10 to -30 % from 512 B up but +14 % at 256 B (7.3 vs 6.4 %). So with one device the rig is limited by the device simulator, the echo server and the per-record protocol work, not by the gateway's AES; the FPGA mainly saves gateway CPU. The tail RTT p99 is large in both modes (23-230 ms) on the shared 2-core board. At 256 B the FPGA-on run served 46 AES records in software (1954 on the FPGA); the cause was not verified (the 208 B AES cut-off is not it: a 256 B record is above it, and in the sample gateway log the HAL's 'below cut-off' counter read 0).

## E3: handshake, 100 handshakes, 1 device

| mode | FPGA | failures | handshake p50 / p99 / max ms (device side) | gateway CPU per handshake p50 / p99 ms | Keccak calls (FPGA hw / software), whole run |
|---|---|---|---|---|---|
| pq | ON | 0 | 110.4 / 421.8 / 422.6 | 26.1 / 58.8 | hw=17367 bytes=2136936 failed=0 sw=32 busy=0 |
| pq | OFF | 0 | 165.9 / 480.9 / 505.7 | 68.9 / 130.2 | hw=0 bytes=0 failed=0 sw=18095 busy=0 |
| classical | ON | 0 | 45.3 / 71.7 / 73.1 | 11.7 / 12.2 | hw=1533 bytes=168917 failed=0 sw=0 busy=0 |
| classical | OFF | 0 | 46.4 / 220.3 / 1355.0 | 11.7 / 12.1 | hw=0 bytes=0 failed=0 sw=1545 busy=0 |

Read: the classical handshake is unchanged (45.3 vs 46.4 ms p50; gateway CPU 11.7 ms either way). The PQ handshake is 1.50x faster at p50 with the FPGA (110.4 vs 165.9 ms) and the gateway's own CPU per handshake drops 2.6x (26.1 vs 68.9 ms p50); p99 481 -> 422 ms. This is the Keccak offload (17,367 FPGA calls vs 18,095 software calls over 100 handshakes); the device's own PQ work (software, same cores) is the rest of the handshake time.

Not run here: E2, E5-E8 (not requested). CPU per core samples are in cpu_*.csv. Power: not measured (no sensor).

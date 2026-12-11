# L2 evaluation runbook: KR260 (done) and PYNQ-Z2 (to do)

This page explains how the full L2 evaluation was run on the KR260 on 23–24 Nov 2026, and what has to change to run it on
the PYNQ-Z2. The KR260 commands are the ones that were actually run. The PYNQ-Z2 notes are expectations from the code and
the board data sheets; none of them has been tried on the board yet.

Related documents: `tools/l2stats/README.md` (what each test measures), `docs/hardware/PYNQ_BUILD.md` (armv7 build),
`docs/hardware/pynq_z2_vs_kr260_datasheet.md` (resources), `docs/hardware/SW_BASELINE.md` (the software baseline), `docs/hardware/board_reload.md`.

## 1. What runs where

All `make stats-l2` tests run **on the board** as one local rig:

- the router gateway (the program under test),
- 3 echo servers (local, not the AWS ones),
- N simulated devices (`tools/l2_device_pc.c`, one process per device, each with its own certificate).

These programs talk over Unix sockets. No Wi-Fi, no cloud and no ESP32 is involved. Results labelled "local rig" come from this
setup. The gateway, the devices and the servers share the board's CPU, so a device-count limit is a limit of the whole board, not
of the gateway alone.

Only `make stats-l2-esp32` uses real hardware. It is driven from the PC through the ESP32's serial port, while a gateway runs on
the board on the Wi-Fi AP interface and forwards to the cloud servers.

## 2. Rules for a valid run

These come from Person A's request of 23 Nov.

| Rule | Why |
|---|---|
| Never set `PQ_ACCEL=1` | The numbers are for the unaccelerated software baseline. |
| Build with the strict baseline. The gateway must print `verified=yes` at start-up. | It proves the CPU crypto instructions are off. |
| Load only the combined bitstream; the state file must say `combined` | The HAL and the gateway read `/run/pq_fpga_personality`. |
| One benchmark at a time; nothing else on the board (no demo gateway, no bridge) | The FPGA has a lifetime lock: the first process to use it owns it. A demo gateway would take the FPGA and the CPU. |
| Do not stop processes you did not start | Ask their owner. |
| Leave `PQ_HW_QUEUE` and the other `PQ_*` variables at their defaults | The cut-offs are part of what is measured. |
| Label results by device build ("libsodium", "small", "fast") and "local rig" | Readers must know which device build and which setup produced each number. |
| At the end: state file `combined`, nothing of yours left running | Other people's work starts from this state. |

**FPGA off**, as used by E1/E3/E5: the gateway runs without `--aes-hw`, with `PQ_FPGA_STATE_FILE` pointing to a private file that
says `none`, and with `KECCAK_MIN_HW_BYTES=1000000000`. The harness does this itself (`fpga_cfg()` in `t_e2e.py`).

## 3. KR260 set-up (as run)

Board: KR260, 4x Cortex-A53, 4 GB. Ubuntu 22.04, kernel 6.8-xilinx. It is reachable from the PC at `ubuntu@192.168.0.145`.
The repo is in `~/PQ-Crypto-Agility-IoT`, on commit `830de06`.

### 3.1 One-time

1. **Unaccelerated libraries**, one prefix per library:
   - `~/pq-deps/aarch64/openssl`: static `libcrypto`, so that the baseline can read `OPENSSL_armcap_P`. A shared `libcrypto`
     gives `verified=no`, and the strict build then exits with status 70.
   - `~/pq-deps/aarch64/liboqs`: built with ARM AES/SHA2/SHA3 off.
   - Use the per-library prefixes, not `~/pq-deps/aarch64`. A note that says otherwise is wrong.
2. **Passwordless sudo** for the run: `/etc/sudoers.d/90-pq-bench`. **Remove it afterwards.**
3. **wolfSSL source cache.** The device rig compiles wolfCrypt from `~/.cache/pq-crypto-agility-iot/wolfssl-src`. Under
   `sudo`, `HOME` is `/root`, so pass `WOLFSSL_SRC_CACHE=/home/ubuntu/.cache/pq-crypto-agility-iot/wolfssl-src` to `make`.
   Without it the build fails with `wolfssl/wolfcrypt/sha256.h: No such file`.
4. The **combined bitstream** is the xmutil app `combined` in `/lib/firmware/xilinx/combined/`
   (`combined.bit.bin`, `.dtbo`, `shell.json`). Load it with `sudo scripts/fpga_swap.sh combined`. That script:
   - loads `u-dma-buf`, then the app,
   - creates `udmabuf0` (1 MiB, AES) and `udmabuf1` (4 MiB, Keccak),
   - sets `sync_mode=2`,
   - checks both PL clocks (99,999,999 Hz and 249,999,998 Hz),
   - writes `combined` to the state file.

### 3.2 Before every run

```
cat /run/pq_fpga_personality                      # combined
pgrep -af 'gateway|server|run.py|l2_device'       # nothing
```

Stop the demo gateway first: the demo UI starts `gateway --router --l2 wlx00e030939878 ... --aes-hw`. Its owner must stop it,
not you.

### 3.3 The run (root, unattended, ~8–9 h in total)

The driver script is `~/runs/full_suite.sh`:

```bash
#!/bin/bash
ulimit -n 65536
cd /home/ubuntu/PQ-Crypto-Agility-IoT
export PQ_BOARD=kr260_combined
B=/home/ubuntu/pq-deps/aarch64
MK="make WOLFSSL_SRC_CACHE=/home/ubuntu/.cache/pq-crypto-agility-iot/wolfssl-src PQ_OPENSSL_PREFIX=$B/openssl PQ_LIBOQS_PREFIX=$B/liboqs"
L2STATS_REBUILD=1 $MK stats-l2 STATS=e2e;  echo "EXIT e2e=$?"
for t in overhead latency impair attacks scale resources; do $MK stats-l2 STATS=$t; echo "EXIT $t=$?"; done
$MK stats-l2-bench; echo "EXIT bench=$?"
```

Start it with `sudo -n nohup setsid ~/runs/full_suite.sh > ~/runs/full_suite.log 2>&1 < /dev/null &`.
Results go to `build/l2stats/<test>-<date>/` (`*.csv`, `summary.json`, `*.tex`, `logs/`).

`STATS=all` does **not** include `e2e` or `resources`, so name them explicitly.

Measured durations on the KR260:

| Test | Time |
|---|---|
| e2e (E1–E8, full) | 1 h 52 min |
| overhead | 1.5 min |
| latency | 8 min |
| impair | about 4 h (the delay and jitter sweeps run up to 4 s, with 20 handshakes per point) |
| attacks, scale, resources, bench | see the run log (README estimate: ~2 h + 1 h + ~30 min) |

Quick smoke test of the harness (about 15 min): add `L2STATS_ARGS="--quick"`.

### 3.4 The e2e sub-tests (`tools/l2stats/t_e2e.py`)

| Sub-test | What | Key output |
|---|---|---|
| preflight | Baseline check, liboqs build flags, static linking, AES KAT, state file, lock owners | `preflight.txt`; aborts unless `verified=yes` |
| E1 | Records 256–1500 B, 1 and 16 devices, FPGA on/off, paced ("latency") and full-speed ("goodput") | `e1_*.csv` |
| E2 | Handshake split (device crypto / other / gateway CPU), three device builds: small, sodium, fast | `e2_*.csv` |
| E3 | Handshakes at 1 and 16 devices, FPGA on/off, classical/PQ | `e3_*.csv` |
| E4 | Fleet ramp 128, 256, … `--e4-max` until handshake p99 > 5 s | `e4_*.csv` |
| E5 | Hardware queue on/off (`PQ_HW_QUEUE`), 16 and 128 devices, 64 B and 1478 B | `e5_queue.csv` |
| E6 | Per-core CPU, memory, file descriptors, threads and power, sampled during every test | `cpu_*.csv` |
| E7 | AXI DMA soft-reset (`devmem`) of AES and of Keccak mid-run | `e7_*.csv`, log excerpts |
| E8 | 10 min soak (16 devices, mixed records, restarts, rekeys), then 30 min stress at 85 % of the E4 maximum | `e8_soak_stress.csv` |

Options: `--e4-max` (default 4096), `--stress-min` (30), `--stress-devices` (256, used if no E4 result exists),
`--soak-min`, `--only a,b`.

Record-size limits: one hop carries at most `DC_MAX_PLAINTEXT` = 1500 B. With the route header and the server's `"echo: "`
prefix, the largest payload that can be echoed is 1478 B.

### 3.5 ESP32 test (#7)

Use one ESP32 only: `ttyUSB0`, Client-Node-01, libsodium build.

1. Flash the autonomous firmware (`L2_SERIAL_TRIGGER` off; the demo firmware waits for serial commands instead):
   ```
   source ~/.espressif/tools/activate_idf_v6.1.sh
   cd firmware/esp32_l2 && idf.py -B build_sodium -DSDKCONFIG=sdkconfig_pqks_sodium -p /dev/ttyUSB0 flash
   ```
2. On the board, start a router gateway on the AP interface with a servers file that points at the live cloud servers:
   ```
   Server-Node-01 52.1.28.31:9000
   server-03 184.73.16.11:9000
   ```
   Add `--device-mode classical`, then repeat with `--device-mode pq`. Rebuild `./gateway` with the baseline prefixes first,
   and check that it prints `verified=yes`.
3. On the PC: `make stats-l2-esp32 L2STATS_ARGS="--port /dev/ttyUSB0 --reps 10 --secs 40"`. Opening the port resets the ESP32.

### 3.6 Monitoring tip

The PC's `awk` is mawk. It buffers its input, so a `tail -F | awk` filter shows nothing for a long time. Use
`mawk -W interactive`, or `grep --line-buffered`.

## 4. PYNQ-Z2: what changes

| | KR260 | PYNQ-Z2 |
|---|---|---|
| CPU | 4x Cortex-A53, 64-bit, ~1.3 GHz | **2x Cortex-A9, 32-bit, 650 MHz** |
| RAM | 4 GB DDR4 | **512 MB** DDR3 (CMA 128 MB) |
| `PQ_BOARD` | `kr260_combined` | `pynqz2` |
| Bitstream loader | `scripts/fpga_swap.sh combined` (xmutil) | `tools/load_overlay.py --board pynqz2 --bit … --dtbo …` (PYNQ Overlay) |
| PL clocks | AES 100 MHz, Keccak 250 MHz | AES 100 MHz, **Keccak 58.82 MHz** |
| AES / Keccak DMA | 0xA0010000 / 0xA0020000, 64-bit | 0x40400000 / 0x40410000, 32-bit |
| Cut-offs (`board_config.h`) | AES 1360 B, Keccak 256 B, queue calibrated | **None: everything goes to the FPGA, and the queue is uncalibrated (busy engine = software at once)** |
| Lifetime lock | on | **off** (preset default) |
| Power sensor (hwmon) | INA260 on the SOM | probably none: the power columns will be empty |
| Wi-Fi AP for the ESP32 | USB RTL8188FU, `wlx00e030939878` | none built in |

### 4.1 Steps

1. **Build the dependencies for armv7:** `tools/build_deps_armv7.sh` (libsodium, liboqs, wolfSSL).
2. **Build a static OpenSSL** with `tools/build_openssl.sh`. `docs/hardware/PYNQ_BUILD.md` uses the system OpenSSL 3.0.2, which is
   **shared**. With it the baseline cannot read `OPENSSL_armcap_P`, so it prints `verified=no` and the strict build exits
   with status 70. Build liboqs without ARM AES/SHA2/SHA3; the A9 has no crypto extensions anyway, but the flags should match the
   KR260 build.
3. **Load the bitstream** with `tools/load_overlay.py`. It checks both clocks and writes `combined` to the state file. Run the
   AES KAT afterwards. **No other PYNQ process may run after it** (no Jupyter, no `Overlay()`), because PYNQ can reprogram the
   clocks.
4. **Write a driver** like `full_suite.sh`, with `PQ_BOARD=pynqz2` and `B=$HOME/pq-deps/armv7`. Check the variable names
   against `docs/hardware/PYNQ_BUILD.md`: it also sets `SODIUM_*`, `OQS_*` and the two `*_MARKER` variables.
5. **Start with a quick run:**
   ```
   make stats-l2 STATS=e2e L2STATS_ARGS="--quick --only preflight,e2,e1"
   ```
   Then run the full suite with smaller fleets (see 4.2).

### 4.2 Issues to expect

1. **E7 must use the PYNQ DMA addresses.** This is now handled: `t_e2e.py` picks the DMA bases from `PQ_BOARD`
   (`pynqz2` → 0x40400000/0x40410000), and E7 skips itself for an unknown board. Before this change E7 hard-coded the
   KR260 addresses. A `devmem` write there on a Zynq-7000 lands in unmapped GP1 space and can hang the board. Check that
   `devmem` exists on the PYNQ image (busybox).
2. **Memory (512 MB).**
   - On the KR260 the gateway alone used 42 MB at 128 devices, 77 MB at 256 and 123 MB at 512. Every device is also its own
     process on the same board.
   - Expect E4 to stop at about 64–128 devices on memory or CPU. Use `--e4-max 256`, `--stress-devices 64` and
     `--max-devices 64` (scale).
   - Watch the `MemAvail min` column. If the kernel kills the gateway (OOM), the whole run is lost.
   - The E5 128-device case may also be too large. Run E5 with `--only` and check.
3. **CPU: 2 cores at half the clock.**
   - The KR260 already saturated all four cores at 256 devices. Expect PQ handshakes roughly 4–6× slower, and earlier limits
     in E1, E3, E4 and scale.
   - The harness's timeouts were tuned on the KR260. If points fail with timeouts rather than errors, raise the timeouts
     rather than reporting a failure.
   - Expect impair and attacks to take longer. Plan a full day, or use `--reps` and `--only`.
4. **The FPGA may lose to software on the Z2.**
   - Keccak runs at 58.82 MHz, not 250 MHz.
   - No size cut-offs are set, so every message, even 16 bytes, goes to the FPGA.
   - Either calibrate first (`tools/calibrate_thresholds.py` on a pqbench run, which fills the `PQ_HWQ_PYNQZ2_*` lines), or run
     with the preset as it is and report it as "uncalibrated". Don't compare the "FPGA on" numbers with the KR260 ones without
     saying which.
5. **The fabric is nearly full.** The combined design uses about 80 % of the Z2's LUTs. B's reports show small timing margins:
   AES WNS +0.388 ns at 100 MHz, Keccak +1.249 ns at 58.82 MHz. It fits and meets timing, but:
   - Run the AES KAT after every load.
   - Treat any wrong result as a hardware problem, not a protocol bug.
   - Don't raise the clocks.
6. **32-bit specifics.**
   - Bit 0 of `OPENSSL_armcap` (the baseline value `0x1`) means NEON on armv7. NEON is allowed: it is not a crypto extension,
     and the A9 has none. Check the preflight line by eye the first time.
   - The DMAs are 32-bit and 1 GB of DDR fits. The HAL skips the `_MSB` registers.
   - Gateway threads use 1 MiB stacks, so the 3 GB address space is not the limit; RAM is (point 2).
7. **No lifetime lock on the `pynqz2` preset.** The echo servers already run with `KECCAK_BACKEND=sw`. Still make sure that
   nothing else uses the FPGA during a run. Without the lock, a second process would share the engines silently instead of
   falling back to software.
8. **Power numbers.** E6 and the resources test read `/sys/class/hwmon`. The Z2 probably has no power sensor, so report power
   as "not measured" rather than 0.
9. **ESP32 test.**
   - The Z2 has no Wi-Fi. You need a USB Wi-Fi stick that supports AP mode with the PYNQ kernel (the KR260 uses `rtl8xxxu`
     with an RTL8188FU), and the AP must use the same SSID and password as the KR260 (`KriaAP` / `kria1234`), or the ESP32
     firmware must be rebuilt.
   - If AP mode doesn't work, skip #7 on the Z2: the device side is the same as on the KR260.
10. **Build and logistics.**
    - Building liboqs and wolfCrypt natively on the A9 is slow (an hour or more). Build once and keep the build.
    - The SD card needs space: the KR260 used about 7 GB, including the device rig and results.
    - The board may have no DNS. Bring commits with `git bundle` (`docs/hardware/board_reload.md` §4).
    - Pass `WOLFSSL_SRC_CACHE` under `sudo`, as on the KR260.
11. **After a reboot** the bitstream, the u-dma-buf module and the state file are gone, because `/run` is tmpfs. Reload with
    `load_overlay.py` before every session, or make it load at boot (§5).

## 5. Keeping the bitstream loaded across reboots

The FPGA's configuration memory is SRAM, so a bitstream cannot be "flashed" into the fabric. It is lost at every power cycle.
Between runs nothing is lost: a loaded bitstream stays until reboot, `xmutil unloadapp`, or another load.

What can be done is to **load it automatically at boot**.

**KR260: installed on 24 Nov 2026.**
- `/etc/dfx-mgrd/default_firmware` says `combined`, so dfx-mgr puts the bitstream in the fabric at boot. The stock value
  (`k26-starter-kits`) is saved in `/etc/dfx-mgrd/default_firmware.orig`. The starter-kit app stays installed.
- `/etc/systemd/system/pq-fpga-combined.service` is enabled. It runs `scripts/fpga_swap.sh combined` after `dfx-mgr` with
  `UDMABUF_KO=/opt/u-dma-buf/u-dma-buf.ko`. That reloads the app with the `u-dma-buf` driver in place, sets `sync_mode=2`,
  checks both PL clocks and writes `combined` to `/run/pq_fpga_personality`. A failed load leaves `none`, so the HAL stays
  in software.
- `/etc/update-motd.d/99-pq-fpga-note` prints a note at every login: what is loaded now, where the original setting is
  saved, and how to undo it.

To restore the stock set-up:
```
sudo systemctl disable pq-fpga-combined.service
sudo cp /etc/dfx-mgrd/default_firmware.orig /etc/dfx-mgrd/default_firmware
sudo rm /etc/update-motd.d/99-pq-fpga-note
sudo reboot
```
To switch to the starter kit without a reboot: `sudo xmutil unloadapp && sudo xmutil loadapp k26-starter-kits`.

The unit passed `systemd-analyze verify` and the clock check, but it has not been tested with a real reboot yet.

**PYNQ-Z2.** The same pattern works with a unit that runs `load_overlay.py` once at boot, using
`/usr/local/share/pynq-venv/bin/python3` and `XILINX_XRT=/usr`. Nothing that starts PYNQ may run after it.

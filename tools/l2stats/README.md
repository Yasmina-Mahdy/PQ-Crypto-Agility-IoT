# Layer-2 and end-to-end statistics and stress tests

Measurements for the paper: distributions instead of single runs, and for every stress test the
point where the system stops coping. All tests measure; none of them is a pass/fail gate (the
regression tests are `make test-l2` and `make test-l2-attacks`).

Run from the repo root. Results go to `build/l2stats/<test>-<date>/`:
`*.csv` (raw and summarised), `summary.json`, `*.tex` (booktabs tables, `\input{}` them) and `logs/`.

| Command | What | Full run | `--quick` |
|---|---|---|---|
| `make stats-l2-bench` | the stream alone (C, simulated wire): loss / delay / jitter sweeps, CPU throughput, forged-frame cost | ~1 min | seconds |
| `make stats-l2 STATS=overhead` | #1 bytes and frames per handshake and per record | ~5 min | 1.5 min |
| `make stats-l2 STATS=latency` | #2 handshake and RTT distributions, message-rate and size stress | ~20 min | 3 min |
| `make stats-l2 STATS=impair` | #3 loss / delay / jitter sweeps through the relay, rekey under loss | 1-3 h | 6 min |
| `make stats-l2 STATS=attacks` | #4 attack cases repeated, attack-position sweep, flood ramp | ~2 h | 20 min |
| `make stats-l2 STATS=scale` | #5 device ramp, reconnect storm, mixed fleet, soak | ~1 h (+ soak) | 5 min |
| `make stats-l2 STATS=e2e` | #8 E1-E8 end-to-end runs on the board (record sizes vs the FPGA cut-off, handshake split, SW vs FPGA, session ramp, HW queue, per-core CPU, DMA reset under traffic, soak/stress); run as root on the KR260, see `t_e2e.py` and `docs/L2_EVAL_RUNBOOK.md` | hours | - |
| `make stats-l2 STATS=all` | all of the above except the ESP32 | half a day | 35 min |
| `make stats-l2-esp32` | #7 the real ESP32 over Wi-Fi (gateway running on the board) | 30 boots ~20 min | 1.5 min |

Options (`L2STATS_ARGS="..."`): `--quick`, `--reps N` (repetitions per point), `--modes classical,pq`,
`--max-devices N` (scale ceiling, default 128), `--storm-devices N`, `--soak-devices N`, `--soak-min M`,
`--only a,b` (sub-tests, e.g. `--only ramp,storm`, `--only loss,delay`, `--only repeat,A6,A11`),
`--port /dev/ttyUSB0 --secs 40` (ESP32). Environment: `L2STATS_PORT` (TCP ports of the echo servers,
default 20100), `L2STATS_MOCK_PORT` (mock JEV, default 18794), `L2STATS_REBUILD=1` (rebuild the rigs).

## What each test does

**bench** (`tests/bench_l2_stream.c`). Two stream instances on a simulated wire with a simulated clock
(deterministic), real HMAC-SHA256 (libsodium) for tags. B1 symmetric loss 0-95 %: success rate,
transfer time, retransmissions per segment -> *the loss rate where transfers start dying*. B2 one-way
delay 0-4 s: *the round trip from which every segment is sent twice (RTT >= RTO = 150 ms) and the one
at which the link is declared dead*. B3 jitter (reordering) 0-8 s. B4 CPU throughput with and without
tags (the cost of a tag + verify per frame). B5 cost of rejecting forged frames (bad tag, untagged,
wrong dst) -> *the flood rate one core can absorb*.

**overhead (#1).** A counting relay between one device and the router gateway. Per mode: K handshakes
(frames, bytes, retransmissions per direction; bytes per protocol message; wire/protocol ratio) and
records of 16-240 B (wire bytes and frames per record). "+Ethernet" adds 18 B of framing per frame.

**latency (#2).** No relay. Handshake time measured on the device (process start -> session up), R per
mode. Echo RTT device -> gateway -> server -> back. *Stress*: send interval 100 ms down to 0 ms ->
*the highest message rate with >= 99 % echoes and p95 < 1 s*; payload 8-240 B.

**impair (#3).** The relay impairs both directions. Per point K attempts of connect + handshake +
5 echoes. Loss 0-90 %, delay 0-4 s, jitter 0-4 s (+2 % loss). A sweep stops after two points below
50 % success; *limit = last point >= 90 %, first point < 50 %*. Rekey to PQ (single-session gateway,
JEV-labelled stream) under 0-50 % loss: completed?, request -> new keys time.

**attacks (#4).** *repeat*: the 15 cases of `make test-l2-attacks`, N times with different seeds and
start offsets, judged by the same checker: pass rate, recovery p50/p95/max. *position*: modify-once,
forge-data and forge-epoch at every handshake message, both directions: survived / retried / failed.
*flood*: forged frames toward the gateway at 100-100 000 /s (bad tag, untagged, wrong dst, new-epoch
HELLOs) while a device exchanges echoes, and a new device tries to connect mid-flood: *the first rate at
which echoes drop below 95 %, the session is lost, or the new device is refused*. The relay is Python:
the "achieved" column says what it really sent.

**scale (#5).** Router gateway, 3 echo servers, up to `--max-devices` device identities (each its own
certificate, built once and cached in `build/l2s/rig`). *ramp*: 1, 2, 4, ... devices start at once:
sessions up, handshake p50/p95/max, time until all are up, echoes, gateway CPU / memory; *limit = the
first N with < 95 % up or handshake p95 > 30 s*. *storm*: all devices killed and restarted at once: time
to 50/95/100 % back. *mixed*: risk engine, half Classical / half PQ manifests, first contact and
reconnect. *soak*: steady traffic for `--soak-min` minutes: gateway RSS slope (KB/min), RTT drift.

**esp32 (#7).** Resets the ESP32 through the serial port R times and parses its log (its own ms clock):
association, handshake time, modes, RSSI, echo RTT, free heap after the handshake, lowest free heap,
unused task stack (needs the `mem` log line in `firmware/esp32_l2/main/main.c`: reflash once). Fix the
mode with the gateway's `--device-mode classical|pq` and run once per mode. Not measured: energy (needs
a USB power meter).

## Platforms

- **PC**: everything.
- **KR260**: `make stats-l2-bench` works as is. The other tests use the ESP32's session code built
  with wolfCrypt, which needs the wolfSSL source the board cannot download: copy it once from the PC,
  `rsync -a ~/.cache/pq-crypto-agility-iot/wolfssl-src ubuntu@<board>:.cache/pq-crypto-agility-iot/`.
  The attack *repeat*/*position* sub-tests and the rekey sweep need only libsodium/liboqs.
- **ESP32**: `make stats-l2-esp32` on the PC it is plugged into (pyserial: the ESP-IDF python has it).

# Bounded-wait hardware queue (both engines)

Before: a call that found its accelerator busy went to software at once, so with many sessions the hardware served only a
minority of calls. Now (`hal/hw_queue.h`, used by `hal/hal.c` for AES-GCM and `hal_keccak/hal_keccak.c` for Keccak):

| situation | served by |
|---|---|
| size below `MIN_BYTES` | software |
| engine free | hardware |
| engine busy, `queued_work + hw(size) < sw(size)` and `queued_work <= MAX_WAIT_US` | wait, then hardware |
| engine busy, otherwise | software |
| the wait reaches `MAX_WAIT_US` (hard cap, `CLOCK_MONOTONIC`) | software |

`queued_work` = predicted hardware time of the running call plus every call already waiting. `hw()` / `sw()` are the board-config
lines `time = FIXED_NS + NS_PER_KIB * size / 1024`; `sw` is the PRIMARY (unaccelerated) software row, not the best software.

## Settings (board config, not code)
`hal/board_config.h`, per preset and engine: `PQ_HWQ_<PRESET>_<AES|KECCAK>_{MIN_BYTES,HW_FIXED_NS,HW_NS_PER_KIB,SW_FIXED_NS,SW_NS_PER_KIB,MAX_WAIT_US}`.
All zero (committed state) = not calibrated: that engine keeps the old behaviour. `MIN_BYTES = 4294967295` = hardware never wins.

    python3 tools/calibrate_thresholds.py docs/hw_runs/<run>/summary.csv                 # table: crossover per board and engine
    python3 tools/calibrate_thresholds.py SUMMARY --patch-out calib.patch                # + patch, `git apply calib.patch`
    python3 tools/calibrate_thresholds.py SUMMARY --apply                                # edit hal/board_config.h in place
    python3 tools/calibrate_thresholds.py SUMMARY --primary-aes <backend> --primary-keccak <backend> --max-wait-us 2000

It uses the single-session rows, takes the best hardware path per size (AES: axi_lite, dma_poll, dma_irq; Keccak: keccak_hw) and
refuses to run when no PRIMARY software row is present (it never silently uses libsodium).

## Old behaviour
`PQ_HW_QUEUE=0` (or `off`, `legacy`) in the environment, read once per process. `tools/pqbench` sets it itself, so benchmark rows
are always the raw hardware.

## Counters
`hal_hwq_get_stats()` (AES) and `hal_keccak_hwq_get_stats()` (Keccak): `hw_calls`, `waited_calls`, `fallbacks`, `small_sw`,
`wait_ns_total` (average wait = `wait_ns_total / waited_calls`), `wait_ns_max`; `hwq_format_stats()` makes a log line.

## Limits
* The queue serialises threads of one process. The cross-process `flock` is still non-blocking: another process holding the
  engine means software at once, as before.
* Keccak `hal_keccak_submit/wait` (a job stays on the FPGA between the two calls) is not queued.
* Tests: `test_hw_queue_aes`, `test_hw_queue_keccak` (+ `_tsan`), `test_calibrate_thresholds`.

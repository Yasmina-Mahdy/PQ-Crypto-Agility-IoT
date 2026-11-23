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

## Keccak asynchronous path (`hal_keccak_submit` / `wait` / `cancel`)
A submitted job holds the engine between submit and wait, so submit uses the same gate as the synchronous path: engine busy -> wait under
the same rules (size threshold, expected-time test, hard cap), else software. The hold is released exactly once, by whichever comes
first: `hal_keccak_wait` (served, counted in `hw_calls`), `hal_keccak_cancel` (not counted as served; `out` is not written), the
LEASE, or `hal_keccak_shutdown`. Lease: `KECCAK_ASYNC_LEASE_US` (default 10000, 0 = none): a job nobody waits on or cancels within that
time is finished and dropped by the next caller that needs the engine (also by a bitstream-switch suspend); its late `wait` then redoes the hash
in software from the kept input, so the digest is still right (a job number guards against finishing someone else's job). A caller already
waiting inside the queue does not trigger the reclaim: it times out at the cap and the next caller does. `hal_keccak_async_reclaims()` counts
reclaims (also logged once). Counters are the existing ones: `waited_calls`, `fallbacks`, `hw_calls`, and the HAL's `hw_busy`. With the queue
off (old behaviour) the second caller still goes to software at once.

## Counters
`hal_hwq_get_stats()` (AES) and `hal_keccak_hwq_get_stats()` (Keccak): `hw_calls`, `waited_calls`, `fallbacks`, `small_sw`,
`wait_ns_total` (average wait = `wait_ns_total / waited_calls`), `wait_ns_max`; `hwq_format_stats()` makes a log line.

## Limits
* The queue serialises threads of one process. The cross-process `flock` is still non-blocking: another process holding the
  engine means software at once, as before.
* A caller that already holds an async job itself goes to software at once (it would wait for itself).
* Tests: `test_hw_queue_aes`, `test_hw_queue_keccak` (+ `_tsan`), `test_calibrate_thresholds`.

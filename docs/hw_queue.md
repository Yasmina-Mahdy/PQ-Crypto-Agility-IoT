# Bounded-wait hardware queue (both engines)

Before: a call that found its accelerator busy went to software at once, so with many sessions the hardware served only a
minority of calls. Now (`hal/hw_queue.h`, used by `hal/hal.c` for AES-GCM and `hal/keccak/hal_keccak.c` for Keccak):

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
are always the raw hardware (the calibration data stays raw). The default benchmark is unchanged.

## Measuring the queue on the board: `--queue`
Explicit opt-in, `pq_benchmark.py --queue` (and `pqbench run ... --queue`). It runs the session sweep (sections `aes_grid` and `keccak`,
sessions 1,2,4,8,16,32 unless `--sessions`) with the queue ON and the thresholds of the board config. It does not set `PQ_HW_QUEUE=0` (and
removes an inherited one), and the backends `hw_queue` (AES) / `keccak_hw_queue` call the HAL entry points directly, with no benchmark
mutex in front, so the HAL queue sees the contention and decides who waits. Other sections are refused with `--queue`.

    # on the KR260, bitstream loaded (scripts/fpga_swap.sh), thresholds already in hal/board_config.h (calibrate_thresholds.py --apply)
    sudo python3 tools/pq_benchmark.py --board kr260 --queue --bitstream path/to/the_loaded.bit --out docs/hw_runs/<date>_kr260_queue
    sudo python3 tools/pq_benchmark.py --board kr260_combined --queue --sessions 1,4,16,32       # AES + Keccak in one bitstream
    python3 tools/pq_benchmark.py --board pc --queue --quick                                   # PC dry run, see below
    python3 tools/pq_benchmark.py --validate docs/hw_runs/<date>_kr260_queue

A board whose engine has no calibrated settings (`HW_*` zero) is skipped with that reason: the queue would stay off and the rows would
not be queue rows. Run `tools/calibrate_thresholds.py` on the raw run first. With a single-design bitstream the other engine is skipped
as usual (state file).

Rows (`raw.csv`, `summary.csv`; the default schema is unchanged, a `--queue` run appends these columns): `tier=hardware`, `mode=queue`,
backend `hw_queue` / `keccak_hw_queue`, `value` = throughput (MB/s), `cpu_fraction` as usual, plus

| column | meaning |
|---|---|
| `hw_share` | `hw_calls` / (`hw_calls` + `fallbacks` + `below_threshold_calls`) |
| `hw_calls`, `waited_calls`, `fallbacks`, `below_threshold_calls` | the counters above (`small_sw` = below `MIN_BYTES`) |
| `avg_wait_us`, `max_wait_us` | `wait_ns_total / waited_calls`, longest wait (summary: max over the repeats, the rest median) |
| `ops_per_s` | timed calls per second |
| `thr_min_bytes`, `thr_hw_fixed_ns`, `thr_hw_ns_per_kib`, `thr_sw_fixed_ns`, `thr_sw_ns_per_kib`, `thr_max_wait_us` | the board-config values in force |

Counters are read around the whole thread run of a repeat (the warm-up calls are included, so `hw_calls` can slightly exceed `ops`).
`validate` rejects a `--queue` file with any row that is not `mode=queue, tier=hardware`. Never give a `--queue` folder to
`calibrate_thresholds.py`: those rows contain the queue's own policy. On the PC there is a stand-in engine for AES only (held 300 us per
call, then software, made-up thresholds, `dry_run=yes`); Keccak is skipped there. `tools/run_all_checks.sh` runs this dry run.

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

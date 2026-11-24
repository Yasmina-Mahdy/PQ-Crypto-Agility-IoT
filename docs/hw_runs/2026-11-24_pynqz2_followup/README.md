# PYNQ-Z2 follow-up checks, 2026-11-24 (report only; no code or default changed)

Board runs 19:59-20:19 UTC, staging fe2aecf build on the board (`~/pq`), rig tree `~/pq-y12` (staging + 4 local-only e2e commits), combined bitstream sha256 058509b7..., one process at a time, `sudo env PQ_BOARD=pynqz2`. Scripts: `f1.sh`, `f2.sh`; raw output: `f1_kat_repeats/`, `f2_queue_rig/`.

## 1. The post-Y12 known-answer "failure"

**What I saved at the time:** only the verdict. `y12_e2e_single/precheck_after.txt` holds "pre-check FAILED, reloading with load_overlay.py", the reload output (clocks 100.000000 / 58.823529 MHz, `clocks OK`) and "HARD STOP: known-answer test fails after reload". The test's own output (/tmp/kat20.txt) was overwritten by the next test, and I saved no `ps` and no lock-file state. So the exact output of the two failed attempts does not exist. My earlier explanation (a leftover rig process holding the engine lock) was a guess and is **wrong**.

**What actually happened (found by re-reading my own script and reproducing it):** `y12_run_script.sh` line 6 sets `B=$HOME/pq-deps/armv7` AFTER sourcing `lib.sh`, and `lib.sh`'s known-answer function runs `$B/hal_hw_test`. After the rig run the post-check therefore tried to run `/home/xilinx/pq-deps/armv7/hal_hw_test`, which does not exist. Reproduced on the board with the same variable clobbered:
```
timeout: failed to run command '/home/xilinx/pq-deps/armv7/hal_hw_test': No such file or directory      (kat_ok exit=1)
```
So both attempts failed because the test **never ran**: not wrong data, not a probe error, not a lock. The pre-check at the START of Y12 passed (B was still correct), the Y13 script does not set B and its pre-check passed 36 s later, which fits. The automatic reload that followed was unnecessary but harmless (load_overlay exit 0, clocks OK). It is a bug in my script, and the "HARD STOP: known-answer test fails" line it printed was misleading.

**Direct check that nothing was holding the engine:** after each of 4 new rig runs I took `ps` and `fuser` of /run/aes_gcm_hw.lock and /run/keccak_hw.lock at t+0, 2, 5, 10, 20 s and ran `hal_hw_test 20 1` immediately (`f2_queue_rig/*.post_*.snap`, `*.kat_immediate.log`): no leftover gateway/server/device process and no lock holder in any snapshot; the immediate KAT passed 88/88 + 88/88 after all 4 runs.

**Reruns with nothing else running (`f1_kat_repeats/`, summary.txt):**

| test | runs | result |
|---|---|---|
| `hal_hw_test 20 1` (PQ_HW_QUEUE=0) | 5 | 5/5 pass: AXI-Lite 88/88 and DMA 88/88 every time |
| Keccak forced (`keccak_board_test -v`, KECCAK_MIN_HW_BYTES=0 PQ_HW_QUEUE=0) | 5 | 5/5 "ALL REQUESTED STAGES PASSED" |
| `hal_hw_test 200 1` | 1 | pass: AXI-Lite 808/808, DMA 808/808 |
Snapshots before and after: no other process, no lock holder, fpga0 operating, state file `combined`.

## 2. The hardware queue

**Why it is ON by default on pynqz2.** In `hal/hw_queue.h` the queue is active for an engine whenever its preset is "calibrated" (any non-zero hw cost constant) and `PQ_HW_QUEUE=0` is not set; there is no separate on/off switch in the preset. In Y6 I wrote the cut-offs into the preset with `tools/calibrate_thresholds.py --apply`, exactly as the KR260 tuning commit did, and that call fills the same constants that switch the queue on. The plan said "the hardware queue stays OFF". I read that as "calibrate from queue-off measurements" and did not stop to ask whether you wanted the queue default-OFF after merging; that was my decision, it is in the overnight log, and I should have flagged it more prominently. Making the queue default-OFF on pynqz2 would need a preset flag or leaving the constants out; not done (report only).

**Where the constants came from.** They are fitted, not guessed: `calibrate_thresholds.py` on `y5_benchmark/main/summary.csv` (queue-off, single-session pqbench rows): AES hw 24.1 us + 7.3 us/KiB vs sw 7.5 us + 95.9 us/KiB (cut-off 208 B); Keccak hw 15.3 us + 15.9 us/KiB vs sw 13.0 us + 129.1 us/KiB (cut-off 0 B); MAX_WAIT_US 2000 is the tool's default, not measured. What was NOT calibrated or benchmarked is the queue's own behaviour (waiting for a busy engine): no `--queue` benchmark run was made before it became the default.

**Which numbers were measured with the queue on:**

| step | queue ON | queue OFF / not involved |
|---|---|---|
| Y4 | - | all (PQ_HW_QUEUE=0; preset not yet calibrated); concurrent test ran before Y6 |
| Y5 | - | all (pqbench forces PQ_HW_QUEUE=0; preset uncalibrated) |
| Y6 board checks | - | PQ_HW_QUEUE=0 |
| Y8+Y9 | `hw_calibrated_default` latency rows and the `hw_calibrated_default` timed-share rows; `percall_bench` `keccak_hal` row | `hw_forced` rows (PQ_HW_QUEUE=0); software rows; the percall `keccak` (driver) and `aes` rows call the drivers directly, outside the queue |
| Y10 | - | all (PQ_HW_QUEUE=0, and the DMA/AXI entry points are called directly, bypassing hal.c's queue) |
| Y12 | all FPGA-on runs (gateway default; counters `AES queue: hw ...` in the logs) | FPGA-off runs (software AES and Keccak) |
| Y13 | all FPGA-on ramps | FPGA-off ramps |
| COMPARISON.md | the PYNQ "default / FPGA on" columns of sections 2, 4, 5 | AES sections 1a/1b, "forced" columns |
(The KR260 reference runs were also taken with its calibrated queue on.)

**Rerun with PQ_HW_QUEUE=0 vs ON** (same binaries, same evening; the exit counters in the gateway logs confirm the queue was really off: `AES queue: hw 0 ... Keccak queue: hw 0` in the OFF runs and `Keccak queue: hw 10797 (waited 77 ...)` in the ON run).

E3 handshakes, 1 device, FPGA on, 100 handshakes:

| mode | queue | hs p50 / p99 ms | gateway CPU p50 ms | Keccak hw / sw calls |
|---|---|---|---|---|
| classical | OFF | 45.6 / 65.7 | 11.74 | 1533 / 0 |
| classical | ON (rerun today) | 46.0 / 66.3 | 11.72 | 1533 / 12 |
| classical | ON (Y12 original) | 45.3 / 71.7 | 11.74 | 1533 / 0 |
| PQ | OFF | 124.9 / 420.4 | 27.08 | 17661 / 21 |
| PQ | ON (rerun today) | 119.1 / 242.7 | 27.25 | 17885 / 36 |
| PQ | ON (Y12 original) | 110.4 / 421.8 | 26.07 | 17367 / 32 |

E4, one step of 64 devices, FPGA on:

| mode | queue | up | hs p50 / p99 ms | record RTT p99 ms | gateway CPU % | Keccak hw / sw (busy->sw) | break rule (p99 > 5 s) |
|---|---|---|---|---|---|---|---|
| PQ | OFF | 64/64 | 3191 / 4740 | 4543 | 27.8 | 10225 / 1721 (1696) | passes |
| PQ | ON (rerun today) | 64/64 | 4054 / **5132** | 4533 | 28.4 | 10797 / 1389 (1355) | **breaks** |
| PQ | ON (Y13 original) | 64/64 | 3280 / 4589 | 4177 | 27.6 | 10258 / 1174 (1159) | passes |
| classical | OFF | 64/64 | 2061 / 2844 | 1663 | 24.6 | 1848 / 3 | passes |
| classical | ON (rerun today) | 64/64 | 2210 / 2806 | 1701 | 25.4 | 1799 / 15 | passes |
| classical | ON (Y13 original) | 64/64 | 2071 / 2936 | 2022 | 25.6 | 1575 / 12 | passes |

**Difference:** with the queue ON or OFF the E3 handshake p50 and the gateway CPU agree within run-to-run noise (PQ p50 110-125 ms across three runs; the p99 swings 243-422 ms between two ON runs, so single-run p99 is noisy). At 64 PQ devices the queue neither clearly helps nor hurts, but this step shows two things: (a) **the Y13 "PQ limit 64 with the FPGA" is marginal**: the same step gave p99 4.59 s, 4.74 s (queue off) and 5.13 s (queue on, would have been recorded as the break); the FPGA-off ramp already failed at 64 with 6.09 s, so "FPGA on is better than off" holds (about 25 % lower p99) but "the limit is exactly 64" does not; (b) with the queue ON the waiting calls took on average 10.8 ms and up to 53 ms although MAX_WAIT_US is 2000 us (77 waited Keccak calls in that step): waits far above the 2000 us cap were recorded, probably wake-up delay with both cores at 100 % (not investigated). The queue also sends AES records below the 208 B cut-off to software (`small->sw 2488` in the ON run).

## 3. Keccak cut-off 0 B: calibrated default vs forced hardware (Y9)
| operation | calibrated default median us (between-run min-max) | forced hardware median us (between-run min-max) | forced vs default | ranges overlap? | HW / SW Keccak calls per op (default) | (forced) |
|---|---|---|---|---|---|---|
| ML-KEM-768 keygen | 858.2 (856.9-860.5) | 845.8 (844.7-850.2) | -1.4 % | NO (separate) | 19.00 / 0.26 | 19.00 / 0.32 |
| ML-KEM-768 encaps | 984.4 (982.4-990.4) | 972.4 (971.3-973.0) | -1.2 % | NO (separate) | 19.00 / 0.00 | 19.00 / 0.00 |
| ML-KEM-768 decaps | 1176.9 (1172.5-1178.8) | 1166.4 (1162.0-1451.7) | -0.9 % | yes | 20.00 / 0.00 | 20.00 / 0.00 |
| ML-DSA-65 keygen | 2861.9 (2854.4-2871.1) | 2834.2 (2829.2-2845.2) | -1.0 % | NO (separate) | 43.00 / 0.00 | 43.00 / 0.00 |
| ML-DSA-65 sign | 9659.2 (9263.2-10014.9) | 8959.1 (8441.5-9987.6) | -7.2 % | yes | 67.76 / 0.00 | 67.46 / 0.00 |
| ML-DSA-65 verify | 2858.5 (2854.4-2866.0) | 2840.8 (2836.2-2854.3) | -0.6 % | NO (separate) | 34.00 / 0.00 | 34.00 / 0.00 |

The two rows are not identical but nearly: forced hardware is 0.6-1.4 % faster for 5 of 6 operations and the between-run ranges do not overlap (ML-KEM keygen/encaps, ML-DSA keygen/verify); ML-KEM decaps overlaps (one slow outlier run in the forced row); ML-DSA sign differs by 7 % but inside its own spread (rejection sampling). The Keccak call counts per operation are the same (all calls on the FPGA; 0.26-0.32 software calls per ML-KEM keygen either way). With a 0 B cut-off both rows send everything to the FPGA, so the small, systematic gap (about 10-30 us per operation) is the queue's bookkeeping; PQ_HW_QUEUE=0 is slightly faster.

## 4. The Y10 note on the AES cut-off, and the cut-off against the HAL's own software path
**The note** (Y10 README, "Caveats"): "The 208 B AES cut-off of the Y6 calibration was derived against the benchmark's OpenSSL row (fixed cost about 7.5 us); the HAL's own software path costs 39.5 us per call at 16 B, against which the DMA hardware wins even at 16 B, so the 208 B cut-off is conservative for small records. Not re-calibrated here." (The overnight log records this under Choices.)
**What the cut-off would be:** I fed the Y10 per-call data (HAL software entry point as the "baseline" row; AXI-Lite and DMA fast copy as the hardware rows; encrypt, 1 session, 16 B-64 KiB) into the same tool (`y10_as_summary.csv`, `item4_calibrate_output.txt`, nothing applied):
```
pynqz2  AES  primary sw row: openssl  hardware: axi_lite,dma_poll   crossover 0 B   hw 16.06 us + 8.11 us/KiB   sw 38.95 us + 92.22 us/KiB   (fit error 10 % / 3 %)
note: hardware is faster at every measured size
```
i.e. **0 B** against the HAL's software path (hardware faster from the smallest size measured, 16 B; sizes below 16 B were not measured), against **208 B** from the pqbench OpenSSL row (hw 24.1 us + 7.3 us/KiB vs sw 7.5 us + 95.9 us/KiB). The two software baselines differ by about 31 us in fixed cost: the HAL's software backend sets up an OpenSSL context for every call, pqbench's OpenSSL row does not. Which one is "right" for the cut-off depends on what the gateway runs: it uses the HAL path, so 208 B is too high for it; the value was left as merged.

## 5. Are the e2e suite scripts and the two E4 switches saved in the Y12 / Y13 run folders?
**They were NOT** at the time I reported: the Y12 folder had the driver script and the results but not the e2e suite sources, and the Y13 folder had run_ramp.sh but not y13.sh nor the E4 switch patch (the README mentioned them). Fixed now: the complete local-only series applied on staging fe2aecf (`git format-patch fe2aecf..413b452`), in `local_patches/` here and copied into `y12_e2e_single/local_patches/` and `y13_e4_ramp/local_patches/`:
| patch | content |
|---|---|
| 0001 | cherry-pick of d25067a: t_e2e.py (E1-E8), gateway exit statistics and [TIMING] line, device `--size`; one gateway.c conflict resolved keeping staging's `hal_stats_print_body` |
| 0002 | `L2STATS_E_DEVS` (device counts of E1/E3; 1 = single device) |
| 0003 | the two E4 switches used in Y13 plus the memory floor: `L2STATS_E4_START`, `L2STATS_E4_FPGA=on|off`, `L2STATS_E4_MEM_MB` (default 150; Y13 used 50) |
| 0004 | E4 breaks when swap grows by more than 64 MB in a step |
`kr260_originals/` = the KR260 run's two original patches (on staging 284243e) for reference. `y13.sh` is now in `y13_e4_ramp/`, `run_y12.sh` / `y12_run_script.sh` were already in the Y12 folder. The tree that ran was commit 413b452 on local branch y12/e2e-local-on-staging (tarball sha256 b2b65651...); none of this is on staging.

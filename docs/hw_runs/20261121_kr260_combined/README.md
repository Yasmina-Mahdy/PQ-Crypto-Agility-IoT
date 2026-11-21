# KR260 combined bitstream, board session 2026-11-21

Date: 2026-11-21 (board clock UTC, about 10:43 to 12:31).
Board: AMD/Xilinx KR260 (Kria K26 SOM), Ubuntu kernel 6.8.0-1036-xilinx, reached over eth0.
Code on the board: commit 60d98a8 (branch pynqz2-w5-board-config), cloned to ~/pq-60d98a8.
Concurrent test: tools/hw_concurrent_test.c from branch hw-concurrent-test, commits 6e3181e, 9b917ae,
f78896b, a606bd2 (the copy on the board was not committed there).
Libraries: libsodium 1.0.23 and liboqs 0.15.0, read from the board's older checkout (not rebuilt);
OpenSSL 3.0.13. wolfSSL not built.

## Bitstream

Combined AES-GCM + Keccak design from branch hw-combined-bitstreams (commit f7e30c5),
hw/release/MANIFEST.txt, section "2. KR260 combined". All hashes below match the MANIFEST.

    pq_combined_kr260.bit    07215f4d3f875c3adcd6a9b75a0de2970e766aa7b0ffaa232ee12e985c422480
    combined/combined.bit.bin 2b168786cf5d5ccffa55cf0cc62d5ca302c095be6d5c5acc4de5e0fb64f1484f
    combined/combined.dtbo    e5e67954bba42a020bb3c056ed1b64aa9fcc4ffcc3af4346432fb85ce4545cf7
    combined/combined.dtso    52f4f4e7d5336c69c48583807bcfc67383f7f45ea0854c977cd3960f488e6d86
    combined/shell.json       2967ccbc1f75c8d4accd1b6fecc11b16a32a5d7992e56c6eebceb99a3410f777

Installed as the xmutil app "combined" in /lib/firmware/xilinx/combined/ and loaded once with
scripts/fpga_swap.sh combined (u-dma-buf module built for kernel 1036). It stayed loaded for the
whole session; nothing reloaded it.

Clocks read back (scripts/fpga_swap.sh checkclk combined, every step and at the end):
pl0_ref 99,999,999 Hz (AES), pl1_ref 249,999,998 Hz (Keccak).
ID registers: AES 0xA0000078 = 0x4147434D, Keccak 0xA0030018 = 0x4B454343.

## Results per step

K1 load: install and load passed; load took 1119 ms; both clocks exact; state file "combined".
UIO devices aes_core, aes_dma, keccak_dma, keccak_core at 0xA0000000 / 0xA0010000 / 0xA0020000 /
0xA0030000; udmabuf0 1 MiB (sync_mode 2), udmabuf1 4 MiB.

K2 IDs: both ID registers read the expected values (devmem via a busybox link).

K3 correctness, one engine at a time:
- keccak_board_test -v: 8/8 stages; 270 vectors, 30 squeeze lengths, 4 KB to 1 MB messages, 48 async jobs.
- keccak_nist_test: 4412 NIST records, 0 failed; Monte Carlo 6 functions x 5000 hashes, 0 wrong.
  (The first run failed only because it was started outside hal_keccak/ and could not find its vector
  file; the rerun from hal_keccak/ passed.)
- hal_hw_test 200 1: AXI-Lite 808 pass, DMA 808 pass, 0 fail.
- hw_error_paths: 33 checks, 0 unexpected.

K4 both engines together:
- First check with two processes (NIST test and hal_hw_test): both passed, but the NIST run lasted
  only 0.6 s, so it proved little.
- tools/hw_concurrent_test.c, one process, two threads pinned to cores 0 and 1:
  self-check exit 1 as intended (all injected faults detected);
  solo baselines AES 414.7 ops/s, Keccak 2088.7 ops/s;
  concurrent polling, seeds 1-3 (20 s) and 4 (60 s): all PASS, 0 mismatches, 0 auth-check failures,
  0 unexpected software fallbacks, overlap about 89.5 % of the smaller engine's HAL-call time;
  concurrent with interrupts: PASS, overlap 89.7 %.
  Time per HAL call, solo vs together (polling): AES 1.046 vs 1.065 ms (+1.8 %), Keccak 52.5 vs
  52.8 us (+0.6 %). With interrupts: AES +4 %, Keccak +27 %.

K5 interrupts:
- Quick benchmark with interrupts: missed_irq 0, timeouts 0, spurious 0.
- The /proc/interrupts count is not one per job: a job that finishes inside the 50 us poll window
  has its IOC flag cleared by the polling thread, and the interrupt is only counted when that thread
  runs on core 0 (where all interrupts are delivered). Shown with the thread on core 0 (3000/3000,
  5000/5000) vs core 2 (2 and 801). HAL counters: every job that slept was woken, 0 missed.
- Forced Keccak timeout (PQ_IRQ_POLL_US=0, PQ_IRQ_TIMEOUT_FLOOR_MS=0): could not be forced; all
  jobs finished before the deadline; results correct (checked with Python hashlib). Board healthy.

K6 gateway and session tests:
- Gateway built on the board (aarch64), run in combined mode: identity loaded, AES-GCM known-answer
  test passed, "combined bitstream (kr260_combined): AES-GCM and Keccak both on the hardware",
  records on the AES-GCM accelerator, handshake crypto classical 2.243 ms / PQ 6.969 ms, listening on
  a unix socket; /stats: SHA-3 on the FPGA 1477 calls, 0 failed. No device connected, so 0 AES records.
- multi_session_stress (software): 7/7.
- test_failure_cases: 47/47 (fake hardware stand-in, see caveats).
- test_multi_session_hw (real accelerator): 57/57; hardware share 26.8 / 8.2 / 10.0 / 6.1 % at
  N = 2 / 4 / 8 / 16; all fallbacks were "busy in another thread"; 0 hardware errors.
- hw_crypto_api_crosscheck 1: PASS, 3654 checks, software fallback 0.

K7 benchmark (tools/pq_benchmark.py):
- k7_full/: full matrix, exit 0, 873 s. AES-256-GCM 1 session at 64 KB: libsodium 452 MB/s,
  OpenSSL 547, DMA poll 25.8, DMA IRQ 25.7, AXI-Lite 6.4. Software wins at every size.
  Keccak SHA3-256: hardware 117 MB/s at 1 KB and 714 MB/s at 64 KB vs software 73 / 75;
  software wins below about 1 KB (hardware has about 7 us per call).
  ML-KEM-768 with Keccak hardware about 45-51 % slower than software, ML-DSA-65 about 9-28 % slower
  (mostly small hashes).
- k7_aes_grid_poll0/: AES grid with PQ_IRQ_POLL_US=0, exit 0, 442 s. The interrupt wake-up path ran:
  899,676 jobs slept and were woken, missed_irq 0, timeouts 0, spurious 0. Saves at most 12 % CPU
  and costs 3-43 % throughput; the default 50 us window is the better setting.
- k7_keccak_profile.log: per-call Keccak split (KECCAK_PROFILE=1): 32 B 3.5 us inside keccak_hw
  (copy in 0.28, registers 0.66, wait 1.05, finish and copy out 1.47); 64 KB wait 51 us = about
  0.1 us per 136-byte block.
- No throttling: CPU fixed at 1.333 GHz (no cpufreq driver), AMS temperatures 27-30 C before and after.

No new dmesg lines during the session. SSH stayed up; the board did not reboot.

## Caveats

- test_failure_cases replaces the hardware with a test stand-in (hal_set_hw_backend_for_test); it does
  not exercise the accelerator.
- The benchmark checks output against OpenSSL once per cell, outside the timed loop, not every call.
- wolfCrypt rows were skipped: wolfSSL was not built.
- fclk0/fclk1 are recorded as "not provided" in the benchmark metadata (those options are for the
  PYNQ overlay log); the KR260 clocks come from scripts/fpga_swap.sh checkclk.
- The benchmark's in-harness OpenSSL baseline is outside its 5 % tolerance below 64 KB, so small-size
  "speedup vs baseline" figures use the slower in-harness number.
- The forced-timeout, disable and recovery path of the Keccak HAL was not exercised on hardware.
  The AES timeout path was not exercised either (AES jobs are finished before the wait starts).
- Under concurrent sessions the single accelerator serves only part of the calls (hardware share
  6-27 %); the rest go to software by design.
- The concurrent-test overlap is whole-HAL-call time (lock, copies, register set-up and engine), an
  upper bound on the time both engines computed together.
- A kria-dashboard web service (snap) ran in the background during all runs.

## Files

Step 1 to 4 of the load (K1, K2):
- step1_install.log: install of the combined app, sha256 check against the MANIFEST.
- step2_dmesg_before.txt: dmesg tail before the load.
- step2_load.log: fpga_swap.sh combined, checkclk, status, dmesg tail.
- step3_ids.log: UIO names, udmabuf sizes, ID registers (first attempt without devmem, then the reads).
- step4_ssh.log: SSH still up on eth0 after the load.

K3:
- k3_prereq.log: OpenSSL headers and libsodium build check.
- k3_build.log: build of the Keccak tests, hal_hw_test, hw_error_paths.
- k3_keccak_board_test.log: keccak_board_test -v, all stages.
- k3_keccak_nist_test.log: first NIST run (failed: wrong working directory).
- k3_keccak_nist_test_rerun.log: NIST run from hal_keccak/, passed.
- k3_hal_hw_test.log: AES-GCM AXI-Lite and DMA tests and throughput.
- k3_hw_error_paths.log: tamper and oversize error paths.

K4:
- k4_env.log, k4_nist.log, k4_aes_seed1.log, k4_dmesg_lines_before.txt: two-process check (NIST test
  plus hal_hw_test at the same time).
- k4c_build.log: build of hw_concurrent_test on the board.
- k4c_selfcheck.log: --self-check-fail run.
- k4c_solo_aes-only.log, k4c_solo_keccak-only.log: solo baselines, 20 s each.
- k4c_poll_seed1.log to k4c_poll_seed4.log: concurrent runs, polling (seed 4: 60 s).
- k4c_irq.log: concurrent run with AES_GCM_DMA_IRQ=1 KECCAK_IRQ=1, /proc/interrupts before and after.
- k4c_dmesg_lines_before.txt, k4c_end.log: dmesg count, end checks.

K5:
- k5_irq_quick.log and k5_irq_quick/: quick benchmark with interrupts (summary.csv, run.log with the
  dma_irq stats, metadata.json).
- k5_irq_gap.log: interrupt-count diagnostic per engine, size band and CPU.
- k5_end.log, k5_dmesg_lines_before.txt: end checks.
- k5_timeout_step12.log, k5_timeout_step3.log: forced-timeout attempts (single job, three jobs).
- k5_timeout_step4.log, k5_timeout_step4_jobs.txt, k5_timeout_step4_concurrent.log: normal jobs and a
  10 s concurrent health check afterwards.
- k5_timeout_step2_vectors.txt, k5_timeout_step3_vectors.txt, k5_timeout_step4_vectors.txt: message
  and digest per job, checked with Python hashlib.
- k5_timeout_end.log, k5_timeout_dmesg_before.txt: end checks.

K6:
- k6_precheck.log: library, trust and key files, state file, udmabuf, CPU aes flag.
- k6_build.log, k6_make_output.txt: gateway make -n and build output.
- k6_gateway.log: gateway run in combined mode with /stats.
- k6_tests_build.log: build of the four session tests (first attempt failed: build/ was root-owned).
- k6_multi_session_stress.txt, k6_test_failure_cases.txt, k6_test_multi_session_hw.txt,
  k6_hw_crypto_api_crosscheck.txt: test outputs.
- k6_end.log, k6_dmesg_lines_before.txt: end checks.

K7:
- k7_precheck.log: idle check, IDs, Keccak stages 0 and 1 (two self-matching pgrep lines replaced by
  a note).
- k7_env_before.log, k7_env_after.log: CPU clock, AMS temperatures, fan, board power, load.
- k7_bitcopy.log: copy of pq_combined_kr260.bit to the board, sha256.
- k7_full.log and k7_full/: full benchmark.
- k7_aes_grid_poll0.log and k7_aes_grid_poll0/: AES grid with PQ_IRQ_POLL_US=0.
- k7_keccak_profile.log: Keccak per-call profile at 32 B, 1 KB, 64 KB.
- k7_dmesg_lines_before.txt: dmesg count.

K8:
- k8_env.log: final checkclk, status, ID registers, kernel, firmware and bitstream sha256, code
  commit, folder size.

Each benchmark folder holds summary.csv (median/min/max per cell), raw.csv (every repeat),
skipped.csv, baseline_check.csv, metadata.json, run.log and the tool's own README.md.

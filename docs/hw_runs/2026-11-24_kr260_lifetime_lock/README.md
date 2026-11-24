# KR260 lifetime lock on the board, 2026-11-24 (step 1)

Commit 252177f (origin/staging), worktree ~/w/stg1124 on the board, PQ_BOARD=kr260_combined, combined bitstream
(state file `combined`, pl_clk0 99,999,999 Hz, pl_clk1 249,999,998 Hz; env.txt). Tools built by build.sh; commands in run.sh and run2.sh
(console output run2.log). The test tools use OpenSSL only as the correctness reference.

| Test | Result |
|---|---|
| `hal_hw_test 200` seeds 1, 2, 3 | pass (exit 0) |
| `keccak_board_test`, KECCAK_MIN_HW_BYTES=0 PQ_HW_QUEUE=0 | pass (exit 0) |
| `hw_concurrent_test` 10 s, forced hardware (PQ_HW_QUEUE=0 KECCAK_MIN_HW_BYTES=0), before and after the two-process runs | pass; lifetime_lock aes_owner=yes keccak_owner=yes; mp_fallbacks=0 |
| Two processes x3: A = hw_concurrent_test 45 s forced; B1 = hw_concurrent_test --aes-only (default routing) started 8 s later; B2 = keccak_board_test 3 s after B1 | see below |

Two-process runs (two_proc_{1,2,3}_*.txt):
- B1 (AES): `AES engine: lifetime lock ... held by another process ... uses SOFTWARE`; 4950 / 5053 / 5009 calls, all software, **0 mismatches,
  0 auth-check failures** (its exit code is 1 only because the test requires hardware). A's AES side: 0 HW failures, 0 mismatches.
- B2 (Keccak): the lock is refused (`keccak_owner=no`), but **stage 0 of keccak_board_test resets the Keccak DMA and core registers anyway**
  (keccak_hw_open() calls keccak_hw_dma_reset() before any lock is taken: hal_keccak/keccak_hw.c:767; the lock is only taken per job,
  lk_acquire, keccak_hw.c:105-108). Each time, A's Keccak job in flight timed out (`FPGA error -4 (S2MM wait ...)`), was redone in software,
  and A stayed correct: hw_fail 1 / 1 / 2, **0 mismatches**, mp_fallbacks 1 / 1 / 2. The same happened in first_attempt/ when the second
  process was hw_concurrent_test (hal_keccak_init -> hw_bringup -> keccak_hw_open). AES has no such effect.
- Consequence: the lifetime lock protects results but not the holder's in-flight Keccak job from a second process that opens the Keccak driver.
  Not fixed here (no HAL changes in this session).

first_attempt/: the same tests with default routing and a refused second process; hw_concurrent_test predates the size cut-offs (it requires every
call on the FPGA), so it reports FAIL with 0 mismatches; kept for the record.

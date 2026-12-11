# Decision log

One entry per decision: Decision / Why / Evidence / Where in code / Commit(s). Reasons marked "Source: author's notes" come from the author's thesis notes, not from the repo. "reason not recorded" would mean no reason is written down anywhere (none remain). Hashes were checked against
`git log` (message and files touched). Board logs are under docs/hw_runs/ (index: docs/hw_runs/README.md).

## 1. Size-based dispatch with a 17 B threshold
Decision: for BACKEND_HW, pt_len + aad_len below 17 goes to AXI-Lite, 17 and above goes to DMA (decrypt: ct_len - 16 + aad_len). Overridable
with AES_GCM_DMA_MIN_BYTES (0 = always DMA). The default was 32 B and was changed to 17 B after the sweep.
Why: measured sweep (AXI-Lite costs about 2 us per 16-byte block, DMA is flat). The old 32 was a rounded choice that cost up to 1.45 us on 17..31 B requests.
Evidence: board, stage 3b, median of 200 interleaved calls, docs/hw_runs/20261022_220638_hd_part2/part3_threshold_run1.txt (also run2, run3, extended): at 16 B AXI-Lite 5.23 us vs DMA 5.74 us;
17..32 B AXI-Lite 7.2 us; 33..48 B 9.15 us; DMA about 5.75 us flat. Crossover 17 B. Note: the crosscheck logs in that directory (crosscheck_default_seed*.txt) were taken
with the old default 32 (their header says threshold 32), before the change.
Where in code: hal/hal.c (HAL_DMA_MIN_BYTES_DEFAULT, want_dma, hal_aes_gcm_encrypt/decrypt). Tests: tests/test_hal_dispatch.c (16 B -> AXI-Lite, 17 B -> DMA boundary checks).
Commits: ccfcad7 (dispatch by size, F9), 5b35437 (test_hal_dispatch), 1004284 (default 32 B from the stage-3b fit), 03bcf50 (32 -> 17 B).

## 2. In-process pthread trylock with software fallback
Decision: one mutex (pthread_mutex_trylock) covers both hardware paths; a call that finds it held is served by the SW backend instead of blocking.
Why: the accelerator has one register file and one DMA buffer (AXI-Lite and DMA drive the same registers, so one lock is needed, not two).
Evidence: tests/test_hal_fallback.c (busy accelerator gives correct SW output, lock released after UNSUPPORTED). No board number.
Where in code: hal/hal.c (g_hw_lock, hal_hw_lock_try, the busy branches of hal_aes_gcm_encrypt/decrypt).
Commits: a1935ae (mutex + fallback), 446117a (test_hal_fallback).
Limit: this only excludes threads of one process; see entry 12.

## 3. F5 option 4: latch hardware as failed after CRYPTO_ERR_BACKEND
Decision: after CRYPTO_ERR_BACKEND from either hardware path, hal.c marks the hardware failed for the rest of the process, logs once, and serves that call and all later ones with SW.
Why (from docs/hal_audit.md, "F5 recovery options"): option 4 is "small, HAL-only"; it needs no accelerator interaction and "trades throughput for safety". The audit recommended
4 now, 2 (retry after a recovery INIT) only after reading the RTL for what INIT does mid-operation, and 3 (soft-reset bit in the RTL, a stage-4 change) if a wedged core does not recover.
The failed call leaves seq_num untouched and its output wiped, so the SW retry is safe.
Evidence: tests/test_hal_backend_sim.c. The audit notes the core has no reset or abort bit in CTRL and that "INIT clears ERR" is assumed, not verified in RTL.
Where in code: hal/hal.c (g_hw_failed, hw_mark_failed); clean error path in hal/aes_gcm_hw.c.
Commits: c1e73b7 (option 4), 6dd4896 (clean AXI-Lite error path, wipe partial output).
Open: a real reset sequence is still open (options 2 and 3 are not implemented).

## 4. Length cap AEAD_MAX_PLAINTEXT_BYTES = (2^32 - 2) * 16
Decision: aead_encrypt/aead_decrypt return CRYPTO_ERR_INVALID above this length (ciphertext cap is this + 16).
Why: the GCM limit from the 32-bit block counter. The commit message adds that the check runs before libsodium can abort.
Evidence: tests/test_aead_len_cap.c (host).
Where in code: Crypto/include/crypto_api.h (AEAD_MAX_PLAINTEXT_BYTES); Crypto/src/crypto_api.c (aead_encrypt, aead_decrypt).
Commits: 2de1534.

## 5. seq_num exhaustion: encrypt refuses UINT64_MAX
Decision: encrypt returns CRYPTO_ERR_INVALID when seq_num_enc == UINT64_MAX instead of wrapping. The decrypt side (seq_num_dec) was not changed.
Why: the nonce is derived from seq_num, so wrapping would reuse an IV under the same key (audit F4).
Evidence: tests/test_seq_exhaustion.c (host). The audit rates it Low and unreachable in practice (2^64 packets).
Where in code: the encrypt function of all three backends: hal/aes_gcm_sw.c, hal/aes_gcm_hw.c, hal/aes_gcm_dma.c (not in crypto_api.c).
Commits: 49e2882 (F4), 8fbeb3a (test_aead known-answer IV check moved to UINT64_MAX-1), 250fc04 (audit marked fixed).

## 6. Frozen interfaces
Decision: the GCM IV is iv[0..3] = iv_seed[0..3] and iv[4..11] = iv_seed[4..11] XOR seq_num (little-endian). Register offsets are frozen: BLKCFG 0x68, AAD_LEN 0x6C, MSG_LEN 0x70
(plus the rest of the map in hal/aes_gcm_regs.h). session_ctx_t and the return codes are frozen as well.
Why: Team B/C and the RTL depend on them. A change needs all three sides.
Evidence: HW and SW ciphertext byte-identical in hw_crypto_api_crosscheck (entry 11).
Where in code: hal/aes_gcm_sw.c (build_iv), hal/aes_gcm_hw.c (AES_REG_BLKCFG), hal/aes_gcm_dma.c (AES_REG_AAD_LEN, AES_REG_MSG_LEN), hal/aes_gcm_regs.h.
Commits: no single commit (this is a constraint on all of them).

## 7. Per-path statistics (hal_get_stats, hal_reset_stats)
Decision: per-process atomic counters of which path served each call (AXI-Lite, DMA, SW fallback, BACKEND_SW, busy fallbacks; later xproc_busy_fallbacks).
Why: so tests and benchmarks can prove which path actually served a call instead of assuming it.
Evidence: tests/test_hal_dispatch.c; board crosscheck logs show per-path counts with 0 SW fallbacks (docs/hw_runs/20261022_220638_hd_part2/crosscheck_*.txt).
Where in code: hal/hal.c (g_stat, STAT, hal_get_stats, hal_reset_stats), hal/hal.h (hal_stats_t).
Commits: 070a795 (added); 0b70930 (hw_crypto_api_crosscheck uses it).

## 8. Map /dev/mem once instead of per call
Decision: the AXI-Lite backend maps the register page lazily once and keeps it for the process lifetime; the DMA backend sets up its windows, buffer map, sysfs values and udmabuf fd once.
Why: before the change every call paid for mapping /dev/mem, which dominated the fixed cost of small packets. Source: author's notes (the commit messages and audit do not state it).
Evidence: AXI-Lite fixed cost fell from 48.5 us to 4.6 us (16 B: 51.2 -> 7.3 us); slope unchanged (about 167 ns/B). docs/hw_runs/20261022_164814/fit_axi_lite_cached_vs_percall.txt
(per-call run 20261022_155550, cached run 20261022_164814); strace of one call in docs/hw_runs/20261022_164644/.
Where in code: hal/aes_gcm_hw.c (cached g_regs), hal/aes_gcm_dma.c (cached g_dev, g_buf_fd). Concurrency of the init: docs/hal_audit.md, "Concurrency of the cached mappings (A2)".
Commits: f2aacee (AXI-Lite), 707abb3 (DMA).

## 9. u-dma-buf sync_mode must be 2 (write-combine); the HAL checks it
Decision: the DMA backend refuses to initialise unless /sys/class/u-dma-buf/udmabuf0/sync_mode is 2; hal.c then logs once and uses AXI-Lite for all sizes.
Why: other modes caused SIGBUS (audit F2). Mode 1 maps the buffer as uncached Device memory on arm64, where glibc memset/memcpy fault.
Evidence: gdb of the crash (__memset_zva64, dc zva, address inside the udmabuf mapping): docs/hw_runs/20261022_171333/gdb_sigbus.txt; first crash in 20261022_165141/ABORT_report.txt;
refusal check with mode 1 and pass with mode 2 (808/808): docs/hw_runs/20261022_171333/d4a_sync_mode_check.txt.
Where in code: hal/aes_gcm_dma.c (sync_mode check in the init path); hal/hal.c (want_dma fallback).
Commits: f4152f1 (check), 73f242c (board verification), 3485a1e (board_reload.md and the insmod line in the plan).
Operational: the u-dma-buf is volatile. After every reboot redo the insmod and `echo 2 > .../sync_mode`; see docs/hardware/board_reload.md.
Limit: the code still uses memset/memcpy on that mapping; a volatile aligned copy helper would remove the dependence on the mode and is not done.

## 10. Clear plaintext from the DMA buffer after a failed decrypt
Decision: if a DMA decrypt fails part-way (timeout, DMA or core error), wipe everything the operation used in the buffer.
Why: before this, the buffer was wiped only after a completed transfer, so the output area could keep unauthenticated plaintext until the next operation.
Evidence: none measured (code change; the hw_error_paths tool checks tamper and error cases on the board: docs/hw_runs/20261022_200631_stage3b/5f_hw_error_paths.txt).
Where in code: hal/aes_gcm_dma.c, hal_aes_gcm_dma_decrypt (error branch before dev_close).
Commits: 2b6df50.

## 11. Encrypt and decrypt both run on the accelerator
Decision: BACKEND_HW decrypt is executed by the accelerator, not only encrypt; aead_encrypt/aead_decrypt go through the HAL.
Why: the thesis claims the accelerator serves both directions of gateway traffic, so decrypt had to run on it too. It also had to be shown that decrypt really ran on hardware and did not silently fall back to software; the per-path stats counters (entry 7) and the four hw/sw combinations in Part 2 prove that. Source: author's notes.
Evidence: Part 2, hw_crypto_api_crosscheck, 3654 checks per run, four combinations per case (HW enc/HW dec, HW enc/SW dec, SW enc/HW dec, SW enc/SW dec), HW ciphertext byte-identical to SW,
and per-path counts proving the path: docs/hw_runs/20261022_220638_hd_part2/crosscheck_alwayslite_seed1.txt (AXI-Lite enc 147 dec 728, 0 SW fallback), crosscheck_alwaysdma_seed1.txt
(DMA enc 147 dec 728, 0 SW fallback), crosscheck_default_seed1.txt (mixed paths, 0 SW fallback); seed 2 likewise.
Where in code: Crypto/src/crypto_api.c (aead_encrypt, aead_decrypt) -> hal/hal.c (hal_aes_gcm_encrypt/decrypt) -> hal_aes_gcm_hw_decrypt / hal_aes_gcm_dma_decrypt.
Commits: 3ab4303 (route crypto_api through the HAL), 0b70930 (the crosscheck test). The decrypt RTL fix is recorded in docs/aes_gcm_session_changes.md (item 6).

## 12. Cross-process lock (branch feat/hal-lock, merged into feat/hal-dispatch)
Decision: flock(LOCK_EX|LOCK_NB) on /run/aes_gcm_hw.lock (override AES_GCM_LOCKFILE, mode 0600), taken after the in-process mutex and held for the whole hardware call (key and nonce writes,
data, DMA buffer, copy-out, buffer clear), released in reverse order on every path. If another process holds it, or the lock file cannot be opened, the call is served by SW and counted in
xproc_busy_fallbacks. A pthread_atfork child handler closes and resets the descriptor. Tools that map the registers themselves take the same lock through hal/hal_flock.h.
Why: two processes could interleave key writes on the one register file and produce silently wrong ciphertext. Board measurement (Part 5c of the previous directive; recorded in docs/hal_audit.md,
"Multi-process use"): 15 simultaneous trials of two crosscheck instances: 8 passed, 13 hit CRYPTO_ERR_BACKEND, 8 silently produced wrong HW ciphertext, 1 got AUTH on a valid pair, and the core stayed wedged until the bitstream was reloaded. The Part 5c log itself is not in the repo.
Evidence: tests/test_hal_xproc.c: 0 interleavings with the lock, 3578 without (test_hal_xproc_nolock, registered WILL_FAIL on purpose); about 0.22 us per lock+unlock pair on the PC
(bench/bench_hal_lock.c). Board rerun not done: no board number yet (stage-2 bring-up plan section 9; the plan was later removed as outdated).
Where in code: hal/hal.c (hal_hw_lock_try, hal_hw_unlock, xproc_lock, atfork_child), hal/hal.h, hal/hal_flock.h (take_hw_lock for test_standalone, diag_nonzero, hw_error_paths, hal_hw_test, bench_dma_phases),
tests/hw_crypto_api_crosscheck.c (--contention mode).
Known limits: a kill -9 mid-operation can still leave the core wedged (needs a reset sequence, audit F5); non-root processes without a writable lock path run BACKEND_HW on software;
bench_hw_backends calls the backends directly and takes no lock; the test hooks switch the flock off.
Commits: cdb22c4 (lock in hal.c), dbcf8ff (test_hal_xproc), 61f79d7 (crosscheck --contention), 31292d0 (test_standalone/diag_nonzero, bench_hal_lock), 8061382 (docs),
0e5a13d (hal_flock.h and three more tools), c02067e (hal_audit tool list).

## 13. NOT ADOPTED YET: cached DMA buffer with explicit cache sync (Part 4)
Decision: an optional cached-buffer mode exists, default OFF (AES_GCM_DMA_CACHED=1), with sync_for_device/sync_for_cpu cache maintenance. It is not adopted.
Why considered: copy-out through write-combine memory is 82 percent of the 64 KiB time (5.19 of 6.32 ns/B). The projected gain (about 1.5 ns/B) rests on an assumed 0.4 ns/B cached copy-out and is unproven.
Evidence: docs/hw_runs/20261022_200631_stage3b/6_bench_dma_phases_run1.txt (copy out 340 us, 82 percent at 64 KiB) and 6_bench_hw_backends_run1.txt (DMA slope 6.32 ns/B).
Adoption rule (stage-2 bring-up plan section 8, since removed): the soak passes completely, 64 KiB DMA latency improves by more than 25 percent, and no size above the threshold is more than 10 percent slower.
Status: the Part 4 logs exist only on the board and are not committed; the mode has not been validated.
Where in code: hal/aes_gcm_dma.c (cached mode). Commits: 9828b11 (cached mode), c6a9868 (board test plan).

## 14. PARKED, NOT BUILT: interrupts (stage 4)
Decision: completion is detected by polling today. Interrupts are not implemented.
Why: polling already works and passes every test. Interrupts are an optimisation (stage 4), and the author chose to prioritise the TPM work first, the board being the priority. Source: author's notes. (docs/BOARD_BRINGUP.md and docs/aes_gcm_session_changes.md separately note that the DMA interrupts are left unconnected and the HAL polls.)
Evidence: the wait for completion is 89-92 percent of the DMA encrypt (docs/hw_runs/20261022_173843/dma_phases.txt); no interrupt measurement exists.
Where in code: polling loops in hal/aes_gcm_hw.c (wait_status) and hal/aes_gcm_dma.c (dma_wait). Commits: none.

## 15. RTL is not in this repo yet
Decision: the RTL will be added after the simulation checks finish, tagged to bitstream hash 8af29de4 (stage 3b, sha256 prefix of gcm_stage3b_pipe.bit). Not done yet.
Why: the author decided to add it only after the simulation checks finish, so the repo does not capture RTL that is still being verified. Source: author's notes.
Hazard: the stage 3a and 3b Vivado projects still point at the GCM_SIMULATION define, so nobody should rebuild from them. Source: author's notes.
Evidence: docs/hw_runs/MANIFEST.txt (full sha256 8af29de4f4d173af305d2ff579394f78ee00e20be7381c603bf46464fa17e332; the .bit/.bin files are not in git).
Where in code: not applicable. Until the RTL is added, its provenance is only these SHA256 sums.
Commits: none.

## Open items
- Part 4 (cached DMA buffer) logs to commit; the adoption decision (entry 13) waits on them.
- Board rerun of the cross-process lock tests (stage-2 bring-up plan section 9), including the board overhead number.
- Accelerator reset sequence (audit F5, options 2 and 3); a kill -9 mid-operation can still wedge the core.
- RTL into git, tagged to bitstream hash 8af29de4.
- A single PR for feat/hal-rewire is still to open.

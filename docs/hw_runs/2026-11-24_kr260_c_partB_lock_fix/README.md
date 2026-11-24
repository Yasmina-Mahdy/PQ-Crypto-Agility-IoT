# KR260 board check of the Keccak lock fix (PR #25), 2026-11-24 add-on session (Part B)

staging 284243e (contains #25), PQ_BOARD=kr260_combined, combined bitstream after the reboot test (env.txt: state combined, 99,999,999 /
249,999,998 Hz). Same tests and script as the morning (2026-11-24_kr260_lifetime_lock run2.sh; only the output folder changed). Test tools
built by 2026-11-24_kr260_lifetime_lock/build.sh.

| Test | Result |
|---|---|
| hal_hw_test 200, seeds 1-3 | 808/808 pass AXI-Lite and DMA, each seed |
| keccak_board_test (KECCAK_MIN_HW_BYTES=0 PQ_HW_QUEUE=0) | all stages pass |
| hw_concurrent_test 10 s forced, before and after the two-process runs | PASS (concurrent_10s_forced.txt, after_holders_forced.txt) |
| two processes x3: holder A (45 s forced) | **hw_fail 0, mp_fallbacks 0, 0 mismatches, RESULT PASS in 3/3** (morning, old driver: hw_fail 1/1/2, mp_fallbacks 1/1/2) |
| second process B_aes (default routing) | 4945 / 5053 / 5009 calls all software (lock held elsewhere), 0 mismatches |
| second process B_keccak (keccak_board_test) | refused: lock held elsewhere; stage 0 now FAILS at the scratch-register read-back (00000000) because its register writes are no longer done without the lock -- the intended behaviour; it no longer resets the holder's DMA |

The B_aes / B_keccak exit codes are 1 because those tests require the hardware; their results are the point. run2.log lacks the run-3 B_keccak
and A lines because the SSH session that ran the script hung at 10:49 (board stayed up); the run-3 output files are complete, and the final
"after the holders" check was run separately right after.

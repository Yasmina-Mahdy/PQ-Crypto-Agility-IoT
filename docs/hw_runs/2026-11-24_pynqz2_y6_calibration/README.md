# Y6 calibration, 2026-11-24
Input: docs/hw_runs/2026-11-24_pynqz2_y5_benchmark/main/summary.csv (tier baseline, sessions 1, fast copy, queue off during the measurement). `calibrate_output.txt` = the tool's table.
Result: AES cut-off 208 B, Keccak 0 B (hardware faster at every measured size); models and caveats in PYNQZ2_TUNING_20261124.md (also committed to staging).
Branch tune/pynqz2-20261124: commit 6886603 (preset + doc) and 28ca1b2 (test_calibrate_thresholds starts from the uncalibrated state for pynqz2 too: it failed 1/70 the first time, fixed). tools/run_all_checks.sh 70/70 on the final branch.
PR #34 merged into staging with a normal merge commit **fe2aecfebf0fd542dc1e2a6618b0bcc2fef8df4b**.
Board: `board_tune_commit/` = built from 6886603 (hal_hw_test 20 1 = 88/88 both paths, Keccak forced test all stages pass; the "FAILED 2" in the log is only the gateway's expected exit 2 without a manifest);
`board_merged_staging/` = rebuilt from the merged fe2aecf (same tests pass, start-up line verified=yes). Choice: the calibrated preset turns the HAL hardware queue ON by default for pynqz2 (as on the KR260); PQ_HW_QUEUE=0 restores the legacy path; all measurements of this step were taken with the queue off.

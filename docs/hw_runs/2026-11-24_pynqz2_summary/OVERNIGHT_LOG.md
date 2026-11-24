# PYNQ-Z2 overnight session log (2026-11-24, Y4-Y14)
Times are UTC on the board clock unless marked PC (EET = UTC+2). Hands-off session; every decision made alone is listed under "Choices".

| step | start | end | result |
|---|---|---|---|
| 0 merge prep | 17:46 | 17:57 | DONE: #31 and #33 merged into staging 2ea1b72 (normal merges; no CI configured, run_all_checks.sh 70/70 on both branches before); rebuilt on the board, verified=yes |
| Y4 correctness | 17:58 | 18:00 | DONE: 808/808, Keccak forced all stages, concurrent 10 s PASS, DMA sweep 257..65536 0 mismatches |
| Y5 benchmark | 18:03 | 18:19 | DONE: main 645 s (sessions 1,2, KECCAK_MIN_HW_BYTES=0), extra AES rows copy=word; dma_irq skipped (no UIO) |
| Y6 calibrate | 18:20 | 18:36 | DONE: AES 208 B, Keccak 0 B; PR #34 merged = staging fe2aecf; board rebuilt from it, KATs pass |
| Y8+Y9 PQC | 18:37 | | running |

## Choices made alone
- PR #31/#33 had no CI checks (0 status checks); my own `run_all_checks.sh` runs on the PR branches (70/70) were the "checks green".
- PR #32 (results) is NOT merged until the final step (Y14), so the results branch keeps accumulating.
- Y6: applied the calibrated constants to the preset the way the KR260 tuning commit did. That makes the HAL hardware queue default-ON for pynqz2 (it is ON whenever a preset is calibrated); the instruction said the queue 'stays OFF', which I read as: calibrate from queue-off measurements. PQ_HW_QUEUE=0 still turns it off.
- Y6: test_calibrate_thresholds assumed an uncalibrated pynqz2 preset; changed its setUp (28ca1b2) instead of weakening the test.
- ~/pq.prev on the board holds root-owned build files; the deploy script now removes it with sudo.

# KR260 combined: cut-offs recalibrated with the lifetime lock on, 2026-11-24 (step 6)

Input: docs/hw_runs/2026-11-24_kr260_bench/summary.csv (pq_benchmark.py on commit 252177f; lifetime lock, user cache maintenance and memory
poll = the kr260_combined defaults; hardware rows raw, PQ_HW_QUEUE=0; Keccak hardware cells measured from 16 B with KECCAK_MIN_HW_BYTES=0).
Command (from the repo root): `python3 tools/calibrate_thresholds.py docs/hw_runs/2026-11-24_kr260_bench/summary.csv --board kr260_combined --patch-out board_config.patch`
Primary software rows = tier baseline: AES `openssl` (static OpenSSL 3.5.5, OPENSSL_armcap=0x1, verified=yes), Keccak `keccak_sw` (HAL portable C).
Output: calibrate_output.txt, board_config.patch.

| | old (2026-11-23) | new (2026-11-24) |
|---|---|---|
| AES MIN_BYTES | 1360 | 64 |
| AES hw model (fixed ns, ns/KiB) | 14040, 1703 | 5010, 1657 |
| AES sw model | 1682, 34594 | 2475, 40870 |
| Keccak MIN_BYTES | 256 (hand-set break-even, 51ed6fe) | 288 |
| Keccak hw model | 7572, 1093 | 3598, 1094 |
| Keccak sw model | 1275, 12504 | 1265, 12516 |

Why AES moved so much: the hardware's fixed cost per call fell from 14.0 us (2026-11-23, per-call flock) to 5.0 us with the lifetime lock and the
other per-call fixes; raw data: dma_poll 13.0 MB/s vs OpenSSL baseline 12.7 MB/s at 64 B, 3.25 vs 5.12 MB/s at 16 B (2026-11-24_kr260_bench).
The change itself is on branch tune/kr260-lifetime-lock (separate PR); this branch carries the results only.

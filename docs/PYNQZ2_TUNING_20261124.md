# PYNQ-Z2 cut-offs, 2026-11-24

Source run: docs/hw_runs/2026-11-24_pynqz2_y5_benchmark/main (results/pynqz2-20261124): tools/pq_benchmark.py --board pynqz2, sessions 1,2, 5 repeats x 0.3 s,
staging 2ea1b72 built on the PYNQ-Z2, combined bitstream sha256 058509b7244d63260b849b11ea34648dcf07b1fd88c1587a81c21addc8d9f9ef, FCLK0 100 MHz / FCLK1 58.823529 MHz,
AES DMA copy = fast memcpy (the pynqz2 default since PR #33), Keccak forced to hardware for the Keccak rows (KECCAK_MIN_HW_BYTES=0), hardware queue off during the measurement (PQ_HW_QUEUE=0 as the benchmark forces).
Derived with `python3 tools/calibrate_thresholds.py summary.csv --apply` (tier baseline): single-session rows only, PRIMARY software row = tier "baseline" (AES: openssl = OpenSSL 3.5.5 static, NEON on, no AES/PMULL on the A9;
Keccak: keccak_sw), hardware = best of the hardware backends at each size (AES: axi_lite, dma_poll; Keccak: keccak_hw).

| engine | cut-off (MIN_BYTES) | hardware model (fixed + per KiB) | software model | fit error hw / sw |
|---|---|---|---|---|
| AES-GCM | **208 B** (below: software) | 24.1 us + 7.3 us/KiB | 7.5 us + 95.9 us/KiB | 7 % / 5 % |
| Keccak | **0 B** (hardware at every size; the preset's keccak_min_hw_bytes stays 0) | 15.3 us + 15.9 us/KiB | 13.0 us + 129.1 us/KiB | 8 % / 23 % |
MAX_WAIT_US 2000 for both (tool default). The Keccak software model fits worst (23 %); the raw medians agree with the 0 B result: at 16 B the hardware reads 1.03 vs 0.84 (software) and at 64 B 3.99 vs 3.33 in the benchmark's unit.
Not measured on this board: the interrupt path (no UIO nodes), the cached AES DMA mode and the word-wise copy as the primary hardware row (cut-offs are for the fast copy default).
Effect: the preset is now "calibrated", so the HAL hardware queue (hal/hw_queue.h) is ON by default for both engines on pynqz2, as on the KR260 after its tuning; PQ_HW_QUEUE=0 restores the old behaviour (all calibration data was taken that way). KECCAK_MIN_HW_BYTES=N still overrides the Keccak cut-off.

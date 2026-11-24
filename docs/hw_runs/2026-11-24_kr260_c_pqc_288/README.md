# KR260 ML-KEM-768 / ML-DSA-65 with DEFAULT routing on the new 288 B Keccak cut-off, 2026-11-24 add-on (Part C1)

staging 284243e (PQ_KECCAK_MIN_HW_BYTES_KR260_COMBINED = PQ_HWQ_KR260_COMBINED_KECCAK_MIN_BYTES = 288, lifetime lock and memory poll on;
env.txt). Same driver and method as 2026-11-24_kr260_pqc (perf_pq.c and build.sh there; latency.sh / perf.sh here are those scripts with only
the hw_default row kept): baseline liboqs (~/pq-deps/aarch64/liboqs) + Keccak HAL callbacks, PQ_BOARD=kr260_combined, pinned to core 2;
latency 5 runs x 3000 (ML-KEM) / 1000 (ML-DSA) iterations after 20 warm-up, results checked before and after; perf record -e cycles -F 4000.
Files: latency.csv / latency_summary.csv (median of run medians, within-run p10/p90, between-run min..max, FPGA/SW Keccak calls per op),
perf/*.report.txt, keccak_share.csv (classify.py). run_c1.sh ran them (as root; classify.py was then re-run as the user: under root `~`
pointed to /root and its first call failed).
The morning's software rows and forced-hardware rows (2026-11-24_kr260_pqc) are kept as they are; only default routing was redone.
Result: the FPGA/SW calls per operation are IDENTICAL to the 256 B rows (no SHA-3 input of ML-KEM-768 / ML-DSA-65 lies between 256 and
288 B: the ones on the FPGA are the 1184 / 1952 / 2304 / 2784 B public-key and ciphertext hashes), and the latencies are within run-to-run noise.

#!/usr/bin/env bash
# C1: default-routing rows only (KECCAK cut-off 288 B on staging 284243e), same method as 2026-11-24_kr260_pqc. Root, repo root.
cd "$(dirname "$0")/../../.." || exit 2
R=docs/hw_runs/2026-11-24_kr260_c_pqc_288
{ git rev-parse --short HEAD; cat /run/pq_fpga_personality; cat /sys/kernel/debug/clk/pl0_ref/clk_rate /sys/kernel/debug/clk/pl1_ref/clk_rate; grep -n "PQ_KECCAK_MIN_HW_BYTES_KR260_COMBINED \|COMBINED_KECCAK_MIN_BYTES" hal/board_config.h; } > $R/env.txt
$R/latency.sh > $R/latency_console.txt 2>&1; echo "latency rc=$?"
$R/perf.sh > $R/perf_console.txt 2>&1; echo "perf rc=$?"
python3 $R/summarize_latency.py > /dev/null; python3 $R/classify.py > /dev/null; echo DONE

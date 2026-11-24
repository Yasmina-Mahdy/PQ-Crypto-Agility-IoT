#!/usr/bin/env bash
# Step 1 of the 2026-11-24 KR260 session: lifetime lock on the board. Run as root from the repo root after build.sh.
# Every test: PQ_BOARD=kr260_combined, combined bitstream loaded (state file "combined"), nothing else using crypto.
set -u
O=build/ll1124; R=docs/hw_runs/2026-11-24_kr260_lifetime_lock
E="env PQ_BOARD=kr260_combined"
{ date -u; git rev-parse --short HEAD; cat /run/pq_fpga_personality; cat /sys/kernel/debug/clk/pl0_ref/clk_rate /sys/kernel/debug/clk/pl1_ref/clk_rate; } > $R/env.txt
for s in 1 2 3; do $E $O/hal_hw_test 200 $s > $R/hal_hw_test_200_seed$s.txt 2>&1; echo "hal_hw_test 200 seed $s rc=$?"; done
$E KECCAK_MIN_HW_BYTES=0 PQ_HW_QUEUE=0 $O/keccak_board_test > $R/keccak_board_test.txt 2>&1; echo "keccak_board_test rc=$?"
$E $O/hw_concurrent_test --seconds 10 --seed 1124 > $R/hw_concurrent_test_10s.txt 2>&1; echo "hw_concurrent_test 10s rc=$?"
# Two processes: A holds both engines for 60 s; B starts 10 s later, runs 20 s and must be served in SOFTWARE with correct results.
$E $O/hw_concurrent_test --seconds 60 --seed 2001 > $R/two_proc_A.txt 2>&1 & A=$!
sleep 10
$E $O/hw_concurrent_test --seconds 20 --seed 2002 > $R/two_proc_B.txt 2>&1; echo "two-process B rc=$? (B is expected to report software: the lifetime lock is held by A)"
wait $A; echo "two-process A rc=$?"
# B again after A exited: it must get the hardware back
$E $O/hw_concurrent_test --seconds 10 --seed 2003 > $R/two_proc_C_after_A.txt 2>&1; echo "after A exited, C rc=$?"
cat /run/pq_fpga_personality

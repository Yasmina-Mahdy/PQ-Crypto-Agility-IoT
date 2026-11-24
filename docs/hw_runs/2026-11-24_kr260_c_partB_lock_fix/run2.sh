#!/usr/bin/env bash
# Step 1, second attempt (first_attempt/: the test predates the size cut-offs, so default routing fails its "all on the FPGA" rule,
# and a refused second process tests nothing). Here: the hardware holder runs FORCED to hardware (PQ_HW_QUEUE=0 KECCAK_MIN_HW_BYTES=0);
# the second process is hw_concurrent_test --aes-only (AES through the HAL, every result checked) and keccak_board_test (Keccak HAL start-up
# while the lock is held). Repeated 3 times to see whether the holder is disturbed when another process starts.
set -u
O=build/ll1124; R=docs/hw_runs/2026-11-24_kr260_c_partB_lock_fix
F="env PQ_BOARD=kr260_combined PQ_HW_QUEUE=0 KECCAK_MIN_HW_BYTES=0"
D="env PQ_BOARD=kr260_combined"
$F $O/hw_concurrent_test_bl --seconds 10 --seed 1124 > $R/concurrent_10s_forced.txt 2>&1; echo "hw_concurrent_test 10 s forced rc=$?"
for k in 1 2 3; do
  $F $O/hw_concurrent_test_bl --seconds 45 --seed 30$k > $R/two_proc_${k}_A.txt 2>&1 & A=$!
  sleep 8;  echo "[$k] B_aes start $(date -u +%T.%N)"
  $D $O/hw_concurrent_test_bl --aes-only --seconds 10 --seed 31$k > $R/two_proc_${k}_B_aes.txt 2>&1; echo "[$k] B_aes rc=$? end $(date -u +%T.%N)"
  sleep 3;  echo "[$k] B_keccak start $(date -u +%T.%N)"
  $D KECCAK_MIN_HW_BYTES=0 $O/keccak_board_test > $R/two_proc_${k}_B_keccak.txt 2>&1; echo "[$k] B_keccak rc=$? end $(date -u +%T.%N)"
  wait $A; echo "[$k] A rc=$? end $(date -u +%T.%N)"
done
$F $O/hw_concurrent_test_bl --seconds 10 --seed 1125 > $R/after_holders_forced.txt 2>&1; echo "after the holders, forced rc=$?"
cat /run/pq_fpga_personality

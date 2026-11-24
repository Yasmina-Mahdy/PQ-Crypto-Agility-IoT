#!/bin/bash
# Follow-up item 1: known-answer repeats with nothing else running; every output saved. Hardware commands: sudo env PQ_BOARD=pynqz2 ...
. ~/lib.sh; O=$HOME/results/f1; rm -rf $O; mkdir -p $O; cd $R; envinfo > $O/env.txt
snap() { echo "== $1 $(date -u +%T)"; ps -eo pid,etime,pcpu,comm,args | grep -E 'gateway|server_srv|device|l2_|hal_hw|keccak_board|perf_pq|l2stats|make|aes_y10|pqbench' | grep -v grep; echo "-- lock holders (fuser):"; sudo fuser -v /run/aes_gcm_hw.lock /run/keccak_hw.lock 2>&1; echo "-- fpga0=$(cat /sys/class/fpga_manager/fpga0/state) state_file=$(cat /run/pq_fpga_personality)"; }
snap before > $O/snapshot_before.txt
rc=0
for i in 1 2 3 4 5; do
  echo "# cmd: sudo env PQ_BOARD=pynqz2 PQ_HW_QUEUE=0 timeout 150 build_y3/hal_hw_test 20 1" > $O/hal_hw_test_20_1_run$i.log
  hw env PQ_HW_QUEUE=0 timeout 150 $B/hal_hw_test 20 1 >> $O/hal_hw_test_20_1_run$i.log 2>&1; echo "exit=$?" >> $O/hal_hw_test_20_1_run$i.log
done
for i in 1 2 3 4 5; do
  echo "# cmd: sudo env PQ_BOARD=pynqz2 KECCAK_MIN_HW_BYTES=0 PQ_HW_QUEUE=0 timeout 900 build_y3/keccak_board_test -v" > $O/keccak_forced_run$i.log
  hw env KECCAK_MIN_HW_BYTES=0 PQ_HW_QUEUE=0 timeout 900 $B/keccak_board_test -v >> $O/keccak_forced_run$i.log 2>&1; echo "exit=$?" >> $O/keccak_forced_run$i.log
done
echo "# cmd: sudo env PQ_BOARD=pynqz2 PQ_HW_QUEUE=0 timeout 900 build_y3/hal_hw_test 200 1" > $O/hal_hw_test_200_1.log
hw env PQ_HW_QUEUE=0 timeout 900 $B/hal_hw_test 200 1 >> $O/hal_hw_test_200_1.log 2>&1; echo "exit=$?" >> $O/hal_hw_test_200_1.log
snap after > $O/snapshot_after.txt
grep -H -E "RESULT|ALL REQ|exit=" $O/*.log | sed "s#$O/##" | cut -c1-110 > $O/summary.txt

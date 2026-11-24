#!/bin/bash
# Y8+Y9: ML-KEM-768 / ML-DSA-65 in four routings, latency with spread, FPGA vs SW Keccak calls per op, Keccak share by direct timing, percall breakdown.
. ~/lib.sh; O=$HOME/results/y89; rm -rf $O; mkdir -p $O; cd $R; envinfo > $O/env.txt; (pre) 2>&1 | tee $O/precheck.txt
export R_Y=$HOME/y8y9; R=$R_Y bash $R_Y/build.sh 2>&1 | tail -3 | tee $O/build.txt
CORE=1; rc=0
OPS="kem_keygen kem_encaps kem_decaps sig_keygen sig_sign sig_verify"
nfor() { case $1 in kem_*) echo 3000;; sig_keygen) echo 1000;; sig_sign) echo 500;; sig_verify) echo 1000;; esac; }
CONFIGS=(
 "sw_liboqs_native|perf_pq_baseline|native|"
 "sw_hal_keccak_sw|perf_pq_baseline|hal|KECCAK_BACKEND=sw"
 "hw_calibrated_default|perf_pq_baseline|hal|"
 "hw_forced|perf_pq_baseline|hal|KECCAK_MIN_HW_BYTES=0 PQ_HW_QUEUE=0"
)
echo "config,build,run,line" > $O/latency.csv
for c in "${CONFIGS[@]}"; do IFS='|' read -r name bin routing envs <<< "$c"
  for op in $OPS; do N=$(nfor $op)
    for run in 1 2 3 4 5; do
      line=$(sudo env PQ_BOARD=pynqz2 $envs taskset -c $CORE $B/$bin $op $N $routing 2>>$O/latency_stderr.log); r=$?
      echo "$name,baseline,$run,$line" >> $O/latency.csv
      [ $r -eq 0 ] || { echo "FAILED rc=$r $name $op run $run: $line" | tee -a $O/FAILED.txt; rc=1; }
    done
  done; echo "done $name $(date -u +%T)"
done
python3 $R_Y/summarize_latency.py $O/latency.csv > $O/latency_summary.csv 2> $O/summarize.err || echo "summarize failed (see summarize.err)"
echo "config,build,run,line" > $O/timed_share.csv
for c in "${CONFIGS[@]:1}"; do IFS='|' read -r name bin routing envs <<< "$c"
  for op in $OPS; do N=$(( $(nfor $op) / 3 ))
    for run in 1 2; do
      line=$(sudo env PQ_BOARD=pynqz2 $envs taskset -c $CORE $B/perf_pq_timed $op $N $routing 2>>$O/timed_stderr.log); r=$?
      echo "$name,timed,$run,$line" >> $O/timed_share.csv
      [ $r -eq 0 ] || { echo "FAILED timed rc=$r $name $op: $line" | tee -a $O/FAILED.txt; rc=1; }
    done
  done; echo "done timed $name $(date -u +%T)"
done
# hardware-path breakdown once, default settings (+ the driver's own profile)
for v in "default|" "profile|KECCAK_PROFILE=1 PQ_DMA_PROFILE=1"; do n=${v%%|*}; e=${v#*|}
  sudo env PQ_BOARD=pynqz2 $e taskset -c $CORE $B/percall_bench 2000 16 64 136 256 512 1024 2048 4096 > $O/percall_$n.csv 2> $O/percall_$n.err; echo "percall $n exit=$?"
done
(pre) 2>&1 | tee $O/precheck_after.txt | tail -1
echo "Y89_RC=$rc"; exit $rc

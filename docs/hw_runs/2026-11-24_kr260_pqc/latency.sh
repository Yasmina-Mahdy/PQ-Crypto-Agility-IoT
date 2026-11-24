#!/usr/bin/env bash
# Steps 2-3 latency: one operation per process, 5 runs per (config, op), pinned to core 2. Root, repo root, after build.sh.
set -u
R=docs/hw_runs/2026-11-24_kr260_pqc; O=build/pqc1124; OUT=$R/latency.csv
B="env PQ_BOARD=kr260_combined"
CONFIGS=(
  "sw_liboqs_native|baseline|$B $O/perf_pq_baseline OP N native"
  "sw_hal_keccak_sw|baseline|$B KECCAK_BACKEND=sw $O/perf_pq_baseline OP N hal"
  "hw_default|baseline+FPGA|$B $O/perf_pq_baseline OP N hal"
  "hw_forced|baseline+FPGA|$B KECCAK_MIN_HW_BYTES=0 PQ_HW_QUEUE=0 $O/perf_pq_baseline OP N hal"
  "sw_liboqs_native_accel|accelerated software (secondary)|$B $O/perf_pq_accel OP N native"
)
echo "config,build,run,line" > $OUT
for c in "${CONFIGS[@]}"; do
  name=${c%%|*}; rest=${c#*|}; build=${rest%%|*}; cmd=${rest#*|}
  for op in kem_keygen kem_encaps kem_decaps sig_keygen sig_sign sig_verify; do
    case $op in kem_*) N=3000;; *) N=1000;; esac
    for run in 1 2 3 4 5; do
      line=$(taskset -c 2 ${cmd/OP N/$op $N} 2>>$R/latency_stderr.log); rc=$?
      echo "$name,$build,$run,$line" >> $OUT
      [ $rc -eq 0 ] || { echo "FAILED rc=$rc: $name $op run $run: $line"; exit 3; }
    done
  done
  echo "done $name"
done

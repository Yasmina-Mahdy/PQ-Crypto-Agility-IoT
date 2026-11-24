#!/usr/bin/env bash
# Steps 2-3 profile: perf record (hardware cycles, user+kernel, 4 kHz) of ONE operation looped in one process, pinned to core 2,
# for each routing. perf = /usr/lib/linux-tools/6.8.0-1029-xilinx/perf (6.8.12; the running kernel 6.8.0-1036 has no tools package).
set -u
R=docs/hw_runs/2026-11-24_kr260_pqc; O=build/pqc1124; P=/usr/lib/linux-tools/6.8.0-1029-xilinx/perf; D=$R/perf; mkdir -p $D
B="env PQ_BOARD=kr260_combined"
CONFIGS=(
  "sw_liboqs_native|$B $O/perf_pq_baseline OP N native"
  "sw_hal_keccak_sw|$B KECCAK_BACKEND=sw $O/perf_pq_baseline OP N hal"
  "hw_default|$B $O/perf_pq_baseline OP N hal"
  "hw_forced|$B KECCAK_MIN_HW_BYTES=0 PQ_HW_QUEUE=0 $O/perf_pq_baseline OP N hal"
  "sw_liboqs_native_accel|$B $O/perf_pq_accel OP N native"
)
for c in "${CONFIGS[@]}"; do
  name=${c%%|*}; cmd=${c#*|}
  for op in kem_keygen kem_encaps kem_decaps sig_keygen sig_sign sig_verify; do
    case $op in kem_*) N=20000;; sig_sign) N=1500;; *) N=4000;; esac
    f=$D/${name}__$op
    $P record -q -e cycles -F 4000 -o $f.data -- taskset -c 2 ${cmd/OP N/$op $N} > $f.result 2>$f.stderr || { echo "FAILED $name $op"; exit 3; }
    $P report -i $f.data --stdio --no-children -g none --percent-limit 0 --sort dso,sym 2>/dev/null > $f.report.txt
    rm -f $f.data
  done
  echo "done $name"
done

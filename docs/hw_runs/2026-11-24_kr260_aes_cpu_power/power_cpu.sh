#!/usr/bin/env bash
# Step 4 (CPU freed during bulk transfers) and step 5 (board power): for a 64 KiB AES-256-GCM encrypt loop, run the existing pqbench
# once per backend / poll mode (1 session, 5 repeats of 2 s) while sampling the board power (INA260 on the SOM, hwmon "ina260_u14",
# power1_input in uW) every 0.2 s. CPU time per MB comes from pqbench's own cpu_fraction column (process CPU time / wall time over the
# timed window): CPU s per MB = cpu_fraction / (MB/s). Power is the whole board (SOM + carrier), not the FPGA alone.
# Root, repo root, after a pq_benchmark run has built build/pqbench/pqbench.
set -u
R=docs/hw_runs/2026-11-24_kr260_aes_cpu_power; mkdir -p $R
BIN=build/pqbench/pqbench
PW=$(grep -l ina260 /sys/class/hwmon/hwmon*/name | head -1 | xargs dirname)/power1_input
OUT=$R/rows.csv; : > $OUT
sample() { while :; do echo "$(date +%s.%N),$(cat $PW)"; sleep 0.2; done; }
run() {   # label env... -- pqbench args
  local label=$1; shift
  local envs=(); while [ "$1" != "--" ]; do envs+=("$1"); shift; done; shift
  sample > $R/power_$label.csv & local sp=$!
  env PQ_BOARD=kr260_combined "${envs[@]}" taskset -c 2 $BIN "$@" > $R/pqbench_$label.csv 2> $R/pqbench_$label.err
  local rc=$?; kill $sp; wait $sp 2>/dev/null
  awk -F, -v l=$label '/^ROW/{print l","$0}' $R/pqbench_$label.csv >> $OUT
  echo "$label rc=$rc"
}
COMMON="--board kr260_combined --op aes --sizes 65536 --sessions 1 --variants enc:0:a --seconds 2 --repeats 5"
sample > $R/power_idle.csv & sp=$!; sleep 20; kill $sp; wait $sp 2>/dev/null; echo "idle sampled 20 s"
run sw_openssl_baseline -- run $COMMON --backend openssl
run sw_openssl_accel PQ_ACCEL=1 -- run $COMMON --backend openssl_accel
run hw_dma_poll -- run $COMMON --backend dma_poll
for m in fixed wakecost predict sleeppoll adaptive poll irq; do
  run hw_dma_irq_$m PQ_POLL_MODE=$m -- run $COMMON --backend dma_irq
done
python3 - $R <<'PY'
import csv, glob, os, statistics as st, sys
R = sys.argv[1]
def pw(label):
    v = [int(l.split(",")[1]) / 1e6 for l in open(os.path.join(R, "power_%s.csv" % label)) if "," in l]
    return st.median(v) if v else float("nan")
idle = pw("idle")
hdr = None
rows = {}
for l in csv.reader(open(os.path.join(R, "rows.csv"))):
    rows.setdefault(l[0], []).append(l)
print("label,MBps_median,cpu_fraction_median,cpu_s_per_MB,board_W_median,board_W_minus_idle,lat_p50_us")
for label, rs in rows.items():
    # rows.csv = label + pqbench ROW (pqbench.c:512): ROW,op,backend,detail,alg,dir,size,aad,sessions,align,window,repeat,value,unit,lat_p50,lat_p99,cpu_fraction,...
    mbps = st.median(float(r[13]) for r in rs); cf = st.median(float(r[17]) for r in rs); p50 = st.median(float(r[15]) for r in rs)
    w = pw(label)
    print("%s,%.1f,%.3f,%.5f,%.3f,%.3f,%.1f" % (label, mbps, cf, cf / mbps if mbps else float("nan"), w, w - idle, p50))
print("idle,,,,%.3f,0,"  % idle)
PY

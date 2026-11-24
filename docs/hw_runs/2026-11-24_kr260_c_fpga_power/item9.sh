#!/usr/bin/env bash
# Item 9 (our slot; the only step that loads another bitstream): board power (INA260 on the SOM, hwmon ina260_u14 power1_input, uW, sampled
# every 0.2 s) with the combined design vs without it, idle and during a 64 KiB AES-GCM loop, then the combined design is reloaded with
# scripts/fpga_swap.sh, the clocks are checked and the AES known-answer test runs before anything else. Root, repo root.
#   phase C_idle      combined loaded, nothing running, 30 s
#   phase C_hw64k     combined, pqbench dma_poll 64 KiB encrypt, 1 session, 10 x 2 s (taskset -c 2)
#   phase C_sw64k     combined, pqbench openssl (baseline) 64 KiB encrypt, same
#   phase U_idle      `xmutil unloadapp` (no PL app; state file set to none first), 30 s
#   phase U_sw64k     unloaded, baseline software 64 KiB loop (no hardware exists)
#   phase S_idle      the stock default app k26-starter-kits loaded (xmutil loadapp), 30 s
#   phase S_sw64k     starter kit, baseline software 64 KiB loop
#   reload            scripts/fpga_swap.sh combined; clocks; hal_hw_test 200 1
set -u
R=docs/hw_runs/2026-11-24_kr260_c_fpga_power; mkdir -p $R
PW=$(grep -l ina260 /sys/class/hwmon/hwmon*/name | head -1 | xargs dirname)/power1_input
BIN=build/pqbench/pqbench
L="--board kr260_combined --op aes --sizes 65536 --sessions 1 --variants enc:0:a --seconds 2 --repeats 10"
sample() { while :; do echo "$(date +%s.%N),$(cat $PW)"; sleep 0.2; done; }
phase() {   # name, command...
  local n=$1; shift
  sample > $R/power_$n.csv & local sp=$!
  if [ "$1" = idle ]; then sleep 30; rc=0; else "$@" > $R/load_$n.csv 2> $R/load_$n.err; rc=$?; fi
  kill $sp; wait $sp 2>/dev/null
  echo "$n rc=$rc fpga0=$(cat /sys/class/fpga_manager/fpga0/state) state=$(cat /run/pq_fpga_personality) app=$(xmutil listapps 2>/dev/null | awk '$NF ~ /->/ && $NF !~ /-1/ {print $1}' | tr '\n' ' ')"
}
{ date -u; git rev-parse --short HEAD; cat /run/pq_fpga_personality; cat /sys/kernel/debug/clk/pl0_ref/clk_rate /sys/kernel/debug/clk/pl1_ref/clk_rate; xmutil listapps; } > $R/env_before.txt 2>&1
phase C_idle idle
phase C_hw64k env PQ_BOARD=kr260_combined taskset -c 2 $BIN run $L --backend dma_poll
phase C_sw64k env PQ_BOARD=kr260_combined taskset -c 2 $BIN run $L --backend openssl
echo none > /run/pq_fpga_personality
xmutil unloadapp > $R/unloadapp.txt 2>&1; echo "unloadapp rc=$?"
phase U_idle idle
phase U_sw64k env PQ_BOARD=kr260_combined taskset -c 2 $BIN run $L --backend openssl
xmutil loadapp k26-starter-kits > $R/loadapp_starter.txt 2>&1; echo "loadapp k26-starter-kits rc=$?"
phase S_idle idle
phase S_sw64k env PQ_BOARD=kr260_combined taskset -c 2 $BIN run $L --backend openssl
xmutil unloadapp >> $R/unloadapp.txt 2>&1
# reload the combined design the project's way, then the checks before anything else
UDMABUF_KO=/opt/u-dma-buf/u-dma-buf.ko scripts/fpga_swap.sh combined > $R/reload.txt 2>&1; echo "fpga_swap combined rc=$?"
{ cat /run/pq_fpga_personality; cat /sys/kernel/debug/clk/pl0_ref/clk_rate /sys/kernel/debug/clk/pl1_ref/clk_rate; cat /sys/class/fpga_manager/fpga0/state; xmutil listapps; } > $R/env_after.txt 2>&1
env PQ_BOARD=kr260_combined build/ll1124/hal_hw_test 200 1 > $R/kat_after_reload.txt 2>&1; echo "KAT after reload rc=$? $(grep RESULT $R/kat_after_reload.txt | tr '\n' ' ')"
python3 - $R <<'PY'
import csv, glob, os, statistics as st, sys
R = sys.argv[1]
print("phase,board_W_median,board_W_p10,board_W_p90,samples,MBps_median")
for n in ("C_idle", "C_hw64k", "C_sw64k", "U_idle", "U_sw64k", "S_idle", "S_sw64k"):
    v = sorted(int(l.split(",")[1]) / 1e6 for l in open(os.path.join(R, "power_%s.csv" % n)) if "," in l)
    mb = ""
    f = os.path.join(R, "load_%s.csv" % n)
    if os.path.exists(f):
        r = [float(x.split(",")[12]) for x in open(f) if x.startswith("ROW")]
        mb = "%.1f" % st.median(r) if r else ""
    q = lambda p: v[int(p * (len(v) - 1))]
    print("%s,%.3f,%.3f,%.3f,%d,%s" % (n, st.median(v), q(0.1), q(0.9), len(v), mb))
PY
echo DONE

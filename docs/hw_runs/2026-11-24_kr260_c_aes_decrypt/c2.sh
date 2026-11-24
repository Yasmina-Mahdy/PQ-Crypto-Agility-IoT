#!/usr/bin/env bash
# C2: ONE run, root, PQ_BOARD=kr260_combined, pinned to core 2: AES-256-GCM encrypt AND decrypt at 16..65536 B for the software rows
# (baseline OpenSSL, accelerated OpenSSL, libsodium) and the hardware rows (DMA polling, DMA interrupts), back to back, same binary
# (build/pqbench/pqbench, built by tools/pq_benchmark.py from this tree). pqbench forces PQ_HW_QUEUE=0 (hardware at every size).
# 1 session, 5 repeats of 0.3 s, every cell checked against OpenSSL. Repo root.
set -u
R=docs/hw_runs/2026-11-24_kr260_c_aes_decrypt; mkdir -p $R
BIN=build/pqbench/pqbench
C="--board kr260_combined --op aes --sizes 16,64,256,1024,1500,4096,65536 --sessions 1 --variants enc:0:a,dec:0:a --seconds 0.3 --repeats 5"
{ date -u; git rev-parse --short HEAD; cat /run/pq_fpga_personality; cat /sys/kernel/debug/clk/pl0_ref/clk_rate /sys/kernel/debug/clk/pl1_ref/clk_rate; id; } > $R/env.txt
: > $R/COMMANDS.txt
for b in openssl:"" openssl_accel:"PQ_ACCEL=1" libsodium:"" dma_poll:"" dma_irq:""; do
  n=${b%%:*}; e=${b#*:}
  echo "env PQ_BOARD=kr260_combined $e taskset -c 2 $BIN run $C --backend $n" >> $R/COMMANDS.txt
  env PQ_BOARD=kr260_combined $e taskset -c 2 $BIN run $C --backend $n > $R/pqbench_$n.csv 2> $R/pqbench_$n.err
  echo "$n rc=$? rows=$(grep -c ^ROW $R/pqbench_$n.csv) not_pass=$(grep ^ROW $R/pqbench_$n.csv | grep -vc ,pass,) skips=$(grep -c ^SKIP $R/pqbench_$n.csv)"
done
grep -h "pq-baseline" $R/*.err | sort -u

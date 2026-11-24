# KR260 AES-256-GCM 64 KiB: CPU time per MB and board power, 2026-11-24 (steps 4 and 5)

Commit 252177f, PQ_BOARD=kr260_combined, combined bitstream, lifetime lock on (preset default). Script: power_cpu.sh (root, repo root, after
pq_benchmark.py built build/pqbench/pqbench). Per backend / poll mode: pqbench `run --op aes --sizes 65536 --sessions 1 --variants enc:0:a
--seconds 2 --repeats 5`, pinned to core 2 (pqbench sets PQ_HW_QUEUE=0: forced hardware). CPU per MB = pqbench cpu_fraction (process CPU
time / wall time, user+sys) / MB/s. Board power = INA260 on the SOM (hwmon ina260_u14, power1_input), sampled every 0.2 s during each run;
idle = 20 s with nothing running. Power is the WHOLE board, not the FPGA alone (the FPGA cannot be measured separately).
Rows: sw_openssl_baseline = unaccelerated baseline (OPENSSL_armcap=0x1, verified=yes); sw_openssl_accel = OpenSSL with AES/PMULL (PQ_ACCEL=1,
secondary); hw_dma_poll = DMA, polling; hw_dma_irq_<mode> = the DMA interrupt backend with each poll-window strategy (PQ_POLL_MODE).
Files: summary.csv, rows.csv (pqbench ROW lines), pqbench_*.csv/.err, power_*.csv (unix time, uW), console.log.

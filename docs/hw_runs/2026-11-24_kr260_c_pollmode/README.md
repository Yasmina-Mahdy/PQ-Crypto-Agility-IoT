# KR260 AES-GCM poll-mode sweep on the final build (item 8), 2026-11-24 add-on

staging 284243e, PQ_BOARD=kr260_combined, single session, sizes 1 / 4 / 64 KiB encrypt, every poll-window strategy of the DMA interrupt
backend (dma_irq:<mode>, hal/pollwin.h: fixed, wakecost, predict, sleeppoll, adaptive, poll, irq) plus AXI-Lite, DMA polling (dma_poll) and the
baseline OpenSSL row, PQ_DMA_PROFILE=1 (per-phase profile lines in run/run.log; the profiling adds a little time per call). Command in
item7_8.sh (tools/pq_benchmark.py --only aes_grid --poll-mode all; it forces PQ_HW_QUEUE=0). run/summary.csv: MB/s median (5 x 0.3 s),
p50 / p99 call latency, cpu_fraction = process CPU time / wall time; CPU per MB = cpu_fraction / MB/s. Every cell checked against OpenSSL.

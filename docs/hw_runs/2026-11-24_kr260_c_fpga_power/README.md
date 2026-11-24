# KR260 FPGA power: combined design vs no design vs the stock starter-kit design (item 9), 2026-11-24 add-on (our slot)

The only step of the session that changed the bitstream (allowed for this step). item9.sh: board power from the INA260 on the SOM (hwmon
ina260_u14, power1_input, sampled every 0.2 s) -- this is the WHOLE board (SOM + carrier), not the FPGA rail alone, which has no readable
sensor -- in seven phases: combined idle (30 s), combined + 64 KiB AES DMA polling loop (10 x 2 s), combined + 64 KiB baseline OpenSSL
loop; `xmutil unloadapp` (no PL app; state file set to `none` first) idle and with the software loop; the stock k26-starter-kits app idle and
with the software loop. Then `scripts/fpga_swap.sh combined` (UDMABUF_KO=/opt/u-dma-buf/u-dma-buf.ko), the clocks (env_after.txt:
combined, 99,999,999 / 249,999,998 Hz, fpga0 operating) and the AES known-answer test (kat_after_reload.txt: 808/808 AXI-Lite and DMA),
before anything else. Loads: pqbench dma_poll / openssl, 1 session, 64 KiB encrypt, taskset -c 2. Console: console.txt (summary table at the end).

| phase | board W median (p10..p90) | MB/s |
|---|---|---|
| combined, idle | 3.580 (3.460..3.740) | |
| combined, 64 KiB AES on the FPGA (DMA polling) | 4.680 (4.550..4.740) | 605.5 |
| combined, 64 KiB AES baseline software | 3.840 (3.710..3.970) | 30.3 |
| no PL app (unloadapp), idle | 3.435 (3.310..3.570) | |
| no PL app, 64 KiB AES baseline software | 3.670 (3.550..3.800) | 30.3 |
| k26-starter-kits, idle | 3.450 (3.310..3.610) | |
| k26-starter-kits, 64 KiB AES baseline software | 3.690 (3.540..3.800) | 30.2 |

Readings: the combined design costs about +0.15 W idle against no design (3.580 vs 3.435 W) and about +0.13 W against the starter kit. Under
the AES loop the FPGA path draws +1.10 W over combined idle (DMA engine, AES core, DDR traffic and the polling CPU core together) while moving
20x the data: whole-board energy about 7.7 mJ/MB (4.68 W / 605.5 MB/s) against about 127 mJ/MB for the software baseline (3.84 W / 30.3 MB/s).
Caveat: after `xmutil unloadapp` the FPGA manager still reports `operating`; the drop in power shows the design's clocks / logic are no longer
active, but whether the fabric is fully blank is not visible from here. Resolution of the sensor and the 0.2 s sampling: see the p10..p90 spread.

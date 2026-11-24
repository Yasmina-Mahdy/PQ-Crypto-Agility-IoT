# PYNQ-Z2 Y1 bring-up, 2026-11-24

Code: `198cb09d89a73a0d2e0ba70d2610d740ac3f6264` (origin/staging, includes 3a25613). Board kernel 6.6.10-xilinx-v2024.1, gcc 11.2.

## Bitstream (hw/release/pynq_z2/, sha256 checked against hw/release/MANIFEST.txt on the board)
- pq_combined_z2.bit  058509b7244d63260b849b11ea34648dcf07b1fd88c1587a81c21addc8d9f9ef
- pq_combined_z2.hwh  0d9fe0188112282746c57ae128bd4fac466c7013cf2822fba181bf1609ad9d80
- pq_combined_z2.dtbo 4df5c84a46ca291811be05638eb93fbb7995d9ebacf1a3bbe6d4e8688a9d206b (load_overlay.py requires --dtbo)

## Loaded with tools/load_overlay.py (`overlay.log`)
fclk0 100.000000 MHz, fclk1 58.823529 MHz (58,823,529 Hz), `clocks OK`, exit 0, fpga0 `operating`,
state file /run/pq_fpga_personality = `combined`.

## Addresses: .hwh == pynqz2 preset (hal/board_config.h) == task
AES core 0x43C00000 (aes_core), AES DMA 0x40400000 (dma_aes), Keccak DMA 0x40410000 (dma_kec), Keccak core 0x43C10000.
IRQ_F2P[0] = dma_aes s2mm_introut (GIC 61), IRQ_F2P[1] = dma_kec s2mm_introut (GIC 62), level-high (hwh: LEVEL_HIGH).
FCLK0 100.0 / FCLK1 58.823528 in the hwh. Keccak buffer = udmabuf1 (4 MiB), created by the existing ~/setup.sh (unchanged).

## UIO / interrupts: NOT available on this image
The dtbo applied (the four nodes are in /sys/firmware/devicetree/base/amba) but the kernel made no platform devices for them,
so there is no aes_dma / keccak_dma / aes_core / keccak_core UIO device; only the base image's uio0 "audio-codec-ctrl"
(0x43c00000) and uio1 "fabric" (0x40000000) exist, and /proc/interrupts has no GIC 61/62 line (`uio_pdrv_genirq.of_id="generic-uio"`
is on the kernel command line). Polling works; the IRQ path (AES_GCM_DMA_IRQ / KECCAK_IRQ) falls back to polling on this image.
Not worked around: no platform-device hacking.

## Known-answer tests (PQ_BOARD=pynqz2 via sudo env)
- `hal_hw_test 20 1`: AXI-Lite 88 pass 0 fail, DMA 88 pass 0 fail, exit 0 (`hal_hw_test_20_1.log`)
- `keccak_board_test -v` with KECCAK_MIN_HW_BYTES=0 PQ_HW_QUEUE=0: stages 0-7 all PASS, ID 0x4b454343 "KECC", 270 mode/length vectors,
  30 squeeze lengths, up to 1 MiB, async API (`keccak_board_test.log`). It uses the preset addresses, not KR260 ones.
Throughput lines in these logs were taken while the OpenSSL build used both cores: not benchmark data.

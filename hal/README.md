# hal/

Hardware abstraction layer for the FPGA accelerators. Callers get one interface; the HAL picks software, AXI-Lite or DMA for AES-256-GCM, and software or FPGA for Keccak (SHA-3).

- `aes_gcm_*.c`: the AES-GCM backends. `hal.c` chooses between them.
- `keccak/`: the Keccak (SHA-3/SHAKE) accelerator driver, its tests and board scripts.
- `board/`: device-tree overlay and setup script for the AES core.
- `board_config.h`: addresses, clocks and thresholds for each board (KR260, PYNQ-Z2).

The hardware itself is in `fpga/`.

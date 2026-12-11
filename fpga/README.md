# fpga/ — FPGA design for the combined AES-GCM + Keccak accelerator

One bitstream per board carrying both engines (no FPGA swap).

| Folder | Contents |
|---|---|
| `aes_gcm_merge/` | AES-256-GCM AXI core (`gcm_axi_v1_0`), with ID/VERSION (0x78/0x7C) and soft reset (CTRL 0x40 bit 5). `tb/` has the W1 testbench |
| `keccak_merge/` | SHA-3/SHAKE AXI core (`keccak_v1_0`), with soft reset (CTRL 0x10 bit 0) and ID/VERSION (0x18/0x1C). `tb/` has the AXI and NIST testbenches |
| `bd/` | Block designs exported with `write_bd_tcl` (Vivado 2022.1): `merged_rtl_kr260.tcl`, `merged_pynqz2.tcl` |
| `release/` | Overlay sources, KR260 app files, `MANIFEST.txt` (sha256, commit, clocks, timing) |
| `reports/` | PYNQ-Z2 routed timing, CDC, clock interaction and utilisation; `reports/kr260/` KR260 timing and utilisation |

The released `.bit`, `.bit.bin` and `.dtbo` files are committed in `release/`.
`release/MANIFEST.txt` lists their sha256; check copies against it before loading.

## Boards

| | KR260 combined | PYNQ-Z2 combined |
|---|---|---|
| Part | xck26-sfvc784-2LV-c | xc7z020clg400-1 |
| AES core / DMA | `0xA000_0000` / `0xA001_0000` | `0x43C0_0000` / `0x4040_0000` |
| Keccak DMA / core | `0xA002_0000` / `0xA003_0000` | `0x4041_0000` / `0x43C1_0000` |
| AES clock | 100 MHz (overlay sets 99,999,999 Hz) | 100 MHz |
| Keccak clock | 250 MHz (overlay sets 249,999,998 Hz) | **58.82 MHz** (`tkeep` path limits the 7-series part) |
| Interrupts (S2MM only, level-high) | SPI 89 (AES), 90 (Keccak) | GIC 61 / 62, DT `<0 29 4>` / `<0 30 4>` |
| Load | app `combined` in `/lib/firmware/xilinx/combined/` | `tools/load_overlay.py --bit pq_combined_z2.bit --dtbo pq_combined_z2.dtbo` |

UIO names on both boards: `aes_dma`, `keccak_dma`, `aes_core`, `keccak_core`.

## Rebuild

1. Create a Vivado 2022.1 project for the part above and add all `.v` files in
   `aes_gcm_merge/` (not `tb/`) and `keccak_merge/rtl/`.
2. In the Tcl console: `source bd/merged_pynqz2.tcl` (or `merged_rtl_kr260.tcl`), then
   make the HDL wrapper, set it as top and run through `write_bitstream`.
3. Check WNS/WHS >= 0 on both clocks, then update `release/MANIFEST.txt`.

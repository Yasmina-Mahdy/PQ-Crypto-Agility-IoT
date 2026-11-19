# PYNQ-Z2 AES-GCM hardware run (board results folder)

Files here are a copy of the board's `~/results` (copied 2026-11-19).
- `sw_aes_openssl.txt` — Tuesday 2026-11-17 raw file, unmodified (OpenSSL `speed`, with/without ARM crypto ext).
- `hw_aes_full.txt` — `hal_hw_test 200 1`, run 2026-11-19 (this session, board freshly booted ~1 h earlier).
- Tuesday's 20-vector `hal_hw_test` output was NOT in `~/results` on the board (only the sw file was), so no raw Tuesday hw file is stored here and no per-size Tuesday throughput comparison is made from files. Only the "88 pass / 0 fail per path" figure is known, from the task brief.

## Result (hal_hw_test 200 1)
| Path | pass | fail |
|---|---|---|
| AXI-Lite | 808 | 0 |
| DMA | 808 | 0 |

808 = 8 (NIST vectors) + 4 x 200, same structure as Tuesday's 88 = 8 + 4 x 20. As expected.

Throughput (encrypt, no AAD, final run; a first identical run gave DMA 64 KiB = 107.0 MB/s, 1 KiB = 53.4 MB/s, so DMA numbers vary ~20 % run to run):
| size | OpenSSL sw | HW AXI-Lite | HW DMA |
|---|---|---|---|
| 16 B | 0.80 MB/s | 1.37 MB/s | 1.33 MB/s |
| 1 KiB | 12.27 MB/s | 3.96 MB/s | 54.81 MB/s |
| 64 KiB | 15.80 MB/s | 4.03 MB/s | 133.35 MB/s |

## Environment
- Board: PYNQ-Z2 (xc7z020clg400, bitstream header part `7z020clg400`), PYNQ image v3.1 (REVISION: "Release 3.1 (Carlisle) 2025_09_24")
- Kernel: Linux 6.6.10-xilinx-v2024.1-g3c0eca68c652 #1 SMP PREEMPT Sat Apr 27 05:22:24 UTC 2024 armv7l
- OpenSSL: 3.0.2 15 Mar 2022
- fclk0 read back after overlay load: `Clocks.fclk0_mhz = 100.0` MHz; fpga0 state `operating`
- Board idle during run (load avg ~1.3 right after ssh login, 0.01 before)

## Bitstream (AES-GCM, Z2)
| file | sha256 |
|---|---|
| board `~/pq/aes_gcm_pynq_wrapper.bit` | 9a1e45e8856eb4f0777a4666f7b7ca0d6941b62fe9f3486f684e0166522f5d81 |
| PC `~/Downloads/aes_gcm_pynq_wrapper.bit` | 9a1e45e8856eb4f0777a4666f7b7ca0d6941b62fe9f3486f684e0166522f5d81 |
| board `~/pq/aes_gcm_pynq_wrapper.hwh` | 2aef4047602072b44c549061ee95c16c1e354e4e4e8109da676ebf90f6ceb238 |
| PC `~/Downloads/aes_gcm_pynq_wrapper.hwh` | 2aef4047602072b44c549061ee95c16c1e354e4e4e8109da676ebf90f6ceb238 |

Board and PC copies match (bit and hwh). Bit header: Vivado 2022.1, built 2026/11/17 18:12:02.

## Which repo commit is the board's ~/pq/hal?
Closest match is **4ddc2cb** (2026-11-16, "load AES-GCM through its own overlay at 100 MHz"), plus a 2-line Z2 address patch:
`aes_gcm_regs.h` AES_GCM_BASE 0xA0000000 -> 0x40000000 and `aes_gcm_dma.h` AES_GCM_DMA_BASE 0xA0010000 -> 0x40400000.
Evidence: sha256 of aes_gcm_dma.c, aes_gcm_hw.c, hal_hw_test.c, fpga_state.h and the other hal files are byte-identical to `git show 4ddc2cb:hal/...`; only those two headers differ, by exactly those lines.
It is NOT 593e0e9 (fpga_state.h differs there, "combined" state) nor 84c7042/HEAD (runtime addresses, 32-bit DMA, ID check). `hal_hw_test` binary on board was built 2026-11-17 18:53 from this source (not rebuilt; used as is).
Address defines checked on the board before running: both 0x4... (no 0xA... present).

## Commands used
```
# PC -> board: ssh xilinx@192.168.2.99 (password auth)
sudo sh ~/setup.sh
sudo XILINX_XRT=/usr /usr/local/share/pynq-venv/bin/python3 -c "from pynq import Overlay, Clocks; Overlay('/home/xilinx/pq/aes_gcm_pynq_wrapper.bit'); print('overlay loaded'); print(Clocks.fclk0_mhz)"
cd ~/pq/hal && sudo sh -c "./hal_hw_test 200 1 2>&1 | tee /home/xilinx/results/hw_aes_full.txt"
sha256sum ~/pq/aes_gcm_pynq_wrapper.bit ~/pq/aes_gcm_pynq_wrapper.hwh
```
Note: the very first run used `tee ~/results/...` under sudo, which resolved to /root and failed to save; it was repeated with the absolute path (stdout of that run: 808/808 pass on both paths).

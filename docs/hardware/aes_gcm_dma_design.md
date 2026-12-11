# AES-GCM accelerator: DMA data path (design, phase 1 done)

> **Where the files are:** the RTL, testbenches and scripts named here (`hw/aes_gcm/...`, `scripts/cosim.sh`, `scripts/sim_dma.sh`)
> are at tag `archive/investigate-aes-gcm` (the former branch `investigate/aes-gcm`), not on `main`. The AES-GCM RTL in the released bitstreams is `fpga/aes_gcm_merge/`.

Status: accelerator stream mode, Xilinx AXI DMA integration and the HAL DMA backend are implemented and verified in simulation. Block design and board bring-up are not done.

| Piece | Verification |
|---|---|
| Stream mode (80dd3a1, d010c83) | cosim stream model, 880 vectors, gaps/backpressure |
| **Real Xilinx AXI DMA 7.1 IP** + accelerator + AXI4 memory model (`tb/tb_dma.v`, `scripts/sim_dma.sh`) | XSim, 205 vectors (one per CAVP length group, all Wycheproof, all random), 358 operations back to back, 0 % and 25 % memory backpressure, buffers above 4 GB: 358/358, no DMA or AXI protocol errors |
| HAL DMA backend `hal/aes_gcm_dma.c` (db273f9) | cosim with a model of the AXI DMA simple-mode registers: real HAL code on all 880 vectors, 0 % and 30 % stalls |

Decision taken: Xilinx AXI DMA IP, u-dma-buf + HP0 to start.

## Why

| Path (measured in Verilator co-simulation, 4 KiB message) | cycles / 16-B block | at 100 MHz |
|---|---|---|
| HAL over AXI-Lite, 0 idle bus cycles per access | 139 | 11.5 MB/s |
| HAL over AXI-Lite, 20 idle bus cycles per access | 348 | 4.6 MB/s |
| Stream mode (what a DMA feeds), no stalls | 106 | 15.1 MB/s |
| Core alone (73 AES + 17 GHASH + control) | ~92 | ~17 MB/s |

AXI-Lite costs about 12 register accesses per block and the CPU is busy for all of it. A DMA removes both. After that the iterative AES core is the limit (see "Throughput beyond the DMA").

## Architecture

```
 PS (A53, Linux)                       PL
 ───────────────                       ──────────────────────────────────────────────
 M_AXI_HPM0_FPD ──AXI-Lite──┬────────► gcm_axi_v1_0 S00_AXI  (key, IV, lengths, CTRL, STATUS)
                            └────────► AXI DMA S_AXI_LITE    (channel registers)
 S_AXI_HP0_FPD ◄──AXI4 128b── AXI DMA M_AXI_MM2S ──► M_AXIS_MM2S ─128b─► gcm s_axis
               ◄──AXI4 128b── AXI DMA M_AXI_S2MM ◄── S_AXIS_S2MM ◄─128b─ gcm m_axis
 pl_ps_irq0 ◄──────────────── AXI DMA s2mm_introut (optional; polling works)
```

The accelerator only sees AXI4-Stream, so the same RTL serves the Xilinx AXI DMA IP now and a custom DMA engine later.

## Accelerator interface (implemented)

| Register | Offset | Meaning |
|---|---|---|
| AAD_LEN | 0x6C | AAD length in bytes (stream mode) |
| MSG_LEN | 0x70 | Message length in bytes (stream mode) |
| CTRL[4] | 0x40 | STREAM: process AAD_LEN + MSG_LEN bytes from `s_axis` (needs an open session: INIT first, else STATUS.ERR) |

Existing registers and bits are unchanged; KEY/NONCE/INIT/DECRYPT/BUSY/TAG_READY work as for AXI-Lite. The two modes can be mixed operation by operation.

Streams (128-bit, same clock as S00_AXI; byte lane i = byte i in memory, no software byte swapping):

- **In (`s_axis`)**: AAD, zero-padded to a multiple of 16 B, then the message (PT to encrypt, CT to decrypt), zero-padded to 16 B. `tlast` is ignored; the lengths come from AAD_LEN/MSG_LEN.
- **Out (`m_axis`)**: ceil(MSG_LEN/16) result blocks (bytes past MSG_LEN are zero), then one tag beat with `tlast`. `tkeep` is always 0xFFFF, because PG021 allows a partial `tkeep` only on the `tlast` beat. (A control run with the real IP showed this configuration tolerated the earlier partial `tkeep`, leaving those bytes unwritten; full `tkeep` keeps the design inside documented behaviour.)
- Out length = ceil16(MSG_LEN) + 16. The tag is also readable in TAG0-3 afterwards.

Backpressure is honoured in both directions. Verified: all 880 CAVP/Wycheproof/random vectors, encrypt and decrypt, with 0 % and 30 % input gaps and 30 % output stalls (`hw/aes_gcm/cosim`, `run_stream`).

## Block design changes (to do)

1. AXI DMA IP, exactly as `scripts/mk_axi_dma_ip.tcl` configures it for the simulation: Scatter-Gather off (simple mode); MM2S and S2MM enabled; stream width 128; memory-map width 128; address width 64; buffer length register 26 bits (64 MB per transfer); DRE off (the HAL keeps buffers 16-B aligned).
2. Connect `M_AXIS_MM2S → s_axis` and `m_axis → S_AXIS_S2MM`; DMA `S_AXI_LITE` on the existing interconnect (e.g. 0xA001_0000); DMA masters → `S_AXI_HP0_FPD` (enable it in the Zynq UltraScale+ configuration).
3. Re-package `gcm_axi_v1_0` from `hw/aes_gcm/rtl`; the IP packager infers the `s_axis`/`m_axis` interfaces from the port names; associate them with `s00_axi_aclk`.

## HAL DMA backend (implemented: `hal/aes_gcm_dma.c`)

Per operation (AXI DMA simple mode, PG021 register offsets):

1. `in` buffer = AAD | pad | message | pad, physically contiguous; `out` buffer = ceil16(len) + 16.
2. S2MM: DMACR (0x30) RS = 1; DA (0x48) = phys(out); LENGTH (0x58) = out length (arms the channel).
3. GCM: KEY, NONCE, AAD_LEN, MSG_LEN; CTRL = INIT[|DECRYPT], 0; wait BUSY = 0; CTRL = STREAM, 0.
4. MM2S: DMACR (0x00) RS = 1; SA (0x18) = phys(in); LENGTH (0x28) = in length (starts the transfer).
5. Wait for S2MM DMASR (0x34) IOC (bit 12) or Idle; check the error bits in both DMASR registers; write 1 to clear IOC.
6. Encrypt: copy out → ct, then the tag after it (libsodium layout). Decrypt: compare the tag beat with the received tag in constant time; release the plaintext only on a match.

Buffers: user space cannot use `malloc` memory for DMA. Options, simplest first:

- **u-dma-buf** (out-of-tree module): a contiguous CMA buffer with its physical address in sysfs, mmap'd uncached (`O_SYNC`). With a non-coherent HP port no cache maintenance is needed. One copy in, one copy out.
- **Coherent HPC port** (`S_AXI_HPC0_FPD`) with cacheable buffers: avoids uncached CPU access; needs AxCACHE/AxPROT set on the DMA and coherency enabled in the PS.
- **Kernel driver** using `dmaengine` (Xilinx AXI DMA driver) with zero-copy `get_user_pages` buffers: fastest, most work.

Board bring-up: build/load u-dma-buf (`insmod u-dma-buf.ko udmabuf0=1048576`), set `AES_GCM_DMA_BASE` to the address Vivado assigns, then run the DMA backend against libsodium on random vectors. `hal.c` still routes `BACKEND_HW` to the AXI-Lite backend; switch it to `hal_aes_gcm_dma_*` after the board test.

Open: the HAL has no locking. Two threads or processes using the accelerator at the same time would interleave register writes. Add a process-wide lock (e.g. `flock` on a lock file) before multi-session use.

## Throughput beyond the DMA

The core does one AES round in about 5 cycles (32-bit S-box path, 73 cycles per AES-256 block), then GHASH takes 16 cycles; nothing overlaps.

| Change | Est. cycles / block | Est. at 100 MHz | Cost |
|---|---|---|---|
| now (stream mode) | 106 | 15 MB/s | — |
| overlap GHASH(i) with AES(i+1) | ~75 | ~21 MB/s | small FSM change |
| 128-bit round (16 S-boxes), 1 round per cycle | ~16-20 | ~80-100 MB/s | ~4x S-box area |
| fully unrolled, pipelined AES + 1-cycle GHASH | ~1 | ~1.6 GB/s | large (tens of k LUT; K26 has 117k) |
| higher PL clock | scales | | post-synthesis WNS is +6.9 ns at 10 ns; needs a place-and-route check |

The estimates come from the measured cycle counts, not from a synthesis of the variants.

**Compare with software before investing.** The A53 cores have AES and PMULL instructions, so a software AES-GCM that uses them is probably faster than every option above except the pipelined one. Measure on the board: `openssl speed -evp aes-256-gcm`, and the HAL SW path.

**Check on the board (hypothesis, not verified):** libsodium's `crypto_aead_aes256gcm_*` only works when `crypto_aead_aes256gcm_is_available()` returns 1. Older libsodium versions support it on x86 (AES-NI) only. If the board's libsodium has no ARM support, every SW decrypt fails, and `aes_gcm_sw.c` maps that failure to `CRYPTO_ERR_AUTH`. That could look like the HW-encrypt/SW-decrypt authentication failures seen before. The HAL should call `crypto_aead_aes256gcm_is_available()` once and choose its backend from the result.

## Decisions needed

1. Throughput: go-ahead for step 1 (128-bit round per cycle, faster GHASH, overlap) after the board measurement of software AES-GCM.

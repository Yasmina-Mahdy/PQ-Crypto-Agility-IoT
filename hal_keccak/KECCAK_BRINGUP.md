# Keccak accelerator on the KR260: HAL, board bring-up, liboqs link

Everything below was checked on a PC only (WSL gcc, simulated FPGA layer, real liboqs). **Nothing has run on the board yet.** The first board run is stage 0 of the test in section 4.

## 1. What is here

| File | Role |
|---|---|
| `keccak_regs.h` | Register map and limits (AXI-Lite + AXI DMA), one place to edit addresses |
| `keccak_hw.[ch]` | FPGA driver: maps registers + DMA buffer, one message = one DMA round trip |
| `keccak_sw.[ch]` | Software sponge: fallback and reference (checked against Python `hashlib`, 1818 vectors) |
| `hal_keccak.[ch]` | Public HAL: one-shot + incremental SHA-3/SHAKE, HW/SW routing, stats |
| `oqs_sha3_hw.[ch]` | liboqs callbacks (1-way **and** 4-way SHAKE tables) |
| `keccak_board_test.c` | Staged board test, uses the FPGA directly, never the SW fallback |
| `keccak_oqs_test.c` | ML-KEM-512/768/1024 + ML-DSA-44/65/87 with and without the HAL, outputs must be identical |
| `Makefile` | `host`, `board`, `oqs`, `oqs_sim` targets |
| `board/` | `keccak.dtso` overlay, `shell.json`, `.bif`, `package_on_pc.sh`, `setup_on_board.sh`, `gen_vectors.py` |

Repo hooks: `make KECCAK_HW=1` adds `-DUSE_KECCAK_HW` and the HAL sources; `gateway.c` and `server.c` then call `oqs_sha3_hw_install()` first thing in `main()`.

## 2. What the existing design gives us (from `keccakBD.hwh`)

- `axi_dma_0` @ `0xA0000000`, direct register mode (no SG), 64-bit, **DRE on** (unaligned lengths OK), no interrupt wired, polling only.
- `keccak_0` @ `0xA0010000`: REG0 MODE, REG1 OUT_LANES, REG2 STATUS (overflow / not-empty / FIFO level), REG3 plain scratch.
- DMA masters reach DDR through `S_AXI_HP0_FPD`, **low DDR only (0 to 2 GB)**: the buffer must sit below `0x80000000`.
- 100 MHz, timing met (WNS +4.2 ns).

Protocol the HAL implements: arm S2MM (`out_lanes*8` bytes), set MODE/OUT_LANES, start MM2S (`inlen` bytes, TLAST at the end), wait for both IOC bits, check S2MM received length and the overflow bit.

Hardware limits that shape the HAL:
- A message must go in as a single DMA transfer, and the sponge resets after each one. So there is no incremental absorb and no "continue squeezing". The HAL buffers `absorb()` data and runs at the first `squeeze()`.
- Max 127 output lanes (1016 bytes) per run. The first squeeze fetches all 1016 bytes into a cache. If more is needed, the HAL replays the message into the software sponge and continues the same stream.
- Empty message: the DMA cannot send 0 bytes, so it is done in software.
- Message above the DMA buffer (4 MB): software.

## 3. Get the design onto the board

On the PC (Vivado 2022.1 sourced, `dtc` installed):
```sh
cd hal_keccak/board && ./package_on_pc.sh      # uses Keccak_pipelining.runs/impl_1/keccakBD_wrapper.bit
scp -r out ubuntu@<kria-ip>:/tmp/keccak
```
On the KR260 (root):
```sh
sudo sh hal_keccak/board/setup_on_board.sh /tmp/keccak
```
Success looks like: fpga state `operating`, `/dev/udmabuf0` exists, `phys_addr` below `0x80000000`.

**Option B, overlay generated from the real design.** Use this if the hand-written overlay will not load. In Vivado, `File > Export > Export Hardware (include bitstream)` to `keccak.xsa`. Then in `xsct`:
```tcl
createdts -hw keccak.xsa -zocl -platform-name keccak -git-branch xlnx_rel_v2022.1 -overlay -compile -out dtg_out
```
Take `pl.dtbo` from the output as `keccak.dtbo`. Open `pl.dtsi` and delete the `axi_dma_0` node (or set `status = "disabled"`) so the kernel DMA driver does not claim it. Add the `udmabuf0` node from `keccak.dtso`.

**Option C, no u-dma-buf.** Reserve RAM below 2 GB and use `/dev/mem`. Example: boot with `mem=1792M`, leaving `0x70000000` to `0x7FFFFFFF` untouched, then run with `KECCAK_PHYS_BASE=0x70000000 KECCAK_PHYS_SIZE=0x400000`.

## 4. Test on the board (in this order, stop at the first failure)

```sh
cd hal_keccak && make board
sudo ./keccak_board_test -v --until 0     # registers only: proves clock, reset, base address, DMA buffer
sudo ./keccak_board_test --until 1        # + SHA3-256("abc") against the FIPS-202 value
sudo ./keccak_board_test --until 4        # + all modes/lengths, squeeze sizes, 1 MB message
sudo ./keccak_board_test                  # + HAL layer (5) + speed table (6) + async submit/poll/wait API (7)
```

| Stage | Proves | If it fails, see |
|---|---|---|
| 0 | AXI-Lite reachable, DMA reachable and resettable, buffer valid and below 2 GB | rows A1 to A5 |
| 1 | The whole data path (MM2S, core, S2MM) works for one message | rows B1 to B4 |
| 2 | All 6 modes, lengths 1 to 1000 including every rate boundary and non-multiples of 8 | rows C1 to C3 |
| 3 | Squeeze 1 to 127 lanes | row C4 |
| 4 | Large messages | row C5 |
| 5 | HAL: chunked absorb, repeated squeeze, past 1016 bytes, clone/reset, empty message. Runs with `KECCAK_STRICT=1`, so no silent fallback | row C6 |
| 6 | HW vs SW microseconds per operation | section 8 |

## 5. Connect liboqs, after stage 5 passes

1. Check that liboqs has the callback API:
   `ls extern/liboqs/src/common/sha3/sha3_ops.h` (needs liboqs 0.12 or later). `sha3x4_ops.h` should be there too. The adapter compiles the 4-way part only if it exists.
2. Build liboqs natively on the board as the README says. Add `-DOQS_DIST_BUILD=OFF`, so the aarch64 variants are selected for the CPU. On aarch64, ML-KEM and ML-DSA take their SHAKE/SHA-3 from liboqs's `OQS_SHA3_*` API (only the arithmetic uses native code), so the callbacks do cover them. This was checked in the liboqs source: `mlkem-native_*_aarch64/integration/liboqs/config_aarch64.h`.
3. Integration test:
   ```sh
   make oqs OQS=../extern/liboqs/build
   sudo KECCAK_STRICT=1 ./keccak_oqs_test --expect-hw
   ```
   PASS means the outputs match liboqs's own SHA-3 byte for byte **and** `hw_calls > 0`. `--expect-hw` is what stops a silent fallback from counting as success.
4. Application: `make KECCAK_HW=1 gateway server`. `KECCAK_BACKEND=sw` turns the FPGA off at run time without rebuilding.

## 6. Environment switches (no rebuild needed)

`PQ_ID_CHECK=off|warn` (ID register warning; default warn on the combined presets, off otherwise) · `KECCAK_BACKEND=hw|sw|auto` · `KECCAK_STRICT=1` (abort with register dump on any FPGA error) · `KECCAK_MIN_HW_BYTES=N` (default: the board config's `keccak_min_hw_bytes`: 1024 placeholder on `kr260_combined`, 0 elsewhere) · `KECCAK_DMA_CACHED=1|0` (cacheable DMA buffer with cache clean/invalidate and memcpy; default on `kr260_combined`, off on `pynqz2` and `kr260`; needs the u-dma-buf buffer and sync_mode 0..2; `KECCAK_SAFE=1` forces uncached) · `KECCAK_TIMEOUT_MS` · `KECCAK_DMA_BASE` / `KECCAK_IP_BASE` · `KECCAK_UDMABUF` · `KECCAK_PHYS_BASE` / `KECCAK_PHYS_SIZE` · `KECCAK_SQUEEZE_LANES=N` (SHAKE lanes fetched from the FPGA at the first squeeze, 1..127, default 63) · `KECCAK_SAFE=1` (old slow path: byte copies, every register written each call; use to rule out the fast path) · `KECCAK_WIDE=0` (8-byte instead of 16-byte buffer accesses) · `KECCAK_PROFILE=1` (per-phase timing printed at exit) · `KECCAK_RETRY_SEC=N` (re-probe a dead FPGA every N s, default 5, 0 = never; it is re-enabled only after a known-answer self-test) · `KECCAK_VERIFY=1` (cross-check every FPGA result with software).

**FPGA first, software as fallback.** The apps (`make`, which now defaults to `KECCAK_HW=1`) call `oqs_sha3_hw_install()` at start-up. The HAL opens the FPGA and runs a known-answer self-test; if that passes, all liboqs SHA-3/SHAKE calls (ML-KEM, ML-DSA) go to the FPGA. If the bitstream is not loaded, the process is not root, the self-test fails, or the FPGA errors 3 times in a row, the HAL uses software and keeps retrying. Build a software-only binary with `make KECCAK_HW=0`.

If a stage passes with `KECCAK_SAFE=1` but fails without it, the problem is in the fast path (cached register values, skipped FIFO check, or the 16-byte buffer accesses: try `KECCAK_WIDE=0` first).

## 7. Troubleshooting: what to change, in the HAL or in the AXI/RTL

"AXI fix" means editing the generated IP (`ip_repo/keccak_1.0/hdl/keccak_v1_0_S00_AXI.v`), then Vivado `Tools > Create and Package New IP > Edit IP > Re-package`, `Upgrade IP` in the project, regenerate the bitstream, and re-run `package_on_pc.sh`.

| # | Symptom | Likely cause | First thing to try | If that fails |
|---|---|---|---|---|
| A1 | `open /dev/mem: Permission denied` | not root | `sudo` | |
| A2 | Bus error / hang on first register access | PL clock or reset off, bitstream not loaded | `cat /sys/class/fpga_manager/fpga0/state`; `xmutil listapps`; `dmesg \| tail`; check the `clocking0` node is in the overlay | Option B overlay |
| A3 | Scratch readback wrong, or MM2S not halted after reset | base address differs from Vivado | read the address from Address Editor / `keccakBD.hwh`; run with `KECCAK_DMA_BASE`, `KECCAK_IP_BASE` | edit `keccak_regs.h` defaults |
| A4 | `no DMA buffer` | u-dma-buf not loaded or overlay lacks `udmabuf0` | `lsmod \| grep u_dma`; `ls /dev/udmabuf0` | Option C |
| A5 | `must be <2GB` | u-dma-buf got memory above 2 GB, so DMA gets DECERR | reduce `size` in the overlay; add boot arg `cma=64M@0x60000000-0x80000000` | Option C |
| B1 | `S2MM wait` timeout and `STATUS` FIFO level = 0, MM2S IOC set | core never produced output: wrong MODE/lanes, or the core is stuck | rerun with `KECCAK_TIMEOUT_MS=2000`; check MODE/OUT in the dump | AXI fix P1 (soft reset), then simulate `tb_sha3_axi.v` with the same stream |
| B2 | Timeout, FIFO level = out_lanes, S2MM not done | TLAST not seen by the DMA | compare `S2MM LEN` in the dump; check `m_axis_tlast` in an ILA | AXI fix: register the output (skid register on `m_axis_*`) |
| B3 | `DMASR` bit 6 (DecErr) | DMA address not in the address map (buffer > 2 GB) | see A5 | |
| B4 | `DMASR` bit 5 (SlvErr) | HP0 port or AFI width mismatch | add the `afi0` node (from the Option B pl.dtsi) | |
| C1 | Only lengths that are not a multiple of 8 mismatch | the last-beat TKEEP is not what the wrapper expects | | AXI fix P2: HAL zero-pads to 8 bytes and writes the real last-word byte count to REG3 |
| C2 | Only lengths that are a multiple of 8 mismatch | the extra empty last word (`st_extra`) | | AXI fix: check `full_last` handling, simulate the 8, 16, 136 byte cases |
| C3 | Everything mismatches but is stable (same wrong output every run) | byte order or pad constants | compare the dump against `keccak_sw`; check `num_lanes_c`, `pad_c` per mode | AXI fix: the wrapper's mode table |
| C4 | Mismatch only above 21 / 17 lanes | multi-block squeeze path | | AXI fix: simulate SHAKE with 22+ lanes |
| C5 | Large messages fail, small pass | a DMA burst boundary or timeout | raise `KECCAK_TIMEOUT_MS` | HAL fix: shrink `size` in the overlay, so larger messages fall back to software |
| C6 | `keccak_hw_run` passes but the HAL aborts with `FPGA error` | an earlier failure left stale data in the output FIFO | | AXI fix P1 |
| C7 | Random single-byte corruption, sporadic | cached buffer mapping | confirm the buffer is opened with `O_SYNC` (it is) and the module is u-dma-buf, not a cached `/dev/mem` map | use the u-dma-buf `sync_mode` attribute and call sync, or keep uncached |
| D1 | liboqs test: outputs equal but `hw_calls = 0` | callbacks installed after first use, or liboqs too old, or the HAL disabled itself after 3 failures | call `oqs_sha3_hw_install()` first in `main`; run with `KECCAK_STRICT=1` | rebuild liboqs |
| D2 | liboqs test: outputs differ | a HAL bug, or the FPGA gives wrong data in a case stage 2 did not cover | run `keccak_board_test --until 5`; with `KECCAK_BACKEND=sw` the test must pass (it passes on the PC) | send me the failing line |

### Optional AXI patches

**P1: soft reset register (recovery after any failure, no need to reload the bitstream).** *Update: B's RTL implements it as CTRL at 0x10, bit 0 (not REG3/SCRATCH, which stays an ordinary register), with ID 0x18 and VERSION 0x1C; the driver uses it in recovery when the ID reads "KECC" and VERSION bit 0 is set (see `docs/hal_audit.md`, "ID / VERSION check, core soft reset and recovery"). The proposal below is kept as the original text.* In `keccak_v1_0_S00_AXI.v` add
```verilog
wire core_rst_n = S_AXI_ARESETN & ~slv_reg3[0];   // software writes 1 then 0 to REG3
```
and use `core_rst_n` for `SHA3_v2 core (.rst_n(...))`, the `st_extra` reset, and the FIFO/ocnt/ovf reset block. In `keccak_hw.c` `keccak_hw_dma_reset()`, add `wr(g_ip, KECCAK_REG_SCRATCH, 1); wr(g_ip, KECCAK_REG_SCRATCH, 0);`. (Stage 0 writes a pattern to REG3. With P1 that pattern's bit 0 resets the core, which is harmless, but read-back still works.)

**P2: exact byte count instead of TKEEP.** Add `slv_reg3[3:0]` as "valid bytes in the last word, 0 means 8", and replace `nbytes` with it. In `keccak_hw_run`, zero-pad the buffer to a multiple of 8 and write `inlen & 7` to REG3 before MM2S. This removes any dependence on how the DMA reports the last beat.

**P3: interrupt instead of polling.** Connect `mm2s_introut` / `s2mm_introut` to `pl_ps_irq0` and use UIO. This only matters for throughput, not correctness.

## 8. What to expect for speed

Each call costs about 10 uncached register accesses plus two DMA setups, and the buffer is mapped uncached. So **for ML-KEM/ML-DSA-size messages (32 to 1000 bytes) the FPGA path will probably be slower than the A53's software SHA-3.** The stage 6 table shows the real numbers, and `make bench OQS=... && sudo ./keccak_oqs_bench` compares liboqs software with the FPGA for raw hashing, ML-KEM-768 / ML-DSA-65 and overlapped hashing (the async API lets the CPU work while the FPGA hashes). The Keccak core is pipelined for throughput, and that only pays off for many or large messages. Ways to improve, in order of payoff:
1. Interrupt-driven DMA (P3) so the CPU is not polling.
2. Cached, coherent buffer plus explicit sync instead of an uncached copy.
3. Batch independent messages (the x4 SHAKE calls are four separate runs today). This needs SG-DMA or a multi-message stream in the wrapper.
4. Use `KECCAK_MIN_HW_BYTES` to send only large messages to the FPGA.

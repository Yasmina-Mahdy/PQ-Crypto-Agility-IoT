# Keccak: KR260-specific and hardcoded values (inventory, 2026-11-19)

Read-only survey of `hal/keccak/*`, `gateway.c`, `server.c`, the headers, the loader and the benchmark. Line numbers are
for commit `82dc3e3` (before the board-config wiring of part 2e). "Depends on" says what has to change for another
board or bitstream: **board** (PYNQ-Z2 vs KR260 differ), **bitstream** (what B builds into the design), **code**
(a limit of the current software, whatever the hardware).

**Update (commits 0f4b0c1, 13a61c8, 505923b):** sections 1, 3 and 4's name/address items below are the state BEFORE the
board-config wiring. Now: addresses, DMA width (`*_MSB` skipped at 32 bit) and buffer name come from `pq_board_t`;
PYNQ-Z2 has no Keccak addresses and is refused; `KECCAK_DMA_BASE`/`KECCAK_IP_BASE`/`KECCAK_UDMABUF` override and are validated.
Still open: ID/version offsets, DMA length-register width, clocks/timeouts, the loader and `.dtso` files, `fclk0_mhz`.

**Most important finding.** The Keccak driver does not look at the board configuration at all. With
`PQ_BOARD=pynqz2` the AES code uses the PYNQ addresses, but `keccak_hw_open()` still maps the KR260 addresses
`0xA0000000` / `0xA0010000` (the PYNQ-Z2 has no peripheral there; a wrong access on real hardware can hang the bus).
Only the benchmark tool guards against this (`pqbench.c:286`); the gateway (`--fpga-swap`, Keccak self-test) and
`hal_keccak_init()` do not. Part 2e of the plan fixes this.

## 1. Register and DMA base addresses

| file:line | value | what it is | depends on |
|---|---|---|---|
| hal/keccak/keccak_regs.h:21 | `KECCAK_DMA_BASE_DEFAULT 0xA0000000UL` | AXI DMA (`axi_dma_0`) S_AXI_LITE base | board + bitstream (Vivado address editor) |
| hal/keccak/keccak_regs.h:22 | `KECCAK_IP_BASE_DEFAULT 0xA0010000UL` | `keccak_0` AXI-Lite base | board + bitstream |
| hal/keccak/keccak_regs.h:23 | `KECCAK_MAP_SIZE 0x10000UL` | 64 KB mmap window for each block | bitstream (address range size) |
| hal/keccak/keccak_regs.h:10-11, 17 | same addresses in comments; says "override with env vars" | documentation | - |
| hal/keccak/keccak_hw.c:412-413 | `env_ul("KECCAK_DMA_BASE" / "KECCAK_IP_BASE", default)`; `strtoul`, no validation (garbage reads as 0, then maps page 0) | the only override path today | code |
| hal/keccak/keccak_dma_diag.c:120-121 | uses the `_DEFAULT` values directly, no env override | stand-alone diagnostic, KR260 only | board |
| hal/keccak/keccak_dma_diag.c:113, 116 | `/dev/udmabuf0`, `/sys/class/u-dma-buf/udmabuf0/phys_addr` | KR260 buffer name | board |
| tools/pqbench/pqbench.c:286-291 | refuses pynqz2 unless both env bases are set; `setenv("KECCAK_UDMABUF", b->keccak_udmabuf)` | benchmark guard | code (to be replaced by the board config) |
| tools/pqbench/pqbench.c:308-309 | prints "HAL-default 0xA0000000 / 0xA0010000" | description text | code |
| tools/pq_benchmark.py:23, 48, 168, 558-559 | example `--keccak-dma-base 0xA0020000 --keccak-ip-base 0xA0030000`; sets the env vars | docs and overrides | bitstream |
| hal/board_config.h:36, 44-47 | `keccak_udmabuf` only ("udmabuf0" kr260, "udmabuf1" pynqz2); no Keccak addresses | board table | board |

## 2. Register offsets and bit fields (the RTL contract)

| file:line | value | what it is | depends on |
|---|---|---|---|
| keccak_regs.h:30-33 | MODE 0x00, OUT_LANES 0x04, STATUS 0x08, SCRATCH 0x0C | keccak_0 AXI-Lite map | bitstream (B's RTL) |
| keccak_regs.h:35-37 | OVERFLOW bit0, NOT_EMPTY bit1, level [24:16] | STATUS fields | bitstream |
| keccak_regs.h:40-46 | modes 0..5 (SHA3-224/256/384/512, SHAKE128/256) | RTL case statement | bitstream |
| keccak_regs.h:49-52 | `KECCAK_MAX_OUT_LANES 127` (7-bit field), `MAX_OUT_BYTES 1016`, `KECCAK_FIFO_LANES 256` | RTL limits | bitstream |
| keccak_regs.h:55-75 | AXI DMA (PG021) direct-mode offsets: MM2S 0x00/0x04/0x18/**0x1C (SA_MSB)**/0x28; S2MM 0x30/0x34/0x48/**0x4C (DA_MSB)**/0x58; bits RS, RESET, HALTED, IDLE, errors, IOC | Xilinx AXI DMA register map | standard IP; `_MSB` registers exist only with address width > 32 |
| keccak_regs.h:84-87 | `KECCAK_REG_ID_OFFSET`, `KECCAK_REG_VERSION_OFFSET`, `KECCAK_ID_VALUE` all `0xFFFFFFFF` = UNSET placeholders, nothing reads them (TODO B/W1) | ID/version registers | bitstream (B has not fixed them) |
| keccak_regs.h:8-12 | "64-bit, DRE on" described as the design | assumption: unaligned lengths are OK (DRE), 8-byte stream beats | bitstream |

## 3. DMA address width: the `*_MSB` writes

All write 0 to the upper address word. Valid only if the DMA has 64-bit addressing; with a 32-bit DMA
(PYNQ-Z2: `dma_addr_bits = 32` in the board table) these registers do not exist (an AXI write to an unmapped
offset: at best ignored, at worst a slave error). The AES code skips them at 32 bits; the Keccak code does not.

| file:line | value | what it is | depends on |
|---|---|---|---|
| hal/keccak/keccak_hw.c:481 | `wr(g_dma, DMA_S2MM_DA_MSB, 0)` | drain_fifo | board/bitstream (address width) |
| hal/keccak/keccak_hw.c:546 | `wr(g_dma, DMA_S2MM_DA_MSB, 0)` | run_safe | same |
| hal/keccak/keccak_hw.c:551 | `wr(g_dma, DMA_MM2S_SA_MSB, 0)` | run_safe | same |
| hal/keccak/keccak_hw.c:641 | `wr(g_dma, DMA_S2MM_DA_MSB, 0)` | fast path (`start_core`), once after reset | same |
| hal/keccak/keccak_hw.c:644 | `wr(g_dma, DMA_MM2S_SA_MSB, 0)` | fast path | same |
| hal/keccak/keccak_dma_diag.c:68, 88, 92 | the same three writes | diagnostic | same |
| hal/keccak/keccak_hw.c:532-533, 547, 552, 643, 651-652 | `(uint32_t)` casts of buffer physical addresses and lengths | assumes buffer below 4 GB and a length register wide enough for the message | board (DDR map), bitstream (DMA "buffer length register" width: PG021 default is 14 bits = 16 KB!) |
| hal/keccak/keccak_regs.h:92-93 | `KECCAK_DMA_ADDR_LIMIT 0x80000000UL`: the buffer must be below 2 GB ("HP0 low DDR") | PS-PL port reach | board (Zynq-7000 has 512 MB DDR, ZynqMP low DDR 2 GB) and bitstream (which HP port) |
| hal/keccak/keccak_hw.c:449 | the limit check `phys + size > KECCAK_DMA_ADDR_LIMIT`; also `size <= OUT_AREA` | refuses the buffer | same |

## 4. DMA buffer

| file:line | value | what it is | depends on |
|---|---|---|---|
| hal/keccak/keccak_hw.c:425 | default `"udmabuf0"` (env `KECCAK_UDMABUF`) | u-dma-buf device name; PYNQ board table says `udmabuf1` for Keccak | board / combined bitstream (the AES design owns `udmabuf0` there) |
| hal/keccak/keccak_hw.c:337, 428-432 | `/sys/class/u-dma-buf/<n>/{phys_addr,size}`, `/dev/<n>` | u-dma-buf layout | board software (kernel module) |
| hal/keccak/keccak_hw.c:426, 439-440 | `KECCAK_PHYS_BASE/SIZE` fallback via /dev/mem | reserved-RAM option | board |
| hal/keccak/keccak_hw.c:46 | `OUT_AREA 1024` | result area at the end of the buffer (1016 max output bytes) | code |
| hal/keccak/keccak_hw.c:143 | sim only: `(4u << 20) - OUT_AREA` = a 4 MB buffer | simulation | code |
| hal/keccak/board/keccak.dtso:40 | `size = <0x400000>` 4 MB | KR260 overlay | board |
| hal/board/aes.dtso:43 | `size = <0x100000>` 1 MiB (AES) | KR260 overlay | board |
| scripts/fpga_swap.sh:7, 62, 67-71 | `/dev/udmabuf0`, `sync_mode 2` for AES, 4 MiB for Keccak | KR260 loader assumes both designs use `udmabuf0` | board; breaks for a combined design with `udmabuf1` |
| hal/keccak/KECCAK_BRINGUP.md:55; QUICKSTART.md:14 | `mem=1792M`, `0x70000000` | KR260 instructions | board |
| keccak_hw.c:6-7, 16 | cached/uncached: buffer mapped O_SYNC; 16-byte `ldp/stp` only under `__aarch64__` | access width | board CPU (armv7 uses 8-byte accesses; fine) |

## 5. Clocks and timeouts

| file:line | value | what it is | depends on |
|---|---|---|---|
| hal/keccak/keccak_hw.c:213, 400 | `KECCAK_TIMEOUT_MS` default 500 ms per transfer; also bounds `keccak_hw_dma_reset` wait (line 370) and `drain_fifo` (485) | assumes a 250 MHz design: a core 2.5x slower plus the PYNQ's poll speed still fits for small messages, but a 4 MB message would not | bitstream clock |
| hal/keccak/board/keccak.dtso:3-6, 27 | `assigned-clock-rates = <249999998>`, `<&zynqmp_clk 71>` | KR260 (ZynqMP) PL clock 250 MHz; the Zynq-7000 has no `zynqmp_clk` | board |
| hal/board/aes.dtso:28-30 | same clock node at 100 MHz | AES | board |
| scripts/fpga_swap.sh:25, 31-33 | `AES_CLK_HZ 99999999`, `KECCAK_CLK_HZ 249999998`, `PL_CLK_FILE /sys/kernel/debug/clk/pl0_ref/clk_rate` | clock check after loading | board (ZynqMP debugfs name) |
| hal/board_config.h:37-38, 43-44 | `fclk0_mhz` 100 for both boards; comment: Keccak design 250 MHz "in its own bitstream" | the field has one value per board, not per design | bitstream |
| hal/keccak/hal_keccak.c:72 | self-test busy wait `usleep(1000)` x 200; `KECCAK_RETRY_SEC` default 5 s (line 99) | retry cadence | code |
| hal/keccak/hal_keccak.c:101-110, 63 | `KECCAK_SQUEEZE_LANES` 63 (504 B), `KECCAK_MIN_HW_BYTES` 0 | tuning defaults, measured on the KR260 at 250 MHz | board/bitstream (performance, not correctness) |
| hal/fpga_personality.h:44-46 | `dwell_ms` 2000, `grace_ms` 500, `wait_ms` 0; backoff to 60 s | swap policy; timed for the KR260 swap duration | board |

## 6. Sharing, locks, state files

| file:line | value | what it is | depends on |
|---|---|---|---|
| hal/keccak/keccak_hw.c:62-64 | `/run/keccak_hw.lock` (sim: `/tmp/keccak_hw_sim.lock`), env `KECCAK_LOCKFILE` | cross-process lock; AES has its own file | code |
| hal/fpga_state.h:23 | `/run/pq_fpga_personality` (env `PQ_FPGA_STATE_FILE`); values `aes`, `keccak`, `none`, `combined` | which design is loaded | code |
| hal/keccak/hal_keccak.c:91, 127-129 | `fpga_state_is("keccak") == 0` -> software; `-1` (no file) -> try the hardware | with no state file the Keccak HAL probes the KR260 addresses by itself | code; on PYNQ a missing file = unguarded access |
| hal/fpga_state.h:6-13 | text: "AES-GCM's cipher registers sit where the Keccak design has its DMA engine" | the two **separate** bitstreams overlap at the same addresses | bitstream |
| hal/fpga_state.h:14-20 | `combined` = both together, "at non-overlapping addresses" | the only place where AES and Keccak coexist; both HALs may touch the hardware | bitstream |
| gateway.c:2801, 2839, 2851-2871 | `scripts/fpga_swap.sh aes|keccak`, `--fpga-cmd`, `--fpga-loaded` | gateway drives swapping through the KR260 loader (`xmutil`, dfx-mgr) | board: the loader does not exist for the PYNQ |
| gateway.c:2819-2828, 2865 | `gw_suspend_keccak` / `gw_attach_keccak` around AES lock handover | assumes one design at a time unless `combined` | bitstream |
| server.c:90, 1459 | `#ifdef USE_KECCAK_HW` only | no address in the file | - |
| hal/keccak/oqs_sha3_hw.c | no board value (calls `hal_keccak_*`) | liboqs hook | - |

## 7. Assumptions that AES and Keccak are never loaded together

1. `scripts/fpga_swap.sh`: one `xmutil loadapp` at a time, both designs claim `udmabuf0` (lines 62-71).
2. `hal/fpga_state.h`: designs "at overlapping addresses ... neither has an ID register": a HAL must not probe.
3. `keccak_hw.c:425`: default buffer `udmabuf0`, the same device the AES DMA uses on the KR260 (`board_config.h` KR260
   preset: both `"udmabuf0"`); in one combined design they would be shared unless the names are changed.
4. `board_config.h:36`: `fclk0_mhz` is one number per board; a combined design has one PL clock for both cores.
5. Separate lock files (`/run/keccak_hw.lock`, the AES one) are right for a combined design, but the
   `hal_hw_lock_try()` / `fpga_personality` quiesce logic in `gateway.c` treats the two engines as exclusive.
6. `keccak_hw.c` keeps its own `/dev/mem` mappings with fixed 64 KB windows, so a combined design must place the Keccak
   DMA and IP outside the AES windows (`0x40000000`, `0x40400000` on the PYNQ-Z2).

## 8. What this means for the PYNQ-Z2

- No PYNQ Keccak address, bitstream, register map, clock or buffer size exists yet. Nothing in this file may be guessed.
- Needed from B: DMA and IP base addresses (standalone or combined), the address width of the Keccak DMA, DMA
  buffer-length register width, clock, ID/version offsets and value, and whether the combined design has
  non-overlapping addresses.
- Needed from the software side (part 2e): take the addresses from `pq_board_t`; refuse, never fall back, when unset;
  skip the `*_MSB` writes at 32 bits; env overrides for a combined bitstream; `fpga_swap.sh` and the `.dtso` files stay
  KR260-only until there is a PYNQ loader.

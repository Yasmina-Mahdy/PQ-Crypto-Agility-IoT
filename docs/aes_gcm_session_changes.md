# AES-256-GCM accelerator: session record (2026-10-19 / 2026-10-20)

Everything changed in this work session: what changed, why, the evidence behind each change, the alternatives considered, and what is still open. It is written to give full context to someone picking the work up without having seen the session.

Companion documents (same branch):

- `docs/aes_gcm_rtl_investigation.md`: the original bug investigation (findings table, evidence)
- `docs/aes_gcm_dma_design.md`: DMA architecture, buffers, register sequence
- `docs/aes_gcm_regs_h.patch`: proposed change to the shared header `hal/aes_gcm_regs.h`

Contents

1. Where everything is
2. Starting point
3. Tools and environment
4. Why the accelerator worked in simulation but not on the board
5. Changes, in commit order
6. Final register map
7. Decisions and justifications
8. Verification summary
9. Performance, and the speed-up plan (deferred)
10. Sharing the DMA with another core (e.g. Keccak)
11. Known limitations and open items
12. What to do next
13. File inventory
14. Mistakes and corrections during the session

---

## 1. Where everything is

| Item | Location |
|---|---|
| Git worktree | `C:\Users\admin\Desktop\PQ-aes-hal` |
| Branch | `investigate/aes-gcm` (local only, **not pushed**), based on `origin/hal` (c88eb56) |
| User's main clone | `C:\Users\admin\Desktop\PQ-Crypto-Agility-IoT`, branch `fix/signature`, untouched (the worktree shares its `.git`) |
| RTL (now under version control) | `hw/aes_gcm/rtl/` |
| Testbenches | `hw/aes_gcm/tb/` (new), `hw/aes_gcm/tb_legacy/` (original testbench, unchanged) |
| Co-simulation (C HAL vs RTL) | `hw/aes_gcm/cosim/cosim_main.cpp` |
| Scripts | `hw/aes_gcm/scripts/` |
| Generated files (not committed) | `hw/aes_gcm/build/` (vectors, logs, IP model, XSim/Verilator build output) |
| Original simulation folder | `C:\Users\admin\Desktop\GCM_SIMULATION`: not modified (only read) |
| Older snapshot used as history | `C:\Users\admin\Desktop\GCM` (Sep 17-23): only read |
| Verilator install | WSL Ubuntu `~/vl` (user-local, no sudo) |

To review: `git log --stat origin/hal..investigate/aes-gcm` in the worktree.

## 2. Starting point

### 2.1 What was asked

The original brief: investigate why the AES-256-GCM accelerator (Secworks-derived core + AXI4-Lite wrapper) produced wrong results on the KR260 while simulation passed. It listed board symptoms B1-B8: stale STATUS, sessions 2+ corrupt, counter regression risk, half-wrong tag, non-deterministic HW-encrypt/SW-decrypt, no decrypt/no AAD, first operation after bitstream load wrong. Then, in follow-up requests:

1. Clone the repo, find the files, find the AES-GCM errors.
2. Add decryption and decide where it belongs (gcm.v or gcm_core.v).
3. Explain why "the round key works only once" on the board.
4. Check whether the HAL is correct.
5. Test with Verilator.
6. Full hardware acceleration (AAD, multi-block) instead of the software fallback.
7. Start on DMA. Use the Xilinx AXI DMA if it works and can be tested. Use the simple buffer option (u-dma-buf) and revisit later.
8. Advise on speeding up the core (pipelining); deferred until the AXI/DMA path is good to go.

### 2.2 What was found on disk

- `GCM_SIMULATION` was **not a git repository**. It held the RTL, the legacy testbench `tb_gcm_axi.v`, `gcm_assertions.sv`, a Vivado project `gcm_sim/` and an XSim coverage run `cov2/`.
- The handoff documents (`handoff_master.md`, `AES_GCM_HANDOFF.md` / `handoff_aes.md`), the HAL, the golden model and `vectors.txt` were **not in that folder**. No handoff file exists anywhere in the repo history either. The handoff-vs-handoff and handoff-vs-code comparisons from the brief could therefore not be done.
- The repo (`Yasmina-Mahdy/PQ-Crypto-Agility-IoT`) has the HAL and golden model only on branch `origin/hal` (commits 9aa2718, 37dc0be, c88eb56 "replacing hw stubs with actual code - needs some confirmations before running"). The RTL is not in the repo at all.
- The packaged IP in `gcm_sim/.../ipshared/44f2` is **byte-identical** to the top-level RTL in `GCM_SIMULATION`, so that RTL is what the bitstream was built from.
- `Desktop/GCM` is an older snapshot (Sep 17-23). It was the only history available. In it, `gcm_status_reg` is updated only in `GCM_IDLE` and `GCM_WAIT_TAG_DONE` does not exist. So the "B1 stale STATUS fix" landed between Sep 18 and Oct 4 2026, which explains why one handoff called it done and another pending.
- The committed HAL (c88eb56) has **no `usleep` workaround and no `__sync_synchronize`**, although the brief describes both. If the board runs a different, uncommitted HAL, the HAL findings below apply to c88eb56 only.
- AXI base address `0xA0000000` in `aes_gcm_regs.h` matches the block design (`gcm_bd.bd`, offset `0x00A0000000`).

## 3. Tools and environment

| Tool | Where | Used for |
|---|---|---|
| Vivado / XSim 2022.1 | `C:\Xilinx\Vivado\2022.1\bin` (not on PATH) | 4-state simulation (X checks), the real AXI DMA IP (VHDL), out-of-context synthesis/timing |
| Verilator 5.020 | WSL Ubuntu 24.04, `~/vl` | 2-state fast simulation, C/C++ co-simulation of the real HAL against the RTL |
| Python 3.12 + pyca/cryptography 49.0.0 | Windows | Independent GCM oracle; vector generation and import |
| gcc 13 (WSL) | WSL | building the HAL for co-simulation and checking the board build |
| OpenSSL headers (WSL) | WSL | compile check of the board test program |

Not available: Icarus Verilog, libsodium headers (WSL), `make` on PATH (a `mingw32-make` ships with Vivado but was not needed), the board.

### 3.1 Verilator install without sudo

`sudo` in WSL needs a password, so nothing was installed system-wide. Instead, the official Ubuntu packages were downloaded with `apt-get download` (no root needed) and unpacked into `~/vl/root` with `dpkg -x`:

- `verilator_5.020-1_amd64.deb`
- `g++-13`, `g++-13-x86-64-linux-gnu`, `libstdc++-13-dev` (WSL had gcc-13 but no C++ front end)

Glue needed: symlinks of the system GCC internals (`/usr/lib/gcc/x86_64-linux-gnu/13`, `/usr/libexec/gcc/x86_64-linux-gnu/13`) into the unpacked tree, so the relocated `g++` finds `stddef.h` and `cc1plus`. `~/vl/bin/g++` points to the unpacked compiler. The Verilator binaries are linked into `$VERILATOR_ROOT`. `~/vl/env.sh` sets PATH, VERILATOR_ROOT and CXX; the scripts source it automatically. A proper `sudo apt install verilator` makes this unnecessary.

An unvetted PyPI `verilator` wheel was available but not used (supply-chain risk). Official distribution packages were preferred.

### 3.2 Environment quirks worked around (all inside scripts)

- `cmd.exe` splits arguments at `=`, so XSim plusargs and `-d` defines are passed through `-f` option files.
- RTL files without `` `timescale `` next to files with one: `--timescale 1ns/1ps` at elaboration (no RTL change).
- Vivado batch runs intermittently failed to read their own installation Tcl files ("couldn't read file ... no such file" for files that exist). `set_param general.maxThreads 1` and a retry loop make synthesis and IP generation reliable. This is an environment issue, not a design one.
- Windows Python writes CRLF: shell scripts are forced to LF (`hw/aes_gcm/.gitattributes`). Some repo files are CRLF in the working copy (Git autocrlf), so edits were done CRLF-aware.
- `gcm_core.v` is not valid UTF-8 (legacy-encoded comment characters). It was edited byte-preservingly (latin-1), never re-encoded.

## 4. Why the accelerator worked in simulation but not on the board

The legacy testbench writes KEY, NONCE and BLOCK **before** `CTRL_INIT` and waits a fixed 300/300/600 cycles between commands; it never polls STATUS. The HAL writes NONCE **after** INIT and polls STATUS immediately. Replaying the HAL's exact sequence on the original RTL (`tb_hal_axi.v +MODE=1`) gave 0-1 correct sessions out of 24 at every bus latency from 0 to 40 idle cycles, while the legacy order gave 8/8 (`MODE=0`). XSim and Verilator agree on every row.

| # | Where | Defect | Evidence |
|---|---|---|---|
| 1 | HAL | NONCE written after `CTRL_INIT`. The wrapper copies NONCE into the core during INIT, so every operation used the **previous** operation's IV. The first operation after a bitstream load used J0 = 0. | MODE=1: J0 wrong in 23/24 sessions; the one "pass" had the same IV as its predecessor. |
| 2 | RTL | CTRL commands were 1-cycle edge pulses. A pulse arriving while the wrapper FSM or `gcm_core` was busy was dropped silently. With the HAL's sequence, `CTRL_NEXT` reached the core during the key schedule / H computation and was ignored. | MODE=3 (nonce fixed): 0/24 at <= 12 idle bus cycles between transactions, 24/24 at >= 14; the monitor shows the core dropping NEXT in every failing session. Bus speed decides the outcome, hence "sometimes works". |
| 3 | RTL | STATUS bits were stale: READY high before INIT had started, VALID high since the H computation, TAG_READY high until the next DONE. | MODE=1 LAT=0: tag read before it was computed / previous tag. |
| 4 | RTL | `gcm_core` accepted INIT only in `CTRL_IDLE`. An operation left without DONE kept the core in `CTRL_WAIT_AES`; every later INIT was ignored and the **old key schedule stayed in use**. This is the "round key works only once" symptom. The key expansion (`aes_key_mem.v`) itself is correct. | MODE=5 +ABORT: "key stale" in 4 sessions, 4/24 ok, before the fix. |
| 5 | HAL | Polled READY (bit 0) after DONE instead of TAG_READY (bit 2, which was not even defined in `aes_gcm_regs.h`). | MODE=1 LAT=0. |
| 6 | RTL | No working decrypt: `gcm_core` always GHASHed `block_out`, which is the plaintext when decrypting. GCM authenticates the ciphertext in both directions. The wrapper also hardcoded CONFIG = 0x03 (encrypt). | The HW decrypt tag equals the oracle's `AESGCM.encrypt(K, IV, CT)` tag (GHASH over PT) for all three vectors checked. |
| 7 | HAL + RTL | The HAL looped over blocks, but the RTL length block was hardcoded to `{64'h0, 64'h80}` (one block, no AAD): any other length gave a silently wrong tag. Decrypt wrote 16 bytes into `pt_out` for a partial last block (overflow). `hal_test.c`'s round trip uses 32 bytes, so it would fail on HW. | Static review of `gcm_core.v` `CTRL_WAIT_TAG` and `aes_gcm_hw.c`. |
| 8 | HAL | On a failed tag check, plaintext was already in `pt_out`. | Static review. |
| 9 | RTL | `gcm_axi_v1_0_S00_AXI.v` used `ciphertext_latch`/`tag_latch` before declaring them. XSim rejects it (VRFC 10-3380); Vivado synthesis tolerates it. | xvlog log. |
| 10 | RTL | Debug `$display` of round key 14 in `aes_key_mem.v` (key material in every simulation log). | XSim output. |

Checked and found correct: register byte/word order (KEY0/BLOCK0/TAG0 = most significant word; the HAL's big-endian packing matches), the counter scheme (data uses J0+1 via `ctr_inc`, tag mask uses J0), GHASH reset between sessions (after fixes 1-4: 64 back-to-back sessions with random keys, identical sessions and aborted sessions are all correct), no X on any compared output in XSim.

**Board symptom B4** ("one 8-byte half of the tag wrong"): not reproduced as a datapath bug. With the committed HAL, TAG reads could race the tag computation (finding 5) and return words from the previous session. In every test after the fixes, all four tag words are correct.

**Board symptom B5** (HW-encrypt then SW-decrypt sometimes `CRYPTO_ERR_AUTH`): explained by findings 1-3 and 5 (wrong IV, dropped commands, stale tag), all bus-timing dependent. There is also an additional **hypothesis, not verified**: older libsodium versions implement `crypto_aead_aes256gcm_*` only on x86 (AES-NI). On an ARM board, `crypto_aead_aes256gcm_is_available()` may then return 0, every software decrypt fails, and `aes_gcm_sw.c` maps that failure to `CRYPTO_ERR_AUTH`. `hal_hw_test.c` probes this.

## 5. Changes, in commit order

All commits are on `investigate/aes-gcm` (`git log origin/hal..HEAD`). Each fix commit contains the test that exposed the bug.

| Commit | Change |
|---|---|
| d77df4f | **Import RTL + legacy testbench unchanged** into `hw/aes_gcm/` as a baseline (the RTL was not under version control anywhere). |
| 872cc0a | **Declaration order fix** in the AXI wrapper (finding 9). No logic change. |
| ffd3277 | **HAL-replay testbench** `tb_hal_axi.v`, vector generator `gen_vectors.py`, XSim/Verilator runners. |
| ec313fe | Testbench MODE=4 (HAL decrypt with the nonce written before INIT). |
| 8ac8e22 | Verilator runner for the user-local install; LF line endings for scripts. |
| 3426d53 | **Decrypt** (finding 6): GHASH input = ciphertext in both directions; direction from CTRL[3], latched at INIT. |
| 5a73bf1 | **Command/STATUS handshake** (findings 2-4): commands queued until accepted; VALID/TAG_READY never stale; READY = !BUSY; new BUSY/ERR bits; INIT accepted in `CTRL_WAIT_AES`. |
| 51ed6a2 | **HAL fix** (findings 1, 5, 7, 8) and the **co-simulation** that runs the real `aes_gcm_hw.c` against the RTL. |
| 3df7d0d | Removed the round-key debug `$display` (finding 10). |
| e6828c7 | Investigation report. |
| 31c85e7 | **Full GCM in hardware**: AAD, multi-block, partial blocks, empty PT; BLKCFG register; HAL loops over AAD and data blocks; CAVP/Wycheproof import. |
| 80dd3a1 | **AXI4-Stream data path** (stream mode) for DMA: AAD_LEN/MSG_LEN registers, CTRL[4] STREAM, 128-bit `s_axis`/`m_axis` ports. |
| d010c83 | Stream output with full `tkeep` on every beat (see 7.15 and 14). |
| 1038993 | DMA design document; report update. |
| db273f9 | **HAL DMA backend** `aes_gcm_dma.c` (u-dma-buf) + co-simulation with an AXI DMA register model. |
| 10b33f6 | **System test with the real Xilinx AXI DMA 7.1 IP** (`tb_dma.v`, memory model, IP generation script). |
| 0b6de4d | **Board test program** `hal_hw_test.c` (unrun); complete `aes_gcm_regs.h` patch. |
| (this doc) | Session record. |

### 5.1 RTL changes by file

**`gcm_core.v`**
- New per-block inputs `aad` and `blen` (1..16 valid bytes).
- `ciphertext = (block_in ^ keystream) & blen_mask`: bytes past `blen` are zero.
- GHASH input: `enc_dec ? block_out : (block_in & blen_mask)` for data blocks, `block_in & blen_mask` for AAD blocks (AAD blocks skip AES and do not advance the counter).
- 64-bit counters `aad_bits_reg` and `ct_bits_reg`, cleared at INIT; the final length block is `{aad_bits_reg, ct_bits_reg}` instead of the hardcoded `{64'h0, 64'h80}`.
- `CTRL_WAIT_AES` accepts INIT (restarts the session).
- New outputs: `busy` (not in IDLE/WAIT_AES, **or** `ghash_init_reg` still in flight) and `in_session` (in WAIT_AES).

**`gcm.v`**
- New internal register BLKCFG (address 0x0b): `blen_reg` (reset 16) and `aad_reg`, both wired to the core.
- New output port `core_status = {in_session, busy, tag_correct, tag_ready, valid, ready}`, so the wrapper sees core state without register-read latency.

**`gcm_axi_v1_0_S00_AXI.v`** (AXI wrapper)
- Declarations moved before use.
- `mode_dec` latched from CTRL[3] at INIT; CONFIG written as `{30'h0, 1'b1, ~mode_dec}` (keylen = 256, encdec).
- Pending flags `pend_init/next/done/stream`, set by CTRL rising edges in any state and dispatched from `GCM_IDLE` only when the core is not busy. INIT clears queued NEXT/DONE/STREAM.
- `GCM_WAIT_INIT` (new): waits for the core to go busy and back after INIT. `GCM_WAIT_VALID` and `GCM_WAIT_TAG_DONE`: the same busy-then-idle wait, replacing the 4-cycle skip on stale bits. All three set ERR if the core never goes busy within 8 cycles.
- STATUS word generated in the wrapper (layout in section 6).
- BLKCFG (0x68), AAD_LEN (0x6C), MSG_LEN (0x70) registers; `GCM_BLKCFG` state writes BLKCFG to the core before each NEXT.
- Stream mode: states `GCM_S_FETCH`, `GCM_S_PUSH`, `GCM_S_PUSH_TAG`. The block words come from the stream beat instead of BLOCK0-3. AAD blocks skip the read-back. After the last block the FSM issues DONE itself and pushes the tag with `tlast`. Byte order is swapped in hardware (`bswap128`): AXIS lane i is byte i in memory, as the AXI DMA produces it.
- New ports `s_axis_*` (tdata/tvalid/tready/tlast) and `m_axis_*` (tdata/tkeep/tvalid/tready/tlast), same clock as S_AXI.

**`gcm_axi_v1_0.v`** (IP top): passes the stream ports through.

**`aes_key_mem.v`**: removed two `$display` lines. No functional change. `aes_core.v`, `aes_encipher_block.v`, `aes_sbox.v` and `gcm_ghash.v` are unchanged.

### 5.2 HAL changes

**`aes_gcm_hw.c`** (AXI-Lite backend, rewritten):
- Register access through `wr()`/`rd()`. Board build: `/dev/mem` mmap. `-DAES_GCM_HW_SIM`: harness callbacks, so the same file is tested against the RTL.
- Sequence: KEY + NONCE, then `CTRL = INIT[|DECRYPT]`, `CTRL = 0`, wait BUSY == 0. Then for each AAD block: BLOCK0-3, BLKCFG with AAD flag, NEXT, wait VALID. For each data block: BLOCK0-3, BLKCFG, NEXT, wait VALID, read BLOCK0-3. Finally DONE, wait TAG_READY, read TAG0-3. Every wait aborts on STATUS.ERR or a timeout.
- Byte packing done explicitly (byte 0 = bits 31:24), with no reliance on `htobe32`/host endianness.
- Limits: message length <= (2^32 - 2) x 16 bytes (the GCM counter limit for a 96-bit IV); NULL pointers with non-zero lengths are rejected (`CRYPTO_ERR_INVALID`).
- Decrypt: constant-time tag compare; on failure `pt_out` is wiped.
- New bit/register values are defined locally under `#ifndef` (the shared header is unchanged; see 7.2).

**`hal.c`**: if a HW backend returns `CRYPTO_ERR_UNSUPPORTED`, the operation falls back to software. Since full GCM is now in hardware, the AXI-Lite backend no longer returns UNSUPPORTED. The fallback stays for robustness and for requests larger than the DMA buffer.

**`aes_gcm_dma.c` / `aes_gcm_dma.h`** (new, DMA backend):
- AXI DMA 7.1 simple mode, u-dma-buf buffer. Physical address and size come from `/sys/class/u-dma-buf/udmabuf0/{phys_addr,size}`; the mapping is opened with `O_SYNC` (uncached).
- Buffer layout: input at offset 0 (AAD | pad | message | pad), output at the next 64-byte boundary (blocks | tag).
- Sequence: arm S2MM (RS, DA/DA_MSB, LENGTH), program the accelerator (KEY, NONCE, AAD_LEN, MSG_LEN, INIT, wait !BUSY, STREAM), start MM2S (RS, SA/SA_MSB, LENGTH; skipped if 0), wait IOC on both channels (W1C), check DMASR error bits and STATUS.ERR. On any error: DMA soft reset, `CRYPTO_ERR_BACKEND`.
- Decrypt: plaintext is copied out of the DMA buffer only after the tag matches. Input and output are wiped from the shared buffer after each operation.
- Requests larger than the buffer or the 26-bit DMA length: `CRYPTO_ERR_UNSUPPORTED`.
- Placeholders: `AES_GCM_DMA_BASE = 0xA0010000` (set it from the Vivado Address Editor), `AES_GCM_UDMABUF = "udmabuf0"`.
- `hal.c` routing is **not** switched to DMA yet (it still uses AXI-Lite for `BACKEND_HW`); switch it after the board test.

**`hal_hw_test.c`** (new, **not run**): board test of both backends against OpenSSL (details in section 12).

### 5.3 Test and tool infrastructure (new)

| File | Purpose |
|---|---|
| `tb/tb_hal_axi.v` | HDL testbench over AXI-Lite. Modes: 0 legacy order + fixed waits; 1 exact committed HAL (c88eb56); 2 committed HAL decrypt; 3 HAL with nonce before INIT; 4 decrypt with nonce before INIT and DECRYPT bit; 5 fixed protocol (BUSY/VALID/TAG_READY, alternating enc/dec, `+ABORT=k` abandoned sessions). Plusargs `+LAT`, `+RLAT`, `+SEED` (printed), `+N`, `+PICK`. Monitors count dropped commands, check the key/J0 the core really used, compare CT/TAG per 32-bit word against the previous session's values (staleness), and print wrapper/core state histograms. |
| `tb/tb_dma.v`, `tb/axi_mem_model.v` | System test: real AXI DMA IP + accelerator + AXI4 memory model with protocol checks and random backpressure. |
| `cosim/cosim_main.cpp` | Verilator harness: AXI-Lite master with configurable latency; real `aes_gcm_hw.c` and `aes_gcm_dma.c` linked in; AXIS stream model; AXI DMA simple-mode register model. |
| `scripts/gen_vectors.py` | 16-byte vectors (NIST TC14, legacy NZ1/NZ2, random non-zero keys), oracle self-check against TC13/TC14. |
| `scripts/import_kat.py`, `scripts/fetch_kat.sh` | Download and filter NIST CAVP + Wycheproof; random edge-length vectors; every kept valid vector re-checked with pyca. |
| `scripts/gen_dma_vectors.py` | Packs a vector subset for `tb_dma.v` (`$readmemh`). |
| `scripts/sim.sh`, `regress.sh` | XSim compile/run; regression matrix with pass/fail/xfail summary (`regress.sh xsim` or `verilator`). |
| `scripts/verilator.sh`, `cosim.sh` | Verilator builds (testbench; HAL co-simulation, `VEC=` selects the vector file). |
| `scripts/sim_dma.sh`, `mk_axi_dma_ip.tcl` | Generate the AXI DMA IP simulation model and run `tb_dma.v`. |

## 6. Final register map (AXI-Lite, base 0xA0000000)

No existing offset or bit position moved. New items are additive.

| Offset | Name | Access | Meaning |
|---|---|---|---|
| 0x00-0x1C | KEY0-7 | W | AES-256 key, KEY0 = most significant word. Latched by INIT. |
| 0x20-0x2C | BLOCK0-3 | W / R | AXI-Lite path: input block / result of the last NEXT. |
| 0x30-0x3C | NONCE0-3 | W | IV (NONCE0-2), NONCE3 = 1. Latched by INIT. |
| 0x40 | CTRL | W | bit0 INIT, bit1 NEXT, bit2 DONE (rising edges, queued); **bit3 DECRYPT** (with INIT, not edge-detected); **bit4 STREAM** (rising edge) |
| 0x44 | STATUS | R | bit0 READY = !BUSY (*was* raw AES ready); bit1 VALID (*now* fresh: cleared by NEXT/INIT); bit2 TAG_READY (*now* fresh: cleared by DONE/STREAM/INIT); bit3 TAG_OK = 0; **bit4 BUSY**; **bit5 ERR** (cleared by INIT) |
| 0x48-0x54 | TAG0-3 | R | Tag of the last DONE / STREAM. |
| 0x58-0x64 | TAG_IN0-3 | W | Unchanged, unused (copied to the core at INIT; tag comparison is done in the HAL). |
| **0x68** | **BLKCFG** | W/R | [3:0] valid bytes (0 = 16), [8] AAD block. Sampled at NEXT. Reset 0 = full data block. |
| **0x6C** | **AAD_LEN** | W/R | Stream mode AAD length in bytes. |
| **0x70** | **MSG_LEN** | W/R | Stream mode message length in bytes. |

Stream ports (128-bit, clocked by `s00_axi_aclk`): input = AAD padded to 16 B, then the message padded to 16 B; output = ceil(MSG_LEN/16) blocks (zero padded) + one tag beat with `tlast`; `tkeep` always 0xFFFF.

## 7. Decisions and justifications

7.1 **Trust the code over the docs; don't guess missing inputs.** The handoffs were missing, so nothing from them was assumed. The first plan stopped and asked for the files instead of reconstructing them. Board symptoms were treated as hints, and every claim was traced to a simulation log.

7.2 **`aes_gcm_regs.h` left unchanged; new values defined locally under `#ifndef`, proposed header change as a patch.** The brief calls the header "a hard contract between two people". An attempted edit was blocked by the session's permission policy as a change to a shared resource, and that block was respected rather than worked around. Alternatives: edit it anyway (rejected), or leave the HAL unable to use the fixes (rejected). The guards become no-ops once the patch is applied.

7.3 **Decrypt goes in `gcm_core.v`.** The question was gcm.v vs gcm_core.v. CTR mode is identical in both directions; only the GHASH input differs, and that selection lives in the core datapath. `gcm.v` already carried a CONFIG enc/dec bit to the core, but nothing used it.

7.4 **Direction bit in CTRL[3], sampled at INIT.** Alternatives: a new MODE register (one more access per operation, new offset), or reusing NONCE3 bits (hacky). CTRL[3] was unused, it is set in the same write as INIT, and it is not edge-detected, so writing it alone does nothing.

7.5 **Tag comparison in the HAL, not in hardware.** The HAL already compares in constant time. `gcm.v` shares `tag_reg` between the input tag and the computed tag (it overwrites one with the other), so a hardware comparison would need more RTL. TAG_IN0-3 stay as unused registers.

7.6 **Fix the handshake in hardware (queued commands, fresh STATUS), not only in the HAL.** A HAL cannot be made correct on the old RTL: no STATUS bit meant "init finished" or "tag finished", and pulses arriving while busy were lost. Alternatives: fixed `usleep` delays (timing-dependent, hides bugs), or a strict "reject while busy" protocol (pushes retries onto software). Queuing makes any polling order safe.

7.7 **READY redefined as !BUSY; VALID/TAG_READY as wrapper flags.** The header already documented READY as "core is idle and ready", so the new meaning matches the documentation. The flags are cleared combinationally by the command pulse, and an AXI read takes at least two cycles after the write response, so a poll can never see the old value. Side effect: the committed HAL's "poll READY after DONE" became safe too (MODE=3 passes at all latencies).

7.8 **Core accepts INIT in `CTRL_WAIT_AES`.** Without it, one abandoned operation locks the old key in (finding 4). Restarting from WAIT_AES is safe because AES and GHASH are idle in that state.

7.9 **ERR bit for NEXT/DONE/STREAM without a session or when the core never responds.** The alternative was to let the wrapper wait forever, which would hang the bus master and need a reset.

7.10 **SW fallback first, then full hardware GCM.** First fix round: the RTL could only do one block without AAD, so the HAL refused anything else and `hal.c` fell back to software. That was correct but slow. Second round, at the user's request: full GCM in hardware. It turned out to be cheap because the core already advanced the counter per block; only the length block, the per-block masking and an AAD path were missing (+195 LUT, +154 FF). The fallback hook stays for oversize DMA requests.

7.11 **Per-block BLKCFG register (AXI-Lite path) instead of total lengths.** The AXI-Lite HAL already sends block by block, so per-block attributes need no length bookkeeping in the wrapper. The length block is accumulated in the core, which works the same for both paths. Reset value 0 reproduces the old behaviour, so old software keeps working.

7.12 **`busy` includes `ghash_init_reg`.** `gcm_core` registers `ghash_init` and `ghash_h0` one cycle late (an earlier fix for hardware timing). A NEXT in the first WAIT_AES cycle would GHASH with H not yet loaded. Over AXI-Lite that cannot happen (the block writes take longer), but a DMA stream can start immediately.

7.13 **Stream mode inside the existing wrapper rather than a new module.** It reuses the core-access states (BLOCK0-3, BLKCFG, NEXT, WAIT, read-back, DONE, tag read) and the same control registers, and both paths can be used operation by operation. Cost: about 320 LUT. A separate stream top would duplicate the control logic.

7.14 **128-bit stream; byte swap in hardware; tag as the last output beat.** 128 bits = one GCM block per beat; the AXI DMA supports 128-bit streams and the KR260 HP ports are 128-bit. With the byte swap in hardware, the buffer is plain memory order and software needs no swapping. The tag after the data matches libsodium's `ct || tag` layout, and a single S2MM transfer captures everything.

7.15 **Full `tkeep` on every output beat; padding bytes zero.** Based on the AXI DMA rule (PG021) that only the `tlast` beat may have a partial `tkeep`. The real-IP control run later showed this configuration tolerated a partial `tkeep` (it left those bytes unwritten), so the change is about staying inside documented behaviour, not about a reproduced failure (see section 14).

7.16 **Xilinx AXI DMA IP, simple mode, 64-bit addresses, 26-bit length, no DRE.** It was the user's choice, and it was verified in simulation with the real IP before any board work. Simple mode = one contiguous buffer per direction, which matches u-dma-buf. 64-bit addressing because KR260 DDR also exists above 4 GB (`0x8_0000_0000`), so CMA could hand out such an address; the test deliberately uses buffers there. 26 bits allows 64 MB per transfer. DRE (unaligned addresses) is unnecessary because the HAL aligns buffers to 16/64 bytes.

7.17 **u-dma-buf + HP0 (uncached) to start.** The user's choice ("simple buffer option, revisit later"). It needs no kernel code and no cache maintenance, and it cannot produce stale-cache bugs. Cost: one copy in and one copy out, plus uncached CPU access, which is small next to the core's ~15 MB/s. HPC0 (coherent) or a dmaengine kernel driver can come later without RTL changes.

7.18 **DMA HAL in its own file and header; routing unchanged.** It doesn't touch the shared `hal.h`, and the board can run both backends side by side (`hal_hw_test`) before one becomes the default.

7.19 **Wipe the shared DMA buffer after each operation.** Any process with access to `/dev/udmabuf0` can read it, so plaintext must not stay there.

7.20 **Independent oracle: pyca/cryptography, not the project's golden model.** Using the code under test, or a model written by the same team, as the only reference risks shared mistakes. The oracle was self-checked against NIST TC13/TC14 from `golden/vectors.txt` and reproduced the legacy testbench's NZ1/NZ2 values. On the board the reference is OpenSSL EVP, which is independent of libsodium's ARM support.

7.21 **Official vectors where possible.** NIST CAVP (`gcmEncryptExtIV256.rsp`, `gcmDecrypt256.rsp`) and Wycheproof (`aes_gcm_test.json`) were downloaded into separate directories and treated as data only. Kept: AES-256, 96-bit IV, 128-bit tag, all byte-aligned AAD/message lengths. Every exclusion was counted with its reason (section 8). The earlier handoff claim "every AES-256 PTlen=128 group has AADlen=160" is **false**: CAVP has PT ∈ {0, 104, 128, 256, 408} bits × AAD ∈ {0, 128, 160, 384, 720} bits, 15 vectors each, for IV 96 / tag 128.

7.22 **Run the real HAL C code against the RTL (co-simulation)** instead of only re-implementing its sequence in HDL. The HAL itself was in question. A negative control proved the harness catches the race: the fixed HAL on pre-fix RTL fails 204/311 checks at 0 latency.

7.23 **Verilator alongside XSim.** Verilator is 2-state and fast, and it lets C code run against the RTL. XSim is 4-state (X propagation) and runs the vendor IP. Both run the same testbench; a disagreement between them showed up a testbench bug (section 14).

7.24 **Commit discipline.** Local branch only, one commit per bug with its test, baseline commit of the untouched RTL first. No push, because publishing was not requested.

## 8. Verification summary

| Test | Result |
|---|---|
| HDL regression `regress.sh xsim` / `verilator` (15 rows: legacy order, fixed protocol at latency 0/1/5/13/40 and random, aborted sessions, identical sessions, random order, decrypt; 2 xfail rows replaying the committed HAL) | 13 pass, 0 fail, 2 expected fail, in both simulators |
| Co-sim, real `aes_gcm_hw.c`, 16-byte suite (51 vectors x encrypt, decrypt, tampered tag, seq != 0) | 308/308 at latency 0, 13, random(30) |
| Co-sim, all 880 variable-length vectors: AXI-Lite HAL + stream model + DMA HAL (`aes_gcm_dma.c` on the AXI DMA register model) | 4629/4629 checks, no stalls and with 30 % stalls/gaps (seed 77) |
| Real Xilinx AXI DMA 7.1 + accelerator + memory model, 205 vectors (153 encrypt + 205 decrypt), back to back, buffers above 4 GB | 358/358 at 25 % and 0 % memory backpressure, 0 DMA errors, 0 AXI protocol errors |
| Negative control: fixed HAL vs RTL before the handshake fix | 204/311 fail at latency 0 (the harness detects the race) |
| Control: real AXI DMA vs stream RTL before the full-`tkeep` change | data and tag correct; strobed-off pad bytes left unwritten (10 strict pad-check fails) |
| Vivado 2022.1 out-of-context synthesis, xck26-sfvc784-2LV-c, 10 ns clock | baseline WNS +7.549 ns, 4567 LUT / 5491 FF; after full GCM WNS +6.911 ns, 4762 / 5645; after stream mode WNS +6.911 ns, 5081 / 5907; no latches, no multi-driven nets; 0 BRAM, 0 DSP. These are post-synthesis estimates; place-and-route still to be checked in the real project. |
| Board builds (`-Werror`, WSL gcc 13) | `aes_gcm_hw.c`, `aes_gcm_dma.c`, `hal.c`, `hal_hw_test.c` (linked with `-lcrypto`) |
| `hal_hw_test` on the board | **not run** |

Vector import counts (`import_kat.py`): kept 880 = CAVP-enc 375 valid; CAVP-dec 184 valid + 191 invalid; Wycheproof 39 valid + 27 invalid; random 64. Dropped:
- CAVP-enc and CAVP-dec each: IV ≠ 96 bit 5250, tags of 32/64/96/104/112/120 bits 375 each;
- Wycheproof: keysize 128 (108), keysize 192 (103), IV ≠ 96 bit (39 across 14 sizes from 0 to 2056 bits).

The longest AAD and message in the set are 513 bytes each.

## 9. Performance, and the speed-up plan (deferred until the AXI/DMA path is good to go)

### 9.1 Measured (Verilator co-simulation, 4 KiB message, 100 MHz)

| Path | Cycles per 16-byte block | Throughput |
|---|---|---|
| HAL over AXI-Lite, 0 idle bus cycles per access | 139 | ~11.5 MB/s |
| HAL over AXI-Lite, 20 idle bus cycles per access | 348 | ~4.6 MB/s |
| Stream mode (what the DMA feeds), no stalls | 106 | ~15.1 MB/s |
| Core alone (73 AES + 17 GHASH + control, from the state histograms) | ~92 | ~17 MB/s ceiling |

The real PS-to-PL latency is unknown until it is measured on the board. The DMA also frees the CPU, which matters as much as raw speed.

### 9.2 Where the time goes

- The Secworks AES core does SubBytes through a 32-bit S-box path, about 5 cycles per round, so an AES-256 block takes 73 cycles.
- GHASH then takes 16 cycles (8 bits per cycle), and nothing overlaps: AES, then GHASH, then the next block.
- The stream wrapper adds about 14 cycles per block (writing the block words into `gcm.v` over its 32-bit internal bus, BLKCFG, NEXT, reading 4 words back, the push).

### 9.3 Options

| Step | Change | Est. cycles/block | Est. at 100 MHz | Cost / risk |
|---|---|---|---|---|
| now | as built | 106 | 15 MB/s | — |
| A | Overlap GHASH(i) with AES(i+1); feed the core 128 bits at once instead of 4 x 32-bit writes | ~75 | ~21 MB/s | small FSM changes |
| **B** | **AES: full 128-bit round per cycle (16 S-boxes); GHASH: 32 bits per cycle (4 cycles); overlap** | **~16-20** | **~80-100 MB/s** | moderate: about 4x the S-box area plus round-key storage; the key schedule can stay as is |
| C | Raise the PL clock (post-synthesis slack is 6.9 ns at 10 ns) | scales with clock | e.g. ~150-200 MB/s with B | needs a place-and-route check at the new clock |
| D | Fully unrolled, pipelined AES-256 (14 stages, one block per cycle) plus one-cycle GHASH (a 128x128 GF multiplier, or 4 multipliers with precomputed H, H², H³, H⁴ for aggregated reduction) | ~1 | ~1.6 GB/s | large (tens of thousands of LUTs; the K26 has 117k), a real redesign; DMA/HP-port bandwidth becomes the limit |

All estimates are derived from the measured cycle counts. None of the variants has been built or synthesised.

Why not simply "pipeline AES"? CTR encryption pipelines trivially, because each keystream block depends only on the counter. GHASH does not: Y_i = (Y_{i-1} ⊕ C_i)·H is a serial chain. A pipelined AES only pays off once GHASH completes one block per cycle too, which is why D needs a different GHASH.

### 9.4 Recommendation

1. Finish the AXI-Lite and DMA board bring-up first (agreed).
2. On the board, measure the software baseline: `openssl speed -evp aes-256-gcm` and `hal_hw_test`'s throughput table. The A53 cores have AES/PMULL instructions, so a software GCM that uses them is likely faster than every option except D.
3. If hardware throughput matters for the thesis, do B then C (about 10x for moderate effort, same interfaces). Only consider D if the measurements show software beats B + C and a hardware win is needed.
4. Independent of speed: offload, CPU availability, and crypto agility (switching backends per session) are valid thesis arguments even when software is faster.

## 10. Sharing the DMA with another core (e.g. Keccak)

Yes, the same board can host both, and the current design does not block it.

| Option | How | Pros | Cons |
|---|---|---|---|
| **One AXI DMA per core (recommended)** | Keccak gets its own AXI DMA (simple mode); both DMAs' memory masters reach DDR through a SmartConnect into one HP port (or HP0 + HP1) | AES and Keccak run truly in parallel; HAL backends stay independent; no routing logic | One more DMA instance (its LUT/FF cost: check the Vivado utilization report) |
| Share one DMA through an AXI4-Stream Switch | The AXI4-Stream Switch IP with control-register routing selects AES or Keccak for MM2S, and back for S2MM | Saves a DMA | Only one core at a time; the HAL must set the route and hold a lock covering both cores; the switch's route must not change mid-packet |
| Multichannel / scatter-gather with TDEST | The DMA tags packets with TDEST and routes them | Flexible | Much more complex driver; not worth it here |

What a Keccak core needs, following the AES pattern:
- an AXI4-Stream wrapper with a length register and a START command, the input padded to the beat width, and the output (digest / XOF stream) with `tlast`;
- a control-register set on AXI-Lite;
- its own HAL backend.

Keccak's rate is 136 bytes for SHA3-256 and 168 bytes for SHAKE128, not a multiple of 16, so the wrapper does the repacking; the DMA does not care.

One caveat for post-quantum use: ML-KEM / ML-DSA call Keccak many times on short inputs. Each DMA operation costs tens of register accesses for setup, so for short inputs the setup can cost more than the hashing. Batching several Keccak calls per DMA transfer, or using AXI-Lite for tiny inputs, will matter more than raw core speed. Measure before deciding.

Concurrency in software: the HAL currently has **no locking**. With two cores, or several threads using one core, each backend needs a process-wide lock (e.g. `flock` on a lock file per device), and each DMA needs its own u-dma-buf buffer (`udmabuf0`, `udmabuf1`).

## 11. Known limitations and open items

1. **Board not tested.** Everything above is simulation plus synthesis estimates.
2. **`aes_gcm_regs.h` patch** needs sign-off from both owners (`git apply docs/aes_gcm_regs_h.patch`); afterwards the `#ifndef` blocks in `aes_gcm_hw.c` / `aes_gcm_dma.c` can be removed.
3. **`hal.c` routing**: `BACKEND_HW` still goes to the AXI-Lite backend; switch it to DMA after the board test, possibly with a size threshold (AXI-Lite for tiny messages).
4. **No locking** in the HAL (see section 10).
5. **Not supported in hardware**: IVs other than 96 bits (would need GHASH-based J0 derivation) and tags shorter than 128 bits (the HAL could compare a truncated tag, but the libsodium-compatible API uses 16 bytes). The GCM IV-reuse limit is the caller's responsibility (the HAL derives IV = seed XOR seq_num).
6. **Coverage** (line/branch/FSM) was deferred at the user's request. The testbenches print wrapper and core state-visit histograms as a start.
7. **Original-brief items not done**: the handoff-vs-handoff and handoff-vs-code diffs (no handoff files exist), the SystemVerilog assertion file for the new design (the legacy `gcm_assertions.sv` is unchanged), `docs/aes_gcm_test_plan.md`, and the AAD design proposal (superseded: AAD is now implemented).
8. **Timing**: post-synthesis only; run implementation (place and route) in the real project and check WNS/WHS with the AXI DMA and interconnect included.
9. **`AES_GCM_DMA_BASE`** is a placeholder (`0xA0010000`) until Vivado assigns the address.
10. **libsodium AES-GCM availability on the board** (section 4, B5): to be checked; if unavailable, `aes_gcm_sw.c` cannot work on the board and should use OpenSSL instead, or the HAL should check `crypto_aead_aes256gcm_is_available()` and report it.

## 12. What to do next

### 12.1 Review and share

1. In `C:\Users\admin\Desktop\PQ-aes-hal`, read `git log --stat origin/hal..HEAD` and this document.
2. Decide whether to push `investigate/aes-gcm` and open a PR (nothing has been pushed).
3. Agree the `aes_gcm_regs.h` patch with the HAL partner and apply it.

### 12.2 Vivado (block design and bitstream)

1. Copy `hw/aes_gcm/rtl/*.v` into the IP's source folder and re-package `gcm_axi_v1_0` (IP Packager: "Merge changes from File Groups", "Ports and Interfaces"). The packager should infer `s_axis` and `m_axis` as AXI4-Stream from the port names; associate both with `s00_axi_aclk` and `s00_axi_aresetn`.
2. In `gcm_bd`, upgrade the IP and add an AXI Direct Memory Access with exactly the settings in `hw/aes_gcm/scripts/mk_axi_dma_ip.tcl`: scatter-gather off; address width 64; buffer length register 26 bits; MM2S and S2MM both with memory-map width 128, stream width 128 and max burst 16; DRE off.
3. Connect DMA `M_AXIS_MM2S → gcm s_axis` and `gcm m_axis → DMA S_AXIS_S2MM`. Put the DMA's `S_AXI_LITE` on the existing control interconnect. Enable `S_AXI_HP0_FPD` on the Zynq UltraScale+ block and connect the DMA's `M_AXI_MM2S`/`M_AXI_S2MM` to it through a SmartConnect. All on the same clock (pl_clk0) and reset as the accelerator. Optionally wire `s2mm_introut`/`mm2s_introut` to `pl_ps_irq0` (the HAL polls, so interrupts are not required).
4. Address Editor: note the DMA address and set `AES_GCM_DMA_BASE` in `hal/aes_gcm_dma.h`.
5. Run synthesis and implementation; check timing (WNS/WHS > 0) and utilization; generate the bitstream and export the hardware (XSA) for the device tree overlay.

### 12.3 Board (KR260)

1. Load the new bitstream/overlay as before.
2. Build and load **u-dma-buf** for the board's kernel (out-of-tree module, github.com/ikwzm/udmabuf), e.g. `sudo insmod u-dma-buf.ko udmabuf0=1048576` (1 MiB). Check that `/dev/udmabuf0` and `/sys/class/u-dma-buf/udmabuf0/phys_addr` exist. CMA must be large enough (kernel `cma=` boot parameter) if the module fails to allocate.
3. Check libsodium and get the software speed baseline:
   - `openssl speed -evp aes-256-gcm`
   - build `hal_hw_test` with `-DHAVE_SODIUM -lsodium` and look at the first lines it prints.
4. Build and run the board test (in `hal/`):
   ```
   gcc -O2 -Wall -o hal_hw_test hal_hw_test.c aes_gcm_hw.c aes_gcm_dma.c -lcrypto -DHAVE_SODIUM -lsodium
   sudo ./hal_hw_test 200 1                 # both backends
   sudo ./hal_hw_test 200 1 --no-dma        # AXI-Lite only (works without u-dma-buf)
   ```
   Start with `--no-dma`: it validates the RTL fixes without any DMA setup. Then run with the DMA. Keep the printed seed for any failure.
5. Send back: the full `hal_hw_test` output (pass/fail counts, any FAIL lines with their first bad word, the throughput table), `openssl speed`, the libsodium availability line, and the post-route timing summary.

### 12.4 After the board run

- If anything fails: the seed replays it, and the same vector can be run in co-simulation (`scripts/cosim.sh`) to see whether it's a board/integration issue or an RTL/HAL issue.
- If everything passes: switch `hal.c` to the DMA backend, add locking, then decide on the speed-up (section 9.4) with the measured numbers.

## 13. File inventory (changed or new on this branch)

| Path | Status |
|---|---|
| `hal/aes_gcm_hw.c` | rewritten |
| `hal/hal.c` | SW fallback on UNSUPPORTED |
| `hal/aes_gcm_dma.c`, `hal/aes_gcm_dma.h` | new |
| `hal/hal_hw_test.c` | new, not run |
| `hal/aes_gcm_regs.h` | **unchanged** (patch in docs) |
| `hw/aes_gcm/rtl/gcm_core.v`, `gcm.v`, `gcm_axi_v1_0_S00_AXI.v`, `gcm_axi_v1_0.v`, `aes_key_mem.v` | changed (section 5.1) |
| `hw/aes_gcm/rtl/aes_core.v`, `aes_encipher_block.v`, `aes_sbox.v`, `gcm_ghash.v` | imported, unchanged |
| `hw/aes_gcm/tb/tb_hal_axi.v`, `tb_dma.v`, `axi_mem_model.v` | new |
| `hw/aes_gcm/tb_legacy/tb_gcm_axi.v`, `gcm_assertions.sv` | imported, unchanged |
| `hw/aes_gcm/cosim/cosim_main.cpp` | new |
| `hw/aes_gcm/scripts/*` | new (section 5.3) |
| `docs/aes_gcm_rtl_investigation.md`, `aes_gcm_dma_design.md`, `aes_gcm_regs_h.patch`, `aes_gcm_session_changes.md` | new |

## 14. Mistakes and corrections during the session

Recorded so the evidence can be judged fairly.

- **Plusarg seed printing**: the testbench first printed the seed after `$random` had advanced it, so the printed value would not replay. Fixed to print the start seed.
- **Verilator vs XSim disagreement**: one regression row failed only in Verilator (16/64). Cause: the testbench detected the end of the vector table by looking for X, which does not exist in a 2-state simulator, so empty entries were run as all-zero vectors (the RTL even computed those correctly). Fixed with an all-ones sentinel. This was a testbench bug, not an RTL bug.
- **`tkeep` control result**: the full-`tkeep` change (d010c83) was made because of the AXI DMA documentation (PG021). A later control run with the real IP showed the configured DMA *tolerated* the earlier partial-`tkeep` output (data and tag correct, padding bytes left unwritten). So d010c83 is a compliance change, not a fix for a reproduced failure.
- **A wipe that could overflow**: a first version of the DMA encrypt path wiped the buffer even when the request had been rejected as too large. Corrected before commit (wipe only after a size-checked, used buffer).
- **Commit message date**: the baseline commit message first said 2025 and was amended to 2026 before anything else was committed.
- **A `sed` edit** deleted two `case` labels in the wrapper. It was caught by a compile error and repaired before commit; the affected regression results came from the previous, correct compile.
- **Stale cosim expectation**: after the HAL started wiping `pt_out` on failure, the old "output untouched" check failed 51 times; the check was updated to "wiped".

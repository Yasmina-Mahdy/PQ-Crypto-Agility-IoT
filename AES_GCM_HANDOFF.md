# AES-256-GCM hardware accelerator: complete handoff

This is the single document to read before continuing the AES-GCM accelerator work. It assumes **no prior knowledge** of the project, the files, the tools or what was done before. Everything stated here was observed in the files, in simulation logs or in tool output; anything not verified is labelled **hypothesis** or **not verified**.

Last updated: 2026-10-22. Branch `investigate/aes-gcm`, pushed to GitHub on 2026-10-22 (https://github.com/Yasmina-Mahdy/PQ-Crypto-Agility-IoT/tree/investigate/aes-gcm).

**Step-by-step board bring-up instructions (Vivado → board test): `docs/BOARD_BRINGUP.md`.**

Other documents with overlapping detail (this one supersedes them where they disagree):

- `docs/aes_gcm_session_changes.md`: per-session change record
- `docs/aes_gcm_rtl_investigation.md`: first bug investigation (findings table)
- `docs/aes_gcm_dma_design.md`: DMA architecture
- `docs/aes_gcm_regs_h.patch`: proposed change to the shared register header

---

## Contents

- Part 0. Status in one page
- Part A. General knowledge
  - A1. Project context
  - A2. Glossary
  - A3. Machines, paths and tools
  - A4. Git: repositories, branches, worktree
  - A5. Repository layout (whole repo)
  - A6. The AES-GCM subsystem, file by file
  - A7. How the hardware works (data flow, state machines, cycle counts)
  - A8. Interfaces: registers, protocols, byte order, buffers
  - A9. Dependencies (build, link, tools)
- Part B. Everything that was done
  - B1. Starting point and what was missing
  - B2. Root causes of the board failures (with evidence)
  - B3. Fixes and features, one by one (what, why, files, alternatives rejected)
  - B4. Decisions log
  - B5. Verification that exists, and how to run it
  - B6. What is NOT verified
  - B7. Test plan going forward (simulation vs board, in order)
  - B8. Future decisions and roadmap
  - B9. Known issues, risks, environment gotchas
  - B10. Mistakes made during the work, and corrections
- Appendix 1. Commit list
- Appendix 2. Command quick reference
- Appendix 3. Numbers referenced in this document

---

# Part 0. Status in one page

**What the thing is.** An AES-256-GCM encryption/decryption accelerator in the programmable logic (PL) of an AMD Kria KR260 board, controlled by software on the ARM cores (PS). It is part of an undergraduate thesis on a post-quantum "crypto-agility" IoT security gateway.

**What was wrong.** On the board the accelerator gave wrong results ("the round key works only once", wrong tags, sometimes-OK), while the old simulation passed. Root causes were found and reproduced in simulation:
1. The software (HAL) wrote the IV after the INIT command, so each operation used the previous operation's IV.
2. The RTL silently dropped commands that arrived while it was busy.
3. The RTL's STATUS bits were stale.
4. The core ignored INIT after an operation that never finished, keeping the old key.
5. Decryption computed the tag over the plaintext instead of the ciphertext.
6. Only one 16-byte block without AAD worked.

**What is done (all in simulation; nothing has run on the board yet).**
- All bugs above fixed in RTL and HAL.
- Full GCM in hardware: AAD, any message length, partial blocks, empty messages, encrypt and decrypt.
- New AXI4-Stream data path for DMA, verified with the **real Xilinx AXI DMA 7.1 IP** in simulation.
- HAL backends:
  - `hal/aes_gcm_hw.c`: register-by-register over AXI-Lite;
  - `hal/aes_gcm_dma.c`: through the AXI DMA with a u-dma-buf buffer.
  Both are tested as real C code against the RTL in a Verilator co-simulation.
- Board test program `hal/hal_hw_test.c`, written, compiled, **not run**.
- Evidence:
  - 880 official NIST CAVP / Wycheproof / random vectors pass in every path;
  - HDL regression 13 pass, 0 fail, 2 expected fail in two simulators;
  - out-of-context synthesis meets 100 MHz with ~6.9 ns slack (5107 LUT, 4.4 % of the K26).

**What to do next (in order; exact step-by-step in `docs/BOARD_BRINGUP.md`, summary in B7).**
1. Bitstream 1: the existing block design with only the new IP. Then run `sudo ./hal_hw_test 200 1 --no-dma` on the board.
2. Bitstream 2: add the AXI DMA, HP0 port and u-dma-buf. Then run `sudo ./hal_hw_test 200 1`.
3. Measure the software baseline (`openssl speed -evp aes-256-gcm`).
4. Then decide on speed-up work and integration.

**Important open integration facts (B8).**
- The application code does not call the HAL at all yet.
- On the branch this work is based on (`origin/hal`), the application uses ChaCha20-Poly1305, not AES-GCM. `origin/main` uses AES-256-GCM with the same IV scheme and the same `session_ctx_t`.
- The shared header `hal/aes_gcm_regs.h` is unchanged; the proposed change is a patch awaiting both owners' agreement.

---

# Part A. General knowledge

## A1. Project context

- **Repository**: `https://github.com/Yasmina-Mahdy/PQ-Crypto-Agility-IoT`. README: "Post-quantum cryptographic agility security gateway for IoT, implemented as HW/SW co-design on AMD Kria KR260."
- **Board**: AMD Kria KR260 (Zynq UltraScale+ MPSoC K26 SOM). FPGA part `xck26-sfvc784-2LV-c`, Vivado board part `xilinx.com:kr260_som:part0:1.0` (from `GCM_SIMULATION/gcm_sim/gcm_sim.xpr`).
  - PS: 4x Arm Cortex-A53 running Linux.
  - PL: the FPGA fabric where the accelerator lives.
- **The accelerator**:
  - core derived from Joachim Strömbergson's Secworks `aes` and `gcm` cores (`aes_core.v`, `aes_encipher_block.v`, `aes_key_mem.v`, `aes_sbox.v`, `gcm.v`, `gcm_core.v`, `gcm_ghash.v`);
  - modified by the project team;
  - wrapped in a Vivado-generated AXI4-Lite slave template (`gcm_axi_v1_0.v`, `gcm_axi_v1_0_S00_AXI.v`).
- **People/roles** as they appear in comments (no other information about them is available):
  - "Person B" wrote the RTL testbench (`hal/aes_gcm_hw.c` comments);
  - "Team C" calls the crypto API and "never calls libsodium or register writes directly" (`hal/hal.h`);
  - the brief says `aes_gcm_regs.h` is "a hard contract between two people" (the HAL author and the RTL author).
- **Clock**: the block design's reset block is named `gcm_bd_rst_ps8_0_99M`, which indicates a ~100 MHz PL clock (`pl_clk0`). All timing work here assumed 10 ns.
- **AXI base address of the accelerator**: `0xA0000000` (from `gcm_sim.srcs/sources_1/bd/gcm_bd/gcm_bd.bd`, offset `0x00A0000000`), matching `AES_GCM_BASE` in `hal/aes_gcm_regs.h`.

## A2. Glossary

| Term | Meaning here |
|---|---|
| AES-256 | Block cipher, 256-bit key, 14 rounds, 16-byte blocks |
| GCM | Galois/Counter Mode (NIST SP 800-38D): counter-mode encryption + GHASH authentication |
| IV / nonce | 96-bit (12-byte) initialisation vector. This design supports only 96-bit IVs |
| J0 | Pre-counter block = IV ‖ 0x00000001. E(K, J0) masks the tag. Data block i uses J0 + i (the first data block uses J0 + 1) |
| H | Hash subkey = AES(K, 0^128) |
| GHASH | Polynomial hash over GF(2^128): Y_i = (Y_{i-1} XOR X_i)·H over AAD blocks, ciphertext blocks, then the length block |
| Length block | 128-bit block len(AAD) ‖ len(CT), each 64-bit, in **bits** |
| AAD | Additional authenticated data: authenticated, not encrypted |
| Tag | 16-byte authentication tag = GHASH result XOR E(K, J0) |
| CT / PT | Ciphertext / plaintext |
| PS / PL | Processing System (ARM cores) / Programmable Logic (FPGA) |
| AXI4-Lite | Simple 32-bit register bus; the CPU reads/writes accelerator registers with it |
| AXI4-Stream (AXIS) | Point-to-point data stream: `tdata`, `tvalid`, `tready`, `tlast` (end of packet), `tkeep` (valid bytes) |
| AXI4 (full) | Memory bus with bursts; the DMA uses it to read/write DDR |
| DMA | Direct memory access engine. Here the Xilinx **AXI DMA 7.1** IP |
| MM2S / S2MM | AXI DMA channels: memory-to-stream (reads DDR, sends to the accelerator) / stream-to-memory (receives from the accelerator, writes DDR) |
| Simple mode | AXI DMA mode without scatter-gather: one contiguous buffer per channel, set by address + length registers |
| IOC | "Interrupt on complete" status bit (bit 12 of DMASR); set when a transfer finishes, cleared by writing 1 |
| HP0 / HPC0 | PS slave ports for PL masters to reach DDR. HP = not cache-coherent, HPC = coherent |
| u-dma-buf | Out-of-tree Linux kernel module (github.com/ikwzm/udmabuf) that allocates a physically contiguous buffer, exposes it as `/dev/udmabufN` and its physical address in sysfs |
| CMA | Linux contiguous memory allocator; u-dma-buf allocates from it |
| HAL | Hardware abstraction layer: `hal/` C code that routes AES-GCM to software (libsodium) or hardware |
| RTL / HDL | The hardware description (Verilog source files) |
| XSim | Vivado's simulator (4-state: models X/Z) |
| Verilator | Open-source simulator that compiles HDL to C++ (2-state: no X) |
| Co-simulation (cosim) | The real HAL C code linked with the Verilator model, so C register accesses become simulated AXI transactions |
| Oracle | Independent reference implementation for expected values (pyca/cryptography; on the board, OpenSSL) |
| CAVP | NIST Cryptographic Algorithm Validation Program test vectors (`gcmtestvectors.zip`) |
| Wycheproof | Google/C2SP test vectors including invalid cases (`aes_gcm_test.json`) |
| OOC synthesis | Out-of-context synthesis of the accelerator alone (no block design) to estimate timing/area |
| WNS | Worst negative slack: >0 means timing is met; here at a 10 ns period |
| xfail | Regression row expected to fail (documents a known defect outside the RTL) |

## A3. Machines, paths and tools

All work was done on one Windows 11 PC (user `admin`).

| What | Where / version |
|---|---|
| Git worktree with all this work | `C:\Users\admin\Desktop\PQ-aes-hal` (Git Bash: `/c/Users/admin/Desktop/PQ-aes-hal`; WSL: `/mnt/c/Users/admin/Desktop/PQ-aes-hal`) |
| User's main clone of the repo | `C:\Users\admin\Desktop\PQ-Crypto-Agility-IoT` (branch `fix/signature`; has an untracked `extern/oqs-provider/`; not modified by this work) |
| Original simulation folder (not a git repo; only read, never modified) | `C:\Users\admin\Desktop\GCM_SIMULATION` |
| Older snapshot (Sep 17-23 2026; only read) | `C:\Users\admin\Desktop\GCM` |
| Vivado / XSim / xcrg | 2022.1 at `C:\Xilinx\Vivado\2022.1\bin` (not on PATH; scripts call `cmd //c ...\xvlog.bat` etc.). Vitis HLS also installed at `C:\Xilinx\Vitis_HLS` |
| WSL | Ubuntu 24.04.4 LTS, distro name `Ubuntu`, user home `/home/g1` |
| Verilator | 5.020 (Debian package), user-local install in WSL `~/vl` (see B9.1) |
| C/C++ in WSL | gcc 13.3 (system), g++ 13 (user-local in `~/vl`), OpenSSL headers present, **libsodium headers not present** |
| Python (Windows) | 3.12.10 at `C:\Users\admin\AppData\Local\Programs\Python\Python312`, pyca/cryptography 49.0.0 |
| Python (WSL) | 3.12.3, pyca/cryptography 41.0.7 |
| Not installed | Icarus Verilog, Docker, `make` on PATH (Vivado ships `mingw32-make`, unused), pynacl |
| The board | not accessible from this PC; nothing was run on it |

## A4. Git: repositories, branches, worktree

- Remote branches of interest:
  - `origin/hal`: the only branch with `hal/` and `golden/` (commits 9aa2718 "Add AES-256 golden reference model (Days 1-4)", 37dc0be "Add Crypto HAL skeleton (Day 5)", c88eb56 "replacing hw stubs with actual code - needs some confirmations before running").
  - `origin/main`: no `hal/`, no `golden/`, no RTL.
  - Other remote branches: `Crypto-APIs`, `Risk-Assessment`, `Session-Management`, `Signature`, `aes-golden-model` (has `golden/`), `deploy`, `feat/*`, `fix/signature`, `integration/risk-negotiation`, `kem-kdf`, `refactor/wolfssl`, `risk/redesign-risk-arch`.
- `origin/hal` vs `origin/main`: merge base `ce87205`; `origin/hal` is 3 commits ahead and 19 behind `origin/main`.
- **The RTL was not in any git repository** before this work (it lived only in `GCM_SIMULATION`, which is not a repo). It is now committed under `hw/aes_gcm/rtl/` on the work branch.
- Work branch: `investigate/aes-gcm`, created from `origin/hal` with `git worktree add -b investigate/aes-gcm ../PQ-aes-hal origin/hal`. The worktree shares the `.git` of the main clone. **Pushed** to GitHub as the new branch `investigate/aes-gcm` on 2026-10-22, at the user's request so the board tester can work from GitHub only; no other branch was touched, no merge, no PR. List the work with `git log --stat origin/hal..investigate/aes-gcm`.
- Line endings: the main clone checks out some files with CRLF (Git autocrlf). Shell scripts under `hw/aes_gcm` are forced to LF by `hw/aes_gcm/.gitattributes` (`*.sh text eol=lf`). `hw/aes_gcm/.gitignore` ignores `build/`.

## A5. Repository layout (whole repo, as on the work branch)

Only the AES-GCM parts were examined in depth. The rest is described from file names, build files and READMEs and was **not reviewed**.

| Path | What it is | Touched by this work? |
|---|---|---|
| `README.md` | Build instructions for liboqs/libsodium submodules | no |
| `Makefile` | Builds `server`, `gateway`, `test_risk`, `realtest` with `gcc -std=c11`. Links static libsodium (`extern/libsodium/install`) and liboqs, dynamic libcrypto. **Does not build `hal/`** | no |
| `CMakeLists.txt` | `add_subdirectory(Crypto, ca, risk_engine)` | no |
| `gateway.c`, `server.c`, `test_realnet.c`, `test_risk.c`, `gateway_dbg` | Application (gateway/server) and tests | no |
| `Crypto/` | Crypto API: `src/crypto_api.c` (built by the Makefile), `src/kdf.c`, `src/kem.c`, `src/utils.c`, `include/crypto_api.h`, `tests/`. There is also an older duplicate `Crypto/crypto_api.c` at the folder root. On this branch `src/crypto_api.c` uses **ChaCha20-Poly1305** for `aead_encrypt/decrypt`; see B8.7 | no |
| `session-management/session_ctx.h` | `session_ctx_t`: per-session keys `aes_key_enc/dec[32]`, `iv_seed_enc/dec[12]`, `seq_num_enc/dec`, `backend` (`BACKEND_SW`/`BACKEND_HW`) and others. Used by the HAL | no |
| `session-management/net_utils.h`, `protocol.h` | Networking/protocol headers | no |
| `ca/` | Local certificate authority | no |
| `risk_engine/` | Risk engine (library `librisk.a`, docs, tests) | no |
| `extern/liboqs`, `extern/libsodium` | Git submodules. libsodium pinned at `df8802b0` (source reports version **1.0.23**; it contains an `armcrypto` AES-GCM implementation for ARM) | no |
| `golden/` | Golden C model: `aes256_ecb.c/.h`, `aes256_gcm.c/.h` (standard GCM counter scheme), tests, `aes_vector_dump.c`, `vectors.txt` (FIPS-197 C.3, NIST TC13, TC14). Committed **x86-64** binaries `aes_test`, `gcm_test`, `aes_vector_dump` (do not run on the board) | no (only `vectors.txt` used as a reference value check) |
| `hal/` | HAL; see A6.2 | **yes** |
| `hw/aes_gcm/` | RTL, testbenches, co-simulation, scripts; see A6 | **new** |
| `docs/` | Documentation | **new** |
| `AES_GCM_HANDOFF.md` | This file | **new** |
| `et --hard 6e3b8c0` | 3613-byte file at the repo root, added in commit 5e4a2bc (2026-05-11, "Add risk engine test suite"). The name suggests an accidental redirect from a mistyped `git reset --hard 6e3b8c0`. Not touched | no |

## A6. The AES-GCM subsystem, file by file

### A6.1 RTL: `hw/aes_gcm/rtl/` (4127 lines total)

Module hierarchy (top to bottom):

```
gcm_axi_v1_0                 (IP top, Vivado template; passes ports through)
└─ gcm_axi_v1_0_S00_AXI      (AXI4-Lite slave + sequencing FSM + stream mode)
   └─ gcm                    (Secworks-style register-bus wrapper: cs/we/address/write_data/read_data)
      └─ gcm_core            (GCM control FSM, counter, length counters, tag)
         ├─ aes_core         (AES control: key init / encipher)
         │  ├─ aes_encipher_block   (rounds)
         │  ├─ aes_key_mem          (key expansion, 15 round keys)
         │  └─ aes_sbox             (shared S-box, 32-bit)
         └─ gcm_ghash        (GF(2^128) multiply, 8 bits/cycle, 16 cycles/block)
```

| File | Role | Changed in this work |
|---|---|---|
| `gcm_axi_v1_0.v` | IP top. AXI-Lite ports `s00_axi_*` (7-bit address, 32-bit data); new AXI4-Stream ports `s_axis_*` / `m_axis_*` passed through | yes (stream ports) |
| `gcm_axi_v1_0_S00_AXI.v` | AXI-Lite register file (`slv_reg0..28`), read mux, CTRL edge detection, command queue, STATUS generation, the sequencing FSM that drives the `gcm` register bus, and stream mode | yes (most changes) |
| `gcm.v` | Internal register bus (A8.3); holds key/nonce/block/tag registers and feeds `gcm_core`. Rewrites `ciphertext_reg` and `tag_reg` whenever the AES result is valid | yes (BLKCFG register, `core_status` port) |
| `gcm_core.v` | GCM control FSM (A7.2); counter `ctr_reg`, `j0_reg`, H latch, `ek_j0_reg`, `tag_final_reg`, AAD/CT bit counters, block masking, GHASH input select (encrypt/decrypt), `busy` / `in_session` outputs. **File is not valid UTF-8** (legacy-encoded comment characters): edit byte-preservingly (e.g. Python with `encoding='latin-1'`), never re-encode | yes |
| `gcm_ghash.v` | GHASH: `init` loads H and clears Y (`y_reg` is also cleared directly on `init`); `next` multiplies 8 bits per cycle for 16 cycles. Its round counter is never explicitly reset and relies on wrapping from 15 to 0 | yes: `` `default_nettype wire `` restored at the end (see B3.14) |
| `aes_core.v` | AES control FSM (IDLE/INIT/NEXT); `ready`, `result_valid`; shares the S-box between key memory and encipher | yes: `` `default_nettype wire `` restored at the end (see B3.14) |
| `aes_encipher_block.v` | AES rounds with a 32-bit S-box path (~5 cycles/round) | yes: `` `default_nettype wire `` restored at the end (see B3.14) |
| `aes_key_mem.v` | AES-128/256 key expansion into `key_mem[0..14]`; asynchronous reset (the rest of the design uses synchronous reset) | yes (removed 2 debug `$display` lines; `` `default_nettype wire `` restored at the end (see B3.14)) |
| `aes_sbox.v` | 4 parallel S-box lookups (32 bits) | yes: `` `default_nettype wire `` restored at the end (see B3.14) |

The copies in `GCM_SIMULATION/` and in the Vivado project's packaged IP (`gcm_sim/.../ipshared/44f2/`) are the **old** RTL. They were byte-identical to each other and to the baseline commit d77df4f, so that is what the current bitstream was built from.

### A6.2 HAL: `hal/`

| File | Role | Status |
|---|---|---|
| `hal.h` | Public API `hal_aes_gcm_encrypt/decrypt` (routes by `ctx->backend`), internal `_sw_` and `_hw_` prototypes, error codes (`CRYPTO_OK 0`, `GENERAL -1`, `INVALID -2`, `AUTH -3`, `BACKEND -4`, `UNSUPPORTED -5`). Includes `../session-management/session_ctx.h` | unchanged |
| `hal.c` | Router. `BACKEND_HW` → `hal_aes_gcm_hw_*` (AXI-Lite); if that returns `CRYPTO_ERR_UNSUPPORTED`, falls back to software. Otherwise software | changed (fallback) |
| `aes_gcm_sw.c` | Software backend: libsodium `crypto_aead_aes256gcm_*`; `build_iv` = IV seed XOR seq_num. Maps any decrypt failure to `CRYPTO_ERR_AUTH`. Does not call `crypto_aead_aes256gcm_is_available()` | unchanged |
| `aes_gcm_hw.c` | AXI-Lite hardware backend. Full GCM; register access via `wr()/rd()` (board: `/dev/mem` mmap of 4 KiB at `AES_GCM_BASE`; `-DAES_GCM_HW_SIM`: harness callbacks `aes_gcm_sim_read/write`) | rewritten |
| `aes_gcm_dma.c`, `aes_gcm_dma.h` | DMA hardware backend (stream mode + AXI DMA simple mode + u-dma-buf). Not yet called by `hal.c` | new |
| `aes_gcm_regs.h` | Register map (shared contract). **Unchanged.** Proposed update: `docs/aes_gcm_regs_h.patch` | unchanged |
| `hal_test.c` | Original test of the **software** path only (TC14 known vector, 32-byte round trip). Committed binary `hal_test` is x86-64 | unchanged |
| `hal_hw_test.c` | New board test of both hardware backends against OpenSSL (B7). **Not run** | new |

### A6.3 Tests, co-simulation, scripts: `hw/aes_gcm/`

| Path | What it does |
|---|---|
| `tb/tb_hal_axi.v` | Plain-Verilog self-checking testbench of the AXI wrapper over AXI-Lite. Replays HAL register sequences (modes in A6.4). Prints the seed; per-session CT/TAG checks per 32-bit word; staleness check against the previous session's values; monitors that count commands dropped by the wrapper (`W:`) and core (`C:`); checks the key and J0 the core actually latched; state-visit histograms of the wrapper and core FSMs (`HIST` lines). Stream ports tied off |
| `tb/tb_dma.v` | System testbench: the **real Xilinx AXI DMA 7.1 IP** + `gcm_axi_v1_0` + `axi_mem_model`. Two AXI-Lite masters (accelerator and DMA). Runs the `aes_gcm_dma.c` register sequence per vector; buffers at `0x8_0000_0000` / `0x8_0000_8000` (above 4 GB, exercises the `*_MSB` registers); output poisoned with 0xEE first. Strict checks (B5) |
| `tb/axi_mem_model.v` | Behavioural AXI4 memory (64 KiB, low address bits) for the DMA's two masters; random ready/valid stalls (`MEM_STALL` %); flags non-INCR bursts, size ≠ 16 B, wrong WLAST |
| `tb_legacy/tb_gcm_axi.v`, `tb_legacy/gcm_assertions.sv` | The original testbench (fixed 300-cycle waits, nonce before INIT) and SVA/covergroup module, imported unchanged. **Not part of the regression** and not re-run on the new RTL; `tb_hal_axi.v +MODE=0` reproduces its sequence |
| `cosim/cosim_main.cpp` | Verilator C++ harness around `gcm_axi_v1_0_S00_AXI`: AXI-Lite master (`aes_gcm_sim_read/write`, configurable latency and random gaps); links the real `aes_gcm_hw.c` and `aes_gcm_dma.c` compiled with `-DAES_GCM_HW_SIM`; an AXIS stream model; a behavioural **AXI DMA simple-mode register model** over a fake 64 KiB physical memory at `0x8_0000_0000` (`aes_gcm_sim_dma_read/write/buffer`). Suites in B5 |
| `scripts/gen_vectors.py` | Writes `build/vectors_enc.hex/.txt` (16-byte PT vectors: NIST TC14, legacy NZ1/NZ2, random non-zero keys). Self-checks the oracle against TC13/TC14 |
| `scripts/import_kat.py` | Parses CAVP `.rsp` and Wycheproof JSON, filters to what the HW supports, re-checks every valid vector with pyca, adds random edge-length vectors; writes `build/vectors_var.txt` (format: `SOURCE KEY IV AAD PT CT TAG valid/invalid`, `-` = empty) and prints the drop counts |
| `scripts/fetch_kat.sh` | Downloads CAVP + Wycheproof into `build/kat/` and runs `import_kat.py`. Verified 2026-10-22: reproduces exactly the 880 vectors used in all tests |
| `scripts/gen_dma_vectors.py` | Packs a subset of `vectors_var.txt` (one per CAVP length group and kind, all Wycheproof, all random = 205) into `dma_bytes.memh` / `dma_desc.memh` for `tb_dma.v` |
| `scripts/sim.sh` | XSim compile (`compile`) and run (`run "PLUSARGS" logname`) of `tb_hal_axi.v` |
| `scripts/regress.sh` | Regression matrix (15 rows) with PASS/FAIL/XFAIL/XPASS summary; `xsim` or `verilator` |
| `scripts/verilator.sh` | Verilator build/run of `tb_hal_axi.v` (`--binary --timing`) |
| `scripts/cosim.sh` | Builds the co-simulation (gcc for the two HAL files, Verilator for RTL + harness) and runs it: `cosim.sh [lat] [seed] [rand]`; `VEC=` selects the vector file; `RTL_DIR=` and `VL_OBJ=` override the RTL directory and build directory |
| `scripts/mk_axi_dma_ip.tcl` | Vivado batch: creates the AXI DMA IP with the exact settings intended for the board (A8.6) and exports its XSim model |
| `scripts/sim_dma.sh` | `ip`: runs `mk_axi_dma_ip.tcl` into `build/dma`; `run "PLUSARGS" [MEM_STALL]`: compiles the IP (once), the RTL and `tb_dma.v`, runs XSim, writes `build/dma_run.log`. `RTL_DIR=` overrides the RTL |
| `scripts/synth_ooc.tcl`, `scripts/synth.sh` | Out-of-context synthesis + timing of the accelerator (`gcm_axi_v1_0_S00_AXI`) for xck26 at 10 ns; reports into `build/synth/` |
| `vivado/repackage_ip.tcl` | Re-packages the `gcm_axi_v1_0` IP in its IP repository folder (the folder with `component.xml`): merges files and ports, makes `s_axis`/`m_axis` AXI4-Stream interfaces, `ASSOCIATED_BUSIF = s00_axi:s_axis:m_axis`, bumps the revision. Creates a throwaway host project if none is open |
| `vivado/bd_stage1_upgrade.tcl` | In the open `gcm_sim` project: upgrades the IP instance in `gcm_bd`, checks the new interfaces and the unchanged address `0xA0000000`, validates |
| `vivado/bd_stage2_add_dma.tcl` | Adds AXI DMA 7.1 (settings as in simulation), SmartConnect, HP0 port (128 bit), interconnect master, connections, DMA at `0xA0010000`/64K, validates |
| `vivado/build_bitstream.tcl` | Synth + impl + `.bit` + `.bin` + `.xsa`, WNS/WHS check, optional copy to `OUT_DIR` |
| `vivado/bringup_build.tcl` | Batch driver: open project, set IP repository path, stage 1 [+ stage 2], build |
| `vivado/create_project_from_scratch.tcl` | **Fallback only**: brand-new project + block design (KR260 board preset PS, interconnect, reset, accelerator at `0xA0000000`, same block names as the original), HDL wrapper generated and set as top, optional stage 2, build. For when the existing `gcm_sim` project is lost or broken |
| `build/` (git-ignored) | Generated: vectors, logs, `dma/` (Vivado IP project + XSim export), `kat/` downloads, `synth/` |

WSL build directories (outside the repo): `~/vl/obj_gcm` (testbench), `~/vl/obj_cosim` (co-simulation), `~/vl/obj_cosim_neg` (negative-control build).

### A6.4 `tb_hal_axi.v` modes and plusargs

| Mode | Sequence | Purpose |
|---|---|---|
| `+MODE=0` | Legacy testbench order: KEY, NONCE, BLOCK, INIT, then fixed 300/300/600-cycle waits, no STATUS polling | Shows why the old simulation passed |
| `+MODE=1` | Exact `hal_aes_gcm_hw_encrypt()` of the **committed HAL c88eb56** (NONCE after INIT, polls READY/VALID/READY) | Reproduces the board failure (xfail) |
| `+MODE=2` | Exact committed-HAL decrypt (xfail) | |
| `+MODE=3` | Committed HAL with NONCE moved before INIT | Isolates the nonce bug from the timing bugs |
| `+MODE=4` | Decrypt with NONCE before INIT and CTRL = INIT\|DECRYPT | Decrypt test |
| `+MODE=5` | Fixed protocol: KEY, NONCE, INIT[\|DEC], wait !BUSY, BLOCK, NEXT, wait VALID, read, DONE, wait TAG_READY, read; odd sessions decrypt; `+ABORT=k` skips DONE every k-th session | Main regression mode |

Other plusargs:
- `+LAT=n`: idle cycles before each AXI transaction (CPU/interconnect latency model);
- `+RLAT`: uniform random gap in [0, LAT];
- `+SEED=n`: the start seed is printed and replays the run;
- `+N=n`: sessions (default 24);
- `+PICK=0|1|2`: vectors in order / random / always vector 3;
- `+VEC=file`;
- `+QUIET`.

## A7. How the hardware works

### A7.1 Data flow of one operation (AXI-Lite path)

1. **CPU writes** KEY0-7, NONCE0-3 (NONCE3 = 1), then CTRL = INIT (| DECRYPT), then CTRL = 0.
2. **Wrapper**: the INIT edge sets `pend_init`. In `GCM_IDLE`, if the core is not busy:
   - states `GCM_CFG` → `GCM_KEY0-7` → `GCM_NONCE0-3` → `GCM_TAGIN0-3` → `GCM_INIT` copy the AXI registers into `gcm.v` over the internal bus, one 32-bit word per cycle;
   - CONFIG = `{30'h0, keylen=1, encdec=~mode_dec}`;
   - then `GCM_WAIT_INIT` waits for the core to go busy and come back.
3. **Core**:
   - `CTRL_IDLE` (or `CTRL_WAIT_AES`) on init: `aes_init` (key expansion), `ctr_reg = j0_reg = nonce`, counters cleared, GHASH init;
   - `CTRL_INIT` waits for the key schedule;
   - `CTRL_KS_SETTLE` (one cycle) → `CTRL_WAIT_H` computes H = AES(K, 0);
   - `CTRL_GHASH_INIT` loads H into GHASH (registered, one cycle late);
   - `CTRL_WAIT_AES`: session open.
4. **Per block**: the CPU writes BLOCK0-3 and BLKCFG, then CTRL = NEXT, CTRL = 0. The wrapper writes BLOCK0-3 and BLKCFG to `gcm.v`, then NEXT.
   - **Data block**: AES(K, ctr+1), output = (in XOR keystream) & mask; GHASH absorbs the ciphertext (encrypt: output; decrypt: input); the counter increments.
   - **AAD block**: GHASH absorbs the input only; no AES, no counter change.
   - The wrapper waits for core busy → idle, reads the 4 result words into `ciphertext_latch` (skipped for AAD in stream mode) and sets VALID.
5. **Finish**: CTRL = DONE.
   - Core: `CTRL_DONE` → AES(K, J0) → `CTRL_WAIT_TAG` → GHASH of the length block {aad_bits, ct_bits} (`CTRL_WAIT_LEN_GH`); tag = Y XOR E(K, J0); back to `CTRL_IDLE`.
   - Wrapper: reads TAG0-3 into `tag_latch` and sets TAG_READY.

### A7.2 State machines

- **Wrapper `gcm_state`** (6 bits):
  - `GCM_IDLE 0`, `GCM_CFG 1`, `GCM_KEY0-7 2-9`, `GCM_NONCE0-3 10-13`, `GCM_INIT 14`, `GCM_BLOCK0-3 15-18`, `GCM_NEXT 19`, `GCM_DONE 20`;
  - `GCM_RD_B0-3 21-24`, `GCM_RD_T0-3 25-28`, `GCM_RD_B4 29`, `GCM_RD_T4 30`;
  - `GCM_WAIT_VALID 31`, `GCM_WAIT_TAG_DONE 32`, `GCM_TAGIN0-3 33-36`;
  - new: `GCM_WAIT_INIT 37`, `GCM_BLKCFG 38`, `GCM_S_FETCH 39`, `GCM_S_PUSH 40`, `GCM_S_PUSH_TAG 41`.
- **Core `gcm_ctrl_reg`** (4 bits):
  - `CTRL_IDLE 0`, `CTRL_INIT 1`, `CTRL_NEXT 2` (unused), `CTRL_DONE 3`, `CTRL_WAIT_AES 4` (session open), `CTRL_WAIT_GH 5`, `CTRL_WAIT_H 6`, `CTRL_WAIT_BLOCK 7`, `CTRL_WAIT_TAG 8`, `CTRL_WAIT_LEN_GH 9`, `CTRL_GHASH_INIT a`, `CTRL_KS_SETTLE b`;
  - `busy` = not (IDLE or WAIT_AES), or `ghash_init_reg`; `in_session` = WAIT_AES.
- **GHASH**: `CTRL_IDLE`/`CTRL_ROUND`; logic `IDLE/INIT/NEXT/GMUL`.

### A7.3 Cycle counts (measured in simulation, 100 MHz)

| Item | Cycles |
|---|---|
| AES-256 block (`CTRL_WAIT_BLOCK`, also `CTRL_WAIT_H`) | 73 |
| GHASH per block (`CTRL_WAIT_GH`) | 17 |
| Core per data block (approx., incl. control) | ~92 |
| Stream mode per block (4 KiB message) | 106 |
| AXI-Lite HAL per block (4 KiB), 0 / 20 idle bus cycles per access | 139 / 348 |

## A8. Interfaces

### A8.1 AXI-Lite register map (base 0xA0000000)

No pre-existing offset or bit position was moved; new items are additive. "Header" = whether the item is in the current `hal/aes_gcm_regs.h` (otherwise it is in the patch and defined locally in the HAL under `#ifndef`).

| Offset | Name | Access | Meaning | Header |
|---|---|---|---|---|
| 0x00-0x1C | KEY0-7 | W (R reads back the register) | Key; KEY0 = bytes 0-3 (most significant). Latched by INIT | yes |
| 0x20-0x2C | BLOCK0-3 | W: input block; R: result of the last NEXT (`ciphertext_latch`) | AXI-Lite data path | yes |
| 0x30-0x3C | NONCE0-3 | W | NONCE0-2 = IV bytes 0-11, NONCE3 = 0x00000001. Latched by INIT | yes |
| 0x40 | CTRL | W | bit0 INIT, bit1 NEXT, bit2 DONE: rising-edge commands, queued until accepted. **bit3 DECRYPT**: level, sampled with INIT, not a command. **bit4 STREAM**: rising-edge command. Write 0 after every command | bits 0-2 yes, 3-4 patch |
| 0x44 | STATUS | R | bit0 READY = !BUSY; bit1 VALID; bit2 TAG_READY; bit3 TAG_OK (always 0); bit4 BUSY; bit5 ERR | bits 0-1 yes, 2-5 patch |
| 0x48-0x54 | TAG0-3 | R | Tag of the last DONE/STREAM (`tag_latch`) | yes |
| 0x58-0x64 | TAG_IN0-3 | W | Pre-existing; copied to `gcm.v` at INIT; unused (tag compare is in the HAL) | no |
| 0x68 | BLKCFG | W/R | [4:0] valid bytes of the next NEXT block (0 or >16 = 16; the HAL writes `n & 0xF`); [8] AAD block. Reset 0 = full data block | patch |
| 0x6C | AAD_LEN | W/R | Stream mode AAD length, bytes | patch |
| 0x70 | MSG_LEN | W/R | Stream mode message length, bytes | patch |

STATUS semantics in detail:
- **BUSY** = a command is pending or being executed: any pending flag, any command pulse this cycle, wrapper FSM not idle, or core busy.
- **VALID** is cleared by NEXT or INIT (also combinationally in the pulse cycle) and set when BLOCK0-3 hold the new result.
- **TAG_READY** is cleared by DONE, STREAM or INIT and set when TAG0-3 hold the new tag.
- **ERR** is set if NEXT, DONE or STREAM is dispatched without an open session, or the core does not go busy within 8 cycles after a command. It is cleared by INIT.

Old meaning, for reference: READY was the raw AES-core ready, VALID the raw AES result valid, TAG_READY the core's tag flag. All of them stayed set from the previous operation.

### A8.2 Operation protocols (what software must do)

**AXI-Lite (`aes_gcm_hw.c`)**
1. KEY0-7, NONCE0-2, NONCE3 = 1.
2. CTRL = INIT \| (decrypt ? DECRYPT : 0); CTRL = 0; poll until BUSY = 0.
3. For each AAD chunk of ≤16 bytes: BLOCK0-3 (zero padded), BLKCFG = (n & 0xF) \| AAD; CTRL = NEXT; CTRL = 0; poll VALID.
4. For each data chunk: BLOCK0-3, BLKCFG = n & 0xF; NEXT; 0; poll VALID; read BLOCK0-3 (first n bytes valid).
5. CTRL = DONE; CTRL = 0; poll TAG_READY; read TAG0-3.
6. Abort on ERR or timeout. Only the last AAD chunk and the last data chunk may be partial. All AAD before data.

**Stream (`aes_gcm_dma.c`)**
1. Arm the DMA S2MM channel.
2. KEY, NONCE; AAD_LEN, MSG_LEN; INIT[\|DECRYPT]; 0; wait !BUSY.
3. CTRL = STREAM; 0. Start MM2S. Wait for both channels' IOC.

Stream formats:
- **Input stream**: AAD zero-padded to 16 bytes, then the message zero-padded to 16 bytes. `tlast` is ignored; the lengths come from the registers.
- **Output stream**: ceil(MSG_LEN/16) blocks (bytes past MSG_LEN are zero), then one tag beat with `tlast`; `tkeep` is always 0xFFFF.

### A8.3 Internal `gcm.v` register bus (wrapper → gcm.v; not CPU-visible)

| Address | Register |
|---|---|
| 0x00-0x02 | NAME0 "gcm-", NAME1 "aes ", VERSION "0.02" (read) |
| 0x08 | CTRL: [0] init, [1] next, [2] done (1-cycle pulses) |
| 0x09 | STATUS (read): {tag_correct, tag_ready, valid_reg, ready_reg} |
| 0x0a | CONFIG: [0] encdec (1 = encrypt), [1] keylen (1 = 256), [5:4] taglen (unused) |
| 0x0b | BLKCFG (new): [4:0] blen, [8] aad |
| 0x10-0x17 | KEY0-7 |
| 0x20-0x23 | BLOCK0-3 (write: input; read: `ciphertext_reg`) |
| 0x30-0x33 | NONCE0-3 |
| 0x40-0x43 | TAG0-3 (write: tag_in; read: `tag_reg`, which is overwritten with the computed tag while the AES result is valid) |

The wrapper addresses `gcm.v` with a registered `cs/we/address/write_data`, so it takes one cycle per word. `read_data` is combinational from the registered address.

### A8.4 Byte order (exact)

- **Registers** are big-endian words: the 32-bit word at KEYi / NONCEi / BLOCKi / TAGi carries bytes 4i..4i+3 with byte 4i in bits 31:24. The core's 128-bit values have byte 0 in bits 127:120. TAG0 = tag bytes 0-3, …, TAG3 = bytes 12-15.
- **HAL**: packs and unpacks explicitly (`(b[0]<<24)|(b[1]<<16)|(b[2]<<8)|b[3]`). This is equivalent to the old `memcpy` + `htobe32`/`be32toh` on a little-endian CPU. Verified correct (all vectors pass).
- **Streams**: AXIS byte lane i (`tdata[8i+7:8i]`) = byte i in memory, which is how the AXI DMA moves memory. The wrapper converts with `bswap128`, so software buffers are plain byte arrays with no swapping.
- Example (NIST TC14): K = 0, IV = 0, PT = 16 zero bytes → CT = `cea7403d4d606b6e074ec5d3baf39d18`, TAG = `d0d1c8a799996bf0265b98b5d48ab919`. TAG0 reads `0xd0d1c8a7`.

### A8.5 IV construction (software)

`build_iv` (HAL) and `build_nonce` (`Crypto/src/crypto_api.c`, both on `origin/hal` and on `origin/main`) are identical:

```
iv = iv_seed[0..11]; iv[4+i] ^= (seq_num >> 8i) & 0xFF for i = 0..7
```

That is: seq_num XORed little-endian into bytes 4-11. The hardware just uses the 12 bytes it is given.

### A8.6 DMA configuration and buffers

AXI DMA 7.1 (as in `scripts/mk_axi_dma_ip.tcl`; the block design must match):
- `c_include_sg = 0` (simple mode); `c_addr_width = 64`; `c_sg_length_width = 26` (max 64 MiB − 1 per transfer);
- MM2S and S2MM memory-map and stream width 128; burst size 16;
- DRE off on both channels.

Registers used (PG021 offsets):

| Channel | Registers |
|---|---|
| MM2S | DMACR 0x00, DMASR 0x04, SA 0x18, SA_MSB 0x1C, LENGTH 0x28 |
| S2MM | DMACR 0x30, DMASR 0x34, DA 0x48, DA_MSB 0x4C, LENGTH 0x58 |

Bits:
- DMACR: bit0 RS (run/stop), bit2 Reset (soft reset, both channels);
- DMASR: bit1 Idle, bits 4-6 DMAIntErr/DMASlvErr/DMADecErr, bit12 IOC (write 1 to clear).

Writing LENGTH starts a channel.

Buffer: one u-dma-buf region (`/dev/udmabuf0`, mapped `O_SYNC` = uncached):
- physical address from `/sys/class/u-dma-buf/udmabuf0/phys_addr`, size from `.../size`;
- input at offset 0 (length ceil16(AAD) + ceil16(MSG));
- output at the next 64-byte boundary (length ceil16(MSG) + 16).

Placeholders in `hal/aes_gcm_dma.h`: `AES_GCM_DMA_BASE = 0xA0010000` (must be set to the Vivado-assigned address) and `AES_GCM_UDMABUF = "udmabuf0"`.

## A9. Dependencies

| Component | Needs |
|---|---|
| RTL | Plain Verilog with some SystemVerilog leniency: XSim compiles it with `--sv`; elaboration needs `--timescale 1ns/1ps` (some files have no timescale) |
| `tb_hal_axi.v` | RTL; `build/vectors_enc.hex` (from `gen_vectors.py`) |
| `tb_dma.v` | RTL incl. `gcm_axi_v1_0.v`; AXI DMA IP model from `mk_axi_dma_ip.tcl` (Vivado 2022.1 libraries: xpm, lib_pkg_v1_0_2, fifo_generator_v13_2_7, lib_fifo_v1_0_16, lib_srl_fifo_v1_0_2, lib_cdc_v1_0_2, axi_datamover_v5_1_28, axi_sg_v4_1_15, axi_dma_v7_1_27, unisims_ver, glbl); `build/vectors_var.txt` → `gen_dma_vectors.py` |
| Co-simulation | WSL Verilator ≥ 5 + g++; `hal/aes_gcm_hw.c`, `hal/aes_gcm_dma.c`, `hal/hal.h`, `session-management/session_ctx.h`; vector files |
| `aes_gcm_hw.c` / `aes_gcm_dma.c` (board) | Linux, root (`/dev/mem`); `aes_gcm_dma.c` also needs u-dma-buf loaded; C11 with `_DEFAULT_SOURCE` |
| `hal_hw_test.c` (board) | OpenSSL libcrypto (`-lcrypto`); optional libsodium (`-DHAVE_SODIUM -lsodium`) |
| `aes_gcm_sw.c` | libsodium |
| Vector import | Internet access (CAVP zip, Wycheproof JSON), Python + pyca/cryptography |

---

# Part B. Everything that was done

## B1. Starting point and what was missing

- The original brief asked to:
  - investigate board symptoms B1-B8 (stale STATUS, sessions 2+ corrupt, counter regression risk, half-wrong tag, non-deterministic HW-encrypt/SW-decrypt, no decrypt/AAD, first operation after bitstream load wrong);
  - write testbenches, assertions and coverage, a vector infrastructure, a HAL test, a test plan and an AAD proposal.
- Later requests (in order):
  1. Clone the repo and find the files.
  2. Add decryption, and decide whether it belongs in gcm.v or gcm_core.v.
  3. Explain "round key works only once".
  4. Check the HAL.
  5. Test with Verilator.
  6. "Do what you think is right."
  7. Full hardware acceleration instead of the software fallback.
  8. Start on DMA.
  9. Use the Xilinx AXI DMA if it can be tested.
  10. Use the simple buffer option and revisit later.
  11. Speed-up deferred until AXI/DMA is good to go; coverage deferred.
- **Missing inputs**: the handoff documents (`handoff_master.md`, `AES_GCM_HANDOFF.md` / `handoff_aes.md`) do not exist anywhere (not on disk, not in any branch). The comparisons the brief asked for (handoff vs handoff, handoff vs code, `git log` timing of the B1 fix) could not be done.
- Substitute evidence: the `Desktop/GCM` snapshot shows `gcm_status_reg` updated only in `GCM_IDLE`, with no `GCM_WAIT_TAG_DONE`. So the "B1 fix" was added between Sep 18 and Oct 4 2026; a handoff written before that would call it pending.
- The committed HAL (c88eb56) has no `usleep` and no barrier, although the brief describes both. **If the board ran a different, uncommitted HAL, findings about the HAL apply to c88eb56 only.**

## B2. Root causes of the board failures (evidence)

Method: `tb_hal_axi.v` replays the HAL's exact sequence over AXI with a configurable number of idle cycles between transactions. XSim and Verilator give identical results.

| Mode | Result on the original RTL |
|---|---|
| 0 (legacy order, fixed waits) | 8/8 ok: why the old simulation passed |
| 1 (committed HAL), LAT 0..40 | 0-1/24 ok |
| 3 (nonce fixed), LAT ≤ 12 | 0/24 |
| 3, LAT ≥ 14 | 24/24 |

| # | Root cause | Where | Evidence | Board symptom explained |
|---|---|---|---|---|
| 1 | HAL wrote NONCE after INIT; INIT latches NONCE → previous operation's IV; after a bitstream load J0 = 0 (NONCE3 = 0) | HAL | MODE=1: "J0 bad" 23/24 | wrong results, "first op wrong" (B7), interop failures (B5) |
| 2 | 1-cycle CTRL pulses dropped while the wrapper/core was busy; NEXT arrived during key schedule/H | RTL | MODE=3: core dropped NEXT (`C:n1`) at ≤ 12 idle cycles; ok at ≥ 14 | "sometimes works", bus-speed dependent |
| 3 | STATUS READY/VALID/TAG_READY stale from the previous operation | RTL | MODE=1 LAT=0: tag read before computed | B1 stale STATUS, B4 "half the tag wrong" (words read before/after the tag landed; hypothesis consistent with the mechanism, not reproduced as a datapath bug) |
| 4 | Core accepted INIT only in IDLE; an operation without DONE left it in WAIT_AES; later INITs ignored → old key | RTL | MODE=5 +ABORT: "key stale" 4 sessions, 4/24 ok | "round key works only once" (B2 sessions 2+ corrupt). Key expansion itself is correct |
| 5 | HAL polled READY after DONE, not TAG_READY | HAL | MODE=1 LAT=0 | B4/B5 |
| 6 | GHASH always over `block_out` (= PT when decrypting); CONFIG hardcoded to encrypt | RTL | HW decrypt tag == oracle tag of GHASH over PT, vectors 0-2 | B6 no HW decrypt |
| 7 | Length block hardcoded `{0, 128}`: only 1 block, no AAD; HAL looped blocks; decrypt overflowed `pt_out` on a partial last block | RTL + HAL | static review | B8 no AAD; wrong tags for other lengths |
| 8 | HAL released plaintext before rejecting a bad tag | HAL | static review | security |
| 9 | `ciphertext_latch`/`tag_latch` used before declaration (XSim error, Vivado tolerant) | RTL | VRFC 10-3380 | blocked simulation |
| 10 | Debug `$display` of round key 14 | RTL | XSim log | key material in logs |

Checked and found **correct**:
- byte/word order;
- counter scheme (data J0+1, tag mask J0; B3 "counter regression" not present);
- GHASH reset between sessions (after fixes);
- no X on compared outputs in XSim (B7 power-up: no X-related failure found; the "first op after load" is explained by finding 1).

## B3. Fixes and features, one by one

Each entry gives what was done, why, the files, alternatives rejected, the test, and the commit.

### B3.1 Baseline import (d77df4f)

- **What**: copied the RTL and the legacy testbench unchanged into `hw/aes_gcm/`.
- **Why**: the RTL was not under version control, and every later change needs a diffable baseline.
- **Alternative rejected**: `git init` inside `GCM_SIMULATION`. That would have created a second, unrelated repository; keeping the RTL next to the HAL keeps contract changes in one history.

### B3.2 Declaration order (872cc0a)

- **What**: in `gcm_axi_v1_0_S00_AXI.v`, `ciphertext_latch`/`tag_latch` are declared before use.
- **Why**: XSim refused to compile (even with `--sv`).
- No logic change.

### B3.3 Decrypt (3426d53)

- **What**:
  - `gcm_core.v`: GHASH input = `enc_dec ? block_out : block_in` (masked).
  - Wrapper: `mode_dec` latched from CTRL[3] at INIT; CONFIG = `{30'h0, 1'b1, ~mode_dec}`.
- **Why here**: CTR is identical for encrypt and decrypt; only the GHASH input differs, and that mux is in the core datapath. `gcm.v` already passed the CONFIG enc/dec bit to the core, but nothing used it.
- **Alternatives rejected**:
  - a separate MODE register (an extra access per operation, a new offset);
  - NONCE3 bits (mixes IV and control).
- **Tag comparison stays in the HAL**: it already compares in constant time, and `gcm.v` shares `tag_reg` between the input and the computed tag.
- **Test**: MODE=4, 0/24 → 24/24 tags.

### B3.4 Command queue and fresh STATUS (5a73bf1)

- **What**:
  - pending flags per command;
  - dispatch only when `core_busy` = 0;
  - busy → idle waits (`GCM_WAIT_INIT`, `GCM_WAIT_VALID`, `GCM_WAIT_TAG_DONE`) instead of a 4-cycle skip;
  - STATUS generated in the wrapper (A8.1);
  - core accepts INIT in WAIT_AES;
  - core exports `busy`/`in_session`; `gcm.v` forwards them on `core_status`.
- **Why**:
  - no software can be correct on the old RTL: no bit meant "init finished" or "tag finished", and pulses were lost;
  - queuing makes any polling order safe;
  - READY = !BUSY matches what the header already documented ("core is idle and ready");
  - as a side effect, the committed HAL's "poll READY after DONE" became safe (MODE=3 passes at every latency).
- **Alternatives rejected**:
  - fixed `usleep` delays (timing-dependent, hides bugs);
  - "reject while busy" (pushes retries onto software);
  - fixing only the HAL (impossible, see above).
- **Test**: MODE=5 (fixed protocol, alternating encrypt/decrypt, `+ABORT`, `+RLAT`). Before: 0/24 at LAT 0/5, and 4/24 with stale keys in the abort run. After: all pass.

### B3.5 HAL fix and co-simulation (51ed6a2)

- **What**:
  - `aes_gcm_hw.c` rewritten: KEY + NONCE before INIT, wait BUSY, wait VALID, wait TAG_READY, ERR checks, explicit byte packing, `wr()/rd()` seam;
  - `hal.c` software fallback on UNSUPPORTED;
  - Verilator co-simulation running the real C file against the RTL.
- **Why the co-simulation**: the HAL itself was in question, and re-implementing its sequence in HDL tests the reimplementation, not the HAL.
- **Negative control**: the fixed HAL on pre-fix RTL fails 204/311 checks at latency 0, so the harness detects the bug class.
- **New bit values**: defined in the C file under `#ifndef` (see B3.12).

### B3.6 Debug print removal (3df7d0d)

`aes_key_mem.v`: two `$display` lines printing round key 14 removed. Synthesis ignored them, so there is no hardware change.

### B3.7 Full GCM in hardware (31c85e7)

- **What**:
  - `gcm_core.v`: inputs `aad`, `blen`; masking; 64-bit AAD/CT bit counters; length block from the counters; AAD path (GHASH only); `busy` includes `ghash_init_reg`.
  - `gcm.v`: BLKCFG (0x0b).
  - Wrapper: BLKCFG at 0x68 and state `GCM_BLKCFG`.
  - HAL: loops AAD blocks then data blocks, partial last blocks; decrypt wipes `pt_out` on failure; GCM length limit.
- **Why**: requested ("full HW acceleration"). It was cheap because the core already incremented the counter per block (+195 LUT, +154 FF).
- **Previous approach replaced**: the HAL refused anything but 16 bytes without AAD, and `hal.c` fell back to software.
- **Alternatives rejected for the interface**: total-length registers for the AXI-Lite path. The AXI-Lite HAL works block by block anyway, so per-block attributes need no bookkeeping; total lengths are used for stream mode.
- **Why `busy` includes `ghash_init_reg`**: H reaches GHASH one cycle after `CTRL_GHASH_INIT`. A back-to-back NEXT (possible from a DMA) would otherwise hash with a stale H.
- **Tests**: CAVP/Wycheproof import (B5); co-simulation 1544/1544.

### B3.8 Stream mode (80dd3a1)

- **What**:
  - ports `s_axis_*` / `m_axis_*` (128-bit);
  - AAD_LEN / MSG_LEN registers; CTRL[4] STREAM;
  - states `GCM_S_FETCH`, `GCM_S_PUSH`, `GCM_S_PUSH_TAG`, reusing the existing core-access states;
  - automatic DONE, tag beat with `tlast`;
  - byte swap in hardware.
- **Why**:
  - any DMA (the Xilinx IP or a custom one) turns memory into AXIS, so the accelerator needs AXIS ports either way;
  - 128-bit = one GCM block per beat; the KR260 HP ports are 128-bit;
  - tag after the data = libsodium's `ct || tag` layout, so a single S2MM transfer captures everything.
- **Alternatives rejected**:
  - a separate stream top module (duplicates the control logic);
  - an AXI4 master inside the accelerator (a custom DMA, more work; can come later behind the same AXIS interface).
- **Cost**: about 320 LUT.

### B3.9 Full `tkeep` (d010c83)

- **What**: `m_axis_tkeep` always 0xFFFF; the partial last block is zero padded.
- **Why**: AXI DMA documentation (PG021) allows a partial `tkeep` only on the `tlast` beat.
- **Important nuance**: a later control run with the real IP showed this configuration *tolerated* the earlier partial `tkeep` (data and tag correct, padding bytes left unwritten). So this is a compliance change, not a fix for a reproduced failure.

### B3.10 HAL DMA backend (db273f9)

- **What**: `aes_gcm_dma.c/.h` (A8.2, A8.6), and a C++ AXI DMA register model in the co-simulation.
- **Design choices**:
  - **Separate file and header** (shared `hal.h` untouched, both backends testable side by side).
  - **S2MM armed before MM2S** (no output beat waits on an unarmed channel).
  - **MM2S skipped for zero input**: AXI DMA LENGTH 0 is not a valid start; with empty AAD and message the accelerator emits only the tag.
  - **Soft reset on any DMA error.**
  - **Plaintext handling**:
    - decrypt plaintext is copied out of the DMA buffer only after the tag matches;
    - the input, plaintext and output are wiped from the shared buffer, which other processes with access to `/dev/udmabuf0` could read;
    - the wipe runs only after the size check passed (an earlier draft could overflow; B10).
  - **Oversize requests** → UNSUPPORTED.
- **Routing**: `hal.c` routing was not switched yet (decide after the board test).

### B3.11 Real AXI DMA system test (10b33f6)

- **What**: `tb_dma.v`, `axi_mem_model.v`, `mk_axi_dma_ip.tcl`, `sim_dma.sh`, `gen_dma_vectors.py`.
- **Why**: the user asked whether the Xilinx DMA "will work fine and we can test it". The IP is delivered as VHDL source, so XSim simulates the actual IP, not a model.
- **Result**: 358/358 (B5).

### B3.12 Board test and header patch (0b6de4d)

- **What**:
  - `hal_hw_test.c` (B7);
  - `docs/aes_gcm_regs_h.patch` covering every addition.
- **Why a patch instead of editing the header**:
  - the brief calls the header a two-person contract;
  - an attempted edit was blocked by the session's permission policy as a change to a shared resource, and that block was respected.
- **Checks**: the patch applies to the current header (`git apply --check`), and all HAL files compile with it applied and without it.

### B3.14 `` `default_nettype `` leak fix (5181737)

- **What**: appended `` `default_nettype wire `` to `aes_core.v`, `aes_encipher_block.v`, `aes_key_mem.v`, `aes_sbox.v` and `gcm_ghash.v`. All five set `` `default_nettype none `` (Secworks style) and never reset it.
- **Why**: found by actually building the stage-2 block design (with SmartConnect) on a copy of the Vivado project. The project synthesises the block design globally, so the directive leaked into files compiled afterwards, and the SmartConnect's generated netlist failed: `[Synth 8-6735] net type must be explicitly specified for 'M00_AXI_arready' when default_nettype is none` (`gcm_bd_axi_smc_dma_0/bd_0/synth/bd_24dd.v`). Stage 1 (no SmartConnect) built fine, so the problem only appears once the DMA is added.
- The same leak explains the old comment in `gcm_core.v`, "Declarations added only to fix 'not declared' errors".
- **Alternatives rejected**: changing the project to out-of-context-per-IP synthesis (a project setting the tester would have to change; it does not fix the files).
- **Test**: stage-2 build passes after the fix; XSim/Verilator regressions and co-simulation unchanged (no logic change).

### B3.15 Vivado bring-up scripts, verified builds (this commit)

- **What**: `hw/aes_gcm/vivado/*.tcl` (A6.3) and `docs/BOARD_BRINGUP.md`.
- **Why**: the user asked for exact low-level instructions. Writing the Vivado steps as scripts and running them proves them.
- **Verified** on a copy of the project (2026-10-22): re-package OK; stage 1 built with WNS +3.994 ns / WHS +0.014 ns (7293 LUT, 8522 FF, 0 BRAM); stage 2 built with WNS +3.791 ns / WHS +0.011 ns (12117 LUT, 16912 FF, 5 BRAM).
- **Expected critical warnings**: `Coretcl 2-1280` (IP upgrade added ports/interfaces) and `BD 41-759` (`s_axis_tvalid` tied to 0, stage 1 only).
- The original project in `GCM_SIMULATION` was **not** modified.

### B3.16 "Do we need to start a new project?" No (fallback scripted anyway)

- **The claim the user was given**: because the AXI wrapper changed, you must create a new IP, a new block design, package, create "a new file" and generate the bitstream from that.
- **Answer**: not needed.
  - The AXI wrapper was not removed: `gcm_axi_v1_0.v` / `gcm_axi_v1_0_S00_AXI.v` are still the IP's top, with the same AXI-Lite address and offsets; only ports were added.
  - The normal flow is re-package, then upgrade the instance in the existing block design, then rebuild.
  - "The new file" is the HDL wrapper. It already exists in the project (`gcm_bd_wrapper`) and is regenerated automatically.
  - The in-place route was built for both stages (B3.15).
- **Fallback**: `vivado/create_project_from_scratch.tcl` (`docs/BOARD_BRINGUP.md` Appendix A), verified 2026-10-22:
  - stage 1: WNS +4.088 / WHS +0.011 ns, 5899 LUT, 6801 FF;
  - stage 2: WNS +3.787 / WHS +0.009 ns, 10984 LUT, 15665 FF, 5 BRAM.
  - It takes PS settings from the KR260 board preset, uses only HPM0, and does not reuse the original project's PS configuration. Prefer the existing project.

### B3.13 Documentation (1038993, 27ebdd8, and this file)

The investigation report, DMA design, session record and this handoff. Also `scripts/synth_ooc.tcl` + `synth.sh` moved into the repo from a temporary location.

## B4. Decisions log

| # | Decision | Made by | Reason | Alternatives / status |
|---|---|---|---|---|
| D1 | Trust code over docs; no assumptions about missing handoffs | brief + Claude | brief rule | — |
| D2 | Work on a local branch in a separate worktree; one commit per bug with its test; no push | Claude (brief: new branch) | keeps the user's checkout untouched | push/PR: user's decision |
| D3 | Decrypt in `gcm_core.v` | Claude ("do what you think is right") | B3.3 | gcm.v (rejected) |
| D4 | Direction = CTRL[3] at INIT | Claude | B3.3 | MODE register |
| D5 | Fix the handshake in RTL (queue + fresh STATUS + restart) | Claude, user approved ("do what you think is right") | B3.4 | delays, HAL-only |
| D6 | READY redefined as !BUSY | Claude | matches header doc; back-compatible | — |
| D7 | Shared header unchanged; patch + local `#ifndef` | Claude after policy block | two-person contract | needs both owners to apply |
| D8 | Full GCM in HW (no SW fallback for lengths/AAD) | user | performance | — |
| D9 | Xilinx AXI DMA 7.1, simple mode, 64-bit addr, 26-bit length, no DRE | user (Xilinx) + Claude (settings) | B3.10/B3.11 | custom DMA later |
| D10 | u-dma-buf + HP0 uncached | user ("simple option, revisit later") | simplest correct | HPC0 coherent; kernel driver |
| D11 | Speed-up deferred until AXI/DMA is good to go | user | — | plan in B8.1 |
| D12 | Coverage deferred | user | — | B8.10 |
| D13 | Test the board without DMA first, then with DMA | Claude (user asked) | isolates failures; the AXI-Lite path does not depend on the DMA | one bitstream with DMA, still `--no-dma` first |
| D14 | Oracle: pyca/cryptography (sim), OpenSSL (board) | Claude | independent of the code under test and of libsodium | golden model only as a cross-check |
| D15 | Vector scope: AES-256, IV 96, tag 128, any byte-aligned AAD/msg; invalid-tag cases included | Claude | what the HW supports | non-96 IV, short tags excluded and counted |

## B5. Verification that exists, and how to run it

All commands are run from `hw/aes_gcm` unless stated. Git Bash on Windows for XSim/Vivado; WSL for Verilator. From Git Bash, call WSL as:

```
MSYS_NO_PATHCONV=1 wsl.exe -d Ubuntu -- bash -lc 'cd /mnt/c/Users/admin/Desktop/PQ-aes-hal/hw/aes_gcm && <command>'
```

Vector files must exist first (they are in git-ignored `build/`):

```
python -I scripts/gen_vectors.py build --seed 1        # build/vectors_enc.hex (51 vectors); regress.sh also does this
bash scripts/fetch_kat.sh                               # build/vectors_var.txt (880 vectors; needs internet)
```

| # | Test | Command | Expected result (last verified) | What it covers |
|---|---|---|---|---|
| T1 | HDL regression, XSim | `bash scripts/regress.sh xsim` | `SUMMARY [xsim]: 13 pass, 0 fail, 2 xfail (expected), 0 xpass` | AXI-Lite protocol at latency 0/1/5/13/40 and random; aborted, identical and random-order sessions; decrypt; old-HAL compatibility (MODE 3); legacy order; 4-state |
| T2 | HDL regression, Verilator (WSL) | `bash scripts/regress.sh verilator` | `13 pass, 0 fail, 2 xfail` | same, 2-state |
| T3 | Co-sim, 16-byte suite | `bash scripts/cosim.sh 0 1 0` (also `13 1 0`, `30 7 1`) | `308 checks pass, 0 fail` | real `aes_gcm_hw.c`: encrypt, decrypt, tampered tag, seq != 0, malformed requests |
| T4 | Co-sim, all suites | `VEC=$PWD/build/vectors_var.txt bash scripts/cosim.sh 0 1 0` and `... 3 77 1` | `4629 checks pass, 0 fail` | 880 vectors via the AXI-Lite HAL, the stream model (30 % gaps/backpressure with rand=1) and the real `aes_gcm_dma.c` on the DMA model (30 % stalls with rand=1); oversize → UNSUPPORTED |
| T5 | Real AXI DMA IP | once: `bash scripts/sim_dma.sh ip`; then `bash scripts/sim_dma.sh run "QUIET SEED=3" 25` and `... "QUIET SEED=5" 0` | `RESULT tb_dma: 358 pass, 0 fail, 0 DMA errors, memory model errors 0` | real IP + accelerator + memory, 205 vectors (153 encrypt + 205 decrypt), buffers above 4 GB, backpressure. Takes many minutes: run in the background |
| T6 | Synthesis estimate | `bash scripts/synth.sh` | `OOC_RESULT WNS_ns=6.911`, 5107 LUT, 5913 FF, 0 BRAM, 0 DSP, 0 latch/multi-driven warnings (verified 2026-10-22 on the current HEAD) | timing at 10 ns, area |
| T8 | Vivado bring-up builds | `docs/BOARD_BRINGUP.md` Part 1 (scripts in `hw/aes_gcm/vivado/`) | stage 1 `WNS_ns=3.994 WHS_ns=0.014`, stage 2 `WNS_ns=3.791 WHS_ns=0.011`, `BUILD_TIMING_MET` | real block design builds with the new IP, then with the AXI DMA |
| T9 | Fallback new-project builds | `vivado/create_project_from_scratch.tcl` (BOARD_BRINGUP Appendix A) | stage 1 `WNS_ns=4.088 WHS_ns=0.011`, stage 2 `WNS_ns=3.787 WHS_ns=0.009`, `BUILD_TIMING_MET` | the from-scratch route works too |
| T7 | Board build checks (WSL) | `cd hal && gcc -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -c aes_gcm_hw.c aes_gcm_dma.c hal.c` and the `hal_hw_test` link with `-lcrypto` | no warnings | compiles for the board |

Checks inside T5 (a vector passes only if all hold):
- no DMA error bits and no timeout;
- the tag beat was written (not 0xEE);
- padding bytes are zero;
- for valid vectors, data and tag match;
- for invalid vectors, the tag differs.

Negative/control runs (to show the tests can fail):

| Run | How | Result |
|---|---|---|
| Fixed HAL vs pre-handshake-fix RTL | `RTL_DIR=<files from git show 3426d53:hw/aes_gcm/rtl/*> VL_OBJ=$HOME/vl/obj_cosim_neg bash scripts/cosim.sh 0 1 0` | 204/311 fail (at latency 20: 311/311, consistent with the race threshold) |
| Real DMA vs pre-tkeep-change RTL | `RTL_DIR=<files from 80dd3a1> bash scripts/sim_dma.sh run "SEED=3 N=20" 25` | 30 pass / 10 fail; the fails are the 13-byte messages, on the strict padding check only |
| Regression xfail rows | MODE=1/2 | 1/24 ok each (committed HAL) |

Vector set (`import_kat.py`, 880 kept):

| Source | Kept |
|---|---|
| CAVP encrypt | 375 valid |
| CAVP decrypt | 184 valid + 191 invalid |
| Wycheproof | 39 valid + 27 invalid |
| random (pyca, seed 1, edge lengths) | 64 |

Dropped:
- CAVP encrypt and CAVP decrypt each: 5250 with IV ≠ 96 bits, plus 375 each with 32-, 64-, 96-, 104-, 112- and 120-bit tags;
- Wycheproof: 108 with 128-bit keys, 103 with 192-bit keys, 39 with IV ≠ 96 bits (14 sizes from 0 to 2056 bits).

The CAVP set contains PT ∈ {0, 104, 128, 256, 408} bits × AAD ∈ {0, 128, 160, 384, 720} bits, 15 vectors each. A claim in the (missing) handoff that "every AES-256 PTlen=128 group has AADlen=160" is false. Longest AAD and message: 513 bytes each.

## B6. What is NOT verified

- Anything on the real board: PS-to-PL latency, the real block design, the u-dma-buf driver, caches, Linux permissions, the bitstream.
- Post-place-and-route timing (only an OOC post-synthesis estimate exists).
- The AXI DMA LUT/FF cost (not synthesised here).
- `hal_hw_test.c` behaviour (only compiled and linked).
- `aes_gcm_sw.c` on the board (libsodium availability; B8.6).
- The legacy SVA file `gcm_assertions.sv` on the new RTL; no new assertion file.
- Line/branch/FSM coverage (deferred; only `HIST` state histograms exist).
- X-propagation/power-up behaviour of the new logic beyond "no X on compared outputs in XSim runs".
- Concurrency (two processes/threads using the accelerator at once): no locking exists.
- Messages longer than 4 KiB in simulation (the DMA HAL buffer model is 64 KiB; the board test goes up to 64 KiB).

## B7. Test plan going forward (in order)

The exact step-by-step version, with expected messages and verified scripts, is **`docs/BOARD_BRINGUP.md`**. It is written for a tester who has only the GitHub branch and the exported bitstream files. This section is the summary.

### Stage 0: simulation sanity after any RTL or HAL change (on the PC)

Run T1, T2, T3, T4 (and T5 and T6 after RTL changes). All must match B5. Any change in an xfail row (XPASS) means the expectation must be revisited.

### Stage 1: board, AXI-Lite only (no DMA in the bitstream)

1. Vivado:
   - copy `hw/aes_gcm/rtl/*.v` into the `gcm_axi_v1_0` IP sources;
   - re-package the IP (IP Packager: merge file-group changes, re-infer ports; the packager should infer `s_axis`/`m_axis` as AXI4-Stream from the names; associate them with `s00_axi_aclk`/`s00_axi_aresetn`);
   - upgrade the IP in `gcm_bd`;
   - leave the stream ports **unconnected** (Vivado ties the unconnected inputs to 0 and warns; or tie `s_axis_tvalid` and `m_axis_tready` to a Constant 0);
   - run synthesis + implementation, check WNS/WHS > 0, generate the bitstream.
2. Board:
   - load the bitstream as before;
   - build the test in `hal/`: `gcc -O2 -Wall -o hal_hw_test hal_hw_test.c aes_gcm_hw.c aes_gcm_dma.c -lcrypto -DHAVE_SODIUM -lsodium` (drop the sodium flags if libsodium is not installed; use the project's `extern/libsodium/install` paths if needed);
   - run `sudo ./hal_hw_test 200 1 --no-dma`.
3. Pass criteria:
   - `RESULT [AXI-Lite]: N pass, 0 fail`;
   - NIST TC13/TC14 included;
   - a throughput table printed.
4. Collect:
   - the full output (the first lines show libsodium availability; FAIL lines show the first bad 32-bit word);
   - the seed;
   - `openssl speed -evp aes-256-gcm`.
5. If it fails, replay the same seed in co-simulation (T3/T4). If co-simulation passes and the board fails, suspect integration: bitstream not updated, address, clock/reset, AXI interconnect, timing.

### Stage 2: board with DMA

1. Vivado:
   - add AXI DMA with the A8.6 settings;
   - connect `M_AXIS_MM2S → s_axis` and `m_axis → S_AXIS_S2MM`;
   - DMA `S_AXI_LITE` on the control interconnect;
   - enable `S_AXI_HP0_FPD`; connect DMA `M_AXI_MM2S`/`M_AXI_S2MM` through a SmartConnect;
   - same clock/reset everywhere;
   - interrupts optional (the HAL polls).
   - Note the DMA address; set `AES_GCM_DMA_BASE` in `hal/aes_gcm_dma.h`.
2. Board:
   - build and load u-dma-buf for the board kernel, e.g. `sudo insmod u-dma-buf.ko udmabuf0=1048576`;
   - check `/dev/udmabuf0` and `/sys/class/u-dma-buf/udmabuf0/phys_addr`; increase CMA (`cma=` boot parameter) if allocation fails;
   - rebuild `hal_hw_test` with the new base address;
   - run `sudo ./hal_hw_test 200 1`.
3. Pass criteria: both `RESULT` lines show 0 fail.
4. Triage:
   - DMA errors or timeouts → wiring/address/HP port/u-dma-buf;
   - data wrong with DMA but right with AXI-Lite → buffer or caching (with `O_SYNC` there should be no cache issue), address width, or the stream connection.

### Stage 3: decide (B8)

With the measured software and hardware numbers: speed-up plan, `hal.c` routing to DMA, locking, integration into `crypto_api.c`, and merging onto `main`.

### Which tests belong where

| Concern | Simulation (HDL / co-sim) | Board |
|---|---|---|
| Functional correctness of RTL + HAL | yes (T1-T5) | confirm (stage 1/2) |
| Real AXI DMA behaviour | yes (T5, real IP) | confirm |
| Bus latency effects | swept (LAT 0-40, random) | real latency measured implicitly |
| Timing closure | estimate (T6) | implementation reports |
| Linux/u-dma-buf/permissions/caches | no | yes |
| Throughput | cycle counts | real MB/s (`hal_hw_test`, `openssl speed`) |
| libsodium availability | no | yes |

## B8. Future decisions and roadmap

### B8.1 Speed-up (deferred until AXI/DMA is good to go)

| Step | Change | Est. cycles/block | Est. at 100 MHz | Cost |
|---|---|---|---|---|
| now | as built | 106 (stream) | ~15 MB/s | — |
| A | Overlap GHASH(i) with AES(i+1); write 128 bits to the core at once | ~75 | ~21 MB/s | small |
| **B (recommended)** | AES full 128-bit round per cycle (16 S-boxes); GHASH 32 bits/cycle; overlap | ~16-20 | ~80-100 MB/s | moderate |
| C | Higher PL clock (OOC slack 6.9 ns at 10 ns; needs implementation check) | scales | ~150-200 MB/s with B | low |
| D | Fully unrolled pipelined AES (14 stages) + one-cycle aggregated GHASH (H..H⁴) | ~1 | ~1.6 GB/s | large redesign, tens of k LUT (K26: 117k) |

Notes:
- Estimates come from measured cycle counts; none of the variants was built.
- GHASH is a serial chain, so pipelining AES alone does not help without a faster GHASH.
- Measure software first: the A53 has AES/PMULL instructions, and software is likely faster than everything but D.
- Offload and agility are valid thesis arguments regardless.

### B8.2 Switch `hal.c` to the DMA backend

After stage 2 passes. Possibly with a size threshold (AXI-Lite for very small messages: the DMA setup costs about 20 register accesses).

### B8.3 Locking

The HAL has none. Add a process-wide lock per device (e.g. `flock` on a lock file) before multi-thread or multi-process use.

### B8.4 Buffers later

- HPC0 coherent port with cached buffers (needs AxCACHE/AxPROT on the DMA and coherency settings);
- or a dmaengine kernel driver for zero-copy.

No RTL change needed for either.

### B8.5 Second accelerator (e.g. Keccak/SHA-3)

**Recommended**: its own AXI DMA, with both DMAs reaching DDR through a SmartConnect into HP0 (or HP0 + HP1). The cores then run in parallel with independent HAL backends.

**Alternative**: share one DMA via the AXI4-Stream Switch IP (control-register routing). Only one core at a time, and the HAL must route and lock.

Not recommended: scatter-gather/TDEST multichannel (too complex).

What the Keccak core needs, following the AES pattern:
- its own AXIS wrapper with length and START registers;
- its own HAL backend;
- its own u-dma-buf buffer (`udmabuf1`).

ML-KEM/ML-DSA call Keccak many times on short inputs, so per-call DMA setup overhead may dominate: batch calls, or use AXI-Lite for tiny inputs. Measure first.

### B8.6 libsodium on the board (hypothesis, partly weakened)

Older libsodium releases implemented `crypto_aead_aes256gcm_*` only on x86, and `aes_gcm_sw.c` maps any failure to `CRYPTO_ERR_AUTH`.

The project's own submodule is libsodium **1.0.23** and contains an `armcrypto` AES-GCM implementation, and the top-level `Makefile` links that bundled static library. So software AES-GCM should work on the board **if** that bundled build is used and the CPU reports the crypto extensions.

`hal_hw_test` prints `crypto_aead_aes256gcm_is_available()` to settle it. Recommended: `aes_gcm_sw.c` should check `is_available()` and report `CRYPTO_ERR_BACKEND` instead of AUTH.

### B8.7 Integration into the application (not done; decisions needed)

- Nothing calls the HAL: no Makefile/CMake target builds `hal/`, and `crypto_api.c` calls libsodium directly.
- AEAD differs by branch, in `Crypto/src/crypto_api.c`:
  - AES-256-GCM (`crypto_aead_aes256gcm_*`): `origin/main`, `origin/deploy`, `origin/refactor/wolfssl`, `origin/integration/risk-negotiation`;
  - ChaCha20-Poly1305: `origin/hal` (the base of this work) and `origin/risk/redesign-risk-arch`, since commit 5eab13e (2026-05-03).
- On `origin/main`, `build_nonce` and `session_ctx_t` match what the HAL expects.
- Decision needed: integrate the HAL into `aead_encrypt/decrypt` on `main` (AES-GCM) and add `hal/` to the Makefile.
- There is also an old duplicate `Crypto/crypto_api.c` on this branch (main removed one in commit 432627a, "removed duplicate crypto_api.c file").

### B8.8 Merge strategy

The work branch is based on `origin/hal` (19 commits behind `main`). Options:
- rebase or cherry-pick `hal/`, `golden/`, `hw/`, `docs/` and `AES_GCM_HANDOFF.md` onto `main`;
- or merge `origin/main` into the work branch first.

Check conflicts in `hal/` (main has none) and any Makefile changes.

### B8.9 Header patch

Both owners apply `docs/aes_gcm_regs_h.patch`; then remove the `#ifndef` blocks in `aes_gcm_hw.c` and `aes_gcm_dma.c` (they become no-ops anyway).

### B8.10 Still to do from the original brief

- Coverage (line/branch/FSM; XSim `xelab -cc_type sbct` + `xcrg`, plus an FSM histogram/transition table);
- a new SVA assertions file for the new protocol (1-cycle pulses, STATUS never stale, AXI/AXIS handshake legality, FSM never in an unreachable state);
- `docs/aes_gcm_test_plan.md` (B7 covers most of it);
- non-96-bit IV support (needs GHASH-based J0);
- truncated tags.

### B8.11 Golden model

`golden/aes256_gcm.c` has no decrypt and handles only what its tests cover. It was not extended (pyca/OpenSSL were used as oracles). Extend it only if the thesis needs an in-house model.

## B9. Known issues, risks, environment gotchas

### B9.1 Verilator install details

Installed without sudo:
1. `apt-get download verilator g++-13 g++-13-x86-64-linux-gnu libstdc++-13-dev` into `~/vl`.
2. `dpkg -x` each package into `~/vl/root`.
3. Symlink the system GCC internals into the tree: `cp -rsn /usr/lib/gcc/x86_64-linux-gnu/13/. root/usr/lib/gcc/x86_64-linux-gnu/13/` and the same for `/usr/libexec/gcc/x86_64-linux-gnu/13`.
4. `~/vl/bin/g++` → `root/usr/bin/x86_64-linux-gnu-g++-13`.
5. Symlink `root/usr/bin/verilator_*` into `root/usr/share/verilator/`.
6. `~/vl/env.sh` exports PATH, `VERILATOR_ROOT=$HOME/vl/root/usr/share/verilator` and `CXX=g++`. The scripts source it.

A system install (`sudo apt install verilator`) replaces all of this.

### B9.2 Vivado batch flakiness

Batch runs sometimes fail with `couldn't read file "C:/Xilinx/.../*.tcl": no such file` for files that exist. `set_param general.maxThreads 1` plus retries (in `synth.sh`, `sim_dma.sh ip`) work around it. This is an environment issue, not a design one.

### B9.3 `cmd.exe` argument splitting

`cmd.exe` splits at `=`, so XSim plusargs and `-d` defines go through `-f` option files (already in the scripts).

### B9.4 Stale simulator processes

Stopping a background shell does not always kill `xsimk.exe`. A lingering one locks `xsim.dir` ("Could not open file ... xsim.type for writing"). Kill it by Windows PID (the 4th column of `ps -W`): `taskkill //F //PID <winpid>`.

### B9.5 Encodings and line endings

- `gcm_core.v` is not UTF-8 (edit with latin-1).
- `hal/aes_gcm_regs.h` is UTF-8 with em dashes and CRLF in the working copy.
- Windows Python writes CRLF unless `newline='\n'` is used.
- Shell scripts must be LF.

### B9.6 Committed x86-64 binaries

`golden/aes_test`, `gcm_test`, `aes_vector_dump`, `hal/hal_test` will not run on the ARM board. Rebuild them there.

### B9.7 The legacy testbench

It is not compatible with the new STATUS semantics as a regression (it never polled), and it was not re-run.

### B9.8 Latent fragility (not a bug today)

`gcm_ghash.v`'s round counter relies on wrap-around and is never reset on `next`. Safe because the wrapper only dispatches when the core is idle; revisit if GHASH changes (speed-up step B).

### B9.10 `` `default_nettype none `` in RTL files

Any RTL file that sets `` `default_nettype none `` must restore `` `default_nettype wire `` at its end. Otherwise, global block-design synthesis breaks for IP compiled after it (B3.14). Keep this in mind for new files, e.g. a Keccak core.

### B9.11 Windows 260-character path limit

A Vivado project under a long path fails synthesis with `ERROR: [Common 17-680] Path length exceeds 260-Byte maximum allowed by Windows` (per-IP run folders nest deeply; seen when building the fallback project in a long temporary folder). Keep project paths short (e.g. `C:\work\...`).

### B9.9 `gcm.v` overwrites `ciphertext_reg`/`tag_reg` while the AES result is valid

During the tag computation, `gcm.v`'s BLOCK read would return PT XOR E(K,J0). Harmless because the wrapper latches results at the right time, and the CPU reads the wrapper's latches, never `gcm.v` directly.

## B10. Mistakes made during the work, and corrections

- **Seed printing**: the testbench printed the seed after `$random` advanced it. Fixed to print the start seed.
- **Verilator-only failure** (16/64): the testbench used an X sentinel for the end of the vector table (X does not exist in 2-state Verilator). Testbench bug, fixed with an all-ones sentinel.
- **`tkeep` claim**: the full-`tkeep` change was presented as needed for the stock DMA. The real-IP control showed it was tolerated (B3.9). The change is kept as a compliance measure.
- **Earlier claim that libsodium cannot do AES-GCM on ARM**: weakened after finding the project's bundled libsodium 1.0.23 has an ARM implementation (B8.6).
- **Unsafe wipe**: a draft of the DMA encrypt path wiped the buffer even after rejecting an oversize request (overflow). Fixed before commit.
- **A `sed` edit** deleted two `case` labels in the wrapper. Caught by a compile error and repaired before commit.
- **Stale co-sim expectation**: after the HAL began wiping `pt_out` on failure, the check expecting "untouched" output failed 51 times. The check was updated.
- **Baseline commit message year** (2025 → 2026): amended before anything else was committed.
- **First control run** of the real-DMA test hung for a long time: each failing vector waited out its polling timeout. It was stopped and rerun on 20 vectors.

---

## Appendix 1. Commit list (`git log --reverse origin/hal..investigate/aes-gcm`)

| Commit | Date | Subject |
|---|---|---|
| d77df4f | 2026-10-19 | hw: import AES-GCM RTL + legacy TB as-is (baseline) |
| 872cc0a | 2026-10-19 | rtl(axi): declare ciphertext_latch/tag_latch before use |
| ffd3277 | 2026-10-19 | hw/tb: HAL-replay AXI testbench, vector generator, XSim/Verilator runners |
| ec313fe | 2026-10-19 | hw/tb: add MODE=4 (HAL decrypt with nonce before INIT) |
| 8ac8e22 | 2026-10-19 | hw/scripts: Verilator runner (user-local install), LF for shell scripts |
| 3426d53 | 2026-10-19 | rtl: add GCM decrypt (GHASH over ciphertext), mode via CTRL[3] |
| 5a73bf1 | 2026-10-19 | rtl: never lose CTRL commands, make STATUS reflect the current op |
| 51ed6a2 | 2026-10-19 | hal: fix HW AES-GCM sequence; verify the real HAL against the RTL |
| 3df7d0d | 2026-10-19 | rtl(aes_key_mem): remove debug $display of round key 14 |
| e6828c7 | 2026-10-19 | docs: AES-GCM RTL/HAL investigation report |
| 31c85e7 | 2026-10-20 | rtl+hal: full GCM in hardware - AAD, multi-block, partial blocks |
| 80dd3a1 | 2026-10-20 | rtl: AXI4-Stream data path (stream mode) for DMA |
| d010c83 | 2026-10-20 | rtl(stream): full tkeep on every output beat (AXI DMA S2MM rule) |
| 1038993 | 2026-10-20 | docs: DMA data-path design; update investigation report |
| db273f9 | 2026-10-20 | hal: AXI DMA backend (aes_gcm_dma.c) + co-simulation with a DMA model |
| 10b33f6 | 2026-10-20 | hw/tb: system test with the real Xilinx AXI DMA 7.1 IP |
| 0b6de4d | 2026-10-20 | hal: board test hal_hw_test.c (UNRUN); complete aes_gcm_regs.h patch |
| 27ebdd8 | 2026-10-20 | docs: full session record (changes, decisions, evidence, speed-up plan, next steps) |
| d04a949 | 2026-10-22 | docs: AES_GCM_HANDOFF.md (complete handoff); synthesis scripts in repo |
| 5181737 | 2026-10-22 | rtl: restore `default_nettype wire at the end of files that set none |
| 56c7350 | 2026-10-22 | vivado: verified bring-up scripts; docs/BOARD_BRINGUP.md; handoff update |
| 3ed6975 | 2026-10-22 | docs(BOARD_BRINGUP): repository is private - how to authenticate |
| (next) | 2026-10-22 | fallback from-scratch project script; BOARD_BRINGUP start-here, backup/restore, appendices |

## Appendix 2. Command quick reference

```
# --- Git (Git Bash)
cd /c/Users/admin/Desktop/PQ-aes-hal
git log --stat origin/hal..investigate/aes-gcm
git apply --check docs/aes_gcm_regs_h.patch     # header patch (do not apply without both owners)

# --- Vectors (hw/aes_gcm)
python -I scripts/gen_vectors.py build --seed 1
bash scripts/fetch_kat.sh

# --- XSim (Git Bash, hw/aes_gcm)
bash scripts/regress.sh xsim
bash scripts/sim.sh compile && bash scripts/sim.sh run "MODE=5 LAT=0 N=24" mylog
bash scripts/sim_dma.sh ip                      # once
bash scripts/sim_dma.sh run "QUIET SEED=3" 25   # long: run in background
bash scripts/synth.sh

# --- Verilator / co-sim (WSL, hw/aes_gcm)
bash scripts/regress.sh verilator
bash scripts/verilator.sh "+MODE=5 +LAT=0 +N=24"
bash scripts/cosim.sh 0 1 0
VEC=$PWD/build/vectors_var.txt bash scripts/cosim.sh 3 77 1

# --- Board (hal/, as root)
gcc -O2 -Wall -o hal_hw_test hal_hw_test.c aes_gcm_hw.c aes_gcm_dma.c -lcrypto -DHAVE_SODIUM -lsodium
sudo ./hal_hw_test 200 1 --no-dma
sudo ./hal_hw_test 200 1
openssl speed -evp aes-256-gcm
```

## Appendix 3. Numbers referenced in this document

| Quantity | Value | Source |
|---|---|---|
| Original HAL replay | 0-1/24 ok (LAT 0-40) | tb_hal_axi MODE=1 |
| Race threshold | fails ≤ 12, passes ≥ 14 idle cycles | MODE=3 sweep |
| AES block / GHASH block | 73 / 17 cycles | state histograms |
| Stream / AXI-Lite (lat 0) / AXI-Lite (lat 20) | 106 / 139 / 348 cycles per block | cosim, 4 KiB |
| Regression | 13 pass, 0 fail, 2 xfail (XSim and Verilator) | regress.sh |
| Co-sim | 308/308 (16-byte), 4629/4629 (all suites) | cosim.sh |
| Real AXI DMA | 358/358 at 25 % and 0 % stall | tb_dma |
| Negative control | 204/311 fail | cosim vs 3426d53 |
| Synthesis | baseline WNS +7.549 ns, 4567 LUT, 5491 FF; full GCM +6.911 ns, 4762 / 5645; stream mode (80dd3a1) +6.911 ns, 5081 / 5907; **current HEAD** (after d010c83) +6.911 ns, 5107 LUT / 5913 FF; 0 BRAM, 0 DSP | OOC, xck26, 10 ns (`scripts/synth.sh`) |
| Full block-design builds (implemented) | stage 1 WNS +3.994 / WHS +0.014 ns, 7293 LUT, 8522 FF, 0 BRAM; stage 2 WNS +3.791 / WHS +0.011 ns, 12117 LUT, 16912 FF, 5 BRAM | `hw/aes_gcm/vivado/bringup_build.tcl` on a project copy |
| Vectors | 880 kept (375 + 184 + 191 + 39 + 27 + 64) | import_kat.py |
| libsodium submodule | 1.0.23 (df8802b0), has `armcrypto` AES-GCM | extern/libsodium/configure.ac |

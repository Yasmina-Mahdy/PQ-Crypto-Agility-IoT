# AES-256-GCM accelerator: RTL + HAL investigation

> **Where the files are:** the RTL, testbenches and scripts named here (`hw/aes_gcm/...`, `scripts/cosim.sh`, `scripts/sim_dma.sh`)
> are at tag `archive/investigate-aes-gcm` (the former branch `investigate/aes-gcm`), not on `main`. The AES-GCM RTL in the released bitstreams is `fpga/aes_gcm_merge/`.

Branch `investigate/aes-gcm` (local, based on `origin/hal` c88eb56). Simulation only; nothing was run on the KR260.

## Inputs

| Item | Source |
|---|---|
| RTL | `GCM_SIMULATION/*.v` (mtime 2026-10-04), byte-identical to the packaged IP `gcm_sim/.../ipshared/44f2` used for the bitstream. Imported unchanged in d77df4f. |
| HAL | `hal/aes_gcm_hw.c`, `hal/aes_gcm_regs.h` at c88eb56 (the only HAL in git history). If the board runs another version, the HAL findings apply to c88eb56 only. |
| Oracle | pyca/cryptography 49.0.0 (`hw/aes_gcm/scripts/gen_vectors.py`), self-checked against NIST SP 800-38D TC13/TC14 from `fpga/golden/vectors.txt`; also reproduces the legacy testbench NZ1/NZ2 values. |
| Simulators | Vivado XSim 2022.1 (4-state); Verilator 5.020 (2-state, user-local install in WSL `~/vl`). Results agree on every row. |

## Why it passed in simulation and failed on the board

The legacy testbench (`tb_legacy/tb_gcm_axi.v`) writes NONCE **before** INIT and waits a fixed 300/300/600 cycles; it never polls STATUS. The HAL writes NONCE **after** INIT and polls STATUS straight away. Replaying the HAL's exact sequence (`tb_hal_axi.v +MODE=1`) on the original RTL gives 0-1 correct sessions out of 24 at every bus latency from 0 to 40 idle cycles, while the legacy order gives 8/8 (`MODE=0`).

## Findings

All findings below are **confirmed** in simulation (XSim and Verilator) unless marked otherwise.

| # | Where | Defect | Evidence | Fix (commit) |
|---|---|---|---|---|
| 1 | HAL | NONCE written after `CTRL_INIT`; the wrapper copies NONCE into the core at INIT (`GCM_NONCE0-3` states), so each operation used the **previous** operation's IV. After a bitstream load the first operation used J0 = 0 (NONCE3 not yet 1). | `MODE=1`: "J0 bad" in 23/24 sessions. The one passing session had the same IV as its predecessor. `MODE=3` (only this reordered): J0 bad 0/24. | HAL writes KEY+NONCE before INIT (51ed6a2) |
| 2 | RTL | CTRL commands were 1-cycle edge pulses. A pulse arriving while the wrapper FSM or `gcm_core` was not in its accepting state was dropped silently. With the HAL's sequence, `CTRL_NEXT` reached the core during key schedule/H and was ignored. | `MODE=3`: 0/24 at <= 12 idle cycles between bus transactions, 24/24 at >= 14; monitor shows `C:n1` (core dropped NEXT) in every failing session. Board results depend on PS-PL latency, which is close to this threshold. | Wrapper latches commands as pending and dispatches when the core can accept (5a73bf1) |
| 3 | RTL | STATUS bits were stale: READY high before INIT has started, VALID high since the H computation, TAG_READY high until the next DONE. Polling returned before the operation ran. | `MODE=1` at LAT=0: the tag read back was the previous tag/zero ("stale(prev) TAG=1111"). | VALID/TAG_READY are wrapper flags cleared by the command and set when BLOCK/TAG latches are complete; READY = !BUSY; new BUSY (bit 4), ERR (bit 5) (5a73bf1) |
| 4 | RTL | `gcm_core` accepted INIT only in `CTRL_IDLE`. An operation abandoned without DONE left it in `CTRL_WAIT_AES`; every later INIT was ignored and the old key schedule stayed in use, i.e. "the round key works only once". | `MODE=5 +ABORT=5`, pre-fix: "key stale" in 4 sessions, 4/24 ok. The key schedule itself (`aes_key_mem.v`) is correct: in all other runs the key latched at `aes_init` equals the requested key in every session. | INIT also accepted in `CTRL_WAIT_AES` (restart) (5a73bf1) |
| 5 | HAL | Polled READY (bit 0) after DONE, not TAG_READY (bit 2, not defined in `aes_gcm_regs.h`). | `MODE=1` LAT=0: tag read before it was computed. | HAL waits TAG_READY (51ed6a2) |
| 6 | RTL | No decrypt: `gcm_core` always GHASHed `block_out`, which is the plaintext when decrypting. GCM authenticates the ciphertext in both directions. The wrapper also hardcoded CONFIG = 0x03 (encrypt). | Decrypt PT always correct, tag always wrong; HW tag equals `AESGCM.encrypt(K, IV, CT)` tag (GHASH over PT) for vectors 0-2. | `ghash_x = enc_dec ? block_out : block_in`; direction from CTRL[3] latched at INIT (3426d53) |
| 7 | HAL | Looped over 16-byte blocks, but the RTL length block is hardcoded to `{64'h0, 64'h80}` (one block, no AAD): any other length gave a silently wrong tag. Decrypt wrote 16 bytes to `pt_out` for a partial last block (buffer overflow). `hal_test.c` round trip uses 32 bytes, so it would fail on HW. | Static review; `gcm_core.v` `CTRL_WAIT_TAG`. | HW path returns `CRYPTO_ERR_UNSUPPORTED` unless PT = 16 B and AAD empty; `hal.c` falls back to SW (51ed6a2) |
| 8 | HAL | On a failed tag check the HW path wrote the plaintext to `pt_out` before returning AUTH. | Static review. | Plaintext copied out only after the tag matches (51ed6a2) |
| 9 | RTL | `gcm_axi_v1_0_S00_AXI.v` used `ciphertext_latch`/`tag_latch` before declaring them; XSim rejects it (VRFC 10-3380), Vivado synthesis tolerates it. | xvlog log. | Declarations moved, no logic change (872cc0a) |
| 10 | RTL | Debug `$display` of round key 14 in `aes_key_mem.v` (printed key material in every sim). | xsim output. | Removed (3df7d0d) |

Checked and found correct: register byte/word order (KEY0/BLOCK0/TAG0 = most significant word, HAL big-endian packing), counter scheme (data uses `ctr_inc` = J0+1, tag mask uses `j0_reg` = J0), GHASH reset between sessions (64 back-to-back sessions with random keys, identical sessions, aborts: all correct after fixes 1-4), no X on any compared output in XSim, base address 0xA0000000 matches `gcm_bd`.

## Interface changes (additive; no offsets or existing bit positions moved)

| Register | Bit | Meaning |
|---|---|---|
| CTRL 0x40 | 3 DECRYPT | With INIT: 1 = decrypt. Not edge-detected, not a command on its own. |
| STATUS 0x44 | 0 READY | Now == !BUSY (was raw AES-core ready) |
| | 1 VALID | Result of the last NEXT is in BLOCK0-3; cleared by NEXT/INIT |
| | 2 TAG_READY | Tag of the last DONE is in TAG0-3; cleared by DONE/INIT |
| | 4 BUSY (new) | Command pending or in progress |
| | 5 ERR (new) | NEXT/DONE without an open session, or no response from the core; cleared by INIT |

`aes_gcm_regs.h` is **unchanged** (shared contract). The new bits are defined in `aes_gcm_hw.c` under `#ifndef` guards; the proposed header change is `docs/data/aes_gcm_regs_h.patch` and needs sign-off from both owners. The block-design ports of the IP are unchanged; `gcm.v` gained an internal `core_status` output.

Required HAL sequence: KEY0-7, NONCE0-2 = IV, NONCE3 = 1 -> CTRL = INIT[|DECRYPT], CTRL = 0, wait BUSY = 0 -> BLOCK0-3 -> CTRL = NEXT, CTRL = 0, wait VALID, read BLOCK -> CTRL = DONE, CTRL = 0, wait TAG_READY, read TAG. Abort on ERR.

## Verification

| Test | Result |
|---|---|
| `scripts/regress.sh xsim` / `verilator` (HDL testbench, 15 rows) | 13 pass, 0 fail, 2 xfail in both simulators. The xfail rows replay the committed HAL c88eb56 sequence (finding 1), kept as documentation. |
| `scripts/cosim.sh` (Verilator): the **real `hal/aes_gcm_hw.c`** compiled with `-DAES_GCM_HW_SIM` against the RTL; 51 oracle vectors x (encrypt, decrypt, tampered tag, seq != 0 round trip) + 5 unsupported-length checks | 311/311 at LAT 0, 1, 5, 13, 40 and random gaps (seeds 7, 2024) |
| Negative control: same co-sim against RTL 3426d53 (before fix 2-4) | 204/311 fail at LAT 0, 311/311 at LAT 20; the harness detects the race |
| Vivado 2022.1 OOC synthesis, xck26-sfvc784-2LV-c, 10 ns | WNS +7.549 ns (post-synthesis estimate), no latches, no multi-driven nets; 4567 LUT, 5491 FF, 0 BRAM/DSP |

Random runs print their seed (`+SEED=n` replays). Vector file: `build/vectors_enc.txt` lists every vector with its source.

## How to rerun

```
cd hw/aes_gcm
bash scripts/regress.sh xsim                       # Windows, Vivado XSim
wsl -d Ubuntu -- bash scripts/regress.sh verilator # WSL
wsl -d Ubuntu -- bash scripts/cosim.sh 0 1 0       # real HAL vs RTL: lat seed rand
```

## Open items

1. **Board run.** Rebuild the bitstream from `hw/aes_gcm/rtl` (copy into the IP repo, re-package/refresh `gcm_axi_v1_0`, regenerate), deploy the HAL from this branch, then run `hal_test` and HW-encrypt / SW-decrypt (libsodium) on random vectors. Not done here.
2. **`aes_gcm_regs.h`**: apply `docs/data/aes_gcm_regs_h.patch` once both owners agree; then the `#ifndef` block in `aes_gcm_hw.c` can go.
3. **Coverage** (line/branch/FSM): deferred as requested. The testbench already prints wrapper/core state-visit histograms (`HIST` lines).
4. **Now in HW** (31c85e7): AAD, multi-block, partial blocks, empty PT; verified on 880 CAVP/Wycheproof/random vectors. Still not supported: non-96-bit IV, tags shorter than 128 bits. DMA/stream path: `docs/hardware/aes_gcm_dma_design.md`.
5. **Hypothesis, not verified**: the actual PS-to-PL AXI latency on the KR260 relative to the ~13-cycle threshold. It no longer matters with fixes 2-4, but it would explain any earlier "sometimes works" observations.

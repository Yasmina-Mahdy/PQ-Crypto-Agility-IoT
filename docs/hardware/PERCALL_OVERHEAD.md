# Per-call CPU overhead of the accelerators (branch feat/percall-overhead)

Status: implemented and tested on the PC against FAKE hardware (`test_percall_aes`, the new sections [i] and [j] of
`test_keccak_dma_cached`; every pre-existing test passes). **Nothing here has run on a board and no time was measured.** Counts are exact
(counted in the drivers); times come from `tools/percall_board.sh` tonight.

## 1. Where the time of a small call goes (counts, one call, steady state)

PR #14 measured AES at 28 register writes + ~4 reads + 3 cache-sync calls; the same count for Keccak, and what is left now:

| engine / path | reg writes | reg reads | flock | cache sync |
|---|---|---|---|---|
| AES, before (`PQ_PERCALL=old`) | 28 | 4 | 2 | 3 sysfs system calls (2 + wipe clean; sizes below the AXI-Lite crossover use AXI-Lite) |
| AES, new, other processes may exist | 27 | 3 | 2 | 3 user-space ops (aarch64) or 3 sysfs calls (armv7) |
| AES, new, `PQ_SINGLE_OWNER=1` | **8** | **2** | **0** | 3 user-space ops; **0** below the cut-off (uncached alias) |
| Keccak, before | 4 | 3 | 2 | 2 sysfs system calls |
| Keccak, new | 3 | 3 | 2 | 2 user-space ops, 0 below the cut-off |
| Keccak, new, `PQ_SINGLE_OWNER=1` | **3** | **3** | **0** | same |

(AES: 28 = S2MM 4 + core 14 + INIT 2 + STREAM 2 + MM2S 4 + 2 IOC clears; steady state means the same key and size as the previous call. A call
with a different key rewrites its 8 key words; the gateway's two directions use two keys, so a loop alternating encrypt and decrypt pays the
8 writes each time, the shadow is one slot. Reads: status polls and the final `STATUS.ERR` check; the fake completes at once, so the polls
count 1; on the board they are the number of reads until done.) The test fails if any of these numbers grows (`NEW_*` limits in the tests).

## 2. The fixes (what each does, and the condition that makes it safe)

**Single owner (`PQ_SINGLE_OWNER=1`, or `pq_single_owner_set(1)` from the gateway; `hal/pq_percall.h`).** The process promises it is the only
user of the accelerators. Then (a) `hal.c` and `keccak_hw.c` skip the cross-process flock (two system calls per call), the in-process mutex
stays; (b) the AES driver keeps a **register shadow** and does not write a register that already holds the value (KEY, NONCE0 and NONCE3,
the lengths when the size repeats, the DMA run bits and addresses; commands and the two LENGTH registers that start a transfer are always
written); (c) no BUSY poll between INIT and STREAM. Not single owner: nothing of this is used, because another process or the AXI-Lite backend
could change the registers. The shadow is dropped on every failure (`dma_gcm_run` fail path), core soft reset, re-probe (`probe_locked`,
`hw_mark_failed` in hal.c), unmap (bitstream switch) and after a failed AXI-Lite job; the AXI-Lite backend uses the same shadow, so neither
backend leaves the other a wrong belief. The shadow holds the session key: it is wiped (volatile) on every invalidation; the key is in the
accelerator's register anyway.

**(c) the BUSY poll between INIT and STREAM: skipped, the RTL proves it** (`fpga/aes_gcm_merge/gcm_axi_v1_0_S00_AXI.v`, quoted in the code at the place):
* l.901 `if (stream_pulse) begin pend_stream <= 1'b1; ...` sits OUTSIDE the `case (gcm_state)`: a STREAM edge is latched in every state, not lost.
* l.896 `pend_next <= 1'b0; pend_done <= 1'b0; pend_stream <= 1'b0;  // INIT supersedes queued ops` is inside `if (init_pulse)`: only an INIT edge
  clears it, and the INIT edge precedes ours.
* l.912-926, `GCM_IDLE`: `if (!core_busy) begin if (pend_init) ... else if (pend_next) ... else if (pend_done) ... else if (pend_stream) begin
  pend_stream <= 1'b0; if (core_in_session) begin ... rem_aad <= slv_reg27; rem_msg <= slv_reg28; ... gcm_state <= GCM_S_RUN` - pend_stream is
  dispatched only from IDLE with the core idle and only after pend_init (priority), and the lengths are read then, not when STREAM is written.
* l.1224-1226 `GCM_WAIT_INIT: if (core_busy) seen_busy <= 1; else if (seen_busy) gcm_state <= GCM_IDLE;` - IDLE is reached only after the core
  was busy and is done, i.e. with the session open (`gcm_core.v` l.77/125/211: `sess = (st == S_SESS)`, `in_session = sess`), so `core_in_session`
  is true at the dispatch. The poll only delayed the STREAM write. Residual risk, stated: not simulated (no Verilog simulator on this machine);
  the board correctness runs (`hal_hw_test`, `hw_crypto_api_crosscheck`) with `PQ_SINGLE_OWNER=1` are the test. Without single owner the poll stays.

**(d) fewer status reads.** The MM2S status wait (a read + an IOC clear write) is gone for every process: S2MM completes only after the tag, the
tag leaves the core only after the whole input was consumed, so MM2S is finished then (a stuck MM2S would stall S2MM into the timeout). In
polling mode the first status read waits `PQ_WAIT_US` (AES default: half the modelled job time, `hal/poll_model.h`; 0 = read at once; **Keccak: only when `PQ_WAIT_US` is set - corrected in docs/hardware/KECCAK_FASTPATH.md, its model is an unfitted estimate and the default spin added ~0.6 us to every small call**) - it saves reads
only, and a job that finishes early is noticed at most one read later. No read-backs exist in the drivers (checked by reading them). The final
`STATUS.ERR` read of AES is kept: it is a correctness check, not a read-back.

**(e) per-call checks once at attach: nothing to change.** On the real-hardware paths the board lookup, ID check, clock/state check and
mode decision already run once (at map time, `state_check_locked` once per process, `hal/keccak` re-probes only while the FPGA is down); per
call there is only an atomic load per switch. The simulation build repeats them at every open (that is what its tests rely on); no change.

**(f) cache maintenance.**
* aarch64 (KR260): `DC CVAC` (before the DMA reads) and `DC CIVAC` (before the CPU reads the result) per cache line on the buffer's virtual
  addresses, line size from `CTR_EL0`, one `DSB SY` after (`pq_dc_clean` / `pq_dc_flush`, shared by both drivers). `DC IVAC` is not allowed at
  EL0, hence CIVAC: it is only correct because the CPU never leaves a dirty line in a result area (every wipe is followed by a clean, Keccak never
  writes it in cached mode), so its clean half writes nothing back. Linux enables EL0 cache maintenance (SCTLR_EL1.UCI). armv7 (PYNQ-Z2) and
  `PQ_CACHE_SYNC=sysfs`: the u-dma-buf sysfs writes as before. `PQ_CACHE_SYNC=user` on another architecture is refused with a note.
* Inputs below `small_uncached_below_bytes` (board config, **placeholder 2048 B** on `kr260_combined`, 0 elsewhere; `PQ_SMALL_UNCACHED_BYTES`
  overrides, 0 = never) use a second mapping of the same buffer opened with `O_SYNC` (needs u-dma-buf `sync_mode` 1 or 2) and no cache
  maintenance at all. Mixing the two mappings is safe here because the cacheable alias never holds dirty lines when a call ends. **Honest
  expectation: with user-space maintenance costing a few ns per line, the uncached copy (32-bit accesses for AES, 16-byte for Keccak, each an
  uncached store) is probably SLOWER than maintaining the cache, so on the KR260 the cut-off is likely to be calibrated to 0**; it earns its
  keep where maintenance is a system call (`PQ_CACHE_SYNC=sysfs`, armv7). Variants 02 and 03 of the board script decide it.

## 3. Switches
`PQ_PERCALL=old` (everything above off, for A/B), `PQ_SINGLE_OWNER=1`, `PQ_CACHE_SYNC=user|sysfs`, `PQ_SMALL_UNCACHED_BYTES=N`,
`PQ_WAIT_US=N`. Board config: `small_uncached_below_bytes`. Counters (always on): `hal_aes_gcm_dma_counts_get`, `keccak_hw_counts_get`.

## 4. Not done, and why
* The AES key shadow is one slot: a loop alternating two keys gets no benefit (could be two slots; measure first).
* The final `STATUS.ERR` read and Keccak's `S2MM_LENGTH` / `STATUS` reads stay: they are correctness checks (short transfer, overflow).
* The AXI-Lite backend (used below 128 B in cached mode) benefits from the key/nonce shadow only; its per-block register traffic is unchanged.
* One commit per fix was asked; the fixes share files and the shared header, so the code is in one commit (`hal: per-call overhead a-f`),
  separated here and by the `PQ_PERCALL` / `PQ_SINGLE_OWNER` / `PQ_CACHE_SYNC` / `PQ_SMALL_UNCACHED_BYTES` switches, each measurable alone.

## 5. The floor (what is unavoidable), costs as variables
Per call, `t_floor = W*w + R*r + S*s + L*c_line + t_core`, where `w` = cost of one AXI-Lite register write (Device memory, posted), `r` = one
register read (the full round trip), `s` = one system call, `c_line` = one `DC CVAC/CIVAC` per cache line plus the one DSB, `L` = lines touched,
`t_core` = the core's own time (AES ~ a few cycles at 100 MHz, Keccak ~0.18 us at 250 MHz, both from `hal/poll_model.h`).

| engine | W | R | S (new, user maintenance) | formula |
|---|---|---|---|---|
| AES (DMA backend, single owner, steady state) | 8 | 2 | 0 | `8w + 2r + 3 DSB + L*c_line + t_core` |
| Keccak (single owner, cached, user maintenance) | 3 | 3 | 0 | `3w + 3r + 2 DSB + L*c_line + t_core` |
| Keccak / AES below the cut-off (alias) | as above | as above | 0 | no `c_line` term; the copies are uncached stores instead |

`r` is what `tools/wakelat` part C measures tonight (register read ns); `w`, `s`, `c_line` come from the same run (`percall_bench` variants 00
vs 05 isolate them: 00 - 05 = 20 writes + 1-2 reads + 2-5 system calls for AES). Filling in measured `w`, `r` shows whether the target of
2-3 us per call is reachable: if `r` is ~1 us the Keccak floor is ~3 us + the copy, i.e. the 2-3 us target is the floor itself, not a
number the software can undercut by much more.

## 6. Tonight's run
`sudo tools/percall_board.sh 2000` (KR260, `PQ_BOARD=kr260_combined`, pinned to one core): builds `tools/percall_bench.c`, runs 8 variants
(00 old, 01-03 new with sysfs / user / user + alias, 04-07 the same single owner), 16/64/256/1024 B, both engines, median/mean/p99 per call,
counts per call, every result checked against software (mismatch column must be 0). Also run `wakelat` part C for `r`, and
`PQ_SINGLE_OWNER=1 hal_hw_test 200 1` plus `hw_crypto_api_crosscheck` for the INIT->STREAM skip (c).

## Lifetime lock: single-owner is the default on kr260_combined (branch perf/lifetime-lock)
`PQ_SINGLE_OWNER=1` used to just skip the per-call flock, which is unsafe when a second process uses the FPGA. Now (`hal/pq_percall.h`, board field
`single_owner_default`, ON for `kr260_combined` only; `keccak_mempoll_default` also ON there; arm-ahead stays OFF):
* The first time an engine is used, the process takes that engine's lock file (`/run/aes_gcm_hw.lock`, `/run/keccak_hw.lock`; `AES_GCM_LOCKFILE`,
  `KECCAK_LOCKFILE`) with `flock(LOCK_EX|LOCK_NB)` and keeps the descriptor (`O_CLOEXEC`) until it exits. While it holds it: no per-call flock,
  register shadow, no INIT->STREAM BUSY poll. Threads and sessions of the process are serialised by the in-process mutexes / hw_queue (they never depended on the flock).
* **A second process** cannot get the lock: that engine runs in software in it, correct but slower, and it never touches the registers. One log line;
  it retries at most once per second, so it picks the FPGA up after the holder exits (Keccak: via the existing re-probe, `KECCAK_RETRY_SEC`, default 5 s).
* **A forked child** never uses the engines (software); it closes its copy of the descriptor so it cannot keep the lock alive after the parent exits.
* **An old-mode process** (`PQ_SINGLE_OWNER=0`, per-call flock) always used `LOCK_NB`: against a lifetime holder it finds the lock taken and uses software, never blocks.
* Counters: one line at exit (`hal: lifetime_lock aes_owner=yes|no aes_sw_calls_lock_held_elsewhere=N keccak_owner=... `), the Keccak driver prints
  `mp_fallbacks` at close, `percall_bench` prints both.
* Turn it off: `PQ_SINGLE_OWNER=0` (and `PQ_KECCAK_MEMPOLL=0` for the memory poll); `PQ_PERCALL=old` switches every optimisation off. Other presets are unchanged.
* Caveat: a tool that must run next to a running gateway (benchmark, `hw_concurrent_test`) is in software unless the gateway exits or is started with `PQ_SINGLE_OWNER=0`.

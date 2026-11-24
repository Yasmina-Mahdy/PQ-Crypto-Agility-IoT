# HAL audit (hal/*.c) — 2026-10-22

Scope: `hal/hal.c`, `aes_gcm_sw.c`, `aes_gcm_hw.c`, `aes_gcm_dma.c` at the state after commit `446117a`
(line numbers refer to that state). Method: reading, the PC test suite, and the board runs in
`docs/hw_runs/`. Findings marked *unverified* have not been confirmed on hardware.

Fixed in this pass (one clear bug): **F1** below. Everything else needs a decision.

## Findings

| # | Sev | Where | Finding | Status |
|---|---|---|---|---|
| F1 | Medium | `aes_gcm_dma.c` decrypt, ~L305-325 | After a part-way failure (timeout / DMA or core error) the output area of the DMA buffer could keep unauthenticated plaintext until the next operation; the wipe only ran after a completed transfer. | **Fixed** (`2b6df50`) |
| F2 | **High** (*unverified cause*) | `aes_gcm_dma.c:224-226, 281-282, 313, 317-318, 324` | `memset`/`memcpy` on the u-dma-buf mapping opened with `O_SYNC`. With u-dma-buf `sync_mode` = 1 (board default, `dma_coherent` = 0) that mapping is uncached Device memory on arm64, where glibc's `memset` (DC ZVA, unaligned overlapping stores) and `memcpy` (overlapping unaligned loads/stores for sizes that are not a multiple of 8/16) raise an alignment fault = **SIGBUS**. This matches the observed crash of `hal_hw_test 5 1 --no-lite` (SIGBUS, no output). The alternative cause is a bus error when touching the AXI DMA registers at `0xA0010000` (DMA in reset / no response). A `gdb -batch -ex run -ex bt -ex 'x/i $pc'` on the identical command distinguishes them (PC in `memcpy`/`memset` vs in `dma_wr`/`dma_rd`). | **Confirmed by gdb** (`__memset_zva64`, `dc zva`, address inside the `/dev/udmabuf0` mapping). **Mitigated**: `echo 2 > .../sync_mode` (write-combine), and the HAL now refuses to initialise the DMA backend unless `sync_mode` is 2. **Helper done (W6):** `aes_gcm_dma.c` no longer uses `memset`/`memcpy`/byte loops on the mapping; every access goes through `hal/dma_buf.h` (`pq_dmabuf_write/read/zero`): one aligned 32-bit volatile load or store each, head/tail words by read-modify-write, results byte-identical. Test `test_dma_buf` (fake buffer, odd offsets/lengths, access tracing). The `sync_mode` = 2 check is kept (the mode also decides caching). **Copy mode (2026-11-24):** the word-wise helper costs 5.6x on the PYNQ-Z2 (64 KiB DMA encrypt 24 MB/s instead of 135 MB/s, `docs/hw_runs/2026-11-24_pynqz2_dma-diag`). F2 was an aarch64 / Device-memory (`sync_mode` 1) failure; on armv7 the `sync_mode` 2 mapping is Normal non-cacheable memory, where memcpy was tested clean (`docs/hw_runs/2026-11-24_pynqz2_dma-copy`: 700k checks, no mismatch, no bus error). The uncached backend now has two copy modes: word-wise (F2, default on kr260, kr260_combined and unknown boards) and memcpy (`pq_dmabuf_*_fast`, default on pynqz2: board flag `dma_fast_copy_default`, env `AES_GCM_DMA_COPY=fast|word` wins). Both still refuse to start unless `sync_mode` is 2. The Keccak driver already had its own aligned buffer helpers (`buf_write_q/w`) and is unchanged. |
| F3 | Medium | `aes_gcm_sw.c:32,45` `aes_gcm_hw.c:221,227` `aes_gcm_dma.c:~270,284` | `seq_num_*` is read for the IV and incremented afterwards without atomicity. Two threads using the **same** `session_ctx_t` can build the same IV for two different plaintexts = AES-GCM nonce reuse (key recovery risk). The new mutex in `hal.c` protects the accelerator, not the session. | **Resolved by contract**: one thread per `session_ctx_t`, which does both encrypt and decrypt for it; different sessions on different threads. Confirmed by Team C. Written in `Crypto/include/crypto_api.h` (above `aead_encrypt`) and in the section below. No lock added; `session_ctx_t` is unchanged. Exercised by `tests/test_multi_session.c` (N = 2, 4, 8, 16 threads, plain and ThreadSanitizer). |
| F4 | Low | `aes_gcm_sw.c:45,67` `aes_gcm_hw.c:227,258` `aes_gcm_dma.c:284,315` | `seq_num` (uint64) wraps silently at 2^64: the IV would repeat for the same key. Unreachable in practice (2^64 packets) but there is no check; with `iv_seed` XOR seq the IVs are unique for 0 ≤ seq < 2^64. | **Fixed**: encrypt returns `CRYPTO_ERR_INVALID` at `seq_num_enc == UINT64_MAX` in all three backends (test_seq_exhaustion). Decrypt side (`seq_num_dec`) not changed. |
| F5 | Low | `aes_gcm_hw.c` `wait_status`, `hal_aes_gcm_hw_encrypt` | `wait_status` spins up to 1,000,000 register reads (~0.2 s) with no sleep and maps timeout and `STATUS.ERR` to the same `CRYPTO_ERR_BACKEND`; the AXI-Lite path has no recovery step after a timeout. | **Partly fixed** (clean error path only): on timeout/ERR the encrypt now wipes the partial output (decrypt already did), leaves `seq_num_enc`/`*ct_len_out` untouched and `CTRL` at 0; tested in `test_hal_backend_sim`. **Option 4 implemented** (decision taken): after `CRYPTO_ERR_BACKEND` from any hardware path `hal.c` marks the hardware failed for the rest of the process, logs once, and serves that call and all later ones with SW (the failed call leaves seq_num untouched and its output wiped, so the SW retry is safe). No accelerator reset, no RTL. Test: `test_hal_backend_sim`. **Softened (commit 5612876):** the HAL no longer stays in software for good: it re-probes the hardware with a backoff (first retry 1 s, doubling after each failed probe, cap 30 s), only between jobs, and a passing known-answer probe returns AES to the hardware; `AES_GCM_REPROBE=0` restores the old behaviour. Test `test_hal_reprobe`. A soft reset of the accelerator is still not done: it needs B's bitstream with the ID register. **Re-probe default (deliberate exception):** unlike the other hardware features, the AES re-probe stays ON by default (`AES_GCM_REPROBE=0` turns it off). This is a deliberate exception to the "defaults never change / hardware features stay behind options" rule: it only runs after a hardware failure inside a hardware session (`hal_aes_gcm_encrypt` with a `BACKEND_HW` context, hardware already marked failed), with a time-based backoff (1 s, doubling after each failed probe, cap 30 s), so software-only runs never reach it. **Update (B's bitstream with ID/VERSION/soft reset):** the soft reset now exists for the DMA path, see "ID / VERSION check, core soft reset and recovery" below. |
| F6 | Low | `aes_gcm_dma.c:196-203,205-208` | `dma_wait` polls up to 10,000,000 reads (~2 s); `dma_recover` waits at most 1000 reads for the reset bit and ignores a timeout; the GCM core is not reset on failure. | **Fixed**: `dma_recover` returns a status; a reset that does not complete is logged once and the call returns `CRYPTO_ERR_BACKEND` (it already did for the timeout itself). The GCM core is still not reset on failure (see F5 recovery options). **Later:** `dma_recover` was rewritten (reset both DMA channels, clear DMASR, core soft reset when the ID/VERSION allow it); see the section below. |
| F7 | Low | `aes_gcm_hw.c:217,235-237`, `aes_gcm_dma.c:~296`, `aes_gcm_sw.c` | No NULL checks for `ct_out`/`pt_out`/length out-pointers (encrypt checks `pt`/`ad` only; decrypt does not check `pt_out` for `pt_len>0`). `memset(pt_out, 0, 0)` with a NULL `pt_out` (`aes_gcm_hw.c:245,253`) is formally undefined. The libsodium path had the same contract. | **Fixed**: all backends return `CRYPTO_ERR_INVALID` for NULL `ctx`, `ct_out`, `ct_len_out`, `pt_len_out`, `ct`, and for NULL `pt_out` when there is plaintext (`test_hal_backend_sim`). |
| F8 | Low | `aes_gcm_hw.c` vs `hal.c` | The AXI-Lite backend returned `CRYPTO_ERR_INVALID` for a too-long message (> (2^32-2)*16 B), so `hal.c`'s "unsupported -> SW" fallback (it falls back ONLY on `CRYPTO_ERR_UNSUPPORTED`) never triggered. | **Fixed**: now `CRYPTO_ERR_UNSUPPORTED` (DMA already used it); test in `test_hal_backend_sim`. Note: the SW fallback for such a length is libsodium's, which calls `sodium_misuse()` (abort) above 2^36-32 B, so an oversize request through `hal.c` would abort; `aead_encrypt`/`aead_decrypt` now reject such lengths with `CRYPTO_ERR_INVALID` first (`AEAD_MAX_PLAINTEXT_BYTES`, `test_aead_len_cap`). |
| F9 | Low | `hal.c` | `hal.c` only dispatched the AXI-Lite HW backend; `hal_aes_gcm_dma_*` was called only from `hal_hw_test`. The AXI-Lite and DMA backends share one register file and are not mutually excluded when called directly. | **Fixed** (see "BACKEND_HW dispatch policy" below). Direct calls to the backend functions (benchmarks, `hal_hw_test`) still bypass the lock. |
| F10 | Low | `crypto_api.c` `aead_encrypt` | Behaviour change from the rewire: a failing SW encrypt now returns the HAL's `CRYPTO_ERR_GENERAL`; the old code returned `CRYPTO_ERR_AUTH` (a wrong code for an encrypt). No test or caller depends on it. | Informational |
| F11 | Info | `crypto_api.c:21` | `build_nonce()` is unused (was already unused before the rewire; `-Wunused-function` under the Makefile flags). | Not touched |

## Specific checks requested

**IV/nonce reuse per key.** `iv = iv_seed[0..3] ‖ (iv_seed[4..11] XOR seq_num_LE)`; `seq_num_*` is incremented only after a
successful operation, so a failed call (timeout, bad tag, UNSUPPORTED) reuses the same seq for the next attempt but never
emits a different ciphertext under the same (key, IV) unless the caller changes the plaintext between a failed and a
retried encrypt, in which case the failed attempt's output was discarded. HW → SW fallback in `hal.c` happens before any
increment, so no double use. Enc and dec use different fields (`*_enc` vs `*_dec`); the HAL does not check that
`aes_key_enc != aes_key_dec` or that the two `iv_seed`s differ (session management derives them from different KDF labels). Remaining
risks: F3 (concurrent use of one ctx), F4 (wrap), and copying a `session_ctx_t` by value (two copies advance independently → IV reuse).

**Constant-time tag comparison.** Yes in all three backends: `aes_gcm_hw.c:251` and `aes_gcm_dma.c:309` accumulate `diff |= a[i] ^ b[i]`
over all 16 bytes with no early exit; the SW backend relies on libsodium's constant-time check.

**Plaintext wipe on a bad tag.** AXI-Lite: `aes_gcm_hw.c:245,253` wipe `pt_out` on error and on mismatch (plaintext is written to
`pt_out` block by block before the tag is known, then wiped; a concurrent reader of that buffer could observe it). DMA: plaintext is
copied to `pt_out` only after the tag matches (`aes_gcm_dma.c:313`); on mismatch the input and output areas of the DMA buffer are
wiped (`:317-318`); after F1 also on a part-way failure (`:324`). The accelerator's key registers keep the last key until the next `INIT`
(no clear command in the register map).

**Who can open `/dev/mem` and `/dev/udmabuf0`** (board `kria`): `/dev/mem` is `crw-r----- root:kmem` (group has read only, the HAL
opens `O_RDWR`) and the kernel additionally requires `CAP_SYS_RAWIO`; `/dev/udmabuf0` is `crw------- root:root`. So only root
(or a process with those capabilities and DAC override) can use the HW or DMA backend; `ubuntu` is in `sudo` but not in `kmem`. The in-tree
`/dev/udmabuf` (`root:kvm`, `rw`) is a different device and is not used. Consequences: any root process can drive the accelerator or read the DMA
buffer (plaintext of the last operation until wiped); a gateway using the HW path must run privileged, or get narrower access via
a udev rule / dedicated UIO device (design decision).

**Leftovers of `reload_bitstream()`.** None: no `system()`, `fpga_manager`, `/lib/firmware`, `bootgen`, `usleep` or inline barrier remains in `hal/`.

**Partial blocks / enc-dec fields / register ordering.** Partial last AAD/data blocks: `feed_blocks` (`aes_gcm_hw.c:161-178`) passes `n & 0xF`
(0 = 16) in BLKCFG; verified on hardware (808/808 incl. edge lengths) and in co-simulation. `*_enc` fields used for encrypt, `*_dec` for decrypt in all
three backends. Register accesses go through a `volatile` pointer to a Device-mapped page, so they are neither reordered by the compiler
nor by the CPU; no barrier is used or needed on the tested path.

## Concurrency of the cached mappings (change A2)
`aes_gcm_hw.c:83-107` and `aes_gcm_dma.c:119-165`: double-checked initialisation under a mutex with a release store / acquire load of the
publication flag; the data published (`g_regs` / `g_dev`) is written before the release store and never modified afterwards, so readers
after the acquire load need no lock. A failed first attempt is not cached (retried next call). Mappings are never unmapped (process
lifetime); a forked child shares them; if u-dma-buf is reloaded the process must restart. ThreadSanitizer is clean on the part that can run
on a PC (`hal.c` locking in `test_hal_fallback`); the `/dev/mem` initialisation itself can only run on the board.

## Multi-process use of the accelerator (finding, and the cross-process lock)
**Finding (board, two `tests/hw_crypto_api_crosscheck` instances at once, 15 simultaneous trials):** 8 passed; 13 hit `CRYPTO_ERR_BACKEND`;
8 silently produced HW ciphertext that differed from software; 1 got `CRYPTO_ERR_AUTH` on a valid pair; afterwards the core was wedged
(`test_standalone` timed out on STATUS) until the bitstream was reloaded. Cause: the F3/A2 mutex lives in one process's memory, while the
register file and the 1 MiB DMA buffer are shared by every process, so a second process interleaved its key/nonce/data writes with the
first one's. The silent wrong ciphertext is the worst outcome.

**Lock semantics (`hal.c`, `hal_hw_lock_try()` / `hal_hw_unlock()`):**
- Order: in-process `pthread_mutex_trylock`, then `flock(fd, LOCK_EX|LOCK_NB)` on `/run/aes_gcm_hw.lock` (env `AES_GCM_LOCKFILE` overrides;
  mode 0600, `O_CREAT|O_RDWR|O_CLOEXEC`). Both are needed: a `flock` on the shared descriptor does not exclude threads. Released in reverse
  order on every exit path, after the whole hardware call (key and nonce writes, data, DMA buffer use, copy-out, buffer clear).
- Never blocks. Busy mutex, a lock held by another process, or a lock file that cannot be opened/locked: the call is served by the SW
  backend (correct output, `seq_num` advanced once, counted in `sw_fallback_*`). Busy-by-thread is `hw_busy_fallbacks`; busy-by-process or
  lock-file-unusable is the new `xproc_busy_fallbacks` (both are subsets of `sw_fallback_*`). A cannot-open failure is logged once to stderr.
  Consequence: a non-root process without a writable `/run/aes_gcm_hw.lock` and without `AES_GCM_LOCKFILE` silently runs BACKEND_HW on SW
  (it could not open `/dev/mem` anyway).
- The descriptor is opened lazily on the first BACKEND_HW call (under the mutex, so thread-safe) and kept for the process lifetime.
- The kernel drops a `flock` when its holder dies, including `kill -9`: a killed holder cannot leave the lock stuck. (It can still leave
  the *core* in a mid-operation state; there is no accelerator reset, see F5.)
- `fork()`: a child shares the parent's open file description and therefore the same lock. A `pthread_atfork` child handler closes the
  child's descriptor, re-initialises the mutex (it may have been copied locked) and the child reopens its own on first use.
- `session_ctx_t`, return codes and `seq_num` handling are unchanged. The test hooks (`hal_set_hw_backends_for_test`) switch the flock off
  because their stand-ins touch no hardware; `hal_hw_lock_reset_for_test(1)` switches it back on.
- Raw-register tools (`test_standalone`, `diag_nonzero`, `hw_error_paths`, `hal_hw_test`, `bench_dma_phases`) take the same flock through
  `hal/hal_flock.h` (`take_hw_lock()`, exit status 2 if another process holds it). `bench_hw_backends` calls the backends directly and does not.
- Tests: `tests/test_hal_xproc.c` (fork()ed processes against a fake accelerator in shared memory; `test_hal_xproc_nolock` is the same
  test with the lock compiled out and is registered `WILL_FAIL`, which proves it detects interleaving), board-only contention mode in
  `tests/hw_crypto_api_crosscheck.c`.
- Cost: see `bench/bench_hal_lock.c` (PC: about 0.22 us per lock+unlock pair; board number not yet measured).

## Threading contract (F3)
- A `session_ctx_t` is used by **one thread at a time**. `aead_encrypt`/`hal_aes_gcm_encrypt` read `seq_num_enc` to build the IV and
  increment it afterwards (same for `seq_num_dec` on decrypt); this read-modify-write is not atomic, so two threads on the same context can
  encrypt two different messages with the same IV under the same key (AES-GCM nonce reuse breaks confidentiality and authenticity).
- Different sessions can be used from different threads concurrently; the SW backend keeps no global state.
- The mutex in `hal.c` serialises the **accelerator** (a busy call is served by the SW backend). It does not protect a session.
- `session_ctx_t` is deliberately not extended with a lock. If a session must be shared, the caller serialises access to it.
- Copying a `session_ctx_t` by value creates two independent counters starting at the same value: do not use both copies.
- **Confirmed by Team C:** each session is used by exactly one thread, which does both encrypt and decrypt for it. F3 is therefore
  resolved by this contract (no code change was needed).
- Test: `tests/test_multi_session.c` runs N = 2, 4, 8, 16 threads, one session each, mixed encrypt/decrypt of 0, 1, 16, 17 and 4096 byte
  messages with 0 or 20 bytes of AAD, on the SW backend and on BACKEND_HW with stand-in hardware paths (so the mutex, flock and SW fallback run).
  It checks every result against libsodium, that no AUTH failure occurs on a valid pair, that no (key, IV) pair repeats within a session,
  that `hw + fallback + sw` in `hal_get_stats` equals the number of calls, and that two calls are never inside the accelerator together.
  It also reports the hardware share per N. A fallback to SW is expected under contention and is not a failure.

## Keccak accelerator: sharing between threads and processes (multi-session)
The Keccak engine is a separate accelerator (own AXI DMA, own buffer, `hal_keccak/`). It was audited together with AES-GCM:
- Before: `keccak_hw.c` had one in-process `pthread_mutex_t` (blocking). Nothing excluded a second **process**: two processes would
  each map `/dev/mem` and `/dev/udmabuf0` and drive the same DMA engine and buffer. `hal_keccak.c` also kept shared plain variables
  (`g_fail_run`, `g_warned`, `g_backend`, `g_last_probe`) that several threads write.
- Now: same pattern as `hal.c`, with **its own lock file** `/run/keccak_hw.lock` (env `KECCAK_LOCKFILE`). A job takes the mutex with
  `pthread_mutex_trylock` and then a non-blocking `flock`, both held from the start of the job to its end (for `keccak_hw_start` /
  `keccak_hw_finish`: until finish). Busy, or a lock file that cannot be opened, returns `KECCAK_E_BUSY`, which the HAL serves in software
  (it is not counted as an FPGA failure). The flock is dropped in a `fork()` child and reopened (as in `hal.c`), and by the kernel if the holder dies.
  The AES-GCM and Keccak locks are independent, so the two engines can run at the same time.
- The shared variables in `hal_keccak.c` are now accessed atomically; `hal_keccak_stats` gained `hw_busy` (calls that were served by software because
  the engine was in use by another thread/process); `hal_keccak_get_stats` reads the counters atomically.
- Contract (same as sessions): a `hal_keccak_ctx` or `hal_keccak_job` is used by one thread at a time; `hal_keccak_init` is called before concurrent use.
- A process that starts while another process holds the engine for longer than the start-up self-test waits (about 0.2 s) starts in software and
  tries the FPGA again after `KECCAK_RETRY_SEC` (default 5 s).
- Test: `tests/test_multi_session_keccak.c` (host simulation, `-DKECCAK_SIM` keeps the real mutex + flock and holds the "engine" `KECCAK_SIM_DELAY_US`
  per job): N = 2, 4, 8, 16 threads of one-shot, async and incremental hashing, checked against OpenSSL; exact `hw + sw == calls` accounting; and two
  real processes (B is served in software while A has a job in flight, and uses the engine once A is done).


## BACKEND_HW dispatch policy (F9)

`hal_aes_gcm_encrypt/decrypt` with `ctx->backend == BACKEND_HW`:

1. `pthread_mutex_trylock(g_hw_lock)`. If it is held (accelerator busy) the call is served by SW, as before.
   **One** mutex covers both hardware paths, which is required because AXI-Lite and DMA drive the same register file
   (KEY, NONCE, CTRL, STATUS ...): the DMA backend programs the same registers over AXI-Lite and then streams data.
2. Under the lock, `total = pt_len + aad_len` (decrypt: `ct_len - 16 + aad_len`).
   `total < threshold` selects AXI-Lite; `total >= threshold` selects DMA.
   Threshold = `HAL_DMA_MIN_BYTES_DEFAULT` (**17**, `hal.c`), overridable with the environment variable
   `AES_GCM_DMA_MIN_BYTES` (decimal/hex/octal integer, read once at the first BACKEND_HW call; `0` = always DMA; invalid values are
   ignored with a one-line stderr message). Basis: the stage-3b fits (AXI-Lite 3.1 us + 123 ns/B, DMA 5.5 us + 6.3 ns/B) cross at about 20 B. **Direct measurement (board, stage 3b, `docs/hw_runs/20261022_220638_hd_part2/part3_threshold_*.txt`, median of 200 interleaved calls): AXI-Lite 5.23 us at 16 B, 7.2 us for 17..32 B, 9.15 us for 33..48 B (about 2 us per extra 16-byte block); DMA 5.75 us flat. AXI-Lite is faster only at 16 B (and below), DMA from 17 B on, so the default is 17** (it was 32, a rounded choice that cost up to 1.45 us on 17..31 B requests); the env override stays.
3. DMA unavailable: the first DMA use probes `hal_aes_gcm_dma_init()` (sysfs `phys_addr`/`size`, `sync_mode == 2`, `/dev/mem` and
   `/dev/udmabuf0` mappings). On failure `hal.c` logs `hal: DMA backend unavailable (code N), ...` **once** (the backend itself also
   prints its own sync_mode hint once) and uses AXI-Lite for all sizes for the rest of the process. The result is cached, so no per-call retry cost;
   restart the process after fixing the board setup.
4. DMA returns `CRYPTO_ERR_UNSUPPORTED` (message does not fit the 1 MiB buffer): the call is retried on AXI-Lite; if that also returns
   `UNSUPPORTED` the SW backend serves it. Any other DMA/AXI-Lite error (`CRYPTO_ERR_BACKEND`, `AUTH`, `INVALID`) is returned as is, with no
   retry on another path (as before for AXI-Lite). Return codes and the per-call `seq_num` handling are unchanged (it is advanced only by the
   path that succeeds).

**Lazy initialisation with both backends.** AXI-Lite (`g_regs`, `g_regs_lock`) and DMA (`g_dev`, `g_dev_lock`, `g_buf_fd`) each use their own
double-checked, release/acquire lazy initialisation with a mutex, a failed attempt is not cached inside the backend, and they map the same
physical page independently (two separate `mmap`s of `AES_GCM_BASE`, which is harmless). Through `hal.c` both initialise under `g_hw_lock`,
so they never run concurrently; called directly and concurrently they still do not share any mutable state. No lock-order issue: neither
init takes the other's lock, and `g_hw_lock` is outermost.

Tests: `tests/test_hal_dispatch.c` (stand-ins for both paths through `hal_set_hw_backends_for_test`, no hardware).


## F5 recovery options (proposal - not implemented)

What exists today (`hal/aes_gcm_regs.h`, `docs/aes_gcm_regs_h.patch`): `CTRL` is write-only with five command bits - `INIT` (bit 0), `NEXT` (1),
`DONE` (2), `DECRYPT` (3, only meaningful with INIT) and `STREAM` (4); commands act on a rising edge and are **queued until the core can take
them**. `STATUS` has `READY` (0, = !BUSY), `VALID` (1), `TAG_READY` (2), `TAG_OK` (3, reserved), `BUSY` (4) and `ERR` (5, "NEXT/DONE without
INIT"). There is **no reset or abort bit** in `CTRL`, and no documented way to clear `ERR` other than a new `INIT` (assumed, not verified in RTL).
The AXI DMA has its own soft reset (`DMACR.RESET`, used by `dma_recover`), but that resets only the DMA engine, not the GCM core.

Why a timeout can persist: a core that never raises `VALID`/`TAG_READY` (e.g. stream-mode command left pending, or a wedged FSM) also never clears
`BUSY`; since commands are *queued until the core can take them*, a recovery `INIT` may itself just queue behind the stuck command.

Options:
1. **Do nothing in software (current).** Return `CRYPTO_ERR_BACKEND` and rely on the next call's `INIT` to restart the core. Zero risk, but
   unverified: needs a board test that wedges the core on purpose and checks that the next INIT recovers it.
2. **Retry once after a recovery `INIT`:** write KEY/NONCE (any values), `CTRL = INIT`, `CTRL = 0`, wait `BUSY == 0` with a bounded poll; success means
   the core was recoverable. Needs the RTL confirmation that `INIT` aborts any in-flight command and clears `ERR`/`BUSY` (read `gcm.v` /
   the AXI wrapper), and a board test. Cheap, no RTL change.
3. **Add a soft-reset bit to the RTL** (for example `CTRL[5] = SOFT_RESET`, clearing the FSM, `BUSY`, `ERR`, `VALID`, `TAG_READY` and the queued
   command). Cleanest, but is an RTL + bitstream change (stage 4) and a `regs.h` change; the HAL would then reset on every timeout and mark the
   backend failed (fall back to SW) if `BUSY` does not clear.
4. **Latch the backend as failed** after a timeout (stop using HW for the process, SW only) - no accelerator interaction needed, trades
   throughput for safety. Can be combined with 1 or 2.

Recommendation: 4 now (small, HAL-only), 2 only after reading the RTL for what `INIT` does mid-operation, 3 if the board shows that a wedged
core does not recover. **Decision needed.**


## ID / VERSION check, core soft reset and recovery (AES and Keccak; B's bitstream, same on both boards)

Offsets from each core's base. **AES:** CTRL 0x40 (write-only, commands on a 0-to-1 edge; bit 3 decrypt, bit 4 stream, bit 5 soft reset), STATUS 0x44 (bit 4 BUSY),
ID 0x78 = 0x4147434D ("AGCM"), VERSION 0x7C = 0x00010001. **Keccak:** CTRL 0x10 (bit 0 soft reset), ID 0x18 = 0x4B454343 ("KECC"), VERSION 0x1C = 0x00010001.
VERSION [31:16] is the version, bit 0 = "soft reset present". The registers alias across the window (every 0x80 on AES, 0x20 on Keccak), so a wrong offset hits
a real register: the defines in `aes_gcm_regs.h` and `keccak_regs.h` are exact.

- **ID check.** `pq_aes_id_classify` / `pq_keccak_id_classify` (`hal/board_config.h`) give MATCH, BYTESWAPPED, ABSENT (0 or 0xFFFFFFFF) or UNKNOWN. The check is
  **warn-only everywhere: it never refuses to open and never changes behaviour**; each warning prints once per process. Default by preset
  (`id_check_warn_default`): **warn on `pynqz2` and `kr260_combined`, off on the single-design `kr260` and `pc`** (unset `PQ_BOARD` is `kr260`).
  `PQ_ID_CHECK=off` or `=warn` always wins, in both directions. A garbage value prints an "ignoring PQ_ID_CHECK" note and the preset default applies (it
  used to mean off). ID and VERSION are read **once when the core is mapped**, even with the check off, because the class gates the soft reset: Keccak at
  `keccak_hw_open`, the AES DMA path in `dev_init_locked` (the simulation build reads them at every open). The AES AXI-Lite path (`aes_gcm_hw.c`) reads the ID
  only when the check is on.
- **Soft reset, gated.** Issued **only when the ID classified as MATCH and VERSION bit 0 is set**; for BYTESWAPPED, ABSENT, UNKNOWN or VERSION bit 0 clear nothing is
  written and behaviour is as before (on an old bitstream the aliased 0x7C / 0x1C can have bit 0 set by accident and a write to CTRL could hit a real register).
  AES: CTRL = bit 5 **alone** (the write clears all of CTRL and drops any other command bit), one full 32-bit write, then poll STATUS BUSY until 0, timeout 10 ms
  (`SRESET_TIMEOUT_MS` in `aes_gcm_dma.c`); a timeout is `CRYPTO_ERR_BACKEND` (-4). Keccak: CTRL = 1, one full 32-bit write, poll CTRL bit 0 until 0, timeout 10 ms
  (`KECCAK_SRESET_TIMEOUT_MS`); a timeout is `KECCAK_E_SRESET` (-10). The AES reset keeps KEY, NONCE, TAG_IN, BLKCFG, AAD_LEN, MSG_LEN and clears VALID, TAG_READY, ERR and the
  results (TAG_IN reads back 0: never verify it by reading); the Keccak reset clears the core, input logic, output FIFO and STATUS and keeps MODE, OUT_LANES, SCRATCH, so
  the driver's MODE cache stays valid. Neither touches the DMA. The AES driver caches no CTRL, mode or key state: every job writes INIT|DECRYPT and STREAM, key, nonce and
  lengths afresh.
- **Recovery after a failed or hung job**, in this order: (a) reset both DMA channels (DMACR bit 2 on MM2S and S2MM) and wait until each reads 0 (AES: 100 ms per channel;
  Keccak: `KECCAK_TIMEOUT_MS`, default 500), (b) clear the DMASR interrupt status of both channels (write 1 to clear; no UIO fd is written here, see `DMA_IRQ.md`),
  (c) the core soft reset, only if gated in, polled until done, (d) then the existing re-probe (AES: `hal.c` backoff; Keccak: `hal_keccak` retry). DMA goes first because a
  running DMA would feed old data into a freshly reset core. If a reset does not complete the job fails like any other hardware failure (AES: `CRYPTO_ERR_BACKEND`;
  Keccak: `KECCAK_E_SRESET` for the core, the job fails and the core stays marked dirty), so the software fallback, the failure counters and the backoff apply unchanged. If a
  DMA reset does not complete, the core is not reset.


# The poll window: measure it, calculate it, fix the busy CPU (task T3)

Status: implemented and tested on the PC against FAKE hardware (`test_pollwin`, plus the existing `test_dma_irq`, `test_aes_dma_irq`,
`test_keccak_irq`, which pass unchanged). **Nothing here has run on a board.** Every number in section 1 marked *(sim)* comes from the
cost model in `tools/pollmodel.c`, not from hardware. The default behaviour is unchanged: `PQ_POLL_MODE` unset = the 50 us fixed window,
`PQ_DMA_OPT` and `PQ_DMA_PROFILE` unset = nothing new happens.

## 1. Summary

**Why the CPU stays busy (what the code and the model say; the board run tonight confirms or refutes it).** Three separate costs, not one:

1. *The wait.* The interrupt path polls 50 us and then sleeps. A 64 KB job is ~126 us: the window is spent (50 us of CPU), then the sleep
   adds the wake-up latency on top of the job. That is the worst of both worlds: 61 us CPU **and** +40% latency *(sim, wake cost 50 us)*.
   This matches what was measured ("polling off saved at most 12% CPU and cost 3-43% throughput"): the interrupt path alone is slower, and it
   saves little because the wait is not where most of the CPU goes.
2. *Copies, cache maintenance, register traffic* are paid either way. Per 64 KB call in cached mode the CPU moves/cleans/invalidates about
   4 x 64 KB through cache maintenance (clean input+output area, invalidate output, clean the wiped input) plus 3 x 64 KB of copies
   (in, out, wipe) *(counted in simulation, `test_pollwin`: 65 664 cache bytes per 16 KB message)*, and does 28 register writes + 4 reads
   (`PQ_DMA_PROFILE=1` counts them exactly). The 150 us (HAL) vs 126 us (FPGA) gap, 24 us, is that.
3. *Register accesses are slow* (AXI-Lite through `/dev/mem`, Device memory): ~32 per call. Their cost per access is measured by
   `tools/wakelat` part C tonight; until then it is unknown, not assumed.

**What each option changes** (simulated now; board tonight). "Wait" = only the completion wait, copies etc. not included.

| change | where | effect in simulation | effect to measure tonight |
|---|---|---|---|
| `PQ_POLL_MODE=sleeppoll` (or `adaptive`) | wait | 64 KB: latency 129 us vs 176 us (fixed), CPU 14 us vs 61 us; 16 KB and below: same as polling | cpu_fraction and throughput per size, `--poll-mode all` |
| `PQ_POLL_MODE=wakecost` | wait | 64 KB: CPU 11 us but latency 176 us (same as pure irq): saves CPU, costs throughput | as above |
| `PQ_DMA_OPT=sync` | cache | cache bytes per call -17% (65 664 -> 54 698 for a 16 KB message); register accesses unchanged | `sync` phase of the profile; `sync_for_*` are system calls |
| `PQ_DMA_OPT=clear` | registers | 1 register write less per call after an interrupt wake-up (30 -> 29) | negligible; kept because it is free |
| fewer register accesses beyond that | | **not done**, see section 6: the large item (key cache, 8 of 32) is unsafe across processes; INIT->STREAM without the BUSY poll needs the RTL checked | |

**Recommendation for the board run:** run `--poll-mode all`, expect `sleeppoll` or `adaptive` to win at 64 KB and tie with `poll` below ~16 KB,
and set the winner's wake cost from `tools/wakelat` (`PQ_WAKE_US`). Do not change the default before that run.

## 2. Theoretical model (c)

`hal/poll_model.h` (header only, used by the strategies and by `tools/pollmodel`).

```
expected(in, out) = max(  setup + units x cycles_per_unit / fclk ,   max(in, out) / (axi_bytes_per_cycle x fclk)  )
```

| term | AES-GCM | Keccak |
|---|---|---|
| unit | one 16 B block of the longer stream, +1 (GCM length block) | one 136 B rate block absorbed (the pad always adds one: `floor(in/136)+1`); each extra squeeze block adds `cycles_extra` |
| cycles_per_unit | **3.0** (fitted, see 2.4); RTL alone: 1.0 | **45** (RTL, serial, see 2.2); overlapped lower bound 27 |
| fclk | `aes_clk_hz` of the board config: KR260 99 999 999 Hz, PYNQ-Z2 100 MHz | `keccak_clk_hz`: KR260 249 999 998 Hz, PYNQ-Z2 58 823 529 Hz |
| axi_bytes per cycle | KR260 16 (DMA 128 bit, HP port 128 bit), PYNQ-Z2 8 (DMA 128 bit but the HP port is 64 bit: `PCW_S_AXI_HP0_DATA_WIDTH 64`) | 8 (DMA 64 bit) |
| setup | 3.0 us (fitted together with the cycles) | 1.0 us (**estimate**, nothing measured) |

Data widths are from `fpga/bd/merged_rtl_kr260.tcl` / `merged_pynqz2.tcl` (`c_m_axi_*_data_width`, `PSU__SAXIGP2__DATA_WIDTH`).
Input and output are separate AXI channels, so the bound uses the larger of the two, not the sum.

### 2.1 AES from the RTL
`fpga/aes_gcm_merge/gcm_core.v` header: unrolled AES-CTR pipeline (`aes_pipe.v`, latency 15, one block per clock) and a single-cycle GHASH
multiplier (`gcm_gmul.v`), "one 16-byte block per clock cycle". Key schedule 19 cycles. So the RTL floor is ~1 cycle/block + ~40 cycles
start-up (0.4 us). For 64 KB that is ~42 us, which is also what the 128-bit link allows (65 552 B / 16 B / 100 MHz = 41 us).

### 2.2 Keccak from the RTL
`fpga/keccak_merge/rtl/Permute.v`: one round per clock, counter 0..23, then a done cycle: 24 rounds + start + done. `SHA3_v2.v` absorbs 1 lane
(8 B) per cycle: a 136 B block is 17 lanes. Serial sum per rate block: 17 absorb + 1 load + 1 start + 24 rounds + 1 done/output + 1 hand-over
= **45 cycles = 0.18 us at 250 MHz** (matches the figure the supervisor named). The header of `SHA3_v2.v` says the absorb of the next
block overlaps the permutation of the previous one, which would give ~27 cycles/block (0.108 us) on long messages. **Not verified** (no
simulator run, no board); the model keeps 45 because under-predicting a job time is the dangerous direction for a poll window.
At the PYNQ-Z2's 58.8 MHz a block takes 0.77 us.

### 2.3 Sanity checks (`test_pollwin` asserts them)
| check | model | expected |
|---|---|---|
| KR260 AES, 64 KB | 125.9 us | ~126 us (3 cycles/block at 100 MHz) |
| KR260 Keccak, per 136 B block | 0.1800 us | ~0.18 us at 250 MHz |
| link bound, 64 KB, KR260 | 41.0 us | 65 552 B / (16 B x 100 MHz) |
| link bound, 64 KB, PYNQ-Z2 | 82 us (< the 123 us the cycles need, so it does not bind) | |

### 2.4 What the model does NOT explain: the factor 3
The RTL needs 1 cycle per block, the measured 64 KB job is 126 us = 3 cycles per block. The model uses 3 because that is what was measured,
and says so (`rtl_cycles` 1 vs `cycles_per_unit` 3 in the struct). The 2 extra cycles are DMA burst/HP-port behaviour, not the core. I did not
find the cause in the RTL or the block design. Two ways to settle it tonight: run the same job with the core in loop-back (or read the DMA's
own transfer time), or fit `cycles_per_unit` and `setup_us` from two sizes (`pollmodel table` prints the model for comparison with the
`dma_poll` rows of the benchmark). Re-fit then; every constant is one line in `poll_model.h`.

`tools/pollmodel table [--board B] [--engine aes|keccak]` prints the table with its parts (setup, cycles, link bound).

## 3. Measuring the wake cost (b): `tools/wakelat`

```
gcc -O2 -I hal -D_FILE_OFFSET_BITS=64 -DHAL_SW_AES_OPENSSL tools/wakelat.c hal/hal.c hal/aes_gcm_sw.c hal/aes_gcm_sw_openssl.c \
    hal/aes_gcm_hw.c hal/aes_gcm_dma.c -lsodium -lcrypto -lpthread -o wakelat        # (on the board; CMake builds it on a PC)
sudo env PQ_BOARD=kr260_combined ./wakelat [--n 1000] [--cpu 2] [--size 65536]
```
* **A, any host:** a reader thread sleeps in `ppoll` on a pipe, the main thread writes after a random idle gap; latency = reader wake time -
  time just before the write. p50/p90/p99. The context-switch half. (On the PC used for development: p50 4 us; a board with cpuidle will differ,
  that is the point.)
* **B, board:** the same 64 KB job through `hal_aes_gcm_dma_encrypt` (polling) and through the interrupt path with `mode irq` (no window). The job
  time cancels: `wake = median(irq call) - median(poll call)` = UIO interrupt + context switch + the extra UIO system calls. It prints how many
  jobs actually slept and warns if most did not (then the figure is not a wake cost).
* **C, board:** one AXI-Lite register read through `/dev/mem` in ns (20 000 reads of the AES ID register).
* Output ends with `PQ_WAKE_US=<n>`: `export` it, the strategies read it. Default until measured: 50 us, a placeholder.

## 4. The window strategies (a): `hal/pollwin.h`, env `PQ_POLL_MODE`

W = wake cost (`PQ_WAKE_US`), P = predicted job time from section 2, slack 1.25 (`PQ_POLL_SLACK`). `dma_irq_wait` asks `pq_pw_plan()` for a plan
{pre-sleep, poll window} per job; the plan is a pure function, so the unit tests and `pollmodel sim` run the same code as the HAL.

| mode | plan | note |
|---|---|---|
| `fixed` (default) | poll `PQ_IRQ_POLL_US` (50 us), then sleep | the old behaviour, unchanged |
| `wakecost` | P < W: poll through P x slack; else sleep at once | saves CPU on long jobs, pays W in latency |
| `predict` | poll through P x slack + 2 us, sleep only on overrun | CPU = the whole job |
| `sleeppoll` | sleep (timed `ppoll` on the UIO fd) until P - W, then poll the tail P x 0.25 + 5 us | the wake latency is spent before the job ends; an early interrupt ends the sleep |
| `adaptive` | as `sleeppoll` with P = running average of the measured completion time per size bucket (log2 of the bytes), 25% weight; cold bucket: the fixed window | needs no model; slept completions have W taken off so they do not inflate the average |
| `poll` | poll until done (reference) | |
| `irq` | one status read, then sleep (reference) | |

Pre-sleeps shorter than 20 us are not started (the system call costs about that). Stats added to the interrupt path: `presleep` (jobs that began
with a timed sleep), `poll_us` (total busy-poll time); both are in the `dma_irq stats` line of the benchmark log.
The Keccak driver uses the same code (`KECCAK_IRQ=1` + `PQ_POLL_MODE`; its model is `pq_model_keccak`).
Through the HAL: `AES_GCM_DMA_IRQ=1 PQ_POLL_MODE=sleeppoll`.

### Simulation (`pollmodel sim`, KR260 AES, wake 50 us, timer overshoot 50 us, sleep cost 3+8 us CPU, true job = model +-10%)
mean latency us / CPU us per job, wait only:

| bytes | job | fixed | wakecost | predict | sleeppoll | adaptive | poll | irq |
|---|---|---|---|---|---|---|---|---|
| 4096 | 10.7 | 10.7 / 10.7 | 10.7 / 10.7 | 10.7 / 10.7 | 10.7 / 10.7 | 10.7 / 10.7 | 10.7 / 10.7 | 60.7 / 11.0 |
| 16384 | 33.8 | 33.8 / 33.8 | 33.8 / 33.8 | 33.8 / 33.8 | 33.8 / 33.8 | 33.8 / 33.8 | 33.8 / 33.8 | 83.8 / 11.0 |
| 65536 | 125.9 | **175.8 / 61.0** | 175.7 / 11.0 | 125.8 / 125.8 | **129.1 / 14.2** | 138.2 / 11.1 | 126.3 / 126.3 | 176.0 / 11.0 |

If the model is 50% too optimistic (`--bias 1.5`, true 64 KB job 189 us): fixed 239/61, sleeppoll 239/59, **adaptive 207/11**, poll 189/189.
If it is 40% too pessimistic (`--bias 0.6`): sleeppoll 124/11 (sleeps through the end), adaptive 83/11, poll 76/76.
With W = 100 us (`--wake-us 100 --timer-us 100`) the picture is the same, fixed 64 KB costs +100 us. So: `sleeppoll` when the model is right,
`adaptive` when it may not be (and the model of section 2.4 is exactly the one with a known unexplained factor), `fixed` is wrong for jobs of
50-200 us whatever W is. **These are assumptions, not measurements:** wake 50/50 us, 3+8 us CPU per sleep. Tonight's `wakelat` replaces them
(`--wake-us W --timer-us T --sys-us S --wake-cpu-us C`).

## 5. Per-call timing breakdown (d): `PQ_DMA_PROFILE=1`

`hal/dma_prof.h`, AES DMA path (`aes_gcm_dma.c`). Off by default: one pointer test per phase boundary. Printed at exit as `dma_profile[aes]`; the
benchmark (`pqbench`) prints one line per cell (`dma_profile[dma_poll enc 65536 B x1]`) so sizes can be compared.
Phases (their sum is the call): **setup** (register writes/reads that start the job), **copy_in**, **sync** (every cache-maintenance
system call: before the job, after it, after the wipe), **wait** (until S2MM completion + the MM2S status + the core's error read), **copy_out**,
**wipe** (the memset; its clean counts under sync), **book** (argument checks, IV, sequence number, tag compare).
Counters per call: register writes, register reads outside the wait, register reads inside it (these scale with the job time, they are the
poll loop), cache-maintenance calls and bytes.

Exact in simulation (`test_pollwin`, 28 writes asserted): **28 register writes + 3 reads + (1 or more in the wait) = ~32 accesses per call**: S2MM 4
(DMACR, DA, DA_MSB, LENGTH), core 14 (8 key, 3 nonce, nonce3, 2 lengths) + INIT 2 + STREAM 2, MM2S 4, IOC clears 2. Three cache-maintenance calls per
call in cached mode. Times in simulation are meaningless (no hardware); the board gives them. Keccak has its own existing profile
(`g_job_prof`, set in `keccak_hw.c`) and already caches its register writes; I did not touch it.

## 6. Fixes tried (e)

Implemented, env-selectable, default off (`PQ_DMA_OPT=sync,clear`):
* **`sync`** - the clean before the job covers the input range only, direction to-device, instead of input + alignment gap + the whole output
  area. Safe because the output area never holds a dirty line (the two wipes clean what they zero; a failed clean sets a flag that forces the
  full clean again; the first job of a process always does the full clean). **-17% cache bytes** in simulation. The wipe clean (input) and the
  invalidate (output) are untouched: the wipe is the plaintext-residency guarantee.
* **`clear`** - after an interrupt wake-up the IOC bit was already cleared by the re-arm (`dma_irq_reenable` clears before it writes the fd), so the
  explicit clear write is skipped; the poll path still clears. 30 -> 29 register writes.
* **the window strategy** (section 4): the only change that touches the large cost in the supervisor's data.

Considered and **not** done:
* **Key register cache** (skip 8 key writes when the key is unchanged: 8 of ~32 accesses). The registers do keep the key, but another process or the
  AXI-Lite backend can change it between two DMA jobs (`hal_flock` serialises them, it does not tell us the key changed). A stale key produces a
  wrong ciphertext silently, which is the worst failure available. It would need a shared "last key" fingerprint under the hardware lock, written by
  every backend; a design, not a tweak.
* **INIT then STREAM without polling BUSY** (saves 1-3 reads). The wrapper latches `pend_stream` and dispatches it when the core is idle
  (`gcm_axi_v1_0_S00_AXI.v` `GCM_IDLE`), but it only dispatches `if (core_in_session)` and otherwise sets `err_flag`; whether the core is already
  in session at the first idle cycle after INIT is a timing property I cannot check without an RTL run. Needs the Verilator co-simulation or the board.
* **Skipping the S2MM `DMACR.RS` write** when already running (2 writes): state can be reset by another process; failure mode is a hang until the
  timeout, not corruption, but the gain is 2 of 32.
* **In-place operation / skipping the wipe**: see the zero-copy note; the wipe is a security property.

## 7. Zero-copy: design note (f), no code

Goal: remove copy_in and copy_out (and the wipe memset of data the caller already owns) by letting the caller build the plaintext where the DMA
reads it and read the ciphertext where the DMA wrote it. Only meaningful in **cached** buffer mode; in uncached (write-combine) mode the CPU may only
use the 32-bit stores of `dma_buf.h` (audit F2), so a caller cannot write into it freely.

**API (sketch)**
```
typedef struct { uint8_t *aad; uint8_t *data; size_t cap; /* writable window inside the DMA buffer */ int slot; } pq_dma_in_t;
typedef struct { const uint8_t *data; const uint8_t *tag; size_t len; int slot; } pq_dma_out_t;

int hal_aes_gcm_dma_acquire(session_ctx_t *, size_t aad_max, size_t data_max, pq_dma_in_t *in);   /* a slot, or UNSUPPORTED/BUSY */
int hal_aes_gcm_dma_submit_enc(session_ctx_t *, pq_dma_in_t *in, size_t aad_len, size_t pt_len, pq_dma_out_t *out);
int hal_aes_gcm_dma_submit_dec(session_ctx_t *, pq_dma_in_t *in, size_t aad_len, size_t ct_len, const uint8_t tag[16], pq_dma_out_t *out);
void hal_aes_gcm_dma_release(pq_dma_in_t *in, pq_dma_out_t *out);                                /* wipes, returns the slot */
```
**Ownership.** The u-dma-buf is split into N slots (cache-line aligned, each AAD|pad|data|pad + gap + output). `acquire` gives a slot to one
caller; between `acquire` and `submit` the caller owns the *input* window and writes it with ordinary stores; `submit` takes the slot (the caller must
not touch it, not even read, until it returns); after `submit` returns the caller owns the *output* window read-only until `release`. One hardware
job runs at a time (the HAL lock is taken inside `submit`, not held across acquire..release, so a slow producer does not block other users).
Decrypt: `out->data` is returned **only** after the tag matched; on a mismatch the slot is wiped by the HAL and `CRYPTO_ERR_AUTH` returned with no
pointer (the existing rule, kept).
**Cache rules.** (1) Every region starts and ends on a 64 B line, input and output in different lines, with a gap, so a clean or invalidate never
touches a neighbour's line: an invalidate of a partly-shared line would throw away the neighbour's dirty data. (2) `submit` cleans exactly the
input range (to-device) and invalidates exactly the output range after completion (for-cpu): the `sync` option's invariant, the output area never
dirty. (3) `release` wipes what held plaintext (memset + clean), as the copy path does now. (4) The caller must not leave plaintext references
past `release`. (5) Never mix a slot's cached view with the uncached `dma_buf.h` accessors.
**What it saves.** copy_in + copy_out (2 x 64 KB memcpy) and the caller's own copy into the HAL; not the cache maintenance, not the registers. The profile
(section 5) says how much that is on the board: if copy_in + copy_out are small next to sync + setup, it is not worth the API.
**Open points.** Slots vs the 1 MiB buffer on the PYNQ-Z2 (64 KB x 2 x N). Receive side: the L2 layer would need to read the ciphertext straight from the
socket into a slot (`recv` into the mmap'd buffer): fine with cached mappings, but the buffer is physically contiguous kernel memory, so it should not be
exposed to anything that can fault it out. In-place (output over input) would halve the slot but the S2MM write could overtake the MM2S read of a
burst that is already in flight; not recommended without a testbench run.

## 8. Run list for tonight (no board access today)

```
# 1. wake cost (KR260 first, then PYNQ-Z2):  sudo env PQ_BOARD=kr260_combined ./wakelat --n 1000 --size 65536   -> note PQ_WAKE_US, register read ns
# 2. profile of the polling and the interrupt path, sizes 16 B .. 64 KiB:
sudo env PQ_DMA_PROFILE=1 python3 tools/pq_benchmark.py --board kr260_combined --only aes_grid --sizes 16,1024,4096,16384,65536 --out docs/hw_runs/<date>_profile   # the dma_profile lines are in the run folder's run.log
# 3. the sweep:      ... --poll-mode all [--sizes ...]                       (rows dma_irq:<mode>; PQ_WAKE_US exported)
# 4. options:        PQ_DMA_OPT=sync,clear  vs  unset, with PQ_POLL_MODE=sleeppoll
# 5. refit cycles_per_unit / setup_us (section 2.4) from dma_poll rows at two sizes; rerun `pollmodel sim --wake-us <measured>`
```

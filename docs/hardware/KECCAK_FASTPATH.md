# Keccak small-call fast path: memory poll, arm ahead, and what the "uncounted" time is

Status: implemented and tested against FAKE hardware (`test_keccak_fastpath`, 37 checks, plus every older test). **Nothing has run on a
board; every claim about time below is an estimate or a formula until `tools/percall_board.sh` has run.** All three switches are OFF by
default except the wait default (section 3).

## 1. Memory poll (`PQ_KECCAK_MEMPOLL=1`)
The last 8 bytes of the result area hold a marker before the job. The S2MM writes the result in order, so when that word changes the result is
complete. The CPU looks at the word (cached mapping: drop the line with `DC CIVAC`, then load; uncached alias or uncached mode: a plain
64-bit load) instead of reading `DMASR` over AXI-Lite. Per call, register reads go 3 -> 1 (`DMASR` poll loop and the `S2MM_LENGTH` read are gone;
`STATUS` is still read: FIFO overflow and the not-empty bit). Writes are unchanged (3).

Why it cannot return a wrong digest (each case is a test in `test_keccak_fastpath` [b], [c]):
* The marker is written and **cleaned to DRAM before the DMA starts**, so it can never be written back over the result later.
* **Collision** (the true last result word equals the marker, 2^-64): the marker never changes; after a budget (50 us + 4 x the modelled job time)
  the job goes the full register path. That path first CLEARS the old IOC bit (a stale one would hide a stuck job), so a legitimately finished job whose
  IOC we just cleared times out and is served in software. Slower, still right.
* **Short transfer / stuck engine / DMA error**: the last word never changes -> same fallback -> timeout or length error -> software.
* **Audit**: every 256th call (`PQ_KECCAK_MEMPOLL_AUDIT`, 0 = never) takes the full register path, and a register-path job after a memory-polled one clears the IOC
  bit first (the memory-polled job never read or cleared it in time).
* Only with user-space cache maintenance (aarch64) or the uncached alias or uncached mode: one sysfs system call per look would cost more than a register read, so
  with `PQ_CACHE_SYNC=sysfs` the poll stays off.

Assumptions that only the board can check (the reason it is off by default): the HP-port write of the last beat is not visible before the earlier beats (AXI
write ordering on one ID); the DMA's IOC is set a few tens of ns after the last data is in memory, which our next register write (>= one STATUS read later) always
outlasts. If the first assumption fails the result is wrong without being noticed by anything except the CPU-side check in `percall_bench` (every result is compared with
software) - run it.

## 2. Arm ahead (`PQ_KECCAK_ARM_AHEAD=1`, needs `PQ_SINGLE_OWNER=1`)
After a job the S2MM LENGTH of the next job (same lane count) is written at once; a call with the same lane count then skips that write, a different one
cancels the armed transfer (channel reset, then the normal set-up). **It does not save CPU in a call-return loop**: the register write moves from the start of a call
to the end of the previous one (writes per call stay 3; counted in the test). It can only shorten the latency of a call that arrives after idle time. A changing lane count
(SHAKE with different output lengths) makes it a loss: one DMA channel reset per change. I implemented it as asked, it is the least likely of the three to pay.

## 3. The "uncounted ~3 us"
Two findings from reading the code, no timing:
1. **The driver's own profile (`KECCAK_PROFILE=1`) never included the lock.** Its first timer started after `lk_acquire` and its last one before `lk_release`, so the two
   `flock` system calls (and the HAL layer) were outside the four phases: that alone is the most likely home of most of the 7.4 - 4.3 us. Now the profile prints
   `lock+unlock` and `cache-maintenance` separately; `percall_bench` times the driver (`keccak`), the HAL (`keccak_hal`) and the plain software hash (`keccak_sw`) side
   by side, so the next board run gives the split directly (variants 12-14 of the board script). With PR #16 the flock (single owner) and the two sysfs system
   calls (user-space cache maintenance) are gone, which is 4 system calls per call.
2. **The wait default I added in PR #16 was wrong for Keccak.** The first status read waited half the modelled job time; the Keccak model has an unfitted
   `setup_us = 1.0`, so every small call spun about 0.6 us before its first look although the core needs 0.18 us. Keccak now waits only when `PQ_WAIT_US` is set explicitly
   (AES is unchanged: its model is fitted to a board measurement). If you ran the PR #16 board numbers with the default, they include this spin.
On this x86 machine the driver's CPU overhead is about 0.3 us per call with an instant fake engine, of which the HAL layer is 10-30 ns: no hot spot to trim; what matters on the A53
is the device accesses and barriers, which only the board profile shows. (`perf` is not permitted on this machine; a host profile would not show the A53 anyway.)

## 4. Will it be faster than software? What can and cannot be said now
Software SHA3-256 of a short message is one permutation: about 1.8 us on the A53 (your number; `keccak_sw` row of the board run measures it). The FPGA's time is
`T = F + blocks * 0.18 us + copy`, `F` = the fixed CPU cost. Break-even: `F + 0.18 * blocks < 1.8 * blocks`, i.e. `blocks > F / 1.62` (blocks = floor(n/136) + 1).

| F (fixed cost) | FPGA wins from | comment |
|---|---|---|
| 7.4 us (measured, before PR #16) | 5 blocks, ~540 B | the starting point |
| ~3 us (PR #16 target) | 2 blocks, 136 B (messages of 136..271 B) | below 136 B software wins |
| ~2 us (memory poll helps: 2 fewer reads, 0.6-2 us at 0.3-1 us per read) | 2 blocks, 136 B | |
| < 1.5 us | 1 block: even 16-64 B ties or wins | needs reads <= ~0.5 us and writes ~0.1 us: floor `3w + 1r + 2 DSB + 0.18` |

So: **messages of one block or less (< 136 B) will not beat software unless F drops below ~1.5 us, which needs the register read to cost about 0.5 us or
less**; from two blocks the FPGA should win once F is at the PR #16 target; for 1 KB (8 blocks, software 14 us) it wins by a wide margin already at F = 7. Whether the change
reaches those F values is exactly what tonight's run answers: `sudo tools/percall_board.sh` now writes `vs_software.txt` with, per variant and size, the driver, HAL and software medians,
the ratio and the first size where the FPGA wins. Caveat: the software row is the HAL's portable `keccak_sw`; the PQ code in liboqs may use a faster software Keccak, which
would move every break-even up (run `percall_bench` against that too before setting the `keccak_min_hw_bytes` threshold).

## 5. Tests
`test_keccak_fastpath`: every size 0..5000 x six modes with the poll on (cached + user sync, alias, uncached mode), reads per call, the sysfs case, collision / short transfer /
stuck engine in all three buffer modes, audit and stale-IOC, arm ahead with fixed and alternating lane counts and a hang in the middle, the wait default, and a printed
(not asserted) CPU cost table. The fake engine is stricter than before: a channel reset clears the S2MM length, an armed length that does not match the job is a DMA error.

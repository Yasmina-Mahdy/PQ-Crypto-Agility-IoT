# KR260 hangs when the gateway swaps FPGA designs (`--fpga-swap`)

Status: **cause found, fix written, not yet verified on the board.** Found 2026-11-15 on the KR260 (kernel 6.8.0-1036-xilinx, branch
`hybrid-risk-architecture` @ ff7a8f5 / 9b09c40). The same setup works in software: the full chain
ESP32 → KR260 gateway → two cloud servers ran PQ end to end without `--aes-hw` / `--fpga-swap`
(`docs/hw_runs/20261115_esp32_router_cloud_pq/`).

## Root cause: AES-GCM ran at the Keccak clock (250 MHz instead of 100 MHz)
- AES-GCM (stage 2) was built for `pl_clk0` = 100 MHz. Keccak was built for 250 MHz.
- A bitstream does not set the PS clocks; only an overlay's `clocking` node does. `keccak.dtso` sets 250 MHz.
  The AES path of `fpga_swap.sh` loaded the bitstream raw through `fpga_manager` with **no overlay**, so it kept
  whatever clock was set. After any Keccak load in the same boot, that was 250 MHz, and `xmutil unloadapp` does not
  put the clock back.
- At 2.5x its timing closure, the AES-GCM design's AXI interconnect and DMA may never answer a handshake. The first
  CPU access (`attach_aes` → `hal_aes_gcm_hw_probe()`) stalls the core on the bus: a hard freeze, nothing logged.
- **Crash 2:** the manual `aes` load came right after boot, at the boot clock (100 MHz), and passed. The ESP32's PQ
  handshake switched AES → Keccak (clock now 250 MHz). Then the switcher returned Keccak → AES and probed it: freeze.
- **Crash 1:** board up 49 min. If Keccak was loaded earlier in that boot (not recorded in the state file), the
  startup AES load ran at 250 MHz. Check with `journalctl -b -2 | grep -iE 'keccak|dfx|fpga|overlay'`.
- Why it "worked before": until 2026-10-31 the board only ever ran one design per boot (AES-GCM runs 10-22, Keccak
  bring-up 10-29). `--fpga-swap` (b43d28e) arrived the same day as the risk engine (4cf9256). The risk engine is
  not the cause, but its PQ decision for the ESP32 started the AES → Keccak → AES cycle. `--device-mode pq` hangs the same way.

## Fix
- `hal/board/aes.dtso` + `hal/board/shell.json`: AES-GCM as the xmutil app `aes` (100 MHz, `udmabuf0` = 1 MiB).
  Install once on the board: `sudo sh hal/board/setup_aes_on_board.sh` (copies `/lib/firmware/gcm_stage2_bootgen.bin`
  to `/lib/firmware/xilinx/aes/aes.bit.bin` and compiles the overlay).
- `scripts/fpga_swap.sh`: both designs load through `xmutil loadapp`. After the load it reads
  `/sys/kernel/debug/clk/pl0_ref/clk_rate`. If the clock is more than 1 % off the design's value, it fails and leaves
  the state `none`, so no HAL touches the PL. It also stops if `rmmod u_dma_buf` fails, instead of carrying on.
- HAL: `/dev/mem`, `/dev/udmabuf0` and the u-dma-buf sync files are opened `O_CLOEXEC`, so the loader script and the
  JEV labelling child no longer inherit them.

**Combined bitstream (AES + Keccak in one design): no swapping.** `scripts/fpga_swap.sh combined` loads the app named by `COMBINED_APP` (default
`combined`, a guess: the repo has no setup script for it), waits for `udmabuf0` and `udmabuf1`, checks BOTH PL clocks (`pl0_ref` for AES, `pl1_ref` for Keccak, expected values and the
1 % tolerance come from the `PQ_CLK_*` lines of `hal/board_config.h`) and writes the state `combined`. `scripts/fpga_swap.sh checkclk aes|keccak|combined` runs only the clock check
(no root, nothing loaded). The single-design `aes` / `keccak` modes still check the one clock `pl0_ref`. On the PYNQ-Z2 the combined bitstream is loaded with `tools/load_overlay.py`
(PYNQ Overlay, then fclk0 and fclk1 read in the same process, compared with the board config within the 1 % tolerance; **exit 3 on a clock mismatch, 2 for other failures**; no other
PYNQ process may run afterwards). The gateway with state `combined` attaches the AES and Keccak hardware together and never runs the switcher or the Keccak suspend; if the state is
`combined` but the board preset is not a combined one (`kr260` single design, `pc`), both engines stay in software with a message (set `PQ_BOARD=kr260_combined` or `pynqz2`).
**`--fpga-swap` is refused** (message, nothing changed) when the state is `combined` or the selected preset is a combined one, and so is `tools/bench_fpga_swap`: the swap script
would load the single-design `aes` / `keccak` apps with the wrong clock and addresses.

Verify on the board: boot, `sudo cat /sys/kernel/debug/clk/pl0_ref/clk_rate`, then `fpga_swap.sh keccak`,
`fpga_swap.sh aes`, `fpga_swap.sh keccak` and `fpga_swap.sh aes`, reading the clock after each. Expect 249999998 after
each `keccak` load and 99999999 after each `aes` load. Then run T2 (`bench_fpga_swap`), T5 and T6 below.

The original analysis follows.

## Symptom
Starting the router gateway with the hardware flags freezes the whole board within seconds to a minute:

```bash
sudo UDMABUF_KO=$KO PQ_PKI_DIR=pki ./gateway --router --l2 <wifi> --servers servers.txt \
     --manifest-dir rv2 --manifest-issuer-pk rv2/issuer.pk --aes-hw --fpga-swap --console
```

SSH drops, the Wi-Fi AP stops, and the board comes back only after a power cycle. The kernel logs
nothing: no panic, no SError, no RCU stall in the journal. The log just stops. That is what a hard
AXI bus hang looks like on Zynq UltraScale+: the CPU reads or writes a PL address, nothing answers,
and the core stalls.

Not the cause: the Ethernet port. SSH over `eth1` stayed up through a bitstream load, and the hang
came later.

## What happened, from the journal (`journalctl -b -2`, `-b -1` on the board)

| Run | Before the gateway | Gateway | Result |
|---|---|---|---|
| Crash 1 (boot -2) | nothing loaded (no state file, `fpga_swap.sh aes` not run) | started at t=2945.86 s; with no design recorded, the switcher immediately loads AES-GCM itself (`[FPGA] switching none -> AES-GCM`, seen in an earlier run) | journal ends at the gateway's start, so the board froze within about a second |
| Crash 2 (boot -1) | `sudo fpga_swap.sh aes` by hand at t=1463: u-dma-buf loaded (phys 0x43800000, 1 MiB), `gcm_stage2_bootgen.bin` written, state `aes`, **no problem** | started at t=1468; startup log: `hal: AES-GCM hardware known-answer test passed (AXI-Lite and DMA)`, `FPGA: AES-GCM loaded`, `FPGA switching on`, `listening for devices`. The ESP32 connects right away with a PQ handshake, so the switcher's next step is AES-GCM → Keccak | journal ends at t≈1504, about 36 s after start |

The gateway log of crash 2 (`~/run/gateway_fpga.log` on the board) stops at `listening for devices`. It went
through `tee` without line buffering, so the last lines before the freeze were never written.

**The pattern:** the one design load done by hand, with no gateway running, worked. Both freezes happened
while the gateway was running and its switcher (`hal/fpga_personality.c`, policy thread) was loading a design
by running `scripts/fpga_swap.sh` from inside the process.

## How the swap works
1. `do_switch()` (`hal/fpga_personality.c`): `quiesce_aes` (take the HAL hardware lock, then
   `hal_aes_gcm_hw_detach_locked()`: unmap the AES-GCM registers, the DMA registers and the u-dma-buf buffer),
   then `suspend_keccak` (`hal_keccak_hw_suspend()`: backend set to software, wait while busy, `keccak_hw_close()`),
   then `load` (`gw_load()` → `posix_spawn("scripts/fpga_swap.sh", aes|keccak)`, wait for it), then
   `release_aes`, then `attach_aes` / `attach_keccak` (self-test on the new design).
2. `scripts/fpga_swap.sh`: write `none` to `/run/pq_fpga_personality`, `xmutil unloadapp`,
   `rmmod u_dma_buf`, then
   - **aes:** `insmod u-dma-buf.ko udmabuf0=1048576`, `sync_mode=2`, `echo 0 > flags`,
     `echo gcm_stage2_bootgen.bin > /sys/class/fpga_manager/fpga0/firmware` (full bitstream, **no device-tree overlay**)
   - **keccak:** `insmod u-dma-buf.ko` (no buffer argument), `xmutil loadapp keccak` (bitstream + overlay, which creates `udmabuf0`)
3. The two designs use **the same addresses** (`keccak_regs.h`: Keccak DMA @ 0xA0000000, Keccak IP @ 0xA0010000;
   `aes_gcm_dma.h`: AES-GCM DMA @ 0xA0010000), and there's no ID register. Only the state file says which design is loaded.

This path (commit `b43d28e`, "feat: concurrent sessions", 2026-10-31) was tested on the PC only. There's
no board run of `--fpga-swap` or `tools/bench_fpga_swap` in `docs/hw_runs/`. The last hardware runs (2026-10-22)
loaded one design and never switched, and they ran on an older kernel (6.8.0-1035). The u-dma-buf module had to
be rebuilt for 1036 (`~/udmabuf-6.8.0-1036-xilinx/` on the board).

## Suspects, most likely first
1. **The PL is accessed while it is being reprogrammed.** Something in the gateway process, or something it
   started, touches 0xA000xxxx (or the DMA engine is still running) between `unloadapp` and the end of the load.
   Candidates:
   - an AES-GCM call that read `g_hw_attached` before the detach and used the old mapping without the lock
   - a Keccak call in a PQ handshake thread that passed the `g_hw_ok` check just before `hal_keccak_hw_suspend()`.
     The suspend waits on `keccak_hw_busy()` for at most 1 s and then closes anyway.
   - the liboqs SHA-3 hooks (`hal/keccak/oqs_sha3_hw.c`) taking a path that skips the suspend flag
   - a DMA transfer still in flight when the bitstream changes. The DMA engine has no reset step before the load.
2. **A design is used at the other design's addresses.** After a swap, a stale mapping or a cached
   `DMA_OK` state sends AES-GCM DMA register writes into the Keccak IP (same address 0xA0010000), or the
   reverse. Wrong programming of a DMA engine can make it bus-master into memory or stall.
3. **The load itself fails while the system is under load.** `xmutil` / dfx-mgr unloads or loads during
   traffic. Or the AES path loads a full bitstream with no overlay, right after `xmutil unloadapp` removed the
   boot app's overlay, so PL clocks and resets are left as the previous app set them.
4. **The u-dma-buf module.** `rmmod`/`insmod` while the buffer is still mapped or open (`posix_spawn` passes
   the gateway's open file descriptors to the script, since there's no close-on-exec), or the module newly
   rebuilt for kernel 1036.

## Tests, in order
Each test that freezes costs a power cycle. Before each test, run these on the board so the evidence survives:

```bash
cd ~/PQ-Crypto-Agility-IoT
( while sleep 1; do sync; done ) &              # flush logs to disk every second
KO=$HOME/udmabuf-6.8.0-1036-xilinx/u-dma-buf.ko
WIFI=$(ls /sys/class/net | grep '^wl')
```

Run the gateway as `sudo ... stdbuf -oL ./gateway ... 2>&1 | tee ~/run/<name>.log` so its output is
line-buffered. Better still, connect the KR260's micro-USB UART to the PC and capture the serial console
(115200 8N1). Kernel messages printed just before a hang reach the console even when journald never writes them.

| # | Test | Command | Freezes? → conclusion |
|---|---|---|---|
| T1 | Manual swaps, no gateway | `sudo UDMABUF_KO=$KO scripts/fpga_swap.sh aes`, then `keccak`, then `aes` (`fpga_swap.sh status` after each) | **Yes:** the script, bitstreams or kernel module (suspects 3, 4). **No:** the problem is in the process that runs during the swap (suspects 1, 2) |
| T2 | Swaps plus self-tests, one process, no traffic | `make bench-fpga-swap && sudo UDMABUF_KO=$KO ./tools/bench_fpga_swap 5` | **Yes, after T1 passed:** detach/attach in the HAL (suspects 1, 2) without any sessions |
| T3 | AES-GCM hardware, no swapping | after `fpga_swap.sh aes`: gateway with `--aes-hw`, **without** `--fpga-swap`, ESP32 connected | **Yes:** the AES-GCM record path under concurrent sessions, not the swap |
| T4 | Keccak hardware, no swapping | after `fpga_swap.sh keccak`: gateway **without** `--aes-hw` and `--fpga-swap` (PQ handshakes use Keccak automatically while it's loaded) | **Yes:** the Keccak/liboqs path under concurrent sessions |
| T5 | Swapping, no device traffic | gateway with `--aes-hw --fpga-swap`, ESP32 powered off. In the gateway console type `/fpga keccak`, wait, `/fpga aes` (manual mode; `/fpga auto` returns to automatic; `/fpga` alone prints the state) | **Yes:** switching from inside the gateway, even when idle |
| T6 | Full run | the original command, ESP32 on | the reproduction |

Expected: T1, T3 and T4 pass, and T5 or T6 freezes. That would confirm suspect 1 or 2.

## Possible fixes (pick from the test results)
- **Fence all PL access during a switch** (suspects 1, 2). One gate the HAL checks at every hardware entry point
  (AES-GCM AXI-Lite and DMA, Keccak, the liboqs hooks), held for the whole of `do_switch()`. A call that finds it
  closed goes to software. Make `hal_keccak_hw_suspend()` give up on the switch, the way `quiesce_aes` already
  does, instead of closing after 1 s while a Keccak call may still be running.
- **Reset the DMA engines before loading** (suspects 1, 2). Write the AXI DMA soft-reset bit (MM2S/S2MM DMACR
  bit 2) and wait for halted, while the old design is still loaded and still mapped. Unmap only after that.
- **Check before the load** (suspect 1). In `gw_load()`, before spawning the script, scan `/proc/self/maps` for
  any mapping of 0xA0000000–0xA001FFFF or `/dev/udmabuf0`. If one remains, abandon the switch and log it,
  rather than reprogramming under a live mapping.
- **Don't pass file descriptors to the script** (suspect 4). Open the HAL's `/dev/mem` and `/dev/udmabuf0`
  descriptors with `O_CLOEXEC`, or use `posix_spawn_file_actions` to close them. In `fpga_swap.sh`, check that
  `rmmod u_dma_buf` worked (`lsmod` refcount 0) and stop with an error instead of continuing.
- **Load both designs the same way** (suspect 3). Package AES-GCM as an `xmutil` app with its own overlay
  (like Keccak's `keccak.dtso`, including its `udmabuf0` node), so both directions go through dfx-mgr. This
  replaces the raw `fpga_manager` write after `unloadapp`.
- **Give each design its own addresses** (suspect 2, longer term). Different base addresses, or an ID/version
  register in each design, so the HALs can check what is loaded instead of relying on the state file.

## Until it's fixed
- Run the demo in software (no `--aes-hw` / `--fpga-swap`), which works.
- Or use one design per run with no swapping (T3 or T4) once that test passes. That still shows one accelerator
  in the full chain.

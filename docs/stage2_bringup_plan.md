# Stage 2 (DMA) bring-up plan — KR260

Status: **PLAN ONLY, not executed.** Written 2026-10-22 after read-only recon of the board
(`ubuntu@192.168.0.145`, Ubuntu 24.04.2, kernel `6.8.0-1035-xilinx`). Stage 1 is loaded and
passes (`docs/hw_runs/20261022_155550/`). Nothing below has been run; each step needs approval.

## 1. What the recon found (facts the plan depends on)

| Item | Finding | Consequence |
|---|---|---|
| `/dev/udmabuf` | `crw-rw---- root kvm 10,260`, from `CONFIG_UDMABUF=y` (in-tree `drivers/dma-buf/udmabuf.c`, misc device, memfd/ioctl API). `/sys/class/u-dma-buf` and `/sys/class/udmabuf` do **not** exist. | It is **not** the driver the HAL needs. The HAL wants `/dev/udmabuf0` and `/sys/class/u-dma-buf/udmabuf0/{phys_addr,size}` (ikwzm u-dma-buf). Not installed. |
| u-dma-buf module | `modinfo u-dma-buf` / `udmabuf`: not found; nothing in `/lib/modules/.../updates`; `dkms status` empty. | Must be built from source (GitHub is reachable from the board: `ikwzm/udmabuf` HEAD `c7b41f9f1992…`). |
| Build tools | `gcc`, `make`, `dkms` present; `/lib/modules/6.8.0-1035-xilinx/build` exists (headers for the **running** kernel, also 1029). | A local build is possible without installing packages. |
| Module signing | `CONFIG_MODULE_SIG=y`, **no** `MODULE_SIG_FORCE`; lockdown = `[none]`. | An unsigned out-of-tree module loads (kernel gets "tainted"). Does not apply if lockdown/secure boot were enabled. |
| Contiguous memory | cmdline `cma=800M`; `CmaTotal 819200 kB`, `CmaFree 814552 kB`; CMA at `0x43600000`. | 1 MiB buffer needs no cmdline change. CMA lies below 2 GiB (inside `HP0_DDR_LOW` 0x0–0x7FFFFFFF, which is what the stage-2 DMA can reach). |
| IOMMU | `CONFIG_ARM_SMMU_V3=y` only (ZynqMP has an MMU-500 = SMMU v2, not enabled); no SMMU probe messages. | PL DMA uses physical addresses directly, no IOMMU mapping needed. Assumption to confirm in the check below. |
| `/dev/mem` | `CONFIG_DEVMEM=y`, `CONFIG_STRICT_DEVMEM=y`. | MMIO at `0xA0000000`/`0xA0010000` is allowed (works today). RAM is not mappable through `/dev/mem`, so the buffer must come from u-dma-buf (as the HAL does). |
| Device tree / overlays | Image uses Kria `xmutil` + `dfx-mgr` (active). One overlay applied: `/sys/kernel/config/device-tree/overlays/k26-starter-kits_image_1` (`applied`). `/proc/device-tree/fpga-region/firmware-name = k26-starter-kits.bit.bin`. No `axi_dma`/`gcm`/`udmabuf` node in `/proc/device-tree`; `/proc/iomem` has no `a000xxxx` entries. Stage 1 was loaded straight through `fpga_manager` (not through an overlay). | Loading stage 2 the same way adds **no** DT node, so no kernel driver (`xilinx_dma`, `CONFIG_XILINX_DMA=y`) can bind to the AXI DMA. Do not apply any overlay generated from the stage-2 `.xsa`. |
| Boot | `/boot/firmware` (vfat, `/dev/sda1`): `image.fit`, `boot.scr.uimg`, plus `.bak` copies of both; no `config.txt`. cmdline: `root=LABEL=writable … clk_ignore_unused uio_pdrv_genirq.of_id=generic-uio … cma=800M`. | The plan changes **nothing** in `/boot`. |
| UIO | `uio0-3` are `axi-pmon` perf monitors (`ffa00000`, `fd0b0000`, …), not our IP. | Unrelated. |
| Stage-2 design (from the `.xsa`) | `gcm_axi_v1_0_0` @ `0xA0000000`, `axi_dma_0` @ `0xA0010000` (both through `M_AXI_HPM1_FPD`, same as stage 1), DMA masters on `S_AXI_HP0_FPD` (`PSU__USE__S_AXI_GP2=1`, 128-bit), address width 64, no SG, 26-bit length. HP0 maps `DDR_LOW 0x0–0x7FFFFFFF`, `QSPI`, `DDR_HIGH 0x800000000+`. | Buffer physical address must be < `0x80000000` (or ≥ `0x800000000`). CMA at `0x43600000` qualifies. |
| HAL sources | `sha256` of `hal_hw_test.c`, `aes_gcm_hw.c`, `aes_gcm_dma.c`, `aes_gcm_dma.h` equal the table in `docs/BOARD_BRINGUP.md` §3.1. | The hashed sources are the ones that doc was written against. |

Not verifiable from here: the HP0 (AFIFM2) data-width setting made by boot firmware (see step 5), and
that the PL-to-PS isolation for HP0 is released by the PMU on load. Both show up as a hang or timeout
at the first DMA call, not as a boot problem.

## 2. Principles

- Nothing is written to `/boot`, the kernel command line, device tree, QSPI, `/lib/modules` or any
  boot-time module list. Every change is either a file in `$HOME`, one new file in `/lib/firmware`,
  or **volatile** (loaded module, loaded PL image).
- A reboot / power cycle returns the board to its stock state (stage 1 is also volatile).
- No overlay is applied. No `depmod`, no `modules-load.d`, no `dkms install`.
- Stop at the first unexpected output. Do not edit code to make a check pass.
- `sync` before any step marked ⚠ (a hang needs a power cycle; filesystem is ext4 on `/dev/sda2`).

## 3. Steps

Commands are for the board unless marked PC. `$B=~/stage2` is a work directory.

### Step 0 — Record the known-good state (read-only + copies in `$HOME`)

```
mkdir -p ~/stage2/backup && cd ~/stage2/backup
uname -a            > uname.txt
cat /proc/cmdline   > cmdline.txt
lsmod               > lsmod.txt
cat /sys/class/fpga_manager/fpga0/state > fpga_state.txt
sudo xmutil listapps > xmutil_listapps.txt
ls -la /lib/firmware | grep -i -E "gcm|aes" > lib_firmware_gcm.txt
ls -R /sys/kernel/config/device-tree/overlays > overlays.txt
sha256sum ~/gcm_stage1_bootgen.bin /lib/firmware/gcm_stage1_bootgen.bin > stage1_bin.sha256
git -C ~/PQ-Crypto-Agility-IoT rev-parse HEAD > repo_head.txt
sudo cp -a /boot/firmware/boot.scr.uimg /boot/firmware/image.fit . 2>/dev/null   # 80 MB, belt and braces
sudo dmesg > dmesg_before.txt
```
- Changes: files in `~/stage2/backup`. Nothing on the system.
- Rollback: `rm -rf ~/stage2`.

### Step 1 — Stage-2 file onto the board and bootgen (files in `$HOME` only)

PC:
```
sha256sum ~/bitstreams/gcm_stage2_dma.bit      # must be e10854f555645f779ddf5f0df131bad47ad718e20cd0ffa5c61e959618faa30a
scp ~/bitstreams/gcm_stage2_dma.bit ubuntu@192.168.0.145:~/
```
Board:
```
sha256sum ~/gcm_stage2_dma.bit                 # same hash
printf 'all:\n{\n    [destination_device=pl] gcm_stage2_dma.bit\n}\n' > ~/bit2bin_stage2.bif
bootgen -image bit2bin_stage2.bif -arch zynqmp -o gcm_stage2_bootgen.bin -w on
sha256sum gcm_stage2_bootgen.bin
```
- Changes: three new files in `~`. **Do not** copy to `/lib/firmware` yet.
- Rollback: delete those files.

### Step 2 — Build u-dma-buf in `$HOME` (no system change)

```
cd ~/stage2 && git clone https://github.com/ikwzm/udmabuf.git && cd udmabuf
git log --oneline -1                      # pin and record; checkout a tagged release if one matches kernel 6.8
make ARCH=arm64 KERNEL_SRC=/lib/modules/$(uname -r)/build     # no "make install"
modinfo ./u-dma-buf.ko | grep -E "vermagic|name|parm"           # vermagic must say 6.8.0-1035-xilinx
```
- Changes: files under `~/stage2/udmabuf`. A failing build changes nothing else.
- Check: `vermagic` equals `uname -r`; `udmabuf0` module parameter listed. Read the project README at the pinned
  commit for the exact parameter spelling before step 3 (the HAL doc uses `udmabuf0=<bytes>`).
- Rollback: `rm -rf ~/stage2/udmabuf`.

### Step 3 — Load u-dma-buf ⚠ (volatile kernel change)

```
sync
sudo insmod ~/stage2/udmabuf/u-dma-buf.ko udmabuf0=1048576
ls -l /dev/udmabuf0
cat /sys/class/u-dma-buf/udmabuf0/phys_addr      # expect 0x43xxxxxx..0x7xxxxxxx, MUST be < 0x80000000
cat /sys/class/u-dma-buf/udmabuf0/size           # 1048576
sudo dmesg | tail -15                            # expect "tainted"/"module verification failed", no oops
```
- Changes: one module resident in RAM (kernel marked tainted), 1 MiB taken from CMA, `/dev/udmabuf0` and
  `/sys/class/u-dma-buf/udmabuf0/*` appear. The in-tree `/dev/udmabuf` is untouched. **Not persistent.**
- Could go wrong: module oops or hang (then power cycle; nothing was written to disk); `ENOMEM` (CMA is
  800 MB, unlikely); `phys_addr` outside the DMA-reachable ranges (then stop: the DMA would read the wrong memory).
- Rollback: `sudo rmmod u_dma_buf` (fails while open; close users first), or reboot.
- Why before the bitstream: pure software, validates the buffer address before any PL change.

### Step 3b — Set u-dma-buf `sync_mode` to 2 (REQUIRED, volatile)

Found on 2026-10-22: with the default `sync_mode` = 1 the buffer mapped with `O_SYNC` is uncached Device memory and the
first DMA call dies with **SIGBUS** in glibc's `memset` (`dc zva`) (`docs/hw_runs/20261022_171333/gdb_sigbus.txt`).
```
cat /sys/class/u-dma-buf/udmabuf0/sync_mode          # 1 after insmod
echo 2 | sudo tee /sys/class/u-dma-buf/udmabuf0/sync_mode      # write-combine
cat /sys/class/u-dma-buf/udmabuf0/sync_mode          # must print 2
```
- Changes: one sysfs attribute of the loaded module; volatile (back to 1 after `rmmod`/`insmod`/reboot), so repeat after every load.
- The HAL now refuses to use the DMA backend (`CRYPTO_ERR_BACKEND` plus one message on stderr) unless this reads 2, so a missing
  step shows up as a clear error instead of a crash.
- Rollback: `echo 1 | sudo tee .../sync_mode`.

### Quick reload after a reboot (exact lines; details in `docs/board_reload.md`)
```
sudo insmod ~/stage2/udmabuf/u-dma-buf.ko udmabuf0=1048576
echo 2 | sudo tee /sys/class/u-dma-buf/udmabuf0/sync_mode      # Step 3b; cat it, must print 2
```
then load the bitstream (stage 3b: `echo gcm_stage3b_bootgen.bin | sudo tee /sys/class/fpga_manager/fpga0/firmware`, state must be `operating`) and run `test_standalone` first.

### Step 4 — Optional read-only check of HP0 width ⚠ (ask first)

`docs/BOARD_BRINGUP.md` §3.6 says HP0 is `AFIFM2` at `0xFD380000` (`RDCTRL` +0x00, `WRCTRL` +0x14, bits[1:0] = 0 means
128 bit) and tells to verify the addresses in UG1087 first. If the PC copy of UG1087 confirms the addresses:
```
sync
sudo busybox devmem 0xFD380000 32 ; sudo busybox devmem 0xFD380014 32     # tools may need to be installed -> separate approval
```
- Changes: none (reads). Risk: a wrong address can raise an SError and hang the board (power cycle, no storage damage).
- Skip if you prefer: a width mismatch shows up as a DMA hang/corruption in step 7 and is recoverable.

### Step 5 — Load the stage-2 bitstream ⚠ (volatile PL change, one new file in `/lib/firmware`)

Same method as stage 1:
```
sync
echo 0 | sudo tee /sys/class/fpga_manager/fpga0/flags
sudo cp ~/gcm_stage2_bootgen.bin /lib/firmware/
echo gcm_stage2_bootgen.bin | sudo tee /sys/class/fpga_manager/fpga0/firmware
cat /sys/class/fpga_manager/fpga0/state          # must be: operating
sudo dmesg | tail -20
ls /proc/device-tree | grep -i -E "dma|gcm"      # must print nothing (no DT node, no driver)
```
- Changes: PL reconfigured (volatile), one added file in `/lib/firmware` (nothing deleted there; stage 1's file stays).
  PL clock 100 MHz as in stage 1.
- Could go wrong: HP0 not released / wrong width / clocks -> first DMA access hangs or times out (the HAL
  polls then resets the DMA; a bus hang needs a power cycle). `/dev/mem` access to a PL not configured can
  SError: do not access registers if `state` is not `operating`.
- Rollback: reload stage 1 (the file is still in `/lib/firmware`):
  `echo gcm_stage1_bootgen.bin | sudo tee /sys/class/fpga_manager/fpga0/firmware`, or reboot (PL image is not persistent).

### Step 6 — Checks after loading, in this order (stop on the first failure)

Binaries: `/tmp/hw_check_build/` (rebuild with the lines in `tools/run_hw_checks.sh` if missing). All with sudo,
output tee'd to `docs/hw_runs/<timestamp>/` as for stage 1.

1. `test_standalone` — NIST TC14 on the AXI-Lite path. Expect the same PASS as stage 1.
2. `diag_nonzero` ×3 without reload — outputs identical, `CT badb2c7ee2937730444ceb3ba6db45e8`,
   `TAG 17b288b21f2656fb5ac09115a1eb8936`.
3. `hal_hw_test 200 1 --no-dma` and `hal_hw_test 200 2 --no-dma` — AXI-Lite regression on the new bitstream; must
   still be `808 pass, 0 fail`. If this regresses the stage-2 bitstream is the cause.
4. DMA smoke test, DMA only, small: `hal_hw_test 5 1 --no-lite`. A hang or `-4` here is cheap to diagnose
   (table in `docs/BOARD_BRINGUP.md` §3.8).
5. Full: `hal_hw_test 200 1`, then `hal_hw_test 500 7` (both backends; pass = `0 fail` for AXI-Lite and DMA).
6. `HW_TEST_ARGS="" tools/run_hw_checks.sh` (default 20 runs, DMA on).
7. Benchmark: the throughput table printed by `hal_hw_test` (DMA vs AXI-Lite vs OpenSSL). Compare with libsodium
   (427 MB/s at 4096 B on this board) from `docs/aes_gcm_noaccel_results.txt`. See §4 about what the DMA numbers contain.

Abort rules: anything other than the expected output, a kernel message with `Oops`/`SError`/`Call trace`, a command
that does not return within 60 s -> stop, collect `sudo dmesg | tail -30`, the seed, and the failing output; do
not retry blindly; roll back (reload stage 1, `rmmod`).

## 4. Known limits that affect the numbers (not blockers)

- `aes_gcm_hw.c` and `aes_gcm_dma.c` open `/dev/mem` and `mmap`/`munmap` on **every call** (the DMA path also reads two
  sysfs files, opens `/dev/udmabuf0` and maps three regions per call). On stage 1 the fixed cost per AXI-Lite call
  (about 48.5 µs) is mostly this software overhead, not bus traffic. The DMA benchmark will carry the same overhead
  (larger), so small-message DMA numbers will look poor for reasons unrelated to the hardware. A persistent mapping
  (open once) is a HAL code change and is **not** part of this plan; ask before doing it.
- `hal.c` serialises the accelerator inside ONE process (a trylock covering both AXI-Lite and DMA; a busy call is served by SW); it does
  not protect against two processes using the accelerator at once.
- Through `crypto_api` (`hal_aes_gcm_*`) `BACKEND_HW` now chooses the path by message size: `pt_len + aad_len` below
  `AES_GCM_DMA_MIN_BYTES` (default 17; measured crossover on the board, stage 3b: AXI-Lite is faster at 16 B and below, DMA from 17 B) uses AXI-Lite, otherwise DMA; if DMA cannot initialise (no `/dev/udmabuf0`, `sync_mode` != 2,
  mapping failure) it falls back to AXI-Lite and then SW, logging the reason once on stderr. To tune the crossover use
  `AES_GCM_DMA_MIN_BYTES=<bytes>` (no rebuild) and then change `HAL_DMA_MIN_BYTES_DEFAULT` in `hal/hal.c`. To force one path for a
  measurement use `AES_GCM_DMA_MIN_BYTES=0` (always DMA) or a huge value (always AXI-Lite). See `docs/hal_audit.md`, "BACKEND_HW dispatch policy".
- Buffer is 1 MiB: messages above about 512 KiB return `CRYPTO_ERR_UNSUPPORTED` (-5) by design.

## 5. What could make the board unbootable, and why this plan avoids it

| Risk | In this plan? | Recovery if it happened |
|---|---|---|
| Edit of `/boot/firmware` (`boot.scr.uimg`, `image.fit`) or the kernel command line | **No** (copied only, in step 0) | `.bak` copies of both already exist in `/boot/firmware`; Kria image recovery (QSPI recovery image) or re-flash the SD/eMMC image |
| Persistent module install (`make install`, `depmod`, `modules-load.d`, dkms) with a bad module | **No** (`insmod` from `$HOME`, gone after reboot) | boot to the previous kernel entry / remove the file from another machine |
| Device tree overlay change or an `axi_dma` node binding `xilinx_dma` | **No** (no overlay applied; verify with the `/proc/device-tree` check) | `sudo rmdir /sys/kernel/config/device-tree/overlays/<new>` or reboot |
| Deleting files in `/lib/firmware` | **No** (one file added) | n/a |
| Hang from a bad PL image or HP0 setting | Possible, volatile | power cycle; board returns to stock |
| Filesystem damage from a forced power cycle | Possible | run `sync` before steps 3, 4, 5; ext4 journal |

## 6. Rollback summary

| After step | To undo |
|---|---|
| 0, 1, 2 | `rm -rf ~/stage2 ~/gcm_stage2_* ~/bit2bin_stage2.bif` |
| 3 | `sudo rmmod u_dma_buf` (or reboot) |
| 5 | reload stage 1: `echo gcm_stage1_bootgen.bin \| sudo tee /sys/class/fpga_manager/fpga0/firmware` (or reboot); optionally `sudo rm /lib/firmware/gcm_stage2_bootgen.bin` (only that file) |
| any hang | power cycle |

## 7. Decisions needed before executing

1. Build and `insmod` the out-of-tree `ikwzm/udmabuf` module (pin the commit/tag; unsigned, taints the kernel; not persistent).
2. Whether to do the optional AFI read (step 4) and, if so, install a `devmem` tool (`busybox` / `devmem2`).
3. Whether to change the HAL to open and map once (separate commit) before the DMA benchmark.
4. Buffer size (1 MiB proposed) and whether the module should be made persistent later (separate plan).

## 8. Cached DMA buffer mode (A1) - BOARD TEST PLAN (not validated; default OFF)

**Why.** Stage-3b DMA phase profile (`docs/aes_gcm_hw_results_stage3b.txt`): at 64 KiB the wait for IOC is 44 us (11 %), copy-out from the
write-combine mapping is 340 us (82 %, about 5.2 ns/B because reads of a non-cacheable mapping are uncached). A cacheable mapping makes the CPU copy-out
a cached read.

**What was implemented** (`hal/aes_gcm_dma.c`): `AES_GCM_DMA_CACHED=1` in the environment (read once at DMA init; anything else = off) makes the
backend
- open `/dev/udmabuf0` **without `O_SYNC`** (cacheable mapping),
- accept `sync_mode` 0, 1 or 2 (per the u-dma-buf v5.6.0 README all of them map cached without `O_SYNC`; the board's current value 2 therefore works unchanged);
  the default mode still requires exactly 2,
- keep `sync_for_cpu` and `sync_for_device` open and write the combined value `0x<offset:8 hex><size|direction<<2|1:8 hex>` with `pwrite`:
  **before arming the DMA** `sync_for_device` over `[0, out_off+out_len)` with direction 0 (bidirectional: flushes the input just written and any dirty line
  left in the output area by the previous operation's wipe), **after IOC and the STATUS check** `sync_for_cpu` over the output area with direction 2 (from device = invalidate),
- fail the operation (`CRYPTO_ERR_BACKEND`) if a sync write fails or the sysfs files cannot be opened (a warning is printed once).
Ranges are widened to 64-byte lines and clamped to the buffer.

**Known risks to check first.** (1) The README says that on ARM/ARM64 a cacheable mmap of the buffer "is only possible if quirk-mmap is enabled"; if it is not,
the kernel may still map it uncached and cached mode shows **no speed-up** (not a correctness problem). Look at the module parameter / `dmesg` after `insmod`.
(2) If the device tree marks the DMA `dma-coherent`, the sync writes do nothing (fine). (3) The sync-write layout was taken from the README example, not from the module source.

**Test steps** (board, after the stage-3b bitstream and `insmod` are loaded as in sections 3/5; `sync_mode` can stay 2; build as in the stage-3b results header):
1. Baseline, default mode, record: `sudo ./bench_hw_backends` (twice) and `sudo ./bench_dma_phases` (twice). These are the numbers in `docs/aes_gcm_hw_results_stage3b.txt`
   (DMA 64 KiB 420 us; phase (4) 340 us).
2. Correctness, cached mode: `sudo AES_GCM_DMA_CACHED=1 ./hal_hw_test 200 1 --no-lite`, then seed 2, then `sudo AES_GCM_DMA_CACHED=1 ./hal_hw_test 200 {1,2}` (both backends).
   **Pass:** the same 808/808 result as in stage 3b for every run, no SIGBUS, no kernel message with `Oops`/`SError`. Any mismatch = stop (cache maintenance wrong).
   Also `sudo AES_GCM_DMA_CACHED=1 ./hw_error_paths` (expect ALL AS EXPECTED) and `AES_GCM_DMA_CACHED=1 run_hw_checks.sh 113` with `HW_TEST_N=2000` for the soak.
3. Stale-data stress (what a missing flush/invalidate would show): run the soak in step 2 and additionally `hal_hw_test` with sizes that are not multiples of 64 and
   back-to-back encrypt/decrypt of different sizes (the existing `hal_hw_test` already randomises sizes); any single-bit difference from the SW result is a failure.
4. Performance, cached mode: repeat `sudo AES_GCM_DMA_CACHED=1 ./bench_hw_backends` (twice) and `./bench_dma_phases` (twice; note: `bench_dma_phases` has its own
   mapping code - it must be given the same cached open and sync calls, or measure through `bench_hw_backends`, which uses the HAL backend).
   **Expected if it works:** phase (4) copy-out at 64 KiB drops from 340 us towards the memcpy speed of cached memory (about 10-30 us) and the whole op towards
   about 130-170 us (wait 44 us + copy-in 21 us + sync costs); 1 KiB/4 KiB change little. **Compare** each size's DMA row and its LSQ fit (fixed us, ns/B) with step 1; the sync
   writes add a fixed cost of a few us per call (two sysfs writes), so a small-message regression is expected - this is what the 17 B/`AES_GCM_DMA_MIN_BYTES`
   threshold and a per-size choice should absorb.
5. **Decision rule.** Adopt (or raise the threshold for the cached mode) only if step 2 passes completely AND the 64 KiB DMA latency improves by more than 25 % AND
   no size above the threshold is slower by more than 10 %. Otherwise leave it OFF and keep write-combine.
6. Rollback: unset the variable; nothing on the board changes (no sysfs setting is modified by cached mode).

**Update 2026-11-21 (K10-K12, KR260 combined bitstream): cached mode is now the default on `kr260_combined`.** Measured on the board
(`docs/hw_runs/20261121_kr260_combined/k10`, `k11`): the cacheable mapping really is Normal write-back memory (quirk-mmap on, the module
default), every result matched OpenSSL, and the remaining cost was the HAL's 32-bit copy helpers, not the memory. The HAL now:
- picks the mode once per process: `AES_GCM_DMA_CACHED=1` forces cached on any board, `=0` forces the old uncached write-combine mode on any
  board; unset or empty = cached on the `kr260_combined` preset only, uncached on `pynqz2`, `kr260` (single design) and an unknown board; any
  other value is ignored with a note. One stderr line at DMA init says which mode is active and why. If cached mode was chosen only by the board
  default and cannot be set up (`sync_mode` above 2, or the `sync_for_*` files do not open), it falls back to uncached with a note; a forced
  `=1` fails as before;
- in cached mode copies the input in and the result out with `memcpy`, zeroes only the padding bytes after the AAD and after the message
  (not the whole input area), and wipes the plaintext with `memset` (kept by a compiler barrier) followed by a `sync_for_device` clean of
  the wiped range, so the zeros reach memory; on every path, including errors and timeouts;
- leaves the uncached mode exactly as it was (`hal/dma_buf.h`, 32-bit accesses only, audit F2).
The PYNQ-Z2 keeps the uncached default until its own cached-mode correctness run has passed (32-bit ARM, its own u-dma-buf build).

### 8b. The same for the Keccak driver (branch feat/keccak-dma-cached; simulated tests only, NOT run on a board)
`hal_keccak/keccak_hw.c` now has the cached buffer mode too, `KECCAK_DMA_CACHED=1|0` (unset/empty: cached on `kr260_combined`, uncached on `pynqz2`
and `kr260`; anything else ignored with a note; no u-dma-buf buffer or `sync_mode` above 2 -> fall back to uncached with a note, forced `=1` fails
to open; `KECCAK_SAFE=1` and the `KECCAK_PHYS_BASE` /dev/mem region are always uncached). In cached mode the message is copied in with `memcpy`,
cleaned out of the CPU cache (`sync_for_device`, widened to 64 B lines) before the DMA is started, the result lines are invalidated
(`sync_for_cpu`) after the S2MM completion and copied out with `memcpy`. Differences from AES: the Keccak input area has no padding (the DMA gets
the exact byte count), so there is nothing to zero there; the old pre-zeroing of the result area (8..1016 B) is dropped in cached mode (the S2MM
length check still proves the result arrived, and the invalidate removes stale lines); there is no plaintext wipe, as in the uncached mode. A
failing sync write is `KECCAK_E_DMA`: hal_keccak serves that call in software and counts an FPGA failure.
The size threshold below which hal_keccak uses software is a board-config field (`keccak_min_hw_bytes` in `hal/board_config.h`, constant
`PQ_KECCAK_MIN_HW_BYTES_KR260_COMBINED` = 1024, a PLACEHOLDER to be calibrated; 0 = no threshold on `kr260` and `pynqz2`). `KECCAK_MIN_HW_BYTES=N`
overrides it ("0" included).
What to expect (estimate from the AES numbers, not a measurement): the fixed cost of a hardware call does NOT go down, it goes UP by the two
sysfs writes (AES: three writes = about +13 us, so about 4-5 us each; expect about +9 us for Keccak on top of today's ~7.4 us). The ~0.18 us core
and the ~7.4 us of register access, flock and DMA set-up are untouched. The saving is per byte only: the 16-byte uncached copy-in at roughly
2.5-5 ns/B (AES: 36 ns per 32-bit access over 4 accesses per 16 B, scaled) becomes a cached `memcpy` at well under 0.5 ns/B plus a cache clean, so a
message of about 4 KB should save roughly 10-20 us, 64 KB about 150-300 us, and a message below ~2-4 KB should end up not faster than today. Do not
read the 1024 placeholder as a measured break-even. Board test: `hw_concurrent_test` / the Keccak sweep with `KECCAK_DMA_CACHED=0` and `=1`
over 16 B .. 64 KB (and `KECCAK_MIN_HW_BYTES=0`), every result against software, then set `PQ_KECCAK_MIN_HW_BYTES_KR260_COMBINED`.

## 9. Cross-process lock - BOARD RERUN (branch feat/hal-lock; not yet run)
Why: Part 5c showed two processes corrupting each other's accelerator use (see `docs/hal_audit.md`, "Multi-process use"). `hal.c` now holds an
`flock` on `/run/aes_gcm_hw.lock` for the whole hardware call and serves contended calls from SW. Preconditions: stage-2 bitstream loaded,
u-dma-buf loaded with `sync_mode=2` (volatile, redo after a reboot, see "Quick reload"), build `hw_crypto_api_crosscheck` as in its header
and `bench_hal_lock` (header), and `tools/test_standalone` (`gcc -O0 -g -o test_standalone tools/test_standalone.c -lm`). Run everything as root.

1. Single instance sanity (default mode must be unchanged): `sudo ./hw_crypto_api_crosscheck 1` -> PASS, SW fallback counts 0.
2. Two instances, 60 s, contention mode:
   `sudo ./hw_crypto_api_crosscheck --contention 11 60 > xc_a.txt & sudo ./hw_crypto_api_crosscheck --contention 12 60 > xc_b.txt; wait`
   Both must print PASS and a `contention: N BACKEND_HW call(s) served by SW ...` line. N > 0 is expected.
3. 15 simultaneous trials (the Part 5c scenario), each trial being two instances started together:
   `for t in $(seq 1 15); do sudo ./hw_crypto_api_crosscheck --contention $t & sudo ./hw_crypto_api_crosscheck --contention $((t+100)); wait; done 2>&1 | tee xc_trials.txt`
   (exit codes: capture `$?` of both; or `grep -c FAIL xc_trials.txt`).
4. Kill during use: start `sudo ./hw_crypto_api_crosscheck --contention 21 120 &`, then `sudo pkill -9 -f hw_crypto_api_crosscheck` after ~10 s,
   then immediately `sudo ./test_standalone` (it takes the same lock; a stale lock would make it print "accelerator in use"), and `sudo ./hw_crypto_api_crosscheck 1`.
   Note: killing a process mid-operation can leave the core mid-operation (no reset exists, F5). If `test_standalone` fails with a STATUS
   timeout here while the lock is free, record it: that is a core issue, not a lock issue; reload the bitstream before continuing.
5. Overhead: `sudo ./bench_hw_backends` calls the backends directly and therefore does NOT pass through `hal.c`; its 16/64/4096 B rows (compare with
   `docs/hw_runs/*part3_threshold_*`) must be unchanged and are the baseline. The lock cost per BACKEND_HW call is then
   `AES_GCM_LOCKFILE=/run/aes_gcm_hw.lock ./bench_hal_lock` (ns per lock+unlock pair, on the board's CPU, tmpfs `/run`); report it next to the
   16 B (~5.2 us), 64 B and 4096 B latencies. Do not extrapolate from the PC figure (about 0.22 us).
**Pass criteria:** zero mismatches (no `FAIL` line, no B5/B6), zero `CRYPTO_ERR_AUTH` on valid pairs, no `CRYPTO_ERR_BACKEND`, both instances exit 0 in
every trial, `test_standalone` passes after the kill, no wedged core. Failure of any = stop and report; do not retry blindly.

## 11. Multi-session and multi-process on the real accelerators - BOARD RERUN (branch feat/multi-session; not yet run)

The PC tests `test_multi_session` (AES-GCM) and `test_multi_session_keccak` use stand-in hardware. This section reruns the same
workloads with the real accelerators. Run as root, with the bitstream and u-dma-buf set up as in sections 3 and 9. Both engines have their own lock
file: `/run/aes_gcm_hw.lock` (AES-GCM) and `/run/keccak_hw.lock` (Keccak).

**A. AES-GCM, real hardware, N = 2, 4, 8 threads.** The same test, built with `-DMS_REAL_HW` (no stand-ins, real accelerator, real lock file):
```
gcc -O2 -std=gnu11 -DMS_REAL_HW -Ihal -Iextern/libsodium/src/libsodium/include -o test_multi_session_hw tests/test_multi_session.c \
    hal/hal.c hal/aes_gcm_sw.c hal/aes_gcm_hw.c hal/aes_gcm_dma.c extern/libsodium/src/libsodium/.libs/libsodium.a -lpthread
sudo ./test_multi_session_hw | tee ms_aes.txt
```
The program runs N = 2, 4, 8 and 16 itself; keep the rows for 2, 4 and 8. Record per N: mismatches, AUTH failures, the hardware share (`axi + dma` calls out of all calls from `hal_get_stats`) and the busy fallback counts.
A fallback to SW is expected under contention and is not a failure.

**B. Keccak, real hardware, N = 2, 4, 8 threads.** Build the Keccak test without `-DKECCAK_SIM`:
```
gcc -O2 -std=gnu11 -Ihal_keccak -o test_multi_session_keccak_hw tests/test_multi_session_keccak.c hal_keccak/hal_keccak.c \
    hal_keccak/keccak_hw.c hal_keccak/keccak_sw.c -lcrypto -lpthread
sudo ./test_multi_session_keccak_hw | tee ms_keccak.txt
```
(The program runs N = 2, 4, 8, 16 itself; keep the N = 2, 4, 8 rows. The two-process block needs the engine to be free at start.)
Pass: zero mismatches against OpenSSL, `hw_fail == 0`, `hw_calls + sw_calls` equal to the calls made in the exact-accounting block.

**C. Two processes at once, each engine separately.**
1. AES-GCM: `sudo ./hw_crypto_api_crosscheck --contention 31 60 > a.txt & sudo ./hw_crypto_api_crosscheck --contention 32 60 > b.txt; wait`
   (as in section 9 step 2). Both must PASS; a `served by SW` count above 0 is expected.
2. Keccak: the HAL-level run, two copies at once: `cd hal_keccak && make oqs OQS=../extern/liboqs/build`, then
   `sudo ./keccak_oqs_test > k_a.txt & sudo ./keccak_oqs_test > k_b.txt; wait` (without `--expect-hw`, which would fail for a copy that is
   served by software). Both must pass; one of them may be served by software for part or all of the run. Do not use `keccak_board_test` for this:
   it drives the FPGA directly and never falls back.
3. Both engines at once: one AES-GCM and one Keccak process together (different lock files, so neither should be reported busy by the other).
4. Kill during use: `sudo pkill -9` one Keccak process mid-run, then start another: the kernel drops the flock, so it must get the engine
   immediately (if the DMA is left mid-transfer the HAL's dirty-flag recovery resets it on the next call).

**Pass criteria:** zero mismatches, zero `CRYPTO_ERR_AUTH` on valid pairs, no crash or hang, `hw_fail == 0` for Keccak, no `CRYPTO_ERR_BACKEND`
for AES-GCM, and the hardware share per N written down. Failure of any = stop and report.

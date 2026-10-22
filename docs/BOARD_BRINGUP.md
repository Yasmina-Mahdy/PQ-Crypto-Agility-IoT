# Board bring-up: AES-256-GCM accelerator on the KR260 (step by step)

**For:** whoever builds the bitstream and runs the hardware test (the "HAL tester").

**Read online:** https://github.com/Yasmina-Mahdy/PQ-Crypto-Agility-IoT/blob/investigate/aes-gcm/docs/BOARD_BRINGUP.md

Everything needed is on GitHub, branch **`investigate/aes-gcm`** of `https://github.com/Yasmina-Mahdy/PQ-Crypto-Agility-IoT`, with one exception: the Vivado project. It is not in the repository, so the first part must run on the PC that has it. After the bitstream export, the board side needs only:

- the GitHub branch;
- the exported bitstream files.

Background (why each change exists, what was found and fixed): `AES_GCM_HANDOFF.md` at the repository root of the same branch.

| Part | Where | Needs | Output |
|---|---|---|---|
| **1. Build** | Windows PC with Vivado 2022.1 **and** the Vivado project `gcm_sim` (folder `GCM_SIMULATION`) | GitHub branch (RTL + scripts) | stage-1 and stage-2 bitstreams (`.bit`, `.bin`, `.xsa`) |
| **2. Hand-over** | — | — | the exported files on the board (USB/scp, or committed to the branch) |
| **3. Test** | the KR260 (Linux, root) | GitHub branch (HAL + test) + the exported files | test results |

Testing happens in two stages, in this order:

| Stage | Bitstream | Test | Why |
|---|---|---|---|
| **1** | existing block design + the new IP only (stream ports unconnected) | `hal_hw_test --no-dma`: AXI-Lite path | validates all RTL + HAL fixes with nothing else changed |
| **2** | stage 1 + Xilinx AXI DMA + HP0 port | `hal_hw_test`: AXI-Lite and DMA paths | adds only the DMA integration, so any new failure is DMA-related |

What was verified before this document was written is in section 9; unverified board-specific steps are marked **[board, not verified]**.

---

## START HERE (the first five things to do, on the PC with Vivado)

Assumes the original PC layout: the project in `C:\Users\admin\Desktop\GCM_SIMULATION`, and this branch cloned to `C:\Users\admin\Desktop\PQ-aes-hal` (or wherever you cloned it in step 0: replace that path). Close Vivado first. Use a Windows command prompt (`cmd`).

```
:: 1. back up the whole project + IP folder (restore = delete GCM_SIMULATION, rename the backup back)
xcopy /E /I /H C:\Users\admin\Desktop\GCM_SIMULATION C:\Users\admin\Desktop\GCM_SIMULATION_backup

:: 2. copy the 9 new RTL files into the IP folder (overwrite)
copy /Y C:\Users\admin\Desktop\PQ-aes-hal\hw\aes_gcm\rtl\*.v C:\Users\admin\Desktop\GCM_SIMULATION\

:: 3. re-package the IP (prints REPACKAGE_DONE at the end)
cd /d C:\Users\admin\Desktop\GCM_SIMULATION
C:\Xilinx\Vivado\2022.1\bin\vivado.bat -mode batch -nojournal -log repackage.log -source C:\Users\admin\Desktop\PQ-aes-hal\hw\aes_gcm\vivado\repackage_ip.tcl -tclargs C:\Users\admin\Desktop\GCM_SIMULATION C:\Users\admin\Desktop\GCM_SIMULATION\.repackage_tmp
```

Then open `C:\Users\admin\Desktop\GCM_SIMULATION\gcm_sim\gcm_sim.xpr` in Vivado and, in the Tcl console:

```
# 4. use the new IP in the existing block design (prints STAGE1_DONE)
source C:/Users/admin/Desktop/PQ-aes-hal/hw/aes_gcm/vivado/bd_stage1_upgrade.tcl
# 5. build + export the stage-1 bitstream (prints BUILD_TIMING_MET, BUILD_DONE)
set OUT_DIR C:/Users/admin/Desktop/bringup_stage1
source C:/Users/admin/Desktop/PQ-aes-hal/hw/aes_gcm/vivado/build_bitstream.tcl
```

Then hand `C:\Users\admin\Desktop\bringup_stage1` to the board (Part 2) and test stage 1 (Part 3) **before** doing the DMA stage. Each step is explained in detail below. If any step prints something not listed there as expected, stop.

## Do we need to start over (new IP, new block design, new wrapper)? No.

A common belief is that changing the IP means you must create a new IP, a new block design and a new HDL wrapper ("the new file"), then generate the bitstream from that. **For this change that is not necessary.**

- **The AXI wrapper was not removed.** `gcm_axi_v1_0.v` and `gcm_axi_v1_0_S00_AXI.v` are still the IP's top-level files, at the same AXI-Lite address with the same register offsets. They gained new ports (`s_axis_*`, `m_axis_*`) and internal fixes.
- **The normal Vivado flow when an IP changes is in place**: re-package the IP (step 1.2), then **upgrade** the instance in the existing block design (step 2), then rebuild. Vivado reports the added ports (critical warning `Coretcl 2-1280`, expected).
- **The HDL wrapper ("the new file") already exists** in the project (`gcm_bd_wrapper`). It is regenerated automatically when the block design changes (`generate_target` in `build_bitstream.tcl`). You only create a wrapper by hand in a brand-new project.
- **This route was executed** on a copy of the project: both stages built with timing met (section 9).

Starting from scratch is only needed if the existing project is lost or broken. That fallback is in **Appendix A**, also scripted and verified. It does not reuse the original project's PS settings: it takes them from the KR260 board preset, so prefer the existing project.

---

## 0. Get the branch

On any machine with git:

```
git clone --branch investigate/aes-gcm --single-branch https://github.com/Yasmina-Mahdy/PQ-Crypto-Agility-IoT.git aes-gcm
cd aes-gcm
git log --oneline -1          # shows the commit you are on; put it in your report
```

No submodules are needed (`extern/` is not used by anything below).

Without git, download https://github.com/Yasmina-Mahdy/PQ-Crypto-Agility-IoT/archive/refs/heads/investigate/aes-gcm.zip and unzip it.

**The repository is private** (checked 2026-10-22: anonymous access returns 404). You need a GitHub account with access to it:
- reading this page: be logged in to github.com in the browser;
- `git clone` on the board: when asked for a password, use a **personal access token** (github.com > Settings > Developer settings > Personal access tokens; read access to this repository is enough), or set up an SSH key and clone `git@github.com:Yasmina-Mahdy/PQ-Crypto-Agility-IoT.git`;
- the zip download works from a logged-in browser; copy the zip to the board.

In the rest of this document, **`<repo>`** means the folder you cloned or unzipped.

Files you will use from it:

| Path in `<repo>` | Used in | What |
|---|---|---|
| `hw/aes_gcm/rtl/*.v` (9 files) | Part 1 | the new RTL of the accelerator IP |
| `hw/aes_gcm/vivado/repackage_ip.tcl` | Part 1, step 1 | re-package the IP |
| `hw/aes_gcm/vivado/bd_stage1_upgrade.tcl` | Part 1, step 2 | use the new IP in the block design |
| `hw/aes_gcm/vivado/bd_stage2_add_dma.tcl` | Part 1, step 5 | add the AXI DMA |
| `hw/aes_gcm/vivado/build_bitstream.tcl` | Part 1, steps 3/6 | synth, impl, `.bit` + `.bin`, `.xsa`, timing check |
| `hw/aes_gcm/vivado/bringup_build.tcl` | Part 1 (optional) | steps 2-3 or 2-6 in one batch run |
| `hal/hal_hw_test.c` | Part 3 | the board test program |
| `hal/aes_gcm_hw.c` | Part 3 | AXI-Lite backend (fixed version) |
| `hal/aes_gcm_dma.c`, `hal/aes_gcm_dma.h` | Part 3 | DMA backend (DMA base address and u-dma-buf name are in the `.h`) |
| `hal/hal.h`, `hal/aes_gcm_regs.h` | Part 3 | API and register map (unchanged) |
| `session-management/session_ctx.h` | Part 3 | session struct (unchanged; `hal.h` includes it as `../session-management/session_ctx.h`) |

**Use only these.** The `hal/` on branch `hal` (commit c88eb56), or any older copy on the board, is the old HAL: it fails on the new bitstream. The new HAL also fails on the old bitstream. Change both together.

---

# Part 1. Build the bitstreams (PC with Vivado and the project)

### 1.0 Prerequisites

- Vivado **2022.1** (the project's version).
- The Vivado project folder `GCM_SIMULATION`, which on the original PC is `C:\Users\admin\Desktop\GCM_SIMULATION`. In it:
  - `gcm_sim\gcm_sim.xpr`: the project, block design `gcm_bd`;
  - `component.xml` + `xgui\` + the `.v` files at the folder root: the **IP repository** of the custom IP `xilinx.com:user:gcm_axi_v1_0:1.0`. The project's IP repository setting points at this folder.

  Below, **`<project_dir>`** = that `GCM_SIMULATION` folder.
- The cloned branch (`<repo>`, step 0) on this PC.
- **Back up `<project_dir>` before changing anything.** Close Vivado, then in `cmd`:
  ```
  xcopy /E /I /H C:\Users\admin\Desktop\GCM_SIMULATION C:\Users\admin\Desktop\GCM_SIMULATION_backup
  ```
  - The backup contains the IP repository (`component.xml` + `.v` files) **and** the project (`gcm_sim\`), about 155 MB.
  - **To restore**: close Vivado, delete (or rename) `GCM_SIMULATION`, rename `GCM_SIMULATION_backup` to `GCM_SIMULATION`. Everything is back as before, including the old bitstream in `gcm_sim\gcm_sim.runs\impl_1\gcm_bd_wrapper.bit`.
  - Keep the backup until stage 2 passes on the board.

Use forward slashes in Vivado Tcl paths (e.g. `C:/Users/admin/Desktop/GCM_SIMULATION`).

**Keep project paths short.** Windows limits file paths to 260 characters, and Vivado's per-IP run folders nest deeply. A project under a long path fails synthesis with `ERROR: [Common 17-680] Path length exceeds 260-Byte maximum allowed by Windows` (seen on the original PC with a long temporary folder). `C:\Users\admin\Desktop\GCM_SIMULATION` is fine; for anything new use something like `C:\work\...`.

## 1. Re-package the IP

### 1.1 Copy the new RTL into the IP repository

Copy all 9 files from `<repo>/hw/aes_gcm/rtl/` into `<project_dir>` (overwrite). Leave `component.xml`, `xgui\`, `tb_gcm_axi.v` and `gcm_sim\` as they are. In `cmd`:

```
copy /Y C:\Users\admin\Desktop\PQ-aes-hal\hw\aes_gcm\rtl\*.v C:\Users\admin\Desktop\GCM_SIMULATION\
```

Check: `copy` reports `9 file(s) copied`, namely `aes_core.v`, `aes_encipher_block.v`, `aes_key_mem.v`, `aes_sbox.v`, `gcm.v`, `gcm_axi_v1_0.v`, `gcm_axi_v1_0_S00_AXI.v`, `gcm_core.v` and `gcm_ghash.v`. A quick content check: `findstr /C:"default_nettype wire" C:\Users\admin\Desktop\GCM_SIMULATION\gcm_ghash.v` must print a line (the old file has none).

Why the files go into `GCM_SIMULATION` itself: that folder **is** the IP repository. `component.xml` there lists these `.v` files by name, and the project's IP repository setting points at the folder. Vivado's IP Packager reads them from there.

| File | Change vs the IP in the project |
|---|---|
| `gcm_axi_v1_0.v` | stream ports |
| `gcm_axi_v1_0_S00_AXI.v` | command queue, STATUS, decrypt bit, BLKCFG, stream mode |
| `gcm.v` | BLKCFG register, `core_status` port |
| `gcm_core.v` | decrypt, AAD, multi/partial blocks, restart. Copy as a file; do not re-save it in an editor that converts encodings (it is not UTF-8) |
| `aes_key_mem.v` | debug prints removed; `` `default_nettype wire `` restored at the end |
| `aes_core.v`, `aes_encipher_block.v`, `aes_sbox.v`, `gcm_ghash.v` | one line each: `` `default_nettype wire `` restored at the end. **Required for stage 2**: without it, synthesis of the SmartConnect added in stage 2 fails with `[Synth 8-6735] net type must be explicitly specified ... when default_nettype is none` |

Copy all nine. A mix of old and new files will not build or will not work.

### 1.2 Re-package (script, verified)

With Vivado closed (or no project open), in a Windows command prompt:

```
cd <project_dir>
C:\Xilinx\Vivado\2022.1\bin\vivado.bat -mode batch -nojournal -log repackage.log -source <repo>\hw\aes_gcm\vivado\repackage_ip.tcl -tclargs <project_dir> <project_dir>\.repackage_tmp
```

Expected at the end of the output / `repackage.log`:

```
REPACKAGE ASSOCIATED_BUSIF = s00_axi:s_axis:m_axis
REPACKAGE core_revision = <previous + 1>        (19 if you start from the current 18)
REPACKAGE_DONE
```

Notes:
- `WARNING: [IP_Flow 19-5226] Project source file '...component.xml' ignored by IP packager` is normal.
- Delete `<project_dir>\.repackage_tmp` afterwards.
- If Vivado fails with `couldn't read file "C:/Xilinx/.../*.tcl": no such file or directory` for a file that exists, run it again (an intermittent Vivado problem seen on the original PC).

**GUI alternative** (same result):
1. Open `gcm_sim.xpr`.
2. Window > IP Catalog > User Repository > UserIP > `gcm_axi_v1_0` > right-click > **Edit in IP Packager**.
3. In the **Package IP** tab:
   1. File Groups: "Merge changes from File Groups Wizard".
   2. Ports and Interfaces: "Merge changes from Ports and Interfaces Wizard".
   3. The result must show `s_axis` (AXI4-Stream, slave) and `m_axis` (AXI4-Stream, master). If the new ports appear as loose ports, select the 4 `s_axis_*` ports > right-click > **Auto Infer Interface** > `axis_rtl`; same for the 5 `m_axis_*` ports (master).
   4. Double-click `s00_axi_aclk` > Parameters > `ASSOCIATED_BUSIF` = `s00_axi:s_axis:m_axis`.
   5. Review and Package > **Re-Package IP**; close the edit project.

**Check**: `<project_dir>\component.xml` now lists bus interfaces `s00_axi`, `s00_axi_aresetn`, `s00_axi_aclk`, `s_axis` (axis, slave) and `m_axis` (axis, master), and 30 ports including `s_axis_tdata/tvalid/tready/tlast` and `m_axis_tdata/tkeep/tvalid/tready/tlast`.

## 2. Stage 1: use the new IP in the block design

Open `<project_dir>/gcm_sim/gcm_sim.xpr`, then in the Tcl console:

```
source <repo>/hw/aes_gcm/vivado/bd_stage1_upgrade.tcl
```

Expected messages. All of them were seen in the verified run, and all are expected:

- `INFO: [IP_Flow 19-3422] Upgraded gcm_bd_gcm_axi_v1_0_0_0 ... from revision 18 to revision 19`
- `WARNING: [IP_Flow 19-4697] Upgrade has added interface 'm_axis'` / `'s_axis'` and nine `[IP_Flow 19-4698] Upgrade has added port ...`
- `CRITICAL WARNING: [Coretcl 2-1280] The upgrade of 'gcm_bd_gcm_axi_v1_0_0_0' has identified issues that may require user intervention`: the "issues" are exactly the added ports/interfaces
- `CRITICAL WARNING: [BD 41-759] ... tied-off to all 0's ... /gcm_axi_v1_0_0/s_axis_tvalid`: correct for stage 1 (no stream input)
- `STAGE1 gcm pins: /gcm_axi_v1_0_0/m_axis /gcm_axi_v1_0_0/s00_axi /gcm_axi_v1_0_0/s_axis`
- `STAGE1 gcm address: 0x00A0000000` (unchanged)
- `STAGE1_DONE`

**GUI alternative**:
1. Reports > Report IP Status > select `gcm_bd_gcm_axi_v1_0_0_0` > Upgrade Selected.
2. Leave `s_axis`/`m_axis` unconnected.
3. Tools > Validate Design (F6).

Do not change anything else; the accelerator must stay at `0xA0000000`.

## 3. Build and export the stage-1 bitstream

Tcl console, project still open:

```
set OUT_DIR <some_folder>/bringup_stage1
source <repo>/hw/aes_gcm/vivado/build_bitstream.tcl
```

Expected at the end:

```
BUILD WNS_ns=<value> WHS_ns=<value> (both must be >= 0)
BUILD_TIMING_MET
BUILD_DONE
```

The verified run gave `WNS_ns=3.994 WHS_ns=0.014`. The results copied to `OUT_DIR` are:
- `gcm_bd_wrapper.bit`;
- `gcm_bd_wrapper.bin` (for Linux FPGA-manager tools);
- `gcm_bd_wrapper.xsa`;
- `timing_summary_final.rpt`, `utilization_final.rpt`.

If the script reports `BUILD_TIMING_FAILED`, stop and report (send `timing_summary_final.rpt`).

**GUI alternative**:
1. Settings > Bitstream > tick `-bin_file`.
2. Generate Bitstream.
3. Implemented Design > Report Timing Summary: WNS and WHS ≥ 0.
4. File > Export > Export Hardware (include bitstream).

**Batch alternative** for steps 2+3 (Vivado closed):

```
C:\Xilinx\Vivado\2022.1\bin\vivado.bat -mode batch -nojournal -log build_stage1.log -source <repo>\hw\aes_gcm\vivado\bringup_build.tcl -tclargs <project_dir>\gcm_sim\gcm_sim.xpr <project_dir> 1 <some_folder>\bringup_stage1
```

## 4. (Stage 1 is ready: you can hand it over and test it now, Parts 2 and 3, before doing stage 2)

## 5. Stage 2: add the AXI DMA to the block design

Project open (after stage 1, i.e. the IP already upgraded), Tcl console:

```
source <repo>/hw/aes_gcm/vivado/bd_stage2_add_dma.tcl
```

What it does:

1. **PS** `zynq_ultra_ps_e_0`: enables `S_AXI_HP0_FPD` (`CONFIG.PSU__USE__S_AXI_GP2 1`) at 128 bits (`CONFIG.PSU__SAXIGP2__DATA_WIDTH 128`).
2. Adds **`axi_dma_0`** (AXI Direct Memory Access 7.1):
   - scatter-gather off;
   - buffer length register 26 bits;
   - address width 64;
   - MM2S and S2MM on, memory-map width 128, stream width 128, burst 16;
   - DRE off.
3. Adds **`axi_smc_dma`** (SmartConnect, 2 slave ports, 1 master port).
4. Adds master port `M01_AXI` to `ps8_0_axi_periph`.
5. Connections:

   | From | To |
   |---|---|
   | `ps8_0_axi_periph/M01_AXI` | `axi_dma_0/S_AXI_LITE` |
   | `axi_dma_0/M_AXI_MM2S` | `axi_smc_dma/S00_AXI` |
   | `axi_dma_0/M_AXI_S2MM` | `axi_smc_dma/S01_AXI` |
   | `axi_smc_dma/M00_AXI` | `zynq_ultra_ps_e_0/S_AXI_HP0_FPD` |
   | `axi_dma_0/M_AXIS_MM2S` | `gcm_axi_v1_0_0/s_axis` |
   | `gcm_axi_v1_0_0/m_axis` | `axi_dma_0/S_AXIS_S2MM` |

   - Clock `pl_clk0` goes to all DMA/SmartConnect clocks, `saxihp0_fpd_aclk` and `M01_ACLK`.
   - Reset `rst_ps8_0_99M/peripheral_aresetn` goes to `axi_dma_0/axi_resetn`, `axi_smc_dma/aresetn` and `M01_ARESETN`.
   - DMA interrupts stay unconnected (the HAL polls).
6. Addresses: DMA registers at **`0xA001_0000`**, range 64K. This equals `AES_GCM_DMA_BASE` in `hal/aes_gcm_dma.h`, so no HAL edit is needed. The DMA's two masters get HP0's DDR low (`0x0`), DDR high (`0x8_0000_0000`) and QSPI segments.
7. Validates and saves.

Expected output includes:

```
/zynq_ultra_ps_e_0/Data/SEG_gcm_axi_v1_0_0_reg0   offset 0x00A0000000  range 0x0000001000
/zynq_ultra_ps_e_0/Data/SEG_axi_dma_0_Reg         offset 0x00A0010000  range 0x0000010000
/axi_dma_0/Data_MM2S/SEG_zynq_ultra_ps_e_0_HP0_DDR_LOW    offset 0x0000000000000000
/axi_dma_0/Data_MM2S/SEG_zynq_ultra_ps_e_0_HP0_DDR_HIGH   offset 0x0000000800000000
(same two for Data_S2MM)
STAGE2_DONE
```

with no new errors or critical warnings.

**GUI alternative**: do 1-7 by hand.
- PS: PS-PL Configuration > PS-PL Interfaces > Slave Interface > AXI HP > AXI HP0 FPD, width 128.
- AXI DMA: untick "Enable Scatter Gather Engine", buffer length register 26, address width 64, both channels with 128/128 and burst 16, no unaligned transfers.
- SmartConnect: 2 slave interfaces, 1 master interface.
- Interconnect: master interfaces +1.
- Wire as in the table, clocks and resets as above.
- Address Editor: DMA at `0xA001_0000` / 64K, Assign All for the rest.
- Validate Design.

If you use a different DMA address, change `AES_GCM_DMA_BASE` in `hal/aes_gcm_dma.h` to match.

## 6. Build and export the stage-2 bitstream

```
set OUT_DIR <some_folder>/bringup_stage2
source <repo>/hw/aes_gcm/vivado/build_bitstream.tcl
```

Must end with `BUILD_TIMING_MET` and `BUILD_DONE`; the verified run gave `WNS_ns=3.791 WHS_ns=0.011`.

Batch alternative for steps 2+5+6 from a project where the IP is re-packaged (step 1) but not yet upgraded in the block design:

```
... bringup_build.tcl -tclargs <project_dir>\gcm_sim\gcm_sim.xpr <project_dir> 2 <some_folder>\bringup_stage2
```

---

# Part 2. Hand-over

The board needs, per stage, `gcm_bd_wrapper.bit` and/or `gcm_bd_wrapper.bin` (whichever your loading method uses; section 3.3). Keep the stage-1 and stage-2 files apart: same names, different content.

Option A, carry them: USB stick or `scp` into e.g. `~/bitstreams/stage1/` and `~/bitstreams/stage2/` on the board.

Option B, via GitHub. On the build PC, in Git Bash, inside `<repo>` (replace `<some_folder>`, e.g. `/c/Users/admin/Desktop`):

```
for st in 1 2; do
  mkdir -p hw/aes_gcm/bitstreams/stage$st
  cp <some_folder>/bringup_stage$st/gcm_bd_wrapper.{bit,bin,xsa} <some_folder>/bringup_stage$st/timing_summary_final.rpt hw/aes_gcm/bitstreams/stage$st/
done
git add hw/aes_gcm/bitstreams
git commit -m "bitstreams: stage 1 and 2 for the board test"
git push
```

Each stage is about 17 MB (`.bit` + `.bin` + `.xsa`). Then `git pull` on the board.

---

# Part 3. Test on the board (only GitHub + the exported files)

## 3.1 Get and check the source

On the board:

```
git clone --branch investigate/aes-gcm --single-branch https://github.com/Yasmina-Mahdy/PQ-Crypto-Agility-IoT.git ~/aes-gcm
cd ~/aes-gcm
git log --oneline -1
grep -c "wait_status(&dev, AES_STATUS_BUSY, 0)" hal/aes_gcm_hw.c     # must print 1 (the old HAL does not have it)
sha256sum hal/hal_hw_test.c hal/aes_gcm_hw.c hal/aes_gcm_dma.c hal/aes_gcm_dma.h
```

Expected hashes on a Linux checkout. They hold as long as these four files are unchanged on the branch; if `git log` shows newer commits touching `hal/`, the file content wins over this table.

```
709253b533993d4265775c0e57f4bf2a9241265c87ef476fb71ea3141f522b20  hal/hal_hw_test.c
0d567976a13f17a6f32afd1d1a24dda4c0ccd129ffe81b17a1e6726951ef2799  hal/aes_gcm_hw.c
eeddcaa4202898858235881331044c47b1ea94da6445de528cf97dad00037f96  hal/aes_gcm_dma.c
cb3490e8edd157c518d89e69a645c658177beb7dec298d0bccbd66b58c9f0d34  hal/aes_gcm_dma.h
```

Build directly inside the clone: the folder structure (`hal/` next to `session-management/`) is already right.

## 3.2 Build the test [board, not verified: package names are for Ubuntu]

```
sudo apt install build-essential libssl-dev        # gcc + OpenSSL headers (required)
sudo apt install libsodium-dev                      # optional: the test then reports libsodium's AES-GCM availability
cd ~/aes-gcm/hal
gcc -O2 -Wall -o hal_hw_test hal_hw_test.c aes_gcm_hw.c aes_gcm_dma.c -lcrypto -DHAVE_SODIUM -lsodium
```

Without libsodium, drop `-DHAVE_SODIUM -lsodium`. It must compile without errors (on the original PC it compiles with `-Wall -Wextra -Werror`).

The test does **not** use `hal/hal.c` or `hal/aes_gcm_sw.c`. It calls the two hardware backends directly and compares against OpenSSL.

## 3.3 Load the stage-1 bitstream [board, not verified]

Use **the same method you used for the current bitstream**; only the bitstream file changes. The CPU address map is unchanged (`0xA0000000`), so an existing device-tree overlay can be reused for stage 1.

Common KR260 methods, for reference:

- `xmutil` / dfx-mgr (Kria Ubuntu): put `<app>.bit.bin` (the `.bin` renamed), `<app>.dtbo` and `shell.json` in `/lib/firmware/xilinx/<app>/`; then `sudo xmutil unloadapp` and `sudo xmutil loadapp <app>`.
- `fpgautil` (where installed): `sudo fpgautil -b gcm_bd_wrapper.bit.bin -o <app>.dtbo`.

## 3.4 Run the stage-1 test

```
cd ~/aes-gcm/hal
sudo ./hal_hw_test 200 1 --no-dma | tee stage1_run1.txt
sudo ./hal_hw_test 500 7 --no-dma | tee stage1_run2.txt
```

Arguments: number of random vectors, seed, flags. The first line prints the replay command.

What it tests (AXI-Lite backend), against OpenSSL:

- NIST TC13 (empty message) and TC14 (16 zero bytes).
- N random vectors: random non-zero key and IV. Each length is, with equal probability, an edge value {0, 1, 15, 16, 17, 31, 32, 33, 48, 63, 64, 65, 255, 256, 1024} or random (AAD up to 96 bytes, messages up to 4096 bytes). Per vector:
  - encrypt vs OpenSSL, CT and TAG checked separately;
  - decrypt of OpenSSL's output;
  - tampered tag must be rejected;
  - round trip with a non-zero sequence number.
- The key changes on every operation and there is no reset in between (this is what used to fail: "round key works only once").
- Throughput: OpenSSL vs HW for 16 B, 1 KiB, 64 KiB.

**Pass**: `RESULT [AXI-Lite]: <n> pass, 0 fail` and exit code 0, in both runs.

A FAIL line looks like:

```
  FAIL [AXI-Lite] encrypt (AAD 17 B, msg 33 B) ret=0 CT first bad word -1, TAG first bad word 2
```

- `ret`: 0 OK, -2 INVALID, -3 AUTH, -4 BACKEND (timeout or STATUS.ERR).
- "first bad word": first wrong 32-bit word (CT word i = bytes 4i..4i+3; TAG words 0-3); -1 = correct, -2 = not compared because the call failed.

If stage 1 fails, stop and report (3.9). Do not continue to stage 2.

## 3.5 Software baseline

```
openssl speed -evp aes-256-gcm | tee openssl_speed.txt
```

## 3.6 Stage 2: board-side risks to know first [board, not verified]

1. **HP0 port width is set at boot, not by the bitstream.** On Zynq UltraScale+, the PS side of `S_AXI_HP0_FPD` has a data-width setting in the AFI FM block, written by the boot firmware (`psu_init`). Loading a bitstream at runtime does not change it. The design uses 128 bits. If the DMA hangs or moves corrupted data, check it.
   - To the best of the author's knowledge: HP0 = AFIFM2 at `0xFD380000`; `RDCTRL` at offset 0x00 and `WRCTRL` at offset 0x14; bits [1:0] FABRIC_WIDTH, `00` = 128 bit.
   - **Verify in UG1087 (Zynq UltraScale+ register reference) before writing.** Reading is safe: `sudo devmem2 0xFD380000 w` and `sudo devmem2 0xFD380014 w` (or `busybox devmem`).
2. **Device tree.** The HAL drives the DMA through `/dev/mem`; no kernel driver may own it.
   - If you generate the overlay from the stage-2 `.xsa`, it will contain an `axi_dma` node (`compatible = "xlnx,axi-dma-1.00.a"`), and Linux's Xilinx DMA driver would bind to it. Remove that node or set `status = "disabled"`.
   - Reusing the stage-1 overlay is fine.
3. **u-dma-buf** must be built for the exact running kernel.

## 3.7 Build and load u-dma-buf [board, not verified]

```
sudo apt install linux-headers-$(uname -r)       # headers for the running kernel (name may differ)
git clone https://github.com/ikwzm/udmabuf.git
cd udmabuf && make
sudo insmod u-dma-buf.ko udmabuf0=1048576         # one 1 MiB buffer
ls -l /dev/udmabuf0
cat /sys/class/u-dma-buf/udmabuf0/phys_addr
cat /sys/class/u-dma-buf/udmabuf0/size             # 1048576
```

Notes:
- If allocation fails, the contiguous memory pool (CMA) is too small: add e.g. `cma=64M` to the kernel command line and reboot.
- The HAL expects exactly `/dev/udmabuf0` and `/sys/class/u-dma-buf/udmabuf0/{phys_addr,size}`. The old `udmabuf` module (sysfs class `udmabuf`) does not match.
- 1 MiB allows messages up to about 512 KiB; larger requests return -5 (UNSUPPORTED). The test uses at most 64 KiB.

## 3.8 Load the stage-2 bitstream and run the full test

1. Load the stage-2 `gcm_bd_wrapper.bit`/`.bin` as in 3.3, with an overlay that has **no active `axi_dma` node** (3.6).
2. Make sure u-dma-buf is loaded (3.7).
3. Run:
   ```
   cd ~/aes-gcm/hal
   sudo ./hal_hw_test 200 1 --no-dma | tee stage2_lite.txt   # AXI-Lite must still pass
   sudo ./hal_hw_test 200 1          | tee stage2_full.txt   # both backends
   sudo ./hal_hw_test 500 7          | tee stage2_full2.txt
   ```

**Pass**: `RESULT [AXI-Lite]: ... 0 fail` and `RESULT [DMA]: ... 0 fail`.

| DMA-only symptom | Likely cause |
|---|---|
| every DMA call returns -4 quickly | `/dev/udmabuf0` or sysfs entries missing, or wrong `AES_GCM_DMA_BASE` |
| DMA calls return -4 after a long time | DMA never completes: HP0 not in the loaded bitstream, HP0 width (3.6), clocks/resets, a kernel driver owns the DMA |
| DMA results wrong, AXI-Lite right | stream connection, buffer address/caching (the HAL maps the buffer `O_SYNC`) |
| DMA OK for small, wrong for large | should be -5 for too-large requests; otherwise report |

## 3.9 What to send back

1. All `stage*.txt` files: the complete output, including the first lines (seed, libsodium availability) and the throughput table.
2. `openssl_speed.txt`.
3. From each build:
   - the `BUILD WNS_ns=... WHS_ns=...` line and `timing_summary_final.rpt`;
   - for stage 2 the address map printed by `bd_stage2_add_dma.tcl`;
   - any critical warning not listed as expected in this document.
4. `git log --oneline -1` from the build PC and from the board.
5. How the bitstream was loaded (command, overlay).
6. Stage 2: `cat /sys/class/u-dma-buf/udmabuf0/phys_addr` and the two AFI register reads (3.6).
7. Every FAIL line together with its seed. The seed replays the exact vectors, and the same case can then be run in simulation to separate board/integration problems from RTL/HAL problems.

---

## 9. Verified before this document was written (2026-10-22)

On a copy of the Vivado project, Vivado 2022.1, with the RTL at commit `5181737` or later:

| Step | Result |
|---|---|
| `repackage_ip.tcl` | `s_axis`/`m_axis` AXI4-Stream interfaces, `ASSOCIATED_BUSIF = s00_axi:s_axis:m_axis`, revision +1 |
| `bd_stage1_upgrade.tcl` | applied and validated; messages exactly as in step 2 |
| Stage-1 build | `WNS +3.994 ns`, `WHS +0.014 ns`; 7293 LUT (6.2 %), 8522 FF, 0 BRAM |
| `bd_stage2_add_dma.tcl` | applied and validated; address map as in step 5; no critical warning after the DMA is added |
| Stage-2 build | `WNS +3.791 ns`, `WHS +0.011 ns`; 12117 LUT (10.4 %), 16912 FF, 5 BRAM |
| First stage-2 attempt (before commit `5181737`) | synthesis failed in the SmartConnect netlist (`` `default_nettype none `` leaking from the AES/GHASH files); fixed, see section 1.1 |
| Fallback new project (Appendix A) | stage 1 `WNS +4.088 / WHS +0.011 ns`; stage 2 `WNS +3.787 / WHS +0.009 ns`; both `BUILD_TIMING_MET` |

In simulation (details in `AES_GCM_HANDOFF.md`):
- HDL regression: 13 pass, 0 fail, 2 expected fail (XSim and Verilator).
- The real `aes_gcm_hw.c` and `aes_gcm_dma.c` in Verilator co-simulation: 4629/4629 checks over 880 NIST CAVP, Wycheproof and random vectors.
- The real Xilinx AXI DMA 7.1 IP with this exact configuration plus the accelerator in XSim: 358/358 operations.

Not verified (no board access): everything in Part 3 that touches the board (loading, packages, u-dma-buf, AFI registers, device tree), and the test program's run itself.

## 10. Checklist

- [ ] 0 branch cloned (build PC and board), `git log --oneline -1` noted
- [ ] 1.0 backup of `<project_dir>` (`GCM_SIMULATION_backup` exists)
- [ ] 1.1 nine RTL files copied into `<project_dir>`
- [ ] 1.2 `REPACKAGE_DONE`, `ASSOCIATED_BUSIF = s00_axi:s_axis:m_axis`
- [ ] 2 `STAGE1_DONE`, address `0xA0000000`
- [ ] 3 stage-1 build `BUILD_TIMING_MET`, files exported
- [ ] 2 (hand-over) stage-1 files on the board
- [ ] 3.1 source checked (grep = 1, hashes match)
- [ ] 3.2 test builds
- [ ] 3.3-3.4 stage 1 loaded; `--no-dma` 0 fail, two seeds
- [ ] 3.5 `openssl speed`
- [ ] 5-6 `STAGE2_DONE`, stage-2 build `BUILD_TIMING_MET`, files exported and handed over
- [ ] 3.7 u-dma-buf loaded
- [ ] 3.8 stage 2 loaded, no kernel DMA driver bound; 0 fail for both backends, two seeds
- [ ] 3.9 results sent back

---

## Appendix A. Fallback: a brand-new project from scratch

**Only if the existing `gcm_sim` project is lost or broken.** The normal route (Part 1) updates the existing project and keeps its PS settings, which are known to work with your board setup. A new project takes its PS settings from the KR260 board preset instead.

The full from-scratch flow, as people describe it:

1. new project;
2. add the IP repository;
3. new block design with the PS, interconnect, reset and the IP;
4. validate;
5. **create the HDL wrapper** (this is "the new file": a top-level HDL file around the block design) and set it as top;
6. generate the bitstream.

All of it is scripted in `hw/aes_gcm/vivado/create_project_from_scratch.tcl`.

Prerequisite: the IP must be re-packaged first (Part 1, steps 1.1-1.2), because the new project instantiates `xilinx.com:user:gcm_axi_v1_0:1.0` from the IP repository.

Run (Vivado closed; **short project path**, see 1.0):

```
C:\Xilinx\Vivado\2022.1\bin\vivado.bat -mode batch -nojournal -log fresh.log -source <repo>\hw\aes_gcm\vivado\create_project_from_scratch.tcl -tclargs C:\work\gcm_fresh <project_dir> <1|2> C:\work\bringup_fresh
```

- `C:\work\gcm_fresh`: where the new project is created (`gcm_fresh.xpr`). Use a new or empty folder; `-force` overwrites a previous one.
- `<project_dir>`: the IP repository (the folder with the re-packaged `component.xml`, normally `GCM_SIMULATION`).
- `1` = PS + interconnect + accelerator only; `2` = the same + the AXI DMA (it runs `bd_stage2_add_dma.tcl`).
- `C:\work\bringup_fresh`: where `.bit`, `.bin`, `.xsa` and the reports are copied.

What it builds:

- Part `xck26-sfvc784-2LV-c`, board part `xilinx.com:kr260_som:part0:1.0` (the KR260 board files ship with Vivado 2022.1).
- Block design `gcm_bd`:
  - `zynq_ultra_ps_e_0` with the KR260 board preset applied, `M_AXI_HPM0_FPD` 128-bit, HPM1 off, `pl_clk0` = 100 MHz;
  - `rst_ps8_0_99M` (Processor System Reset);
  - `ps8_0_axi_periph` (AXI Interconnect, 1 slave, 1 master);
  - `gcm_axi_v1_0_0` at `0xA0000000` (4K).
  - These names match the original project, so the stage-2 and build scripts work unchanged.
- HDL wrapper `gcm_bd_wrapper` generated (`make_wrapper`), added and set as top.
- Then `build_bitstream.tcl`.

Differences to the original project:
- The original also had `M_AXI_HPM1_FPD` into the interconnect (unused by the accelerator).
- The original's PS settings may differ in details the board preset does not set.

On the board, the CPU-side addresses are the same (`0xA0000000`, `0xA0010000`), so the HAL and test need no change.

GUI equivalent:
1. Create Project > RTL project, no sources > Boards: "Kria KR260 Robotics Starter Kit SOM".
2. Settings > IP > Repository: add `<project_dir>`.
3. Create Block Design `gcm_bd`.
4. Add "Zynq UltraScale+ MPSoC" > Run Block Automation (apply board preset).
5. Double-click the PS: PS-PL interfaces, only AXI HPM0 FPD at 128 bit; Clock Configuration, PL0 = 100 MHz.
6. Add `gcm_axi_v1_0` > Run Connection Automation, which adds the interconnect and reset. The automatic names may differ from the original (e.g. `rst_ps8_0_100M`). If they do, rename them to `ps8_0_axi_periph` and `rst_ps8_0_99M` before using `bd_stage2_add_dma.tcl`, or do stage 2 by hand.
7. Address Editor: `gcm_axi_v1_0_0` at `0xA000_0000`.
8. Validate.
9. Sources > right-click `gcm_bd` > **Create HDL Wrapper** (let Vivado manage it).
10. Generate Bitstream.

Verified on the original PC (2026-10-22, Vivado 2022.1, project in a short path, IP re-packaged from the current RTL):

| Fresh project | Result |
|---|---|
| stage 1 | `FRESH top = gcm_bd_wrapper`, `WNS_ns=4.088 WHS_ns=0.011`, `BUILD_TIMING_MET`; 5899 LUT, 6801 FF, 0 BRAM |
| stage 2 | `STAGE2_DONE`, `WNS_ns=3.787 WHS_ns=0.009`, `BUILD_TIMING_MET`; 10984 LUT, 15665 FF, 5 BRAM |

Two failures happened on the way, both environmental, neither a design problem:
1. The first attempt under a long temporary path failed with `Path length exceeds 260-Byte maximum`.
2. One stage-2 attempt failed with the intermittent `couldn't read file ... build_bitstream.tcl` for a file that exists. A plain re-run passed.

## Appendix B. The register interface the new HAL relies on (for the HAL person)

The AXI-Lite base is `0xA0000000`. Existing offsets and bit positions are unchanged; new items are additive. The shared header `hal/aes_gcm_regs.h` is **unchanged** on this branch; the new bits are defined locally in `hal/aes_gcm_hw.c` / `hal/aes_gcm_dma.c` under `#ifndef`. The proposed header update is `docs/aes_gcm_regs_h.patch`, to be applied once both owners agree (`git apply docs/aes_gcm_regs_h.patch`).

| Offset | Name | Meaning |
|---|---|---|
| 0x00-0x1C | KEY0-7 | key, KEY0 = bytes 0-3, big-endian words. Latched by INIT |
| 0x20-0x2C | BLOCK0-3 | AXI-Lite path: write the input block, read the result of the last NEXT |
| 0x30-0x3C | NONCE0-3 | IV bytes 0-11 in NONCE0-2, NONCE3 = `0x00000001`. Latched by INIT |
| 0x40 | CTRL | bit0 INIT, bit1 NEXT, bit2 DONE, **bit4 STREAM**: rising-edge commands, queued until the core can take them; write 0 after each. **bit3 DECRYPT**: level, sampled with INIT |
| 0x44 | STATUS | bit0 READY (= not BUSY), bit1 VALID (result of the last NEXT ready; cleared by NEXT/INIT), bit2 TAG_READY (tag of the last DONE/STREAM ready; cleared by DONE/STREAM/INIT), bit3 0, **bit4 BUSY**, **bit5 ERR** (command without INIT, or no core response; cleared by INIT) |
| 0x48-0x54 | TAG0-3 | computed tag |
| 0x58-0x64 | TAG_IN0-3 | unused (tag comparison is done in software) |
| **0x68** | **BLKCFG** | next NEXT block: [3:0] valid bytes (0 = 16), [8] AAD block |
| **0x6C** | **AAD_LEN** | stream mode AAD length, bytes |
| **0x70** | **MSG_LEN** | stream mode message length, bytes |

**AXI-Lite sequence** (`hal/aes_gcm_hw.c`):
1. KEY0-7, NONCE0-2, NONCE3 = 1.
2. CTRL = INIT \| (decrypt ? DECRYPT : 0); CTRL = 0; wait BUSY = 0.
3. For each AAD chunk (≤ 16 B, zero-padded): BLOCK0-3, BLKCFG = len \| `0x100`, NEXT, 0, wait VALID.
4. For each data chunk: BLOCK0-3, BLKCFG = len & 0xF, NEXT, 0, wait VALID, read BLOCK0-3.
5. DONE, 0, wait TAG_READY, read TAG0-3.
6. Abort on ERR. Only the last AAD chunk and the last data chunk may be partial.

**DMA sequence** (`hal/aes_gcm_dma.c`, AXI DMA at `0xA0010000`):
1. Arm S2MM: DMACR (0x30) = 1, DA (0x48) / DA_MSB (0x4C) = output buffer, LENGTH (0x58) = ceil16(msg) + 16.
2. KEY, NONCE, AAD_LEN, MSG_LEN; INIT[\|DECRYPT]; 0; wait not BUSY.
3. CTRL = STREAM; 0.
4. MM2S: DMACR (0x00) = 1, SA (0x18) / SA_MSB (0x1C) = input buffer, LENGTH (0x28) = ceil16(aad) + ceil16(msg) (skip if 0).
5. Wait for IOC (bit 12) in S2MM DMASR (0x34) and MM2S DMASR (0x04), check error bits 4-6, write 1 to clear IOC.

Buffers:
- **Input**: AAD zero-padded to 16 B, then the message zero-padded to 16 B.
- **Output**: result blocks (zero padded), then the 16-byte tag.

Byte order:
- **Registers**: big-endian words (byte 0 in bits 31:24); the HAL packs bytes explicitly.
- **DMA buffers**: plain memory order; the hardware does the swapping.

IV: `iv = iv_seed; iv[4+i] ^= byte i of seq_num` (i = 0..7), identical to `build_nonce` in `Crypto/src/crypto_api.c`.

## Appendix C. If you get stuck

| Problem | What to do |
|---|---|
| A Vivado step prints an error or a critical warning not listed as expected | stop; send the full log (`repackage.log`, the Tcl console output or `vivado.log` in the project folder) |
| `couldn't read file "C:/Xilinx/...tcl"` for a file that exists | intermittent Vivado problem on the original PC: run the step again |
| `Path length exceeds 260-Byte maximum` | move the project to a shorter path (1.0) |
| Synthesis error `net type must be explicitly specified ... default_nettype is none` | old RTL files are still in the IP folder: copy all nine (1.1), re-package (1.2), upgrade again (2) |
| Board test FAIL lines | keep the seed and the full output. The seed replays the same vectors. The same kinds of vectors run in simulation in `hw/aes_gcm` (`scripts/cosim.sh`, see `AES_GCM_HANDOFF.md` B5), which separates RTL/HAL bugs from board/integration problems |
| Everything fails at once on the board (TC13/TC14 fail, -4 everywhere) | the old bitstream or the old HAL is in use: re-check 3.1 (grep, hashes) and that the new bitstream was really loaded |
| Want to know why something is the way it is | `AES_GCM_HANDOFF.md` (repo root): every change, decision and test, with reasons |
| Going back to the previous state | restore `GCM_SIMULATION_backup` (1.0); the old bitstream is in its `gcm_sim\gcm_sim.runs\impl_1\` |

Where everything is on the branch:

| Path | What |
|---|---|
| `hw/aes_gcm/rtl/` | accelerator RTL |
| `hw/aes_gcm/vivado/` | Vivado scripts used here |
| `hal/` | HAL (hardware backends, board test) |
| `hw/aes_gcm/tb`, `hw/aes_gcm/cosim`, `hw/aes_gcm/scripts` | simulation |
| `docs/` | this file, design notes, header patch |
| `AES_GCM_HANDOFF.md` | complete background |

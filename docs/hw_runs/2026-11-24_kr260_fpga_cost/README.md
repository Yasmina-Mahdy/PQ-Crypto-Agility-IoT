# KR260 combined design: FPGA cost, 2026-11-24 (step 5)

Source: the existing Vivado reports in the repo (no new build): hw/reports/kr260/utilization.rpt and timing_summary.rpt (Vivado 2022.1,
design merged_rtl_wrapper, device xck26-sfvc784-2LV-c, placed/routed 2026-11-19 22:19), hw/release/MANIFEST.txt (bitstream built
2026-11-19 22:23). The bitstream loaded on the board matches the release file: sha256 of /lib/firmware/xilinx/combined/combined.bit.bin =
2b168786cf5d5ccffa55cf0cc62d5ca302c095be6d5c5acc4de5e0fb64f1484f (MANIFEST.txt section 2; checked on the board today).

Whole combined design (AES-GCM + Keccak + 2 AXI DMAs + interconnect); the report has no per-core split.

| Resource | Used | Available | % |
|---|---|---|---|
| CLB LUTs | 40,881 | 117,120 | 34.91 |
| - LUT as logic | 38,696 | 117,120 | 33.04 |
| - LUT as memory | 2,185 | 57,600 | 3.79 |
| CLB registers (FF) | 32,712 | 234,240 | 13.97 |
| CARRY8 | 96 | 14,640 | 0.66 |
| Block RAM tiles | 8 | 144 | 5.56 |
| URAM | 0 | 64 | 0 |
| DSP | 0 | 1,248 | 0 |

| Clock | Target | Achieved on the board | WNS | WHS |
|---|---|---|---|---|
| clk_pl_0 (AES-GCM) | 100 MHz | 99,999,999 Hz (pl0_ref, read today) | +3.264 ns | +0.010 ns |
| clk_pl_1 (Keccak) | 250 MHz | 249,999,998 Hz (pl1_ref, read today) | +0.438 ns | +0.011 ns |

All user timing constraints met (timing_summary.rpt). Fmax implied by the slack (period / (period - WNS)): AES about 148 MHz, Keccak about 280 MHz
(an estimate from setup slack only, not a measured maximum).

Power: board-level only (INA260 on the SOM, hwmon ina260_u14): idle 3.62 W with the combined bitstream loaded; see
2026-11-24_kr260_aes_cpu_power for power under load. FPGA-only power and the static power of this bitstream versus another one are NOT
measured (loading another bitstream was not allowed; no power report is in the repo).

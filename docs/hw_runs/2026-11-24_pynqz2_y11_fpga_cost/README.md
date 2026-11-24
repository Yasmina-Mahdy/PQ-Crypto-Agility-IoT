# PYNQ-Z2 combined design: FPGA cost, 2026-11-24 (Y11)

Source: the existing Vivado reports in the repo (no new build): hw/reports/utilization.rpt and timing_summary.rpt (copies here), Vivado 2022.1, project merged / top merged_wrapper, device xc7z020clg400-1, bitstream built 2026-11-21 09:51 (hw/release/MANIFEST.txt section 1, which lists these reports as the reports of this build).
Bitstream check: sha256 of hw/release/pynq_z2/pq_combined_z2.bit = 058509b7244d63260b849b11ea34648dcf07b1fd88c1587a81c21addc8d9f9ef = MANIFEST.txt = the file loaded on the board (~/pq-bit/pq_combined_z2.bit, checked today). The reports themselves carry no bitstream hash; their tie to the bitstream is the manifest.
Whole combined design (AES-GCM + Keccak + 2 AXI DMAs + SmartConnect/interconnect + PS7 glue); the report has no per-core split.

| Resource | Used | Available (XC7Z020) | % |
|---|---|---|---|
| Slice LUTs | 41,496 | 53,200 | 78.00 |
| - LUT as logic | 39,609 | 53,200 | 74.45 |
| - LUT as memory | 1,887 | 17,400 | 10.84 |
| Slice registers (FF) | 30,098 | 106,400 | 28.29 |
| F7 / F8 muxes | 3,634 / 1,697 | 26,600 / 13,300 | 13.66 / 12.76 |
| Block RAM tiles | 8 (6 RAMB36 + 4 RAMB18) | 140 | 5.71 |
| DSP48 | 0 | 220 | 0 |

| Clock | Target | Achieved on the board | WNS | WHS |
|---|---|---|---|---|
| clk_fpga_0 (AES-GCM, AXI) | 100 MHz | 100.000000 MHz (load_overlay.py, FCLK0) | +0.388 ns | +0.013 ns |
| clk_fpga_1 (Keccak) | 60 MHz requested, IO PLL 1000/17 | 58.823529 MHz (load_overlay.py, FCLK1) | +1.249 ns | +0.032 ns |

All user timing constraints met ("All user specified timing constraints are met"). Fmax implied by the setup slack, 1 / (period - WNS): AES clock about 104 MHz, Keccak clock about 63.5 MHz (an estimate from slack only, not a measured maximum). The AES clock has only 0.39 ns of slack: no room to raise it.
CDC report: 29 x CDC-3 safe, 2 x CDC-11 "Critical" on the reset interconnect, judged benign by the designer (hw/release/MANIFEST.txt).
Power: **not measured** (the PYNQ-Z2 has no power sensor; no power report is in the repo).

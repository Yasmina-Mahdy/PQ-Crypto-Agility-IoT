# PYNQ-Z2 vs KR260: datasheet limits vs our designs

2026-11-19 · R&Y

## Datasheet limits vs what our designs use

The KR260 has about 2.2x the LUTs, 5.7x the DSPs and a 64-bit CPU at twice the clock; our AES design uses 5.93% of its LUTs. The Z2 "actual" cells stay empty until B's reports arrive. Source names in brackets are listed at the end.

| Item | PYNQ-Z2 limit | PYNQ-Z2 actual | KR260 limit | KR260 actual |
| --- | --- | --- | --- | --- |
| LUTs | 53,200 [DS190] | waiting on B's report | 117,120 [DS987] | 6,948 used (5.93%), AES design [Vivado report] |
| Flip-flops | 106,400 [DS190] | waiting on B's report | 234,240 [DS987] | 8,427 used (3.60%) |
| Block RAM / DSP | 140 x 36 Kb (4.9 Mb) / 220 [DS190] | waiting on B's report | 144 x 36 Kb (5.1 Mb) + 64 UltraRAM / 1,248 [DS987] | 0 / 0, pure logic |
| CPU | 2x Cortex-A9, 32-bit. 667 MHz max at -1 [DS190]; 650 MHz on the board [TUL] | read on the board | 4x Cortex-A53, 64-bit. 1,333 MHz max at -2 [DS925]; 1.5 GHz is the -3 grade | read on the board |
| Fabric clock | set per design | 100 MHz (`fclk0`, 17 Nov run) | set per design | 100 MHz (`pl0_ref` = 99,999,999 Hz); Fmax about 187 MHz from timing slack |
| PS-PL AXI data width | GP 32-bit, HP 32 or 64-bit, ACP 64-bit [DS190] | AXI-Lite 32-bit; DMA width: read from the `.hwh` | HP, HPC and LPD slave ports 32, 64 or 128-bit [PG201]; master (HPM) widths not stated on that page | read from B's block design |
| DDR | 512 MB DDR3, 16-bit bus [TUL-Farnell]; 1 GB address space [DS190] | CMA 128 MB; buffers 1 MiB (AES) + 4 MiB (Keccak) | 4 GB, 64-bit DDR4 [DS987] | read on the board |
| DMA address width | AXI DMA IP supports above 32 bits (the `_MSB` registers) [PG021]; 1 GB of DDR fits in 32 | read from the `.hwh` | same IP; 4 GB of DDR | read from B's design; the Keccak driver skips `_MSB` writes at 32-bit |

## Caveats from checking the sources

Use 1,333 MHz for the KR260's A53 in the thesis, and 117,120 for its LUTs. The rest of this section says why, and what the table does not prove.

- **A53 clock.** The K26 data sheet gives 1,333 MHz. The Zynq UltraScale+ data sheet (DS925, rev 1.30, 9 Jul 2026) lists the maximum APU clock as 1,500 MHz at -3, 1,333 MHz at -2 and 1,200 MHz at -1, and the K26 is a -2 part. The 1.5 GHz on kit pages is the -3 figure, so it does not apply to this board.
- **"256K" is not LUTs.** It is the marketing count of system logic cells (256,200 in DS987). The LUT count is 117,120. The same trap exists on the Z2: "85K logic cells" against 53,200 LUTs.
- **Z2 CPU clock.** The chip is rated 667 MHz at -1; the board vendor specifies 650 MHz. Which one the board really runs at is a board check.
- **Limits are not actuals.** Every "limit" cell is a chip or IP capability. Every "actual" cell must come from our own design files or the board, never from a data sheet.
- **Z2 numbers come from a mirror.** The DS190 copy I read is v1.11.1 (2018), hosted outside AMD. Swap in the official link before the thesis cites it.
- **Not stated by the sources I read.** The PG201 page gives no widths for the master (HPM) ports and no address widths. The UG585 bandwidth table did not load, so the Z2 GP/HP/ACP widths rest on DS190 only.

## Check on the actual boards

Each item compares a real reading with a limit in the table above. The commands are from memory and have not been run on our boards, so confirm each file or tool exists before relying on it. On the Z2, obey the board rules: overlay only via `~/load_overlay.py`, no other PYNQ process afterwards (so no PYNQ Python for clock reads), and `PQ_BOARD=pynqz2` for anything that touches hardware.

**PYNQ-Z2**

- [ ] CPU clock: read it from the board (`lscpu`, or the `arm_clk` line in the debugfs clock summary if debugfs is mounted). Compare with 650 MHz (board spec) and 667 MHz (chip limit).
- [ ] Fabric clock: read `fclk0` from debugfs or the `.hwh`. Expect 100 MHz.
- [ ] DMA address width: in the design's `.hwh`, look for the AXI DMA parameter `C_ADDR_WIDTH`. Expect 32.
- [ ] DMA data widths: in the `.hwh`, look for `C_M_AXI_MM2S_DATA_WIDTH` and `C_M_AXI_S2MM_DATA_WIDTH`, and the PS port width the DMA connects to.
- [ ] Which PS port the DMA uses (HP or ACP). On HP the CPU cache is not coherent with the DMA, which matters for task 6 (aligned copies on the DMA buffer).
- [ ] Interrupt wiring: how many fabric-to-PS interrupt lines the design connects (the chip allows 16), and which engine each belongs to. This feeds task 5.
- [ ] Memory: `free -m` and the CMA line in `/proc/meminfo`. Compare with 512 MB total and the 128 MB CMA on the 17 Nov notes.
- [ ] Utilisation and timing: B's reports. Record LUT, FF, BRAM, DSP used as a percentage of 53,200 / 106,400 / 140 / 220, plus WNS and Fmax.

**KR260**

- [ ] CPU clock: `lscpu` or the cpufreq `cpuinfo_max_freq` file if present. Compare with 1,333 MHz; if it reads 1,500 MHz, the data sheet reading above is wrong and we should find out why.
- [ ] Fabric clock: `pl0_ref` rate via debugfs (the AES handoff already measured 99,999,999 Hz this way).
- [ ] DMA widths and address width in B's Keccak and combined designs. Expect more than 32 address bits, since the Keccak driver handles `_MSB` writes.
- [ ] Master (HPM) and slave port widths actually configured in the block design, against the 32, 64, 128 options.
- [ ] Memory: `free -h`, expect about 4 GB.
- [ ] Utilisation: the AES design is 6,948 LUTs (5.93%), 8,427 FFs (3.60%), 0 BRAM, 0 DSP, WNS 4.653 ns at 100 MHz. Re-record this for the Keccak and combined designs.

## Waiting on B

The utilisation and timing half of task 9 needs these. Until they arrive, the Z2 "actual" cells stay empty.

- Z2 AES design: utilisation (LUT, FF, BRAM, DSP) and timing (WNS, Fmax).
- The `.hwh` for each Z2 design, for DMA widths, address width and which PS port the DMA uses.
- Keccak design reports for the KR260 and, once it exists, the Z2.
- The combined AES+Keccak bitstream's reports, and its address map and interrupt wiring.

## Sources

Opened in full or in part:

- [DS190] [Zynq-7000 SoC Data Sheet: Overview, v1.11.1 (mirror)](https://ranger.uta.edu/~jlosh/Xilinx/Zynq-7000_SoC_Overview.pdf)
- [DS987] [Kria K26 SOM Data Sheet (mirror)](https://www.sundance.com/wp-content/uploads/docs/k26-som-Data-Sheet.pdf)
- [PG201] [Zynq UltraScale+ Processing System IP, slave interface](https://docs.amd.com/r/3.4-English/pg201-zynq-ultrascale-plus-processing-system/Slave-Interface)

Read as search results only, not opened in full:

- [DS925] [Zynq UltraScale+ DC and AC Switching Characteristics, PS performance](https://docs.amd.com/r/en-US/ds925-zynq-ultrascale-plus/Processor-System-PS-Performance-Characteristics)
- [PG021] [AXI DMA Product Guide, S2MM buffer address MSB](https://docs.amd.com/r/en-US/pg021_axi_dma/S2MM_BUFFER_ADDRESS_MSB-S2MM-Buffer-Address)
- [TUL] [PYNQ-Z2 Reference Manual v1.1 (mirror)](https://imi.pmf.kg.ac.rs/moodle/mod/resource/view.php?id=11497)
- [TUL-Farnell] [TUL PYNQ-Z2 product specification](https://www.farnell.com/datasheets/2632678.pdf)
- [AMD KR260 page](https://www.amd.com/en/products/system-on-modules/kria/k26/kr260-robotics-starter-kit.html)

From the project docs: `handoff_master.md` (KR260 AES Vivado report: 6,948 LUTs, 8,427 FFs, 100 MHz, WNS 4.653 ns) and `claude/pynq_z2_progress_2026-11-17.md` (Z2 100 MHz fclk0, 128 MB CMA, buffer addresses).

Not found: the UG585 bandwidth table (the page returned no rows), so no second source for the Z2 GP/HP/ACP widths.

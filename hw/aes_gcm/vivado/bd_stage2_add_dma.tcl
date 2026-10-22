# bd_stage2_add_dma.tcl - stage 2: add the Xilinx AXI DMA 7.1 data path to gcm_bd.
# Run after stage 1, with the project open (Tools > Run Tcl Script, or batch via
# bringup_build.tcl). Settings match the simulation (scripts/mk_axi_dma_ip.tcl)
# and hal/aes_gcm_dma.c:
#   - AXI DMA: simple mode (no SG), 64-bit addresses, 26-bit length,
#     128-bit memory map + stream, burst 16, no DRE
#   - DMA registers on the existing control interconnect at 0xA001_0000 (64K)
#     (= AES_GCM_DMA_BASE in hal/aes_gcm_dma.h)
#   - DMA memory masters -> SmartConnect -> PS S_AXI_HP0_FPD (128-bit, non-coherent)
#   - M_AXIS_MM2S -> gcm s_axis ; gcm m_axis -> S_AXIS_S2MM
#   - everything on pl_clk0 and rst_ps8_0_99M/peripheral_aresetn
#   - DMA interrupts left unconnected (the HAL polls)
open_bd_design [get_files gcm_bd.bd]
if {[get_bd_cells -quiet axi_dma_0] ne ""} { error "axi_dma_0 already exists: stage 2 was applied before" }

set ps   [get_bd_cells zynq_ultra_ps_e_0]
set gcm  [get_bd_cells gcm_axi_v1_0_0]
set ic   [get_bd_cells ps8_0_axi_periph]
set clk  [get_bd_pins zynq_ultra_ps_e_0/pl_clk0]
set rstn [get_bd_pins rst_ps8_0_99M/peripheral_aresetn]

# 1. PS: enable S_AXI_HP0_FPD (internally "S_AXI_GP2"), 128 bit
set_property -dict [list CONFIG.PSU__USE__S_AXI_GP2 {1} CONFIG.PSU__SAXIGP2__DATA_WIDTH {128}] $ps

# 2. AXI DMA
set dma [create_bd_cell -type ip -vlnv xilinx.com:ip:axi_dma:7.1 axi_dma_0]
set_property -dict [list \
    CONFIG.c_include_sg {0} \
    CONFIG.c_sg_length_width {26} \
    CONFIG.c_addr_width {64} \
    CONFIG.c_include_mm2s {1} \
    CONFIG.c_include_s2mm {1} \
    CONFIG.c_m_axi_mm2s_data_width {128} \
    CONFIG.c_m_axis_mm2s_tdata_width {128} \
    CONFIG.c_m_axi_s2mm_data_width {128} \
    CONFIG.c_s_axis_s2mm_tdata_width {128} \
    CONFIG.c_mm2s_burst_size {16} \
    CONFIG.c_s2mm_burst_size {16} \
    CONFIG.c_include_mm2s_dre {0} \
    CONFIG.c_include_s2mm_dre {0}] $dma

# 3. SmartConnect: 2 DMA masters -> HP0
set smc [create_bd_cell -type ip -vlnv xilinx.com:ip:smartconnect:1.0 axi_smc_dma]
set_property -dict [list CONFIG.NUM_SI {2} CONFIG.NUM_MI {1}] $smc

# 4. control interconnect: one more master port for the DMA registers
set n_mi [get_property CONFIG.NUM_MI $ic]
set_property CONFIG.NUM_MI [expr {$n_mi + 1}] $ic
set mi [format "M%02d" $n_mi]

# 5. connections
connect_bd_intf_net [get_bd_intf_pins $ic/${mi}_AXI]     [get_bd_intf_pins axi_dma_0/S_AXI_LITE]
connect_bd_intf_net [get_bd_intf_pins axi_dma_0/M_AXI_MM2S] [get_bd_intf_pins axi_smc_dma/S00_AXI]
connect_bd_intf_net [get_bd_intf_pins axi_dma_0/M_AXI_S2MM] [get_bd_intf_pins axi_smc_dma/S01_AXI]
connect_bd_intf_net [get_bd_intf_pins axi_smc_dma/M00_AXI]  [get_bd_intf_pins zynq_ultra_ps_e_0/S_AXI_HP0_FPD]
connect_bd_intf_net [get_bd_intf_pins axi_dma_0/M_AXIS_MM2S] [get_bd_intf_pins gcm_axi_v1_0_0/s_axis]
connect_bd_intf_net [get_bd_intf_pins gcm_axi_v1_0_0/m_axis] [get_bd_intf_pins axi_dma_0/S_AXIS_S2MM]

foreach p [list axi_dma_0/s_axi_lite_aclk axi_dma_0/m_axi_mm2s_aclk axi_dma_0/m_axi_s2mm_aclk \
                axi_smc_dma/aclk zynq_ultra_ps_e_0/saxihp0_fpd_aclk $ic/${mi}_ACLK] {
    connect_bd_net $clk [get_bd_pins $p]
}
foreach p [list axi_dma_0/axi_resetn axi_smc_dma/aresetn $ic/${mi}_ARESETN] {
    connect_bd_net $rstn [get_bd_pins $p]
}

# 6. addresses
assign_bd_address -offset 0xA0010000 -range 64K \
    -target_address_space [get_bd_addr_spaces zynq_ultra_ps_e_0/Data] \
    [get_bd_addr_segs axi_dma_0/S_AXI_LITE/Reg] -force
assign_bd_address      ;# DMA masters: all HP0 segments (DDR low/high, ...)
puts "STAGE2 address map:"
foreach seg [get_bd_addr_segs -of_objects [get_bd_addr_spaces]] {
    puts [format "  %-60s offset %-14s range %s" $seg [get_property OFFSET $seg] [get_property RANGE $seg]]
}

validate_bd_design
save_bd_design
puts "STAGE2_DONE"

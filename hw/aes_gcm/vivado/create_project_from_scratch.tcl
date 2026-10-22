# create_project_from_scratch.tcl - FALLBACK ONLY. Builds a brand-new Vivado
# project + block design for the accelerator, instead of updating the existing
# gcm_sim project. Normally you do NOT need this (see docs/BOARD_BRINGUP.md,
# "Do we need to start a new project?"). Use it if the existing project is lost
# or broken.
#
# vivado -mode batch -source create_project_from_scratch.tcl -tclargs <new_project_dir> <ip_repo_dir> <1|2> <out_dir>
#   <ip_repo_dir> : folder with the re-packaged gcm_axi_v1_0 (component.xml), see repackage_ip.tcl
#   stage 1       : PS + interconnect + accelerator;  stage 2 : + AXI DMA (bd_stage2_add_dma.tcl)
#
# Block names match the original project (zynq_ultra_ps_e_0, ps8_0_axi_periph,
# rst_ps8_0_99M, gcm_axi_v1_0_0, block design gcm_bd, wrapper gcm_bd_wrapper),
# so the stage-2 and build scripts work unchanged.
# Differences to the original: only M_AXI_HPM0_FPD is used (the original also
# had HPM1 into the interconnect); PS settings come from the KR260 board preset.
set proj_dir [file normalize [lindex $argv 0]]
set iprepo   [file normalize [lindex $argv 1]]
set stage    [lindex $argv 2]
set OUT_DIR  [file normalize [lindex $argv 3]]
set here     [file dirname [file normalize [info script]]]

create_project -force gcm_fresh $proj_dir -part xck26-sfvc784-2LV-c
set_property board_part xilinx.com:kr260_som:part0:1.0 [current_project]
set_property ip_repo_paths [list $iprepo] [current_project]
update_ip_catalog -rebuild

create_bd_design gcm_bd

# ---- PS: board preset, one 128-bit HPM0 master, PL clock 0 = 100 MHz
set ps [create_bd_cell -type ip -vlnv xilinx.com:ip:zynq_ultra_ps_e zynq_ultra_ps_e_0]
apply_bd_automation -rule xilinx.com:bd_rule:zynq_ultra_ps_e -config {apply_board_preset "1"} $ps
set_property -dict [list \
    CONFIG.PSU__USE__M_AXI_GP0 {1} \
    CONFIG.PSU__MAXIGP0__DATA_WIDTH {128} \
    CONFIG.PSU__USE__M_AXI_GP1 {0} \
    CONFIG.PSU__USE__M_AXI_GP2 {0} \
    CONFIG.PSU__FPGA_PL0_ENABLE {1} \
    CONFIG.PSU__CRL_APB__PL0_REF_CTRL__FREQMHZ {100}] $ps

# ---- reset, interconnect, accelerator (names as in the original project)
set rst [create_bd_cell -type ip -vlnv xilinx.com:ip:proc_sys_reset rst_ps8_0_99M]
set ic  [create_bd_cell -type ip -vlnv xilinx.com:ip:axi_interconnect ps8_0_axi_periph]
set_property -dict [list CONFIG.NUM_SI {1} CONFIG.NUM_MI {1}] $ic
set gcm [create_bd_cell -type ip -vlnv xilinx.com:user:gcm_axi_v1_0:1.0 gcm_axi_v1_0_0]

connect_bd_intf_net [get_bd_intf_pins zynq_ultra_ps_e_0/M_AXI_HPM0_FPD] [get_bd_intf_pins ps8_0_axi_periph/S00_AXI]
connect_bd_intf_net [get_bd_intf_pins ps8_0_axi_periph/M00_AXI] [get_bd_intf_pins gcm_axi_v1_0_0/s00_axi]

set clk [get_bd_pins zynq_ultra_ps_e_0/pl_clk0]
foreach p {zynq_ultra_ps_e_0/maxihpm0_fpd_aclk rst_ps8_0_99M/slowest_sync_clk \
           ps8_0_axi_periph/ACLK ps8_0_axi_periph/S00_ACLK ps8_0_axi_periph/M00_ACLK \
           gcm_axi_v1_0_0/s00_axi_aclk} {
    connect_bd_net $clk [get_bd_pins $p]
}
connect_bd_net [get_bd_pins zynq_ultra_ps_e_0/pl_resetn0] [get_bd_pins rst_ps8_0_99M/ext_reset_in]
set rstn [get_bd_pins rst_ps8_0_99M/peripheral_aresetn]
foreach p {ps8_0_axi_periph/ARESETN ps8_0_axi_periph/S00_ARESETN ps8_0_axi_periph/M00_ARESETN \
           gcm_axi_v1_0_0/s00_axi_aresetn} {
    connect_bd_net $rstn [get_bd_pins $p]
}

assign_bd_address -offset 0xA0000000 -range 4K \
    -target_address_space [get_bd_addr_spaces zynq_ultra_ps_e_0/Data] \
    [get_bd_addr_segs gcm_axi_v1_0_0/s00_axi/reg0] -force
puts "FRESH gcm address: [get_property OFFSET [get_bd_addr_segs zynq_ultra_ps_e_0/Data/SEG_gcm_axi_v1_0_0_reg0]]"
validate_bd_design
save_bd_design

if {$stage == 2} { source [file join $here bd_stage2_add_dma.tcl] }

# ---- HDL wrapper ("the new file"): top-level HDL around the block design
set bdf [get_files gcm_bd.bd]
make_wrapper -files $bdf -top
add_files -norecurse [file join $proj_dir gcm_fresh.gen sources_1 bd gcm_bd hdl gcm_bd_wrapper.v]
set_property top gcm_bd_wrapper [current_fileset]
update_compile_order -fileset sources_1
puts "FRESH top = [get_property top [current_fileset]]"

source [file join $here build_bitstream.tcl]
close_project
puts "FRESH_DONE"

set_param general.maxThreads 1
# mk_axi_dma_ip.tcl - AXI DMA 7.1 as used in the KR260 design: simple mode, 128-bit
# stream + memory map, 64-bit addresses, 26-bit length. Generates the XSim model.
set d [lindex $argv 0]
create_project -force dmaip $d/proj -part xck26-sfvc784-2LV-c
create_ip -name axi_dma -vendor xilinx.com -library ip -module_name axi_dma_0
puts "IPVERSION [get_property IPDEF [get_ips axi_dma_0]]"
set_property -dict [list \
  CONFIG.c_include_sg {0} \
  CONFIG.c_sg_length_width {26} \
  CONFIG.c_addr_width {64} \
  CONFIG.c_m_axi_mm2s_data_width {128} \
  CONFIG.c_m_axis_mm2s_tdata_width {128} \
  CONFIG.c_m_axi_s2mm_data_width {128} \
  CONFIG.c_s_axis_s2mm_tdata_width {128} \
  CONFIG.c_mm2s_burst_size {16} \
  CONFIG.c_s2mm_burst_size {16} \
  CONFIG.c_include_mm2s_dre {0} \
  CONFIG.c_include_s2mm_dre {0}] [get_ips axi_dma_0]
generate_target {simulation instantiation_template} [get_ips axi_dma_0]
export_ip_user_files -of_objects [get_ips axi_dma_0] -no_script -force
export_simulation -of_objects [get_ips axi_dma_0] -simulator xsim -directory $d/export -force
foreach k {c_include_sg c_addr_width c_m_axis_mm2s_tdata_width c_s_axis_s2mm_tdata_width c_sg_length_width} {
  puts "CFG $k = [get_property CONFIG.$k [get_ips axi_dma_0]]"
}
puts "MKIP_DONE"

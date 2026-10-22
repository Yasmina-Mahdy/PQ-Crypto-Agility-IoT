# bd_stage1_upgrade.tcl - stage 1: use the re-packaged gcm_axi_v1_0 IP in gcm_bd,
# nothing else. The new s_axis / m_axis ports stay unconnected (stream mode is
# not used until stage 2; the AXI-Lite path does not need them).
#
# Run with the project (gcm_sim.xpr) open: Tools > Run Tcl Script, or in batch
# via bringup_build.tcl. The project's IP repository must contain the
# re-packaged IP (see repackage_ip.tcl).
update_ip_catalog -rebuild
open_bd_design [get_files gcm_bd.bd]

set gcm_ips [get_ips -filter {IPDEF =~ "xilinx.com:user:gcm_axi_v1_0:*"}]
if {$gcm_ips eq ""} { error "gcm_axi_v1_0 instance not found in the project" }
upgrade_ip $gcm_ips
report_ip_status

set cell [get_bd_cells gcm_axi_v1_0_0]
puts "STAGE1 gcm pins: [lsort [get_bd_intf_pins -of_objects $cell]]"
foreach p {s_axis m_axis} {
    if {[get_bd_intf_pins -quiet $cell/$p] eq ""} { error "upgraded IP has no $p interface: re-package first" }
}
# AXI-Lite address must be unchanged
puts "STAGE1 gcm address: [get_property OFFSET [get_bd_addr_segs -of_objects [get_bd_addr_spaces zynq_ultra_ps_e_0/Data] -filter {NAME =~ *gcm*}]]"

validate_bd_design
save_bd_design
puts "STAGE1_DONE"

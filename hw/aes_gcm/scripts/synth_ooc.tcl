set_param general.maxThreads 1
# synth_ooc.tcl - out-of-context synthesis + timing of the AXI wrapper (gcm_axi_v1_0_S00_AXI,
# i.e. the whole accelerator), KR260 part xck26-sfvc784-2LV-c, 100 MHz clock.
# Usage: vivado -mode batch -source synth_ooc.tcl -tclargs <rtl_dir> <out_dir>
# maxThreads 1: avoids intermittent "couldn't read file" failures of the helper process.
set rtl [lindex $argv 0]
set out [lindex $argv 1]
foreach f {aes_sbox aes_key_mem aes_encipher_block aes_core gcm_ghash gcm_core gcm gcm_axi_v1_0_S00_AXI} {
    read_verilog -sv $rtl/$f.v
}
synth_design -top gcm_axi_v1_0_S00_AXI -part xck26-sfvc784-2LV-c -mode out_of_context -flatten_hierarchy rebuilt
create_clock -name aclk -period 10.000 [get_ports S_AXI_ACLK]
report_timing_summary -max_paths 5 -file $out/timing.rpt
report_utilization -file $out/util.rpt
report_methodology -file $out/methodology.rpt
set wns [get_property SLACK [get_timing_paths -max_paths 1 -setup]]
puts "OOC_RESULT WNS_ns=$wns"

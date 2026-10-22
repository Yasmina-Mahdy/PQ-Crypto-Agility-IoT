# bringup_build.tcl - batch driver: open the project, point it at the IP
# repository, apply stage 1 (and optionally stage 2), build.
#
# vivado -mode batch -source bringup_build.tcl -tclargs <gcm_sim.xpr> <ip_repo_dir> <1|2> <out_dir>
#   <ip_repo_dir> : folder with the re-packaged component.xml (normally GCM_SIMULATION)
#   stage 1       : new IP only;  stage 2 : stage 1 + AXI DMA
set xpr    [file normalize [lindex $argv 0]]
set iprepo [file normalize [lindex $argv 1]]
set stage  [lindex $argv 2]
set OUT_DIR [file normalize [lindex $argv 3]]
set here   [file dirname [file normalize [info script]]]

open_project $xpr
set_property ip_repo_paths [list $iprepo] [current_project]
source [file join $here bd_stage1_upgrade.tcl]
if {$stage == 2} { source [file join $here bd_stage2_add_dma.tcl] }
source [file join $here build_bitstream.tcl]
close_project

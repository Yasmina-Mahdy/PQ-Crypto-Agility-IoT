# build_bitstream.tcl - synthesis, implementation, bitstream (.bit + .bin), XSA,
# timing check for the open gcm_sim project. Run with the project open.
# Optional: set OUT_DIR before sourcing to copy the results there.
set_param general.maxThreads 1     ;# avoids intermittent Vivado helper-process read failures seen on this PC
set bd [get_files gcm_bd.bd]
generate_target all $bd
set_property STEPS.WRITE_BITSTREAM.ARGS.BIN_FILE true [get_runs impl_1]
reset_run synth_1
launch_runs impl_1 -to_step write_bitstream -jobs 4
wait_on_run impl_1
if {[get_property PROGRESS [get_runs impl_1]] ne "100%"} {
    error "implementation failed: [get_property STATUS [get_runs impl_1]]"
}
open_run impl_1
set wns [get_property SLACK [get_timing_paths -max_paths 1 -setup]]
set whs [get_property SLACK [get_timing_paths -max_paths 1 -hold]]
set rdir [get_property DIRECTORY [get_runs impl_1]]
report_timing_summary -file $rdir/timing_summary_final.rpt
report_utilization    -file $rdir/utilization_final.rpt
set xsa [file join [get_property DIRECTORY [current_project]] gcm_bd_wrapper.xsa]
write_hw_platform -fixed -include_bit -force $xsa
puts "BUILD WNS_ns=$wns WHS_ns=$whs (both must be >= 0)"
puts "BUILD bit = $rdir/gcm_bd_wrapper.bit"
puts "BUILD bin = $rdir/gcm_bd_wrapper.bin"
puts "BUILD xsa = $xsa"
if {[info exists OUT_DIR]} {
    file mkdir $OUT_DIR
    foreach f [list $rdir/gcm_bd_wrapper.bit $rdir/gcm_bd_wrapper.bin $xsa \
                    $rdir/timing_summary_final.rpt $rdir/utilization_final.rpt] {
        if {[file exists $f]} { file copy -force $f $OUT_DIR }
    }
    puts "BUILD copied results to $OUT_DIR"
}
if {$wns < 0 || $whs < 0} { puts "BUILD_TIMING_FAILED" } else { puts "BUILD_TIMING_MET" }
puts "BUILD_DONE"

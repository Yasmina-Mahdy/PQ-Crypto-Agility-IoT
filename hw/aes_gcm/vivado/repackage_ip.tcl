# repackage_ip.tcl - re-package the gcm_axi_v1_0 IP after the new RTL has been
# copied into its folder (the IP repository = the folder holding component.xml).
#
# What it does (same as the IP Packager GUI steps in docs/BOARD_BRINGUP.md):
#   1. opens the IP in an edit project
#   2. merges file changes and the new ports from the HDL (s_axis_*, m_axis_*)
#   3. makes sure s_axis (slave) and m_axis (master) are AXI4-Stream interfaces
#   4. associates s00_axi, s_axis, m_axis with the clock s00_axi_aclk
#   5. bumps the core revision, regenerates GUI files, checks, saves
#
# Batch : vivado -mode batch -source repackage_ip.tcl -tclargs <ip_dir> [<scratch_dir>]
# GUI   : set argv [list <ip_dir>]; source repackage_ip.tcl   (Tcl console, no project open)
set ip_dir  [file normalize [lindex $argv 0]]
set scratch [expr {[llength $argv] > 1 ? [file normalize [lindex $argv 1]] : [file join $ip_dir .repackage_tmp]}]
set xml [file join $ip_dir component.xml]
if {![file exists $xml]} { error "no component.xml in $ip_dir" }

file delete -force [file join $scratch gcm_ip_edit]
# ipx::edit_ip_in_project needs an open project: create a throwaway one if none is open
if {[current_project -quiet] eq ""} {
    create_project -force repack_host [file join $scratch repack_host] -part xck26-sfvc784-2LV-c
}
ipx::edit_ip_in_project -upgrade true -name gcm_ip_edit -directory [file join $scratch gcm_ip_edit] $xml
set core [ipx::current_core]

ipx::merge_project_changes files $core
ipx::merge_project_changes hdl_parameters $core
ipx::merge_project_changes ports $core

# AXI4-Stream interfaces (inferred from the port names if the merge did not already)
foreach {bi mode} {s_axis slave m_axis master} {
    if {[ipx::get_bus_interfaces $bi -of_objects $core] eq ""} {
        set ports [list ${bi}_tdata ${bi}_tvalid ${bi}_tready ${bi}_tlast]
        if {$bi eq "m_axis"} { lappend ports m_axis_tkeep }
        ipx::infer_bus_interface $ports xilinx.com:interface:axis_rtl:1.0 $core
    }
    set intf [ipx::get_bus_interfaces $bi -of_objects $core]
    if {$intf eq ""} { error "could not create bus interface $bi" }
    set_property interface_mode $mode $intf
}
ipx::associate_bus_interfaces -busif s_axis -clock s00_axi_aclk $core
ipx::associate_bus_interfaces -busif m_axis -clock s00_axi_aclk $core

set_property core_revision [expr {[get_property core_revision $core] + 1}] $core
ipx::create_xgui_files $core
ipx::update_checksums $core
ipx::check_integrity $core
ipx::save_core $core

puts "REPACKAGE bus interfaces:"
foreach bi [ipx::get_bus_interfaces -of_objects $core] {
    puts "  [get_property name $bi]  [get_property abstraction_type_vlnv $bi]  [get_property interface_mode $bi]"
}
set clk [ipx::get_bus_interfaces s00_axi_aclk -of_objects $core]
puts "REPACKAGE ASSOCIATED_BUSIF = [get_property value [ipx::get_bus_parameters ASSOCIATED_BUSIF -of_objects $clk]]"
puts "REPACKAGE core_revision = [get_property core_revision $core]"
close_project -delete
puts "REPACKAGE_DONE"

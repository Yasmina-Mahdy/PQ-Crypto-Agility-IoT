#!/usr/bin/env bash
# sim.sh - compile once, run tb_hal_axi under XSim with given plusargs.
#   scripts/sim.sh compile                    # xvlog + xelab
#   scripts/sim.sh run "MODE=1 LAT=4" logname # plusargs without '+'
# RTL is analysed with --sv, matching the Vivado project (gcm_axi_v1_0_S00_AXI.v
# uses ciphertext_latch/tag_latch before declaration and is rejected as plain
# Verilog-2001).  The testbench is plain Verilog.
set -e
HERE="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="$HERE/build"
XB="${XILINX_BIN:-C:/Xilinx/Vivado/2022.1/bin}"
RTL="${RTL_DIR:-../rtl}"
mkdir -p "$BUILD"
cd "$BUILD"
x() { cmd //c "$XB/$1.bat" "${@:2}"; }

case "$1" in
  compile)
    x xvlog -nolog --sv $RTL/aes_sbox.v $RTL/aes_key_mem.v $RTL/aes_encipher_block.v \
            $RTL/aes_core.v $RTL/gcm_ghash.v $RTL/gcm_core.v $RTL/gcm.v \
            $RTL/gcm_axi_v1_0_S00_AXI.v > xvlog_rtl.out || { grep ERROR xvlog_rtl.out; exit 1; }
    x xvlog -nolog ../tb/tb_hal_axi.v > xvlog_tb.out || { grep ERROR xvlog_tb.out; exit 1; }
    x xelab -nolog --timescale 1ns/1ps -debug typical -s tb_hal tb_hal_axi > xelab.out || { grep ERROR xelab.out; exit 1; }
    grep -h WARNING xvlog_rtl.out xvlog_tb.out xelab.out | sort | uniq -c | sort -rn | head -20 || true
    echo "compiled"
    ;;
  run)
    : > xsim_args.f
    for a in $2; do echo "-testplusarg ${a#+}" >> xsim_args.f; done
    x xsim tb_hal -nolog -R -f xsim_args.f       | grep -v -E '^RK14|^INFO|^Vivado|^Copyright|^Time resolution|^source |^# |^\$finish|^exit|^ *$' \
      > "${3:-run}.log" || true
    cat "${3:-run}.log"
    ;;
esac

#!/usr/bin/env bash
# sim_dma.sh - system test with the real Xilinx AXI DMA 7.1 IP (XSim).
#   scripts/sim_dma.sh ip        # generate the AXI DMA IP sim model (Vivado batch, once)
#   scripts/sim_dma.sh run [plusargs] [MEM_STALL]
set -e
HERE="$(cd "$(dirname "$0")/.." && pwd)"
B="$HERE/build/dma"
XB="${XILINX_BIN:-C:/Xilinx/Vivado/2022.1/bin}"
mkdir -p "$B"
x() { cmd //c "$XB/$1.bat" "${@:2}"; }

case "$1" in
  ip)
    cd "$B"
    for t in 1 2 3; do   # Vivado sometimes fails to read its own install files here; retry
      x vivado -mode batch -nojournal -log mkip.log -source "$HERE/scripts/mk_axi_dma_ip.tcl" -tclargs "$B" >/dev/null 2>&1 || true
      grep -q MKIP_DONE mkip.log && break
    done
    grep -E "^CFG|MKIP_DONE" mkip.log
    ;;
  run)
    E="$B/export/axi_dma_0/xsim"
    cd "$E"
    python -I "$HERE/scripts/gen_dma_vectors.py" "$HERE/build/vectors_var.txt" "$E" >/dev/null
    if [ ! -f .ip_compiled ]; then
      # Verilog first: lib_fifo (VHDL) instantiates the fifo_generator Verilog model
      x xvlog -nolog --incr --relax -prj vlog.prj > xvlog_ip.out || { grep ERROR xvlog_ip.out; exit 1; }
      x xvhdl -nolog --incr --relax -prj vhdl.prj > xvhdl_ip.out || { grep ERROR xvhdl_ip.out; exit 1; }
      touch .ip_compiled
    fi
    R="${RTL_DIR:-$HERE/rtl}"
    x xvlog -nolog --work xil_defaultlib --sv $R/aes_sbox.v $R/aes_key_mem.v $R/aes_encipher_block.v $R/aes_core.v \
        $R/gcm_ghash.v $R/gcm_core.v $R/gcm.v $R/gcm_axi_v1_0_S00_AXI.v $R/gcm_axi_v1_0.v > xvlog_rtl.out \
        || { grep ERROR xvlog_rtl.out; exit 1; }
    echo "-d MEM_STALL=${3:-25}" > tbdefs.f        # via file: cmd.exe splits arguments at '='
    x xvlog -nolog --work xil_defaultlib -f tbdefs.f "$HERE/tb/axi_mem_model.v" "$HERE/tb/tb_dma.v" > xvlog_tb.out \
        || { grep ERROR xvlog_tb.out; exit 1; }
    x xelab -nolog --relax --timescale 1ns/1ps -debug off -L xpm -L lib_pkg_v1_0_2 -L fifo_generator_v13_2_7 \
        -L lib_fifo_v1_0_16 -L lib_srl_fifo_v1_0_2 -L lib_cdc_v1_0_2 -L axi_datamover_v5_1_28 \
        -L axi_sg_v4_1_15 -L axi_dma_v7_1_27 -L xil_defaultlib -L unisims_ver -L unimacro_ver -L secureip \
        -s tb_dma xil_defaultlib.tb_dma xil_defaultlib.glbl > xelab_dma.out || { grep ERROR xelab_dma.out; exit 1; }
    : > args.f
    for a in $2; do echo "-testplusarg ${a#+}" >> args.f; done
    x xsim tb_dma -nolog -R -f args.f | grep -E "CONFIG|RESULT|FAIL|!!|ERROR|TIMEOUT|^v[0-9]" > "$HERE/build/dma_run.log" || true
    cat "$HERE/build/dma_run.log"
    ;;
esac

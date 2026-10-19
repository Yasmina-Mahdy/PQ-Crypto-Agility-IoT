#!/usr/bin/env bash
# verilator.sh - build + run tb_hal_axi with Verilator (2-state; no X checks).
# Run inside WSL/Linux:  bash scripts/verilator.sh "+MODE=3 +LAT=20 +N=24 +QUIET"
# Needs Verilator >= 5.0 (--timing).  Install: sudo apt install -y verilator
set -e
[ -f "$HOME/vl/env.sh" ] && . "$HOME/vl/env.sh"   # user-local install (no sudo)
HERE="$(cd "$(dirname "$0")/.." && pwd)"
OBJ="${VL_OBJ:-$HOME/vl/obj_gcm}"
mkdir -p "$HERE/build"; cd "$HERE/build"
if [ ! -x "$OBJ/Vtb_hal_axi" ] || [ -n "$(find "$HERE/tb" "$HERE/rtl" -newer "$OBJ/Vtb_hal_axi" -name "*.v")" ]; then
  verilator --binary --timing -j 0 -Wno-fatal -Wno-lint -Wno-style \
    --timescale 1ns/1ps --top-module tb_hal_axi -Mdir "$OBJ" \
    ../rtl/aes_sbox.v ../rtl/aes_key_mem.v ../rtl/aes_encipher_block.v \
    ../rtl/aes_core.v ../rtl/gcm_ghash.v ../rtl/gcm_core.v ../rtl/gcm.v \
    ../rtl/gcm_axi_v1_0_S00_AXI.v ../tb/tb_hal_axi.v > vl_build.out 2>&1 \
    || { tail -30 vl_build.out; exit 1; }
fi
"$OBJ/Vtb_hal_axi" +VEC=vectors_enc.hex ${1:-+MODE=1} | grep -v '^RK14'

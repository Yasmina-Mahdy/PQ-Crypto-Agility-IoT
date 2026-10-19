#!/usr/bin/env bash
# cosim.sh - build + run the real hal/aes_gcm_hw.c against the RTL (Verilator).
# Run in WSL/Linux:  bash scripts/cosim.sh [lat] [seed] [rand]
set -e
[ -f "$HOME/vl/env.sh" ] && . "$HOME/vl/env.sh"   # user-local install (no sudo)
HERE="$(cd "$(dirname "$0")/.." && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
OBJ="${VL_OBJ:-$HOME/vl/obj_cosim}"
mkdir -p "$OBJ" "$HERE/build"
RTL="${RTL_DIR:-$HERE/rtl}"
BIN="$OBJ/Vgcm_axi_v1_0_S00_AXI"
if [ ! -x "$BIN" ] || [ -n "$(find "$RTL" "$HERE/cosim" "$REPO/hal" -newer "$BIN" \( -name '*.v' -o -name '*.c' -o -name '*.h' -o -name '*.cpp' \))" ]; then
  gcc -std=c11 -Wall -Wextra -Werror -O1 -DAES_GCM_HW_SIM -I"$REPO/hal" \
      -c "$REPO/hal/aes_gcm_hw.c" -o "$OBJ/hal_hw_sim.o"
  gcc -std=c11 -Wall -Wextra -Werror -O1 -DAES_GCM_HW_SIM -I"$REPO/hal"       -c "$REPO/hal/aes_gcm_dma.c" -o "$OBJ/hal_dma_sim.o"
  verilator --cc --exe --build -j 0 -Wno-fatal -Wno-lint -Wno-style -O2 \
    --top-module gcm_axi_v1_0_S00_AXI -Mdir "$OBJ" \
    -CFLAGS "-I$REPO/hal -std=c++17" \
    "$RTL"/aes_sbox.v "$RTL"/aes_key_mem.v "$RTL"/aes_encipher_block.v \
    "$RTL"/aes_core.v "$RTL"/gcm_ghash.v "$RTL"/gcm_core.v "$RTL"/gcm.v \
    "$RTL"/gcm_axi_v1_0_S00_AXI.v "$HERE/cosim/cosim_main.cpp" "$OBJ/hal_hw_sim.o" "$OBJ/hal_dma_sim.o" \
    > "$HERE/build/cosim_build.out" 2>&1 || { tail -30 "$HERE/build/cosim_build.out"; exit 1; }
fi
"$BIN" "${VEC:-$HERE/build/vectors_enc.hex}" "${1:-0}" "${2:-1}" "${3:-0}"

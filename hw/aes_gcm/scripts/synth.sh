#!/usr/bin/env bash
# synth.sh - out-of-context synthesis + timing of the accelerator (Vivado batch).
#   scripts/synth.sh [rtl_dir]      -> build/synth/{timing,util,methodology}.rpt
# Prints WNS (ns, 10 ns clock), LUT/FF counts and any latch/multi-driven warnings.
# Retries: Vivado here sometimes fails to read its own install Tcl files.
set -e
HERE="$(cd "$(dirname "$0")/.." && pwd)"
XB="${XILINX_BIN:-C:/Xilinx/Vivado/2022.1/bin}"
OUT="$HERE/build/synth"
RTL="${1:-$HERE/rtl}"
mkdir -p "$OUT"
cd "$OUT"
for t in 1 2 3 4; do
  rm -f util.rpt
  cmd //c "$XB/vivado.bat" -mode batch -nojournal -log synth.log \
      -source "$HERE/scripts/synth_ooc.tcl" -tclargs "$RTL" "$OUT" >/dev/null 2>&1 || true
  if grep -q '^OOC_RESULT' synth.log && [ -f util.rpt ]; then break; fi
  echo "attempt $t failed: $(grep -m1 -E "couldn|ERROR" synth.log)"
done
grep '^OOC_RESULT' synth.log
grep -E '^\| (CLB LUTs|CLB Registers|Block RAM Tile|DSPs)' util.rpt
echo "latch/multi-driven warnings: $(grep -ciE 'inferred latch|multi-driven' synth.log)"

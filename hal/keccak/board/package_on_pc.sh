#!/bin/sh
# Run on the PC (Vivado 2022.1 environment sourced, dtc installed).
# Produces ./out/{keccak.bit.bin,keccak.dtbo,shell.json}
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
BIT=${1:-"$HERE/../../../../Keccak_pipelining/Keccak_pipelining.runs/impl_1/keccakBD_wrapper.bit"}
mkdir -p "$HERE/out" && cd "$HERE/out"
cp "$BIT" keccakBD_wrapper.bit
cp "$HERE/keccak.bif" .
# -process_bitstream bin => keccakBD_wrapper.bit.bin (byte-swapped for the FPGA manager)
bootgen -image keccak.bif -arch zynqmp -process_bitstream bin -w on
mv keccakBD_wrapper.bit.bin keccak.bit.bin; rm -f keccakBD_wrapper.bit
command -v dtc >/dev/null && dtc -@ -I dts -O dtb -o keccak.dtbo "$HERE/keccak.dtso" || echo "dtc not found: the board setup script will compile keccak.dtso instead"
cp "$HERE/keccak.dtso" .
cp "$HERE/shell.json" .
ls -l
echo "copy ./out/* to the board:  scp out/* ubuntu@<kria-ip>:/tmp/keccak/"

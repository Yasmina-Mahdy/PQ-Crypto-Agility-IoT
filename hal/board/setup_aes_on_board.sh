#!/bin/sh
# Run ON the KR260, as root, from the repo root:  sudo sh hal/board/setup_aes_on_board.sh
# Installs the AES-GCM design as the xmutil app "aes" (/lib/firmware/xilinx/aes/{aes.bit.bin,aes.dtbo,shell.json}),
# so it is loaded like Keccak: through an overlay that sets the PL clock to 100 MHz. scripts/fpga_swap.sh aes needs it.
#
# Env: GCM_FIRMWARE  the bootgen-processed AES-GCM bitstream (default /lib/firmware/gcm_stage2_bootgen.bin)
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${GCM_FIRMWARE:-/lib/firmware/gcm_stage2_bootgen.bin}
DST=/lib/firmware/xilinx/aes

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
[ -f "$BIN" ] || { echo "AES-GCM bitstream $BIN not found (set GCM_FIRMWARE)" >&2; exit 1; }
command -v dtc >/dev/null || apt-get install -y device-tree-compiler

mkdir -p "$DST"
cp "$BIN" "$DST/aes.bit.bin"
dtc -@ -I dts -O dtb -o "$DST/aes.dtbo" "$HERE/aes.dtso"
cp "$HERE/shell.json" "$DST/shell.json"
ls -l "$DST"
echo "installed. Load it with:  sudo scripts/fpga_swap.sh aes"

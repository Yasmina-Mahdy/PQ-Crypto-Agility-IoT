#!/bin/sh
# Run ON the KR260 (Ubuntu), as root, with /tmp/keccak/{keccak.bit.bin,keccak.dtbo,shell.json} present.
# 1) builds/loads the u-dma-buf kernel module (once)   2) installs + loads the Keccak app
set -e
SRC=${1:-/tmp/keccak}
if ! lsmod | grep -q u_dma_buf; then
    if [ ! -d /opt/u-dma-buf ]; then
        apt-get update
        apt-get install -y git build-essential device-tree-compiler
        # Kria kernels ship headers under a meta-package name
        apt-get install -y linux-headers-$(uname -r) || apt-get install -y linux-headers-xilinx-zynqmp
        git clone --depth 1 https://github.com/ikwzm/udmabuf /opt/u-dma-buf
    fi
    # PWD must be given explicitly: the module Makefile uses it as M=, and sudo resets it.
    # An empty M= makes the kernel build its whole tree and rewrites the installed headers.
    make -C /opt/u-dma-buf PWD=/opt/u-dma-buf ARCH=arm64 KERNEL_SRC=/lib/modules/$(uname -r)/build
    insmod /opt/u-dma-buf/u-dma-buf.ko   # works before or after the overlay (it binds to the node when it appears)
fi
mkdir -p /lib/firmware/xilinx/keccak
# the PC had no dtc: compile the overlay here if only the source was copied
if [ ! -f "$SRC/keccak.dtbo" ]; then
    apt-get install -y device-tree-compiler
    dtc -@ -I dts -O dtb -o "$SRC/keccak.dtbo" "$SRC/keccak.dtso"
fi
cp "$SRC/keccak.bit.bin" "$SRC/keccak.dtbo" "$SRC/shell.json" /lib/firmware/xilinx/keccak/
xmutil unloadapp 2>/dev/null || true
xmutil loadapp keccak
echo "--- fpga state:"; cat /sys/class/fpga_manager/fpga0/state
echo "--- udmabuf:";    ls -l /dev/udmabuf0 && cat /sys/class/u-dma-buf/udmabuf0/phys_addr /sys/class/u-dma-buf/udmabuf0/size

#!/bin/bash
# usage: run_ramp.sh on|off
ulimit -n 65536
cd /home/xilinx/pq-y12 || exit 2
export PQ_BOARD=pynqz2 HOME=/home/xilinx L2STATS_E4_START=4 L2STATS_E4_FPGA=$1 L2STATS_E4_MEM_MB=50
B=/home/xilinx/pq-deps/armv7
make stats-l2 STATS=e2e WOLFSSL_SRC_CACHE=/home/xilinx/.cache/pq-crypto-agility-iot/wolfssl-src \
    SODIUM_INC=$B/libsodium/include SODIUM_LIB=$B/libsodium/lib SODIUM_MARKER=$B/libsodium/lib/libsodium.a \
    PQ_OPENSSL_PREFIX=$B/openssl PQ_LIBOQS_PREFIX=$B/liboqs L2STATS_ARGS="--only e4 --e4-max 512"
echo "EXIT=$?"

#!/bin/bash
# quick validation of the E1-E8 harness on the board (root)
ulimit -n 65536
cd /home/ubuntu/PQ-Crypto-Agility-IoT
export PQ_BOARD=kr260_combined
B=/home/ubuntu/pq-deps/aarch64
L2STATS_REBUILD=1 make stats-l2 STATS=e2e WOLFSSL_SRC_CACHE=/home/ubuntu/.cache/pq-crypto-agility-iot/wolfssl-src PQ_OPENSSL_PREFIX=$B/openssl PQ_LIBOQS_PREFIX=$B/liboqs \
    L2STATS_ARGS="--quick --only preflight,e2,e1,e3,e5,e7,e4,e8"
echo "EXIT=$?"

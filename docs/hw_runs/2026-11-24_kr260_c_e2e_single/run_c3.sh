#!/usr/bin/env bash
# C3: single device, LOCAL RIG on the board. Tree = origin/staging 284243e + d25067a cherry-picked (t_e2e.py, gateway exit stats, [TIMING],
# device --size) + L2STATS_E_DEVS (local only, not pushed; bundle). HAL / cut-offs / lock fix = staging. Root, repo root.
ulimit -n 65536
cd "$(dirname "$0")/../../.." || exit 2
export PQ_BOARD=kr260_combined L2STATS_E_DEVS=1
B=/home/ubuntu/pq-deps/aarch64
L2STATS_REBUILD=1 make stats-l2 STATS=e2e WOLFSSL_SRC_CACHE=/home/ubuntu/.cache/pq-crypto-agility-iot/wolfssl-src \
    SODIUM_INC=/home/ubuntu/PQ-Crypto-Agility-IoT/extern/libsodium/install/include SODIUM_LIB=/home/ubuntu/PQ-Crypto-Agility-IoT/extern/libsodium/install/lib \
    SODIUM_MARKER=/home/ubuntu/PQ-Crypto-Agility-IoT/extern/libsodium/install/lib/libsodium.a \
    PQ_OPENSSL_PREFIX=$B/openssl PQ_LIBOQS_PREFIX=$B/liboqs L2STATS_ARGS="--only preflight,e1,e3"
echo "EXIT=$?"

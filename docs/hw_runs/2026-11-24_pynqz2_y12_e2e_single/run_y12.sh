ulimit -n 65536
cd /home/xilinx/pq-y12 || exit 2
export PQ_BOARD=pynqz2 L2STATS_E_DEVS=1 HOME=/home/xilinx
B=/home/xilinx/pq-deps/armv7
L2STATS_REBUILD=1 make stats-l2 STATS=e2e WOLFSSL_SRC_CACHE=/home/xilinx/.cache/pq-crypto-agility-iot/wolfssl-src \
    SODIUM_INC=$B/libsodium/include SODIUM_LIB=$B/libsodium/lib SODIUM_MARKER=$B/libsodium/lib/libsodium.a \
    PQ_OPENSSL_PREFIX=$B/openssl PQ_LIBOQS_PREFIX=$B/liboqs L2STATS_ARGS="--only preflight,e1,e3"
echo "EXIT=$?"

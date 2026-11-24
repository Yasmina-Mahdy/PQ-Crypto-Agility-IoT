#!/bin/bash
# full L2 evaluation on the board (root), one test at a time, unaccelerated SW baseline
ulimit -n 65536
cd /home/ubuntu/PQ-Crypto-Agility-IoT
export PQ_BOARD=kr260_combined
B=/home/ubuntu/pq-deps/aarch64
MK="make WOLFSSL_SRC_CACHE=/home/ubuntu/.cache/pq-crypto-agility-iot/wolfssl-src PQ_OPENSSL_PREFIX=$B/openssl PQ_LIBOQS_PREFIX=$B/liboqs"
echo "START $(date -u) commit $(git rev-parse --short HEAD)"
echo "== e2e $(date -u)";      L2STATS_REBUILD=1 $MK stats-l2 STATS=e2e; echo "EXIT e2e=$?"
for t in overhead latency impair attacks scale resources; do
  echo "== $t $(date -u)"; $MK stats-l2 STATS=$t; echo "EXIT $t=$?"
done
echo "== bench $(date -u)";    $MK stats-l2-bench; echo "EXIT bench=$?"
cat /run/pq_fpga_personality
echo "DONE $(date -u)"

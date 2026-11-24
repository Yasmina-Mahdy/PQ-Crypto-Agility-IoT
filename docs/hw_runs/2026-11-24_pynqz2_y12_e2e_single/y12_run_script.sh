#!/bin/bash
# Y12: single-device local rig, E1 (record sizes) + E3 (handshakes), FPGA on/off. Tree = staging fe2aecf + local-only e2e patches (413b452fcdc81d54bac238ece6d7ffef670e9002). Root for the rig.
. ~/lib.sh; O=$HOME/results/y12; rm -rf $O; mkdir -p $O; envinfo > $O/env.txt; echo "tree=413b452fcdc81d54bac238ece6d7ffef670e9002 (staging fe2aecf + 4 local-only e2e patches)" >> $O/env.txt; (pre) 2>&1 | tee $O/precheck.txt
sudo rm -rf ~/pq-y12; mkdir ~/pq-y12; tar xzf ~/y12_413b452fcdc81d54bac238ece6d7ffef670e9002.tgz -C ~/pq-y12; cd ~/pq-y12; echo 413b452fcdc81d54bac238ece6d7ffef670e9002 > .commit
mkdir -p extern/libsodium extern/liboqs; ln -sfn ~/pq-deps/armv7/libsodium extern/libsodium/install
B=$HOME/pq-deps/armv7
cat > $O/run_y12.sh <<'EOS'
ulimit -n 65536
cd /home/xilinx/pq-y12 || exit 2
export PQ_BOARD=pynqz2 L2STATS_E_DEVS=1 HOME=/home/xilinx
B=/home/xilinx/pq-deps/armv7
L2STATS_REBUILD=1 make stats-l2 STATS=e2e WOLFSSL_SRC_CACHE=/home/xilinx/.cache/pq-crypto-agility-iot/wolfssl-src \
    SODIUM_INC=$B/libsodium/include SODIUM_LIB=$B/libsodium/lib SODIUM_MARKER=$B/libsodium/lib/libsodium.a \
    PQ_OPENSSL_PREFIX=$B/openssl PQ_LIBOQS_PREFIX=$B/liboqs L2STATS_ARGS="--only preflight,e1,e3"
echo "EXIT=$?"
EOS
sudo bash $O/run_y12.sh > $O/console.txt 2>&1; rc=$?
d=$(ls -dt ~/pq-y12/build/l2stats/e2e-* 2>/dev/null | head -1); echo "result dir: $d"; [ -n "$d" ] && sudo cp -r $d $O/e2e_results && sudo chown -R xilinx $O
(pre) 2>&1 | tee $O/precheck_after.txt | tail -1
tail -n 5 $O/console.txt | cut -c1-160; exit $rc

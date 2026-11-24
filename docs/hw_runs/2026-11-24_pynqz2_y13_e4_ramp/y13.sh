#!/bin/bash
# Y13: E4 session ramp, local rig on the PYNQ-Z2 (devices share the 2 cores with the gateway). Start 4, double; break: success < 95 %, handshake p99 > 5 s,
# gateway died / resource errors, MemAvailable < 50 MB, swap growth > 64 MB in a step. FPGA on (default), then FPGA off. Tree = ~/pq-y12 (already built by Y12).
. ~/lib.sh; O=$HOME/results/y13; rm -rf $O; mkdir -p $O; envinfo > $O/env.txt; (pre) 2>&1 | tee $O/precheck.txt
cat > $O/run_ramp.sh <<'EOS'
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
EOS
rc=0
for f in on off; do
  echo "== ramp fpga=$f $(date -u +%T)"; sudo bash $O/run_ramp.sh $f > $O/console_fpga_$f.txt 2>&1; r=$?; echo "ramp $f exit=$r"; [ $r -eq 0 ] || rc=1
  d=$(ls -dt /home/xilinx/pq-y12/build/l2stats/e2e-* 2>/dev/null | head -1); [ -n "$d" ] && sudo cp -r $d $O/e4_fpga_$f && sudo chown -R xilinx $O
  free -m | sed -n 2p; swapon --show | tail -1
  (pre) 2>&1 | tee $O/precheck_after_$f.txt | tail -1
  sleep 20
done
exit $rc

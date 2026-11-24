#!/bin/bash
# Follow-up items 1+2: rig runs with the hardware queue ON (preset default) and OFF (PQ_HW_QUEUE=0): E3 handshakes (1 device) and ONE E4 step (64 devices, PQ and classical).
# After every rig run: process / lock-holder snapshots at t=0,2,5,10,20 s and a known-answer test at once, all saved (the post-Y12 failure was not captured).
. ~/lib.sh; O=$HOME/results/f2; rm -rf $O; mkdir -p $O; cd $R; envinfo > $O/env.txt
snap() { echo "== $1 $(date -u +%T)"; ps -eo pid,etime,pcpu,comm,args | grep -E 'gateway|server_srv|device|l2_|hal_hw|keccak_board|l2stats|make' | grep -v grep; echo "-- lock holders (fuser):"; sudo fuser -v /run/aes_gcm_hw.lock /run/keccak_hw.lock 2>&1; echo "-- fpga0=$(cat /sys/class/fpga_manager/fpga0/state) state_file=$(cat /run/pq_fpga_personality)"; }
cat > $O/run_rig.sh <<'EOS'
#!/bin/bash
# usage: run_rig.sh "<L2STATS_ARGS>" [VAR=val ...]   (root; rig tree /home/xilinx/pq-y12 already built by Y12)
ulimit -n 65536; args=$1; shift
cd /home/xilinx/pq-y12 || exit 2
export PQ_BOARD=pynqz2 HOME=/home/xilinx L2STATS_E_DEVS=1 L2STATS_E4_FPGA=on L2STATS_E4_MEM_MB=50 "$@"
B=/home/xilinx/pq-deps/armv7
make stats-l2 STATS=e2e WOLFSSL_SRC_CACHE=/home/xilinx/.cache/pq-crypto-agility-iot/wolfssl-src \
    SODIUM_INC=$B/libsodium/include SODIUM_LIB=$B/libsodium/lib SODIUM_MARKER=$B/libsodium/lib/libsodium.a \
    PQ_OPENSSL_PREFIX=$B/openssl PQ_LIBOQS_PREFIX=$B/liboqs L2STATS_ARGS="$args"
echo "EXIT=$?"
EOS
runrig() { name=$1; shift
  echo "== $name start $(date -u +%T)  env: ${*:2}"; sudo bash $O/run_rig.sh "$@" > $O/$name.console 2>&1; echo "exit=$? end $(date -u +%T)"
  d=$(ls -dt /home/xilinx/pq-y12/build/l2stats/e2e-* | head -1); sudo cp -r $d $O/$name.results; sudo chown -R xilinx $O
  # post-run diagnostics: snapshot + immediate known-answer test (output saved) at t = 0, 2, 5, 10, 20 s
  for t in 0 2 3 5 10; do sleep $t; snap "$name after-rig t+" > $O/$name.post_$(date -u +%T).snap; done
  ( cd $R; echo "# KAT immediately after $name, $(date -u +%T)" > $O/$name.kat_immediate.log; hw env PQ_HW_QUEUE=0 timeout 150 $B/hal_hw_test 20 1 >> $O/$name.kat_immediate.log 2>&1; echo "exit=$?" >> $O/$name.kat_immediate.log )
}
# E3, queue OFF then ON (same binaries, same day)
runrig e3_queue_off "--only preflight,e3" PQ_HW_QUEUE=0
runrig e3_queue_on  "--only preflight,e3"
# one E4 step, 64 devices (PQ ramp first, then classical, inside one run), queue OFF then ON
runrig e4_n64_queue_off "--only e4 --e4-max 64" L2STATS_E4_START=64 PQ_HW_QUEUE=0
runrig e4_n64_queue_on  "--only e4 --e4-max 64" L2STATS_E4_START=64
echo "F2_DONE"

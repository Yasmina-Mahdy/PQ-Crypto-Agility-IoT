#!/bin/bash
# Y4 correctness. Every hardware run: sudo env PQ_BOARD=pynqz2 ...  One process at a time. Any mismatch/bus error => FAILED (hard stop).
. ~/lib.sh; O=$HOME/results/y4; rm -rf $O; mkdir -p $O; cd $R; rc=0
{ envinfo; } > $O/env.txt
pre 2>&1 | tee $O/precheck.txt
P=$HOME/pq-deps/armv7
gcc -O2 -Wall -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -Ihal $HOME/y4/dma_copy_test.c hal/aes_gcm_hw.c hal/aes_gcm_dma.c -lcrypto -lpthread -o $B/dma_copy_test 2>&1 | grep error
run() { n=$1; shift; echo "# cmd: sudo env PQ_BOARD=pynqz2 $*" > $O/$n.log; hw "$@" >> $O/$n.log 2>&1; r=$?; echo "exit=$r" >> $O/$n.log; echo "$n exit=$r"; [ $r -eq 0 ] || rc=1; }
run hal_hw_test_200_1      PQ_HW_QUEUE=0 timeout 900 $B/hal_hw_test 200 1
run keccak_board_forced    KECCAK_MIN_HW_BYTES=0 PQ_HW_QUEUE=0 timeout 900 $B/keccak_board_test -v
run hw_concurrent_10s      timeout 300 $B/hw_concurrent_test --seconds 10 --seed 1
SZ=257,512,1000,2048,3000,8192,16384,32768,50000
SZX=$SZ,258,259,300,511,513,1023,1025,1501,2047,2049,4095,4097,5000,8191,8193,10000,16385,20000,32769,65535,65536
run sweep_fast_listed      PQ_HW_QUEUE=0 AES_GCM_DMA_COPY=fast DMA_COPY_SIZES=$SZ timeout 1500 $B/dma_copy_test 100
run sweep_fast_extended    PQ_HW_QUEUE=0 DMA_COPY_SIZES=$SZX timeout 1800 $B/dma_copy_test 60
grep -H -E "RESULT|pass, 0 fail|ALL REQUESTED|mismatch|FAIL|FAULT|overlap" $O/*.log | cut -c1-200 > $O/summary.txt
echo "Y4_RC=$rc"; exit $rc

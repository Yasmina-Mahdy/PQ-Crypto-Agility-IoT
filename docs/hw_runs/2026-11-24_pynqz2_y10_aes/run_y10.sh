#!/bin/bash
# Y10 on the PYNQ-Z2. One process at a time; every hardware run: sudo env PQ_BOARD=pynqz2 ... taskset -c 1
. ~/lib.sh; O=$HOME/results/y10; rm -rf $O; mkdir -p $O; cd $R; envinfo > $O/env.txt; (pre) 2>&1 | tee $O/precheck.txt
P=$HOME/pq-deps/armv7
gcc -O2 -Wall -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -DHAL_SW_AES_OPENSSL -DPQ_BASELINE_STRICT=1 -Ihal -I$P/openssl/include -I$P/libsodium/include $HOME/y10/aes_y10.c hal/hal.c hal/aes_gcm_sw.c hal/aes_gcm_sw_openssl.c hal/aes_gcm_hw.c hal/aes_gcm_dma.c hal/fpga_personality.c $P/libsodium/lib/libsodium.a $P/openssl/lib/libcrypto.a -ldl -lpthread -lm -o $B/aes_y10 2>&1 | grep -E "error" ; rc=0
run() { n=$1; p=$2; shift 2; echo "# cmd: sudo env PQ_BOARD=pynqz2 PQ_HW_QUEUE=0 $* taskset -c 1 aes_y10 $p 3" > $O/$n.csv; hw env PQ_HW_QUEUE=0 "$@" taskset -c 1 $B/aes_y10 $p 3 >> $O/$n.csv 2> $O/$n.err; r=$?; echo "$n exit=$r"; [ $r -eq 0 ] || rc=1; }
run sw_openssl     sw
run dma_fast_copy  dma
run dma_word_copy  dma AES_GCM_DMA_COPY=word
run axi_lite       axi
run dma_cached     dma AES_GCM_DMA_CACHED=1
(pre) 2>&1 | tee $O/precheck_after.txt | tail -1
echo "Y10_RC=$rc"; exit $rc

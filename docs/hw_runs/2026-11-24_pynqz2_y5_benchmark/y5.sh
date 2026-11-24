#!/bin/bash
# Y5 full benchmark. tools/pq_benchmark.py --board pynqz2 (sets PQ_BOARD for every child itself; sudo env keeps HOME and the dependency dirs).
. ~/lib.sh; O=$HOME/results/y5; rm -rf $O; mkdir -p $O; cd $R; envinfo > $O/env.txt; pre 2>&1 | tee $O/precheck.txt
P=$HOME/pq-deps/armv7
E="HOME=$HOME PQ_DEPS=$P OPENSSL_BASELINE_DIR=$P/openssl OQS_BASELINE_DIR=$P/liboqs"
C="--board pynqz2 --overlay-log $HOME/results/y1/overlay.log --bitstream $BIT/pq_combined_z2.bit --sessions 1,2"
echo "# cmd: sudo env $E KECCAK_MIN_HW_BYTES=0 python3 tools/pq_benchmark.py $C --out $O/main" > $O/cmd_main.txt
date -u +%T > $O/t_main_start; sudo env $E KECCAK_MIN_HW_BYTES=0 python3 tools/pq_benchmark.py $C --out $O/main > $O/main.stdout 2>&1; r1=$?; date -u +%T > $O/t_main_end; echo "main exit=$r1"
pre 2>&1 | tee $O/precheck_between.txt
echo "# cmd: sudo env $E KECCAK_MIN_HW_BYTES=0 AES_GCM_DMA_COPY=word python3 tools/pq_benchmark.py $C --only aes_grid --out $O/extra_copy_word  (LABELLED EXTRA: AES rows with the old word-wise copy)" > $O/cmd_extra.txt
date -u +%T > $O/t_extra_start; sudo env $E KECCAK_MIN_HW_BYTES=0 AES_GCM_DMA_COPY=word python3 tools/pq_benchmark.py $C --only aes_grid --out $O/extra_copy_word > $O/extra.stdout 2>&1; r2=$?; date -u +%T > $O/t_extra_end; echo "extra exit=$r2"
sudo chown -R $USER $O 2>/dev/null; [ $r1 -eq 0 ] && [ $r2 -eq 0 ]

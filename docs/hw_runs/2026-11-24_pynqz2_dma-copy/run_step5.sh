#!/bin/bash
# Step 5 on the PYNQ-Z2 (combined bitstream loaded). One process at a time; every run: sudo env PQ_BOARD=pynqz2 ... timeout
cd ~/dmacopy2; O=~/results/dmacopy_s5; mkdir -p $O
run() { name=$1; shift; echo "# cmd: sudo env PQ_BOARD=pynqz2 $*" > $O/$name.log; sudo env PQ_BOARD=pynqz2 "$@" >> $O/$name.log 2>&1; echo "exit=$?" >> $O/$name.log; echo "$name: $(tail -1 $O/$name.log)"; }
run hal_hw_test_20_1_default   timeout 300 ./hal_hw_test_stock 20 1
run hal_hw_test_20_1_word      AES_GCM_DMA_COPY=word timeout 300 ./hal_hw_test_stock 20 1
run hal_hw_test_20_1_cached    AES_GCM_DMA_CACHED=1 timeout 300 ./hal_hw_test_stock 20 1
run keccak_forced              KECCAK_MIN_HW_BYTES=0 PQ_HW_QUEUE=0 timeout 600 ./keccak_board_test -v
run dma_copy_test_final_200    PQ_HW_QUEUE=0 timeout 900 ./dma_copy_test 200
for rep in 1 2 3; do
  run bench_word_rep$rep   PQ_HW_QUEUE=0 AES_GCM_DMA_COPY=word timeout 300 ./hal_hw_bench 20 1
  run bench_fast_rep$rep   PQ_HW_QUEUE=0 AES_GCM_DMA_COPY=fast timeout 300 ./hal_hw_bench 20 1
  run bench_cached_rep$rep PQ_HW_QUEUE=0 AES_GCM_DMA_CACHED=1 timeout 300 ./hal_hw_bench 20 1
done
echo STEP5_DONE

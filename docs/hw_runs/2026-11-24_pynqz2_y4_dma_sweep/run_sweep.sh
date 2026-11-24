#!/bin/bash
# Y4 extra: AES DMA known-answer sweep at the sizes the earlier tests skipped (257..65536), fast copy (pynqz2 default) and word-wise control.
# Every run: sudo env PQ_BOARD=pynqz2 ... timeout; one process at a time. Needs the combined bitstream loaded (state file `combined`).
cd ~/y4sweep; O=~/results/y4_sweep; mkdir -p $O
SIZES=257,258,259,263,271,300,383,384,385,500,511,512,513,768,1000,1023,1024,1025,1499,1501,2047,2048,2049,3000,4095,4097,5000,8191,8192,8193,10000,16384,16385,20000,32768,32769,50000,65535,65536
run() { name=$1; shift; echo "# cmd: sudo env PQ_BOARD=pynqz2 $*" > $O/$name.log; sudo env PQ_BOARD=pynqz2 "$@" >> $O/$name.log 2>&1; echo "exit=$?" >> $O/$name.log; echo "$name: $(grep -E '^RESULT' $O/$name.log) $(tail -1 $O/$name.log)"; }
run sweep_fast_default PQ_HW_QUEUE=0 DMA_COPY_SIZES=$SIZES timeout 1800 ./dma_copy_test 100
run sweep_fast_forced  PQ_HW_QUEUE=0 AES_GCM_DMA_COPY=fast DMA_COPY_SIZES=$SIZES timeout 1800 ./dma_copy_test 60
run sweep_word_control PQ_HW_QUEUE=0 AES_GCM_DMA_COPY=word DMA_COPY_SIZES=$SIZES timeout 1800 ./dma_copy_test 60
run original_sizes_fast PQ_HW_QUEUE=0 timeout 900 ./dma_copy_test 50
echo SWEEP_DONE

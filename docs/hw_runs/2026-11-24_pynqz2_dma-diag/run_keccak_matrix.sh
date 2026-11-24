#!/bin/bash
# step 4 + 64 KiB-only profile; one process at a time; every run: sudo env PQ_BOARD=pynqz2 ... timeout 300
O=~/results/dmadiag_k; mkdir -p $O; cd ~/dmadiag
for rep in 1 2; do
 for cm in 0 1; do for mode in never idle busy; do
  log=$O/${mode}_cached${cm}_r$rep.log
  echo "# cmd: sudo env PQ_BOARD=pynqz2 KECCAK_MIN_HW_BYTES=0 PQ_HW_QUEUE=0 AES_GCM_DMA_CACHED=$cm timeout 300 ./dma_keccak_diag $mode" > $log
  sudo env PQ_BOARD=pynqz2 KECCAK_MIN_HW_BYTES=0 PQ_HW_QUEUE=0 AES_GCM_DMA_CACHED=$cm timeout 300 ./dma_keccak_diag $mode >> $log 2>&1; echo "exit=$?" >> $log
  echo "$mode cached=$cm r$rep: $(tail -1 $log)"
 done; done
done
for cm in 0 1; do
  log=$O/profile64k_cached$cm.log
  echo "# cmd: sudo env PQ_BOARD=pynqz2 PQ_HW_QUEUE=0 PQ_DMA_PROFILE=1 AES_GCM_DMA_CACHED=$cm timeout 300 ./dma_keccak_diag never 65536 200 1" > $log
  sudo env PQ_BOARD=pynqz2 PQ_HW_QUEUE=0 PQ_DMA_PROFILE=1 AES_GCM_DMA_CACHED=$cm timeout 300 ./dma_keccak_diag never 65536 200 1 >> $log 2>&1; echo "exit=$?" >> $log
done
echo K_DONE

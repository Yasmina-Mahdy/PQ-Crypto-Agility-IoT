#!/bin/bash
# DMA diagnosis matrix, PYNQ-Z2, combined bitstream already loaded. One process at a time, every run: sudo env PQ_BOARD=pynqz2 ... timeout 300
# configs: <name>|<tree>|<extra env>
cd ~/dmadiag; O=~/results/dmadiag; mkdir -p $O
CONFIGS=(
 "old_cc75a49|t_cc75a49|"
 "old_5a2bfff_parent|t_5a2bfff_parent|"
 "new_5a2bfff|t_5a2bfff|"
 "head_uncached_default|t_head|"
 "head_cached|t_head|AES_GCM_DMA_CACHED=1"
 "head_uncached_profile|t_head|PQ_DMA_PROFILE=1"
 "head_cached_profile|t_head|AES_GCM_DMA_CACHED=1 PQ_DMA_PROFILE=1"
)
for rep in 1 2 3; do
  for c in "${CONFIGS[@]}"; do
    IFS='|' read -r name tree extra <<< "$c"
    log=$O/${name}_rep$rep.log
    echo "# cmd: cd ~/dmadiag/$tree; sudo env PQ_BOARD=pynqz2 $extra timeout 300 ./hal_hw_bench 20 1" > $log
    (cd $tree && sudo env PQ_BOARD=pynqz2 $extra timeout 300 ./hal_hw_bench 20 1) >> $log 2>&1
    echo "exit=$?" >> $log
    echo "$name rep$rep exit=$(tail -1 $log)"
  done
done
echo MATRIX_DONE

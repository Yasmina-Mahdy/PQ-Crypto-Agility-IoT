#!/bin/bash
# step 0: deploy a git archive of the staging commit to ~/pq (old tree kept as ~/pq.prev) and rebuild against the armv7 baseline libraries
set -e
T=$1; cd ~
rm -rf ~/pq.prev; [ -e ~/pq ] && mv ~/pq ~/pq.prev
mkdir ~/pq; tar xzf $T -C ~/pq; cd ~/pq
for f in $(find . -type f -size +8k); do head -c4 $f | grep -q ELF && file $f | grep -q x86-64 && rm -v $f; done || true
mkdir -p extern/libsodium extern/liboqs; ln -sfn ~/pq-deps/armv7/libsodium extern/libsodium/install
. ~/results/y3/mkvars.sh
date; make -j2 pki-demo $MKV; make -j2 gateway server device_pc server_store $MKV
bash ~/results/y3/hal_build.sh
P=$HOME/pq-deps/armv7; SOD=$P/libsodium
gcc -O2 -Wall -D_FILE_OFFSET_BITS=64 -DHAL_SW_AES_OPENSSL -DPQ_BASELINE_STRICT=1 -Ihal -I$P/openssl/include -I$SOD/include tools/hw_concurrent_test.c hal/hal.c hal/aes_gcm_sw.c hal/aes_gcm_sw_openssl.c hal/aes_gcm_hw.c hal/aes_gcm_dma.c hal/fpga_personality.c hal_keccak/hal_keccak.c hal_keccak/keccak_hw.c hal_keccak/keccak_sw.c $SOD/lib/libsodium.a $P/openssl/lib/libcrypto.a -ldl -lpthread -o build_y3/hw_concurrent_test
ls -la gateway server build_y3
date

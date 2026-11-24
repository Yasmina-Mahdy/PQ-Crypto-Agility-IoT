#!/bin/bash
# Y3: HAL tests + Keccak tests built against the static baseline OpenSSL (no -lcrypto from the system), run on the PYNQ-Z2
set -e
cd ~/pq; P=$HOME/pq-deps/armv7; mkdir -p build_y3
OSSL="-I$P/openssl/include $P/openssl/lib/libcrypto.a -ldl -lpthread"
C="gcc -O2 -Wall -D_FILE_OFFSET_BITS=64 -DPQ_BASELINE_STRICT=1 -DHAL_SW_AES_OPENSSL -DHAVE_SODIUM -Ihal -Ihal_keccak -I$P/libsodium/include"
HALSW="hal/hal.c hal/aes_gcm_sw.c hal/aes_gcm_sw_openssl.c hal/aes_gcm_hw.c hal/aes_gcm_dma.c hal/fpga_personality.c"
$C hal/hal_hw_test.c hal/aes_gcm_hw.c hal/aes_gcm_dma.c hal/aes_gcm_sw_openssl.c $P/libsodium/lib/libsodium.a $OSSL -o build_y3/hal_hw_test
$C tools/pynq_smoke.c $HALSW $P/libsodium/lib/libsodium.a $OSSL -o build_y3/pynq_smoke
$C -std=gnu11 hal_keccak/keccak_board_test.c hal_keccak/keccak_sw.c hal_keccak/keccak_hw.c hal_keccak/hal_keccak.c $OSSL -o build_y3/keccak_board_test
$C -std=gnu11 tools/percall_bench.c $HALSW hal_keccak/keccak_sw.c hal_keccak/keccak_hw.c hal_keccak/hal_keccak.c $P/libsodium/lib/libsodium.a $OSSL -lm -o build_y3/percall_bench
ls -la build_y3

#!/usr/bin/env bash
# Build the board test tools for the 2026-11-24 lifetime-lock check (build lines from each tool header comment).
# Run from the repo root as the normal user. SOD = libsodium install prefix.
set -eu
SOD=${SOD:-$HOME/PQ-Crypto-Agility-IoT/extern/libsodium/install}
O=build/ll1124; mkdir -p $O
(cd hal && gcc -O2 -Wall -o ../$O/hal_hw_test hal_hw_test.c aes_gcm_hw.c aes_gcm_dma.c -lcrypto -lpthread -DHAVE_SODIUM -I$SOD/include $SOD/lib/libsodium.a)
make -C hal_keccak keccak_board_test >/dev/null && cp hal_keccak/keccak_board_test $O/
gcc -O2 -Wall -D_FILE_OFFSET_BITS=64 -DHAL_SW_AES_OPENSSL -Ihal -I$SOD/include tools/hw_concurrent_test.c hal/hal.c \
    hal/aes_gcm_sw.c hal/aes_gcm_sw_openssl.c hal/aes_gcm_hw.c hal/aes_gcm_dma.c \
    hal_keccak/hal_keccak.c hal_keccak/keccak_hw.c hal_keccak/keccak_sw.c \
    $SOD/lib/libsodium.a -lcrypto -lpthread -o $O/hw_concurrent_test
ls -la $O
# second build (used for the reported runs): the same test linked with the static baseline OpenSSL, so it prints verified=yes
B=$HOME/pq-deps/aarch64/openssl
gcc -O2 -Wall -D_FILE_OFFSET_BITS=64 -DHAL_SW_AES_OPENSSL -DPQ_BASELINE_STRICT=1 -I$B/include -Ihal -I$SOD/include tools/hw_concurrent_test.c hal/hal.c \
    hal/aes_gcm_sw.c hal/aes_gcm_sw_openssl.c hal/aes_gcm_hw.c hal/aes_gcm_dma.c hal_keccak/hal_keccak.c hal_keccak/keccak_hw.c hal_keccak/keccak_sw.c \
    $SOD/lib/libsodium.a $B/lib/libcrypto.a -ldl -lpthread -o $O/hw_concurrent_test_bl

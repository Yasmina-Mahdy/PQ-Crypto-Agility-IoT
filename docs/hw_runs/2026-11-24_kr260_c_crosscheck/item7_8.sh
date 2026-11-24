#!/usr/bin/env bash
# Items 7 and 8, root, repo root, PQ_BOARD=kr260_combined, combined bitstream.
# 7: tests/hw_crypto_api_crosscheck (real crypto_api, BACKEND_HW vs BACKEND_SW, four combinations, negatives, per-path proof) in single-owner
#    mode (PQ_SINGLE_OWNER=1 = the kr260_combined default; it enables the INIT->STREAM busy-poll skip, docs/PERCALL_OVERHEAD.md (c)).
#    PQ_HW_QUEUE=0 so every size goes to the hardware (with the 64 B cut-off the HAL would send small calls to software, which the test
#    counts as B6). Seeds 1-3 once each, then seed 4 repeated for 30 s. Any failure = stop condition.
# 8: poll-mode sweep, single session: pq_benchmark.py aes_grid at 1/4/64 KiB, every poll-window strategy (--poll-mode all), PQ_DMA_PROFILE=1.
set -u
R7=docs/hw_runs/2026-11-24_kr260_c_crosscheck; R8=docs/hw_runs/2026-11-24_kr260_c_pollmode; mkdir -p $R7 $R8
SOD=$HOME/PQ-Crypto-Agility-IoT/extern/libsodium/install; [ -d "$SOD" ] || SOD=/home/ubuntu/PQ-Crypto-Agility-IoT/extern/libsodium/install
OQS=/home/ubuntu/pq-deps/aarch64/liboqs; OSSL=/home/ubuntu/pq-deps/aarch64/openssl
B="gcc -O2 -Wall -DHAL_SW_AES_OPENSSL -DPQ_BASELINE_STRICT=1 -I$OSSL/include -o build/hw_crypto_api_crosscheck tests/hw_crypto_api_crosscheck.c Crypto/src/crypto_api.c \
 hal/hal.c hal/aes_gcm_sw.c hal/aes_gcm_sw_openssl.c hal/aes_gcm_hw.c hal/aes_gcm_dma.c -ICrypto/include -I. -Ihal -I$SOD/include -I$OQS/include \
 $SOD/lib/libsodium.a $OQS/lib/liboqs.a $OSSL/lib/libcrypto.a -ldl -lpthread -lm"
echo "$B" > $R7/BUILD.txt
$B > $R7/build.log 2>&1; echo "crosscheck build rc=$?"
{ date -u; git rev-parse --short HEAD; cat /run/pq_fpga_personality; cat /sys/kernel/debug/clk/pl0_ref/clk_rate /sys/kernel/debug/clk/pl1_ref/clk_rate; } > $R7/env.txt
rc_all=0
for s in 1 2 3; do
  env PQ_BOARD=kr260_combined PQ_SINGLE_OWNER=1 PQ_HW_QUEUE=0 build/hw_crypto_api_crosscheck $s > $R7/seed$s.txt 2>&1; rc=$?
  echo "crosscheck seed $s rc=$rc"; [ $rc -eq 0 ] || rc_all=1
done
env PQ_BOARD=kr260_combined PQ_SINGLE_OWNER=1 PQ_HW_QUEUE=0 build/hw_crypto_api_crosscheck 4 30 > $R7/seed4_30s.txt 2>&1; rc=$?
echo "crosscheck seed 4 for 30 s rc=$rc"; [ $rc -eq 0 ] || rc_all=1
if [ $rc_all -ne 0 ]; then echo "STOP: crosscheck failure (see $R7)"; exit 3; fi
env PQ_DMA_PROFILE=1 SODIUM_DIR=$SOD OQS_DIR=/home/ubuntu/PQ-Crypto-Agility-IoT/extern/liboqs/build python3 tools/pq_benchmark.py --board kr260_combined \
    --no-build --only aes_grid --sizes 1024,4096,65536 --sessions 1 --repeats 5 --seconds 0.3 --poll-mode all \
    --out $R8/run --bitstream /lib/firmware/xilinx/combined/combined.bit.bin --fclk0-mhz 99.999999 --fclk1-mhz 249.999998 > $R8/console.txt 2>&1
echo "poll-mode sweep rc=$?"
echo DONE

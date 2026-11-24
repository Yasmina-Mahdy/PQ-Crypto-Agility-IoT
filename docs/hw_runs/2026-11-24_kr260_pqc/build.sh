#!/usr/bin/env bash
# Build perf_pq (this folder) twice: against the BASELINE liboqs (~/pq-deps/aarch64/liboqs: NEON on, ARM AES/SHA2/SHA3 off, no OpenSSL)
# and, as a secondary row, against the repo default liboqs (extern/liboqs/build; it uses OpenSSL SHA-2, so -lcrypto = the system OpenSSL). Same HAL sources as the gateway build. -g for perf symbols.
set -eu
R=docs/hw_runs/2026-11-24_kr260_pqc; O=build/pqc1124; mkdir -p $O
SRC="$R/perf_pq.c hal_keccak/oqs_sha3_hw.c hal_keccak/hal_keccak.c hal_keccak/keccak_hw.c hal_keccak/keccak_sw.c"
for v in baseline:$HOME/pq-deps/aarch64/liboqs accel:$HOME/PQ-Crypto-Agility-IoT/extern/liboqs/build; do
  n=${v%%:*}; q=${v#*:}
  [ -f $q/lib/liboqs.a ] || { echo "skip $n: $q/lib/liboqs.a missing"; continue; }
  gcc -O2 -g -fno-omit-frame-pointer -Wall -D_FILE_OFFSET_BITS=64 -Ihal -Ihal_keccak -I$q/include $SRC $q/lib/liboqs.a $( [ $n = accel ] && echo -lcrypto ) -lpthread -lm -o $O/perf_pq_$n
  echo "built $O/perf_pq_$n"
done

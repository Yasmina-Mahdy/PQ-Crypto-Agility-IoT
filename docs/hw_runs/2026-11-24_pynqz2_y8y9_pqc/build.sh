#!/usr/bin/env bash
# Build perf_pq against the armv7 BASELINE liboqs (~/pq-deps/armv7/liboqs: 0.15.0, no NEON, ARM AES/SHA off, no OpenSSL), same HAL sources as the gateway.
# perf_pq_baseline = plain; perf_pq_timed = same + ktime.c with --wrap of the HAL Keccak entry points (latency is perturbed, used only for the Keccak share).
# Run from the repo root (~/pq on the board) with this folder copied to $R.
set -eu
R=${R:-$HOME/y8y9}; O=$HOME/pq/build_y3; q=$HOME/pq-deps/armv7/liboqs
SRC="$R/perf_pq.c hal_keccak/oqs_sha3_hw.c hal_keccak/hal_keccak.c hal_keccak/keccak_hw.c hal_keccak/keccak_sw.c"
gcc -O2 -g -Wall -D_FILE_OFFSET_BITS=64 -Ihal -Ihal_keccak -I$q/include $SRC $q/lib/liboqs.a -lpthread -lm -o $O/perf_pq_baseline
gcc -O2 -g -Wall -D_FILE_OFFSET_BITS=64 -DKTIME -Ihal -Ihal_keccak -I$q/include $SRC $R/ktime.c $q/lib/liboqs.a \
    -Wl,--wrap=hal_keccak_hash,--wrap=hal_keccak_absorb,--wrap=hal_keccak_finalize,--wrap=hal_keccak_squeeze -lpthread -lm -o $O/perf_pq_timed
ls -la $O/perf_pq_baseline $O/perf_pq_timed

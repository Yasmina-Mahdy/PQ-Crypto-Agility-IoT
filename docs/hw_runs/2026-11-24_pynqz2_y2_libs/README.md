# PYNQ-Z2 Y2: baseline libraries built ON THE BOARD (Cortex-A9, gcc 11.2), 2026-11-24

Prefixes (one folder per library, next to the untouched libsodium and wolfssl): ~/pq-deps/armv7/{openssl,liboqs}.
The Nov-19 liboqs was moved to ~/pq-deps/armv7/liboqs.old-20261119 (kept, not used).
- OpenSSL 3.5.5, static (`no-shared no-tests no-docs`), tools/build_openssl.sh, JOBS=2, build time 27 min (15:52:22 -> 16:19:20).
- liboqs 0.15.0, static, OQS_USE_OPENSSL=OFF, OQS_DIST_BUILD=OFF, ARM AES/SHA2/SHA3 OFF, JOBS=1, build time 54 min (15:52:45 -> 16:46:49),
  run in parallel with OpenSSL for the first 27 min.

## Differences from the plan (both are build-script bugs on armv7, found by the first attempt; logs `build_attempt1_*.log`)
1. OpenSSL: `-mfloat-abi=hard: selected architecture lacks an FPU` (the linux-armv4 target passes -march=armv7-a). Fixed by exporting
   CFLAGS=-mfpu=vfpv3-d16 (Ubuntu armhf default FPU); OpenSSL's NEON assembly is picked at run time, not by this flag.
2. liboqs: OQS_USE_ARM_NEON_INSTRUCTIONS=ON pulled in aarch64 assembly and failed. liboqs has no 32-bit NEON code, so the option is not
   passed on armv7 (the oqsconfig.h shows no NEON, as expected); AES/SHA2/SHA3 stay OFF. The KR260 (aarch64) build keeps NEON ON.
Script fixes: branch fix/armv7-baseline-builds (commit 5e61541, PR into staging). The board used attempt 3 (OpenSSL, CFLAGS from env) and
`build_liboqs_fixed.sh` (= that commit's tools/build_liboqs.sh). Attempts killed or failed: attempt1 (both), attempt2 (killed by my own pkill).
Not cross-built; nothing was cross-compiled on the PC.

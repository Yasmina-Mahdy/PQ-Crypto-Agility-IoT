#!/usr/bin/env bash
# Build the Crypto API conformance tests: tests/conformance/conformance.c linked twice,
#   conf_sodium  against Crypto/src/{crypto_api,kem,kdf,utils}.c + the HAL + libsodium + liboqs
#   conf_wolf    against Crypto/src/crypto_api_wolf.c + the trust backend + wolfSSL
#
# Usage:   tools/build_conformance.sh            (on this PC: uses the repo's extern/ builds)
# Env:     DEPS=<dir>      dependency prefixes <dir>/libsodium, <dir>/liboqs, <dir>/wolfssl, each with include/ and lib/.
#                          Default (unset): extern/libsodium/install, extern/liboqs/build, extern/wolfssl/install.
#          OUT=<dir>       where the binaries go (default build/conformance)
#          HAL_OPENSSL=0|1 link the HAL's OpenSSL AES-GCM (default 1: OpenSSL IS the software AES-GCM of the unaccelerated
#                          baseline, with the CPU AES/PMULL/SHA instructions masked and verified at start, hal/sw_baseline.c;
#                          0 = the old libsodium AES-GCM). Needs libcrypto (-lcrypto).
#          PQ_OPENSSL_PREFIX=<dir>  the static OpenSSL of tools/build_openssl.sh (default: <DEPS>/openssl if it exists, else the
#                          system libcrypto); with it the capability word is read and verified (-DPQ_BASELINE_STRICT).
#          CC              compiler (default cc)
#
# Next PYNQ board session (native build ON the board, deps from tools/build_deps_armv7.sh; no sudo, no PYNQ, no FPGA):
#     cd ~/pq && git archive HEAD ... (or the usual copy)        # the repo checkout on the board
#     DEPS=$HOME/pq-deps/armv7 tools/build_conformance.sh
#     DEPS=$HOME/pq-deps/armv7 tools/run_conformance.sh --emit /tmp/pynq_conf.txt   # then copy the file to the PC:
#     tools/run_conformance.sh --check-file pynq_conf_sodium.txt                    # on the PC (see run_conformance.sh)
# The software tests never touch /dev/mem or the FPGA (HAL BACKEND_SW only); they need no PQ_BOARD.
#
# Portable on purpose: plain C11/POSIX, no -m64 / -march=native, no sanitizers, vectors compiled in, no Python at test time.
# If wolfSSL is not found the wolf half is reported as "SKIPPED: wolfSSL not found" (exit status stays 0); on this PC it exists.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CC="${CC:-cc}"
OUT="${OUT:-$REPO/build/conformance}"
if [ -n "${DEPS:-}" ]; then
  SODIUM="$DEPS/libsodium"; OQS="$DEPS/liboqs"; WOLF="$DEPS/wolfssl"
else
  SODIUM="$REPO/extern/libsodium/install"; OQS="$REPO/extern/liboqs/build"; WOLF="$REPO/extern/wolfssl/install"
fi
HAL_OPENSSL="${HAL_OPENSSL:-1}"
OSSL_PREFIX="${PQ_OPENSSL_PREFIX:-}"
[ -z "$OSSL_PREFIX" ] && [ -n "${DEPS:-}" ] && [ -f "$DEPS/openssl/lib/libcrypto.a" ] && OSSL_PREFIX="$DEPS/openssl"
if [ -n "$OSSL_PREFIX" ]; then OSSL_I="-I$OSSL_PREFIX/include -DPQ_BASELINE_STRICT=1"; OSSL_L="$OSSL_PREFIX/lib/libcrypto.a -ldl"; else OSSL_I=""; OSSL_L="-lcrypto"; fi
mkdir -p "$OUT"
CFLAGS="-std=gnu11 -O2 -w -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -I$REPO -I$REPO/Crypto/include -I$REPO/session-management -I$REPO/tests/conformance"

# ---- libsodium + liboqs build -------------------------------------------------------------------------------------
if [ -f "$SODIUM/lib/libsodium.a" ] && [ -f "$OQS/lib/liboqs.a" ]; then
  HAL="$REPO/hal/hal.c $REPO/hal/aes_gcm_sw.c $REPO/hal/aes_gcm_hw.c $REPO/hal/aes_gcm_dma.c"
  HALF=""
  if [ "$HAL_OPENSSL" = 1 ]; then HAL="$HAL $REPO/hal/aes_gcm_sw_openssl.c"; HALF="-DHAL_SW_AES_OPENSSL $OSSL_I"; fi
  # the test source is compiled with warnings on (-w above silences the existing library sources only)
  $CC -std=gnu11 -O2 -Wall -Wextra -D_GNU_SOURCE -I"$REPO" -I"$REPO/Crypto/include" -I"$REPO/session-management" -I"$REPO/tests/conformance" \
      -DCONF_SODIUM -I"$SODIUM/include" -I"$OQS/include" -c -o "$OUT/conformance_sodium.o" "$REPO/tests/conformance/conformance.c"
  # shellcheck disable=SC2086
  $CC $CFLAGS $HALF -DCONF_SODIUM -I"$REPO/hal" -I"$SODIUM/include" -I"$OQS/include" \
      -o "$OUT/conf_sodium" "$REPO/tests/conformance/conformance.c" \
      "$REPO/Crypto/src/crypto_api.c" "$REPO/Crypto/src/kem.c" "$REPO/Crypto/src/kdf.c" "$REPO/Crypto/src/utils.c" $HAL \
      "$SODIUM/lib/libsodium.a" "$OQS/lib/liboqs.a" $OSSL_L -lpthread -lm
  echo "built $OUT/conf_sodium (HAL_OPENSSL=$HAL_OPENSSL; libsodium $SODIUM, liboqs $OQS)"
else
  echo "ERROR: libsodium ($SODIUM/lib/libsodium.a) or liboqs ($OQS/lib/liboqs.a) not found; set DEPS=" >&2
  exit 1
fi

# ---- wolfSSL build ------------------------------------------------------------------------------------------------
rm -f "$OUT/conf_wolf"
if [ -f "$WOLF/lib/libwolfssl.a" ] && [ -f "$WOLF/include/wolfssl/options.h" ]; then
  TRUST="$REPO/trust/src/der_min.c $REPO/trust/src/trust_verify.c $REPO/trust/src/csr.c $REPO/trust/src/codec.c $REPO/trust/port/posix/trust_port_posix.c $REPO/trust/src/trust_backend_wolfssl.c"
  $CC -std=gnu11 -O2 -Wall -Wextra -D_GNU_SOURCE -I"$REPO" -I"$REPO/Crypto/include" -I"$REPO/session-management" -I"$REPO/tests/conformance" \
      -DCONF_WOLF -I"$WOLF/include" -c -o "$OUT/conformance_wolf.o" "$REPO/tests/conformance/conformance.c"
  # shellcheck disable=SC2086
  $CC $CFLAGS -DCONF_WOLF -I"$WOLF/include" -o "$OUT/conf_wolf" "$REPO/tests/conformance/conformance.c" \
      "$REPO/Crypto/src/crypto_api_wolf.c" $TRUST "$WOLF/lib/libwolfssl.a" -lm -lpthread
  echo "built $OUT/conf_wolf (wolfSSL $WOLF)"
else
  echo "SKIPPED: wolfSSL not found ($WOLF/lib/libwolfssl.a, include/wolfssl/options.h): the wolfCrypt half is NOT built and NOT tested"
fi

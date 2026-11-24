#!/usr/bin/env bash
# Build liboqs for the software baseline: NEON on, NO dedicated ARM AES / SHA2 / SHA3 instructions.
#
#   OQS_DIST_BUILD=OFF                  tune for the build machine (native), no runtime dispatch of other variants
#   OQS_USE_ARM_NEON_INSTRUCTIONS=ON    general SIMD, standard on gateway-class ARM: stays on (aarch64 only; liboqs has no armv7 NEON code)
#   OQS_USE_ARM_AES_INSTRUCTIONS=OFF    }
#   OQS_USE_ARM_SHA2_INSTRUCTIONS=OFF   } the dedicated crypto instructions: off
#   OQS_USE_ARM_SHA3_INSTRUCTIONS=OFF   }
#   OQS_USE_OPENSSL=OFF                 liboqs uses its own AES/SHA-2/SHA-3 (C + NEON), so nothing in it can pick up
#                                       the CPU crypto instructions through OpenSSL's runtime detection
# On x86_64 (the PC, development only) the analogous AES-NI / SHA-NI switches are set OFF too.
#
# Usage: build_liboqs.sh
# Environment: PQ_DEPS (default ~/pq-deps), PQ_ARCH (default from uname -m), JOBS. Result: $PQ_DEPS/<arch>/liboqs
# Native build (run it on the board or on the PC); needs internet, cmake, a C compiler.
set -euo pipefail

OQS_VER=0.15.0
OQS_URL=https://github.com/open-quantum-safe/liboqs/archive/refs/tags/${OQS_VER}.tar.gz
OQS_SHA=3983f7cd1247f37fb76a040e6fd684894d44a84cecdcfbdb90559b3216684b5c

case "$(uname -m)" in
  aarch64|arm64) ARCH_DEFAULT=aarch64 ;;
  armv7l|armv7)  ARCH_DEFAULT=armv7 ;;
  x86_64)        ARCH_DEFAULT=x86_64 ;;
  *)             ARCH_DEFAULT=$(uname -m) ;;
esac
ARCH=${PQ_ARCH:-$ARCH_DEFAULT}
PQ_DEPS=${PQ_DEPS:-$HOME/pq-deps}
PREFIX=$PQ_DEPS/$ARCH/liboqs
SRC=$PQ_DEPS/src
JOBS=${JOBS:-$(nproc)}
mkdir -p "$SRC"

tgz=$SRC/liboqs-$OQS_VER.tar.gz
[ -f "$tgz" ] || curl -fL --retry 3 -o "$tgz" "$OQS_URL"
echo "$OQS_SHA  $tgz" | sha256sum -c -
if [ ! -d "$SRC/liboqs-$OQS_VER" ]; then
  mkdir -p "$SRC/liboqs-$OQS_VER.tmp" && tar xzf "$tgz" -C "$SRC/liboqs-$OQS_VER.tmp" --strip-components=1
  mv "$SRC/liboqs-$OQS_VER.tmp" "$SRC/liboqs-$OQS_VER"
fi

# The ARM switches are only passed on ARM: setting OQS_USE_ARM_NEON_INSTRUCTIONS=ON on x86 makes liboqs try to assemble
# aarch64 code.
case "$ARCH" in
  aarch64)       ARCHOPT=(-DOQS_USE_ARM_NEON_INSTRUCTIONS=ON -DOQS_USE_ARM_AES_INSTRUCTIONS=OFF
                          -DOQS_USE_ARM_SHA2_INSTRUCTIONS=OFF -DOQS_USE_ARM_SHA3_INSTRUCTIONS=OFF) ;;
  # 32-bit armv7 (PYNQ-Z2): liboqs has no 32-bit NEON code. OQS_USE_ARM_NEON_INSTRUCTIONS=ON would compile its aarch64
  # assembly (stp x19,... "bad instruction") and fail, so it is NOT passed; the portable C code is used. The Cortex-A9 has no
  # ARM AES/SHA instructions anyway, the three switches stay OFF so nothing can pick them up.
  armv7)         ARCHOPT=(-DOQS_USE_ARM_AES_INSTRUCTIONS=OFF -DOQS_USE_ARM_SHA2_INSTRUCTIONS=OFF
                          -DOQS_USE_ARM_SHA3_INSTRUCTIONS=OFF) ;;
  x86_64)        ARCHOPT=(-DOQS_USE_AES_INSTRUCTIONS=OFF -DOQS_USE_SHA2_INSTRUCTIONS=OFF) ;;
  *)             ARCHOPT=() ;;
esac

B=$SRC/liboqs-$OQS_VER-build-$ARCH
rm -rf "$B" && mkdir -p "$B" && cd "$B"
cmake "$SRC/liboqs-$OQS_VER" -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$PREFIX" \
  -DBUILD_SHARED_LIBS=OFF -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF \
  -DOQS_DIST_BUILD=OFF \
  "${ARCHOPT[@]}"
cmake --build . -j"$JOBS"
cmake --install .
echo "[build_liboqs] installed: $PREFIX"
grep -E 'OQS_DIST_BUILD|OQS_USE_ARM_|OQS_USE_AES_INSTR|OQS_USE_SHA2_INSTR|OQS_USE_OPENSSL' "$PREFIX/include/oqs/oqsconfig.h" || true

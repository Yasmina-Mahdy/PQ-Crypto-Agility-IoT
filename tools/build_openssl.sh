#!/usr/bin/env bash
# Build the pinned OpenSSL used for the software AES-256-GCM baseline.
#
# NORMAL build: OpenSSL's own assembly (NEON kept). The "no dedicated AES/PMULL/SHA CPU instructions" baseline is NOT
# a build option of OpenSSL; it is selected at process start with OPENSSL_armcap=0x1 (hal/sw_baseline.c does that and
# verifies it). The library is built STATIC (no-shared) on purpose: only then can the process read OpenSSL's
# capability word (OPENSSL_armcap_P) to verify the setting; a shared libcrypto hides that symbol.
#
# Usage: build_openssl.sh            (build + install + show version)
# Environment:
#   PQ_DEPS   root of the dependency prefixes (default ~/pq-deps). Result: $PQ_DEPS/<arch>/openssl
#   PQ_ARCH   override the arch directory name (default from uname -m: aarch64 = KR260, armv7 = PYNQ-Z2, x86_64 = PC)
#   JOBS      parallel jobs (default nproc)
# Native build (run it on the board or on the PC); needs internet and perl, make, gcc.
set -euo pipefail

OSSL_VER=3.5.5
OSSL_URL=https://github.com/openssl/openssl/releases/download/openssl-${OSSL_VER}/openssl-${OSSL_VER}.tar.gz
OSSL_SHA=b28c91532a8b65a1f983b4c28b7488174e4a01008e29ce8e69bd789f28bc2a89

case "$(uname -m)" in
  aarch64|arm64) ARCH_DEFAULT=aarch64 ;;
  armv7l|armv7)  ARCH_DEFAULT=armv7 ;;
  x86_64)        ARCH_DEFAULT=x86_64 ;;
  *)             ARCH_DEFAULT=$(uname -m) ;;
esac
ARCH=${PQ_ARCH:-$ARCH_DEFAULT}
PQ_DEPS=${PQ_DEPS:-$HOME/pq-deps}
PREFIX=$PQ_DEPS/$ARCH/openssl
SRC=$PQ_DEPS/src
JOBS=${JOBS:-$(nproc)}
mkdir -p "$SRC"

tgz=$SRC/openssl-$OSSL_VER.tar.gz
[ -f "$tgz" ] || curl -fL --retry 3 -o "$tgz" "$OSSL_URL"
echo "$OSSL_SHA  $tgz" | sha256sum -c -
if [ ! -d "$SRC/openssl-$OSSL_VER" ]; then
  mkdir -p "$SRC/openssl-$OSSL_VER.tmp" && tar xzf "$tgz" -C "$SRC/openssl-$OSSL_VER.tmp" --strip-components=1
  mv "$SRC/openssl-$OSSL_VER.tmp" "$SRC/openssl-$OSSL_VER"
fi

# armv7 (PYNQ-Z2): OpenSSL's linux-armv4 target passes -march=armv7-a, which on Ubuntu's hard-float gcc drops the default FPU
# ("-mfloat-abi=hard: selected architecture lacks an FPU"). Give it the toolchain's own default FPU (VFPv3-D16, which the
# Cortex-A9 has) unless the caller set CFLAGS. OpenSSL's NEON assembly is chosen at run time from the CPU capabilities, not by this flag.
if [ "$ARCH" = armv7 ] && [ -z "${CFLAGS:-}" ]; then export CFLAGS=-mfpu=vfpv3-d16; fi

# Out-of-tree build dir per arch, so one source tree serves several builds.
B=$SRC/openssl-$OSSL_VER-build-$ARCH
rm -rf "$B" && mkdir -p "$B" && cd "$B"
"$SRC/openssl-$OSSL_VER/config" --prefix="$PREFIX" --openssldir="$PREFIX/ssl" --libdir=lib \
  no-shared no-tests no-docs
make -j"$JOBS"
make install_sw
echo "[build_openssl] installed: $PREFIX"
"$PREFIX/bin/openssl" version -a | sed -n 1,3p

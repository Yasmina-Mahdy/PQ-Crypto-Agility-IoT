#!/usr/bin/env bash
# Build wolfSSL, libsodium and liboqs for armv7 (PYNQ-Z2: Cortex-A9, NEON, no AES insns).
#
# Method: NATIVE build on the board (gcc 11.2, 2 cores). No cross toolchain is needed,
# and the result uses exactly the board's glibc/ABI. Run it ON the board, or from the PC:
#     ssh xilinx@192.168.2.99 'bash -s' -- all < tools/build_deps_armv7.sh
# (copy tools/armv7_deps/*.c next to it, or use the PC form below)
#     scp -r tools/build_deps_armv7.sh tools/armv7_deps xilinx@192.168.2.99:~/ \
#       && ssh xilinx@192.168.2.99 'bash ~/build_deps_armv7.sh all'
#
# Usage: build_deps_armv7.sh [wolfssl|libsodium|liboqs|all|test]   (default: all)
# Prefixes (outside the repo):  $PQ_DEPS/{wolfssl,libsodium,liboqs}   PQ_DEPS=~/pq-deps/armv7
# Needs the board clock to be right (run `sudo sh ~/setup.sh` after boot) and internet.
set -euo pipefail

WOLFSSL_VER=5.9.4-stable
WOLFSSL_URL=https://github.com/wolfSSL/wolfssl/archive/refs/tags/v${WOLFSSL_VER}.tar.gz
WOLFSSL_SHA=7256bfc89b183a75183806c7debfa203443873b0b4a562e1b80d68e01b45ac57
SODIUM_VER=1.0.22
SODIUM_URL=https://github.com/jedisct1/libsodium/releases/download/${SODIUM_VER}-RELEASE/libsodium-${SODIUM_VER}.tar.gz
SODIUM_SHA=adbdd8f16149e81ac6078a03aca6fc03b592b89ef7b5ed83841c086191be3349
OQS_VER=0.15.0
OQS_URL=https://github.com/open-quantum-safe/liboqs/archive/refs/tags/${OQS_VER}.tar.gz
OQS_SHA=3983f7cd1247f37fb76a040e6fd684894d44a84cecdcfbdb90559b3216684b5c

PQ_DEPS=${PQ_DEPS:-$HOME/pq-deps/armv7}
SRC=${PQ_DEPS%/armv7}/src
JOBS=${JOBS:-2}
HERE=$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)
TESTS=${TESTS_DIR:-$HERE/armv7_deps}

[ "$(uname -m)" = armv7l ] || { echo "run this on the armv7 board (native build), uname -m=$(uname -m)"; exit 1; }
mkdir -p "$PQ_DEPS" "$SRC"

fetch() { # url sha name -> extracts to $SRC/<name>
  local url=$1 sha=$2 name=$3 tgz=$SRC/$3.tar.gz
  if [ ! -d "$SRC/$name" ]; then
    [ -f "$tgz" ] || curl -fL --retry 3 -o "$tgz" "$url"
    echo "$sha  $tgz" | sha256sum -c -
    mkdir -p "$SRC/$name.tmp" && tar xzf "$tgz" -C "$SRC/$name.tmp" --strip-components=1
    mv "$SRC/$name.tmp" "$SRC/$name"
  fi
}

build_wolfssl() {
  fetch "$WOLFSSL_URL" "$WOLFSSL_SHA" wolfssl-$WOLFSSL_VER
  cd "$SRC/wolfssl-$WOLFSSL_VER"
  [ -x configure ] || ./autogen.sh
  # Minimal wolfCrypt: AES-GCM (table = faster software GCM), no TLS examples/tests.
  # armasm is left OFF: default C code, same default behaviour as the PC build.
  ./configure --prefix="$PQ_DEPS/wolfssl" --enable-cryptonly --enable-aesgcm=table \
    --enable-static --enable-shared --disable-examples --disable-crypttests --disable-debug
  make -j"$JOBS" && make install
}

build_libsodium() {
  fetch "$SODIUM_URL" "$SODIUM_SHA" libsodium-$SODIUM_VER
  cd "$SRC/libsodium-$SODIUM_VER"
  ./configure --prefix="$PQ_DEPS/libsodium" --enable-static --enable-shared --disable-debug
  make -j"$JOBS" && make install
}

build_liboqs() {
  fetch "$OQS_URL" "$OQS_SHA" liboqs-$OQS_VER
  cd "$SRC/liboqs-$OQS_VER"
  rm -rf build && mkdir build && cd build
  # ML-KEM + ML-DSA only; no OpenSSL dependency (liboqs uses its own SHA-2/AES/SHA-3).
  cmake .. -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$PQ_DEPS/liboqs" \
    -DBUILD_SHARED_LIBS=OFF -DOQS_USE_OPENSSL=OFF -DOQS_BUILD_ONLY_LIB=ON -DOQS_DIST_BUILD=OFF \
    -DOQS_MINIMAL_BUILD="KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024;SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87"
  make -j"$JOBS" && make install
}

run_tests() {
  local out=${TEST_OUT:-$PQ_DEPS/tests}; mkdir -p "$out"
  gcc -O2 "$TESTS/test_wolfssl_gcm.c" -I"$PQ_DEPS/wolfssl/include" "$PQ_DEPS/wolfssl/lib/libwolfssl.a" -lm -o "$out/test_wolfssl_gcm"
  gcc -O2 "$TESTS/test_sodium.c" -I"$PQ_DEPS/libsodium/include" "$PQ_DEPS/libsodium/lib/libsodium.a" -o "$out/test_sodium"
  gcc -O2 "$TESTS/test_oqs_mlkem.c" -I"$PQ_DEPS/liboqs/include" "$PQ_DEPS/liboqs/lib/liboqs.a" -lpthread -o "$out/test_oqs_mlkem"
  "$out/test_wolfssl_gcm"; "$out/test_sodium"; "$out/test_oqs_mlkem"
}

case "${1:-all}" in
  wolfssl)   (build_wolfssl) ;;
  libsodium) (build_libsodium) ;;
  liboqs)    (build_liboqs) ;;
  test)      run_tests ;;
  all)       (build_wolfssl); (build_libsodium); (build_liboqs); run_tests ;;
  *) echo "usage: $0 [wolfssl|libsodium|liboqs|all|test]"; exit 2 ;;
esac

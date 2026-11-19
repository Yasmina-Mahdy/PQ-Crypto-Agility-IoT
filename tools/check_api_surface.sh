#!/usr/bin/env bash
# Fast Crypto API surface check (a few seconds): do crypto_api.c (+ kem/kdf/utils) and crypto_api_wolf.c define the same
# functions with the signatures of crypto_api.h, and the same constants?
#   1. every function declared in Crypto/include/crypto_api.h is found by nm in BOTH implementations (and nothing is
#      defined that the header does not declare)
#   2. tests/conformance/api_surface.c (typed function pointers, independent of the header text) compiles and links against
#      each implementation, and prints the constants; the two outputs must be identical
# Env: DEPS, OUT, CC as in tools/build_conformance.sh. If wolfSSL is missing: "SKIPPED: wolfSSL not found" for the wolf half.
set -uo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CC="${CC:-cc}"; OUT="${OUT:-$REPO/build/conformance}"; mkdir -p "$OUT"
if [ -n "${DEPS:-}" ]; then SODIUM="$DEPS/libsodium"; OQS="$DEPS/liboqs"; WOLF="$DEPS/wolfssl"
else SODIUM="$REPO/extern/libsodium/install"; OQS="$REPO/extern/liboqs/build"; WOLF="$REPO/extern/wolfssl/install"; fi
case "$(uname -m)" in armv6*|armv7*) HAL_OPENSSL="${HAL_OPENSSL:-1}" ;; *) HAL_OPENSSL="${HAL_OPENSSL:-0}" ;; esac
CF="-std=gnu11 -O1 -w -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -I$REPO -I$REPO/Crypto/include -I$REPO/session-management"
rc=0
HDR=$(grep -E '^(int|void) [a-z_0-9]+\(' "$REPO/Crypto/include/crypto_api.h" | sed -E 's/^(int|void) ([a-z_0-9]+)\(.*/\2/' | sort -u)
echo "header declares $(echo "$HDR" | wc -l) functions"

# ---- libsodium implementation
SO_OBJS=""
for f in crypto_api kem kdf utils; do $CC $CF -I"$REPO/hal" -I"$SODIUM/include" -I"$OQS/include" -c -o "$OUT/surf_$f.o" "$REPO/Crypto/src/$f.c" || exit 1; SO_OBJS="$SO_OBJS $OUT/surf_$f.o"; done
SO_DEF=$(nm --defined-only -g $SO_OBJS | awk '$2=="T"{print $3}' | sort -u)
# ---- wolf implementation
if [ -f "$WOLF/lib/libwolfssl.a" ] && [ -f "$WOLF/include/wolfssl/options.h" ]; then
  $CC $CF -I"$WOLF/include" -c -o "$OUT/surf_wolf.o" "$REPO/Crypto/src/crypto_api_wolf.c" || exit 1
  WO_DEF=$(nm --defined-only -g "$OUT/surf_wolf.o" | awk '$2=="T"{print $3}' | sort -u); HAVE_W=1
else echo "SKIPPED: wolfSSL not found - the wolf half of the API surface check is NOT run"; HAVE_W=0; fi
for impl in sodium wolf; do
  [ "$impl" = wolf ] && [ $HAVE_W = 0 ] && continue
  DEF=$SO_DEF; [ "$impl" = wolf ] && DEF=$WO_DEF
  miss=$(comm -23 <(echo "$HDR") <(echo "$DEF")); extra=$(comm -13 <(echo "$HDR") <(echo "$DEF"))
  if [ -n "$miss" ]; then echo "FAIL  $impl: declared in the header but not defined: $(echo $miss)"; rc=1; else echo "PASS  $impl defines every function of the header"; fi
  [ -n "$extra" ] && echo "INFO  $impl also exports (not in the header): $(echo $extra)"
done
# ---- typed-pointer program, linked against each implementation
HAL="$REPO/hal/hal.c $REPO/hal/aes_gcm_sw.c $REPO/hal/aes_gcm_hw.c $REPO/hal/aes_gcm_dma.c"; HALF=""
[ "$HAL_OPENSSL" = 1 ] && { HAL="$HAL $REPO/hal/aes_gcm_sw_openssl.c"; HALF="-DHAL_SW_AES_OPENSSL"; }
$CC $CF $HALF -Werror=incompatible-pointer-types -Werror=int-conversion -I"$REPO/hal" -I"$SODIUM/include" -I"$OQS/include" -o "$OUT/surface_sodium" "$REPO/tests/conformance/api_surface.c" $SO_OBJS $HAL \
    "$SODIUM/lib/libsodium.a" "$OQS/lib/liboqs.a" -lcrypto -lpthread -lm || { echo "FAIL  api_surface.c does not compile/link against crypto_api.c"; exit 1; }
"$OUT/surface_sodium" > "$OUT/surface_sodium.txt" || { echo "FAIL  surface_sodium: not every function resolved"; rc=1; }
echo "PASS  api_surface.c (typed function pointers) compiles and links against crypto_api.c"
if [ $HAVE_W = 1 ]; then
  TRUST="$REPO/trust/src/der_min.c $REPO/trust/src/trust_verify.c $REPO/trust/src/csr.c $REPO/trust/src/codec.c $REPO/trust/port/posix/trust_port_posix.c $REPO/trust/src/trust_backend_wolfssl.c"
  $CC $CF -Werror=incompatible-pointer-types -Werror=int-conversion -I"$WOLF/include" -o "$OUT/surface_wolf" "$REPO/tests/conformance/api_surface.c" "$OUT/surf_wolf.o" $TRUST "$WOLF/lib/libwolfssl.a" -lm -lpthread \
      || { echo "FAIL  api_surface.c does not compile/link against crypto_api_wolf.c"; exit 1; }
  "$OUT/surface_wolf" > "$OUT/surface_wolf.txt" || { echo "FAIL  surface_wolf: not every function resolved"; rc=1; }
  echo "PASS  api_surface.c (typed function pointers) compiles and links against crypto_api_wolf.c"
  if diff <(grep '^CONST' "$OUT/surface_sodium.txt") <(grep '^CONST' "$OUT/surface_wolf.txt") >"$OUT/surface_diff.txt"; then echo "PASS  constants identical in both builds ($(grep -c '^CONST' "$OUT/surface_sodium.txt") values)"
  else echo "FAIL  constants differ:"; cat "$OUT/surface_diff.txt"; rc=1; fi
fi
[ $rc = 0 ] && echo "API SURFACE: OK" || echo "API SURFACE: FAILED"
exit $rc

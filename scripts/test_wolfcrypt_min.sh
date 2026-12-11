#!/bin/sh
# Checks the ESP32/embedded configuration on the host (make test-esp32-port):
# builds the client against the MINIMAL wolfCrypt (wolfcrypt_min/user_settings.h +
# sources.txt, small-memory), exactly the source set the ESP-IDF project compiles:
#   1. a verify-only client (the "none" port: no secret key) — the console with real
#      Ed25519 and ML-DSA-65 certificates;
#   2. a self-provisioning client (-DTRUST_NODE_CERT_STORE): keygen, csr, ca_tool sign,
#      install-cert, sign/verify self-test (scripts/test_device_keys.sh).
#
# Env (set by the Makefile): CC CFLAGS CA_ENV WOLFSSL_ROOT (wolfSSL source checkout)
set -u

T=build/test-esp32-port
rm -rf "$T"; mkdir -p "$T/obj"
fail=0
ok()  { printf '  PASS  %s\n' "$1"; }
bad() { printf '  FAIL  %s\n' "$1"; fail=1; }

[ -f "$WOLFSSL_ROOT/wolfcrypt/src/ed25519.c" ] || { echo "wolfSSL sources not found in $WOLFSSL_ROOT (run make deps-wolfssl)"; exit 1; }

echo "== enrolling a CA and a client node in $T"
env $CA_ENV ./ca_tool init --pki-dir "$T/pki" >/dev/null 2>&1 || { echo "ca_tool init failed"; exit 1; }
./ca_tool keygen --node client --pki-dir "$T/pki" >/dev/null || exit 1
env $CA_ENV ./ca_tool sign "$T/pki/client.csr" --pki-dir "$T/pki" --assume-yes >/dev/null 2>&1 || exit 1
./ca_tool embed --node client --pki-dir "$T/pki" --gen-dir "$T/gen" >/dev/null || exit 1
env $CA_ENV ./ca_tool init --pki-dir "$T/foreign" >/dev/null 2>&1 || exit 1
./ca_tool keygen --node client --pki-dir "$T/foreign" >/dev/null || exit 1
env $CA_ENV ./ca_tool sign "$T/foreign/client.csr" --pki-dir "$T/foreign" --assume-yes >/dev/null 2>&1 || exit 1

echo "== building the minimal wolfCrypt ($(grep -cv '^#' wolfcrypt_min/sources.txt) files) from $WOLFSSL_ROOT"
INC="-Iwolfcrypt_min -Iesp32/components/wolfcrypt_min/include -I$WOLFSSL_ROOT"
for n in $(grep -v '^#' wolfcrypt_min/sources.txt); do
    $CC -Os -w -DWOLFSSL_USER_SETTINGS $INC -c "$WOLFSSL_ROOT/wolfcrypt/src/$n.c" -o "$T/obj/$n.o" || { echo "wolfCrypt file $n failed to build"; exit 1; }
done

echo "== building the client (portable core + 'none' port) with it"
$CC $CFLAGS -DWOLFSSL_USER_SETTINGS -I. -I./session-management $INC -I"$T/gen" -I"$T/gen/client" \
    -o "$T/client" apps/client.c apps/client_console.c trust/src/der_min.c trust/src/trust_verify.c trust/src/trust_anchor.c trust/src/csr.c trust/src/codec.c \
    trust/port/none/trust_port_none.c trust/src/trust_backend_wolfssl.c "$T"/obj/*.o || { echo "client build failed"; exit 1; }

echo "== building the self-provisioning client (TRUST_NODE_CERT_STORE, posix port) with it"
./ca_tool embed --node client --ca-only --pki-dir "$T/pki" --gen-dir "$T/gen_store" >/dev/null || { echo "embed --ca-only failed"; exit 1; }
$CC $CFLAGS -DWOLFSSL_USER_SETTINGS -DTRUST_NODE_CERT_STORE -I. -I./session-management $INC -I"$T/gen_store" -I"$T/gen_store/client" \
    -o "$T/client_store" apps/client.c apps/client_console.c trust/src/der_min.c trust/src/trust_verify.c trust/src/trust_anchor.c trust/src/csr.c trust/src/codec.c \
    trust/port/posix/trust_port_posix.c trust/src/trust_backend_wolfssl.c "$T"/obj/*.o || { echo "client_store build failed"; exit 1; }

pem()  { echo "-----BEGIN CERTIFICATE-----"; base64 -w64 "$1"; echo "-----END CERTIFICATE-----"; }
hex()  { od -An -v -tx1 "$1" | tr -d ' \n'; echo; }
console() { "$T/client" --console 2>&1; }
has() { desc=$1; want=$2; if grep -q "$want" "$T/out.txt"; then ok "$desc"; else bad "$desc"; sed 's/^/        | /' "$T/out.txt" | head -12; fi; }

echo "== console on the minimal build"
for m in classical pq; do
    good="$T/pki/client_$m.crt.der"
    { echo "verify $m Client-Node-01"; pem "$good"; echo; } | console > "$T/out.txt"; has "$m: CA-issued cert (PEM) ACCEPTED" ACCEPTED
    { echo "verify $m"; hex "$good"; echo; }               | console > "$T/out.txt"; has "$m: CA-issued cert (hex) ACCEPTED" ACCEPTED
    { echo "verify $m"; pem "$T/foreign/client_$m.crt.der"; echo; } | console > "$T/out.txt"; has "$m: foreign CA's cert REJECTED" REJECTED
    cp "$good" "$good.bad"; printf '\377' | dd of="$good.bad" bs=1 seek=100 conv=notrunc 2>/dev/null
    { echo "verify $m"; hex "$good.bad"; echo; }           | console > "$T/out.txt"; has "$m: tampered cert REJECTED" REJECTED
done
echo selftest | console > "$T/out.txt"
has "selftest passes without any secret key on the device" "self-test: PASSED"
has "selftest reports the verify-only device" "verify-only"

echo "== device-generated keys on the minimal wolfCrypt"
sh scripts/test_device_keys.sh "$T/client_store" "$T/pki" "$T/foreign" "$T/dk" || fail=1

echo
if [ "$fail" = 0 ]; then echo "test-esp32-port: ALL PASSED"; else echo "test-esp32-port: FAILURES"; fi
exit "$fail"

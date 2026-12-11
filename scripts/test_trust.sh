#!/bin/sh
# Scripted check of the build-time trust + the wolfSSL client (make test-trust).
#
# In a scratch dir: create a CA, enroll a "client" node (auto-approved with
# --assume-yes — the human prompt is tested by hand, see README), embed its
# trust, build a client with that trust baked in, and check that it
#   - accepts certs issued by the baked-in CA (both modes),
#   - rejects a foreign CA's cert, a tampered cert, and a wrong-CN cert,
#   - passes --self-test with its own key files, and fails it with a wrong key.
#
# Env (set by the Makefile): CC CFLAGS WOLFSSL_INC WOLFSSL_LIB CA_ENV TRUST_PORT_SRC
set -u

T=build/test-trust
rm -rf "$T"; mkdir -p "$T"
CA_TOOL="env $CA_ENV ./ca_tool"
fail=0
ok()  { printf '  PASS  %s\n' "$1"; }
bad() { printf '  FAIL  %s\n' "$1"; fail=1; }
expect_ok()  { desc=$1; shift; if "$@" >"$T/out.txt" 2>&1; then ok "$desc"; else bad "$desc"; sed 's/^/        /' "$T/out.txt"; fi; }
expect_bad() { desc=$1; shift; if "$@" >"$T/out.txt" 2>&1; then bad "$desc (was accepted!)"; else ok "$desc"; fi; }

echo "== enrolling a CA and a client node in $T"
$CA_TOOL init --pki-dir "$T/pki" >/dev/null 2>&1 || { echo "ca_tool init failed"; exit 1; }
./ca_tool keygen --node client --pki-dir "$T/pki" >/dev/null || exit 1
$CA_TOOL sign "$T/pki/client.csr" --pki-dir "$T/pki" --assume-yes >/dev/null 2>&1 || exit 1
./ca_tool embed --node client --pki-dir "$T/pki" --gen-dir "$T/gen" >/dev/null || exit 1

# a second, unrelated CA that issues a look-alike client cert
$CA_TOOL init --pki-dir "$T/foreign" >/dev/null 2>&1 || exit 1
./ca_tool keygen --node client --pki-dir "$T/foreign" >/dev/null || exit 1
$CA_TOOL sign "$T/foreign/client.csr" --pki-dir "$T/foreign" --assume-yes >/dev/null 2>&1 || exit 1

echo "== building the client with the scratch trust baked in"
$CC $CFLAGS -I. -I./session-management -I"$WOLFSSL_INC" -I"$T/gen" -I"$T/gen/client" \
    -o "$T/client" apps/client.c apps/client_console.c trust/src/der_min.c trust/src/trust_verify.c trust/src/trust_anchor.c trust/src/csr.c trust/src/codec.c \
    "$TRUST_PORT_SRC" trust/src/trust_backend_wolfssl.c -L"$WOLFSSL_LIB" -lwolfssl -lm -lpthread || { echo "client build failed"; exit 1; }

echo "== building the self-provisioning client (TRUST_NODE_CERT_STORE) with the full wolfSSL"
./ca_tool embed --node client --ca-only --pki-dir "$T/pki" --gen-dir "$T/gen_store" >/dev/null || { echo "embed --ca-only failed"; exit 1; }
$CC $CFLAGS -DTRUST_NODE_CERT_STORE -I. -I./session-management -I"$WOLFSSL_INC" -I"$T/gen_store" -I"$T/gen_store/client" \
    -o "$T/client_store" apps/client.c apps/client_console.c trust/src/der_min.c trust/src/trust_verify.c trust/src/trust_anchor.c trust/src/csr.c trust/src/codec.c \
    "$TRUST_PORT_SRC" trust/src/trust_backend_wolfssl.c -L"$WOLFSSL_LIB" -lwolfssl -lm -lpthread || { echo "client_store build failed"; exit 1; }

flip_byte() { # file offset -> tampered copy at file.bad
    cp "$1" "$1.bad"; printf '\377' | dd of="$1.bad" bs=1 seek="$2" conv=notrunc 2>/dev/null
}

for m in classical pq; do
    echo "== $m"
    good="$T/pki/client_$m.crt.der"
    expect_ok  "accepts the CA-issued cert"              "$T/client" $m "$good"
    expect_ok  "accepts with the right expected CN"      "$T/client" $m "$good" Client-Node-01
    expect_bad "rejects a foreign CA's cert"             "$T/client" $m "$T/foreign/client_$m.crt.der"
    expect_bad "rejects the wrong expected CN"           "$T/client" $m "$good" Server-Node-01
    flip_byte "$good" 100
    expect_bad "rejects a tampered cert (TBS byte)"      "$T/client" $m "$good.bad"
    flip_byte "$good" $(( $(wc -c < "$good") - 5 ))
    expect_bad "rejects a tampered cert (signature byte)" "$T/client" $m "$good.bad"
    head -c 60 "$good" > "$good.bad"
    expect_bad "rejects a truncated cert"                "$T/client" $m "$good.bad"
done

echo "== client identity self-test"
expect_ok  "own baked cert verifies and matches the secret key files" env PQ_PKI_DIR="$T/pki" "$T/client" --self-test
expect_bad "fails with the secret key from a different enrollment"     env PQ_PKI_DIR="$T/foreign" "$T/client" --self-test

echo "== console (the same command loop the ESP32 runs on its UART)"
pem()  { echo "-----BEGIN CERTIFICATE-----"; base64 -w64 "$1"; echo "-----END CERTIFICATE-----"; }
hex()  { od -An -v -tx1 "$1" | tr -d ' \n'; echo; }
console() { PQ_PKI_DIR="$T/pki" "$T/client" --console 2>&1; }   # commands on stdin
console_has() { desc=$1; want=$2; if grep -q "$want" "$T/console.out"; then ok "$desc"; else bad "$desc"; sed 's/^/        | /' "$T/console.out" | head -20; fi; }

for m in classical pq; do
    good="$T/pki/client_$m.crt.der"
    { echo "verify $m Client-Node-01"; pem "$good"; echo; echo quit; }                     | console > "$T/console.out"
    console_has "$m: pasted PEM of a CA-issued cert is ACCEPTED" "ACCEPTED"
    { echo "verify $m"; hex "$good"; echo; echo quit; }                                    | console > "$T/console.out"
    console_has "$m: pasted hex of a CA-issued cert is ACCEPTED" "ACCEPTED"
    { echo "verify $m"; pem "$T/foreign/client_$m.crt.der"; echo; echo quit; }            | console > "$T/console.out"
    console_has "$m: a foreign CA's cert is REJECTED" "REJECTED"
    cp "$good" "$good.bad"; printf '\377' | dd of="$good.bad" bs=1 seek=100 conv=notrunc 2>/dev/null
    { echo "verify $m"; hex "$good.bad"; echo; echo quit; }                               | console > "$T/console.out"
    console_has "$m: a tampered cert is REJECTED" "REJECTED"
done
{ echo "verify classical"; echo "this is not a certificate"; echo; echo quit; }           | console > "$T/console.out"
console_has "garbage input is refused, not crashed on" "could not decode"
# serial monitors send CR on Enter, some terminals CRLF: both must work, including for a pasted PEM
printf 'selftest\rquit\r' | console > "$T/console.out"
console_has "commands ending in CR only (serial monitor Enter) work" "self-test: PASSED"
{ echo "verify classical Client-Node-01"; pem "$T/pki/client_classical.crt.der"; echo; echo quit; } | sed 's/$/\r/' | console > "$T/console.out"
console_has "a PEM pasted with CRLF line endings is ACCEPTED" "ACCEPTED"
{ echo "verify pq"; hex "$T/pki/client_pq.crt.der"; echo; echo quit; } | tr '\n' '\r' | console > "$T/console.out"
console_has "a hex certificate pasted with CR-only line endings is ACCEPTED" "ACCEPTED"
{ echo selftest; echo quit; }                                                             | console > "$T/console.out"
console_has "selftest passes (cert + secret key file, both modes)" "self-test: PASSED"
console_has "selftest also signs and verifies with the key file" "sign/verify round trip: OK"
{ echo keygen; echo "wipe yes"; echo quit; }                                              | console > "$T/console.out"
console_has "a baked-cert build refuses to make new keys" "certificate compiled in"
ls "$T"/pki/client_identity_*.key >/dev/null 2>&1 && ok "...and wipe did not touch the key files" || bad "a baked-cert build's key files were deleted"
{ echo "info full"; echo quit; }                                                          | console > "$T/console.out"
console_has "info shows the baked-in CA key and this device's certs" "baked-in CA public key"
console_has "info full includes a PEM certificate" "BEGIN CERTIFICATE"

echo "== device-generated keys (the flow the ESP32 runs)"
sh scripts/test_device_keys.sh "$T/client_store" "$T/pki" "$T/foreign" "$T/dk" || fail=1

echo
if [ "$fail" = 0 ]; then echo "test-trust: ALL PASSED"; else echo "test-trust: FAILURES"; fi
exit "$fail"

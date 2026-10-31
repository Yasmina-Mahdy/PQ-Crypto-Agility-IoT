#!/bin/sh
# The device (wolfCrypt-only code, as on the ESP32) <-> the real gateway over layer 2, with the
# post-quantum key exchange: PQ KEM + classical signatures, the classical fallbacks, the mixed
# cases (a PQ-mandatory recommendation against a classical-only device), and in-flight tampering
# of the advertised / proposed modes. `make test-l2-e2e-pq`; run from the repo root; no root, no hardware.
#
# Env (set by the Makefile): same as scripts/test_l2_e2e.sh.
#
# Device builds: cls = X25519 + Ed25519 only; pq = + ML-KEM-768 (DEVICE_PQ_KEM); both = + ML-DSA-65 as well
# (DEVICE_PQ_KEM + DEVICE_PQ_SIG).
#
# The production gateway derives BOTH the KEM and the SIG mode from one risk recommendation, so with
# PQ recommended it also requires a PQ signature offer; a device with only the PQ KEM is rejected
# (GW_ERR_PEER_SIG_CAP, shown in case 5). To exercise "PQ KEM + classical signatures" end to end, case 1
# uses a fixture gateway: gateway.c with the signature argument of the step-2 negotiate_modes() call
# replaced by SIG_CLASSICAL (one sed, done below, never written into the repo). Cases 10-17 use the
# production gateway with the PQ-signature device build.
set -u

T=build/test-l2-e2e-pq
rm -rf "$T"; mkdir -p "$T"
fail=0
ok()  { printf '  PASS  %s\n' "$1"; }
bad() { printf '  FAIL  %s\n' "$1"; fail=1; }
has()  { if grep -qE "$2" "$1"; then ok "$3"; else bad "$3  (no match for: $2 in $1)"; fi; }
hasnt(){ if grep -qE "$2" "$1"; then bad "$3  (found: $2 in $1)"; else ok "$3"; fi; }
why()  { printf '        why: %s\n' "$(grep -hE "$2" "$1" | head -n 2 | sed 's/^ *//' | tr '\n' '|')"; }

echo "== enrolling a CA, gateway and device (client) in $T"
env $CA_ENV ./ca_tool init --pki-dir "$T/pki" --no-passphrase </dev/null >/dev/null 2>&1 || { echo "ca_tool init failed"; exit 1; }
for n in gateway client; do
    ./ca_tool keygen --node $n --pki-dir "$T/pki" >/dev/null || exit 1
    env $CA_ENV ./ca_tool sign "$T/pki/$n.csr" --pki-dir "$T/pki" --assume-yes >/dev/null 2>&1 || exit 1
    ./ca_tool embed --node $n --pki-dir "$T/pki" --gen-dir "$T/gen" >/dev/null || exit 1
done

echo "== building the gateway (production) and the fixture gateway"
GWFLAGS="$CFLAGS $INCLUDES -I$T/gen -I$T/gen/gateway"
GWSRCS="$L2_SRCS $CRYPTO_SRCS $TRUST_CORE_SRCS $TRUST_ANCHOR_SRC $TRUST_PORT_SRC $TRUST_CAPI_SRCS $RISK_SRCS"
$CC $GWFLAGS -o "$T/gateway" gateway.c $GWSRCS $LIBDIRS $LDFLAGS || { echo "gateway build failed"; exit 1; }
sed 's/rec_sig = (wire_sig_mode_t)recommended_kem;/rec_sig = SIG_CLASSICAL;/' gateway.c > "$T/gateway_fixture.c"
if cmp -s gateway.c "$T/gateway_fixture.c"; then echo "fixture sed did not match gateway.c"; exit 1; fi
$CC $GWFLAGS -I. -o "$T/gateway_fixture" "$T/gateway_fixture.c" $GWSRCS $LIBDIRS $LDFLAGS || { echo "fixture gateway build failed"; exit 1; }

echo "== building the device clients: classical-only and PQ-KEM builds, plain and tamper"
WC_SRCS=""
for n in $(grep -E '^[a-z0-9_]+$' wolfcrypt_min/sources.txt); do WC_SRCS="$WC_SRCS $WOLFSSL_ROOT/wolfcrypt/src/$n.c"; done
for v in cls pq both; do
    EXTRA=""; [ "$v" = pq ] && EXTRA="-DDEVICE_PQ_KEM"; [ "$v" = both ] && EXTRA="-DDEVICE_PQ_KEM -DDEVICE_PQ_SIG"
    mkdir -p "$T/obj_$v"
    for f in session-management/device_session.c Crypto/src/crypto_api_wolf.c session-management/l2_link.c \
             session-management/l2_stream.c trust/src/cert_verify.c $TRUST_CORE_SRCS $TRUST_ANCHOR_SRC \
             $TRUST_PORT_SRC trust/src/trust_backend_wolfssl.c $WC_SRCS; do
        o="$T/obj_$v/$(echo "$f" | tr '/' '_').o"
        $CC -std=c11 -O1 -w -D_GNU_SOURCE -DWOLFSSL_USER_SETTINGS $EXTRA -I. -I./session-management -I./Crypto/include \
            -I./esp32/components/wolfcrypt_min/include -I./wolfcrypt_min -I"$WOLFSSL_ROOT" -I"$T/gen" -I"$T/gen/client" \
            -c "$f" -o "$o" || { echo "device build failed: $f ($v)"; exit 1; }
    done
    for tool in l2_device_pc l2_device_pc_tamper; do
        $CC -std=c11 -O1 -w -D_GNU_SOURCE -DWOLFSSL_USER_SETTINGS $EXTRA -I. -I./session-management -I./Crypto/include \
            -I./esp32/components/wolfcrypt_min/include -I./wolfcrypt_min -I"$WOLFSSL_ROOT" -I"$T/gen" -I"$T/gen/client" \
            -o "$T/${tool}_$v" tools/$tool.c "$T"/obj_$v/*.o -lm -lpthread || { echo "$tool ($v) build failed"; exit 1; }
    done
done

# a risk config that makes the gateway recommend PQ: the data-sensitivity floor with a permanent / irreversible
# session type declared for the device (the gateway takes the type as a positional argument)
sed 's/"dss_enabled": *0/"dss_enabled": 1/' risk_engine/config/risk_config.json > "$T/risk_pq.json"
grep -q '"dss_enabled": *1' "$T/risk_pq.json" || { echo "could not build the PQ-forcing risk config"; exit 1; }

# run_case <name> <gateway binary> <PQ|CLASSICAL recommendation> <device binary> [ENV=VAL ...]
run_case() {
    name=$1; gwbin=$2; rec=$3; devbin=$4; shift 4
    DG="$T/$name.gw.sock"; DD="$T/$name.dev.sock"
    if [ "$rec" = PQ ]; then
        PQ_PKI_DIR="$T/pki" PQ_RISK_CONFIG="$T/risk_pq.json" timeout 25 "$gwbin" --l2 "unix:$DG,$DD" patient-vitals-stream >"$T/$name.gw.log" 2>&1 &
    else
        PQ_PKI_DIR="$T/pki" timeout 25 "$gwbin" --l2 "unix:$DG,$DD" >"$T/$name.gw.log" 2>&1 &
    fi
    gw=$!
    sleep 1
    env "$@" PQ_PKI_DIR="$T/pki" timeout 20 "$devbin" "unix:$DD,$DG" >"$T/$name.dev.log" 2>&1
    kill $gw 2>/dev/null; wait $gw 2>/dev/null
}

echo; echo "== 1. PQ KEM + classical signatures (fixture gateway, PQ recommended, PQ-capable device)"
run_case c1 "$T/gateway_fixture" PQ "$T/l2_device_pc_pq" X=1
has "$T/c1.gw.log"  "Risk engine recommends KEM=PQ"          "gateway: risk engine recommends PQ"
has "$T/c1.dev.log" "KEM: ML-KEM-768"                          "device: accepted the ML-KEM-768 proposal"
has "$T/c1.gw.log"  "locked KEM : PQ"                          "gateway: locked KEM = PQ"
has "$T/c1.gw.log"  "locked SIG : Classical"                   "gateway: locked SIG = Classical"
has "$T/c1.dev.log" "HANDSHAKE COMPLETE"                       "device: handshake completed"
has "$T/c1.gw.log"  "HANDSHAKE COMPLETE"                       "gateway: handshake completed"
has "$T/c1.gw.log"  "proved possession"                        "gateway: device proved possession of its key"
has "$T/c1.gw.log"  "hello from the device #2"                 "gateway: decrypted the device's records (keys match)"

echo; echo "== 2. classical recommendation, PQ-capable device falls back to X25519"
run_case c2 "$T/gateway" CLASSICAL "$T/l2_device_pc_pq" X=1
has "$T/c2.dev.log" "KEM: X25519"                              "device: X25519 selected"
has "$T/c2.dev.log" "HANDSHAKE COMPLETE"                       "device: handshake completed"
has "$T/c2.gw.log"  "hello from the device #2"                 "gateway: decrypted the device's records"

echo; echo "== 3. classical recommendation, classical-only device build (unchanged path)"
run_case c3 "$T/gateway" CLASSICAL "$T/l2_device_pc_cls" X=1
has "$T/c3.dev.log" "KEM: X25519"                              "device: X25519 selected"
has "$T/c3.gw.log"  "hello from the device #2"                 "gateway: decrypted the device's records"

echo; echo "== 4. mixed: PQ mandatory, classical-only device -> the gateway rejects with the clear error"
run_case c4 "$T/gateway" PQ "$T/l2_device_pc_cls" X=1
has   "$T/c4.gw.log"  "GW_ERR_PEER_KEM_CAP"                    "gateway: GW_ERR_PEER_KEM_CAP"
hasnt "$T/c4.gw.log"  "HANDSHAKE COMPLETE"                     "gateway: no session established"
has   "$T/c4.dev.log" "handshake FAILED"                       "device: handshake failed"
why "$T/c4.gw.log" "GW_ERR_PEER"

echo; echo "== 5. mixed: PQ mandatory, device with PQ KEM but classical signatures -> rejected (production gateway)"
run_case c5 "$T/gateway" PQ "$T/l2_device_pc_pq" X=1
has   "$T/c5.gw.log"  "GW_ERR_PEER_SIG_CAP"                    "gateway: GW_ERR_PEER_SIG_CAP (KEM and SIG are one risk decision until the device signs PQ)"
hasnt "$T/c5.gw.log"  "HANDSHAKE COMPLETE"                     "gateway: no session established"

echo; echo "== 6. tamper: supported_kem 0x03 -> 0x01 in the device's hello, classical recommended"
run_case c6 "$T/gateway" CLASSICAL "$T/l2_device_pc_tamper_pq" TAMPER_HELLO_KEM=01
has   "$T/c6.dev.log" "\[TAMPER\] GatewayHello.supported_kem"   "attacker changed supported_kem in flight"
hasnt "$T/c6.gw.log"  "HANDSHAKE COMPLETE"                     "gateway: handshake did NOT complete"
hasnt "$T/c6.dev.log" "handshake completed"                     "device: handshake did NOT complete"
has   "$T/c6.gw.log"  "does not verify|FAILED|Handshake failed" "failure reason is logged (transcripts differ)"
why "$T/c6.gw.log" "does not verify|FAILED"; why "$T/c6.dev.log" "FAILED"

echo; echo "== 7. tamper: strip the PQ bit from the device's hello while PQ is mandatory (downgrade attempt)"
run_case c7 "$T/gateway" PQ "$T/l2_device_pc_tamper_pq" TAMPER_HELLO_KEM=01
has   "$T/c7.gw.log"  "GW_ERR_PEER_KEM_CAP"                    "gateway: refuses instead of falling back to classical"
hasnt "$T/c7.gw.log"  "HANDSHAKE COMPLETE"                     "gateway: no session established"
why "$T/c7.gw.log" "GW_ERR_PEER"

echo; echo "== 8. tamper: proposed_kem PQ(1) -> classical(0) in the ServerHello, PQ proposed (fixture gateway)"
run_case c8 "$T/gateway_fixture" PQ "$T/l2_device_pc_tamper_pq" TAMPER_SERVER_KEM=0
has   "$T/c8.dev.log" "\[TAMPER\] ServerHello.proposed_kem"     "attacker changed proposed_kem in flight"
has   "$T/c8.gw.log"  "GW_ERR_CONFIRM_KEM_MISMATCH"             "gateway: the device confirmed X25519 but PQ was proposed -> abort"
hasnt "$T/c8.gw.log"  "HANDSHAKE COMPLETE"                     "gateway: handshake did NOT complete"
why "$T/c8.gw.log" "GW_ERR_CONFIRM"

echo; echo "== 9. tamper: proposed_kem classical(0) -> PQ(1) toward a classical-only device"
run_case c9 "$T/gateway" CLASSICAL "$T/l2_device_pc_tamper_cls" TAMPER_SERVER_KEM=1
has   "$T/c9.dev.log" "KEM mode we did not offer"               "device: refuses a mode it did not offer (clear error)"
has   "$T/c9.dev.log" "handshake FAILED: gateway proposed a mode this build did not offer" "device: names the reason"
hasnt "$T/c9.gw.log"  "HANDSHAKE COMPLETE"                     "gateway: handshake did NOT complete"
why "$T/c9.dev.log" "did not offer"

echo; echo "== 10. PQ KEM + PQ signatures, production gateway (PQ recommended, device offers both)"
run_case c10 "$T/gateway" PQ "$T/l2_device_pc_both" X=1
has "$T/c10.gw.log"  "Risk engine recommends KEM=PQ"           "gateway: risk engine recommends PQ"
has "$T/c10.dev.log" "KEM: ML-KEM-768"                          "device: ML-KEM-768 accepted"
has "$T/c10.dev.log" "signatures: ML-DSA-65"                    "device: ML-DSA-65 accepted"
has "$T/c10.gw.log"  "locked KEM : PQ"                          "gateway: locked KEM = PQ"
has "$T/c10.gw.log"  "locked SIG : PQ"                          "gateway: locked SIG = PQ"
has "$T/c10.dev.log" "HANDSHAKE COMPLETE"                       "device: handshake completed"
has "$T/c10.gw.log"  "HANDSHAKE COMPLETE"                       "gateway: handshake completed"
has "$T/c10.gw.log"  "verified against baked-in CA public key"  "gateway: the device's ML-DSA-65 cert verified against the CA"
has "$T/c10.dev.log" "gateway certificate verified"             "device: the gateway's ML-DSA-65 cert verified against the CA"
has "$T/c10.gw.log"  "proved possession"                        "gateway: the device proved possession of its PQ key"
has "$T/c10.dev.log" "gateway proved possession"                "device: the gateway proved possession of its PQ key"
has "$T/c10.gw.log"  "hello from the device #2"                 "gateway: decrypted the device's records (keys match)"

echo; echo "== 11. classical recommendation, device offering both falls back to X25519 + Ed25519"
run_case c11 "$T/gateway" CLASSICAL "$T/l2_device_pc_both" X=1
has "$T/c11.dev.log" "KEM: X25519"                              "device: X25519"
has "$T/c11.dev.log" "signatures: Ed25519"                      "device: Ed25519"
has "$T/c11.gw.log"  "hello from the device #2"                 "gateway: decrypted the device's records"

echo; echo "== 12. PQ KEM + classical signatures with the PQ-signature device build (fixture gateway)"
run_case c12 "$T/gateway_fixture" PQ "$T/l2_device_pc_both" X=1
has "$T/c12.dev.log" "KEM: ML-KEM-768"                          "device: ML-KEM-768"
has "$T/c12.dev.log" "signatures: Ed25519"                      "device: Ed25519 (what was proposed)"
has "$T/c12.gw.log"  "hello from the device #2"                 "gateway: decrypted the device's records"

echo; echo "== 13. tamper: strip the PQ signature bit (supported_sig 0x03 -> 0x01) while PQ is mandatory"
run_case c13 "$T/gateway" PQ "$T/l2_device_pc_tamper_both" TAMPER_HELLO_SIG=01
has   "$T/c13.dev.log" "\[TAMPER\] GatewayHello.supported_sig" "attacker changed supported_sig in flight"
has   "$T/c13.gw.log"  "GW_ERR_PEER_SIG_CAP"                    "gateway: refuses instead of falling back to Ed25519"
hasnt "$T/c13.gw.log"  "HANDSHAKE COMPLETE"                     "gateway: no session established"
why "$T/c13.gw.log" "GW_ERR_PEER"

echo; echo "== 14. tamper: supported_sig 0x03 -> 0x01, classical recommended"
run_case c14 "$T/gateway" CLASSICAL "$T/l2_device_pc_tamper_both" TAMPER_HELLO_SIG=01
has   "$T/c14.dev.log" "\[TAMPER\] GatewayHello.supported_sig" "attacker changed supported_sig in flight"
hasnt "$T/c14.gw.log"  "HANDSHAKE COMPLETE"                     "gateway: handshake did NOT complete"
hasnt "$T/c14.dev.log" "handshake completed"                    "device: handshake did NOT complete"
has   "$T/c14.gw.log"  "does not verify|FAILED|Handshake failed" "failure reason is logged (transcripts differ)"
why "$T/c14.gw.log" "does not verify|FAILED"

echo; echo "== 15. tamper: proposed_sig PQ(1) -> classical(0) in the ServerHello, PQ proposed"
run_case c15 "$T/gateway" PQ "$T/l2_device_pc_tamper_both" TAMPER_SERVER_SIG=0
has   "$T/c15.dev.log" "\[TAMPER\] ServerHello.proposed_sig"   "attacker changed proposed_sig in flight"
has   "$T/c15.gw.log"  "GW_ERR_CONFIRM_SIG_MISMATCH"            "gateway: the device confirmed Ed25519 but ML-DSA-65 was proposed -> abort"
hasnt "$T/c15.gw.log"  "HANDSHAKE COMPLETE"                     "gateway: handshake did NOT complete"
why "$T/c15.gw.log" "GW_ERR_CONFIRM"

echo; echo "== 16. tamper: proposed_sig classical(0) -> PQ(1) toward a device that offers Ed25519 only (fixture gateway)"
run_case c16 "$T/gateway_fixture" PQ "$T/l2_device_pc_tamper_pq" TAMPER_SERVER_SIG=1
has   "$T/c16.dev.log" "signature mode we did not offer"        "device: refuses a signature mode it did not offer (clear error)"
has   "$T/c16.dev.log" "handshake FAILED: gateway proposed a mode this build did not offer" "device: names the reason"
hasnt "$T/c16.gw.log"  "HANDSHAKE COMPLETE"                     "gateway: handshake did NOT complete"
why "$T/c16.dev.log" "did not offer"

echo; echo "== 17. a PQ certificate crosses the L2 stream as one message (case 10 log)"
has "$T/c10.gw.log" "MSG_SIGNED_CERTIFICATE .*5[0-9][0-9][0-9] B payload" "a ~5.4 KB ML-DSA-65 certificate crossed the L2 stream in one message"

echo
if [ "$fail" = 0 ]; then echo "test-l2-e2e-pq: ALL PASSED"; else echo "test-l2-e2e-pq: FAILURES (logs in $T)"; fi
exit "$fail"

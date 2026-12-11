#!/bin/sh
# The device (ESP32) handshake client <-> the real gateway, over the layer-2 transport
# (make test-l2-e2e). Run from the repo root. Needs no root and no hardware: the two
# nodes talk through the l2_link pump over AF_UNIX datagrams ("unix:OWN,PEER"), which
# uses exactly the same stream protocol as raw Ethernet frames (EtherType 0x88B5).
# The device client is session-management/device_session.c built from the same wolfCrypt
# sources and settings as the ESP32 firmware, so this exercises the code that goes on the board.
#
# Env (set by the Makefile): same as scripts/test_e2e.sh, plus L2_SRCS.
set -u

T=build/test-l2-e2e
rm -rf "$T"; mkdir -p "$T"
fail=0
ok()  { printf '  PASS  %s\n' "$1"; }
bad() { printf '  FAIL  %s\n' "$1"; fail=1; }
has() { if grep -q "$2" "$1"; then ok "$3"; else bad "$3"; fi; }

echo "== enrolling a CA, gateway and device (client) in $T"
env $CA_ENV ./ca_tool init --pki-dir "$T/pki" --no-passphrase </dev/null >/dev/null 2>&1 || { echo "ca_tool init failed"; exit 1; }
for n in gateway client; do
    ./ca_tool keygen --node $n --pki-dir "$T/pki" >/dev/null || exit 1
    env $CA_ENV ./ca_tool sign "$T/pki/$n.csr" --pki-dir "$T/pki" --assume-yes >/dev/null 2>&1 || exit 1
    ./ca_tool embed --node $n --pki-dir "$T/pki" --gen-dir "$T/gen" >/dev/null || exit 1
done

echo "== building the gateway with --l2"
$CC $CFLAGS $INCLUDES -I"$T/gen" -I"$T/gen/gateway" -o "$T/gateway" apps/gateway.c $L2_SRCS \
    $CRYPTO_SRCS $TRUST_CORE_SRCS $TRUST_ANCHOR_SRC $TRUST_PORT_SRC $TRUST_CAPI_SRCS $RISK_SRCS $LIBDIRS $LDFLAGS || { echo "gateway build failed"; exit 1; }

echo "== building the wolfCrypt-only device client (the ESP32's code) for the PC"
# Same wolfCrypt sources and settings as the ESP32 component (wolfcrypt_min/), compiled straight in.
WC_SRCS=""
for n in $(grep -E '^[a-z0-9_]+$' wolfcrypt_min/sources.txt); do WC_SRCS="$WC_SRCS $WOLFSSL_ROOT/wolfcrypt/src/$n.c"; done
$CC -std=c11 -O1 -w -D_GNU_SOURCE -DWOLFSSL_USER_SETTINGS -I. -I./session-management -I./risk/include -I./Crypto/include \
    -I./firmware/esp32_console/components/wolfcrypt_min/include -I./wolfcrypt_min -I"$WOLFSSL_ROOT" -I"$T/gen" -I"$T/gen/client" \
    -o "$T/l2_device_pc" tools/l2_device_pc.c session-management/device_session.c risk/src/wire/rv2_wire_codec.c Crypto/src/crypto_api_wolf.c \
    session-management/l2_link.c session-management/l2_stream.c trust/src/cert_verify.c \
    $TRUST_CORE_SRCS $TRUST_ANCHOR_SRC $TRUST_PORT_SRC trust/src/trust_backend_wolfssl.c $WC_SRCS \
    -lm -lpthread || { echo "device client build failed"; exit 1; }

# the gateway's risk engine needs the device's signed manifest (bound to its certificate name)
sh scripts/rv2_test_manifest.sh "$T/rv2" Client-Node-01 bedside-monitor '"device-heartbeat", "time-sync"' || exit 1
RISK="--manifest $T/rv2/Client-Node-01.json --manifest-issuer-pk $T/rv2/issuer.pk --jev-work $T/rv2/jev"

echo "== the device client (wolfCrypt only) <-> the real gateway, over layer 2"
DG="$T/dgw.sock"; DD="$T/ddev.sock"
PQ_PKI_DIR="$T/pki" timeout 25 "$T/gateway" --l2 "unix:$DG,$DD" $RISK >"$T/gateway_dev.log" 2>&1 &
gw=$!
sleep 1
PQ_PKI_DIR="$T/pki" timeout 20 "$T/l2_device_pc" "unix:$DD,$DG" 3 >"$T/device.log" 2>&1
kill $gw 2>/dev/null; wait $gw 2>/dev/null
has "$T/device.log"         "HANDSHAKE COMPLETE"                       "device: handshake completed"
has "$T/gateway_dev.log"    "HANDSHAKE COMPLETE"                       "gateway: handshake completed with the device"
has "$T/gateway_dev.log"    "verified against baked-in CA public key"  "gateway: device cert verified (CN Client-Node-01)"
has "$T/gateway_dev.log"    "proved possession"                        "gateway: device proved possession of its key"
has "$T/gateway_dev.log"    "hello from the device #2"                 "gateway: decrypted the device's records"

echo
if [ "$fail" = 0 ]; then echo "test-l2-e2e: ALL PASSED"; else echo "test-l2-e2e: FAILURES (logs in $T)"; fi
exit "$fail"

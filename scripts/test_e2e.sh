#!/bin/sh
# End-to-end check of the build-time trust (make test-e2e). Run from the repo root.
#
# In a scratch dir: create a CA, enroll server + gateway (auto-approved with
# --assume-yes; the human prompt is exercised by hand, see README), embed their
# trust, build both nodes, and then
#   1. run a real Gateway <-> Server handshake over loopback and check that each
#      side verified the other's cert against its baked-in CA key and that the
#      CertVerify proofs and Finished HMACs went through;
#   2. check the nodes refuse to start with a missing / mismatched secret key;
#   3. (needs python3) run scripts/test_rogue_peers.py: rogue peers presenting a
#      foreign-CA cert, a wrong-CN cert, or a cert without its key are rejected.
#
# Env (set by the Makefile): CC CFLAGS CA_ENV INCLUDES SERVER_INCLUDES LIBDIRS
#   LDFLAGS CRYPTO_SRCS RISK_SRCS TRUST_CORE_SRCS TRUST_ANCHOR_SRC TRUST_PORT_SRC TRUST_CAPI_SRCS L2_SRCS
set -u

T=build/test-e2e
PORT=${TEST_E2E_PORT:-19950}
rm -rf "$T"; mkdir -p "$T"
fail=0
ok()  { printf '  PASS  %s\n' "$1"; }
bad() { printf '  FAIL  %s\n' "$1"; fail=1; }
has() { if grep -q "$2" "$1"; then ok "$3"; else bad "$3"; fi; }

echo "== enrolling a CA, server and gateway in $T (foreign CA too, for the negative runs)"
for pki in pki foreign; do
    env $CA_ENV ./ca_tool init --pki-dir "$T/$pki" --no-passphrase </dev/null >/dev/null 2>&1 || { echo "ca_tool init failed"; exit 1; }
    for n in server gateway; do
        ./ca_tool keygen --node $n --pki-dir "$T/$pki" >/dev/null || exit 1
        env $CA_ENV ./ca_tool sign "$T/$pki/$n.csr" --pki-dir "$T/$pki" --assume-yes >/dev/null 2>&1 || exit 1
    done
done
for n in server gateway; do
    ./ca_tool embed --node $n --pki-dir "$T/pki" --gen-dir "$T/gen" >/dev/null || exit 1
done

echo "== building server and gateway with that trust baked in"
$CC $CFLAGS $SERVER_INCLUDES -I"$T/gen" -I"$T/gen/server" -o "$T/server" apps/server.c \
    ${L2_SRCS:-} $CRYPTO_SRCS $TRUST_CORE_SRCS $TRUST_ANCHOR_SRC $TRUST_PORT_SRC $TRUST_CAPI_SRCS $RISK_SRCS $LIBDIRS $LDFLAGS || { echo "server build failed"; exit 1; }
$CC $CFLAGS $INCLUDES -I"$T/gen" -I"$T/gen/gateway" -o "$T/gateway" apps/gateway.c \
    ${L2_SRCS:-} $CRYPTO_SRCS $TRUST_CORE_SRCS $TRUST_ANCHOR_SRC $TRUST_PORT_SRC $TRUST_CAPI_SRCS $RISK_SRCS $LIBDIRS $LDFLAGS || { echo "gateway build failed"; exit 1; }

# the gateway's risk engine needs the server's signed manifest (bound to its certificate name)
sh scripts/rv2_test_manifest.sh "$T/rv2" Server-Node-01 cloud-server '"device-heartbeat"' || exit 1
RISK="--manifest $T/rv2/Server-Node-01.json --manifest-issuer-pk $T/rv2/issuer.pk --jev-work $T/rv2/jev"

echo "== 1. handshake over loopback"
PQ_PKI_DIR="$T/pki" timeout 12 "$T/server" "$PORT" --open-stream firmware-image-download >"$T/server.log" 2>&1 &
srv=$!
sleep 1
PQ_PKI_DIR="$T/pki" timeout 6 "$T/gateway" 127.0.0.1 "$PORT" $RISK >"$T/gateway.log" 2>&1
kill $srv 2>/dev/null; wait $srv 2>/dev/null
for side in server gateway; do
    has "$T/$side.log" "HANDSHAKE COMPLETE"                       "$side: handshake completed"
    has "$T/$side.log" "verified against baked-in CA public key"  "$side: peer cert verified against the baked-in CA key"
    has "$T/$side.log" "proved possession"                        "$side: peer proved possession of its cert's key"
done
has "$T/server.log"  "STREAM_ACCEPT"                              "server: its stream accepted by the gateway's risk engine"
has "$T/gateway.log" "stream 2147483649 (seq="                   "gateway: encrypted data flowed on the stream"

echo "== 2. nodes fail fast without a matching identity"
mkdir -p "$T/empty"
if PQ_PKI_DIR="$T/empty" timeout 5 "$T/server" "$((PORT + 1))" >"$T/out.txt" 2>&1; then bad "server started with no key files"; else ok "server refuses to start with no key files"; fi
if PQ_PKI_DIR="$T/foreign" timeout 5 "$T/gateway" 127.0.0.1 "$((PORT + 1))" $RISK >"$T/out.txt" 2>&1; then
    bad "gateway started with another enrollment's key"
else
    has "$T/out.txt" "does not match the baked" "gateway refuses to start when its key does not match the baked cert"
fi

echo "== 3. rogue peers"
if command -v python3 >/dev/null 2>&1; then
    GATEWAY_ARGS="$RISK" python3 scripts/test_rogue_peers.py "$T/server" "$T/gateway" "$T/pki" "$T/foreign" "$((PORT + 10))" || fail=1
else
    echo "  (skipped: python3 not found)"
fi

echo
if [ "$fail" = 0 ]; then echo "test-e2e: ALL PASSED"; else echo "test-e2e: FAILURES"; fi
exit "$fail"

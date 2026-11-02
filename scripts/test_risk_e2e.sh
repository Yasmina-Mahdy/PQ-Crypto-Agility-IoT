#!/bin/sh
# The hybrid risk model end to end through the REAL gateway / server binaries (make test-risk-e2e). Run from the repo root.
#
# JEV classifies the data; the registry and rho decide the mode. In a scratch dir: a CA, the gateway, a server and a
# device (server.c in its --l2 device role, built with the device's certificate), an issuer key that signs the
# device / server manifests, and the MOCK Jev server (a keyword fake, NOT the model). Then:
#   A. device with the stream layer: a known stream is decided by registry + rho (Classical, accepted); an "undefined"
#      stream is labelled by enroll_type.py (mock Jev), added to the registry, decided PQ by rho, and the session is
#      escalated to PQ live before that stream gets data;
#   B. JEV down: B1 refuse + queue the labelling job (default), B2 PQ for now, B3 hold and retry; the queued job labels the type when JEV is back;
#   C. device firmware without the stream layer: the session starts at the highest mode over its manifest's types (PQ);
#   D. a manifest signed for another device is refused (bound to the authenticated certificate name);
#   E. no manifest at all: the gateway refuses to run (fail closed);
#   F. gateway <-> server over TCP: a server-opened stream is decided by registry + rho.
# Never contacts a real JEV: only 127.0.0.1:$MOCK_PORT.
#
# Env (set by the Makefile): CC CFLAGS CA_ENV INCLUDES SERVER_INCLUDES LIBDIRS LDFLAGS CRYPTO_SRCS RISK_SRCS
#   TRUST_CORE_SRCS TRUST_ANCHOR_SRC TRUST_PORT_SRC TRUST_CAPI_SRCS L2_SRCS
set -u

T=build/test-risk-e2e
PORT=${TEST_RISK_PORT:-19960}
MOCK_PORT=${MOCK_PORT:-18792}
rm -rf "$T"; mkdir -p "$T"
fail=0
ok()  { printf '  PASS  %s\n' "$1"; }
bad() { printf '  FAIL  %s\n' "$1"; fail=1; }
has() { if grep -q "$2" "$1"; then ok "$3"; else bad "$3"; fi; }
hasnt() { if grep -q "$2" "$1"; then bad "$3"; else ok "$3"; fi; }
wait_port() { i=0; until python3 -c "import socket;socket.create_connection(('127.0.0.1',$1),0.5)" 2>/dev/null; do i=$((i+1)); [ $i -gt 100 ] && return 1; sleep 0.1; done; }

echo "== enrolling a CA, the gateway, a server and a device (client) in $T"
env $CA_ENV ./ca_tool init --pki-dir "$T/pki" --no-passphrase </dev/null >/dev/null 2>&1 || { echo "ca_tool init failed"; exit 1; }
for n in server gateway client; do
    ./ca_tool keygen --node $n --pki-dir "$T/pki" >/dev/null || exit 1
    env $CA_ENV ./ca_tool sign "$T/pki/$n.csr" --pki-dir "$T/pki" --assume-yes >/dev/null 2>&1 || { echo "ca_tool sign $n failed (PQ certs need OpenSSL >= 3.5 or oqsprovider)"; exit 1; }
    ./ca_tool embed --node $n --pki-dir "$T/pki" --gen-dir "$T/gen" >/dev/null || exit 1
done

echo "== building the gateway, the server and the device"
$CC $CFLAGS $INCLUDES -I"$T/gen" -I"$T/gen/gateway" -o "$T/gateway" gateway.c \
    $L2_SRCS $CRYPTO_SRCS $TRUST_CORE_SRCS $TRUST_ANCHOR_SRC $TRUST_PORT_SRC $TRUST_CAPI_SRCS $RISK_SRCS $LIBDIRS $LDFLAGS || { echo "gateway build failed"; exit 1; }
for n in server client; do
    out=$T/server; [ $n = client ] && out=$T/device
    $CC $CFLAGS $SERVER_INCLUDES -I"$T/gen" -I"$T/gen/$n" -o "$out" server.c \
        $L2_SRCS $CRYPTO_SRCS $TRUST_CORE_SRCS $TRUST_ANCHOR_SRC $TRUST_PORT_SRC $TRUST_CAPI_SRCS $RISK_SRCS $LIBDIRS $LDFLAGS || { echo "$n build failed"; exit 1; }
done

echo "== manifests: an issuer key, signed manifests for the device and the server"
./rv2_manifest_tool keygen "$T/issuer" >/dev/null || exit 1
TODAY=$(date -u +%Y-%m-%d); NEXT=$(date -u -d '+1 year' +%Y-%m-%d 2>/dev/null || echo 2099-01-01)
manifest() {   # out device_id device_class "type","type"
    cat > "$T/m.json" <<EOF
{ "device_id": "$2", "device_class": "$3", "certificate_serial": "bound-by-name", "stream_types": [$4],
  "registry_version": "2026-10-29-proposed", "issued_by": "test-issuer", "issued_on": "$TODAY", "expires_on": "$NEXT", "signature": "x" }
EOF
    ./rv2_manifest_tool sign "$T/issuer.sk" "$T/m.json" > "$1" || { echo "manifest signing failed"; exit 1; }
}
manifest "$T/device.json"   "Client-Node-01" "bedside-monitor" '"device-heartbeat", "patient-vitals-numerics"'
manifest "$T/device_cls.json" "Client-Node-01" "bedside-monitor" '"device-heartbeat", "time-sync"'
manifest "$T/other.json"    "device-someone-else" "bedside-monitor" '"device-heartbeat"'
manifest "$T/server.json"   "Server-Node-01" "cloud-server" '"device-heartbeat"'
RISK="--manifest-issuer-pk $T/issuer.pk --jev-script tools/risk_v2/jev/enroll_type.py --jev-python python3 --jev-retry 1"

start_mock() { python3 tools/risk_v2/jev/mock_jev_server.py --port "$MOCK_PORT" >"$T/mock.log" 2>&1 & MOCK=$!; wait_port "$MOCK_PORT" || { echo "mock Jev did not start"; exit 1; }; }
MOCK=
trap '[ -n "$MOCK" ] && kill $MOCK 2>/dev/null' EXIT
export JEV_URL="http://127.0.0.1:$MOCK_PORT/v1/systemone" PYTHONDONTWRITEBYTECODE=1 PQ_LOG_BRIEF=1

l2_pair() {   # name gateway-args -- device-args ; runs both over unix layer 2 for a few seconds
    name=$1; shift; secs=$1; shift
    gargs=""; while [ "$1" != "--" ]; do gargs="$gargs $1"; shift; done; shift
    G="$T/$name.g.sock"; D="$T/$name.d.sock"
    PQ_PKI_DIR="$T/pki" timeout "$secs" "$T/gateway" --l2 "unix:$G,$D" $gargs >"$T/$name.gw.log" 2>&1 &
    gw=$!
    sleep 1
    PQ_PKI_DIR="$T/pki" timeout "$((secs - 1))" "$T/device" --l2 "unix:$D,$G" "$@" >"$T/$name.dev.log" 2>&1
    kill $gw 2>/dev/null; wait $gw 2>/dev/null
}

echo "== A. stream-layer device: a known stream and an \"undefined\" one (mock Jev up)"
start_mock
l2_pair a 25 --manifest "$T/device.json" $RISK --jev-work "$T/jev_a" -- \
    --open-stream device-heartbeat --open-undefined "oxygen-saturation-trend:bedside monitor:spo2,heart_rate,patient_id:ICU"
has "$T/a.gw.log"  "Stream layer active"                              "A gateway: stream layer active with a WIRE_CAP_STREAMS peer"
has "$T/a.gw.log"  "Risk engine recommends KEM=Classical"             "A gateway: starts Classical (streams decide)"
has "$T/a.dev.log" "STREAM_ACCEPT id=1"                               "A device: known stream device-heartbeat accepted (registry + rho: Classical)"
has "$T/a.gw.log"  "proposed 'oxygen-saturation-trend') -> JEV"       "A gateway: the \"undefined\" stream went to JEV"
has "$T/a.gw.log"  "labelled, registry updated"                       "A gateway: JEV label applied to the registry"
has "$T/a.gw.log"  "a stream needs PQ"                                "A gateway: rho says PQ -> live escalation"
has "$T/a.gw.log"  "New session keys active"                          "A gateway: rekeyed to PQ"
has "$T/a.dev.log" "STREAM_ACCEPT id=2"                               "A device: the labelled stream accepted after the escalation"
has "$T/a.gw.log"  "stream 1 (seq="                                   "A gateway: data flowed on the accepted stream"
ls "$T/jev_a"/registry-*.json >/dev/null 2>&1 && ok "A new registry file written by the enrolment" || bad "A new registry file written by the enrolment"
kill $MOCK 2>/dev/null; wait $MOCK 2>/dev/null; MOCK=

jev_late() { ( sleep "$1"; python3 tools/risk_v2/jev/mock_jev_server.py --port "$MOCK_PORT" >"$T/mock_late.log" 2>&1 ) & late=$!; }
jev_stop() { pkill -f "mock_jev_server.py --port $MOCK_PORT" 2>/dev/null; kill $late 2>/dev/null; sleep 0.3; }

echo "== B1. JEV down, --jev-down queue (default): refuse the stream, queue the labelling job"
jev_late 6
l2_pair b1 25 --manifest "$T/device.json" $RISK --jev-work "$T/jev_b1" --     --open-undefined "infusion-dose-trend:infusion pump:drug_name,rate,patient_id:Oncology"
jev_stop
has "$T/b1.gw.log"  "JEV down — stream refused, labelling job queued"  "B1 gateway: JEV down -> stream refused, job queued"
has "$T/b1.dev.log" "STREAM_REFUSE id=1 reason=label_unavailable"      "B1 device: told label_unavailable"
has "$T/b1.gw.log"  "JEV is back — labelled, registry updated"         "B1 gateway: queued job labelled once JEV came up"
ls "$T/jev_b1"/registry-*.json >/dev/null 2>&1 && ok "B1 registry learned the type" || bad "B1 registry learned the type"

echo "== B2. JEV down, --jev-down pq: PQ for now, job queued"
l2_pair b2 20 --manifest "$T/device.json" $RISK --jev-work "$T/jev_b2" --jev-down pq --     --open-undefined "ward-bed-occupancy:bed sensor:bed_id,occupied,patient_id:Ward"
has "$T/b2.gw.log"  "PQ for now"                                       "B2 gateway: stream PQ-required until JEV is back"
has "$T/b2.gw.log"  "a stream needs PQ"                                "B2 gateway: session escalated to PQ"
has "$T/b2.dev.log" "STREAM_ACCEPT id=1"                               "B2 device: stream accepted under PQ"

echo "== B3. JEV down, --jev-down hold: stream held (no data) and retried, then labelled"
jev_late 6
l2_pair b3 30 --manifest "$T/device.json" $RISK --jev-work "$T/jev_b3" --jev-down hold --     --open-undefined "infusion-dose-trend:infusion pump:drug_name,rate,patient_id:Oncology"
jev_stop
has   "$T/b3.gw.log"  "JEV unavailable"                                "B3 gateway: JEV down -> stream held, request queued"
has   "$T/b3.gw.log"  "(retry)"                                        "B3 gateway: the request was retried"
hasnt "$T/b3.dev.log" "STREAM_REFUSE id=1"                             "B3 device: not refused while JEV was down"
has   "$T/b3.gw.log"  "labelled, registry updated"                     "B3 gateway: labelled once JEV came up"
has   "$T/b3.dev.log" "STREAM_ACCEPT id=1"                             "B3 device: accepted after the label"

echo "== C. device firmware without the stream layer: highest mode over its manifest's types"
l2_pair c 12 --manifest "$T/device.json" $RISK --jev-work "$T/jev_c" -- --no-streams
has "$T/c.gw.log"  "manifest stream patient-vitals-numerics"          "C gateway: every manifest type evaluated"
has "$T/c.gw.log"  "Risk engine recommends KEM=PQ"                    "C gateway: PQ from the most sensitive manifest type"
has "$T/c.gw.log"  "no stream layer"                                  "C gateway: no stream layer with this peer"
has "$T/c.gw.log"  "HANDSHAKE COMPLETE"                               "C gateway: handshake completed"
l2_pair c2 12 --manifest "$T/device_cls.json" $RISK --jev-work "$T/jev_c2" -- --no-streams
has "$T/c2.gw.log" "Risk engine recommends KEM=Classical"             "C gateway: Classical when every manifest type is Classical"

echo "== D. a manifest signed for another device is refused"
l2_pair d 10 --manifest "$T/other.json" $RISK --jev-work "$T/jev_d" -- --open-stream device-heartbeat
has   "$T/d.gw.log"  "manifest is for 'device-someone-else'"          "D gateway: manifest not bound to this certificate -> refused"
hasnt "$T/d.dev.log" "STREAM_ACCEPT"                                  "D device: nothing accepted"

echo "== E. no manifest: fail closed"
if PQ_PKI_DIR="$T/pki" timeout 5 "$T/gateway" 127.0.0.1 "$PORT" >"$T/e.log" 2>&1; then bad "E gateway ran without a manifest"
else has "$T/e.log" "needs the peer's signed manifest" "E gateway refuses to run without a manifest"; fi

echo "== F. gateway <-> server over TCP: a server-opened stream"
PQ_PKI_DIR="$T/pki" timeout 12 "$T/server" "$PORT" --open-stream firmware-image-download >"$T/f.srv.log" 2>&1 &
srv=$!
sleep 1
PQ_PKI_DIR="$T/pki" timeout 8 "$T/gateway" 127.0.0.1 "$PORT" --manifest "$T/server.json" $RISK --jev-work "$T/jev_f" >"$T/f.gw.log" 2>&1
kill $srv 2>/dev/null; wait $srv 2>/dev/null
has "$T/f.gw.log"  "HANDSHAKE COMPLETE"                               "F gateway: handshake completed"
has "$T/f.gw.log"  "Stream layer active"                              "F gateway: stream layer active"
has "$T/f.srv.log" "STREAM_ACCEPT id=2147483649"                      "F server: its firmware stream accepted (registry + rho)"

echo
if [ "$fail" = 0 ]; then echo "test-risk-e2e: ALL PASSED"; else echo "test-risk-e2e: FAILURES (logs in $T)"; fi
exit "$fail"

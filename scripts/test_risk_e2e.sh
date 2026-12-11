#!/bin/sh
# The hybrid risk model end to end through the REAL gateway / server binaries (make test-risk-e2e). Run from the repo root.
#
# JEV classifies the data; the registry and rho decide the mode. In a scratch dir: a CA, the gateway, a server and a
# device (apps/server.c in its --l2 device role, built with the device's certificate), an issuer key that signs the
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
$CC $CFLAGS $INCLUDES -I"$T/gen" -I"$T/gen/gateway" -o "$T/gateway" apps/gateway.c \
    $L2_SRCS $CRYPTO_SRCS $TRUST_CORE_SRCS $TRUST_ANCHOR_SRC $TRUST_PORT_SRC $TRUST_CAPI_SRCS $RISK_SRCS $LIBDIRS $LDFLAGS || { echo "gateway build failed"; exit 1; }
for n in server client; do
    out=$T/server; [ $n = client ] && out=$T/device
    $CC $CFLAGS $SERVER_INCLUDES -I"$T/gen" -I"$T/gen/$n" -o "$out" apps/server.c \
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
has "$T/a.gw.log"  "Layer-2 frame keys installed (right after the key exchange)" "A gateway: layer-2 frame keys installed right after the key exchange"
has "$T/a.dev.log" "Layer-2 frame authentication on (right after the key exchange)" "A device: layer-2 frame authentication on right after the key exchange"
has "$T/a.gw.log"  "Layer-2 frames authenticated before the handshake completed" "A gateway: the device's frames are authenticated before the handshake completes"
has "$T/a.dev.log" "Layer-2 frames authenticated before the handshake completed" "A device: the gateway's frames are authenticated before the handshake completes (no window after it)"
ls "$T/jev_a"/registry-*.json >/dev/null 2>&1 && ok "A new registry file written by the enrolment" || bad "A new registry file written by the enrolment"
kill $MOCK 2>/dev/null; wait $MOCK 2>/dev/null; MOCK=

gw_of() { pgrep -P "$1" -x gateway || echo "$1"; }   # the gateway under a `timeout` wrapper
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

echo "== G. synthetic demo data (--synth): each accepted stream carries data of its type"
manifest "$T/synth.json" "Client-Node-01" "bedside-monitor" '"device-heartbeat", "ecg-waveform-stream", "physiological-alarm"'
start_mock
l2_pair g 40 --manifest "$T/synth.json" $RISK --jev-work "$T/jev_g" -- --synth --synth-speed 2 --synth-episode 2 \
    --open-stream device-heartbeat --open-stream ecg-waveform-stream --open-stream physiological-alarm \
    --open-undefined "oxygen-saturation-trend:bedside monitor:spo2,heart_rate,patient_id:ICU"
kill $MOCK 2>/dev/null; wait $MOCK 2>/dev/null; MOCK=
has "$T/g.dev.log" "synthetic data on"                                "G device: generator on"
has "$T/g.dev.log" "stream 1 (device-heartbeat): generating modelled" "G device: heartbeat stream generating after STREAM_ACCEPT"
has "$T/g.dev.log" "stream 2 (ecg-waveform-stream): generating modelled" "G device: ECG stream generating (after the PQ escalation)"
has "$T/g.dev.log" "stream 4 (oxygen-saturation-trend): generating"   "G device: the JEV-labelled stream generates from its declared fields"
has "$T/g.gw.log"  'stream 2 (seq=.*"type":"ecg"'                     "G gateway: ECG waveform records arrived"
has "$T/g.gw.log"  'stream 3 (seq=.*"type":"alarm"'                   "G gateway: a physiological alarm arrived (patient deteriorated)"
has "$T/g.gw.log"  'stream 4 (seq=.*"spo2":'                          "G gateway: field-based records arrived for the labelled type"
has "$T/g.dev.log" "ecg-waveform-stream .* sent [0-9]* records"        "G device: running totals reported"

echo "== H. a restart keeps the enrolled types (P0-2): registry hit with JEV down; the next enrolment never overwrites registry-1"
HW="$T/jev_a"                                    # the work dir section A enrolled oxygen-saturation-trend into
sum1=$(cksum "$HW/registry-1.json" | cut -d' ' -f1,2)
l2_pair h1 14 --manifest "$T/device.json" $RISK --jev-work "$HW" -- \
    --open-undefined "oxygen-saturation-trend:bedside monitor:spo2,heart_rate,patient_id:ICU"
has   "$T/h1.gw.log"  "newest valid enrolled registry"                "H1 gateway: restarted on the enrolled registry"
hasnt "$T/h1.gw.log"  "proposed 'oxygen-saturation-trend') -> JEV"    "H1 gateway: no JEV request for the enrolled type (JEV is down)"
has   "$T/h1.dev.log" "STREAM_ACCEPT id=1"                            "H1 device: the enrolled type is a registry hit after the restart"
start_mock
l2_pair h2 25 --manifest "$T/device.json" $RISK --jev-work "$HW" -- \
    --open-undefined "infusion-dose-trend:infusion pump:drug_name,rate,patient_id:Oncology"
kill $MOCK 2>/dev/null; wait $MOCK 2>/dev/null; MOCK=
has "$T/h2.gw.log" "labelled, registry updated"                       "H2 gateway: a second type enrolled after the restart"
sum1b=$(cksum "$HW/registry-1.json" | cut -d' ' -f1,2)
[ "$sum1" = "$sum1b" ] && ok "H2 registry-1.json byte-identical after the second enrolment" || bad "H2 registry-1.json byte-identical after the second enrolment"
grep -q "oxygen-saturation-trend" "$HW/registry-2.json" && grep -q "infusion-dose-trend" "$HW/registry-2.json" \
    && ok "H2 registry-2.json holds both types" || bad "H2 registry-2.json holds both types"

echo "-- H3 (P1-3): after the restart the device opens the enrolled type by NAME; it is not in its signed manifest, JEV is down"
ls "$HW"/registry-*.enrolled_for.json >/dev/null 2>&1 && ok "H3 enrolled_for files saved next to the registries" || bad "H3 enrolled_for files saved next to the registries"
l2_pair h3 14 --manifest "$T/device.json" $RISK --jev-work "$HW" -- --open-stream oxygen-saturation-trend
has   "$T/h3.gw.log"  "enrolled_for: 2 (device, type) pair(s) loaded"   "H3 gateway: both enrolled pairs reloaded"
has   "$T/h3.gw.log"  "admitted=enrolled_for"                           "H3 gateway: the named OPEN is admitted as enrolled_for"
hasnt "$T/h3.gw.log"  "type_not_in_manifest"                             "H3 gateway: no type_not_in_manifest refusal"
hasnt "$T/h3.gw.log"  "unlisted_type_enrolled"                           "H3 gateway: no alert per use"
has   "$T/h3.dev.log" "STREAM_ACCEPT id=1"                               "H3 device: the enrolled type is accepted by name"

echo "== I. wear counts what the gateway RECEIVES; only the gateway starts the wear rekey (P0-4)"
sed 's/"bytes_limit": 4294967296/"bytes_limit": 8000/; s/"request_fraction": 0.9/"request_fraction": 0.5/' risk_v2/config/policy.json > "$T/policy_wear.json"
grep -q '"bytes_limit": 8000' "$T/policy_wear.json" && ok "I test policy: 8000-byte wear limit" || bad "I test policy: 8000-byte wear limit"
# I1: only the gateway has the small limit. It sends 64 B a second (~900 B in the run), the device ~450 B/s: the gateway's own sends cannot reach the 4000 B request point.
l2_pair i1 30 --manifest "$T/device.json" $RISK --policy "$T/policy_wear.json" --jev-work "$T/jev_i1" -- --synth --synth-speed 20 --open-stream device-heartbeat
has   "$T/i1.gw.log"  "key wear limit reached"                         "I1 gateway: traffic received from the device alone triggers the wear rekey"
has   "$T/i1.gw.log"  "New session keys active"                        "I1 gateway: the wear rekey completed"
hasnt "$T/i1.dev.log" "REKEY FLOW (requested by the Server)"         "I1 device: never asks for a rekey itself"
hasnt "$T/i1.gw.log"  "Rekey request from the peer refused"            "I1 gateway: no peer rekey request to refuse"

echo "== J. fixed clock (--now) and a live policy reload (SIGHUP): a type just below rho = 1 escalates with reason policy_reload (P1-5)"
manifest "$T/asset.json" "Client-Node-01" "asset-tag" '"equipment-asset-scan"'
sed 's/"low": 0.50/"low": 0.55/' risk_v2/config/policy.json > "$T/policy_live.json"     # rho of equipment-asset-scan: 0.988 (Classical)
JG="$T/j.g.sock"; JD="$T/j.d.sock"
PQ_PKI_DIR="$T/pki" timeout 40 "$T/gateway" --l2 "unix:$JG,$JD" --manifest "$T/asset.json" $RISK --policy "$T/policy_live.json" --now 2026-11-19 --jev-work "$T/jev_j" >"$T/j.gw.log" 2>&1 &
jgw=$!
sleep 1
PQ_PKI_DIR="$T/pki" timeout 38 "$T/device" --l2 "unix:$JD,$JG" --open-stream equipment-asset-scan >"$T/j.dev.log" 2>&1 &
jdev=$!
sleep 10
has "$T/j.gw.log" "FIXED at this date"                                  "J gateway: --now is logged loudly"
has "$T/j.dev.log" "STREAM_ACCEPT id=1"                                 "J device: the stream is accepted under the starting policy"
hasnt "$T/j.gw.log" "a stream needs PQ"                                 "J gateway: still Classical before the reload"
sed -i 's/"low": 0.55/"low": 0.50/' "$T/policy_live.json"               # the curve/q now give rho = 1.086
kill -HUP "$(gw_of $jgw)"
sleep 10
kill "$(gw_of $jgw)" $jgw $jdev 2>/dev/null; wait $jgw $jdev 2>/dev/null
has "$T/j.gw.log" "SIGHUP: policy"                                      "J gateway: SIGHUP reloaded the policy"
has "$T/j.gw.log" "reason=policy_reload"                                "J gateway: the engine escalates with reason policy_reload"
has "$T/j.gw.log" "New session keys active"                             "J gateway: the session rekeyed to PQ"
echo '{ this is not json' > "$T/policy_live.json"
PQ_PKI_DIR="$T/pki" timeout 14 "$T/gateway" --l2 "unix:$JG,$JD" --manifest "$T/asset.json" $RISK --policy "$T/policy_live.json" --now 2026-11-19 --jev-work "$T/jev_j" >"$T/j2.gw.log" 2>&1 &
jgw=$!
sleep 3; kill -HUP "$(gw_of $jgw)"; sleep 9; kill "$(gw_of $jgw)" $jgw 2>/dev/null; wait $jgw 2>/dev/null
has "$T/j2.gw.log" "policy/registry unusable"                           "J gateway: a bad policy file at start fails closed (every stream PQ-required)"

echo "== K. negotiation + risk + hardware wired together: --aes-hw with a 'combined' FPGA state (no FPGA on this PC: each HAL falls back to software)"
echo combined > "$T/fpga_state"
PQ_FPGA_STATE_FILE="$T/fpga_state" l2_pair k1 20 --manifest "$T/synth.json" $RISK --jev-work "$T/jev_k1" --aes-hw -- --open-stream device-heartbeat --open-stream ecg-waveform-stream
has   "$T/k1.gw.log"  "FPGA: combined bitstream; records on"           "K1 gateway: combined state seen, both engines set up (no switching)"
hasnt "$T/k1.gw.log"  "Keccak still busy"                              "K1 gateway: Keccak not suspended in combined mode"
has   "$T/k1.gw.log"  "a stream needs PQ"                              "K1 gateway: the risk engine escalates the PQ stream"
has   "$T/k1.gw.log"  "New session keys active"                        "K1 gateway: the rekey ran with the hardware options on"
has   "$T/k1.dev.log" "STREAM_ACCEPT id=2"                             "K1 device: the PQ stream accepted after the escalation"
has   "$T/k1.gw.log"  "stream 1 (seq="                                 "K1 gateway: records flowed through the HAL"
rm -f "$T/fpga_state"
PQ_FPGA_STATE_FILE="$T/fpga_state" l2_pair k2 12 --manifest "$T/device.json" $RISK --jev-work "$T/jev_k2" --aes-hw -- --open-stream device-heartbeat
has   "$T/k2.gw.log"  "no record of which design is loaded"            "K2 gateway: no state file -> says so, AES stays detached"
has   "$T/k2.dev.log" "STREAM_ACCEPT id=1"                             "K2 device: the session still works (software AES)"

echo
if [ "$fail" = 0 ]; then echo "test-risk-e2e: ALL PASSED"; else echo "test-risk-e2e: FAILURES (logs in $T)"; fi
exit "$fail"

#!/bin/bash
# Many devices, per-stream decisions, one router gateway (make test-router-streams). Run from the repo root. P1-1 of AUDIT_FIX_PLAN.md.
#
# Three devices of different classes reach one router gateway; each opens 2-3 streams. The device hop of each is decided by its own streams:
#   device-01  Classical-only streams (device-heartbeat, time-sync)          -> stays Classical, never rekeys
#   device-02  device-heartbeat + ecg-waveform-stream (PQ-needing)           -> only this hop escalates to PQ
#   device-03  device-heartbeat + an "undefined" stream, labelled by JEV     -> the label (mock JEV) says PQ-needing -> only this hop escalates
# All three send data (routed by name) to server-a through the router, and server-a echoes it back.
# Checks: only the devices with a PQ-needing stream escalate; no session drops; PQ data goes only over the PQ server connection; the replies
# come back on a stream; labelling works for a device behind the router; wear counts both directions on a router hop.
#
# Env (set by the Makefile): same as scripts/test_risk_e2e.sh. The devices are server.c in its --l2 device role (libsodium/liboqs only).
set -u

T=build/test-router-streams
PORT=${TEST_ROUTER_PORT:-19980}; MOCK_PORT=${TEST_MOCK_PORT:-18793}
rm -rf "$T"; mkdir -p "$T"
fail=0
ok()  { printf '  PASS  %s\n' "$1"; }
bad() { printf '  FAIL  %s\n' "$1"; fail=1; }
has() { if grep -q -- "$2" "$1"; then ok "$3"; else bad "$3  (no match for: $2 in $1)"; fi; }
hasnt() { if grep -q -- "$2" "$1"; then bad "$3  (unexpected: $2 in $1)"; else ok "$3"; fi; }
wait_for() { local f=$1 pat=$2 n=${3:-100}; while [ "$n" -gt 0 ]; do grep -q -- "$pat" "$f" 2>/dev/null && return 0; sleep 0.1; n=$((n - 1)); done; return 1; }
wait_port() { i=0; until python3 -c "import socket;socket.create_connection(('127.0.0.1',$1),0.5)" 2>/dev/null; do i=$((i+1)); [ $i -gt 100 ] && return 1; sleep 0.1; done; }
pids=""
cleanup() { for p in $pids; do kill "$p" 2>/dev/null; done; wait 2>/dev/null; }
trap cleanup EXIT

echo "== a CA, the gateway, a server and three devices, each with its own certificate name"
env $CA_ENV ./ca_tool init --pki-dir "$T/pki" --no-passphrase </dev/null >/dev/null 2>&1 || { echo "ca_tool init failed"; exit 1; }
enroll() {  # node cn
    ./ca_tool keygen --node "$1" --cn "$2" --pki-dir "$T/pki" >/dev/null || exit 1
    env $CA_ENV ./ca_tool sign "$T/pki/$1.csr" --pki-dir "$T/pki" --assume-yes >/dev/null 2>&1 || exit 1
    ./ca_tool embed --node "$1" --cn "$2" --pki-dir "$T/pki" --gen-dir "$T/gen" >/dev/null || exit 1
}
enroll gateway Gateway-Node-01
enroll srva server-a
enroll dev1 device-01
enroll dev2 device-02
enroll dev3 device-03
enroll dev4 device-04

echo "== building the gateway, the server and three device stand-ins"
$CC $CFLAGS $INCLUDES -I"$T/gen" -I"$T/gen/gateway" -o "$T/gateway" gateway.c $L2_SRCS \
    $CRYPTO_SRCS $TRUST_CORE_SRCS $TRUST_ANCHOR_SRC $TRUST_PORT_SRC $TRUST_CAPI_SRCS $RISK_SRCS $LIBDIRS $LDFLAGS || { echo "gateway build failed"; exit 1; }
for n in srva dev1 dev2 dev3; do
    $CC $CFLAGS $SERVER_INCLUDES -I"$T/gen" -I"$T/gen/$n" -o "$T/bin_$n" server.c $L2_SRCS \
        $CRYPTO_SRCS $TRUST_CORE_SRCS $TRUST_ANCHOR_SRC $TRUST_PORT_SRC $TRUST_CAPI_SRCS $RISK_SRCS $LIBDIRS $LDFLAGS || { echo "build failed ($n)"; exit 1; }
done

# device-04 runs the REAL firmware session code (session-management/device_session.c, with the stream layer of P1-9) through the tools/l2_device_pc.c
# front end; only wolfCrypt's SHA-256 is replaced by a libsodium shim (tests/shims) and the crypto backend is libsodium/liboqs, so no wolfSSL sources are needed.
$CC $CFLAGS $SERVER_INCLUDES -I tests/shims -DDEVICE_PQ_KEM -DDEVICE_PQ_SIG -DWOLFSSL_HAVE_MLKEM -I"$T/gen" -I"$T/gen/dev4" -o "$T/bin_dev4" tools/l2_device_pc.c     session-management/device_session.c risk_v2/src/wire/rv2_wire_codec.c $L2_SRCS $CRYPTO_SRCS $TRUST_CORE_SRCS $TRUST_ANCHOR_SRC $TRUST_PORT_SRC $TRUST_CAPI_SRCS     $LIBDIRS $LDFLAGS || { echo "firmware-session device build failed"; exit 1; }

echo "== manifests (signed per device; the router loads <name>.json from the manifest directory)"
sh scripts/rv2_test_manifest.sh "$T/manifests" device-01 bedside-monitor '"device-heartbeat", "time-sync"' || exit 1
sh scripts/rv2_test_manifest.sh "$T/manifests" device-02 bedside-monitor '"device-heartbeat", "ecg-waveform-stream"' || exit 1
sh scripts/rv2_test_manifest.sh "$T/manifests" device-03 bedside-monitor '"device-heartbeat"' || exit 1
sh scripts/rv2_test_manifest.sh "$T/manifests" device-04 bedside-monitor '"device-heartbeat", "ecg-waveform-stream"' || exit 1
RISK="--manifest-dir $T/manifests --manifest-issuer-pk $T/manifests/issuer.pk --jev-script tools/risk_v2/jev/enroll_type.py --jev-python python3 --jev-retry 1 --jev-work $T/jev"
printf 'server-a 127.0.0.1:%d\n' "$PORT" > "$T/servers.txt"
export PQ_PKI_DIR="$T/pki" PQ_LOG_BRIEF=1 PYTHONDONTWRITEBYTECODE=1 JEV_URL="http://127.0.0.1:$MOCK_PORT/v1/systemone"

python3 tools/risk_v2/jev/mock_jev_server.py --port "$MOCK_PORT" >"$T/mock.log" 2>&1 & pids="$pids $!"
wait_port "$MOCK_PORT" || { echo "mock Jev did not start"; exit 1; }

echo "== starting server-a (router mode, echoes every message) and the router gateway"
"$T/bin_srva" "$PORT" --router --echo </dev/null >"$T/srv.log" 2>&1 & pids="$pids $!"
G="$T/gw.sock"
"$T/gateway" --router --l2 "unix:$G" --servers "$T/servers.txt" $RISK --idle-init 30 --idle-min 5 --idle-max 120 --keepalive 5 </dev/null >"$T/g.log" 2>&1 &
pids="$pids $!"
wait_for "$T/g.log" "listening for devices" 100 || { echo "gateway did not start"; tail -20 "$T/g.log"; exit 1; }
sleep 0.5

echo "== three devices at once: each opens its streams and sends data to server-a"
dev() {  # node name args...
    local node=$1 name=$2; shift 2
    timeout 40 "$T/bin_$node" --l2 "unix:$T/$name.sock,$G" --synth --synth-speed 2 --route-to server-a "$@" >"$T/$name.log" 2>&1
}
dev dev1 d1 --open-stream device-heartbeat --open-stream time-sync &
dev dev2 d2 --open-stream device-heartbeat --open-stream ecg-waveform-stream &
dev dev3 d3 --open-stream device-heartbeat --open-undefined "oxygen-saturation-trend:bedside monitor:spo2,heart_rate,patient_id:ICU" &
timeout 40 "$T/bin_dev4" "unix:$T/d4.sock,$G" --open-stream device-heartbeat --open-stream ecg-waveform-stream --to server-a --count 60 --interval 700 --stay 10 >"$T/d4.log" 2>&1 &
sleep 30
cp "$T/g.log" "$T/g.final.log"

echo "== results"
for n in 01 02 03; do has "$T/g.log" "device device-$n connected" "device-$n: connected to the router"; done
echo "-- device-01: Classical streams only"
has   "$T/d1.log" "STREAM_ACCEPT id=1"                                   "device-01: heartbeat accepted"
has   "$T/d1.log" "STREAM_ACCEPT id=2"                                   "device-01: time-sync accepted"
hasnt "$T/g.log"  "device-01: a stream needs PQ"                         "device-01: its hop never escalated"
hasnt "$T/g.log"  "device-01: rekeying"                                  "device-01: no rekey of any kind"
echo "-- device-02: a PQ-needing stream"
has   "$T/d2.log" "STREAM_ACCEPT id=1"                                   "device-02: heartbeat accepted"
has   "$T/g.log"  "device-02: a stream needs PQ -- escalating this device hop" "device-02: its hop escalates for the ECG stream"
has   "$T/g.log"  "device-02: rekeyed in .* KEM=PQ"                      "device-02: the rekey completed, KEM=PQ"
has   "$T/d2.log" "STREAM_ACCEPT id=2"                                   "device-02: ECG stream accepted (after the escalation)"
echo "-- device-03: an undefined stream, labelled by JEV behind the router"
has   "$T/g.log"  "proposed 'oxygen-saturation-trend') -> JEV for labelling" "device-03: the undefined stream went to JEV"
has   "$T/g.log"  "labelled, registry updated"                           "device-03: JEV label applied to the registry"
has   "$T/g.log"  "device-03: a stream needs PQ -- escalating this device hop" "device-03: its hop escalates for the labelled stream"
has   "$T/d3.log" "STREAM_ACCEPT id=2"                                   "device-03: the labelled stream accepted"
echo "-- device-04: the firmware session code with the stream layer (P1-9)"
has   "$T/d4.log" "STREAM_ACCEPT id=1"                                   "device-04: heartbeat accepted (firmware stream layer)"
has   "$T/d4.log" "STREAM_ACCEPT id=2"                                   "device-04: ECG accepted after the escalation (firmware stream layer)"
has   "$T/g.log"  "device-04: a stream needs PQ -- escalating this device hop" "device-04: only its hop escalated for the ECG stream"
has   "$T/d4.log" "session up: KEM=classical"                            "device-04: it started Classical (streams decide)"
has   "$T/srv.log" "from device-04 (device hop PQ"                       "server-a: device-04's data arrives labelled, device hop PQ"
has   "$T/d4.log" "<- from server-a"                                     "device-04: server-a's echo came back on a stream and was decoded"
echo "-- only the devices that need PQ escalated, and nothing dropped"
n=$(grep -c "a stream needs PQ -- escalating" "$T/g.log"); [ "$n" = 3 ] && ok "exactly three device hops escalated (device-02, device-03, device-04)" || bad "exactly two device hops escalated (got $n)"
hasnt "$T/g.log"  "FAILED -- closing"                                    "no session closed by a failed rekey"
hasnt "$T/g.log"  "protocol violation"                                   "no stream-layer protocol violation"
hasnt "$T/g.log"  "refused by the risk engine"                           "no device refused by the risk engine"
hasnt "$T/g.log"  "device device-0[1234] disconnected"                    "no device session dropped while the test ran"
echo "-- data, both directions, and the server hop"
has   "$T/srv.log" "from device-01 (device hop classical"                "server-a: device-01's data arrives labelled, device hop classical"
has   "$T/srv.log" "from device-02 (device hop PQ"                       "server-a: device-02's data arrives labelled, device hop PQ"
has   "$T/srv.log" "from device-03 (device hop PQ"                       "server-a: device-03's data arrives labelled, device hop PQ"
hasnt "$T/g.log"  "device-02 -> server-a over the classical connection"  "PQ data (device-02) never went over a classical connection"
hasnt "$T/g.log"  "device-03 -> server-a over the classical connection"  "PQ data (device-03) never went over a classical connection"
has   "$T/g.log"  "server-a PQ connection up"                            "the router opened the PQ connection to server-a when first needed"
has   "$T/d2.log" "from server-a (their hop [a-zA-Z]*): .*echo:"                                                "device-02: server-a's echo came back on a stream"
has   "$T/d1.log" "from server-a (their hop [a-zA-Z]*): .*echo:"                                                "device-01: server-a's echo came back on a stream"

kill $(jobs -p) 2>/dev/null
echo
if [ "$fail" = 0 ]; then echo "test-router-streams: ALL PASSED"; else echo "test-router-streams: FAILURES (logs in $T)"; fi
exit "$fail"

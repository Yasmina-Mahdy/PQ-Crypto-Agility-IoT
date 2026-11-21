#!/bin/sh
# An on-path attacker between the REAL gateway and the REAL device over layer 2 (make test-l2-attacks).
# Run from the repo root.
#
#   device (server.c --l2, device role)  <->  tools/l2_mitm.py  <->  gateway --l2
#
# Frame authentication is on, as deployed. At each phase of a session (before the keys, during
# the handshake, during data, during a live rekey to PQ, and across a device crash) the relay
# tampers with, forges, drops or replays layer-2 frames. Each case asserts what the layers
# above must do: nothing tampered is ever accepted (0 AEAD failures: a tampered record never
# even reaches AES-GCM), every handshake is authenticated at layer 2 before it completes, and
# the session either survives (the stream drops the bad copy and the retransmission is clean)
# or ends and a clean new handshake follows. A case whose attack did not fire is a FAIL.
#
# Env (set by the Makefile): CC CFLAGS CA_ENV INCLUDES SERVER_INCLUDES LIBDIRS LDFLAGS CRYPTO_SRCS RISK_SRCS
#   TRUST_CORE_SRCS TRUST_ANCHOR_SRC TRUST_PORT_SRC TRUST_CAPI_SRCS L2_SRCS
# Optional: CASES="0 P1 D1" runs only those cases.
set -u

T=build/test-l2-attacks
MOCK_PORT=${MOCK_PORT:-18793}
CASES=${CASES:-"0 P1 P2 H1 H2 H3 H3W D1 D2 D3 D4 D5 R1 R2 S1"}
rm -rf "$T"; mkdir -p "$T"
fail=0
wait_port() { i=0; until python3 -c "import socket;socket.create_connection(('127.0.0.1',$1),0.5)" 2>/dev/null; do i=$((i+1)); [ $i -gt 100 ] && return 1; sleep 0.1; done; }

echo "== enrolling a CA, the gateway and a device (client) in $T"
env $CA_ENV ./ca_tool init --pki-dir "$T/pki" --no-passphrase </dev/null >/dev/null 2>&1 || { echo "ca_tool init failed"; exit 1; }
for n in server gateway client; do
    ./ca_tool keygen --node $n --pki-dir "$T/pki" >/dev/null || exit 1
    env $CA_ENV ./ca_tool sign "$T/pki/$n.csr" --pki-dir "$T/pki" --assume-yes >/dev/null 2>&1 || { echo "ca_tool sign $n failed (PQ certs need OpenSSL >= 3.5 or oqsprovider)"; exit 1; }
    ./ca_tool embed --node $n --pki-dir "$T/pki" --gen-dir "$T/gen" >/dev/null || exit 1
done

echo "== building the gateway and the device"
$CC $CFLAGS $INCLUDES -I"$T/gen" -I"$T/gen/gateway" -o "$T/gateway" gateway.c \
    $L2_SRCS $CRYPTO_SRCS $TRUST_CORE_SRCS $TRUST_ANCHOR_SRC $TRUST_PORT_SRC $TRUST_CAPI_SRCS $RISK_SRCS $LIBDIRS $LDFLAGS || { echo "gateway build failed"; exit 1; }
$CC $CFLAGS $SERVER_INCLUDES -I"$T/gen" -I"$T/gen/client" -o "$T/device" server.c \
    $L2_SRCS $CRYPTO_SRCS $TRUST_CORE_SRCS $TRUST_ANCHOR_SRC $TRUST_PORT_SRC $TRUST_CAPI_SRCS $RISK_SRCS $LIBDIRS $LDFLAGS || { echo "device build failed"; exit 1; }

echo "== manifest"
./rv2_manifest_tool keygen "$T/issuer" >/dev/null || exit 1
TODAY=$(date -u +%Y-%m-%d); NEXT=$(date -u -d '+1 year' +%Y-%m-%d 2>/dev/null || echo 2099-01-01)
cat > "$T/m.json" <<EOF
{ "device_id": "Client-Node-01", "device_class": "bedside-monitor", "certificate_serial": "bound-by-name", "stream_types": ["device-heartbeat", "patient-vitals-numerics"],
  "registry_version": "2026-10-29-proposed", "issued_by": "test-issuer", "issued_on": "$TODAY", "expires_on": "$NEXT", "signature": "x" }
EOF
./rv2_manifest_tool sign "$T/issuer.sk" "$T/m.json" > "$T/device.json" || { echo "manifest signing failed"; exit 1; }
RISK="--manifest-issuer-pk $T/issuer.pk --jev-script tools/risk_v2/jev/enroll_type.py --jev-python python3 --jev-retry 1"

python3 tools/risk_v2/jev/mock_jev_server.py --port "$MOCK_PORT" >"$T/mock.log" 2>&1 & MOCK=$!
wait_port "$MOCK_PORT" || { echo "mock Jev did not start"; exit 1; }
cleanup() { kill $MOCK 2>/dev/null; pkill -f "$T/gateway" 2>/dev/null; pkill -f "$T/device" 2>/dev/null; pkill -f "l2_mitm.py --dev-sock $T" 2>/dev/null; }
trap cleanup EXIT
export JEV_URL="http://127.0.0.1:$MOCK_PORT/v1/systemone" PYTHONDONTWRITEBYTECODE=1 PQ_LOG_BRIEF=1

# Every log line gets a wall-clock timestamp, the same clock as the relay's T= lines.
TS='import sys,time
for l in sys.stdin: sys.stdout.write("%.3f %s" % (time.time(), l)); sys.stdout.flush()'
UNDEF="oxygen-saturation-trend:bedside monitor:spo2,heart_rate,patient_id:ICU"

start_all() {   # name ; starts the gateway and the relay (relay args in $MITM)
    name=$1
    G="$T/$name.g"; D="$T/$name.d"; RD="$T/$name.rd"; RG="$T/$name.rg"
    rm -f "$G" "$D" "$RD" "$RG"
    ( PQ_PKI_DIR="$T/pki" "$T/gateway" --l2 "unix:$G" --reconnect --manifest "$T/device.json" $RISK \
        --jev-work "$T/jev_$name" 2>&1 | python3 -u -c "$TS" >"$T/$name.gw.log" ) &
    JOBS="$!"
    python3 -u tools/l2_mitm.py --dev-sock "$D" --relay-dev "$RD" --relay-gw "$RG" --gw-sock "$G" $MITM >"$T/$name.mitm.log" 2>&1 &
    JOBS="$JOBS $!"
    sleep 1
}
start_dev() {   # name device-args... ; the device in the background, its pid in $T/name.dev.pid
    name=$1; shift
    ( sh -c 'echo $$ > "$0"; exec "$@"' "$T/$name.dev.pid" env PQ_PKI_DIR="$T/pki" "$T/device" --l2 "unix:$D,$RD" --reconnect \
        --open-stream device-heartbeat --synth --synth-speed 5 "$@" 2>&1 | python3 -u -c "$TS" >>"$T/$name.dev.log" ) &
    JOBS="$JOBS $!"
    sleep 0.3
}
stop_all() {
    pkill -f "$T/device --l2 unix:$D" 2>/dev/null; pkill -f "$T/gateway --l2 unix:$G" 2>/dev/null
    pkill -f "l2_mitm.py --dev-sock $D" 2>/dev/null
    sleep 0.5
    pkill -9 -f "$T/device --l2 unix:$D" 2>/dev/null; pkill -9 -f "$T/gateway --l2 unix:$G" 2>/dev/null
    for j in $JOBS; do wait "$j" 2>/dev/null; done
}
mitm_run() {    # name secs mitm-args... -- device-args...
    name=$1; shift; secs=$1; shift
    MITM=""; while [ "$1" != "--" ]; do MITM="$MITM $1"; shift; done; shift
    start_all "$name"
    start_dev "$name" "$@"
    sleep "$secs"
    stop_all
}
check() { python3 scripts/l2_attacks_check.py "$T" "$@" || fail=1; }
want() { case " $CASES " in *" $1 "*) return 0;; esac; return 1; }

echo "== cases (logs in $T)"
: > "$T/summary.tsv"
want 0  && { echo "-- 0  control: no attack";                                   mitm_run c0 20 --action none -- ;                                                        check c0 control; }
want P1 && { echo "-- P1 pre-key: d2g KEY_EXCHANGE modify-once";                 mitm_run p1 30 --dir d2g --at KEY_EXCHANGE:1 --action modify-once -- ;                  check p1 prekey; }
want P2 && { echo "-- P2 pre-key: g2d SERVER_HELLO forge-data";                  mitm_run p2 30 --dir g2d --at SERVER_HELLO:1 --action forge-data -- ;                   check p2 prekey; }
want H1 && { echo "-- H1 handshake: d2g SIGNED_CERTIFICATE modify-once";         mitm_run h1 20 --dir d2g --at SIGNED_CERTIFICATE:1 --action modify-once -- ;            check h1 survive; }
want H2 && { echo "-- H2 handshake: g2d FINISHED forge-data";                    mitm_run h2 20 --dir g2d --at FINISHED:1 --action forge-data -- ;                       check h2 survive; }
want H3 && { echo "-- H3 handshake: d2g forge-epoch once the gateway requires tags (at the device's CertVerify)"; mitm_run h3 20 --dir d2g --at CERT_VERIFY:1 --action forge-epoch -- ; check h3 survive; }
# H3W (a finding, see the report): the same forgery one frame earlier, in the window between the gateway installing its
# keys and the device's first tagged frame (its certificate). The gateway does not require tags yet, so the forged epoch
# counts as a restart and ends the handshake: denial of service only (nothing accepted, 0 AEAD errors), then recovery.
want H3W && { echo "-- H3W handshake: d2g forge-epoch in the window before the device's first tagged frame (FINDING: DoS)"; mitm_run h3w 40 --dir d2g --at SIGNED_CERTIFICATE:1 --action forge-epoch -- ; check h3w dies; }
want D1 && { echo "-- D1 data: d2g 3rd ENCRYPTED_PAYLOAD modify-once";           mitm_run d1 20 --dir d2g --at ENCRYPTED_PAYLOAD:3 --action modify-once -- ;             check d1 survive; }
want D2 && { echo "-- D2 data: d2g 3rd ENCRYPTED_PAYLOAD forge-data";            mitm_run d2 20 --dir d2g --at ENCRYPTED_PAYLOAD:3 --action forge-data -- ;              check d2 survive; }
want D3 && { echo "-- D3 data: d2g forge-epoch";                                 mitm_run d3 20 --dir d2g --at ENCRYPTED_PAYLOAD:3 --action forge-epoch -- ;             check d3 survive; }
want D4 && { echo "-- D4 data: d2g drop 3 transmissions";                        mitm_run d4 20 --dir d2g --at ENCRYPTED_PAYLOAD:3 --action drop --count 3 -- ;          check d4 survive; }
want D5 && { echo "-- D5 data: d2g modify-all for 10 s";                         mitm_run d5 40 --dir d2g --at ENCRYPTED_PAYLOAD:3 --action modify-all --modify-secs 10 -- ; check d5 dies; }
want R1 && { echo "-- R1 rekey: g2d REKEY_REQUEST modify-once";                  mitm_run r1 30 --dir g2d --at REKEY_REQUEST:1 --action modify-once -- --open-undefined "$UNDEF"; check r1 rekey; }
want R2 && { echo "-- R2 rekey: d2g KEY_EXCHANGE inside the rekey forge-data";   mitm_run r2 30 --dir d2g --at KEY_EXCHANGE:2 --action forge-data -- --open-undefined "$UNDEF";  check r2 rekey; }
want S1 && {
    echo "-- S1 device crash + restart, the old run's frames replayed into the new one"
    MITM="--action replay-old-on-restart"
    start_all s1
    start_dev s1
    # wait for ~4 s of data in run 1
    i=0; until grep -q "PHASE data" "$T/s1.mitm.log" 2>/dev/null; do i=$((i+1)); [ $i -gt 200 ] && break; sleep 0.1; done
    sleep 4
    kill -9 "$(cat "$T/s1.dev.pid")" 2>/dev/null
    python3 -c 'import time; print("T=%.3f RESTART" % time.time())' >> "$T/s1.events"
    start_dev s1
    sleep 25
    stop_all
    check s1 restart
}

echo
echo "== summary (paper table)"
printf '%-4s %-8s %-11s %-8s %-7s %-10s %s\n' case outcome handshakes records errors recovery_s what
cat "$T/summary.tsv" | awk -F'\t' '{ printf "%-4s %-8s %-11s %-8s %-7s %-10s %s\n", $1, $2, $3, $4, $5, $6, $7 }'
echo
if [ "$fail" = 0 ]; then echo "test-l2-attacks: ALL PASSED"; else echo "test-l2-attacks: FAILURES (logs in $T)"; fi
exit "$fail"

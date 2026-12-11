#!/bin/bash
# The full PoC demo as one continuous run in router mode, on ONE PC (rehearsal; no board, no ESP32, no GPU needed).
# A timed, scripted rehearsal (no buttons; the live UI is scripts/demo_live.sh). Produces the gateway log the demo UI can
# show read-only (demo-ui/, --scenario none) and optionally records it (replay it with `bridge replay`).
#
#   scripts/demo_full.sh                         # build, run the scenario (~2 min), logs in build/demo-full/
#   scripts/demo_full.sh --record full-demo-pc   # ... and record it: demo-ui/recordings/full-demo-pc.jsonl
#   scripts/demo_full.sh --ui                    # ... and show it live in the browser (http://localhost:8080)
#   options: --jev mock|real (real: JEV_URL must be set)  --port N (UI)  --gap S (seconds between chapters, default 20)
#
# Run from the repo root on Linux / WSL, after the dependencies of `make test-router-streams` are built (the Makefile
# passes the same variables; `make demo-full` does it for you). The scenario:
#   device-01 "ESP32-01" bedside monitor : heartbeat (Classical); GAP s later opens ecg-waveform-stream -> live rekey to PQ
#   device-02 "ESP32-02" pulse oximeter  : heartbeat + an "undefined" stream oxygen-saturation-trend -> JEV -> registry -> PQ
#   device-03 "ESP32-03" infusion pump   : the Classical-only firmware build (no DEVICE_PQ_KEM), opens infusion-pump-status,
#                                          which needs PQ -> refused (never downgraded)
# Data goes to server-a (patient records) and server-b (monitoring). The gateway runs with PQ_STATS=1 (crypto call
# times and traffic for the UI), PQ_LOG_BRIEF=1, a fixed --now and --aes-hw (falls back to software on a PC).
set -u

JEV=mock; RECORD=""; UI=0; UIPORT=8080; GAP=20
while [ $# -gt 0 ]; do
    case $1 in
        --jev) JEV=$2; shift ;;
        --record) RECORD=$2; shift ;;
        --ui) UI=1 ;;
        --port) UIPORT=$2; shift ;;
        --gap) GAP=$2; shift ;;
        -h|--help) sed -n 2,20p "$0"; exit 0 ;;
        *) echo "unknown option $1"; exit 2 ;;
    esac
    shift
done

: "${CC:?run through make demo-full (or set CC, CFLAGS, ... as the Makefile does)}"
T=build/demo-full
PORT_A=${DEMO_PORT_A:-19990}; PORT_B=${DEMO_PORT_B:-19991}; MOCK_PORT=${DEMO_MOCK_PORT:-18794}
NOW=${DEMO_NOW:-2026-11-22}            # fixed engine clock: rho identical between rehearsal and show
rm -rf "$T"; mkdir -p "$T"
pids=""
cleanup() { for p in $pids; do kill "$p" 2>/dev/null; done; wait 2>/dev/null; }
trap cleanup EXIT INT TERM
wait_for() { local f=$1 pat=$2 n=${3:-100}; while [ "$n" -gt 0 ]; do grep -q -- "$pat" "$f" 2>/dev/null && return 0; sleep 0.1; n=$((n - 1)); done; return 1; }
wait_port() { i=0; until python3 -c "import socket;socket.create_connection(('127.0.0.1',$1),0.5)" 2>/dev/null; do i=$((i+1)); [ $i -gt 100 ] && return 1; sleep 0.1; done; }
say() { printf '\n== [%s] %s\n' "$(date +%H:%M:%S)" "$*"; }

say "PKI: a CA, the gateway, two servers and three devices (certificate names = the names the UI maps)"
env $CA_ENV ./ca_tool init --pki-dir "$T/pki" --no-passphrase </dev/null >/dev/null 2>&1 || { echo "ca_tool init failed"; exit 1; }
enroll() {  # node cn
    ./ca_tool keygen --node "$1" --cn "$2" --pki-dir "$T/pki" >/dev/null || exit 1
    env $CA_ENV ./ca_tool sign "$T/pki/$1.csr" --pki-dir "$T/pki" --assume-yes >/dev/null 2>&1 || exit 1
    ./ca_tool embed --node "$1" --cn "$2" --pki-dir "$T/pki" --gen-dir "$T/gen" >/dev/null || exit 1
}
enroll gateway Gateway-Node-01
enroll srva server-a
enroll srvb server-b
enroll dev1 device-01
enroll dev2 device-02
enroll dev3 device-03

say "building the gateway, two servers and the device stand-ins"
B() { $CC $CFLAGS "$@" $L2_SRCS $CRYPTO_SRCS $TRUST_CORE_SRCS $TRUST_ANCHOR_SRC $TRUST_PORT_SRC $TRUST_CAPI_SRCS $LIBDIRS $LDFLAGS; }
B $INCLUDES -I"$T/gen" -I"$T/gen/gateway" -o "$T/gateway" apps/gateway.c $RISK_SRCS || { echo "gateway build failed"; exit 1; }
for n in srva srvb dev1 dev2; do
    B $SERVER_INCLUDES -I"$T/gen" -I"$T/gen/$n" -o "$T/bin_$n" apps/server.c $RISK_SRCS || { echo "build failed ($n)"; exit 1; }
done
# device-03: the device firmware's own session code (session-management/device_session.c) built WITHOUT DEVICE_PQ_KEM /
# DEVICE_PQ_SIG, i.e. the default ESP32 firmware profile: it offers Classical only.
B $SERVER_INCLUDES -I tests/shims -I"$T/gen" -I"$T/gen/dev3" -o "$T/bin_dev3" tools/l2_device_pc.c \
    session-management/device_session.c risk/src/wire/rv2_wire_codec.c || { echo "device-03 build failed"; exit 1; }

say "manifests (signed; the router loads <certificate name>.json from the manifest directory)"
M=$T/manifests
sh scripts/rv2_test_manifest.sh "$M" device-01 bedside-monitor '"device-heartbeat", "ecg-waveform-stream"' || exit 1
sh scripts/rv2_test_manifest.sh "$M" device-02 pulse-oximeter  '"device-heartbeat"' || exit 1
sh scripts/rv2_test_manifest.sh "$M" device-03 infusion-pump   '"device-heartbeat", "infusion-pump-status"' || exit 1
cp "$M"/device-0?.json "$T/" 2>/dev/null

printf 'server-a 127.0.0.1:%d\nserver-b 127.0.0.1:%d\n' "$PORT_A" "$PORT_B" > "$T/servers.txt"
export PQ_PKI_DIR="$T/pki" PQ_LOG_BRIEF=1 PQ_STATS=1 PYTHONDONTWRITEBYTECODE=1
if [ "$JEV" = mock ]; then
    export JEV_URL="http://127.0.0.1:$MOCK_PORT/v1/systemone"
    python3 tools/risk/jev/mock_jev_server.py --port "$MOCK_PORT" >"$T/jev.log" 2>&1 & pids="$pids $!"
    wait_port "$MOCK_PORT" || { echo "mock JEV did not start"; exit 1; }
else
    : "${JEV_URL:?--jev real needs JEV_URL, the labeller on the GPU PC}"
fi

say "servers (router mode): server-a = patient records, server-b = monitoring"
"$T/bin_srva" "$PORT_A" --router --echo </dev/null >"$T/server-a.log" 2>&1 & pids="$pids $!"
"$T/bin_srvb" "$PORT_B" --router --echo </dev/null >"$T/server-b.log" 2>&1 & pids="$pids $!"

say "the router gateway (log: $T/gw.log)"
G="$T/gw.sock"
stdbuf -oL -eL "$T/gateway" --router --l2 "unix:$G" --servers "$T/servers.txt" \
    --manifest-dir "$M" --manifest-issuer-pk "$M/issuer.pk" \
    --jev-script tools/risk/jev/enroll_type.py --jev-python python3 --jev-retry 2 --jev-work "$T/jev" \
    --now "$NOW" --aes-hw --idle-init 60 --idle-min 10 --idle-max 300 --keepalive 10 </dev/null >"$T/gw.log" 2>&1 &
pids="$pids $!"
wait_for "$T/gw.log" "listening for devices" 150 || { echo "gateway did not start"; tail -20 "$T/gw.log"; exit 1; }

if [ -n "$RECORD" ] || [ "$UI" = 1 ]; then
    say "demo UI bridge: http://localhost:$UIPORT ${RECORD:+(recording demo-ui/recordings/$RECORD.jsonl)}"
    rm -f "demo-ui/recordings/${RECORD:-none}.jsonl"
    ( cd demo-ui && exec python3 -m bridge.bridge live --scenario none --port "$UIPORT" \
        --source "gateway=file:../$T/gw.log" --source "server-a=file:../$T/server-a.log" \
        --source "server-b=file:../$T/server-b.log" --source "jev=dir:../$T/jev,label-*.log" \
        ${RECORD:+--record "$RECORD"} ) >"$T/bridge.log" 2>&1 &
    pids="$pids $!"
    sleep 1.5
fi

DUR=$((GAP * 6 + 30))
dev_srv() {  # node logname args...   (server.c in its device role)
    local node=$1 name=$2; shift 2
    timeout "$DUR" "$T/bin_$node" --l2 "unix:$T/$name.sock,$G" --synth "$@" >"$T/$name.log" 2>&1
}

say "chapter 1+2: ESP32-01 joins with a heartbeat (Classical); its ECG opens $GAP s later (live rekey to PQ)"
dev_srv dev1 device-01 --route-to server-a --open-stream device-heartbeat --open-stream "ecg-waveform-stream@$GAP" &
pids="$pids $!"
sleep $((GAP * 2))

say "chapter 3: ESP32-02 joins: heartbeat + an \"undefined\" stream (JEV labels it; the same rho rule decides)"
dev_srv dev2 device-02 --route-to server-b --open-stream device-heartbeat \
    --open-undefined "oxygen-saturation-trend:pulse oximeter:spo2,heart_rate,patient_id:ICU@4" &
pids="$pids $!"
sleep $((GAP * 2))

say "chapter 4: ESP32-03 (Classical-only firmware) opens infusion-pump-status, which needs PQ"
timeout $((GAP + 10)) "$T/bin_dev3" "unix:$T/device-03.sock,$G" --open-stream infusion-pump-status --to server-a \
    --count 5 --interval 1000 --stay 3 >"$T/device-03.log" 2>&1 &
pids="$pids $!"
sleep "$GAP"

say "performance: everything keeps running for $((GAP / 2)) s more, then the run ends"
sleep $((GAP / 2))

say "summary (from the gateway log)"
grep -E "ev=stream_open|ev=stream_refused|ev=escalation_done|-> JEV|labelled, registry|rekeyed in" "$T/gw.log" | sed 's/^ */  /' | cut -c1-170
echo
grep -E "^\[STATS\] hal" "$T/gw.log" | tail -4
[ -n "$RECORD" ] && echo && echo "recording: demo-ui/recordings/$RECORD.jsonl ($(wc -l < "demo-ui/recordings/$RECORD.jsonl") events)"
if [ "$UI" = 1 ]; then
    echo; echo "the run is over; the UI stays up (Ctrl-C to stop)"; wait
fi

#!/bin/bash
# The live demo rig on ONE PC (rehearsal; no board, no ESP32, no GPU needed): the gateway (router mode), two servers and a
# mock JEV run; the demo UI's buttons start the devices. Nothing is scripted: each button launches a real device process and
# the screen shows what the gateway, servers and devices log.
#
#   scripts/demo_live.sh                 # build, start everything, serve the UI at http://localhost:8080
#   scripts/demo_live.sh --port 8090 --jev mock|real  (real: JEV_URL must be set)  --record NAME (also record the run)
#   scripts/demo_live.sh --no-ui         # only the gateway and servers (point a bridge at build/demo-live yourself)
#
# Run from the repo root on Linux / WSL; `make demo-live` passes the build variables. Logs are in build/demo-live/.
# The gateway runs with PQ_STATS=1 (handshake and crypto call times, traffic) and PQ_LOG_BRIEF=1. Devices are started by
# config/scenarios/live.json from the buttons; device-01's manifest allows device-heartbeat, time-sync, ecg-waveform-stream.
set -u

JEV=mock; RECORD=""; UI=1; UIPORT=8080
while [ $# -gt 0 ]; do
    case $1 in
        --jev) JEV=$2; shift ;;
        --record) RECORD=$2; shift ;;
        --port) UIPORT=$2; shift ;;
        --no-ui) UI=0 ;;
        -h|--help) sed -n 2,12p "$0"; exit 0 ;;
        *) echo "unknown option $1"; exit 2 ;;
    esac
    shift
done

: "${CC:?run through make demo-live (or set CC, CFLAGS, ... as the Makefile does)}"
T=build/demo-live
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
sh scripts/rv2_test_manifest.sh "$M" device-01 bedside-monitor '"device-heartbeat", "time-sync", "ecg-waveform-stream"' || exit 1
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


say "gateway, servers and JEV are up. The devices are started by the buttons in the UI."
if [ "$UI" = 1 ]; then
    say "demo UI: http://localhost:$UIPORT   (Reset stops every device; Ctrl-C here stops everything)"
    ( cd demo-ui && exec python3 -m bridge.bridge live --scenario live --port "$UIPORT" --var "T=build/demo-live"         --source "gateway=file:../$T/gw.log" --source "server-a=file:../$T/server-a.log"         --source "server-b=file:../$T/server-b.log" --source "jev=dir:../$T/jev,label-*.log"         ${RECORD:+--record "$RECORD"} ) >"$T/bridge.log" 2>&1 &
    pids="$pids $!"
fi
wait

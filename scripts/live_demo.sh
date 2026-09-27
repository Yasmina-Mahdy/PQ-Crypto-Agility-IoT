#!/bin/sh
# live_demo.sh — real Gateway<->Server handshake + risk-engine session,
# watched live in one terminal.
#
# Runs the actual `server`/`gateway` binaries (real CA-issued certs, real
# AES-encrypted session) over loopback, both with their output prefixed
# ([SERVER] / [GATEWAY]) and interleaved live in this terminal, and also
# tee'd to timestamped log files under build/live-demo/ for later review.
#
# Usage:
#   scripts/live_demo.sh [device_session_type] [server_session_type] [port]
#   scripts/live_demo.sh --list
#
# device_session_type / server_session_type (optional): locally-declared
# stand-ins for a Phase 4 DSS demo (see gateway.c's usage comment and
# risk_evaluate_ex2()'s doc comment in risk_engine.h for why these are CLI
# args and not a real wire field). Omit both to run the plain pre-Phase-4
# handshake (dss_enabled stays whatever risk_live_demo_config.json says,
# but with no declared type every session falls back to the same
# conservative default). Defaults: patient-vitals-stream / policy-update.
#
# Needs `make server gateway ca_tool` already built, and a PKI (this repo's
# existing ./pki + trust/generated/, from a prior `make pki-demo` — the
# script runs pki-demo itself if either is missing).
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

REGISTRY="risk_engine/config/session_registry.json"
SERVER_REGISTRY="risk_engine/config/server_session_registry.json"

list_types() {
    echo "Device session types ($REGISTRY):"
    python3 -c "import json; print('\n'.join('  '+e['session_type'] for e in json.load(open('$REGISTRY'))['session_types']))"
    echo
    echo "Server session types ($SERVER_REGISTRY):"
    python3 -c "import json; print('\n'.join('  '+e['session_type'] for e in json.load(open('$SERVER_REGISTRY'))['session_types']))"
}

if [ "${1:-}" = "--list" ] || [ "${1:-}" = "-l" ]; then
    list_types
    exit 0
fi

DEVICE_TYPE="${1:-patient-vitals-stream}"
SERVER_TYPE="${2:-policy-update}"
PORT="${3:-19970}"

for bin in server gateway ca_tool; do
    [ -x "./$bin" ] || { echo "error: ./$bin not built — run: make server gateway ca_tool" >&2; exit 1; }
done

if [ ! -f pki/gateway_identity_classical.key ] || [ ! -f trust/generated/ca_pk.h ]; then
    echo "== no PKI found — running 'make pki-demo' first =="
    make pki-demo || exit 1
fi

LOGDIR="build/live-demo"
mkdir -p "$LOGDIR"
TS="$(date +%Y%m%d-%H%M%S)"
SERVER_LOG="$LOGDIR/server-$TS.log"
GATEWAY_LOG="$LOGDIR/gateway-$TS.log"

export PQ_RISK_CONFIG="risk_engine/config/risk_live_demo_config.json"
export PQ_PKI_DIR="pki"

echo "════════════════════════════════════════════════════════════════"
echo "  LIVE DEMO — real Gateway<->Server handshake + risk engine"
echo "════════════════════════════════════════════════════════════════"
echo "  Device session type : $DEVICE_TYPE"
echo "  Server session type : $SERVER_TYPE"
echo "  Port                : $PORT"
echo "  Risk config          : $PQ_RISK_CONFIG (dss_enabled=1)"
echo "  Logs                : $SERVER_LOG"
echo "                         $GATEWAY_LOG"
echo "  --list to see all valid session types."
echo
echo "  Anomaly injection (once the session is active, from a 3rd terminal):"
echo "    pkill -USR1 gateway              start high-TX rate  (50 pps)"
echo "    pkill -USR2 gateway              stop  high-TX rate"
echo "    pkill -RTMIN gateway             start large packets (~1400 B)"
echo "    pkill -RTMIN+1 gateway           stop  large packets"
echo "    sudo tc qdisc add dev lo root netem loss 15% corrupt 10%"
echo "    sudo tc qdisc del dev lo root    remove all faults"
echo "════════════════════════════════════════════════════════════════"
echo

SERVER_PID=""
GATEWAY_PID=""
CLEANED_UP=0

cleanup() {
    [ "$CLEANED_UP" = 1 ] && return
    CLEANED_UP=1
    echo
    echo "== stopping demo =="
    [ -n "$GATEWAY_PID" ] && kill "$GATEWAY_PID" 2>/dev/null
    [ -n "$SERVER_PID" ]  && kill "$SERVER_PID"  2>/dev/null
    wait 2>/dev/null
    echo "== logs saved to:"
    echo "     $SERVER_LOG"
    echo "     $GATEWAY_LOG"
}
trap 'cleanup; exit 0' INT TERM

stdbuf -oL -eL ./server "$PORT" 2>&1 \
    | stdbuf -oL sed -u 's/^/[SERVER] /' \
    | tee "$SERVER_LOG" &
SERVER_PID=$!

sleep 0.5

stdbuf -oL -eL ./gateway 127.0.0.1 "$PORT" "$DEVICE_TYPE" "$SERVER_TYPE" 2>&1 \
    | stdbuf -oL sed -u 's/^/[GATEWAY] /' \
    | tee "$GATEWAY_LOG" &
GATEWAY_PID=$!

wait "$GATEWAY_PID" 2>/dev/null
cleanup

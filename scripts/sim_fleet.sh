#!/bin/bash
# Fleet simulation (P1-2): N devices of many classes, M servers, one router gateway, all on this PC over unix: sockets (no root, no hardware).
#
#   scripts/sim_fleet.sh N M [--duration S] [--seed K] [--jev mock|real] [--assert] [--out DIR]
#
# Run it through make so the build settings are the project's:   make sim-fleet FLEET_ARGS="12 3 --duration 90 --seed 7"
# (make test-fleet runs N=8, M=2 for 60 s with --assert).
#
# What it does
#   - builds N device manifests from a class table (round-robin over the registry's classes, so every class is used) and signs them;
#   - starts M servers (router mode, echo) and N `server --l2 --synth` devices, and one router gateway (P1-1) with a FIXED engine clock (--now)
#     so the Python oracle (tools/risk_v2/jev/rv2_eval.py) decides exactly what the gateway decides;
#   - each device starts at a random time and opens its class's streams (2-3 known types); about a third also open ONE "undefined" stream from
#     a list of realistic declarations (labelled by JEV: --jev mock = the keyword mock server; real = JEV_URL must already point at a running JEV).
# Output (DIR, default build/sim-fleet):
#   decisions.csv  one row per stream decision: device, class, type, flow (A named / B undefined->JEV), rho, mode, escalated, time to ACCEPT (ms)
#   summary.txt    handshakes, rekeys by reason, records and bytes per mode; with --assert also the three checks of make test-fleet
# These are the inputs of the cost evaluation.
set -u

N=${1:-8}; M=${2:-2}; shift 2 2>/dev/null
DURATION=60; SEED=1; JEV=mock; ASSERT=0; OUT=build/sim-fleet
while [ $# -gt 0 ]; do
    case "$1" in
        --duration) DURATION=$2; shift 2;;
        --seed) SEED=$2; shift 2;;
        --jev) JEV=$2; shift 2;;
        --assert) ASSERT=1; shift;;
        --out) OUT=$2; shift 2;;
        *) echo "unknown option $1"; exit 2;;
    esac
done
[ -n "${CC:-}" ] || { echo "run this through make: make sim-fleet FLEET_ARGS=\"$N $M --duration $DURATION\""; exit 2; }
T=$OUT
BASEPORT=${FLEET_PORT:-19990}; MOCK_PORT=${TEST_MOCK_PORT:-18794}
rm -rf "$T"; mkdir -p "$T"
pids=""
cleanup() { for p in $pids; do kill "$p" 2>/dev/null; done; wait 2>/dev/null; }
trap cleanup EXIT
wait_for() { local f=$1 pat=$2 n=${3:-100}; while [ "$n" -gt 0 ]; do grep -q -- "$pat" "$f" 2>/dev/null && return 0; sleep 0.1; n=$((n - 1)); done; return 1; }
wait_port() { i=0; until python3 -c "import socket;socket.create_connection(('127.0.0.1',$1),0.5)" 2>/dev/null; do i=$((i+1)); [ $i -gt 100 ] && return 1; sleep 0.1; done; }
RANDOM=$SEED
TODAY=$(date -u +%Y-%m-%d)

echo "== fleet: $N devices, $M servers, ${DURATION}s, seed $SEED, JEV $JEV, engine clock fixed at $TODAY"
python3 scripts/sim_fleet_report.py plan --registry risk_v2/config/registry/medical_catalogue.json --devices "$N" --seed "$SEED" > "$T/plan.txt" || { echo "planning failed"; exit 1; }
# plan.txt: one line per device: index|device_id|class|known types (comma list)|undefined spec (or -)
cat "$T/plan.txt" | head -3 | sed 's/^/   /'; echo "   ..."

echo "== a CA and the nodes"
env $CA_ENV ./ca_tool init --pki-dir "$T/pki" --no-passphrase </dev/null >/dev/null 2>&1 || { echo "ca_tool init failed"; exit 1; }
enroll() {  # node cn
    ./ca_tool keygen --node "$1" --cn "$2" --pki-dir "$T/pki" >/dev/null || exit 1
    env $CA_ENV ./ca_tool sign "$T/pki/$1.csr" --pki-dir "$T/pki" --assume-yes >/dev/null 2>&1 || exit 1
    ./ca_tool embed --node "$1" --cn "$2" --pki-dir "$T/pki" --gen-dir "$T/gen" >/dev/null || exit 1
}
enroll gateway Gateway-Node-01
for m in $(seq 1 "$M"); do enroll "srv$m" "server-$m"; done
while IFS='|' read -r idx did cls types und; do enroll "dev$idx" "$did"; done < "$T/plan.txt"

echo "== building: shared objects once, then the gateway, the servers and the devices (one apps/server.c compile per node: its certificate is embedded)"
mkdir -p "$T/obj"
SHARED="$L2_SRCS $CRYPTO_SRCS $TRUST_CORE_SRCS $TRUST_PORT_SRC $TRUST_CAPI_SRCS $RISK_SRCS"   # the trust anchor holds the node's own certificate: compiled per node
objs=""
for f in $SHARED; do
    o="$T/obj/$(echo "$f" | tr '/' '_').o"
    $CC $CFLAGS $SERVER_INCLUDES -I"$T/gen" -I"$T/gen/gateway" -c "$f" -o "$o" 2>/dev/null || $CC $CFLAGS $INCLUDES -I"$T/gen" -I"$T/gen/gateway" -c "$f" -o "$o" || { echo "compile failed: $f"; exit 1; }
    objs="$objs $o"
done
$CC $CFLAGS $INCLUDES -I"$T/gen" -I"$T/gen/gateway" -o "$T/gateway" apps/gateway.c $TRUST_ANCHOR_SRC $objs $LIBDIRS $LDFLAGS || { echo "gateway build failed"; exit 1; }
build_node() {  # node out
    $CC $CFLAGS $SERVER_INCLUDES -I"$T/gen" -I"$T/gen/$1" -o "$2" apps/server.c $TRUST_ANCHOR_SRC $objs $LIBDIRS $LDFLAGS || { echo "build failed ($1)"; exit 1; }
}
for m in $(seq 1 "$M"); do build_node "srv$m" "$T/bin_srv$m"; done
while IFS='|' read -r idx did cls types und; do build_node "dev$idx" "$T/bin_dev$idx"; done < "$T/plan.txt"

echo "== signed manifests"
while IFS='|' read -r idx did cls types und; do
    q=$(echo "$types" | sed 's/[^,]*/"&"/g; s/,/, /g')
    sh scripts/rv2_test_manifest.sh "$T/manifests" "$did" "$cls" "$q" || exit 1
done < "$T/plan.txt"
RISK="--manifest-dir $T/manifests --manifest-issuer-pk $T/manifests/issuer.pk --jev-script tools/risk_v2/jev/enroll_type.py --jev-python python3 --jev-retry 1 --jev-work $T/jev"
: > "$T/servers.txt"
for m in $(seq 1 "$M"); do printf 'server-%d 127.0.0.1:%d\n' "$m" $((BASEPORT + m)) >> "$T/servers.txt"; done
export PQ_PKI_DIR="$T/pki" PQ_LOG_BRIEF=1 PYTHONDONTWRITEBYTECODE=1
if [ "$JEV" = mock ]; then
    export JEV_URL="http://127.0.0.1:$MOCK_PORT/v1/systemone"
    python3 tools/risk_v2/jev/mock_jev_server.py --port "$MOCK_PORT" >"$T/mock.log" 2>&1 & pids="$pids $!"
    wait_port "$MOCK_PORT" || { echo "mock Jev did not start"; exit 1; }
fi

echo "== starting the servers and the router gateway"
for m in $(seq 1 "$M"); do
    "$T/bin_srv$m" $((BASEPORT + m)) --router --echo </dev/null >"$T/srv$m.log" 2>&1 & pids="$pids $!"
done
G="$T/gw.sock"
"$T/gateway" --router --l2 "unix:$G" --servers "$T/servers.txt" $RISK --now "$TODAY" --idle-init 60 --idle-min 10 --idle-max 300 --keepalive 10 </dev/null >"$T/gw.log" 2>&1 &
pids="$pids $!"
wait_for "$T/gw.log" "listening for devices" 100 || { echo "gateway did not start"; tail -20 "$T/gw.log"; exit 1; }
sleep 0.5

echo "== starting $N devices at random times"
START_SPREAD=$((DURATION / 3)); [ "$START_SPREAD" -ge 1 ] || START_SPREAD=1
while IFS='|' read -r idx did cls types und; do
    delay=$((RANDOM % (START_SPREAD + 1))); life=$((DURATION - delay)); [ "$life" -ge 5 ] || life=5
    srv=$(( (idx - 1) % M + 1 ))
    args=""; IFS=',' read -ra ts <<< "$types"; for t in "${ts[@]}"; do args="$args --open-stream $t"; done
    [ "$und" != "-" ] && args="$args --open-undefined \"$und\""
    ( sleep "$delay"; eval timeout "$life" "$T/bin_dev$idx" --l2 "unix:$T/d$idx.sock,$G" --synth --synth-seed "$((SEED * 100 + idx))" --synth-speed 2 --route-to "server-$srv" $args ) >"$T/dev$idx.log" 2>&1 &
done < "$T/plan.txt"
sleep $((DURATION + 3))
cp "$T/gw.log" "$T/gw.final.log"

echo "== report"
A=""; [ "$ASSERT" = 1 ] && A="--assert"
python3 scripts/sim_fleet_report.py report --dir "$T" --devices "$N" --servers "$M" --today "$TODAY" --policy risk_v2/config/policy.json \
    --registry risk_v2/config/registry/medical_catalogue.json $A
exit $?

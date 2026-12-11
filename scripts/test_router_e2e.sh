#!/bin/bash
# Devices <-> gateway (router) <-> servers, all on this PC (make test-router-e2e). Run from the repo root.
#
# One CA; a gateway; two servers (server-a, server-b) and three devices, each with its own
# certificate name: device-01 (classical build), device-02 (PQ build), device-03 (listens, so the
# gateway has to find it). Devices reach the gateway over the layer-2 link (AF_UNIX datagrams, the
# same stream protocol as raw Ethernet frames); servers over TCP. Every message carries a route.h
# label ("to: server-a"), the gateway relays it hop by hop and rewrites it to "from: device-01".
#
# Checks: messages and replies both ways with the right names; unknown names and spoofed labels;
# the two typed connections per server (PQ data never over classical, classical upgraded to PQ
# when PQ is up); idle timeouts, keep-alives that do not count as use, the closed-too-early
# doubling; the gateway finding a device that is not connected; queues across a server restart;
# undeliverable messages reported back; a PQ-only gateway refusing a classical device.
#
# Env (set by the Makefile): same as scripts/test_l2_e2e.sh.
set -u

T=build/test-router-e2e
PA=${TEST_ROUTER_PORT:-19970}; PB=$((PA + 1))
rm -rf "$T"; mkdir -p "$T"
fail=0
ok()  { printf '  PASS  %s\n' "$1"; }
bad() { printf '  FAIL  %s\n' "$1"; fail=1; }
has() { if grep -q -- "$2" "$1"; then ok "$3"; else bad "$3  (no match for: $2 in $1)"; fi; }
hasnt() { if grep -q -- "$2" "$1"; then bad "$3  (unexpected: $2 in $1)"; else ok "$3"; fi; }
# wait until a log has a line (up to N tenths of a second)
wait_for() { local f=$1 pat=$2 n=${3:-100}; while [ "$n" -gt 0 ]; do grep -q -- "$pat" "$f" 2>/dev/null && return 0; sleep 0.1; n=$((n - 1)); done; return 1; }
pids=""
cleanup() { for p in $pids; do kill "$p" 2>/dev/null; done; wait 2>/dev/null; }
trap cleanup EXIT

echo "== a CA, the gateway, two servers and three devices, each with its own certificate name"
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

echo "== building the gateway, the servers and the device clients"
$CC $CFLAGS $INCLUDES -I"$T/gen" -I"$T/gen/gateway" -o "$T/gateway" apps/gateway.c $L2_SRCS \
    $CRYPTO_SRCS $TRUST_CORE_SRCS $TRUST_ANCHOR_SRC $TRUST_PORT_SRC $TRUST_CAPI_SRCS $RISK_SRCS $LIBDIRS $LDFLAGS || { echo "gateway build failed"; exit 1; }
for n in srva srvb; do
    $CC $CFLAGS $SERVER_INCLUDES -I"$T/gen" -I"$T/gen/$n" -o "$T/server_$n" apps/server.c $L2_SRCS \
        $CRYPTO_SRCS $TRUST_CORE_SRCS $TRUST_ANCHOR_SRC $TRUST_PORT_SRC $TRUST_CAPI_SRCS $RISK_SRCS $LIBDIRS $LDFLAGS || { echo "server build failed ($n)"; exit 1; }
done
WC_SRCS=""
for n in $(grep -E '^[a-z0-9_]+$' wolfcrypt_min/sources.txt); do WC_SRCS="$WC_SRCS $WOLFSSL_ROOT/wolfcrypt/src/$n.c"; done
DEVFLAGS="-std=c11 -O1 -w -D_GNU_SOURCE -DWOLFSSL_USER_SETTINGS -I. -I./session-management -I./risk/include -I./Crypto/include \
    -I./firmware/esp32_console/components/wolfcrypt_min/include -I./wolfcrypt_min -I$WOLFSSL_ROOT"
build_device() {  # variant node
    local v=$1 node=$2 extra=""
    [ "$v" = pq ] && extra="-DDEVICE_PQ_KEM -DDEVICE_PQ_SIG"
    mkdir -p "$T/obj_$v"
    if [ ! -f "$T/obj_$v/.done" ]; then
        for f in session-management/device_session.c risk/src/wire/rv2_wire_codec.c Crypto/src/crypto_api_wolf.c session-management/l2_link.c \
                 session-management/l2_stream.c trust/src/cert_verify.c $TRUST_CORE_SRCS $TRUST_PORT_SRC \
                 trust/src/trust_backend_wolfssl.c $WC_SRCS; do
            $CC $DEVFLAGS $extra -I"$T/gen" -I"$T/gen/$node" -c "$f" -o "$T/obj_$v/$(echo "$f" | tr '/' '_').o" \
                || { echo "device build failed: $f"; exit 1; }
        done
        touch "$T/obj_$v/.done"
    fi
    $CC $DEVFLAGS $extra -I"$T/gen" -I"$T/gen/$node" -o "$T/device_$node" tools/l2_device_pc.c $TRUST_ANCHOR_SRC \
        "$T"/obj_$v/*.o -lm -lpthread || { echo "device build failed ($node)"; exit 1; }
}
build_device cls dev1
build_device pq  dev2
build_device cls dev3

# the risk engine decides each device hop from the device's signed manifest (registry + rho): these devices only
# send Classical stream types, so classical devices are welcome; phase 2 requires PQ with --device-mode pq instead
for d in device-01 device-02 device-03; do
    sh scripts/rv2_test_manifest.sh "$T/manifests" "$d" bedside-monitor '"device-heartbeat", "time-sync"' || exit 1
done
RISK="--manifest-dir $T/manifests --manifest-issuer-pk $T/manifests/issuer.pk --jev-work $T/jev"
printf 'server-a 127.0.0.1:%d\nserver-b 127.0.0.1:%d\n' "$PA" "$PB" > "$T/servers.txt"
export PQ_PKI_DIR="$T/pki" PQ_LOG_BRIEF=1

start_server() {  # node port log fifo
    rm -f "$4"; mkfifo "$4"
    "$T/server_$1" "$2" --router --echo --console --queue-ttl 8 <"$4" >>"$3" 2>&1 &
    pids="$pids $!"
    eval "exec $5<>\"$4\""
}
G="$T/gw.sock"
dev() {  # node log args...
    local node=$1 log=$2; shift 2
    timeout 30 "$T/device_$node" "unix:$T/$node.sock,$G" "$@" >>"$log" 2>&1
}

echo "== phase 1: gateway with classical device hops; servers A and B"
start_server srva "$PA" "$T/a.log" "$T/a.fifo" 7
start_server srvb "$PB" "$T/b.log" "$T/b.fifo" 8
rm -f "$T/g.fifo"; mkfifo "$T/g.fifo"
"$T/gateway" --router --l2 "unix:$G" --servers "$T/servers.txt" --console $RISK \
    --idle-init 3 --idle-min 1 --idle-max 60 --keepalive 1 --queue-ttl 8 --probe 1 --dial-timeout 2 \
    --l2-stations-cmd "printf 'Station unix:$T/dev3.sock\nStation unix:$T/nobody.sock\n'" \
    <"$T/g.fifo" >"$T/g.log" 2>&1 &
pids="$pids $!"; GWPID=$!
exec 9<>"$T/g.fifo"
wait_for "$T/g.log" "listening for devices" 100 || { echo "gateway did not start"; cat "$T/g.log" | tail -20; exit 1; }
sleep 0.5

echo "-- 1. device-01 (classical) -> server-a, and the echo back"
dev dev1 "$T/d1.log" --to server-a --count 2 --interval 300 --stay 3
has "$T/d1.log" "session up: KEM=classical"                                         "device-01: classical session with the gateway"
has "$T/g.log"  "device-01 -> server-a: queued while the classical connection opens"  "gateway: classical message opens the classical connection (lazily)"
has "$T/a.log"  "from device-01 (device hop classical; via gateway Gateway-Node-01, classical connection): hello from the device #0" \
                                                                                     "server-a: message arrives labelled from device-01"
has "$T/d1.log" "from server-a (classical hop at the sender): echo: hello from the device #1" "device-01: server-a's reply arrives labelled from server-a"

echo "-- 2. unknown destination, spoofed sender"
dev dev1 "$T/d1b.log" --to nobody --count 1 --stay 2
has "$T/d1b.log" "cannot deliver to nobody -- no such node"                          "device-01: unknown name answered with 'no such node'"
dev dev1 "$T/d1c.log" --to server-a --spoof-from device-99 --count 1 --stay 1
has "$T/g.log"  "dropped: device device-01 sent a 'from' label"                     "gateway: a device cannot write its own 'from' label"
hasnt "$T/a.log" "from device-99"                                                    "server-a: never sees the spoofed name"

echo "-- 3. a PQ connection to server-b; classical data then goes over it"
echo "/send server-b warm-up" >&9
wait_for "$T/g.log" "server-b PQ connection up" 100
has "$T/g.log"  "server-b PQ connection up (handshake [0-9]* ms) -- idle timeout"    "gateway: PQ connection opened, idle timeout scaled by the handshake-cost ratio"
dev dev1 "$T/d1d.log" --to server-b --count 1 --stay 2
has "$T/g.log"  "device-01 -> server-b over the PQ connection (device hop classical; upgraded to PQ)" \
                                                                                     "gateway: classical data uses the PQ connection when it is up"
has "$T/b.log"  "from device-01 (device hop classical; via gateway Gateway-Node-01, PQ connection)" \
                                                                                     "server-b: still told the device's own hop was classical"
hasnt "$T/g.log" "server-b classical connection up"                                  "gateway: no classical connection to server-b was needed"

echo "-- 4. idle timeout, keep-alives, closed too early"
wait_for "$T/g.log" "server-a classical connection idle .* closing (idle timeout" 150
has "$T/g.log"  "server-a classical connection idle .* closing (idle timeout; [1-9][0-9]* keep-alive" \
                                                                                     "gateway: idle classical connection closed; keep-alives sent meanwhile did not count"
dev dev1 "$T/d1e.log" --to server-a --count 1 --stay 2
has "$T/g.log"  "closed too early: idle timeout 3.0 s -> 6.0 s"                     "gateway: re-opened soon after its idle close -> timeout doubled (3 s -> 6 s)"

echo "-- 5. server-a writes to device-03, which is not connected: the gateway finds it"
timeout 40 "$T/device_dev3" "unix:$T/dev3.sock" --listen --loop >"$T/d3.log" 2>&1 &
pids="$pids $!"
sleep 0.5
echo "/send device-03 hello-three" >&7
wait_for "$T/d3.log" "hello-three" 150
has "$T/g.log"  "server-a -> device-03: device not connected -- queued; looking for it" "gateway: message for an offline device is queued"
has "$T/g.log"  "device device-03 connected from unix:$T/dev3.sock (we contacted it)" "gateway: found device-03 through the station list and contacted it"
has "$T/d3.log" "from server-a (classical hop at the sender): hello-three"            "device-03: the queued message is delivered"

echo "-- 6. server-b goes down: messages wait, then arrive when it is back"
kill "$(pgrep -f "$T/server_srvb")" 2>/dev/null
wait_for "$T/g.log" "server-b PQ connection lost" 50
dev dev1 "$T/d1f.log" --to server-b --text "while-b-was-down" --count 1 --stay 1
has "$T/g.log"  "device-01 -> server-b: queued while the classical connection opens" "gateway: server-b down -> message queued"
sleep 1
start_server srvb "$PB" "$T/b2.log" "$T/b2.fifo" 6
wait_for "$T/b2.log" "while-b-was-down" 150
has "$T/b2.log" "from device-01 .*: while-b-was-down #0"                              "server-b (restarted): the queued message arrives"

echo "-- 7. a message nobody can deliver is reported back to its sender"
dev dev1 "$T/d1h.log" --to server-a --count 1 --stay 0          # server-a can only answer through a connection the gateway opened
echo "/send device-77 ghost" >&7
wait_for "$T/a.log" "cannot deliver to device-77" 200
has "$T/a.log"  "cannot deliver to device-77 -- unreachable"                         "server-a: told that device-77 was unreachable"

kill $GWPID 2>/dev/null; wait $GWPID 2>/dev/null
echo "/list" >&9 2>/dev/null

echo "== phase 2: a gateway that requires PQ on every device hop"
rm -f "$T/g2.fifo"; mkfifo "$T/g2.fifo"
"$T/gateway" --router --l2 "unix:$G" --servers "$T/servers.txt" --console \
    --device-mode pq --idle-init 3 --idle-min 1 --keepalive 1 --queue-ttl 8 <"$T/g2.fifo" >"$T/g2.log" 2>&1 &
pids="$pids $!"
exec 5<>"$T/g2.fifo"
wait_for "$T/g2.log" "listening for devices" 100
sleep 0.5

echo "-- 8. device-02 (PQ build) -> server-a: PQ all the way"
dev dev2 "$T/d2.log" --to server-a --count 1 --stay 3
has "$T/d2.log" "session up: KEM=PQ SIG=PQ"                                          "device-02: PQ session with the gateway (ML-KEM + ML-DSA)"
has "$T/g2.log" "device-02 -> server-a: PQ connection not up -- queued while it opens (PQ data never goes over classical)" \
                                                                                     "gateway: PQ data waits for the PQ connection"
has "$T/a.log"  "from device-02 (device hop PQ; via gateway Gateway-Node-01, PQ connection)" "server-a: device-02's message arrives over PQ, labelled PQ"
has "$T/d2.log" "from server-a (PQ hop at the sender): echo: hello from the device #0" "device-02: the reply comes back"
hasnt "$T/g2.log" "server-a classical connection up"                                 "gateway: no classical connection was opened"

echo "-- 9. a classical-only device is refused when PQ is required"
dev dev1 "$T/d1g.log" --to server-a --count 1 --stay 1
has "$T/d1g.log" "handshake FAILED"                                                  "device-01: refused by the PQ-only gateway"
has "$T/g2.log"  "cannot satisfy the required mode"                                  "gateway: says why"

echo "-- 10. [TIMING] router handshake: one line per device handshake, with wall time and the gateway's CPU time"
timing() {  # gwlog result -> number of [TIMING] lines with that result and wall > 0, gateway-cpu > 0
    grep -E "\[TIMING\] router handshake $2 peer=[^ ]+ kem=(pq|classical) sig=(pq|classical) wall=[0-9.]+ ms gateway-cpu=[0-9.]+ ms" "$1" |
        awk '{for (i = 1; i <= NF; i++) { if ($i ~ /^wall=/) w = substr($i, 6); if ($i ~ /^gateway-cpu=/) c = substr($i, 13) }
              if (w + 0 > 0 && c + 0 > 0) n++} END {print n + 0}'
}
up1=$(cat "$T"/d1*.log "$T/d3.log" | grep -c "session up")
ok1=$(timing "$T/g.log" ok); all1=$(grep -c "\[TIMING\] router handshake ok" "$T/g.log")
if [ "$up1" -gt 0 ] && [ "$ok1" = "$up1" ] && [ "$all1" = "$up1" ]; then ok "phase 1: $ok1 '[TIMING] ... ok' lines for $up1 device sessions, each with wall and CPU > 0"
else bad "phase 1: $all1 '[TIMING] ... ok' lines ($ok1 with wall and CPU > 0) for $up1 device sessions"; fi
up2=$(grep -c "session up" "$T/d2.log"); ok2=$(timing "$T/g2.log" ok)
if [ "$up2" = 1 ] && [ "$ok2" = 1 ] && [ "$(grep -c '\[TIMING\] router handshake ok' "$T/g2.log")" = 1 ]; then
    ok "phase 2: one '[TIMING] ... ok' line for device-02's PQ session"
else bad "phase 2: $ok2 '[TIMING] ... ok' lines for $up2 device sessions"; fi
has "$T/g2.log" "\[TIMING\] router handshake ok peer=device-02 kem=pq sig=pq"         "phase 2: the line names the device and its PQ modes"
if [ "$(grep -c '\[TIMING\] router handshake FAILED' "$T/g2.log")" = 1 ]; then ok "phase 2: the refused handshake gets exactly one FAILED line"
else bad "phase 2: $(grep -c '\[TIMING\] router handshake FAILED' "$T/g2.log") FAILED lines for one refused handshake"; fi

echo
if [ "$fail" = 0 ]; then echo "test-router-e2e: ALL PASSED"; else echo "test-router-e2e: FAILURES (logs in $T)"; fi
exit "$fail"

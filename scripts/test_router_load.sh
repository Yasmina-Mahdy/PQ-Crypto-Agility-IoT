#!/bin/bash
# Many devices and many servers through one gateway at the same time (make test-router-load).
# Run from the repo root.
#
# One CA; a router gateway; 3 servers (server-1..3, --router --echo) and N devices (LOAD_DEVICES,
# default 12), each with its own certificate name. Devices reach the gateway over the layer-2 link
# (AF_UNIX datagrams), servers over TCP: N device sessions + up to 2 sessions per server.
#
#   1. all devices at once, each to its server (device i -> server-(i mod 3 + 1)), K messages each
#      (LOAD_MESSAGES, default 10): every echo comes back to the right device, nothing lost
#   2. a stuck server (SIGSTOP) that the gateway keeps sending to: the gateway closes only that
#      connection when its outbox overflows, and devices talking to the other servers keep getting
#      their echoes in time (with sends done under the router's table lock, one blocked socket write
#      stalled every session for up to the 10 s send timeout)
#   3. FPGA switching (--aes-hw --fpga-swap) with a stand-in loader: PQ device handshakes make the gateway
#      switch to Keccak, and it switches back to AES-GCM afterwards; traffic keeps flowing meanwhile. No FPGA
#      here, so every self-test fails and everything runs in software -- which is the fallback being tested.
#
# Env (set by the Makefile): same as scripts/test_router_e2e.sh.
set -u

T=build/test-router-load
P0=${TEST_ROUTER_LOAD_PORT:-19980}
N=${LOAD_DEVICES:-12}
K=${LOAD_MESSAGES:-10}
rm -rf "$T"; mkdir -p "$T"
fail=0
ok()  { printf '  PASS  %s\n' "$1"; }
bad() { printf '  FAIL  %s\n' "$1"; fail=1; }
has() { if grep -q -- "$2" "$1"; then ok "$3"; else bad "$3  (no match for: $2 in $1)"; fi; }
wait_for() { local f=$1 pat=$2 n=${3:-100}; while [ "$n" -gt 0 ]; do grep -q -- "$pat" "$f" 2>/dev/null && return 0; sleep 0.1; n=$((n - 1)); done; return 1; }
pids=""
cleanup() { for p in $pids; do kill -CONT "$p" 2>/dev/null; kill "$p" 2>/dev/null; done; wait 2>/dev/null; }
trap cleanup EXIT

echo "== a CA, the gateway, 3 servers and $N devices, each with its own certificate name"
env $CA_ENV ./ca_tool init --pki-dir "$T/pki" --no-passphrase </dev/null >/dev/null 2>&1 || { echo "ca_tool init failed"; exit 1; }
enroll() {  # node cn
    ./ca_tool keygen --node "$1" --cn "$2" --pki-dir "$T/pki" >/dev/null || exit 1
    env $CA_ENV ./ca_tool sign "$T/pki/$1.csr" --pki-dir "$T/pki" --assume-yes >/dev/null 2>&1 || exit 1
    ./ca_tool embed --node "$1" --cn "$2" --pki-dir "$T/pki" --gen-dir "$T/gen" >/dev/null || exit 1
}
enroll gateway Gateway-Node-01
for s in 1 2 3; do enroll "srv$s" "server-$s"; done
for i in $(seq -w 1 "$N"); do enroll "dev$i" "device-$i"; done

echo "== building"
$CC $CFLAGS $INCLUDES -I"$T/gen" -I"$T/gen/gateway" -o "$T/gateway" gateway.c $L2_SRCS \
    $CRYPTO_SRCS $TRUST_CORE_SRCS $TRUST_ANCHOR_SRC $TRUST_PORT_SRC $TRUST_CAPI_SRCS $RISK_SRCS $LIBDIRS $LDFLAGS || { echo "gateway build failed"; exit 1; }
for s in 1 2 3; do
    $CC $CFLAGS $SERVER_INCLUDES -I"$T/gen" -I"$T/gen/srv$s" -o "$T/server_srv$s" server.c $L2_SRCS \
        $CRYPTO_SRCS $TRUST_CORE_SRCS $TRUST_ANCHOR_SRC $TRUST_PORT_SRC $TRUST_CAPI_SRCS $RISK_SRCS $LIBDIRS $LDFLAGS || { echo "server build failed"; exit 1; }
done
WC_SRCS=""
for n in $(grep -E '^[a-z0-9_]+$' wolfcrypt_min/sources.txt); do WC_SRCS="$WC_SRCS $WOLFSSL_ROOT/wolfcrypt/src/$n.c"; done
DEVFLAGS="-std=c11 -O1 -w -D_GNU_SOURCE -DWOLFSSL_USER_SETTINGS -I. -I./session-management -I./Crypto/include -I./risk_v2/include \
    -I./esp32/components/wolfcrypt_min/include -I./wolfcrypt_min -I$WOLFSSL_ROOT"
mkdir -p "$T/obj"
for f in session-management/device_session.c risk_v2/src/wire/rv2_wire_codec.c Crypto/src/crypto_api_wolf.c session-management/l2_link.c \
         session-management/l2_stream.c risk_v2/src/wire/rv2_wire_codec.c trust/src/cert_verify.c $TRUST_CORE_SRCS $TRUST_PORT_SRC \
         trust/src/trust_backend_wolfssl.c $WC_SRCS; do
    $CC $DEVFLAGS -I"$T/gen" -I"$T/gen/dev01" -c "$f" -o "$T/obj/$(echo "$f" | tr '/' '_').o" || { echo "device build failed: $f"; exit 1; }
done
for i in $(seq -w 1 "$N"); do
    $CC $DEVFLAGS -I"$T/gen" -I"$T/gen/dev$i" -o "$T/device_dev$i" tools/l2_device_pc.c $TRUST_ANCHOR_SRC \
        "$T"/obj/*.o -lm -lpthread || { echo "device build failed (dev$i)"; exit 1; }
done
PQFLAGS="-DDEVICE_PQ_KEM -DDEVICE_PQ_SIG"
mkdir -p "$T/obj_pq"
for f in session-management/device_session.c risk_v2/src/wire/rv2_wire_codec.c Crypto/src/crypto_api_wolf.c session-management/l2_link.c \
         session-management/l2_stream.c risk_v2/src/wire/rv2_wire_codec.c trust/src/cert_verify.c $TRUST_CORE_SRCS $TRUST_PORT_SRC \
         trust/src/trust_backend_wolfssl.c $WC_SRCS; do
    $CC $DEVFLAGS $PQFLAGS -I"$T/gen" -I"$T/gen/dev01" -c "$f" -o "$T/obj_pq/$(echo "$f" | tr '/' '_').o" || { echo "PQ device build failed: $f"; exit 1; }
done
for i in 01 02 03; do
    $CC $DEVFLAGS $PQFLAGS -I"$T/gen" -I"$T/gen/dev$i" -o "$T/device_pq_dev$i" tools/l2_device_pc.c $TRUST_ANCHOR_SRC \
        "$T"/obj_pq/*.o -lm -lpthread || { echo "PQ device build failed (dev$i)"; exit 1; }
done

# device hops decided by the risk engine from each device's signed manifest (Classical stream types only)
for i in $(seq -w 1 "$N"); do
    sh scripts/rv2_test_manifest.sh "$T/manifests" "device-$i" bedside-monitor '"device-heartbeat", "time-sync"' || exit 1
done
RISK="--manifest-dir $T/manifests --manifest-issuer-pk $T/manifests/issuer.pk --jev-work $T/jev"
: > "$T/servers.txt"
for s in 1 2 3; do printf 'server-%d 127.0.0.1:%d\n' "$s" $((P0 + s)) >> "$T/servers.txt"; done
export PQ_PKI_DIR="$T/pki" PQ_LOG_BRIEF=1

declare -A SPID
for s in 1 2 3; do
    "$T/server_srv$s" $((P0 + s)) --router --echo >"$T/s$s.log" 2>&1 &
    SPID[$s]=$!; pids="$pids $!"
done
G="$T/gw.sock"
rm -f "$T/g.fifo"; mkfifo "$T/g.fifo"
"$T/gateway" --router --l2 "unix:$G" --servers "$T/servers.txt" --console $RISK \
    --outbox 32 --keepalive 30 --idle-init 60 --l2-stations-cmd "true" <"$T/g.fifo" >"$T/g.log" 2>&1 &
pids="$pids $!"; GWPID=$!
exec 9<>"$T/g.fifo"
wait_for "$T/g.log" "listening for devices" 100 || { echo "gateway did not start"; tail -20 "$T/g.log"; exit 1; }
sleep 0.5

dev() {  # i server log args...
    local i=$1 s=$2 log=$3; shift 3
    timeout 60 "$T/device_dev$i" "unix:$T/dev$i.sock,$G" --to "server-$s" "$@" >"$log" 2>&1
}

echo "-- 1. $N devices at once, $K messages each, to 3 servers"
t0=$(date +%s.%N)
dpids=""
for i in $(seq -w 1 "$N"); do
    s=$(( (10#$i - 1) % 3 + 1 ))
    dev "$i" "$s" "$T/d$i.log" --count "$K" --interval 100 --stay 4 &
    dpids="$dpids $!"
done
for p in $dpids; do wait "$p"; done
t1=$(date +%s.%N)
lost=0; misrouted=0; sessions=0
for i in $(seq -w 1 "$N"); do
    s=$(( (10#$i - 1) % 3 + 1 ))
    grep -q "session up" "$T/d$i.log" && sessions=$((sessions + 1))
    got=$(grep -c "from server-$s .*echo: hello from the device #" "$T/d$i.log")
    [ "$got" -lt "$K" ] && { lost=$((lost + K - got)); echo "     device-$i: $got/$K echoes"; }
    grep "echo: " "$T/d$i.log" | grep -vq "from server-$s " && misrouted=$((misrouted + 1))
done
[ "$sessions" -eq "$N" ] && ok "$N device sessions up at the same time" || bad "device sessions up: $sessions/$N"
[ "$lost" -eq 0 ] && ok "all $((N * K)) echoes came back to the right device" || bad "$lost echo(es) missing"
[ "$misrouted" -eq 0 ] && ok "no reply reached a device from the wrong server" || bad "$misrouted device(s) got replies from the wrong server"
for s in 1 2 3; do
    exp=0; for i in $(seq -w 1 "$N"); do [ $(( (10#$i - 1) % 3 + 1 )) -eq "$s" ] && exp=$((exp + K)); done
    got=$(grep -c "<- from device-.*hello from the device #" "$T/s$s.log")
    [ "$got" -ge "$exp" ] && ok "server-$s received its $exp messages" || bad "server-$s received $got/$exp messages"
done
printf '     (%d devices x %d messages in %.1f s)\n' "$N" "$K" "$(echo "$t1 - $t0" | bc)"

echo "-- 1b. one device, one session, three servers (--to server-1,server-2,server-3: each message to the next)"
timeout 60 "$T/device_dev05" "unix:$T/dev05.sock,$G" --to server-1,server-2,server-3 --count 6 --interval 150 --stay 3 \
    >"$T/d05m.log" 2>&1
spread=1
for s in 1 2 3; do [ "$(grep -c "from server-$s .*echo: " "$T/d05m.log")" -eq 2 ] || spread=0; done
[ "$spread" -eq 1 ] && [ "$(grep -c "session up" "$T/d05m.log")" -eq 1 ] \
    && ok "device-05: 2 echoes from each of the 3 servers over its one session" \
    || bad "device-05 multi-server: $(grep -c "echo: " "$T/d05m.log") echoes, $(grep -c "session up" "$T/d05m.log") session(s)"

echo "-- 2. a stuck server does not stall the others"
echo "/send server-3 warm-up" >&9
wait_for "$T/g.log" "server-3 PQ connection up" 100 || bad "PQ connection to server-3 came up"
kill -STOP "${SPID[3]}"
BIG=$(head -c 1300 /dev/zero | tr '\0' 'x')
( for j in $(seq 1 6000); do echo "/send server-3 $BIG"; done >&9 ) &
flood=$!
sleep 1
dev 01 1 "$T/d01b.log" --count 5 --interval 100 --stay 2
dev 02 2 "$T/d02b.log" --count 5 --interval 100 --stay 2
wait $flood
got1=$(grep -c "from server-1 .*echo: " "$T/d01b.log"); got2=$(grep -c "from server-2 .*echo: " "$T/d02b.log")
[ "$got1" -eq 5 ] && [ "$got2" -eq 5 ] && ok "while server-3 is stuck, devices on server-1 and server-2 got all their echoes within 2 s" \
    || bad "echoes while server-3 is stuck: server-1 $got1/5, server-2 $got2/5"
wait_for "$T/g.log" "server-3 is not keeping up" 100
has "$T/g.log" "server-3 is not keeping up (32 messages waiting to be sent) -- closing that connection" \
    "gateway: closes only the stuck server's connection when its outbox overflows"
kill -CONT "${SPID[3]}"
dev 03 3 "$T/d03b.log" --count 2 --interval 100 --stay 3
[ "$(grep -c "from server-3 .*echo: " "$T/d03b.log")" -eq 2 ] && ok "server-3 reachable again once it resumes (new connection)" \
    || bad "server-3 reachable again once it resumes"

echo "-- 2b. per-session rekey on a classical device, while it is sending"
dev 04 1 "$T/d04r.log" --count 12 --interval 250 --stay 3 &
dp=$!
sleep 1
echo "/rekey device-04 pq" >&9
wait_for "$T/g.log" "device-04: cannot rekey to KEM PQ" 50 && ok "rekey to a mode the device did not offer: refused, session unchanged" \
    || bad "rekey to an unoffered mode refused"
sleep 0.5
echo "/rekey device-04" >&9
wait $dp
has "$T/d04r.log" "REKEYED: KEM=classical SIG=classical" "device-04: rekeyed (fresh classical keys) mid-session"
has "$T/g.log" "device-04: rekeyed in [0-9]* ms -- KEM=classical" "gateway: that one session rekeyed"
[ "$(grep -c "from server-1 .*echo: " "$T/d04r.log")" -eq 12 ] && ok "device-04: all 12 echoes, before and after the rekey" \
    || bad "device-04 echoes across the rekey: $(grep -c "from server-1 .*echo: " "$T/d04r.log")/12"

echo "-- 3. FPGA switching with live PQ traffic (stand-in loader, no FPGA: self-tests fail -> software)"
kill "$GWPID" 2>/dev/null; wait "$GWPID" 2>/dev/null
export PQ_FPGA_STATE_FILE="$T/fpga_state"
echo aes > "$PQ_FPGA_STATE_FILE"
printf '#!/bin/sh\necho "$1" >> "%s"\necho none > "%s"\nsleep 0.2\necho "$1" > "%s"\n' \
    "$T/swaps.log" "$PQ_FPGA_STATE_FILE" "$PQ_FPGA_STATE_FILE" > "$T/fake_swap.sh"
chmod +x "$T/fake_swap.sh"
rm -f "$T/g2.fifo"; mkfifo "$T/g2.fifo"
"$T/gateway" --router --l2 "unix:$G" --servers "$T/servers.txt" --console \
    --device-mode pq --aes-hw --fpga-swap --fpga-cmd "$T/fake_swap.sh" --fpga-dwell 0.5 --fpga-grace 0.3 \
    --keepalive 30 --idle-init 60 --l2-stations-cmd "true" <"$T/g2.fifo" >"$T/g2.log" 2>&1 &
pids="$pids $!"; GWPID=$!
exec 9<>"$T/g2.fifo"
wait_for "$T/g2.log" "listening for devices" 100 || { bad "gateway with --fpga-swap started"; tail -20 "$T/g2.log"; }
has "$T/g2.log" "FPGA: AES-GCM loaded" "gateway: reads the loaded design from the state file"
has "$T/g2.log" "FPGA switching on" "gateway: switching enabled"
dpids=""
for i in 01 02 03; do
    timeout 60 "$T/device_pq_dev$i" "unix:$T/pqdev$i.sock,$G" --to "server-$((10#$i))" --count 5 --interval 200 --stay 3 \
        >"$T/pq$i.log" 2>&1 & dpids="$dpids $!"
done
for p in $dpids; do wait "$p"; done
pqok=0
for i in 01 02 03; do
    grep -q "session up: KEM=PQ" "$T/pq$i.log" && [ "$(grep -c "from server-$((10#$i)) .*echo: " "$T/pq$i.log")" -eq 5 ] && pqok=$((pqok + 1))
done
[ "$pqok" -eq 3 ] && ok "3 PQ devices: sessions up and all echoes back while the gateway switches" || bad "PQ devices complete: $pqok/3"
has "$T/g2.log" "\[FPGA\] switching AES-GCM -> Keccak" "gateway: PQ handshakes pending -> switches to Keccak"
grep -q keccak "$T/swaps.log" 2>/dev/null && ok "  ...ran the loader for keccak" || bad "  ...ran the loader for keccak"
has "$T/g2.log" "did not pass its self-test -- software" "  ...no FPGA here: self-test fails, stays in software"
wait_for "$T/swaps.log" "aes" 100 && ok "  ...and asks for AES-GCM again once none is pending" || bad "  ...asks for AES-GCM again"
echo "/stats" >&9
wait_for "$T/g2.log" "time loaded:" 50
has "$T/g2.log" "0 PQ handshake(s) pending" "/stats: no PQ handshake left pending"

echo "-- 4. several sessions rekey at once while traffic flows (PQ devices, server connections)"
dpids=""
for i in 01 02 03; do
    timeout 60 "$T/device_pq_dev$i" "unix:$T/pqdev$i.sock,$G" --to "server-$((10#$i))" --count 16 --interval 250 --stay 4 \
        >"$T/pqr$i.log" 2>&1 & dpids="$dpids $!"
done
sleep 1.5
echo "/rekey device-01 classical" >&9
echo "/rekey device-02" >&9
echo "/rekey server-3" >&9
for p in $dpids; do wait "$p"; done
has "$T/pqr01.log" "REKEYED: KEM=classical SIG=classical" "device-01: PQ -> classical, mid-session"
has "$T/pqr02.log" "REKEYED: KEM=PQ SIG=PQ" "device-02: fresh PQ keys, mid-session"
has "$T/s3.log" "connection rekeyed -- new keys active" "server-3: its connection rekeyed (keeps its type)"
lost=0
for i in 01 02 03; do
    got=$(grep -c "from server-$((10#$i)) .*echo: " "$T/pqr$i.log")
    [ "$got" -ne 16 ] && { lost=$((lost + 16 - got)); echo "     device-$i: $got/16"; }
done
[ "$lost" -eq 0 ] && ok "all 48 echoes arrived across three simultaneous rekeys" || bad "$lost echo(es) lost across the rekeys"
grep -q "rekey FAILED" "$T/g2.log" && bad "gateway: a rekey failed" || ok "gateway: no rekey failed"

[ $fail -eq 0 ] && echo "test-router-load: ALL PASSED" || { echo "test-router-load: FAILURES"; exit 1; }

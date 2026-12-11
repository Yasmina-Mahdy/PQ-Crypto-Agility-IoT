#!/bin/bash
# Network enrollment end to end on loopback (make test-enroll). Run from the repo root.
#
# A CA with a passphrase; ca/tools/enroll_server.py; the host build of the device console (client_store).
#   manual   enroll -> queued -> ca_tool sign -> enroll-fetch
#
# Env (set by the Makefile): CC CFLAGS WOLFSSL_INC WOLFSSL_LIB CA_ENV TRUST_PORT_SRC
set -u

T=build/test-enroll
PORT=${TEST_ENROLL_PORT:-19400}
PASS="enroll-test-passphrase"
rm -rf "$T"; mkdir -p "$T"
fail=0
ok()  { printf '  PASS  %s\n' "$1"; }
bad() { printf '  FAIL  %s\n' "$1"; fail=1; }
has()   { if grep -q -- "$2" "$1"; then ok "$3"; else bad "$3  (no match for: $2 in $1)"; fi; }
hasnt() { if grep -q -- "$2" "$1"; then bad "$3  (unexpected: $2 in $1)"; else ok "$3"; fi; }
wait_for() { local f=$1 pat=$2 n=${3:-100}; while [ "$n" -gt 0 ]; do grep -q -- "$pat" "$f" 2>/dev/null && return 0; sleep 0.1; n=$((n - 1)); done; return 1; }
svc_pid=""
stop_svc() { [ -n "$svc_pid" ] && { kill "$svc_pid" 2>/dev/null; wait "$svc_pid" 2>/dev/null; svc_pid=""; }; }
trap stop_svc EXIT
CA="env $CA_ENV ./ca_tool"

echo "== a CA with a passphrase, and the device console built against it"
printf '%s\n%s\n' "$PASS" "$PASS" | $CA init --pki-dir "$T/pki" >/dev/null 2>&1 || { echo "ca_tool init failed"; exit 1; }
./ca_tool embed --node client --ca-only --pki-dir "$T/pki" --gen-dir "$T/gen" >/dev/null || { echo "embed failed"; exit 1; }
$CC $CFLAGS -DTRUST_NODE_CERT_STORE -I. -I./session-management -I"$WOLFSSL_INC" -I"$T/gen" -I"$T/gen/client" \
    -o "$T/client_store" apps/client.c apps/client_console.c trust/src/der_min.c trust/src/trust_verify.c trust/src/trust_anchor.c \
    trust/src/csr.c trust/src/codec.c "$TRUST_PORT_SRC" trust/src/trust_backend_wolfssl.c \
    -L"$WOLFSSL_LIB" -lwolfssl -lm -lpthread || { echo "client_store build failed"; exit 1; }

# device DIR COMMANDS... : runs the console with its own key store, against the service
device() { local d=$1; shift; mkdir -p "$d"; printf '%s\n' "$@" quit | PQ_PKI_DIR="$d" PQ_ENROLL_HOST=127.0.0.1 PQ_ENROLL_PORT=$PORT "$T/client_store" --console 2>&1; }
start_svc() { # LOG ARGS...: starts enroll_server.py
    local log=$1; shift
    printf '%s\n' "$PASS" | env $CA_ENV python3 -I ca/tools/enroll_server.py --pki-dir "$T/pki" --port $PORT --rate-per-minute 1000 "$@" >"$log" 2>&1 &
    svc_pid=$!
    wait_for "$log" "enrollment service on" 150 || { bad "service started ($log)"; cat "$log"; return 1; }
}

echo "== the manual flow: queued, ca_tool sign, enroll-fetch"
start_svc "$T/svc2.log" || exit 1
device "$T/dev1" "enroll nowait" >"$T/dev1.log"
has "$T/dev1.log" "enrollment service: accepted" "the request is accepted"
CSR=$(ls -t "$T/pki/pending"/client-*.csr 2>/dev/null | head -1)
[ -n "$CSR" ] && ok "queued in pending/" || bad "queued in pending/"
printf '%s\n' "$PASS" | $CA sign "$CSR" --pki-dir "$T/pki" --assume-yes >"$T/sign.log" 2>&1
has "$T/sign.log" "issued .*client_pq.crt.der" "ca_tool sign issues it (passphrase)"
device "$T/dev1" enroll-fetch selftest >"$T/dev1b.log"
has "$T/dev1b.log" "enrollment complete" "enroll-fetch installs the certs"
has "$T/dev1b.log" "self-test: PASSED" "selftest passes"
stop_svc

[ $fail -eq 0 ] && echo "test-enroll: ALL PASSED" || { echo "test-enroll: FAILURES"; exit 1; }

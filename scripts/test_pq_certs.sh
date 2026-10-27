#!/bin/sh
# Certificates issued by ca/ in both modes, checked by the device's wolfCrypt verifier (make test-pq-certs).
# Env (from the Makefile): CC CFLAGS CA_ENV WOLF_DEV_CFLAGS WOLF_DEV_SRCS TRUST_CORE_SRCS TRUST_PORT_SRC
set -u
T=build/test-pq-certs
rm -rf "$T"; mkdir -p "$T"
for p in ours foreign; do
    env $CA_ENV ./ca_tool init --pki-dir "$T/$p" --no-passphrase </dev/null >/dev/null 2>&1 || { echo "ca_tool init failed ($p)"; exit 1; }
    ./ca_tool keygen --node client --pki-dir "$T/$p" >/dev/null || exit 1
    env $CA_ENV ./ca_tool sign "$T/$p/client.csr" --pki-dir "$T/$p" --assume-yes >/dev/null 2>&1 || exit 1
done
$CC $WOLF_DEV_CFLAGS -o "$T/test_pq_certs" tests/test_pq_certs.c $TRUST_CORE_SRCS $TRUST_PORT_SRC trust/src/trust_backend_wolfssl.c \
    $WOLF_DEV_SRCS -lm -lpthread || { echo "build failed"; exit 1; }
"$T/test_pq_certs" "$T/ours" "$T/foreign"

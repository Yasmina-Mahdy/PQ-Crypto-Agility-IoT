#!/bin/sh
# The self-provisioning flow, end to end: a device that makes its OWN keys
# (client built with -DTRUST_NODE_CERT_STORE — what the ESP32 runs), asks the CA
# for a certificate, and installs the answer. Called by test-trust and
# test-esp32-port with the client_store binary they built (full wolfSSL and the
# minimal wolfCrypt respectively).
#
#   test_device_keys.sh BIN CA_DIR FOREIGN_DIR WORK
#
# BIN          client built with -DTRUST_NODE_CERT_STORE (posix port: files under $PQ_PKI_DIR)
# CA_DIR       the CA's pki dir, whose CA public key BIN has baked in (copied, not modified)
# FOREIGN_DIR  an unrelated CA's pki dir that holds a look-alike client cert
# WORK         scratch dir
# Env: CA_ENV (e.g. OPENSSL_MODULES=...) for ca_tool. Run from the repo root.
set -u

BIN=$1; CA=$2; FOREIGN=$3; W=$4
fail=0
ok()  { printf '  PASS  %s\n' "$1"; }
bad() { printf '  FAIL  %s\n' "$1"; fail=1; }
pem() { echo "-----BEGIN CERTIFICATE-----"; base64 -w64 "$1"; echo "-----END CERTIFICATE-----"; }

rm -rf "$W/dev" "$W/ca" "$W/outs"; mkdir -p "$W/outs"
cp -r "$CA" "$W/ca"          # a private copy: `ca_tool sign` overwrites the client cert files in it
DEV="$W/dev"
n=0
# runs console commands (one per argument line, fed on stdin) on the device, output to $W/out.txt (and kept in outs/)
dev() { n=$((n+1)); printf '%s\n' "$@" | env PQ_PKI_DIR="$DEV" "$BIN" --console >"$W/out.txt" 2>&1; cp "$W/out.txt" "$W/outs/$n.txt"; }
# same, with a certificate pasted after the first command line
dev_cert() { cmd=$1; file=$2; n=$((n+1)); { echo "$cmd"; pem "$file"; echo; echo quit; } | env PQ_PKI_DIR="$DEV" "$BIN" --console >"$W/out.txt" 2>&1; cp "$W/out.txt" "$W/outs/$n.txt"; }
has()   { if grep -q "$2" "$W/out.txt"; then ok "$1"; else bad "$1"; sed 's/^/        | /' "$W/out.txt" | head -14; fi; }
hasnt() { if grep -q "$2" "$W/out.txt"; then bad "$1"; sed 's/^/        | /' "$W/out.txt" | head -14; else ok "$1"; fi; }

echo "== extra certs for the negative tests"
cp "$W/ca/client_classical.crt.der" "$W/other_key_classical.der"     # issued to a key the device does not have
cp "$W/ca/client_pq.crt.der"        "$W/other_key_pq.der"
./ca_tool keygen --node server --pki-dir "$W/ca" >/dev/null || exit 1
env $CA_ENV ./ca_tool sign "$W/ca/server.csr" --pki-dir "$W/ca" --assume-yes >/dev/null 2>&1 || exit 1   # right CA, wrong CN

echo "== a fresh device"
dev selftest quit
has "selftest on a device with no key says so, and fails" "no secret key yet"
has "selftest reports FAILED" "self-test: FAILED"
dev "install-cert classical" quit
has "install-cert before keygen is refused" "run keygen first"

echo "== keygen"
dev keygen quit
has "keygen generates and stores the keys" "keys generated and stored"
has "keygen prints the Ed25519 fingerprint" "Ed25519   public key SHA-256"
has "keygen prints the ML-DSA-65 fingerprint" "ML-DSA-65 public key SHA-256"
fp1=$(grep 'Ed25519   public key' "$W/out.txt" | awk '{print $NF}')
for m in classical pq; do
    [ -f "$DEV/client_identity_$m.key" ] && [ "$(stat -c %a "$DEV/client_identity_$m.key")" = 600 ] \
        && ok "$m secret key is stored in a 0600 file" || bad "$m secret key file missing or not 0600"
done
dev keygen quit
has "a second keygen is refused (keys exist)" "already has a key"

echo "== certificate request"
dev csr quit
has "csr prints a PEM request" "BEGIN PQIOT CERTIFICATE REQUEST"
sed -n '/BEGIN PQIOT CERTIFICATE REQUEST/,/END PQIOT CERTIFICATE REQUEST/p' "$W/out.txt" > "$W/dev.csr"
if env $CA_ENV ./ca_tool sign "$W/dev.csr" --pki-dir "$W/ca" --assume-yes >"$W/sign.txt" 2>&1; then
    ok "ca_tool accepts the device's request (its proof of possession verifies) and issues both certs"
else
    bad "ca_tool rejected the device's request"; sed 's/^/        | /' "$W/sign.txt" | head
fi

echo "== install-cert"
for m in classical pq; do
    dev_cert "install-cert $m" "$W/other_key_$m.der";            has "$m: a cert for a different key is REJECTED" "different key"
    dev_cert "install-cert $m" "$FOREIGN/client_$m.crt.der";     has "$m: a foreign CA's cert is REJECTED" "REJECTED"
    dev_cert "install-cert $m" "$W/ca/server_$m.crt.der";        has "$m: a cert for another CN is REJECTED" "REJECTED"
    cp "$W/ca/client_$m.crt.der" "$W/bad_$m.der"; printf '\377' | dd of="$W/bad_$m.der" bs=1 seek=100 conv=notrunc 2>/dev/null
    dev_cert "install-cert $m" "$W/bad_$m.der";                  has "$m: a tampered cert is REJECTED" "REJECTED"
    [ ! -f "$DEV/client_cert_$m.der" ] && ok "$m: nothing was stored by the rejected attempts" || bad "$m: a rejected cert was stored"
    dev_cert "install-cert $m" "$W/ca/client_$m.crt.der";        has "$m: the cert issued for this device's request is INSTALLED" "INSTALLED"
done

echo "== selftest with the provisioned identity"
dev selftest quit
has "selftest passes" "self-test: PASSED"
[ "$(grep -c 'sign/verify round trip: OK' "$W/out.txt")" = 2 ] && ok "both keys sign, and the signatures verify under the certified keys" \
    || { bad "sign/verify round trip did not succeed for both modes"; sed 's/^/        | /' "$W/out.txt" | head -20; }
dev "info" quit
has "info shows the stored secret key" "stored on this device"
hasnt "info does not claim a missing key" "none yet"
dev selftest quit
has "the identity persists across restarts" "self-test: PASSED"

echo "== secret keys are never printed"
seed=$(od -An -v -tx1 -j32 -N32 "$DEV/client_identity_classical.key" | tr -d ' \n')
pqsk=$(od -An -v -tx1 -j1952 -N32 "$DEV/client_identity_pq.key" | tr -d ' \n')
if cat "$W"/outs/*.txt | grep -qi -e "$seed" -e "$pqsk"; then bad "secret key material appeared in the console output"; else ok "no secret key bytes in any console output (keygen, csr, info, selftest)"; fi

echo "== replacing and wiping"
dev "keygen force" quit
has "keygen force makes a new key" "keys generated and stored"
fp2=$(grep 'Ed25519   public key' "$W/out.txt" | awk '{print $NF}')
[ -n "$fp1" ] && [ "$fp1" != "$fp2" ] && ok "the new key differs from the old one" || bad "keygen force produced the same key"
dev selftest quit
has "the old certificates no longer count: none installed" "no certificate installed yet"
dev "wipe" quit
has "wipe without 'yes' does nothing" "Type: wipe yes"
[ -f "$DEV/client_identity_pq.key" ] && ok "keys are still there after a bare wipe" || bad "a bare wipe deleted the keys"
dev "wipe yes" quit
has "wipe yes erases everything" "all keys and certificates of this device are gone"
dev selftest quit
has "after wipe the device has no key" "no secret key yet"

echo
if [ "$fail" = 0 ]; then echo "test-device-keys: ALL PASSED"; else echo "test-device-keys: FAILURES"; fi
exit "$fail"

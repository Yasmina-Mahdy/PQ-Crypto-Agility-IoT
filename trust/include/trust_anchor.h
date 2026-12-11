#ifndef TRUST_ANCHOR_H
#define TRUST_ANCHOR_H

/*
 * trust_anchor.h — build-time trust: the CA public key and this node's own
 * CA-issued certificate, both compiled into the binary.
 *
 * Enrollment (ca/tools/ca_tool.c) is where trust is created: a human on the
 * CA machine approves a node's request, the CA signs its cert, and
 * `ca_tool embed` writes trust/generated/{ca_pk.h, <node>/node_cert.h}. The
 * node's SECRET key never leaves the node (a 0600 file, or on a self-
 * provisioning device like the ESP32 a key it generated itself — see
 * trust_port.h) and is never baked in.
 *
 * At runtime peers swap their baked certs and check them here against the
 * baked CA public key — no runtime CSR, no CA root cert on the wire.
 *
 * Deliberately free of any X.509 / OpenSSL / wolfSSL dependency: signatures
 * are checked by a pluggable backend (trust_backend_verify), provided by
 * trust_backend_cryptoapi.c (liboqs/libsodium — server, gateway, ca_tool) or
 * trust_backend_wolfssl.c (wolfCrypt — client).
 */

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include "session-management/session_ctx.h"

/* Common names of the demo topology (kept in sync with ca/include/ca.h). */
#define TRUST_CN_CA      "IoT-Local-CA"
#define TRUST_CN_GATEWAY "Gateway-Node-01"
#define TRUST_CN_SERVER  "Server-Node-01"
#define TRUST_CN_CLIENT  "Client-Node-01"

/* Roles: the names a peer of each kind may carry. Each node has its own name (its address
 * when routing), given at enrolment: `ca_tool keygen --node dev01 --cn device-01`. A pattern
 * is a '|'-separated list of names; a trailing '*' matches any suffix. The demo's fixed names
 * stay valid. Pass one of these as expected_cn below. */
#define TRUST_ROLE_GATEWAY TRUST_CN_GATEWAY "|gateway-*"
#define TRUST_ROLE_SERVER  TRUST_CN_SERVER  "|server-*"
#define TRUST_ROLE_DEVICE  TRUST_CN_CLIENT  "|device-*"

/* 1 if cn matches pattern (see above), else 0. */
int trust_cn_matches(const char *cn, const char *pattern);

/* Where a node keeps its secret key files (<dir>/<node>_identity_<mode>.key,
 * raw pk||sk). Defaults to "pki"; override with the PQ_PKI_DIR env var. */
#define TRUST_KEY_DIR_ENV     "PQ_PKI_DIR"
#define TRUST_DEFAULT_KEY_DIR "pki"

/* Raw key sizes: Ed25519 (libsodium: 32 B pk / 64 B sk) and ML-DSA-65
 * (liboqs: 1952 B pk / 4032 B sk). */
size_t trust_sig_pk_len(sig_mode_t mode);
/* Length of a signing secret key for the given signature mode. */
size_t trust_sig_sk_len(sig_mode_t mode);

/* Signature backend. Returns 0 iff `sig` is a valid signature over `msg`
 * under raw public key `pk` for `mode`. */
int trust_backend_verify(sig_mode_t mode,
                         const uint8_t *pk, size_t pk_len,
                         const uint8_t *msg, size_t msg_len,
                         const uint8_t *sig, size_t sig_len);

/* Largest signature any mode produces (ML-DSA-65: 3309 B; Ed25519: 64 B). */
#define TRUST_SIG_MAX 3309

/* Generates a long-term keypair for `mode`: pk_out gets trust_sig_pk_len(mode)
 * bytes, sk_out trust_sig_sk_len(mode) bytes (Ed25519: seed||pk, like libsodium;
 * ML-DSA-65: the FIPS 204 secret key). Returns 0 / -1. The wolfCrypt backend
 * draws its randomness from trust_port_random(). */
int trust_backend_keygen(sig_mode_t mode, uint8_t *pk_out, uint8_t *sk_out);

/* Signs msg with secret key sk (trust_sig_sk_len(mode) bytes); sig_out must hold
 * TRUST_SIG_MAX bytes. Returns 0 / -1. Pure ML-DSA with an empty context. */
int trust_backend_sign(sig_mode_t mode, const uint8_t *sk,
                       const uint8_t *msg, size_t msg_len,
                       uint8_t *sig_out, size_t *sig_len_out);

/* SHA-256, from the same backend (used for the fingerprints in the logs). */
int trust_backend_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

/* ── Logging ────────────────────────────────────────────────────────────
 * Off by default. With a stream set (server and gateway pass stdout),
 * trust_verify_cert_with_pk() narrates each check it makes, and cert_verify.c
 * narrates what it signs / verifies. Purely descriptive: nothing here affects
 * the accept/reject decision. */
void  trust_set_trace(FILE *f);
/* The file that trust tracing writes to. */
FILE *trust_trace_file(void);

/* Lowercase hex of n bytes into out (needs 2n+1 bytes). */
void trust_hex(const uint8_t *b, size_t n, char *out);
/* SHA-256 of data as 64 lowercase hex chars (+NUL); "?" if the backend fails. */
void trust_fingerprint_hex(const uint8_t *data, size_t len, char out[65]);
/* Human-readable name of a mode's algorithm ("Ed25519" / "ML-DSA-65"). */
const char *trust_mode_name(sig_mode_t mode);

/* Whether trust_print_cert_info() also dumps the full public key (hex) and the
 * full certificate (PEM). On by default; the server and gateway turn it off
 * when PQ_LOG_BRIEF is set (ML-DSA-65 certs are ~5.4 KB, so the dump is long).
 * Only PUBLIC material is ever dumped — secret keys are never logged. */
void trust_set_dump(int on);
/* Return 1 if trust dumps are enabled. */
int  trust_dump_enabled(void);

/* Hex dump, 32 bytes per line with a byte offset, each line prefixed with `indent`. */
void trust_print_hex_block(FILE *f, const char *indent, const uint8_t *b, size_t n);
/* PEM armour ("-----BEGIN <label>-----", base64 at 64 columns, END line). */
void trust_print_pem(FILE *f, const char *indent, const char *label, const uint8_t *der, size_t len);

/* Prints a breakdown of a DER cert to f, each line prefixed with `indent`:
 * size and SHA-256, serial, issuer, subject, validity, signature algorithm,
 * subject key algorithm / size / SHA-256 — and, if trust_dump_enabled(), the
 * full subject public key (hex) and the full certificate (PEM).
 * Silently skips fields it can't read. */
void trust_print_cert_info(FILE *f, const char *indent, const uint8_t *cert_der, size_t cert_len);

/* Checks a DER cert against an explicit CA public key:
 *   - well-formed, issuer CN == TRUST_CN_CA
 *   - subject CN matches expected_cn, a name or role pattern (skipped if expected_cn is NULL)
 *   - SubjectPublicKeyInfo holds a key of the right size for `mode`
 *   - the CA's signature over the TBSCertificate verifies under ca_pk
 *   - the current time is within notBefore .. notAfter (see trust_set_clock below)
 * On success the cert's raw public key is copied to pk_out (if non-NULL).
 * Returns 0 on success, -1 on any failure (reason printed to stderr). */
int trust_verify_cert_with_pk(sig_mode_t mode,
                              const uint8_t *ca_pk, size_t ca_pk_len,
                              const uint8_t *cert_der, size_t cert_len,
                              const char *expected_cn,
                              uint8_t *pk_out, size_t pk_cap, size_t *pk_len_out);

/* ── Certificate dates ──────────────────────────────────────────────────
 * The clock the date check uses: sets *now (Unix seconds, UTC) and returns 0 when the time is known,
 * returns -1 when it is not. The default reads time() and treats anything before TRUST_CLOCK_FLOOR as
 * unknown: a board with no RTC that has not synchronised yet (an ESP32 before SNTP counts from 1970).
 *
 *   time known      expired (now > notAfter) or not yet valid (now < notBefore - TRUST_CLOCK_SKEW_S): rejected
 *   time unknown    rejected, unless built with -DTRUST_CLOCK_OPTIONAL (the ESP32 component): then the
 *                   dates are skipped with a warning, as before
 *
 * NULL restores the default. Tests use this to move the clock. */
typedef int (*trust_clock_fn)(int64_t *now);
/* Set the function used to read the time (for tests and devices without a clock). */
void trust_set_clock(trust_clock_fn fn);

#ifndef TRUST_CLOCK_FLOOR
#define TRUST_CLOCK_FLOOR  1735689600   /* 2025-01-01 00:00:00 UTC: no clock before this is believed */
#endif
#ifndef TRUST_CLOCK_SKEW_S
#define TRUST_CLOCK_SKEW_S 300          /* a cert issued "now" by a CA whose clock runs a little ahead */
#endif

/* ── Baked-in data (needs trust/generated/ headers at build time) ──────── */

/* The baked CA public key / this node's cert for `mode`. Normally the cert is
 * baked in too; a node built with -DTRUST_NODE_CERT_STORE (the self-provisioning
 * ESP32) reads the cert the CA issued to it from the platform port instead and
 * gets NULL (len 0) while none is installed. The pointer stays valid until the
 * next call for the same mode. */
const uint8_t *trust_ca_pk(sig_mode_t mode, size_t *len_out);
/* This node's certificate for the given mode, and its length. */
const uint8_t *trust_node_cert(sig_mode_t mode, size_t *len_out);

/* This node's short name ("server", "gateway", "client") and expected CN. */
const char *trust_node_name(void);
/* This node's certificate name (common name). */
const char *trust_node_cn(void);

/* trust_verify_cert_with_pk() against the baked CA public key. */
int trust_verify_peer_cert(sig_mode_t mode,
                           const uint8_t *cert_der, size_t cert_len,
                           const char *expected_cn,
                           uint8_t *pk_out, size_t pk_cap, size_t *pk_len_out);

/* Checks that this node's own cert is a valid one under the baked CA key
 * (right issuer, own CN, CA signature). Needs no secret key. 0 / -1 (also -1,
 * silently, when no cert is installed yet on a TRUST_NODE_CERT_STORE node). */
int trust_check_baked_cert(sig_mode_t mode);

/* trust_check_baked_cert() plus loading this node's secret key through the
 * platform port (trust_port.h) and checking that it belongs to the cert
 * (public half == the cert's SPKI key). pk_out gets trust_sig_pk_len(mode)
 * bytes, sk_out trust_sig_sk_len(mode). Returns 0 on success,
 * TRUST_PORT_NO_KEYSTORE if this device keeps no secret key, TRUST_PORT_NO_KEY
 * if none has been generated yet, -1 otherwise (reason on stderr) — call at
 * startup and fail fast. */
int trust_load_node_identity(sig_mode_t mode, uint8_t *pk_out, uint8_t *sk_out);

#endif /* TRUST_ANCHOR_H */

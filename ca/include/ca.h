#ifndef CA_H
#define CA_H

#include <stdint.h>
#include <stddef.h>
#include "session-management/session_ctx.h"

/* Max size for a DER-encoded X.509 cert. ML-DSA-65 pubkeys (1952 B) + sigs
 * (3309 B) push a cert well past classical sizes — 8 KiB gives headroom.
 * Mirrored in session-management/protocol.h, which sizes the wire struct. */
#ifndef MAX_CERT_DER_SIZE
#define MAX_CERT_DER_SIZE 8192
#endif

/* Buffer size callers should give ca_verify_peer_cert for the extracted peer
 * key. Covers a raw ML-DSA-65 public key (1952 B) and the SPKI-DER fallback
 * for algorithms without raw export. */
#define CA_PEER_PK_MAX 4096

/* Common names used by the demo topology. The Gateway runs the Local CA and
 * issues its own endpoint cert from it; the Server does the same locally
 * until a CSR flow exists. Keeping the strings here keeps both ends aligned. */
#define CA_CN_LOCAL_CA  "IoT-Local-CA"
#define CA_CN_GATEWAY   "Gateway-Node-01"
#define CA_CN_SERVER    "Server-Node-01"

/* Opaque wrapper around whatever key object the active backend uses (an
 * OpenSSL EVP_PKEY in ca_openssl.c, a tagged ed25519_key/wc_MlDsaKey union in
 * ca_wolfssl.c) backing a node's certificate identity. Independent from the
 * liboqs/libsodium sig_keygen()/sign()/verify() used for session-data
 * signing — this key exists only to sign/own the X.509 cert.
 *
 * ca.h intentionally exposes no crypto-library types at all: every backend
 * satisfies this same header, so callers (server.c/gateway.c) never need to
 * know or care which one they're linked against. */
typedef struct ca_identity_st ca_identity_t;

/* Opaque handle for a subject's public key, as passed into ca_issue_cert().
 * Never dereferenced by callers — obtain it only via ca_identity_pkey() and
 * hand it straight back to ca_issue_cert(). What it actually points to is a
 * backend-private detail. */
typedef void *ca_pubkey_t;

/* Call once per process, before any other ca_* call. (ca_openssl.c: loads the
 * OpenSSL "default" provider (classical: Ed25519) and "oqsprovider" (PQ:
 * ML-DSA-65) — oqsprovider must be discoverable via OPENSSL_MODULES or
 * OpenSSL's default modules dir. ca_wolfssl.c: initializes a process-wide RNG;
 * both algorithms are compiled in natively, no plugin discovery needed.) */
int  ca_global_init(void);
/* Release what ca_global_init set up. Call once at exit. */
void ca_global_cleanup(void);

/* Generates a fresh keypair matching ctx->sig_mode (ED25519 or ML-DSA-65). */
int  ca_generate_identity(session_ctx_t *ctx, ca_identity_t **out_id);
/* Free a CA identity and wipe its private key. */
void ca_free_identity(ca_identity_t *id);

/* Reconstructs a full (signing-capable) identity from a raw public+private
 * keypair a caller already has — e.g. one persisted to disk across process
 * restarts by whatever mechanism the caller uses for that (see gateway.c).
 * Unlike ca_generate_identity(), this doesn't create a new keypair; it wraps
 * existing key material into the same ca_identity_t shape ca_issue_cert()/
 * ca_identity_pkey() expect, so a persisted identity can act as a CA (sign
 * others' certs, and build its own self-signed root) exactly like a freshly
 * generated one would. */
int  ca_import_identity(session_ctx_t *ctx, sig_mode_t mode,
                        const uint8_t *raw_pk, size_t raw_pk_len,
                        const uint8_t *raw_sk, size_t raw_sk_len,
                        ca_identity_t **out_id);

/* Borrowed (not owned) handle on the identity's public key, so a caller can
 * hand an endpoint's public key to ca_issue_cert as `subject_pkey`. Valid
 * until ca_free_identity(id). Returns NULL for a NULL id. */
ca_pubkey_t ca_identity_pkey(const ca_identity_t *id);

/* Issues an X.509v3 cert binding `subject_cn` to `subject_pkey`, signed by the
 * CA identity `ca_id` under `issuer_cn`, and DER-encodes it into cert_der_out.
 *
 * Serial numbers are 128 random bits (RFC 5280 §4.1.2.2 recommends ≥ 64 bits
 * of entropy; a timestamp collides for any two certs issued in the same
 * second).
 *
 * Pass ca_identity_pkey(ca_id) as subject_pkey with issuer_cn == subject_cn to
 * produce the CA's own self-signed root. */
int ca_issue_cert(session_ctx_t *ctx,
                  ca_identity_t *ca_id,          /* CA's signing identity (issuer) */
                  ca_pubkey_t    subject_pkey,   /* endpoint public key to embed   */
                  const char    *issuer_cn,
                  const char    *subject_cn,
                  uint8_t *cert_der_out,
                  size_t   cert_der_max,
                  size_t  *cert_der_len_out);

/* Issues a cert for a public key that arrived as raw bytes from a remote
 * peer (e.g. inside a CSR message) rather than one this process generated
 * itself via ca_generate_identity(). Otherwise identical to ca_issue_cert() —
 * same issuer/serial/validity handling, same DER output. `subject_mode` must
 * match whatever algorithm the peer actually used to produce subject_raw_pk
 * (the wire message carrying the CSR should say which). */
int ca_import_and_issue_cert(session_ctx_t *ctx,
                             ca_identity_t *ca_id,
                             sig_mode_t     subject_mode,
                             const uint8_t *subject_raw_pk, size_t subject_raw_pk_len,
                             const char    *issuer_cn,
                             const char    *subject_cn,
                             uint8_t *cert_der_out,
                             size_t   cert_der_max,
                             size_t  *cert_der_len_out);

/* Parses a peer's DER cert and extracts the embedded public key.
 *
 * Self-issued certs (subject == issuer) are cryptographically checked against
 * their own SubjectPublicKeyInfo. CA-issued certs cannot be checked here —
 * validating them needs the issuing CA's certificate as a trust anchor, which
 * this API has no way to receive yet; the function logs that it skipped the
 * check and still returns the key.
 *
 * IMPORTANT: extracting the key does NOT prove the sender holds the matching
 * private key. Callers that need proof-of-possession must additionally verify
 * a signature the peer made over session-unique data (planned MSG_CERT_VERIFY,
 * not implemented yet). Until then, callers should pin peer_pk_out (keyed
 * by session_id or device_id) and compare on subsequent connections. */
int ca_verify_peer_cert(session_ctx_t *ctx,
                         const uint8_t *cert_der, size_t cert_der_len,
                         uint8_t *peer_pk_out, size_t peer_pk_max,
                         size_t *peer_pk_len_out);

#endif /* CA_H */

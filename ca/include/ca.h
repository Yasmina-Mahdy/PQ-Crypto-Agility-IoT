#ifndef CA_H
#define CA_H

#include <stdint.h>
#include <stddef.h>
#include <openssl/evp.h>
#include "session-management/session_ctx.h"

/* Max size for a DER-encoded X.509 cert. ML-DSA-65 pubkeys (1952 B) + sigs
 * (3309 B) push a cert well past classical sizes — 8 KiB gives headroom. */
#define MAX_CERT_DER_SIZE 8192

/* Opaque wrapper around the EVP_PKEY backing a node's certificate identity.
 * Independent from the liboqs/libsodium sig_keygen()/sign()/verify() used
 * for session-data signing — this key exists only to sign/own the X.509 cert. */
typedef struct ca_identity_st ca_identity_t;

/* Call once per process, before any other ca_* call. Loads the OpenSSL
 * "default" provider (classical: Ed25519) and "oqsprovider" (PQ: ML-DSA-65).
 * oqsprovider must be discoverable (OPENSSL_MODULES env var, or installed
 * into OpenSSL's default modules dir). */
int  ca_global_init(void);
void ca_global_cleanup(void);

/* Generates a fresh keypair matching ctx->sig_mode (ED25519 or ML-DSA-65). */
int  ca_generate_identity(session_ctx_t *ctx, ca_identity_t **out_id);
void ca_free_identity(ca_identity_t *id);

/* Builds a self-signed X.509v3 cert for `id` (subject == issuer) and
 * DER-encodes it into cert_der_out. */
int ca_issue_self_signed_cert(session_ctx_t *ctx,
                               ca_identity_t *id,
                               const char *subject_cn,
                               uint8_t *cert_der_out,
                               size_t cert_der_max,
                               size_t *cert_der_len_out);

/* Parses a peer's DER cert, verifies its self-signature (X509_verify against
 * its own embedded SubjectPublicKeyInfo), and extracts that public key.
 *
 * IMPORTANT: this proves the sender holds the private key for the embedded
 * public key. It does NOT prove the peer is who they claim — there's no
 * third-party root here. If you need real trust-on-first-use, the caller
 * should pin peer_pk_out (e.g. keyed by session_id or device_id) and compare
 * on subsequent connections. */
int ca_verify_peer_cert(session_ctx_t *ctx,
                         const uint8_t *cert_der, size_t cert_der_len,
                         uint8_t *peer_pk_out, size_t peer_pk_max,
                         size_t *peer_pk_len_out);

#endif /* CA_H */
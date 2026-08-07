#ifndef CA_H
#define CA_H

#include <stdint.h>
#include <stddef.h>
#include <openssl/evp.h>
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

/* Borrowed (not owned) handle on the identity's EVP_PKEY, so a caller can hand
 * an endpoint's public key to ca_issue_cert as `subject_pkey`. Valid until
 * ca_free_identity(id). Returns NULL for a NULL id. */
EVP_PKEY *ca_identity_pkey(const ca_identity_t *id);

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
                  EVP_PKEY      *subject_pkey,   /* endpoint public key to embed   */
                  const char    *issuer_cn,
                  const char    *subject_cn,
                  uint8_t *cert_der_out,
                  size_t   cert_der_max,
                  size_t  *cert_der_len_out);

/* Parses a peer's DER cert and extracts the embedded public key.
 *
 * Self-issued certs (subject == issuer) are checked with X509_verify against
 * their own SubjectPublicKeyInfo. CA-issued certs cannot be checked here —
 * validating them needs the issuing CA's certificate as a trust anchor, which
 * this API has no way to receive yet; the function logs that it skipped the
 * check and still returns the key.
 *
 * IMPORTANT: extracting the key does NOT prove the sender holds the matching
 * private key. Callers that need proof-of-possession must additionally verify
 * a signature the peer made over session-unique data (planned MSG_CERT_VERIFY,
 * CHANGES_PLAN.md step 5d). Until then, callers should pin peer_pk_out (keyed
 * by session_id or device_id) and compare on subsequent connections. */
int ca_verify_peer_cert(session_ctx_t *ctx,
                         const uint8_t *cert_der, size_t cert_der_len,
                         uint8_t *peer_pk_out, size_t peer_pk_max,
                         size_t *peer_pk_len_out);

#endif /* CA_H */
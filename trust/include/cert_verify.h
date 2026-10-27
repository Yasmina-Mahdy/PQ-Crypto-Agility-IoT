#ifndef CERT_VERIFY_H
#define CERT_VERIFY_H

/*
 * cert_verify.h — proof of possession of a certificate's key (MSG_CERT_VERIFY).
 *
 * Each side signs the running handshake transcript hash with the long-term
 * secret key its baked cert binds. The peer checks that signature with the
 * public key it extracted from the (CA-verified) cert. The transcript covers
 * both sides' fresh nonces and KEM keys, so a replayed cert can't produce it,
 * and a per-role label stops one side's signature being reflected back at it. The signed bytes also carry
 * the algorithm id (context "PQ-IoT CertVerify v2"), so a signature is only valid for the algorithm it was made with.
 *
 * Backed by crypto_api's sign()/verify() (liboqs/libsodium) — server/gateway.
 */

#include <stdint.h>
#include <stddef.h>
#include "session-management/session_ctx.h"
#include "session-management/protocol.h"

#define CERT_VERIFY_LABEL_SERVER  "server"
#define CERT_VERIFY_LABEL_GATEWAY "gateway"

/* Signs (label, transcript_hash) with `sk` under ctx->sig_mode into `out`.
 * Returns 0 on success, -1 on failure. */
int cert_verify_make(session_ctx_t *ctx, const char *label,
                     const uint8_t thash[32], const uint8_t *sk,
                     msg_cert_verify_t *out);

/* Checks a received MSG_CERT_VERIFY against `peer_pk` under ctx->sig_mode.
 * Returns 0 if valid, -1 otherwise. */
int cert_verify_check(session_ctx_t *ctx, const char *label,
                      const uint8_t thash[32], const uint8_t *peer_pk,
                      const msg_cert_verify_t *msg);

#endif /* CERT_VERIFY_H */

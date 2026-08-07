#ifndef CA_H
#define CA_H

#include <stdint.h>
#include <stddef.h>
#include "session-management/session_ctx.h"

/* Simple Local CA API
 * - ca_generate_keypair: produce a CA public/private keypair
 * - ca_issue_certificate: build a certificate blob (embed CA pubkey and optional subject pubkey)
 *                       and sign it with the CA private key using the Crypto sign() API.
 */

int ca_generate_keypair(session_ctx_t *ctx,
                        uint8_t *ca_pk, size_t pk_len,
                        uint8_t *ca_sk, size_t sk_len);

int ca_issue_certificate(session_ctx_t *ctx,
                         const uint8_t *ca_pk, size_t ca_pk_size,
                         const uint8_t *ca_sk, size_t ca_sk_size,
                         const uint8_t *subject_pk, size_t subject_pk_size,
                         uint8_t *cert_out, uint8_t *sig_out, size_t *sig_len_out);

#endif /* CA_H */

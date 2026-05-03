#include <string.h>
#include "../include/ca.h"
#include "../include/crypto_api.h"
#include "../../protocol.h"

/* Minimal stubbed CA implementation. Replace with real key generation and
 * certificate structure as needed. Certificates are simple blobs where we
 * embed the CA public key at the start so peers can verify signatures.
 */

static void stub_fill(uint8_t *buf, size_t len, uint8_t v) {
    for (size_t i = 0; i < len; i++) buf[i] = v;
}

int ca_generate_keypair(uint8_t *ca_pk, size_t pk_len,
                        uint8_t *ca_sk, size_t sk_len)
{
    if (!ca_pk || !ca_sk) return CRYPTO_ERR_INVALID;
    /* Stub: deterministic filler values; replace with real keygen */
    memset(ca_pk, 0x11, pk_len);
    memset(ca_sk, 0x22, sk_len);
    return CRYPTO_OK;
}

int ca_issue_certificate(session_ctx_t *ctx,
                         const uint8_t *ca_pk, size_t ca_pk_size,
                         const uint8_t *ca_sk, size_t ca_sk_size,
                         const uint8_t *subject_pk, size_t subject_pk_size,
                         uint8_t *cert_out, uint8_t *sig_out, size_t *sig_len_out)
{
    if (!ctx || !ca_pk || !ca_sk || !cert_out || !sig_out || !sig_len_out)
        return CRYPTO_ERR_INVALID;

    /* Build a simple certificate blob: fill, then embed CA public key at start, then subject PK (if any) */
    stub_fill(cert_out, STUB_CERT_SIZE, 0xBB);
    size_t copy_sz = ca_pk_size < STUB_CERT_SIZE ? ca_pk_size : STUB_CERT_SIZE;
    memcpy(cert_out, ca_pk, copy_sz);
    if (subject_pk && subject_pk_size > 0) {
        size_t off = copy_sz;
        size_t ssz = (subject_pk_size < (STUB_CERT_SIZE - off)) ? subject_pk_size : (STUB_CERT_SIZE - off);
        memcpy(cert_out + off, subject_pk, ssz);
    }

    /* Sign the certificate blob with the CA private key via Crypto API */
    if (sign(ctx, cert_out, STUB_CERT_SIZE, (uint8_t *)ca_sk, sig_out, sig_len_out) != CRYPTO_OK) {
        return CRYPTO_ERR_GENERAL;
    }
    return CRYPTO_OK;
}

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/provider.h>
#include <openssl/err.h>

#include "ca/include/ca.h"
#include "Crypto/include/crypto_api.h"

struct ca_identity_st {
    EVP_PKEY *pkey;
};

static OSSL_PROVIDER *g_default_provider = NULL;
static OSSL_PROVIDER *g_oqs_provider     = NULL;

int ca_global_init(void)
{
    g_default_provider = OSSL_PROVIDER_load(NULL, "default");
    if (!g_default_provider) {
        fprintf(stderr, "[ca] failed to load OpenSSL default provider\n");
        return CRYPTO_ERR_BACKEND;
    }
    g_oqs_provider = OSSL_PROVIDER_load(NULL, "oqsprovider");
    if (!g_oqs_provider) {
        fprintf(stderr,
            "[ca] warning: oqsprovider failed to load — "
            "PQ (ML-DSA-65) certificates will be unavailable. "
            "Check OPENSSL_MODULES / provider install path.\n");
    }
    return CRYPTO_OK;
}

void ca_global_cleanup(void)
{
    if (g_oqs_provider)     OSSL_PROVIDER_unload(g_oqs_provider);
    if (g_default_provider) OSSL_PROVIDER_unload(g_default_provider);
    g_oqs_provider = g_default_provider = NULL;
}

static const char *sig_mode_to_algname(sig_mode_t mode)
{
    return (mode == SIG_PQ) ? "mldsa65" : "ED25519";
}

int ca_generate_identity(session_ctx_t *ctx, ca_identity_t **out_id)
{
    if (!ctx || !out_id) return CRYPTO_ERR_INVALID;

    ca_identity_t *id = calloc(1, sizeof(*id));
    if (!id) return CRYPTO_ERR_GENERAL;

    const char *algname = sig_mode_to_algname(ctx->sig_mode);
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(NULL, algname, NULL);
    if (!pctx) {
        fprintf(stderr, "[ca] algorithm '%s' not available (is oqsprovider loaded?)\n", algname);
        free(id);
        return CRYPTO_ERR_BACKEND;
    }

    int ok = (EVP_PKEY_keygen_init(pctx) > 0) &&
             (EVP_PKEY_generate(pctx, &id->pkey) > 0);
    EVP_PKEY_CTX_free(pctx);

    if (!ok) {
        ERR_print_errors_fp(stderr);
        free(id);
        return CRYPTO_ERR_GENERAL;
    }

    *out_id = id;
    return CRYPTO_OK;
}

void ca_free_identity(ca_identity_t *id)
{
    if (!id) return;
    EVP_PKEY_free(id->pkey);
    free(id);
}

int ca_issue_self_signed_cert(session_ctx_t *ctx,
                               ca_identity_t *id,
                               const char *subject_cn,
                               uint8_t *cert_der_out,
                               size_t cert_der_max,
                               size_t *cert_der_len_out)
{
    if (!ctx || !id || !id->pkey || !cert_der_out || !cert_der_len_out)
        return CRYPTO_ERR_INVALID;

    X509 *x = X509_new();
    if (!x) return CRYPTO_ERR_GENERAL;

    ASN1_INTEGER_set(X509_get_serialNumber(x), (long)time(NULL));
    X509_gmtime_adj(X509_get_notBefore(x), 0);
    X509_gmtime_adj(X509_get_notAfter(x), 60L * 60 * 24 * 365); /* 1 year */
    X509_set_version(x, 2); /* v3 */
    X509_set_pubkey(x, id->pkey);

    X509_NAME *name = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               (const unsigned char *)subject_cn, -1, -1, 0);
    X509_set_issuer_name(x, name); /* self-signed */

    /* Ed25519 / ML-DSA-65 are one-shot signature schemes — no prehash digest. */
    if (X509_sign(x, id->pkey, NULL) <= 0) {
        ERR_print_errors_fp(stderr);
        X509_free(x);
        return CRYPTO_ERR_GENERAL;
    }

    unsigned char *der = NULL;
    int der_len = i2d_X509(x, &der);
    X509_free(x);
    if (der_len <= 0) return CRYPTO_ERR_GENERAL;

    if ((size_t)der_len > cert_der_max) {
        fprintf(stderr, "[ca] cert (%d B) exceeds buffer (%zu B) — raise MAX_CERT_DER_SIZE\n",
                der_len, cert_der_max);
        OPENSSL_free(der);
        return CRYPTO_ERR_GENERAL;
    }
    memcpy(cert_der_out, der, (size_t)der_len);
    *cert_der_len_out = (size_t)der_len;
    OPENSSL_free(der);
    return CRYPTO_OK;
}

int ca_verify_peer_cert(session_ctx_t *ctx,
                         const uint8_t *cert_der, size_t cert_der_len,
                         uint8_t *peer_pk_out, size_t peer_pk_max,
                         size_t *peer_pk_len_out)
{
    (void)ctx;
    if (!cert_der || !peer_pk_out || !peer_pk_len_out) return CRYPTO_ERR_INVALID;

    const unsigned char *p = cert_der;
    X509 *x = d2i_X509(NULL, &p, (long)cert_der_len);
    if (!x) return CRYPTO_ERR_GENERAL;

    EVP_PKEY *pk = X509_get_pubkey(x);
    if (!pk) { X509_free(x); return CRYPTO_ERR_GENERAL; }

    if (X509_verify(x, pk) != 1) {
        EVP_PKEY_free(pk);
        X509_free(x);
        return CRYPTO_ERR_AUTH;
    }

    /* Prefer raw key export (works for Ed25519 and most oqs-provider keys);
     * fall back to full SPKI DER if raw export isn't supported for this alg. */
    size_t raw_len = 0;
    int have_raw = (EVP_PKEY_get_raw_public_key(pk, NULL, &raw_len) > 0) &&
                   (raw_len <= peer_pk_max);

    if (have_raw) {
        if (EVP_PKEY_get_raw_public_key(pk, peer_pk_out, &raw_len) <= 0) {
            EVP_PKEY_free(pk); X509_free(x);
            return CRYPTO_ERR_GENERAL;
        }
        *peer_pk_len_out = raw_len;
    } else {
        unsigned char *spki = NULL;
        int spki_len = i2d_PUBKEY(pk, &spki);
        if (spki_len <= 0 || (size_t)spki_len > peer_pk_max) {
            if (spki) OPENSSL_free(spki);
            EVP_PKEY_free(pk); X509_free(x);
            return CRYPTO_ERR_GENERAL;
        }
        memcpy(peer_pk_out, spki, (size_t)spki_len);
        *peer_pk_len_out = (size_t)spki_len;
        OPENSSL_free(spki);
    }

    EVP_PKEY_free(pk);
    X509_free(x);
    return CRYPTO_OK;
}
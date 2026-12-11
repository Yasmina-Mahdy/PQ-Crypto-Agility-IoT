/*
 * ca_openssl.c - the certificate authority on OpenSSL.
 *
 * Creates and imports the CA identity, issues node certificates and verifies a peer's
 * certificate (classical and post-quantum). ca_wolfssl.c is the same API on wolfSSL.
 */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE   /* setenv under -std=c11 */
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/provider.h>
#include <openssl/err.h>
#include <openssl/core_names.h>

#include "ca/include/ca.h"
#include "Crypto/include/crypto_api.h"

struct ca_identity_st {
    EVP_PKEY *pkey;
};

static OSSL_PROVIDER *g_default_provider = NULL;
static OSSL_PROVIDER *g_oqs_provider     = NULL;

int ca_global_init(void)
{
#ifdef OQSPROV_DEFAULT_DIR
    /* Build-time location of the repo's oqsprovider; an OPENSSL_MODULES set by the user wins. */
    setenv("OPENSSL_MODULES", OQSPROV_DEFAULT_DIR, 0);
#endif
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

int ca_import_identity(session_ctx_t *ctx, sig_mode_t mode,
                       const uint8_t *raw_pk, size_t raw_pk_len,
                       const uint8_t *raw_sk, size_t raw_sk_len,
                       ca_identity_t **out_id)
{
    (void)ctx;
    if (!raw_pk || !raw_sk || !out_id) return CRYPTO_ERR_INVALID;

    ca_identity_t *id = calloc(1, sizeof(*id));
    if (!id) return CRYPTO_ERR_GENERAL;

    /* mldsa65's raw-private-only import doesn't expose the public half
     * (verified empirically) — fromdata() with both "pub" and "priv" params
     * under EVP_PKEY_KEYPAIR selection reconstructs a fully signing-capable
     * key for both Ed25519 and ML-DSA-65, so use that uniformly. */
    const char *algname = sig_mode_to_algname(mode);
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(NULL, algname, NULL);
    if (!pctx) {
        fprintf(stderr, "[ca] algorithm '%s' not available (is oqsprovider loaded?)\n", algname);
        free(id);
        return CRYPTO_ERR_BACKEND;
    }
    if (EVP_PKEY_fromdata_init(pctx) <= 0) {
        ERR_print_errors_fp(stderr);
        EVP_PKEY_CTX_free(pctx);
        free(id);
        return CRYPTO_ERR_GENERAL;
    }

    /* libsodium's Ed25519 "secret key" is 64 bytes: a 32-byte seed followed
     * by the 32-byte public key concatenated on. OpenSSL's raw Ed25519
     * private-key param wants just the 32-byte seed — passing all 64 bytes
     * makes fromdata() reject it outright. ML-DSA-65's raw_sk (from liboqs)
     * has no such split; the full buffer is the private key param as-is. */
    size_t priv_param_len = (mode == SIG_PQ) ? raw_sk_len : 32;

    OSSL_PARAM params[3];
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)raw_pk, raw_pk_len);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, (void *)raw_sk, priv_param_len);
    params[2] = OSSL_PARAM_construct_end();

    int rc = EVP_PKEY_fromdata(pctx, &id->pkey, EVP_PKEY_KEYPAIR, params);
    EVP_PKEY_CTX_free(pctx);
    if (rc <= 0 || !id->pkey) {
        fprintf(stderr, "[ca] failed to import identity (alg '%s')\n", algname);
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

ca_pubkey_t ca_identity_pkey(const ca_identity_t *id)
{
    return id ? (ca_pubkey_t)id->pkey : NULL;
}

/* Writes 128 random bits into the cert's serial number field. RFC 5280 wants
 * a positive integer with enough entropy that no two certs from this CA ever
 * collide — BN_RAND_BOTTOM_ANY leaves the low bit free, BN_RAND_TOP_ANY leaves
 * the top bit free, and BN_to_ASN1_INTEGER encodes the (always non-negative)
 * BIGNUM as a positive INTEGER. */
static int set_random_serial(X509 *x)
{
    BIGNUM *serial_bn = BN_new();
    if (!serial_bn) return 0;

    int ok = BN_rand(serial_bn, 128, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY) &&
             BN_to_ASN1_INTEGER(serial_bn, X509_get_serialNumber(x)) != NULL;

    BN_free(serial_bn);
    return ok;
}

int ca_issue_cert(session_ctx_t *ctx,
                  ca_identity_t *ca_id,
                  ca_pubkey_t    subject_pkey,
                  const char    *issuer_cn,
                  const char    *subject_cn,
                  uint8_t *cert_der_out,
                  size_t   cert_der_max,
                  size_t  *cert_der_len_out)
{
    if (!ctx || !ca_id || !ca_id->pkey || !subject_pkey ||
        !issuer_cn || !subject_cn || !cert_der_out || !cert_der_len_out)
        return CRYPTO_ERR_INVALID;

    EVP_PKEY *subj_pkey = (EVP_PKEY *)subject_pkey;

    X509 *x = X509_new();
    if (!x) return CRYPTO_ERR_GENERAL;

    if (!set_random_serial(x)) {
        ERR_print_errors_fp(stderr);
        X509_free(x);
        return CRYPTO_ERR_GENERAL;
    }
    X509_gmtime_adj(X509_get_notBefore(x), 0);
    X509_gmtime_adj(X509_get_notAfter(x), 60L * 60 * 24 * 365); /* 1 year */
    X509_set_version(x, 2); /* v3 */

    /* The subject's key goes in the cert; the CA's key only signs it. */
    if (X509_set_pubkey(x, subj_pkey) != 1) {
        ERR_print_errors_fp(stderr);
        X509_free(x);
        return CRYPTO_ERR_GENERAL;
    }

    X509_NAME *subject = X509_get_subject_name(x);
    if (X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
                                   (const unsigned char *)subject_cn, -1, -1, 0) != 1) {
        ERR_print_errors_fp(stderr);
        X509_free(x);
        return CRYPTO_ERR_GENERAL;
    }

    /* Issuer is a distinct name owned by the CA — this is what makes the cert
     * CA-issued rather than self-signed. X509_set_issuer_name copies the name,
     * so the local X509_NAME is freed here. */
    X509_NAME *issuer = X509_NAME_new();
    if (!issuer) { X509_free(x); return CRYPTO_ERR_GENERAL; }

    int named = X509_NAME_add_entry_by_txt(issuer, "CN", MBSTRING_ASC,
                                           (const unsigned char *)issuer_cn, -1, -1, 0) == 1 &&
                X509_set_issuer_name(x, issuer) == 1;
    X509_NAME_free(issuer);
    if (!named) {
        ERR_print_errors_fp(stderr);
        X509_free(x);
        return CRYPTO_ERR_GENERAL;
    }

    /* Ed25519 / ML-DSA-65 are one-shot signature schemes — no prehash digest. */
    if (X509_sign(x, ca_id->pkey, NULL) <= 0) {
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

int ca_import_and_issue_cert(session_ctx_t *ctx,
                             ca_identity_t *ca_id,
                             sig_mode_t     subject_mode,
                             const uint8_t *subject_raw_pk, size_t subject_raw_pk_len,
                             const char    *issuer_cn,
                             const char    *subject_cn,
                             uint8_t *cert_der_out,
                             size_t   cert_der_max,
                             size_t  *cert_der_len_out)
{
    if (!subject_raw_pk) return CRYPTO_ERR_INVALID;

    /* Reconstructs an EVP_PKEY from raw bytes a peer sent over the wire (a
     * CSR), rather than one this process generated itself. Works for both
     * built-in (Ed25519) and provider-based (oqsprovider's mldsa65) keys —
     * EVP_PKEY_new_raw_public_key_ex is the provider-aware form of the
     * classic EVP_PKEY_new_raw_public_key. */
    const char *algname = sig_mode_to_algname(subject_mode);
    EVP_PKEY *subj_pkey = EVP_PKEY_new_raw_public_key_ex(NULL, algname, NULL,
                                                          subject_raw_pk, subject_raw_pk_len);
    if (!subj_pkey) {
        fprintf(stderr, "[ca] failed to import raw subject public key (alg '%s')\n", algname);
        ERR_print_errors_fp(stderr);
        return CRYPTO_ERR_GENERAL;
    }

    int rc = ca_issue_cert(ctx, ca_id, (ca_pubkey_t)subj_pkey, issuer_cn, subject_cn,
                           cert_der_out, cert_der_max, cert_der_len_out);
    EVP_PKEY_free(subj_pkey);
    return rc;
}

//Still to be implemented properly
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

    /* Since ca_issue_cert gives the cert a distinct issuer name, the peer's
     * cert is signed by its CA's key, not the key inside the cert — so
     * X509_verify(x, pk) would fail. Only a self-issued cert can be checked
     * with the key it carries. */
    if (X509_NAME_cmp(X509_get_subject_name(x), X509_get_issuer_name(x)) == 0) {
        if (X509_verify(x, pk) != 1) {
            fprintf(stderr, "[ca] self-issued cert failed its own signature check\n");
            EVP_PKEY_free(pk);
            X509_free(x);
            return CRYPTO_ERR_AUTH;
        }
    } else {
        /* CA-issued: validating the chain needs the issuing CA's certificate as
         * a trust anchor, which this API has no way to receive yet. Planned: X509_STORE-based
         * X509_verify_cert. */
        fprintf(stderr,
                "[ca] warning: peer cert is CA-issued — chain and expiry NOT "
                "verified (no trust anchor available; not implemented yet)\n");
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
/*
 * ca_wolfssl.c — wolfSSL-backed implementation of ca.h, for constrained
 * (IoT client) nodes that should not need to run OpenSSL. wolfSSL has
 * ML-DSA-65 and Ed25519 wired natively into its own ASN.1/X.509 stack
 * (wc_MakeCert_ex/wc_SignCert_ex/wc_ParseCert), so — unlike ca_openssl.c —
 * no separate provider/plugin layer is needed to get a PQ signature into a
 * cert.
 *
 * Verified interoperable with ca_openssl.c's output: a cert issued by either
 * backend parses and cryptographically verifies under the other, for both
 * Ed25519 and ML-DSA-65 (see the cross-library spike this was built from).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/ed25519.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

#include "ca/include/ca.h"
#include "Crypto/include/crypto_api.h"

struct ca_identity_st {
    sig_mode_t mode;
    union {
        ed25519_key ed;
        wc_MlDsaKey mldsa;
    } key;
};

/* One process-wide RNG, matching ca_openssl.c's one-provider-set-per-process
 * model — wolfSSL's RNG is not thread-safe to share across concurrent
 * callers, which matches this project's single-connection-at-a-time usage. */
static WC_RNG g_rng;
static int    g_rng_inited = 0;

int ca_global_init(void)
{
    if (wc_InitRng(&g_rng) != 0) {
        fprintf(stderr, "[ca_wolfssl] wc_InitRng failed\n");
        return CRYPTO_ERR_BACKEND;
    }
    g_rng_inited = 1;
    return CRYPTO_OK;
}

void ca_global_cleanup(void)
{
    if (g_rng_inited) {
        wc_FreeRng(&g_rng);
        g_rng_inited = 0;
    }
}

int ca_generate_identity(session_ctx_t *ctx, ca_identity_t **out_id)
{
    if (!ctx || !out_id) return CRYPTO_ERR_INVALID;

    ca_identity_t *id = calloc(1, sizeof(*id));
    if (!id) return CRYPTO_ERR_GENERAL;
    id->mode = ctx->sig_mode;

    if (ctx->sig_mode == SIG_PQ) {
        int ret;
        if ((ret = wc_MlDsaKey_Init(&id->key.mldsa, NULL, INVALID_DEVID)) != 0 ||
            (ret = wc_MlDsaKey_SetParams(&id->key.mldsa, WC_ML_DSA_65)) != 0 ||
            (ret = wc_MlDsaKey_MakeKey(&id->key.mldsa, &g_rng)) != 0) {
            fprintf(stderr, "[ca_wolfssl] ML-DSA-65 keygen failed: %d (%s)\n",
                    ret, wc_GetErrorString(ret));
            free(id);
            return CRYPTO_ERR_BACKEND;
        }
    } else {
        int ret;
        wc_ed25519_init(&id->key.ed);
        if ((ret = wc_ed25519_make_key(&g_rng, ED25519_KEY_SIZE, &id->key.ed)) != 0) {
            fprintf(stderr, "[ca_wolfssl] Ed25519 keygen failed: %d (%s)\n",
                    ret, wc_GetErrorString(ret));
            free(id);
            return CRYPTO_ERR_BACKEND;
        }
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
    id->mode = mode;

    int ret;
    if (mode == SIG_PQ) {
        if ((ret = wc_MlDsaKey_Init(&id->key.mldsa, NULL, INVALID_DEVID)) != 0 ||
            (ret = wc_MlDsaKey_SetParams(&id->key.mldsa, WC_ML_DSA_65)) != 0 ||
            (ret = wc_MlDsaKey_ImportKey(&id->key.mldsa, raw_sk, (word32)raw_sk_len,
                                          raw_pk, (word32)raw_pk_len)) != 0) {
            fprintf(stderr, "[ca_wolfssl] ML-DSA-65 identity import failed: %d (%s)\n",
                    ret, wc_GetErrorString(ret));
            free(id);
            return CRYPTO_ERR_GENERAL;
        }
    } else {
        wc_ed25519_init(&id->key.ed);
        if ((ret = wc_ed25519_import_private_key(raw_sk, (word32)raw_sk_len,
                                                  raw_pk, (word32)raw_pk_len,
                                                  &id->key.ed)) != 0) {
            fprintf(stderr, "[ca_wolfssl] Ed25519 identity import failed: %d (%s)\n",
                    ret, wc_GetErrorString(ret));
            free(id);
            return CRYPTO_ERR_GENERAL;
        }
    }

    *out_id = id;
    return CRYPTO_OK;
}

void ca_free_identity(ca_identity_t *id)
{
    if (!id) return;
    if (id->mode == SIG_PQ) wc_MlDsaKey_Free(&id->key.mldsa);
    else                    wc_ed25519_free(&id->key.ed);
    free(id);
}

/* Opaque handle: just the identity itself, reinterpreted by ca_issue_cert()
 * below. Callers never dereference it — see ca.h. */
ca_pubkey_t ca_identity_pkey(const ca_identity_t *id)
{
    return id ? (ca_pubkey_t)id : NULL;
}

/* Resolves a ca_identity_t's key to wolfSSL's (keyType, key-pointer) pair,
 * the shape wc_MakeCert_ex/wc_SignCert_ex take for any supported algorithm. */
static void resolve_key(const ca_identity_t *id, int *keyType_out, void **key_out)
{
    if (id->mode == SIG_PQ) {
        *keyType_out = ML_DSA_65_TYPE;
        *key_out     = (void *)&id->key.mldsa;
    } else {
        *keyType_out = ED25519_TYPE;
        *key_out     = (void *)&id->key.ed;
    }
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
    if (!ctx || !ca_id || !subject_pkey ||
        !issuer_cn || !subject_cn || !cert_der_out || !cert_der_len_out)
        return CRYPTO_ERR_INVALID;

    const ca_identity_t *subj = (const ca_identity_t *)subject_pkey;

    int   subj_keyType; void *subj_key;
    int   ca_keyType;   void *ca_key;
    resolve_key(subj,  &subj_keyType, &subj_key);
    resolve_key(ca_id, &ca_keyType,   &ca_key);
    int ca_sType = (ca_id->mode == SIG_PQ) ? CTC_ML_DSA_65 : CTC_ED25519;

    Cert cert;
    wc_InitCert(&cert);
    strncpy(cert.subject.commonName, subject_cn, CTC_NAME_SIZE - 1);
    strncpy(cert.issuer.commonName,  issuer_cn,  CTC_NAME_SIZE - 1);
    cert.selfSigned = (strcmp(issuer_cn, subject_cn) == 0) ? 1 : 0;
    cert.isCA       = 1;
    cert.daysValid  = 365;
    cert.sigType    = ca_sType;   /* TBS-internal sig-alg OID must match what
                                   * wc_SignCert_ex writes as the outer one,
                                   * or verification fails with a mismatched-
                                   * OID error. */

    if (cert_der_max > (size_t)0xFFFFFFFFu) cert_der_max = 0xFFFFFFFFu; /* word32 clamp */

    int der_len = wc_MakeCert_ex(&cert, cert_der_out, (word32)cert_der_max,
                                  subj_keyType, subj_key, &g_rng);
    if (der_len < 0) {
        fprintf(stderr, "[ca_wolfssl] wc_MakeCert_ex failed: %d (%s)\n",
                der_len, wc_GetErrorString(der_len));
        return CRYPTO_ERR_GENERAL;
    }

    der_len = wc_SignCert_ex(cert.bodySz, ca_sType, cert_der_out, (word32)cert_der_max,
                              ca_keyType, ca_key, &g_rng);
    if (der_len < 0) {
        fprintf(stderr, "[ca_wolfssl] wc_SignCert_ex failed: %d (%s)\n",
                der_len, wc_GetErrorString(der_len));
        return CRYPTO_ERR_GENERAL;
    }

    *cert_der_len_out = (size_t)der_len;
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

    /* Wraps raw bytes a peer sent over the wire (a CSR) into the same
     * ca_identity_t shape ca_issue_cert() expects, rather than one this
     * process generated itself via ca_generate_identity(). */
    ca_identity_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.mode = subject_mode;

    int ret;
    if (subject_mode == SIG_PQ) {
        if ((ret = wc_MlDsaKey_Init(&tmp.key.mldsa, NULL, INVALID_DEVID)) != 0 ||
            (ret = wc_MlDsaKey_SetParams(&tmp.key.mldsa, WC_ML_DSA_65)) != 0 ||
            (ret = wc_MlDsaKey_ImportPubRaw(&tmp.key.mldsa, subject_raw_pk,
                                             (word32)subject_raw_pk_len)) != 0) {
            fprintf(stderr, "[ca_wolfssl] ML-DSA-65 raw pubkey import failed: %d (%s)\n",
                    ret, wc_GetErrorString(ret));
            return CRYPTO_ERR_GENERAL;
        }
    } else {
        wc_ed25519_init(&tmp.key.ed);
        if ((ret = wc_ed25519_import_public(subject_raw_pk, (word32)subject_raw_pk_len,
                                             &tmp.key.ed)) != 0) {
            fprintf(stderr, "[ca_wolfssl] Ed25519 raw pubkey import failed: %d (%s)\n",
                    ret, wc_GetErrorString(ret));
            return CRYPTO_ERR_GENERAL;
        }
    }

    int rc = ca_issue_cert(ctx, ca_id, (ca_pubkey_t)&tmp, issuer_cn, subject_cn,
                           cert_der_out, cert_der_max, cert_der_len_out);

    if (subject_mode == SIG_PQ) wc_MlDsaKey_Free(&tmp.key.mldsa);
    else                        wc_ed25519_free(&tmp.key.ed);
    return rc;
}

int ca_verify_peer_cert(session_ctx_t *ctx,
                         const uint8_t *cert_der, size_t cert_der_len,
                         uint8_t *peer_pk_out, size_t peer_pk_max,
                         size_t *peer_pk_len_out)
{
    (void)ctx;
    if (!cert_der || !peer_pk_out || !peer_pk_len_out) return CRYPTO_ERR_INVALID;

    DecodedCert dc;
    wc_InitDecodedCert(&dc, (byte *)cert_der, (word32)cert_der_len, NULL);
    int ret = wc_ParseCert(&dc, CERT_TYPE, NO_VERIFY, NULL);
    if (ret != 0) {
        fprintf(stderr, "[ca_wolfssl] cert parse failed: %d (%s)\n",
                ret, wc_GetErrorString(ret));
        wc_FreeDecodedCert(&dc);
        return CRYPTO_ERR_GENERAL;
    }

    /* Mirrors ca_openssl.c's self-issued vs CA-issued branch: compare the
     * full-DN hashes wolfSSL already computed while parsing, rather than
     * OpenSSL's X509_NAME_cmp — same self-signed-only-verification posture. */
    int self_issued = (memcmp(dc.subjectHash, dc.issuerHash, sizeof(dc.subjectHash)) == 0);

    if ((size_t)dc.pubKeySize > peer_pk_max) {
        wc_FreeDecodedCert(&dc);
        return CRYPTO_ERR_GENERAL;
    }
    memcpy(peer_pk_out, dc.publicKey, (size_t)dc.pubKeySize);
    *peer_pk_len_out = (size_t)dc.pubKeySize;
    wc_FreeDecodedCert(&dc);

    if (self_issued) {
        /* wc_ParseCert's plain VERIFY mode needs a CertManager-resolved
         * signer even for a self-signed cert (it won't just check a cert
         * against its own embedded key the way OpenSSL's bare X509_verify()
         * does) — so load the cert as its own trust anchor, then verify the
         * same buffer against that anchor. */
        WOLFSSL_CERT_MANAGER *cm = wolfSSL_CertManagerNew();
        if (!cm) return CRYPTO_ERR_GENERAL;

        int ok = (wolfSSL_CertManagerLoadCABuffer(cm, cert_der, (long)cert_der_len,
                                                   WOLFSSL_FILETYPE_ASN1) == WOLFSSL_SUCCESS) &&
                 (wolfSSL_CertManagerVerifyBuffer(cm, cert_der, (long)cert_der_len,
                                                   WOLFSSL_FILETYPE_ASN1) == WOLFSSL_SUCCESS);
        wolfSSL_CertManagerFree(cm);

        if (!ok) {
            fprintf(stderr, "[ca_wolfssl] self-issued cert failed its own signature check\n");
            return CRYPTO_ERR_AUTH;
        }
    } else {
        /* CA-issued: validating the chain needs the issuing CA's certificate
         * as a trust anchor, which this API has no way to receive yet — same
         * outstanding limitation as ca_openssl.c (CHANGES_PLAN.md step 5c). */
        fprintf(stderr,
                "[ca_wolfssl] warning: peer cert is CA-issued — chain and expiry NOT "
                "verified (no trust anchor available; CHANGES_PLAN.md step 5c)\n");
    }

    return CRYPTO_OK;
}

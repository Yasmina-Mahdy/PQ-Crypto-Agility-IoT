/*
 * trust_backend_wolfssl.c — signature backend for the client: wolfCrypt's
 * Ed25519 and ML-DSA-65 (same primitives ca_wolfssl.c builds on): verify, and
 * key generation / signing for a device that holds its own key. No liboqs /
 * libsodium / OpenSSL needed.
 *
 * wolfCrypt's own RNG is not used (WC_NO_RNG in wolfcrypt_min): every random
 * value — key seeds, ML-DSA signing randomness — comes from trust_port_random(),
 * i.e. the platform's TRNG.
 */

#include <string.h>

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/ed25519.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/hash.h>   /* wc_Sha256Hash */
/* DEVICE_CLASSICAL_SODIUM: Ed25519 from libsodium's ref10 code instead of wolfCrypt's (which wolfSSL forces
 * to its small, slow variant on Xtensa); see crypto_api_wolf.c. ML-DSA-65 stays on wolfCrypt. */
#ifdef DEVICE_CLASSICAL_SODIUM
#include <sodium/crypto_sign_ed25519.h>
#endif

#include "trust/include/trust_anchor.h"
#include "trust/include/trust_port.h"

int trust_backend_verify(sig_mode_t mode,
                         const uint8_t *pk, size_t pk_len,
                         const uint8_t *msg, size_t msg_len,
                         const uint8_t *sig, size_t sig_len)
{
    int ret, res = 0;
    if (pk_len != trust_sig_pk_len(mode)) return -1;

    if (mode == SIG_PQ) {
        wc_MlDsaKey key;
        if (wc_MlDsaKey_Init(&key, NULL, INVALID_DEVID) != 0) return -1;
        ret = wc_MlDsaKey_SetParams(&key, WC_ML_DSA_65);
        if (ret == 0) ret = wc_MlDsaKey_ImportPubRaw(&key, pk, (word32)pk_len);
        /* Pure ML-DSA with an empty context — what liboqs' OQS_SIG_verify and
         * OpenSSL's ML-DSA sign/verify use. */
        if (ret == 0) ret = wc_MlDsaKey_VerifyCtx(&key, sig, (word32)sig_len,
                                                  NULL, 0, msg, (word32)msg_len, &res);
        wc_MlDsaKey_Free(&key);
    } else {
#ifdef DEVICE_CLASSICAL_SODIUM
        if (sig_len != crypto_sign_ed25519_BYTES) return -1;
        ret = 0;
        res = crypto_sign_ed25519_verify_detached(sig, msg, (unsigned long long)msg_len, pk) == 0;
#else
        ed25519_key key;
        if (wc_ed25519_init(&key) != 0) return -1;
        ret = wc_ed25519_import_public(pk, (word32)pk_len, &key);
        if (ret == 0) ret = wc_ed25519_verify_msg(sig, (word32)sig_len,
                                                  msg, (word32)msg_len, &res, &key);
        wc_ed25519_free(&key);
#endif
    }
    return (ret == 0 && res == 1) ? 0 : -1;
}

int trust_backend_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    return wc_Sha256Hash(data, (word32)len, out) == 0 ? 0 : -1;
}

/* ── key generation and signing ─────────────────────────────────────────── */

int trust_backend_keygen(sig_mode_t mode, uint8_t *pk_out, uint8_t *sk_out)
{
    uint8_t seed[32];
    int ret = -1;
    if (trust_port_random(seed, sizeof(seed)) != 0) return -1;

    if (mode == SIG_PQ) {
        wc_MlDsaKey key;
        word32 pk_len = (word32)trust_sig_pk_len(mode), sk_len = (word32)trust_sig_sk_len(mode);
        if (wc_MlDsaKey_Init(&key, NULL, INVALID_DEVID) != 0) { wc_ForceZero(seed, sizeof(seed)); return -1; }
        ret = wc_MlDsaKey_SetParams(&key, WC_ML_DSA_65);
        if (ret == 0) ret = wc_MlDsaKey_MakeKeyFromSeed(&key, seed);
        if (ret == 0) ret = wc_MlDsaKey_ExportPubRaw(&key, pk_out, &pk_len);
        if (ret == 0) ret = wc_MlDsaKey_ExportPrivRaw(&key, sk_out, &sk_len);
        if (ret == 0 && (pk_len != trust_sig_pk_len(mode) || sk_len != trust_sig_sk_len(mode))) ret = -1;
        wc_MlDsaKey_Free(&key);
    } else {
#ifdef DEVICE_CLASSICAL_SODIUM
        ret = crypto_sign_ed25519_seed_keypair(pk_out, sk_out, seed);   /* sk = seed || pk */
#else
        ed25519_key key;
        if (wc_ed25519_init(&key) != 0) { wc_ForceZero(seed, sizeof(seed)); return -1; }
        ret = wc_ed25519_import_private_only(seed, 32, &key);
        if (ret == 0) ret = wc_ed25519_make_public(&key, pk_out, 32);
        if (ret == 0) {                                   /* sk = seed || pk, the libsodium layout */
            memcpy(sk_out, seed, 32);
            memcpy(sk_out + 32, pk_out, 32);
        }
        wc_ed25519_free(&key);
#endif
    }
    wc_ForceZero(seed, sizeof(seed));
    return ret == 0 ? 0 : -1;
}

int trust_backend_sign(sig_mode_t mode, const uint8_t *sk,
                       const uint8_t *msg, size_t msg_len,
                       uint8_t *sig_out, size_t *sig_len_out)
{
    int ret;
    word32 sig_len;

    if (mode == SIG_PQ) {
        wc_MlDsaKey key;
        uint8_t rnd[32];                  /* per-signature randomness (hedged signing) */
        if (trust_port_random(rnd, sizeof(rnd)) != 0) return -1;
        if (wc_MlDsaKey_Init(&key, NULL, INVALID_DEVID) != 0) { wc_ForceZero(rnd, sizeof(rnd)); return -1; }
        sig_len = TRUST_SIG_MAX;
        ret = wc_MlDsaKey_SetParams(&key, WC_ML_DSA_65);
        if (ret == 0) ret = wc_MlDsaKey_ImportPrivRaw(&key, sk, (word32)trust_sig_sk_len(mode));
        if (ret == 0) ret = wc_MlDsaKey_SignCtxWithSeed(&key, NULL, 0, sig_out, &sig_len,
                                                        msg, (word32)msg_len, rnd);
        wc_MlDsaKey_Free(&key);
        wc_ForceZero(rnd, sizeof(rnd));
    } else {
#ifdef DEVICE_CLASSICAL_SODIUM
        unsigned long long sl = 0;          /* sk = seed || pk, libsodium's own layout */
        ret = crypto_sign_ed25519_detached(sig_out, &sl, msg, (unsigned long long)msg_len, sk);
        sig_len = (word32)sl;
#else
        ed25519_key key;
        if (wc_ed25519_init(&key) != 0) return -1;
        sig_len = 64;
        ret = wc_ed25519_import_private_key(sk, 32, sk + 32, 32, &key);
        if (ret == 0) ret = wc_ed25519_sign_msg(msg, (word32)msg_len, sig_out, &sig_len, &key);
        wc_ed25519_free(&key);
#endif
    }
    if (ret != 0) return -1;
    *sig_len_out = sig_len;
    return 0;
}

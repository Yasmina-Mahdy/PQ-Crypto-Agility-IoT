/*
 * crypto_api_wolf.c -- the crypto_api.h interface on wolfCrypt only.
 *
 * Same functions, same wire results as the libsodium/liboqs build (see Crypto/src) so a
 * constrained device (the ESP32) and the gateway derive identical keys:
 *   - X25519 key exchange (a device is the key-exchange "server": keypair + decapsulate)
 *   - HKDF-SHA256 with the same salt, labels and nonce order as kdf.c
 *   - AES-256-GCM, 12-byte IV = iv_seed with the sequence number XORed into bytes 4..11,
 *     output ciphertext||tag (libsodium's combined layout)
 *   - HMAC-SHA256, signatures through the trust backend (trust_backend_wolfssl.c)
 *
 * KEM_CLASSICAL is X25519. KEM_PQ is ML-KEM-768 (FIPS 203), key generation and decapsulation only
 * (the device never encapsulates), and only when built with WOLFSSL_HAVE_MLKEM (DEVICE_PQ_KEM in
 * wolfcrypt_min/user_settings.h); without it KEM_PQ returns CRYPTO_ERR_UNSUPPORTED. Signatures:
 * SIG_CLASSICAL is Ed25519, SIG_PQ is ML-DSA-65 (FIPS 204, wolfCrypt), both through trust_backend_wolfssl.c,
 * so the device signs and verifies ML-DSA-65.
 * Randomness comes from the platform through trust_port_random() (a TRNG on the ESP32).
 * Link this INSTEAD of crypto_api.c / kdf.c / kem.c / utils.c (never together).
 */
#include <string.h>

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/curve25519.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/kdf.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <stdlib.h>
#ifdef WOLFSSL_HAVE_MLKEM
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#endif
/* DEVICE_CLASSICAL_SODIUM: X25519 (and Ed25519, trust_backend_wolfssl.c) from libsodium's ref10 code instead of
 * wolfCrypt. On Xtensa (the ESP32) wolfSSL forces its small, slow curve code (0.6-1.4 s per operation) because
 * compilers have been seen to turn the fast C code into non-constant-time code there; libsodium's ref10 is the
 * fast implementation the gateway uses. Same wire results. The constant-time caveat applies to it too: the
 * generated code has not been checked for timing leaks on Xtensa. Everything else stays on wolfCrypt. */
#ifdef DEVICE_CLASSICAL_SODIUM
#include <sodium/crypto_scalarmult_curve25519.h>
#endif
#ifndef WC_NO_RNG
#include <wolfssl/wolfcrypt/random.h>   /* a full wolfSSL build (not the device config) needs an RNG for X25519 blinding */
#endif

#include "Crypto/include/crypto_api.h"
#include "trust/include/trust_anchor.h"
#include "trust/include/trust_port.h"

static void wipe(void *p, size_t n) { volatile uint8_t *v = p; while (n--) *v++ = 0; }

/* ── session ─────────────────────────────────────────────────────────────── */

/* crypto_api.h declares this for the HAL backends of crypto_api.c. This implementation has no HAL and no
 * accelerator: every session is BACKEND_SW whatever is requested (session_init below). Provided so that code
 * calling it links against either implementation. */
void crypto_set_default_backend(backend_t backend) { (void)backend; }

int session_init(session_ctx_t *ctx, kem_mode_t kem_mode, sig_mode_t sig_mode, uint8_t *session_id)
{
    if (!ctx || !session_id) return CRYPTO_ERR_INVALID;
    memset(ctx, 0, sizeof(*ctx));
    ctx->kem_mode = kem_mode;
    ctx->sig_mode = sig_mode;
    ctx->backend  = BACKEND_SW;
    memcpy(ctx->session_id, session_id, sizeof(ctx->session_id));
    return CRYPTO_OK;
}

int session_rekey(session_ctx_t *ctx, kem_mode_t new_kem_mode, sig_mode_t new_sig_mode)
{
    if (!ctx) return CRYPTO_ERR_INVALID;
    ctx->kem_mode = new_kem_mode;
    ctx->sig_mode = new_sig_mode;
    memset(ctx->aes_key_enc, 0, sizeof(ctx->aes_key_enc));
    memset(ctx->aes_key_dec, 0, sizeof(ctx->aes_key_dec));
    memset(ctx->iv_seed_enc, 0, sizeof(ctx->iv_seed_enc));
    memset(ctx->iv_seed_dec, 0, sizeof(ctx->iv_seed_dec));
    ctx->seq_num_enc = 0;
    ctx->seq_num_dec = 0;
    return CRYPTO_OK;
}

int session_destroy(session_ctx_t *ctx)
{
    if (!ctx) return CRYPTO_ERR_INVALID;
    wipe(ctx, sizeof(*ctx));
    return CRYPTO_OK;
}

/* ── key exchange (X25519) ───────────────────────────────────────────────── */

static void x25519_clamp(uint8_t k[32]) { k[0] &= 248; k[31] &= 127; k[31] |= 64; }

/* ── key exchange (ML-KEM-768, FIPS 203) ─────────────────────────────────────
 * Lengths are fixed by the mode (the crypto_api.h entry points carry no lengths): pk 1184, sk 2400,
 * ct 1088, secret 32. The MlKemKey (about 3 KB) is heap-allocated per call and wiped before it is
 * freed, so nothing large sits on the stack and there is no shared state between sessions. */
#ifdef WOLFSSL_HAVE_MLKEM
static int mlkem768_keypair(uint8_t *pk_out, uint8_t *sk_out)
{
    MlKemKey *key = wc_MlKemKey_New(WC_ML_KEM_768, NULL, INVALID_DEVID);
    if (!key) return CRYPTO_ERR_GENERAL;
    /* WC_NO_RNG: wolfCrypt has no RNG here, the 64 key-generation random bytes (d || z) come from the
     * platform TRNG through trust_port_random(), as for X25519 and the signature seeds. */
    uint8_t rnd[WC_ML_KEM_MAKEKEY_RAND_SZ];
    int rc = CRYPTO_ERR_GENERAL;
    if (trust_port_random(rnd, sizeof(rnd)) == 0 &&
        wc_MlKemKey_MakeKeyWithRandom(key, rnd, (int)sizeof(rnd)) == 0 &&
        wc_MlKemKey_EncodePublicKey(key, pk_out, KYBER768_PK_SIZE) == 0 &&
        wc_MlKemKey_EncodePrivateKey(key, sk_out, KYBER768_SK_SIZE) == 0)
        rc = CRYPTO_OK;
    if (rc != CRYPTO_OK) { wipe(pk_out, KYBER768_PK_SIZE); wipe(sk_out, KYBER768_SK_SIZE); }
    wipe(rnd, sizeof(rnd));
    wc_MlKemKey_Delete(key, &key);
    return rc;
}

static int mlkem768_decapsulate(const uint8_t *ciphertext, const uint8_t *sk, uint8_t *secret_out)
{
    MlKemKey *key = wc_MlKemKey_New(WC_ML_KEM_768, NULL, INVALID_DEVID);
    if (!key) return CRYPTO_ERR_GENERAL;
    int rc = CRYPTO_ERR_GENERAL;
    /* a modified ciphertext is not an error in ML-KEM: decapsulation returns a pseudo-random secret
     * (implicit rejection), so the keys differ and the handshake fails at CertVerify / Finished */
    if (wc_MlKemKey_DecodePrivateKey(key, sk, KYBER768_SK_SIZE) == 0 &&
        wc_MlKemKey_Decapsulate(key, secret_out, ciphertext, KYBER768_CT_SIZE) == 0)
        rc = CRYPTO_OK;
    if (rc != CRYPTO_OK) wipe(secret_out, KYBER768_SHARED_SIZE);
    wc_MlKemKey_Delete(key, &key);
    return rc;
}
#endif /* WOLFSSL_HAVE_MLKEM */

int kem_keypair(session_ctx_t *ctx, uint8_t *pk_out, uint8_t *sk_out)
{
    if (!ctx || !pk_out || !sk_out) return CRYPTO_ERR_INVALID;
#ifdef WOLFSSL_HAVE_MLKEM
    if (ctx->kem_mode == KEM_PQ) return mlkem768_keypair(pk_out, sk_out);
#endif
    if (ctx->kem_mode != KEM_CLASSICAL) return CRYPTO_ERR_UNSUPPORTED;
    if (trust_port_random(sk_out, X25519_SK_SIZE) != 0) return CRYPTO_ERR_GENERAL;
    x25519_clamp(sk_out);
#ifdef DEVICE_CLASSICAL_SODIUM
    if (crypto_scalarmult_curve25519_base(pk_out, sk_out) != 0) {
#else
    if (wc_curve25519_make_pub(X25519_PK_SIZE, pk_out, X25519_SK_SIZE, sk_out) != 0) {
#endif
        wipe(sk_out, X25519_SK_SIZE);
        return CRYPTO_ERR_GENERAL;
    }
    return CRYPTO_OK;
}

int kem_decapsulate(session_ctx_t *ctx, uint8_t *ciphertext, uint8_t *sk, uint8_t *secret_out)
{
    if (!ctx || !ciphertext || !sk || !secret_out) return CRYPTO_ERR_INVALID;
#ifdef WOLFSSL_HAVE_MLKEM
    if (ctx->kem_mode == KEM_PQ) return mlkem768_decapsulate(ciphertext, sk, secret_out);
#endif
    if (ctx->kem_mode != KEM_CLASSICAL) return CRYPTO_ERR_UNSUPPORTED;
#ifdef DEVICE_CLASSICAL_SODIUM
    /* fails (-1) on an all-zero result, i.e. a low-order public key, like wolfCrypt */
    return crypto_scalarmult_curve25519(secret_out, sk, ciphertext) == 0 ? CRYPTO_OK : CRYPTO_ERR_GENERAL;
#else
    curve25519_key priv, pub;
    word32 outlen = X25519_SHARED_SIZE;
    int rc = CRYPTO_ERR_GENERAL;
    if (wc_curve25519_init(&priv) != 0) return CRYPTO_ERR_GENERAL;
    if (wc_curve25519_init(&pub) != 0) { wc_curve25519_free(&priv); return CRYPTO_ERR_GENERAL; }
#ifndef WC_NO_RNG
    /* Only in a full wolfSSL build: with blinding (the default) wc_curve25519_shared_secret_ex fails with MISSING_RNG_E
     * unless the private key carries an RNG. The device config defines WC_NO_RNG and compiles this out. */
    WC_RNG rng;
    if (wc_InitRng(&rng) != 0) { wc_curve25519_free(&priv); wc_curve25519_free(&pub); return CRYPTO_ERR_GENERAL; }
    wc_curve25519_set_rng(&priv, &rng);
#endif
    if (wc_curve25519_import_private_ex(sk, X25519_SK_SIZE, &priv, EC25519_LITTLE_ENDIAN) == 0 &&
        wc_curve25519_import_public_ex(ciphertext, X25519_PK_SIZE, &pub, EC25519_LITTLE_ENDIAN) == 0 &&
        wc_curve25519_shared_secret_ex(&priv, &pub, secret_out, &outlen, EC25519_LITTLE_ENDIAN) == 0 &&
        outlen == X25519_SHARED_SIZE) {
        rc = CRYPTO_OK;
    }
    wc_curve25519_free(&priv);
    wc_curve25519_free(&pub);
#ifndef WC_NO_RNG
    wc_FreeRng(&rng);
#endif
    return rc;
#endif /* DEVICE_CLASSICAL_SODIUM */
}

int kem_encapsulate(session_ctx_t *ctx, uint8_t *pk, uint8_t *ciphertext_out, uint8_t *secret_out)
{
    if (!ctx || !pk || !ciphertext_out || !secret_out) return CRYPTO_ERR_INVALID;
    if (ctx->kem_mode != KEM_CLASSICAL) return CRYPTO_ERR_UNSUPPORTED;
    uint8_t eph_sk[X25519_SK_SIZE];
    if (trust_port_random(eph_sk, sizeof(eph_sk)) != 0) return CRYPTO_ERR_GENERAL;
    x25519_clamp(eph_sk);
    int rc = CRYPTO_ERR_GENERAL;
#ifdef DEVICE_CLASSICAL_SODIUM
    if (crypto_scalarmult_curve25519_base(ciphertext_out, eph_sk) == 0)
#else
    if (wc_curve25519_make_pub(X25519_PK_SIZE, ciphertext_out, X25519_SK_SIZE, eph_sk) == 0)
#endif
        rc = kem_decapsulate(ctx, pk, eph_sk, secret_out);   /* DH is symmetric */
    wipe(eph_sk, sizeof(eph_sk));
    return rc;
}

/* ── key derivation (HKDF-SHA256, as kdf.c) ──────────────────────────────── */

#define KDF_OUTPUT_LEN 44
static const uint8_t KDF_SALT[] = "PQ-Agility-Gateway-v1";
static const char LABEL_GW_TO_PEER[] = "gateway-to-peer";
static const char LABEL_PEER_TO_GW[] = "peer-to-gateway";
/* Layer-2 frame authentication keys (session_ctx_t.l2_key_*), as Crypto/src/kdf.c. */
static const char LABEL_L2_GW_TO_PEER[] = "l2-auth gateway-to-peer";
static const char LABEL_L2_PEER_TO_GW[] = "l2-auth peer-to-gateway";

/* Info = label || nonce_gw || nonce_peer || pk_gateway || pk_peer, as Crypto/src/kdf.c.
 * pk_gateway = the gateway's kem_ct, pk_peer = the decapsulating side's KEM pk; each is up to
 * KYBER768_PK_SIZE (an X25519 key is 32 B, an ML-KEM-768 pk 1184 B and its ciphertext 1088 B).
 * Worst case the info is 32 + 2 * NONCE_SIZE + 2 * KYBER768_PK_SIZE = 2464 B, too big for the ESP32
 * stack, so kdf_derive allocates it from the heap once per call (see there). */
#define KDF_INFO_MAX_LEN (32 + 2 * NONCE_SIZE + 2 * KYBER768_PK_SIZE)

static int derive_one(const uint8_t prk[32], uint8_t *info, const char *label, const uint8_t *nonce_gw,
                      const uint8_t *nonce_peer, const uint8_t *pk_gateway, size_t pk_gateway_len,
                      const uint8_t *pk_peer, size_t pk_peer_len, uint8_t *key_out, uint8_t *iv_out)
{
    uint8_t out[KDF_OUTPUT_LEN];
    size_t ll = strlen(label), off = 0;
    memcpy(info, label, ll);                       off += ll;
    memcpy(info + off, nonce_gw, NONCE_SIZE);      off += NONCE_SIZE;
    memcpy(info + off, nonce_peer, NONCE_SIZE);    off += NONCE_SIZE;
    memcpy(info + off, pk_gateway, pk_gateway_len); off += pk_gateway_len;
    memcpy(info + off, pk_peer, pk_peer_len);      off += pk_peer_len;
    if (wc_HKDF_Expand(WC_SHA256, prk, 32, info, (word32)off, out, KDF_OUTPUT_LEN) != 0) {
        wipe(out, sizeof(out));
        return CRYPTO_ERR_GENERAL;
    }
    memcpy(key_out, out, 32);
    memcpy(iv_out, out + 32, 12);
    wipe(out, sizeof(out));
    return CRYPTO_OK;
}

/* One 32-byte layer-2 frame key, same info layout as derive_one() (as derive_l2_key in kdf.c). */
static int derive_l2(const uint8_t prk[32], uint8_t *info, const char *label, const uint8_t *nonce_gw,
                     const uint8_t *nonce_peer, const uint8_t *pk_gateway, size_t pk_gateway_len,
                     const uint8_t *pk_peer, size_t pk_peer_len, uint8_t *key_out)
{
    size_t ll = strlen(label), off = 0;
    memcpy(info, label, ll);                        off += ll;
    memcpy(info + off, nonce_gw, NONCE_SIZE);       off += NONCE_SIZE;
    memcpy(info + off, nonce_peer, NONCE_SIZE);     off += NONCE_SIZE;
    memcpy(info + off, pk_gateway, pk_gateway_len); off += pk_gateway_len;
    memcpy(info + off, pk_peer, pk_peer_len);       off += pk_peer_len;
    return wc_HKDF_Expand(WC_SHA256, prk, 32, info, (word32)off, key_out, 32) == 0 ? CRYPTO_OK : CRYPTO_ERR_GENERAL;
}

int kdf_derive(session_ctx_t *ctx, uint8_t *shared_secret, size_t secret_len,
               uint8_t *nonce_gw, uint8_t *nonce_peer,
               const uint8_t *pk_gateway, size_t pk_gateway_len,
               const uint8_t *pk_peer, size_t pk_peer_len, party_t party)
{
    if (!ctx || !shared_secret || !secret_len || !nonce_gw || !nonce_peer
        || !pk_gateway || pk_gateway_len == 0 || pk_gateway_len > KYBER768_PK_SIZE
        || !pk_peer || pk_peer_len == 0 || pk_peer_len > KYBER768_PK_SIZE) return CRYPTO_ERR_INVALID;
    const char *enc_label, *dec_label;
    if (party == PARTY_GATEWAY)   { enc_label = LABEL_GW_TO_PEER; dec_label = LABEL_PEER_TO_GW; }
    else if (party == PARTY_PEER) { enc_label = LABEL_PEER_TO_GW; dec_label = LABEL_GW_TO_PEER; }
    else return CRYPTO_ERR_INVALID;

    /* The info scratch buffer is allocated per call, never static: a static buffer would be shared
     * (and raced on) by concurrent sessions, while this one belongs to the calling thread. It holds
     * only public values (label, nonces, public keys / ciphertext), so it needs no wipe. */
    uint8_t *info = (uint8_t *)malloc(KDF_INFO_MAX_LEN);
    if (!info) return CRYPTO_ERR_GENERAL;
    uint8_t prk[32];
    if (wc_HKDF_Extract(WC_SHA256, KDF_SALT, sizeof(KDF_SALT) - 1, shared_secret, (word32)secret_len, prk) != 0) {
        free(info);
        return CRYPTO_ERR_GENERAL;
    }
    int rc = derive_one(prk, info, enc_label, nonce_gw, nonce_peer, pk_gateway, pk_gateway_len, pk_peer, pk_peer_len, ctx->aes_key_enc, ctx->iv_seed_enc);
    if (rc == CRYPTO_OK)
        rc = derive_one(prk, info, dec_label, nonce_gw, nonce_peer, pk_gateway, pk_gateway_len, pk_peer, pk_peer_len, ctx->aes_key_dec, ctx->iv_seed_dec);
    if (rc == CRYPTO_OK)        /* layer-2 frame keys: enc = the direction we send in */
        rc = derive_l2(prk, info, party == PARTY_GATEWAY ? LABEL_L2_GW_TO_PEER : LABEL_L2_PEER_TO_GW, nonce_gw, nonce_peer,
                       pk_gateway, pk_gateway_len, pk_peer, pk_peer_len, ctx->l2_key_enc);
    if (rc == CRYPTO_OK)
        rc = derive_l2(prk, info, party == PARTY_GATEWAY ? LABEL_L2_PEER_TO_GW : LABEL_L2_GW_TO_PEER, nonce_gw, nonce_peer,
                       pk_gateway, pk_gateway_len, pk_peer, pk_peer_len, ctx->l2_key_dec);
    if (rc != CRYPTO_OK) {
        wipe(ctx->aes_key_enc, 32); wipe(ctx->iv_seed_enc, 12);
        wipe(ctx->aes_key_dec, 32); wipe(ctx->iv_seed_dec, 12);
        wipe(ctx->l2_key_enc, 32);  wipe(ctx->l2_key_dec, 32);
    }
    wipe(prk, sizeof(prk));
    free(info);
    if (rc != CRYPTO_OK) return rc;
    ctx->seq_num_enc = 0;
    ctx->seq_num_dec = 0;
    return CRYPTO_OK;
}

int generate_nonce(uint8_t *nonce_out)
{
    if (!nonce_out) return CRYPTO_ERR_INVALID;
    return trust_port_random(nonce_out, NONCE_SIZE) == 0 ? CRYPTO_OK : CRYPTO_ERR_GENERAL;
}

/* ── HMAC-SHA256 ─────────────────────────────────────────────────────────── */

int hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len, uint8_t *out)
{
    if (!key || !data || !out) return CRYPTO_ERR_INVALID;
    Hmac h;
    int rc = CRYPTO_ERR_GENERAL;
    if (wc_HmacInit(&h, NULL, INVALID_DEVID) != 0) return rc;
    if (wc_HmacSetKey(&h, WC_SHA256, key, (word32)key_len) == 0 &&
        wc_HmacUpdate(&h, data, (word32)data_len) == 0 &&
        wc_HmacFinal(&h, out) == 0)
        rc = CRYPTO_OK;
    wc_HmacFree(&h);
    return rc;
}

/* ── signatures (via the trust backend) ──────────────────────────────────── */

/* crypto_api.c answers CRYPTO_ERR_INVALID for a sig_mode that is neither SIG_CLASSICAL nor SIG_PQ; the trust backend
 * would silently treat an unknown value as one of them */
static int sig_mode_ok(sig_mode_t m) { return m == SIG_CLASSICAL || m == SIG_PQ; }

int sign(session_ctx_t *ctx, uint8_t *message, size_t msg_len, uint8_t *sk,
         uint8_t *signature_out, size_t *signature_len_out)
{
    if (!ctx || !message || !sk || !signature_out || !signature_len_out || !sig_mode_ok(ctx->sig_mode)) return CRYPTO_ERR_INVALID;
    return trust_backend_sign(ctx->sig_mode, sk, message, msg_len, signature_out, signature_len_out) == 0
               ? CRYPTO_OK : CRYPTO_ERR_GENERAL;
}

int sig_keygen(session_ctx_t *ctx, uint8_t *pk, uint8_t *sk)
{
    if (!ctx || !pk || !sk || !sig_mode_ok(ctx->sig_mode)) return CRYPTO_ERR_INVALID;
    return trust_backend_keygen(ctx->sig_mode, pk, sk) == 0 ? CRYPTO_OK : CRYPTO_ERR_GENERAL;
}

int verify(session_ctx_t *ctx, uint8_t *message, size_t msg_len, uint8_t *pk,
           uint8_t *signature, size_t signature_len)
{
    if (!ctx || !message || !pk || !signature || !sig_mode_ok(ctx->sig_mode)) return CRYPTO_ERR_INVALID;
    return trust_backend_verify(ctx->sig_mode, pk, trust_sig_pk_len(ctx->sig_mode), message, msg_len,
                                signature, signature_len) == 0 ? CRYPTO_OK : CRYPTO_ERR_AUTH;
}

/* ── AES-256-GCM record protection ───────────────────────────────────────── */

static void make_iv(uint8_t iv[12], const uint8_t seed[12], uint64_t seq)
{
    memcpy(iv, seed, 12);
    for (int i = 0; i < 8; i++) iv[4 + i] ^= (uint8_t)(seq >> (i * 8));
}

int aead_encrypt(session_ctx_t *ctx, uint8_t *plaintext, size_t plaintext_len,
                 uint8_t *ciphertext_out, size_t *ciphertext_len_out, uint8_t *ad, size_t ad_len)
{
    if (!ctx || !ciphertext_out || !ciphertext_len_out || (!plaintext && plaintext_len) || (!ad && ad_len)) return CRYPTO_ERR_INVALID;
    /* as crypto_api.c / the HAL (crypto_api.h): a request above AEAD_MAX_PLAINTEXT_BYTES is refused before any work;
     * wolfCrypt's length arguments are 32 bit, so more than that is refused too instead of being truncated */
    if ((uint64_t)plaintext_len > AEAD_MAX_PLAINTEXT_BYTES || (uint64_t)plaintext_len > 0xFFFFFFFFu || (uint64_t)ad_len > 0xFFFFFFFFu) return CRYPTO_ERR_INVALID;
    /* crypto_api.h SEQUENCE EXHAUSTION: the last counter value is never used (an IV must not repeat); nothing is
     * written and the counter is left alone, the session must be re-keyed */
    if (ctx->seq_num_enc == UINT64_MAX) return CRYPTO_ERR_INVALID;
    uint8_t iv[12];
    make_iv(iv, ctx->iv_seed_enc, ctx->seq_num_enc);
    Aes aes;
    int rc = CRYPTO_ERR_GENERAL;      /* a library failure says nothing about the peer or the data (crypto_api.h, error codes) */
    if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0) return rc;
    if (wc_AesGcmSetKey(&aes, ctx->aes_key_enc, 32) == 0 &&
        wc_AesGcmEncrypt(&aes, ciphertext_out, plaintext, (word32)plaintext_len, iv, 12,
                         ciphertext_out + plaintext_len, AES_GCM_TAG_SIZE, ad, (word32)ad_len) == 0) {
        *ciphertext_len_out = plaintext_len + AES_GCM_TAG_SIZE;
        ctx->seq_num_enc++;
        rc = CRYPTO_OK;
    }
    wc_AesFree(&aes);
    return rc;
}

int aead_decrypt(session_ctx_t *ctx, uint8_t *ciphertext, size_t ciphertext_len,
                 uint8_t *plaintext_out, size_t *plaintext_len_out, uint8_t *ad, size_t ad_len)
{
    if (!ctx || !ciphertext || !plaintext_out || !plaintext_len_out || (!ad && ad_len)) return CRYPTO_ERR_INVALID;
    if ((uint64_t)ciphertext_len > AEAD_MAX_PLAINTEXT_BYTES + AES_GCM_TAG_SIZE || (uint64_t)ciphertext_len > 0xFFFFFFFFu || (uint64_t)ad_len > 0xFFFFFFFFu)
        return CRYPTO_ERR_INVALID;
    /* shorter than a tag cannot authenticate: AUTH, as crypto_api.c (libsodium path) */
    if (ciphertext_len < AES_GCM_TAG_SIZE) return CRYPTO_ERR_AUTH;
    size_t pt_len = ciphertext_len - AES_GCM_TAG_SIZE;
    uint8_t iv[12];
    make_iv(iv, ctx->iv_seed_dec, ctx->seq_num_dec);
    Aes aes;
    int rc = CRYPTO_ERR_AUTH;
    if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0) return CRYPTO_ERR_GENERAL;
    if (wc_AesGcmSetKey(&aes, ctx->aes_key_dec, 32) == 0 &&
        wc_AesGcmDecrypt(&aes, plaintext_out, ciphertext, (word32)pt_len, iv, 12,
                         ciphertext + pt_len, AES_GCM_TAG_SIZE, ad, (word32)ad_len) == 0) {
        *plaintext_len_out = pt_len;
        ctx->seq_num_dec++;
        rc = CRYPTO_OK;
    } else {
        wipe(plaintext_out, pt_len);   /* crypto_api.h: no plaintext is released on failure; libsodium overwrites the buffer too */
    }
    wc_AesFree(&aes);
    return rc;
}

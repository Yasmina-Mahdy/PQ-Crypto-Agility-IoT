/**
 * kdf.c — Key Derivation Function implementation
 *
 * Uses HKDF-SHA256 (RFC 5869) via libsodium to derive bidirectional
 * AES-256-GCM session keys and IV seeds from the raw shared secret
 * produced by KEM, plus two handshake nonces.
 *
 * Bidirectional key separation:
 *   Each direction of the link gets its own key/IV/seq_num. Without
 *   this, both directions would share the same iv_seed and both start
 *   counting from seq_num=0, causing AES-GCM nonce reuse on the very
 *   first packet exchange — catastrophic for confidentiality and
 *   authentication.
 *
 *   We derive two independent key sets using different HKDF info
 *   labels: "gateway-to-peer" and "peer-to-gateway". Each side maps
 *   these to its enc/dec slots based on its 'party' parameter, so:
 *     gateway.aes_key_enc == peer.aes_key_dec  (gateway-to-peer keys)
 *     peer.aes_key_enc    == gateway.aes_key_dec (peer-to-gateway keys)
 *
 * Nonces:
 *   Two fresh handshake nonces (NONCE_SIZE bytes each) are concatenated
 *   into the HKDF info string after the direction label. This binds the
 *   derived keys to this specific handshake, so rekeying with new nonces
 *   produces fresh keys even if the shared secret repeated.
 *
 *   Nonces are passed by Team C — not stored in the session context —
 *   so there's no risk of reusing stale nonces on rekey.
 *
 * Output per direction (44 bytes):
 *   - 32 bytes → aes_key (AES-256-GCM session key)
 *   - 12 bytes → iv_seed (base for per-packet IV construction)
 */

#include <string.h>
#include <sodium.h>
#include "crypto_api.h"
#include "session-management/session_ctx.h"

/* Total key material per direction: AES-256 key + GCM IV seed */
#define KDF_OUTPUT_LEN       (32 + 12)
#define KDF_INFO_MAX_LEN     (32 + NONCE_SIZE + NONCE_SIZE + 2 * KYBER768_PK_SIZE)  /* label + 2 nonces + 2 pks */

static const unsigned char KDF_SALT[] = "PQ-Agility-Gateway-v1";
static const char LABEL_GW_TO_PEER[]  = "gateway-to-peer";
static const char LABEL_PEER_TO_GW[]  = "peer-to-gateway";
/* Layer-2 frame authentication keys (session_ctx_t.l2_key_*): own labels, same info layout. */
static const char LABEL_L2_GW_TO_PEER[] = "l2-auth gateway-to-peer";
static const char LABEL_L2_PEER_TO_GW[] = "l2-auth peer-to-gateway";

/* HKDF-Expand of one 32-byte layer-2 frame key: info = label || nonce_gw || nonce_peer ||
 * pk_gateway || pk_peer, as derive_one_direction(). */
static int derive_l2_key(const unsigned char *prk, const char *label,
                         const uint8_t *nonce_gw, const uint8_t *nonce_peer,
                         const uint8_t *pk_gateway, size_t pk_gateway_len,
                         const uint8_t *pk_peer, size_t pk_peer_len,
                         uint8_t *key_out) {
    unsigned char info[KDF_INFO_MAX_LEN];
    size_t label_len = strlen(label), off = 0;
    memcpy(info, label, label_len);                 off += label_len;
    memcpy(info + off, nonce_gw, NONCE_SIZE);       off += NONCE_SIZE;
    memcpy(info + off, nonce_peer, NONCE_SIZE);     off += NONCE_SIZE;
    memcpy(info + off, pk_gateway, pk_gateway_len); off += pk_gateway_len;
    memcpy(info + off, pk_peer, pk_peer_len);       off += pk_peer_len;
    return crypto_kdf_hkdf_sha256_expand(key_out, 32, (const char *)info, off, prk) == 0
               ? CRYPTO_OK : CRYPTO_ERR_GENERAL;
}


/**
 * derive_one_direction — run HKDF-Expand once for a single direction
 *
 * Builds the info string by concatenating the direction label with
 * both handshake nonces, runs HKDF-Expand to produce 44 bytes of
 * key material, and splits it into the AES key (32 bytes) and IV
 * seed (12 bytes) output buffers.
 *
 * Internal helper — called twice from kdf_derive (once per direction).
 *
 * @param prk           pseudorandom key from HKDF-Extract
 *                          (crypto_kdf_hkdf_sha256_KEYBYTES = 32 bytes)
 * @param label         direction label string
 *                          either LABEL_GW_TO_PEER or LABEL_PEER_TO_GW
 * @param nonce_gw      gateway's handshake nonce (NONCE_SIZE bytes)
 * @param nonce_peer    peer's handshake nonce (NONCE_SIZE bytes)
 * @param pk_gateway    gateway's KEM contribution on the wire (kem_ct)
 * @param pk_gateway_len length of pk_gateway
 * @param pk_peer       server's KEM public key
 * @param pk_peer_len   length of pk_peer
 * @param aes_key_out   output: AES-256 session key (32 bytes)
 * @param iv_seed_out   output: IV seed for per-packet IV construction (12 bytes)
 * @return              CRYPTO_OK on success, CRYPTO_ERR_GENERAL on HKDF failure
 */
static int derive_one_direction(const unsigned char *prk,
                                const char *label,
                                const uint8_t *nonce_gw,
                                const uint8_t *nonce_peer,
                                const uint8_t *pk_gateway, size_t pk_gateway_len,
                                const uint8_t *pk_peer, size_t pk_peer_len,
                                uint8_t *aes_key_out,
                                uint8_t *iv_seed_out) {
    unsigned char info[KDF_INFO_MAX_LEN];
    unsigned char output[KDF_OUTPUT_LEN];

    /* Build info string: label || nonce_gw || nonce_peer || pk_gateway || pk_peer
     * (gateway first, on both sides) */
    size_t label_len = strlen(label);
    size_t off = 0;
    memcpy(info, label, label_len);                       off += label_len;
    memcpy(info + off, nonce_gw, NONCE_SIZE);             off += NONCE_SIZE;
    memcpy(info + off, nonce_peer, NONCE_SIZE);           off += NONCE_SIZE;
    memcpy(info + off, pk_gateway, pk_gateway_len);       off += pk_gateway_len;
    memcpy(info + off, pk_peer, pk_peer_len);             off += pk_peer_len;
    size_t info_len = off;

    if (crypto_kdf_hkdf_sha256_expand(output, KDF_OUTPUT_LEN,
                                       (const char *)info, info_len,
                                       prk) != 0) {
        sodium_memzero(output, sizeof(output));
        return CRYPTO_ERR_GENERAL;
    }

    /* Split output into aes_key (32 bytes) and iv_seed (12 bytes) */
    memcpy(aes_key_out, output, 32);
    memcpy(iv_seed_out, output + 32, 12);

    sodium_memzero(output, sizeof(output));
    return CRYPTO_OK;
}


/**
 * kdf_derive — derive bidirectional AES keys and IV seeds
 *
 * Runs HKDF-SHA256 in two stages:
 *   1. Extract: shared_secret → 32-byte pseudorandom key (PRK)
 *   2. Expand (twice, once per direction): PRK + label + nonces → 44 bytes
 *
 * The two direction labels ("gateway-to-peer" and "peer-to-gateway")
 * are mapped to enc/dec based on the 'party' parameter, so that one
 * side's enc keys equal the other side's dec keys.
 *
 * Resets seq_num_enc and seq_num_dec to 0, so the caller starts from
 * a clean counter state with the new keys.
 *
 * Must be called after KEM (which produces shared_secret) and before
 * any aead_encrypt/decrypt calls. On rekey, must be called again with
 * fresh nonces — reusing nonces with the same shared secret would
 * derive identical keys.
 * 
 * IMPORTANT notes: the ordering of the nonces passed to the kdf MUST
 * be the same on both sides to maintain symmetry, otherwise both sides are 
 * going to derive different keys; thats why for the nonces the first is 
 * _always_ that of the gateway's and the second is the peer's
 *
 * @param ctx           session context — writes aes_key_enc/dec,
 *                          iv_seed_enc/dec, and resets seq_num_enc/dec
 * @param shared_secret shared secret produced by kem_encapsulate or
 *                          kem_decapsulate (32 bytes for both X25519 and Kyber)
 * @param secret_len    length of shared_secret in bytes
 * @param nonce_gw      gateway's handshake nonce (NONCE_SIZE bytes)
 * @param nonce_peer    peer's handshake nonce (NONCE_SIZE bytes)
 * @param pk_gateway    gateway's KEM contribution on the wire = kem_ct
 *                          (X25519 ephemeral pk 32 B, or ML-KEM-768 ct 1088 B)
 * @param pk_gateway_len length of pk_gateway
 * @param pk_peer       server's KEM public key (32 B or 1184 B)
 * @param pk_peer_len   length of pk_peer
 * @param party         PARTY_GATEWAY or PARTY_PEER — determines which
 *                          direction label maps to enc vs dec
 * Both public keys are bound into the HKDF info, in FIXED order
 * (pk_gateway, then pk_peer) on both sides — never local-then-peer.
 * A mixed order makes every packet fail with CRYPTO_ERR_AUTH.
 *
 * @return              CRYPTO_OK on success
 *                      CRYPTO_ERR_INVALID on NULL pointers, zero secret_len,
 *                          NULL pk or pk length 0 / > KYBER768_PK_SIZE,
 *                          or invalid party value
 *                      CRYPTO_ERR_GENERAL on HKDF Extract or Expand failure
 */
int kdf_derive(session_ctx_t *ctx,
               uint8_t *shared_secret,
               size_t secret_len,
               uint8_t *nonce_gw, 
               uint8_t *nonce_peer,
               const uint8_t *pk_gateway, size_t pk_gateway_len,
               const uint8_t *pk_peer, size_t pk_peer_len,
               party_t party) {
    if (!ctx || !shared_secret || secret_len == 0
        || !nonce_gw || !nonce_peer
        || !pk_gateway || pk_gateway_len == 0 || pk_gateway_len > KYBER768_PK_SIZE
        || !pk_peer || pk_peer_len == 0 || pk_peer_len > KYBER768_PK_SIZE)
        return CRYPTO_ERR_INVALID;

    unsigned char prk[crypto_kdf_hkdf_sha256_KEYBYTES];

    /*
     * Step 1 — Extract
     *
     * Input:  shared_secret from KEM (may have biases)
     * Salt:   KDF_SALT — fixed string, same on both sides
     * Output: prk — 32-byte uniform pseudorandom key
     */
    if (crypto_kdf_hkdf_sha256_extract(prk, KDF_SALT, sizeof(KDF_SALT) - 1,
                                        shared_secret, secret_len) != 0) {
        return CRYPTO_ERR_GENERAL;
    }

    /*
     * Step 2 — Expand (twice, once per direction)
     *
     * For PARTY_GATEWAY:
     *   enc = "gateway-to-peer" (gateway encrypts, peer decrypts)
     *   dec = "peer-to-gateway" (peer encrypts, gateway decrypts)
     *
     * For PARTY_PEER: the labels swap to maintain symmetry.
     */
    const char *enc_label;
    const char *dec_label;
    if (party == PARTY_GATEWAY) {
        enc_label = LABEL_GW_TO_PEER;
        dec_label = LABEL_PEER_TO_GW;
    } else if (party == PARTY_PEER) {
        enc_label = LABEL_PEER_TO_GW;
        dec_label = LABEL_GW_TO_PEER;
    } else {
        sodium_memzero(prk, sizeof(prk));
        return CRYPTO_ERR_INVALID;
    }

    int rc;

    rc = derive_one_direction(prk, enc_label, nonce_gw, nonce_peer,
                              pk_gateway, pk_gateway_len, pk_peer, pk_peer_len,
                              ctx->aes_key_enc, ctx->iv_seed_enc);
    if (rc != CRYPTO_OK) {
        sodium_memzero(prk, sizeof(prk));
        return rc;
    }

    rc = derive_one_direction(prk, dec_label, nonce_gw, nonce_peer,
                              pk_gateway, pk_gateway_len, pk_peer, pk_peer_len,
                              ctx->aes_key_dec, ctx->iv_seed_dec);
    if (rc != CRYPTO_OK) {
        sodium_memzero(prk, sizeof(prk));
        sodium_memzero(ctx->aes_key_enc, 32);
        sodium_memzero(ctx->iv_seed_enc, 12);
        return rc;
    }

    /* Layer-2 frame keys: enc = the direction we send in, as for the AES keys. */
    const char *l2_enc_label = (party == PARTY_GATEWAY) ? LABEL_L2_GW_TO_PEER : LABEL_L2_PEER_TO_GW;
    const char *l2_dec_label = (party == PARTY_GATEWAY) ? LABEL_L2_PEER_TO_GW : LABEL_L2_GW_TO_PEER;
    rc = derive_l2_key(prk, l2_enc_label, nonce_gw, nonce_peer, pk_gateway, pk_gateway_len,
                       pk_peer, pk_peer_len, ctx->l2_key_enc);
    if (rc == CRYPTO_OK)
        rc = derive_l2_key(prk, l2_dec_label, nonce_gw, nonce_peer, pk_gateway, pk_gateway_len,
                           pk_peer, pk_peer_len, ctx->l2_key_dec);
    if (rc != CRYPTO_OK) {
        sodium_memzero(prk, sizeof(prk));
        sodium_memzero(ctx->aes_key_enc, 32); sodium_memzero(ctx->iv_seed_enc, 12);
        sodium_memzero(ctx->aes_key_dec, 32); sodium_memzero(ctx->iv_seed_dec, 12);
        sodium_memzero(ctx->l2_key_enc, 32);  sodium_memzero(ctx->l2_key_dec, 32);
        return rc;
    }

    /* Reset sequence numbers for the new key set */
    ctx->seq_num_enc = 0;
    ctx->seq_num_dec = 0;

    sodium_memzero(prk, sizeof(prk));
    return CRYPTO_OK;
}
/*
 * fpga/golden/aes256_gcm.c
 * AES-256-GCM golden reference model.
 * Purpose: byte-exact oracle for RTL testbench.
 *
 * COUNTER SCHEME — DIFFERS FROM SPRINT PLAN (INTENTIONAL FIX):
 *   Sprint plan used counter=0 for tag, counter=1 for data.
 *   Standard GCM (NIST SP 800-38D) uses:
 *     J_0 = IV || 0x00000001  (counter=1) → tag generation
 *     J_1 = IV || 0x00000002  (counter=2) → first data block
 *     J_2 = IV || 0x00000003  (counter=3) → second data block, etc.
 *   We implement the standard. This makes NIST test vectors work and
 *   matches libsodium / any correct GCM implementation.
 *   Person B's RTL should also implement standard GCM.
 */

#include <stdint.h>
#include <string.h>
#include "aes256_ecb.h"
#include "aes256_gcm.h"

/* ================================================================
 * Internal: one CTR keystream block
 * iv: 12-byte nonce. ctr_val is appended big-endian as bytes 12-15.
 * ================================================================ */
static void aes_ctr_block(const uint8_t *key, const uint8_t *iv,
                           uint32_t ctr_val, uint8_t *keystream) {
    uint8_t ctr_block[16];
    memcpy(ctr_block, iv, 12);
    ctr_block[12] = (ctr_val >> 24) & 0xFF;
    ctr_block[13] = (ctr_val >> 16) & 0xFF;
    ctr_block[14] = (ctr_val >>  8) & 0xFF;
    ctr_block[15] = (ctr_val      ) & 0xFF;
    AES256_ECB_encrypt(key, ctr_block, keystream);
}

/* ================================================================
 * CTR mode encryption
 * Data counter starts at 2 (= INCR(J_0), standard GCM).
 * Quick sanity check: encrypting 16 zero bytes should give
 * AES_ECB(key, iv || 0x00000002) as the ciphertext.
 * ================================================================ */
void AES256_CTR_encrypt(const uint8_t *key, const uint8_t *iv,
                         const uint8_t *pt, size_t pt_len, uint8_t *ct) {
    uint8_t keystream[16];
    uint32_t ctr = 2;  /* standard GCM: J_1 = INCR(J_0), counter=2 */
    for (size_t i = 0; i < pt_len; ) {
        aes_ctr_block(key, iv, ctr++, keystream);
        size_t block = (pt_len - i < 16) ? (pt_len - i) : 16;
        for (size_t j = 0; j < block; j++)
            ct[i + j] = pt[i + j] ^ keystream[j];
        i += block;
    }
}

/* ================================================================
 * GF(2^128) multiplication for GHASH
 *
 * GCM uses a specific bit-reflection convention:
 *   - Bytes processed MSB-first (bit 7 is the "first" bit)
 *   - The polynomial is x^128 + x^7 + x^2 + x + 1
 *   - In MSB-first form, the reduction constant is 0xE1
 *     (represents x^7 + x^2 + x + 1 = 1110 0001)
 *
 * IF YOUR TAG IS WRONG BUT CONSISTENT (not random-looking):
 *   The bit-reflection is wrong. Check that you process bit 7 first
 *   and that the reduction uses 0xE1, not 0x87 (which is LSB-first).
 *
 * IF YOUR TAG IS ALL ZEROS:
 *   gf128_mul is returning zero — check the loop bounds and that
 *   Z is not accidentally the same pointer as X or Y.
 * ================================================================ */
static void gf128_mul(const uint8_t X[16], const uint8_t Y[16], uint8_t Z[16]) {
    uint8_t V[16];
    uint8_t result[16];
    memcpy(V, Y, 16);
    memset(result, 0, 16);

    for (int i = 0; i < 16; i++) {
        for (int bit = 7; bit >= 0; bit--) {
            /* If this bit of X is set, XOR V into accumulator */
            if ((X[i] >> bit) & 1) {
                for (int k = 0; k < 16; k++) result[k] ^= V[k];
            }
            /* Shift V right by 1 in GF(2^128) */
            uint8_t lsb = V[15] & 1;
            for (int k = 15; k > 0; k--)
                V[k] = (V[k] >> 1) | (V[k-1] << 7);
            V[0] >>= 1;
            /* If the bit that fell off was 1, reduce mod the GCM polynomial */
            if (lsb) V[0] ^= 0xE1;
        }
    }
    memcpy(Z, result, 16);
}

/* ================================================================
 * GHASH
 *
 * Processes: AAD (16-byte-padded) → CT (16-byte-padded) → length block
 * H = AES_ECB(key, 0^128) — the hash subkey
 *
 * Debug strategy if tag is wrong:
 *   1. Compute H manually: AES(key, zero_block). Print it. If H is
 *      wrong, your ECB is still broken (it shouldn't be after Day 2).
 *   2. Test GHASH on empty AAD + empty CT: output should be 0^16.
 *      Then the final tag = 0^16 XOR E(K,J_0) = E(K,J_0) directly.
 *   3. Test TC13 (all-zero key, all-zero IV, empty data):
 *      expected tag = 530f8afbc74536b9a963b4f1c4cb738b
 * ================================================================ */
void GHASH(const uint8_t H[16],
           const uint8_t *aad, size_t aad_len,
           const uint8_t *ct,  size_t ct_len,
           uint8_t tag[16]) {
    uint8_t X[16] = {0};
    uint8_t block[16];

    /* Process AAD — padded to 16-byte boundary */
    for (size_t i = 0; i < aad_len; ) {
        size_t chunk = (aad_len - i < 16) ? (aad_len - i) : 16;
        memset(block, 0, 16);
        memcpy(block, aad + i, chunk);
        for (int k = 0; k < 16; k++) X[k] ^= block[k];
        gf128_mul(X, H, X);
        i += chunk;
    }

    /* Process ciphertext — padded to 16-byte boundary */
    for (size_t i = 0; i < ct_len; ) {
        size_t chunk = (ct_len - i < 16) ? (ct_len - i) : 16;
        memset(block, 0, 16);
        memcpy(block, ct + i, chunk);
        for (int k = 0; k < 16; k++) X[k] ^= block[k];
        gf128_mul(X, H, X);
        i += chunk;
    }

    /* Length block: [len(AAD) in bits, 64-bit BE] || [len(CT) in bits, 64-bit BE] */
    uint64_t aad_bits = (uint64_t)aad_len * 8;
    uint64_t  ct_bits = (uint64_t) ct_len * 8;
    memset(block, 0, 16);
    for (int k = 0; k < 8; k++) block[k]   = (uint8_t)(aad_bits >> (56 - 8*k));
    for (int k = 0; k < 8; k++) block[8+k] = (uint8_t)( ct_bits >> (56 - 8*k));
    for (int k = 0; k < 16; k++) X[k] ^= block[k];
    gf128_mul(X, H, X);

    memcpy(tag, X, 16);
}

/* ================================================================
 * GHASH stub — swap in if GHASH is still wrong after 3 hours.
 * Uncomment this, comment out the real GHASH above.
 * Document it and move on — the HAL SW path is unaffected.
 *
 * void GHASH(const uint8_t H[16],
 *            const uint8_t *aad, size_t aad_len,
 *            const uint8_t *ct,  size_t ct_len,
 *            uint8_t tag[16]) {
 *     (void)H; (void)aad; (void)aad_len; (void)ct; (void)ct_len;
 *     memset(tag, 0, 16);
 *     // STUB: GHASH deferred. ECB and CTR validated.
 *     // RTL tag verification must use NIST vectors directly.
 * }
 * ================================================================ */

/* ================================================================
 * Full AES-256-GCM encrypt
 * ================================================================ */
void AES256_GCM_encrypt(const uint8_t *key,
                         const uint8_t *iv,
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *pt,  size_t pt_len,
                         uint8_t *ct, uint8_t tag[16]) {
    /* Step 1: H = AES_ECB(key, 0^128) — hash subkey */
    uint8_t H[16] = {0};
    AES256_ECB_encrypt(key, H, H);

    /* Step 2: Encrypt plaintext with CTR (data counter starts at 2) */
    AES256_CTR_encrypt(key, iv, pt, pt_len, ct);

    /* Step 3: Authenticate with GHASH */
    GHASH(H, aad, aad_len, ct, pt_len, tag);

    /* Step 4: XOR tag with E(K, J_0) where J_0 = IV || 0x00000001 */
    uint8_t ks_j0[16];
    aes_ctr_block(key, iv, 1, ks_j0);
    for (int i = 0; i < 16; i++) tag[i] ^= ks_j0[i];
}

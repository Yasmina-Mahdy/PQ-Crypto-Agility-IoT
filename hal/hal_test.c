/*
 * hal/hal_test.c
 * Tests the HAL SW path.
 *
 * Test 1 — NIST TC14 (known vector):
 *   ctx: key=0^32, iv_seed=0^12, seq_num=0 → IV = 0^12
 *   PT=0^16, no AAD
 *   Expected CT||TAG = cea7403d...18 || d0d1c8a7...19
 *   (same values verified against NIST SP 800-38D earlier)
 *
 * Test 2 — Roundtrip:
 *   Encrypt with arbitrary key/iv, then decrypt. Plaintext must match.
 *
 * Compile (from hal/ directory):
 *   gcc -Wall -Wextra -O0 -g -o hal_test hal.c aes_gcm_sw.c aes_gcm_hw.c hal_test.c -lsodium
 *
 * Run:
 *   ./hal_test
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "hal.h"

static void print_hex(const char *label, const uint8_t *data, size_t len) {
    printf("  %s: ", label);
    for (size_t i = 0; i < len; i++) printf("%02x", data[i]);
    printf("\n");
}

/* ================================================================
 * Test 1 — NIST TC14 known vector
 *
 * Setup: key=0^32, iv_seed=0^12, seq_num=0
 * IV construction: iv[4..11] XOR seq_num(=0) = iv_seed = 0^12
 * So effective IV = 0^12, which is exactly TC14's IV.
 * libsodium outputs CT||TAG as one buffer (ct_len = pt_len + 16).
 * ================================================================ */
static int test_known_vector(void) {
    session_ctx_t ctx = {0};   /* zero-init: key=0, iv_seed=0, seq_num=0 */
    ctx.backend = BACKEND_SW;

    static const uint8_t pt[16] = {0};

    /* Expected: CT from TC14 || TAG from TC14 */
    static const uint8_t expected[32] = {
        0xce,0xa7,0x40,0x3d, 0x4d,0x60,0x6b,0x6e,  /* CT */
        0x07,0x4e,0xc5,0xd3, 0xba,0xf3,0x9d,0x18,
        0xd0,0xd1,0xc8,0xa7, 0x99,0x99,0x6b,0xf0,  /* TAG */
        0x26,0x5b,0x98,0xb5, 0xd4,0x8a,0xb9,0x19
    };

    uint8_t ct_out[32];
    size_t ct_len = 0;

    int ret = hal_aes_gcm_encrypt(&ctx, pt, 16, NULL, 0, ct_out, &ct_len);

    if (ret != CRYPTO_OK) {
        printf("FAIL: known vector — encrypt returned %d\n", ret);
        return 0;
    }
    if (ct_len != 32) {
        printf("FAIL: known vector — ct_len = %zu, expected 32\n", ct_len);
        return 0;
    }
    if (memcmp(ct_out, expected, 32) == 0) {
        printf("PASS: known vector (NIST TC14 — CT + TAG match)\n");
        return 1;
    }
    printf("FAIL: known vector\n");
    print_hex("Got     ", ct_out,   32);
    print_hex("Expected", expected, 32);
    return 0;
}

/* ================================================================
 * Test 2 — Roundtrip
 *
 * Encrypt arbitrary plaintext, decrypt, verify recovery.
 * Uses non-zero key/iv to exercise the build_iv logic.
 *
 * seq_num_enc and seq_num_dec both start at 0 → same IV used
 * for encrypt and decrypt → decryption should succeed.
 * ================================================================ */
static int test_roundtrip(void) {
    session_ctx_t ctx = {0};
    ctx.backend = BACKEND_SW;

    /* Non-zero key — same for enc and dec (symmetric session) */
    for (int i = 0; i < 32; i++) ctx.aes_key_enc[i] = (uint8_t)(i + 1);
    for (int i = 0; i < 32; i++) ctx.aes_key_dec[i] = (uint8_t)(i + 1);

    /* Non-zero iv_seed */
    for (int i = 0; i < 12; i++) ctx.iv_seed_enc[i] = (uint8_t)(0xA0 + i);
    for (int i = 0; i < 12; i++) ctx.iv_seed_dec[i] = (uint8_t)(0xA0 + i);

    /* seq_num_enc = seq_num_dec = 0 (from zero-init) */

    /* 32-byte plaintext */
    uint8_t pt[32];
    for (int i = 0; i < 32; i++) pt[i] = (uint8_t)(i * 7 + 3);

    uint8_t ct[48];    /* 32 + 16 tag */
    uint8_t pt_out[32];
    size_t ct_len = 0, pt_len = 0;

    /* Encrypt (uses seq_num_enc=0, then increments to 1) */
    int ret = hal_aes_gcm_encrypt(&ctx, pt, 32, NULL, 0, ct, &ct_len);
    if (ret != CRYPTO_OK) {
        printf("FAIL: roundtrip encrypt returned %d\n", ret);
        return 0;
    }

    /* Decrypt (uses seq_num_dec=0, matches what encrypt used) */
    ret = hal_aes_gcm_decrypt(&ctx, ct, ct_len, NULL, 0, pt_out, &pt_len);
    if (ret != CRYPTO_OK) {
        printf("FAIL: roundtrip decrypt returned %d (tag mismatch or bad IV?)\n", ret);
        return 0;
    }

    if (pt_len == 32 && memcmp(pt, pt_out, 32) == 0) {
        printf("PASS: roundtrip (encrypt → decrypt → original plaintext)\n");
        return 1;
    }
    printf("FAIL: roundtrip plaintext mismatch\n");
    print_hex("Original", pt,     32);
    print_hex("Decrypted", pt_out, 32);
    return 0;
}

/* ================================================================
 * Main
 * ================================================================ */
int main(void) {
    int pass = 0, total = 0;

    printf("=== Day 5: HAL SW path ===\n\n");

    pass += test_known_vector(); total++;
    pass += test_roundtrip();    total++;

    printf("\n%d/%d passed\n", pass, total);
    return (pass == total) ? 0 : 1;
}

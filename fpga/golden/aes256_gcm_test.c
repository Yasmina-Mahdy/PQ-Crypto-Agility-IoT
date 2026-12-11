/*
 * fpga/golden/aes256_gcm_test.c
 * Test vectors: NIST SP 800-38D, AES-256 GCM test cases 13 and 14.
 *
 * Run these in order:
 *   1. test_ctr   — CTR keystream must be right before GCM can be right
 *   2. test_tc13  — empty PT/AAD: isolates H computation + tag path, no GHASH complexity
 *   3. test_tc14  — 16-byte PT: adds one GHASH block
 *
 * If test_ctr passes but test_tc13 fails:
 *   The tag path is wrong — check aes_ctr_block(key, iv, counter=1) gives 530f8afb...
 *
 * If test_tc13 passes but test_tc14 fails:
 *   GHASH is wrong on the CT block. Check gf128_mul bit-reflection (0xE1 reduction).
 *
 * Compile: make gcm_test
 * Run:     ./gcm_test
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "aes256_ecb.h"
#include "aes256_gcm.h"

/* ------------------------------------------------------------------ */
/* Utility                                                             */
/* ------------------------------------------------------------------ */

static void print_hex(const char *label, const uint8_t *data, size_t len) {
    printf("  %s: ", label);
    for (size_t i = 0; i < len; i++) printf("%02x", data[i]);
    printf("\n");
}

/* ================================================================
 * Test 1: CTR mode sanity check
 *
 * With key=0^32 and IV=0^12, encrypting 16 zero bytes:
 *   CT = AES_ECB(key, IV || 0x00000002) XOR 0^16
 *      = AES_ECB(key, IV || 0x00000002)
 *
 * Expected CT = cea7403d4d606b6e074ec5d3baf39d18
 * (derived from NIST TC14 where PT=0^16 → CT reveals the keystream directly)
 *
 * If this fails: counter assignment is wrong, or ECB regressed.
 * ================================================================ */
static int test_ctr(void) {
    static const uint8_t key[32] = {0};  /* all zeros */
    static const uint8_t iv[12]  = {0};  /* all zeros */
    static const uint8_t pt[16]  = {0};  /* all zeros — CT = keystream */

    /* AES(0^32, 0^12 || 0x00000002) — standard GCM first data block */
    static const uint8_t expected_ct[16] = {
        0xce,0xa7,0x40,0x3d, 0x4d,0x60,0x6b,0x6e,
        0x07,0x4e,0xc5,0xd3, 0xba,0xf3,0x9d,0x18
    };

    uint8_t ct[16];
    AES256_CTR_encrypt(key, iv, pt, 16, ct);

    if (memcmp(ct, expected_ct, 16) == 0) {
        printf("PASS: CTR mode (first keystream block = AES(key, IV||counter=2))\n");
        return 1;
    }
    printf("FAIL: CTR mode\n");
    print_hex("Got     ", ct, 16);
    print_hex("Expected", expected_ct, 16);
    printf("  → Check: counter starts at 2 for data (not 1)\n");
    return 0;
}

/* ================================================================
 * Test 2: NIST SP 800-38D AES-256 GCM Test Case 13
 *
 * Key: 0^32  IV: 0^12  PT: empty  AAD: empty
 * CT:  empty
 * Tag: 530f8afbc74536b9a963b4f1c4cb738b
 *
 * This is the simplest possible GCM case.
 * Since PT and AAD are empty, GHASH only processes the length block (0^16).
 * gf128_mul(0, H) = 0, so GHASH output = 0^16.
 * Tag = 0 XOR E(K, J_0) = AES(0^32, 0^12 || 0x00000001)
 *     = 530f8afbc74536b9a963b4f1c4cb738b
 *
 * If this fails but CTR passes:
 *   → The J_0 counter is wrong (should be 1, not 0 or 2)
 *   → Or GHASH is returning non-zero for empty input
 * ================================================================ */
static int test_tc13(void) {
    static const uint8_t key[32] = {0};
    static const uint8_t iv[12]  = {0};

    static const uint8_t expected_tag[16] = {
        0x53,0x0f,0x8a,0xfb, 0xc7,0x45,0x36,0xb9,
        0xa9,0x63,0xb4,0xf1, 0xc4,0xcb,0x73,0x8b
    };

    uint8_t ct[1];   /* empty, but need a valid pointer */
    uint8_t tag[16];

    AES256_GCM_encrypt(key, iv, NULL, 0, NULL, 0, ct, tag);

    if (memcmp(tag, expected_tag, 16) == 0) {
        printf("PASS: NIST TC13 (empty PT, empty AAD — tag only)\n");
        return 1;
    }
    printf("FAIL: NIST TC13\n");
    print_hex("Got     ", tag, 16);
    print_hex("Expected", expected_tag, 16);
    printf("  → If CTR passed: check J_0 counter=1, or GHASH returning non-zero for empty input\n");
    return 0;
}

/* ================================================================
 * Test 3: NIST SP 800-38D AES-256 GCM Test Case 14
 *
 * Key: 0^32  IV: 0^12  PT: 0^16 (16 zero bytes)  AAD: empty
 * CT:  cea7403d4d606b6e074ec5d3baf39d18
 * Tag: d0d1c8a799996bf0265b98b5d48ab919
 *
 * Adds one block of GHASH computation over the ciphertext.
 * If TC13 passed but this fails: GHASH is wrong on CT blocks.
 * Check gf128_mul — most likely the bit-reflection (0xE1 vs 0x87).
 * ================================================================ */
static int test_tc14(void) {
    static const uint8_t key[32] = {0};
    static const uint8_t iv[12]  = {0};
    static const uint8_t pt[16]  = {0};  /* 16 zero bytes */

    static const uint8_t expected_ct[16] = {
        0xce,0xa7,0x40,0x3d, 0x4d,0x60,0x6b,0x6e,
        0x07,0x4e,0xc5,0xd3, 0xba,0xf3,0x9d,0x18
    };
    static const uint8_t expected_tag[16] = {
        0xd0,0xd1,0xc8,0xa7, 0x99,0x99,0x6b,0xf0,
        0x26,0x5b,0x98,0xb5, 0xd4,0x8a,0xb9,0x19
    };

    uint8_t ct[16];
    uint8_t tag[16];

    AES256_GCM_encrypt(key, iv, NULL, 0, pt, 16, ct, tag);

    int ct_ok  = (memcmp(ct,  expected_ct,  16) == 0);
    int tag_ok = (memcmp(tag, expected_tag, 16) == 0);

    if (ct_ok && tag_ok) {
        printf("PASS: NIST TC14 (16-byte zero PT, empty AAD)\n");
        return 1;
    }

    printf("FAIL: NIST TC14\n");
    if (!ct_ok) {
        print_hex("CT  got     ", ct,  16);
        print_hex("CT  expected", expected_ct, 16);
        printf("  → CTR mode wrong (but CTR test above should have caught this)\n");
    }
    if (!tag_ok) {
        print_hex("Tag got     ", tag,  16);
        print_hex("Tag expected", expected_tag, 16);
        printf("  → GHASH wrong on CT block. Check gf128_mul bit order (0xE1 reduction)\n");
        printf("  → If stuck after 3 hours: stub GHASH, see comment in aes256_gcm.c\n");
    }
    return 0;
}

/* ================================================================
 * Main
 * ================================================================ */
int main(void) {
    int pass = 0, total = 0;

    printf("=== Day 3: GCM tests (NIST SP 800-38D) ===\n");
    printf("Run in order — each test narrows where a bug lives.\n\n");

    pass += test_ctr();   total++;
    pass += test_tc13();  total++;
    pass += test_tc14();  total++;

    printf("\n%d/%d passed\n", pass, total);
    return (pass == total) ? 0 : 1;
}

/*
 * fpga/golden/aes256_ecb_test.c
 *
 * Day 1 goal: first 4 tests pass (KeyExpansion, SubBytes, ShiftRows, MixColumns).
 * Day 2 goal: all 5 pass including AES256_ECB_encrypt.
 *
 * Test vectors:
 *   - Day 1 individual transforms: FIPS 197 Appendix B
 *     (AES-128 example — SubBytes/ShiftRows/MixColumns are identical for AES-256)
 *   - KeyExpansion + full cipher: FIPS 197 Appendix C.3 (AES-256)
 *
 * Compile:  make
 * Run:      ./aes_test
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "aes256_ecb.h"

/* ---- helpers ---- */

static void print_state(const char *label, uint8_t s[4][4]) {
    printf("  %s:\n", label);
    for (int r = 0; r < 4; r++) {
        printf("    ");
        for (int c = 0; c < 4; c++) printf("%02x  ", s[r][c]);
        printf("\n");
    }
}

/* ================================================================
 * Day 1 Tests — individual transforms
 * Source: FIPS 197 Appendix B (Round 1 intermediate values)
 * ================================================================ */

/*
 * KeyExpansion test.
 * Key: FIPS 197 Appendix C.3, AES-256 (00 01 02 ... 1f)
 *
 * w[0..7]: first 8 words = key bytes verbatim (no derivation).
 * w[8]:    first derived word = 0xa573c29f (well-known for this key).
 *
 * Quick sanity: if w[0] != 0x00010203, KeyExpansion is broken before
 * you've even touched derivation logic.
 */
static int test_keyexpansion(void) {
    static const uint8_t key[32] = {
        0x00,0x01,0x02,0x03, 0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b, 0x0c,0x0d,0x0e,0x0f,
        0x10,0x11,0x12,0x13, 0x14,0x15,0x16,0x17,
        0x18,0x19,0x1a,0x1b, 0x1c,0x1d,0x1e,0x1f
    };

    uint32_t w[60];
    KeyExpansion(key, w);

    int pass = 1;

    /* w[0..7] must equal key bytes — no derivation */
    for (int i = 0; i < 8; i++) {
        uint32_t expected = ((uint32_t)key[4*i]   << 24)
                          | ((uint32_t)key[4*i+1] << 16)
                          | ((uint32_t)key[4*i+2] <<  8)
                          | ((uint32_t)key[4*i+3]);
        if (w[i] != expected) {
            printf("  FAIL: w[%d] = %08x  expected %08x\n", i, w[i], expected);
            pass = 0;
        }
    }

    /* w[8]: first derived word for this key — catches RCON/RotWord/SubWord bugs */
    if (w[8] != 0xa573c29f) {
        printf("  FAIL: w[8] = %08x  expected a573c29f\n", w[8]);
        pass = 0;
    }

    printf("%s KeyExpansion\n", pass ? "PASS:" : "FAIL:");
    return pass;
}

/*
 * SubBytes test.
 * Input:    FIPS 197 App B, state after initial AddRoundKey.
 * Expected: FIPS 197 App B "after SubBytes" (Round 1).
 */
static int test_subbytes(void) {
    uint8_t state[4][4] = {
        {0x19, 0xa0, 0x9a, 0xe9},
        {0x3d, 0xf4, 0xc6, 0xf8},
        {0xe3, 0xe2, 0x8d, 0x48},
        {0xbe, 0x2b, 0x2a, 0x08}
    };
    uint8_t expected[4][4] = {
        {0xd4, 0xe0, 0xb8, 0x1e},
        {0x27, 0xbf, 0xb4, 0x41},
        {0x11, 0x98, 0x5d, 0x52},
        {0xae, 0xf1, 0xe5, 0x30}
    };

    SubBytes(state);

    if (memcmp(state, expected, 16) == 0) {
        printf("PASS: SubBytes\n");
        return 1;
    }
    printf("FAIL: SubBytes\n");
    print_state("Got     ", state);
    print_state("Expected", expected);
    return 0;
}

/*
 * ShiftRows test.
 * Input:    FIPS 197 App B, state after SubBytes (Round 1).
 * Expected: FIPS 197 App B "after ShiftRows" (Round 1).
 *
 * Row 0: unchanged     d4 e0 b8 1e
 * Row 1: shift left 1  27 bf b4 41  →  bf b4 41 27
 * Row 2: shift left 2  11 98 5d 52  →  5d 52 11 98
 * Row 3: shift left 3  ae f1 e5 30  →  30 ae f1 e5
 */
static int test_shiftrows(void) {
    uint8_t state[4][4] = {
        {0xd4, 0xe0, 0xb8, 0x1e},
        {0x27, 0xbf, 0xb4, 0x41},
        {0x11, 0x98, 0x5d, 0x52},
        {0xae, 0xf1, 0xe5, 0x30}
    };
    uint8_t expected[4][4] = {
        {0xd4, 0xe0, 0xb8, 0x1e},
        {0xbf, 0xb4, 0x41, 0x27},
        {0x5d, 0x52, 0x11, 0x98},
        {0x30, 0xae, 0xf1, 0xe5}
    };

    ShiftRows(state);

    if (memcmp(state, expected, 16) == 0) {
        printf("PASS: ShiftRows\n");
        return 1;
    }
    printf("FAIL: ShiftRows\n");
    print_state("Got     ", state);
    print_state("Expected", expected);
    return 0;
}

/*
 * MixColumns test.
 * Input:    FIPS 197 App B, state after ShiftRows (Round 1).
 * Expected: FIPS 197 App B "after MixColumns" (Round 1).
 *
 * If this fails: check xtime() first. xtime(0xd4) must be 0xb3.
 *   0xd4 = 1101 0100 → MSB set → shift left = 0xa8 → XOR 0x1b = 0xb3
 */
static int test_mixcolumns(void) {
    uint8_t state[4][4] = {
        {0xd4, 0xe0, 0xb8, 0x1e},
        {0xbf, 0xb4, 0x41, 0x27},
        {0x5d, 0x52, 0x11, 0x98},
        {0x30, 0xae, 0xf1, 0xe5}
    };
    uint8_t expected[4][4] = {
        {0x04, 0xe0, 0x48, 0x28},
        {0x66, 0xcb, 0xf8, 0x06},
        {0x81, 0x19, 0xd3, 0x26},
        {0xe5, 0x9a, 0x7a, 0x4c}
    };

    MixColumns(state);

    if (memcmp(state, expected, 16) == 0) {
        printf("PASS: MixColumns\n");
        return 1;
    }
    printf("FAIL: MixColumns\n");
    print_state("Got     ", state);
    print_state("Expected", expected);
    return 0;
}

/* ================================================================
 * Day 2 Test — full cipher
 * Source: FIPS 197 Appendix C.3 (AES-256)
 * ================================================================ */

/*
 * Full AES-256 ECB encrypt.
 * If the individual transforms all pass but this fails:
 *   1. State loading is column-major: state[r][c] = pt[r + 4*c]  ← most common bug
 *   2. MixColumns is applied in the final round (it must NOT be)
 *   3. Round key index off by one
 */
static int test_ecb_encrypt(void) {
    static const uint8_t key[32] = {
        0x00,0x01,0x02,0x03, 0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b, 0x0c,0x0d,0x0e,0x0f,
        0x10,0x11,0x12,0x13, 0x14,0x15,0x16,0x17,
        0x18,0x19,0x1a,0x1b, 0x1c,0x1d,0x1e,0x1f
    };
    static const uint8_t pt[16] = {
        0x00,0x11,0x22,0x33, 0x44,0x55,0x66,0x77,
        0x88,0x99,0xaa,0xbb, 0xcc,0xdd,0xee,0xff
    };
    static const uint8_t expected_ct[16] = {
        0x8e,0xa2,0xb7,0xca, 0x51,0x67,0x45,0xbf,
        0xea,0xfc,0x49,0x90, 0x4b,0x49,0x60,0x89
    };

    uint8_t ct[16];
    AES256_ECB_encrypt(key, pt, ct);

    if (memcmp(ct, expected_ct, 16) == 0) {
        printf("PASS: AES256_ECB_encrypt  (FIPS 197 C.3)\n");
        return 1;
    }

    printf("FAIL: AES256_ECB_encrypt\n");
    printf("  Got:      "); for (int i=0;i<16;i++) printf("%02x",ct[i]);         printf("\n");
    printf("  Expected: "); for (int i=0;i<16;i++) printf("%02x",expected_ct[i]); printf("\n");
    return 0;
}

/* ================================================================
 * Main
 * ================================================================ */

int main(void) {
    int pass = 0, total = 0;

    printf("=== Day 1: individual transforms ===\n");
    pass += test_keyexpansion(); total++;
    pass += test_subbytes();     total++;
    pass += test_shiftrows();    total++;
    pass += test_mixcolumns();   total++;

    printf("\n=== Day 2: full cipher ===\n");
    pass += test_ecb_encrypt();  total++;

    printf("\n%d/%d passed\n", pass, total);
    return (pass == total) ? 0 : 1;
}

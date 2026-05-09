/**
 * test_utils.c — Tests for utils.c
 *
 * Tests:
 *   1. generate_nonce returns CRYPTO_OK
 *   2. generate_nonce output is non-zero
 *   3. generate_nonce produces different output on consecutive calls
 *   4. generate_nonce NULL guard
 *
 * Note: we don't test cryptographic randomness quality here — that
 * requires statistical analysis (NIST SP 800-22) and is outside the
 * scope of unit tests. We trust libsodium's CSPRNG and only verify
 * our wrapper doesn't break it.
 */

#include <stdio.h>
#include <string.h>
#include <sodium.h>
#include "crypto_api.h"

static int tests_run    = 0;
static int tests_passed = 0;

#define CHECK(label, expr)                                      \
    do {                                                        \
        tests_run++;                                            \
        if (expr) {                                             \
            printf("  PASS  %s\n", label);                      \
            tests_passed++;                                     \
        } else {                                                \
            printf("  FAIL  %s  (line %d)\n", label, __LINE__); \
        }                                                       \
    } while (0)

static int all_zero(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++)
        if (buf[i] != 0) return 0;
    return 1;
}

/* Test 1: returns CRYPTO_OK */
static void test_returns_ok(void) {
    printf("\n[Test 1] generate_nonce returns CRYPTO_OK\n");

    uint8_t nonce[NONCE_SIZE];
    int rc = generate_nonce(nonce);

    CHECK("generate_nonce OK", rc == CRYPTO_OK);
}

/* Test 2: output is non-zero */
static void test_output_nonzero(void) {
    printf("\n[Test 2] generate_nonce output non-zero\n");

    uint8_t nonce[NONCE_SIZE];
    memset(nonce, 0, sizeof(nonce));  /* preset to zero so we know it changed */

    generate_nonce(nonce);

    CHECK("nonce is non-zero", !all_zero(nonce, NONCE_SIZE));
}

/* Test 3: consecutive calls produce different output
 *
 * Two NONCE_SIZE-byte random values colliding by chance has probability
 * 2^-256 — astronomically lower than cosmic ray bit-flips. If this test
 * fails, something is genuinely broken (constant return, broken RNG,
 * sodium_init not called).
 */
static void test_consecutive_calls_differ(void) {
    printf("\n[Test 3] consecutive nonces differ\n");

    uint8_t nonce_a[NONCE_SIZE];
    uint8_t nonce_b[NONCE_SIZE];

    generate_nonce(nonce_a);
    generate_nonce(nonce_b);

    CHECK("nonce_a != nonce_b", memcmp(nonce_a, nonce_b, NONCE_SIZE) != 0);
}

/* Test 4: NULL guard */
static void test_null_guard(void) {
    printf("\n[Test 4] generate_nonce NULL guard\n");

    CHECK("NULL nonce_out → CRYPTO_ERR_INVALID",
          generate_nonce(NULL) == CRYPTO_ERR_INVALID);
}

int main(void) {
    if (sodium_init() < 0) {
        fprintf(stderr, "libsodium init failed\n");
        return 1;
    }

    printf("=== Utils Tests ===\n");
    test_returns_ok();
    test_output_nonzero();
    test_consecutive_calls_differ();
    test_null_guard();

    printf("\nResults: %d / %d passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
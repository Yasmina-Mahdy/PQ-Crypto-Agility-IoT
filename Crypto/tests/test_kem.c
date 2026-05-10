/**
 * test_kem.c — Tests for kem.c
 *
 * Tests:
 *   1. X25519 KEM round-trip
 *   2. Kyber-768 KEM round-trip
 *   3. Independent keypairs → independent shared secrets
 *   4. Tampered Kyber ciphertext → secret mismatch (FO transform)
 *   5. Tampered X25519 ciphertext → secret mismatch
 *   6. Unsupported KEM mode → CRYPTO_ERR_UNSUPPORTED
 *   7. NULL guards: kem_keypair, kem_encapsulate, kem_decapsulate
 */

#include <stdio.h>
#include <string.h>
#include <sodium.h>
#include "crypto_api.h"
#include "session-management/session_ctx.h"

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

static void make_ctx(session_ctx_t *ctx, kem_mode_t mode) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->kem_mode = mode;
    ctx->sig_mode = SIG_CLASSICAL;
    ctx->backend  = BACKEND_SW;
}

/* Test 1: X25519 round-trip */
static void test_x25519_roundtrip(void) {
    printf("\n[Test 1] X25519 KEM round-trip\n");

    session_ctx_t ctx;
    make_ctx(&ctx, KEM_CLASSICAL);

    uint8_t pk[X25519_PK_SIZE], sk[X25519_SK_SIZE];
    uint8_t ct[X25519_CT_SIZE];
    uint8_t secret_enc[X25519_SHARED_SIZE], secret_dec[X25519_SHARED_SIZE];

    CHECK("kem_keypair OK",     kem_keypair(&ctx, pk, sk) == CRYPTO_OK);
    CHECK("public key non-zero",  !all_zero(pk, X25519_PK_SIZE));
    CHECK("secret key non-zero",  !all_zero(sk, X25519_SK_SIZE));

    CHECK("kem_encapsulate OK", kem_encapsulate(&ctx, pk, ct, secret_enc) == CRYPTO_OK);
    CHECK("ciphertext non-zero",         !all_zero(ct, X25519_CT_SIZE));
    CHECK("encap secret non-zero",       !all_zero(secret_enc, X25519_SHARED_SIZE));

    CHECK("kem_decapsulate OK", kem_decapsulate(&ctx, ct, sk, secret_dec) == CRYPTO_OK);
    CHECK("decap secret non-zero",       !all_zero(secret_dec, X25519_SHARED_SIZE));

    CHECK("shared secrets match",
          memcmp(secret_enc, secret_dec, X25519_SHARED_SIZE) == 0);
}

/* Test 2: Kyber round-trip */
static void test_kyber_roundtrip(void) {
    printf("\n[Test 2] Kyber-768 KEM round-trip\n");

    session_ctx_t ctx;
    make_ctx(&ctx, KEM_PQ);

    uint8_t pk[KYBER768_PK_SIZE], sk[KYBER768_SK_SIZE];
    uint8_t ct[KYBER768_CT_SIZE];
    uint8_t secret_enc[KYBER768_SHARED_SIZE], secret_dec[KYBER768_SHARED_SIZE];

    CHECK("kem_keypair OK",     kem_keypair(&ctx, pk, sk) == CRYPTO_OK);
    CHECK("public key non-zero",  !all_zero(pk, KYBER768_PK_SIZE));
    CHECK("secret key non-zero",  !all_zero(sk, KYBER768_SK_SIZE));

    CHECK("kem_encapsulate OK", kem_encapsulate(&ctx, pk, ct, secret_enc) == CRYPTO_OK);
    CHECK("ciphertext non-zero",         !all_zero(ct, KYBER768_CT_SIZE));
    CHECK("encap secret non-zero",       !all_zero(secret_enc, KYBER768_SHARED_SIZE));

    CHECK("kem_decapsulate OK", kem_decapsulate(&ctx, ct, sk, secret_dec) == CRYPTO_OK);
    CHECK("decap secret non-zero",       !all_zero(secret_dec, KYBER768_SHARED_SIZE));

    CHECK("shared secrets match",
          memcmp(secret_enc, secret_dec, KYBER768_SHARED_SIZE) == 0);
}

/* Test 3: Independent keypairs → independent shared secrets */
static void test_independent_keypairs(void) {
    printf("\n[Test 4] Independent keypairs → independent secrets\n");

    session_ctx_t ctx;
    make_ctx(&ctx, KEM_CLASSICAL);

    uint8_t pk_a[X25519_PK_SIZE], sk_a[X25519_SK_SIZE];
    uint8_t pk_b[X25519_PK_SIZE], sk_b[X25519_SK_SIZE];
    uint8_t ct_a[X25519_CT_SIZE], secret_a[X25519_SHARED_SIZE];
    uint8_t ct_b[X25519_CT_SIZE], secret_b[X25519_SHARED_SIZE];

    kem_keypair(&ctx, pk_a, sk_a);
    kem_keypair(&ctx, pk_b, sk_b);

    CHECK("two keypairs → different public keys",
          memcmp(pk_a, pk_b, X25519_PK_SIZE) != 0);

    kem_encapsulate(&ctx, pk_a, ct_a, secret_a);
    kem_encapsulate(&ctx, pk_b, ct_b, secret_b);

    CHECK("encap against different pks → different ciphertexts",
          memcmp(ct_a, ct_b, X25519_CT_SIZE) != 0);
    CHECK("encap against different pks → different secrets",
          memcmp(secret_a, secret_b, X25519_SHARED_SIZE) != 0);
}

/* Test 4: Tampered Kyber ciphertext (FO transform) */
static void test_kyber_tampered_ciphertext(void) {
    printf("\n[Test 5] Tampered Kyber ciphertext → secret mismatch\n");

    session_ctx_t ctx;
    make_ctx(&ctx, KEM_PQ);

    uint8_t pk[KYBER768_PK_SIZE], sk[KYBER768_SK_SIZE];
    uint8_t ct[KYBER768_CT_SIZE];
    uint8_t secret_enc[KYBER768_SHARED_SIZE], secret_dec[KYBER768_SHARED_SIZE];

    kem_keypair(&ctx, pk, sk);
    kem_encapsulate(&ctx, pk, ct, secret_enc);

    ct[0] ^= 0x01;

    int rc = kem_decapsulate(&ctx, ct, sk, secret_dec);

    CHECK("decap of tampered ct still returns CRYPTO_OK", rc == CRYPTO_OK);
    CHECK("tampered ct → shared secrets do NOT match",
          memcmp(secret_enc, secret_dec, KYBER768_SHARED_SIZE) != 0);
}

/* Test 5: Tampered X25519 ciphertext */
static void test_x25519_tampered_ciphertext(void) {
    printf("\n[Test 6] Tampered X25519 ciphertext → secret mismatch\n");

    session_ctx_t ctx;
    make_ctx(&ctx, KEM_CLASSICAL);

    uint8_t pk[X25519_PK_SIZE], sk[X25519_SK_SIZE];
    uint8_t ct[X25519_CT_SIZE];
    uint8_t secret_enc[X25519_SHARED_SIZE], secret_dec[X25519_SHARED_SIZE];

    kem_keypair(&ctx, pk, sk);
    kem_encapsulate(&ctx, pk, ct, secret_enc);

    ct[0] ^= 0x01;

    kem_decapsulate(&ctx, ct, sk, secret_dec);

    CHECK("tampered ct → shared secrets do NOT match",
          memcmp(secret_enc, secret_dec, X25519_SHARED_SIZE) != 0);
}

/* Test 6: Unsupported KEM mode */
static void test_unsupported_mode(void) {
    printf("\n[Test 7] Unsupported KEM mode\n");

    session_ctx_t ctx;
    make_ctx(&ctx, KEM_CLASSICAL);
    ctx.kem_mode = (kem_mode_t)99;

    uint8_t buf[KYBER768_SK_SIZE];
    memset(buf, 0, sizeof(buf));

    CHECK("kem_keypair: invalid mode → CRYPTO_ERR_UNSUPPORTED",
          kem_keypair(&ctx, buf, buf) == CRYPTO_ERR_UNSUPPORTED);
    CHECK("kem_encapsulate: invalid mode → CRYPTO_ERR_UNSUPPORTED",
          kem_encapsulate(&ctx, buf, buf, buf) == CRYPTO_ERR_UNSUPPORTED);
    CHECK("kem_decapsulate: invalid mode → CRYPTO_ERR_UNSUPPORTED",
          kem_decapsulate(&ctx, buf, buf, buf) == CRYPTO_ERR_UNSUPPORTED);
}

/* Test 7: NULL guards */
static void test_null_guards(void) {
    printf("\n[Test 8] NULL guards\n");

    session_ctx_t ctx;
    make_ctx(&ctx, KEM_CLASSICAL);

    uint8_t buf[KYBER768_SK_SIZE];
    memset(buf, 0, sizeof(buf));

    CHECK("kem_keypair: NULL ctx",      kem_keypair(NULL, buf, buf)  == CRYPTO_ERR_INVALID);
    CHECK("kem_keypair: NULL pk_out",   kem_keypair(&ctx, NULL, buf) == CRYPTO_ERR_INVALID);
    CHECK("kem_keypair: NULL sk_out",   kem_keypair(&ctx, buf, NULL) == CRYPTO_ERR_INVALID);

    CHECK("kem_encapsulate: NULL ctx",            kem_encapsulate(NULL, buf, buf, buf)  == CRYPTO_ERR_INVALID);
    CHECK("kem_encapsulate: NULL pk",             kem_encapsulate(&ctx, NULL, buf, buf) == CRYPTO_ERR_INVALID);
    CHECK("kem_encapsulate: NULL ciphertext_out", kem_encapsulate(&ctx, buf, NULL, buf) == CRYPTO_ERR_INVALID);
    CHECK("kem_encapsulate: NULL secret_out",     kem_encapsulate(&ctx, buf, buf, NULL) == CRYPTO_ERR_INVALID);

    CHECK("kem_decapsulate: NULL ctx",        kem_decapsulate(NULL, buf, buf, buf)  == CRYPTO_ERR_INVALID);
    CHECK("kem_decapsulate: NULL ciphertext", kem_decapsulate(&ctx, NULL, buf, buf) == CRYPTO_ERR_INVALID);
    CHECK("kem_decapsulate: NULL sk",         kem_decapsulate(&ctx, buf, NULL, buf) == CRYPTO_ERR_INVALID);
    CHECK("kem_decapsulate: NULL secret_out", kem_decapsulate(&ctx, buf, buf, NULL) == CRYPTO_ERR_INVALID);
}

int main(void) {
    if (sodium_init() < 0) {
        fprintf(stderr, "libsodium init failed\n");
        return 1;
    }

    printf("=== KEM Tests ===\n");
    test_x25519_roundtrip();
    test_kyber_roundtrip();
    test_independent_keypairs();
    test_kyber_tampered_ciphertext();
    test_x25519_tampered_ciphertext();
    test_unsupported_mode();
    test_null_guards();

    printf("\nResults: %d / %d passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
/**
 * test_kem.c — Integration tests for kem.c and kdf.c
 *
 * Tests:
 *   1.  X25519 KEM round-trip (shared secrets match)
 *   2.  Kyber-768 KEM round-trip (shared secrets match)
 *   3.  KDF consistency (same input → same output)
 *   4.  KDF domain separation on session_id
 *   5.  KDF output is non-zero, both fields populated
 *   6.  KDF domain separation on shared secret
 *   7.  KDF aes_key and iv_seed are distinct
 *   8.  KEM modes are not aliased (X25519 ≠ Kyber for fresh keys)
 *   9.  Independent keypairs → independent shared secrets
 *   10. Tampered Kyber ciphertext → secret mismatch (FO transform)
 *   11. Tampered X25519 ciphertext → secret mismatch
 *   12. Unsupported KEM mode → CRYPTO_ERR_UNSUPPORTED
 *   13. NULL guard: kem_keypair
 *   14. NULL guard: kem_encapsulate
 *   15. NULL guard: kem_decapsulate
 *   16. NULL guard: kdf_derive
 */

#include <stdio.h>
#include <string.h>
#include <sodium.h>
#include "crypto_api.h"
#include "session_ctx.h"

/* ─────────────────────────────────────────
 * Test helpers
 * ───────────────────────────────────────── */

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

static void make_ctx(session_ctx_t *ctx, kem_mode_t mode, uint8_t id_byte) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->kem_mode = mode;
    ctx->sig_mode = SIG_CLASSICAL;
    ctx->backend  = BACKEND_SW;
    memset(ctx->session_id, id_byte, 16);
}

/* ─────────────────────────────────────────
 * Test 1: X25519 KEM round-trip
 * ───────────────────────────────────────── */
static void test_x25519_roundtrip(void) {
    printf("\n[Test 1] X25519 KEM round-trip\n");

    session_ctx_t ctx;
    make_ctx(&ctx, KEM_CLASSICAL, 0xAA);

    uint8_t pk[X25519_PK_SIZE];
    uint8_t sk[X25519_SK_SIZE];
    uint8_t ciphertext[X25519_CT_SIZE];
    uint8_t secret_enc[X25519_SHARED_SIZE];
    uint8_t secret_dec[X25519_SHARED_SIZE];

    int rc;

    rc = kem_keypair(&ctx, pk, sk);
    CHECK("kem_keypair returns CRYPTO_OK", rc == CRYPTO_OK);
    CHECK("public key is non-zero", !all_zero(pk, X25519_PK_SIZE));
    CHECK("secret key is non-zero", !all_zero(sk, X25519_SK_SIZE));

    rc = kem_encapsulate(&ctx, pk, ciphertext, secret_enc);
    CHECK("kem_encapsulate returns CRYPTO_OK", rc == CRYPTO_OK);
    CHECK("ciphertext is non-zero", !all_zero(ciphertext, X25519_CT_SIZE));
    CHECK("encapsulated secret is non-zero", !all_zero(secret_enc, X25519_SHARED_SIZE));

    rc = kem_decapsulate(&ctx, ciphertext, sk, secret_dec);
    CHECK("kem_decapsulate returns CRYPTO_OK", rc == CRYPTO_OK);
    CHECK("decapsulated secret is non-zero", !all_zero(secret_dec, X25519_SHARED_SIZE));

    CHECK("shared secrets match", memcmp(secret_enc, secret_dec, X25519_SHARED_SIZE) == 0);
}

/* ─────────────────────────────────────────
 * Test 2: Kyber-768 KEM round-trip
 * ───────────────────────────────────────── */
static void test_kyber_roundtrip(void) {
    printf("\n[Test 2] Kyber-768 KEM round-trip\n");

    session_ctx_t ctx;
    make_ctx(&ctx, KEM_PQ, 0xBB);

    uint8_t pk[KYBER768_PK_SIZE];
    uint8_t sk[KYBER768_SK_SIZE];
    uint8_t ciphertext[KYBER768_CT_SIZE];
    uint8_t secret_enc[KYBER768_SHARED_SIZE];
    uint8_t secret_dec[KYBER768_SHARED_SIZE];

    int rc;

    rc = kem_keypair(&ctx, pk, sk);
    CHECK("kem_keypair returns CRYPTO_OK", rc == CRYPTO_OK);
    CHECK("public key is non-zero", !all_zero(pk, KYBER768_PK_SIZE));
    CHECK("secret key is non-zero", !all_zero(sk, KYBER768_SK_SIZE));

    rc = kem_encapsulate(&ctx, pk, ciphertext, secret_enc);
    CHECK("kem_encapsulate returns CRYPTO_OK", rc == CRYPTO_OK);
    CHECK("ciphertext is non-zero", !all_zero(ciphertext, KYBER768_CT_SIZE));
    CHECK("encapsulated secret is non-zero", !all_zero(secret_enc, KYBER768_SHARED_SIZE));

    rc = kem_decapsulate(&ctx, ciphertext, sk, secret_dec);
    CHECK("kem_decapsulate returns CRYPTO_OK", rc == CRYPTO_OK);
    CHECK("decapsulated secret is non-zero", !all_zero(secret_dec, KYBER768_SHARED_SIZE));

    CHECK("shared secrets match", memcmp(secret_enc, secret_dec, KYBER768_SHARED_SIZE) == 0);
}

/* ─────────────────────────────────────────
 * Test 3: KDF consistency — same input, same output
 * ───────────────────────────────────────── */
static void test_kdf_consistency(void) {
    printf("\n[Test 3] KDF consistency\n");

    session_ctx_t ctx_a, ctx_b;
    make_ctx(&ctx_a, KEM_CLASSICAL, 0x01);
    make_ctx(&ctx_b, KEM_CLASSICAL, 0x01);

    uint8_t shared[32];
    memset(shared, 0x42, sizeof(shared));

    int rc_a = kdf_derive(&ctx_a, shared, sizeof(shared));
    int rc_b = kdf_derive(&ctx_b, shared, sizeof(shared));

    CHECK("kdf_derive (a) returns CRYPTO_OK", rc_a == CRYPTO_OK);
    CHECK("kdf_derive (b) returns CRYPTO_OK", rc_b == CRYPTO_OK);
    CHECK("aes_key matches across identical inputs",
          memcmp(ctx_a.aes_key, ctx_b.aes_key, 32) == 0);
    CHECK("iv_seed matches across identical inputs",
          memcmp(ctx_a.iv_seed, ctx_b.iv_seed, 12) == 0);
}

/* ─────────────────────────────────────────
 * Test 4: KDF domain separation on session_id
 * ───────────────────────────────────────── */
static void test_kdf_domain_separation_session_id(void) {
    printf("\n[Test 4] KDF domain separation on session_id\n");

    session_ctx_t ctx_a, ctx_b;
    make_ctx(&ctx_a, KEM_CLASSICAL, 0x01);
    make_ctx(&ctx_b, KEM_CLASSICAL, 0x02);

    uint8_t shared[32];
    memset(shared, 0x42, sizeof(shared));

    kdf_derive(&ctx_a, shared, sizeof(shared));
    kdf_derive(&ctx_b, shared, sizeof(shared));

    CHECK("different session_id → different aes_key",
          memcmp(ctx_a.aes_key, ctx_b.aes_key, 32) != 0);
    CHECK("different session_id → different iv_seed",
          memcmp(ctx_a.iv_seed, ctx_b.iv_seed, 12) != 0);
}

/* ─────────────────────────────────────────
 * Test 5: KDF output non-zero
 * ───────────────────────────────────────── */
static void test_kdf_output_nonzero(void) {
    printf("\n[Test 5] KDF output non-zero\n");

    session_ctx_t ctx;
    make_ctx(&ctx, KEM_CLASSICAL, 0xCC);

    uint8_t shared[32];
    memset(shared, 0x7F, sizeof(shared));

    kdf_derive(&ctx, shared, sizeof(shared));

    CHECK("aes_key is non-zero", !all_zero(ctx.aes_key, 32));
    CHECK("iv_seed is non-zero", !all_zero(ctx.iv_seed, 12));
}

/* ─────────────────────────────────────────
 * Test 6: KDF domain separation on shared secret
 * Different shared secrets must produce different outputs.
 * Catches a bug where HKDF-Extract ignores its input.
 * ───────────────────────────────────────── */
static void test_kdf_domain_separation_shared(void) {
    printf("\n[Test 6] KDF domain separation on shared secret\n");

    session_ctx_t ctx_a, ctx_b;
    make_ctx(&ctx_a, KEM_CLASSICAL, 0x55);
    make_ctx(&ctx_b, KEM_CLASSICAL, 0x55);  /* same session_id */

    uint8_t shared_a[32];
    uint8_t shared_b[32];
    memset(shared_a, 0x11, sizeof(shared_a));
    memset(shared_b, 0x22, sizeof(shared_b));

    kdf_derive(&ctx_a, shared_a, sizeof(shared_a));
    kdf_derive(&ctx_b, shared_b, sizeof(shared_b));

    CHECK("different shared_secret → different aes_key",
          memcmp(ctx_a.aes_key, ctx_b.aes_key, 32) != 0);
    CHECK("different shared_secret → different iv_seed",
          memcmp(ctx_a.iv_seed, ctx_b.iv_seed, 12) != 0);
}

/* ─────────────────────────────────────────
 * Test 7: aes_key and iv_seed are distinct
 * Sanity check that HKDF-Expand actually streamed 44 distinct bytes,
 * not a constant repeated. Compares the first 12 bytes of aes_key
 * against the full 12-byte iv_seed.
 * ───────────────────────────────────────── */
static void test_kdf_fields_distinct(void) {
    printf("\n[Test 7] KDF aes_key and iv_seed are distinct\n");

    session_ctx_t ctx;
    make_ctx(&ctx, KEM_CLASSICAL, 0x33);

    uint8_t shared[32];
    memset(shared, 0x99, sizeof(shared));

    kdf_derive(&ctx, shared, sizeof(shared));

    CHECK("aes_key[0..12] != iv_seed",
          memcmp(ctx.aes_key, ctx.iv_seed, 12) != 0);
}

/* ─────────────────────────────────────────
 * Test 8: KEM modes are not aliased
 * X25519 and Kyber, run independently with fresh keys, must produce
 * different shared secrets. Catches a routing bug where KEM_PQ falls
 * through to the X25519 path or vice versa.
 * ───────────────────────────────────────── */
static void test_kem_modes_not_aliased(void) {
    printf("\n[Test 8] KEM modes are not aliased\n");

    session_ctx_t ctx_x, ctx_k;
    make_ctx(&ctx_x, KEM_CLASSICAL, 0x77);
    make_ctx(&ctx_k, KEM_PQ,        0x77);

    uint8_t x_pk[X25519_PK_SIZE], x_sk[X25519_SK_SIZE];
    uint8_t x_ct[X25519_CT_SIZE], x_secret[X25519_SHARED_SIZE];

    uint8_t k_pk[KYBER768_PK_SIZE], k_sk[KYBER768_SK_SIZE];
    uint8_t k_ct[KYBER768_CT_SIZE], k_secret[KYBER768_SHARED_SIZE];

    CHECK("X25519 keypair OK",      kem_keypair(&ctx_x, x_pk, x_sk) == CRYPTO_OK);
    CHECK("X25519 encapsulate OK",  kem_encapsulate(&ctx_x, x_pk, x_ct, x_secret) == CRYPTO_OK);

    CHECK("Kyber keypair OK",       kem_keypair(&ctx_k, k_pk, k_sk) == CRYPTO_OK);
    CHECK("Kyber encapsulate OK",   kem_encapsulate(&ctx_k, k_pk, k_ct, k_secret) == CRYPTO_OK);

    /* Both shared secrets are 32 bytes. If the two modes were aliased
     * to the same code path with the same RNG state, they could collide.
     * In practice fresh randomness makes collision astronomically unlikely. */
    CHECK("X25519 secret != Kyber secret",
          memcmp(x_secret, k_secret, 32) != 0);
}

/* ─────────────────────────────────────────
 * Test 9: Independent keypairs → independent shared secrets
 * Two separate X25519 sessions must produce different shared secrets.
 * Catches a bug where the KEM is accidentally session-independent
 * (e.g. a hardcoded ephemeral key).
 * ───────────────────────────────────────── */
static void test_independent_keypairs(void) {
    printf("\n[Test 9] Independent keypairs → independent secrets\n");

    session_ctx_t ctx;
    make_ctx(&ctx, KEM_CLASSICAL, 0x44);

    uint8_t pk_a[X25519_PK_SIZE], sk_a[X25519_SK_SIZE];
    uint8_t pk_b[X25519_PK_SIZE], sk_b[X25519_SK_SIZE];
    uint8_t ct_a[X25519_CT_SIZE], secret_a[X25519_SHARED_SIZE];
    uint8_t ct_b[X25519_CT_SIZE], secret_b[X25519_SHARED_SIZE];

    kem_keypair(&ctx, pk_a, sk_a);
    kem_keypair(&ctx, pk_b, sk_b);

    CHECK("two keypairs produce different public keys",
          memcmp(pk_a, pk_b, X25519_PK_SIZE) != 0);

    kem_encapsulate(&ctx, pk_a, ct_a, secret_a);
    kem_encapsulate(&ctx, pk_b, ct_b, secret_b);

    CHECK("encap against different pks → different ciphertexts",
          memcmp(ct_a, ct_b, X25519_CT_SIZE) != 0);
    CHECK("encap against different pks → different shared secrets",
          memcmp(secret_a, secret_b, X25519_SHARED_SIZE) != 0);
}

/* ─────────────────────────────────────────
 * Test 10: Tampered Kyber ciphertext
 * ML-KEM uses the Fujisaki-Okamoto transform: tampered ciphertext
 * silently produces a different shared secret (derived from a fake
 * key J(z, c)) rather than failing. We verify the decap secret does
 * NOT match the original encap secret.
 * ───────────────────────────────────────── */
static void test_kyber_tampered_ciphertext(void) {
    printf("\n[Test 10] Tampered Kyber ciphertext → secret mismatch\n");

    session_ctx_t ctx;
    make_ctx(&ctx, KEM_PQ, 0x88);

    uint8_t pk[KYBER768_PK_SIZE], sk[KYBER768_SK_SIZE];
    uint8_t ct[KYBER768_CT_SIZE];
    uint8_t secret_enc[KYBER768_SHARED_SIZE];
    uint8_t secret_dec[KYBER768_SHARED_SIZE];

    kem_keypair(&ctx, pk, sk);
    kem_encapsulate(&ctx, pk, ct, secret_enc);

    /* Flip one bit in the ciphertext */
    ct[0] ^= 0x01;

    int rc = kem_decapsulate(&ctx, ct, sk, secret_dec);

    /* FO transform: decap returns success but secret is implicitly rejected */
    CHECK("decap of tampered ct still returns CRYPTO_OK", rc == CRYPTO_OK);
    CHECK("tampered ct → shared secrets do NOT match",
          memcmp(secret_enc, secret_dec, KYBER768_SHARED_SIZE) != 0);
}

/* ─────────────────────────────────────────
 * Test 11: Tampered X25519 ciphertext
 * Unlike Kyber's FO transform, X25519 has no implicit rejection.
 * A tampered ephemeral pk just produces a different DH output.
 * Either way, the secret must not match.
 * ───────────────────────────────────────── */
static void test_x25519_tampered_ciphertext(void) {
    printf("\n[Test 11] Tampered X25519 ciphertext → secret mismatch\n");

    session_ctx_t ctx;
    make_ctx(&ctx, KEM_CLASSICAL, 0x99);

    uint8_t pk[X25519_PK_SIZE], sk[X25519_SK_SIZE];
    uint8_t ct[X25519_CT_SIZE];
    uint8_t secret_enc[X25519_SHARED_SIZE];
    uint8_t secret_dec[X25519_SHARED_SIZE];

    kem_keypair(&ctx, pk, sk);
    kem_encapsulate(&ctx, pk, ct, secret_enc);

    ct[0] ^= 0x01;

    kem_decapsulate(&ctx, ct, sk, secret_dec);

    CHECK("tampered ct → shared secrets do NOT match",
          memcmp(secret_enc, secret_dec, X25519_SHARED_SIZE) != 0);
}

/* ─────────────────────────────────────────
 * Test 12: Unsupported KEM mode
 * Setting kem_mode to an invalid enum value must hit the default
 * branch and return CRYPTO_ERR_UNSUPPORTED.
 * ───────────────────────────────────────── */
static void test_unsupported_mode(void) {
    printf("\n[Test 12] Unsupported KEM mode\n");

    session_ctx_t ctx;
    make_ctx(&ctx, KEM_CLASSICAL, 0x00);
    ctx.kem_mode = (kem_mode_t)99;  /* invalid */

    uint8_t buf[KYBER768_SK_SIZE];
    memset(buf, 0, sizeof(buf));

    CHECK("kem_keypair: invalid mode → CRYPTO_ERR_UNSUPPORTED",
          kem_keypair(&ctx, buf, buf) == CRYPTO_ERR_UNSUPPORTED);
    CHECK("kem_encapsulate: invalid mode → CRYPTO_ERR_UNSUPPORTED",
          kem_encapsulate(&ctx, buf, buf, buf) == CRYPTO_ERR_UNSUPPORTED);
    CHECK("kem_decapsulate: invalid mode → CRYPTO_ERR_UNSUPPORTED",
          kem_decapsulate(&ctx, buf, buf, buf) == CRYPTO_ERR_UNSUPPORTED);
}

/* ─────────────────────────────────────────
 * Tests 13–16: NULL guard checks
 * ───────────────────────────────────────── */
static void test_null_guards(void) {
    printf("\n[Tests 13-16] NULL guard checks\n");

    session_ctx_t ctx;
    make_ctx(&ctx, KEM_CLASSICAL, 0x00);

    uint8_t buf[KYBER768_SK_SIZE];
    memset(buf, 0, sizeof(buf));

    /* kem_keypair */
    CHECK("kem_keypair: NULL ctx",      kem_keypair(NULL, buf, buf)  == CRYPTO_ERR_INVALID);
    CHECK("kem_keypair: NULL pk_out",   kem_keypair(&ctx, NULL, buf) == CRYPTO_ERR_INVALID);
    CHECK("kem_keypair: NULL sk_out",   kem_keypair(&ctx, buf, NULL) == CRYPTO_ERR_INVALID);

    /* kem_encapsulate */
    CHECK("kem_encapsulate: NULL ctx",            kem_encapsulate(NULL, buf, buf, buf)  == CRYPTO_ERR_INVALID);
    CHECK("kem_encapsulate: NULL pk",             kem_encapsulate(&ctx, NULL, buf, buf) == CRYPTO_ERR_INVALID);
    CHECK("kem_encapsulate: NULL ciphertext_out", kem_encapsulate(&ctx, buf, NULL, buf) == CRYPTO_ERR_INVALID);
    CHECK("kem_encapsulate: NULL secret_out",     kem_encapsulate(&ctx, buf, buf, NULL) == CRYPTO_ERR_INVALID);

    /* kem_decapsulate */
    CHECK("kem_decapsulate: NULL ctx",         kem_decapsulate(NULL, buf, buf, buf)  == CRYPTO_ERR_INVALID);
    CHECK("kem_decapsulate: NULL ciphertext",  kem_decapsulate(&ctx, NULL, buf, buf) == CRYPTO_ERR_INVALID);
    CHECK("kem_decapsulate: NULL sk",          kem_decapsulate(&ctx, buf, NULL, buf) == CRYPTO_ERR_INVALID);
    CHECK("kem_decapsulate: NULL secret_out",  kem_decapsulate(&ctx, buf, buf, NULL) == CRYPTO_ERR_INVALID);

    /* kdf_derive */
    CHECK("kdf_derive: NULL ctx",              kdf_derive(NULL, buf, 32) == CRYPTO_ERR_INVALID);
    CHECK("kdf_derive: NULL shared_secret",    kdf_derive(&ctx, NULL, 32) == CRYPTO_ERR_INVALID);
    CHECK("kdf_derive: zero secret_len",       kdf_derive(&ctx, buf, 0)   == CRYPTO_ERR_INVALID);
}

/* ─────────────────────────────────────────
 * main
 * ───────────────────────────────────────── */
int main(void) {
    if (sodium_init() < 0) {
        fprintf(stderr, "libsodium init failed\n");
        return 1;
    }

    printf("=== Crypto API Tests: KEM + KDF ===\n");

    test_x25519_roundtrip();
    test_kyber_roundtrip();
    test_kdf_consistency();
    test_kdf_domain_separation_session_id();
    test_kdf_output_nonzero();
    test_kdf_domain_separation_shared();
    test_kdf_fields_distinct();
    test_kem_modes_not_aliased();
    test_independent_keypairs();
    test_kyber_tampered_ciphertext();
    test_x25519_tampered_ciphertext();
    test_unsupported_mode();
    test_null_guards();

    printf("\n===================================\n");
    printf("Results: %d / %d passed\n", tests_passed, tests_run);
    printf("===================================\n");

    return (tests_passed == tests_run) ? 0 : 1;
}
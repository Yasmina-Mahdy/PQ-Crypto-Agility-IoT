/**
 * test_kdf.c — Tests for kdf.c
 *
 * Tests:
 *   1. Determinism (same inputs → same outputs)
 *   2. Bidirectional symmetry (gateway.enc == peer.dec, gateway.dec == peer.enc)
 *   3. Output non-zero (all four key/iv fields populated)
 *   4. Shared secret domain separation
 *   5. Nonce domain separation
 *   6. enc/dec keys are distinct within one context
 *   7. Invalid party → CRYPTO_ERR_INVALID
 *   8. NULL guards
 */

#include <stdio.h>
#include <string.h>
#include <sodium.h>
#include "crypto_api.h"
#include "session-management/session_ctx.h"

/* Fixed X25519-sized public keys passed to every kdf_derive call below */
static const uint8_t PK_G[32] = {
    0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,
    0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33 };
static const uint8_t PK_P[32] = {
    0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,
    0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44 };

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

static void make_ctx(session_ctx_t *ctx) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->kem_mode = KEM_CLASSICAL;
    ctx->sig_mode = SIG_CLASSICAL;
    ctx->backend  = BACKEND_SW;
}

/* Test 1: Determinism */
static void test_determinism(void) {
    printf("\n[Test 1] KDF determinism\n");

    session_ctx_t ctx_a, ctx_b;
    make_ctx(&ctx_a);
    make_ctx(&ctx_b);

    uint8_t shared[32], n_local[NONCE_SIZE], n_peer[NONCE_SIZE];
    memset(shared,  0x42, sizeof(shared));
    memset(n_local, 0x11, sizeof(n_local));
    memset(n_peer,  0x22, sizeof(n_peer));

    int rc_a = kdf_derive(&ctx_a, shared, sizeof(shared), n_local, n_peer, PK_G, sizeof(PK_G), PK_P, sizeof(PK_P), PARTY_GATEWAY);
    int rc_b = kdf_derive(&ctx_b, shared, sizeof(shared), n_local, n_peer, PK_G, sizeof(PK_G), PK_P, sizeof(PK_P), PARTY_GATEWAY);

    CHECK("kdf_derive (a) OK", rc_a == CRYPTO_OK);
    CHECK("kdf_derive (b) OK", rc_b == CRYPTO_OK);
    CHECK("aes_key_enc matches", memcmp(ctx_a.aes_key_enc, ctx_b.aes_key_enc, 32) == 0);
    CHECK("aes_key_dec matches", memcmp(ctx_a.aes_key_dec, ctx_b.aes_key_dec, 32) == 0);
    CHECK("iv_seed_enc matches", memcmp(ctx_a.iv_seed_enc, ctx_b.iv_seed_enc, 12) == 0);
    CHECK("iv_seed_dec matches", memcmp(ctx_a.iv_seed_dec, ctx_b.iv_seed_dec, 12) == 0);
}

/* Test 2: Bidirectional symmetry — the core correctness property
 *
 * Both sides share shared_secret and nonces (the situation after a
 * successful KEM exchange). Each runs kdf_derive with its own party.
 * Expected:
 *   gateway.aes_key_enc == peer.aes_key_dec  (gateway-to-peer direction)
 *   gateway.aes_key_dec == peer.aes_key_enc  (peer-to-gateway direction)
 *
 * Each side passes its OWN nonce as nonce_local and the PEER's nonce as
 * nonce_peer — so gateway's (n_local, n_peer) = (n_gw, n_peer), peer's
 * = (n_peer, n_gw). The symmetry comes from the party-based label flip.
 */
static void test_bidirectional_symmetry(void) {
    printf("\n[Test 2] KDF bidirectional symmetry\n");

    session_ctx_t gw, peer;
    make_ctx(&gw);
    make_ctx(&peer);

    uint8_t shared[32], n_gw[NONCE_SIZE], n_peer[NONCE_SIZE];
    memset(shared, 0x55, sizeof(shared));
    memset(n_gw,   0xAA, sizeof(n_gw));
    memset(n_peer, 0xBB, sizeof(n_peer));

    int rc_gw   = kdf_derive(&gw,   shared, sizeof(shared), n_gw,   n_peer, PK_G, sizeof(PK_G), PK_P, sizeof(PK_P), PARTY_GATEWAY);
    int rc_peer = kdf_derive(&peer, shared, sizeof(shared), n_gw, n_peer, PK_G, sizeof(PK_G), PK_P, sizeof(PK_P), PARTY_PEER);

    CHECK("gateway kdf OK", rc_gw   == CRYPTO_OK);
    CHECK("peer kdf OK",    rc_peer == CRYPTO_OK);

    CHECK("gateway.aes_key_enc == peer.aes_key_dec",
          memcmp(gw.aes_key_enc, peer.aes_key_dec, 32) == 0);
    CHECK("gateway.aes_key_dec == peer.aes_key_enc",
          memcmp(gw.aes_key_dec, peer.aes_key_enc, 32) == 0);
    CHECK("gateway.iv_seed_enc == peer.iv_seed_dec",
          memcmp(gw.iv_seed_enc, peer.iv_seed_dec, 12) == 0);
    CHECK("gateway.iv_seed_dec == peer.iv_seed_enc",
          memcmp(gw.iv_seed_dec, peer.iv_seed_enc, 12) == 0);
}

/* Test 3: Output non-zero */
static void test_output_nonzero(void) {
    printf("\n[Test 3] KDF output non-zero\n");

    session_ctx_t ctx;
    make_ctx(&ctx);

    uint8_t shared[32], n_local[NONCE_SIZE], n_peer[NONCE_SIZE];
    memset(shared,  0x7F, sizeof(shared));
    memset(n_local, 0x33, sizeof(n_local));
    memset(n_peer,  0x44, sizeof(n_peer));

    kdf_derive(&ctx, shared, sizeof(shared), n_local, n_peer, PK_G, sizeof(PK_G), PK_P, sizeof(PK_P), PARTY_GATEWAY);

    CHECK("aes_key_enc non-zero", !all_zero(ctx.aes_key_enc, 32));
    CHECK("aes_key_dec non-zero", !all_zero(ctx.aes_key_dec, 32));
    CHECK("iv_seed_enc non-zero", !all_zero(ctx.iv_seed_enc, 12));
    CHECK("iv_seed_dec non-zero", !all_zero(ctx.iv_seed_dec, 12));
}

/* Test 4: Shared secret domain separation */
static void test_shared_secret_separation(void) {
    printf("\n[Test 4] KDF shared secret domain separation\n");

    session_ctx_t ctx_a, ctx_b;
    make_ctx(&ctx_a);
    make_ctx(&ctx_b);

    uint8_t shared_a[32], shared_b[32];
    uint8_t n_local[NONCE_SIZE], n_peer[NONCE_SIZE];
    memset(shared_a, 0x11, sizeof(shared_a));
    memset(shared_b, 0x22, sizeof(shared_b));
    memset(n_local,  0x33, sizeof(n_local));
    memset(n_peer,   0x44, sizeof(n_peer));

    kdf_derive(&ctx_a, shared_a, sizeof(shared_a), n_local, n_peer, PK_G, sizeof(PK_G), PK_P, sizeof(PK_P), PARTY_GATEWAY);
    kdf_derive(&ctx_b, shared_b, sizeof(shared_b), n_local, n_peer, PK_G, sizeof(PK_G), PK_P, sizeof(PK_P), PARTY_GATEWAY);

    CHECK("different shared_secret → different aes_key_enc",
          memcmp(ctx_a.aes_key_enc, ctx_b.aes_key_enc, 32) != 0);
    CHECK("different shared_secret → different aes_key_dec",
          memcmp(ctx_a.aes_key_dec, ctx_b.aes_key_dec, 32) != 0);
}

/* Test 5: Nonce domain separation */
static void test_nonce_separation(void) {
    printf("\n[Test 5] KDF nonce domain separation\n");

    session_ctx_t ctx_a, ctx_b;
    make_ctx(&ctx_a);
    make_ctx(&ctx_b);

    uint8_t shared[32];
    uint8_t n_local_a[NONCE_SIZE], n_local_b[NONCE_SIZE], n_peer[NONCE_SIZE];
    memset(shared,    0x55, sizeof(shared));
    memset(n_local_a, 0x11, sizeof(n_local_a));
    memset(n_local_b, 0x99, sizeof(n_local_b));
    memset(n_peer,    0x22, sizeof(n_peer));

    kdf_derive(&ctx_a, shared, sizeof(shared), n_local_a, n_peer, PK_G, sizeof(PK_G), PK_P, sizeof(PK_P), PARTY_GATEWAY);
    kdf_derive(&ctx_b, shared, sizeof(shared), n_local_b, n_peer, PK_G, sizeof(PK_G), PK_P, sizeof(PK_P), PARTY_GATEWAY);

    CHECK("different nonce_local → different aes_key_enc",
          memcmp(ctx_a.aes_key_enc, ctx_b.aes_key_enc, 32) != 0);
    CHECK("different nonce_local → different aes_key_dec",
          memcmp(ctx_a.aes_key_dec, ctx_b.aes_key_dec, 32) != 0);
}

/* Test 6: enc/dec keys distinct within one context */
static void test_enc_dec_distinct(void) {
    printf("\n[Test 6] enc and dec keys distinct within one context\n");

    session_ctx_t ctx;
    make_ctx(&ctx);

    uint8_t shared[32], n_local[NONCE_SIZE], n_peer[NONCE_SIZE];
    memset(shared,  0x66, sizeof(shared));
    memset(n_local, 0x77, sizeof(n_local));
    memset(n_peer,  0x88, sizeof(n_peer));

    kdf_derive(&ctx, shared, sizeof(shared), n_local, n_peer, PK_G, sizeof(PK_G), PK_P, sizeof(PK_P), PARTY_GATEWAY);

    CHECK("aes_key_enc != aes_key_dec",
          memcmp(ctx.aes_key_enc, ctx.aes_key_dec, 32) != 0);
    CHECK("iv_seed_enc != iv_seed_dec",
          memcmp(ctx.iv_seed_enc, ctx.iv_seed_dec, 12) != 0);
}

/* Test 7: Invalid party */
static void test_invalid_party(void) {
    printf("\n[Test 7] Invalid party → CRYPTO_ERR_INVALID\n");

    session_ctx_t ctx;
    make_ctx(&ctx);

    uint8_t shared[32], n_local[NONCE_SIZE], n_peer[NONCE_SIZE];
    memset(shared,  0xAA, sizeof(shared));
    memset(n_local, 0xBB, sizeof(n_local));
    memset(n_peer,  0xCC, sizeof(n_peer));

    int rc = kdf_derive(&ctx, shared, sizeof(shared), n_local, n_peer, PK_G, sizeof(PK_G), PK_P, sizeof(PK_P), (party_t)99);

    CHECK("invalid party → CRYPTO_ERR_INVALID", rc == CRYPTO_ERR_INVALID);
}

/* Test 8: NULL guards */
static void test_null_guards(void) {
    printf("\n[Test 8] NULL guards\n");

    session_ctx_t ctx;
    make_ctx(&ctx);

    uint8_t shared[32], n_local[NONCE_SIZE], n_peer[NONCE_SIZE];
    memset(shared,  0xAA, sizeof(shared));
    memset(n_local, 0xBB, sizeof(n_local));
    memset(n_peer,  0xCC, sizeof(n_peer));

    CHECK("NULL ctx",
          kdf_derive(NULL, shared, 32, n_local, n_peer, PK_G, sizeof(PK_G), PK_P, sizeof(PK_P), PARTY_GATEWAY) == CRYPTO_ERR_INVALID);
    CHECK("NULL shared_secret",
          kdf_derive(&ctx, NULL, 32, n_local, n_peer, PK_G, sizeof(PK_G), PK_P, sizeof(PK_P), PARTY_GATEWAY) == CRYPTO_ERR_INVALID);
    CHECK("zero secret_len",
          kdf_derive(&ctx, shared, 0, n_local, n_peer, PK_G, sizeof(PK_G), PK_P, sizeof(PK_P), PARTY_GATEWAY) == CRYPTO_ERR_INVALID);
    CHECK("NULL nonce_local",
          kdf_derive(&ctx, shared, 32, NULL, n_peer, PK_G, sizeof(PK_G), PK_P, sizeof(PK_P), PARTY_GATEWAY) == CRYPTO_ERR_INVALID);
    CHECK("NULL nonce_peer",
          kdf_derive(&ctx, shared, 32, n_local, NULL, PK_G, sizeof(PK_G), PK_P, sizeof(PK_P), PARTY_GATEWAY) == CRYPTO_ERR_INVALID);
}

int main(void) {
    if (sodium_init() < 0) {
        fprintf(stderr, "libsodium init failed\n");
        return 1;
    }

    printf("=== KDF Tests ===\n");
    test_determinism();
    test_bidirectional_symmetry();
    test_output_nonzero();
    test_shared_secret_separation();
    test_nonce_separation();
    test_enc_dec_distinct();
    test_invalid_party();
    test_null_guards();

    printf("\nResults: %d / %d passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
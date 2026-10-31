/**
 * test_aead.c — Tests for aead_encrypt / aead_decrypt in crypto_api.c
 *
 * Runs against the current direct-libsodium implementation.
 *
 * Tests:
 *   1. Round trip A->B and B->A (_enc fields of the sender are the _dec
 *      fields of the receiver)
 *   2. Flipped ciphertext byte, flipped tag byte, wrong AD -> CRYPTO_ERR_AUTH,
 *      and a failed decrypt leaves seq_num_dec unchanged
 *   3. seq_num_enc / seq_num_dec advance by one per successful call, each
 *      direction independently
 *   4. Known-answer IV scheme:
 *        iv[0..3]  = iv_seed[0..3]
 *        iv[4..11] = iv_seed[4..11] XOR seq_num (little-endian)
 *      checked against crypto_aead_aes256gcm_encrypt called directly
 *   5. Two sessions with different keys cannot decrypt each other
 *   6. Out-of-sync seq_num (replay / reorder) -> CRYPTO_ERR_AUTH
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

/* Two ends of one session: A.enc == B.dec and B.enc == A.dec. */
static void make_pair(session_ctx_t *a, session_ctx_t *b, uint8_t salt) {
    uint8_t k_ab[32], k_ba[32], s_ab[12], s_ba[12];
    for (int i = 0; i < 32; i++) { k_ab[i] = (uint8_t)(salt + i);        k_ba[i] = (uint8_t)(salt ^ (0x80 + i)); }
    for (int i = 0; i < 12; i++) { s_ab[i] = (uint8_t)(salt * 3 + i);    s_ba[i] = (uint8_t)(0xC0 - salt - i); }

    memset(a, 0, sizeof *a);
    memset(b, 0, sizeof *b);
    a->backend = b->backend = BACKEND_SW;
    memcpy(a->aes_key_enc, k_ab, 32); memcpy(a->iv_seed_enc, s_ab, 12);
    memcpy(b->aes_key_dec, k_ab, 32); memcpy(b->iv_seed_dec, s_ab, 12);
    memcpy(b->aes_key_enc, k_ba, 32); memcpy(b->iv_seed_enc, s_ba, 12);
    memcpy(a->aes_key_dec, k_ba, 32); memcpy(a->iv_seed_dec, s_ba, 12);
}

static void test_round_trip(void) {
    printf("\n[1] Round trip, both directions\n");
    session_ctx_t a, b;
    make_pair(&a, &b, 0x11);

    uint8_t pt[100], ad[] = "header-bytes", ct[100 + 16], out[100];
    for (int i = 0; i < 100; i++) pt[i] = (uint8_t)(i * 7 + 1);
    size_t ct_len = 0, out_len = 0;

    CHECK("A->B encrypt OK", aead_encrypt(&a, pt, sizeof pt, ct, &ct_len, ad, sizeof ad) == CRYPTO_OK);
    CHECK("A->B ciphertext length = pt + 16", ct_len == sizeof pt + 16);
    CHECK("A->B ciphertext differs from plaintext", memcmp(ct, pt, sizeof pt) != 0);
    CHECK("A->B decrypt OK", aead_decrypt(&b, ct, ct_len, out, &out_len, ad, sizeof ad) == CRYPTO_OK);
    CHECK("A->B plaintext recovered", out_len == sizeof pt && memcmp(out, pt, sizeof pt) == 0);

    memset(out, 0, sizeof out);
    CHECK("B->A encrypt OK", aead_encrypt(&b, pt, sizeof pt, ct, &ct_len, ad, sizeof ad) == CRYPTO_OK);
    CHECK("B->A decrypt OK", aead_decrypt(&a, ct, ct_len, out, &out_len, ad, sizeof ad) == CRYPTO_OK);
    CHECK("B->A plaintext recovered", out_len == sizeof pt && memcmp(out, pt, sizeof pt) == 0);

    /* empty plaintext, empty AD */
    uint8_t ct0[16], dummy[1];
    size_t l0 = 0, o0 = 99;
    CHECK("empty plaintext encrypt OK", aead_encrypt(&a, dummy, 0, ct0, &l0, NULL, 0) == CRYPTO_OK && l0 == 16);
    CHECK("empty plaintext decrypt OK", aead_decrypt(&b, ct0, l0, dummy, &o0, NULL, 0) == CRYPTO_OK && o0 == 0);
}

static void test_tamper(void) {
    printf("\n[2] Tampering\n");
    session_ctx_t a, b;
    make_pair(&a, &b, 0x22);

    uint8_t pt[48], ad[] = "ad", ct[48 + 16], bad[48 + 16], out[48];
    for (int i = 0; i < 48; i++) pt[i] = (uint8_t)i;
    size_t ct_len = 0, out_len = 0;
    aead_encrypt(&a, pt, sizeof pt, ct, &ct_len, ad, sizeof ad);

    memcpy(bad, ct, ct_len); bad[5] ^= 0x01;
    CHECK("flipped ciphertext byte -> CRYPTO_ERR_AUTH",
          aead_decrypt(&b, bad, ct_len, out, &out_len, ad, sizeof ad) == CRYPTO_ERR_AUTH);
    CHECK("failed decrypt leaves seq_num_dec unchanged", b.seq_num_dec == 0);

    memcpy(bad, ct, ct_len); bad[ct_len - 1] ^= 0x80;
    CHECK("flipped tag byte -> CRYPTO_ERR_AUTH",
          aead_decrypt(&b, bad, ct_len, out, &out_len, ad, sizeof ad) == CRYPTO_ERR_AUTH);

    uint8_t ad2[] = "aD";
    CHECK("wrong AD -> CRYPTO_ERR_AUTH",
          aead_decrypt(&b, ct, ct_len, out, &out_len, ad2, sizeof ad2) == CRYPTO_ERR_AUTH);

    CHECK("untouched ciphertext still decrypts",
          aead_decrypt(&b, ct, ct_len, out, &out_len, ad, sizeof ad) == CRYPTO_OK && b.seq_num_dec == 1);
}

static void test_seq(void) {
    printf("\n[3] seq_num per call, per direction\n");
    session_ctx_t a, b;
    make_pair(&a, &b, 0x33);

    uint8_t pt[16] = {0}, ct[32], out[16];
    size_t cl = 0, ol = 0;
    int ok_enc = 1, ok_dec = 1;

    for (int i = 0; i < 5; i++) {
        aead_encrypt(&a, pt, sizeof pt, ct, &cl, NULL, 0);
        if (a.seq_num_enc != (uint64_t)(i + 1)) ok_enc = 0;
    }
    CHECK("seq_num_enc == 1,2,..,5 after 5 encrypts", ok_enc && a.seq_num_enc == 5);
    CHECK("seq_num_dec untouched by encrypt", a.seq_num_dec == 0);

    session_ctx_t a2, b2;
    make_pair(&a2, &b2, 0x34);
    for (int i = 0; i < 4; i++) {
        aead_encrypt(&a2, pt, sizeof pt, ct, &cl, NULL, 0);
        if (aead_decrypt(&b2, ct, cl, out, &ol, NULL, 0) != CRYPTO_OK || b2.seq_num_dec != (uint64_t)(i + 1))
            ok_dec = 0;
    }
    CHECK("seq_num_dec == 1,2,..,4 after 4 decrypts", ok_dec && b2.seq_num_dec == 4);
    CHECK("seq_num_enc untouched by decrypt", b2.seq_num_enc == 0);

    aead_encrypt(&b2, pt, sizeof pt, ct, &cl, NULL, 0);
    CHECK("directions are independent (B enc=1, dec=4)", b2.seq_num_enc == 1 && b2.seq_num_dec == 4);
}

/* iv scheme written out independently of crypto_api.c */
static void ref_iv(const uint8_t seed[12], uint64_t seq, uint8_t iv[12]) {
    for (int i = 0; i < 4; i++)  iv[i] = seed[i];
    for (int i = 0; i < 8; i++)  iv[4 + i] = seed[4 + i] ^ (uint8_t)(seq >> (8 * i));
}

static void test_kat_iv(void) {
    printf("\n[4] Known-answer IV scheme vs libsodium called directly\n");
    static const uint64_t seqs[] = {0, 1, 255, 256, 0x0123456789ABCDEFull, 0xFFFFFFFFFFFFFFFEull};   /* UINT64_MAX-1: UINT64_MAX itself is refused, see test_seq_exhaustion */
    uint8_t pt[37], ad[5] = {1, 2, 3, 4, 5};
    for (int i = 0; i < 37; i++) pt[i] = (uint8_t)(0x5A ^ i);

    for (size_t s = 0; s < sizeof seqs / sizeof seqs[0]; s++) {
        session_ctx_t a, b;
        make_pair(&a, &b, 0x44);
        a.seq_num_enc = seqs[s];

        uint8_t iv[12], want[37 + 16], got[37 + 16];
        unsigned long long wl = 0;
        size_t gl = 0;
        ref_iv(a.iv_seed_enc, seqs[s], iv);
        crypto_aead_aes256gcm_encrypt(want, &wl, pt, sizeof pt, ad, sizeof ad, NULL, iv, a.aes_key_enc);
        aead_encrypt(&a, pt, sizeof pt, got, &gl, ad, sizeof ad);

        char label[64];
        snprintf(label, sizeof label, "ciphertext||tag == libsodium, seq=0x%llx", (unsigned long long)seqs[s]);
        CHECK(label, gl == wl && memcmp(got, want, gl) == 0);
    }

    /* the decrypt side must use the same scheme: libsodium-encrypted data decrypts */
    session_ctx_t a, b;
    make_pair(&a, &b, 0x45);
    b.seq_num_dec = 0x00000001FFFFFFFFull;
    uint8_t iv[12], ct[37 + 16], out[37];
    unsigned long long cl = 0;
    size_t ol = 0;
    ref_iv(b.iv_seed_dec, b.seq_num_dec, iv);
    crypto_aead_aes256gcm_encrypt(ct, &cl, pt, sizeof pt, ad, sizeof ad, NULL, iv, b.aes_key_dec);
    CHECK("aead_decrypt accepts libsodium ciphertext built with the IV scheme",
          aead_decrypt(&b, ct, (size_t)cl, out, &ol, ad, sizeof ad) == CRYPTO_OK && ol == sizeof pt && memcmp(out, pt, ol) == 0);

    /* the IV really depends on seq: same plaintext, seq 0 vs 1 differ */
    session_ctx_t c, d;
    make_pair(&c, &d, 0x46);
    uint8_t c0[37 + 16], c1[37 + 16];
    size_t l0, l1;
    aead_encrypt(&c, pt, sizeof pt, c0, &l0, ad, sizeof ad);
    aead_encrypt(&c, pt, sizeof pt, c1, &l1, ad, sizeof ad);
    CHECK("consecutive packets of equal plaintext differ (IV changes)", memcmp(c0, c1, sizeof pt) != 0);
}

static void test_cross_session(void) {
    printf("\n[5] Sessions with different keys\n");
    session_ctx_t a1, b1, a2, b2;
    make_pair(&a1, &b1, 0x51);
    make_pair(&a2, &b2, 0x52);

    uint8_t pt[32], ct[48], out[32];
    memset(pt, 0xAB, sizeof pt);
    size_t cl = 0, ol = 0;
    aead_encrypt(&a1, pt, sizeof pt, ct, &cl, NULL, 0);
    CHECK("session 2 cannot decrypt session 1 traffic",
          aead_decrypt(&b2, ct, cl, out, &ol, NULL, 0) == CRYPTO_ERR_AUTH);
    CHECK("session 1 peer still can",
          aead_decrypt(&b1, ct, cl, out, &ol, NULL, 0) == CRYPTO_OK);

    /* same keys, different iv_seed -> must fail too */
    session_ctx_t a3, b3;
    make_pair(&a3, &b3, 0x51);
    b3.iv_seed_dec[7] ^= 1;
    CHECK("same key, different iv_seed -> CRYPTO_ERR_AUTH",
          aead_decrypt(&b3, ct, cl, out, &ol, NULL, 0) == CRYPTO_ERR_AUTH);
}

static void test_seq_sync(void) {
    printf("\n[6] Replay / reorder\n");
    session_ctx_t a, b;
    make_pair(&a, &b, 0x61);

    uint8_t pt[16] = {1}, c1[32], c2[32], out[16];
    size_t l1, l2, ol;
    aead_encrypt(&a, pt, sizeof pt, c1, &l1, NULL, 0);
    aead_encrypt(&a, pt, sizeof pt, c2, &l2, NULL, 0);
    CHECK("packet 2 before packet 1 -> CRYPTO_ERR_AUTH",
          aead_decrypt(&b, c2, l2, out, &ol, NULL, 0) == CRYPTO_ERR_AUTH);
    CHECK("packet 1 accepted", aead_decrypt(&b, c1, l1, out, &ol, NULL, 0) == CRYPTO_OK);
    CHECK("replay of packet 1 -> CRYPTO_ERR_AUTH",
          aead_decrypt(&b, c1, l1, out, &ol, NULL, 0) == CRYPTO_ERR_AUTH);
    CHECK("packet 2 then accepted", aead_decrypt(&b, c2, l2, out, &ol, NULL, 0) == CRYPTO_OK);
}

int main(void) {
    printf("=== test_aead ===\n");
    if (sodium_init() < 0) { printf("sodium_init failed\n"); return 1; }
    if (!crypto_aead_aes256gcm_is_available()) {
        printf("SKIP: crypto_aead_aes256gcm not available on this CPU\n");
        return 0;
    }

    test_round_trip();
    test_tamper();
    test_seq();
    test_kat_iv();
    test_cross_session();
    test_seq_sync();

    printf("\nResults: %d / %d passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}

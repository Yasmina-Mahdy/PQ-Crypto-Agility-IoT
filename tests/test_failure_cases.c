/**
 * test_failure_cases.c — what Team C will see when things go wrong.
 * Real KEM + kdf_derive for X25519 and ML-KEM-768, software backend.
 *   tampered ciphertext / tag / AD, replay, out-of-order, wrong public key into
 *   kdf_derive (decrypt -> CRYPTO_ERR_AUTH), sequence exhaustion + rekey, and a
 *   message over the HW size limit served transparently by software.
 */
#include <stdlib.h>
#include "integ_common.h"
#include "hal.h"

#define PT 64
static const uint8_t AD[3] = { 7, 8, 9 };

static int enc(session_ctx_t *c, uint8_t *pt, uint8_t *ct, size_t *cl) { return aead_encrypt(c, pt, PT, ct, cl, (uint8_t *)AD, 3); }
static int dec(session_ctx_t *c, uint8_t *ct, size_t cl, uint8_t *out) { size_t pl; return aead_decrypt(c, ct, cl, out, &pl, (uint8_t *)AD, 3); }

static void run(kem_mode_t mode, const char *name) {
    printf("\n=== %s ===\n", name);
    ig_hs_t h; session_ctx_t gw, srv;
    CHECK("setup: handshake + kdf", ig_handshake(&h, mode) == 0 && ig_pair(&gw, &srv, &h) == 0);
    uint8_t pt[PT], ct0[PT + 16], ct1[PT + 16], t[PT + 16], out[PT]; size_t cl0, cl1;
    memset(pt, 0x3C, PT);
    enc(&gw, pt, ct0, &cl0); enc(&gw, pt, ct1, &cl1);

    memcpy(t, ct0, cl0); t[5] ^= 1;
    CHECK("tampered ciphertext byte -> AUTH", dec(&srv, t, cl0, out) == CRYPTO_ERR_AUTH);
    memcpy(t, ct0, cl0); t[cl0 - 1] ^= 1;
    CHECK("tampered tag byte -> AUTH", dec(&srv, t, cl0, out) == CRYPTO_ERR_AUTH);
    memcpy(t, ct0, cl0);
    size_t pl;
    CHECK("wrong AD -> AUTH", aead_decrypt(&srv, t, cl0, out, &pl, (uint8_t *)"xyz", 3) == CRYPTO_ERR_AUTH);
    CHECK("failed decrypts leave seq_num_dec at 0", srv.seq_num_dec == 0);

    /* out of order: packet 1 before packet 0 */
    CHECK("out-of-order (pkt 1 first) -> AUTH", dec(&srv, ct1, cl1, out) == CRYPTO_ERR_AUTH);
    CHECK("in order afterwards: pkt 0 OK", dec(&srv, ct0, cl0, out) == CRYPTO_OK && memcmp(out, pt, PT) == 0);
    CHECK("in order afterwards: pkt 1 OK", dec(&srv, ct1, cl1, out) == CRYPTO_OK);
    CHECK("replay of pkt 0 -> AUTH", dec(&srv, ct0, cl0, out) == CRYPTO_ERR_AUTH);
    CHECK("replay of pkt 1 -> AUTH", dec(&srv, ct1, cl1, out) == CRYPTO_ERR_AUTH);
    CHECK("seq_num_dec stays at 2", srv.seq_num_dec == 2);
    CHECK("too-short ciphertext rejected", dec(&srv, ct0, 8, out) != CRYPTO_OK);

    /* wrong public key into kdf_derive on the server side -> keys differ -> AUTH */
    uint8_t bad[KYBER768_PK_SIZE]; session_ctx_t gw2, s_ok, s_flip_ct, s_flip_pk, s_swap;
    ig_pair(&gw2, &s_ok, &h);
    memcpy(bad, h.ct, ig_ct_len(mode)); bad[0] ^= 1;
    ig_derive(&s_flip_ct, &h, PARTY_PEER, bad, h.srv_pk);
    memcpy(bad, h.srv_pk, ig_pk_len(mode)); bad[ig_pk_len(mode) - 1] ^= 1;
    ig_derive(&s_flip_pk, &h, PARTY_PEER, h.ct, bad);
    ig_derive(&s_swap, &h, PARTY_PEER, h.srv_pk, h.ct);     /* local-then-peer order */
    uint8_t c[PT + 16]; size_t cl; enc(&gw2, pt, c, &cl);
    uint8_t c2[PT + 16];
    memcpy(c2, c, cl); CHECK("server derived with flipped kem_ct -> AUTH", dec(&s_flip_ct, c2, cl, out) == CRYPTO_ERR_AUTH);
    memcpy(c2, c, cl); CHECK("server derived with flipped server pk -> AUTH", dec(&s_flip_pk, c2, cl, out) == CRYPTO_ERR_AUTH);
    memcpy(c2, c, cl); CHECK("server derived with swapped pk order -> AUTH", dec(&s_swap, c2, cl, out) == CRYPTO_ERR_AUTH);
    memcpy(c2, c, cl); CHECK("correct pks -> OK", dec(&s_ok, c2, cl, out) == CRYPTO_OK);

    /* sequence exhaustion and rekey */
    session_ctx_t a, b; ig_pair(&a, &b, &h);
    a.seq_num_enc = UINT64_MAX;
    CHECK("seq_num_enc == UINT64_MAX: encrypt refused (CRYPTO_ERR_INVALID)", enc(&a, pt, c, &cl) == CRYPTO_ERR_INVALID);
    CHECK("counter not advanced by the refusal", a.seq_num_enc == UINT64_MAX);
    ig_hs_t h2; CHECK("rekey: new handshake", ig_handshake(&h2, mode) == 0);
    CHECK("rekey: kdf_derive with fresh nonces resets counters",
          ig_derive(&a, &h2, PARTY_GATEWAY, h2.ct, h2.srv_pk) == CRYPTO_OK && a.seq_num_enc == 0 && a.seq_num_dec == 0);
    ig_derive(&b, &h2, PARTY_PEER, h2.ct, h2.srv_pk);
    CHECK("rekey: traffic flows again", enc(&a, pt, c, &cl) == CRYPTO_OK && dec(&b, c, cl, out) == CRYPTO_OK);
}

/* Stand-in "hardware" with a 512 KiB limit: over it, return UNSUPPORTED like the DMA backend. */
#define HW_LIMIT (512u * 1024u)
static int hw_calls;
static int fake_enc(session_ctx_t *c, const uint8_t *p, size_t n, const uint8_t *ad, size_t al, uint8_t *o, size_t *ol)
{ if (n > HW_LIMIT) return CRYPTO_ERR_UNSUPPORTED; hw_calls++; return hal_aes_gcm_sw_encrypt(c, p, n, ad, al, o, ol); }
static int fake_dec(session_ctx_t *c, const uint8_t *p, size_t n, const uint8_t *ad, size_t al, uint8_t *o, size_t *ol)
{ if (n > HW_LIMIT + 16) return CRYPTO_ERR_UNSUPPORTED; hw_calls++; return hal_aes_gcm_sw_decrypt(c, p, n, ad, al, o, ol); }

static void oversize(void) {
    printf("\n=== message over the HW size limit (1 MiB buffer, 512 KiB limit) ===\n");
    ig_hs_t h; session_ctx_t gw, srv, ref;
    ig_handshake(&h, KEM_CLASSICAL); ig_pair(&gw, &srv, &h); ref = gw;
    gw.backend = srv.backend = BACKEND_HW;
    hal_set_hw_backend_for_test(fake_enc, fake_dec);

    size_t big = 1024 * 1024;
    uint8_t *pt = malloc(big), *ct = malloc(big + 16), *ct_ref = malloc(big + 16), *out = malloc(big);
    randombytes_buf(pt, big);
    size_t cl, cr, pl;
    int rc = aead_encrypt(&gw, pt, big, ct, &cl, NULL, 0);
    CHECK("1 MiB encrypt on BACKEND_HW succeeds (falls back to SW)", rc == CRYPTO_OK && cl == big + 16);
    CHECK("the HW stand-in refused it (not used)", hw_calls == 0);
    aead_encrypt(&ref, pt, big, ct_ref, &cr, NULL, 0);
    CHECK("output byte-identical to pure software", cr == cl && memcmp(ct, ct_ref, cl) == 0);
    rc = aead_decrypt(&srv, ct, cl, out, &pl, NULL, 0);
    CHECK("1 MiB decrypt on BACKEND_HW round-trips", rc == CRYPTO_OK && pl == big && memcmp(out, pt, big) == 0);
    rc = aead_encrypt(&gw, pt, 1000, ct, &cl, NULL, 0);
    CHECK("a small message still uses the HW stand-in", rc == CRYPTO_OK && hw_calls == 1);
    hal_set_hw_backend_for_test(NULL, NULL);
    free(pt); free(ct); free(ct_ref); free(out);
}

int main(void) {
    if (sodium_init() < 0) return 1;
    run(KEM_CLASSICAL, "X25519");
    run(KEM_PQ, "ML-KEM-768");
    oversize();
    printf("\n%d / %d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}

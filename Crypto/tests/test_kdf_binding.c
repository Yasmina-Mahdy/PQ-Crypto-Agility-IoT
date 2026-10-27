/**
 * test_kdf_binding.c — Tests for the public-key binding in kdf_derive
 *
 * HKDF info = label || nonce_gw || nonce_peer || pk_gateway || pk_peer
 * (gateway first on both sides). Run for X25519 and ML-KEM-768 sizes, using
 * real KEM exchanges so pk_gateway is the actual kem_ct on the wire.
 *
 * Tests (per KEM mode):
 *   1. Both sides derive the same keys (enc/dec mirrored)
 *   2. Gateway and peer hold byte-identical kem_ct and server pk
 *   3. Swapping pk_gateway and pk_peer gives a different key
 *   4. Flipping one byte of kem_ct gives a different key
 *   5. Flipping one byte of server pk gives a different key
 *   6. Wrong pk order on one side -> aead_decrypt returns CRYPTO_ERR_AUTH
 *   7. NULL pk / length 0 / length > KYBER768_PK_SIZE -> CRYPTO_ERR_INVALID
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

static void make_ctx(session_ctx_t *ctx, kem_mode_t m) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->kem_mode = m;
    ctx->sig_mode = SIG_CLASSICAL;
    ctx->backend  = BACKEND_SW;
}

typedef struct {
    kem_mode_t mode;
    size_t     ct_len, pk_len;
    uint8_t    srv_pk[KYBER768_PK_SIZE];       /* server's own copy */
    uint8_t    srv_sk[KYBER768_SK_SIZE];
    uint8_t    gw_peer_pk[KYBER768_PK_SIZE];   /* gateway's saved copy of server pk */
    uint8_t    gw_ct[KYBER768_CT_SIZE];        /* gateway's own kem_ct */
    uint8_t    srv_gw_ct[KYBER768_CT_SIZE];    /* server's saved copy of kem_ct */
    uint8_t    gw_shared[32], srv_shared[32];
    uint8_t    n_gw[NONCE_SIZE], n_peer[NONCE_SIZE];
    int        ok;
} hs_t;

/* Run a real KEM exchange, "sending" buffers via memcpy as the wire would. */
static void do_handshake(hs_t *h, kem_mode_t mode) {
    memset(h, 0, sizeof(*h));
    h->mode   = mode;
    h->ct_len = (mode == KEM_PQ) ? KYBER768_CT_SIZE : X25519_CT_SIZE;
    h->pk_len = (mode == KEM_PQ) ? KYBER768_PK_SIZE : X25519_PK_SIZE;

    session_ctx_t gw, srv;
    make_ctx(&gw, mode);
    make_ctx(&srv, mode);

    uint8_t wire_pk[KYBER768_PK_SIZE], wire_ct[KYBER768_CT_SIZE];

    int ok = kem_keypair(&srv, h->srv_pk, h->srv_sk) == CRYPTO_OK;
    memcpy(wire_pk, h->srv_pk, h->pk_len);                    /* server -> gateway */
    memcpy(h->gw_peer_pk, wire_pk, h->pk_len);                /* gateway saves it */
    ok &= kem_encapsulate(&gw, wire_pk, h->gw_ct, h->gw_shared) == CRYPTO_OK;
    memcpy(wire_ct, h->gw_ct, h->ct_len);                     /* gateway -> server */
    memcpy(h->srv_gw_ct, wire_ct, h->ct_len);                 /* server saves it */
    ok &= kem_decapsulate(&srv, wire_ct, h->srv_sk, h->srv_shared) == CRYPTO_OK;
    ok &= generate_nonce(h->n_gw) == CRYPTO_OK;
    ok &= generate_nonce(h->n_peer) == CRYPTO_OK;
    h->ok = ok;
}

static int derive(session_ctx_t *c, kem_mode_t m, const hs_t *h, party_t party,
                  const uint8_t *shared,
                  const uint8_t *pk_g, size_t gl, const uint8_t *pk_p, size_t pl) {
    make_ctx(c, m);
    uint8_t s[32]; memcpy(s, shared, 32);
    uint8_t ng[NONCE_SIZE], np[NONCE_SIZE];
    memcpy(ng, h->n_gw, NONCE_SIZE); memcpy(np, h->n_peer, NONCE_SIZE);
    return kdf_derive(c, s, 32, ng, np, pk_g, gl, pk_p, pl, party);
}

static void run_mode(kem_mode_t mode, const char *name) {
    printf("\n=== %s ===\n", name);
    hs_t h;
    do_handshake(&h, mode);
    CHECK("handshake (real KEM) succeeded", h.ok);
    CHECK("KEM shared secrets agree", memcmp(h.gw_shared, h.srv_shared, 32) == 0);

    /* 2: what was sent equals what the other side saved */
    CHECK("gateway kem_ct == server's saved gw_kem_ct",
          memcmp(h.gw_ct, h.srv_gw_ct, h.ct_len) == 0);
    CHECK("server pk == gateway's saved peer_kem_pk",
          memcmp(h.srv_pk, h.gw_peer_pk, h.pk_len) == 0);

    /* 1: same keys both sides, mirrored */
    session_ctx_t gw, srv;
    int rg = derive(&gw,  mode, &h, PARTY_GATEWAY, h.gw_shared,
                    h.gw_ct, h.ct_len, h.gw_peer_pk, h.pk_len);
    int rs = derive(&srv, mode, &h, PARTY_PEER, h.srv_shared,
                    h.srv_gw_ct, h.ct_len, h.srv_pk, h.pk_len);
    CHECK("both kdf_derive OK", rg == CRYPTO_OK && rs == CRYPTO_OK);
    CHECK("gw.enc == srv.dec (key+iv)",
          memcmp(gw.aes_key_enc, srv.aes_key_dec, 32) == 0 &&
          memcmp(gw.iv_seed_enc, srv.iv_seed_dec, 12) == 0);
    CHECK("gw.dec == srv.enc (key+iv)",
          memcmp(gw.aes_key_dec, srv.aes_key_enc, 32) == 0 &&
          memcmp(gw.iv_seed_dec, srv.iv_seed_enc, 12) == 0);

    /* 3: swapped order differs (use equal lengths in X25519; in ML-KEM the
     * lengths swap with the buffers, which is what a real mixed-order bug does) */
    session_ctx_t sw;
    int rc = derive(&sw, mode, &h, PARTY_GATEWAY, h.gw_shared,
                    h.gw_peer_pk, h.pk_len, h.gw_ct, h.ct_len);
    CHECK("swapped pk order derives OK", rc == CRYPTO_OK);
    CHECK("swapped pk order -> different enc key",
          memcmp(gw.aes_key_enc, sw.aes_key_enc, 32) != 0);
    CHECK("swapped pk order -> different dec key",
          memcmp(gw.aes_key_dec, sw.aes_key_dec, 32) != 0);

    /* 4: flip one byte of kem_ct (first, middle, last) */
    size_t pos[3] = { 0, h.ct_len / 2, h.ct_len - 1 };
    for (int i = 0; i < 3; i++) {
        uint8_t ct2[KYBER768_CT_SIZE]; memcpy(ct2, h.gw_ct, h.ct_len);
        ct2[pos[i]] ^= 0x01;
        session_ctx_t f;
        derive(&f, mode, &h, PARTY_GATEWAY, h.gw_shared,
               ct2, h.ct_len, h.gw_peer_pk, h.pk_len);
        CHECK("kem_ct one-byte flip -> different enc key",
              memcmp(gw.aes_key_enc, f.aes_key_enc, 32) != 0);
        CHECK("kem_ct one-byte flip -> different dec key",
              memcmp(gw.aes_key_dec, f.aes_key_dec, 32) != 0);
    }

    /* 5: flip one byte of server pk */
    size_t ppos[3] = { 0, h.pk_len / 2, h.pk_len - 1 };
    for (int i = 0; i < 3; i++) {
        uint8_t pk2[KYBER768_PK_SIZE]; memcpy(pk2, h.gw_peer_pk, h.pk_len);
        pk2[ppos[i]] ^= 0x01;
        session_ctx_t f;
        derive(&f, mode, &h, PARTY_GATEWAY, h.gw_shared,
               h.gw_ct, h.ct_len, pk2, h.pk_len);
        CHECK("server pk one-byte flip -> different enc key",
              memcmp(gw.aes_key_enc, f.aes_key_enc, 32) != 0);
        CHECK("server pk one-byte flip -> different dec key",
              memcmp(gw.aes_key_dec, f.aes_key_dec, 32) != 0);
    }

    /* 6: correct order interoperates; wrong order on one side -> AUTH */
    {
        uint8_t pt[40], ctb[40 + AES_GCM_TAG_SIZE], out[64], ad[4] = {1,2,3,4};
        size_t ctl = 0, outl = 0;
        memset(pt, 0x5A, sizeof(pt));
        session_ctx_t g2, s_ok, s_bad;
        derive(&g2, mode, &h, PARTY_GATEWAY, h.gw_shared,
               h.gw_ct, h.ct_len, h.gw_peer_pk, h.pk_len);
        derive(&s_ok, mode, &h, PARTY_PEER, h.srv_shared,
               h.srv_gw_ct, h.ct_len, h.srv_pk, h.pk_len);
        /* server (wrongly) uses local-then-peer: its own pk first, then kem_ct */
        derive(&s_bad, mode, &h, PARTY_PEER, h.srv_shared,
               h.srv_pk, h.pk_len, h.srv_gw_ct, h.ct_len);

        CHECK("encrypt OK", aead_encrypt(&g2, pt, sizeof(pt), ctb, &ctl, ad, 4) == CRYPTO_OK);
        uint8_t ctb_copy[sizeof(ctb)]; memcpy(ctb_copy, ctb, sizeof(ctb));
        CHECK("correct order: decrypt OK and plaintext matches",
              aead_decrypt(&s_ok, ctb, ctl, out, &outl, ad, 4) == CRYPTO_OK &&
              outl == sizeof(pt) && memcmp(out, pt, sizeof(pt)) == 0);
        CHECK("wrong order on one side: decrypt -> CRYPTO_ERR_AUTH",
              aead_decrypt(&s_bad, ctb_copy, ctl, out, &outl, ad, 4) == CRYPTO_ERR_AUTH);
    }

    /* 7: input validation */
    {
        session_ctx_t c; make_ctx(&c, mode);
        uint8_t s[32] = {1};
        uint8_t big[KYBER768_PK_SIZE + 1] = {0};
        #define K(g,gl,p,pl) kdf_derive(&c, s, 32, h.n_gw, h.n_peer, g, gl, p, pl, PARTY_GATEWAY)
        CHECK("NULL pk_gateway -> INVALID",
              K(NULL, h.ct_len, h.srv_pk, h.pk_len) == CRYPTO_ERR_INVALID);
        CHECK("NULL pk_peer -> INVALID",
              K(h.gw_ct, h.ct_len, NULL, h.pk_len) == CRYPTO_ERR_INVALID);
        CHECK("pk_gateway_len 0 -> INVALID",
              K(h.gw_ct, 0, h.srv_pk, h.pk_len) == CRYPTO_ERR_INVALID);
        CHECK("pk_peer_len 0 -> INVALID",
              K(h.gw_ct, h.ct_len, h.srv_pk, 0) == CRYPTO_ERR_INVALID);
        CHECK("pk_gateway_len > KYBER768_PK_SIZE -> INVALID",
              K(big, KYBER768_PK_SIZE + 1, h.srv_pk, h.pk_len) == CRYPTO_ERR_INVALID);
        CHECK("pk_peer_len > KYBER768_PK_SIZE -> INVALID",
              K(h.gw_ct, h.ct_len, big, KYBER768_PK_SIZE + 1) == CRYPTO_ERR_INVALID);
        CHECK("pk_len == KYBER768_PK_SIZE accepted",
              K(big, KYBER768_PK_SIZE, big, KYBER768_PK_SIZE) == CRYPTO_OK);
        #undef K
    }
}

int main(void) {
    if (sodium_init() < 0) { fprintf(stderr, "libsodium init failed\n"); return 1; }
    run_mode(KEM_CLASSICAL, "X25519 (32 B ct / 32 B pk)");
    run_mode(KEM_PQ,        "ML-KEM-768 (1088 B ct / 1184 B pk)");
    printf("\n%d / %d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}

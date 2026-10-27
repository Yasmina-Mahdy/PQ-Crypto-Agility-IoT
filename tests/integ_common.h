/* integ_common.h — helpers shared by the integration tests (header-only, static). */
#ifndef INTEG_COMMON_H
#define INTEG_COMMON_H
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <sodium.h>
#include "crypto_api.h"

static int tests_run = 0, tests_passed = 0;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

static size_t ig_ct_len(kem_mode_t m) { return m == KEM_PQ ? KYBER768_CT_SIZE : X25519_CT_SIZE; }
static size_t ig_pk_len(kem_mode_t m) { return m == KEM_PQ ? KYBER768_PK_SIZE : X25519_PK_SIZE; }

static void ig_ctx(session_ctx_t *c, kem_mode_t m) {
    memset(c, 0, sizeof *c);
    c->kem_mode = m; c->sig_mode = SIG_CLASSICAL; c->backend = BACKEND_SW;
}

/* Everything both ends hold after a handshake (buffers as "sent" and as "saved"). */
typedef struct {
    kem_mode_t mode;
    uint8_t srv_pk[KYBER768_PK_SIZE], srv_sk[KYBER768_SK_SIZE];
    uint8_t ct[KYBER768_CT_SIZE];
    uint8_t shared_gw[32], shared_srv[32];
    uint8_t n_gw[NONCE_SIZE], n_peer[NONCE_SIZE];
} ig_hs_t;

/* Real KEM exchange + fresh nonces, no network. Returns 0 on success. */
static int ig_handshake(ig_hs_t *h, kem_mode_t mode) {
    session_ctx_t g, s;
    memset(h, 0, sizeof *h); h->mode = mode;
    ig_ctx(&g, mode); ig_ctx(&s, mode);
    if (kem_keypair(&s, h->srv_pk, h->srv_sk) != CRYPTO_OK) return -1;
    if (kem_encapsulate(&g, h->srv_pk, h->ct, h->shared_gw) != CRYPTO_OK) return -1;
    if (kem_decapsulate(&s, h->ct, h->srv_sk, h->shared_srv) != CRYPTO_OK) return -1;
    if (generate_nonce(h->n_gw) != CRYPTO_OK || generate_nonce(h->n_peer) != CRYPTO_OK) return -1;
    return 0;
}

/* Derive one side's keys, gateway-first pk order. */
static int ig_derive(session_ctx_t *c, const ig_hs_t *h, party_t p,
                     const uint8_t *pk_g, const uint8_t *pk_p) {
    uint8_t sec[32], ng[NONCE_SIZE], np[NONCE_SIZE];
    ig_ctx(c, h->mode);
    memcpy(sec, p == PARTY_GATEWAY ? h->shared_gw : h->shared_srv, 32);
    memcpy(ng, h->n_gw, NONCE_SIZE); memcpy(np, h->n_peer, NONCE_SIZE);
    return kdf_derive(c, sec, 32, ng, np, pk_g, ig_ct_len(h->mode), pk_p, ig_pk_len(h->mode), p);
}

static int ig_pair(session_ctx_t *gw, session_ctx_t *srv, const ig_hs_t *h) {
    return ig_derive(gw, h, PARTY_GATEWAY, h->ct, h->srv_pk) == CRYPTO_OK &&
           ig_derive(srv, h, PARTY_PEER, h->ct, h->srv_pk) == CRYPTO_OK ? 0 : -1;
}
#endif

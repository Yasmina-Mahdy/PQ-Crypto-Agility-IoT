/**
 * test_multi_thread.c — 8 sessions, one thread each, software backend.
 * Each thread owns one session pair (own KEM exchange, own nonces, own keys),
 * runs a round trip in both directions, and records a pristine receiver and one
 * ciphertext. Afterwards the main thread checks no cross-talk: a packet of
 * session i opened with the receiver of session j != i must fail (CRYPTO_ERR_AUTH).
 */
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include "integ_common.h"

#define N_SESS  8
#define PACKETS 300

typedef struct {
    int id; kem_mode_t mode;
    int ok;
    session_ctx_t pristine_rx;      /* gateway->server receiver, seq 0 */
    uint8_t first_ct[128]; size_t first_ct_len;
    uint64_t gw_enc, gw_dec, srv_enc, srv_dec;
    uint8_t keyfp[32];              /* gw.aes_key_enc */
} work_t;
static work_t W[N_SESS];

static void *worker(void *arg) {
    work_t *w = arg; w->ok = 0;
    ig_hs_t h; session_ctx_t gw, srv;
    if (ig_handshake(&h, w->mode) || ig_pair(&gw, &srv, &h)) return NULL;
    w->pristine_rx = srv; memcpy(w->keyfp, gw.aes_key_enc, 32);
    for (int i = 0; i < PACKETS; i++) {
        uint8_t pt[100], ct[116], out[100]; size_t cl, pl;
        memset(pt, w->id * 16 + (i & 15), sizeof pt);
        if (aead_encrypt(&gw, pt, sizeof pt, ct, &cl, (uint8_t *)&i, sizeof i) != CRYPTO_OK) return NULL;
        if (i == 0) { memcpy(w->first_ct, ct, cl); w->first_ct_len = cl; }
        if (aead_decrypt(&srv, ct, cl, out, &pl, (uint8_t *)&i, sizeof i) != CRYPTO_OK || pl != sizeof pt || memcmp(out, pt, pl)) return NULL;
        if (aead_encrypt(&srv, pt, sizeof pt, ct, &cl, (uint8_t *)&i, sizeof i) != CRYPTO_OK) return NULL;
        if (aead_decrypt(&gw, ct, cl, out, &pl, (uint8_t *)&i, sizeof i) != CRYPTO_OK || memcmp(out, pt, pl)) return NULL;
    }
    w->gw_enc = gw.seq_num_enc; w->gw_dec = gw.seq_num_dec; w->srv_enc = srv.seq_num_enc; w->srv_dec = srv.seq_num_dec;
    w->ok = 1; return NULL;
}

int main(void) {
    if (sodium_init() < 0) return 1;
    for (int pass = 0; pass < 2; pass++) {
        kem_mode_t mode = pass ? KEM_PQ : KEM_CLASSICAL;
        printf("\n=== %d threads, %s ===\n", N_SESS, pass ? "ML-KEM-768" : "X25519");
        pthread_t t[N_SESS];
        for (int i = 0; i < N_SESS; i++) { memset(&W[i], 0, sizeof W[i]); W[i].id = i; W[i].mode = mode; pthread_create(&t[i], NULL, worker, &W[i]); }
        for (int i = 0; i < N_SESS; i++) pthread_join(t[i], NULL);

        int all_ok = 1, seq_ok = 1, keys_distinct = 1;
        for (int i = 0; i < N_SESS; i++) {
            all_ok &= W[i].ok;
            seq_ok &= W[i].gw_enc == PACKETS && W[i].gw_dec == PACKETS && W[i].srv_enc == PACKETS && W[i].srv_dec == PACKETS;
            for (int j = i + 1; j < N_SESS; j++) keys_distinct &= memcmp(W[i].keyfp, W[j].keyfp, 32) != 0;
        }
        CHECK("every thread: 300 packets each way round-trip", all_ok);
        CHECK("each session's counters are exactly 300 (no shared state)", seq_ok);
        CHECK("all 8 sessions have distinct keys", keys_distinct);

        int cross_fail = 1, cross_untouched = 1;
        for (int i = 0; i < N_SESS; i++) for (int j = 0; j < N_SESS; j++) {
            if (i == j) continue;
            session_ctx_t rx = W[j].pristine_rx; uint8_t out[100]; size_t pl; int zero = 0;
            int rc = aead_decrypt(&rx, W[i].first_ct, W[i].first_ct_len, out, &pl, (uint8_t *)&zero, sizeof zero);
            cross_fail &= rc == CRYPTO_ERR_AUTH;
            cross_untouched &= rx.seq_num_dec == 0;
        }
        CHECK("session i's packet under session j's keys -> CRYPTO_ERR_AUTH (56 pairs)", cross_fail);
        CHECK("failed cross decrypt leaves seq_num_dec untouched", cross_untouched);
        session_ctx_t own = W[3].pristine_rx; uint8_t out[100]; size_t pl; int zero = 0;
        CHECK("own packet under own keys still decrypts",
              aead_decrypt(&own, W[3].first_ct, W[3].first_ct_len, out, &pl, (uint8_t *)&zero, sizeof zero) == CRYPTO_OK);
    }
    printf("\n%d / %d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}

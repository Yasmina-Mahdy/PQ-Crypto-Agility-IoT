/**
 * multi_session_stress.c — many concurrent sessions, SW backend (skeleton)
 *
 * 100 sessions x 50 packets in each direction, sent round-robin so that any
 * state shared between sessions would show up. Goes through the real
 * aead_encrypt / aead_decrypt (crypto_api -> HAL, BACKEND_SW). Keys are derived
 * deterministically from the session index, so a failure is reproducible.
 * Single-threaded on purpose (no pthreads yet).
 *
 * Checks:
 *   1. key isolation: every enc/dec key and every iv_seed differs from every
 *      other one (memcmp over all pairs)
 *   2. per-session seq_num: after the run each side's seq_num_enc / seq_num_dec
 *      is exactly PACKETS, regardless of what the other sessions did
 *   3. round trip: every packet decrypts to its plaintext in its own session
 *   4. cross-session decrypt: a packet of session i opened with the receiver of
 *      session j != i returns CRYPTO_ERR_AUTH and leaves j's seq_num_dec untouched,
 *      and j's real traffic continues to work afterwards
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#include "crypto_api.h"

#define SESSIONS 100
#define PACKETS  50
#define MAXPT    200

static int tests_run = 0, tests_passed = 0;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

typedef struct { session_ctx_t client, server; } session_t;   /* client.enc == server.dec and vice versa */
static session_t S[SESSIONS];

static void derive(uint8_t *out, size_t n, uint32_t session, uint32_t label) {
    uint8_t seed[randombytes_SEEDBYTES];
    memset(seed, 0, sizeof seed);
    memcpy(seed, &session, 4); memcpy(seed + 4, &label, 4);
    randombytes_buf_deterministic(out, n, seed);
}

static void make_session(session_t *s, uint32_t id) {
    memset(s, 0, sizeof *s);
    s->client.backend = s->server.backend = BACKEND_SW;
    derive(s->client.aes_key_enc, 32, id, 1); memcpy(s->server.aes_key_dec, s->client.aes_key_enc, 32);
    derive(s->client.iv_seed_enc, 12, id, 2); memcpy(s->server.iv_seed_dec, s->client.iv_seed_enc, 12);
    derive(s->server.aes_key_enc, 32, id, 3); memcpy(s->client.aes_key_dec, s->server.aes_key_enc, 32);
    derive(s->server.iv_seed_enc, 12, id, 4); memcpy(s->client.iv_seed_dec, s->server.iv_seed_enc, 12);
}

static size_t plen(int sess, int pkt, int dir) { return (size_t)((sess * 7 + pkt * 13 + dir * 5) % (MAXPT + 1)); }
static void   fill(uint8_t *b, size_t n, int sess, int pkt, int dir) { for (size_t i = 0; i < n; i++) b[i] = (uint8_t)(sess * 31 + pkt * 17 + dir * 3 + i); }

int main(void) {
    printf("=== multi_session_stress (%d sessions x %d packets x 2 directions, SW) ===\n", SESSIONS, PACKETS);
    if (sodium_init() < 0 || !crypto_aead_aes256gcm_is_available()) { printf("SKIP: AES-256-GCM not available\n"); return 0; }

    for (int i = 0; i < SESSIONS; i++) make_session(&S[i], (uint32_t)i);

    /* 1. key isolation over all pairs: 2 keys + 2 iv seeds per session */
    long pairs = 0; int collisions = 0;
    for (int i = 0; i < SESSIONS; i++)
        for (int d = 0; d < 2; d++) {
            const uint8_t *ki = d ? S[i].server.aes_key_enc : S[i].client.aes_key_enc;
            const uint8_t *si = d ? S[i].server.iv_seed_enc : S[i].client.iv_seed_enc;
            for (int j = i; j < SESSIONS; j++)
                for (int e = (j == i ? d + 1 : 0); e < 2; e++) {
                    const uint8_t *kj = e ? S[j].server.aes_key_enc : S[j].client.aes_key_enc;
                    const uint8_t *sj = e ? S[j].server.iv_seed_enc : S[j].client.iv_seed_enc;
                    pairs++;
                    if (!memcmp(ki, kj, 32)) collisions++;
                    if (!memcmp(si, sj, 12)) collisions++;
                }
        }
    printf("  (%ld key/iv_seed pairs compared)\n", pairs);
    CHECK("no two directions/sessions share a key or iv_seed", collisions == 0 && pairs == (long)(2 * SESSIONS) * (2 * SESSIONS - 1) / 2);

    /* 2 + 3. round-robin traffic, both directions */
    long roundtrip_ok = 0, roundtrip_total = 0;
    static uint8_t last_ct[SESSIONS][MAXPT + 16]; static size_t last_ct_len[SESSIONS];
    for (int p = 0; p < PACKETS; p++)
        for (int i = 0; i < SESSIONS; i++)
            for (int dir = 0; dir < 2; dir++) {
                session_ctx_t *tx = dir ? &S[i].server : &S[i].client, *rx = dir ? &S[i].client : &S[i].server;
                uint8_t pt[MAXPT + 1], ct[MAXPT + 16], out[MAXPT + 1], ad[4] = { (uint8_t)i, (uint8_t)p, (uint8_t)dir, 0x5A };
                size_t n = plen(i, p, dir), cl = 0, ol = 0;
                fill(pt, n, i, p, dir);
                roundtrip_total++;
                if (aead_encrypt(tx, pt, n, ct, &cl, ad, sizeof ad) == CRYPTO_OK && cl == n + 16 &&
                    aead_decrypt(rx, ct, cl, out, &ol, ad, sizeof ad) == CRYPTO_OK && ol == n && !memcmp(out, pt, n))
                    roundtrip_ok++;
                if (dir == 0 && p == PACKETS - 1) { memcpy(last_ct[i], ct, cl); last_ct_len[i] = cl; }
            }
    CHECK("every packet round-trips inside its own session", roundtrip_ok == roundtrip_total && roundtrip_total == 2L * SESSIONS * PACKETS);

    int seq_ok = 1;
    for (int i = 0; i < SESSIONS; i++)
        if (S[i].client.seq_num_enc != PACKETS || S[i].server.seq_num_dec != PACKETS ||
            S[i].server.seq_num_enc != PACKETS || S[i].client.seq_num_dec != PACKETS) seq_ok = 0;
    CHECK("each session: all four seq_num counters == packets sent (no cross-talk)", seq_ok);

    /* 4. cross-session decrypt, using the next packet of each session */
    int cross_auth = 0, cross_seq_kept = 0, recovery_ok = 0;
    for (int i = 0; i < SESSIONS; i++) {
        int j = (i + 1) % SESSIONS;
        uint8_t pt[32], ct[48], out[32], ad[4] = { (uint8_t)i, 0xEE, 0, 0x5A };
        size_t cl = 0, ol = 0;
        memset(pt, (uint8_t)i, sizeof pt);
        aead_encrypt(&S[i].client, pt, sizeof pt, ct, &cl, ad, sizeof ad);   /* i's next packet */
        uint64_t before = S[j].server.seq_num_dec;
        if (aead_decrypt(&S[j].server, ct, cl, out, &ol, ad, sizeof ad) == CRYPTO_ERR_AUTH) cross_auth++;
        if (S[j].server.seq_num_dec == before) cross_seq_kept++;
        /* its own receiver still accepts it */
        if (aead_decrypt(&S[i].server, ct, cl, out, &ol, ad, sizeof ad) == CRYPTO_OK && ol == sizeof pt && !memcmp(out, pt, ol)) recovery_ok++;
    }
    CHECK("cross-session decrypt returns CRYPTO_ERR_AUTH (all sessions)", cross_auth == SESSIONS);
    CHECK("a failed cross-session decrypt leaves seq_num_dec untouched", cross_seq_kept == SESSIONS);
    CHECK("the packet still decrypts in its own session afterwards", recovery_ok == SESSIONS);

    /* an old packet of session i must not open in another session either (replay across sessions) */
    int replay_blocked = 0;
    for (int i = 0; i < SESSIONS; i++) {
        int j = (i + 3) % SESSIONS; uint8_t out[MAXPT + 16]; size_t ol = 0; uint8_t ad[4] = { (uint8_t)i, (uint8_t)(PACKETS - 1), 0, 0x5A };
        if (aead_decrypt(&S[j].server, last_ct[i], last_ct_len[i], out, &ol, ad, sizeof ad) == CRYPTO_ERR_AUTH) replay_blocked++;
    }
    CHECK("last packet of each session is rejected by a different session", replay_blocked == SESSIONS);

    printf("\nResults: %d / %d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}

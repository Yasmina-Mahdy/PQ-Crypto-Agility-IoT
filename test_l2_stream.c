/*
 * test_l2_stream.c -- l2_stream over a lossy, duplicating in-memory link.
 *
 * Checks: both directions at once, byte-exact in-order delivery despite 30%
 * loss and 10% duplication, FIN, and peer-restart (new epoch) detection.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "session-management/l2_stream.h"
#include "tests/l2_test_hmac.h"

#define QMAX 256
typedef struct { uint8_t p[L2S_MAX_PKT]; size_t n; } pkt_t;

typedef struct {
    pkt_t   q[QMAX];
    int     head, tail;
    uint32_t *clock;
    int     loss_pct, dup_pct;
    int     capture;            /* keep a copy of the last tagged DATA frame sent (for replays) */
    pkt_t   last;
    long    sent_data;          /* DATA frames handed to the wire (before loss), first sends and retransmissions */
    long    sent_busy;          /* BUSY frames handed to the wire */
    pkt_t   last_any;           /* the last frame handed to the wire, whatever its type */
    long    sent_any;           /* frames handed to the wire, any type */
    int     delay_pct;          /* this % of frames is held back and released 10..2000 ms later (reordering) */
    pkt_t   held[QMAX];
    uint32_t held_until[QMAX];
    int     nheld;
} wire_t;

/* Queue one frame on the wire (no loss / duplication / delay here). */
static void wire_put(wire_t *w, const uint8_t *pkt, size_t len)
{
    int next = (w->tail + 1) % QMAX;
    if (next == w->head) return;                    /* wire full: counts as loss */
    memcpy(w->q[w->tail].p, pkt, len);
    w->q[w->tail].n = len;
    w->tail = next;
}

/* Held frames whose time has come join the wire, behind whatever was sent meanwhile. */
static void wire_release(wire_t *w)
{
    for (int i = 0; i < w->nheld; ) {
        if ((int32_t)(*w->clock - w->held_until[i]) >= 0) {
            wire_put(w, w->held[i].p, w->held[i].n);
            w->held[i] = w->held[w->nheld - 1];
            w->held_until[i] = w->held_until[w->nheld - 1];
            w->nheld--;
        } else {
            i++;
        }
    }
}

static int wire_send(void *ctx, const uint8_t *pkt, size_t len)
{
    wire_t *w = ctx;
    if (w->capture && (pkt[0] & L2S_TAGGED) && (pkt[0] & ~L2S_TAGGED) == L2S_DATA) {
        memcpy(w->last.p, pkt, len);
        w->last.n = len;
    }
    if ((pkt[0] & ~L2S_TAGGED) == L2S_DATA) w->sent_data++;
    if ((pkt[0] & ~L2S_TAGGED) == L2S_BUSY) w->sent_busy++;
    memcpy(w->last_any.p, pkt, len);
    w->last_any.n = len;
    w->sent_any++;
    if (rand() % 100 < w->loss_pct) return 0;
    int copies = (rand() % 100 < w->dup_pct) ? 2 : 1;
    while (copies--) {
        if (w->delay_pct && w->nheld < QMAX && rand() % 100 < w->delay_pct) {
            memcpy(w->held[w->nheld].p, pkt, len);
            w->held[w->nheld].n = len;
            w->held_until[w->nheld] = *w->clock + 10u * (uint32_t)(1 + rand() % 200);
            w->nheld++;
            continue;
        }
        wire_put(w, pkt, len);
    }
    return 0;
}
static uint32_t now_ms(void *ctx) { return *((wire_t *)ctx)->clock; }

/* A hand-built packet (header layout from l2_stream.h), as an attacker or a late frame would carry it. */
/* dst: the receiver's epoch (an on-path attacker copies it from any frame the receiver sent), 0 = unknown. */
static void mkpkt(uint8_t *p, uint8_t type, uint32_t epoch, uint32_t dst, uint16_t seq, const void *d, uint16_t n)
{
    p[0] = type;
    for (int i = 0; i < 4; i++) p[1 + i] = (uint8_t)(epoch >> (8 * i));
    for (int i = 0; i < 4; i++) p[5 + i] = (uint8_t)(dst >> (8 * i));
    p[9]  = (uint8_t)seq; p[10] = (uint8_t)(seq >> 8);
    p[11] = (uint8_t)n;   p[12] = (uint8_t)(n >> 8);
    if (n) memcpy(p + L2S_HDR_SIZE, d, n);
}

/* The same, tagged under `key` with counter `ctr` (a forger with the wrong key, or a test with the right one). */
static size_t mktagged(uint8_t *p, uint8_t type, uint32_t epoch, uint32_t dst, uint16_t seq, const void *d, uint16_t n,
                       const uint8_t key[32], uint32_t ctr)
{
    uint8_t mac[32];
    mkpkt(p, (uint8_t)(type | L2S_TAGGED), epoch, dst, seq, d, n);
    size_t body = L2S_HDR_SIZE + n;
    for (int i = 0; i < 4; i++) p[body + i] = (uint8_t)(ctr >> (8 * i));
    test_hmac_sha256(key, 32, p, body + L2S_CTR_SIZE, mac);
    memcpy(p + body + L2S_CTR_SIZE, mac, L2S_TAG_SIZE);
    return body + L2S_TRAILER;
}

static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FAIL: %s\n", msg); fails++; } else printf("ok:   %s\n", msg); } while (0)

/* l2s keeps one ctx for send+clock; here ctx = the wire it SENDS on. */
static void pump(l2s_t *a, wire_t *a2b, l2s_t *b, wire_t *b2a)
{
    if (a2b->nheld) wire_release(a2b);
    if (b2a->nheld) wire_release(b2a);
    while (a2b->head != a2b->tail) {
        l2s_input(b, a2b->q[a2b->head].p, a2b->q[a2b->head].n);
        a2b->head = (a2b->head + 1) % QMAX;
    }
    while (b2a->head != b2a->tail) {
        l2s_input(a, b2a->q[b2a->head].p, b2a->q[b2a->head].n);
        b2a->head = (b2a->head + 1) % QMAX;
    }
}

/* ── frame authentication (l2s_set_auth) ─────────────────────────────────── */

static uint32_t *g_clock;

static void run(l2s_t *a, wire_t *a2b, l2s_t *b, wire_t *b2a, int steps)
{
    for (int i = 0; i < steps; i++) { *g_clock += 10; l2s_tick(a); l2s_tick(b); pump(a, a2b, b, b2a); }
}

/* len bytes a -> b, read on b: 1 = all arrived, intact. */
static int transfer(l2s_t *a, wire_t *a2b, l2s_t *b, wire_t *b2a, const uint8_t *src, size_t len, uint8_t *dst)
{
    size_t off = 0, got = 0;
    for (long i = 0; i < 400000 && got < len && !a->dead && !b->dead; i++) {
        if (off < len) off += l2s_write(a, src + off, len - off);
        *g_clock += 10; l2s_tick(a); l2s_tick(b); pump(a, a2b, b, b2a);
        got += l2s_read(b, dst + got, len - got);
    }
    return got == len && memcmp(src, dst, len) == 0;
}

static void auth_tests(uint32_t *clock)
{
    g_clock = clock;
    CHECK(test_hmac_selftest(), "auth: the test HMAC-SHA256 matches RFC 4231");

    /* G = the gateway (sends the last handshake message), D = the device. Keys per direction. */
    static const uint8_t k_gd[32] = { 0x11 }, k_dg[32] = { 0x22 }, wrong[32] = { 0x33 };
    static wire_t gd, dg;                         /* gd: what G sends; dg: what D sends */
    static l2s_t G, D;
    static uint8_t src[20000], dst[20000];
    for (size_t i = 0; i < sizeof src; i++) src[i] = (uint8_t)(i * 11 + 3);
    gd.clock = dg.clock = clock;
    gd.loss_pct = dg.loss_pct = 20;
    gd.dup_pct  = dg.dup_pct  = 5;
    l2s_init(&G, wire_send, now_ms, &gd, 0xA0000001u);
    l2s_init(&D, wire_send, now_ms, &dg, 0xB0000002u);

    /* The handshake, as the real code switches on: hellos and D's key exchange (no keys yet) ... */
    CHECK(transfer(&D, &dg, &G, &gd, src, 3000, dst), "auth: before the keys, the hellos / key exchange go through");
    /* ... G sends its key exchange and installs the keys right after (it tags once D does) ... */
    l2s_set_auth(&G, test_hmac_sha256, k_gd, k_dg, 0);
    CHECK(transfer(&G, &gd, &D, &dg, src, 1100, dst) && !G.auth_tx,
          "auth: G's key exchange still reaches D, which has no keys yet (G does not tag yet)");
    /* ... D derives on reading it and tags at once. Then the certificates, one each way. */
    l2s_set_auth(&D, test_hmac_sha256, k_dg, k_gd, 1);
    CHECK(transfer(&D, &dg, &G, &gd, src, 2500, dst) && l2s_authenticated(&G),
          "auth: D's certificate can only arrive in tagged frames: G requires tags from then on");
    CHECK(transfer(&G, &gd, &D, &dg, src, 2500, dst) && l2s_authenticated(&D),
          "auth: G's certificate goes out tagged: D requires tags too -- both before any Finished");
    run(&G, &gd, &D, &dg, 300);
    CHECK(l2s_authenticated(&G) && l2s_authenticated(&D) && G.auth_tx && D.auth_tx,
          "auth: both sides switch to tagged frames and require them");
    CHECK(transfer(&D, &dg, &G, &gd, src, sizeof src, dst) && transfer(&G, &gd, &D, &dg, src, sizeof src, dst),
          "auth: 20000 bytes each way over 20% loss + 5% duplication, every frame tagged");

    /* Forgeries against the authenticated G. Lossless from here, so "G sent nothing" is visible. */
    gd.loss_pct = dg.loss_pct = gd.dup_pct = dg.dup_pct = 0;
    run(&G, &gd, &D, &dg, 20);
    uint8_t pk[L2S_MAX_PKT];
    uint32_t pe = G.peer_epoch;
    size_t rl = G.rx_len;
    uint16_t rexp = G.rx_expected, tseq = G.tx_seq;
    int sent = gd.tail;
    mkpkt(pk, L2S_DATA, D.epoch, G.epoch, G.rx_expected, "EVIL", 4);  l2s_input(&G, pk, L2S_HDR_SIZE + 4);
    mkpkt(pk, L2S_HELLO, 0xDEAD0001u, G.epoch, 0, NULL, 0);           l2s_input(&G, pk, L2S_HDR_SIZE);
    mkpkt(pk, L2S_DATA, 0xDEAD0002u, G.epoch, 0, "EVIL", 4);          l2s_input(&G, pk, L2S_HDR_SIZE + 4);
    mkpkt(pk, L2S_ACK, D.epoch, G.epoch, (uint16_t)(G.tx_seq + 1), NULL, 0); l2s_input(&G, pk, L2S_HDR_SIZE);
    CHECK(G.peer_epoch == pe && !l2s_take_reset(&G) && G.rx_len == rl && G.rx_expected == rexp &&
          G.tx_seq == tseq && gd.tail == sent,
          "auth: untagged forgeries (data, a new epoch = 'I restarted', an ACK) change nothing");

    size_t n = mktagged(pk, L2S_DATA, D.epoch, G.epoch, G.rx_expected, "EVIL", 4, wrong, 0x7FFFFFF0u);
    l2s_input(&G, pk, n);
    n = mktagged(pk, L2S_HELLO, 0xDEAD0003u, G.epoch, 0, NULL, 0, wrong, 0x7FFFFFF1u);
    l2s_input(&G, pk, n);
    CHECK(G.peer_epoch == pe && !l2s_take_reset(&G) && G.rx_len == rl && G.rx_expected == rexp && gd.tail == sent,
          "auth: frames tagged with the wrong key change nothing");

    /* Replay: a genuine tagged DATA frame of D, captured on the wire, delivered a second time. */
    dg.capture = 1;
    CHECK(transfer(&D, &dg, &G, &gd, (const uint8_t *)"abc", 3, dst), "auth: a genuine tagged frame is delivered");
    dg.capture = 0;
    run(&G, &gd, &D, &dg, 5);
    uint32_t c0 = G.rx_ctr;
    sent = gd.tail;
    rl = G.rx_len;
    l2s_input(&G, dg.last.p, dg.last.n);
    CHECK(dg.last.n > 0 && G.rx_ctr == c0 && gd.tail == sent && G.rx_len == rl,
          "auth: replaying it is ignored (its counter is not new; not even re-ACKed)");

    static l2s_t N; static wire_t nw;
    nw.clock = clock;
    l2s_init(&N, wire_send, now_ms, &nw, 0x0C0C0C0Cu);
    l2s_input(&N, dg.last.p, dg.last.n);
    CHECK(!N.peer_known && N.rx_len == 0, "auth: a stream without keys ignores tagged frames (another session's)");

    /* Control: the check really is the tag. The same forged frame under the RIGHT key is accepted. */
    n = mktagged(pk, L2S_DATA, D.epoch, G.epoch, G.rx_expected, "GOOD", 4, k_dg, G.rx_ctr + 1);
    l2s_input(&G, pk, n);
    CHECK(G.rx_len == rl + 4, "auth: control -- the same frame tagged with the right key is accepted");

    /* D really restarts: new epoch, no keys, untagged frames. G cannot tell that from a forgery, so it
     * keeps the session (no reset) and notices the silence instead. */
    pe = G.peer_epoch;
    l2s_init(&D, wire_send, now_ms, &dg, 0xB0000003u);
    uint32_t t0 = *clock;
    for (int i = 0; i < 1000 && !G.dead; i++) { *clock += 10; l2s_tick(&G); l2s_tick(&D); pump(&G, &gd, &D, &dg); }
    CHECK(!l2s_take_reset(&G) && G.peer_epoch == pe, "auth: the peer's real restart (untagged, new epoch) does not reset G");
    CHECK(G.dead && *clock - t0 <= L2S_IDLE_DEAD_MS + 100, "auth: ...G's old session ends by silence within L2S_IDLE_DEAD_MS");
    CHECK(!D.peer_known, "auth: ...and the restarted D ignores G's tagged frames meanwhile");

    /* A peer built without frame authentication never tags: the session stays unauthenticated and works. */
    static l2s_t G2, D2; static wire_t g2, d2;
    g2.clock = d2.clock = clock;
    l2s_init(&G2, wire_send, now_ms, &g2, 0xA0000011u);
    l2s_init(&D2, wire_send, now_ms, &d2, 0xB0000012u);
    run(&G2, &g2, &D2, &d2, 10);
    l2s_set_auth(&G2, test_hmac_sha256, k_gd, k_dg, 0);
    CHECK(transfer(&D2, &d2, &G2, &g2, src, 5000, dst) && transfer(&G2, &g2, &D2, &d2, src, 5000, dst) &&
          !l2s_authenticated(&G2) && !G2.auth_tx,
          "auth: a peer that never tags keeps working, unauthenticated (as before)");
}

/* ── 1.4: receiver full -> "alive but full" (L2S_BUSY) + sender exponential backoff ── */

static void step1(l2s_t *a, wire_t *a2b, l2s_t *b, wire_t *b2a)
{
    *g_clock += 10; l2s_tick(a); l2s_tick(b); pump(a, a2b, b, b2a);
}

/* A writes len bytes to B; B does not read for pause_ms (A keeps writing as space frees), then
 * reads everything. Results for the report in *r. */
typedef struct {
    int      intact, a_dead, b_dead;
    long     pause_data;        /* DATA frames A sent during the pause */
    long     pause_retx;        /* ...of which retransmissions of a segment B did not take */
    long     pause_busy;        /* BUSY frames B sent during the pause */
    uint32_t pause_max_rto;     /* largest A.rto_ms seen during the pause */
    uint32_t resume_ms;         /* reader starts -> B takes the next segment (-1: never) */
    uint32_t first_busy_ms;     /* A.busy_since_ms at its first BUSY (0: none) */
    uint32_t dead_at_ms;        /* clock when A became dead (0: never) */
} busy_res_t;

static void busy_run(l2s_t *A, wire_t *a2b, l2s_t *B, wire_t *b2a,
                     const uint8_t *src, size_t len, uint8_t *dst, uint32_t pause_ms, busy_res_t *r)
{
    memset(r, 0, sizeof *r);
    r->resume_ms = (uint32_t)-1;
    size_t off = 0, got = 0;
    uint32_t t0 = *g_clock;
    long d0 = a2b->sent_data, b0 = b2a->sent_busy;
    uint16_t e0 = B->rx_expected;

    /* pause: B never reads */
    while (*g_clock - t0 < pause_ms && !A->dead) {
        if (off < len) off += l2s_write(A, src + off, len - off);
        step1(A, a2b, B, b2a);
        if (A->rto_ms > r->pause_max_rto) r->pause_max_rto = A->rto_ms;
        if (!r->first_busy_ms && A->busy_since_ms) r->first_busy_ms = A->busy_since_ms;
    }
    if (A->dead) r->dead_at_ms = *g_clock;
    r->pause_data = a2b->sent_data - d0;
    /* first sends = segments B took + the one still in flight; the rest are retransmissions */
    r->pause_retx = r->pause_data - (long)(uint16_t)(B->rx_expected - e0) - ((A->tx_inflight || A->tx_fin_inflight) ? 1 : 0);
    r->pause_busy = b2a->sent_busy - b0;

    /* B reads again */
    uint32_t t1 = *g_clock;
    uint16_t e1 = B->rx_expected;
    for (long i = 0; i < 400000 && got < len && !A->dead && !B->dead; i++) {
        if (off < len) off += l2s_write(A, src + off, len - off);
        step1(A, a2b, B, b2a);
        got += l2s_read(B, dst + got, len - got);
        if (r->resume_ms == (uint32_t)-1 && B->rx_expected != e1) r->resume_ms = *g_clock - t1;
    }
    for (int i = 0; i < 50 && !A->dead; i++) step1(A, a2b, B, b2a);   /* let the last ACK land */
    if (A->dead && !r->dead_at_ms) r->dead_at_ms = *g_clock;
    r->intact = got == len && memcmp(src, dst, len) == 0;
    r->a_dead = A->dead;
    r->b_dead = B->dead;
}

static void busy_tests(uint32_t *clock)
{
    g_clock = clock;
    static uint8_t src[12000], dst[12000];
    for (size_t i = 0; i < sizeof src; i++) src[i] = (uint8_t)(i * 17 + 9);
    char msg[256];
    busy_res_t r;

    /* 1. lossless, B paused 10 s */
    {
        static wire_t a2b, b2a; static l2s_t A, B;
        memset(&a2b, 0, sizeof a2b); memset(&b2a, 0, sizeof b2a);
        a2b.clock = b2a.clock = clock;
        l2s_init(&A, wire_send, now_ms, &a2b, 0xB0B00001u);
        l2s_init(&B, wire_send, now_ms, &b2a, 0xB0B00002u);
        run(&A, &a2b, &B, &b2a, 10);
        busy_run(&A, &a2b, &B, &b2a, src, sizeof src, dst, 10000, &r);
        printf("      [1.4] 10 s pause, lossless: A sent %ld DATA frames during the pause, %ld of them "
               "retransmissions (a fixed %d ms timer: ~%d); B sent %ld BUSY; max rto %u ms; "
               "delivery resumed %u ms after the reader read\n",
               r.pause_data, r.pause_retx, L2S_RTO_MS, 10000 / L2S_RTO_MS, r.pause_busy,
               r.pause_max_rto, r.resume_ms);
        CHECK(r.intact, "busy: 12000 bytes intact after the reader paused 10 s (lossless)");
        CHECK(!r.a_dead && !r.b_dead, "busy: a reader paused 10 s does not get the link declared dead (was: dead after ~6 s)");
        CHECK(A.busy_count > 0 && r.pause_busy > 0, "busy: the full receiver answered with L2S_BUSY and the sender accepted it");
        snprintf(msg, sizeof msg, "busy: exponential backoff -- %ld retransmissions in a 10 s pause (<= 12; a fixed timer sends ~%d)",
                 r.pause_retx, 10000 / L2S_RTO_MS);
        CHECK(r.pause_retx >= 1 && r.pause_retx <= 12, msg);
        CHECK(r.pause_max_rto == L2S_BUSY_RTO_MAX_MS, "busy: the backoff reaches its cap L2S_BUSY_RTO_MAX_MS and no further");
        snprintf(msg, sizeof msg, "busy: delivery resumes within L2S_BUSY_RTO_MAX_MS after the reader reads (%u ms)", r.resume_ms);
        CHECK(r.resume_ms <= L2S_BUSY_RTO_MAX_MS + 20, msg);
        CHECK(A.rto_ms == L2S_RTO_MS && A.busy_since_ms == 0,
              "busy: after the transfer the sender is back to the normal timer (rto_ms = L2S_RTO_MS, not busy)");
    }

    /* 2. lossless, B paused 70 s: the sender gives up after L2S_BUSY_MAX_MS */
    {
        static wire_t a2b, b2a; static l2s_t A, B;
        memset(&a2b, 0, sizeof a2b); memset(&b2a, 0, sizeof b2a);
        a2b.clock = b2a.clock = clock;
        l2s_init(&A, wire_send, now_ms, &a2b, 0xB0B00011u);
        l2s_init(&B, wire_send, now_ms, &b2a, 0xB0B00012u);
        run(&A, &a2b, &B, &b2a, 10);
        busy_run(&A, &a2b, &B, &b2a, src, sizeof src, dst, 70000, &r);
        uint32_t after = r.dead_at_ms && r.first_busy_ms ? r.dead_at_ms - r.first_busy_ms : 0;
        printf("      [1.4] 70 s pause: A dead %u ms after its first BUSY (%ld BUSY received in total)\n",
               after, (long)A.busy_count);
        CHECK(r.a_dead && r.dead_at_ms, "busy: a reader stuck for 70 s gets the sender to give up (dead)");
        snprintf(msg, sizeof msg, "busy: ...between 60 s and 63 s after the first BUSY (%u ms)", after);
        CHECK(after >= L2S_BUSY_MAX_MS && after <= L2S_BUSY_MAX_MS + 3000, msg);
    }

    /* 3. 20% loss + 5% duplication, frame authentication on, B paused 10 s */
    {
        static const uint8_t k_ab[32] = { 0x44 }, k_ba[32] = { 0x55 };
        static wire_t a2b, b2a; static l2s_t A, B;
        memset(&a2b, 0, sizeof a2b); memset(&b2a, 0, sizeof b2a);
        a2b.clock = b2a.clock = clock;
        a2b.loss_pct = b2a.loss_pct = 20;
        a2b.dup_pct  = b2a.dup_pct  = 5;
        l2s_init(&A, wire_send, now_ms, &a2b, 0xB0B00021u);
        l2s_init(&B, wire_send, now_ms, &b2a, 0xB0B00022u);
        l2s_set_auth(&A, test_hmac_sha256, k_ab, k_ba, 1);
        l2s_set_auth(&B, test_hmac_sha256, k_ba, k_ab, 1);
        run(&A, &a2b, &B, &b2a, 50);
        busy_run(&A, &a2b, &B, &b2a, src, sizeof src, dst, 10000, &r);
        printf("      [1.4] 10 s pause, 20%% loss + 5%% dup, authenticated: %ld DATA frames during the pause "
               "(%ld retransmissions), %ld BUSY sent, resumed after %u ms\n",
               r.pause_data, r.pause_retx, r.pause_busy, r.resume_ms);
        CHECK(l2s_authenticated(&A) && l2s_authenticated(&B), "busy: (lossy run) both sides require tags, BUSY travels tagged");
        CHECK(r.intact && !r.a_dead && !r.b_dead && A.busy_count > 0,
              "busy: 12000 bytes intact, nobody dead, after a 10 s pause over 20% loss + 5% duplication with frame auth on");
    }

    /* 4. the receiver's side, frame by frame */
    {
        static wire_t a2b, b2a; static l2s_t A, B;
        memset(&a2b, 0, sizeof a2b); memset(&b2a, 0, sizeof b2a);
        a2b.clock = b2a.clock = clock;
        l2s_init(&B, wire_send, now_ms, &b2a, 0xB0B00032u);
        const uint32_t ea = 0xB0B00031u;
        static uint8_t pk[L2S_MAX_PKT], seg[L2S_MSS];
        memset(seg, 0x5A, sizeof seg);
        uint16_t q = 0;
        while (L2S_RX_CAP - B.rx_len >= L2S_MSS) {            /* fill B's receive buffer */
            mkpkt(pk, L2S_DATA, ea, B.epoch, q++, seg, L2S_MSS);
            l2s_input(&B, pk, L2S_HDR_SIZE + L2S_MSS);
        }
        size_t rl = B.rx_len;
        uint16_t rexp = B.rx_expected;
        long busy0 = b2a.sent_busy;
        mkpkt(pk, L2S_DATA, ea, B.epoch, q, seg, L2S_MSS);
        l2s_input(&B, pk, L2S_HDR_SIZE + L2S_MSS);
        const uint8_t *f = b2a.last_any.p;
        CHECK(b2a.sent_busy == busy0 + 1 && (f[0] & ~L2S_TAGGED) == L2S_BUSY &&
              (uint16_t)(f[9] | (f[10] << 8)) == rexp && b2a.last_any.n == L2S_HDR_SIZE && (uint16_t)(f[11] | (f[12] << 8)) == 0,
              "busy: a full receiver answers an in-sequence DATA with one L2S_BUSY, seq = rx_expected, no data");
        CHECK(B.rx_expected == rexp && B.rx_len == rl, "busy: ...and does not take the segment (rx_expected, rx_len unchanged)");
        mkpkt(pk, L2S_DATA, ea, B.epoch, (uint16_t)(q - 1), seg, L2S_MSS);   /* a duplicate of a segment it already has */
        l2s_input(&B, pk, L2S_HDR_SIZE + L2S_MSS);
        CHECK((b2a.last_any.p[0] & ~L2S_TAGGED) == L2S_ACK && b2a.sent_busy == busy0 + 1,
              "busy: a duplicate of an earlier segment is still ACKed, not answered with BUSY");
        uint8_t tmp[L2S_MSS];
        l2s_read(&B, tmp, sizeof tmp);
        mkpkt(pk, L2S_DATA, ea, B.epoch, q, seg, L2S_MSS);             /* the retransmission, after the reader read */
        l2s_input(&B, pk, L2S_HDR_SIZE + L2S_MSS);
        CHECK((b2a.last_any.p[0] & ~L2S_TAGGED) == L2S_ACK && B.rx_expected == (uint16_t)(rexp + 1),
              "busy: once the reader read, the retransmitted segment is taken and ACKed");

        /* the sender's side: only a BUSY for the in-flight seq counts */
        l2s_init(&A, wire_send, now_ms, &a2b, ea);
        mkpkt(pk, L2S_HELLO, 0xB0B00032u, A.epoch, 0, NULL, 0);
        l2s_input(&A, pk, L2S_HDR_SIZE);
        l2s_write(&A, seg, 100);
        l2s_tick(&A);                                         /* segment 0 in flight */
        mkpkt(pk, L2S_BUSY, 0xB0B00032u, A.epoch, 7, NULL, 0);
        l2s_input(&A, pk, L2S_HDR_SIZE);
        CHECK(A.busy_count == 0 && A.rto_ms == L2S_RTO_MS && A.busy_since_ms == 0,
              "busy: a BUSY for another seq (stale) is ignored by the sender");
        mkpkt(pk, L2S_BUSY, 0xB0B00032u, A.epoch, 0, NULL, 0);
        l2s_input(&A, pk, L2S_HDR_SIZE);
        CHECK(A.busy_count == 1 && A.rto_ms == 2 * L2S_RTO_MS && A.busy_since_ms != 0,
              "busy: a BUSY for the in-flight seq doubles the retransmit wait");
        mkpkt(pk, L2S_ACK, 0xB0B00032u, A.epoch, 1, NULL, 0);
        l2s_input(&A, pk, L2S_HDR_SIZE);
        CHECK(A.rto_ms == L2S_RTO_MS && A.busy_since_ms == 0 && A.tx_len == 0,
              "busy: the ACK resets the wait to L2S_RTO_MS");
    }
}

/* ── 1.3: the 16-bit seq wraps around ─────────────────────────────────────── */

/* n one-byte segments A -> B (a byte is written only when A's queue is empty, so every segment
 * carries exactly one byte); returns the number of bytes B received out of place. */
static long wrap_run(l2s_t *A, wire_t *a2b, l2s_t *B, wire_t *b2a, long n, long *got_out)
{
    long w = 0, got = 0, bad = 0;
    for (long i = 0; i < 4000000 && got < n && !A->dead && !B->dead; i++) {
        if (w < n && A->tx_len == 0) { uint8_t c = (uint8_t)(w * 31); w += (long)l2s_write(A, &c, 1); }
        step1(A, a2b, B, b2a);
        uint8_t c;
        while (l2s_read(B, &c, 1) == 1) { if (c != (uint8_t)(got * 31)) bad++; got++; }
    }
    *got_out = got;
    return bad;
}

static void wrap_tests(uint32_t *clock)
{
    g_clock = clock;
    enum { NSEG = 70000 };
    char msg[256];
    for (int authed = 0; authed <= 1; authed++) {
        static const uint8_t k_ab[32] = { 0x66 }, k_ba[32] = { 0x77 };
        static wire_t a2b, b2a; static l2s_t A, B;
        memset(&a2b, 0, sizeof a2b); memset(&b2a, 0, sizeof b2a);
        a2b.clock = b2a.clock = clock;
        a2b.loss_pct = b2a.loss_pct = 10;
        a2b.dup_pct  = b2a.dup_pct  = 5;
        l2s_init(&A, wire_send, now_ms, &a2b, 0xC0C00001u + (uint32_t)authed);
        l2s_init(&B, wire_send, now_ms, &b2a, 0xC0C00011u + (uint32_t)authed);
        if (authed) {
            l2s_set_auth(&A, test_hmac_sha256, k_ab, k_ba, 1);
            l2s_set_auth(&B, test_hmac_sha256, k_ba, k_ab, 1);
        }
        run(&A, &a2b, &B, &b2a, 20);
        long got = 0, bad = wrap_run(&A, &a2b, &B, &b2a, NSEG, &got);
        for (int i = 0; i < 50; i++) step1(&A, &a2b, &B, &b2a);
        printf("      [1.3] %s: %ld one-byte segments, %ld DATA frames sent, A.tx_seq now %u (wrapped), "
               "B.rx_expected %u, %ld bytes out of place%s\n",
               authed ? "authenticated" : "unauthenticated", got, a2b.sent_data, A.tx_seq, B.rx_expected, bad,
               authed ? "" : "");
        if (authed) printf("      [1.3] frame counters: A.tx_ctr %u, B.rx_ctr %u (both past 65536)\n", A.tx_ctr, B.rx_ctr);
        snprintf(msg, sizeof msg, "wrap (%s): %d one-byte segments over 10%% loss + 5%% dup, every byte in order across the 16-bit seq wrap",
                 authed ? "authenticated" : "unauthenticated", NSEG);
        CHECK(got == NSEG && bad == 0 && !A.dead && !B.dead, msg);
        snprintf(msg, sizeof msg, "wrap (%s): seq really wrapped (tx_seq = rx_expected = %d mod 65536, %ld DATA frames > 65536)",
                 authed ? "authenticated" : "unauthenticated", NSEG % 65536, a2b.sent_data);
        CHECK(A.tx_seq == (uint16_t)NSEG && B.rx_expected == (uint16_t)NSEG && a2b.sent_data > 65536, msg);
        if (authed)
            CHECK(A.tx_ctr > 65536u && B.rx_ctr > 65536u && l2s_authenticated(&B),
                  "wrap (authenticated): the 32-bit frame counter also passed 65536 and the tags kept checking");
    }
}

/* ── 1.1: frames of the peer's previous run, delivered late and out of order ── */

/* len bytes a -> b like transfer(); counts every reset `watch` reports while it runs.
 * 1 = all arrived intact, 0 = stopped early (someone dead) but every byte so far was right,
 * -1 = a wrong byte was delivered. */
static int xfer(l2s_t *a, wire_t *a2b, l2s_t *b, wire_t *b2a, const uint8_t *src, size_t len, uint8_t *dst,
                l2s_t *watch, int *resets)
{
    size_t off = 0, got = 0;
    for (long i = 0; i < 400000 && got < len && !a->dead && !b->dead; i++) {
        if (off < len) off += l2s_write(a, src + off, len - off);
        *g_clock += 10; l2s_tick(a); l2s_tick(b); pump(a, a2b, b, b2a);
        if (l2s_take_reset(watch)) (*resets)++;
        got += l2s_read(b, dst + got, len - got);
    }
    if (memcmp(src, dst, got) != 0) return -1;
    return got == len;
}

static void stale_reorder_tests(uint32_t *clock)
{
    g_clock = clock;
    static uint8_t src[6000], dst[6000];
    for (size_t i = 0; i < sizeof src; i++) src[i] = (uint8_t)(i * 5 + 77);
    int seeds = 200, one_reset = 0, intact = 0, a2b_wrong = 0, b2a_wrong = 0, stalled = 0, hung = 0, late_seen = 0;
    long late_total = 0;
    char msg[256];
    for (int seed = 1; seed <= seeds; seed++) {
        srand((unsigned)seed);
        static wire_t a2b, b2a; static l2s_t A, B;
        memset(&a2b, 0, sizeof a2b); memset(&b2a, 0, sizeof b2a);
        a2b.clock = b2a.clock = clock;
        a2b.loss_pct = b2a.loss_pct = 10;
        a2b.dup_pct  = b2a.dup_pct  = 5;
        a2b.delay_pct = b2a.delay_pct = 10;
        uint32_t e1 = 0x51000000u + (uint32_t)seed, e2 = 0x52000000u + (uint32_t)seed;
        l2s_init(&A, wire_send, now_ms, &a2b, e1);
        l2s_init(&B, wire_send, now_ms, &b2a, 0x53000000u + (uint32_t)seed);
        int r = 0;
        int ok = xfer(&A, &a2b, &B, &b2a, src, 3000, dst, &B, &r) == 1;
        ok &= xfer(&B, &b2a, &A, &a2b, src, 3000, dst, &B, &r) == 1;
        /* A restarts (no FIN) while frames of its first run are still held on the wire. The new
         * run's data differs from the old run's, so a stale segment delivered as new would show. */
        int held_old = a2b.nheld + b2a.nheld;
        late_total += held_old;
        if (held_old) late_seen++;
        l2s_init(&A, wire_send, now_ms, &a2b, e2);
        int resets = 0, x[3];
        x[0] = xfer(&A, &a2b, &B, &b2a, src + 1, sizeof src - 1, dst, &B, &resets);     /* A -> B */
        x[1] = xfer(&B, &b2a, &A, &a2b, src + 7, 2000, dst, &B, &resets);               /* B -> A */
        for (int i = 0; i < 300 && !A.dead && !B.dead; i++) {   /* 3 s more: every held frame is released */
            step1(&A, &a2b, &B, &b2a);
            if (l2s_take_reset(&B)) resets++;
        }
        x[2] = xfer(&A, &a2b, &B, &b2a, src + 100, 3000, dst, &B, &resets);             /* A -> B again */
        /* a stall must end in `dead` (detected), never hang */
        for (int i = 0; i < 1000 && (x[0] == 0 || x[1] == 0 || x[2] == 0) && !A.dead && !B.dead; i++)
            step1(&A, &a2b, &B, &b2a);
        int done = x[0] == 1 && x[1] == 1 && x[2] == 1;
        if (ok && resets == 1 && B.peer_epoch == e2) one_reset++;
        if (x[0] < 0 || x[2] < 0) a2b_wrong++;
        if (x[1] < 0) b2a_wrong++;
        if (ok && done && !A.dead && !B.dead) intact++;
        else if (A.dead || B.dead) stalled++;
        else if (!done && x[0] >= 0 && x[1] >= 0 && x[2] >= 0) hung++;
        if (!(ok && done && resets == 1 && !A.dead && !B.dead))
            printf("      [1.1] seed %d: setup %d, new run A->B %d, B->A %d, A->B %d (1 intact, 0 stopped, -1 wrong bytes), "
                   "resets %d, dead A %d B %d, old frames held %d\n", seed, ok, x[0], x[1], x[2], resets, A.dead, B.dead, held_old);
    }
    printf("      [1.1] %d seeds: %d with old-run frames still held at the restart (%ld frames in total); exactly one reset "
           "in %d; wrong bytes A->B in %d, B->A in %d; all intact in %d; stalled and declared dead in %d; hung in %d\n",
           seeds, late_seen, late_total, one_reset, a2b_wrong, b2a_wrong, intact, stalled, hung);
    snprintf(msg, sizeof msg, "stale (reordering, %d seeds): B reports exactly one reset for A's restart, never again for A's late old-run frames", seeds);
    CHECK(one_reset == seeds, msg);
    snprintf(msg, sizeof msg, "stale (reordering, %d seeds): A's old-run frames never put a wrong byte into B's new stream", seeds);
    CHECK(a2b_wrong == 0, msg);
    /* The other direction (finding 2, fixed by the dst field): B did not restart, so its late
     * frames to A's PREVIOUS run carry B's unchanged epoch; their dst (A's old epoch) gives them
     * away and the restarted A drops them. Before the dst field: wrong bytes in 6 and a stall in 1
     * of these 200 seeds. */
    snprintf(msg, sizeof msg, "stale (reordering, %d seeds): B's late frames to A's old run never put a wrong byte into the restarted A's stream (dst)", seeds);
    CHECK(b2a_wrong == 0, msg);
    snprintf(msg, sizeof msg, "stale (reordering, %d seeds): every new run completes intact both ways, nobody stalls or dies (%d intact, %d stalled, %d hung)",
             seeds, intact, stalled, hung);
    CHECK(intact == seeds && stalled == 0 && hung == 0, msg);
    CHECK(late_seen > seeds / 2, "stale (reordering): the restart really happened with old-run frames still on the wire (most seeds)");

    /* Authenticated: both keyed before the restart; the restarted A has no keys yet. B keeps its
     * session (an authenticated session ignores epoch changes), never resets, and ends it by silence. */
    int auth_ok = 0, nauth = 20;
    for (int seed = 1; seed <= nauth; seed++) {
        srand((unsigned)(1000 + seed));
        static const uint8_t k_ab[32] = { 0x88 }, k_ba[32] = { 0x99 };
        static wire_t a2b, b2a; static l2s_t A, B;
        memset(&a2b, 0, sizeof a2b); memset(&b2a, 0, sizeof b2a);
        a2b.clock = b2a.clock = clock;
        a2b.loss_pct = b2a.loss_pct = 10;
        a2b.dup_pct  = b2a.dup_pct  = 5;
        a2b.delay_pct = b2a.delay_pct = 10;
        l2s_init(&A, wire_send, now_ms, &a2b, 0x61000000u + (uint32_t)seed);
        l2s_init(&B, wire_send, now_ms, &b2a, 0x62000000u + (uint32_t)seed);
        l2s_set_auth(&A, test_hmac_sha256, k_ab, k_ba, 1);
        l2s_set_auth(&B, test_hmac_sha256, k_ba, k_ab, 1);
        int r = 0;
        int ok = xfer(&A, &a2b, &B, &b2a, src, 3000, dst, &B, &r) && xfer(&B, &b2a, &A, &a2b, src, 3000, dst, &B, &r);
        ok &= l2s_authenticated(&B);
        uint32_t pe = B.peer_epoch, t0 = *clock;
        l2s_init(&A, wire_send, now_ms, &a2b, 0x63000000u + (uint32_t)seed);
        int resets = 0;
        for (int i = 0; i < 1500 && !B.dead; i++) {
            step1(&A, &a2b, &B, &b2a);
            if (l2s_take_reset(&B)) resets++;
        }
        uint32_t t = *clock - t0;
        if (ok && resets == 0 && B.peer_epoch == pe && B.dead && t <= L2S_IDLE_DEAD_MS + 2100 && !A.peer_known)
            auth_ok++;
        else
            printf("      [1.1] auth seed %d: setup %d resets %d epoch kept %d B dead %d after %u ms, A peer_known %d\n",
                   seed, ok, resets, B.peer_epoch == pe, B.dead, t, A.peer_known);
    }
    snprintf(msg, sizeof msg, "stale (authenticated, %d seeds, reordering): B never resets, keeps the session and ends it by silence; the restarted A ignores B's tagged frames", nauth);
    CHECK(auth_ok == nauth, msg);
}

/* ── finding 1: keys installed => an untagged epoch change is no restart ─────
 * ── finding 2: dst = the receiver's epoch; frames for another run are dropped ── */

static void dst_and_keyed_tests(uint32_t *clock)
{
    g_clock = clock;
    static uint8_t pk[L2S_MAX_PKT];
    static const uint8_t k_gd[32] = { 0x12 }, k_dg[32] = { 0x21 };

    /* Finding 1: the gateway between its key exchange and the device's first tagged frame. */
    {
        static wire_t gd, dg; static l2s_t G, D;
        memset(&gd, 0, sizeof gd); memset(&dg, 0, sizeof dg);
        gd.clock = dg.clock = clock;
        l2s_init(&G, wire_send, now_ms, &gd, 0xE0000001u);
        l2s_init(&D, wire_send, now_ms, &dg, 0xE0000002u);
        static uint8_t dst[64];
        CHECK(transfer(&D, &dg, &G, &gd, (const uint8_t *)"hello + key exchange", 20, dst),
              "keyed window: setup -- the untagged hellos / key exchange go through");
        l2s_set_auth(&G, test_hmac_sha256, k_gd, k_dg, 0);      /* G installed its keys, D has not tagged yet */
        CHECK(l2s_has_keys(&G) && !l2s_authenticated(&G), "keyed window: G holds the keys but does not require tags yet");
        uint32_t pe = G.peer_epoch;
        mkpkt(pk, L2S_HELLO, 0xDEADBEEFu, G.epoch, 0, NULL, 0);  l2s_input(&G, pk, L2S_HDR_SIZE);
        mkpkt(pk, L2S_DATA, 0xDEADBEF0u, G.epoch, 0, "X", 1);    l2s_input(&G, pk, L2S_HDR_SIZE + 1);
        CHECK(!l2s_take_reset(&G) && G.peer_epoch == pe && !G.dead,
              "keyed window: a forged untagged 'I restarted' (new epoch) no longer resets G (was: handshake ended, H3W)");
        CHECK(transfer(&D, &dg, &G, &gd, (const uint8_t *)"still the same session", 22, dst),
              "keyed window: ...and the untagged data of the real peer still flows in that window");
        l2s_set_auth(&D, test_hmac_sha256, k_dg, k_gd, 1);
        CHECK(transfer(&D, &dg, &G, &gd, (const uint8_t *)"certificate", 11, dst) && l2s_authenticated(&G),
              "keyed window: the device's first tagged frame then authenticates the session as before");

        /* Control: without keys the same claim is still a restart (that is how a real reboot is seen). */
        static wire_t nw; static l2s_t N;
        memset(&nw, 0, sizeof nw); nw.clock = clock;
        l2s_init(&N, wire_send, now_ms, &nw, 0xE0000003u);
        mkpkt(pk, L2S_HELLO, 0xE0000004u, 0, 0, NULL, 0); l2s_input(&N, pk, L2S_HDR_SIZE);
        mkpkt(pk, L2S_HELLO, 0xE0000005u, 0, 0, NULL, 0); l2s_input(&N, pk, L2S_HDR_SIZE);
        CHECK(l2s_take_reset(&N) && N.peer_epoch == 0xE0000005u,
              "keyed window: control -- a stream without keys still takes a new epoch as a restart");

        /* The trade-off: a peer that really restarts in that window is noticed by its silence. */
        uint32_t t0 = *clock;
        for (int i = 0; i < 1000 && !G.dead; i++) { *clock += 10; l2s_tick(&G); gd.head = gd.tail; }
        CHECK(G.dead && *clock - t0 <= L2S_IDLE_DEAD_MS + 100,
              "keyed window: trade-off -- a peer that went silent is still declared dead within L2S_IDLE_DEAD_MS");
    }

    /* Finding 2: dst. A has restarted (epoch A2); B still runs and knew A as A1. */
    {
        static wire_t a2b, b2a; static l2s_t A, B;
        memset(&a2b, 0, sizeof a2b); memset(&b2a, 0, sizeof b2a);
        a2b.clock = b2a.clock = clock;
        const uint32_t a1 = 0xF0000001u, a2 = 0xF0000002u;
        l2s_init(&B, wire_send, now_ms, &b2a, 0xF0000010u);
        l2s_init(&A, wire_send, now_ms, &a2b, a2);
        uint8_t seg[8] = "NEWDATA";
        l2s_write(&A, seg, 7);
        l2s_tick(&A);                                          /* A2's segment 0 in flight, peer unknown */
        uint8_t first = a2b.last_any.p[5] | a2b.last_any.p[6] | a2b.last_any.p[7] | a2b.last_any.p[8];
        CHECK(first == 0, "dst: before hearing the peer, a stream sends dst = 0");

        /* B's late frames to A1: a DATA (seq 0) and an ACK that would acknowledge A2's segment 0 */
        mkpkt(pk, L2S_DATA, B.epoch, a1, 0, "OLDDATA", 7); l2s_input(&A, pk, L2S_HDR_SIZE + 7);
        mkpkt(pk, L2S_ACK, B.epoch, a1, 1, NULL, 0);        l2s_input(&A, pk, L2S_HDR_SIZE);
        CHECK(A.rx_len == 0 && A.rx_expected == 0 && A.tx_seq == 0 && A.tx_inflight == 7 && !A.peer_known,
              "dst: B's late DATA and ACK addressed to A's previous run are dropped (no old bytes, no false ACK; was: 6 + 1 of 200 seeds)");

        /* the same frames addressed to the current run are taken */
        mkpkt(pk, L2S_ACK, B.epoch, a2, 1, NULL, 0);        l2s_input(&A, pk, L2S_HDR_SIZE);
        CHECK(A.tx_seq == 1 && A.tx_len == 0, "dst: control -- an ACK addressed to A's current run is taken");

        /* dst = 0 on DATA: not taken, answered with a HELLO; the sender then resends at once */
        long h0 = a2b.sent_any;
        mkpkt(pk, L2S_DATA, B.epoch, 0, 0, "MAYBEOLD", 8);  l2s_input(&A, pk, L2S_HDR_SIZE + 8);
        CHECK(A.rx_len == 0 && a2b.sent_any == h0 + 1 && (a2b.last_any.p[0] & ~L2S_TAGGED) == L2S_HELLO,
              "dst: a DATA with dst = 0 (sender does not know us yet) is not taken; we answer with a HELLO");

        static wire_t c2d, d2c; static l2s_t C, E;
        memset(&c2d, 0, sizeof c2d); memset(&d2c, 0, sizeof d2c);
        c2d.clock = d2c.clock = clock;
        l2s_init(&C, wire_send, now_ms, &c2d, 0xF0000020u);
        l2s_init(&E, wire_send, now_ms, &d2c, 0xF0000021u);
        l2s_set_passive(&E, 1);                                /* a listening peer: says nothing first */
        uint32_t t0 = *clock;
        size_t got = 0;
        static uint8_t out[16];
        l2s_write(&C, (const uint8_t *)"first", 5);
        for (int i = 0; i < 100 && got < 5; i++) {
            *clock += 10; l2s_tick(&C); l2s_tick(&E); pump(&C, &c2d, &E, &d2c);
            got += l2s_read(&E, out + got, 5 - got);
        }
        char msg[200];
        snprintf(msg, sizeof msg, "dst: first data to a listening peer arrives without waiting for the retransmit timer (%u ms, timer %d ms)",
                 *clock - t0, L2S_RTO_MS);
        CHECK(got == 5 && memcmp(out, "first", 5) == 0 && *clock - t0 < L2S_RTO_MS, msg);
    }
}

/* ── 2.2: forged DATA, unit level ─────────────────────────────────────────── */

static void forged_data_tests(uint32_t *clock)
{
    g_clock = clock;
    static uint8_t pk[L2S_MAX_PKT];
    static const uint8_t k_ab[32] = { 0xAA }, k_ba[32] = { 0xBB }, wrong[32] = { 0xCC };

    /* (1) No keys: anyone on the link can insert stream bytes. The layer above must check. */
    {
        static wire_t a2b, b2a; static l2s_t A, B;
        memset(&a2b, 0, sizeof a2b); memset(&b2a, 0, sizeof b2a);
        a2b.clock = b2a.clock = clock;
        l2s_init(&A, wire_send, now_ms, &a2b, 0xD0000001u);
        l2s_init(&B, wire_send, now_ms, &b2a, 0xD0000002u);
        run(&A, &a2b, &B, &b2a, 10);
        size_t rl = B.rx_len;
        mkpkt(pk, L2S_DATA, A.epoch, B.epoch, B.rx_expected, "FORGED", 6);
        l2s_input(&B, pk, L2S_HDR_SIZE + 6);
        CHECK(B.rx_len == rl + 6 && memcmp(B.rx + rl, "FORGED", 6) == 0,
              "forged DATA (no frame keys): an in-sequence forgery is accepted into the stream -- "
              "why the handshake transcript / AES-GCM above must catch it");
    }

    /* (2) Authenticated: the same forgeries are dropped, without even an ACK. */
    {
        static wire_t a2b, b2a; static l2s_t A, B;
        memset(&a2b, 0, sizeof a2b); memset(&b2a, 0, sizeof b2a);
        a2b.clock = b2a.clock = clock;
        l2s_init(&A, wire_send, now_ms, &a2b, 0xD0000011u);
        l2s_init(&B, wire_send, now_ms, &b2a, 0xD0000012u);
        l2s_set_auth(&A, test_hmac_sha256, k_ab, k_ba, 1);
        l2s_set_auth(&B, test_hmac_sha256, k_ba, k_ab, 1);
        static uint8_t dst[16];
        a2b.capture = 1;
        CHECK(transfer(&A, &a2b, &B, &b2a, (const uint8_t *)"genuine", 7, dst) && l2s_authenticated(&B),
              "forged DATA (authenticated): setup -- a genuine tagged DATA frame is delivered, B requires tags");
        a2b.capture = 0;
        run(&A, &a2b, &B, &b2a, 10);
        size_t rl = B.rx_len;
        uint16_t rexp = B.rx_expected;
        long sent = b2a.sent_any;

        mkpkt(pk, L2S_DATA, A.epoch, B.epoch, B.rx_expected, "FORGED", 6);
        l2s_input(&B, pk, L2S_HDR_SIZE + 6);
        CHECK(B.rx_len == rl && B.rx_expected == rexp && b2a.sent_any == sent,
              "forged DATA (authenticated): untagged in-sequence DATA dropped (rx unchanged, no ACK)");

        size_t n = mktagged(pk, L2S_DATA, A.epoch, B.epoch, B.rx_expected, "FORGED", 6, wrong, B.rx_ctr + 1);
        l2s_input(&B, pk, n);
        CHECK(B.rx_len == rl && B.rx_expected == rexp && b2a.sent_any == sent,
              "forged DATA (authenticated): DATA tagged with a wrong key dropped (rx unchanged, no ACK)");

        uint32_t c0 = B.rx_ctr;
        l2s_input(&B, a2b.last.p, a2b.last.n);
        CHECK(a2b.last.n > 0 && B.rx_len == rl && B.rx_expected == rexp && B.rx_ctr == c0 && b2a.sent_any == sent,
              "forged DATA (authenticated): a replay of a genuine tagged DATA frame dropped (old counter; rx unchanged, no ACK)");

        /* the replayed frame re-stamped with the next seq (the attacker cannot re-tag it) */
        memcpy(pk, a2b.last.p, a2b.last.n);
        pk[9] = (uint8_t)B.rx_expected; pk[10] = (uint8_t)(B.rx_expected >> 8);
        l2s_input(&B, pk, a2b.last.n);
        CHECK(B.rx_len == rl && B.rx_expected == rexp && b2a.sent_any == sent,
              "forged DATA (authenticated): a genuine frame with its seq rewritten to the expected one dropped (tag covers the header)");

        n = mktagged(pk, L2S_DATA, A.epoch, B.epoch, B.rx_expected, "REAL!", 5, k_ab, B.rx_ctr + 1);
        l2s_input(&B, pk, n);
        CHECK(B.rx_len == rl + 5 && b2a.sent_any == sent + 1,
              "forged DATA (authenticated): control -- the same frame under the right key is taken and ACKed");
    }
}

int main(void)
{
    srand(12345);
    uint32_t clock = 0;
    static wire_t a2b, b2a;
    a2b.clock = b2a.clock = &clock;
    a2b.loss_pct = b2a.loss_pct = 30;
    a2b.dup_pct  = b2a.dup_pct  = 10;

    static l2s_t A, B;
    l2s_init(&A, wire_send, now_ms, &a2b, 0x1111);
    l2s_init(&B, wire_send, now_ms, &b2a, 0x2222);

    enum { N = 200000 };
    static uint8_t srcA[N], srcB[N], gotA[N], gotB[N];
    for (int i = 0; i < N; i++) { srcA[i] = (uint8_t)(i * 7 + 1); srcB[i] = (uint8_t)(i * 13 + 5); }
    size_t offA = 0, offB = 0, rA = 0, rB = 0;

    for (long step = 0; step < 4000000; step++) {
        clock += 10;
        if (offA < N) offA += l2s_write(&A, srcA + offA, N - offA);
        if (offB < N) offB += l2s_write(&B, srcB + offB, N - offB);
        rB += l2s_read(&B, gotA + rB, N - rB);
        rA += l2s_read(&A, gotB + rA, N - rA);
        if (offA == N && !A.fin_queued) l2s_close(&A);
        if (offB == N && !B.fin_queued) l2s_close(&B);
        l2s_tick(&A);
        l2s_tick(&B);
        pump(&A, &a2b, &B, &b2a);
        if (rA == N && rB == N && l2s_tx_done(&A) && l2s_tx_done(&B)) break;
    }
    CHECK(rB == N && memcmp(srcA, gotA, N) == 0, "A -> B: 200000 bytes intact over 30% loss");
    CHECK(rA == N && memcmp(srcB, gotB, N) == 0, "B -> A: 200000 bytes intact over 30% loss");
    CHECK(A.rx_fin && B.rx_fin, "FIN delivered both ways");
    CHECK(!A.dead && !B.dead, "link not declared dead");

    /* Peer restart: A comes back with a new epoch; B must notice and reset. The new epoch
     * differs from the old one (0x1111) only in the upper 16 bits: all 32 bits must count. */
    l2s_init(&A, wire_send, now_ms, &a2b, 0x5A5A1111u);
    static const uint8_t hi[] = "hello";
    l2s_write(&A, hi, sizeof(hi));
    for (int i = 0; i < 2000 && B.rx_len == 0; i++) {
        clock += 10; l2s_tick(&A); l2s_tick(&B); pump(&A, &a2b, &B, &b2a);
    }
    uint8_t out[16];
    size_t n = l2s_read(&B, out, sizeof(out));
    CHECK(l2s_take_reset(&B), "B detected A's restart");
    CHECK(n == sizeof(hi) && memcmp(out, hi, n) == 0, "new stream delivered after restart");

    /* Stale frames: a late or replayed frame from A's previous run (epoch 0x1111) is not another
     * restart. Taking it for one wiped the new session's unread data and broke the session. */
    static const uint8_t more[] = "still here", ok2[] = "ok";
    l2s_write(&A, more, sizeof(more));
    for (int i = 0; i < 2000 && B.rx_len < sizeof(more); i++) {
        clock += 10; l2s_tick(&A); l2s_tick(&B); pump(&A, &a2b, &B, &b2a);
    }
    size_t unread = B.rx_len;
    uint8_t pk[L2S_HDR_SIZE + 4];
    mkpkt(pk, L2S_HELLO, 0x1111, B.epoch, 0, NULL, 0);  l2s_input(&B, pk, L2S_HDR_SIZE);
    mkpkt(pk, L2S_DATA, 0x1111, B.epoch, 0, "EVIL", 4); l2s_input(&B, pk, L2S_HDR_SIZE + 4);
    mkpkt(pk, L2S_ACK, 0x1111, B.epoch, 1, NULL, 0);    l2s_input(&B, pk, L2S_HDR_SIZE);
    CHECK(!l2s_take_reset(&B) && B.peer_epoch == 0x5A5A1111u && B.rx_len == unread,
          "frames from the peer's earlier run are dropped (no reset, unread data kept)");
    l2s_write(&A, ok2, sizeof(ok2));
    for (int i = 0; i < 2000 && B.rx_len < sizeof(more) + sizeof(ok2); i++) {
        clock += 10; l2s_tick(&A); l2s_tick(&B); pump(&A, &a2b, &B, &b2a);
    }
    uint8_t both[32];
    n = l2s_read(&B, both, sizeof(both));
    CHECK(n == sizeof(more) + sizeof(ok2) && memcmp(both, more, sizeof(more)) == 0 &&
          memcmp(both + sizeof(more), ok2, sizeof(ok2)) == 0 && !A.dead && !B.dead,
          "the new session carries on after the stale frames");
    mkpkt(pk, L2S_HELLO, 0x77777777u, B.epoch, 0, NULL, 0); l2s_input(&B, pk, L2S_HDR_SIZE);
    CHECK(l2s_take_reset(&B) && B.peer_epoch == 0x77777777u, "a never-seen epoch is still a restart");

    /* Old epochs carried over to a fresh l2s_t (a new session with the same peer). */
    static l2s_t F; static wire_t f2n; f2n.clock = &clock;
    l2s_init(&F, wire_send, now_ms, &f2n, 0x8888);
    l2s_add_old_epoch(&F, 0xAAAA0000u);
    mkpkt(pk, L2S_HELLO, 0xAAAA0000u, F.epoch, 0, NULL, 0); l2s_input(&F, pk, L2S_HDR_SIZE);
    CHECK(!F.peer_known, "a new stream ignores an epoch it was told is old");
    for (uint32_t e = 1; e <= L2S_OLD_EPOCHS + 2; e++) l2s_add_old_epoch(&F, 0xB0000000u + e);
    CHECK(l2s_is_old_epoch(&F, 0xB0000000u + L2S_OLD_EPOCHS + 2) && !l2s_is_old_epoch(&F, 0xB0000001u),
          "only the last L2S_OLD_EPOCHS old epochs are kept");

    /* Dead peer: nobody answers, retries must run out. */
    static l2s_t C; static wire_t c2n; c2n.clock = &clock; c2n.loss_pct = 100;
    l2s_init(&C, wire_send, now_ms, &c2n, 0x4444);
    l2s_write(&C, hi, sizeof(hi));
    for (int i = 0; i < 2000 && !C.dead; i++) { clock += 10; l2s_tick(&C); }
    CHECK(C.dead, "unanswered sender gives up (dead)");

    /* Passive: a listening endpoint sends nothing until its peer speaks first. */
    static l2s_t P, Q; static wire_t p2q, q2p;
    p2q.clock = q2p.clock = &clock;
    l2s_init(&P, wire_send, now_ms, &p2q, 0x5555);
    l2s_set_passive(&P, 1);
    for (int i = 0; i < 100; i++) { clock += 10; l2s_tick(&P); }
    CHECK(p2q.head == p2q.tail, "passive stream stays silent while nobody has spoken");
    l2s_init(&Q, wire_send, now_ms, &q2p, 0x6666);
    l2s_hello(&Q);
    pump(&Q, &q2p, &P, &p2q);
    l2s_write(&P, hi, sizeof(hi));
    for (int i = 0; i < 200 && Q.rx_len == 0; i++) {
        clock += 10; l2s_tick(&P); l2s_tick(&Q); pump(&P, &p2q, &Q, &q2p);
    }
    n = l2s_read(&Q, out, sizeof(out));
    CHECK(P.peer_known && n == sizeof(hi), "passive stream talks once the peer has spoken");

    /* Keepalive: an idle link stays up for minutes; silence from one side kills it. */
    for (int i = 0; i < 6000; i++) {                  /* 60 s of idle, both alive */
        clock += 10; l2s_tick(&P); l2s_tick(&Q); pump(&P, &p2q, &Q, &q2p);
    }
    CHECK(!P.dead && !Q.dead, "idle link kept alive by keepalives (60 s, no data)");
    for (int i = 0; i < 1000 && !P.dead; i++) {      /* Q vanishes: only P ticks, nothing comes back */
        clock += 10; l2s_tick(&P); p2q.head = p2q.tail;
    }
    CHECK(P.dead, "silent peer declared dead without any data in flight");

    auth_tests(&clock);
    busy_tests(&clock);
    wrap_tests(&clock);
    stale_reorder_tests(&clock);
    forged_data_tests(&clock);
    dst_and_keyed_tests(&clock);

    printf(fails ? "\nFAILED (%d)\n" : "\nALL PASSED\n", fails);
    return fails != 0;
}

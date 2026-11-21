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
} wire_t;

static int wire_send(void *ctx, const uint8_t *pkt, size_t len)
{
    wire_t *w = ctx;
    if (w->capture && (pkt[0] & L2S_TAGGED) && (pkt[0] & ~L2S_TAGGED) == L2S_DATA) {
        memcpy(w->last.p, pkt, len);
        w->last.n = len;
    }
    if (rand() % 100 < w->loss_pct) return 0;
    int copies = (rand() % 100 < w->dup_pct) ? 2 : 1;
    while (copies--) {
        int next = (w->tail + 1) % QMAX;
        if (next == w->head) return -1;             /* wire full: counts as loss */
        memcpy(w->q[w->tail].p, pkt, len);
        w->q[w->tail].n = len;
        w->tail = next;
    }
    return 0;
}
static uint32_t now_ms(void *ctx) { return *((wire_t *)ctx)->clock; }

/* A hand-built packet (header layout from l2_stream.h), as an attacker or a late frame would carry it. */
static void mkpkt(uint8_t *p, uint8_t type, uint32_t epoch, uint16_t seq, const void *d, uint16_t n)
{
    p[0] = type;
    for (int i = 0; i < 4; i++) p[1 + i] = (uint8_t)(epoch >> (8 * i));
    p[5] = (uint8_t)seq; p[6] = (uint8_t)(seq >> 8);
    p[7] = (uint8_t)n;   p[8] = (uint8_t)(n >> 8);
    if (n) memcpy(p + L2S_HDR_SIZE, d, n);
}

/* The same, tagged under `key` with counter `ctr` (a forger with the wrong key, or a test with the right one). */
static size_t mktagged(uint8_t *p, uint8_t type, uint32_t epoch, uint16_t seq, const void *d, uint16_t n,
                       const uint8_t key[32], uint32_t ctr)
{
    uint8_t mac[32];
    mkpkt(p, (uint8_t)(type | L2S_TAGGED), epoch, seq, d, n);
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
    mkpkt(pk, L2S_DATA, D.epoch, G.rx_expected, "EVIL", 4);  l2s_input(&G, pk, L2S_HDR_SIZE + 4);
    mkpkt(pk, L2S_HELLO, 0xDEAD0001u, 0, NULL, 0);           l2s_input(&G, pk, L2S_HDR_SIZE);
    mkpkt(pk, L2S_DATA, 0xDEAD0002u, 0, "EVIL", 4);          l2s_input(&G, pk, L2S_HDR_SIZE + 4);
    mkpkt(pk, L2S_ACK, D.epoch, (uint16_t)(G.tx_seq + 1), NULL, 0); l2s_input(&G, pk, L2S_HDR_SIZE);
    CHECK(G.peer_epoch == pe && !l2s_take_reset(&G) && G.rx_len == rl && G.rx_expected == rexp &&
          G.tx_seq == tseq && gd.tail == sent,
          "auth: untagged forgeries (data, a new epoch = 'I restarted', an ACK) change nothing");

    size_t n = mktagged(pk, L2S_DATA, D.epoch, G.rx_expected, "EVIL", 4, wrong, 0x7FFFFFF0u);
    l2s_input(&G, pk, n);
    n = mktagged(pk, L2S_HELLO, 0xDEAD0003u, 0, NULL, 0, wrong, 0x7FFFFFF1u);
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
    n = mktagged(pk, L2S_DATA, D.epoch, G.rx_expected, "GOOD", 4, k_dg, G.rx_ctr + 1);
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
    mkpkt(pk, L2S_HELLO, 0x1111, 0, NULL, 0);  l2s_input(&B, pk, L2S_HDR_SIZE);
    mkpkt(pk, L2S_DATA, 0x1111, 0, "EVIL", 4); l2s_input(&B, pk, L2S_HDR_SIZE + 4);
    mkpkt(pk, L2S_ACK, 0x1111, 1, NULL, 0);    l2s_input(&B, pk, L2S_HDR_SIZE);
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
    mkpkt(pk, L2S_HELLO, 0x77777777u, 0, NULL, 0); l2s_input(&B, pk, L2S_HDR_SIZE);
    CHECK(l2s_take_reset(&B) && B.peer_epoch == 0x77777777u, "a never-seen epoch is still a restart");

    /* Old epochs carried over to a fresh l2s_t (a new session with the same peer). */
    static l2s_t F; static wire_t f2n; f2n.clock = &clock;
    l2s_init(&F, wire_send, now_ms, &f2n, 0x8888);
    l2s_add_old_epoch(&F, 0xAAAA0000u);
    mkpkt(pk, L2S_HELLO, 0xAAAA0000u, 0, NULL, 0); l2s_input(&F, pk, L2S_HDR_SIZE);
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

    printf(fails ? "\nFAILED (%d)\n" : "\nALL PASSED\n", fails);
    return fails != 0;
}

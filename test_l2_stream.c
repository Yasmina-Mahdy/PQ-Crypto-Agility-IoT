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

#define QMAX 256
typedef struct { uint8_t p[L2S_HDR_SIZE + L2S_MSS]; size_t n; } pkt_t;

typedef struct {
    pkt_t   q[QMAX];
    int     head, tail;
    uint32_t *clock;
    int     loss_pct, dup_pct;
} wire_t;

static int wire_send(void *ctx, const uint8_t *pkt, size_t len)
{
    wire_t *w = ctx;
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

    /* Peer restart: A comes back with a new epoch; B must notice and reset. */
    l2s_init(&A, wire_send, now_ms, &a2b, 0x3333);
    static const uint8_t hi[] = "hello";
    l2s_write(&A, hi, sizeof(hi));
    for (int i = 0; i < 2000 && B.rx_len == 0; i++) {
        clock += 10; l2s_tick(&A); l2s_tick(&B); pump(&A, &a2b, &B, &b2a);
    }
    uint8_t out[16];
    size_t n = l2s_read(&B, out, sizeof(out));
    CHECK(l2s_take_reset(&B), "B detected A's restart");
    CHECK(n == sizeof(hi) && memcmp(out, hi, n) == 0, "new stream delivered after restart");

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

    printf(fails ? "\nFAILED (%d)\n" : "\nALL PASSED\n", fails);
    return fails != 0;
}

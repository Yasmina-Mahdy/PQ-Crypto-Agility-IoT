/*
 * test_outbox.c -- session-management/outbox.h: the per-connection send queue the routers use.
 *
 *   order        messages leave in the order they were queued, each exactly once
 *   never blocks outbox_put returns at once while send() is slow; a full queue refuses (-1)
 *   pause        outbox_pause waits for the send in progress and no new send starts until resume;
 *                messages queued meanwhile go out after it
 *   broken       after send() fails the outbox refuses new messages and drops the rest
 *   stop         outbox_stop returns what was still queued
 *   parallel     many producers into one outbox, many outboxes at once (run under TSan too)
 */
#include <stdio.h>
#include <stdatomic.h>
#include <time.h>
#include <unistd.h>
#include "session-management/outbox.h"

static int failures;
#define CHECK(c, msg) do { if (c) printf("  ok:   %s\n", msg); else { printf("  FAIL: %s\n", msg); failures++; } } while (0)

static uint64_t now_us(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000000u + (uint64_t)t.tv_nsec / 1000u; }

typedef struct {
    pthread_mutex_t mu;
    unsigned        seen[4096];
    int             n;
    unsigned        delay_us;
    int             fail_at;          /* send number that fails (-1: never) */
    atomic_int      in_send;
    atomic_int      sends_during_pause;
    atomic_int      paused;
} sink_t;

static int sink_send(void *arg, const uint8_t *buf, size_t len)
{
    sink_t *k = arg;
    atomic_fetch_add(&k->in_send, 1);
    if (atomic_load(&k->paused)) atomic_fetch_add(&k->sends_during_pause, 1);
    if (k->delay_us) usleep(k->delay_us);
    unsigned v = 0;
    if (len >= sizeof(v)) memcpy(&v, buf, sizeof(v));
    pthread_mutex_lock(&k->mu);
    int idx = k->n;
    if (k->n < 4096) k->seen[k->n++] = v;
    pthread_mutex_unlock(&k->mu);
    atomic_fetch_sub(&k->in_send, 1);
    return (k->fail_at >= 0 && idx == k->fail_at) ? -1 : 0;
}

static void sink_init(sink_t *k, unsigned delay_us, int fail_at)
{
    memset(k, 0, sizeof(*k));
    pthread_mutex_init(&k->mu, NULL);
    k->delay_us = delay_us;
    k->fail_at = fail_at;
}

static int sink_count(sink_t *k) { pthread_mutex_lock(&k->mu); int n = k->n; pthread_mutex_unlock(&k->mu); return n; }
static void wait_count(sink_t *k, int n, int ms) { while (ms-- > 0 && sink_count(k) < n) usleep(1000); }

static int put_u32(outbox_t *o, unsigned v) { return outbox_put(o, (const uint8_t *)&v, sizeof(v)); }

static void test_order(void)
{
    sink_t k; sink_init(&k, 0, -1);
    outbox_t o;
    CHECK(outbox_start(&o, 1000, sink_send, &k) == 0, "start");
    int ok = 1;
    for (unsigned i = 0; i < 1000; i++) ok &= put_u32(&o, i) == 0;
    wait_count(&k, 1000, 2000);
    int inorder = sink_count(&k) == 1000;
    for (int i = 0; inorder && i < 1000; i++) inorder = k.seen[i] == (unsigned)i;
    CHECK(ok, "1000 messages queued");
    CHECK(inorder, "all sent once, in order");
    CHECK(outbox_stop(&o) == 0, "stop with nothing left");
}

static void test_never_blocks(void)
{
    sink_t k; sink_init(&k, 20000, -1);            /* 20 ms per send: a slow peer */
    outbox_t o;
    outbox_start(&o, 8, sink_send, &k);
    uint64_t t0 = now_us();
    int accepted = 0, refused = 0;
    for (unsigned i = 0; i < 20; i++) { if (put_u32(&o, i) == 0) accepted++; else refused++; }
    uint64_t dt = now_us() - t0;
    CHECK(dt < 10000, "20 puts against a slow peer return at once (< 10 ms)");
    CHECK(accepted >= 8 && accepted <= 9 && refused == 20 - accepted, "a full queue (8) refuses the rest");
    int left = outbox_stop(&o);
    CHECK(left >= 6 && sink_count(&k) + left == accepted, "stop returns what was still queued");
}

static void test_pause(void)
{
    sink_t k; sink_init(&k, 30000, -1);
    outbox_t o;
    outbox_start(&o, 64, sink_send, &k);
    put_u32(&o, 1);
    usleep(5000);                                   /* the sender is inside send() now */
    outbox_pause(&o);
    CHECK(atomic_load(&k.in_send) == 0, "pause returns only after the send in progress finished");
    atomic_store(&k.paused, 1);
    for (unsigned i = 2; i < 6; i++) put_u32(&o, i);
    usleep(100000);
    CHECK(atomic_load(&k.sends_during_pause) == 0 && sink_count(&k) == 1, "nothing is sent while paused");
    CHECK(outbox_pending(&o) == 4, "messages queued meanwhile wait");
    atomic_store(&k.paused, 0);
    outbox_resume(&o);
    wait_count(&k, 5, 2000);
    CHECK(sink_count(&k) == 5 && k.seen[4] == 5, "after resume they go out, in order");
    outbox_stop(&o);
}

static void test_broken(void)
{
    sink_t k; sink_init(&k, 0, 2);                  /* the third send fails */
    outbox_t o;
    outbox_start(&o, 64, sink_send, &k);
    for (unsigned i = 0; i < 3; i++) put_u32(&o, i);
    wait_count(&k, 3, 2000);
    usleep(10000);
    CHECK(put_u32(&o, 99) == -1, "after a failed send new messages are refused");
    outbox_stop(&o);
    CHECK(sink_count(&k) == 3, "nothing sent after the failure");
}

typedef struct { outbox_t *o; unsigned base; } prod_t;
static void *producer(void *arg)
{
    prod_t *p = arg;
    for (unsigned i = 0; i < 500; i++) while (put_u32(p->o, p->base + i) != 0) usleep(100);
    return NULL;
}

static void test_parallel(void)
{
    enum { NO = 8, NP = 4 };
    sink_t k[NO];
    outbox_t o[NO];
    pthread_t th[NO * NP];
    prod_t pr[NO * NP];
    for (int i = 0; i < NO; i++) { sink_init(&k[i], 0, -1); outbox_start(&o[i], 64, sink_send, &k[i]); }
    for (int i = 0; i < NO * NP; i++) {
        pr[i] = (prod_t){ &o[i % NO], (unsigned)(i / NO) * 100000u };
        pthread_create(&th[i], NULL, producer, &pr[i]);
    }
    for (int i = 0; i < NO * NP; i++) pthread_join(th[i], NULL);
    int all = 1, ordered = 1;
    for (int i = 0; i < NO; i++) {
        wait_count(&k[i], NP * 500, 5000);
        all &= sink_count(&k[i]) == NP * 500;
        unsigned last[NP] = {0};
        int first[NP] = {1, 1, 1, 1};
        for (int j = 0; j < sink_count(&k[i]); j++) {         /* each producer's own messages stay in order */
            unsigned v = k[i].seen[j], who = v / 100000u, seq = v % 100000u;
            if (who >= NP) { ordered = 0; break; }
            if (!first[who] && seq != last[who] + 1) ordered = 0;
            first[who] = 0; last[who] = seq;
        }
        outbox_stop(&o[i]);
    }
    CHECK(all, "8 outboxes x 4 producers x 500 messages: all delivered");
    CHECK(ordered, "each producer's messages keep their order");
}

int main(void)
{
    if (sodium_init() < 0) return 1;
    printf("test_outbox\n");
    test_order();
    test_never_blocks();
    test_pause();
    test_broken();
    test_parallel();
    printf(failures ? "OUTBOX: %d FAILURE(S)\n" : "OUTBOX: ALL PASSED\n", failures);
    return failures ? 1 : 0;
}

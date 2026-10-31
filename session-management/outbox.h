#ifndef OUTBOX_H
#define OUTBOX_H

/*
 * outbox.h -- a per-connection send queue with its own sender thread.
 *
 * In router mode many sessions forward to each other. Without this, the thread that
 * routes a message encrypts it and writes it to the destination socket itself, while
 * holding the router's table lock: every session then waits for every other session's
 * encryption and network write, and one slow peer (a full socket buffer, up to the send
 * timeout) stalls them all.
 *
 * With an outbox, routing only copies the plaintext into the destination's queue
 * (outbox_put, never blocks) and the destination's own sender thread encrypts and writes
 * it. Sessions then run in parallel (so several can use the AES-GCM accelerator, which
 * serves one call at a time and sends the rest to software), and a slow peer only fills
 * its own queue. A full queue means the peer is not keeping up: outbox_put fails and the
 * caller closes that one connection.
 *
 *   outbox_start  start the sender thread
 *   outbox_put    queue a copy of a plaintext message (0, or -1 = full / closed)
 *   outbox_pause  wait until the sender is idle and keep it idle (e.g. while the session
 *                 rekeys on the same socket); messages keep queueing meanwhile
 *   outbox_resume let it send again
 *   outbox_stop   stop the thread, wipe and drop what was still queued (returns how many)
 *
 * send() is called from the sender thread only, outside the outbox lock, and is the only
 * writer of records on that session while the outbox runs (others pause it first).
 * It returns 0, or -1 when the connection is broken: the outbox then refuses new messages
 * and drops the rest. Header only, POSIX threads.
 */

#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>

typedef int (*outbox_send_fn)(void *ctx, const uint8_t *buf, size_t len);

typedef struct { uint8_t *buf; size_t len; } outbox_item_t;

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t  cv;            /* to the sender: work, resume or stop */
    pthread_cond_t  idle_cv;       /* from the sender: it is idle (outbox_pause waits on it) */
    outbox_item_t  *v;
    int             cap, head, n;
    int             stop, broken, paused, busy;
    outbox_send_fn  send;
    void           *ctx;
    pthread_t       th;
    int             running;
    unsigned long   sent, dropped;
} outbox_t;

static inline void outbox_item_free(outbox_item_t *it)
{
    if (it->buf) { sodium_memzero(it->buf, it->len); free(it->buf); }
    it->buf = NULL; it->len = 0;
}

static inline void *outbox_main(void *arg)
{
    outbox_t *o = (outbox_t *)arg;
    pthread_mutex_lock(&o->mu);
    for (;;) {
        while (!o->stop && (o->paused || o->n == 0 || o->broken)) {
            pthread_cond_broadcast(&o->idle_cv);
            pthread_cond_wait(&o->cv, &o->mu);
        }
        if (o->stop) break;
        outbox_item_t it = o->v[o->head];
        o->v[o->head].buf = NULL;
        o->head = (o->head + 1) % o->cap;
        o->n--;
        o->busy = 1;
        pthread_mutex_unlock(&o->mu);
        int rc = o->send(o->ctx, it.buf, it.len);
        outbox_item_free(&it);
        pthread_mutex_lock(&o->mu);
        o->busy = 0;
        if (rc == 0) o->sent++;
        else         o->broken = 1;          /* the connection is gone: refuse and drop from now on */
    }
    o->busy = 0;
    pthread_cond_broadcast(&o->idle_cv);
    pthread_mutex_unlock(&o->mu);
    return NULL;
}

/* cap: most messages waiting at once. 0, or -1 (no memory / no thread). */
static inline int outbox_start(outbox_t *o, int cap, outbox_send_fn send, void *ctx)
{
    memset(o, 0, sizeof(*o));
    if (cap < 1) cap = 1;
    o->v = (outbox_item_t *)calloc((size_t)cap, sizeof(*o->v));
    if (!o->v) return -1;
    o->cap = cap;
    o->send = send;
    o->ctx = ctx;
    pthread_mutex_init(&o->mu, NULL);
    pthread_cond_init(&o->cv, NULL);
    pthread_cond_init(&o->idle_cv, NULL);
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setstacksize(&a, 256 * 1024);          /* one encrypted record on the stack */
    int rc = pthread_create(&o->th, &a, outbox_main, o);
    pthread_attr_destroy(&a);
    if (rc != 0) {
        pthread_cond_destroy(&o->idle_cv);
        pthread_cond_destroy(&o->cv);
        pthread_mutex_destroy(&o->mu);
        free(o->v);
        o->v = NULL;
        return -1;
    }
    o->running = 1;
    return 0;
}

/* Queue a copy. Never blocks on the network. 0, or -1: queue full, connection broken, or stopped. */
static inline int outbox_put(outbox_t *o, const uint8_t *buf, size_t len)
{
    if (!o->running) return -1;
    uint8_t *copy = (uint8_t *)malloc(len ? len : 1);
    if (!copy) return -1;
    memcpy(copy, buf, len);
    pthread_mutex_lock(&o->mu);
    if (o->stop || o->broken || o->n >= o->cap) {
        o->dropped++;
        pthread_mutex_unlock(&o->mu);
        sodium_memzero(copy, len);
        free(copy);
        return -1;
    }
    outbox_item_t *it = &o->v[(o->head + o->n) % o->cap];
    it->buf = copy;
    it->len = len;
    o->n++;
    pthread_cond_signal(&o->cv);
    pthread_mutex_unlock(&o->mu);
    return 0;
}

/* Returns once the sender is not in the middle of a send, and keeps it from starting another. */
static inline void outbox_pause(outbox_t *o)
{
    if (!o->running) return;
    pthread_mutex_lock(&o->mu);
    o->paused = 1;
    while (o->busy) pthread_cond_wait(&o->idle_cv, &o->mu);
    pthread_mutex_unlock(&o->mu);
}

static inline void outbox_resume(outbox_t *o)
{
    if (!o->running) return;
    pthread_mutex_lock(&o->mu);
    o->paused = 0;
    pthread_cond_signal(&o->cv);
    pthread_mutex_unlock(&o->mu);
}

/* Messages queued and not yet handed to send(). */
static inline int outbox_pending(outbox_t *o)
{
    if (!o->running) return 0;
    pthread_mutex_lock(&o->mu);
    int n = o->n;
    pthread_mutex_unlock(&o->mu);
    return n;
}

/* Stop the sender (a send in progress finishes first), drop what is left. Returns how many were dropped. */
static inline int outbox_stop(outbox_t *o)
{
    if (!o->running) return 0;
    pthread_mutex_lock(&o->mu);
    o->stop = 1;
    pthread_cond_signal(&o->cv);
    pthread_mutex_unlock(&o->mu);
    pthread_join(o->th, NULL);
    int left = o->n;
    for (int i = 0; i < o->n; i++) outbox_item_free(&o->v[(o->head + i) % o->cap]);
    o->n = 0;
    free(o->v);
    o->v = NULL;
    pthread_cond_destroy(&o->idle_cv);
    pthread_cond_destroy(&o->cv);
    pthread_mutex_destroy(&o->mu);
    o->running = 0;
    return left;
}

#endif /* OUTBOX_H */

#ifndef HW_QUEUE_H
#define HW_QUEUE_H
/*
 * hal/hw_queue.h -- bounded-wait queue in front of one accelerator (header only, like board_config.h: several builds list the
 * sources by hand). One pq_hwq_t per engine (AES in hal.c, Keccak in hal_keccak.c).
 *
 * Before: a call that found the engine busy went to software at once, so with many sessions the hardware served only a minority.
 * Now, per call of `size` bytes (cfg = the board's pq_hwq_cfg_t for the engine):
 *   size <  cfg.min_bytes                                  -> software (HWQ_SW_SMALL)
 *   engine free                                            -> hardware (HWQ_GO)
 *   engine busy: wait only if  queued_work + hw(size) < sw(size)  and  queued_work <= max_wait; otherwise software (HWQ_SW_BUSY)
 * queued_work = predicted hardware time of the call on the engine plus every call already waiting (their predictions are
 * summed on entry and taken off on exit, so a mix of sizes is handled; the running call counts in full, which is
 * conservative). A hard cap backs the estimate up: no call waits longer than max_wait_us whatever the prediction said; when the
 * cap runs out the call goes to software and counts as a fallback.
 *
 * The queue only serialises threads of this process, and only the ones that use it. The existing hardware lock (mutex trylock +
 * flock) is still taken inside, so another process or a raw-register tool holding the engine still means "software at once".
 *
 * Old behaviour: PQ_HW_QUEUE=0 (or off / legacy) in the environment, read once per process; also the behaviour of an engine
 * whose board preset is not calibrated. In that mode hwq_enter() returns HWQ_GO without queueing or counting anything.
 */
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "hw_queue_types.h"

/* glibc >= 2.30 (the boards run 2.35); declared here because it is only visible under _GNU_SOURCE and not every includer defines it.
 * Used so the wait cap is measured on CLOCK_MONOTONIC (a wall-clock step cannot shorten or stretch it). */
extern int pthread_cond_clockwait(pthread_cond_t *, pthread_mutex_t *, clockid_t, const struct timespec *);

enum { HWQ_GO = 0, HWQ_SW_SMALL = 1, HWQ_SW_BUSY = 2 };

typedef struct {
    pthread_mutex_t m;
    pthread_cond_t  c;
    int             busy;          /* under m: a call holds the engine through the queue */
    uint64_t        queued_ns;     /* under m: predicted hardware time of the holder and every waiter */
    unsigned        waiters;       /* under m */
    _Atomic int     mode;          /* -1 unresolved, 0 legacy (old behaviour), 1 queue */
    pq_hwq_cfg_t    cfg;           /* written before mode becomes 1 (release), read-only afterwards */
    _Atomic uint64_t st[6];        /* pq_hwq_stats_t, field by field */
} pq_hwq_t;

#define PQ_HWQ_INIT { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0, 0, -1, {0}, {0} }

static inline uint64_t hwq_now_ns(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}
static inline int hwq_calibrated(const pq_hwq_cfg_t *c) { return c && (c->hw_fixed_ns || c->hw_ns_per_kib); }
static inline uint64_t hwq_hw_ns(const pq_hwq_cfg_t *c, size_t size) { return c->hw_fixed_ns + (uint64_t)c->hw_ns_per_kib * size / 1024u; }
static inline uint64_t hwq_sw_ns(const pq_hwq_cfg_t *c, size_t size) { return c->sw_fixed_ns + (uint64_t)c->sw_ns_per_kib * size / 1024u; }
static inline int hwq_env_legacy(void) {
    const char *e = getenv("PQ_HW_QUEUE");
    return e && (!strcmp(e, "0") || !strcmp(e, "off") || !strcmp(e, "legacy"));
}

/* Decide the mode once. `board_cfg` = the preset's values (NULL when the board is unknown). A prior hwq_set_cfg (tests) wins. */
static inline int hwq_mode(pq_hwq_t *q, const pq_hwq_cfg_t *board_cfg) {
    int m = atomic_load_explicit(&q->mode, memory_order_acquire);
    if (m >= 0) return m;
    pthread_mutex_lock(&q->m);
    m = atomic_load_explicit(&q->mode, memory_order_relaxed);
    if (m < 0) {
        if (!hwq_env_legacy() && hwq_calibrated(board_cfg)) { q->cfg = *board_cfg; m = 1; } else m = 0;
        atomic_store_explicit(&q->mode, m, memory_order_release);
    }
    pthread_mutex_unlock(&q->m);
    return m;
}
/* Test hook: use `cfg` (NULL = legacy), ignoring the board and the environment. Not concurrent with calls. */
static inline void hwq_set_cfg(pq_hwq_t *q, const pq_hwq_cfg_t *cfg) {
    pthread_mutex_lock(&q->m);
    if (cfg) q->cfg = *cfg;
    atomic_store_explicit(&q->mode, cfg ? 1 : 0, memory_order_release);
    pthread_mutex_unlock(&q->m);
}
/* Test hook: forget the decision so the next call reads the environment and the board again. */
static inline void hwq_unresolve(pq_hwq_t *q) { atomic_store_explicit(&q->mode, -1, memory_order_release); }

static inline void hwq_stat_max(_Atomic uint64_t *a, uint64_t v) {
    uint64_t o = atomic_load_explicit(a, memory_order_relaxed);
    while (v > o && !atomic_compare_exchange_weak_explicit(a, &o, v, memory_order_relaxed, memory_order_relaxed)) {}
}
static inline void hwq_get_stats(pq_hwq_t *q, pq_hwq_stats_t *s) {
    s->hw_calls = atomic_load(&q->st[0]); s->waited_calls = atomic_load(&q->st[1]); s->fallbacks = atomic_load(&q->st[2]);
    s->small_sw = atomic_load(&q->st[3]); s->wait_ns_total = atomic_load(&q->st[4]); s->wait_ns_max = atomic_load(&q->st[5]);
}
static inline void hwq_reset_stats(pq_hwq_t *q) { for (int i = 0; i < 6; i++) atomic_store(&q->st[i], 0); }

/* Returns HWQ_GO (hardware: the caller now owns the engine until hwq_leave, or, in legacy mode, nothing was taken and
 * hwq_leave is a no-op), HWQ_SW_SMALL or HWQ_SW_BUSY (software: do not call hwq_leave). */
static inline int hwq_enter(pq_hwq_t *q, const pq_hwq_cfg_t *board_cfg, size_t size) {
    if (hwq_mode(q, board_cfg) == 0) return HWQ_GO;
    const pq_hwq_cfg_t *c = &q->cfg;
    if (size < c->min_bytes) { atomic_fetch_add_explicit(&q->st[3], 1, memory_order_relaxed); return HWQ_SW_SMALL; }
    uint64_t mine = hwq_hw_ns(c, size);
    pthread_mutex_lock(&q->m);
    if (!q->busy) { q->busy = 1; q->queued_ns += mine; pthread_mutex_unlock(&q->m); return HWQ_GO; }
    uint64_t cap_ns = (uint64_t)c->max_wait_us * 1000u, ahead = q->queued_ns;
    if (ahead > cap_ns || ahead + mine >= hwq_sw_ns(c, size)) {
        pthread_mutex_unlock(&q->m);
        atomic_fetch_add_explicit(&q->st[2], 1, memory_order_relaxed);
        return HWQ_SW_BUSY;
    }
    uint64_t t0 = hwq_now_ns(), deadline = t0 + cap_ns;
    q->queued_ns += mine; q->waiters++;
    int timed_out = 0;
    while (q->busy) {
        uint64_t now = hwq_now_ns();
        if (now >= deadline) { timed_out = 1; break; }
        uint64_t left = deadline - now;
        struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t abs = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec + left;
        ts.tv_sec = (time_t)(abs / 1000000000ull); ts.tv_nsec = (long)(abs % 1000000000ull);
        pthread_cond_clockwait(&q->c, &q->m, CLOCK_MONOTONIC, &ts);
    }
    q->waiters--;
    uint64_t waited = hwq_now_ns() - t0;
    hwq_stat_max(&q->st[5], waited);
    if (timed_out) {                                /* only set while the engine was still busy */
        q->queued_ns -= mine;
        pthread_mutex_unlock(&q->m);
        atomic_fetch_add_explicit(&q->st[2], 1, memory_order_relaxed);
        return HWQ_SW_BUSY;
    }
    q->busy = 1;                                    /* queued_ns already includes this call */
    pthread_mutex_unlock(&q->m);
    atomic_fetch_add_explicit(&q->st[1], 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&q->st[4], waited, memory_order_relaxed);
    return HWQ_GO;
}

/* A call that never reached hwq_enter's decision because it can only be served in software (e.g. the engine is held by a job of the
 * SAME thread, which can never finish while this thread waits): counted as a fallback, like a busy engine that is not worth waiting for. */
static inline void hwq_note_fallback(pq_hwq_t *q, const pq_hwq_cfg_t *board_cfg) {
    if (hwq_mode(q, board_cfg) == 1) atomic_fetch_add_explicit(&q->st[2], 1, memory_order_relaxed);
}

/* After a HWQ_GO: release the engine. served = the hardware really did the work (counted in hw_calls). A call that took the
 * engine through the queue but then could not use it (lock held by another process, unsupported request, hardware failure) passes 0. */
static inline void hwq_leave(pq_hwq_t *q, const pq_hwq_cfg_t *board_cfg, size_t size, int served) {
    if (hwq_mode(q, board_cfg) == 0) return;
    if (served) atomic_fetch_add_explicit(&q->st[0], 1, memory_order_relaxed);
    uint64_t mine = hwq_hw_ns(&q->cfg, size);
    pthread_mutex_lock(&q->m);
    q->queued_ns -= mine;
    q->busy = 0;
    if (q->waiters) pthread_cond_signal(&q->c);
    pthread_mutex_unlock(&q->m);
}

/* One line for a log: "hw_calls=N waited=N fallbacks=N small_sw=N avg_wait_us=X max_wait_us=X". */
static inline int hwq_format_stats(const pq_hwq_stats_t *s, char *buf, size_t n) {
    return snprintf(buf, n, "hw_calls=%llu waited=%llu fallbacks=%llu small_sw=%llu avg_wait_us=%.1f max_wait_us=%.1f",
                    (unsigned long long)s->hw_calls, (unsigned long long)s->waited_calls, (unsigned long long)s->fallbacks,
                    (unsigned long long)s->small_sw, s->waited_calls ? (double)s->wait_ns_total / 1000.0 / (double)s->waited_calls : 0.0,
                    (double)s->wait_ns_max / 1000.0);
}

#endif

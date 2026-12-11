/*
 * hal_timing.h - opt-in crypto call timing for the demo UI (PQ_STATS=1). Off by default.
 *
 * With PQ_STATS unset (or not "1") nothing changes: no thread, no output, and each timed call costs one relaxed
 * atomic load. With PQ_STATS=1, every call through a timed path records its call-to-result time (CLOCK_MONOTONIC,
 * copies included) and its size, and once a second a reporter thread prints one line per engine/backend that
 * was used since the previous line:
 *
 *   [STATS] hal engine=aes backend=dma calls=N bytes=N p50_us=X p95_us=X fallback=N
 *
 * calls / bytes / fallback are totals since start; p50 / p95 are over the last HT_SAMPLES timed calls.
 * fallback = calls that asked for the hardware but were served in software (busy, unsupported, failed).
 *
 * Header-only on purpose: each translation unit that includes it gets its own counters and its own reporter
 * (hal.c: AES-GCM, hal_keccak.c: Keccak), so no source list or build file changes. Hot path: atomics only,
 * no allocation, no lock. Thread-safe: samples go into a ring of atomic slots.
 */
#ifndef HAL_TIMING_H
#define HAL_TIMING_H

#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define HT_SAMPLES 1024

typedef struct {
    const char *engine, *backend;
    _Atomic uint64_t calls, bytes;
    _Atomic uint32_t next;                 /* ring write position */
    _Atomic uint32_t ns[HT_SAMPLES];       /* call times, ns (saturated at ~4.29 s) */
    uint64_t printed_calls;                /* reporter thread only */
} ht_slot;

static _Atomic int      ht_state = -1;     /* -1 not read yet, 0 off, 1 on */
static _Atomic uint64_t ht_fallbacks;
static uint64_t         ht_printed_fallbacks;
static ht_slot         *ht_slots;          /* the including file's table (set by ht_register) */
static int              ht_nslots;
static pthread_once_t   ht_once = PTHREAD_ONCE_INIT;

static inline int ht_enabled(void) {
    int v = atomic_load_explicit(&ht_state, memory_order_relaxed);
    if (v < 0) {
        const char *e = getenv("PQ_STATS");
        v = (e && e[0] == '1' && e[1] == '\0');
        atomic_store_explicit(&ht_state, v, memory_order_relaxed);
    }
    return v;
}

static inline uint64_t ht_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

/* p in [0,1]: nearest-rank percentile of v[0..n-1] (sorted in place). 0 when n == 0. */
static int ht_cmp_u32(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y;
}
static uint32_t ht_percentile(uint32_t *v, size_t n, double p) {
    if (!n) return 0;
    qsort(v, n, sizeof *v, ht_cmp_u32);
    if (p <= 0) return v[0];
    if (p >= 1) return v[n - 1];
    size_t rank = (size_t)(p * (double)n + 0.999999);   /* ceil(p * n), 1-based */
    if (rank < 1) rank = 1;
    if (rank > n) rank = n;
    return v[rank - 1];
}

/* One line for slot s into buf (returns its length). Copies the ring (no lock: atomic loads). */
static int ht_format(const ht_slot *s, uint64_t fallbacks, char *buf, size_t cap) {
    uint32_t tmp[HT_SAMPLES];
    uint64_t calls = atomic_load(&s->calls);
    uint32_t timed = atomic_load(&s->next);                 /* samples written (untimed calls add none) */
    size_t n = timed < HT_SAMPLES ? (size_t)timed : HT_SAMPLES;
    for (size_t i = 0; i < n; i++) tmp[i] = atomic_load_explicit(&s->ns[i], memory_order_relaxed);
    uint32_t p50 = ht_percentile(tmp, n, 0.50), p95 = ht_percentile(tmp, n, 0.95);
    return snprintf(buf, cap, "[STATS] hal engine=%s backend=%s calls=%llu bytes=%llu p50_us=%.1f p95_us=%.1f fallback=%llu",
                    s->engine, s->backend, (unsigned long long)calls, (unsigned long long)atomic_load(&s->bytes),
                    p50 / 1000.0, p95 / 1000.0, (unsigned long long)fallbacks);
}

static void *ht_reporter(void *arg) {
    (void)arg;
    for (;;) {
        sleep(1);
        uint64_t fb = atomic_load(&ht_fallbacks);
        int fb_changed = fb != ht_printed_fallbacks;
        for (int i = 0; i < ht_nslots; i++) {
            ht_slot *s = &ht_slots[i];
            uint64_t c = atomic_load(&s->calls);
            if (!c || (c == s->printed_calls && !fb_changed)) continue;
            char line[256];
            ht_format(s, fb, line, sizeof line);
            printf("%s\n", line);
            s->printed_calls = c;
        }
        ht_printed_fallbacks = fb;
        fflush(stdout);
    }
    return NULL;
}

static void ht_start(void) {
    pthread_t th;
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&th, &a, ht_reporter, NULL) != 0) atomic_store(&ht_state, 0);
    pthread_attr_destroy(&a);
}

/* The including file's slot table (static storage). Call before the first ht_record. */
static inline void ht_register(ht_slot *slots, int n) { ht_slots = slots; ht_nslots = n; }

/* One timed call: ns from call to result, bytes processed. */
static inline void ht_record(ht_slot *s, uint64_t ns, size_t bytes) {
    atomic_fetch_add_explicit(&s->calls, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&s->bytes, bytes, memory_order_relaxed);
    uint32_t i = atomic_fetch_add_explicit(&s->next, 1, memory_order_relaxed) % HT_SAMPLES;
    atomic_store_explicit(&s->ns[i], ns > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uint32_t)ns, memory_order_relaxed);
    pthread_once(&ht_once, ht_start);
}

/* A call that is counted but not timed (an asynchronous job, an incremental squeeze): no sample. */
static inline void ht_count(ht_slot *s, size_t bytes) {
    atomic_fetch_add_explicit(&s->calls, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&s->bytes, bytes, memory_order_relaxed);
    pthread_once(&ht_once, ht_start);
}

static inline void ht_fallback(void) { atomic_fetch_add_explicit(&ht_fallbacks, 1, memory_order_relaxed); }

#endif /* HAL_TIMING_H */

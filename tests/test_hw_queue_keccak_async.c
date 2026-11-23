/**
 * test_hw_queue_keccak_async.c -- the asynchronous Keccak path (hal_keccak_submit / poll / wait / cancel) behind the same bounded-wait
 * queue gate as the synchronous path (hal_keccak.c over the host simulation, -DKECCAK_SIM: the stand-in accelerator computes in
 * software, keeps the real mutex + flock locking and holds the "engine" KECCAK_SIM_DELAY_US per job).
 *
 *   [1] a job holds the engine from submit to wait: a second thread's hash WAITS (counted as waited) and is then served by the FPGA
 *   [2] a thread that holds a job itself and asks again goes to software at once (waiting for itself could never succeed), counted as a fallback
 *   [3] old behaviour (no queue settings): the second caller goes to software at once, as before
 *   [4] cancel releases the engine and writes nothing to `out`; wait after cancel is not needed
 *   [5] a job nobody waits on or cancels: after the lease (KECCAK_ASYNC_LEASE_US) the next caller takes the engine back, the late wait
 *       still delivers the right digest (software), and the engine / queue are consistent afterwards
 *   [6] the hard cap: a caller waits at most max_wait_us for a held engine, then software
 *   [7] mixed sync + async (+ cancel + double submit) load, 1 / 2 / 4 / 8 / 16 / 32 threads: every digest checked against OpenSSL;
 *       hw + fallbacks + small + cancelled == attempts; the HAL counter agrees; nothing is left held at the end
 * Plain and ThreadSanitizer builds.
 */
#include <openssl/evp.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "hal_keccak.h"
#include "keccak_hw.h"

static int tests_run = 0, tests_passed = 0;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

static void ref_sha3_256(const uint8_t *in, size_t n, uint8_t *out) {
    EVP_MD *md = EVP_MD_fetch(NULL, "SHA3-256", NULL); EVP_MD_CTX *c = EVP_MD_CTX_new(); unsigned l;
    EVP_DigestInit_ex(c, md, NULL); EVP_DigestUpdate(c, in, n); EVP_DigestFinal_ex(c, out, &l);
    EVP_MD_CTX_free(c); EVP_MD_free(md);
}
static pq_hwq_cfg_t cfg(unsigned long min, unsigned long hw_ns, unsigned long sw_ns, unsigned long cap_us) {
    pq_hwq_cfg_t c = { min, hw_ns, 0, sw_ns, 0, cap_us }; return c;
}
static void sleep_us(unsigned us) { struct timespec t = { us / 1000000, (long)(us % 1000000) * 1000 }; nanosleep(&t, NULL); }
static void fresh(const char *lease_us, const pq_hwq_cfg_t *c) {
    hal_keccak_shutdown();
    if (lease_us) setenv("KECCAK_ASYNC_LEASE_US", lease_us, 1); else unsetenv("KECCAK_ASYNC_LEASE_US");
    hal_keccak_init(KECCAK_BACKEND_HW);
    hal_keccak_hwq_set_cfg_for_test(c);
    hal_keccak_reset_stats(); hal_keccak_hwq_reset_stats();
}

static uint8_t g_in[512];
typedef struct { int ok; } one_t;
static void *hash_thread(void *p) {             /* one synchronous hash of 200 B */
    one_t *o = p; uint8_t got[32], want[32];
    ref_sha3_256(g_in, 200, want);
    o->ok = hal_keccak_hash(KECCAK_MODE_SHA3_256, g_in, 200, got, 32) == 0 && !memcmp(got, want, 32);
    return NULL;
}

/* ---- [7] load ---- */
typedef struct { int id, iters; unsigned long bad, attempts, cancels; } lg_t;
static void *lg_thread(void *p) {
    lg_t *w = p;
    uint8_t in[512], got[32], want[32];
    for (int i = 0; i < 512; i++) in[i] = (uint8_t)(w->id * 11 + i);
    for (int it = 0; it < w->iters; it++) {
        size_t n = 150 + (size_t)(it % 4) * 60;
        ref_sha3_256(in, n, want);
        switch (it % 5) {
        case 0: case 1:                                           /* synchronous */
            w->attempts++;
            if (hal_keccak_hash(KECCAK_MODE_SHA3_256, in, n, got, 32) != 0 || memcmp(got, want, 32)) w->bad++;
            break;
        case 2: case 3: {                                         /* async: submit, a little work, wait */
            hal_keccak_job j; w->attempts++;
            memset(got, 0, 32);
            if (hal_keccak_submit(&j, KECCAK_MODE_SHA3_256, in, n, got, 32) != 0) { w->bad++; break; }
            sleep_us(20);
            while (!hal_keccak_poll(&j)) sleep_us(5);
            if (hal_keccak_wait(&j) != 0 || memcmp(got, want, 32)) w->bad++;
            break; }
        default: {                                                /* two jobs at once from one thread (the second must go to software), then cancel one */
            hal_keccak_job a, b; uint8_t g2[32], g3[32]; memset(g2, 0, 32); memset(g3, 0, 32);
            w->attempts += 2;
            if (hal_keccak_submit(&a, KECCAK_MODE_SHA3_256, in, n, g2, 32) != 0 || hal_keccak_submit(&b, KECCAK_MODE_SHA3_256, in, n, g3, 32) != 0) { w->bad++; break; }
            if (it % 10 == 4) { int was_hw = a.hw; hal_keccak_cancel(&a); w->cancels += (unsigned long)was_hw; }   /* a is cancelled (only a job the FPGA took holds the engine); b is waited */
            else if (hal_keccak_wait(&a) != 0 || memcmp(g2, want, 32)) w->bad++;
            if (hal_keccak_wait(&b) != 0 || memcmp(g3, want, 32)) w->bad++;
            break; }
        }
    }
    return NULL;
}

int main(void) {
    printf("=== test_hw_queue_keccak_async ===\n");
    setenv("KECCAK_SIM_DELAY_US", "300", 1);
    unsetenv("PQ_HW_QUEUE");
    for (int i = 0; i < 512; i++) g_in[i] = (uint8_t)(i * 5 + 1);
    uint8_t out[32], want[32]; pq_hwq_stats_t q; hal_keccak_stats hs;
    ref_sha3_256(g_in, 200, want);

    printf("\n[1] a held job makes the next caller wait, then the FPGA serves it\n");
    {
        pq_hwq_cfg_t c = cfg(100, 300000, 20000000, 50000); fresh(NULL, &c);          /* software 20 ms: waiting is clearly worth it */
        hal_keccak_job j; one_t o = { 0 }; pthread_t t;
        CHECK("submit: FPGA took the job", hal_keccak_submit(&j, KECCAK_MODE_SHA3_256, g_in, 200, out, 32) == 0 && j.hw == 1);
        pthread_create(&t, NULL, hash_thread, &o);
        sleep_us(5000);                                                                 /* the other thread is now waiting for the engine */
        hal_keccak_hwq_get_stats(&q);
        CHECK("  the second caller has not been served yet (it waits)", q.hw_calls == 0 && q.fallbacks == 0);
        CHECK("  wait delivers the right digest", hal_keccak_wait(&j) == 0 && !memcmp(out, want, 32));
        pthread_join(t, NULL);
        hal_keccak_hwq_get_stats(&q); hal_keccak_get_stats(&hs);
        CHECK("  the second caller's digest is right", o.ok);
        CHECK("  it counted as a waited call and both jobs were served by the FPGA", q.waited_calls == 1 && q.hw_calls == 2 && q.fallbacks == 0 && hs.hw_calls == 2 && hs.sw_calls == 0);
        CHECK("  the engine is free again", !keccak_hw_busy());
    }

    printf("\n[2] a thread that holds a job itself: software at once, counted as a fallback\n");
    {
        pq_hwq_cfg_t c = cfg(100, 300000, 20000000, 50000); fresh(NULL, &c);
        hal_keccak_job a, b; uint8_t o2[32]; uint64_t t0 = 0;
        hal_keccak_submit(&a, KECCAK_MODE_SHA3_256, g_in, 200, out, 32);
        struct timespec s, e; clock_gettime(CLOCK_MONOTONIC, &s);
        hal_keccak_submit(&b, KECCAK_MODE_SHA3_256, g_in, 200, o2, 32);
        clock_gettime(CLOCK_MONOTONIC, &e); t0 = (uint64_t)((e.tv_sec - s.tv_sec) * 1000000000ll + (e.tv_nsec - s.tv_nsec));
        CHECK("second submit from the same thread: software, finished on return, digest right", b.hw == 0 && !memcmp(o2, want, 32));
        CHECK("  and it did not wait (well under the 50 ms cap)", t0 < 20000000ull);
        hal_keccak_wait(&b); hal_keccak_wait(&a);
        hal_keccak_hwq_get_stats(&q); hal_keccak_get_stats(&hs);
        CHECK("  counted: 1 fallback, 0 waits, 1 FPGA job; the HAL's busy counter saw it", q.fallbacks == 1 && q.waited_calls == 0 && q.hw_calls == 1 && hs.hw_busy == 1 && !memcmp(out, want, 32));
        one_t o = { 0 };
        hal_keccak_submit(&a, KECCAK_MODE_SHA3_256, g_in, 200, out, 32); hal_keccak_reset_stats(); hal_keccak_hwq_reset_stats();
        hash_thread(&o); hal_keccak_hwq_get_stats(&q);
        CHECK("a synchronous hash from the thread that holds a job goes to software at once: right digest, 1 fallback, no wait", o.ok && q.fallbacks == 1 && q.waited_calls == 0);
        hal_keccak_wait(&a);
    }

    printf("\n[3] old behaviour (no queue settings): the second caller goes to software at once\n");
    {
        fresh(NULL, NULL);
        hal_keccak_job j; one_t o = { 0 }; pthread_t t;
        hal_keccak_submit(&j, KECCAK_MODE_SHA3_256, g_in, 200, out, 32);
        pthread_create(&t, NULL, hash_thread, &o); pthread_join(t, NULL);
        hal_keccak_wait(&j); hal_keccak_hwq_get_stats(&q); hal_keccak_get_stats(&hs);
        CHECK("busy -> software, digest right, queue counters untouched, HAL counted the busy engine", o.ok && !q.hw_calls && !q.waited_calls && !q.fallbacks && hs.hw_busy == 1 && hs.hw_calls == 1 && hs.sw_calls == 1);
    }

    printf("\n[4] cancel\n");
    {
        pq_hwq_cfg_t c = cfg(100, 300000, 20000000, 50000); fresh(NULL, &c);
        hal_keccak_job j; uint8_t mark[32]; memset(mark, 0xCC, 32);
        hal_keccak_submit(&j, KECCAK_MODE_SHA3_256, g_in, 200, mark, 32);
        CHECK("cancel returns 0", hal_keccak_cancel(&j) == 0);
        uint8_t m2[32]; memset(m2, 0xCC, 32);
        CHECK("  `out` was not written", !memcmp(mark, m2, 32));
        CHECK("  the engine is free", !keccak_hw_busy());
        one_t o = { 0 }; hash_thread(&o); hal_keccak_hwq_get_stats(&q);
        CHECK("  the next caller gets it without waiting", o.ok && q.waited_calls == 0 && q.fallbacks == 0 && q.hw_calls == 1);
        CHECK("  cancelling a job that is already complete or empty is harmless", hal_keccak_cancel(&j) == 0);
    }

    printf("\n[5] nobody waits: the lease ends the hold\n");
    {
        pq_hwq_cfg_t c = cfg(100, 300000, 20000000, 50000); fresh("3000", &c);       /* lease 3 ms */
        unsigned long rbase = hal_keccak_async_reclaims();
        hal_keccak_job j; uint8_t jo[32]; memset(jo, 0, 32);
        hal_keccak_submit(&j, KECCAK_MODE_SHA3_256, g_in, 200, jo, 32);              /* ... and the caller walks away */
        sleep_us(8000);
        one_t o = { 0 }; hash_thread(&o); hal_keccak_hwq_get_stats(&q);
        CHECK("another caller after the lease gets the FPGA, no wait", o.ok && q.hw_calls == 1 && q.waited_calls == 0 && q.fallbacks == 0);
        unsigned long r0 = hal_keccak_async_reclaims();
        CHECK("  the reclaim was counted (once per leaked job)", r0 == rbase + 1);
        CHECK("  the late wait still delivers the right digest", hal_keccak_poll(&j) == 1 && hal_keccak_wait(&j) == 0 && !memcmp(jo, want, 32));
        hal_keccak_get_stats(&hs);
        CHECK("  (served in software, the engine is not touched again)", hs.sw_calls == 1 && !keccak_hw_busy());
        hal_keccak_hwq_reset_stats(); o.ok = 0; hash_thread(&o); hal_keccak_hwq_get_stats(&q);
        CHECK("  afterwards the queue is consistent: a plain call is FPGA, no wait", o.ok && q.hw_calls == 1 && q.waited_calls == 0 && q.fallbacks == 0);
        /* a lease of 0 = never reclaimed: the hold lasts until wait */
        fresh("0", &c);
        hal_keccak_submit(&j, KECCAK_MODE_SHA3_256, g_in, 200, jo, 32); sleep_us(8000);
        pthread_t t; o.ok = 0; pthread_create(&t, NULL, hash_thread, &o); pthread_join(t, NULL);
        hal_keccak_hwq_get_stats(&q);
        CHECK("lease 0: the hold is not reclaimed (the other caller waited its cap and went to software)", o.ok && q.fallbacks == 1 && hal_keccak_async_reclaims() == r0);
        hal_keccak_wait(&j);
    }

    printf("\n[6] the hard cap\n");
    {
        pq_hwq_cfg_t c = cfg(100, 300000, 20000000, 4000); fresh("0", &c);            /* cap 4 ms, job held much longer */
        hal_keccak_job j; one_t o = { 0 }; pthread_t t;
        hal_keccak_submit(&j, KECCAK_MODE_SHA3_256, g_in, 200, out, 32);
        struct timespec s, e; clock_gettime(CLOCK_MONOTONIC, &s);
        pthread_create(&t, NULL, hash_thread, &o); pthread_join(t, NULL);
        clock_gettime(CLOCK_MONOTONIC, &e);
        double ms = (e.tv_sec - s.tv_sec) * 1e3 + (e.tv_nsec - s.tv_nsec) / 1e6;
        hal_keccak_hwq_get_stats(&q);
        CHECK("the caller waited about the cap (>= 3 ms, < 200 ms), then software with the right digest", o.ok && ms >= 3.0 && ms < 200.0 && q.fallbacks == 1 && q.waited_calls == 0);
        hal_keccak_wait(&j);
    }

    printf("\n[7] mixed sync + async + cancel + double submit, queue on (hw 300 us, software 2 ms, cap 3 ms, threshold 100 B, lease 20 ms)\n");
    printf("   threads | attempts  hw  waited  fallbk  cancelled | reclaims\n");
    const int ths[] = { 1, 2, 4, 8, 16, 32 };
    for (int k = 0; k < 6; k++) {
        pq_hwq_cfg_t c = cfg(100, 300000, 2000000, 3000); fresh("20000", &c);
        lg_t w[32]; pthread_t t[32];
        for (int i = 0; i < ths[k]; i++) { w[i] = (lg_t){ i, 30, 0, 0, 0 }; pthread_create(&t[i], NULL, lg_thread, &w[i]); }
        unsigned long bad = 0, att = 0, canc = 0;
        for (int i = 0; i < ths[k]; i++) { pthread_join(t[i], NULL); bad += w[i].bad; att += w[i].attempts; canc += w[i].cancels; }
        hal_keccak_hwq_get_stats(&q); hal_keccak_get_stats(&hs);
        if (k == 0) CHECK("1 thread (a job and a double submit per round, no other caller): nothing ever waits", q.waited_calls == 0);
        printf("   %7d | %8lu %4lu %7lu %7lu %9lu | %lu\n", ths[k], att, (unsigned long)q.hw_calls, (unsigned long)q.waited_calls, (unsigned long)q.fallbacks, canc, hal_keccak_async_reclaims());
        char l[120];
        snprintf(l, sizeof l, "%2d threads: every digest (sync and async) equals OpenSSL", ths[k]); CHECK(l, bad == 0);
        snprintf(l, sizeof l, "%2d threads: hw + fallbacks + cancelled == attempts (every gate pass is accounted for)", ths[k]);
        CHECK(l, q.hw_calls + q.fallbacks + canc == att && q.small_sw == 0);
        snprintf(l, sizeof l, "%2d threads: the Keccak HAL counter agrees (hw_calls, and hw + sw == attempts - cancelled)", ths[k]);
        CHECK(l, hs.hw_calls == q.hw_calls && hs.hw_calls + hs.sw_calls == att - canc);
        snprintf(l, sizeof l, "%2d threads: nothing is left held (engine free, a plain call is FPGA without waiting)", ths[k]);
        hal_keccak_hwq_reset_stats(); one_t o = { 0 }; hash_thread(&o); hal_keccak_hwq_get_stats(&q);
        CHECK(l, !keccak_hw_busy() && o.ok && q.hw_calls == 1 && q.waited_calls == 0 && q.fallbacks == 0);
    }
    hal_keccak_shutdown();
    printf("\n%d/%d checks passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}

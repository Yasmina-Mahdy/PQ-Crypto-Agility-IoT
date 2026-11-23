/**
 * test_hw_queue_aes.c -- bounded-wait queue in front of the AES accelerator (hal/hw_queue.h, hal/hal.c).
 *
 * The "hardware" is a stand-in (hal_set_hw_backend_for_test) that holds the engine for HW_US microseconds and then calls the
 * SW backend, so nothing opens /dev/mem. The queue settings are given with hal_hwq_set_cfg_for_test (the real ones come
 * from the board preset). Policy per call: below min_bytes -> SW; engine free -> hardware; engine busy -> wait only if
 * (queued work + hardware time) < SW time for that size and not longer than the cap, else SW.
 *
 *   1. header unit tests: mode resolution (PQ_HW_QUEUE=0, uncalibrated preset), decisions, counters
 *   2. HAL, single threads: small -> SW; free -> HW; busy and worth it -> waits and gets HW; busy and not worth it -> SW at once;
 *      cap too short -> SW after about the cap; old behaviour (cfg NULL) -> SW at once, queue counters stay 0
 *   3. load generator, 1 / 2 / 4 / 8 / 16 / 32 threads (one session each): every result is checked against libsodium; the engine is
 *      never entered by two calls at once; hw + fallbacks + small == calls; the hardware serves more with the queue than without
 * Built plain and with ThreadSanitizer.
 */
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <sodium.h>
#include "hal.h"
#include "hw_queue.h"

static int tests_run = 0, tests_passed = 0;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

static uint64_t now_ns(void) { return hwq_now_ns(); }
static void sleep_us(unsigned us) { struct timespec ts = { us / 1000000, (long)(us % 1000000) * 1000 }; nanosleep(&ts, NULL); }

/* ---- stand-in hardware ---- */
static atomic_uint hw_us = 300;        /* time the engine is held per call */
static atomic_int  hw_entered, hw_inside, hw_overlap, park_first;
static pthread_mutex_t gm = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  gc = PTHREAD_COND_INITIALIZER;
static int parked, released;

static void hw_body(void) {
    int n = atomic_fetch_add(&hw_entered, 1) + 1;
    if (atomic_fetch_add(&hw_inside, 1) != 0) atomic_store(&hw_overlap, 1);
    if (n == 1 && atomic_load(&park_first)) {
        pthread_mutex_lock(&gm); parked = 1; pthread_cond_broadcast(&gc);
        while (!released) pthread_cond_wait(&gc, &gm);
        pthread_mutex_unlock(&gm);
    } else sleep_us(atomic_load(&hw_us));
    atomic_fetch_sub(&hw_inside, 1);
}
static int fake_enc(session_ctx_t *c, const uint8_t *pt, size_t n, const uint8_t *ad, size_t al, uint8_t *o, size_t *ol) { hw_body(); return hal_aes_gcm_sw_encrypt(c, pt, n, ad, al, o, ol); }
static int fake_dec(session_ctx_t *c, const uint8_t *ct, size_t n, const uint8_t *ad, size_t al, uint8_t *o, size_t *ol) { hw_body(); return hal_aes_gcm_sw_decrypt(c, ct, n, ad, al, o, ol); }
static void arm(int park) {
    atomic_store(&hw_entered, 0); atomic_store(&hw_overlap, 0); atomic_store(&park_first, park);
    pthread_mutex_lock(&gm); parked = released = 0; pthread_mutex_unlock(&gm);
    hal_reset_stats(); hal_hwq_reset_stats();
}
static void wait_parked(void) { pthread_mutex_lock(&gm); while (!parked) pthread_cond_wait(&gc, &gm); pthread_mutex_unlock(&gm); }
static void release_park(void) { pthread_mutex_lock(&gm); released = 1; pthread_cond_broadcast(&gc); pthread_mutex_unlock(&gm); }

static void make_ctx(session_ctx_t *c, uint8_t salt, backend_t b) {
    memset(c, 0, sizeof *c); c->backend = b;
    for (int i = 0; i < 32; i++) c->aes_key_enc[i] = c->aes_key_dec[i] = (uint8_t)(salt + i);
    for (int i = 0; i < 12; i++) c->iv_seed_enc[i] = c->iv_seed_dec[i] = (uint8_t)(0xA0 + salt + i);
}
static void ref_encrypt(const session_ctx_t *c, const uint8_t *pt, size_t n, uint8_t *out) {
    uint8_t iv[12]; memcpy(iv, c->iv_seed_enc, 12);
    for (int i = 0; i < 8; i++) iv[4 + i] ^= (uint8_t)(c->seq_num_enc >> (8 * i));
    unsigned long long l; crypto_aead_aes256gcm_encrypt(out, &l, pt, n, NULL, 0, NULL, iv, c->aes_key_enc);
}

/* cfg used by the tests: 64 B threshold; HW = 300 us per call; SW = 2000 us (a slow software); cap 3 ms */
static pq_hwq_cfg_t cfg(unsigned long min, unsigned long hw_ns, unsigned long sw_ns, unsigned long cap_us) {
    pq_hwq_cfg_t c = { min, hw_ns, 0, sw_ns, 0, cap_us }; return c;
}

typedef struct { session_ctx_t *c; const uint8_t *pt; size_t n; uint8_t *out; size_t ol; int rc; } job_t;
static void *enc_thread(void *p) { job_t *j = p; j->rc = hal_aes_gcm_encrypt(j->c, j->pt, j->n, NULL, 0, j->out, &j->ol); return NULL; }

/* ---- 1. header unit tests ---- */
static void unit_tests(void) {
    printf("\n[1] hw_queue.h: mode and decisions\n");
    pq_hwq_cfg_t cal = cfg(100, 1000, 5000, 100), unc = { 0 };
    static pq_hwq_t q1 = PQ_HWQ_INIT;
    CHECK("uncalibrated board config -> old behaviour (HWQ_GO, nothing queued, nothing counted)", hwq_enter(&q1, &unc, 10) == HWQ_GO && hwq_mode(&q1, &unc) == 0);
    hwq_leave(&q1, &unc, 10, 1);
    pq_hwq_stats_t s; hwq_get_stats(&q1, &s);
    CHECK("legacy mode counts nothing", !s.hw_calls && !s.small_sw && !s.fallbacks);
    static pq_hwq_t q2 = PQ_HWQ_INIT;
    CHECK("unknown board (NULL config) -> old behaviour", hwq_mode(&q2, NULL) == 0);
    static pq_hwq_t q3 = PQ_HWQ_INIT;
    setenv("PQ_HW_QUEUE", "0", 1);
    CHECK("PQ_HW_QUEUE=0 on a calibrated board -> old behaviour", hwq_mode(&q3, &cal) == 0);
    unsetenv("PQ_HW_QUEUE");
    static pq_hwq_t q4 = PQ_HWQ_INIT;
    CHECK("calibrated board, variable unset -> queue", hwq_mode(&q4, &cal) == 1);
    CHECK("below min_bytes -> HWQ_SW_SMALL", hwq_enter(&q4, &cal, 99) == HWQ_SW_SMALL);
    CHECK("engine free -> HWQ_GO", hwq_enter(&q4, &cal, 100) == HWQ_GO);
    CHECK("busy, hw(1000)+ahead(1000) < sw(5000) but the 100 us cap is shorter than the queue ahead -> HWQ_SW_BUSY: wait times out",
          hwq_enter(&q4, &cal, 100) == HWQ_SW_BUSY);
    hwq_leave(&q4, &cal, 100, 1);
    pq_hwq_cfg_t slow = cfg(0, 1000, 1500, 1000000);
    static pq_hwq_t q5 = PQ_HWQ_INIT; hwq_set_cfg(&q5, &slow);
    hwq_enter(&q5, NULL, 10);
    CHECK("busy, ahead(1000)+hw(1000) >= sw(1500) -> software at once, no waiting", hwq_enter(&q5, NULL, 10) == HWQ_SW_BUSY);
    hwq_get_stats(&q5, &s);
    CHECK("... counted as a fallback, not as waited", s.fallbacks == 1 && s.waited_calls == 0);
    hwq_leave(&q5, NULL, 10, 1);
    hwq_get_stats(&q5, &s);
    CHECK("hw_calls counts calls that report served", s.hw_calls == 1);
    { char line[200]; pq_hwq_stats_t f = { 3, 2, 1, 4, 5000, 4000 }; hwq_format_stats(&f, line, sizeof line);
      CHECK("counter line: hw_calls, waited, fallbacks, small, average and maximum wait", !strcmp(line, "hw_calls=3 waited=2 fallbacks=1 small_sw=4 avg_wait_us=2.5 max_wait_us=4.0")); }
    CHECK("0xFFFFFFFF threshold (never beneficial) -> every size is software", ({ pq_hwq_cfg_t n = cfg(0xFFFFFFFFUL, 1000, 5000, 100); static pq_hwq_t q6 = PQ_HWQ_INIT; hwq_set_cfg(&q6, &n); hwq_enter(&q6, NULL, 1 << 20) == HWQ_SW_SMALL; }));
}

/* ---- 2. HAL, single-threaded scenarios ---- */
static void scenarios(void) {
    uint8_t pt[512], o1[512 + 16], o2[512 + 16], r1[512 + 16], r2[512 + 16];
    for (unsigned i = 0; i < sizeof pt; i++) pt[i] = (uint8_t)(i * 5 + 1);
    session_ctx_t a, b; pq_hwq_stats_t q; hal_stats_t h;
    hal_set_hw_backend_for_test(fake_enc, fake_dec);

    printf("\n[2a] below the threshold -> SW, free engine -> HW\n");
    pq_hwq_cfg_t c1 = cfg(64, 300000, 2000000, 3000); hal_hwq_set_cfg_for_test(&c1);
    make_ctx(&a, 0x10, BACKEND_HW); arm(0);
    ref_encrypt(&a, pt, 63, r1);
    size_t l = 0;
    CHECK("63 B call ok and identical to libsodium", hal_aes_gcm_encrypt(&a, pt, 63, NULL, 0, o1, &l) == CRYPTO_OK && !memcmp(o1, r1, 63 + 16));
    CHECK("63 B call did not enter the hardware", atomic_load(&hw_entered) == 0);
    hal_hwq_get_stats(&q);
    CHECK("counted as small_sw", q.small_sw == 1 && q.hw_calls == 0);
    ref_encrypt(&a, pt, 64, r1);
    CHECK("64 B call ok", hal_aes_gcm_encrypt(&a, pt, 64, NULL, 0, o1, &l) == CRYPTO_OK && !memcmp(o1, r1, 64 + 16));
    hal_hwq_get_stats(&q); hal_get_stats(&h);
    CHECK("64 B call ran on the hardware, no wait", atomic_load(&hw_entered) == 1 && q.hw_calls == 1 && q.waited_calls == 0 && q.fallbacks == 0);
    CHECK("hal stats agree (1 axi enc, 1 SW fallback for the small one)", h.axi_enc == 1 && h.sw_fallback_enc == 1);

    printf("\n[2b] busy, waiting pays: the second call waits and then uses the hardware\n");
    arm(1);
    make_ctx(&a, 0x10, BACKEND_HW); make_ctx(&b, 0x20, BACKEND_HW);
    ref_encrypt(&b, pt, 128, r2);
    job_t ja = { &a, pt, 128, o1, 0, -99 };
    pq_hwq_cfg_t c2 = cfg(0, 100000, 50000000, 3000000); hal_hwq_set_cfg_for_test(&c2);   /* hw 0.1 ms, sw 50 ms, cap 3 s */
    pthread_t t; pthread_create(&t, NULL, enc_thread, &ja);
    wait_parked();
    job_t jb = { &b, pt, 128, o2, 0, -99 };
    pthread_t t2; pthread_create(&t2, NULL, enc_thread, &jb);
    sleep_us(30000);                                              /* B is now blocked in the queue, not served by SW */
    hal_get_stats(&h);
    CHECK("second call is still waiting after 30 ms (not sent to SW)", atomic_load(&hw_entered) == 1 && h.sw_fallback_enc == 0);
    release_park(); pthread_join(t, NULL); pthread_join(t2, NULL);
    CHECK("both calls ok, B identical to libsodium", ja.rc == CRYPTO_OK && jb.rc == CRYPTO_OK && !memcmp(o2, r2, 128 + 16));
    hal_hwq_get_stats(&q);
    CHECK("two hardware calls, one of them waited, no fallback", atomic_load(&hw_entered) == 2 && q.hw_calls == 2 && q.waited_calls == 1 && q.fallbacks == 0);
    CHECK("average wait is about the 30 ms B really waited (>= 25 ms: B starts waiting a moment after the sleep begins)", q.waited_calls && q.wait_ns_total / q.waited_calls >= 25000000ull);
    CHECK("the engine was never entered twice at once", !atomic_load(&hw_overlap));

    printf("\n[2c] busy, waiting does not pay (SW is faster than queue + HW): SW at once\n");
    arm(1);
    make_ctx(&a, 0x10, BACKEND_HW); make_ctx(&b, 0x20, BACKEND_HW);
    ref_encrypt(&b, pt, 128, r2);
    ja = (job_t){ &a, pt, 128, o1, 0, -99 };
    pq_hwq_cfg_t c3 = cfg(0, 5000000, 1000000, 3000000); hal_hwq_set_cfg_for_test(&c3);   /* hw 5 ms, sw 1 ms */
    pthread_create(&t, NULL, enc_thread, &ja); wait_parked();
    uint64_t t0 = now_ns();
    CHECK("second call returns at once with a correct result", hal_aes_gcm_encrypt(&b, pt, 128, NULL, 0, o2, &l) == CRYPTO_OK && !memcmp(o2, r2, 128 + 16));
    CHECK("... in under 20 ms while the engine is held", now_ns() - t0 < 20000000ull && atomic_load(&hw_entered) == 1);
    release_park(); pthread_join(t, NULL);
    hal_hwq_get_stats(&q); hal_get_stats(&h);
    CHECK("counted as a fallback, never as waited", q.fallbacks == 1 && q.waited_calls == 0 && h.hw_busy_fallbacks == 1);

    printf("\n[2d] busy, estimate says wait, but the hard cap is shorter than the holder: SW after about the cap\n");
    arm(1);
    make_ctx(&a, 0x10, BACKEND_HW); make_ctx(&b, 0x20, BACKEND_HW);
    ref_encrypt(&b, pt, 128, r2);
    ja = (job_t){ &a, pt, 128, o1, 0, -99 };
    pq_hwq_cfg_t c4 = cfg(0, 100000, 50000000, 5000); hal_hwq_set_cfg_for_test(&c4);       /* queue ahead 0.1 ms, cap 5 ms; the holder is parked */
    pthread_create(&t, NULL, enc_thread, &ja); wait_parked();
    t0 = now_ns();
    CHECK("second call correct", hal_aes_gcm_encrypt(&b, pt, 128, NULL, 0, o2, &l) == CRYPTO_OK && !memcmp(o2, r2, 128 + 16));
    uint64_t el = now_ns() - t0;
    CHECK("it waited about the cap (>= 5 ms, < 200 ms)", el >= 5000000ull && el < 200000000ull);
    release_park(); pthread_join(t, NULL);
    hal_hwq_get_stats(&q);
    CHECK("counted as a fallback, with its wait in the maximum", q.fallbacks == 1 && q.waited_calls == 0 && q.wait_ns_max >= 5000000ull);

    printf("\n[2e] old behaviour (no queue settings): busy -> SW at once, queue counters stay 0\n");
    hal_hwq_set_cfg_for_test(NULL); arm(1);
    make_ctx(&a, 0x10, BACKEND_HW); make_ctx(&b, 0x20, BACKEND_HW);
    ref_encrypt(&b, pt, 64, r2);
    ja = (job_t){ &a, pt, 64, o1, 0, -99 };
    pthread_create(&t, NULL, enc_thread, &ja); wait_parked();
    CHECK("second call correct and does not wait", hal_aes_gcm_encrypt(&b, pt, 64, NULL, 0, o2, &l) == CRYPTO_OK && !memcmp(o2, r2, 64 + 16));
    release_park(); pthread_join(t, NULL);
    hal_hwq_get_stats(&q); hal_get_stats(&h);
    CHECK("hw_busy_fallbacks == 1 and the queue counted nothing", h.hw_busy_fallbacks == 1 && !q.hw_calls && !q.fallbacks && !q.small_sw && !q.waited_calls);
    CHECK("a 4-byte call goes to the hardware (no size threshold in the old behaviour)", ({ arm(0); hal_aes_gcm_encrypt(&b, pt, 4, NULL, 0, o2, &l); atomic_load(&hw_entered) == 1; }));
}

/* ---- 3. load generator ---- */
typedef struct { int id; int calls; unsigned long bad; unsigned long calls_done; } lg_t;
static atomic_int lg_small_expected;
static void *lg_thread(void *p) {
    lg_t *w = p;
    session_ctx_t enc, dec; make_ctx(&enc, (uint8_t)(w->id * 3 + 1), BACKEND_HW); dec = enc;
    uint8_t pt[300], ct[300 + 16], back[300], ref[300 + 16];
    for (int i = 0; i < 300; i++) pt[i] = (uint8_t)(w->id + i);
    for (int i = 0; i < w->calls; i++) {
        size_t n = (i % 4 == 3) ? 32 : 200 + (size_t)(i % 5) * 20;       /* every 4th call is below the 64 B threshold */
        if (n < 64) atomic_fetch_add(&lg_small_expected, 1);
        ref_encrypt(&enc, pt, n, ref);
        size_t cl = 0, bl = 0;
        if (hal_aes_gcm_encrypt(&enc, pt, n, NULL, 0, ct, &cl) != CRYPTO_OK || cl != n + 16 || memcmp(ct, ref, cl)) w->bad++;
        if (hal_aes_gcm_decrypt(&dec, ct, cl, NULL, 0, back, &bl) != CRYPTO_OK || bl != n || memcmp(back, pt, n)) w->bad++;
        w->calls_done += 2;
    }
    return NULL;
}
static void run_load(int threads, int per_thread, unsigned long *calls, double *hw_share, pq_hwq_stats_t *q) {
    lg_t w[32]; pthread_t t[32];
    atomic_store(&lg_small_expected, 0);
    arm(0);
    for (int i = 0; i < threads; i++) { w[i] = (lg_t){ i, per_thread, 0, 0 }; pthread_create(&t[i], NULL, lg_thread, &w[i]); }
    unsigned long bad = 0, n = 0;
    for (int i = 0; i < threads; i++) { pthread_join(t[i], NULL); bad += w[i].bad; n += w[i].calls_done; }
    hal_hwq_get_stats(q);
    *calls = n; *hw_share = (double)q->hw_calls / (double)n;
    char label[96]; snprintf(label, sizeof label, "%2d threads: every result matches libsodium (%lu calls)", threads, n);
    CHECK(label, bad == 0);
    snprintf(label, sizeof label, "%2d threads: the engine was never entered twice at once", threads);
    CHECK(label, !atomic_load(&hw_overlap));
}

int main(void) {
    printf("=== test_hw_queue_aes ===\n");
    if (sodium_init() < 0 || !crypto_aead_aes256gcm_is_available()) { printf("SKIP: AES-256-GCM not available\n"); return 0; }
    unsetenv("PQ_HW_QUEUE");
    unit_tests();
    scenarios();

    printf("\n[3] load generator: 1..32 sessions share the engine (hw 300 us per call, software modelled at 2 ms, cap 3 ms, threshold 64 B)\n");
    atomic_store(&hw_us, 300);
    hal_set_hw_backend_for_test(fake_enc, fake_dec);
    const int ths[] = { 1, 2, 4, 8, 16, 32 };
    printf("   threads | queue: hw%%  waited  fallbk  small  avg wait us | old: hw%%\n");
    double share_q[6], share_old[6];
    for (int k = 0; k < 6; k++) {
        unsigned long n; pq_hwq_stats_t q, q0; double s;
        pq_hwq_cfg_t c = cfg(64, 300000, 2000000, 3000); hal_hwq_set_cfg_for_test(&c);
        run_load(ths[k], 40, &n, &s, &q); share_q[k] = s;
        char label[96]; snprintf(label, sizeof label, "%2d threads: hw + fallbacks + small == calls", ths[k]);
        CHECK(label, q.hw_calls + q.fallbacks + q.small_sw == n);
        snprintf(label, sizeof label, "%2d threads: small calls counted exactly", ths[k]);
        CHECK(label, q.small_sw == (unsigned long)atomic_load(&lg_small_expected) * 2);
        snprintf(label, sizeof label, "%2d threads: hardware entries == hw_calls", ths[k]);
        CHECK(label, (uint64_t)atomic_load(&hw_entered) == q.hw_calls);
        if (k == 0) { snprintf(label, sizeof label, "1 thread: nothing ever waits or falls back"); CHECK(label, q.waited_calls == 0 && q.fallbacks == 0); }
        hal_hwq_set_cfg_for_test(NULL);
        run_load(ths[k], 40, &n, &s, &q0); share_old[k] = (double)atomic_load(&hw_entered) / (double)n;
        printf("   %7d | %9.1f  %6lu  %6lu  %5lu  %11.1f | %8.1f\n", ths[k], share_q[k] * 100, (unsigned long)q.waited_calls, (unsigned long)q.fallbacks,
               (unsigned long)q.small_sw, q.waited_calls ? q.wait_ns_total / 1000.0 / q.waited_calls : 0.0, share_old[k] * 100);
    }
    /* a share comparison is statistical: on an oversubscribed machine one pair of runs can come out the wrong way round, so a
     * failed pair is repeated (at most twice more) before it counts */
    for (int k = 3; k <= 5; k += 2) {
        int ok = share_q[k] > share_old[k];
        for (int again = 0; !ok && again < 2; again++) {
            unsigned long n; pq_hwq_stats_t q, q0; double sq, so;
            pq_hwq_cfg_t c = cfg(64, 300000, 2000000, 3000); hal_hwq_set_cfg_for_test(&c);
            run_load(ths[k], 40, &n, &sq, &q);
            hal_hwq_set_cfg_for_test(NULL);
            run_load(ths[k], 40, &n, &so, &q0); so = (double)atomic_load(&hw_entered) / (double)n;
            ok = sq > so;
        }
        char label[96]; snprintf(label, sizeof label, "%2d threads: the queue serves more calls on the hardware than the old rule", ths[k]);
        CHECK(label, ok);
    }

    printf("\n%d/%d checks passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}

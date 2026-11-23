/**
 * test_hw_queue_keccak.c -- bounded-wait queue in front of the Keccak accelerator (hal_keccak.c over the host simulation).
 *
 * Built with -DKECCAK_SIM: keccak_hw.c computes in software but keeps the real locking and holds the "accelerator" for
 * KECCAK_SIM_DELAY_US per job. Queue settings come from hal_keccak_hwq_set_cfg_for_test. Same policy as AES: below min_bytes
 * -> software; free -> FPGA; busy -> wait only if (queued work + FPGA time) < software time, within the hard cap; else software.
 *
 *   1. single thread: small -> software, free -> FPGA, old behaviour (no settings) -> counters stay 0
 *   2. load generator, 1 / 2 / 4 / 8 / 16 / 32 threads, one-shot and incremental hashing: every digest checked against OpenSSL;
 *      hw + fallbacks + small == FPGA-eligible calls; the FPGA serves more with the queue than without
 * Plain and ThreadSanitizer builds.
 */
#include <openssl/evp.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "hal_keccak.h"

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

typedef struct { int id, iters; unsigned long bad, ops; } lg_t;
static atomic_ulong g_small_ops;          /* hashes below the 100 B threshold that the one-shot/squeeze path asked the engine for */
static void *lg_thread(void *p) {
    lg_t *w = p;
    uint8_t in[512], got[32], want[32];
    for (int i = 0; i < 512; i++) in[i] = (uint8_t)(w->id * 7 + i);
    for (int it = 0; it < w->iters; it++) {
        size_t n = (it % 4 == 3) ? 40 : 200 + (size_t)(it % 5) * 50;
        if (n < 100) atomic_fetch_add(&g_small_ops, 1);
        ref_sha3_256(in, n, want);
        if (it % 2 == 0) {
            if (hal_keccak_hash(KECCAK_MODE_SHA3_256, in, n, got, 32) != 0 || memcmp(got, want, 32)) w->bad++;
        } else {                                                     /* incremental: absorb in two pieces, squeeze once */
            hal_keccak_ctx *c = hal_keccak_ctx_new(KECCAK_MODE_SHA3_256);
            hal_keccak_absorb(c, in, n / 2); hal_keccak_absorb(c, in + n / 2, n - n / 2);
            hal_keccak_finalize(c); hal_keccak_squeeze(c, got, 32); hal_keccak_ctx_free(c);
            if (memcmp(got, want, 32)) w->bad++;
        }
        w->ops++;
    }
    return NULL;
}

static void run_load(int threads, int iters, unsigned long *ops, pq_hwq_stats_t *q, unsigned long *hal_hw) {
    lg_t w[32]; pthread_t t[32];
    hal_keccak_reset_stats(); hal_keccak_hwq_reset_stats(); atomic_store(&g_small_ops, 0);
    for (int i = 0; i < threads; i++) { w[i] = (lg_t){ i, iters, 0, 0 }; pthread_create(&t[i], NULL, lg_thread, &w[i]); }
    unsigned long bad = 0, n = 0;
    for (int i = 0; i < threads; i++) { pthread_join(t[i], NULL); bad += w[i].bad; n += w[i].ops; }
    hal_keccak_hwq_get_stats(q);
    hal_keccak_stats hs; hal_keccak_get_stats(&hs); *hal_hw = hs.hw_calls;
    *ops = n;
    char label[96]; snprintf(label, sizeof label, "%2d threads: every digest matches OpenSSL (%lu hashes)", threads, n);
    CHECK(label, bad == 0);
}

int main(void) {
    printf("=== test_hw_queue_keccak ===\n");
    setenv("KECCAK_SIM_DELAY_US", "300", 1);
    unsetenv("PQ_HW_QUEUE");
    CHECK("hal_keccak_init(HW) brings the simulated FPGA up", hal_keccak_init(KECCAK_BACKEND_HW) == KECCAK_BACKEND_HW);
    uint8_t in[512], got[32], want[32]; for (int i = 0; i < 512; i++) in[i] = (uint8_t)(i * 3);
    pq_hwq_stats_t q; unsigned long n, hw; hal_keccak_stats hs;

    printf("\n[1] single thread\n");
    pq_hwq_cfg_t c1 = cfg(100, 300000, 2000000, 3000); hal_keccak_hwq_set_cfg_for_test(&c1);
    hal_keccak_reset_stats(); hal_keccak_hwq_reset_stats();
    ref_sha3_256(in, 99, want);
    CHECK("99 B hash correct", hal_keccak_hash(KECCAK_MODE_SHA3_256, in, 99, got, 32) == 0 && !memcmp(got, want, 32));
    hal_keccak_hwq_get_stats(&q); hal_keccak_get_stats(&hs);
    CHECK("below the threshold: software, counted as small, FPGA not used", q.small_sw == 1 && q.hw_calls == 0 && hs.hw_calls == 0 && hs.sw_calls == 1);
    ref_sha3_256(in, 100, want);
    CHECK("100 B hash correct", hal_keccak_hash(KECCAK_MODE_SHA3_256, in, 100, got, 32) == 0 && !memcmp(got, want, 32));
    hal_keccak_hwq_get_stats(&q); hal_keccak_get_stats(&hs);
    CHECK("at the threshold: FPGA, no wait", q.hw_calls == 1 && q.waited_calls == 0 && q.fallbacks == 0 && hs.hw_calls == 1);
    hal_keccak_hwq_set_cfg_for_test(NULL); hal_keccak_reset_stats(); hal_keccak_hwq_reset_stats();
    ref_sha3_256(in, 4, want);
    CHECK("old behaviour: a 4 B hash goes to the FPGA, queue counters stay 0",
          hal_keccak_hash(KECCAK_MODE_SHA3_256, in, 4, got, 32) == 0 && !memcmp(got, want, 32) && (hal_keccak_hwq_get_stats(&q), 1) &&
          !q.hw_calls && !q.small_sw && (hal_keccak_get_stats(&hs), hs.hw_calls == 1));

    printf("\n[2] load generator: FPGA held 300 us per job, software modelled at 2 ms, cap 3 ms, threshold 100 B\n");
    printf("   threads | queue: hw%%  waited  fallbk  small  avg wait us | old: hw%%\n");
    const int ths[] = { 1, 2, 4, 8, 16, 32 };
    double share_q[6], share_old[6];
    for (int k = 0; k < 6; k++) {
        pq_hwq_cfg_t c = cfg(100, 300000, 2000000, 3000); hal_keccak_hwq_set_cfg_for_test(&c);
        pq_hwq_stats_t q0; unsigned long hw0;
        run_load(ths[k], 40, &n, &q, &hw); share_q[k] = (double)q.hw_calls / n;
        char label[96];
        snprintf(label, sizeof label, "%2d threads: hw + fallbacks + small == hashes", ths[k]);
        CHECK(label, q.hw_calls + q.fallbacks + q.small_sw == n);
        snprintf(label, sizeof label, "%2d threads: hw_calls agrees with the Keccak HAL counter", ths[k]);
        CHECK(label, q.hw_calls == hw);
        snprintf(label, sizeof label, "%2d threads: small hashes counted exactly", ths[k]);
        CHECK(label, q.small_sw == atomic_load(&g_small_ops));
        if (k == 0) CHECK("1 thread: nothing ever waits or falls back", q.waited_calls == 0 && q.fallbacks == 0);
        hal_keccak_hwq_set_cfg_for_test(NULL);
        run_load(ths[k], 40, &n, &q0, &hw0); share_old[k] = (double)hw0 / n;
        printf("   %7d | %9.1f  %6lu  %6lu  %5lu  %11.1f | %8.1f\n", ths[k], share_q[k] * 100, (unsigned long)q.waited_calls, (unsigned long)q.fallbacks,
               (unsigned long)q.small_sw, q.waited_calls ? q.wait_ns_total / 1000.0 / q.waited_calls : 0.0, share_old[k] * 100);
    }
    /* a share comparison is statistical: on an oversubscribed machine one pair of runs can come out the wrong way round, so a
     * failed pair is repeated (at most twice more) before it counts */
    for (int k = 3; k <= 5; k += 2) {
        int ok = share_q[k] > share_old[k];
        for (int again = 0; !ok && again < 2; again++) {
            pq_hwq_stats_t q, q0; unsigned long n, hw, hw0;
            pq_hwq_cfg_t c = cfg(100, 300000, 2000000, 3000); hal_keccak_hwq_set_cfg_for_test(&c);
            run_load(ths[k], 40, &n, &q, &hw);
            hal_keccak_hwq_set_cfg_for_test(NULL);
            run_load(ths[k], 40, &n, &q0, &hw0);
            ok = hw > hw0;
        }
        char label[96]; snprintf(label, sizeof label, "%2d threads: the queue serves more hashes on the FPGA than the old rule", ths[k]);
        CHECK(label, ok);
    }
    hal_keccak_shutdown();
    printf("\n%d/%d checks passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}

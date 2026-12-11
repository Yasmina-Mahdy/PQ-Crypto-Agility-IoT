/**
 * test_multi_session_keccak.c — many threads/processes sharing the ONE Keccak accelerator (host simulation)
 *
 * (Board build without -DKECCAK_SIM: real FPGA and /run/keccak_hw.lock; run as root, set up as in docs/hardware/board_reload.md:
 *  gcc -O2 -std=gnu11 -Ihal_keccak -o test_multi_session_keccak_hw tests/test_multi_session_keccak.c hal/keccak/hal_keccak.c \
 *      hal/keccak/keccak_hw.c hal/keccak/keccak_sw.c -lcrypto -lpthread)
 * Built with -DKECCAK_SIM: keccak_hw.c computes the result in software but keeps the real locking (in-process
 * mutex trylock + flock on KECCAK_LOCKFILE) and holds the "accelerator" KECCAK_SIM_DELAY_US per job, so other
 * threads find it busy. Every result is compared with OpenSSL's SHA-3/SHAKE (independent of keccak_sw.c).
 *
 * A "session" here is one thread with its own hal_keccak_ctx / hal_keccak_job objects (one thread per object).
 * For N = 2, 4, 8, 16 threads, on the software backend and then on the (simulated) FPGA backend:
 *   - mixed one-shot, asynchronous and incremental hashing of 0, 1, 16, 17, 136, 4096 byte messages, all modes
 *   - zero mismatches against OpenSSL
 *   - hw_calls + sw_calls == number of one-shot + async operations (every call served by exactly one path)
 *   - fallbacks (hw_busy) are reported, never treated as failures
 * Then, with two real processes: while process A has a job in flight on the accelerator, process B must be
 * served in software (flock busy) with a correct result; once A is done, B uses the accelerator.
 */

#include <openssl/evp.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "hal_keccak.h"

static int tests_run = 0, tests_passed = 0;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

#define ITERS 300

/* ---- reference: OpenSSL ------------------------------------------------------------------------------------ */
static void ref_hash(int mode, const uint8_t *in, size_t n, uint8_t *out, size_t outlen) {
    static const char *names[] = { "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE-128", "SHAKE-256" };
    EVP_MD *md = EVP_MD_fetch(NULL, names[mode], NULL);
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    EVP_DigestInit_ex(c, md, NULL);
    EVP_DigestUpdate(c, in, n);
    if (mode >= KECCAK_MODE_SHAKE128) EVP_DigestFinalXOF(c, out, outlen);
    else { unsigned l; uint8_t d[64]; EVP_DigestFinal_ex(c, d, &l); memcpy(out, d, outlen); }
    EVP_MD_CTX_free(c);
    EVP_MD_free(md);
}

/* ---- per-thread work ------------------------------------------------------------------------------------- */
static const size_t SIZES[] = { 0, 1, 16, 17, 136, 4096 };
#define NSIZES (sizeof SIZES / sizeof *SIZES)
static const size_t DIGEST[] = { 28, 32, 48, 64 };

typedef struct { int id; uint64_t rng; unsigned long counted, mismatches; } worker_t;

static uint64_t next(worker_t *w) { uint64_t x = w->rng; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return w->rng = x; }

static void *worker(void *p) {
    worker_t *w = p;
    uint8_t in[4096], got[256], want[256];
    for (int it = 0; it < ITERS; it++) {
        size_t n = SIZES[next(w) % NSIZES];
        for (size_t i = 0; i < n; i++) in[i] = (uint8_t)next(w);
        int mode = (int)(next(w) % KECCAK_NUM_MODES);
        size_t outlen = mode < KECCAK_MODE_SHAKE128 ? DIGEST[mode] : 1 + next(w) % 200;
        int kind = (int)(next(w) % 3);                      /* 0 one-shot, 1 async, 2 incremental */
        ref_hash(mode, in, n, want, outlen);
        memset(got, 0xEE, sizeof got);
        if (kind == 0) {
            hal_keccak_hash(mode, in, n, got, outlen); w->counted++;
        } else if (kind == 1) {
            hal_keccak_job j;
            hal_keccak_submit(&j, mode, in, n, got, outlen);
            for (volatile int spin = 0; spin < 50; spin++) ;          /* "other work" */
            hal_keccak_wait(&j); w->counted++;
        } else {
            hal_keccak_ctx *c = hal_keccak_ctx_new(mode);
            size_t cut = n ? next(w) % (n + 1) : 0;
            hal_keccak_absorb(c, in, cut);
            hal_keccak_absorb(c, in + cut, n - cut);
            hal_keccak_squeeze(c, got, outlen / 2);                   /* squeeze in two pieces */
            hal_keccak_squeeze(c, got + outlen / 2, outlen - outlen / 2);
            hal_keccak_ctx_free(c);
        }
        if (memcmp(got, want, outlen)) w->mismatches++;
    }
    return NULL;
}

/* returns total mismatches; fills the one-shot+async count */
static unsigned long run_threads(int nthreads, unsigned long *counted) {
    pthread_t t[16]; worker_t w[16];
    for (int i = 0; i < nthreads; i++) { w[i] = (worker_t){ .id = i, .rng = 0x9E3779B97F4A7C15ull * (uint64_t)(i + 1) }; pthread_create(&t[i], NULL, worker, &w[i]); }
    unsigned long bad = 0; *counted = 0;
    for (int i = 0; i < nthreads; i++) { pthread_join(t[i], NULL); bad += w[i].mismatches; *counted += w[i].counted; }
    return bad;
}

static void phase(const char *name, keccak_backend_t req, int expect_hw) {
    printf("\n[%s]\n", name);
    static const int NS[] = { 2, 4, 8, 16 };
    for (unsigned k = 0; k < sizeof NS / sizeof *NS; k++) {
        int n = NS[k];
        hal_keccak_shutdown();
        hal_keccak_init(req);
        hal_keccak_reset_stats();
        unsigned long counted, bad = run_threads(n, &counted);
        hal_keccak_stats s; hal_keccak_get_stats(&s);
        unsigned long served = s.hw_calls + s.sw_calls;
        /* incremental sessions add their own hw/sw counts, so served >= counted; the one-shot + async calls alone
         * are exactly accounted for when no incremental call ran, which is checked in the stats phase below */
        char label[96];
        snprintf(label, sizeof label, "%s N=%-2d: zero mismatches vs OpenSSL", name, n);
        CHECK(label, bad == 0);
        snprintf(label, sizeof label, "%s N=%-2d: every call served by hw or sw (served %lu >= counted %lu)", name, n, served, counted);
        CHECK(label, served >= counted);
        if (!expect_hw) { snprintf(label, sizeof label, "%s N=%-2d: software backend never used the FPGA", name, n); CHECK(label, s.hw_calls == 0); }
        printf("        hw share: hw=%lu sw=%lu (busy fallbacks %lu, hw failures %lu) -> %.1f%% on hw\n",
               s.hw_calls, s.sw_calls, s.hw_busy, s.hw_fail, served ? 100.0 * s.hw_calls / served : 0.0);
        snprintf(label, sizeof label, "%s N=%-2d: no FPGA failures (busy is not a failure)", name, n);
        CHECK(label, s.hw_fail == 0);
    }
}

/* exact accounting: one-shot and async only, so hw_calls + sw_calls must equal the number of calls */
static void *worker_exact(void *p) {
    worker_t *w = p;
    uint8_t in[4096], got[64], want[64];
    for (int it = 0; it < ITERS; it++) {
        size_t n = SIZES[next(w) % NSIZES];
        for (size_t i = 0; i < n; i++) in[i] = (uint8_t)next(w);
        int mode = (int)(next(w) % 4);                       /* SHA-3 fixed-length modes */
        ref_hash(mode, in, n, want, DIGEST[mode]);
        if (next(w) & 1) hal_keccak_hash(mode, in, n, got, DIGEST[mode]);
        else { hal_keccak_job j; hal_keccak_submit(&j, mode, in, n, got, DIGEST[mode]); hal_keccak_wait(&j); }
        w->counted++;
        if (memcmp(got, want, DIGEST[mode])) w->mismatches++;
    }
    return NULL;
}

static void exact_accounting(void) {
    printf("\n[exact accounting: one-shot + async only]\n");
    hal_keccak_shutdown(); hal_keccak_init(KECCAK_BACKEND_HW); hal_keccak_reset_stats();
    pthread_t t[8]; worker_t w[8];
    for (int i = 0; i < 8; i++) { w[i] = (worker_t){ .id = i, .rng = 0xD1B54A32D192ED03ull * (uint64_t)(i + 1) }; pthread_create(&t[i], NULL, worker_exact, &w[i]); }
    unsigned long counted = 0, bad = 0;
    for (int i = 0; i < 8; i++) { pthread_join(t[i], NULL); counted += w[i].counted; bad += w[i].mismatches; }
    hal_keccak_stats s; hal_keccak_get_stats(&s);
    printf("        calls=%lu hw=%lu sw=%lu busy=%lu\n", counted, s.hw_calls, s.sw_calls, s.hw_busy);
    CHECK("8 threads: zero mismatches", bad == 0);
    CHECK("hw_calls + sw_calls == total calls", s.hw_calls + s.sw_calls == counted);
    CHECK("busy fallbacks are a subset of software calls", s.hw_busy <= s.sw_calls);
}

/* ---- two processes ---------------------------------------------------------------------------------------- */
static int child_hash_while_busy(int expect_hw) {
    uint8_t in[100], got[32], want[32];
    for (int i = 0; i < 100; i++) in[i] = (uint8_t)(i * 5 + 1);
    ref_hash(KECCAK_MODE_SHA3_256, in, sizeof in, want, 32);
    hal_keccak_shutdown();                 /* drop the state inherited from the parent, open our own */
    hal_keccak_init(KECCAK_BACKEND_HW);
    hal_keccak_reset_stats();
    hal_keccak_hash(KECCAK_MODE_SHA3_256, in, sizeof in, got, 32);
    hal_keccak_stats s; hal_keccak_get_stats(&s);
    if (memcmp(got, want, 32)) return 10;
    if (expect_hw)  return (s.hw_calls == 1 && s.hw_busy == 0) ? 0 : 11;
    /* the busy accelerator is noticed already by the start-up self-test, so the HAL starts out in software */
    return (s.hw_calls == 0 && s.sw_calls == 1 && s.hw_fail == 0) ? 0 : 12;
}

static void two_processes(void) {
    printf("\n[two processes]\n");
    hal_keccak_shutdown(); hal_keccak_init(KECCAK_BACKEND_HW);
    uint8_t in[100], out[32], want[32];
    for (int i = 0; i < 100; i++) in[i] = (uint8_t)(i * 5 + 1);
    ref_hash(KECCAK_MODE_SHA3_256, in, sizeof in, want, 32);

    hal_keccak_job j;
    hal_keccak_submit(&j, KECCAK_MODE_SHA3_256, in, sizeof in, out, 32);    /* process A: job in flight, flock held */
    pid_t c = fork();
    if (c == 0) _exit(child_hash_while_busy(0));
    int st = 0; waitpid(c, &st, 0);
    CHECK("process B finds the accelerator busy: served by software, correct result, no failure",
          WIFEXITED(st) && WEXITSTATUS(st) == 0);
    hal_keccak_wait(&j);
    CHECK("process A's own job completed correctly", memcmp(out, want, 32) == 0);

    c = fork();
    if (c == 0) _exit(child_hash_while_busy(1));
    waitpid(c, &st, 0);
    CHECK("after A is done, process B uses the accelerator", WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

int main(void) {
    printf("=== test_multi_session_keccak (KECCAK_SIM, flock + mutex) ===\n");
#ifdef KECCAK_SIM
    char lock[] = "/tmp/keccak_ms_test_XXXXXX";
    int fd = mkstemp(lock); if (fd >= 0) close(fd);
    setenv("KECCAK_LOCKFILE", lock, 1);
    setenv("KECCAK_SIM_DELAY_US", "150", 1);          /* keep each job in the accelerator long enough to be found busy */
#endif
    setenv("KECCAK_RETRY_SEC", "0", 1);

    phase("software backend", KECCAK_BACKEND_SW, 0);
    phase("FPGA backend", KECCAK_BACKEND_HW, 1);
    exact_accounting();
    two_processes();

#ifdef KECCAK_SIM
    unlink(lock);
#endif
    hal_keccak_shutdown();
    printf("\n%d/%d checks passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}

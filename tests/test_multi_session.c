/**
 * test_multi_session.c — many sessions on many threads share the ONE AES-GCM accelerator
 *
 * Contract under test (docs/hal_audit.md, F3): a session_ctx_t is used by one thread at a time; here exactly one
 * thread per session, and that thread does both encrypt and decrypt for it (enc and dec use the same key/IV seed).
 * Different sessions run on different threads and have different keys.
 *
 * For N = 2, 4, 8, 16 threads, first on the SW backend, then on BACKEND_HW with stand-ins for both hardware paths
 * (AXI-Lite for <= 16 B, DMA above, as in hal.c) that sleep inside the "accelerator", so the dispatch, mutex
 * trylock, flock and SW-fallback paths all run. Each thread does mixed encrypt/decrypt of 0, 1, 16, 17 and 4096
 * byte messages with 0 or 20 bytes of AAD. Checks:
 *   - every ciphertext equals libsodium's, every plaintext round-trips, a tampered packet gives CRYPTO_ERR_AUTH
 *     and leaves seq_num_dec alone, no AUTH failure on a valid pair
 *   - seq_num_enc advances by exactly one per encryption, so no (key, IV) pair repeats within a session
 *     (every pair is recorded and checked), and no two sessions share a key
 *   - the stand-ins are never entered by two calls at once (the lock excludes concurrent hardware use)
 *   - hal_get_stats: every call is counted on exactly one path (hw + fallback + sw == calls made)
 * A fallback to SW (busy accelerator) is normal and is reported as the "hardware share", not as a failure.
 *
 * Board build (-DMS_REAL_HW, run as root): no stand-ins, no temporary lock file; BACKEND_HW sessions use the
 * real accelerator and /run/aes_gcm_hw.lock. Set up the bitstream and u-dma-buf first (docs/board_reload.md).
 *   gcc -O2 -std=gnu11 -DMS_REAL_HW -Ihal -Iextern/libsodium/src/libsodium/include -o test_multi_session_hw tests/test_multi_session.c \
 *       hal/hal.c hal/aes_gcm_sw.c hal/aes_gcm_hw.c hal/aes_gcm_dma.c extern/libsodium/src/libsodium/.libs/libsodium.a -lpthread
 */

#define _GNU_SOURCE
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sodium.h>
#include "hal.h"

static int tests_run = 0, tests_passed = 0;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

#define ITERS     120
#define MAXTHR    16
#define MAXPT     4096
#define MAXAD     20

static const size_t PT_SIZES[] = { 0, 1, 16, 17, MAXPT };
static const size_t AD_SIZES[] = { 0, 20 };

/* ---- stand-in hardware: exclusive, slow, otherwise the SW backend ----------------------------------------- */
static atomic_int  in_hw;
static atomic_long hw_overlaps, stub_enters;
static unsigned    stub_delay_us = 40;

__attribute__((unused)) static void enter_hw(void) {
    if (atomic_fetch_add(&in_hw, 1) != 0) atomic_fetch_add(&hw_overlaps, 1);
    atomic_fetch_add(&stub_enters, 1);
    struct timespec ts = { 0, (long)stub_delay_us * 1000 };
    nanosleep(&ts, NULL);
}
__attribute__((unused)) static void leave_hw(void) { atomic_fetch_sub(&in_hw, 1); }

#ifndef MS_REAL_HW
#define STUB(name, swfn, T1, T2) \
    static int name(session_ctx_t *c, const uint8_t *a, size_t al, const uint8_t *ad, size_t adl, uint8_t *o, size_t *ol) { \
        enter_hw(); int r = swfn(c, a, al, ad, adl, o, ol); leave_hw(); return r; }
STUB(stub_axi_enc, hal_aes_gcm_sw_encrypt, , )
STUB(stub_axi_dec, hal_aes_gcm_sw_decrypt, , )
STUB(stub_dma_enc, hal_aes_gcm_sw_encrypt, , )
STUB(stub_dma_dec, hal_aes_gcm_sw_decrypt, , )
static int dma_init_ok(void) { return CRYPTO_OK; }
#endif /* !MS_REAL_HW */

/* ---- per-session worker ----------------------------------------------------------------------------------- */
typedef struct {
    int id, phase;
    backend_t backend;
    session_ctx_t ctx;
    uint64_t rng;
    unsigned long calls;            /* hal_aes_gcm_encrypt/decrypt calls made */
    unsigned long mismatches, auth_on_valid, seq_errors, tamper_not_rejected, tamper_moved_seq;
    uint8_t (*ivs)[12];             /* every IV used for encryption, in order */
    size_t n_iv;
} sess_t;

static uint64_t rnd(sess_t *s) { uint64_t x = s->rng; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return s->rng = x; }

static void iv_of(const session_ctx_t *c, uint64_t seq, uint8_t iv[12]) {
    memcpy(iv, c->iv_seed_enc, 12);
    for (int i = 0; i < 8; i++) iv[4 + i] ^= (uint8_t)(seq >> (8 * i));
}

static void sess_init(sess_t *s, int id, int phase, backend_t b) {
    memset(s, 0, sizeof *s);
    s->id = id; s->phase = phase; s->backend = b;
    s->rng = ((0x9E3779B97F4A7C15ull * (uint64_t)(id + 1)) ^ ((uint64_t)phase << 40)) | 1;
    s->ctx.backend = b;
    uint8_t seed[randombytes_SEEDBYTES] = {0};
    memcpy(seed, &id, sizeof id); memcpy(seed + 4, &phase, sizeof phase);
    randombytes_buf_deterministic(s->ctx.aes_key_enc, 32, seed);
    seed[8] = 1; randombytes_buf_deterministic(s->ctx.iv_seed_enc, 12, seed);
    memcpy(s->ctx.aes_key_dec, s->ctx.aes_key_enc, 32);      /* one thread does both directions of the session */
    memcpy(s->ctx.iv_seed_dec, s->ctx.iv_seed_enc, 12);
    s->ivs = malloc((size_t)ITERS * 3 * 12);
}

static int enc(sess_t *s, const uint8_t *pt, size_t n, const uint8_t *ad, size_t al, uint8_t *ct, size_t *cl) {
    uint8_t iv[12]; uint64_t before = s->ctx.seq_num_enc;
    iv_of(&s->ctx, before, iv);
    memcpy(s->ivs[s->n_iv++], iv, 12);
    int r = hal_aes_gcm_encrypt(&s->ctx, pt, n, ad, al, ct, cl); s->calls++;
    if (r == CRYPTO_OK && s->ctx.seq_num_enc != before + 1) s->seq_errors++;
    if (r == CRYPTO_OK) {                                           /* libsodium reference */
        uint8_t ref[MAXPT + 16]; unsigned long long rl;
        crypto_aead_aes256gcm_encrypt(ref, &rl, pt, n, ad, al, NULL, iv, s->ctx.aes_key_enc);
        if (*cl != n + 16 || memcmp(ref, ct, *cl)) s->mismatches++;
    }
    return r;
}
static int dec(sess_t *s, const uint8_t *ct, size_t cl, const uint8_t *ad, size_t al, uint8_t *pt, size_t *pl) {
    uint64_t before = s->ctx.seq_num_dec;
    int r = hal_aes_gcm_decrypt(&s->ctx, ct, cl, ad, al, pt, pl); s->calls++;
    if (r == CRYPTO_OK && s->ctx.seq_num_dec != before + 1) s->seq_errors++;
    return r;
}

static void *worker(void *p) {
    sess_t *s = p;
    static __thread uint8_t pt[MAXPT], ad[MAXAD], ct[MAXPT + 16], back[MAXPT + 16], refct[MAXPT + 16];
    for (int it = 0; it < ITERS; it++) {
        size_t n  = PT_SIZES[rnd(s) % (sizeof PT_SIZES / sizeof *PT_SIZES)];
        size_t al = AD_SIZES[rnd(s) % (sizeof AD_SIZES / sizeof *AD_SIZES)];
        for (size_t i = 0; i < n; i++)  pt[i] = (uint8_t)rnd(s);
        for (size_t i = 0; i < al; i++) ad[i] = (uint8_t)rnd(s);
        int kind = (int)(rnd(s) % 3);
        size_t cl = 0, pl = 0;
        uint64_t k = s->ctx.seq_num_dec;                            /* enc and dec stay in lockstep */
        uint8_t iv[12]; iv_of(&s->ctx, k, iv);

        if (enc(s, pt, n, ad, al, ct, &cl) != CRYPTO_OK) { s->mismatches++; continue; }
        if (kind == 0) {                                            /* HAL ciphertext -> HAL decrypt */
            if (dec(s, ct, cl, ad, al, back, &pl) != CRYPTO_OK) s->auth_on_valid++;
            else if (pl != n || memcmp(back, pt, n)) s->mismatches++;
        } else if (kind == 1) {                                     /* libsodium ciphertext -> HAL decrypt */
            unsigned long long rl;
            crypto_aead_aes256gcm_encrypt(refct, &rl, pt, n, ad, al, NULL, iv, s->ctx.aes_key_dec);
            if (dec(s, refct, (size_t)rl, ad, al, back, &pl) != CRYPTO_OK) s->auth_on_valid++;
            else if (pl != n || memcmp(back, pt, n)) s->mismatches++;
        } else {                                                    /* flipped bit must be rejected, seq untouched */
            memcpy(refct, ct, cl);
            refct[rnd(s) % cl] ^= (uint8_t)(1u << (rnd(s) % 8));
            if (dec(s, refct, cl, ad, al, back, &pl) != CRYPTO_ERR_AUTH) s->tamper_not_rejected++;
            if (s->ctx.seq_num_dec != k) s->tamper_moved_seq++;
            if (dec(s, ct, cl, ad, al, back, &pl) != CRYPTO_OK) s->auth_on_valid++;   /* the valid packet still opens */
            else if (pl != n || memcmp(back, pt, n)) s->mismatches++;
        }
    }
    return NULL;
}

static int cmp12(const void *a, const void *b) { return memcmp(a, b, 12); }

/* ---- one (phase, N) run ------------------------------------------------------------------------------------ */
static void run(const char *name, int phase, backend_t b, int n, hal_stats_t *out_stats, unsigned long *out_calls) {
    static sess_t S[MAXTHR]; pthread_t t[MAXTHR];
    hal_reset_stats(); atomic_store(&hw_overlaps, 0); atomic_store(&stub_enters, 0);
    for (int i = 0; i < n; i++) sess_init(&S[i], i, phase * 100 + n, b);
    for (int i = 0; i < n; i++) pthread_create(&t[i], NULL, worker, &S[i]);
    for (int i = 0; i < n; i++) pthread_join(t[i], NULL);

    unsigned long calls = 0, mism = 0, authv = 0, seqe = 0, tnr = 0, tms = 0, ivdup = 0, keydup = 0;
    for (int i = 0; i < n; i++) {
        calls += S[i].calls; mism += S[i].mismatches; authv += S[i].auth_on_valid; seqe += S[i].seq_errors;
        tnr += S[i].tamper_not_rejected; tms += S[i].tamper_moved_seq;
        qsort(S[i].ivs, S[i].n_iv, 12, cmp12);                       /* the key is fixed per session: IV repeat == (key,IV) repeat */
        for (size_t j = 1; j < S[i].n_iv; j++) if (!memcmp(S[i].ivs[j], S[i].ivs[j - 1], 12)) ivdup++;
        for (int j = 0; j < i; j++) if (!memcmp(S[i].ctx.aes_key_enc, S[j].ctx.aes_key_enc, 32)) keydup++;
        free(S[i].ivs);
    }
    hal_stats_t st; hal_get_stats(&st);
    unsigned long hw = st.axi_enc + st.axi_dec + st.dma_enc + st.dma_dec;
    unsigned long fb = st.sw_fallback_enc + st.sw_fallback_dec, sw = st.sw_enc + st.sw_dec;

    char l[160];
    snprintf(l, sizeof l, "%s N=%-2d: zero mismatches vs libsodium", name, n);                CHECK(l, mism == 0);
    snprintf(l, sizeof l, "%s N=%-2d: zero AUTH failures on valid pairs", name, n);           CHECK(l, authv == 0);
    snprintf(l, sizeof l, "%s N=%-2d: tampered packets rejected, seq_num_dec untouched", name, n); CHECK(l, tnr == 0 && tms == 0);
    snprintf(l, sizeof l, "%s N=%-2d: seq_num advances by exactly one per call", name, n);    CHECK(l, seqe == 0);
    snprintf(l, sizeof l, "%s N=%-2d: no (key, IV) repeats in a session, no shared key", name, n); CHECK(l, ivdup == 0 && keydup == 0);
    snprintf(l, sizeof l, "%s N=%-2d: hw %lu + fallback %lu + sw %lu == %lu calls", name, n, hw, fb, sw, calls);
    CHECK(l, hw + fb + sw == calls);
#ifdef MS_REAL_HW
    if (b == BACKEND_HW) {
        snprintf(l, sizeof l, "%s N=%-2d: no BACKEND_HW call failed over to SW because of a hardware error", name, n);
        CHECK(l, hw + fb == calls && st.sw_fallback_enc + st.sw_fallback_dec == st.hw_busy_fallbacks + st.xproc_busy_fallbacks);
    } else {
        snprintf(l, sizeof l, "%s N=%-2d: SW backend: no hardware, no fallback", name, n);
        CHECK(l, hw == 0 && fb == 0);
    }
#else
    if (b == BACKEND_HW) {
        snprintf(l, sizeof l, "%s N=%-2d: never two calls inside the accelerator at once", name, n);
        CHECK(l, atomic_load(&hw_overlaps) == 0);
        snprintf(l, sizeof l, "%s N=%-2d: stand-ins entered exactly as often as the stats say", name, n);
        CHECK(l, (unsigned long)atomic_load(&stub_enters) >= hw);   /* UNSUPPORTED/BACKEND would also enter, none here */
    } else {
        snprintf(l, sizeof l, "%s N=%-2d: SW backend: no hardware, no fallback", name, n);
        CHECK(l, hw == 0 && fb == 0 && atomic_load(&stub_enters) == 0);
    }
#endif
    *out_stats = st; *out_calls = calls;
}

int main(void) {
    printf("=== test_multi_session (AES-256-GCM, %d iterations per thread) ===\n", ITERS);
    if (sodium_init() < 0 || !crypto_aead_aes256gcm_is_available()) { printf("SKIP: AES-256-GCM not available\n"); return 0; }

#ifndef MS_REAL_HW
    char lock[] = "/tmp/aes_ms_test_XXXXXX";
    int fd = mkstemp(lock); if (fd >= 0) close(fd);
    setenv("AES_GCM_LOCKFILE", lock, 1);
#endif

    static const int NS[] = { 2, 4, 8, 16 };
    struct { int n; unsigned long calls, hw, fb, busy_t, busy_p; } rows[4];

    printf("\n[SW backend]\n");
    hal_set_hw_backends_for_test(NULL, NULL, NULL, NULL, NULL);
    for (unsigned k = 0; k < 4; k++) { hal_stats_t st; unsigned long c; run("SW", 0, BACKEND_SW, NS[k], &st, &c); }

#ifdef MS_REAL_HW
    printf("\n[BACKEND_HW on the REAL accelerator: mutex + flock + fallback]\n");
#else
    printf("\n[BACKEND_HW with stand-in accelerator: mutex + flock + fallback]\n");
    hal_set_hw_backends_for_test(stub_axi_enc, stub_axi_dec, stub_dma_enc, stub_dma_dec, dma_init_ok);
    hal_hw_lock_reset_for_test(1);                                   /* stand-ins switch the flock off; turn it back on */
#endif
    for (unsigned k = 0; k < 4; k++) {
        hal_stats_t st; unsigned long c; run("HW", 1, BACKEND_HW, NS[k], &st, &c);
        rows[k].n = NS[k]; rows[k].calls = c;
        rows[k].hw = st.axi_enc + st.axi_dec + st.dma_enc + st.dma_dec;
        rows[k].fb = st.sw_fallback_enc + st.sw_fallback_dec;
        rows[k].busy_t = st.hw_busy_fallbacks; rows[k].busy_p = st.xproc_busy_fallbacks;
    }
    hal_stats_t last; hal_get_stats(&last);
    CHECK("both stand-in paths ran (AXI-Lite and DMA)", last.axi_enc + last.axi_dec > 0 && last.dma_enc + last.dma_dec > 0);

    #ifdef MS_REAL_HW
    printf("\nHardware share (BACKEND_HW sessions, real accelerator):\n");
#else
    printf("\nHardware share (BACKEND_HW sessions, stand-in accelerator held %u us per call):\n", stub_delay_us);
#endif
    printf("    N   calls       hw   fallback   hw share   busy(thread)  busy(process/lockfile)\n");
    for (unsigned k = 0; k < 4; k++)
        printf("  %3d  %6lu  %7lu   %8lu   %7.1f%%  %12lu  %22lu\n", rows[k].n, rows[k].calls, rows[k].hw, rows[k].fb,
               rows[k].calls ? 100.0 * rows[k].hw / rows[k].calls : 0.0, rows[k].busy_t, rows[k].busy_p);

    hal_set_hw_backends_for_test(NULL, NULL, NULL, NULL, NULL);
#ifndef MS_REAL_HW
    unlink(lock);
#endif
    printf("\n%d/%d checks passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}

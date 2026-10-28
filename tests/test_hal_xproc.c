/**
 * test_hal_xproc.c — the cross-process lock around the hardware call (hal.c: hal_hw_lock_try / flock).
 *
 * PC only, no /dev/mem. The "hardware" is a stand-in that models the shared accelerator: a struct in
 * MAP_SHARED|MAP_ANONYMOUS memory created before fork() with an `owner` field. A call writes its pid into
 * `owner`, sleeps a few random microseconds, then checks `owner` is still its pid; any change means another
 * process was inside the "hardware" at the same time (interleaved register writes). The output itself comes
 * from the SW backend, so correctness is checked independently against libsodium.
 *
 * Tests:
 *   1. N processes x M calls: zero interleavings, every output byte-identical to libsodium, contended calls
 *      served by the SW fallback and counted in xproc_busy_fallbacks, and some calls did reach the "hardware"
 *   2. (same source, built with -DHAL_NO_XPROC_LOCK as test_hal_xproc_nolock, registered WILL_FAIL): without
 *      the lock the owner check fires, so test 1 FAILS - proof that the test detects what the lock prevents
 *   3. a child SIGKILLed while holding the lock does not block the next acquire
 *   4. a forked child reopens its own lock descriptor (inherits no lock; sees the parent's as busy)
 *   5. lock file cannot be opened -> clean SW fallback, one stderr line, counted
 *   6. the lock is released after UNSUPPORTED results from the hardware
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include <sodium.h>
#include "hal.h"

static int tests_run = 0, tests_passed = 0;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

#define NPROC 6
#define NCALLS 300

typedef struct {
    volatile int owner;               /* pid currently inside the fake hardware */
    atomic_int   violations;          /* owner changed under a call */
    atomic_int   hw_calls;            /* calls that entered the fake hardware */
    atomic_int   bad_output;
    atomic_int   fallbacks, xproc_fallbacks;
} shared_t;
static shared_t *g_sh;
static int g_unsupported;             /* process-local: fake returns UNSUPPORTED */
static unsigned g_rs;

static void jitter(void) { g_rs = g_rs * 1103515245u + 12345u; usleep(1 + (g_rs >> 16) % 40); }

static int fake_body(void) {
    int me = getpid();
    atomic_fetch_add(&g_sh->hw_calls, 1);
    g_sh->owner = me;
    jitter();
    if (g_sh->owner != me) { atomic_fetch_add(&g_sh->violations, 1); return 1; }
    return 0;
}
static int fake_enc(session_ctx_t *c, const uint8_t *pt, size_t n, const uint8_t *ad, size_t al, uint8_t *o, size_t *ol) {
    if (g_unsupported) return CRYPTO_ERR_UNSUPPORTED;
    fake_body();
    int r = hal_aes_gcm_sw_encrypt(c, pt, n, ad, al, o, ol);
    if (g_sh->owner != getpid()) atomic_fetch_add(&g_sh->violations, 1);
    return r;
}
static int fake_dec(session_ctx_t *c, const uint8_t *ct, size_t n, const uint8_t *ad, size_t al, uint8_t *o, size_t *ol) {
    if (g_unsupported) return CRYPTO_ERR_UNSUPPORTED;
    fake_body();
    return hal_aes_gcm_sw_decrypt(c, ct, n, ad, al, o, ol);
}
static int dma_ok(void) { return CRYPTO_OK; }

static void install(void) {
    hal_set_hw_backends_for_test(fake_enc, fake_dec, fake_enc, fake_dec, dma_ok);
    hal_hw_lock_reset_for_test(1);    /* the hook turns the flock off; this test wants it on */
}

static void make_ctx(session_ctx_t *c, uint8_t salt) {
    memset(c, 0, sizeof *c);
    c->backend = BACKEND_HW;
    for (int i = 0; i < 32; i++) c->aes_key_enc[i] = c->aes_key_dec[i] = (uint8_t)(salt + i);
    for (int i = 0; i < 12; i++) c->iv_seed_enc[i] = c->iv_seed_dec[i] = (uint8_t)(0xA0 + salt + i);
}
static void ref_encrypt(const session_ctx_t *c, const uint8_t *pt, size_t n, const uint8_t *ad, size_t al, uint8_t *out) {
    uint8_t iv[12]; memcpy(iv, c->iv_seed_enc, 12);
    for (int i = 0; i < 8; i++) iv[4 + i] ^= (uint8_t)(c->seq_num_enc >> (8 * i));
    unsigned long long l; crypto_aead_aes256gcm_encrypt(out, &l, pt, n, ad, al, NULL, iv, c->aes_key_enc);
}

/* child body of test 1: exit code 0 = all outputs correct */
static int hammer(int idx) {
    g_rs = (unsigned)getpid() * 2654435761u + idx;
    install();
    uint8_t pt[80], ad[8], ref[96], out[96];
    int bad = 0;
    for (int i = 0; i < NCALLS; i++) {
        size_t n = (i % 5) * 16 + (i & 1), al = i % 3 ? 8 : 0;   /* 0..65 B: both AXI-Lite and DMA sizes */
        for (size_t k = 0; k < sizeof pt; k++) pt[k] = (uint8_t)(k * 7 + i + idx);
        for (size_t k = 0; k < sizeof ad; k++) ad[k] = (uint8_t)(k + idx);
        session_ctx_t c; make_ctx(&c, (uint8_t)(idx * 16 + i));
        ref_encrypt(&c, pt, n, al ? ad : NULL, al, ref);
        size_t ol = 0;
        int r = hal_aes_gcm_encrypt(&c, pt, n, al ? ad : NULL, al, out, &ol);
        if (r != CRYPTO_OK || ol != n + 16 || memcmp(out, ref, ol) != 0 || c.seq_num_enc != 1) bad++;
    }
    hal_stats_t s; hal_get_stats(&s);
    atomic_fetch_add(&g_sh->fallbacks, (int)(s.sw_fallback_enc));
    atomic_fetch_add(&g_sh->xproc_fallbacks, (int)s.xproc_busy_fallbacks);
    if (s.axi_enc + s.dma_enc + s.sw_fallback_enc != NCALLS) bad++;     /* every call counted exactly once */
    return bad ? 1 : 0;
}

static void test_contention(void) {
    printf("\n[1] %d processes x %d calls through one fake accelerator\n", NPROC, NCALLS);
    memset(g_sh, 0, sizeof *g_sh);
    pid_t p[NPROC]; int ok = 1;
    for (int i = 0; i < NPROC; i++) { p[i] = fork(); if (p[i] == 0) _exit(hammer(i)); }
    for (int i = 0; i < NPROC; i++) { int st; waitpid(p[i], &st, 0); if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) ok = 0; }
    printf("        hardware calls %d, SW fallbacks %d (cross-process busy %d), interleavings %d\n",
           atomic_load(&g_sh->hw_calls), atomic_load(&g_sh->fallbacks), atomic_load(&g_sh->xproc_fallbacks),
           atomic_load(&g_sh->violations));
    CHECK("no two processes were inside the hardware at once (zero interleavings)", atomic_load(&g_sh->violations) == 0);
    CHECK("every output byte-identical to libsodium, seq_num advanced once, every call counted once", ok);
    CHECK("some calls reached the hardware", atomic_load(&g_sh->hw_calls) > 0);
    CHECK("contended calls were served by SW and counted as cross-process busy",
          atomic_load(&g_sh->xproc_fallbacks) > 0 && atomic_load(&g_sh->xproc_fallbacks) == atomic_load(&g_sh->fallbacks));
    CHECK("hardware + fallback calls account for all calls",
          atomic_load(&g_sh->hw_calls) + atomic_load(&g_sh->fallbacks) == NPROC * NCALLS);
}

static void test_sigkill(void) {
    printf("\n[3] a child killed with SIGKILL while holding the lock does not block the next acquire\n");
    int fd[2]; if (pipe(fd)) abort();
    pid_t c = fork();
    if (c == 0) {
        hal_hw_lock_reset_for_test(1);
        char b = hal_hw_lock_try() == 0 ? 'k' : 'x';
        if (write(fd[1], &b, 1) != 1) _exit(1);
        pause(); _exit(0);
    }
    char b = 0; if (read(fd[0], &b, 1) != 1) b = 0;
    CHECK("child acquired the lock", b == 'k');
    hal_hw_lock_reset_for_test(1);
    CHECK("parent sees it held by another process", hal_hw_lock_try() == HAL_LOCK_BUSY_PROC);
    kill(c, SIGKILL); int st; waitpid(c, &st, 0);
    CHECK("child died by SIGKILL", WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);
    int r = hal_hw_lock_try();
    CHECK("next acquire succeeds", r == 0);
    if (r == 0) hal_hw_unlock();
    close(fd[0]); close(fd[1]);
}

static void test_fork_reopen(void) {
    printf("\n[4] a forked child reopens its own lock descriptor\n");
    hal_hw_lock_reset_for_test(1);
    int up[2], down[2]; if (pipe(up) || pipe(down)) abort();
    int held = hal_hw_lock_try();                         /* parent holds, and has registered the atfork handler */
    CHECK("parent acquired the lock", held == 0);
    pid_t c = fork();
    if (c == 0) {
        char res = 0;
        int a = hal_hw_lock_try();                        /* a shared description would wrongly succeed here */
        res |= (a == HAL_LOCK_BUSY_PROC) ? 1 : 0;
        if (a == 0) hal_hw_unlock();
        if (write(up[1], &res, 1) != 1) _exit(1);
        char go; if (read(down[0], &go, 1) != 1) _exit(1);
        int b = hal_hw_lock_try();                        /* parent has released */
        res = (b == 0) ? 1 : 0;
        if (b == 0) hal_hw_unlock();
        if (write(up[1], &res, 1) != 1) _exit(1);
        _exit(0);
    }
    char r1 = 0, r2 = 0;
    if (read(up[0], &r1, 1) != 1) r1 = 0;
    CHECK("child does not inherit the parent's lock (busy while the parent holds it)", r1 == 1);
    hal_hw_unlock();
    if (write(down[1], "g", 1) != 1) abort();
    if (read(up[0], &r2, 1) != 1) r2 = 0;
    CHECK("child acquires through its own descriptor after the parent releases", r2 == 1);
    int st; waitpid(c, &st, 0);
    int r = hal_hw_lock_try();
    CHECK("child's use did not disturb the parent's descriptor", r == 0);
    if (r == 0) hal_hw_unlock();
    close(up[0]); close(up[1]); close(down[0]); close(down[1]);
}

static void test_unopenable(void) {
    printf("\n[5] lock file cannot be opened -> clean SW fallback\n");
    char path[] = "/tmp/hal_xproc_err_XXXXXX"; int ef = mkstemp(path); if (ef < 0) abort();
    fflush(stderr);
    int saved = dup(2); dup2(ef, 2);
    setenv("AES_GCM_LOCKFILE", "/nonexistent_dir_hal/x.lock", 1);
    install();
    memset(g_sh, 0, sizeof *g_sh);
    hal_reset_stats();
    uint8_t pt[40] = {1,2,3}, ref[56], out[56], out2[56]; size_t ol = 0, ol2 = 0;
    session_ctx_t c; make_ctx(&c, 0x55);
    ref_encrypt(&c, pt, sizeof pt, NULL, 0, ref);
    int r = hal_aes_gcm_encrypt(&c, pt, sizeof pt, NULL, 0, out, &ol);
    int r2 = hal_aes_gcm_encrypt(&c, pt, sizeof pt, NULL, 0, out2, &ol2);
    fflush(stderr); dup2(saved, 2); close(saved);
    hal_stats_t s; hal_get_stats(&s);
    CHECK("first call OK, byte-identical to libsodium, seq advanced", r == CRYPTO_OK && ol == sizeof pt + 16 && memcmp(out, ref, ol) == 0 && c.seq_num_enc == 2);
    CHECK("second call OK too", r2 == CRYPTO_OK);
    CHECK("the fake hardware was never entered", atomic_load(&g_sh->hw_calls) == 0);
    CHECK("both calls counted as SW fallback + cross-process/unavailable", s.sw_fallback_enc == 2 && s.xproc_busy_fallbacks == 2);
    char log[1024] = {0}; lseek(ef, 0, SEEK_SET); ssize_t n = read(ef, log, sizeof log - 1); (void)n;
    int lines = 0; for (char *q = log; (q = strstr(q, "cannot open lock file")); q++) lines++;
    CHECK("the failure is logged exactly once", lines == 1);
    close(ef); unlink(path);
    unsetenv("AES_GCM_LOCKFILE");
}

static void test_release_on_unsupported(void) {
    printf("\n[6] lock is released on every exit path\n");
    install();
    g_unsupported = 1;
    uint8_t pt[40] = {9}, out[56]; size_t ol = 0; session_ctx_t c; make_ctx(&c, 0x66);
    int r = hal_aes_gcm_encrypt(&c, pt, sizeof pt, NULL, 0, out, &ol);
    g_unsupported = 0;
    CHECK("UNSUPPORTED from the hardware -> OK via SW", r == CRYPTO_OK);
    int t = hal_hw_lock_try();
    CHECK("lock free afterwards (mutex and flock)", t == 0);
    if (t == 0) hal_hw_unlock();
    CHECK("and a second process can take it too", ({ pid_t c2 = fork(); if (c2 == 0) _exit(hal_hw_lock_try() == 0 ? 0 : 1);
                                                   int st; waitpid(c2, &st, 0); WIFEXITED(st) && WEXITSTATUS(st) == 0; }));
}

int main(void) {
    printf("=== test_hal_xproc%s ===\n",
#ifdef HAL_NO_XPROC_LOCK
           " (cross-process lock COMPILED OUT: expected to FAIL)"
#else
           ""
#endif
    );
    if (sodium_init() < 0 || !crypto_aead_aes256gcm_is_available()) { printf("SKIP: AES-256-GCM not available\n"); return 0; }
    g_sh = mmap(NULL, sizeof *g_sh, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (g_sh == MAP_FAILED) { perror("mmap"); return 2; }
    char dir[] = "/tmp/hal_xproc_XXXXXX"; if (!mkdtemp(dir)) { perror("mkdtemp"); return 2; }
    char lock[128]; snprintf(lock, sizeof lock, "%s/aes_gcm_hw.lock", dir);
    setenv("AES_GCM_LOCKFILE", lock, 1);

    test_contention();
#ifndef HAL_NO_XPROC_LOCK
    test_sigkill();
    test_fork_reopen();
    test_unopenable();
    setenv("AES_GCM_LOCKFILE", lock, 1);
    test_release_on_unsupported();
#endif
    unlink(lock); rmdir(dir);
    printf("\n%d/%d checks passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}

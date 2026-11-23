/**
 * test_lifetime_lock.c - the single-owner "lifetime lock" (hal/pq_percall.h) for both engines, on the host: hal.c + the real AES DMA backend
 * (aes_gcm_dma.c #included, fake accelerator of fake_aes_dma.h) and hal_keccak.c over the Keccak host simulation (-DKECCAK_SIM).
 * Run as `test_lifetime_lock` (the test) or, by itself, as `test_lifetime_lock second` (the second process of [3]).
 *   [0] defaults: kr260_combined = single owner ON, kr260 / pynqz2 / pc OFF; PQ_SINGLE_OWNER=0|1 and PQ_PERCALL=old win
 *   [1] the first process takes both locks once and keeps them (no per-call flock), results right
 *   [2] 1..32 threads hammering BOTH engines in single-owner mode: 0 mismatches (in-process safety does not rest on the flock)
 *   [3] a second PROCESS while the first holds the locks: software, correct results, nothing touches the engines; after the first lets go it gets
 *       the hardware (within the 1 s retry)
 *   [4] fork: the child never touches the engines (software, right results); the parent keeps the lock; a long-lived child does not keep the lock
 *   [5] a process in the old per-call mode against a lifetime holder: returns "busy" at once, never blocks
 *   [6] a denied process retries at most once per second
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/file.h>
#include <fcntl.h>
#include <unistd.h>
#include <pthread.h>
#include <sodium.h>
#define AES_GCM_HW_SIM 1
#include "hal.h"
#include "fake_aes_dma.h"
#include "../hal/aes_gcm_dma.c"
#include "hal_keccak.h"
#include "keccak_hw.h"

static int tests_run, tests_passed;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); fflush(stdout); } while (0)

#define LK_A "/tmp/ll_test_aes.lock"
#define LK_K "/tmp/ll_test_keccak.lock"

static void env_base(void) {
    setenv("PQ_BOARD", "kr260_combined", 1);
    setenv("AES_GCM_LOCKFILE", LK_A, 1); setenv("KECCAK_LOCKFILE", LK_K, 1);
    setenv("AES_GCM_DMA_MIN_BYTES", "0", 1); setenv("PQ_HW_QUEUE", "0", 1); setenv("KECCAK_MIN_HW_BYTES", "0", 1);
    setenv("PQ_ID_CHECK", "off", 1); setenv("PQ_SMALL_UNCACHED_BYTES", "0", 1); setenv("PQ_WAIT_US", "0", 1);
    setenv("PQ_FPGA_STATE_FILE", "/nonexistent/pq_state", 1); setenv("KECCAK_RETRY_SEC", "1", 1); setenv("KECCAK_TIMEOUT_MS", "200", 1);
    setenv("AES_GCM_DMA_CACHED", "0", 1);
    unsetenv("PQ_SINGLE_OWNER"); unsetenv("PQ_PERCALL"); unsetenv("PQ_KECCAK_MEMPOLL"); unsetenv("AES_GCM_DMA_IRQ");
    pq_board_reset(); pq_percall_reset_for_test();
}
static void sw_aes_hooks(void) { hal_set_hw_backends_for_test(hal_aes_gcm_sw_encrypt, hal_aes_gcm_sw_decrypt, NULL, NULL, NULL); hal_hw_lock_reset_for_test(1); }

/* ---- reference checks ---- */
static void ref_sha3(const uint8_t *in, size_t n, uint8_t *out) {
    EVP_MD *md = EVP_MD_fetch(NULL, "SHA3-256", NULL); EVP_MD_CTX *c = EVP_MD_CTX_new(); unsigned l;
    EVP_DigestInit_ex(c, md, NULL); EVP_DigestUpdate(c, in, n); EVP_DigestFinal_ex(c, out, &l); EVP_MD_CTX_free(c); EVP_MD_free(md);
}
static void make_ctx(session_ctx_t *c, uint8_t salt) {
    memset(c, 0, sizeof *c); c->backend = BACKEND_HW;
    for (int i = 0; i < 32; i++) c->aes_key_enc[i] = c->aes_key_dec[i] = (uint8_t)(salt + 5 * i);
    for (int i = 0; i < 12; i++) c->iv_seed_enc[i] = c->iv_seed_dec[i] = (uint8_t)(0x30 + salt + i);
}
/* one AES encrypt through hal.c; 1 = equal to OpenSSL */
static int aes_ok(session_ctx_t *c, size_t n) {
    uint8_t pt[600], ct[616], ref[616], iv[12], tag[16]; size_t cl = 0;
    for (size_t i = 0; i < n; i++) pt[i] = (uint8_t)(i * 7 + c->seq_num_enc);
    memcpy(iv, c->iv_seed_enc, 12); for (int i = 0; i < 8; i++) iv[4 + i] ^= (uint8_t)(c->seq_num_enc >> (8 * i));
    if (!fk_gcm_encrypt(c->aes_key_enc, iv, NULL, 0, pt, n, ref, tag)) return 0;
    memcpy(ref + n, tag, 16);
    return hal_aes_gcm_encrypt(c, pt, n, NULL, 0, ct, &cl) == CRYPTO_OK && cl == n + 16 && !memcmp(ct, ref, n + 16);
}
static int kec_ok(size_t n, uint8_t salt) {
    uint8_t in[600], got[32], want[32];
    for (size_t i = 0; i < n; i++) in[i] = (uint8_t)(i * 3 + salt);
    ref_sha3(in, n, want);
    return hal_keccak_hash(KECCAK_MODE_SHA3_256, in, n, got, 32) == 0 && !memcmp(got, want, 32);
}
static void lk_unlink(void) { unlink(LK_A); unlink(LK_K); }
static void start_hal(void) {
    hal_keccak_shutdown(); hal_keccak_init(KECCAK_BACKEND_HW); hal_keccak_reset_stats(); hal_keccak_hwq_set_cfg_for_test(NULL);
    sw_aes_hooks(); hal_reset_stats();
}

/* ---- the second process ---- */
static int second_process(void) {
    env_base(); start_hal();
    session_ctx_t c; make_ctx(&c, 9); int bad = 0;
    for (int i = 0; i < 20; i++) { if (!aes_ok(&c, 40 + (size_t)i)) bad++; if (!kec_ok(100 + (size_t)i, 5)) bad++; }
    hal_keccak_stats ks; hal_keccak_get_stats(&ks); hal_stats_t as; hal_get_stats(&as); pq_owner_stats_t os; pq_owner_get_stats(&os);
    printf("PHASE1 owner_a=%d owner_k=%d aes_dma=%lu keccak_hw=%lu bad=%d denied_a=%lu denied_k=%lu streams=%d\n", os.aes_owner, os.keccak_owner,
           (unsigned long)as.dma_enc, ks.hw_calls, bad, os.aes_denied, os.keccak_denied, atomic_load(&fk_streams));
    fflush(stdout);
    char b; if (read(0, &b, 1) != 1) return 3;                          /* the first process has let go */
    unsigned long hw0 = ks.hw_calls, dma0 = as.dma_enc; int ok_a = 0, ok_k = 0; bad = 0;
    for (int t = 0; t < 400 && !(ok_a && ok_k); t++) {
        if (!aes_ok(&c, 64)) bad++;
        if (!kec_ok(200, 6)) bad++;
        hal_keccak_get_stats(&ks); hal_get_stats(&as);
        ok_k = ks.hw_calls > hw0; ok_a = as.dma_enc > dma0;
        usleep(20000);
    }
    pq_owner_get_stats(&os);
    printf("PHASE2 owner_a=%d owner_k=%d aes_dma_grew=%d keccak_hw_grew=%d bad=%d\n", os.aes_owner, os.keccak_owner, ok_a, ok_k, bad);
    return 0;
}

/* ---- [2] threads ---- */
typedef struct { int id, iters; unsigned long bad; } th_t;
static void *th_main(void *p) {
    th_t *t = p; session_ctx_t c; make_ctx(&c, (uint8_t)(t->id * 13 + 1));
    for (int i = 0; i < t->iters; i++) {
        if (!aes_ok(&c, 16 + (size_t)((i * 37 + t->id) % 500))) t->bad++;
        if (!kec_ok(16 + (size_t)((i * 53 + t->id) % 500), (uint8_t)t->id)) t->bad++;
    }
    return NULL;
}
static void on_alarm(int s) { (void)s; const char m[] = "  FAIL  a call BLOCKED (alarm)\n"; if (write(1, m, sizeof m - 1)) {} _exit(9); }

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "second")) return second_process();
    printf("=== test_lifetime_lock ===\n");
    signal(SIGALRM, on_alarm); alarm(120);
    lk_unlink(); env_base();

    printf("\n[0] defaults\n");
    {
        static const struct { const char *board; const char *env; int want; } t[] = {
            { "kr260_combined", NULL, 1 }, { "kr260_combined", "", 1 }, { "kr260_combined", "0", 0 }, { "kr260_combined", "1", 1 },
            { "kr260", NULL, 0 }, { "pynqz2", NULL, 0 }, { "kr260", "1", 1 }, { "pynqz2", "0", 0 } };
        for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
            char l[100]; setenv("PQ_BOARD", t[i].board, 1); if (t[i].env) setenv("PQ_SINGLE_OWNER", t[i].env, 1); else unsetenv("PQ_SINGLE_OWNER");
            pq_board_reset(); pq_percall_reset_for_test();
            snprintf(l, sizeof l, "%s, PQ_SINGLE_OWNER=%s -> single owner %s", t[i].board, t[i].env ? (*t[i].env ? t[i].env : "\"\"") : "unset", t[i].want ? "ON" : "off");
            CHECK(l, pq_single_owner_cfg() == t[i].want);
        }
        setenv("PQ_BOARD", "kr260_combined", 1); unsetenv("PQ_SINGLE_OWNER"); setenv("PQ_PERCALL", "old", 1); pq_board_reset(); pq_percall_reset_for_test();
        CHECK("PQ_PERCALL=old switches it off on kr260_combined", pq_single_owner_cfg() == 0);
        unsetenv("PQ_PERCALL"); pq_percall_reset_for_test();
        CHECK("kr260_combined: Keccak memory poll defaults ON (board field), the others OFF",
              PQ_BOARD_KR260_COMBINED.keccak_mempoll_default == 1 && PQ_BOARD_KR260.keccak_mempoll_default == 0 && PQ_BOARD_PYNQZ2.keccak_mempoll_default == 0);
    }

    printf("\n[1] the first process takes the locks once and keeps them\n");
    {
        env_base(); pq_owner_reset_for_test(); lk_unlink(); start_hal();
        session_ctx_t c; make_ctx(&c, 3); int bad = 0;
        for (int i = 0; i < 30; i++) { if (!aes_ok(&c, 30 + (size_t)i * 9)) bad++; if (!kec_ok(80 + (size_t)i * 7, 1)) bad++; }
        pq_owner_stats_t os; pq_owner_get_stats(&os); hal_keccak_stats ks; hal_keccak_get_stats(&ks); hal_stats_t as; hal_get_stats(&as);
        CHECK("60 calls, all identical to OpenSSL", bad == 0);
        CHECK("  owner of both engines, nothing sent to software for lock reasons", os.aes_owner == 1 && os.keccak_owner == 1 && os.aes_denied == 0 && os.keccak_denied == 0);
        CHECK("  both engines really served (AES DMA 30, Keccak FPGA 30)", as.dma_enc == 30 && ks.hw_calls >= 30);
        int fd = open(LK_A, O_RDWR); int busy_a = fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) != 0; if (fd >= 0) close(fd);
        fd = open(LK_K, O_RDWR); int busy_k = fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) != 0; if (fd >= 0) close(fd);
        CHECK("  the lock files are held (a fresh descriptor cannot take them) between calls", busy_a && busy_k);
        char b[300]; pq_owner_format(b, sizeof b); printf("        %s\n", b);
        CHECK("  the summary line says owner=yes for both", strstr(b, "aes_owner=yes") && strstr(b, "keccak_owner=yes"));
    }

    printf("\n[2] threads on both engines, single-owner mode\n");
    {
        static const int ths[] = { 1, 2, 4, 8, 16, 32 };
        for (int k = 0; k < 6; k++) {
            env_base(); pq_owner_reset_for_test(); lk_unlink(); start_hal();
            th_t w[32]; pthread_t t[32];
            for (int i = 0; i < ths[k]; i++) { w[i] = (th_t){ i, 25, 0 }; pthread_create(&t[i], NULL, th_main, &w[i]); }
            unsigned long bad = 0; for (int i = 0; i < ths[k]; i++) { pthread_join(t[i], NULL); bad += w[i].bad; }
            hal_keccak_stats ks; hal_keccak_get_stats(&ks); hal_stats_t as; hal_get_stats(&as); pq_owner_stats_t os; pq_owner_get_stats(&os);
            char l[140]; snprintf(l, sizeof l, "%2d threads x 25 x (AES + Keccak): 0 mismatches (hw: AES DMA %lu, Keccak %lu; the rest software by in-process busy)", ths[k], (unsigned long)as.dma_enc, ks.hw_calls);
            CHECK(l, bad == 0 && os.aes_owner == 1 && os.keccak_owner == 1 && as.dma_enc > 0 && ks.hw_calls > 0);
        }
    }

    printf("\n[3] a second process\n");
    {
        env_base(); pq_owner_reset_for_test(); lk_unlink(); start_hal();
        session_ctx_t c; make_ctx(&c, 3); aes_ok(&c, 50); kec_ok(100, 1);                 /* this process now owns both */
        int in[2], out[2]; if (pipe(in) || pipe(out)) return 2;
        pid_t pid = fork();
        if (pid == 0) { dup2(in[0], 0); dup2(out[1], 1); close(in[1]); close(out[0]); execl("/proc/self/exe", argv[0], "second", (char *)NULL); _exit(7); }
        close(in[0]); close(out[1]);
        FILE *f = fdopen(out[0], "r"); char line[400] = "", l2[400] = "";
        if (!fgets(line, sizeof line, f)) line[0] = 0;
        printf("        %s", line);
        int oa = -9, ok = -9, bad = -1; unsigned long dma = 99, kh = 99, st = 99;
        sscanf(line, "PHASE1 owner_a=%d owner_k=%d aes_dma=%lu keccak_hw=%lu bad=%d denied_a=%*u denied_k=%*u streams=%lu", &oa, &ok, &dma, &kh, &bad, &st);
        CHECK("second process, first still running: not the owner of either engine", oa == 0 && ok == 0);
        CHECK("  every result correct (software)", bad == 0);
        CHECK("  it never used the engines: no AES DMA call, no Keccak FPGA call, the fake engine saw no STREAM", dma == 0 && kh == 0 && st == 0);
        pq_owner_reset_for_test();                                                        /* the first process exits: its descriptors are closed, the locks go */
        if (write(in[1], "x", 1)) {}
        if (!fgets(l2, sizeof l2, f)) l2[0] = 0;
        printf("        %s", l2);
        int oa2 = -9, ok2 = -9, ga = 0, gk = 0, bad2 = -1;
        sscanf(l2, "PHASE2 owner_a=%d owner_k=%d aes_dma_grew=%d keccak_hw_grew=%d bad=%d", &oa2, &ok2, &ga, &gk, &bad2);
        int stt; waitpid(pid, &stt, 0);
        CHECK("after the first process let go: the second becomes owner of both and its calls reach the hardware", oa2 == 1 && ok2 == 1 && ga && gk);
        CHECK("  results stayed correct throughout, clean exit", bad2 == 0 && WIFEXITED(stt) && WEXITSTATUS(stt) == 0);
        fclose(f); close(in[1]);
    }

    printf("\n[4] fork\n");
    {
        env_base(); pq_owner_reset_for_test(); lk_unlink(); start_hal();
        session_ctx_t c; make_ctx(&c, 3); aes_ok(&c, 50); kec_ok(100, 1);
        int before = atomic_load(&fk_streams); hal_keccak_stats k0; hal_keccak_get_stats(&k0);
        pid_t pid = fork();
        if (pid == 0) {
            session_ctx_t cc; make_ctx(&cc, 4); int bad = 0;
            for (int i = 0; i < 10; i++) { if (!aes_ok(&cc, 60 + (size_t)i)) bad++; if (!kec_ok(100 + (size_t)i, 2)) bad++; }
            hal_keccak_stats k1; hal_keccak_get_stats(&k1); pq_owner_stats_t os; pq_owner_get_stats(&os);
            int untouched = atomic_load(&fk_streams) == before && k1.hw_calls == k0.hw_calls;
            _exit(bad == 0 && untouched && os.aes_owner == 0 && os.keccak_owner == 0 && os.aes_denied >= 10 && os.keccak_denied >= 10 ? 0 : 1);
        }
        int stt; waitpid(pid, &stt, 0);
        CHECK("forked child: 20 correct results, no engine touched (no STREAM, no FPGA call), not owner, calls counted as software", WIFEXITED(stt) && WEXITSTATUS(stt) == 0);
        pq_owner_stats_t os; pq_owner_get_stats(&os);
        int fd = open(LK_A, O_RDWR); int held = fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) != 0; if (fd >= 0) close(fd);
        CHECK("  the parent is still the owner and the lock is still held after the child's exit", os.aes_owner == 1 && os.keccak_owner == 1 && held && kec_ok(100, 1) && aes_ok(&c, 50));
        pid = fork();
        if (pid == 0) { sleep(3); _exit(0); }                                             /* a long-lived child that never exec'd */
        usleep(100000); pq_owner_reset_for_test();                                        /* the parent "exits" */
        fd = open(LK_A, O_RDWR); int free_now = fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) == 0; if (fd >= 0) close(fd);
        CHECK("  a long-lived forked child does NOT keep the lock after the parent let go (it closed its copy)", free_now);
        waitpid(pid, &stt, 0);
    }

    printf("\n[5] old per-call mode against a lifetime holder never blocks\n");
    {
        env_base(); pq_owner_reset_for_test(); lk_unlink(); start_hal();
        session_ctx_t c; make_ctx(&c, 3); aes_ok(&c, 50); kec_ok(100, 1);                 /* lifetime holder (this process) */
        setenv("PQ_SINGLE_OWNER", "0", 1); pq_percall_reset_for_test(); hal_hw_lock_reset_for_test(1);   /* ... now acting as an old-mode process: its own per-call descriptors */
        alarm(10);
        int r = hal_hw_lock_try();
        CHECK("AES: the per-call flock finds the lifetime lock taken and returns BUSY_PROC at once (no hang)", r == HAL_LOCK_BUSY_PROC);
        uint8_t out[32], in[100] = { 1 }; hal_keccak_hwq_set_cfg_for_test(NULL);
        int rc = keccak_hw_run(KECCAK_MODE_SHA3_256, in, sizeof in, out, 4);
        CHECK("Keccak: the per-call flock returns KECCAK_E_BUSY at once (no hang)", rc == KECCAK_E_BUSY);
        CHECK("  through the HAL both are served in software with right results", kec_ok(100, 1) && aes_ok(&c, 50));
        alarm(120);
        env_base();
    }

    printf("\n[6] a denied process retries at most once per second\n");
    {
        env_base(); pq_owner_reset_for_test(); lk_unlink();
        int fd = open(LK_K, O_CREAT | O_RDWR | O_CLOEXEC, 0600); int held = flock(fd, LOCK_EX | LOCK_NB) == 0;      /* "another process" holds the Keccak lock */
        CHECK("(setup) an outside descriptor holds the Keccak lock", held);
        const char *kp = LK_K;
        int a = pq_owner_keccak_try(kp), b = pq_owner_keccak_try(kp);
        CHECK("denied while it is held; both calls counted as software", a == 0 && b == 0 && atomic_load(&pq_ost_keccak.denied) == 2);
        flock(fd, LOCK_UN); close(fd);                                                    /* the holder exits ... */
        int c1 = pq_owner_keccak_try(kp);
        CHECK("  right after the holder left: still denied (the retry limiter: at most once per second)", c1 == 0);
        usleep(1150000);
        CHECK("  more than a second later: owner", pq_owner_keccak_try(kp) == 1);
        CHECK("  and from then on no cost: owner stays", pq_owner_keccak_try(kp) == 1 && atomic_load(&pq_ost_keccak.state) == 1);
    }

    pq_owner_reset_for_test(); lk_unlink(); hal_keccak_shutdown();
    printf("\n%d / %d checks passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}

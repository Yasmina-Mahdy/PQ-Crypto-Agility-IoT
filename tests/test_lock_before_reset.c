/**
 * test_lock_before_reset.c - a process that does NOT hold an engine's lock must never write a register of that engine.
 *
 * Board finding (2026-11-24, docs/hw_runs/2026-11-24_kr260_lifetime_lock): a second process that opened the Keccak driver reset the Keccak
 * DMA in keccak_hw_open() before any lock check; the lifetime-lock holder's job in flight then timed out (hw_fail, mp_fallbacks) and was
 * redone in software. This test runs the REAL Keccak driver (hal/keccak/keccak_hw.c + hal_keccak.c #included) over fake /dev/mem register
 * windows that live in ONE shared file, so two processes see the same registers, and the real AES DMA backend over the fake AES engine of
 * fake_aes_dma.h with every register write of the second process counted.
 *
 *   holder (this process): takes both lifetime locks (PQ_SINGLE_OWNER=1), starts a Keccak job and keeps it IN FLIGHT (the fake engine holds
 *       it), and runs AES-GCM jobs on the fake engine in a thread, while
 *   second (this binary re-executed): starts the Keccak HAL (open + self-test + the retry after 1 s), hashes in software, calls the public
 *       keccak_hw_dma_reset / keccak_hw_core_reset / keccak_hw_reg_write, probes AES and encrypts with the hardware backend.
 *   [1] second process with WRITABLE windows (as on the board): the holder's job completes on the FPGA path: 0 timeouts, hw_fail 0,
 *       mp_fallbacks 0, right digest; the second process wrote 0 registers (driver counter) and got right results in software.
 *   [2] second process with READ-ONLY windows: any register write would fault (SIGSEGV) and fail the test; same checks.
 *   [3] AES (both runs): the fake AES engine counts every register write of the second process: 0; its encryptions are right (software);
 *       the holder's AES jobs all ran on the hardware path with 0 mismatches.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <signal.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <openssl/evp.h>
#include <sodium.h>

/* ---- the fake AES engine (fake_aes_dma.h), with the second process's register writes counted ---- */
#define AES_GCM_HW_SIM 1
#include "hal.h"
#define aes_gcm_sim_write     fk_inner_write
#define aes_gcm_sim_dma_write fk_inner_dma_write
#include "fake_aes_dma.h"
#undef aes_gcm_sim_write
#undef aes_gcm_sim_dma_write

typedef struct {
    atomic_int hold;                 /* 1: the fake Keccak engine does not complete the job in flight */
    atomic_int aes_writes_second;    /* AES register writes made by the second process */
    atomic_int faults_second;        /* register writes of the second process that faulted (read-only windows) */
    atomic_long kec_reg_wr_second;   /* the second process's own Keccak driver write counter */
    atomic_int second_ok;            /* the second process's result checks */
} ctl_t;
static ctl_t *CTL;
static int g_second;                 /* this process is the second one */
void aes_gcm_sim_write(uint32_t off, uint32_t v)     { if (g_second && CTL) atomic_fetch_add(&CTL->aes_writes_second, 1); fk_inner_write(off, v); }
void aes_gcm_sim_dma_write(uint32_t off, uint32_t v) { if (g_second && CTL) atomic_fetch_add(&CTL->aes_writes_second, 1); fk_inner_dma_write(off, v); }
/* hal/aes_gcm_dma.c is its own compilation unit here (built with -DAES_GCM_HW_SIM, tests/CMakeLists.txt): it calls the hooks above */

/* ---- the real Keccak driver over shared fake windows ---- */
static void fake_fence(void);
#define __sync_synchronize() fake_fence()
#define KECCAK_UDMABUF_SYSFS "/tmp/test_lock_before_reset_sysfs"
#include "../hal/keccak/keccak_hw.c"
#include "../hal/keccak/hal_keccak.c"

static int tests_run, tests_passed;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); fflush(stdout); } while (0)

#define FAKE_FD     777
#define FAKE_BUF_FD 778
#define BUF_PHYS    0x10000000UL
#define BUF_SIZE    0x20000UL
#define WIN         0x10000UL        /* KECCAK_MAP_SIZE */
#define SHM_SIZE    (2 * WIN + 4096)
static unsigned long DMA_PHYS, IP_PHYS;
static volatile uint32_t *W_DMA, *W_IP;
static uint8_t *dram;
static int shm_fd = -1, g_ro;        /* g_ro: the second process maps the register windows read-only */

int open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) { va_list ap; va_start(ap, flags); mode = va_arg(ap, mode_t); va_end(ap); }
    if (strcmp(path, "/dev/mem") == 0) return FAKE_FD;
    if (strncmp(path, "/dev/udmabuf", 12) == 0) return FAKE_BUF_FD;
    return (int)syscall(SYS_openat, AT_FDCWD, path, flags, mode);
}
int close(int fd) { if (fd == FAKE_FD || fd == FAKE_BUF_FD) return 0; return (int)syscall(SYS_close, fd); }
void *mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off) {
    if (fd == FAKE_FD) {
        off_t at = (unsigned long)off == DMA_PHYS ? 0 : (unsigned long)off == IP_PHYS ? (off_t)WIN : -1;
        if (at < 0 || len > WIN) return MAP_FAILED;
        void *p = (void *)syscall(SYS_mmap, NULL, len, g_ro ? PROT_READ : (PROT_READ | PROT_WRITE), MAP_SHARED, shm_fd, at);
        if (p == MAP_FAILED) return p;
        if (at == 0) W_DMA = p; else W_IP = p;
        return p;
    }
    if (fd == FAKE_BUF_FD) return dram;
    return (void *)syscall(SYS_mmap, addr, len, prot, flags, fd, off);
}
int munmap(void *addr, size_t len) {
    if (addr == dram) return 0;
    return (int)syscall(SYS_munmap, addr, len);
}

/* The fake Keccak engine (as in test_keccak_fastpath.c): reset bits self-clear and a DMA reset disarms S2MM; both LENGTH registers written =
 * the doorbell. It runs only in the holder (the registers are shared; one engine). CTL->hold keeps a started job in flight. */
static void bus_tick(void) {
    volatile uint32_t *dm = W_DMA, *ip = W_IP;
    if (g_second || !dm || !ip) return;
    if (dm[DMA_MM2S_DMACR >> 2] == DMACR_RESET) dm[DMA_MM2S_DMACR >> 2] = 0;
    if (dm[DMA_S2MM_DMACR >> 2] == DMACR_RESET) { dm[DMA_S2MM_DMACR >> 2] = 0; dm[DMA_S2MM_LENGTH >> 2] = 0; }
    if (dm[DMA_MM2S_DMASR >> 2] == DMASR_IRQ_CLEAR) dm[DMA_MM2S_DMASR >> 2] = 0;
    if (dm[DMA_S2MM_DMASR >> 2] == DMASR_IRQ_CLEAR) dm[DMA_S2MM_DMASR >> 2] = 0;
    uint32_t inlen = dm[DMA_MM2S_LENGTH >> 2];
    if (!inlen || !dm[DMA_S2MM_LENGTH >> 2]) return;
    if (atomic_load(&CTL->hold)) return;
    unsigned mode = ip[KECCAK_REG_MODE >> 2], outb = ip[KECCAK_REG_OUT_LANES >> 2] * 8u;
    unsigned long sa = dm[DMA_MM2S_SA >> 2], da = dm[DMA_S2MM_DA >> 2];
    dm[DMA_MM2S_LENGTH >> 2] = 0;
    if (sa < BUF_PHYS || sa + inlen > BUF_PHYS + BUF_SIZE || da < BUF_PHYS || da + outb > BUF_PHYS + BUF_SIZE || mode >= KECCAK_NUM_MODES ||
        outb == 0 || outb > KECCAK_MAX_OUT_BYTES || dm[DMA_S2MM_LENGTH >> 2] != outb) { dm[DMA_S2MM_DMASR >> 2] = DMASR_DMADECERR; return; }
    uint8_t res[KECCAK_MAX_OUT_BYTES];
    keccak_sw_hash((int)mode, dram + (sa - BUF_PHYS), inlen, res, outb);
    memcpy(dram + (da - BUF_PHYS), res, outb);
    dm[DMA_S2MM_LENGTH >> 2] = outb;
    ip[KECCAK_REG_STATUS >> 2] = 0;
    dm[DMA_MM2S_DMASR >> 2] = DMASR_IOC_IRQ | DMASR_IDLE;
    dm[DMA_S2MM_DMASR >> 2] = DMASR_IOC_IRQ | DMASR_IDLE;
}
static void fake_fence(void) { bus_tick(); __atomic_thread_fence(__ATOMIC_SEQ_CST); }

/* ---- set-up ---- */
#define LK_A "/tmp/test_lock_before_reset_aes.lock"
#define LK_K "/tmp/test_lock_before_reset_keccak.lock"
static void wfile(const char *dir, const char *name, const char *txt) {
    char p[200]; snprintf(p, sizeof p, "%s/%s", dir, name);
    FILE *f = fopen(p, "w"); if (f) { fputs(txt, f); fclose(f); }
}
static void env_base(void) {
    mkdir(KECCAK_UDMABUF_SYSFS, 0777);
    char d[160], t[32]; snprintf(d, sizeof d, "%s/udmabuf1", KECCAK_UDMABUF_SYSFS); mkdir(d, 0777);
    snprintf(t, sizeof t, "0x%lx\n", BUF_PHYS); wfile(d, "phys_addr", t);
    snprintf(t, sizeof t, "0x%lx\n", BUF_SIZE); wfile(d, "size", t);
    wfile(d, "sync_mode", "2\n");
    setenv("PQ_BOARD", "kr260_combined", 1); pq_board_reset();
    { const pq_board_t *b = pq_board_find("kr260_combined"); DMA_PHYS = b->keccak_dma_base; IP_PHYS = b->keccak_ip_base; }
    setenv("AES_GCM_LOCKFILE", LK_A, 1); setenv("KECCAK_LOCKFILE", LK_K, 1);
    setenv("PQ_SINGLE_OWNER", "1", 1); setenv("PQ_KECCAK_MEMPOLL", "1", 1);          /* the kr260_combined defaults, pinned */
    setenv("AES_GCM_DMA_MIN_BYTES", "0", 1); setenv("PQ_HW_QUEUE", "0", 1); setenv("KECCAK_MIN_HW_BYTES", "0", 1);
    setenv("PQ_ID_CHECK", "off", 1); setenv("PQ_SMALL_UNCACHED_BYTES", "0", 1); setenv("PQ_WAIT_US", "0", 1);
    setenv("PQ_FPGA_STATE_FILE", "/nonexistent/pq_state", 1); setenv("KECCAK_RETRY_SEC", "1", 1); setenv("KECCAK_TIMEOUT_MS", "200", 1);
    setenv("KECCAK_DMA_CACHED", "0", 1); setenv("AES_GCM_DMA_CACHED", "0", 1); setenv("KECCAK_ASYNC_LEASE_US", "0", 1);
    unsetenv("PQ_PERCALL"); unsetenv("AES_GCM_DMA_IRQ"); unsetenv("KECCAK_IRQ"); unsetenv("KECCAK_BACKEND"); unsetenv("PQ_KECCAK_ARM_AHEAD");
    pq_percall_reset_for_test();
    if (!dram) { posix_memalign((void **)&dram, 4096, BUF_SIZE); memset(dram, 0x5A, BUF_SIZE); }
}
/* the AXI-Lite path replaced by software stand-ins (as in test_lifetime_lock); the DMA path is the real backend over the fake AES engine */
static void aes_hooks(void) { hal_set_hw_backends_for_test(hal_aes_gcm_sw_encrypt, hal_aes_gcm_sw_decrypt, NULL, NULL, NULL); hal_hw_lock_reset_for_test(1); }

static void ref_sha3(const uint8_t *in, size_t n, uint8_t *out) {
    EVP_MD *md = EVP_MD_fetch(NULL, "SHA3-256", NULL); EVP_MD_CTX *c = EVP_MD_CTX_new(); unsigned l;
    EVP_DigestInit_ex(c, md, NULL); EVP_DigestUpdate(c, in, n); EVP_DigestFinal_ex(c, out, &l); EVP_MD_CTX_free(c); EVP_MD_free(md);
}
static int kec_ok(size_t n, uint8_t salt) {
    uint8_t in[2048], got[32], want[32];
    for (size_t i = 0; i < n; i++) in[i] = (uint8_t)(i * 3 + salt);
    ref_sha3(in, n, want);
    return hal_keccak_hash(KECCAK_MODE_SHA3_256, in, n, got, 32) == 0 && !memcmp(got, want, 32);
}
static void make_ctx(session_ctx_t *c, uint8_t salt) {
    memset(c, 0, sizeof *c); c->backend = BACKEND_HW;
    for (int i = 0; i < 32; i++) c->aes_key_enc[i] = (uint8_t)(salt + 5 * i);
    for (int i = 0; i < 12; i++) c->iv_seed_enc[i] = (uint8_t)(0x30 + salt + i);
}
static int aes_ok(session_ctx_t *c, size_t n) {
    uint8_t pt[1600], ct[1616], ref[1616], iv[12], tag[16]; size_t cl = 0;
    for (size_t i = 0; i < n; i++) pt[i] = (uint8_t)(i * 7 + c->seq_num_enc);
    memcpy(iv, c->iv_seed_enc, 12); for (int i = 0; i < 8; i++) iv[4 + i] ^= (uint8_t)(c->seq_num_enc >> (8 * i));
    if (!fk_gcm_encrypt(c->aes_key_enc, iv, NULL, 0, pt, n, ref, tag)) return 0;
    memcpy(ref + n, tag, 16);
    return hal_aes_gcm_encrypt(c, pt, n, NULL, 0, ct, &cl) == CRYPTO_OK && cl == n + 16 && !memcmp(ct, ref, n + 16);
}

/* ---- the second process ---- */
static void on_segv(int s) { (void)s; if (CTL) atomic_fetch_add(&CTL->faults_second, 1); _exit(9); }
static int second_process(const char *shm, int ro) {
    g_second = 1; g_ro = ro;
    signal(SIGSEGV, on_segv); signal(SIGBUS, on_segv);
    shm_fd = (int)syscall(SYS_openat, AT_FDCWD, shm, O_RDWR, 0);
    if (shm_fd < 0) return 2;
    CTL = (ctl_t *)syscall(SYS_mmap, NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, (off_t)(2 * WIN));
    if (CTL == MAP_FAILED) return 2;
    env_base(); aes_hooks();
    int ok = 1;
    /* Keccak: HAL start (open + self-test: the lock is held elsewhere), software hashes, the public reset / write calls, the retry after 1 s */
    ok &= hal_keccak_init(KECCAK_BACKEND_AUTO) == KECCAK_BACKEND_SW;
    ok &= kec_ok(300, 1) && kec_ok(1500, 2);
    keccak_hw_open();
    keccak_hw_dma_reset();
    ok &= keccak_hw_core_reset() == KECCAK_E_BUSY;
    keccak_hw_reg_write(1, KECCAK_REG_SCRATCH, 0x12345678u);
    usleep(1200 * 1000);
    ok &= kec_ok(700, 3);                                     /* the once-per-second retry: bring-up again, still refused */
    /* AES: probe and hardware-backend encryptions: all in software, right */
    hal_reset_stats();
    hal_aes_gcm_hw_probe();
    session_ctx_t c; make_ctx(&c, 9);
    for (int i = 0; i < 10; i++) ok &= aes_ok(&c, i & 1 ? 1500 : 64);
    hal_stats_t h; hal_get_stats(&h);
    ok &= h.dma_enc == 0 && h.axi_enc == 0 && h.sw_fallback_enc == 10;
    pq_owner_stats_t oi; pq_owner_get_stats(&oi); ok &= oi.aes_owner == 0 && oi.keccak_owner == 0;
    keccak_counts_t kc; keccak_hw_counts_get(&kc); atomic_store(&CTL->kec_reg_wr_second, (long)kc.reg_wr);
    atomic_store(&CTL->second_ok, ok);
    return ok && kc.reg_wr == 0 ? 0 : 1;
}

/* ---- the holder ---- */
static atomic_int aes_stop, aes_jobs, aes_bad;
static void *aes_loop(void *a) {
    (void)a; session_ctx_t c; make_ctx(&c, 3);
    while (!atomic_load(&aes_stop)) { if (!aes_ok(&c, 256 + (atomic_load(&aes_jobs) % 4) * 300)) atomic_fetch_add(&aes_bad, 1); atomic_fetch_add(&aes_jobs, 1); }
    return NULL;
}
static void run(const char *self, const char *shm, int ro) {
    printf("\n[%d] second process with %s register windows\n", ro ? 2 : 1, ro ? "READ-ONLY" : "writable");
    memset(CTL, 0, sizeof *CTL);
    { volatile uint32_t *w = W_DMA; (void)w; }
    hal_keccak_shutdown(); keccak_hw_close();
    pq_owner_reset_for_test(); unlink(LK_A); unlink(LK_K);
    env_base(); aes_hooks();
    memset((void *)syscall(SYS_mmap, NULL, 2 * WIN, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0), 0, 2 * WIN);   /* fresh registers */
    session_ctx_t c; make_ctx(&c, 1);
    CHECK("holder: AES on the hardware path (fake engine), right", aes_ok(&c, 512));
    CHECK("holder: Keccak HAL on the FPGA (self-test passed)", hal_keccak_init(KECCAK_BACKEND_HW) == KECCAK_BACKEND_HW);
    pq_owner_stats_t oi; pq_owner_get_stats(&oi);
    CHECK("holder: owner of both engines (lifetime locks)", oi.aes_owner == 1 && oi.keccak_owner == 1);
    hal_keccak_reset_stats(); keccak_hw_counts_reset(); hal_reset_stats();

    uint8_t in[700], out[32], want[32]; for (int i = 0; i < 700; i++) in[i] = (uint8_t)(i * 11 + 5);
    ref_sha3(in, sizeof in, want);
    hal_keccak_job j; atomic_store(&CTL->hold, 1);
    int sub = hal_keccak_submit(&j, KECCAK_MODE_SHA3_256, in, sizeof in, out, 32);
    hal_keccak_stats s0; hal_keccak_get_stats(&s0);
    CHECK("holder: a Keccak job is in flight on the FPGA (submitted, engine holding it)", sub == 0 && keccak_hw_busy());

    atomic_store(&aes_stop, 0); atomic_store(&aes_jobs, 0); atomic_store(&aes_bad, 0);
    fk_scn.delay_us = 300;                                     /* the fake AES engine completes each job 300 us later: jobs in flight */
    pthread_t th; pthread_create(&th, NULL, aes_loop, NULL);

    pid_t pid = fork();
    if (pid == 0) { execl(self, self, "second", shm, ro ? "ro" : "rw", (char *)NULL); _exit(7); }
    int st = 0; waitpid(pid, &st, 0);
    atomic_store(&aes_stop, 1); pthread_join(th, NULL); fk_scn.delay_us = 0;

    atomic_store(&CTL->hold, 0); bus_tick();                  /* the engine finishes the held job now (if its registers were left alone) */
    int w = hal_keccak_wait(&j);
    hal_keccak_stats s1; hal_keccak_get_stats(&s1); keccak_counts_t kc; keccak_hw_counts_get(&kc); hal_stats_t h; hal_get_stats(&h);
    printf("        holder: keccak hw_calls %lu sw_calls %lu hw_fail %lu, mp_fallbacks %lu; AES jobs %d (bad %d), hw %llu sw-fallback %llu\n",
           s1.hw_calls, s1.sw_calls, s1.hw_fail, kc.mp_fallbacks, atomic_load(&aes_jobs), atomic_load(&aes_bad),
           (unsigned long long)(h.dma_enc + h.axi_enc), (unsigned long long)h.sw_fallback_enc);
    printf("        second: exit %d%s, its Keccak register writes %ld, faults %d, AES register writes %d\n",
           WIFEXITED(st) ? WEXITSTATUS(st) : -1, WIFSIGNALED(st) ? " (killed)" : "", atomic_load(&CTL->kec_reg_wr_second),
           atomic_load(&CTL->faults_second), atomic_load(&CTL->aes_writes_second));
    CHECK("holder: the job in flight finished right, on the FPGA (no timeout: hw_fail 0, mp_fallbacks 0, no software redo)",
          w == 0 && !memcmp(out, want, 32) && s1.hw_fail == 0 && kc.mp_fallbacks == 0 && s1.hw_calls == 1 && s1.sw_calls == s0.sw_calls);
    CHECK("holder: AES jobs during the second process all right and all on the hardware path",
          atomic_load(&aes_bad) == 0 && atomic_load(&aes_jobs) > 0 && h.sw_fallback_enc == 0 && h.dma_enc + h.axi_enc == (uint64_t)atomic_load(&aes_jobs));
    CHECK("second: exit 0 (right results in software, not the owner, Keccak driver wrote 0 registers)",
          WIFEXITED(st) && WEXITSTATUS(st) == 0 && atomic_load(&CTL->second_ok) == 1 && atomic_load(&CTL->kec_reg_wr_second) == 0);
    CHECK("fake engines: 0 register writes from the non-holder (Keccak: no fault on the read-only windows; AES: 0 counted)",
          atomic_load(&CTL->faults_second) == 0 && atomic_load(&CTL->aes_writes_second) == 0);
}

int main(int argc, char **argv) {
    if (argc == 4 && !strcmp(argv[1], "second")) return second_process(argv[2], !strcmp(argv[3], "ro"));
    printf("test_lock_before_reset: no register write from a process that does not hold the engine's lock\n");
    char shm[64]; snprintf(shm, sizeof shm, "/tmp/test_lock_before_reset_%d.regs", (int)getpid());
    shm_fd = (int)syscall(SYS_openat, AT_FDCWD, shm, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (shm_fd < 0 || ftruncate(shm_fd, SHM_SIZE) != 0) { perror("shm"); return 2; }
    CTL = (ctl_t *)syscall(SYS_mmap, NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, (off_t)(2 * WIN));
    if (sodium_init() < 0) return 2;
    char self[512]; ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1); if (n <= 0) return 2; self[n] = 0;
    run(self, shm, 0);
    run(self, shm, 1);
    hal_keccak_shutdown(); keccak_hw_close();
    unlink(shm); unlink(LK_A); unlink(LK_K);
    printf("\n%d/%d checks passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}

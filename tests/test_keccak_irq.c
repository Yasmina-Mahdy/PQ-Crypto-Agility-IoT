/**
 * test_keccak_irq.c - the Keccak driver's interrupt-driven completion (hal_keccak/keccak_hw.c, the REAL driver, no
 * -DKECCAK_SIM) against a fake register window (open("/dev/mem") and mmap replaced, plain memory) and a fake UIO
 * device (fake_uio.h); plus, in the same process, the fake AES DMA (aes_gcm_dma.c built with -DAES_GCM_HW_SIM and
 * #included here) for the two-engines-at-once test.
 *   (a) normal  (b) fast  (c) lost wakeup  (d) missed interrupt  (e) stuck -> KECCAK_E_TIMEOUT, software fallback,
 *   failure recorded by hal_keccak  (f) back to back  (g) AES and Keccak waiting at the same time, own UIO each
 *   plus: polling is still the default (no IrqEn, UIO untouched), no UIO device -> KECCAK_E_NODEV / polling
 * Results are compared with keccak_sw_hash.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sodium.h>
#include "fake_uio.h"
#include "fake_aes_dma.h"
#include "board_config.h"
#define AES_GCM_HW_SIM 1
#include "../hal/aes_gcm_dma.c"                 /* the AES DMA code in simulation (its sim hooks are in fake_aes_dma.h) */
#include "../hal_keccak/hal_keccak.c"           /* static state visible; keccak_hw.c / keccak_sw.c are linked */

static int tests_run, tests_passed;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

/* ---- fake /dev/mem ---- */
#define FAKE_FD 777
static int n_devmem_open, n_mmap, n_munmap;
static unsigned long mapped_off[16]; static size_t mapped_len[16]; static void *mapped_ptr[16]; static int n_mapped;
int open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) { va_list ap; va_start(ap, flags); mode = va_arg(ap, mode_t); va_end(ap); }
    if (path && strcmp(path, "/dev/mem") == 0) { n_devmem_open++; return FAKE_FD; }
    return (int)syscall(SYS_openat, AT_FDCWD, path, flags, mode);
}
int close(int fd) { if (fd == FAKE_FD) return 0; return (int)syscall(SYS_close, fd); }
void *mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off) {
    if (fd == FAKE_FD) {
        n_mmap++;
        void *p = NULL;
        if (posix_memalign(&p, 4096, len) != 0) return MAP_FAILED;
        memset(p, 0, len);
        if (n_mapped < 16) { mapped_off[n_mapped] = (unsigned long)off; mapped_len[n_mapped] = len; mapped_ptr[n_mapped++] = p; }
        return p;
    }
    return (void *)syscall(SYS_mmap, addr, len, prot, flags, fd, off);
}
int munmap(void *addr, size_t len) {
    for (int i = 0; i < n_mapped; i++) if (mapped_ptr[i] == addr) { n_munmap++; return 0; }
    return (int)syscall(SYS_munmap, addr, len);
}
static volatile uint32_t *win(unsigned long phys) { for (int i = n_mapped - 1; i >= 0; i--) if (mapped_off[i] == phys) return mapped_ptr[i]; return NULL; }
static uint32_t reg(unsigned long phys, unsigned off) { volatile uint32_t *w = win(phys); return w ? w[off >> 2] : 0xBAD0BAD0u; }
static void set_reg(unsigned long phys, unsigned off, uint32_t v) { volatile uint32_t *w = win(phys); if (w) w[off >> 2] = v; }

/* ---- the fake Keccak engine ---- */
#define BUF_PHYS 0x10000000UL
#define BUF_SIZE 0x10000UL
static fake_uio_t KU;
/* Plain memory cannot do write-1-to-clear. The fake engine raises DMASR as KFK_IOC_SET (IOC | IDLE, like the hardware);
 * the driver's bit-12 clear is a write of exactly DMASR_IOC_IRQ (0x1000), which lands as that value. So the line is
 * "high" only while the register still holds the fake's own value. */
#define KFK_IOC_SET (DMASR_IOC_IRQ | 2u)
static int lvl_keccak(void *c) { (void)c; return reg(KECCAK_DMA_BASE_DEFAULT, DMA_S2MM_DMASR) == KFK_IOC_SET; }
typedef struct { int mode; uint8_t msg[256]; size_t mlen; unsigned lanes; int delay_us, stuck, fire; pthread_t th; int live; } kjob_t;
static kjob_t KJ;
static void kfk_complete_now(void) {                /* the engine finished: result in the buffer, IOC up, interrupt raised */
    uint8_t *out = (uint8_t *)win(BUF_PHYS) + (BUF_SIZE - 1024);
    keccak_sw_hash(KJ.mode, KJ.msg, KJ.mlen, out, (size_t)KJ.lanes * 8);
    set_reg(KECCAK_IP_BASE_DEFAULT, KECCAK_REG_STATUS, 0);                       /* the driver's write-1-to-clear landed as a 1 */
    set_reg(KECCAK_DMA_BASE_DEFAULT, DMA_S2MM_DMASR, KFK_IOC_SET);
    if (KJ.fire) fake_uio_fire(&KU);
}
static void *kfk_thread(void *a) { (void)a; usleep((useconds_t)KJ.delay_us); kfk_complete_now(); return NULL; }
static void kfk_hook_before(void *a, int pt) { (void)a; if (pt == DMA_IRQ_PT_BEFORE_CHECK) kfk_complete_now(); }
static void kfk_hook_after(void *a, int pt) { (void)a; if (pt == DMA_IRQ_PT_AFTER_CHECK) kfk_complete_now(); }
static void kjob_set(int mode, const char *m, unsigned lanes, int delay_us, int stuck, int fire) {
    if (KJ.live) { pthread_join(KJ.th, NULL); KJ.live = 0; }
    KJ.mode = mode; KJ.mlen = strlen(m); memcpy(KJ.msg, m, KJ.mlen); KJ.lanes = lanes; KJ.delay_us = delay_us; KJ.stuck = stuck; KJ.fire = fire;
}
static void kjob_launch(void) {                     /* called right after keccak_hw_start*: the engine is "running" */
    set_reg(KECCAK_DMA_BASE_DEFAULT, DMA_S2MM_DMASR, 0);   /* the arm-time bit-12 clear would have landed (write-1-to-clear) */
    if (KJ.stuck) return;
    if (KJ.delay_us == 0) { kfk_complete_now(); return; }
    pthread_create(&KJ.th, NULL, kfk_thread, NULL); KJ.live = 1;
}
static void kjob_join(void) { if (KJ.live) { pthread_join(KJ.th, NULL); KJ.live = 0; } }

static void world(unsigned poll_us, unsigned floor_ms, void (*hook)(void *, int), int irq_env) {
    kjob_join();
    keccak_hw_close();
    keccak_hw_irq_reset_for_test(-1, 0, 1, 1, NULL, NULL);
    n_devmem_open = n_mmap = n_munmap = n_mapped = 0;
    setenv("KECCAK_TIMEOUT_MS", "20", 1);
    setenv("KECCAK_LOCKFILE", "/tmp/test_keccak_irq.lock", 1);
    setenv("KECCAK_PHYS_BASE", "0x10000000", 1);
    setenv("KECCAK_PHYS_SIZE", "0x10000", 1);
    unsetenv("PQ_BOARD"); unsetenv("KECCAK_DMA_BASE"); unsetenv("KECCAK_IP_BASE"); unsetenv("KECCAK_SAFE");
    setenv("PQ_FPGA_STATE_FILE", "/nonexistent/pq_state", 1);
    if (irq_env) setenv("KECCAK_IRQ", "1", 1); else unsetenv("KECCAK_IRQ");
    pq_board_reset();
    fake_uio_open(&KU); KU.level_fn = lvl_keccak;
    keccak_hw_irq_reset_for_test(dup(KU.dev), poll_us, floor_ms, 1000, hook, NULL);
}
static void world_end(void) {
    kjob_join();
    keccak_hw_close();
    keccak_hw_irq_reset_for_test(-1, 0, 1, 1, NULL, NULL);
    fake_uio_close(&KU);
}
static int hash_matches(uint8_t *out) {
    uint8_t ref[64]; keccak_sw_hash(KJ.mode, KJ.msg, KJ.mlen, ref, (size_t)KJ.lanes * 8);
    return memcmp(out, ref, (size_t)KJ.lanes * 8) == 0;
}
/* plain memory cannot model write-1-to-clear: the driver's clear (a 0x7000 write at open and after every job) would
 * leave IOC "set". Put the status registers back to idle before a job. */
static void kfk_idle(void) {
    set_reg(KECCAK_DMA_BASE_DEFAULT, DMA_S2MM_DMASR, 0);
    set_reg(KECCAK_IP_BASE_DEFAULT, KECCAK_REG_STATUS, 0);
}
/* one asynchronous job: start (interrupt mode), let the "engine" run, finish */
static int run_async_irq(uint8_t *out) {
    kfk_idle();
    int rc = keccak_hw_start_irq(KJ.mode, KJ.msg, KJ.mlen, KJ.lanes);
    if (rc != KECCAK_OK) return rc;
    kjob_launch();
    return keccak_hw_finish(out);
}

/* Plain memory cannot do write-1-to-clear: a driver clear of bit 12 (a write of exactly 0x1000) would stay "set" and
 * make a stuck job look finished. For tests where nobody calls kjob_launch (which zeroes it), a spinning thread
 * models the W1C: it zeroes the register as soon as it holds exactly 0x1000. */
static volatile int w1c_run, w1c_up; static pthread_t w1c_th;
static void *w1c_thread(void *a) {
    (void)a; w1c_up = 1;
    while (w1c_run) { volatile uint32_t *w = win(KECCAK_DMA_BASE_DEFAULT); if (w && w[DMA_S2MM_DMASR >> 2] == DMASR_IOC_IRQ) w[DMA_S2MM_DMASR >> 2] = 0; }
    return NULL;
}
static void w1c_start(void) { w1c_run = 1; w1c_up = 0; pthread_create(&w1c_th, NULL, w1c_thread, NULL); while (!w1c_up) usleep(100); usleep(2000); }
static void w1c_stop(void) { w1c_run = 0; pthread_join(w1c_th, NULL); }

/* ---- two engines at once ---- */
static fake_uio_t AU;
static void *aes_thread(void *a) {
    session_ctx_t c; memset(&c, 0, sizeof c); c.backend = BACKEND_HW;
    for (int i = 0; i < 32; i++) c.aes_key_enc[i] = (uint8_t)(i + 5);
    for (int i = 0; i < 12; i++) c.iv_seed_enc[i] = (uint8_t)(0x30 + i);
    static uint8_t pt[100], ct[120], ref[120]; size_t cl = 0;
    for (int i = 0; i < 100; i++) pt[i] = (uint8_t)(i * 3);
    int rc = hal_aes_gcm_dma_irq_encrypt(&c, pt, 100, NULL, 0, ct, &cl);
    session_ctx_t r = c; r.seq_num_enc = 0;
    uint8_t iv[12]; memcpy(iv, r.iv_seed_enc, 12); unsigned long long l;
    crypto_aead_aes256gcm_encrypt(ref, &l, pt, 100, NULL, 0, NULL, iv, r.aes_key_enc);
    *(int *)a = rc == CRYPTO_OK && cl == 116 && memcmp(ct, ref, 116) == 0;
    return NULL;
}
static void *keccak_thread(void *a) { uint8_t out[64]; int rc = run_async_irq(out); *(int *)a = rc == KECCAK_OK && hash_matches(out); return NULL; }

int main(void) {
    printf("=== test_keccak_irq ===\n");
    if (sodium_init() < 0) return 1;
    uint8_t out[64]; dma_irq_stats_t st; int rc;
    unsetenv("PQ_UIO_SYSFS"); unsetenv("PQ_UIO_DEVDIR");

    printf("\n[a] normal path: the job outlasts the poll window\n");
    world(50, 400, NULL, 0); kjob_set(KECCAK_MODE_SHA3_256, "abc", 4, 4000, 0, 1);
    CHECK("driver open on the fake window", keccak_hw_open() == KECCAK_OK);
    rc = run_async_irq(out);
    CHECK("keccak_hw_start_irq / finish: hash correct (vs keccak_sw)", rc == KECCAK_OK && hash_matches(out));
    keccak_hw_irq_get_stats(&st);
    CHECK("  ...it slept and woke on the interrupt (slept 1, irq 1, fast 0, missed 0)", st.slept == 1 && st.irq == 1 && st.fast == 0 && st.missed == 0);
    CHECK("  ...IOC_IrqEn (DMACR bit 12) was written to the S2MM DMACR", (reg(KECCAK_DMA_BASE_DEFAULT, DMA_S2MM_DMACR) & (1u << 12)) != 0);
    usleep(20000);
    CHECK("  ...the interrupt status was cleared (the driver wrote DMASR_IRQ_CLEAR, write-1-to-clear) and the UIO re-armed twice (arm + after the wake)", reg(KECCAK_DMA_BASE_DEFAULT, DMA_S2MM_DMASR) == DMASR_IRQ_CLEAR && atomic_load(&KU.rearms) == 2);
    world_end();

    printf("\n[b] fast path\n");
    world(50, 400, NULL, 0); kjob_set(KECCAK_MODE_SHAKE128, "fast path", 8, 0, 0, 1);
    keccak_hw_open();
    CHECK("job done inside the poll window: correct", run_async_irq(out) == KECCAK_OK && hash_matches(out));
    keccak_hw_irq_get_stats(&st);
    CHECK("  ...never slept", st.fast == 1 && st.slept == 0);
    world_end();

    printf("\n[c] lost wakeup\n");
    world(50, 400, kfk_hook_before, 0); kjob_set(KECCAK_MODE_SHA3_256, "lost wakeup", 4, 0, 1, 1);
    keccak_hw_open();
    CHECK("done before the status re-read: seen, no hang, correct", run_async_irq(out) == KECCAK_OK && hash_matches(out));
    world_end();
    world(50, 400, kfk_hook_after, 0); kjob_set(KECCAK_MODE_SHA3_256, "lost wakeup", 4, 0, 1, 1);
    keccak_hw_open();
    CHECK("done between the re-read and the sleep: the pending interrupt wakes it, correct", run_async_irq(out) == KECCAK_OK && hash_matches(out));
    world_end();

    printf("\n[d] missed interrupt\n");
    world(50, 30, NULL, 0); kjob_set(KECCAK_MODE_SHA3_512, "missed", 8, 2000, 0, 0);
    keccak_hw_open();
    CHECK("done, no interrupt: the timeout finds the status done, correct", run_async_irq(out) == KECCAK_OK && hash_matches(out));
    keccak_hw_irq_get_stats(&st);
    CHECK("  ...counted as a missed interrupt", st.missed == 1 && st.timeouts == 0);
    world_end();

    printf("\n[e] stuck hardware\n");
    world(50, 30, NULL, 0); kjob_set(KECCAK_MODE_SHA3_256, "stuck", 4, 0, 1, 0);
    keccak_hw_open();
    rc = run_async_irq(out);
    CHECK("nothing completes: KECCAK_E_TIMEOUT", rc == KECCAK_E_TIMEOUT);
    keccak_hw_irq_get_stats(&st);
    CHECK("  ...counted as a timeout", st.timeouts == 1);
    world_end();
    {   /* through hal_keccak.c: software fallback + failure recorded (hw_fail, consecutive-failure counter) */
        world(50, 30, NULL, 1);                                       /* KECCAK_IRQ=1: keccak_hw_run uses the interrupt by default */
        kjob_set(KECCAK_MODE_SHA3_256, "stuck via the HAL", 4, 0, 1, 0);
        keccak_hw_open();
        g_want_hw = 1; ST(g_hw_ok, 1); ST(g_fail_run, 0); ST(g_suspended, 0); ST(g_backend, KECCAK_BACKEND_HW); g_retry_s = 0; g_min_hw = 0;
        hal_keccak_reset_stats(); kfk_idle();
        uint8_t h[32]; hal_keccak_stats ks;
        w1c_start();
        int hr = hal_keccak_hash(KECCAK_MODE_SHA3_256, KJ.msg, KJ.mlen, h, 32);
        w1c_stop();
        hal_keccak_get_stats(&ks);
        CHECK("hal_keccak_hash with the stuck engine: returns 0 with the correct hash (software)", hr == 0 && hash_matches(h));
        CHECK("  ...failure recorded by hal_keccak (hw_fail 1, sw_calls 1, consecutive failures 1)", ks.hw_fail == 1 && ks.sw_calls == 1 && LD(g_fail_run) == 1);
        world_end();
    }

    printf("\n[f] back to back\n");
    world(50, 400, NULL, 0); keccak_hw_open();
    kjob_set(KECCAK_MODE_SHA3_256, "job one", 4, 2500, 0, 1);
    int ok1 = run_async_irq(out) == KECCAK_OK && hash_matches(out);
    kjob_set(KECCAK_MODE_SHAKE256, "job two", 6, 2500, 0, 1);
    int ok2 = run_async_irq(out) == KECCAK_OK && hash_matches(out);
    CHECK("two jobs in a row both wake on their interrupt (the UIO was re-armed)", ok1 && ok2 && atomic_load(&KU.dropped) == 0 && atomic_load(&KU.fired) == 2);
    world_end();

    printf("\n[h] level interrupt: DMASR bit 12 is cleared BEFORE the fd is re-enabled (wait and pre-job drain)\n");
    world(50, 400, NULL, 0); keccak_hw_irq_reset_for_test(-1, 0, 1, 1, NULL, NULL); keccak_hw_irq_reset_for_test(dup(KU.dev), 50, 400, 1000, fake_uio_order_hook, &KU);
    keccak_hw_open(); kjob_set(KECCAK_MODE_SHA3_256, "level wait", 4, 4000, 0, 1);
    CHECK("wait: hash correct through the interrupt", run_async_irq(out) == KECCAK_OK && hash_matches(out));
    usleep(20000); keccak_hw_irq_get_stats(&st);
    CHECK("  ...no re-enable with the level still high (rearm_high 0), one interrupt, no spurious wake, no false missed", atomic_load(&KU.rearm_high) == 0 && atomic_load(&KU.reenable_high) == 0 && atomic_load(&KU.reenable_calls) == 2 && atomic_load(&KU.fired) == 1 && st.spurious == 0 && st.missed == 0);
    world_end();
    world(50, 400, NULL, 0); keccak_hw_irq_reset_for_test(-1, 0, 1, 1, NULL, NULL); keccak_hw_irq_reset_for_test(dup(KU.dev), 50, 400, 1000, fake_uio_order_hook, &KU);
    keccak_hw_open(); kjob_set(KECCAK_MODE_SHA3_256, "level drain", 4, 3000, 0, 1);
    atomic_store(&KU.enabled, 1); set_reg(KECCAK_DMA_BASE_DEFAULT, DMA_S2MM_DMASR, KFK_IOC_SET); fake_uio_fire(&KU);   /* leftover: bit 12 set, event pending */
    usleep(5000);
    set_reg(KECCAK_IP_BASE_DEFAULT, KECCAK_REG_STATUS, 0);
    rc = keccak_hw_start_irq(KJ.mode, KJ.msg, KJ.mlen, KJ.lanes);
    if (rc == KECCAK_OK) { kjob_launch(); rc = keccak_hw_finish(out); }
    CHECK("pre-job drain: job after a leftover gives the correct hash", rc == KECCAK_OK && hash_matches(out));
    usleep(20000); keccak_hw_irq_get_stats(&st);
    CHECK("  ...arm cleared bit 12 before re-enabling (rearm_high 0); the wake-up was the job's own (irq 1, spurious 0)", atomic_load(&KU.rearm_high) == 0 && atomic_load(&KU.reenable_high) == 0 && atomic_load(&KU.reenable_calls) == 2 && st.irq == 1 && st.spurious == 0);
    world_end();

    printf("\npolling is still the default\n");
    world(50, 400, NULL, 0); keccak_hw_open();
    kjob_set(KECCAK_MODE_SHA3_256, "polling", 4, 1500, 0, 1);
    kfk_idle();
    rc = keccak_hw_start(KJ.mode, KJ.msg, KJ.mlen, KJ.lanes);
    kjob_launch();
    rc = rc == KECCAK_OK ? keccak_hw_finish(out) : rc;
    CHECK("keccak_hw_start / finish without KECCAK_IRQ: correct result by polling", rc == KECCAK_OK && hash_matches(out));
    CHECK("  ...IOC_IrqEn NOT set, UIO device untouched (no arm)", (reg(KECCAK_DMA_BASE_DEFAULT, DMA_S2MM_DMACR) & (1u << 12)) == 0 && atomic_load(&KU.rearms) == 0);
    world_end();

    printf("\nno UIO device\n");
    world(50, 400, NULL, 0); keccak_hw_irq_reset_for_test(-1, 0, 1, 1, NULL, NULL);
    setenv("PQ_UIO_SYSFS", "/nonexistent/sys_class_uio", 1);
    keccak_hw_open(); kjob_set(KECCAK_MODE_SHA3_256, "nodev", 4, 0, 0, 0);
    CHECK("keccak_hw_start_irq without a UIO device: KECCAK_E_NODEV with a one-line reason", keccak_hw_start_irq(KJ.mode, KJ.msg, KJ.mlen, KJ.lanes) == KECCAK_E_NODEV &&
          strstr(keccak_hw_last_error(), "no UIO device named") && !strchr(keccak_hw_last_error(), '\n'));
    CHECK("  ...nothing was started (not busy)", keccak_hw_busy() == 0);
    setenv("KECCAK_IRQ", "1", 1); keccak_hw_close(); keccak_hw_open();
    kjob_set(KECCAK_MODE_SHA3_256, "nodev", 4, 0, 0, 0);
    kfk_idle();
    rc = keccak_hw_start(KJ.mode, KJ.msg, KJ.mlen, KJ.lanes); kjob_launch();
    CHECK("KECCAK_IRQ=1 without a UIO device falls back to polling and still works", rc == KECCAK_OK && keccak_hw_finish(out) == KECCAK_OK && hash_matches(out));
    unsetenv("PQ_UIO_SYSFS"); unsetenv("KECCAK_IRQ");
    world_end();

    printf("\n[g] AES and Keccak waiting at the same time (own UIO device each)\n");
    world(50, 600, NULL, 0); keccak_hw_open();
    kjob_set(KECCAK_MODE_SHA3_256, "both engines", 4, 9000, 0, 1);
    fk_reset_counters(); fake_uio_open(&AU);
    atomic_store(&fk_scn.delay_us, 6000); atomic_store(&fk_scn.stuck, 0); atomic_store(&fk_scn.fire, 1); fk_scn.uio = &AU;
    hal_aes_gcm_dma_irq_reset_for_test(dup(AU.dev), 50, 600, 1000, NULL, NULL);
    {
        int aok = 0, kok = 0; pthread_t ta, tk;
        pthread_create(&ta, NULL, aes_thread, &aok); pthread_create(&tk, NULL, keccak_thread, &kok);
        pthread_join(ta, NULL); pthread_join(tk, NULL);
        CHECK("both threads finish with correct results", aok && kok);
        dma_irq_stats_t sa, sk; hal_aes_gcm_dma_irq_get_stats(&sa); keccak_hw_irq_get_stats(&sk);
        CHECK("  ...each slept and was woken by its OWN device (1 interrupt each)", sa.irq == 1 && sk.irq == 1 && atomic_load(&AU.fired) == 1 && atomic_load(&KU.fired) == 1);
    }
    fk_join(); hal_aes_gcm_dma_irq_reset_for_test(-1, 0, 1, 1, NULL, NULL); fake_uio_close(&AU);
    world_end();

    printf("\n%d/%d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}

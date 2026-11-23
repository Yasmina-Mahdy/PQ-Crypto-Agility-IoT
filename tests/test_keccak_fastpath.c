/**
 * test_keccak_fastpath.c - the Keccak driver's memory poll (PQ_KECCAK_MEMPOLL), arm-ahead (PQ_KECCAK_ARM_AHEAD) and the new wait default
 * (hal_keccak/keccak_hw.c, the REAL driver #included) against the fake engine / fake cache / fake sysfs of test_keccak_dma_cached.c, with
 * a stricter engine: a DMA channel reset clears the S2MM LENGTH (an unarmed channel does not run), an armed LENGTH that does not match the
 * job's lane count is a DMA error, and the engine can be told to deliver a short result or to produce a result equal to the marker.
 *   [a] memory poll: right results, every size 0..5000 x 6 modes (cached + alias + uncached mode), register reads per call, marker traffic
 *   [b] the safety nets: marker collision, short transfer, stuck engine -> register path -> timeout/length error -> software, right digest
 *   [c] audit calls and the IOC bit left by a memory-polled job
 *   [d] arm ahead: same lanes (skips the start write), changing lanes (cancels, resets), results right, count of writes
 *   [e] the Keccak wait default (no spin unless PQ_WAIT_US)
 *   [f] CPU cost per call on this machine (printed, not asserted): old path vs new vs the unaccelerated software hash
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <openssl/evp.h>

static void fake_fence(void);
#define __sync_synchronize() fake_fence()                 /* the engine runs here (see the header) */
#define KECCAK_UDMABUF_SYSFS "/tmp/test_keccak_dma_cached_sysfs"
#include "../hal_keccak/keccak_hw.c"
#include "../hal_keccak/hal_keccak.c"                     /* static state visible; keccak_sw.c is linked */

static int tests_run, tests_passed;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

/* ------------------------------------------------------------------------------------------------ the fake machine */
#define FAKE_FD     777
#define FAKE_BUF_FD 778
#define BUF_PHYS    0x10000000UL
#define BUF_SIZE    0x20000UL
#define OUT_OFF     (BUF_SIZE - 1024)
static uint8_t *dram, *cpu_view;
static unsigned long DMA_PHYS, IP_PHYS;
static volatile uint32_t *W_DMA, *W_IP;
static int buf_open_sync = -1, n_buf_open, last_open_sync;   /* the FIRST open of /dev/udmabuf* (the main mapping): with O_SYNC? / the latest one */
static int cpu_fd = -1, dev_fd = -1;                      /* the real descriptors of the two sync attribute files */
static int drop_syncs, fail_sync;                         /* syncs ignored / 1: sync_for_device fails, 2: sync_for_cpu fails */
typedef struct { int dev; size_t off, size; unsigned dir, trig; } sync_ev_t;
static sync_ev_t evs[64]; static int nev;
static int n_jobs, n_bad_jobs;
static void *fake_ptrs[16]; static int n_fake;

static int ends_with(const char *s, const char *suf) { size_t a = strlen(s), b = strlen(suf); return a >= b && !strcmp(s + a - b, suf); }

int open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) { va_list ap; va_start(ap, flags); mode = va_arg(ap, mode_t); va_end(ap); }
    if (strcmp(path, "/dev/mem") == 0) return FAKE_FD;
    if (strncmp(path, "/dev/udmabuf", 12) == 0) { last_open_sync = (flags & O_SYNC) == O_SYNC; if (!n_buf_open) buf_open_sync = last_open_sync; n_buf_open++; return FAKE_BUF_FD; }
    int fd = (int)syscall(SYS_openat, AT_FDCWD, path, flags, mode);
    if (fd >= 0) {
        if (ends_with(path, "/sync_for_cpu")) cpu_fd = fd;
        else if (ends_with(path, "/sync_for_device")) dev_fd = fd;
    }
    return fd;
}
int close(int fd) {
    if (fd == FAKE_FD || fd == FAKE_BUF_FD) return 0;
    if (fd == cpu_fd) cpu_fd = -1;
    if (fd == dev_fd) dev_fd = -1;
    return (int)syscall(SYS_close, fd);
}
void *mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off) {
    if (fd == FAKE_FD) {
        void *p = NULL;
        if (posix_memalign(&p, 4096, len) != 0) return MAP_FAILED;
        memset(p, 0, len);
        if ((unsigned long)off == DMA_PHYS) W_DMA = p;
        if ((unsigned long)off == IP_PHYS) W_IP = p;
        if (n_fake < 16) fake_ptrs[n_fake++] = p;
        return p;
    }
    if (fd == FAKE_BUF_FD) return last_open_sync ? (void *)dram : (void *)cpu_view;
    return (void *)syscall(SYS_mmap, addr, len, prot, flags, fd, off);
}
int munmap(void *addr, size_t len) {
    if (addr == dram || addr == cpu_view) return 0;
    for (int i = 0; i < n_fake; i++) if (fake_ptrs[i] == addr) return 0;
    return (int)syscall(SYS_munmap, addr, len);
}
/* the two u-dma-buf sync attributes: "0x" offset(32) | size(31:4) direction(3:2) trigger(0); the cache model is a range copy */
ssize_t pwrite(int fd, const void *buf, size_t n, off_t off) {
    if (fd >= 0 && (fd == cpu_fd || fd == dev_fd)) {
        char t[40]; size_t m = n < sizeof t - 1 ? n : sizeof t - 1;
        memcpy(t, buf, m); t[m] = 0;
        unsigned long long v = strtoull(t, NULL, 16);
        sync_ev_t e = { fd == dev_fd, (size_t)(v >> 32), (size_t)(v & 0xFFFFFFF0u), (unsigned)((v >> 2) & 3), (unsigned)(v & 1) };
        if (nev < 64) evs[nev] = e;
        nev++;
        if (fail_sync == (e.dev ? 1 : 2)) { errno = EIO; return -1; }
        if (e.off + e.size > BUF_SIZE || !e.trig) { errno = EINVAL; return -1; }
        if (!drop_syncs) {
            if (e.dev) memcpy(dram + e.off, cpu_view + e.off, e.size);        /* clean: CPU cache -> memory */
            else       memcpy(cpu_view + e.off, dram + e.off, e.size);        /* invalidate: memory -> what the CPU sees */
        }
        return (ssize_t)n;
    }
    return (ssize_t)syscall(SYS_pwrite64, fd, buf, n, off);
}

/* the engine: called from every barrier of the driver */
static int eng_short, eng_stuck;        /* engine misbehaviours: deliver only part of the result / never finish / (the test sets g_mp_sentinel itself) */
static int n_dma_err;
static void bus_tick(void) {
    volatile uint32_t *dm = W_DMA, *ip = W_IP;
    if (!dm || !ip) return;
    if (dm[DMA_MM2S_DMACR >> 2] == DMACR_RESET) dm[DMA_MM2S_DMACR >> 2] = 0;        /* self-clearing reset bits */
    if (dm[DMA_S2MM_DMACR >> 2] == DMACR_RESET) { dm[DMA_S2MM_DMACR >> 2] = 0; dm[DMA_S2MM_LENGTH >> 2] = 0; }   /* a reset disarms the channel */
    if (dm[DMA_MM2S_DMASR >> 2] == DMASR_IRQ_CLEAR) dm[DMA_MM2S_DMASR >> 2] = 0;    /* write-1-to-clear */
    if (dm[DMA_S2MM_DMASR >> 2] == DMASR_IRQ_CLEAR) dm[DMA_S2MM_DMASR >> 2] = 0;
    uint32_t inlen = dm[DMA_MM2S_LENGTH >> 2];
    if (!inlen || !dm[DMA_S2MM_LENGTH >> 2]) return;                                 /* the doorbell: both LENGTH registers written */
    unsigned mode = ip[KECCAK_REG_MODE >> 2], outb = ip[KECCAK_REG_OUT_LANES >> 2] * 8u;
    unsigned long sa = dm[DMA_MM2S_SA >> 2], da = dm[DMA_S2MM_DA >> 2];
    dm[DMA_MM2S_LENGTH >> 2] = 0;                                                     /* consumed */
    if (sa < BUF_PHYS || sa + inlen > BUF_PHYS + BUF_SIZE || da < BUF_PHYS || da + outb > BUF_PHYS + BUF_SIZE || mode >= KECCAK_NUM_MODES ||
        outb == 0 || outb > KECCAK_MAX_OUT_BYTES || dm[DMA_S2MM_LENGTH >> 2] != outb) {   /* an armed length that does not match the job is an error */
        n_bad_jobs++; n_dma_err++; dm[DMA_S2MM_DMASR >> 2] = DMASR_DMADECERR; return;
    }
    if (eng_stuck) return;
    uint8_t res[KECCAK_MAX_OUT_BYTES];
    keccak_sw_hash((int)mode, dram + (sa - BUF_PHYS), inlen, res, outb);
    if (eng_short) {                                                                  /* everything but the last word arrives, the DMA reports a short transfer */
        memcpy(dram + (da - BUF_PHYS), res, outb - 8);
        dm[DMA_S2MM_LENGTH >> 2] = outb - 8;
        dm[DMA_S2MM_DMASR >> 2] = DMASR_IOC_IRQ | DMASR_IDLE; n_jobs++; return;
    }
    memcpy(dram + (da - BUF_PHYS), res, outb);
    dm[DMA_S2MM_LENGTH >> 2] = outb;
    ip[KECCAK_REG_STATUS >> 2] = 0;
    dm[DMA_MM2S_DMASR >> 2] = DMASR_IOC_IRQ | DMASR_IDLE;
    dm[DMA_S2MM_DMASR >> 2] = DMASR_IOC_IRQ | DMASR_IDLE;
    n_jobs++;
}
static void fake_fence(void) { bus_tick(); __atomic_thread_fence(__ATOMIC_SEQ_CST); }

/* ------------------------------------------------------------------------------------------------ the world */
static void wfile(const char *dir, const char *name, const char *txt) {
    char p[200]; snprintf(p, sizeof p, "%s/%s", dir, name);
    FILE *f = fopen(p, "w"); if (f) { fputs(txt, f); fclose(f); }
}
static void mk_udmabuf(const char *name, int smode, int sync_files) {
    char d[160], t[32];
    mkdir(KECCAK_UDMABUF_SYSFS, 0777);
    snprintf(d, sizeof d, "%s/%s", KECCAK_UDMABUF_SYSFS, name); mkdir(d, 0777);
    snprintf(t, sizeof t, "0x%lx\n", BUF_PHYS); wfile(d, "phys_addr", t);
    snprintf(t, sizeof t, "0x%lx\n", BUF_SIZE); wfile(d, "size", t);
    snprintf(t, sizeof t, "%d\n", smode);       wfile(d, "sync_mode", t);
    char p[200];
    snprintf(p, sizeof p, "%s/sync_for_cpu", d);    if (sync_files) wfile(d, "sync_for_cpu", ""); else unlink(p);
    snprintf(p, sizeof p, "%s/sync_for_device", d); if (sync_files) wfile(d, "sync_for_device", ""); else unlink(p);
}
/* board: "kr260_combined" / "pynqz2" / "kr260"; cached_env NULL = unset; smode = u-dma-buf sync_mode */
static void world(const char *board, const char *cached_env, int smode, int sync_files) {
    hal_keccak_shutdown();
    keccak_hw_close();
    if (!dram) { posix_memalign((void **)&dram, 4096, BUF_SIZE); posix_memalign((void **)&cpu_view, 4096, BUF_SIZE); }
    memset(dram, 0x5A, BUF_SIZE); memset(cpu_view, 0xA5, BUF_SIZE);                   /* different garbage: a missing sync shows */
    W_DMA = W_IP = NULL; nev = 0; n_jobs = n_bad_jobs = 0; n_buf_open = 0; buf_open_sync = -1;
    drop_syncs = fail_sync = 0; g_cmode_said[0] = 0; eng_short = eng_stuck = 0; n_dma_err = 0; g_mp_sentinel = 0xA55AC33C5AA5C33Cull;
    setenv("PQ_KECCAK_MEMPOLL", "0", 1); setenv("PQ_SINGLE_OWNER", "0", 1); /* kr260_combined defaults to ON now: these tests pin each switch themselves */ unsetenv("PQ_KECCAK_ARM_AHEAD"); unsetenv("PQ_KECCAK_MEMPOLL_AUDIT");
    mk_udmabuf("udmabuf0", smode, sync_files); mk_udmabuf("udmabuf1", smode, sync_files);
    unsetenv("KECCAK_DMA_BASE"); unsetenv("KECCAK_IP_BASE"); unsetenv("KECCAK_UDMABUF"); unsetenv("KECCAK_SAFE"); unsetenv("KECCAK_IRQ");
    unsetenv("KECCAK_PHYS_BASE"); unsetenv("KECCAK_PHYS_SIZE"); unsetenv("KECCAK_MIN_HW_BYTES"); unsetenv("KECCAK_VERIFY");
    unsetenv("KECCAK_STRICT"); unsetenv("KECCAK_BACKEND");
    if (cached_env) setenv("KECCAK_DMA_CACHED", cached_env, 1); else unsetenv("KECCAK_DMA_CACHED");
    setenv("PQ_BOARD", board, 1); pq_board_reset();
    { const pq_board_t *b = pq_board_find(board); DMA_PHYS = b->keccak_dma_base; IP_PHYS = b->keccak_ip_base; }
    setenv("PQ_ID_CHECK", "off", 1);
    setenv("PQ_KECCAK_MEMPOLL", "0", 1); setenv("PQ_SINGLE_OWNER", "0", 1);   /* kr260_combined defaults both to ON: these tests pin each switch themselves */
    pq_owner_reset_for_test();
    setenv("PQ_SMALL_UNCACHED_BYTES", "0", 1);        /* this test is about the cached path itself (the cut-off has its own test) */
    setenv("PQ_CACHE_SYNC", "sysfs", 1);              /* the u-dma-buf attribute method, which this test's fake cache models */
    setenv("PQ_WAIT_US", "0", 1); pq_wait_reset_for_test(); pq_cache_reset_for_test(); pq_percall_reset_for_test();
    setenv("KECCAK_TIMEOUT_MS", "200", 1);
    setenv("KECCAK_RETRY_SEC", "0", 1);
    setenv("KECCAK_LOCKFILE", "/tmp/test_keccak_dma_cached.lock", 1);
    setenv("PQ_FPGA_STATE_FILE", "/nonexistent/pq_state", 1);
}

static FILE *cap_f; static int cap_saved = -1; static char cap_txt[4096];
static void cap_start(void) { fflush(stderr); cap_saved = dup(2); cap_f = tmpfile(); dup2(fileno(cap_f), 2); }
static const char *cap_stop(void) {
    fflush(stderr); dup2(cap_saved, 2); close(cap_saved); rewind(cap_f);
    size_t n = fread(cap_txt, 1, sizeof cap_txt - 1, cap_f); cap_txt[n] = 0; fclose(cap_f); return cap_txt;
}

/* the cache model for PQ_CACHE_SYNC=user (hal/pq_percall.h pq_cache_ops_test): the driver passes virtual addresses of the CACHED
 * mapping (cpu_view); a clean copies that range to DRAM, an invalidate copies DRAM over it */
static int fake_cleans, fake_flushes;
static void fake_clean(const void *va, size_t len) { size_t o = (size_t)((const uint8_t *)va - cpu_view); if (o + len <= BUF_SIZE) memcpy(dram + o, cpu_view + o, len); fake_cleans++; }
static void fake_flush(const void *va, size_t len) { size_t o = (size_t)((const uint8_t *)va - cpu_view); if (o + len <= BUF_SIZE) memcpy(cpu_view + o, dram + o, len); fake_flushes++; }
static void fake_nop(const void *va, size_t len) { (void)va; (void)len; }

/* ------------------------------------------------------------------------------------------------ references */
static void ref_hash(int mode, const uint8_t *in, size_t n, uint8_t *out, size_t outlen) {
    static const char *names[] = { "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE-128", "SHAKE-256" };
    uint8_t t[64]; unsigned l = 0;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    EVP_MD *md = EVP_MD_fetch(NULL, names[mode], NULL);
    EVP_DigestInit_ex(c, md, NULL);
    EVP_DigestUpdate(c, in, n);
    if (mode >= KECCAK_MODE_SHAKE128) { EVP_MD_CTX_ctrl(c, EVP_MD_CTRL_XOF_LEN, (int)outlen, NULL); EVP_DigestFinalXOF(c, out, outlen); }
    else { EVP_DigestFinal_ex(c, t, &l); memcpy(out, t, outlen); }
    EVP_MD_free(md); EVP_MD_CTX_free(c);
}
static const size_t DIGEST[4] = { 28, 32, 48, 64 };
static uint8_t base[5200 + 16];
static size_t outlen_for(int mode, size_t n) {
    if (mode < KECCAK_MODE_SHAKE128) return DIGEST[mode];
    return (n % 97 == 0) ? KECCAK_MAX_OUT_BYTES : 1 + (n * 37) % 300;
}

/* hash n bytes through the HAL, compare with OpenSSL; 1 = equal */
static int hal_matches(int mode, size_t n) {
    const uint8_t *in = base + (n & 7);                  /* unaligned source pointers too */
    size_t ol = outlen_for(mode, n);
    uint8_t got[KECCAK_MAX_OUT_BYTES], ref[KECCAK_MAX_OUT_BYTES];
    memset(got, 0xEE, sizeof got);
    if (hal_keccak_hash(mode, in, n, got, ol) != 0) return 0;
    ref_hash(mode, in, n, ref, ol);
    return memcmp(got, ref, ol) == 0;
}
/* every size 0..5000, every mode; returns the number of mismatches (first one printed) */
static int sweep(const char *label) {
    int bad = 0;
    for (int mode = 0; mode < KECCAK_NUM_MODES; mode++)
        for (size_t n = 0; n <= 5000; n++)
            if (!hal_matches(mode, n)) { if (!bad) printf("        first mismatch: %s mode %d, %zu bytes\n", label, mode, n); bad++; }
    return bad;
}

static int hal_up(void) { return hal_keccak_init(KECCAK_BACKEND_HW) == KECCAK_BACKEND_HW; }

static const pq_cache_ops_t FOPS = { fake_clean, fake_flush };
/* variants of the buffer: 0 = cached + user-space maintenance (fake cache), 1 = cached + uncached alias for small messages, 2 = uncached mode (pynqz2), 3 = cached + sysfs maintenance */
static void setup_world(int var, const char *mempoll, const char *arm) {
    world(var == 2 ? "pynqz2" : "kr260_combined", NULL, 2, 1);
    if (var == 0 || var == 1) { setenv("PQ_CACHE_SYNC", "user", 1); pq_cache_ops_test = &FOPS; } else pq_cache_ops_test = NULL;
    if (var == 1) setenv("PQ_SMALL_UNCACHED_BYTES", "2048", 1);
    setenv("KECCAK_MIN_HW_BYTES", "0", 1); setenv("PQ_HW_QUEUE", "0", 1);   /* the calibrated board config sends < 256 B to software by design */
    if (mempoll) setenv("PQ_KECCAK_MEMPOLL", mempoll, 1);
    if (arm) { setenv("PQ_KECCAK_ARM_AHEAD", arm, 1); setenv("PQ_SINGLE_OWNER", "1", 1); } else setenv("PQ_SINGLE_OWNER", "0", 1);
    if (var == 2) setenv("PQ_BOARD", "pynqz2", 1);
    pq_cache_reset_for_test(); pq_percall_reset_for_test();
}
static const char *VN[4] = { "cached+user-sync", "alias (<2048 B)", "uncached mode", "cached+sysfs" };

int main(void) {
    printf("=== test_keccak_fastpath ===\n");
    { uint64_t x = 0x9E3779B97F4A7C15ull; for (size_t i = 0; i < sizeof base; i++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; base[i] = (uint8_t)x; } }
    uint8_t out[KECCAK_MAX_OUT_BYTES], ref[KECCAK_MAX_OUT_BYTES]; keccak_counts_t c;

    printf("\n[a] memory poll: results and register reads\n");
    for (int var = 0; var < 3; var++) {
        char l[160];
        setup_world(var, "1", NULL); setenv("PQ_KECCAK_MEMPOLL_AUDIT", "0", 1);
        CHECK("HAL up", hal_up());
        keccak_hw_counts_reset();
        int bad = sweep(VN[var]);
        keccak_hw_counts_get(&c);
        snprintf(l, sizeof l, "%s: 6 x 5001 results identical to OpenSSL with the memory poll on", VN[var]); CHECK(l, bad == 0);
        snprintf(l, sizeof l, "  every FPGA job was memory-polled (mem_rd %lu >= 30000), no fallback to the register path, no DMA error", c.mem_rd); CHECK(l, c.mem_rd >= 30000 && c.mp_fallbacks == 0 && n_dma_err == 0);
        hal_keccak_shutdown();
    }
    {   /* reads per call */
        keccak_counts_t on, off;
        for (int m = 0; m < 2; m++) {
            setup_world(0, m ? "1" : NULL, NULL); setenv("PQ_KECCAK_MEMPOLL_AUDIT", "0", 1); pq_percall_reset_for_test();
            keccak_hw_open(); keccak_hw_run(KECCAK_MODE_SHA3_256, base, 200, out, 4);
            keccak_hw_counts_reset(); fake_cleans = fake_flushes = 0; keccak_hw_run(KECCAK_MODE_SHA3_256, base, 200, out, 4); keccak_hw_counts_get(m ? &on : &off);
            keccak_hw_close();
        }
        printf("        per call, 200 B cached:  poll off: reads %lu writes %lu | poll on: reads %lu writes %lu marker loads %lu\n", off.reg_rd, off.reg_wr, on.reg_rd, on.reg_wr, on.mem_rd);
        CHECK("register reads per call: 3 -> 1 (only STATUS is still read: overflow / FIFO state)", off.reg_rd == 3 && on.reg_rd == 1);
        CHECK("  writes unchanged (IOC clear + the two LENGTH registers)", off.reg_wr == 3 && on.reg_wr == 3 && on.mem_rd >= 1);
        /* the marker is cleaned out to DRAM before the job and the line dropped before every look */
        CHECK("  cached mode: marker clean + input clean before the job, line invalidate per look + result invalidate after", fake_cleans == 2 && fake_flushes >= 2);
    }
    setup_world(3, "1", NULL); keccak_hw_open(); keccak_hw_run(KECCAK_MODE_SHA3_256, base, 200, out, 4); keccak_hw_counts_reset(); keccak_hw_run(KECCAK_MODE_SHA3_256, base, 200, out, 4); keccak_hw_counts_get(&c);
    CHECK("cached with sysfs maintenance: the memory poll stays off (a system call per look would cost more than a register read)", c.mem_rd == 0 && c.reg_rd == 3);
    keccak_hw_close();

    printf("\n[b] safety nets\n");
    {
        uint8_t m[100]; memcpy(m, base, sizeof m); uint8_t want[32]; ref_hash(KECCAK_MODE_SHA3_256, m, sizeof m, want, 32);
        uint64_t last; memcpy(&last, want + 24, 8);
        for (int var = 0; var < 3; var++) {
            char l[160];
            setup_world(var, "1", NULL); setenv("KECCAK_TIMEOUT_MS", "20", 1); hal_up(); hal_keccak_reset_stats(); keccak_hw_counts_reset();
            g_mp_sentinel = last;                                              /* the result's last word EQUALS the marker */
            uint8_t got[32]; int r = hal_keccak_hash(KECCAK_MODE_SHA3_256, m, sizeof m, got, 32);
            keccak_hw_counts_get(&c); hal_keccak_stats hs; hal_keccak_get_stats(&hs);
            if (getenv("FP_DEBUG")) printf("   dbg collision r=%d eq=%d mpfb=%lu hwfail=%lu hwcalls=%lu sw=%lu mem_rd=%lu\n", r, !memcmp(got, want, 32), c.mp_fallbacks, hs.hw_fail, hs.hw_calls, hs.sw_calls, c.mem_rd);
            snprintf(l, sizeof l, "%s: marker collision: digest still right (served in software after the register path), fallback counted", VN[var]);
            CHECK(l, r == 0 && !memcmp(got, want, 32) && c.mp_fallbacks == 1 && hs.hw_fail == 1);
            hal_keccak_shutdown();
            setup_world(var, "1", NULL); hal_up(); hal_keccak_reset_stats(); keccak_hw_counts_reset(); eng_short = 1;
            r = hal_keccak_hash(KECCAK_MODE_SHA3_256, m, sizeof m, got, 32); keccak_hw_counts_get(&c); hal_keccak_get_stats(&hs);
            snprintf(l, sizeof l, "%s: short transfer (last word never arrives): detected, digest right from software, FPGA failure counted", VN[var]);
            CHECK(l, r == 0 && !memcmp(got, want, 32) && c.mp_fallbacks == 1 && hs.hw_fail == 1);
            hal_keccak_shutdown();
            setup_world(var, "1", NULL); hal_up(); hal_keccak_reset_stats(); keccak_hw_counts_reset(); eng_stuck = 1;
            r = hal_keccak_hash(KECCAK_MODE_SHA3_256, m, sizeof m, got, 32); hal_keccak_get_stats(&hs);
            if (getenv("FP_DEBUG")) printf("   dbg stuck r=%d eq=%d hwfail=%lu hwcalls=%lu sw=%lu\n", r, !memcmp(got, want, 32), hs.hw_fail, hs.hw_calls, hs.sw_calls);
            snprintf(l, sizeof l, "%s: engine never finishes: timeout, digest right from software", VN[var]);
            CHECK(l, r == 0 && !memcmp(got, want, 32) && hs.hw_fail == 1);
            hal_keccak_shutdown();
        }
    }

    printf("\n[c] audit calls and the leftover IOC bit\n");
    {
        setup_world(0, "1", NULL); setenv("PQ_KECCAK_MEMPOLL_AUDIT", "4", 1); pq_percall_reset_for_test();
        keccak_hw_open(); keccak_hw_run(KECCAK_MODE_SHAKE128, base, 90, out, 9); keccak_hw_counts_reset();
        int ok = 1;
        for (int i = 0; i < 20; i++) {
            size_t n = 100 + (size_t)i; int r = keccak_hw_run(KECCAK_MODE_SHAKE128, base, n, out, 9); ref_hash(KECCAK_MODE_SHAKE128, base, n, ref, 72);
            if (r != KECCAK_OK || memcmp(out, ref, 72)) ok = 0;
        }
        keccak_hw_counts_get(&c);
        CHECK("PQ_KECCAK_MEMPOLL_AUDIT=4: 20 calls right, 5 of them took the full register path (mem polls 15, register reads 15*1 + 5*3)", ok && c.reg_rd == 15 * 1 + 5 * 3);
        /* a memory-polled job leaves IOC set (it never looked): the next register-path job must not take it for its own */
        setup_world(0, "1", NULL); setenv("PQ_KECCAK_MEMPOLL_AUDIT", "2", 1); keccak_hw_open();
        keccak_hw_run(KECCAK_MODE_SHA3_256, base, 300, out, 4);                    /* memory-polled, IOC stays set in the fake */
        W_DMA[DMA_S2MM_DMASR >> 2] = DMASR_IOC_IRQ | DMASR_IDLE;                    /* make it certain: stale IOC present */
        eng_stuck = 1;
        int r = keccak_hw_run(KECCAK_MODE_SHA3_256, base, 300, out, 4);             /* the audit call: register path, engine stuck */
        CHECK("  an audit call after it, with the engine stuck, times out (it cleared the old IOC) instead of returning a stale result", r == KECCAK_E_TIMEOUT);
        keccak_hw_close(); eng_stuck = 0;
    }

    printf("\n[d] arm ahead\n");
    {
        for (int var = 0; var < 3; var++) {
            char l[160]; keccak_counts_t a, b;
            setup_world(var, NULL, "1"); keccak_hw_open(); keccak_hw_run(KECCAK_MODE_SHA3_256, base, 200, out, 4);
            keccak_hw_counts_reset(); int ok = 1;
            for (int i = 0; i < 10; i++) { size_t n = 50 + (size_t)i * 40; int r = keccak_hw_run(KECCAK_MODE_SHA3_256, base, n, out, 4); ref_hash(KECCAK_MODE_SHA3_256, base, n, ref, 32); if (r != KECCAK_OK || memcmp(out, ref, 32)) ok = 0; }
            keccak_hw_counts_get(&a);
            snprintf(l, sizeof l, "%s: 10 calls with the same lane count: right, every call used the armed transfer (%lu hits), no reset, no DMA error", VN[var], a.arm_hits);
            CHECK(l, ok && a.arm_hits == 10 && a.arm_resets == 0 && n_dma_err == 0);
            CHECK("  writes per call stay 3 (the S2MM LENGTH write moved to the end of the previous call)", a.reg_wr == 30);
            keccak_hw_close();
            setup_world(var, NULL, "1"); keccak_hw_open(); keccak_hw_counts_reset(); ok = 1;
            for (int i = 0; i < 12; i++) {                                           /* lane count alternates 4, 9, 4, 17, ... */
                unsigned lanes = i % 3 == 0 ? 4 : i % 3 == 1 ? 9 : 17; size_t n = 80 + (size_t)i * 13;
                int r = keccak_hw_run(KECCAK_MODE_SHAKE256, base, n, out, lanes); ref_hash(KECCAK_MODE_SHAKE256, base, n, ref, lanes * 8);
                if (r != KECCAK_OK || memcmp(out, ref, lanes * 8)) ok = 0;
            }
            keccak_hw_counts_get(&b);
            snprintf(l, sizeof l, "%s: alternating lane counts: all 12 right, %lu armed transfers cancelled, no hit, no DMA error", VN[var], b.arm_resets);
            CHECK(l, ok && b.arm_hits == 0 && b.arm_resets == 11 && n_dma_err == 0);
            keccak_hw_close();
        }
        setup_world(0, NULL, NULL); setenv("PQ_KECCAK_ARM_AHEAD", "1", 1); setenv("PQ_SINGLE_OWNER", "0", 1); pq_percall_reset_for_test();
        keccak_hw_open(); keccak_hw_run(KECCAK_MODE_SHA3_256, base, 100, out, 4); keccak_hw_counts_reset(); keccak_hw_run(KECCAK_MODE_SHA3_256, base, 100, out, 4); keccak_hw_counts_get(&c);
        CHECK("without PQ_SINGLE_OWNER arm ahead does nothing (another process could use the engine between two calls)", c.arm_hits == 0 && c.reg_wr == 3);
        keccak_hw_close();
        /* memory poll + arm ahead together, a failure in the middle */
        setup_world(0, "1", "1"); setenv("KECCAK_TIMEOUT_MS", "20", 1); hal_up(); int bad = 0;
        for (int i = 0; i < 30; i++) { if (i == 10) eng_stuck = 1; if (i == 12) eng_stuck = 0; size_t n = 100 + (size_t)i * 7; if (!hal_matches(KECCAK_MODE_SHA3_256, n)) bad++; }
        CHECK("memory poll + arm ahead + an engine that hangs for two calls: every digest right (software for the failed ones), then the FPGA again", bad == 0 && n_dma_err == 0);
        hal_keccak_shutdown();
    }

    printf("\n[e] wait default\n");
    {
        setup_world(0, NULL, NULL); keccak_hw_open(); keccak_hw_run(KECCAK_MODE_SHA3_256, base, 16, out, 4);
        CHECK("no PQ_WAIT_US: no first-look delay (g_job_wait_us 0)", g_job_wait_us == 0);
        keccak_hw_close();
        setup_world(0, NULL, NULL); setenv("PQ_WAIT_US", "5", 1); pq_wait_reset_for_test(); pq_percall_reset_for_test(); keccak_hw_open();
        keccak_hw_run(KECCAK_MODE_SHA3_256, base, 16, out, 4);
        CHECK("PQ_WAIT_US=5: the delay is used", g_job_wait_us == 5);
        keccak_hw_close(); setenv("PQ_WAIT_US", "0", 1); pq_wait_reset_for_test();
    }

    printf("\n[f] CPU cost per call on this machine (the fake engine answers at once, so this is software overhead only; x86, not the A53)\n");
    {
        static const size_t sz[] = { 16, 64, 256, 1024 };
        printf("        bytes |  sw hash ns | hal+FPGA old  | hal+FPGA new (poll) | + arm ahead | + single owner (poll, no flock)\n");
        for (unsigned i = 0; i < sizeof sz / sizeof *sz; i++) {
            double t[5]; size_t n = sz[i];
            for (int v = 0; v < 5; v++) {
                if (v == 0) { setup_world(0, NULL, NULL); hal_keccak_init(KECCAK_BACKEND_SW); }
                else { setup_world(0, v >= 2 ? "1" : NULL, v == 3 ? "1" : NULL); if (v == 4) setenv("PQ_SINGLE_OWNER", "1", 1); if (v == 1) setenv("PQ_PERCALL", "old", 1); pq_percall_reset_for_test(); setenv("PQ_KECCAK_MEMPOLL_AUDIT", "0", 1); hal_up(); }
                if (v == 0) hal_keccak_hwq_set_cfg_for_test(NULL);
                for (int w = 0; w < 2000; w++) hal_keccak_hash(KECCAK_MODE_SHA3_256, base, n, out, 32);
                struct timespec s, e; clock_gettime(CLOCK_MONOTONIC, &s);
                for (int w = 0; w < 100000; w++) hal_keccak_hash(KECCAK_MODE_SHA3_256, base, n, out, 32);
                clock_gettime(CLOCK_MONOTONIC, &e);
                t[v] = ((e.tv_sec - s.tv_sec) * 1e9 + (e.tv_nsec - s.tv_nsec)) / 100000.0;
                hal_keccak_shutdown();
            }
            double drv; {                                                           /* the driver alone (keccak_hw_run), no HAL layer, new path */
                setup_world(0, NULL, NULL); keccak_hw_open();
                for (int w = 0; w < 2000; w++) keccak_hw_run(KECCAK_MODE_SHA3_256, base, n, out, 4);
                struct timespec s, e; clock_gettime(CLOCK_MONOTONIC, &s);
                for (int w = 0; w < 100000; w++) keccak_hw_run(KECCAK_MODE_SHA3_256, base, n, out, 4);
                clock_gettime(CLOCK_MONOTONIC, &e); drv = ((e.tv_sec - s.tv_sec) * 1e9 + (e.tv_nsec - s.tv_nsec)) / 100000.0; keccak_hw_close();
            }
            printf("        %5zu | %11.0f | %13.0f | %19.0f | %11.0f | %20.0f | (driver alone, new path: %.0f; the fake engine's own hash, %.0f ns, is inside every FPGA column)\n", n, t[0], t[1], t[2], t[3], t[4], drv, t[0]);
        }
    }
    printf("\n%d / %d checks passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}

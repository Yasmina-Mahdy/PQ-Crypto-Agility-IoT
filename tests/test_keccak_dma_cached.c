/**
 * test_keccak_dma_cached.c - the Keccak driver's cached DMA buffer mode (hal/keccak/keccak_hw.c, the REAL driver, no
 * -DKECCAK_SIM, #included so its statics are visible) and the board-config size threshold (hal/keccak/hal_keccak.c).
 *
 * The hardware is modelled, not stubbed out:
 *   - registers: plain memory (open("/dev/mem") / mmap replaced). The "engine" is a function that runs inside the driver's
 *     memory barrier (__sync_synchronize is redefined below), i.e. right after the driver wrote the DMA LENGTH registers, so
 *     there is no thread and no timing: it reads MODE / OUT_LANES / SA / DA / MM2S_LENGTH, hashes what is in DRAM at SA with
 *     the software sponge, writes the result to DRAM at DA and raises IOC. It also models the DMA reset bit and write-1-to-clear.
 *   - memory: TWO arrays, "DRAM" (what the engine sees) and the "CPU view" (what a cacheable mapping shows the CPU). An uncached
 *     mapping (O_SYNC) maps DRAM itself. A cacheable one maps the CPU view, which only gets the data of DRAM through the
 *     u-dma-buf sync_for_cpu write (invalidate) and only gives its data to DRAM through sync_for_device (clean): the fake pwrite()
 *     on the two sync attribute files does exactly that copy for the range written. A driver that forgets a clean or an
 *     invalidate hashes garbage or returns a stale result, which section [h] proves for this model.
 *   - /sys/class/u-dma-buf: a real directory tree in /tmp (KECCAK_UDMABUF_SYSFS), so phys_addr / size / sync_mode are read
 *     by the driver's normal code.
 *
 *   [a] mode decision per board and KECCAK_DMA_CACHED value, fallbacks (sync_mode 3, no sync files, /dev/mem region), SAFE
 *   [b] the cache-maintenance protocol of one job: exactly one clean over the message, one invalidate over the result
 *   [c] hashes for every size 0..5000 and all six modes, cached and uncached, against OpenSSL; async path
 *   [d] largest accepted message; sync failures are reported and recover
 *   [e] board-config threshold (kr260_combined placeholder, 0 elsewhere), KECCAK_MIN_HW_BYTES override
 *   [h] the model is not vacuous: with the syncs ignored the cached result is wrong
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
#include "../hal/keccak/keccak_hw.c"
#include "../hal/keccak/hal_keccak.c"                     /* static state visible; keccak_sw.c is linked */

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
static void bus_tick(void) {
    volatile uint32_t *dm = W_DMA, *ip = W_IP;
    if (!dm || !ip) return;
    if (dm[DMA_MM2S_DMACR >> 2] == DMACR_RESET) dm[DMA_MM2S_DMACR >> 2] = 0;        /* self-clearing reset bits */
    if (dm[DMA_S2MM_DMACR >> 2] == DMACR_RESET) dm[DMA_S2MM_DMACR >> 2] = 0;
    if (dm[DMA_MM2S_DMASR >> 2] == DMASR_IRQ_CLEAR) dm[DMA_MM2S_DMASR >> 2] = 0;    /* write-1-to-clear */
    if (dm[DMA_S2MM_DMASR >> 2] == DMASR_IRQ_CLEAR) dm[DMA_S2MM_DMASR >> 2] = 0;
    uint32_t inlen = dm[DMA_MM2S_LENGTH >> 2];
    if (!inlen || !dm[DMA_S2MM_LENGTH >> 2]) return;                                 /* the doorbell: both LENGTH registers written */
    unsigned mode = ip[KECCAK_REG_MODE >> 2], outb = ip[KECCAK_REG_OUT_LANES >> 2] * 8u;
    unsigned long sa = dm[DMA_MM2S_SA >> 2], da = dm[DMA_S2MM_DA >> 2];
    dm[DMA_MM2S_LENGTH >> 2] = 0;                                                     /* consumed */
    if (sa < BUF_PHYS || sa + inlen > BUF_PHYS + BUF_SIZE || da < BUF_PHYS || da + outb > BUF_PHYS + BUF_SIZE || mode >= KECCAK_NUM_MODES ||
        outb == 0 || outb > KECCAK_MAX_OUT_BYTES) {
        n_bad_jobs++; dm[DMA_S2MM_DMASR >> 2] = DMASR_DMADECERR; return;
    }
    uint8_t res[KECCAK_MAX_OUT_BYTES];
    keccak_sw_hash((int)mode, dram + (sa - BUF_PHYS), inlen, res, outb);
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
    drop_syncs = fail_sync = 0; g_cmode_said[0] = 0;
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

int main(void) {
    printf("=== test_keccak_dma_cached ===\n"); setenv("PQ_HW_QUEUE", "0", 1);   /* legacy path under test; the queue has its own tests */
    { uint64_t x = 0x9E3779B97F4A7C15ull; for (size_t i = 0; i < sizeof base; i++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; base[i] = (uint8_t)x; } }
    uint8_t out[KECCAK_MAX_OUT_BYTES], ref[KECCAK_MAX_OUT_BYTES];

    printf("\n[a] buffer mode: board default, KECCAK_DMA_CACHED, fallbacks\n");
    const struct { const char *board, *env; int cached; } tab[] = {
        { "kr260_combined", NULL, 1 }, { "kr260_combined", "", 1 }, { "kr260_combined", "0", 0 }, { "kr260_combined", "1", 1 },
        { "pynqz2", NULL, 0 }, { "pynqz2", "", 0 }, { "pynqz2", "1", 1 }, { "pynqz2", "0", 0 },
        { "kr260", NULL, 0 }, { "kr260", "1", 1 }, { "kr260_combined", "2", 1 }, { "pynqz2", "yes", 0 } };
    for (unsigned i = 0; i < sizeof tab / sizeof *tab; i++) {
        char l[160];
        world(tab[i].board, tab[i].env, 1, 1);
        cap_start(); int rc = keccak_hw_open(); const char *err = cap_stop();
        snprintf(l, sizeof l, "%s, KECCAK_DMA_CACHED=%s -> %s, opens", tab[i].board, tab[i].env ? (*tab[i].env ? tab[i].env : "\"\"") : "unset", tab[i].cached ? "cached" : "uncached");
        CHECK(l, rc == KECCAK_OK && n_buf_open >= 1 && buf_open_sync == !tab[i].cached);
        if (tab[i].cached) CHECK("  ...and says so on stderr", strstr(err, "DMA buffer mode cached") != NULL);
        else if (!tab[i].env || !*tab[i].env) CHECK("  ...default uncached stays silent", strstr(err, "DMA buffer mode") == NULL);
        if (tab[i].env && strlen(tab[i].env) > 0 && strcmp(tab[i].env, "0") && strcmp(tab[i].env, "1")) {
            static int noted_once;                                  /* the note is printed once per process */
            if (!noted_once++) CHECK("  ...invalid value ignored with a note", strstr(err, "ignoring KECCAK_DMA_CACHED") != NULL);
        }
        keccak_hw_close();
    }
    world("kr260_combined", NULL, 3, 1);                                    /* sync_mode 3: not usable cached */
    cap_start(); int rc = keccak_hw_open(); const char *err = cap_stop();
    CHECK("default cached but sync_mode 3 -> falls back to uncached with a note", rc == KECCAK_OK && buf_open_sync == 1 && strstr(err, "falling back to uncached") && strstr(err, "sync_mode"));
    keccak_hw_close();
    world("kr260_combined", "1", 3, 1);
    CHECK("forced =1 with sync_mode 3 -> open fails, names KECCAK_DMA_CACHED and sync_mode", keccak_hw_open() != KECCAK_OK && strstr(keccak_hw_last_error(), "KECCAK_DMA_CACHED=1") && strstr(keccak_hw_last_error(), "sync_mode") && !keccak_hw_is_open());
    world("kr260_combined", NULL, 2, 0);                                    /* sync files missing */
    cap_start(); rc = keccak_hw_open(); err = cap_stop();
    CHECK("default cached but no sync_for_* files -> uncached with a note", rc == KECCAK_OK && buf_open_sync == 1 && strstr(err, "cannot be opened"));
    keccak_hw_close();
    world("kr260_combined", "1", 2, 0);
    CHECK("forced =1 without sync_for_* files -> open fails", keccak_hw_open() != KECCAK_OK && strstr(keccak_hw_last_error(), "cannot be opened"));
    for (int smode = 0; smode <= 2; smode++) {
        char l[80]; snprintf(l, sizeof l, "cached with u-dma-buf sync_mode %d", smode);
        world("kr260_combined", NULL, smode, 1);
        CHECK(l, keccak_hw_open() == KECCAK_OK && buf_open_sync == 0);
        keccak_hw_close();
    }
    world("kr260_combined", NULL, 2, 1); setenv("KECCAK_PHYS_BASE", "0x10000000", 1); setenv("KECCAK_PHYS_SIZE", "0x20000", 1);
    cap_start(); rc = keccak_hw_open(); err = cap_stop();
    CHECK("/dev/mem region (KECCAK_PHYS_BASE): always uncached, default falls back with a note", rc == KECCAK_OK && n_buf_open == 0 && strstr(err, "/dev/mem region"));
    keccak_hw_close();
    world("kr260_combined", "1", 2, 1); setenv("KECCAK_PHYS_BASE", "0x10000000", 1); setenv("KECCAK_PHYS_SIZE", "0x20000", 1);
    CHECK("/dev/mem region with forced =1 -> open fails", keccak_hw_open() != KECCAK_OK && strstr(keccak_hw_last_error(), "KECCAK_PHYS_BASE"));
    world("kr260_combined", NULL, 2, 1); setenv("KECCAK_SAFE", "1", 1);
    CHECK("KECCAK_SAFE=1 uses the uncached buffer even on kr260_combined", keccak_hw_open() == KECCAK_OK && buf_open_sync == 1);
    {
        uint8_t m[100]; memcpy(m, base, sizeof m);
        CHECK("  ...and its byte-copy path still hashes right", keccak_hw_run(KECCAK_MODE_SHA3_256, m, sizeof m, out, 4) == KECCAK_OK && (ref_hash(KECCAK_MODE_SHA3_256, m, sizeof m, ref, 32), !memcmp(out, ref, 32)) && nev == 0);
    }
    keccak_hw_close();

    printf("\n[b] cache maintenance of one job: clean the message, invalidate the result, nothing else\n");
    {
        static const size_t sz[] = { 1, 8, 16, 17, 63, 64, 65, 127, 128, 129, 135, 136, 137, 1000, 1023, 1024, 1025, 4096, 5000 };
        int ok = 1, ok_data = 1, ok_n = 1;
        world("kr260_combined", NULL, 1, 1);
        keccak_hw_open();
        for (unsigned i = 0; i < sizeof sz / sizeof *sz; i++) {
            size_t n = sz[i]; unsigned lanes = 4 + (unsigned)(i % 5) * 7;
            const uint8_t *in = base + (i & 7);
            nev = 0;
            int r = keccak_hw_run(KECCAK_MODE_SHAKE256, in, n, out, lanes);
            ref_hash(KECCAK_MODE_SHAKE256, in, n, ref, lanes * 8);
            if (r != KECCAK_OK || memcmp(out, ref, lanes * 8)) ok_data = 0;
            if (nev != 2) { ok_n = 0; continue; }
            const sync_ev_t *d = &evs[0], *c = &evs[1];
            size_t dend = d->off + d->size, cend = c->off + c->size;
            if (!(d->dev && d->off == 0 && dend >= n && dend < n + 64 + 16 && d->dir == 0 && d->trig == 1)) ok = 0;
            if (!(!c->dev && c->off % 64 == 0 && c->off <= OUT_OFF && cend >= OUT_OFF + lanes * 8 && cend <= BUF_SIZE && c->dir == 2 && c->trig == 1)) ok = 0;
            if (d->size % 16 || c->size % 16) ok = 0;
        }
        CHECK("19 sizes, 64 B..5 KB: results equal OpenSSL (SHAKE256, varying lanes)", ok_data);
        CHECK("  exactly two sync writes per job (device first, then cpu)", ok_n);
        CHECK("  the clean starts at 0 and covers the message (<= 1 line + 16 B over), the invalidate covers the result lines, from-device", ok);
        keccak_hw_close();
        world("pynqz2", NULL, 1, 1); keccak_hw_open();
        nev = 0; int r = keccak_hw_run(KECCAK_MODE_SHA3_256, base, 300, out, 4);
        CHECK("uncached (pynqz2): no sync write at all, result right", r == KECCAK_OK && nev == 0 && (ref_hash(KECCAK_MODE_SHA3_256, base, 300, ref, 32), !memcmp(out, ref, 32)));
        keccak_hw_close();
    }
    {   /* what the CPU writes into the cacheable buffer: the message and nothing else (no padding, no zeroing of the result area) */
        world("kr260_combined", NULL, 1, 1); keccak_hw_open();
        int r = keccak_hw_run(KECCAK_MODE_SHA3_512, base, 300, out, 8);
        int tail_ok = 1, outarea_ok = 1;
        for (size_t i = 300; i < OUT_OFF; i++) if (cpu_view[i] != 0xA5) { tail_ok = 0; break; }
        CHECK("cached: DRAM holds the message at 0 after the clean", r == KECCAK_OK && !memcmp(dram, base, 300));
        CHECK("  the CPU wrote only the 300 message bytes (everything after them in the buffer is untouched, no padding)", !memcmp(cpu_view, base, 300) && tail_ok);
        memset(cpu_view + OUT_OFF, 0xA5, 1024); fail_sync = 2;                    /* invalidate fails: the CPU view of the result area stays as it was */
        keccak_hw_run(KECCAK_MODE_SHA3_512, base, 300, out, 8);
        for (size_t i = OUT_OFF; i < OUT_OFF + 64; i++) if (cpu_view[i] != 0xA5) outarea_ok = 0;
        CHECK("  the result area is not pre-zeroed by the CPU (uncached mode zeroes it, cached does not need to)", outarea_ok);
        fail_sync = 0;
        keccak_hw_close();
    }

    printf("\n[c] hashes: every size 0..5000, all six modes, against OpenSSL\n");
    world("kr260_combined", NULL, 1, 1); setenv("KECCAK_MIN_HW_BYTES", "0", 1);
    CHECK("kr260_combined: HAL up on the FPGA backend, cached", hal_up() && buf_open_sync == 0);
    hal_keccak_reset_stats(); nev = 0;
    int bad = sweep("cached");
    CHECK("cached: 6 x 5001 results identical to OpenSSL", bad == 0);
    { hal_keccak_stats st; hal_keccak_get_stats(&st);
      CHECK("  every non-empty message went to the FPGA (6 x 5000), the 6 empty ones to software", st.hw_calls == 6u * 5000 && st.sw_calls == 6 && st.hw_fail == 0 && st.hw_busy == 0);
      CHECK("  2 cache-maintenance writes per FPGA job (30000 jobs, 60000 writes)", nev == 60000 && n_bad_jobs == 0); }
    world("pynqz2", NULL, 1, 1); setenv("KECCAK_MIN_HW_BYTES", "0", 1);
    CHECK("pynqz2: HAL up, uncached by default", hal_up() && buf_open_sync == 1);
    hal_keccak_reset_stats(); nev = 0;
    bad = sweep("uncached");
    CHECK("uncached: 6 x 5001 results identical to OpenSSL", bad == 0);
    { hal_keccak_stats st; hal_keccak_get_stats(&st);
      CHECK("  same split, and no cache-maintenance write at all", st.hw_calls == 6u * 5000 && st.sw_calls == 6 && nev == 0); }
    world("pynqz2", "1", 1, 1); setenv("KECCAK_MIN_HW_BYTES", "0", 1);
    CHECK("pynqz2 with KECCAK_DMA_CACHED=1: HAL up, cached", hal_up() && buf_open_sync == 0);
    bad = 0; for (int mode = 0; mode < KECCAK_NUM_MODES; mode++) for (size_t n = 0; n <= 5000; n += 7) if (!hal_matches(mode, n)) bad++;
    CHECK("  sizes 0,7,14,... identical to OpenSSL (32-bit-DMA preset)", bad == 0);
    {   /* asynchronous submit / poll / wait */
        world("kr260_combined", NULL, 1, 1); setenv("KECCAK_MIN_HW_BYTES", "0", 1); hal_up(); nev = 0;
        int okc = 1; static const size_t sz[] = { 1, 16, 100, 1024, 3000, 5000 };
        for (unsigned i = 0; i < sizeof sz / sizeof *sz; i++) {
            hal_keccak_job j; size_t ol = 32 + i;
            if (hal_keccak_submit(&j, KECCAK_MODE_SHAKE128, base + i, sz[i], out, ol) != 0 || !j.hw) okc = 0;
            while (!hal_keccak_poll(&j)) ;
            if (hal_keccak_wait(&j) != 0) okc = 0;
            ref_hash(KECCAK_MODE_SHAKE128, base + i, sz[i], ref, ol);
            if (memcmp(out, ref, ol)) okc = 0;
        }
        CHECK("async path (submit/poll/wait), cached: 6 sizes served by the FPGA, identical to OpenSSL", okc && nev == 12);
    }

    printf("\n[d] largest message; sync failures\n");
    world("kr260_combined", NULL, 1, 1); keccak_hw_open();
    {
        size_t mx = keccak_hw_max_input();
        static uint8_t big[BUF_SIZE];
        for (size_t i = 0; i < mx + 1; i++) big[i] = (uint8_t)(i * 31 + 7);
        CHECK("max input = buffer - 1024", mx == OUT_OFF);
        int r = keccak_hw_run(KECCAK_MODE_SHA3_256, big, mx, out, 4);
        ref_hash(KECCAK_MODE_SHA3_256, big, mx, ref, 32);
        CHECK("a message of exactly the maximum size hashes right (clean range stops at the buffer)", r == KECCAK_OK && !memcmp(out, ref, 32));
        CHECK("one byte more -> KECCAK_E_TOOBIG, nothing synced", (nev = 0, keccak_hw_run(KECCAK_MODE_SHA3_256, big, mx + 1, out, 4)) == KECCAK_E_TOOBIG && nev == 0);
    }
    {
        int j0 = n_jobs;
        fail_sync = 1;
        int r = keccak_hw_run(KECCAK_MODE_SHA3_256, base, 200, out, 4);
        CHECK("clean (sync_for_device) fails -> KECCAK_E_DMA, error text says so, the job was not started", r == KECCAK_E_DMA && strstr(keccak_hw_last_error(), "sync_for_device") && n_jobs == j0 && !keccak_hw_busy());
        fail_sync = 2;
        r = keccak_hw_run(KECCAK_MODE_SHA3_256, base, 200, out, 4);
        CHECK("invalidate (sync_for_cpu) fails -> KECCAK_E_DMA, no result handed out", r == KECCAK_E_DMA && strstr(keccak_hw_last_error(), "sync_for_cpu") && !keccak_hw_busy());
        fail_sync = 0;
        r = keccak_hw_run(KECCAK_MODE_SHA3_256, base, 200, out, 4);
        ref_hash(KECCAK_MODE_SHA3_256, base, 200, ref, 32);
        CHECK("the next job works again", r == KECCAK_OK && !memcmp(out, ref, 32));
    }
    keccak_hw_close();
    world("kr260_combined", NULL, 1, 1); setenv("KECCAK_MIN_HW_BYTES", "0", 1); hal_up();
    hal_keccak_reset_stats();
    fail_sync = 2;
    CHECK("HAL: a failed invalidate is served in software with the right hash", hal_matches(KECCAK_MODE_SHA3_384, 700));
    { hal_keccak_stats st; hal_keccak_get_stats(&st); CHECK("  and counted as an FPGA failure", st.hw_fail == 1 && st.sw_calls == 1); }
    fail_sync = 0;
    CHECK("  next call back on the FPGA", hal_matches(KECCAK_MODE_SHA3_384, 700));

    printf("\n[e] size threshold: board config, KECCAK_MIN_HW_BYTES\n");
    {
        const struct { const char *board, *env; size_t want; } th[] = {
            { "kr260_combined", NULL, 288 }, { "kr260_combined", "", 288 }, { "kr260_combined", "0", 0 }, { "kr260_combined", "300", 300 },
            { "kr260_combined", "0x800", 2048 }, { "pynqz2", NULL, 0 }, { "kr260", NULL, 0 }, { "pynqz2", "64", 64 } };
        for (unsigned i = 0; i < sizeof th / sizeof *th; i++) {
            char l[120];
            world(th[i].board, NULL, 1, 1);
            if (th[i].env) setenv("KECCAK_MIN_HW_BYTES", th[i].env, 1);
            hal_up();
            snprintf(l, sizeof l, "%s, KECCAK_MIN_HW_BYTES=%s -> threshold %zu", th[i].board, th[i].env ? (*th[i].env ? th[i].env : "\"\"") : "unset", th[i].want);
            CHECK(l, g_min_hw == th[i].want);
        }
        CHECK("the measured crossover is the one constant PQ_KECCAK_MIN_HW_BYTES_KR260_COMBINED = 288", PQ_KECCAK_MIN_HW_BYTES_KR260_COMBINED == 288UL);
        world("kr260_combined", NULL, 1, 1); hal_up();
        hal_keccak_stats a, b; hal_keccak_reset_stats();
        CHECK("287 B hashes right", hal_matches(KECCAK_MODE_SHA3_256, 287));
        hal_keccak_get_stats(&a);
        CHECK("  ...and went to software (287 < 288)", a.hw_calls == 0 && a.sw_calls == 1 && n_jobs == 4 /* the 4 self-test jobs only */);
        CHECK("288 B hashes right", hal_matches(KECCAK_MODE_SHA3_256, 288));
        hal_keccak_get_stats(&b);
        CHECK("  ...and went to the FPGA (288 >= 288)", b.hw_calls == 1 && b.sw_calls == 1 && n_jobs == 5);
        CHECK("the self-test is not affected by the threshold (4 small FPGA jobs at bring-up)", hal_keccak_backend() == KECCAK_BACKEND_HW);
        world("kr260_combined", NULL, 1, 1); setenv("KECCAK_MIN_HW_BYTES", "0", 1); hal_up(); hal_keccak_reset_stats();
        CHECK("KECCAK_MIN_HW_BYTES=0: a 1-byte message goes to the FPGA", hal_matches(KECCAK_MODE_SHA3_256, 1) && (hal_keccak_get_stats(&a), a.hw_calls == 1));
        world("kr260_combined", NULL, 1, 1); hal_up();
        {   /* the incremental API goes through the same check */
            hal_keccak_ctx *c = hal_keccak_ctx_new(KECCAK_MODE_SHA3_256); uint8_t d[32], r2[32];
            hal_keccak_reset_stats(); hal_keccak_absorb(c, base, 200); hal_keccak_finalize(c); hal_keccak_squeeze(c, d, 32);
            ref_hash(KECCAK_MODE_SHA3_256, base, 200, r2, 32); hal_keccak_get_stats(&a);
            CHECK("incremental 200 B message: software below the threshold, right hash", !memcmp(d, r2, 32) && a.hw_calls == 0);
            hal_keccak_ctx_free(c);
            c = hal_keccak_ctx_new(KECCAK_MODE_SHA3_256);
            hal_keccak_absorb(c, base, 600); hal_keccak_absorb(c, base + 600, 600); hal_keccak_finalize(c); hal_keccak_squeeze(c, d, 32);
            ref_hash(KECCAK_MODE_SHA3_256, base, 1200, r2, 32); hal_keccak_get_stats(&b);
            CHECK("incremental 2 x 600 B: FPGA, right hash", !memcmp(d, r2, 32) && b.hw_calls == 1);
            hal_keccak_ctx_free(c);
        }
    }

    printf("\n[h] the model bites: syncs ignored -> wrong result\n");
    world("kr260_combined", NULL, 1, 1); keccak_hw_open();
    drop_syncs = 1;
    {
        int r = keccak_hw_run(KECCAK_MODE_SHA3_256, base, 200, out, 4);
        ref_hash(KECCAK_MODE_SHA3_256, base, 200, ref, 32);
        CHECK("cached mode with the clean/invalidate ignored does NOT produce the right hash", r == KECCAK_OK && memcmp(out, ref, 32) != 0);
    }
    drop_syncs = 0;
    keccak_hw_close();
    world("pynqz2", NULL, 1, 1); keccak_hw_open(); drop_syncs = 1;
    {
        int r = keccak_hw_run(KECCAK_MODE_SHA3_256, base, 200, out, 4);
        ref_hash(KECCAK_MODE_SHA3_256, base, 200, ref, 32);
        CHECK("uncached mode needs no syncs (same ignore, right hash)", r == KECCAK_OK && !memcmp(out, ref, 32));
    }
    keccak_hw_close();
    hal_keccak_shutdown();

    printf("\n[i] per-call cost (docs/hardware/PERCALL_OVERHEAD.md): register accesses, flock and sync system calls per call, old vs new\n");
    {
        static const size_t sz[] = { 16, 64, 256, 1024 };
        /* the limits the new path must stay under (steady state: same mode and lane count as the previous call) */
        enum { NEW_WR = 3, NEW_RD = 3, NEW_FLOCK = 0, NEW_SYS = 0, OLD_WR = 4 };
        keccak_counts_t c; int ok_old = 1, ok_new = 1, ok_ident = 1;
        static const pq_cache_ops_t ops = { fake_clean, fake_flush };
        static const char *const vname[4] = { "PQ_PERCALL=old", "new (alias < 2048 B)", "new + single owner", "new + owner, cut-off 0" };
        for (unsigned i = 0; i < sizeof sz / sizeof *sz; i++) {
            size_t n = sz[i];
            for (int variant = 0; variant < 4; variant++) {
                world("kr260_combined", NULL, 2, 1);
                setenv("PQ_CACHE_SYNC", variant ? "user" : "sysfs", 1); pq_cache_reset_for_test();
                pq_cache_ops_test = variant ? &ops : NULL;               /* x86: the fake cache stands in for DC CVAC / CIVAC */
                if (variant == 0) setenv("PQ_PERCALL", "old", 1); else unsetenv("PQ_PERCALL");
                if (variant >= 2) setenv("PQ_SINGLE_OWNER", "1", 1); else setenv("PQ_SINGLE_OWNER", "0", 1);
                if (variant == 1 || variant == 2) setenv("PQ_SMALL_UNCACHED_BYTES", "2048", 1);   /* the board default */
                pq_percall_reset_for_test();
                keccak_hw_open();
                keccak_hw_run(KECCAK_MODE_SHA3_256, base, n, out, 4);    /* warm: the first call writes the one-time registers */
                keccak_hw_counts_reset();
                int r = keccak_hw_run(KECCAK_MODE_SHA3_256, base, n, out, 4);
                keccak_hw_counts_get(&c);
                ref_hash(KECCAK_MODE_SHA3_256, base, n, ref, 32);
                if (r != KECCAK_OK || memcmp(out, ref, 32)) ok_ident = 0;
                printf("        %5zu B  %-24s writes %lu reads %lu flock %lu sync_sys %lu sync_user %lu\n", n, vname[variant],
                       c.reg_wr, c.reg_rd, c.flock, c.sync_sys, c.sync_user);
                if (variant == 0 && !(c.reg_wr == OLD_WR && c.flock == 2 && c.sync_sys == 2)) ok_old = 0;
                if (variant >= 1 && !(c.reg_wr <= NEW_WR && c.reg_rd <= NEW_RD && c.sync_sys <= NEW_SYS)) ok_new = 0;
                if (variant == 1 && c.flock != 2) ok_new = 0;
                if (variant >= 2 && c.flock > NEW_FLOCK) ok_new = 0;
                if (variant == 1 && c.sync_user != 0) ok_new = 0;                /* below the cut-off: no maintenance at all */
                if (variant == 3 && c.sync_user != 2) ok_new = 0;                /* cached: exactly one clean + one invalidate */
                keccak_hw_close();
                pq_cache_ops_test = NULL;
            }
        }
        CHECK("old path: 4 register writes, 2 flock, 2 sysfs sync calls per call at every size (baseline)", ok_old);
        CHECK("new path: <= 3 writes, <= 3 reads, 0 sysfs sync calls, 0 flock in single-owner mode, 0 maintenance below the cut-off, 2 user-space ops above it (fails if any grows back)", ok_new);
        CHECK("all three give the OpenSSL result", ok_ident);
    }
    printf("\n[j] user-space cache maintenance (fake cache ops) and the small-message uncached alias\n");
    {
        static const size_t sz[] = { 1, 16, 63, 64, 100, 1023, 1024, 2047, 2048, 2049, 4096, 5000 };
        int ok_data = 1, ok_user = 1, ok_alias = 1;
        static const pq_cache_ops_t ops = { fake_clean, fake_flush };
        for (unsigned i = 0; i < sizeof sz / sizeof *sz; i++) {
            size_t n = sz[i];
            world("kr260_combined", NULL, 2, 1);
            setenv("PQ_CACHE_SYNC", "user", 1); pq_cache_reset_for_test(); pq_percall_reset_for_test();
            setenv("PQ_SMALL_UNCACHED_BYTES", "2048", 1);
            pq_cache_ops_test = &ops;
            keccak_hw_open();
            nev = 0; keccak_counts_t c; keccak_hw_counts_reset(); fake_cleans = fake_flushes = 0;
            int r = keccak_hw_run(KECCAK_MODE_SHAKE128, base + (i & 7), n, out, 9);
            keccak_hw_counts_get(&c);
            ref_hash(KECCAK_MODE_SHAKE128, base + (i & 7), n, ref, 72);
            if (r != KECCAK_OK || memcmp(out, ref, 72)) ok_data = 0;
            if (nev != 0 || c.sync_sys != 0) ok_user = 0;                            /* never a sysfs write in user mode */
            if (n < 2048) { if (c.sync_user != 0 || fake_cleans || fake_flushes) ok_alias = 0; }   /* alias: no maintenance of any kind */
            else          { if (c.sync_user != 2 || fake_cleans != 1 || fake_flushes != 1) ok_alias = 0; }
            keccak_hw_close();
            pq_cache_ops_test = NULL;
        }
        CHECK("12 sizes 1..5000 around the 2048 cut-off: results equal OpenSSL (SHAKE128, 9 lanes)", ok_data);
        CHECK("  user mode never writes the sysfs attributes", ok_user);
        CHECK("  below 2048 B: uncached alias, no clean, no invalidate at all; from 2048 B: one clean + one invalidate", ok_alias);
        /* the fake cache has teeth: a driver that skipped the user-space clean would hash the stale DRAM */
        world("kr260_combined", NULL, 2, 1); setenv("PQ_CACHE_SYNC", "user", 1); pq_cache_reset_for_test(); pq_percall_reset_for_test();
        static const pq_cache_ops_t nop = { fake_nop, fake_nop };
        pq_cache_ops_test = &nop; keccak_hw_open();
        int r = keccak_hw_run(KECCAK_MODE_SHA3_256, base, 300, out, 4); ref_hash(KECCAK_MODE_SHA3_256, base, 300, ref, 32);
        CHECK("fake cache with clean/invalidate doing nothing: result is WRONG (the model is not vacuous)", r == KECCAK_OK && memcmp(out, ref, 32) != 0);
        keccak_hw_close(); pq_cache_ops_test = NULL;
        /* no alias mapping when the cut-off is 0 or sync_mode is 0 */
        world("kr260_combined", NULL, 0, 1); setenv("PQ_SMALL_UNCACHED_BYTES", "2048", 1); keccak_hw_open();
        CHECK("sync_mode 0: no uncached alias is mapped (g_buf_uc NULL, cut-off 0)", g_buf_uc == NULL && g_cutoff == 0);
        keccak_hw_close();
        world("kr260_combined", NULL, 2, 1); keccak_hw_open();
        CHECK("PQ_SMALL_UNCACHED_BYTES=0: no alias", g_buf_uc == NULL && g_cutoff == 0);
        keccak_hw_close();
        world("kr260_combined", NULL, 2, 1); unsetenv("PQ_SMALL_UNCACHED_BYTES"); keccak_hw_open();
        CHECK("board default cut-off is 0 (measured: cached + user maintenance beats the alias at every size): no alias", g_cutoff == 0 && PQ_SMALL_UNCACHED_BYTES_KR260_COMBINED == 0UL);
        keccak_hw_close();
        world("pynqz2", "1", 2, 1); unsetenv("PQ_SMALL_UNCACHED_BYTES"); keccak_hw_open();
        CHECK("pynqz2 (forced cached): no cut-off in its preset, no alias", g_buf_uc == NULL && g_cutoff == 0);
        keccak_hw_close();
    }

    printf("\n%d / %d checks passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}

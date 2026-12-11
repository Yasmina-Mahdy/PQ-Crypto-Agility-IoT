/**
 * test_keccak_sreset.c - Keccak core ID / VERSION classify and SOFT RESET (hal/keccak/keccak_hw.c, #included so its statics
 * are visible) against a fake register window. open("/dev/mem") and mmap are replaced by plain memory; a "bus" thread
 * models what plain memory cannot: ID and VERSION are read-only (restored after any write), CTRL bit 0 reads 1 for a while
 * after a write and then 0 (self-clearing, never stored), and the soft reset clears STATUS and the core state but keeps
 * MODE, OUT_LANES and SCRATCH. It also models the DMA reset bits (they self-clear) and write-1-to-clear of DMASR, and logs the
 * order of DMA reset ('D') and core soft reset ('S').
 *   classify cases; gating (MATCH + VERSION bit 0 only); not issued for an old bitstream / BYTESWAPPED / ABSENT / UNKNOWN /
 *   VERSION bit 0 clear; completion (CTRL polled to 0); timeout; recovery order D then S; MODE cache kept; warn-only open.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include "../hal/keccak/keccak_hw.c"
#include "../hal/keccak/hal_keccak.c"          /* static state visible; keccak_sw.c is linked */

static int tests_run, tests_passed;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

/* ---- fake /dev/mem ---- */
#define FAKE_FD 777
static unsigned long DMA_PHYS = 0x40410000UL, IP_PHYS = 0x43C10000UL;      /* the Keccak windows of the preset under test */
static const char *cur_board = "pynqz2";
static volatile uint32_t *W_DMA, *W_IP;
static uint32_t fake_id, fake_ver;
int open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) { va_list ap; va_start(ap, flags); mode = va_arg(ap, mode_t); va_end(ap); }
    if (path && strcmp(path, "/dev/mem") == 0) return FAKE_FD;
    return (int)syscall(SYS_openat, AT_FDCWD, path, flags, mode);
}
int close(int fd) { if (fd == FAKE_FD) return 0; return (int)syscall(SYS_close, fd); }
void *mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off) {
    if (fd == FAKE_FD) {
        static void *keep[8]; static int n;
        for (int i = 0; i < n; i++) if (0) (void)keep[i];
        void *p = NULL;
        if (posix_memalign(&p, 4096, len) != 0) return MAP_FAILED;
        memset(p, 0, len);
        if ((unsigned long)off == DMA_PHYS) W_DMA = p;
        if ((unsigned long)off == IP_PHYS) { W_IP = p; W_IP[KECCAK_REG_ID >> 2] = fake_id; W_IP[KECCAK_REG_VERSION >> 2] = fake_ver; }
        if (n < 8) keep[n++] = p;
        return p;
    }
    return (void *)syscall(SYS_mmap, addr, len, prot, flags, fd, off);
}
int munmap(void *addr, size_t len) { (void)addr; (void)len; return 0; }       /* fake memory stays, the bus thread may still look at it */

/* ---- the bus thread ---- */
static atomic_int bus_run, bus_up, sr_stuck;          /* sr_stuck: the soft reset never completes */
static atomic_int sr_delay_us = 600;
static char evlog[64]; static atomic_int evn;
static atomic_int core_dirty, sr_count;               /* core_dirty: stands for the core / input logic / FIFO state */
static volatile uint32_t fixed_dmasr_seen;
static void ev(char c) { int i = atomic_fetch_add(&evn, 1); if (i < 63) evlog[i] = c; }
static void *bus(void *a) {
    (void)a; atomic_store(&bus_up, 1);
    while (atomic_load(&bus_run)) {
        volatile uint32_t *ip = W_IP, *dm = W_DMA;
        if (!ip || !dm) continue;
        ip[KECCAK_REG_ID >> 2] = fake_id; ip[KECCAK_REG_VERSION >> 2] = fake_ver;                  /* read-only */
        if (dm[DMA_MM2S_DMACR >> 2] == DMACR_RESET || dm[DMA_S2MM_DMACR >> 2] == DMACR_RESET) {     /* DMA soft reset, self-clearing */
            { int n = atomic_load(&evn); if (n == 0 || evlog[n - 1] != 'D') ev('D'); }       /* both channels = one 'D' */
            if (dm[DMA_MM2S_DMACR >> 2] == DMACR_RESET) dm[DMA_MM2S_DMACR >> 2] = 0;
            if (dm[DMA_S2MM_DMACR >> 2] == DMACR_RESET) dm[DMA_S2MM_DMACR >> 2] = 0;
        }
        if (dm[DMA_MM2S_DMASR >> 2] == DMASR_IRQ_CLEAR) dm[DMA_MM2S_DMASR >> 2] = 0;                 /* write-1-to-clear */
        if (dm[DMA_S2MM_DMASR >> 2] == DMASR_IRQ_CLEAR) dm[DMA_S2MM_DMASR >> 2] = 0;
        if (ip[KECCAK_REG_CTRL >> 2] & KECCAK_CTRL_SOFT_RESET) {                                    /* soft reset written */
            ev('S'); atomic_fetch_add(&sr_count, 1);
            if (atomic_load(&sr_stuck)) { while (atomic_load(&bus_run) && atomic_load(&sr_stuck)) usleep(100); ip[KECCAK_REG_CTRL >> 2] = 0; continue; }
            usleep((useconds_t)atomic_load(&sr_delay_us));                                          /* reads 1 for a while ... */
            ip[KECCAK_REG_STATUS >> 2] = 0; atomic_store(&core_dirty, 0);                           /* clears core, FIFO, STATUS */
            ip[KECCAK_REG_CTRL >> 2] = 0;                                                           /* ... then 0; MODE/OUT_LANES/SCRATCH untouched */
        }
    }
    return NULL;
}
static pthread_t bus_th;
static void bus_start(void) { atomic_store(&bus_run, 1); atomic_store(&bus_up, 0); pthread_create(&bus_th, NULL, bus, NULL); while (!atomic_load(&bus_up)) usleep(100); }
static void bus_stop(void) { atomic_store(&bus_run, 0); pthread_join(bus_th, NULL); }

static FILE *cap_f; static int cap_saved = -1; static char cap_txt[4096];
static void cap_start(void) { fflush(stderr); cap_saved = dup(2); cap_f = tmpfile(); dup2(fileno(cap_f), 2); }
static const char *cap_stop(void) { fflush(stderr); dup2(cap_saved, 2); close(cap_saved); rewind(cap_f); size_t n = fread(cap_txt, 1, sizeof cap_txt - 1, cap_f); cap_txt[n] = 0; fclose(cap_f); return cap_txt; }
static void world(uint32_t id, uint32_t ver, const char *check) {
    keccak_hw_close();
    W_DMA = W_IP = NULL; fake_id = id; fake_ver = ver;
    atomic_store(&sr_stuck, 0); atomic_store(&sr_delay_us, 600); atomic_store(&evn, 0); atomic_store(&sr_count, 0); memset(evlog, 0, sizeof evlog);
    unsetenv("KECCAK_DMA_BASE"); unsetenv("KECCAK_IP_BASE"); unsetenv("KECCAK_UDMABUF"); unsetenv("KECCAK_SAFE"); unsetenv("KECCAK_IRQ");
    setenv("PQ_BOARD", cur_board, 1); pq_board_reset();
    { const pq_board_t *b = pq_board_find(cur_board); DMA_PHYS = b->keccak_dma_base; IP_PHYS = b->keccak_ip_base; }
    atomic_store(&pq_kid_warned, 0);
    if (check) setenv("PQ_ID_CHECK", check, 1); else unsetenv("PQ_ID_CHECK");
    setenv("KECCAK_TIMEOUT_MS", "20", 1);
    setenv("KECCAK_LOCKFILE", "/tmp/test_keccak_sreset.lock", 1);
    setenv("KECCAK_PHYS_BASE", "0x10000000", 1); setenv("KECCAK_PHYS_SIZE", "0x10000", 1);
}
#define ID_OK  0x4B454343u
#define VER_OK 0x00010001u

int main(void) {
    printf("=== test_keccak_sreset ===\n");

    printf("\n[a] classify\n");
    CHECK("\"KECC\" 0x4B454343 -> MATCH", pq_keccak_id_classify(0x4B454343u) == PQ_ID_MATCH && KECCAK_ID_VALUE == 0x4B454343u);
    CHECK("byte-swapped 0x4343454B -> BYTESWAPPED", pq_keccak_id_classify(0x4343454Bu) == PQ_ID_BYTESWAPPED);
    CHECK("0 and 0xFFFFFFFF -> ABSENT", pq_keccak_id_classify(0) == PQ_ID_ABSENT && pq_keccak_id_classify(0xFFFFFFFFu) == PQ_ID_ABSENT);
    CHECK("anything else (also the AES \"AGCM\") -> UNKNOWN", pq_keccak_id_classify(0xDEADBEEFu) == PQ_ID_UNKNOWN && pq_keccak_id_classify(0x4147434Du) == PQ_ID_UNKNOWN);
    CHECK("offsets/bits exactly as B's RTL: CTRL 0x10, ID 0x18, VERSION 0x1C, bit 0 each", KECCAK_REG_CTRL == 0x10 && KECCAK_REG_ID == 0x18 && KECCAK_REG_VERSION == 0x1C &&
          KECCAK_CTRL_SOFT_RESET == 1u && KECCAK_VERSION_SOFT_RESET == 1u && KECCAK_VERSION_NUMBER(VER_OK) == 1);

    printf("\n[b] open reads ID / VERSION once, never refuses, warns only with PQ_ID_CHECK=warn\n");
    world(ID_OK, VER_OK, NULL); bus_start();
    CHECK("open OK on a matching core", keccak_hw_open() == KECCAK_OK);
    CHECK("  class MATCH, VERSION stored (0x00010001), soft reset supported", keccak_hw_id_class() == PQ_ID_MATCH && keccak_hw_version() == VER_OK && keccak_hw_soft_reset_supported());
    keccak_hw_close();
    CHECK("  after close the class is forgotten (no soft reset without an open)", keccak_hw_core_reset() == KECCAK_E_NODEV && !keccak_hw_soft_reset_supported());
    bus_stop();
    uint32_t bad_ids[] = { 0, 0xFFFFFFFFu, 0x4343454Bu, 0xDEADBEEFu }; int want[] = { PQ_ID_ABSENT, PQ_ID_ABSENT, PQ_ID_BYTESWAPPED, PQ_ID_UNKNOWN };
    for (int i = 0; i < 4; i++) {
        char lab[120];
        world(bad_ids[i], VER_OK, "warn"); bus_start();
        snprintf(lab, sizeof lab, "ID 0x%08x with PQ_ID_CHECK=warn: still opens (warn-only), class %d", bad_ids[i], want[i]);
        CHECK(lab, keccak_hw_open() == KECCAK_OK && keccak_hw_id_class() == want[i]);
        bus_stop();
    }

    printf("\n[c] gating: the soft reset is issued only for MATCH + VERSION bit 0\n");
    world(ID_OK, VER_OK, NULL); bus_start(); keccak_hw_open();
    W_IP[KECCAK_REG_STATUS >> 2] = 0x00050003u; atomic_store(&core_dirty, 1);                  /* dirty core: level 5, not empty, overflow */
    W_IP[KECCAK_REG_MODE >> 2] = 4; W_IP[KECCAK_REG_OUT_LANES >> 2] = 21; W_IP[KECCAK_REG_SCRATCH >> 2] = 0xA5A5A5A5u;
    int t0 = (int)(dma_irq_now_us() / 1000);
    CHECK("MATCH + VERSION bit 0: keccak_hw_core_reset() == 0", keccak_hw_core_reset() == 0);
    int took = (int)(dma_irq_now_us() / 1000) - t0;
    CHECK("  the register was written once and polled until it read 0 (CTRL reads 0, it took the model's ~0.6 ms, not the timeout)", atomic_load(&sr_count) == 1 && !(W_IP[KECCAK_REG_CTRL >> 2] & 1) && took < KECCAK_SRESET_TIMEOUT_MS);
    CHECK("  STATUS and the core were cleared by it", W_IP[KECCAK_REG_STATUS >> 2] == 0 && atomic_load(&core_dirty) == 0);
    CHECK("  MODE, OUT_LANES and SCRATCH were kept", W_IP[KECCAK_REG_MODE >> 2] == 4 && W_IP[KECCAK_REG_OUT_LANES >> 2] == 21 && W_IP[KECCAK_REG_SCRATCH >> 2] == 0xA5A5A5A5u);
    keccak_hw_reg_write(1, KECCAK_REG_ID, 0x12345678u); keccak_hw_reg_write(1, KECCAK_REG_VERSION, 0x12345678u); usleep(2000);
    CHECK("  ID and VERSION are read-only in the model: writes to 0x18 / 0x1C change nothing", keccak_hw_reg_read(1, KECCAK_REG_ID) == ID_OK && keccak_hw_reg_read(1, KECCAK_REG_VERSION) == VER_OK);
    bus_stop();

    struct { uint32_t id, ver; const char *why; } skip[] = {
        { 0,            VER_OK,     "old bitstream: ID reads 0 (ABSENT)" },
        { 0xFFFFFFFFu,  VER_OK,     "no design behind the address: ID 0xFFFFFFFF (ABSENT)" },
        { 0x4343454Bu,  VER_OK,     "BYTESWAPPED ID" },
        { 0xDEADBEEFu,  VER_OK,     "UNKNOWN ID" },
        { 0x00000008u,  0x00000001u,"old bitstream where 0x18/0x1C alias a register: ID garbage, bit 0 happens to be set" },
        { ID_OK,        0x00010000u,"MATCH but VERSION bit 0 clear (no soft reset in this core)" },
        { ID_OK,        0x00000000u,"MATCH but VERSION 0" },
    };
    for (unsigned i = 0; i < sizeof skip / sizeof *skip; i++) {
        char lab[200];
        world(skip[i].id, skip[i].ver, NULL); bus_start(); keccak_hw_open();
        int r = keccak_hw_core_reset();
        usleep(3000);
        snprintf(lab, sizeof lab, "%s: skipped (returns 1), nothing written to CTRL", skip[i].why);
        CHECK(lab, r == 1 && atomic_load(&sr_count) == 0 && W_IP[KECCAK_REG_CTRL >> 2] == 0 && !keccak_hw_soft_reset_supported());
        bus_stop();
    }

    printf("\n[d] timeout: CTRL bit 0 never clears\n");
    world(ID_OK, VER_OK, NULL); bus_start(); keccak_hw_open(); atomic_store(&sr_stuck, 1);
    int64_t s0 = dma_irq_now_us();
    int r = keccak_hw_core_reset();
    int64_t waited = dma_irq_now_us() - s0;
    CHECK("returns KECCAK_E_SRESET after the timeout", r == KECCAK_E_SRESET);
    CHECK("  not before 10 ms and not forever", waited >= (int64_t)KECCAK_SRESET_TIMEOUT_MS * 1000 && waited < 200000);
    CHECK("  one-line reason in last_error", strstr(keccak_hw_last_error(), "soft reset") && strstr(keccak_hw_last_error(), "CTRL bit 0") && !strchr(keccak_hw_last_error(), '\n'));
    atomic_store(&sr_stuck, 0);
    bus_stop();

    printf("\n[e] MODE cache stays valid after a soft reset (the DMA reset still invalidates its own state)\n");
    world(ID_OK, VER_OK, NULL); bus_start(); keccak_hw_open();
    g_mode_c = 2; g_lanes_c = 5; g_rs_ready = 1; g_dmacr_irq = 1;
    CHECK("soft reset alone: gated in and done", keccak_hw_core_reset() == 0);
    CHECK("  g_mode_c, g_lanes_c untouched (MODE and OUT_LANES are kept by the hardware)", g_mode_c == 2 && g_lanes_c == 5);
    CHECK("  the DMA state (g_rs_ready, g_dmacr_irq) is not touched either: the soft reset does not touch the DMA", g_rs_ready == 1 && g_dmacr_irq == 1);
    bus_stop();

    printf("\n[f] recovery order after a failed job: DMA reset first, then the core soft reset\n");
    world(ID_OK, VER_OK, NULL); bus_start(); keccak_hw_open();
    uint8_t out[32]; const uint8_t msg[] = "abc";
    CHECK("a job that never completes fails with KECCAK_E_TIMEOUT (nothing answers)", keccak_hw_run(KECCAK_MODE_SHA3_256, msg, 3, out, 4) == KECCAK_E_TIMEOUT && g_dirty == 1);
    atomic_store(&evn, 0); memset(evlog, 0, sizeof evlog); atomic_store(&sr_count, 0);
    W_IP[KECCAK_REG_STATUS >> 2] = 0x00030003u; atomic_store(&core_dirty, 1);
    (void)keccak_hw_run(KECCAK_MODE_SHA3_256, msg, 3, out, 4);                                  /* recovery runs first, then the job times out again */
    usleep(2000);
    CHECK("recovery event order is exactly D (DMA reset, both channels) then S (core soft reset)", strncmp(evlog, "DS", 2) == 0 && atomic_load(&sr_count) == 1);
    CHECK("  the dirty core was cleaned by it", atomic_load(&core_dirty) == 0);
    bus_stop();

    printf("\n[g] recovery on a core without soft reset: no S, today's behaviour\n");
    world(0, 0, NULL); bus_start(); keccak_hw_open();
    (void)keccak_hw_run(KECCAK_MODE_SHA3_256, msg, 3, out, 4);
    atomic_store(&evn, 0); memset(evlog, 0, sizeof evlog);
    (void)keccak_hw_run(KECCAK_MODE_SHA3_256, msg, 3, out, 4);
    usleep(2000);
    CHECK("old bitstream: recovery resets the DMA (D) and never writes the soft reset", evlog[0] == 'D' && !strchr(evlog, 'S') && atomic_load(&sr_count) == 0);
    bus_stop();

    printf("\n[h] recovery when the soft reset times out: the job fails, the core stays marked dirty\n");
    world(ID_OK, VER_OK, NULL); bus_start(); keccak_hw_open();
    (void)keccak_hw_run(KECCAK_MODE_SHA3_256, msg, 3, out, 4);
    atomic_store(&sr_stuck, 1);
    CHECK("keccak_hw_run: KECCAK_E_SRESET (not a hang)", keccak_hw_run(KECCAK_MODE_SHA3_256, msg, 3, out, 4) == KECCAK_E_SRESET);
    CHECK("  still dirty, so the next call recovers again", g_dirty == 1);
    atomic_store(&sr_stuck, 0);
    bus_stop();

    printf("\n[i] ID check default per preset: Keccak warns by default on the combined presets, quiet on kr260; warn-only everywhere\n");
    {
        const char *boards[] = { "pynqz2", "kr260_combined", "kr260" }; int want[] = { 1, 1, 0 };
        uint32_t ids[] = { 0u, 0xFFFFFFFFu, 0x4343454Bu, 0xDEADBEEFu };
        for (int i = 0; i < 3; i++) {
            for (int j = 0; j < 4; j++) {
                char lab[160];
                cur_board = boards[i]; world(ids[j], VER_OK, NULL); bus_start();
                cap_start(); int rc = keccak_hw_open(); const char *t = cap_stop();
                int n = 0; for (const char *p = t; (p = strstr(p, "Keccak core ID register reads")); p += 10) n++;
                snprintf(lab, sizeof lab, "Keccak, %s, bad ID 0x%08x, default: opens (no refusal), warning %s", boards[i], ids[j], want[i] ? "printed once" : "not printed");
                CHECK(lab, rc == KECCAK_OK && n == (want[i] ? 1 : 0) && keccak_hw_id_class() == (int)pq_keccak_id_classify(ids[j]));
                bus_stop();
            }
            char lab[160];
            cur_board = boards[i]; world(ID_OK, VER_OK, NULL); bus_start();
            cap_start(); int rc = keccak_hw_open(); const char *t = cap_stop();
            snprintf(lab, sizeof lab, "Keccak, %s, ID matches: no warning, opens, soft reset supported", boards[i]);
            CHECK(lab, rc == KECCAK_OK && strstr(t, "Keccak core ID register reads") == NULL && keccak_hw_soft_reset_supported());
            bus_stop();
        }
        cur_board = "pynqz2"; world(0, VER_OK, "off"); bus_start();
        cap_start(); int rc = keccak_hw_open(); const char *t = cap_stop();
        CHECK("Keccak, pynqz2, bad ID, PQ_ID_CHECK=off: quiet, opens", rc == KECCAK_OK && strstr(t, "Keccak core ID register reads") == NULL);
        bus_stop();
        cur_board = "kr260"; world(0, VER_OK, "warn"); bus_start();
        cap_start(); rc = keccak_hw_open(); t = cap_stop();
        CHECK("Keccak, kr260, bad ID, PQ_ID_CHECK=warn: warns, opens", rc == KECCAK_OK && strstr(t, "Keccak core ID register reads") != NULL);
        bus_stop();
        cur_board = "pynqz2";
    }

    printf("\n[j] hal/keccak and KECCAK_E_SRESET (a timed-out core soft reset in recovery): software, counted like any hardware failure, backoff applies\n");
    {
        world(ID_OK, VER_OK, NULL); bus_start(); keccak_hw_open();
        g_want_hw = 1; ST(g_hw_ok, 1); ST(g_suspended, 0); ST(g_backend, KECCAK_BACKEND_HW); g_retry_s = 2; g_min_hw = 0; ST(g_fail_run, 0);
        ST(g_last_probe, 0); { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); ST(g_last_probe, ts.tv_sec); }    /* the retry timer just ran */
        hal_keccak_reset_stats();
        uint8_t h[32], ref[32]; keccak_sw_hash(KECCAK_MODE_SHA3_256, (const uint8_t *)"abc", 3, ref, 32);
        hal_keccak_stats ks;
        CHECK("job 1 (the engine never answers: KECCAK_E_TIMEOUT): software result is right, hw_fail 1, core marked dirty",
              hal_keccak_hash(KECCAK_MODE_SHA3_256, (const uint8_t *)"abc", 3, h, 32) == 0 && !memcmp(h, ref, 32) && (hal_keccak_get_stats(&ks), ks.hw_fail == 1 && ks.sw_calls == 1) && g_dirty == 1);
        atomic_store(&sr_stuck, 1); atomic_store(&sr_count, 0);
        memset(h, 0, sizeof h);
        CHECK("job 2: recovery's soft reset times out -> KECCAK_E_SRESET inside keccak_hw; hal/keccak still returns the right hash (software)",
              hal_keccak_hash(KECCAK_MODE_SHA3_256, (const uint8_t *)"abc", 3, h, 32) == 0 && !memcmp(h, ref, 32) && atomic_load(&sr_count) == 1);
        CHECK("  ...counted exactly like any hardware failure (hw_fail 2, sw_calls 2, consecutive failures 2), core still dirty", (hal_keccak_get_stats(&ks), ks.hw_fail == 2 && ks.sw_calls == 2) && LD(g_fail_run) == 2 && g_dirty == 1);
        CHECK("  ...and keccak_hw itself reports KECCAK_E_SRESET for that recovery", keccak_hw_run(KECCAK_MODE_SHA3_256, (const uint8_t *)"abc", 3, h, 4) == KECCAK_E_SRESET);
        /* that direct call was a third failure inside keccak_hw, but not through hal/keccak: counters of hal/keccak unchanged */
        CHECK("  ...(a direct keccak_hw call does not touch hal/keccak's counters)", (hal_keccak_get_stats(&ks), ks.hw_fail == 2) && LD(g_fail_run) == 2);
        CHECK("job 3: the third consecutive failure disables the hardware (same MAX_FAILS_BEFORE_DISABLE rule), software result right",
              hal_keccak_hash(KECCAK_MODE_SHA3_256, (const uint8_t *)"abc", 3, h, 32) == 0 && !memcmp(h, ref, 32) && !HW_OK() && hal_keccak_backend() == KECCAK_BACKEND_SW);
        atomic_store(&sr_count, 0);
        CHECK("backoff: while disabled and inside the retry interval, the hardware is NOT touched again (no recovery, no soft reset)",
              hal_keccak_hash(KECCAK_MODE_SHA3_256, (const uint8_t *)"abc", 3, h, 32) == 0 && !memcmp(h, ref, 32) && atomic_load(&sr_count) == 0 && !HW_OK());
        atomic_store(&sr_stuck, 0); ST(g_last_probe, 0);                                   /* the interval is over and the core answers the reset again */
        CHECK("re-probe when due: it runs (the probe time moves, open + self-test), and with no working engine behind it stays on software; result right",
              hal_keccak_hash(KECCAK_MODE_SHA3_256, (const uint8_t *)"abc", 3, h, 32) == 0 && !memcmp(h, ref, 32) && LD(g_last_probe) != 0 && !HW_OK());
        bus_stop();
        g_want_hw = 0;
    }

    printf("\n%d/%d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}

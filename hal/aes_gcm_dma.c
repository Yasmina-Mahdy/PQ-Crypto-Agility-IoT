/*
 * hal/aes_gcm_dma.c
 * DMA backend: accelerator stream mode fed by a Xilinx AXI DMA 7.1 in simple
 * mode (no scatter-gather). Control (key, IV, lengths, INIT, STREAM) goes over
 * the accelerator's AXI-Lite registers, data through one contiguous buffer:
 *
 *   in  (offset 0)       : AAD | zero pad to 16 | message | zero pad to 16
 *   out (offset out_off) : result blocks (zero padded) | 16-byte tag
 *
 * Sequence (verified against the real AXI DMA IP in tb_dma.v):
 *   1. S2MM: DMACR.RS = 1, DA = out, LENGTH = ceil16(msg) + 16  (arm)
 *   2. GCM : KEY, NONCE, AAD_LEN, MSG_LEN, CTRL = INIT[|DECRYPT], 0,
 *            wait BUSY == 0, CTRL = STREAM, 0
 *   3. MM2S: DMACR.RS = 1, SA = in, LENGTH = in length (skipped if 0)
 *   4. wait S2MM DMASR.IOC (and MM2S), check error bits, clear IOC
 *
 * Completion: polling by default. hal_aes_gcm_dma_irq_encrypt/decrypt use the same sequence but set IOC_IrqEn on the
 * S2MM channel and wait with dma_irq_wait() (short poll, then sleep on the engine's UIO device; see dma_irq.h).
 *
 * Built with -DAES_GCM_HW_SIM for co-simulation (hw/aes_gcm/cosim, tag archive/investigate-aes-gcm): register
 * accesses and the buffer are provided by the harness.
 */

#include <string.h>
#include <stdio.h>
#include <time.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <pthread.h>
#include "hal.h"
#include "aes_gcm_regs.h"
#include "aes_gcm_dma.h"
#include "board_config.h"
#include "dma_irq.h"
#include "dma_buf.h"
#include "dma_prof.h"
#include "reg_guard.h"
#include "pq_percall.h"
#include "poll_model.h"

/* accelerator registers not (yet) in aes_gcm_regs.h (CTRL_DECRYPT, CTRL_STREAM, STATUS_BUSY, the ID/VERSION/soft reset are) */
#ifndef AES_STATUS_ERR
#define AES_STATUS_ERR     (1u << 5)
#endif
#ifndef AES_REG_AAD_LEN
#define AES_REG_AAD_LEN    (0x6C)
#define AES_REG_MSG_LEN    (0x70)
#endif

/* AXI DMA 7.1 simple-mode registers (PG021) */
#define DMA_MM2S_DMACR   0x00
#define DMA_MM2S_DMASR   0x04
#define DMA_MM2S_SA      0x18
#define DMA_MM2S_SA_MSB  0x1C
#define DMA_MM2S_LENGTH  0x28
#define DMA_S2MM_DMACR   0x30
#define DMA_S2MM_DMASR   0x34
#define DMA_S2MM_DA      0x48
#define DMA_S2MM_DA_MSB  0x4C
#define DMA_S2MM_LENGTH  0x58
#define DMACR_RS         (1u << 0)
#define DMACR_RESET      (1u << 2)
#define DMASR_IDLE       (1u << 1)
#define DMASR_ERR_MASK   (7u << 4)    /* DMAIntErr, DMASlvErr, DMADecErr */
#define DMASR_IOC        (1u << 12)
#define AES_DMASR_IRQ_CLEAR  ((1u << 12) | (1u << 13) | (1u << 14))   /* IOC, delay and error interrupt status: write 1 to clear */
#define SRESET_TIMEOUT_MS 10   /* core soft reset: BUSY clears in ~17 clocks (<1 us); 10 ms is >1000x margin and far below a job timeout */
#define DMA_MAX_LENGTH   ((1u << 26) - 1)   /* c_sg_length_width = 26 */

#define POLL_TIMEOUT 10000000
#define POLL_DEADLINE_MS 2000  /* wall-clock bound on one wait, in addition to POLL_TIMEOUT reads */
#define TAG_BYTES    16
#define PAD16(n)     (((n) + 15) & ~(size_t)15)

/* ----------------------------------------------------------------
 * Buffer mode: uncached write-combine (the original mode) or cached
 * ----------------------------------------------------------------
 * Uncached (write-combine): /dev/udmabuf opened with O_SYNC; the CPU touches the buffer only through hal/dma_buf.h: one aligned
 * 32-bit access at a time (audit F2; the default on kr260, kr260_combined and unknown boards) or memcpy/memset (pynqz2 default; see
 * fast_copy_decide, AES_GCM_DMA_COPY=fast|word). No cache maintenance. Needs sync_mode 2 in both copy modes.
 * Cached: opened WITHOUT O_SYNC, so the mapping is Normal write-back cacheable (u-dma-buf with quirk-mmap on; measured on the
 * KR260 in docs/hw_runs/20261121_kr260_combined/k11). The DMA is not cache-coherent, so the HAL does the maintenance through
 * the u-dma-buf sync_for_device / sync_for_cpu attributes. On cacheable (Normal) memory memcpy/memset are safe, so the copies
 * use them; only the padding bytes of the input are zeroed (not the whole input area), and the plaintext wipe is explicit_bzero
 * followed by a clean of the wiped range, so the zeros reach memory and no plaintext is left where the device or an uncached
 * mapping would see it. Measured on the KR260 (k11): 64 KB encrypt about 2372 us uncached, about 130 us with these copies.
 *
 * Which mode (decided once per process at DMA init, in the simulation build at every open; reported once on stderr):
 *   AES_GCM_DMA_CACHED=1      cached, on any board (as before);
 *   AES_GCM_DMA_CACHED=0      uncached, on any board (the old default);
 *   unset or empty            cached on the board preset "kr260_combined" (validated there), uncached on every other preset
 *                             (pynqz2, kr260 single design) and when the board is unknown;
 *   any other value           ignored with a note, the board default applies.
 * When cached mode was chosen only by the board default and cannot be set up (sync_mode above 2, or the sync_for_* files cannot
 * be opened), the backend falls back to uncached mode (a note says so); a forced AES_GCM_DMA_CACHED=1 fails as before. */
static int cached_mode_decide(const pq_board_t *board, int *forced, char *why, size_t why_len) {
    const char *e = getenv("AES_GCM_DMA_CACHED");
    *forced = 0;
    if (e && e[0] && !e[1] && (e[0] == '0' || e[0] == '1')) {
        *forced = 1;
        snprintf(why, why_len, "forced by AES_GCM_DMA_CACHED=%c", e[0]);
        return e[0] == '1';
    }
    if (e && *e) {
        static _Atomic int noted;
        if (!atomic_exchange(&noted, 1))
            fprintf(stderr, "aes_gcm_dma: ignoring AES_GCM_DMA_CACHED=\"%s\" (0 or 1), the board default applies\n", e);
    }
    if (!board) { snprintf(why, why_len, "default: board unknown"); return 0; }
    snprintf(why, why_len, "default for board %s", board->name);
    return strcmp(board->name, "kr260_combined") == 0;
}
/* Uncached buffer copy mode (cached mode always copies with memcpy and ignores this):
 *   AES_GCM_DMA_COPY=fast   memcpy/memset on the write-combine mapping (hal/dma_buf.h pq_dmabuf_*_fast)
 *   AES_GCM_DMA_COPY=word   one aligned 32-bit access per word (audit F2)
 *   unset or empty          the board preset's dma_fast_copy_default (1 on pynqz2, 0 on every other preset and when the board is unknown)
 *   any other value         ignored with a note, the board default applies
 * Either way the uncached backend only runs in u-dma-buf sync_mode 2 (checked at init), the one mode where memcpy is safe. */
static int fast_copy_decide(const pq_board_t *board, char *why, size_t why_len) {
    const char *e = getenv("AES_GCM_DMA_COPY");
    if (e && !strcmp(e, "fast")) { snprintf(why, why_len, "forced by AES_GCM_DMA_COPY=fast"); return 1; }
    if (e && !strcmp(e, "word")) { snprintf(why, why_len, "forced by AES_GCM_DMA_COPY=word"); return 0; }
    if (e && *e) {
        static _Atomic int noted;
        if (!atomic_exchange(&noted, 1))
            fprintf(stderr, "aes_gcm_dma: ignoring AES_GCM_DMA_COPY=\"%s\" (fast or word), the board default applies\n", e);
    }
    snprintf(why, why_len, "default for board %s", board ? board->name : "unknown");
    return board ? board->dma_fast_copy_default != 0 : 0;
}
static void cached_mode_report(int cached, int fast, const char *why) {
    static _Atomic int said;
    if (!atomic_exchange(&said, 1))
        fprintf(stderr, "aes_gcm_dma: DMA buffer mode %s (%s)\n",
                cached ? "cached (memcpy copies, cache maintenance through u-dma-buf sync)"
                       : (fast ? "uncached write-combine (memcpy copies)" : "uncached write-combine (32-bit copies)"), why);
}

/* ----------------------------------------------------------------
 * Platform: registers + DMA buffer
 * ---------------------------------------------------------------- */
/* Register offset check (hal/reg_guard.h): the core's register map repeats every 0x80 bytes, the DMA block is 0x60. A bad offset never touches the hardware. */
static pq_regguard_t g_ag_core = PQ_REGGUARD_INIT("aes_gcm_dma core", AES_CORE_WINDOW);
static pq_regguard_t g_ag_dma  = PQ_REGGUARD_INIT("aes_gcm_dma dma",  PQ_AXI_DMA_WINDOW);
unsigned long hal_aes_gcm_dma_reg_bad_count(void) { return pq_regguard_count(&g_ag_core) + pq_regguard_count(&g_ag_dma); }
_Static_assert(PQ_REG_OFFSET_OK(AES_REG_AAD_LEN, AES_CORE_WINDOW) && PQ_REG_OFFSET_OK(AES_REG_MSG_LEN, AES_CORE_WINDOW), "AAD_LEN / MSG_LEN outside the AES core window");

typedef struct {
    volatile uint32_t *gcm, *dma;     /* unused in simulation */
    uint8_t  *buf;                    /* CPU view of the DMA buffer */
    uint64_t  buf_phys;               /* bus address of the DMA buffer */
    size_t    buf_size;
    int       dma_bits;               /* 32/64: at 32 the DMA has no *_MSB registers (never written) */
    int       cached;                 /* buffer mapped cacheable: explicit cache maintenance needed */
    int       fast_copy;              /* uncached mode only: copy with memcpy/memset (pq_dmabuf_*_fast) instead of 32-bit accesses */
    int       fd_sync_cpu, fd_sync_dev;   /* sysfs sync_for_cpu / sync_for_device (cached mode) */
    pq_id_class_t id_class;           /* AES ID register classified when the core was mapped (sim: at every open) */
    uint32_t  version;                /* VERSION register read then; bit 0 = soft reset present */
    uint8_t  *buf_uc;                 /* cached mode: the uncached (write-combine) alias of the same buffer for small calls, NULL = none */
    size_t    uc_below;               /* a call with AAD + message shorter than this uses buf_uc (no cache maintenance at all) */
    pq_prof_call_t *pc;               /* per-call profile (PQ_DMA_PROFILE=1), NULL = off; set by the caller on its own copy */
} dma_dev_t;

/* Always-on cost counters (docs/hardware/PERCALL_OVERHEAD.md): plain increments, the HAL hardware lock serialises the callers. */
static hal_aes_counts_t g_aes_cnt;
void hal_aes_gcm_dma_counts_get(hal_aes_counts_t *o) { *o = g_aes_cnt; }
void hal_aes_gcm_dma_counts_reset(void) { memset(&g_aes_cnt, 0, sizeof g_aes_cnt); }
/* Register shadow of the AXI DMA window (single-owner mode); the core's shadow is pq_aes_core_shadow, shared with the AXI-Lite backend. */
static pq_shadow_t g_dma_shadow;
void hal_aes_gcm_dma_shadow_invalidate(void) { pq_shadow_wipe(&g_dma_shadow); pq_aes_shadow_invalidate(); }

#define PROF_WR(d)  do { g_aes_cnt.reg_wr++; if ((d)->pc) (d)->pc->p.reg_wr++; } while (0)
#define PROF_RD(d)  do { g_aes_cnt.reg_rd++; if ((d)->pc) { if ((d)->pc->in_wait) (d)->pc->p.reg_rd_wait++; else (d)->pc->p.reg_rd++; } } while (0)
/* cache maintenance covers whole 64-byte lines: count the span dev_sync() would send (cached mode only: uncached does none) */
#define PROF_SYNC(d, off, len) do { if ((d)->pc && (d)->cached) { \
        size_t e_ = ((off) + (len) + 63) & ~(size_t)63, o_ = (off) & ~(size_t)63; \
        if (e_ > (d)->buf_size) { e_ = (d)->buf_size; } \
        (d)->pc->p.sync_calls++; (d)->pc->p.sync_bytes += e_ - o_; } } while (0)

#ifdef AES_GCM_HW_SIM
uint32_t aes_gcm_sim_read(uint32_t offset);
void     aes_gcm_sim_write(uint32_t offset, uint32_t value);
uint32_t aes_gcm_sim_dma_read(uint32_t offset);
void     aes_gcm_sim_dma_write(uint32_t offset, uint32_t value);
int      aes_gcm_sim_dma_buffer(uint8_t **virt, uint64_t *phys, size_t *size);

/* a test sets this to supply the uncached alias of its buffer; the default is none */
uint8_t *(*aes_gcm_sim_uc_alias_fn)(uint8_t *buf);

static int dev_open(dma_dev_t *d) {
    memset(d, 0, sizeof *d);
    const pq_board_t *board = pq_board_get();            /* NULL: unknown PQ_BOARD, refuse */
    if (!board) return CRYPTO_ERR_BACKEND;
    d->dma_bits = board->dma_addr_bits;
    {   /* buffer mode as on the board (the sim's buffer is plain memory, its sync calls are no-ops); decided per open here */
        int forced; char why[96], cwhy[96];
        d->cached = cached_mode_decide(board, &forced, why, sizeof why);
        d->fast_copy = !d->cached && fast_copy_decide(board, cwhy, sizeof cwhy);
        cached_mode_report(d->cached, d->fast_copy, d->cached || !(d->fast_copy || strstr(cwhy, "forced")) ? why : cwhy);
    }
    uint32_t id = aes_gcm_sim_read(AES_REG_ID);          /* read once per open in the sim (harmless) */
    d->version = aes_gcm_sim_read(AES_REG_VERSION); d->id_class = pq_aes_id_classify(id);
    if (pq_id_check_mode())                              /* warn-only; the sim checks on every open */
        pq_aes_id_report(id, d->version);
    if (aes_gcm_sim_dma_buffer(&d->buf, &d->buf_phys, &d->buf_size)) return CRYPTO_ERR_BACKEND;
    d->buf_uc = d->cached && aes_gcm_sim_uc_alias_fn ? aes_gcm_sim_uc_alias_fn(d->buf) : NULL;
    d->uc_below = d->buf_uc ? pq_small_uncached_bytes(board->small_uncached_below_bytes) : 0;
    return CRYPTO_OK;
}
static void dev_close(dma_dev_t *d) { (void)d; }
/* simulation: the sync calls do the cache model of the test when there is one (pq_cache_ops_test), else nothing */
static int dev_sync_for_device(dma_dev_t *d, size_t off, size_t len) { PROF_SYNC(d, off, len); if (d->cached) { g_aes_cnt.sync_user++; if (pq_cache_ops_test) pq_cache_ops_test->clean(d->buf + off, len); } return CRYPTO_OK; }
static int dev_sync_to_device(dma_dev_t *d, size_t off, size_t len)  { return dev_sync_for_device(d, off, len); }
static int dev_sync_for_cpu(dma_dev_t *d, size_t off, size_t len)    { PROF_SYNC(d, off, len); if (d->cached) { g_aes_cnt.sync_user++; if (pq_cache_ops_test) pq_cache_ops_test->flush(d->buf + off, len); } return CRYPTO_OK; }

static void     gcm_wr(dma_dev_t *d, unsigned long r, uint32_t v) { PROF_WR(d); if (pq_regguard_ok(&g_ag_core, r)) aes_gcm_sim_write((uint32_t)r, v); }
static uint32_t gcm_rd(dma_dev_t *d, unsigned long r) { PROF_RD(d); return pq_regguard_ok(&g_ag_core, r) ? aes_gcm_sim_read((uint32_t)r) : PQ_REG_BAD_READ; }
static void     dma_wr(dma_dev_t *d, uint32_t off, uint32_t v) { PROF_WR(d); if (pq_regguard_ok(&g_ag_dma, off)) aes_gcm_sim_dma_write(off, v); }
static uint32_t dma_rd(dma_dev_t *d, uint32_t off) { PROF_RD(d); return pq_regguard_ok(&g_ag_dma, off) ? aes_gcm_sim_dma_read(off) : PQ_REG_BAD_READ; }

void hal_aes_gcm_dma_unmap(void) { hal_aes_gcm_dma_shadow_invalidate(); }
#else
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <stdatomic.h>

static int read_sysfs_u64(const char *ub, const char *attr, uint64_t *out) {
    char path[128], txt[64];
    snprintf(path, sizeof path, "/sys/class/u-dma-buf/%s/%s", ub, attr);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    int ok = fgets(txt, sizeof txt, f) != NULL;
    fclose(f);
    if (!ok) return -1;
    *out = strtoull(txt, NULL, 0);
    return 0;
}

/* Everything is set up once, on first use, and kept for the life of the
 * process: the two register windows, the DMA buffer mapping, phys_addr/size
 * (read from sysfs once) and the /dev/<udmabuf> descriptor. Initialisation
 * is lazy and thread-safe; a failed attempt is not cached, so the next call
 * retries. If u-dma-buf is reloaded while a process runs, restart it. */
/* Buffer mode: see "Buffer mode" near the top (cached_mode_decide). Cached mode needs sync_mode 0, 1 or 2 (all map cacheable
 * without O_SYNC per the u-dma-buf v5.6.0 README) and, on arm64, quirk-mmap enabled in the module (on, the module default, on
 * the KR260: docs/hw_runs/20261121_kr260_combined/k10, k11). */

static dma_dev_t       g_dev;
static int             g_dev_ready;        /* guarded by g_dev_lock, published via g_dev_ready_a */
static _Atomic int     g_dev_ready_a;
static int             g_buf_fd = -1;
static pthread_mutex_t g_dev_lock = PTHREAD_MUTEX_INITIALIZER;

static int dev_init_locked(void) {
    memset(&g_dev, 0, sizeof g_dev);
    const pq_board_t *board = pq_board_get();   /* NULL: unknown PQ_BOARD, never guess an address */
    if (!board) return CRYPTO_ERR_BACKEND;
    const char *ub = pq_aes_udmabuf(board);
    uint64_t phys, size, smode;
    if (read_sysfs_u64(ub, "phys_addr", &phys) || read_sysfs_u64(ub, "size", &size)) return CRYPTO_ERR_BACKEND;

    /* Uncached mode: the buffer is accessed ONLY through hal/dma_buf.h: aligned 32-bit loads/stores (audit F2, so no access can
     * fault on Device memory) or, where the preset / AES_GCM_DMA_COPY=fast says so (pynqz2), memcpy/memset on the Normal
     * non-cacheable mapping. Both only work in u-dma-buf sync_mode 2 (write-combine =
     * Normal non-cacheable memory, verified on the KR260). Mode 1 maps it as Device memory, where glibc's memset (DC ZVA) and
     * unaligned memcpy fault with SIGBUS; mode 0 keeps the CPU cache on and this mode does no cache maintenance; mode 3 is
     * untested. Refuse to run in any other mode, before touching any device.
     * Cached mode: no O_SYNC, so sync_mode 0, 1 or 2 all give a cacheable mapping; the sync_for_* files must open. */
    int forced, fcpu = -1, fdev = -1;
    char why[160];
    int cached = cached_mode_decide(board, &forced, why, sizeof why);
    const int smode_ok = read_sysfs_u64(ub, "sync_mode", &smode) == 0;
    if (cached) {
        const char *nope = NULL;
        if (!smode_ok || smode > 2) nope = "sync_mode is not 0, 1 or 2";
        else {
            char sp[128];
            snprintf(sp, sizeof sp, "/sys/class/u-dma-buf/%s/sync_for_cpu", ub);
            fcpu = open(sp, O_WRONLY | O_CLOEXEC);
            snprintf(sp, sizeof sp, "/sys/class/u-dma-buf/%s/sync_for_device", ub);
            fdev = open(sp, O_WRONLY | O_CLOEXEC);
            if (fcpu < 0 || fdev < 0) nope = "sync_for_cpu/sync_for_device cannot be opened";
        }
        if (nope) {
            if (fcpu >= 0) close(fcpu);
            if (fdev >= 0) close(fdev);
            fcpu = fdev = -1;
            if (forced) {
                fprintf(stderr, "aes_gcm_dma: AES_GCM_DMA_CACHED=1 but %s (/sys/class/u-dma-buf/%s)\n", nope, ub);
                return CRYPTO_ERR_BACKEND;
            }
            cached = 0;                                  /* chosen only by the board default: fall back to uncached */
            snprintf(why, sizeof why, "default for board %s, but %s: falling back to uncached", board->name, nope);
        }
    }
    if (!cached && (!smode_ok || smode != 2)) {
        static _Atomic int warned;
        if (!atomic_exchange(&warned, 1))
            fprintf(stderr, "aes_gcm_dma: /sys/class/u-dma-buf/%s/sync_mode is %s, it must be %s: "
                            "run  echo 2 > /sys/class/u-dma-buf/%s/sync_mode  (see docs/hardware/board_reload.md)\n",
                    ub, !smode_ok ? "unreadable" : (smode == 0 ? "0" : smode == 1 ? "1" : smode == 3 ? "3" : "unsupported"),
                    "2 (write-combine)", ub);
        return CRYPTO_ERR_BACKEND;
    }
    char cwhy[96];
    const int fast_copy = !cached && fast_copy_decide(board, cwhy, sizeof cwhy);
    cached_mode_report(cached, fast_copy, cached || !(fast_copy || strstr(cwhy, "forced")) ? why : cwhy);

    int fd = open("/dev/mem", O_RDWR | O_SYNC | O_CLOEXEC);
    if (fd < 0) {
        if (fcpu >= 0) close(fcpu);
        if (fdev >= 0) close(fdev);
        return CRYPTO_ERR_BACKEND;
    }
    void *g = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)board->aes_base);
    void *m = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)board->dma_base);
    close(fd);

    char path[64];
    snprintf(path, sizeof path, "/dev/%s", ub);
    int bfd = open(path, O_RDWR | O_CLOEXEC | (cached ? 0 : O_SYNC));   /* O_SYNC: uncached (write-combine) mapping */
    void *b = (bfd < 0) ? MAP_FAILED
            : mmap(NULL, (size_t)size, PROT_READ | PROT_WRITE, MAP_SHARED, bfd, 0);

    if (g == MAP_FAILED || m == MAP_FAILED || b == MAP_FAILED) {
        if (g != MAP_FAILED) munmap(g, 0x1000);
        if (m != MAP_FAILED) munmap(m, 0x1000);
        if (b != MAP_FAILED) munmap(b, (size_t)size);
        if (bfd >= 0) close(bfd);
        if (fcpu >= 0) close(fcpu);
        if (fdev >= 0) close(fdev);
        return CRYPTO_ERR_BACKEND;
    }
    {   /* ID and VERSION once, when the core is mapped (reads are harmless): the class gates the soft reset; the warning is
         * warn-only and only when pq_id_check_mode() says warn (default: warn on the combined presets, off elsewhere; PQ_ID_CHECK wins); never refuses. */
        uint32_t id = ((volatile uint32_t *)g)[AES_REG_ID / 4];
        g_dev.version = ((volatile uint32_t *)g)[AES_REG_VERSION / 4];
        g_dev.id_class = pq_aes_id_classify(id);
        if (pq_id_check_mode()) pq_aes_id_report(id, g_dev.version);
    }
    g_dev.dma_bits = board->dma_addr_bits;
    g_dev.buf_uc = NULL;
    if (cached && pq_small_uncached_bytes(board->small_uncached_below_bytes) && (smode == 1 || smode == 2)) {
        int ufd = open(path, O_RDWR | O_CLOEXEC | O_SYNC);         /* the uncached alias of the same memory, for small calls */
        void *u = ufd < 0 ? MAP_FAILED : mmap(NULL, (size_t)size, PROT_READ | PROT_WRITE, MAP_SHARED, ufd, 0);
        if (ufd >= 0) close(ufd);
        if (u != MAP_FAILED) g_dev.buf_uc = u;
    }
    g_dev.uc_below = g_dev.buf_uc ? pq_small_uncached_bytes(board->small_uncached_below_bytes) : 0;
    g_dev.cached = cached; g_dev.fast_copy = fast_copy; g_dev.fd_sync_cpu = fcpu; g_dev.fd_sync_dev = fdev;
    g_buf_fd = bfd;                                   /* kept open */
    g_dev.gcm = g; g_dev.dma = m; g_dev.buf = b; g_dev.buf_phys = phys; g_dev.buf_size = (size_t)size;
    return CRYPTO_OK;
}

static int dev_open(dma_dev_t *d) {
    if (!atomic_load_explicit(&g_dev_ready_a, memory_order_acquire)) {
        pthread_mutex_lock(&g_dev_lock);
        if (!g_dev_ready) {
            int ret = dev_init_locked();
            if (ret != CRYPTO_OK) { pthread_mutex_unlock(&g_dev_lock); return ret; }
            g_dev_ready = 1;
            atomic_store_explicit(&g_dev_ready_a, 1, memory_order_release);
        }
        pthread_mutex_unlock(&g_dev_lock);
    }
    *d = g_dev;
    return CRYPTO_OK;
}
static void dev_close(dma_dev_t *d) { (void)d; }      /* mappings are kept */

/* Drop every mapping and descriptor (the bitstream, and with it the u-dma-buf device, is about to
 * change). The caller holds the HAL hardware lock, so no call is using them; the next dev_open sets
 * everything up again from sysfs. */
void hal_aes_gcm_dma_unmap(void) {
    pthread_mutex_lock(&g_dev_lock);
    if (g_dev_ready) {
        atomic_store_explicit(&g_dev_ready_a, 0, memory_order_release);
        g_dev_ready = 0;
        munmap((void *)g_dev.gcm, 0x1000);
        munmap((void *)g_dev.dma, 0x1000);
        munmap((void *)g_dev.buf, g_dev.buf_size);
        if (g_dev.buf_uc) munmap(g_dev.buf_uc, g_dev.buf_size);
        pq_shadow_wipe(&g_dma_shadow); pq_aes_shadow_invalidate();
        if (g_buf_fd >= 0) close(g_buf_fd);
        if (g_dev.cached) { close(g_dev.fd_sync_cpu); close(g_dev.fd_sync_dev); }
        g_buf_fd = -1;
        memset(&g_dev, 0, sizeof g_dev);
    }
    pthread_mutex_unlock(&g_dev_lock);
}

/* Cache maintenance for the cached mode (no-op in write-combine mode). The u-dma-buf sync_for_*
 * attribute takes one combined value: "0x" offset(32) | size(31:4) direction(3:2) trigger(0).
 * Directions: 0 bidirectional, 1 to device, 2 from device. The range is widened to whole 64-byte lines. */
static int dev_sync(int fd, size_t buf_size, size_t off, size_t len, unsigned dir) {
    size_t end = (off + len + 63) & ~(size_t)63;
    if (end > buf_size) end = buf_size;
    off &= ~(size_t)63;
    char t[32];
    int n = snprintf(t, sizeof t, "0x%08X%08X", (uint32_t)off, (uint32_t)(((end - off) & 0xFFFFFFF0u) | (dir << 2) | 1u));
    return pwrite(fd, t, (size_t)n, 0) == n ? CRYPTO_OK : CRYPTO_ERR_BACKEND;
}
/* CPU wrote [off, off+len): flush it (and any stale dirty line in the range) before the device uses it */
static int dev_sync_for_device(dma_dev_t *d, size_t off, size_t len) {
    PROF_SYNC(d, off, len);
    if (!d->cached) return CRYPTO_OK;
    if (pq_cache_user()) { g_aes_cnt.sync_user++; pq_cache_clean(d->buf + off, len); return CRYPTO_OK; }   /* DC CVAC + DSB, no system call */
    g_aes_cnt.sync_sys++;
    return dev_sync(d->fd_sync_dev, d->buf_size, off, len, 0);
}
/* the same, direction "to device" (1): the CPU wrote the range and only the device reads it (PQ_DMA_OPT=sync) */
static int dev_sync_to_device(dma_dev_t *d, size_t off, size_t len) {
    PROF_SYNC(d, off, len);
    if (!d->cached) return CRYPTO_OK;
    if (pq_cache_user()) { g_aes_cnt.sync_user++; pq_cache_clean(d->buf + off, len); return CRYPTO_OK; }
    g_aes_cnt.sync_sys++;
    return dev_sync(d->fd_sync_dev, d->buf_size, off, len, 1);
}
/* device wrote [off, off+len): invalidate the CPU cache before reading it */
static int dev_sync_for_cpu(dma_dev_t *d, size_t off, size_t len) {
    PROF_SYNC(d, off, len);
    if (!d->cached) return CRYPTO_OK;
    if (pq_cache_user()) { g_aes_cnt.sync_user++; pq_cache_flush(d->buf + off, len); return CRYPTO_OK; }   /* DC CIVAC + DSB */
    g_aes_cnt.sync_sys++;
    return dev_sync(d->fd_sync_cpu, d->buf_size, off, len, 2);
}
static void     gcm_wr(dma_dev_t *d, unsigned long r, uint32_t v) { PROF_WR(d); if (pq_regguard_ok(&g_ag_core, r)) d->gcm[r / 4] = v; }
static uint32_t gcm_rd(dma_dev_t *d, unsigned long r) { PROF_RD(d); return pq_regguard_ok(&g_ag_core, r) ? d->gcm[r / 4] : PQ_REG_BAD_READ; }
static void     dma_wr(dma_dev_t *d, uint32_t off, uint32_t v) { PROF_WR(d); if (pq_regguard_ok(&g_ag_dma, off)) d->dma[off / 4] = v; }
static uint32_t dma_rd(dma_dev_t *d, uint32_t off) { PROF_RD(d); return pq_regguard_ok(&g_ag_dma, off) ? d->dma[off / 4] : PQ_REG_BAD_READ; }
#endif

/* ----------------------------------------------------------------
 * Options that change what a call does (PQ_DMA_OPT, comma list, default none = behaviour unchanged) and the call profile
 * ----------------------------------------------------------------
 *   sync    cache clean before the job covers only the INPUT range (direction to-device), not input + gap + output area.
 *           Valid because the output area never holds a dirty line: the wipes clean what they zero (buf_wipe), and a failed
 *           clean sets g_out_maybe_dirty, which makes the next job do the full clean again; the very first job of the
 *           process always does the full clean. On a 64 KB job this is about half the bytes cleaned.
 *   clear   after an interrupt wake-up the S2MM IOC bit was already cleared by the re-arm (dma_irq.h), so the explicit
 *           clear write that follows is skipped (the poll path still clears: the fd is never touched there).
 * Profile: PQ_DMA_PROFILE=1 (hal/dma_prof.h). */
static _Atomic int g_opt_state;                 /* 0 = not read, 1 = read */
static int g_opt_sync, g_opt_clear;
static _Atomic int g_full_sync_done, g_out_maybe_dirty;
static void opts_read(void) {
    if (atomic_load_explicit(&g_opt_state, memory_order_acquire)) return;
    const char *e = getenv("PQ_DMA_OPT");
    char t[128]; snprintf(t, sizeof t, ",%s,", e ? e : "");
    g_opt_sync = strstr(t, ",sync,") != NULL; g_opt_clear = strstr(t, ",clear,") != NULL;
    if (e && *e && !g_opt_sync && !g_opt_clear) fprintf(stderr, "aes_gcm_dma: PQ_DMA_OPT=\"%s\" has no known option (sync, clear): ignored\n", e);
    atomic_store_explicit(&g_opt_state, 1, memory_order_release);
}

static pq_dma_prof_t   g_prof;
static pthread_mutex_t g_prof_lock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic int     g_prof_state;            /* 0 = not read, 1 = off, 2 = on */
static void prof_atexit(void) { pq_dma_prof_t t; hal_aes_gcm_dma_profile_get(&t); if (t.calls) pq_prof_print(stderr, "aes", &t); }
static int prof_on(void) {
    int st = atomic_load_explicit(&g_prof_state, memory_order_acquire);
    if (st) return st == 2;
    const char *e = getenv("PQ_DMA_PROFILE");
    int on = e && e[0] == '1' && !e[1];
    static _Atomic int registered;
    if (on && !atomic_exchange(&registered, 1)) atexit(prof_atexit);
    atomic_store_explicit(&g_prof_state, on ? 2 : 1, memory_order_release);
    return on;
}
int  hal_aes_gcm_dma_profile_enabled(void) { return prof_on(); }
void hal_aes_gcm_dma_profile_get(pq_dma_prof_t *out) { pthread_mutex_lock(&g_prof_lock); *out = g_prof; pthread_mutex_unlock(&g_prof_lock); }
void hal_aes_gcm_dma_profile_reset(void) { pthread_mutex_lock(&g_prof_lock); memset(&g_prof, 0, sizeof g_prof); pthread_mutex_unlock(&g_prof_lock); }
static void prof_finish(pq_prof_call_t *pc) {
    pq_prof_mark(pc, PQ_PH_BOOK);
    pc->p.calls = 1;
    pthread_mutex_lock(&g_prof_lock); pq_prof_add(&g_prof, &pc->p); pthread_mutex_unlock(&g_prof_lock);
}
#define PROF_MARK(d, ph) pq_prof_mark((d)->pc, (ph))

/* ----------------------------------------------------------------
 * Buffer copies. Uncached mode: hal/dma_buf.h only (aligned 32-bit accesses, audit F2), exactly as before.
 * Cached mode: memcpy / memset, which are safe on the cacheable (Normal) mapping and about 15x faster (k11).
 * ---------------------------------------------------------------- */
/* Input area: AAD | zero pad to 16 | message | zero pad to 16 (PAD16(aad_len) + PAD16(len) bytes). */
static void buf_fill_input(dma_dev_t *d, const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t len) {
    if (!d->cached) {                                       /* unchanged: zero the whole input area, then write the data */
        if (d->fast_copy) {                                 /* memcpy/memset on the write-combine mapping (pynqz2 default, AES_GCM_DMA_COPY) */
            pq_dmabuf_zero_fast(d->buf, PAD16(aad_len) + PAD16(len));
            if (aad_len) pq_dmabuf_write_fast(d->buf, aad, aad_len);
            if (len)     pq_dmabuf_write_fast(d->buf + PAD16(aad_len), in, len);
            return;
        }
        pq_dmabuf_zero(d->buf, PAD16(aad_len) + PAD16(len));   /* aligned word accesses only on the DMA buffer (audit F2) */
        if (aad_len) pq_dmabuf_write(d->buf, aad, aad_len);
        if (len)     pq_dmabuf_write(d->buf + PAD16(aad_len), in, len);
        return;
    }
    uint8_t *b = d->buf;                                    /* cached: data with memcpy, zero ONLY the padding bytes */
    if (aad_len) memcpy(b, aad, aad_len);
    memset(b + aad_len, 0, PAD16(aad_len) - aad_len);
    if (len) memcpy(b + PAD16(aad_len), in, len);
    memset(b + PAD16(aad_len) + len, 0, PAD16(len) - len);
    __sync_synchronize();                                   /* before the cache clean and the DMA start */
}
/* Copy n bytes of a result out of the buffer (after dev_sync_for_cpu in cached mode). */
static void buf_read_out(const dma_dev_t *d, uint8_t *dst, const uint8_t *src, size_t n) {
    if (!d->cached) { if (d->fast_copy) pq_dmabuf_read_fast(dst, src, n); else pq_dmabuf_read(dst, src, n); return; }
    __sync_synchronize();
    memcpy(dst, src, n);
}
/* Wipe [off, off + n) of the buffer: plaintext must not stay in it. Uncached: 32-bit stores, as before. Cached: memset that
 * the compiler cannot drop (the asm barrier makes the zeros observable), then a clean of the range, so the zeros reach memory:
 * without it the plaintext would stay in DRAM, where the device and an uncached mapping see it, until the lines are evicted. */
static void buf_wipe(dma_dev_t *d, size_t off, size_t n) {
    if (!d->cached) { if (d->fast_copy) pq_dmabuf_zero_fast(d->buf + off, n); else pq_dmabuf_zero(d->buf + off, n); return; }   /* unchanged, n == 0 included */
    if (!n) return;
    memset(d->buf + off, 0, n);
    __asm__ __volatile__("" : : "r"(d->buf + off) : "memory");
    PROF_MARK(d, PQ_PH_WIPE);
    int cl = dev_sync_for_device(d, off, n);
    PROF_MARK(d, PQ_PH_SYNC);
    if (cl != CRYPTO_OK) {
        atomic_store(&g_out_maybe_dirty, 1);                 /* the narrow clean (PQ_DMA_OPT=sync) must not trust the output area now */
        static _Atomic int warned;
        if (!atomic_exchange(&warned, 1))
            fprintf(stderr, "aes_gcm_dma: cache clean after the plaintext wipe failed (the zeros are in the CPU cache only)\n");
    }
}

/* A small call in cached mode runs through the uncached alias of the buffer: the same code as the uncached mode (32-bit accesses, no cache
 * maintenance at all). Board config small_uncached_below_bytes / PQ_SMALL_UNCACHED_BYTES. Only the local copy of the device is changed. */
static void small_call_alias(dma_dev_t *d, size_t total) {
    if (d->cached && d->buf_uc && total < d->uc_below) { d->buf = d->buf_uc; d->cached = 0; }
}

/* ----------------------------------------------------------------
 * Helpers
 * ---------------------------------------------------------------- */
__attribute__((unused)) static void gcm_words(dma_dev_t *d, unsigned long reg0, const uint8_t *b, int n) {
    for (int i = 0; i < n; i++, b += 4)
        gcm_wr(d, reg0 + 4u * i, ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) |
                                 ((uint32_t)b[2] << 8)  |  (uint32_t)b[3]);
}

/* Writes that skip a register that already holds the value (single-owner mode only, hal/pq_percall.h). `sh` = shadow in use. */
static void gcm_wr_s(dma_dev_t *d, unsigned long r, uint32_t v, int sh) {
    if (sh) { if (pq_shadow_hit(&pq_aes_core_shadow, (unsigned)r, v)) return; pq_shadow_set(&pq_aes_core_shadow, (unsigned)r, v); }
    gcm_wr(d, r, v);
}
static void dma_wr_s(dma_dev_t *d, uint32_t off, uint32_t v, int sh) {
    if (sh) { if (pq_shadow_hit(&g_dma_shadow, off, v)) return; pq_shadow_set(&g_dma_shadow, off, v); }
    dma_wr(d, off, v);
}
static void gcm_words_s(dma_dev_t *d, unsigned long reg0, const uint8_t *b, int n, int sh) {
    for (int i = 0; i < n; i++, b += 4)
        gcm_wr_s(d, reg0 + 4u * i, ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | (uint32_t)b[3], sh);
}

static void gcm_cmd(dma_dev_t *d, uint32_t cmd) {
    gcm_wr(d, AES_REG_CTRL, cmd);
    gcm_wr(d, AES_REG_CTRL, 0);
}

static void build_iv(const uint8_t *iv_seed, uint64_t seq_num, uint8_t iv[12]) {
    memcpy(iv, iv_seed, 12);
    for (int i = 0; i < 8; i++)
        iv[4 + i] ^= ((seq_num >> (i * 8)) & 0xFF);
}

/* Wait for IOC on a channel; returns CRYPTO_OK or CRYPTO_ERR_BACKEND. */
static int64_t now_ms(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int dma_wait(dma_dev_t *d, uint32_t sr) {
    int64_t deadline = now_ms() + POLL_DEADLINE_MS;
    for (long t = 0; t < POLL_TIMEOUT; t++) {
        if ((t & 0xFFF) == 0xFFF && now_ms() > deadline) return CRYPTO_ERR_BACKEND;   /* timeout */
        uint32_t s = dma_rd(d, sr);
        if (s & DMASR_ERR_MASK) return CRYPTO_ERR_BACKEND;
        if (s & DMASR_IOC) { dma_wr(d, sr, DMASR_IOC); return CRYPTO_OK; }   /* W1C */
    }
    return CRYPTO_ERR_BACKEND;
}

/* Core soft reset, gated: only when the ID register classified as MATCH AND VERSION bit 0 (soft reset present) is set; else
 * nothing is written (on an old bitstream 0x7C may alias a real register with bit 0 set, and a write to CTRL could hit one).
 * CTRL = bit 5 ALONE as one full 32-bit write (it clears all of CTRL and drops any other command bit), then poll STATUS
 * bit 4 (BUSY) until 0, at most SRESET_TIMEOUT_MS (10 ms: ~17 clocks, microseconds, in reality). Afterwards CTRL is 0, so the next
 * command's 0->1 edge fires. KEY / NONCE / TAG_IN / BLKCFG / AAD_LEN / MSG_LEN are kept by the hardware; this driver
 * caches no CTRL, mode or key state (every job writes INIT|DECRYPT and STREAM afresh, and the key, nonce and lengths too).
 * Returns CRYPTO_OK = done, 1 = skipped (not gated in), CRYPTO_ERR_BACKEND = timeout. */
static int core_soft_reset_ok(const dma_dev_t *d) { return d->id_class == PQ_ID_MATCH && (d->version & AES_VERSION_SOFT_RESET); }
static int core_soft_reset(dma_dev_t *d) {
    if (!core_soft_reset_ok(d)) return 1;
    pq_aes_shadow_invalidate();
    gcm_wr(d, AES_REG_CTRL, AES_CTRL_SOFT_RESET);
    int64_t deadline = now_ms() + SRESET_TIMEOUT_MS;
    while (gcm_rd(d, AES_REG_STATUS) & AES_STATUS_BUSY)
        if (now_ms() > deadline) return CRYPTO_ERR_BACKEND;
    return CRYPTO_OK;
}

/* Wait until the reset bit of one channel's DMACR self-cleared. */
static int dma_reset_done(dma_dev_t *d, uint32_t cr) {
    int64_t deadline = now_ms() + 100;
    for (int t = 0; t < 1000000; t++) {
        if (!(dma_rd(d, cr) & DMACR_RESET)) return CRYPTO_OK;
        if ((t & 0xFFF) == 0xFFF && now_ms() > deadline) break;
    }
    return CRYPTO_ERR_BACKEND;
}

/* Recovery after a failed or hung job. Order matters (a running DMA would feed old data into a freshly reset core):
 * (a) reset BOTH DMA channels (DMACR bit 2 on MM2S and on S2MM) and wait until each reads 0, (b) clear the DMASR interrupt
 * status of both channels (write 1 to clear; no UIO fd is written here, and dma_irq_arm clears the source again through the
 * clear callback before it re-enables, so the level rule stays), (c) the core soft reset if gated in, polled until done.
 * (d) the re-probe is hal.c's (after its backoff). CRYPTO_OK, or CRYPTO_ERR_BACKEND if a reset did not complete; *core_timeout
 * tells the caller it was the core's (for the one-time warning). */
static int dma_recover(dma_dev_t *d, int *core_timeout) {
    *core_timeout = 0;
    dma_wr(d, DMA_MM2S_DMACR, DMACR_RESET);
    dma_wr(d, DMA_S2MM_DMACR, DMACR_RESET);
    int rc = dma_reset_done(d, DMA_MM2S_DMACR);
    if (dma_reset_done(d, DMA_S2MM_DMACR) != CRYPTO_OK) rc = CRYPTO_ERR_BACKEND;
    if (rc != CRYPTO_OK) return rc;                       /* DMA stuck: do not reset the core under a running DMA */
    dma_wr(d, DMA_MM2S_DMASR, AES_DMASR_IRQ_CLEAR);
    dma_wr(d, DMA_S2MM_DMASR, AES_DMASR_IRQ_CLEAR);
    int sr = core_soft_reset(d);
    if (sr == CRYPTO_ERR_BACKEND) { *core_timeout = 1; return CRYPTO_ERR_BACKEND; }
    return CRYPTO_OK;
}

/* One GCM operation through the DMA. in/len: PT (encrypt) or CT (decrypt).
 * On success out_blocks points into the DMA buffer: len result bytes,
 * then (at PAD16(len)) the 16-byte tag. */
typedef struct { dma_dev_t *d; uint32_t sr; } sr_ctx_t;
static uint32_t sr_read(void *c) { sr_ctx_t *x = c; return dma_rd(x->d, x->sr); }
static void sr_clear_ioc(void *c) { sr_ctx_t *x = c; dma_wr(x->d, x->sr, DMASR_IOC); }   /* bit 12 only, write 1 to clear */

static int dma_gcm_run(dma_dev_t *d, const uint8_t key[32], const uint8_t iv[12], int decrypt,
                   const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t len,
                   const uint8_t **out_blocks, dma_irq_t *irq) {
    size_t in_len  = PAD16(aad_len) + PAD16(len);
    size_t out_off = (in_len + 63) & ~(size_t)63;          /* cache-line aligned */
    size_t out_len = PAD16(len) + TAG_BYTES;
    if (in_len > DMA_MAX_LENGTH || out_len > DMA_MAX_LENGTH || out_off + out_len > d->buf_size ||
        aad_len > 0xFFFFFFFFu || len > 0xFFFFFFFFu)
        return CRYPTO_ERR_UNSUPPORTED;

    /* input buffer: AAD | pad | data | pad */
    opts_read();
    PROF_MARK(d, PQ_PH_BOOK);                               /* argument checks, IV, device open: everything before the copy */
    buf_fill_input(d, aad, aad_len, in, len);
    PROF_MARK(d, PQ_PH_COPY_IN);
    uint64_t in_pa = d->buf_phys, out_pa = d->buf_phys + out_off;
    /* a 32-bit DMA cannot address above 4 GiB (and has no MSB register to say so) */
    if (d->dma_bits == 32 && (in_pa + in_len > 0x100000000ULL || out_pa + out_len > 0x100000000ULL))
        return CRYPTO_ERR_UNSUPPORTED;

    /* cached mode: flush the input, and any dirty line left in the output area by an earlier
     * operation's wipe, so nothing is written back over the device's output later */
    {
        /* PQ_DMA_OPT=sync: after the first full clean of the process only the input range needs it (see "Options" above) */
        int narrow = g_opt_sync && atomic_load(&g_full_sync_done) && !atomic_load(&g_out_maybe_dirty);
        int sc = narrow ? dev_sync_to_device(d, 0, in_len) : dev_sync_for_device(d, 0, out_off + out_len);
        if (sc != CRYPTO_OK) return CRYPTO_ERR_BACKEND;
        if (!narrow) { atomic_store(&g_full_sync_done, 1); atomic_store(&g_out_maybe_dirty, 0); }
    }
    PROF_MARK(d, PQ_PH_SYNC);

    /* interrupt mode: clear the S2MM IOC (level line), drain an old event and re-enable the interrupt BEFORE the job
     * can raise one. dma_gcm() has set irq->clear/clear_ctx for this job; dma_irq.h calls the callback ahead of every re-enable write. */
    sr_ctx_t sc = { d, DMA_S2MM_DMASR };                    /* status context for dma_irq_wait */
    if (irq) dma_irq_set_job(irq, in_len, out_len);         /* the poll-window strategies predict the job time from this */
    if (irq && dma_irq_arm(irq) != 0) return CRYPTO_ERR_BACKEND;

    /* 1. arm S2MM first so no output beat waits on an unarmed channel (IOC_IrqEn only in interrupt mode) */
    /* Single-owner mode (PQ_SINGLE_OWNER, hal/pq_percall.h): a register that already holds the value is not written again (KEY, the
     * constant NONCE words, the lengths when the size repeats, the DMA run bits and addresses); the shadow is dropped on every failure,
     * soft reset, re-probe and unmap. Nothing else can change these registers, which is the whole condition. Commands (CTRL) and the two
     * LENGTH registers (they start a transfer) are always written. */
    const int sh = pq_owner_aes();
    dma_wr_s(d, DMA_S2MM_DMACR, DMACR_RS | (irq ? DMA_DMACR_IOC_IRQEN : 0), sh);
    dma_wr_s(d, DMA_S2MM_DA, (uint32_t)out_pa, sh);
    if (d->dma_bits == 64) dma_wr_s(d, DMA_S2MM_DA_MSB, (uint32_t)(out_pa >> 32), sh);   /* no MSB register at 32 bits */
    dma_wr(d, DMA_S2MM_LENGTH, (uint32_t)out_len);

    /* 2. accelerator: session + lengths, then STREAM */
    gcm_words_s(d, AES_REG_KEY0, key, 8, sh);
    gcm_words_s(d, AES_REG_NONCE0, iv, 3, sh);
    gcm_wr_s(d, AES_REG_NONCE3, 0x00000001, sh);
    gcm_wr_s(d, AES_REG_AAD_LEN, (uint32_t)aad_len, sh);
    gcm_wr_s(d, AES_REG_MSG_LEN, (uint32_t)len, sh);
    gcm_cmd(d, AES_CTRL_INIT | (decrypt ? AES_CTRL_DECRYPT : 0));
    /* The BUSY poll between INIT and STREAM is skipped in single-owner mode. Why that is safe, from the RTL (fpga/aes_gcm_merge/
     * gcm_axi_v1_0_S00_AXI.v): a STREAM edge is LATCHED, not lost, whatever the sequencer is doing (l.901 "if (stream_pulse) pend_stream <= 1",
     * outside the case statement); INIT dispatches first and leaves pend_stream alone (l.913-915, the else-if chain only dispatches
     * pend_stream when no init/next/done is pending, and pend_stream is cleared only by a new INIT edge, l.896); pend_stream is dispatched
     * only from GCM_IDLE with !core_busy (l.912, 924-926), and GCM_WAIT_INIT returns to GCM_IDLE only after the core was busy and has
     * finished (l.1224-1226), i.e. with the session open (gcm_core.v S_SESS, l.125/211), so core_in_session is true at that dispatch and
     * the lengths slv_reg27/28 are read then (l.927-929), long after our writes. The poll therefore only delays the STREAM write. */
    if (!sh) {
        int64_t init_deadline = now_ms() + POLL_DEADLINE_MS;
        for (long t = 0; gcm_rd(d, AES_REG_STATUS) & AES_STATUS_BUSY; t++)
            if (t > POLL_TIMEOUT || ((t & 0xFFF) == 0xFFF && now_ms() > init_deadline)) goto fail;
    }
    gcm_cmd(d, AES_CTRL_STREAM);

    /* 3. MM2S starts the data flow (nothing to send for empty AAD and message) */
    if (in_len) {
        dma_wr_s(d, DMA_MM2S_DMACR, DMACR_RS, sh);
        dma_wr_s(d, DMA_MM2S_SA, (uint32_t)in_pa, sh);
        if (d->dma_bits == 64) dma_wr_s(d, DMA_MM2S_SA_MSB, (uint32_t)(in_pa >> 32), sh);
        dma_wr(d, DMA_MM2S_LENGTH, (uint32_t)in_len);
    }

    /* 4. completion */
    PROF_MARK(d, PQ_PH_SETUP);
    if (d->pc) d->pc->in_wait = 1;                              /* register reads from here to the S2MM completion depend on the job time */
    if (irq) {
        int w = dma_irq_wait(irq, sr_read, &sc, in_len + out_len);
        if (w < 0) goto fail;                                   /* error bits, timeout with nothing done, no device */
        /* clear the interrupt status (write 1 to clear). PQ_DMA_OPT=clear: not after an interrupt wake-up, the re-arm cleared it */
        if (!(g_opt_clear && w == DMA_IRQ_DONE_IRQ)) dma_wr(d, DMA_S2MM_DMASR, DMASR_IOC);
    } else {
        /* polling: the core cannot be done before about half the modelled job time (hal/poll_model.h), so a status read earlier only
         * costs its latency; PQ_WAIT_US overrides, 0 = read at once */
        static pq_model_t model; static _Atomic int model_ok;
        if (!atomic_load_explicit(&model_ok, memory_order_acquire)) { model = pq_model_aes(pq_board_get()); atomic_store_explicit(&model_ok, 1, memory_order_release); }
        unsigned w = model.valid ? pq_wait_first_us(pq_model_expected_us(&model, (double)in_len, (double)out_len)) : 0;
        if (w) { int64_t until = pq_prof_now_ns() + (int64_t)w * 1000; while (pq_prof_now_ns() < until) ; }
        if (dma_wait(d, DMA_S2MM_DMASR) != CRYPTO_OK) goto fail;
    }
    if (d->pc) d->pc->in_wait = 0;
    /* The MM2S status is not read (nor its IOC bit cleared) any more: the tag, the last S2MM beat, only leaves the core after the whole
     * input was consumed (RTL: done_sent after the last input beat), so MM2S is finished when S2MM is; a stuck MM2S would stall S2MM into the
     * timeout. PQ_PERCALL=old keeps the old read + clear. */
    if (in_len && !pq_percall_new() && dma_wait(d, DMA_MM2S_DMASR) != CRYPTO_OK) goto fail;
    if (gcm_rd(d, AES_REG_STATUS) & AES_STATUS_ERR) goto fail;
    PROF_MARK(d, PQ_PH_WAIT);
    if (dev_sync_for_cpu(d, out_off, out_len) != CRYPTO_OK) goto fail;   /* invalidate before reading the output */
    PROF_MARK(d, PQ_PH_SYNC);

    *out_blocks = d->buf + out_off;
    return CRYPTO_OK;

fail:
    if (d->pc) d->pc->in_wait = 0;
    /* The operation failed either way (CRYPTO_ERR_BACKEND); a reset that does not complete is
     * reported once because the next operation may then fail too. */
    int core_to = 0;
    hal_aes_gcm_dma_shadow_invalidate();               /* a failure: believe nothing about the registers (the reset below changes them) */
    if (dma_recover(d, &core_to) != CRYPTO_OK) {
        static _Atomic int warned, warned_core;
        if (core_to ? !atomic_exchange(&warned_core, 1) : !atomic_exchange(&warned, 1))
            fprintf(stderr, core_to ? "aes_gcm_dma: AES core soft reset did not complete after an error (STATUS busy stuck); the engine may be stuck\n"
                                    : "aes_gcm_dma: DMA soft reset did not complete after an error; the engine may be stuck\n");
    }
    return CRYPTO_ERR_BACKEND;
}

/* One GCM operation: sets the interrupt clear callback for the duration of the job and takes it away again afterwards, so no pointer to this
 * stack frame outlives the call (dma_irq.h only calls it between dma_irq_arm and the end of the wait, inside dma_gcm_run). */
static int dma_gcm(dma_dev_t *d, const uint8_t key[32], const uint8_t iv[12], int decrypt,
                   const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t len,
                   const uint8_t **out_blocks, dma_irq_t *irq) {
    sr_ctx_t clr = { d, DMA_S2MM_DMASR };
    if (irq) { irq->clear = sr_clear_ioc; irq->clear_ctx = &clr; }
    int rc = dma_gcm_run(d, key, iv, decrypt, aad, aad_len, in, len, out_blocks, irq);
    if (irq) { irq->clear = NULL; irq->clear_ctx = NULL; }
    return rc;
}

int hal_aes_gcm_dma_init(void) {
    dma_dev_t d;
    int ret = dev_open(&d);
    if (ret == CRYPTO_OK) dev_close(&d);
    return ret;
}

int hal_aes_gcm_dma_cached(void) {
    dma_dev_t d;
    if (dev_open(&d) != CRYPTO_OK) return 0;
    int cached = d.cached;
    dev_close(&d);
    return cached;
}

static int dma_encrypt_impl(session_ctx_t *ctx,
                            const uint8_t *pt,  size_t pt_len,
                            const uint8_t *ad,  size_t ad_len,
                            uint8_t *ct_out,   size_t *ct_len_out, dma_irq_t *irq) {
    if (!ctx || !ct_out || !ct_len_out || (ad_len && !ad) || (pt_len && !pt)) return CRYPTO_ERR_INVALID;
    /* The IV is built from seq_num: never wrap it. The last value (UINT64_MAX) is never used,
     * so the counter cannot return to 0 and repeat an IV under the same key. The session must be re-keyed. */
    if (ctx->seq_num_enc == UINT64_MAX) return CRYPTO_ERR_INVALID;
    dma_dev_t d;
    pq_prof_call_t pc;
    int ret = dev_open(&d);
    if (ret != CRYPTO_OK) return ret;
    if (prof_on()) { pq_prof_begin(&pc); d.pc = &pc; } else d.pc = NULL;
    small_call_alias(&d, ad_len + pt_len);

    uint8_t iv[12];
    build_iv(ctx->iv_seed_enc, ctx->seq_num_enc, iv);
    const uint8_t *res;
    ret = dma_gcm(&d, ctx->aes_key_enc, iv, 0, ad, ad_len, pt, pt_len, &res, irq);
    if (ret == CRYPTO_OK) {
        PROF_MARK(&d, PQ_PH_BOOK);
        buf_read_out(&d, ct_out, res, pt_len);
        buf_read_out(&d, ct_out + pt_len, res + PAD16(pt_len), TAG_BYTES);
        PROF_MARK(&d, PQ_PH_COPY_OUT);
        *ct_len_out = pt_len + TAG_BYTES;
        ctx->seq_num_enc++;
    }
    if (ret != CRYPTO_ERR_UNSUPPORTED) {                /* buffer was used (size checked): success, error or timeout */
        buf_wipe(&d, 0, PAD16(ad_len) + PAD16(pt_len)); /* don't leave plaintext in it */
        PROF_MARK(&d, PQ_PH_WIPE);
    }
    if (d.pc) prof_finish(&pc);
    dev_close(&d);
    return ret;
}

static int dma_decrypt_impl(session_ctx_t *ctx,
                            const uint8_t *ct,  size_t ct_len,
                            const uint8_t *ad,  size_t ad_len,
                            uint8_t *pt_out,   size_t *pt_len_out, dma_irq_t *irq) {
    if (!ctx || !ct || !pt_len_out || ct_len < TAG_BYTES || (ad_len && !ad)) return CRYPTO_ERR_INVALID;
    size_t pt_len = ct_len - TAG_BYTES;
    if (pt_len && !pt_out) return CRYPTO_ERR_INVALID;
    dma_dev_t d;
    pq_prof_call_t pc;
    int ret = dev_open(&d);
    if (ret != CRYPTO_OK) return ret;
    if (prof_on()) { pq_prof_begin(&pc); d.pc = &pc; } else d.pc = NULL;
    small_call_alias(&d, ad_len + pt_len);

    uint8_t iv[12];
    build_iv(ctx->iv_seed_dec, ctx->seq_num_dec, iv);
    const uint8_t *res;
    ret = dma_gcm(&d, ctx->aes_key_dec, iv, 1, ad, ad_len, ct, pt_len, &res, irq);
    if (ret == CRYPTO_OK) {
        /* Constant-time tag comparison; plaintext leaves the DMA buffer only on a match */
        uint8_t diff = 0, hw_tag[TAG_BYTES];
        PROF_MARK(&d, PQ_PH_BOOK);
        buf_read_out(&d, hw_tag, res + PAD16(pt_len), TAG_BYTES);
        for (int i = 0; i < TAG_BYTES; i++) diff |= hw_tag[i] ^ ct[pt_len + i];
        PROF_MARK(&d, PQ_PH_BOOK);
        if (diff) {
            ret = CRYPTO_ERR_AUTH;
        } else {
            buf_read_out(&d, pt_out, res, pt_len);
            PROF_MARK(&d, PQ_PH_COPY_OUT);
            *pt_len_out = pt_len;
            ctx->seq_num_dec++;
        }
        if (!d.cached) {                                /* unchanged */
            if (d.fast_copy) {
                pq_dmabuf_zero_fast(d.buf, PAD16(ad_len) + PAD16(pt_len));   /* don't leave data in the buffer */
                pq_dmabuf_zero_fast((uint8_t *)res, PAD16(pt_len) + TAG_BYTES);
            } else {
                pq_dmabuf_zero(d.buf, PAD16(ad_len) + PAD16(pt_len));   /* don't leave data in the buffer */
                pq_dmabuf_zero((uint8_t *)res, PAD16(pt_len) + TAG_BYTES);
            }
        } else {                                        /* input, gap and output in one range: one cache clean */
            buf_wipe(&d, 0, (size_t)(res - d.buf) + PAD16(pt_len) + TAG_BYTES);
        }
        PROF_MARK(&d, PQ_PH_WIPE);
    } else if (ret != CRYPTO_ERR_UNSUPPORTED) {
        /* The transfer failed part-way (timeout / DMA or core error): the output area can
         * hold unauthenticated plaintext, so wipe everything the operation used. */
        size_t in_len  = PAD16(ad_len) + PAD16(pt_len);
        size_t out_off = (in_len + 63) & ~(size_t)63;
        buf_wipe(&d, 0, out_off + PAD16(pt_len) + TAG_BYTES);
        PROF_MARK(&d, PQ_PH_WIPE);
    }
    if (d.pc) prof_finish(&pc);
    dev_close(&d);
    return ret;
}

int hal_aes_gcm_dma_encrypt(session_ctx_t *ctx, const uint8_t *pt, size_t pt_len, const uint8_t *ad, size_t ad_len,
                            uint8_t *ct_out, size_t *ct_len_out) {
    return dma_encrypt_impl(ctx, pt, pt_len, ad, ad_len, ct_out, ct_len_out, NULL);
}
int hal_aes_gcm_dma_decrypt(session_ctx_t *ctx, const uint8_t *ct, size_t ct_len, const uint8_t *ad, size_t ad_len,
                            uint8_t *pt_out, size_t *pt_len_out) {
    return dma_decrypt_impl(ctx, ct, ct_len, ad, ad_len, pt_out, pt_len_out, NULL);
}

/* ----------------------------------------------------------------
 * Interrupt-driven completion (opt-in; see dma_irq.h). One UIO device for the AES DMA, found by name
 * (board config aes_uio, env AES_GCM_UIO). Attached on first use; one hardware job at a time (the HAL hardware lock).
 * ---------------------------------------------------------------- */
static dma_irq_t        g_aes_irq;
static int              g_aes_irq_inited;
static pthread_mutex_t  g_aes_irq_lock = PTHREAD_MUTEX_INITIALIZER;
static char             g_aes_irq_why[200];

/* Caller does not hold g_aes_irq_lock. NULL = no UIO device (reason in g_aes_irq_why). */
static dma_irq_t *aes_irq_get(void) {
    pthread_mutex_lock(&g_aes_irq_lock);
    if (!g_aes_irq_inited) { dma_irq_init(&g_aes_irq); g_aes_irq_inited = 1; }
    dma_irq_t *q = &g_aes_irq;
    if (q->fd < 0) {
        const pq_board_t *b = pq_board_get();
        if (dma_irq_attach(q, b ? pq_aes_uio(b) : NULL, g_aes_irq_why, sizeof g_aes_irq_why) != 0) {
            static _Atomic int warned;
            if (!atomic_exchange(&warned, 1)) fprintf(stderr, "aes_gcm_dma: interrupt mode unavailable: %s\n", g_aes_irq_why);
            q = NULL;
        }
    }
    if (q && !q->model.valid) q->model = pq_model_aes(pq_board_get());     /* the strategies that predict the job time (PQ_POLL_MODE) */
    pthread_mutex_unlock(&g_aes_irq_lock);
    return q;
}

int hal_aes_gcm_dma_irq_encrypt(session_ctx_t *ctx, const uint8_t *pt, size_t pt_len, const uint8_t *ad, size_t ad_len,
                                uint8_t *ct_out, size_t *ct_len_out) {
    dma_irq_t *q = aes_irq_get();
    if (!q) return CRYPTO_ERR_UNSUPPORTED;          /* no UIO device: the caller (hal.c) serves it another way */
    return dma_encrypt_impl(ctx, pt, pt_len, ad, ad_len, ct_out, ct_len_out, q);
}
int hal_aes_gcm_dma_irq_decrypt(session_ctx_t *ctx, const uint8_t *ct, size_t ct_len, const uint8_t *ad, size_t ad_len,
                                uint8_t *pt_out, size_t *pt_len_out) {
    dma_irq_t *q = aes_irq_get();
    if (!q) return CRYPTO_ERR_UNSUPPORTED;
    return dma_decrypt_impl(ctx, ct, ct_len, ad, ad_len, pt_out, pt_len_out, q);
}

int hal_aes_gcm_dma_irq_available(void) { return aes_irq_get() != NULL && hal_aes_gcm_dma_init() == CRYPTO_OK; }
const char *hal_aes_gcm_dma_irq_why(void) { return g_aes_irq_why; }
void hal_aes_gcm_dma_irq_get_stats(dma_irq_stats_t *out) { pthread_mutex_lock(&g_aes_irq_lock); *out = g_aes_irq.st; pthread_mutex_unlock(&g_aes_irq_lock); }
void hal_aes_gcm_dma_irq_reset_for_test(int fd, unsigned poll_us, unsigned floor_ms, unsigned bytes_per_ms,
                                        void (*hook)(void *, int), void *hook_arg) {
    pthread_mutex_lock(&g_aes_irq_lock);
    if (g_aes_irq_inited) dma_irq_detach(&g_aes_irq);
    dma_irq_init(&g_aes_irq); g_aes_irq_inited = 1;
    g_aes_irq.fd = fd;
    if (poll_us != (unsigned)-1) g_aes_irq.poll_us = poll_us;
    if (floor_ms) g_aes_irq.floor_ms = floor_ms;
    if (bytes_per_ms) g_aes_irq.bytes_per_ms = bytes_per_ms;
    g_aes_irq.hook = hook; g_aes_irq.hook_arg = hook_arg;
    pthread_mutex_unlock(&g_aes_irq_lock);
}

/* Poll-window strategy of the interrupt path, from code (the environment variable PQ_POLL_MODE is read when the device is set up).
 * mode: fixed wakecost predict sleeppoll adaptive poll irq. wake_us < 0 = keep. 0 = ok, -1 = unknown mode / no device. */
int hal_aes_gcm_dma_irq_set_mode(const char *mode, double wake_us) {
    pq_pw_mode_t m;
    if (pq_pw_parse(mode, &m) != 0) return -1;
    pthread_mutex_lock(&g_aes_irq_lock);
    if (!g_aes_irq_inited) { dma_irq_init(&g_aes_irq); g_aes_irq_inited = 1; }
    g_aes_irq.pw.mode = m;
    if (wake_us >= 0) g_aes_irq.pw.wake_us = wake_us;
    if (!g_aes_irq.model.valid) g_aes_irq.model = pq_model_aes(pq_board_get());
    memset(g_aes_irq.pw.n_obs, 0, sizeof g_aes_irq.pw.n_obs);
    pthread_mutex_unlock(&g_aes_irq_lock);
    return 0;
}

/* Tests: read PQ_DMA_OPT / PQ_DMA_PROFILE again at the next call (they are read once per process otherwise). */
void hal_aes_gcm_dma_opts_reload_for_test(void) {
    atomic_store(&g_opt_state, 0); atomic_store(&g_prof_state, 0);
    atomic_store(&g_full_sync_done, 0); atomic_store(&g_out_maybe_dirty, 0);
}

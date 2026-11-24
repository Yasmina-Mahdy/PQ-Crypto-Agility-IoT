/*
 * hal_keccak/keccak_hw.c
 * FPGA backend for the Keccak accelerator (AXI DMA direct register mode).
 *
 * Buffers : a physically contiguous, uncached region. Preferred source is a
 *           u-dma-buf device (/dev/udmabuf0, see board/keccak.dtsi); fallback is
 *           a fixed reserved region through /dev/mem (KECCAK_PHYS_BASE/SIZE).
 *           The region MUST be below 2 GB (DMA only reaches low DDR here).
 * Registers: /dev/mem at the board's Keccak bases (needs root). The bases, the DMA address width and the buffer name
 *           come from the board config (hal/board_config.h, PQ_BOARD); a board without Keccak addresses (pynqz2
 *           today) is refused before /dev/mem is opened, never given the KR260 addresses.
 *
 * Build with -DKECCAK_SIM to get a host-only simulation of this layer that
 * computes the result with keccak_sw.c (used to test the HAL logic off-board).
 *
 * Environment overrides:
 *   KECCAK_DMA_BASE, KECCAK_IP_BASE   base addresses (hex or decimal) instead of the board's; both are needed
 *                                     for a board whose preset is unset; a bad value is refused
 *   KECCAK_UDMABUF                    u-dma-buf device name (default: the board config's keccak_udmabuf)
 *   KECCAK_PHYS_BASE, KECCAK_PHYS_SIZE  use /dev/mem region instead
 *   KECCAK_TIMEOUT_MS                 per-transfer timeout (default 500)
 *   KECCAK_IRQ=1                      interrupt-driven completion (hal/dma_irq.h): IOC_IrqEn on the S2MM channel, a short
 *                                     poll, then a sleep on the engine's UIO device (board config keccak_uio, env
 *                                     KECCAK_UIO, found by name). OFF by default; keccak_hw_run_irq/start_irq force it
 *                                     for one call. KECCAK_SAFE=1 always polls.
 *   KECCAK_SAFE=1                     old path: byte copies, every register written each call
 *   KECCAK_PROFILE=1                  per-phase timers, printed at close
 *   KECCAK_WIDE=0                     8-byte instead of 16-byte buffer accesses
 *   KECCAK_LOCKFILE                   cross-process lock file (default /run/keccak_hw.lock;
 *                                     /tmp/keccak_hw_sim.lock with -DKECCAK_SIM)
 *   KECCAK_DMA_CACHED=1|0             DMA buffer mapped cacheable (cache clean before the DMA reads the message, invalidate before the CPU
 *                                     reads the result, memcpy copies) or uncached write-combine with 16-byte accesses (the original
 *                                     mode). Unset or empty: the board config's keccak_dma_cached_default (on for kr260_combined, off
 *                                     for kr260 and pynqz2). Cached needs the u-dma-buf buffer and its sync_mode 0..2; chosen only by the
 *                                     board default and not possible, the driver falls back to uncached with a note, forced with =1 the
 *                                     open fails. KECCAK_SAFE=1 always uses the uncached buffer.
 *   KECCAK_SIM_DELAY_US               -DKECCAK_SIM only: hold the "accelerator" this long per job,
 *                                     so tests can make other threads/processes find it busy
 *
 * Sharing: the register file and the DMA buffer exist once, so one job at a time may use them.
 * A job takes an in-process mutex (trylock) and then a non-blocking flock() on the lock file; both
 * are held from the start of the job to its end (for keccak_hw_start/finish: until finish). A caller that
 * finds either busy, or cannot open the lock file, gets KECCAK_E_BUSY and the HAL serves it in software.
 * Same pattern as hal/hal.c for the AES-GCM accelerator; the two engines use separate lock files.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/file.h>
#include "keccak_hw.h"
#include "keccak_regs.h"
#include "../hal/pq_percall.h"

#define OUT_AREA 1024u      /* bytes reserved for results at the end of the buffer */
#ifndef KECCAK_UDMABUF_SYSFS
#define KECCAK_UDMABUF_SYSFS "/sys/class/u-dma-buf"      /* tests point this at a fake tree */
#endif

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static char g_err[256];
static keccak_counts_t g_cnt;          /* per-call cost counters (docs/PERCALL_OVERHEAD.md); written under g_lock */
void keccak_hw_counts_get(keccak_counts_t *o) { pthread_mutex_lock(&g_lock); *o = g_cnt; pthread_mutex_unlock(&g_lock); }
void keccak_hw_counts_reset(void) { pthread_mutex_lock(&g_lock); memset(&g_cnt, 0, sizeof g_cnt); pthread_mutex_unlock(&g_lock); }

const char *keccak_hw_last_error(void) { return g_err; }

/* ---- cross-process lock -------------------------------------------------------------------------------------
 * g_lock only excludes the threads of this process. The flock() is taken second, on a descriptor opened lazily
 * (always under g_lock) and kept for the process lifetime. It is held while a job is in flight and dropped when
 * the job ends. flock() locks belong to the open file description, which a fork() child shares with its parent,
 * so the child closes its copy and reopens its own. The kernel drops the lock if the holder dies. */
#ifndef KECCAK_LOCKFILE_DEFAULT
#ifdef KECCAK_SIM
#define KECCAK_LOCKFILE_DEFAULT "/tmp/keccak_hw_sim.lock"
#else
#define KECCAK_LOCKFILE_DEFAULT "/run/keccak_hw.lock"
#endif
#endif
enum { LK_UNOPENED, LK_OPEN, LK_FAILED };
static int g_lk_state = LK_UNOPENED;
static int g_lk_fd = -1;
static int g_lk_held;           /* this process holds the accelerator (a job is in flight); protected by g_lock */
static int g_lk_flocked;        /* ... and with a real flock (not in single-owner mode) */
static pthread_once_t g_atfork_once = PTHREAD_ONCE_INIT;

static void lk_reset(void) {
    if (g_lk_fd >= 0) close(g_lk_fd);
    g_lk_fd = -1; g_lk_state = LK_UNOPENED; g_lk_held = 0; g_lk_flocked = 0;
}
static void atfork_child(void) {
    /* only the forking thread survives: g_lock may have been copied in a locked state */
    pthread_mutex_t fresh = PTHREAD_MUTEX_INITIALIZER;
    g_lock = fresh;
    lk_reset();                 /* closing our copy does not release the parent's lock */
}
static void atfork_register(void) { pthread_atfork(NULL, NULL, atfork_child); }

/* Caller holds g_lock and has already checked that no job of this process is in flight (a second flock() on the
 * same descriptor would succeed). KECCAK_OK = flock held, KECCAK_E_BUSY = held elsewhere or lock file unusable. */
static int lk_acquire(void) {
    if (pq_single_owner_cfg()) {          /* lifetime lock (hal/pq_percall.h): the in-process mutex is the per-call lock; another process / a forked child: software */
        if (!pq_owner_keccak_try(KECCAK_LOCKFILE_DEFAULT)) return KECCAK_E_BUSY;
        g_lk_held = 1; g_lk_flocked = 0; return KECCAK_OK;
    }
    if (g_lk_state == LK_UNOPENED) {
        pthread_once(&g_atfork_once, atfork_register);
        const char *path = getenv("KECCAK_LOCKFILE");
        if (!path || !*path) path = KECCAK_LOCKFILE_DEFAULT;
        g_lk_fd = open(path, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
        if (g_lk_fd < 0) {
            fprintf(stderr, "hal_keccak: cannot open lock file %s (%s); the FPGA is not used, software instead\n",
                    path, strerror(errno));
            g_lk_state = LK_FAILED;
        } else g_lk_state = LK_OPEN;
    }
    if (g_lk_state != LK_OPEN) return KECCAK_E_BUSY;
    int r;
    do r = flock(g_lk_fd, LOCK_EX | LOCK_NB); while (r < 0 && errno == EINTR);
    g_cnt.flock++;
    if (r != 0) return KECCAK_E_BUSY;
    g_lk_held = 1; g_lk_flocked = 1;
    return KECCAK_OK;
}
static void lk_release(void) {
    if (g_lk_held) { if (g_lk_flocked) { flock(g_lk_fd, LOCK_UN); g_cnt.flock++; } g_lk_held = 0; g_lk_flocked = 0; }
}

#ifdef KECCAK_SIM
/* ------------------------------------------------------------------ */
/* host simulation: same contract, no hardware                          */
/* Same locking as the real layer (mutex trylock + flock), so the HAL's busy/fallback    */
/* paths can be tested on a PC. KECCAK_SIM_DELAY_US keeps a job "in the accelerator".    */
/* ------------------------------------------------------------------ */
#include <time.h>
#include "keccak_sw.h"
static int g_open;
static int g_sim_busy;
static unsigned g_sim_lanes;
static unsigned long g_sim_delay_us;
static uint8_t g_sim_out[KECCAK_MAX_OUT_BYTES];

static void sim_delay(void) {
    if (!g_sim_delay_us) return;
    struct timespec ts = { (time_t)(g_sim_delay_us / 1000000), (long)(g_sim_delay_us % 1000000) * 1000 };
    nanosleep(&ts, NULL);
}

int keccak_hw_open(void) {
    pthread_mutex_lock(&g_lock);
    const char *e = getenv("KECCAK_SIM_DELAY_US");
    g_sim_delay_us = (e && *e) ? strtoul(e, NULL, 0) : 0;
    g_open = 1;
    pthread_mutex_unlock(&g_lock);
    return KECCAK_OK;
}
void keccak_hw_close(void) {
    pthread_mutex_lock(&g_lock);
    g_open = 0; g_sim_busy = 0; lk_release();
    pthread_mutex_unlock(&g_lock);
}
int keccak_hw_close_if_idle(void) {
    pthread_mutex_lock(&g_lock);
    if (g_sim_busy) { pthread_mutex_unlock(&g_lock); return KECCAK_E_BUSY; }
    g_open = 0; lk_release();
    pthread_mutex_unlock(&g_lock);
    return KECCAK_OK;
}
int  keccak_hw_is_open(void) { pthread_mutex_lock(&g_lock); int o = g_open; pthread_mutex_unlock(&g_lock); return o; }
int  keccak_hw_busy(void) { pthread_mutex_lock(&g_lock); int b = g_sim_busy; pthread_mutex_unlock(&g_lock); return b; }
size_t keccak_hw_max_input(void) { return (4u << 20) - OUT_AREA; }
uint32_t keccak_hw_reg_read(int b, unsigned o) { (void)b; (void)o; return 0; }
void keccak_hw_reg_write(int b, unsigned o, uint32_t v) { (void)b; (void)o; (void)v; }
void keccak_hw_dma_reset(void) {}
unsigned long keccak_hw_reg_bad_count(void) { return 0; }       /* simulation: no register access */
int  keccak_hw_core_reset(void) { return 1; }                 /* simulation: no core registers, nothing to reset */
int  keccak_hw_soft_reset_supported(void) { return 0; }
uint32_t keccak_hw_version(void) { return 0; }
int  keccak_hw_id_class(void) { return 2; }                    /* PQ_ID_ABSENT (board_config.h is not included in simulation) */
uintptr_t keccak_hw_buf_phys(void) { return 0; }

/* Caller holds g_lock. On KECCAK_OK the flock is held and the job's result is in `dst`. */
static int sim_start_nolock(int mode, const uint8_t *in, size_t inlen, unsigned out_lanes, uint8_t *dst) {
    if (!g_open) return KECCAK_E_NODEV;
    if (mode < 0 || mode >= KECCAK_NUM_MODES || inlen == 0 ||
        out_lanes < 1 || out_lanes > KECCAK_MAX_OUT_LANES) return KECCAK_E_ARG;
    if (inlen > keccak_hw_max_input()) return KECCAK_E_TOOBIG;
    if (g_sim_busy) return KECCAK_E_BUSY;
    if (lk_acquire() != KECCAK_OK) return KECCAK_E_BUSY;
    if (keccak_sw_hash(mode, in, inlen, dst, (size_t)out_lanes * 8) != 0) { lk_release(); return KECCAK_E_ARG; }
    sim_delay();
    return KECCAK_OK;
}

int keccak_hw_run(int mode, const uint8_t *in, size_t inlen,
                  uint8_t *out, unsigned out_lanes) {
    if (pthread_mutex_trylock(&g_lock) != 0) return KECCAK_E_BUSY;
    int rc = sim_start_nolock(mode, in, inlen, out_lanes, out);
    if (rc == KECCAK_OK) lk_release();
    pthread_mutex_unlock(&g_lock);
    return rc;
}

/* the "hardware" finishes instantly: the result is computed at start and held until finish */
int keccak_hw_start(int mode, const uint8_t *in, size_t inlen, unsigned out_lanes) {
    if (pthread_mutex_trylock(&g_lock) != 0) return KECCAK_E_BUSY;
    int rc = sim_start_nolock(mode, in, inlen, out_lanes, g_sim_out);
    if (rc == KECCAK_OK) { g_sim_lanes = out_lanes; g_sim_busy = 1; }
    pthread_mutex_unlock(&g_lock);
    return rc;
}
int keccak_hw_poll(void) {
    pthread_mutex_lock(&g_lock);
    int rc = g_sim_busy ? 1 : KECCAK_E_ARG;
    pthread_mutex_unlock(&g_lock);
    return rc;
}
int keccak_hw_finish(uint8_t *out) {
    pthread_mutex_lock(&g_lock);
    int rc = KECCAK_E_ARG;
    if (g_sim_busy) {
        memcpy(out, g_sim_out, (size_t)g_sim_lanes * 8);
        g_sim_busy = 0; lk_release();
        rc = KECCAK_OK;
    }
    pthread_mutex_unlock(&g_lock);
    return rc;
}

int keccak_hw_run_irq(int mode, const uint8_t *in, size_t inlen, uint8_t *out, unsigned out_lanes) { return keccak_hw_run(mode, in, inlen, out, out_lanes); }
int keccak_hw_start_irq(int mode, const uint8_t *in, size_t inlen, unsigned out_lanes) { return keccak_hw_start(mode, in, inlen, out_lanes); }
int keccak_hw_irq_available(void) { return 0; }
void keccak_hw_irq_get_stats(dma_irq_stats_t *out) { memset(out, 0, sizeof *out); }
void keccak_hw_irq_reset_for_test(int fd, unsigned poll_us, unsigned floor_ms, unsigned bytes_per_ms, void (*hook)(void *, int), void *hook_arg) {
    (void)fd; (void)poll_us; (void)floor_ms; (void)bytes_per_ms; (void)hook; (void)hook_arg;
}

#else
/* ------------------------------------------------------------------ */
/* real hardware                                                        */
/* ------------------------------------------------------------------ */
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <sys/mman.h>
#include "../hal/board_config.h"
#include "../hal/poll_model.h"

static volatile uint32_t *g_dma, *g_ip;
static int       g_msb = 1;     /* DMA is built with 64-bit addresses: write the *_MSB registers (board config; 32-bit has none) */
static uint8_t  *g_buf;
static uintptr_t g_phys;
static size_t    g_bufsize;
static int       g_open;
static int       g_dirty;       /* last transfer failed: recover before next */
static int       g_reset_pending;   /* opened, the DMA not reset yet: done by the first job, AFTER this process holds the engine's lock */
_Static_assert(KECCAK_ID_VALUE == PQ_KECCAK_ID_VALUE, "Keccak ID value differs between keccak_regs.h and board_config.h");
static pq_id_class_t g_kid_class = PQ_ID_ABSENT;   /* classified ID register, read once at open */
static uint32_t  g_kver;        /* VERSION register, read once at open */
static unsigned  g_timeout_ms = 500;
static int g_safe;              /* KECCAK_SAFE=1: old path (byte copies, every register write) */
static int g_cached;            /* the DMA buffer is mapped cacheable (cache maintenance + memcpy), decided at open */
static int g_sync_user;         /* cached mode: clean / invalidate with DC CVAC / CIVAC on the virtual addresses (hal/pq_percall.h), no sysfs */
static uint8_t *g_buf_uc;       /* cached mode: the uncached (write-combine) alias of the same buffer, NULL = none */
static size_t g_cutoff;         /* messages shorter than this use g_buf_uc and need no cache maintenance (0 = never) */
static int g_job_uc;            /* the job in flight uses g_buf_uc */
static pq_model_t g_model;      /* modelled job time, for the first look at the completion status */
static uint64_t g_job_t0;       /* start time of the job in flight (ns), 0 = not recorded */
static unsigned g_job_wait_us;  /* ... and how long to leave the status registers alone */
/* Memory poll (PQ_KECCAK_MEMPOLL=1): the last 8 bytes of the result area hold a marker before the job; the S2MM writes the result in order, so
 * the last word changing means the whole result is there. The CPU looks at that word (a cache-line invalidate + load, or a load from the
 * uncached alias) instead of reading DMASR over AXI-Lite (0.3-1 us each). Only the DMASR read, the S2MM LENGTH read and the MM2S wait are saved:
 * STATUS (overflow / FIFO) is still read, and a job that does not show the marker change within its budget (or whose result lane equals the
 * marker) goes through the full register path, so a collision costs time, never correctness. Every g_mp_audit_every-th call uses the register
 * path anyway. Needs user-space cache maintenance or the uncached alias (a sysfs syscall per look would defeat it). */
static int g_mp_env;                       /* PQ_KECCAK_MEMPOLL=1 */
static unsigned g_mp_audit_every = 256;    /* PQ_KECCAK_MEMPOLL_AUDIT (0 = never audit) */
static unsigned g_mp_audit_ctr;
static uint64_t g_mp_sentinel = 0xA55AC33C5AA5C33Cull;   /* tests change it */
static int g_job_mp;                       /* the job in flight is memory-polled */
static uint64_t g_job_mp_budget_ns;
/* Arm ahead (PQ_KECCAK_ARM_AHEAD=1, single owner only): after a job the S2MM LENGTH of the NEXT job is written at once (same lane count). A call
 * with the same lane count then skips that write; another lane count cancels the armed transfer (DMA channel reset). It moves one register write
 * from the start of a call to the end of the previous one: it saves latency only when there is idle time between calls, not CPU time. */
static int g_arm_env;
static int g_armed_lanes = -1;             /* S2MM is armed for this many lanes, -1 = not armed */
static int g_fd_sync_cpu = -1, g_fd_sync_dev = -1;   /* u-dma-buf sync_for_cpu / sync_for_device (cached mode only) */
static int g_prof;              /* KECCAK_PROFILE=1: per-phase timers, printed at close */
static uint64_t g_pns[4], g_pcalls;
static uint64_t g_pns_lock, g_pns_sync;   /* KECCAK_PROFILE=1: time in lk_acquire + lk_release (flock syscalls) and in cache maintenance; NOT part of the 4 phases above, which start after the lock is taken */
static int g_rs_ready;          /* DMA run bits + address registers programmed since last reset */
static dma_irq_t g_irq;         /* interrupt-driven completion (opt-in): this engine's UIO device */
static int g_irq_inited, g_irq_default;   /* KECCAK_IRQ=1 asked for it by default (read at open) */
static int g_dmacr_irq;         /* IOC_IrqEn is set in the cached S2MM_DMACR */
static int g_job_irq;           /* the job in flight waits for the interrupt */
static size_t g_job_bytes;      /* its size, for the sleep timeout */
static int g_clean;             /* last call left the core FIFO empty and overflow clear */
static int g_mode_c = -1, g_lanes_c = -1;   /* last MODE / OUT_LANES written */
static int g_busy;              /* a started job has not been finished yet */
static unsigned g_job_lanes;
static int g_job_prof;
static uint64_t g_job_p0, g_job_p1, g_job_p2;
static int g_wide = 1;          /* KECCAK_WIDE=0: 8-byte instead of 16-byte buffer accesses */

/* Every register access goes through these: the offset is checked against the window of the block it addresses (the core's repeats
 * every 0x20 bytes, so a wrong offset would silently hit a real register; see hal/reg_guard.h). A bad offset never touches the
 * hardware: a read gives 0xFFFFFFFF, a write does nothing, one line is logged once, and keccak_hw_reg_bad_count() counts. */
static pq_regguard_t g_kg_ip  = PQ_REGGUARD_INIT("hal_keccak core", KECCAK_CORE_WINDOW);
static pq_regguard_t g_kg_dma = PQ_REGGUARD_INIT("hal_keccak dma",  PQ_AXI_DMA_WINDOW);
static inline pq_regguard_t *kguard(volatile uint32_t *base) { return base == g_ip ? &g_kg_ip : &g_kg_dma; }
unsigned long keccak_hw_reg_bad_count(void) { return pq_regguard_count(&g_kg_ip) + pq_regguard_count(&g_kg_dma); }
static inline uint32_t rd(volatile uint32_t *base, unsigned off) {
    if (!pq_regguard_ok(kguard(base), off)) return PQ_REG_BAD_READ;
    g_cnt.reg_rd++;
    return base[off >> 2];
}
static inline void wr(volatile uint32_t *base, unsigned off, uint32_t v) {
    if (!pq_regguard_ok(kguard(base), off)) return;
    g_cnt.reg_wr++;
    base[off >> 2] = v;
    __sync_synchronize();
}
/* the same store without the barrier, for the start-up fast path that issues several writes and fences once afterwards */
static inline void wr_nb(volatile uint32_t *base, unsigned off, uint32_t v) {
    if (!pq_regguard_ok(kguard(base), off)) return;
    g_cnt.reg_wr++;
    base[off >> 2] = v;
}

/* The upper 32 address bits: only a DMA built with 64-bit addressing has these registers. */
static inline void wr_msb(unsigned off) {
    if (g_msb) wr(g_dma, off, 0);
}

uint32_t keccak_hw_reg_read(int block, unsigned off) {
    return rd(block ? g_ip : g_dma, off);
}
static int access_lock_locked(int *took);
static void access_unlock_locked(int took);
void keccak_hw_reg_write(int block, unsigned off, uint32_t v) {
    pthread_mutex_lock(&g_lock);
    int took;
    if (g_open && access_lock_locked(&took) == KECCAK_OK) {     /* never a write without the engine's lock */
        wr(block ? g_ip : g_dma, off, v);
        g_rs_ready = 0; g_clean = 0; g_mode_c = g_lanes_c = -1; g_dmacr_irq = 0; g_armed_lanes = -1;    /* caller may have changed anything */
        access_unlock_locked(took);
    }
    pthread_mutex_unlock(&g_lock);
}
uintptr_t keccak_hw_buf_phys(void) { return g_phys; }
size_t keccak_hw_max_input(void) { return g_bufsize > OUT_AREA ? g_bufsize - OUT_AREA : 0; }
int keccak_hw_is_open(void) { return g_open; }
int keccak_hw_busy(void) { pthread_mutex_lock(&g_lock); int b = g_busy; pthread_mutex_unlock(&g_lock); return b; }

static unsigned long env_ul(const char *name, unsigned long dflt) {
    const char *s = getenv(name);
    return (s && *s) ? strtoul(s, NULL, 0) : dflt;
}

static void *map_phys(int fd, uintptr_t phys, size_t len) {
    void *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)phys);
    return p == MAP_FAILED ? NULL : p;
}

/* The DMA buffer is mapped O_SYNC (uncached). glibc memcpy/memset use unaligned and
 * zero-fill instructions that fault (SIGBUS) on such memory, so only plain byte accesses
 * or naturally aligned 64-bit accesses are used on it. */
static inline uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static void buf_write_b(volatile uint8_t *dst, const uint8_t *src, size_t n) {
    for (size_t i = 0; i < n; i++) dst[i] = src[i];
}
static void buf_read_b(uint8_t *dst, const volatile uint8_t *src, size_t n) {
    for (size_t i = 0; i < n; i++) dst[i] = src[i];
}
static void buf_zero_b(volatile uint8_t *dst, size_t n) {
    for (size_t i = 0; i < n; i++) dst[i] = 0;
}

/* 64-bit variants; the buffer side must be 8-byte aligned, the other side may be anything */
static void buf_write_q(volatile uint8_t *dst, const uint8_t *src, size_t n) {
    if ((uintptr_t)dst & 7) { buf_write_b(dst, src, n); return; }
    size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        uint64_t v; memcpy(&v, src + i, 8);
        *(volatile uint64_t *)(dst + i) = v;
    }
    for (; i < n; i++) dst[i] = src[i];
}
static void buf_read_q(uint8_t *dst, const volatile uint8_t *src, size_t n) {
    if ((uintptr_t)src & 7) { buf_read_b(dst, src, n); return; }
    size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        uint64_t v = *(const volatile uint64_t *)(src + i);
        memcpy(dst + i, &v, 8);
    }
    for (; i < n; i++) dst[i] = src[i];
}
static void buf_zero_q(volatile uint8_t *dst, size_t n) {
    if ((uintptr_t)dst & 7) { buf_zero_b(dst, n); return; }
    size_t i = 0;
    for (; i + 8 <= n; i += 8) *(volatile uint64_t *)(dst + i) = 0;
    for (; i < n; i++) dst[i] = 0;
}

/* 16-byte variants (ldp/stp). Aligned pairs of 64-bit accesses are legal on Device memory. */
#if defined(__aarch64__)
static void buf_write_w(volatile uint8_t *dst, const uint8_t *src, size_t n) {
    if (!g_wide || ((uintptr_t)dst & 15)) { buf_write_q(dst, src, n); return; }
    size_t i = 0;
    for (; i + 16 <= n; i += 16) {
        uint64_t a, b; memcpy(&a, src + i, 8); memcpy(&b, src + i + 8, 8);
        __asm__ volatile("stp %0, %1, [%2]" :: "r"(a), "r"(b), "r"(dst + i) : "memory");
    }
    if (i < n) buf_write_q(dst + i, src + i, n - i);
}
static void buf_read_w(uint8_t *dst, const volatile uint8_t *src, size_t n) {
    if (!g_wide || ((uintptr_t)src & 15)) { buf_read_q(dst, src, n); return; }
    size_t i = 0;
    for (; i + 16 <= n; i += 16) {
        uint64_t a, b;
        __asm__ volatile("ldp %0, %1, [%2]" : "=&r"(a), "=&r"(b) : "r"(src + i) : "memory");
        memcpy(dst + i, &a, 8); memcpy(dst + i + 8, &b, 8);
    }
    if (i < n) buf_read_q(dst + i, src + i, n - i);
}
static void buf_zero_w(volatile uint8_t *dst, size_t n) {
    if (!g_wide || ((uintptr_t)dst & 15)) { buf_zero_q(dst, n); return; }
    size_t i = 0;
    for (; i + 16 <= n; i += 16)
        __asm__ volatile("stp xzr, xzr, [%0]" :: "r"(dst + i) : "memory");
    if (i < n) buf_zero_q(dst + i, n - i);
}
#else
#define buf_write_w buf_write_q
#define buf_read_w  buf_read_q
#define buf_zero_w  buf_zero_q
#endif

static int read_sysfs_ul(const char *name, const char *file, unsigned long *v) {
    char path[160], line[64];
    snprintf(path, sizeof path, KECCAK_UDMABUF_SYSFS "/%s/%s", name, file);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    if (!fgets(line, sizeof line, f)) { fclose(f); return -1; }
    fclose(f);
    *v = strtoul(line, NULL, 0);
    return 0;
}

/* ---- Buffer mode: uncached write-combine (the original mode) or cached ----
 * Uncached: /dev/udmabuf opened with O_SYNC; the CPU copies with 16-byte stp/ldp accesses (buf_*_w above), no cache maintenance.
 * Cached: opened WITHOUT O_SYNC, a Normal write-back cacheable mapping (u-dma-buf quirk-mmap on, as for the AES buffer:
 * docs/hw_runs/20261121_kr260_combined/k11). The DMA is not cache-coherent, so the driver cleans the message out of the CPU cache
 * before the DMA reads it and invalidates the result lines before the CPU reads them, through the u-dma-buf sync_for_device /
 * sync_for_cpu attributes; the copies are memcpy (safe on the cacheable mapping). The input area has no padding in this driver
 * (the DMA is given the exact byte count), so nothing but the message is written; the result area is not pre-zeroed (the S2MM
 * length check proves the result arrived and the invalidate drops whatever the CPU cache holds there).
 * KECCAK_DMA_CACHED=1 cached, 0 uncached, unset/empty the board's keccak_dma_cached_default, anything else ignored with a note. */
static int cached_decide(const pq_board_t *board, int *forced, char *why, size_t n) {
    const char *e = getenv("KECCAK_DMA_CACHED");
    *forced = 0;
    if (e && e[0] && !e[1] && (e[0] == '0' || e[0] == '1')) {
        *forced = 1;
        snprintf(why, n, "forced by KECCAK_DMA_CACHED=%c", e[0]);
        return e[0] == '1';
    }
    if (e && *e) {
        static _Atomic int noted;
        if (!atomic_exchange(&noted, 1))
            fprintf(stderr, "hal_keccak: ignoring KECCAK_DMA_CACHED=\"%s\" (0 or 1), the board default applies\n", e);
    }
    if (!board) { snprintf(why, n, "default: board unknown"); return 0; }
    snprintf(why, n, "default for board %s", board->name);
    return board->keccak_dma_cached_default != 0;
}
/* Printed when the cached mode is in use or was asked for / refused (the default uncached mode stays silent), and not again while
 * the line is the same, so the periodic re-probe of a dead FPGA does not repeat it. Caller holds g_lock. */
static char g_cmode_said[200];
static void cached_report(int cached, const char *why) {
    char line[200];
    snprintf(line, sizeof line, "hal_keccak: DMA buffer mode %s (%s)\n",
             cached ? "cached (memcpy copies, cache maintenance through u-dma-buf sync)" : "uncached write-combine (16-byte copies)", why);
    if (strcmp(line, g_cmode_said) == 0) return;
    memcpy(g_cmode_said, line, sizeof g_cmode_said);
    fputs(line, stderr);
}
/* u-dma-buf sync_for_* attribute: one combined value "0x" offset(32) | size(31:4) direction(3:2) trigger(0); directions 0
 * bidirectional, 1 to device, 2 from device. The range is widened to whole 64-byte cache lines (as hal/aes_gcm_dma.c does). */
static int sync_range(int fd, size_t off, size_t len, unsigned dir) {
    size_t end = (off + len + 63) & ~(size_t)63;
    if (end > g_bufsize) end = g_bufsize;
    off &= ~(size_t)63;
    char t[32];
    int n = snprintf(t, sizeof t, "0x%08X%08X", (uint32_t)off, (uint32_t)(((end - off) & 0xFFFFFFF0u) | (dir << 2) | 1u));
    return pwrite(fd, t, (size_t)n, 0) == n ? 0 : -1;
}
/* Clean the CPU cache over [off, off+len) of the cached mapping before the DMA reads it / drop it before the CPU reads the result:
 * user-space instructions (pq_percall.h) or the u-dma-buf attributes. 0 = ok. */
static int cache_clean_(size_t off, size_t len) {
    if (g_sync_user) { pq_cache_clean(g_buf + off, len); g_cnt.sync_user++; return 0; }
    g_cnt.sync_sys++;
    return sync_range(g_fd_sync_dev, off, len, 0);
}
static int cache_flush_(size_t off, size_t len) {
    if (g_sync_user) { pq_cache_flush(g_buf + off, len); g_cnt.sync_user++; return 0; }
    g_cnt.sync_sys++;
    return sync_range(g_fd_sync_cpu, off, len, 2);
}
/* the same with the KECCAK_PROFILE timer (cache maintenance is reported separately from the four phases) */
static int cache_clean(size_t off, size_t len) { if (!g_prof) return cache_clean_(off, len); uint64_t t0 = now_ns(); int r = cache_clean_(off, len); g_pns_sync += now_ns() - t0; return r; }
static int cache_flush(size_t off, size_t len) { if (!g_prof) return cache_flush_(off, len); uint64_t t0 = now_ns(); int r = cache_flush_(off, len); g_pns_sync += now_ns() - t0; return r; }
static void sync_fds_close(void) {
    if (g_fd_sync_cpu >= 0) close(g_fd_sync_cpu);
    if (g_fd_sync_dev >= 0) close(g_fd_sync_dev);
    g_fd_sync_cpu = g_fd_sync_dev = -1;
}

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static void dump_regs(const char *why) {
    snprintf(g_err, sizeof g_err,
        "%s | MM2S CR=%08x SR=%08x | S2MM CR=%08x SR=%08x LEN=%u | "
        "KEC MODE=%u OUT=%u STATUS=%08x",
        why, rd(g_dma, DMA_MM2S_DMACR), rd(g_dma, DMA_MM2S_DMASR),
        rd(g_dma, DMA_S2MM_DMACR), rd(g_dma, DMA_S2MM_DMASR),
        rd(g_dma, DMA_S2MM_LENGTH),
        rd(g_ip, KECCAK_REG_MODE), rd(g_ip, KECCAK_REG_OUT_LANES),
        rd(g_ip, KECCAK_REG_STATUS));
}

/* Caller holds g_lock AND the engine's cross-process lock (lifetime lock or per-call flock): a process that does not hold it must
 * never write a register of the engine, a reset least of all (it would abort the holder's job in flight). */
static void dma_reset_locked(void) {
    g_reset_pending = 0;
    wr(g_dma, DMA_MM2S_DMACR, DMACR_RESET);
    wr(g_dma, DMA_S2MM_DMACR, DMACR_RESET);
    g_rs_ready = 0; g_clean = 0; g_mode_c = g_lanes_c = -1; g_dmacr_irq = 0; g_armed_lanes = -1;
    uint64_t t0 = now_ms();
    while ((rd(g_dma, DMA_MM2S_DMACR) & DMACR_RESET) ||
           (rd(g_dma, DMA_S2MM_DMACR) & DMACR_RESET)) {
        if (now_ms() - t0 > g_timeout_ms) break;
    }
    wr(g_dma, DMA_MM2S_DMASR, DMASR_IRQ_CLEAR);
    wr(g_dma, DMA_S2MM_DMASR, DMASR_IRQ_CLEAR);
}

/* Core soft reset, caller holds g_lock. Gated: only when the ID register read MATCH AND VERSION bit 0 (soft reset present)
 * is set, else nothing is written (on an old bitstream CTRL/ID/VERSION may alias real registers). One FULL 32-bit write of
 * bit 0 to CTRL, then poll CTRL bit 0 until it reads 0, at most KECCAK_SRESET_TIMEOUT_MS (10 ms: the reset finishes in a
 * few clock cycles, microseconds, so 10 ms is >1000x margin yet short enough that a dead core does not stall a failed job
 * for the full transfer timeout). MODE / OUT_LANES / SCRATCH are kept by the hardware, so the MODE and OUT_LANES caches
 * (g_mode_c, g_lanes_c) are deliberately NOT invalidated here; g_rs_ready / g_dmacr_irq (DMA state) are not touched either.
 * 0 = done, 1 = skipped (not gated in), KECCAK_E_SRESET = timeout. */
static int soft_reset_ok(void) { return g_kid_class == PQ_ID_MATCH && (g_kver & KECCAK_VERSION_SOFT_RESET); }
static int core_reset_locked(void) {
    if (!soft_reset_ok()) return 1;
    wr(g_ip, KECCAK_REG_CTRL, KECCAK_CTRL_SOFT_RESET);
    uint64_t t0 = now_ms();
    while (rd(g_ip, KECCAK_REG_CTRL) & KECCAK_CTRL_SOFT_RESET) {
        if (now_ms() - t0 > KECCAK_SRESET_TIMEOUT_MS) {
            snprintf(g_err, sizeof g_err, "core soft reset did not complete: CTRL bit 0 still set after %u ms", KECCAK_SRESET_TIMEOUT_MS);
            return KECCAK_E_SRESET;
        }
    }
    return 0;
}

/* Recovery after a failed or hung job, caller holds g_lock. Order matters: (a) reset the DMA, BOTH channels, waiting for the
 * reset bits to clear (a running DMA would feed old data into a freshly reset core), (b) clear the DMA interrupt status
 * (both done inside keccak_hw_dma_reset), (c) the core soft reset if gated in, polled until done, (d) clear the sticky
 * overflow bit. KECCAK_OK, or KECCAK_E_SRESET (the caller keeps g_dirty set and fails the job: hal_keccak falls back to
 * software and re-probes later). */
static int recover_locked(void) {
    dma_reset_locked();
    int rc = core_reset_locked();
    if (rc < 0) return rc;
    wr(g_ip, KECCAK_REG_STATUS, KECCAK_ST_OVERFLOW);
    return KECCAK_OK;
}

/* The engine's cross-process lock for a register access outside a job (diagnostics, keccak_board_test). Caller holds g_lock.
 * KECCAK_OK: held (*took = 1 if taken here, release with lk_release() after the access); KECCAK_E_BUSY: another process holds it,
 * nothing may be written. */
static int access_lock_locked(int *took) {
    *took = 0;
    if (g_lk_held) return KECCAK_OK;                   /* this process already holds it (a job in flight, or the lifetime lock with g_lk_held set) */
    int rc = lk_acquire();
    if (rc != KECCAK_OK) {
        snprintf(g_err, sizeof g_err, "the Keccak engine is held by another process (or the lock file is unusable): no register was written");
        return rc;
    }
    *took = 1;
    return KECCAK_OK;
}
static void access_unlock_locked(int took) { if (took && !g_busy) lk_release(); }

void keccak_hw_dma_reset(void) {
    pthread_mutex_lock(&g_lock);
    int took;
    if (g_open && access_lock_locked(&took) == KECCAK_OK) { dma_reset_locked(); access_unlock_locked(took); }
    pthread_mutex_unlock(&g_lock);
}

int keccak_hw_core_reset(void) {
    pthread_mutex_lock(&g_lock);
    int rc = KECCAK_E_NODEV, took;
    if (g_open) {
        rc = access_lock_locked(&took);
        if (rc == KECCAK_OK) { rc = core_reset_locked(); access_unlock_locked(took); }
    }
    pthread_mutex_unlock(&g_lock);
    return rc;
}
int keccak_hw_soft_reset_supported(void) { pthread_mutex_lock(&g_lock); int r = g_open && soft_reset_ok(); pthread_mutex_unlock(&g_lock); return r; }
uint32_t keccak_hw_version(void) { pthread_mutex_lock(&g_lock); uint32_t v = g_kver; pthread_mutex_unlock(&g_lock); return v; }
int keccak_hw_id_class(void) { pthread_mutex_lock(&g_lock); int c = g_kid_class; pthread_mutex_unlock(&g_lock); return c; }

/* Caller holds g_lock. */
static void close_locked(void) {
    if (g_open) {
        if (g_prof && g_pcalls)
            fprintf(stderr, "keccak_hw profile (%s path): %llu calls, avg us/call: "
                    "checks+copy_in %.2f  start_regs %.2f  wait %.2f  finish+copy_out %.2f | outside those phases: lock+unlock %.2f "
                    "(flock syscalls unless single owner)  cache-maintenance %.2f (counted inside the phases)\n",
                    g_safe ? "safe" : "fast", (unsigned long long)g_pcalls,
                    g_pns[0] / 1e3 / g_pcalls, g_pns[1] / 1e3 / g_pcalls,
                    g_pns[2] / 1e3 / g_pcalls, g_pns[3] / 1e3 / g_pcalls, g_pns_lock / 1e3 / g_pcalls, g_pns_sync / 1e3 / g_pcalls);
        g_pns_lock = g_pns_sync = 0;
        if (g_cnt.mem_rd || g_cnt.mp_fallbacks)
            fprintf(stderr, "hal_keccak: memory poll: %lu marker loads, mp_fallbacks=%lu (polls that ran out of budget and took the register path)\n", g_cnt.mem_rd, g_cnt.mp_fallbacks);
        g_kid_class = PQ_ID_ABSENT; g_kver = 0;       /* re-read at the next open */
        if (g_dma) munmap((void *)g_dma, KECCAK_MAP_SIZE);
        if (g_ip)  munmap((void *)g_ip,  KECCAK_MAP_SIZE);
        if (g_buf) munmap(g_buf, g_bufsize);
        if (g_buf_uc) munmap(g_buf_uc, g_bufsize);
        g_dma = g_ip = NULL; g_buf = NULL; g_buf_uc = NULL; g_open = 0; g_busy = 0;
        sync_fds_close(); g_cached = 0; g_sync_user = 0; g_cutoff = 0; g_armed_lanes = -1;
    }
    lk_release();
}

void keccak_hw_close(void) {
    pthread_mutex_lock(&g_lock);
    close_locked();
    pthread_mutex_unlock(&g_lock);
}

int keccak_hw_close_if_idle(void) {
    pthread_mutex_lock(&g_lock);
    if (g_busy) { pthread_mutex_unlock(&g_lock); return KECCAK_E_BUSY; }   /* checked and closed under one lock hold */
    close_locked();
    pthread_mutex_unlock(&g_lock);
    return KECCAK_OK;
}

int keccak_hw_open(void) {
    pthread_mutex_lock(&g_lock);
    if (g_open) { pthread_mutex_unlock(&g_lock); return KECCAK_OK; }

    int rc = KECCAK_E_NODEV;
    int memfd = -1, bfd = -1;
    int cached = 0, cforced = 0;
    char cwhy[160] = "";
    g_timeout_ms = (unsigned)env_ul("KECCAK_TIMEOUT_MS", 500);
    g_safe = env_ul("KECCAK_SAFE", 0) != 0;
    g_prof = env_ul("KECCAK_PROFILE", 0) != 0;
    g_wide = env_ul("KECCAK_WIDE", 1) != 0;
    g_irq_default = env_ul("KECCAK_IRQ", 0) == 1;
    {   /* PQ_KECCAK_MEMPOLL=0|1 wins; unset = the preset's default (on for kr260_combined) */
        const char *mpe = getenv("PQ_KECCAK_MEMPOLL"); const pq_board_t *mpb = pq_board_get();
        g_mp_env = (mpe && *mpe) ? (mpe[0] == '1' && !mpe[1]) : (mpb && mpb->keccak_mempoll_default && pq_percall_new());
    }
    g_mp_audit_every = (unsigned)env_ul("PQ_KECCAK_MEMPOLL_AUDIT", 256);
    g_arm_env = env_ul("PQ_KECCAK_ARM_AHEAD", 0) == 1;
    g_mp_audit_ctr = 0; g_armed_lanes = -1;
    g_busy = 0;
    g_pns[0] = g_pns[1] = g_pns[2] = g_pns[3] = 0; g_pcalls = 0; g_pns_lock = g_pns_sync = 0;

    /* Board config first: no /dev/mem, no mapping, no register access unless the addresses are known. */
    const pq_board_t *board = pq_board_get();
    unsigned long dma_base = 0, ip_base = 0;
    if (pq_keccak_bases(board, &dma_base, &ip_base, g_err, sizeof g_err) != 0) goto out;
    g_msb = board->dma_addr_bits > 32;
    cached = cached_decide(board, &cforced, cwhy, sizeof cwhy);
    if (cached && g_safe) {                       /* KECCAK_SAFE=1 is the old byte-copy path: it never does cache maintenance */
        cached = 0;
        snprintf(cwhy, sizeof cwhy, "KECCAK_SAFE=1 uses the uncached buffer");
        if (cforced) cached_report(0, cwhy);
    }

    memfd = open("/dev/mem", O_RDWR | O_SYNC | O_CLOEXEC);
    if (memfd < 0) {
        snprintf(g_err, sizeof g_err, "open /dev/mem: %s (run as root?)", strerror(errno));
        goto out;
    }
    g_dma = map_phys(memfd, dma_base, KECCAK_MAP_SIZE);
    g_ip  = map_phys(memfd, ip_base,  KECCAK_MAP_SIZE);
    if (!g_dma || !g_ip) {
        snprintf(g_err, sizeof g_err, "mmap registers failed (bitstream loaded? base %#lx/%#lx)",
                 dma_base, ip_base);
        goto out;
    }

    /* DMA buffer: u-dma-buf first, /dev/mem region as fallback */
    unsigned long phys = 0, size = 0;
    const char *ud = pq_keccak_udmabuf(board);
    if (!getenv("KECCAK_PHYS_BASE") &&
        read_sysfs_ul(ud, "phys_addr", &phys) == 0 &&
        read_sysfs_ul(ud, "size", &size) == 0) {
        char dev[96];
        snprintf(dev, sizeof dev, "/dev/%s", ud);
        unsigned long smode = 99;
        int user_sync = cached && pq_cache_user();       /* user-space DC CVAC / CIVAC instead of the sync_for_* attributes */
        if (cached) {                       /* needs sync_mode 0..2 (cacheable without O_SYNC) and, for the sysfs method, the two sync_for_* attributes */
            const char *nope = NULL;
            if (read_sysfs_ul(ud, "sync_mode", &smode) != 0 || smode > 2) nope = "sync_mode is not 0, 1 or 2";
            else if (!user_sync) {
                char sp[128];
                snprintf(sp, sizeof sp, KECCAK_UDMABUF_SYSFS "/%s/sync_for_cpu", ud);
                g_fd_sync_cpu = open(sp, O_WRONLY | O_CLOEXEC);
                snprintf(sp, sizeof sp, KECCAK_UDMABUF_SYSFS "/%s/sync_for_device", ud);
                g_fd_sync_dev = open(sp, O_WRONLY | O_CLOEXEC);
                if (g_fd_sync_cpu < 0 || g_fd_sync_dev < 0) nope = "sync_for_cpu/sync_for_device cannot be opened";
            }
            if (nope) {
                sync_fds_close();
                if (cforced) {
                    snprintf(g_err, sizeof g_err, "KECCAK_DMA_CACHED=1 but %s (" KECCAK_UDMABUF_SYSFS "/%s)", nope, ud);
                    goto out;
                }
                cached = 0;                 /* chosen only by the board default: fall back to uncached */
                snprintf(cwhy, sizeof cwhy, "default for board %s, but %s: falling back to uncached", board->name, nope);
                cached_report(0, cwhy);
            }
        }
        bfd = open(dev, O_RDWR | O_CLOEXEC | (cached ? 0 : O_SYNC));   /* O_SYNC => uncached mapping */
        if (bfd < 0) {
            snprintf(g_err, sizeof g_err, "open %s: %s", dev, strerror(errno));
            goto out;
        }
        g_buf = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, bfd, 0);
        if (g_buf == MAP_FAILED) g_buf = NULL;
        g_sync_user = cached && user_sync;
        g_cutoff = cached ? pq_small_uncached_bytes(board->small_uncached_below_bytes) : 0;
        if (g_buf && g_cutoff && (smode == 1 || smode == 2)) {   /* the uncached alias of the same memory, for small messages (no sync needed there) */
            int ufd = open(dev, O_RDWR | O_CLOEXEC | O_SYNC);
            void *u = ufd < 0 ? MAP_FAILED : mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, ufd, 0);
            if (ufd >= 0) close(ufd);
            g_buf_uc = (u == MAP_FAILED) ? NULL : (uint8_t *)u;
            if (!g_buf_uc) g_cutoff = 0;
        } else g_cutoff = 0;
    } else {
        if (cached) {                       /* the /dev/mem region is always mapped uncached (O_SYNC) and has no sync attributes */
            if (cforced) {
                snprintf(g_err, sizeof g_err, "KECCAK_DMA_CACHED=1 needs the u-dma-buf buffer /dev/%s, not the /dev/mem region (KECCAK_PHYS_BASE)", ud);
                goto out;
            }
            cached = 0;
            snprintf(cwhy, sizeof cwhy, "default for board %s, but the buffer is a /dev/mem region: uncached", board->name);
            cached_report(0, cwhy);
        }
        phys = env_ul("KECCAK_PHYS_BASE", 0);
        size = env_ul("KECCAK_PHYS_SIZE", 0);
        if (!phys || !size) {
            snprintf(g_err, sizeof g_err,
                     "no DMA buffer: /sys/class/u-dma-buf/%s missing and KECCAK_PHYS_BASE unset", ud);
            goto out;
        }
        g_buf = map_phys(memfd, phys, size);
    }
    if (!g_buf) { snprintf(g_err, sizeof g_err, "mmap DMA buffer failed"); goto out; }
    if (phys + size > KECCAK_DMA_ADDR_LIMIT || size <= OUT_AREA) {
        snprintf(g_err, sizeof g_err,
                 "DMA buffer %#lx+%#lx unusable: must be <2GB and > %u bytes",
                 phys, size, OUT_AREA);
        goto out;
    }
    g_phys = phys; g_bufsize = size;
    g_model = pq_model_keccak(board);
    g_cached = cached;
    if (cached || cforced) cached_report(cached, cwhy);

    /* ID and VERSION, read once (reads are harmless). The class gates the core soft reset; reporting is warn-only and only
     * when pq_id_check_mode() says warn (default: warn on the combined presets, off elsewhere; PQ_ID_CHECK wins). Never refuses to open. */
    {
        uint32_t id = rd(g_ip, KECCAK_REG_ID);
        g_kver = rd(g_ip, KECCAK_REG_VERSION);
        g_kid_class = pq_keccak_id_classify(id);
        if (pq_id_check_mode() == 1) pq_keccak_id_report(id, g_kver);
    }
    /* No register write here: this process may not hold the engine (another process's job may be in flight). The DMA reset the
     * open used to do is done by the first job, after lk_acquire() (g_reset_pending); until then the cached register state is unknown. */
    g_rs_ready = 0; g_clean = 0; g_mode_c = g_lanes_c = -1; g_dmacr_irq = 0; g_armed_lanes = -1;
    g_reset_pending = 1;
    g_dirty = 0;
    g_open = 1;
    rc = KECCAK_OK;
out:
    if (rc != KECCAK_OK) {
        if (g_dma) munmap((void *)g_dma, KECCAK_MAP_SIZE);
        if (g_ip)  munmap((void *)g_ip,  KECCAK_MAP_SIZE);
        g_dma = g_ip = NULL; g_buf = NULL; g_buf_uc = NULL;
        sync_fds_close(); g_cached = 0; g_sync_user = 0; g_cutoff = 0;
    }
    if (bfd >= 0) close(bfd);       /* mappings stay valid */
    if (memfd >= 0) close(memfd);
    pthread_mutex_unlock(&g_lock);
    return rc;
}

/* Cancel an armed S2MM transfer (PQ_KECCAK_ARM_AHEAD): reset that channel and forget the cached DMA set-up. */
static void s2mm_disarm(void) {
    g_cnt.arm_resets++;
    wr(g_dma, DMA_S2MM_DMACR, DMACR_RESET);
    uint64_t t0 = now_ms();
    while ((rd(g_dma, DMA_S2MM_DMACR) & DMACR_RESET) && now_ms() - t0 <= g_timeout_ms) ;
    wr(g_dma, DMA_S2MM_DMASR, DMASR_IRQ_CLEAR);
    g_rs_ready = 0; g_dmacr_irq = 0; g_armed_lanes = -1;
}

/* Drain whatever is left in the output FIFO through S2MM. */
static int drain_fifo(void) {
    uint32_t st = rd(g_ip, KECCAK_REG_STATUS);
    for (int tries = 0; tries < 4 && (st & KECCAK_ST_NOT_EMPTY); tries++) {
        unsigned lanes = KECCAK_ST_LEVEL(st);
        if (lanes == 0) break;
        wr(g_dma, DMA_S2MM_DMACR, DMACR_RS);
        wr(g_dma, DMA_S2MM_DA, (uint32_t)(g_phys + g_bufsize - OUT_AREA));
        wr_msb(DMA_S2MM_DA_MSB);
        wr(g_dma, DMA_S2MM_LENGTH, lanes * 8u);
        uint64_t t0 = now_ms();
        while (!(rd(g_dma, DMA_S2MM_DMASR) & (DMASR_IOC_IRQ | DMASR_ERRORS)))
            if (now_ms() - t0 > g_timeout_ms) break;
        wr(g_dma, DMA_S2MM_DMASR, DMASR_IRQ_CLEAR);
        st = rd(g_ip, KECCAK_REG_STATUS);
    }
    return (st & KECCAK_ST_NOT_EMPTY) ? KECCAK_E_STALE : KECCAK_OK;
}

static int wait_ioc(unsigned sr_off, const char *what) {
    uint64_t t0 = now_ms();
    for (unsigned n = 0;; n++) {
        uint32_t sr = rd(g_dma, sr_off);
        if (sr & DMASR_ERRORS) { dump_regs(what); return KECCAK_E_DMA; }
        if (sr & DMASR_IOC_IRQ) return KECCAK_OK;
        if (!(n & 63) && now_ms() - t0 > g_timeout_ms) { dump_regs(what); return KECCAK_E_TIMEOUT; }
    }
}

static uint32_t irq_status(void *c) { (void)c; return rd(g_dma, DMA_S2MM_DMASR); }
static void irq_clear_ioc(void *c) { (void)c; wr(g_dma, DMA_S2MM_DMASR, DMASR_IOC_IRQ); }   /* bit 12 only, write 1 to clear */

/* Completion of the job in flight: polling (default), or short poll + sleep on the UIO interrupt. The interrupt
 * status is cleared by finish_core's write of DMASR_IRQ_CLEAR afterwards. */
static int wait_done(const char *what) {
    if (!g_job_irq) return wait_ioc(DMA_S2MM_DMASR, what);
    dma_irq_set_job(&g_irq, g_job_bytes - (size_t)g_job_lanes * 8, (size_t)g_job_lanes * 8);   /* the poll-window strategies predict from this */
    int w = dma_irq_wait(&g_irq, irq_status, NULL, g_job_bytes);
    if (w >= 0) return KECCAK_OK;
    dump_regs(what);
    return w == DMA_IRQ_ERR ? KECCAK_E_DMA : KECCAK_E_TIMEOUT;
}

/* Attach this engine's UIO device on first use (caller holds g_lock). NULL = none (reason in g_err). */
static dma_irq_t *irq_get(void) {
    if (!g_irq_inited) { dma_irq_init(&g_irq); g_irq_inited = 1; }
    g_irq.clear = irq_clear_ioc; g_irq.clear_ctx = NULL;       /* level line: clear before every re-enable (dma_irq.h) */
    if (g_irq.fd < 0) {
        char why[200];
        const pq_board_t *b = pq_board_get();
        if (dma_irq_attach(&g_irq, b ? pq_keccak_uio(b) : NULL, why, sizeof why) != 0) {
            snprintf(g_err, sizeof g_err, "interrupt mode unavailable: %s", why);
            static int warned;
            if (!warned) { warned = 1; fprintf(stderr, "hal_keccak: %s\n", g_err); }
            return NULL;
        }
    }
    if (!g_irq.model.valid) g_irq.model = pq_model_keccak(pq_board_get());     /* PQ_POLL_MODE strategies (hal/pollwin.h) */
    return &g_irq;
}

/* original path, kept for A/B timing and as a fallback: KECCAK_SAFE=1 */
static int run_safe(int mode, const uint8_t *in, size_t inlen,
                    uint8_t *out, unsigned out_lanes) {
    if (mode < 0 || mode >= KECCAK_NUM_MODES || inlen == 0 ||
        out_lanes < 1 || out_lanes > KECCAK_MAX_OUT_LANES) return KECCAK_E_ARG;

    if (pthread_mutex_trylock(&g_lock) != 0) return KECCAK_E_BUSY;
    int rc, locked = 0;
    uint64_t p0 = g_prof ? now_ns() : 0, p1 = 0, p2 = 0, p3 = 0;
    if (!g_open) { rc = KECCAK_E_NODEV; goto done; }
    if (inlen > keccak_hw_max_input()) { rc = KECCAK_E_TOOBIG; goto done; }
    if ((rc = lk_acquire()) != KECCAK_OK) goto done;       /* another process owns the accelerator */
    locked = 1;

    if (g_reset_pending && !g_dirty) dma_reset_locked();  /* the open's DMA reset, now that the engine is ours (recovery below does it too) */
    if (g_dirty) {                       /* recover from an earlier failure: DMA reset, then the core soft reset */
        if ((rc = recover_locked()) != KECCAK_OK) { dump_regs("core soft reset"); goto done; }   /* g_dirty stays set */
        g_dirty = 0;
    }
    if (rd(g_ip, KECCAK_REG_STATUS) & KECCAK_ST_NOT_EMPTY) {
        if ((rc = drain_fifo()) != KECCAK_OK) {
            dump_regs("stale output FIFO");
            g_dirty = 1;
            goto done;
        }
    }
    wr(g_ip, KECCAK_REG_STATUS, KECCAK_ST_OVERFLOW);   /* clear sticky overflow */

    size_t out_off = g_bufsize - OUT_AREA;
    size_t out_bytes = (size_t)out_lanes * 8;
    uint32_t in_pa  = (uint32_t)g_phys;
    uint32_t out_pa = (uint32_t)(g_phys + out_off);

    buf_write_b(g_buf, in, inlen);
    buf_zero_b(g_buf + out_off, out_bytes);
    __sync_synchronize();
    if (g_prof) p1 = now_ns();

    wr(g_ip, KECCAK_REG_MODE, (uint32_t)mode);
    wr(g_ip, KECCAK_REG_OUT_LANES, out_lanes);

    /* arm the receive side first so the output FIFO can never overflow */
    wr(g_dma, DMA_S2MM_DMACR, DMACR_RS);
    wr(g_dma, DMA_S2MM_DA, out_pa);
    wr_msb(DMA_S2MM_DA_MSB);
    wr(g_dma, DMA_S2MM_LENGTH, (uint32_t)out_bytes);

    wr(g_dma, DMA_MM2S_DMACR, DMACR_RS);
    wr(g_dma, DMA_MM2S_SA, in_pa);
    wr_msb(DMA_MM2S_SA_MSB);
    wr(g_dma, DMA_MM2S_LENGTH, (uint32_t)inlen);
    if (g_prof) p2 = now_ns();

    if ((rc = wait_ioc(DMA_S2MM_DMASR, "S2MM wait")) != KECCAK_OK) { g_dirty = 1; goto done; }
    if ((rc = wait_ioc(DMA_MM2S_DMASR, "MM2S wait")) != KECCAK_OK) { g_dirty = 1; goto done; }
    if (g_prof) p3 = now_ns();

    uint32_t got = rd(g_dma, DMA_S2MM_LENGTH);
    wr(g_dma, DMA_MM2S_DMASR, DMASR_IRQ_CLEAR);
    wr(g_dma, DMA_S2MM_DMASR, DMASR_IRQ_CLEAR);

    if (got != out_bytes) {
        dump_regs("short S2MM transfer");
        g_dirty = 1; rc = KECCAK_E_LEN; goto done;
    }
    if (rd(g_ip, KECCAK_REG_STATUS) & KECCAK_ST_OVERFLOW) {
        dump_regs("core output FIFO overflow");
        g_dirty = 1; rc = KECCAK_E_OVERFLOW; goto done;
    }
    __sync_synchronize();
    buf_read_b(out, g_buf + out_off, out_bytes);
    rc = KECCAK_OK;
    if (g_prof) {
        uint64_t p4 = now_ns();
        g_pns[0] += p1 - p0; g_pns[1] += p2 - p1; g_pns[2] += p3 - p2; g_pns[3] += p4 - p3;
        g_pcalls++;
    }
done:
    if (locked) lk_release();
    pthread_mutex_unlock(&g_lock);
    return rc;
}

/* Fast path. Differences from run_safe, all of them skipping work that cannot change:
 *  - the DMA run bits and the (constant) source/destination addresses are written once
 *    after a reset, not on every call; a transfer only needs its LENGTH register written
 *  - MODE / OUT_LANES are written only when they differ from the last call
 *  - the stale-FIFO check and overflow clear are skipped when the previous call ended
 *    with an empty FIFO and no overflow (that call's final STATUS read proves it)
 *  - one barrier before the start instead of one after every register write: the register
 *    mapping is Device-nGnRnE, so those writes already arrive in program order
 *  - 16-byte (ldp/stp) accesses to the DMA buffer; KECCAK_WIDE=0 falls back to 8-byte ones
 *  - only the S2MM completion is polled: the core cannot produce output before the whole
 *    message was streamed in, so MM2S is done by then (its status is only read on errors)
 *
 * start_nolock / finish_nolock are the two halves of a call; keccak_hw_run runs both under
 * one lock hold, keccak_hw_start / keccak_hw_finish expose them for asynchronous use.
 */
/* irq_req: 0 = poll, 1 = interrupt (KECCAK_E_NODEV if there is no UIO device), 2 = as KECCAK_IRQ says (falls back to
 * polling if the device is missing) */
static int start_core(int mode, const uint8_t *in, size_t inlen,
                      unsigned out_lanes, int prof, int irq_req) {
    int rc;
    if (mode < 0 || mode >= KECCAK_NUM_MODES || inlen == 0 ||
        out_lanes < 1 || out_lanes > KECCAK_MAX_OUT_LANES) return KECCAK_E_ARG;
    if (!g_open) return KECCAK_E_NODEV;
    if (inlen > keccak_hw_max_input()) return KECCAK_E_TOOBIG;
    if (g_busy) return KECCAK_E_BUSY;
    uint64_t tl = g_prof ? now_ns() : 0;
    rc = lk_acquire();                                   /* another process owns the accelerator, unless single owner */
    if (g_prof) g_pns_lock += now_ns() - tl;
    if (rc != KECCAK_OK) return rc;

    g_job_prof = prof && g_prof;
    uint64_t p0 = g_job_prof ? now_ns() : 0;

    if (g_reset_pending && !g_dirty) dma_reset_locked();  /* the open's DMA reset, now that the engine is ours (recovery below does it too) */
    if (g_dirty) {                       /* recover from an earlier failure: DMA reset, then the core soft reset */
        if ((rc = recover_locked()) != KECCAK_OK) { dump_regs("core soft reset"); return rc; }   /* g_dirty stays set */
        g_dirty = 0;
    }
    if (!g_clean) {
        if (g_armed_lanes >= 0) s2mm_disarm();           /* the drain programs S2MM itself */
        if (rd(g_ip, KECCAK_REG_STATUS) & KECCAK_ST_NOT_EMPTY) {
            if ((rc = drain_fifo()) != KECCAK_OK) {
                dump_regs("stale output FIFO");
                g_dirty = 1;
                return rc;
            }
        }
        wr(g_ip, KECCAK_REG_STATUS, KECCAK_ST_OVERFLOW);
    }
    g_clean = 0;

    int use_irq = irq_req == 1 || (irq_req == 2 && g_irq_default);
    if (use_irq && !irq_get()) {
        if (irq_req == 1) return KECCAK_E_NODEV;
        use_irq = 0;                                    /* asked for by default only: keep polling */
    }
    /* armed ahead by the previous call: reusable only for the same lane count, and not for the interrupt path (its DMACR differs) */
    int arm_hit = 0;
    if (g_armed_lanes >= 0) {
        if (g_arm_env && pq_owner_keccak_try(KECCAK_LOCKFILE_DEFAULT) && !use_irq && g_armed_lanes == (int)out_lanes) arm_hit = 1;
        else s2mm_disarm();
    }
    g_armed_lanes = -1;                                  /* an armed transfer is consumed by this job */

    size_t out_off = g_bufsize - OUT_AREA;
    size_t out_bytes = (size_t)out_lanes * 8;

    g_job_uc = g_cached && g_buf_uc && inlen < g_cutoff;   /* a small message: the uncached alias, no cache maintenance at all */
    if (g_cached && !g_job_uc) {                        /* memcpy; clean the message out of the CPU cache before the DMA reads it */
        memcpy(g_buf, in, inlen);
        __sync_synchronize();
        if (cache_clean(0, inlen) != 0) {
            snprintf(g_err, sizeof g_err, "cache clean (u-dma-buf sync_for_device) failed: %s", strerror(errno));
            return KECCAK_E_DMA;                        /* nothing was started */
        }
    } else {
        uint8_t *b = g_job_uc ? g_buf_uc : g_buf;
        buf_write_w(b, in, inlen);
        buf_zero_w(b + out_off, out_bytes);
        __sync_synchronize();
    }
    g_job_mp = 0; g_job_mp_budget_ns = 0;
    if (g_mp_env && !use_irq && out_bytes >= 8 && (g_job_uc || !g_cached || g_sync_user) &&
        !(g_mp_audit_every && ++g_mp_audit_ctr >= g_mp_audit_every)) {
        /* marker in the last word of the result: the job must overwrite it. Cached mapping: the marker is WRITTEN BACK to memory now (clean),
         * so it can never be written back over the DMA's result later. */
        uint8_t *mb = (g_job_uc ? g_buf_uc : g_buf) + out_off + out_bytes - 8;
        if (g_cached && !g_job_uc) {
            memcpy(mb, &g_mp_sentinel, 8);
            __sync_synchronize();
            cache_clean(out_off + out_bytes - 8, 8);
        } else {
            *(volatile uint64_t *)mb = g_mp_sentinel;     /* uncached: aligned 64-bit store (out_off and out_bytes are multiples of 8) */
        }
        __sync_synchronize();
        g_job_mp = 1;
        double ex = g_model.valid ? pq_model_expected_us(&g_model, (double)inlen, (double)out_bytes) : 200.0;
        g_job_mp_budget_ns = 50000u + (uint64_t)(ex * 4000.0);           /* 50 us + 4 x the modelled job time, then the register path */
    } else if (g_mp_env && g_mp_audit_every && g_mp_audit_ctr >= g_mp_audit_every) g_mp_audit_ctr = 0;
    uint64_t p1 = g_job_prof ? now_ns() : 0;

    if (use_irq && dma_irq_arm(&g_irq) != 0) {          /* drain an old event, re-enable the interrupt BEFORE the job */
        snprintf(g_err, sizeof g_err, "cannot arm the UIO interrupt (%s)", g_irq.path);
        g_dirty = 1;
        return KECCAK_E_NODEV;
    }
    if (!g_rs_ready) {
        wr(g_dma, DMA_S2MM_DMACR, DMACR_RS | (use_irq ? DMA_DMACR_IOC_IRQEN : 0));
        g_dmacr_irq = use_irq;
        wr(g_dma, DMA_S2MM_DA, (uint32_t)(g_phys + out_off));
        wr_msb(DMA_S2MM_DA_MSB);
        wr(g_dma, DMA_MM2S_DMACR, DMACR_RS);
        wr(g_dma, DMA_MM2S_SA, (uint32_t)g_phys);
        wr_msb(DMA_MM2S_SA_MSB);
        g_rs_ready = 1;
    }
    if (g_dmacr_irq != use_irq) {                       /* the cached S2MM_DMACR has the other interrupt setting */
        wr(g_dma, DMA_S2MM_DMACR, DMACR_RS | (use_irq ? DMA_DMACR_IOC_IRQEN : 0));
        g_dmacr_irq = use_irq;
    }
    if (g_mode_c != mode)            { wr_nb(g_ip, KECCAK_REG_MODE, (uint32_t)mode);      g_mode_c = mode; }
    if (g_lanes_c != (int)out_lanes) { wr_nb(g_ip, KECCAK_REG_OUT_LANES, out_lanes);      g_lanes_c = (int)out_lanes; }

    /* A memory-polled job never looked at DMASR, so its IOC bit may still be set (or set late): a register-path job right after one (the audit
     * call, or any call when the poll is off for this job) clears it first, or it would take the old IOC for its own completion. */
    if (g_mp_env && !g_job_mp && !use_irq) wr_nb(g_dma, DMA_S2MM_DMASR, DMASR_IRQ_CLEAR);
    /* arm the receive side first so the output FIFO can never overflow (already done by the previous call with PQ_KECCAK_ARM_AHEAD) */
    if (arm_hit) g_cnt.arm_hits++; else wr_nb(g_dma, DMA_S2MM_LENGTH, (uint32_t)out_bytes);
    wr_nb(g_dma, DMA_MM2S_LENGTH, (uint32_t)inlen);
    __sync_synchronize();

    g_job_lanes = out_lanes;
    g_job_irq = use_irq; g_job_bytes = inlen + out_bytes;
    g_job_wait_us = 0;                                   /* polling: leave the status register alone for part of the modelled job time */
    if (!use_irq && !g_job_mp) {                         /* PQ_WAIT_US only: the Keccak job-time model is an unfitted estimate, a late first look is added latency */
        unsigned w;
        if (pq_wait_explicit(&w) && w) { g_job_wait_us = w; g_job_t0 = now_ns(); }
    }
    g_job_p0 = p0; g_job_p1 = p1; g_job_p2 = g_job_prof ? now_ns() : 0;
    g_busy = 1;
    return KECCAK_OK;
}

/* The flock taken by a successful start is dropped when the job ends, whatever the outcome. A failed start
 * drops it too, unless it failed with E_BUSY because another job of this process still holds it. */
static int start_nolock(int mode, const uint8_t *in, size_t inlen,
                        unsigned out_lanes, int prof, int irq_req) {
    int was_held = g_lk_held;
    int rc = start_core(mode, in, inlen, out_lanes, prof, irq_req);
    if (rc != KECCAK_OK && !was_held) lk_release();
    return rc;
}

static int finish_core(uint8_t *out) {
    if (!g_busy) return KECCAK_E_ARG;
    g_busy = 0;                          /* the job is over whatever happens below */
    int rc;
    size_t out_off = g_bufsize - OUT_AREA;
    size_t out_bytes = (size_t)g_job_lanes * 8;

    if (g_job_wait_us) {                                 /* PQ_WAIT_US: the core cannot be done yet, a status read now would only cost its latency */
        uint64_t until = g_job_t0 + (uint64_t)g_job_wait_us * 1000u;
        while (now_ns() < until) ;
    }
    int mp_done = 0;
    if (g_job_mp) {                                      /* memory poll: wait for the marker in the last result word to change */
        volatile uint64_t *w = (volatile uint64_t *)((g_job_uc ? g_buf_uc : g_buf) + out_off + out_bytes - 8);
        uint64_t t0 = now_ns();
        for (unsigned n = 1;; n++) {
            if (g_cached && !g_job_uc) cache_flush(out_off + out_bytes - 8, 8);   /* drop the line: look at memory, not at our cache */
            g_cnt.mem_rd++;
            if (*w != g_mp_sentinel) { mp_done = 1; break; }
            if (!(n & 15) && now_ns() - t0 > g_job_mp_budget_ns) { g_cnt.mp_fallbacks++; break; }
        }
    }
    if (g_job_mp && !mp_done) wr(g_dma, DMA_S2MM_DMASR, DMASR_IRQ_CLEAR);   /* with the barrier: the clear must land before the status reads below */   /* budget ran out: only a FRESH IOC counts (a stale one could hide a stuck job). A result
                                                                              * that merely equals the marker then times out and is served in software: 2^-64 and still correct */
    if (!mp_done && (rc = wait_done("S2MM wait")) != KECCAK_OK) { g_dirty = 1; return rc; }
    uint64_t p3 = g_job_prof ? now_ns() : 0;

    uint32_t got = mp_done ? (uint32_t)out_bytes : rd(g_dma, DMA_S2MM_LENGTH);   /* the last word arrived: nothing is short */
    /* The MM2S status is never read here (the S2MM completion implies the message was streamed in), so its IOC bit need not be
     * cleared: one register write less (PQ_PERCALL=old keeps it). */
    if (!pq_percall_new()) wr_nb(g_dma, DMA_MM2S_DMASR, DMASR_IRQ_CLEAR);
    wr_nb(g_dma, DMA_S2MM_DMASR, DMASR_IRQ_CLEAR);
    uint32_t st = rd(g_ip, KECCAK_REG_STATUS);
    __sync_synchronize();

    if (got != out_bytes) {
        dump_regs("short S2MM transfer");
        g_dirty = 1; return KECCAK_E_LEN;
    }
    if (st & KECCAK_ST_OVERFLOW) {
        dump_regs("core output FIFO overflow");
        g_dirty = 1; return KECCAK_E_OVERFLOW;
    }
    if (g_job_uc) {
        buf_read_w(out, g_buf_uc + out_off, out_bytes);
    } else if (g_cached) {                              /* invalidate the result lines, then memcpy */
        if (cache_flush(out_off, out_bytes) != 0) {
            snprintf(g_err, sizeof g_err, "cache invalidate (u-dma-buf sync_for_cpu) failed: %s", strerror(errno));
            return KECCAK_E_DMA;                        /* the result cannot be trusted: hal_keccak serves this call in software */
        }
        memcpy(out, g_buf + out_off, out_bytes);
    } else {
        buf_read_w(out, g_buf + out_off, out_bytes);
    }
    g_clean = !(st & KECCAK_ST_NOT_EMPTY);
    if (g_arm_env && !g_job_irq && pq_owner_keccak_try(KECCAK_LOCKFILE_DEFAULT)) {   /* arm the NEXT job's receive side now (same lane count) */
        wr_nb(g_dma, DMA_S2MM_LENGTH, (uint32_t)out_bytes);
        g_armed_lanes = (int)g_job_lanes;
    }
    if (g_job_prof) {
        uint64_t p4 = now_ns();
        g_pns[0] += g_job_p1 - g_job_p0; g_pns[1] += g_job_p2 - g_job_p1;
        g_pns[2] += p3 - g_job_p2;       g_pns[3] += p4 - p3;
        g_pcalls++;
    }
    return KECCAK_OK;
}

static int finish_nolock(uint8_t *out) {
    int was_busy = g_busy;
    int rc = finish_core(out);
    uint64_t tl = g_prof ? now_ns() : 0;
    if (was_busy) lk_release();
    if (g_prof && was_busy) g_pns_lock += now_ns() - tl;
    return rc;
}

int keccak_hw_run(int mode, const uint8_t *in, size_t inlen,
                  uint8_t *out, unsigned out_lanes) {
    if (g_safe) return run_safe(mode, in, inlen, out, out_lanes);
    if (pthread_mutex_trylock(&g_lock) != 0) return KECCAK_E_BUSY;
    int rc = start_nolock(mode, in, inlen, out_lanes, 1, 2);
    if (rc == KECCAK_OK) rc = finish_nolock(out);
    pthread_mutex_unlock(&g_lock);
    return rc;
}

int keccak_hw_start(int mode, const uint8_t *in, size_t inlen, unsigned out_lanes) {
    if (g_safe) return KECCAK_E_BUSY;
    if (pthread_mutex_trylock(&g_lock) != 0) return KECCAK_E_BUSY;
    int rc = start_nolock(mode, in, inlen, out_lanes, 0, 2);
    pthread_mutex_unlock(&g_lock);
    return rc;
}

/* Same as keccak_hw_run / keccak_hw_start, but this job waits for the interrupt whatever KECCAK_IRQ says (not with
 * KECCAK_SAFE=1). KECCAK_E_NODEV if the engine's UIO device is missing. */
int keccak_hw_run_irq(int mode, const uint8_t *in, size_t inlen, uint8_t *out, unsigned out_lanes) {
    if (g_safe) return run_safe(mode, in, inlen, out, out_lanes);
    if (pthread_mutex_trylock(&g_lock) != 0) return KECCAK_E_BUSY;
    int rc = start_nolock(mode, in, inlen, out_lanes, 1, 1);
    if (rc == KECCAK_OK) rc = finish_nolock(out);
    pthread_mutex_unlock(&g_lock);
    return rc;
}
int keccak_hw_start_irq(int mode, const uint8_t *in, size_t inlen, unsigned out_lanes) {
    if (g_safe) return KECCAK_E_BUSY;
    if (pthread_mutex_trylock(&g_lock) != 0) return KECCAK_E_BUSY;
    int rc = start_nolock(mode, in, inlen, out_lanes, 0, 1);
    pthread_mutex_unlock(&g_lock);
    return rc;
}
int keccak_hw_irq_available(void) {
    pthread_mutex_lock(&g_lock);
    int ok = irq_get() != NULL;
    pthread_mutex_unlock(&g_lock);
    return ok;
}
void keccak_hw_irq_get_stats(dma_irq_stats_t *out) { pthread_mutex_lock(&g_lock); *out = g_irq.st; pthread_mutex_unlock(&g_lock); }
void keccak_hw_irq_reset_for_test(int fd, unsigned poll_us, unsigned floor_ms, unsigned bytes_per_ms, void (*hook)(void *, int), void *hook_arg) {
    pthread_mutex_lock(&g_lock);
    if (g_irq_inited) dma_irq_detach(&g_irq);
    dma_irq_init(&g_irq); g_irq_inited = 1;
    g_irq.fd = fd;
    if (poll_us != (unsigned)-1) g_irq.poll_us = poll_us;
    if (floor_ms) g_irq.floor_ms = floor_ms;
    if (bytes_per_ms) g_irq.bytes_per_ms = bytes_per_ms;
    g_irq.hook = hook; g_irq.hook_arg = hook_arg;
    pthread_mutex_unlock(&g_lock);
}

int keccak_hw_poll(void) {
    pthread_mutex_lock(&g_lock);
    int rc;
    if (!g_busy) rc = KECCAK_E_ARG;
    else {
        uint32_t sr = rd(g_dma, DMA_S2MM_DMASR);
        rc = (sr & DMASR_ERRORS) ? KECCAK_E_DMA : (sr & DMASR_IOC_IRQ) ? 1 : 0;
    }
    pthread_mutex_unlock(&g_lock);
    return rc;
}

int keccak_hw_finish(uint8_t *out) {
    pthread_mutex_lock(&g_lock);
    int rc = finish_nolock(out);
    pthread_mutex_unlock(&g_lock);
    return rc;
}
#endif /* KECCAK_SIM */

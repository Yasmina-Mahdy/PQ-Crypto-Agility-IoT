/*
 * hal_keccak/keccak_hw.c
 * FPGA backend for the Keccak accelerator (AXI DMA direct register mode).
 *
 * Buffers : a physically contiguous, uncached region. Preferred source is a
 *           u-dma-buf device (/dev/udmabuf0, see board/keccak.dtsi); fallback is
 *           a fixed reserved region through /dev/mem (KECCAK_PHYS_BASE/SIZE).
 *           The region MUST be below 2 GB (DMA only reaches low DDR here).
 * Registers: /dev/mem at KECCAK_DMA_BASE / KECCAK_IP_BASE (needs root).
 *
 * Build with -DKECCAK_SIM to get a host-only simulation of this layer that
 * computes the result with keccak_sw.c (used to test the HAL logic off-board).
 *
 * Environment overrides:
 *   KECCAK_DMA_BASE, KECCAK_IP_BASE   hex base addresses
 *   KECCAK_UDMABUF                    u-dma-buf device name (default udmabuf0)
 *   KECCAK_PHYS_BASE, KECCAK_PHYS_SIZE  use /dev/mem region instead
 *   KECCAK_TIMEOUT_MS                 per-transfer timeout (default 500)
 *   KECCAK_SAFE=1                     old path: byte copies, every register written each call
 *   KECCAK_PROFILE=1                  per-phase timers, printed at close
 *   KECCAK_WIDE=0                     8-byte instead of 16-byte buffer accesses
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include "keccak_hw.h"
#include "keccak_regs.h"

#define OUT_AREA 1024u      /* bytes reserved for results at the end of the buffer */

#ifndef KECCAK_SIM
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
#endif
static char g_err[256];

const char *keccak_hw_last_error(void) { return g_err; }

#ifdef KECCAK_SIM
/* ------------------------------------------------------------------ */
/* host simulation: same contract, no hardware                          */
/* ------------------------------------------------------------------ */
#include "keccak_sw.h"
static int g_open;
int  keccak_hw_open(void)  { g_open = 1; return KECCAK_OK; }
void keccak_hw_close(void) { g_open = 0; }
int  keccak_hw_is_open(void) { return g_open; }
size_t keccak_hw_max_input(void) { return (4u << 20) - OUT_AREA; }
uint32_t keccak_hw_reg_read(int b, unsigned o) { (void)b; (void)o; return 0; }
void keccak_hw_reg_write(int b, unsigned o, uint32_t v) { (void)b; (void)o; (void)v; }
void keccak_hw_dma_reset(void) {}
uintptr_t keccak_hw_buf_phys(void) { return 0; }

static int g_sim_busy;
static unsigned g_sim_lanes;
static uint8_t g_sim_out[KECCAK_MAX_OUT_BYTES];

int keccak_hw_run(int mode, const uint8_t *in, size_t inlen,
                  uint8_t *out, unsigned out_lanes) {
    if (!g_open) return KECCAK_E_NODEV;
    if (mode < 0 || mode >= KECCAK_NUM_MODES || inlen == 0 ||
        out_lanes < 1 || out_lanes > KECCAK_MAX_OUT_LANES) return KECCAK_E_ARG;
    if (inlen > keccak_hw_max_input()) return KECCAK_E_TOOBIG;
    if (g_sim_busy) return KECCAK_E_BUSY;
    return keccak_sw_hash(mode, in, inlen, out, (size_t)out_lanes * 8) == 0
               ? KECCAK_OK : KECCAK_E_ARG;
}

/* the "hardware" finishes instantly: the result is computed at start and held until finish */
int keccak_hw_start(int mode, const uint8_t *in, size_t inlen, unsigned out_lanes) {
    if (!g_open) return KECCAK_E_NODEV;
    if (mode < 0 || mode >= KECCAK_NUM_MODES || inlen == 0 ||
        out_lanes < 1 || out_lanes > KECCAK_MAX_OUT_LANES) return KECCAK_E_ARG;
    if (inlen > keccak_hw_max_input()) return KECCAK_E_TOOBIG;
    if (g_sim_busy) return KECCAK_E_BUSY;
    if (keccak_sw_hash(mode, in, inlen, g_sim_out, (size_t)out_lanes * 8) != 0) return KECCAK_E_ARG;
    g_sim_lanes = out_lanes; g_sim_busy = 1;
    return KECCAK_OK;
}
int keccak_hw_poll(void) { return g_sim_busy ? 1 : KECCAK_E_ARG; }
int keccak_hw_finish(uint8_t *out) {
    if (!g_sim_busy) return KECCAK_E_ARG;
    memcpy(out, g_sim_out, (size_t)g_sim_lanes * 8);
    g_sim_busy = 0;
    return KECCAK_OK;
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

static volatile uint32_t *g_dma, *g_ip;
static uint8_t  *g_buf;
static uintptr_t g_phys;
static size_t    g_bufsize;
static int       g_open;
static int       g_dirty;       /* last transfer failed: recover before next */
static unsigned  g_timeout_ms = 500;
static int g_safe;              /* KECCAK_SAFE=1: old path (byte copies, every register write) */
static int g_prof;              /* KECCAK_PROFILE=1: per-phase timers, printed at close */
static uint64_t g_pns[4], g_pcalls;
static int g_rs_ready;          /* DMA run bits + address registers programmed since last reset */
static int g_clean;             /* last call left the core FIFO empty and overflow clear */
static int g_mode_c = -1, g_lanes_c = -1;   /* last MODE / OUT_LANES written */
static int g_busy;              /* a started job has not been finished yet */
static unsigned g_job_lanes;
static int g_job_prof;
static uint64_t g_job_p0, g_job_p1, g_job_p2;
static int g_wide = 1;          /* KECCAK_WIDE=0: 8-byte instead of 16-byte buffer accesses */

static inline uint32_t rd(volatile uint32_t *base, unsigned off) {
    return base[off >> 2];
}
static inline void wr(volatile uint32_t *base, unsigned off, uint32_t v) {
    base[off >> 2] = v;
    __sync_synchronize();
}

uint32_t keccak_hw_reg_read(int block, unsigned off) {
    return rd(block ? g_ip : g_dma, off);
}
void keccak_hw_reg_write(int block, unsigned off, uint32_t v) {
    wr(block ? g_ip : g_dma, off, v);
    g_rs_ready = 0; g_clean = 0; g_mode_c = g_lanes_c = -1;     /* caller may have changed anything */
}
uintptr_t keccak_hw_buf_phys(void) { return g_phys; }
size_t keccak_hw_max_input(void) { return g_bufsize > OUT_AREA ? g_bufsize - OUT_AREA : 0; }
int keccak_hw_is_open(void) { return g_open; }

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
    snprintf(path, sizeof path, "/sys/class/u-dma-buf/%s/%s", name, file);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    if (!fgets(line, sizeof line, f)) { fclose(f); return -1; }
    fclose(f);
    *v = strtoul(line, NULL, 0);
    return 0;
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

void keccak_hw_dma_reset(void) {
    wr(g_dma, DMA_MM2S_DMACR, DMACR_RESET);
    wr(g_dma, DMA_S2MM_DMACR, DMACR_RESET);
    g_rs_ready = 0; g_clean = 0; g_mode_c = g_lanes_c = -1;
    uint64_t t0 = now_ms();
    while ((rd(g_dma, DMA_MM2S_DMACR) & DMACR_RESET) ||
           (rd(g_dma, DMA_S2MM_DMACR) & DMACR_RESET)) {
        if (now_ms() - t0 > g_timeout_ms) break;
    }
    wr(g_dma, DMA_MM2S_DMASR, DMASR_IRQ_CLEAR);
    wr(g_dma, DMA_S2MM_DMASR, DMASR_IRQ_CLEAR);
}

void keccak_hw_close(void) {
    pthread_mutex_lock(&g_lock);
    if (g_open) {
        if (g_prof && g_pcalls)
            fprintf(stderr, "keccak_hw profile (%s path): %llu calls, avg us/call: "
                    "checks+copy_in %.2f  start_regs %.2f  wait %.2f  finish+copy_out %.2f\n",
                    g_safe ? "safe" : "fast", (unsigned long long)g_pcalls,
                    g_pns[0] / 1e3 / g_pcalls, g_pns[1] / 1e3 / g_pcalls,
                    g_pns[2] / 1e3 / g_pcalls, g_pns[3] / 1e3 / g_pcalls);
        if (g_dma) munmap((void *)g_dma, KECCAK_MAP_SIZE);
        if (g_ip)  munmap((void *)g_ip,  KECCAK_MAP_SIZE);
        if (g_buf) munmap(g_buf, g_bufsize);
        g_dma = g_ip = NULL; g_buf = NULL; g_open = 0; g_busy = 0;
    }
    pthread_mutex_unlock(&g_lock);
}

int keccak_hw_open(void) {
    pthread_mutex_lock(&g_lock);
    if (g_open) { pthread_mutex_unlock(&g_lock); return KECCAK_OK; }

    int rc = KECCAK_E_NODEV;
    int memfd = -1, bfd = -1;
    g_timeout_ms = (unsigned)env_ul("KECCAK_TIMEOUT_MS", 500);
    g_safe = env_ul("KECCAK_SAFE", 0) != 0;
    g_prof = env_ul("KECCAK_PROFILE", 0) != 0;
    g_wide = env_ul("KECCAK_WIDE", 1) != 0;
    g_busy = 0;
    g_pns[0] = g_pns[1] = g_pns[2] = g_pns[3] = 0; g_pcalls = 0;

    memfd = open("/dev/mem", O_RDWR | O_SYNC);
    if (memfd < 0) {
        snprintf(g_err, sizeof g_err, "open /dev/mem: %s (run as root?)", strerror(errno));
        goto out;
    }
    uintptr_t dma_base = env_ul("KECCAK_DMA_BASE", KECCAK_DMA_BASE_DEFAULT);
    uintptr_t ip_base  = env_ul("KECCAK_IP_BASE",  KECCAK_IP_BASE_DEFAULT);
    g_dma = map_phys(memfd, dma_base, KECCAK_MAP_SIZE);
    g_ip  = map_phys(memfd, ip_base,  KECCAK_MAP_SIZE);
    if (!g_dma || !g_ip) {
        snprintf(g_err, sizeof g_err, "mmap registers failed (bitstream loaded? base %#lx/%#lx)",
                 (unsigned long)dma_base, (unsigned long)ip_base);
        goto out;
    }

    /* DMA buffer: u-dma-buf first, /dev/mem region as fallback */
    unsigned long phys = 0, size = 0;
    const char *ud = getenv("KECCAK_UDMABUF");
    if (!ud || !*ud) ud = "udmabuf0";
    if (!getenv("KECCAK_PHYS_BASE") &&
        read_sysfs_ul(ud, "phys_addr", &phys) == 0 &&
        read_sysfs_ul(ud, "size", &size) == 0) {
        char dev[96];
        snprintf(dev, sizeof dev, "/dev/%s", ud);
        bfd = open(dev, O_RDWR | O_SYNC);       /* O_SYNC => uncached mapping */
        if (bfd < 0) {
            snprintf(g_err, sizeof g_err, "open %s: %s", dev, strerror(errno));
            goto out;
        }
        g_buf = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, bfd, 0);
        if (g_buf == MAP_FAILED) g_buf = NULL;
    } else {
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

    keccak_hw_dma_reset();
    g_dirty = 0;
    g_open = 1;
    rc = KECCAK_OK;
out:
    if (rc != KECCAK_OK) {
        if (g_dma) munmap((void *)g_dma, KECCAK_MAP_SIZE);
        if (g_ip)  munmap((void *)g_ip,  KECCAK_MAP_SIZE);
        g_dma = g_ip = NULL; g_buf = NULL;
    }
    if (bfd >= 0) close(bfd);       /* mappings stay valid */
    if (memfd >= 0) close(memfd);
    pthread_mutex_unlock(&g_lock);
    return rc;
}

/* Drain whatever is left in the output FIFO through S2MM. */
static int drain_fifo(void) {
    uint32_t st = rd(g_ip, KECCAK_REG_STATUS);
    for (int tries = 0; tries < 4 && (st & KECCAK_ST_NOT_EMPTY); tries++) {
        unsigned lanes = KECCAK_ST_LEVEL(st);
        if (lanes == 0) break;
        wr(g_dma, DMA_S2MM_DMACR, DMACR_RS);
        wr(g_dma, DMA_S2MM_DA, (uint32_t)(g_phys + g_bufsize - OUT_AREA));
        wr(g_dma, DMA_S2MM_DA_MSB, 0);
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

/* original path, kept for A/B timing and as a fallback: KECCAK_SAFE=1 */
static int run_safe(int mode, const uint8_t *in, size_t inlen,
                    uint8_t *out, unsigned out_lanes) {
    if (mode < 0 || mode >= KECCAK_NUM_MODES || inlen == 0 ||
        out_lanes < 1 || out_lanes > KECCAK_MAX_OUT_LANES) return KECCAK_E_ARG;

    pthread_mutex_lock(&g_lock);
    int rc;
    uint64_t p0 = g_prof ? now_ns() : 0, p1 = 0, p2 = 0, p3 = 0;
    if (!g_open) { rc = KECCAK_E_NODEV; goto done; }
    if (inlen > keccak_hw_max_input()) { rc = KECCAK_E_TOOBIG; goto done; }

    if (g_dirty) {                       /* recover from an earlier failure */
        keccak_hw_dma_reset();
        wr(g_ip, KECCAK_REG_STATUS, KECCAK_ST_OVERFLOW);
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
    wr(g_dma, DMA_S2MM_DA_MSB, 0);
    wr(g_dma, DMA_S2MM_LENGTH, (uint32_t)out_bytes);

    wr(g_dma, DMA_MM2S_DMACR, DMACR_RS);
    wr(g_dma, DMA_MM2S_SA, in_pa);
    wr(g_dma, DMA_MM2S_SA_MSB, 0);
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
static int start_nolock(int mode, const uint8_t *in, size_t inlen,
                        unsigned out_lanes, int prof) {
    if (mode < 0 || mode >= KECCAK_NUM_MODES || inlen == 0 ||
        out_lanes < 1 || out_lanes > KECCAK_MAX_OUT_LANES) return KECCAK_E_ARG;
    if (!g_open) return KECCAK_E_NODEV;
    if (inlen > keccak_hw_max_input()) return KECCAK_E_TOOBIG;
    if (g_busy) return KECCAK_E_BUSY;

    int rc;
    g_job_prof = prof && g_prof;
    uint64_t p0 = g_job_prof ? now_ns() : 0;

    if (g_dirty) {
        keccak_hw_dma_reset();
        wr(g_ip, KECCAK_REG_STATUS, KECCAK_ST_OVERFLOW);
        g_dirty = 0;
    }
    if (!g_clean) {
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

    size_t out_off = g_bufsize - OUT_AREA;
    size_t out_bytes = (size_t)out_lanes * 8;

    buf_write_w(g_buf, in, inlen);
    buf_zero_w(g_buf + out_off, out_bytes);
    __sync_synchronize();
    uint64_t p1 = g_job_prof ? now_ns() : 0;

    if (!g_rs_ready) {
        wr(g_dma, DMA_S2MM_DMACR, DMACR_RS);
        wr(g_dma, DMA_S2MM_DA, (uint32_t)(g_phys + out_off));
        wr(g_dma, DMA_S2MM_DA_MSB, 0);
        wr(g_dma, DMA_MM2S_DMACR, DMACR_RS);
        wr(g_dma, DMA_MM2S_SA, (uint32_t)g_phys);
        wr(g_dma, DMA_MM2S_SA_MSB, 0);
        g_rs_ready = 1;
    }
    if (g_mode_c != mode)            { g_ip[KECCAK_REG_MODE >> 2] = (uint32_t)mode;      g_mode_c = mode; }
    if (g_lanes_c != (int)out_lanes) { g_ip[KECCAK_REG_OUT_LANES >> 2] = out_lanes;      g_lanes_c = (int)out_lanes; }

    /* arm the receive side first so the output FIFO can never overflow */
    g_dma[DMA_S2MM_LENGTH >> 2] = (uint32_t)out_bytes;
    g_dma[DMA_MM2S_LENGTH >> 2] = (uint32_t)inlen;
    __sync_synchronize();

    g_job_lanes = out_lanes;
    g_job_p0 = p0; g_job_p1 = p1; g_job_p2 = g_job_prof ? now_ns() : 0;
    g_busy = 1;
    return KECCAK_OK;
}

static int finish_nolock(uint8_t *out) {
    if (!g_busy) return KECCAK_E_ARG;
    g_busy = 0;                          /* the job is over whatever happens below */
    int rc;
    size_t out_off = g_bufsize - OUT_AREA;
    size_t out_bytes = (size_t)g_job_lanes * 8;

    if ((rc = wait_ioc(DMA_S2MM_DMASR, "S2MM wait")) != KECCAK_OK) { g_dirty = 1; return rc; }
    uint64_t p3 = g_job_prof ? now_ns() : 0;

    uint32_t got = rd(g_dma, DMA_S2MM_LENGTH);
    g_dma[DMA_MM2S_DMASR >> 2] = DMASR_IRQ_CLEAR;
    g_dma[DMA_S2MM_DMASR >> 2] = DMASR_IRQ_CLEAR;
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
    buf_read_w(out, g_buf + out_off, out_bytes);
    g_clean = !(st & KECCAK_ST_NOT_EMPTY);
    if (g_job_prof) {
        uint64_t p4 = now_ns();
        g_pns[0] += g_job_p1 - g_job_p0; g_pns[1] += g_job_p2 - g_job_p1;
        g_pns[2] += p3 - g_job_p2;       g_pns[3] += p4 - p3;
        g_pcalls++;
    }
    return KECCAK_OK;
}

int keccak_hw_run(int mode, const uint8_t *in, size_t inlen,
                  uint8_t *out, unsigned out_lanes) {
    if (g_safe) return run_safe(mode, in, inlen, out, out_lanes);
    pthread_mutex_lock(&g_lock);
    int rc = start_nolock(mode, in, inlen, out_lanes, 1);
    if (rc == KECCAK_OK) rc = finish_nolock(out);
    pthread_mutex_unlock(&g_lock);
    return rc;
}

int keccak_hw_start(int mode, const uint8_t *in, size_t inlen, unsigned out_lanes) {
    if (g_safe) return KECCAK_E_BUSY;
    pthread_mutex_lock(&g_lock);
    int rc = start_nolock(mode, in, inlen, out_lanes, 0);
    pthread_mutex_unlock(&g_lock);
    return rc;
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

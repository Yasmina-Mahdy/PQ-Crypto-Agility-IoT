#ifndef PQ_DMA_IRQ_H
#define PQ_DMA_IRQ_H

/*
 * dma_irq.h -- interrupt-driven DMA completion through a UIO device (header only on purpose: several builds list the
 * HAL sources by hand, so a new .c file would break them; see board_config.h). OFF by default: the polling waits in
 * aes_gcm_dma.c and hal/keccak/keccak_hw.c are unchanged unless AES_GCM_DMA_IRQ=1 / KECCAK_IRQ=1 (or a caller uses a
 * *_irq_* function directly).
 *
 * One dma_irq_t per engine (AES, Keccak): its own UIO device, its own fd, so both engines can wait at the same time
 * from different threads. The device is found BY NAME in /sys/class/uio/uioN/name, never by number.
 *
 * A job, from the engine's point of view:
 *   1. dma_irq_arm()        BEFORE the job starts: drain an event left over from an earlier job (the interrupt also
 *                           fires for jobs that finished while still polling) and write the 4-byte 1 that re-enables
 *                           the interrupt in the kernel (UIO disables it after every interrupt until user space does).
 *   2. the engine sets IOC_IrqEn (DMACR bit 12) when it arms the DMA channel, then starts the job.
 *   3. dma_irq_wait()       poll the status register for dma.poll_us (default 50 us: small jobs finish in microseconds
 *                           and sleeping would cost more); if still not done: check the status ONCE more (a job that
 *                           finished before the sleep is not missed: no lost wakeup), then poll() the UIO fd with a
 *                           timeout scaled to the job size. After an interrupt: read() the 4-byte count, read the
 *                           status, clear IOC in DMASR (write 1 to clear, q->clear), THEN write the 4-byte 1 (re-arm): the
 *                           lines are level-high, so the source must be down before the interrupt is enabled again.
 *                           The same order in dma_irq_arm. After the fast (poll) path the caller clears IOC itself.
 *   4. timeout: read the status once. IOC set = the interrupt was missed: counted, the result is still correct.
 *      Not done = hardware failure: DMA_IRQ_TIMEOUT, the caller returns an error (AES: CRYPTO_ERR_BACKEND, which
 *      hal.c records in its failure path, so the software fallback and the re-probe backoff apply; Keccak:
 *      KECCAK_E_TIMEOUT, handled by hal/keccak's hw_failed).
 * Status bits: AXI DMA (PG021) DMASR IOC_Irq = bit 12 (write 1 to clear), error bits 4..6 (DMAIntErr, DMASlvErr,
 * DMADecErr); DMACR IOC_IrqEn = bit 12.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "pollwin.h"

/* ppoll (a microsecond timeout for the pre-sleep) is a GNU extension poll.h only declares under _GNU_SOURCE; not every build defines it */
extern int ppoll(struct pollfd *, nfds_t, const struct timespec *, const sigset_t *);

#define DMA_DMACR_IOC_IRQEN        (1u << 12)
#define DMA_DMASR_IOC              (1u << 12)
#define DMA_DMASR_ERR_MASK         (7u << 4)

/* Tunables (named constants; each can be changed per instance, and the first two by environment) */
#define DMA_IRQ_POLL_US_DEFAULT        50u     /* poll this long before sleeping on the interrupt */
#define DMA_IRQ_TIMEOUT_FLOOR_MS       20u     /* the sleep timeout is never shorter than this ... */
#define DMA_IRQ_SLOWEST_BYTES_PER_MS   1000u   /* ... plus 1 ms per KB (1 MB/s; the engines do 100+ MB/s: >100x margin) */

enum { DMA_IRQ_DONE_POLL = 0,      /* finished inside the poll window, never slept */
       DMA_IRQ_DONE_IRQ = 1,       /* woke on the interrupt */
       DMA_IRQ_DONE_MISSED = 2,    /* timeout fired but the status says done: a missed interrupt (counted) */
       DMA_IRQ_ERR = -1,           /* error bits in the status */
       DMA_IRQ_TIMEOUT = -2,       /* nothing completed within the timeout: hardware failure */
       DMA_IRQ_NODEV = -3,         /* no UIO device attached */
       DMA_IRQ_KEEP_WAITING = 100 };   /* internal: an event that did not finish the job */

/* Test hook points inside dma_irq_wait */
enum { DMA_IRQ_PT_BEFORE_CHECK = 1,   /* poll window over, status not yet re-read */
       DMA_IRQ_PT_AFTER_CHECK = 2,    /* status re-read (not done), poll() not yet entered */
       DMA_IRQ_PT_BEFORE_REENABLE = 3 };  /* the source was cleared; the very next statement writes 1 to the UIO fd */

typedef struct {
    unsigned long jobs, fast, slept, irq, missed, timeouts, rearms, spurious;
    unsigned long presleep;       /* jobs that began with a timed sleep (sleeppoll / adaptive) */
    unsigned long poll_us;        /* total time spent busy-polling the status register, microseconds (the CPU the window costs) */
} dma_irq_stats_t;

typedef struct {
    int      fd;                       /* the UIO device, -1 = none */
    char     path[256];
    unsigned poll_us, floor_ms, bytes_per_ms;
    dma_irq_stats_t st;
    void   (*hook)(void *arg, int point);   /* tests only */
    void    *hook_arg;
    /* Clears the source of the interrupt: write 1 to bit 12 (IOC_Irq) of this engine's S2MM DMASR (offset 0x34).
     * The lines are LEVEL-high, so the source must be cleared BEFORE the UIO fd is re-enabled, or the interrupt
     * re-fires at once. dma_irq.h calls it right before every re-enable write (dma_irq_arm and dma_irq_wait), so
     * that ordering lives in this file only. The engine sets clear/clear_ctx before dma_irq_arm of each job
     * (clear_ctx may point at per-job state); NULL = nothing to clear (unit tests of the wait logic alone). */
    void   (*clear)(void *ctx);
    void    *clear_ctx;
    /* Poll-window strategy (pollwin.h): chosen by PQ_POLL_MODE, default "fixed" = poll_us as always. model = this engine's job-time
     * model (poll_model.h), set by the engine; job_in / job_out = bytes the next job moves (dma_irq_set_job), 0 = unknown. */
    pq_pollwin_t pw;
    pq_model_t   model;
    size_t       job_in, job_out;
} dma_irq_t;

static inline void dma_irq_clear_source(dma_irq_t *q) { if (q->clear) q->clear(q->clear_ctx); }

/* Re-enable the interrupt in the kernel (4-byte write of 1). ALWAYS clear the source first (level interrupt). */
static inline int dma_irq_reenable(dma_irq_t *q) {
    dma_irq_clear_source(q);
    if (q->hook) q->hook(q->hook_arg, DMA_IRQ_PT_BEFORE_REENABLE);   /* tests: is the line down right now? */
    uint32_t one = 1;
    if (write(q->fd, &one, sizeof one) != (ssize_t)sizeof one) return -1;
    q->st.rearms++;
    return 0;
}

static inline int64_t dma_irq_now_us(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

static inline void dma_irq_init(dma_irq_t *q) {
    memset(q, 0, sizeof *q);
    q->fd = -1;
    q->poll_us = DMA_IRQ_POLL_US_DEFAULT; q->floor_ms = DMA_IRQ_TIMEOUT_FLOOR_MS; q->bytes_per_ms = DMA_IRQ_SLOWEST_BYTES_PER_MS;
    const char *e = getenv("PQ_IRQ_POLL_US");
    if (e && *e) q->poll_us = (unsigned)strtoul(e, NULL, 0);
    pq_pw_init_env(&q->pw, (double)q->poll_us);
    e = getenv("PQ_IRQ_TIMEOUT_FLOOR_MS");
    if (e && *e) q->floor_ms = (unsigned)strtoul(e, NULL, 0);
}

/* Timeout for a job moving `bytes` bytes: a floor plus a generous per-byte allowance. */
static inline unsigned dma_irq_timeout_ms(const dma_irq_t *q, size_t bytes) {
    unsigned per = q->bytes_per_ms ? q->bytes_per_ms : DMA_IRQ_SLOWEST_BYTES_PER_MS;
    size_t extra = bytes / per;
    return q->floor_ms + (extra > 600000u ? 600000u : (unsigned)extra);
}

/* Find the /dev path of the UIO device whose /sys/class/uio/uioN/name equals `name`. Roots can be moved with
 * PQ_UIO_SYSFS / PQ_UIO_DEVDIR (tests). 0 = found (path filled); -1 = not found, `have` lists what exists ("uio0=name ..."). */
static inline int dma_irq_find(const char *name, char *path, size_t pn, char *have, size_t hn) {
    const char *sys = getenv("PQ_UIO_SYSFS"), *dev = getenv("PQ_UIO_DEVDIR");
    if (!sys || !*sys) sys = "/sys/class/uio";
    if (!dev || !*dev) dev = "/dev";
    if (have && hn) have[0] = 0;
    if (!name || !*name) return -1;
    DIR *d = opendir(sys);
    if (!d) return -1;
    struct dirent *e;
    int rc = -1;
    while ((e = readdir(d))) {
        if (strncmp(e->d_name, "uio", 3) != 0) continue;
        char np[512], nm[64] = "";
        snprintf(np, sizeof np, "%s/%s/name", sys, e->d_name);
        FILE *f = fopen(np, "r");
        if (f) { if (fgets(nm, sizeof nm, f)) nm[strcspn(nm, "\r\n")] = 0; fclose(f); }
        if (have && hn && strlen(have) + strlen(e->d_name) + strlen(nm) + 4 < hn) {
            if (have[0]) strcat(have, " ");
            strcat(have, e->d_name); strcat(have, "="); strcat(have, nm);
        }
        if (rc != 0 && strcmp(nm, name) == 0) { snprintf(path, pn, "%.180s/%.60s", dev, e->d_name); rc = 0; }
    }
    closedir(d);
    return rc;
}

/* Attach: find by name and open. 0 = attached (or already). -1 with a one-line reason in why. */
static inline int dma_irq_attach(dma_irq_t *q, const char *name, char *why, size_t wn) {
    if (q->fd >= 0) return 0;
    char have[96];
    if (dma_irq_find(name, q->path, sizeof q->path, have, sizeof have) != 0) {
        snprintf(why, wn, "no UIO device named \"%s\" in /sys/class/uio (present: %s)", name ? name : "(none configured)", have[0] ? have : "none");
        return -1;
    }
    q->fd = open(q->path, O_RDWR | O_CLOEXEC);
    if (q->fd < 0) { snprintf(why, wn, "cannot open %.120s: %.40s", q->path, strerror(errno)); return -1; }
    return 0;
}
static inline void dma_irq_detach(dma_irq_t *q) { if (q->fd >= 0) close(q->fd); q->fd = -1; }
static inline void dma_irq_set_fd(dma_irq_t *q, int fd) { if (q->fd >= 0 && q->fd != fd) close(q->fd); q->fd = fd; }   /* tests */

/* Drain an event left over from an earlier job, then re-enable the interrupt (4-byte write of 1). Before every job. */
static inline int dma_irq_arm(dma_irq_t *q) {
    if (q->fd < 0) return -1;
    for (;;) {
        struct pollfd p = { q->fd, POLLIN, 0 };
        int r = poll(&p, 1, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0 || !(p.revents & POLLIN)) break;
        uint32_t cnt;
        if (read(q->fd, &cnt, sizeof cnt) != (ssize_t)sizeof cnt) break;
    }
    return dma_irq_reenable(q);
}

/* The engine tells the wait what the next job moves, so the predictive strategies can estimate its duration. */
static inline void dma_irq_set_job(dma_irq_t *q, size_t in_bytes, size_t out_bytes) { q->job_in = in_bytes; q->job_out = out_bytes; }

/* An event is readable on the fd: consume it, read the status BEFORE clearing it, clear IOC, THEN re-arm. DMA_IRQ_DONE_IRQ / DMA_IRQ_ERR,
 * or DMA_IRQ_KEEP_WAITING (an event of an earlier job, or the read failed). */
static inline int dma_irq_service(dma_irq_t *q, uint32_t (*status)(void *ctx), void *ctx) {
    uint32_t cnt;
    if (read(q->fd, &cnt, sizeof cnt) != (ssize_t)sizeof cnt) return DMA_IRQ_KEEP_WAITING;
    uint32_t s = status(ctx);
    dma_irq_reenable(q);
    if (s & DMA_DMASR_ERR_MASK) return DMA_IRQ_ERR;
    if (s & DMA_DMASR_IOC) { q->st.irq++; return DMA_IRQ_DONE_IRQ; }
    q->st.spurious++;
    return DMA_IRQ_KEEP_WAITING;
}

/* Wait for completion. status(ctx) returns the channel's DMASR. Returns DMA_IRQ_*.
 * Order: [timed pre-sleep, strategies sleeppoll/adaptive only] -> poll window (strategy) -> one more look -> sleep on the interrupt. */
static inline int dma_irq_wait(dma_irq_t *q, uint32_t (*status)(void *ctx), void *ctx, size_t job_bytes) {
    if (q->fd < 0) return DMA_IRQ_NODEV;
    q->st.jobs++;
    double in_b = (double)q->job_in, out_b = (double)q->job_out;
    if (in_b <= 0 && out_b <= 0) in_b = out_b = (double)job_bytes / 2.0;
    q->pw.fixed_us = (double)q->poll_us;                 /* the fixed window follows poll_us (tests and PQ_IRQ_POLL_US set that) */
    pq_pw_plan_t pl = pq_pw_plan(&q->pw, &q->model, in_b, out_b);
    int64_t t0 = dma_irq_now_us();
    int64_t deadline = t0 + (int64_t)dma_irq_timeout_ms(q, job_bytes) * 1000;
    int64_t window_end = pl.poll_us < 0 ? deadline : INT64_MAX;       /* set properly once the pre-sleep is over */
    uint32_t s;
    int rc = DMA_IRQ_KEEP_WAITING, by_irq = 0;      /* KEEP_WAITING = not finished yet */
    double proven_us = 0;                                 /* time already waited without a completion */

    if (pl.presleep_us >= 1.0) {                          /* 0. timed sleep on the interrupt: an early completion ends it */
        q->st.presleep++;
        int64_t pre = (int64_t)pl.presleep_us;
        if (t0 + pre > deadline) pre = deadline - t0;
        struct timespec ts = { (time_t)(pre / 1000000), (long)(pre % 1000000) * 1000 };
        struct pollfd p = { q->fd, POLLIN, 0 };
        int r = ppoll(&p, 1, &ts, NULL);
        if (r > 0 && (p.revents & POLLIN)) {
            int sv = dma_irq_service(q, status, ctx);
            if (sv != DMA_IRQ_KEEP_WAITING) { rc = sv; by_irq = 1; goto done; }
        } else if (r > 0) { q->st.timeouts++; return DMA_IRQ_TIMEOUT; }
        proven_us = (double)(dma_irq_now_us() - t0);
    }
    {
        int64_t t1 = dma_irq_now_us();
        window_end = pl.poll_us < 0 ? deadline : t1 + (int64_t)pl.poll_us;
        for (;;) {                                        /* 1. poll window */
            s = status(ctx);
            if (s & DMA_DMASR_ERR_MASK) { rc = DMA_IRQ_ERR; break; }
            if (s & DMA_DMASR_IOC) { q->st.fast++; rc = DMA_IRQ_DONE_POLL; break; }
            if (dma_irq_now_us() >= window_end) break;
        }
        q->st.poll_us += (unsigned long)(dma_irq_now_us() - t1);
        if (rc != DMA_IRQ_KEEP_WAITING) goto done;
    }
    if (q->hook) q->hook(q->hook_arg, DMA_IRQ_PT_BEFORE_CHECK);
    s = status(ctx);                                     /* 2. one more look, THEN sleep: no lost wakeup */
    if (s & DMA_DMASR_ERR_MASK) return DMA_IRQ_ERR;
    if (s & DMA_DMASR_IOC) { q->st.fast++; rc = DMA_IRQ_DONE_POLL; goto done; }
    if (q->hook) q->hook(q->hook_arg, DMA_IRQ_PT_AFTER_CHECK);
    q->st.slept++;
    proven_us = (double)(dma_irq_now_us() - t0);
    for (;;) {                                           /* 3. sleep on the interrupt */
        int64_t left_us = deadline - dma_irq_now_us();
        if (left_us < 0) left_us = 0;
        struct pollfd p = { q->fd, POLLIN, 0 };
        int r = poll(&p, 1, (int)((left_us + 999) / 1000));
        if (r < 0 && errno == EINTR) continue;
        if (r > 0 && (p.revents & POLLIN)) {
            int sv = dma_irq_service(q, status, ctx);
            if (sv != DMA_IRQ_KEEP_WAITING) { rc = sv; by_irq = 1; goto done; }     /* done, or error bits */
            if (dma_irq_now_us() < deadline) continue;           /* an event from an earlier job: keep waiting */
        } else if (r > 0) {                              /* POLLERR / POLLHUP: the device went away */
            q->st.timeouts++;
            return DMA_IRQ_TIMEOUT;
        }
        if (dma_irq_now_us() < deadline) continue;
        /* 4. timeout: one last look at the status register */
        s = status(ctx);
        if (s & DMA_DMASR_ERR_MASK) return DMA_IRQ_ERR;
        if (s & DMA_DMASR_IOC) { q->st.missed++; return DMA_IRQ_DONE_MISSED; }
        q->st.timeouts++;
        return DMA_IRQ_TIMEOUT;
    }
done:
    if (rc == DMA_IRQ_DONE_POLL || rc == DMA_IRQ_DONE_IRQ)
        pq_pw_observe(&q->pw, in_b + out_b, (double)(dma_irq_now_us() - t0), by_irq, by_irq ? proven_us : 0.0);
    q->job_in = q->job_out = 0;
    return rc;
}

#endif /* PQ_DMA_IRQ_H */

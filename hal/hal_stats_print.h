#ifndef HAL_STATS_PRINT_H
#define HAL_STATS_PRINT_H

/*
 * hal_stats_print.h -- the gateway's crypto-path statistics: one snapshot of the HAL counters, one formatter, and the
 * exit hook that prints them when the gateway stops. Header only, so it is tested on its own (tests/test_exit_stats.c).
 *
 *   hal_stats_print(out, &snap)       the "crypto paths" box. /stats and the exit print both use it, so the numbers are
 *                                     the same. Line formats kept from d25067a (tools/l2stats parses them).
 *   hal_exit_stats_install(snap_fn)   at exit (return from main, exit()) AND on SIGTERM / SIGINT: print the box once.
 *                                     The signal handler only write()s the signal number to a pipe; a watcher thread
 *                                     reads it, logs "stopping (signal N): final statistics" and calls exit(0), and
 *                                     the atexit hook prints. No signal mask is changed, so spawned children (the FPGA
 *                                     loader, iw) are not affected.
 *
 * The snapshot is filled by the caller (the gateway: hal_get_stats, hal_hwq_get_stats, hal_keccak_get_stats, ...; the
 * test: fake numbers), so this file needs none of the HAL's code.
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "hw_queue_types.h"

typedef struct {
    /* AES-GCM (hal_stats_t + hal_hwq_get_stats) */
    uint64_t axi_enc, axi_dec, dma_enc, dma_dec;
    uint64_t sw_fallback_enc, sw_fallback_dec, sw_enc, sw_dec;
    uint64_t hw_busy_fallbacks, xproc_busy_fallbacks;
    pq_hwq_stats_t aes_q;
    const char *sw_aes_backend;      /* hal_sw_aes_backend_name() */
    const char *state_path;          /* fpga_state_path() */
    int state_combined;              /* fpga_state_is_combined(): 1 / 0 / -1 no file */
    /* Keccak (hal_keccak_get_stats + hal_keccak_hwq_get_stats + keccak_hw_counts_get); have_keccak 0 = not built in */
    int have_keccak;
    unsigned long k_hw_calls, k_hw_bytes, k_hw_fail, k_sw_calls, k_hw_busy, k_mp_fallbacks;
    pq_hwq_stats_t keccak_q;
    /* pq_owner_format() (hal/pq_percall.h): "lifetime_lock=off" or "lifetime_lock aes_owner=... keccak_owner=..." */
    char owner_line[300];
} hal_stats_snap_t;

static inline uint64_t hal_stats_sub_(uint64_t a, uint64_t b) { return a > b ? a - b : 0; }

static inline void hal_stats_print_q_(FILE *o, const char *name, const pq_hwq_stats_t *q)
{
    fprintf(o, "  │  %s queue: hw %llu (waited %llu, avg wait %.1f us, max %.1f us), busy->sw %llu, small->sw %llu\n", name,
            (unsigned long long)q->hw_calls, (unsigned long long)q->waited_calls,
            q->waited_calls ? q->wait_ns_total / 1e3 / (double)q->waited_calls : 0.0, q->wait_ns_max / 1e3,
            (unsigned long long)q->fallbacks, (unsigned long long)q->small_sw);
}

/* The box. Extra lines (the FPGA switcher's) can follow before hal_stats_print_end(). */
static inline void hal_stats_print_body(FILE *o, const hal_stats_snap_t *s)
{
    const uint64_t fb = s->sw_fallback_enc + s->sw_fallback_dec;
    fprintf(o, "  ┌─ crypto paths ────────────────────────────────────\n");
    fprintf(o, "  │  AES-GCM  on the FPGA: AXI-Lite enc %llu dec %llu, DMA enc %llu dec %llu\n",
            (unsigned long long)s->axi_enc, (unsigned long long)s->axi_dec, (unsigned long long)s->dma_enc, (unsigned long long)s->dma_dec);
    fprintf(o, "  │           in software: %llu enc %llu dec (HW sessions: %llu, %llu of them accelerator busy in this process, "
               "%llu elsewhere); SW sessions %llu enc %llu dec\n",
            (unsigned long long)s->sw_fallback_enc, (unsigned long long)s->sw_fallback_dec, (unsigned long long)fb,
            (unsigned long long)s->hw_busy_fallbacks, (unsigned long long)s->xproc_busy_fallbacks,
            (unsigned long long)s->sw_enc, (unsigned long long)s->sw_dec);
    /* why the HW sessions' calls went to software: the HAL counts below-cut-off (queue small_sw), busy here (hw_busy_fallbacks),
     * lock held by another process or no lock file (xproc_busy_fallbacks); the rest is hardware failed / detached / unsupported */
    fprintf(o, "  │           HW sessions in software, why: below cut-off %llu, busy %llu, lock held elsewhere %llu, "
               "failed/detached/unsupported %llu\n",
            (unsigned long long)s->aes_q.small_sw, (unsigned long long)s->hw_busy_fallbacks, (unsigned long long)s->xproc_busy_fallbacks,
            (unsigned long long)hal_stats_sub_(fb, s->aes_q.small_sw + s->hw_busy_fallbacks + s->xproc_busy_fallbacks));
    fprintf(o, "  │           software AES-GCM backend: %s; FPGA state file %s says \"%s\"\n", s->sw_aes_backend ? s->sw_aes_backend : "?",
            s->state_path ? s->state_path : "?",
            s->state_combined == 1 ? "combined" : s->state_combined == 0 ? "not combined" : "(no file)");
    hal_stats_print_q_(o, "AES", &s->aes_q);
    if (s->have_keccak) {
        fprintf(o, "  │  SHA-3    on the FPGA: %lu calls (%lu bytes), %lu failed; in software %lu (%lu accelerator busy)\n",
                s->k_hw_calls, s->k_hw_bytes, s->k_hw_fail, s->k_sw_calls, s->k_hw_busy);
        unsigned long rest = s->k_sw_calls, take;
        take = s->keccak_q.small_sw < rest ? (unsigned long)s->keccak_q.small_sw : rest; rest -= take;
        unsigned long small = take;
        take = s->k_hw_busy < rest ? s->k_hw_busy : rest; rest -= take;
        unsigned long busy = take;
        take = s->k_hw_fail < rest ? s->k_hw_fail : rest; rest -= take;
        fprintf(o, "  │           in software, why: below cut-off %lu, busy or lock held elsewhere %lu, failed %lu, "
                   "other (not attached / suspended / below the driver minimum) %lu\n", small, busy, take, rest);
        hal_stats_print_q_(o, "Keccak", &s->keccak_q);
        fprintf(o, "  │           memory-poll fallbacks to the register path (mp_fallbacks) %lu\n", s->k_mp_fallbacks);
    } else {
        fprintf(o, "  │  SHA-3    Keccak hardware not built in (KECCAK_HW=0): all in software\n");
    }
    fprintf(o, "  │  %s\n", s->owner_line[0] ? s->owner_line : "lifetime_lock=?");
}
static inline void hal_stats_print_end(FILE *o) { fprintf(o, "  └───────────────────────────────────────────────────\n"); }
static inline void hal_stats_print(FILE *o, const hal_stats_snap_t *s) { hal_stats_print_body(o, s); hal_stats_print_end(o); }

/* ---- exit hook ---- */
typedef void (*hal_exit_stats_fn)(void);          /* prints the box (the gateway's rt_stats) */
static hal_exit_stats_fn hal_exit_stats_fn_;
static int               hal_exit_stats_pipe_[2] = { -1, -1 };
static volatile sig_atomic_t hal_exit_stats_done_;

static inline void hal_exit_stats_atexit_(void)
{
    if (hal_exit_stats_done_ || !hal_exit_stats_fn_) return;
    hal_exit_stats_done_ = 1;
    hal_exit_stats_fn_();
    fflush(stdout);
}
static inline void hal_exit_stats_on_signal_(int sig)
{
    int e = errno;
    unsigned char c = (unsigned char)sig;
    ssize_t r = write(hal_exit_stats_pipe_[1], &c, 1);
    (void)r;
    errno = e;
}
static inline void *hal_exit_stats_watch_(void *arg)
{
    (void)arg;
    unsigned char c;
    for (;;) {
        ssize_t r = read(hal_exit_stats_pipe_[0], &c, 1);
        if (r == 1) break;
        if (r < 0 && errno == EINTR) continue;
        return NULL;
    }
    printf("  stopping (signal %d): final statistics\n", (int)c);
    exit(0);                                       /* the atexit hook prints the box */
}
/* 0 = installed. Call once, after the options were accepted (so a usage error prints nothing). */
static inline int hal_exit_stats_install(hal_exit_stats_fn fn)
{
    hal_exit_stats_fn_ = fn;
    if (atexit(hal_exit_stats_atexit_) != 0) return -1;
    if (pipe(hal_exit_stats_pipe_) != 0) return -1;
    fcntl(hal_exit_stats_pipe_[0], F_SETFD, FD_CLOEXEC);  /* not inherited by the FPGA loader / iw */
    fcntl(hal_exit_stats_pipe_[1], F_SETFD, FD_CLOEXEC);
    pthread_t t;
    if (pthread_create(&t, NULL, hal_exit_stats_watch_, NULL) != 0) return -1;
    pthread_detach(t);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = hal_exit_stats_on_signal_;
    sa.sa_flags = SA_RESTART;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGTERM, &sa, NULL) != 0 || sigaction(SIGINT, &sa, NULL) != 0) return -1;
    return 0;
}

#endif /* HAL_STATS_PRINT_H */

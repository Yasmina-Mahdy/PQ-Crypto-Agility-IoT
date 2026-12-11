/*
 * wakelat.c -- measure the sleep+wake latency the poll-window strategies need (hal/pollwin.h, docs/hardware/POLL_WINDOW.md section 3).
 *
 *   Part A (any host, needs no hardware): scheduler wake latency. A reader thread sleeps in ppoll() on a pipe, the main
 *     thread writes after a random idle gap and notes the time just before the write; latency = reader's time after
 *     ppoll() returns minus that. This is the context-switch half of the cost.
 *   Part B (board with the AES DMA + its UIO interrupt, PQ_BOARD set): the real thing, UIO interrupt + context switch.
 *     The same 64 KB job through hal_aes_gcm_dma_encrypt (polling) and through the interrupt path with no poll window
 *     (mode irq): the job time cancels, so  wake = median(irq call) - median(poll call)  is what going to sleep costs
 *     end to end. The interrupt path's own bookkeeping (the extra UIO read/write system calls) is in it, as it is in a real call.
 *   Part C (board): latency of one register read through /dev/mem (the AES ID register), the unit the register-access
 *     counts of the call profile (PQ_DMA_PROFILE) are multiplied with.
 *
 *   wakelat [--n N] [--cpu C] [--sched-only] [--size BYTES]
 * Prints a line  PQ_WAKE_US=<value>  to use as  export PQ_WAKE_US=...  (B if it ran, else A).
 * Build (board):  see docs/hardware/POLL_WINDOW.md; CMake target `wakelat` builds it on a PC.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#include <poll.h>
#include "hal.h"
#include "aes_gcm_dma.h"
#include "aes_gcm_regs.h"
#include "board_config.h"

static int64_t now_ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (int64_t)t.tv_sec * 1000000000LL + t.tv_nsec; }
static int cmp_d(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y); }
static double pct(double *v, int n, double p) { qsort(v, (size_t)n, sizeof *v, cmp_d); return v[(int)((n - 1) * p)]; }
static void pin(int cpu) { if (cpu < 0) return; cpu_set_t s; CPU_ZERO(&s); CPU_SET(cpu, &s); sched_setaffinity(0, sizeof s, &s); }

/* ---- Part A ---- */
static int g_pipe[2], g_cpu = -1, g_n = 1000;
static int64_t *g_t_wake;
static void *reader(void *a) {
    (void)a; pin(g_cpu);
    for (int i = 0; i < g_n; i++) {
        struct pollfd p = { g_pipe[0], POLLIN, 0 };
        ppoll(&p, 1, NULL, NULL);
        g_t_wake[i] = now_ns();
        char c; if (read(g_pipe[0], &c, 1) != 1) break;
    }
    return NULL;
}
static double part_a(int n, int cpu, double *p90, double *p99) {
    g_n = n; g_cpu = cpu;
    g_t_wake = calloc((size_t)n, sizeof *g_t_wake);
    double *lat = calloc((size_t)n, sizeof *lat);
    int64_t *t_w = calloc((size_t)n, sizeof *t_w);
    if (pipe(g_pipe) != 0) { perror("pipe"); exit(1); }
    pthread_t th; pthread_create(&th, NULL, reader, NULL);
    srand(7);
    for (int i = 0; i < n; i++) {
        usleep(300 + (unsigned)(rand() % 300));                  /* let the reader go to sleep (and the core idle) */
        t_w[i] = now_ns();
        if (write(g_pipe[1], "x", 1) != 1) break;
    }
    pthread_join(th, NULL);
    for (int i = 0; i < n; i++) lat[i] = (double)(g_t_wake[i] - t_w[i]) / 1000.0;
    double m = pct(lat, n, 0.5); *p90 = pct(lat, n, 0.9); *p99 = pct(lat, n, 0.99);
    free(lat); free(t_w); free(g_t_wake);
    return m;
}

/* ---- Part B ---- */
static void make_ctx(session_ctx_t *c) {
    memset(c, 0, sizeof *c); c->backend = BACKEND_HW;
    for (int i = 0; i < 32; i++) { c->aes_key_enc[i] = (uint8_t)(0x40 + i); c->aes_key_dec[i] = (uint8_t)(0x40 + i); }
    for (int i = 0; i < 12; i++) { c->iv_seed_enc[i] = (uint8_t)(0x90 + i); c->iv_seed_dec[i] = (uint8_t)(0x90 + i); }
}
static double cpu_s(void) { struct timespec t; clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t); return (double)t.tv_sec + (double)t.tv_nsec / 1e9; }
typedef int (*enc_fn)(session_ctx_t *, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t *);
static double calls(enc_fn f, size_t size, int n, double *cpu_per_call_us) {
    session_ctx_t c; make_ctx(&c);
    uint8_t *pt = calloc(1, size), *ct = calloc(1, size + 32); size_t cl;
    double *lat = calloc((size_t)n, sizeof *lat);
    for (int i = 0; i < 20; i++) f(&c, pt, size, NULL, 0, ct, &cl);              /* warm up */
    double c0 = cpu_s();
    for (int i = 0; i < n; i++) {
        int64_t t0 = now_ns();
        if (f(&c, pt, size, NULL, 0, ct, &cl) != CRYPTO_OK) { fprintf(stderr, "wakelat: a call failed\n"); exit(1); }
        lat[i] = (double)(now_ns() - t0) / 1000.0;
        usleep(200);                                                            /* idle gap: the CPU may go to sleep between jobs, as in real traffic */
    }
    *cpu_per_call_us = (cpu_s() - c0) / n * 1e6 - 200.0 * 0;                    /* usleep costs ~no CPU; kept as CPU time per call */
    double m = pct(lat, n, 0.5);
    free(pt); free(ct); free(lat);
    return m;
}

/* ---- Part C ---- */
static double reg_read_ns(int n) {
    const pq_board_t *b = pq_board_get();
    if (!b) return -1;
    int fd = open("/dev/mem", O_RDONLY | O_SYNC | O_CLOEXEC);
    if (fd < 0) return -1;
    volatile uint32_t *r = mmap(NULL, 0x1000, PROT_READ, MAP_SHARED, fd, (off_t)b->aes_base);
    close(fd);
    if (r == MAP_FAILED) return -1;
    uint32_t sink = 0;
    int64_t t0 = now_ns();
    for (int i = 0; i < n; i++) sink += r[AES_REG_ID / 4];
    double ns = (double)(now_ns() - t0) / n;
    munmap((void *)r, 0x1000);
    return sink == 0xFFFFFFFFu ? ns + 0 : ns;                                   /* sink: keep the loop */
}

int main(int argc, char **argv) {
    int n = 1000, cpu = -1, sched_only = 0; size_t size = 65536;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--n") && i + 1 < argc) n = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--cpu") && i + 1 < argc) cpu = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--size") && i + 1 < argc) size = (size_t)atol(argv[++i]);
        else if (!strcmp(argv[i], "--sched-only")) sched_only = 1;
        else { fprintf(stderr, "usage: wakelat [--n N] [--cpu C] [--size BYTES] [--sched-only]\n"); return 2; }
    }
    if (n < 20) n = 20;
    double p90, p99, a = part_a(n, cpu, &p90, &p99);
    printf("A  scheduler wake (ppoll on a pipe, %d samples%s): p50 %.1f us  p90 %.1f us  p99 %.1f us\n", n, cpu >= 0 ? ", reader pinned" : "", a, p90, p99);
    double use = a;
    const pq_board_t *b = pq_board_get();
    if (!sched_only && b && getenv("PQ_BOARD") && hal_aes_gcm_dma_init() == CRYPTO_OK) {
        if (!hal_aes_gcm_dma_irq_available()) {
            printf("B  skipped: no UIO interrupt device (%s)\n", hal_aes_gcm_dma_irq_why());
        } else {
            double cpu_p, cpu_i;
            hal_aes_gcm_dma_irq_set_mode("irq", -1);
            double lp = calls(hal_aes_gcm_dma_encrypt, size, n, &cpu_p);
            dma_irq_stats_t s0, s1; hal_aes_gcm_dma_irq_get_stats(&s0);
            double li = calls(hal_aes_gcm_dma_irq_encrypt, size, n, &cpu_i);
            hal_aes_gcm_dma_irq_get_stats(&s1);
            double wake = li - lp;
            printf("B  %zu B job: polling call p50 %.1f us (cpu %.1f us/call), interrupt call (no window) p50 %.1f us (cpu %.1f us/call)\n", size, lp, cpu_p, li, cpu_i);
            printf("B  UIO interrupt + context switch = %.1f us   (interrupt path slept in %lu of %lu jobs; irq %lu, missed %lu)\n",
                   wake, s1.slept - s0.slept, s1.jobs - s0.jobs, s1.irq - s0.irq, s1.missed - s0.missed);
            if (s1.slept - s0.slept < (s1.jobs - s0.jobs) / 2) printf("B  WARNING: most jobs did not sleep (too short for the window-less wait?): the figure is not a wake cost, use a larger --size\n");
            else if (wake > 0) use = wake;
        }
        double ns = reg_read_ns(20000);
        if (ns > 0) printf("C  one AXI-Lite register read through /dev/mem: %.0f ns (x the reads+writes per call of PQ_DMA_PROFILE = register time per call; writes cost about the same or less)\n", ns);
        else printf("C  skipped: /dev/mem not readable\n");
    } else if (!sched_only) {
        printf("B/C  skipped: no board (set PQ_BOARD=kr260_combined|pynqz2|kr260 on the board)\n");
    }
    printf("PQ_WAKE_US=%.0f\n", use);
    return 0;
}

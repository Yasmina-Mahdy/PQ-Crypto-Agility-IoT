/*
 * pollmodel.c -- the job-time model of docs/hardware/POLL_WINDOW.md as a table, and a simulation of every poll-window strategy
 * (the very pq_pw_plan() of hal/pollwin.h, no reimplementation). No hardware.
 *
 *   pollmodel table [--board B]                       expected job time per size, with its parts
 *   pollmodel sim   [--board B] [--engine aes|keccak] [--wake-us W] [--timer-us T] [--sys-us S] [--wake-cpu-us C]
 *                   [--jitter J] [--bias K]
 *
 * sim: for each size and strategy, 2000 jobs whose true duration is  model x K x (1 +- J)  (K = --bias, J = --jitter;
 * default 1.0 and 0.10), in this cost model:
 *   polling costs CPU for as long as it runs;  a sleep costs --sys-us (the system calls) + --wake-cpu-us (waking up)
 *   of CPU;  an interrupt wake-up delivers the result --wake-us after the job ends;  a timed pre-sleep ends --timer-us after
 *   its timeout (timer slack); an interrupt during the pre-sleep ends it --wake-us after the job ends.
 * Output per cell: mean latency, mean CPU, CPU as a fraction of the latency. The wait only: copies, cache maintenance and
 * register traffic are not in it (they are in the call profile). Constants are assumptions until tools/wakelat has run on the board.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pollwin.h"

static const pq_board_t *board_by(const char *n) { const pq_board_t *b = pq_board_find(n); if (!b) { fprintf(stderr, "pollmodel: unknown board %s\n", n); exit(2); } return b; }
static double urand(void) { return (double)rand() / (double)RAND_MAX; }

typedef struct { double lat, cpu; int irq; } cell_t;     /* irq: finished by an interrupt wake-up (not seen by polling) */

/* one job of true duration J (us) under `plan`; wake = interrupt latency, timer = timed-sleep overshoot */
static cell_t one_job(pq_pw_plan_t pl, double J, double wake, double timer, double sys, double wcpu) {
    cell_t r = { 0, 0, 0 };
    double t = 0;
    if (pl.presleep_us >= 1.0) {
        r.cpu += sys;
        if (J <= pl.presleep_us) { r.lat = J + wake; r.cpu += wcpu; r.irq = 1; return r; }     /* the interrupt ended the sleep */
        t = pl.presleep_us + timer; r.cpu += wcpu;
        if (J <= t) { r.lat = t; return r; }                                         /* done while still waking up */
    }
    double window = pl.poll_us < 0 ? 1e18 : pl.poll_us;
    if (J - t <= window) { r.lat = J > t ? J : t; r.cpu += (J > t ? J : t) - t; return r; }   /* seen while polling */
    r.cpu += window;                                                                  /* window over, one more look, sleep */
    r.cpu += sys + wcpu; r.lat = J + wake; r.irq = 1;
    return r;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: pollmodel table|sim [options]  (see the header of tools/pollmodel.c)\n"); return 2; }
    const char *cmd = argv[1], *bn = "kr260_combined", *eng = "aes";
    double wake = 50, timer = 50, sys = 3, wcpu = 8, jit = 0.10, bias = 1.0;
    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "--board") && i + 1 < argc) bn = argv[++i];
        else if (!strcmp(argv[i], "--engine") && i + 1 < argc) eng = argv[++i];
        else if (!strcmp(argv[i], "--wake-us") && i + 1 < argc) wake = atof(argv[++i]);
        else if (!strcmp(argv[i], "--timer-us") && i + 1 < argc) timer = atof(argv[++i]);
        else if (!strcmp(argv[i], "--sys-us") && i + 1 < argc) sys = atof(argv[++i]);
        else if (!strcmp(argv[i], "--wake-cpu-us") && i + 1 < argc) wcpu = atof(argv[++i]);
        else if (!strcmp(argv[i], "--jitter") && i + 1 < argc) jit = atof(argv[++i]);
        else if (!strcmp(argv[i], "--bias") && i + 1 < argc) bias = atof(argv[++i]);
        else { fprintf(stderr, "pollmodel: bad option %s\n", argv[i]); return 2; }
    }
    const pq_board_t *b = board_by(bn);
    int keccak = !strcmp(eng, "keccak");
    pq_model_t m = keccak ? pq_model_keccak(b) : pq_model_aes(b);
    if (!m.valid) { fprintf(stderr, "pollmodel: no model for %s on %s\n", eng, bn); return 2; }
    static const double aes_sizes[] = { 16, 64, 256, 1024, 4096, 16384, 65536 };
    static const double kec_sizes[] = { 32, 136, 1088, 4096, 16384, 65536 };
    const double *sizes = keccak ? kec_sizes : aes_sizes; int ns = keccak ? 6 : 7;

    if (!strcmp(cmd, "table")) {
        printf("# %s on %s: fclk %.3f MHz, %.0f B per unit, %.1f cycles/unit used (%.1f from the RTL alone), setup %.1f us, link %.0f B/cycle\n",
               m.name, bn, m.fclk_hz / 1e6, m.block_bytes, m.cycles_per_unit, m.rtl_cycles, m.setup_us, m.axi_bytes);
        printf("%-8s %-8s %-10s %-10s %-10s %-10s\n", "bytes", "units", "cycles_us", "setup_us", "link_us", "expected_us");
        for (int i = 0; i < ns; i++) {
            double in = sizes[i], out = keccak ? 32 : sizes[i] + 16;
            double e = pq_model_expected_us(&m, in, out);
            double big = in > out ? in : out;
            double bw = big / (m.axi_bytes * m.fclk_hz) * 1e6;
            printf("%-8.0f %-8.0f %-10.3f %-10.3f %-10.3f %-10.3f\n", sizes[i], keccak ? (double)((long)(in / m.block_bytes) + 1) : (double)((long)((big + 15) / 16) + 1),
                   e - m.setup_us > 0 ? e - m.setup_us : 0.0, m.setup_us, bw, e);
        }
        return 0;
    }
    if (strcmp(cmd, "sim") != 0) { fprintf(stderr, "pollmodel: unknown command %s\n", cmd); return 2; }

    printf("# sim: %s on %s, true job = model x %.2f +-%.0f%%, wake %.0f us, timer overshoot %.0f us, sleep cpu %.0f+%.0f us\n",
           m.name, bn, bias, jit * 100, wake, timer, sys, wcpu);
    printf("%-8s %-10s | %-9s %-9s %-9s %-9s %-9s %-9s %-9s   (mean latency us / cpu us / cpu fraction)\n", "bytes", "job_us", "fixed", "wakecost", "predict", "sleeppoll", "adaptive", "poll", "irq");
    srand(12345);
    pq_pollwin_t w[PQ_PW_NMODES];
    for (int k = 0; k < PQ_PW_NMODES; k++) { pq_pw_init(&w[k], 50.0); w[k].mode = (pq_pw_mode_t)k; w[k].wake_us = wake; }
    for (int i = 0; i < ns; i++) {
        double in = sizes[i], out = keccak ? 32 : sizes[i] + 16, P = pq_model_expected_us(&m, in, out);
        printf("%-8.0f %-10.2f |", sizes[i], P * bias);
        for (int k = 0; k < PQ_PW_NMODES; k++) {
            double sl = 0, sc = 0; int N = 2000;
            for (int j = 0; j < N; j++) {
                double J = P * bias * (1.0 + jit * (2.0 * urand() - 1.0));
                pq_pw_plan_t pl = pq_pw_plan(&w[k], &m, in, out);
                cell_t c = one_job(pl, J, wake, timer, sys, wcpu);
                sl += c.lat; sc += c.cpu;
                if (k == PQ_PW_ADAPTIVE) {                       /* what dma_irq_wait feeds back: how long, whether it slept, what was proven by then */
                    pq_pw_observe(&w[k], in + out, c.lat, c.irq, c.irq ? pl.presleep_us + (pl.poll_us > 0 ? pl.poll_us : 0) : 0.0);
                }
            }
            printf(" %6.1f/%-5.1f/%.2f", sl / N, sc / N, sc / sl);
        }
        printf("\n");
    }
    return 0;
}

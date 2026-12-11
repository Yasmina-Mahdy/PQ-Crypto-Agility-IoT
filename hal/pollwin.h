#ifndef PQ_POLLWIN_H
#define PQ_POLLWIN_H

/*
 * pollwin.h -- how long to poll before sleeping on the interrupt (header only, used by dma_irq_wait).
 * Strategy chosen at run time with PQ_POLL_MODE; the DEFAULT is "fixed" = the 50 us window the interrupt path always had.
 *
 *   fixed      poll PQ_IRQ_POLL_US (default 50 us), then sleep                         (default, unchanged)
 *   wakecost   predicted job time P < wake cost W: poll through the job; else sleep at once
 *   predict    poll through the predicted job time (P x slack); sleep only if the job overruns
 *   sleeppoll  sleep until P - W (the wake latency is spent BEFORE the job ends), then poll the tail
 *   adaptive   as sleeppoll/wakecost, with P = running average of the measured completion per size bucket
 *              (cold bucket: the fixed window; model not needed)
 *   poll       reference: poll until the job ends (never sleeps)
 *   irq        reference: no poll window (one status read, then sleep)
 *
 * W = measured sleep+wake latency (PQ_WAKE_US; tools/wakelat measures it on the board). P = poll_model.h.
 * pq_pw_plan() is a pure function (no clock, no device), so the decision logic is unit-tested on a PC and the
 * simulation in tools/pollmodel.c runs the very same code. See docs/hardware/POLL_WINDOW.md.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "poll_model.h"

typedef enum { PQ_PW_FIXED = 0, PQ_PW_WAKECOST, PQ_PW_PREDICT, PQ_PW_SLEEPPOLL, PQ_PW_ADAPTIVE, PQ_PW_POLL, PQ_PW_IRQ, PQ_PW_NMODES } pq_pw_mode_t;

static inline const char *pq_pw_name(pq_pw_mode_t m) {
    static const char *const n[PQ_PW_NMODES] = { "fixed", "wakecost", "predict", "sleeppoll", "adaptive", "poll", "irq" };
    return (unsigned)m < PQ_PW_NMODES ? n[m] : "?";
}
/* 0 = ok (*out set); -1 = unknown name (*out untouched) */
static inline int pq_pw_parse(const char *s, pq_pw_mode_t *out) {
    for (int i = 0; s && i < PQ_PW_NMODES; i++) if (strcmp(s, pq_pw_name((pq_pw_mode_t)i)) == 0) { *out = (pq_pw_mode_t)i; return 0; }
    return -1;
}

#define PQ_PW_WAKE_US_DEFAULT   50.0    /* placeholder for boards without a measured value; kr260_combined: board_config.h wake_us (54 us) */
#define PQ_PW_SLACK_DEFAULT      1.25   /* poll/prediction margin over the predicted time */
#define PQ_PW_MIN_SLEEP_US       20.0   /* never start a pre-sleep shorter than this (the syscall costs about that) */
#define PQ_PW_ALPHA              0.25   /* adaptive: weight of the newest observation */
#define PQ_PW_BUCKETS            28     /* log2 of the job bytes */

typedef struct {
    pq_pw_mode_t mode;
    double       fixed_us;                    /* window of "fixed", and the cold-bucket window of "adaptive" */
    double       wake_us;                     /* W */
    double       slack;
    double       ewma_us[PQ_PW_BUCKETS];      /* adaptive: running average of the completion time per bucket (0 = none yet) */
    unsigned     n_obs[PQ_PW_BUCKETS];
} pq_pollwin_t;

typedef struct {
    double presleep_us;     /* >0: sleep this long on the interrupt first (a timer-bounded wait; an interrupt ends it early) */
    double poll_us;         /* then poll this long; < 0 = until the job ends (no limit but the deadline); 0 = none */
} pq_pw_plan_t;

static inline void pq_pw_init(pq_pollwin_t *w, double fixed_us) {
    memset(w, 0, sizeof *w);
    w->mode = PQ_PW_FIXED; w->fixed_us = fixed_us; w->wake_us = PQ_PW_WAKE_US_DEFAULT; w->slack = PQ_PW_SLACK_DEFAULT;
}

/* PQ_POLL_MODE, PQ_WAKE_US, PQ_POLL_SLACK. An unknown PQ_POLL_MODE keeps "fixed" and is reported once. */
static inline void pq_pw_init_env(pq_pollwin_t *w, double fixed_us) {
    pq_pw_init(w, fixed_us);
    const pq_board_t *bd = pq_board_get();
    if (bd && bd->wake_us > 0) w->wake_us = bd->wake_us;                         /* the board's measured wake cost */
    if (bd && bd->poll_mode && *bd->poll_mode) pq_pw_parse(bd->poll_mode, &w->mode);   /* the board's default strategy */
    const char *e = getenv("PQ_POLL_MODE");
    if (e && *e) {
        if (pq_pw_parse(e, &w->mode) != 0) {
            fprintf(stderr, "dma_irq: PQ_POLL_MODE=\"%s\" is not one of fixed wakecost predict sleeppoll adaptive poll irq: using fixed\n", e);
            w->mode = PQ_PW_FIXED;
        }
    }
    e = getenv("PQ_WAKE_US");   if (e && *e && atof(e) >= 0) w->wake_us = atof(e);
    e = getenv("PQ_POLL_SLACK"); if (e && *e && atof(e) >= 1.0) w->slack = atof(e);
}

static inline int pq_pw_bucket(double bytes) {
    int b = 0; double v = bytes < 1 ? 1 : bytes;
    while (v >= 2.0 && b < PQ_PW_BUCKETS - 1) { v /= 2.0; b++; }
    return b;
}

/* "poll through the job P" or "sleep first": the part that wakecost, sleeppoll and adaptive share once P is known */
static inline pq_pw_plan_t pq_pw_from_prediction(const pq_pollwin_t *w, double P, int sleep_first) {
    pq_pw_plan_t p = { 0, 0 };
    if (P < w->wake_us) { p.poll_us = P * w->slack; return p; }                 /* cheaper to spin than to sleep and wake */
    if (!sleep_first) return p;                                                 /* wakecost: the job is long, sleep at once */
    double pre = P - w->wake_us;                                                /* the wake latency is paid before the job ends */
    if (pre < PQ_PW_MIN_SLEEP_US) { p.poll_us = P * w->slack; return p; }
    p.presleep_us = pre;
    p.poll_us = P * (w->slack - 1.0) + 5.0;                                     /* the tail: overrun margin + a little */
    return p;
}

static inline pq_pw_plan_t pq_pw_plan(const pq_pollwin_t *w, const pq_model_t *m, double in_bytes, double out_bytes) {
    pq_pw_plan_t p = { 0, w->fixed_us };
    double P = (m && m->valid) ? pq_model_expected_us(m, in_bytes, out_bytes) : 0.0;
    switch (w->mode) {
    case PQ_PW_FIXED:     break;
    case PQ_PW_POLL:      p.poll_us = -1; break;
    case PQ_PW_IRQ:       p.poll_us = 0; break;
    case PQ_PW_WAKECOST:  if (P > 0) p = pq_pw_from_prediction(w, P, 0); break;
    case PQ_PW_PREDICT:   if (P > 0) { p.poll_us = P * w->slack + 2.0; } break;
    case PQ_PW_SLEEPPOLL: if (P > 0) p = pq_pw_from_prediction(w, P, 1); break;
    case PQ_PW_ADAPTIVE: {
        int b = pq_pw_bucket(in_bytes + out_bytes);
        if (w->n_obs[b] > 0) p = pq_pw_from_prediction(w, w->ewma_us[b], 1);    /* else: cold bucket, the fixed window */
        break; }
    default: break;
    }
    return p;
}

/* Adaptive: record how long the job took (wait entry to completion). A completion found after sleeping is inflated by the
 * wake latency, so that is taken off again (never below what the poll window already proved: `floor_us`). */
static inline void pq_pw_observe(pq_pollwin_t *w, double bytes, double elapsed_us, int woke_by_irq, double floor_us) {
    if (w->mode != PQ_PW_ADAPTIVE) return;
    double t = elapsed_us - (woke_by_irq ? w->wake_us : 0.0);
    if (t < floor_us) t = floor_us;
    if (t < 0.1) t = 0.1;
    int b = pq_pw_bucket(bytes);
    w->ewma_us[b] = w->n_obs[b] ? (1.0 - PQ_PW_ALPHA) * w->ewma_us[b] + PQ_PW_ALPHA * t : t;
    if (w->n_obs[b] < 1000000u) w->n_obs[b]++;
}

#endif /* PQ_POLLWIN_H */

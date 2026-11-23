#ifndef PQ_DMA_PROF_H
#define PQ_DMA_PROF_H

/*
 * dma_prof.h -- per-call timing breakdown of the AES DMA path (header only). OFF by default: with PQ_DMA_PROFILE unset the
 * only cost in the data path is one pointer test per phase boundary.
 *
 *   PQ_DMA_PROFILE=1   accumulate, and print one summary line per phase at process exit (stderr)
 *
 * Phases of one call (their sum is the call; nothing is left out):
 *   setup     register writes and reads that start the job (S2MM + core + MM2S), up to the start of the wait
 *   copy_in   AAD | pad | message into the DMA buffer (zeroing of the padding included)
 *   sync      cache maintenance: sync_for_device before the job, sync_for_cpu after, the clean after the plaintext wipe
 *             (cached mode; each is one sysfs write = one system call)
 *   wait      from the end of setup to the completion status, including the clear of the IOC bit (poll or interrupt)
 *   copy_out  result and tag out of the DMA buffer
 *   wipe      memset of the buffer after the job (the clean that follows is counted under sync)
 *   book      everything else: argument checks, IV, sequence number, the constant-time tag compare
 * Counters per call: register writes, register reads outside the wait loop, register reads inside it (these depend on
 * the job time), cache-maintenance calls and bytes.
 */
#include <stdint.h>
#include <stdio.h>
#include <time.h>

enum { PQ_PH_SETUP = 0, PQ_PH_COPY_IN, PQ_PH_SYNC, PQ_PH_WAIT, PQ_PH_COPY_OUT, PQ_PH_WIPE, PQ_PH_BOOK, PQ_PH_N };
static const char *const PQ_PH_NAME[PQ_PH_N] = { "setup", "copy_in", "sync", "wait", "copy_out", "wipe", "book" };

typedef struct {
    unsigned long calls;
    unsigned long reg_wr, reg_rd, reg_rd_wait;      /* register accesses (core + DMA); rd_wait = reads inside the completion wait */
    unsigned long sync_calls, sync_bytes;           /* cache maintenance: system calls and bytes covered */
    uint64_t      ns[PQ_PH_N];
} pq_dma_prof_t;

/* the accumulator of ONE call: lives on the caller's stack, merged into the process totals when the call ends */
typedef struct {
    pq_dma_prof_t p;
    int64_t       t_last;
    int           in_wait;
} pq_prof_call_t;

static inline int64_t pq_prof_now_ns(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec; }
static inline void pq_prof_begin(pq_prof_call_t *c) { c->p = (pq_dma_prof_t){0}; c->in_wait = 0; c->t_last = pq_prof_now_ns(); }
/* charge the time since the last boundary to `phase` */
static inline void pq_prof_mark(pq_prof_call_t *c, int phase) { if (!c) return; int64_t n = pq_prof_now_ns(); c->p.ns[phase] += (uint64_t)(n - c->t_last); c->t_last = n; }
static inline void pq_prof_add(pq_dma_prof_t *t, const pq_dma_prof_t *c) {
    t->calls += c->calls; t->reg_wr += c->reg_wr; t->reg_rd += c->reg_rd; t->reg_rd_wait += c->reg_rd_wait;
    t->sync_calls += c->sync_calls; t->sync_bytes += c->sync_bytes;
    for (int i = 0; i < PQ_PH_N; i++) t->ns[i] += c->ns[i];
}
static inline void pq_prof_print(FILE *f, const char *tag, const pq_dma_prof_t *t) {
    if (!t->calls) { fprintf(f, "dma_profile[%s]: no calls\n", tag); return; }
    double n = (double)t->calls, tot = 0;
    for (int i = 0; i < PQ_PH_N; i++) tot += (double)t->ns[i];
    fprintf(f, "dma_profile[%s]: calls=%lu per call: total=%.2f us", tag, t->calls, tot / n / 1000.0);
    for (int i = 0; i < PQ_PH_N; i++) fprintf(f, " %s=%.2f us (%.0f%%)", PQ_PH_NAME[i], (double)t->ns[i] / n / 1000.0, tot > 0 ? 100.0 * (double)t->ns[i] / tot : 0.0);
    fprintf(f, " | reg_wr=%.1f reg_rd=%.1f reg_rd_in_wait=%.1f sync_calls=%.1f sync_bytes=%.0f\n",
            (double)t->reg_wr / n, (double)t->reg_rd / n, (double)t->reg_rd_wait / n, (double)t->sync_calls / n, (double)t->sync_bytes / n);
}

#endif /* PQ_DMA_PROF_H */

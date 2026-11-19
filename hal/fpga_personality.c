/*
 * fpga_personality.c -- see fpga_personality.h.
 *
 * One mutex (F.mu) guards the state; the policy thread is the only one that switches, and it does the
 * slow part (quiesce, load, self-test) without F.mu, so fpga_pq_begin/end never wait for a switch.
 */
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "fpga_personality.h"

static struct {
    pthread_mutex_t mu;
    pthread_cond_t  wake;          /* to the policy thread: something changed */
    pthread_cond_t  changed;       /* from it: a switch finished */
    pthread_t       th;
    int             active, stop;
    fpga_ops_t      ops;
    fpga_policy_t   pol;
    fpga_design_t   cur, want;     /* want: manual request (FPGA_NONE = none) */
    int             switching, pq_pending;
    uint64_t        last_swap, last_pq_end, since;
    unsigned long   swaps, failures;
    int             fail_streak;   /* consecutive failed switches: the wait before the next one doubles */
    double          last_ms, total_ms, max_ms, ms_in[3];
} F = { .mu = PTHREAD_MUTEX_INITIALIZER, .wake = PTHREAD_COND_INITIALIZER, .changed = PTHREAD_COND_INITIALIZER };

static uint64_t now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000u + (uint64_t)t.tv_nsec / 1000000u;
}

const char *fpga_design_name(fpga_design_t d)
{
    return d == FPGA_AES ? "AES-GCM" : d == FPGA_KECCAK ? "Keccak" : "none";
}

/* Policy thread only. Returns with F.mu held, as it was entered. */
static void do_switch(fpga_design_t target)
{
    fpga_design_t from = F.cur;
    uint64_t t0 = now_ms();
    F.ms_in[from] += (double)(t0 - F.since);
    F.since = t0;
    F.switching = 1;
    pthread_mutex_unlock(&F.mu);

    printf("  [FPGA] switching %s -> %s\n", fpga_design_name(from), fpga_design_name(target));
    int ok = 0;
    int lk = F.ops.quiesce_aes ? F.ops.quiesce_aes() : 0;
    if (lk != 0) {
        /* an AES-GCM call did not finish in time: never reload under it (the bus could hang) */
        printf("  [FPGA] the AES-GCM accelerator stayed busy -- switch abandoned, retrying later\n");
        pthread_mutex_lock(&F.mu);          /* quiesce failed before detaching anything: nothing changed */
        F.failures++;
        F.fail_streak++;
        F.switching = 0;
        F.last_swap = now_ms();
        pthread_cond_broadcast(&F.changed);
        return;
    }
    if (F.ops.suspend_keccak && F.ops.suspend_keccak() != 0) {
        /* a Keccak job is still running: never load another bitstream under it. The AES accelerator was detached by
         * quiesce_aes; give it back (it only was attached if the AES design is the one still loaded) and try later. */
        printf("  [FPGA] the Keccak accelerator stayed busy -- switch abandoned, retrying later\n");
        if (F.ops.release_aes) F.ops.release_aes();
        if (from == FPGA_AES && F.ops.attach_aes && F.ops.attach_aes() != 0)
            printf("  [FPGA] the AES-GCM accelerator did not pass its self-test again -- AES in software\n");
        pthread_mutex_lock(&F.mu);
        F.failures++;
        F.fail_streak++;
        F.switching = 0;
        F.last_swap = now_ms();
        pthread_cond_broadcast(&F.changed);
        return;
    }
    int rc = F.ops.load ? F.ops.load(target) : -1;
    if (F.ops.release_aes) F.ops.release_aes();
    if (rc == 0) {
        if (target == FPGA_AES)    ok = F.ops.attach_aes    ? F.ops.attach_aes() == 0    : 1;
        if (target == FPGA_KECCAK) ok = F.ops.attach_keccak ? F.ops.attach_keccak() == 0 : 1;
    }
    uint64_t t1 = now_ms();
    double ms = (double)(t1 - t0);
    if (rc != 0)  printf("  [FPGA] loading the %s design failed -- both accelerators in software\n", fpga_design_name(target));
    else if (!ok) printf("  [FPGA] the %s design did not pass its self-test -- software\n", fpga_design_name(target));
    else          printf("  [FPGA] %s design loaded and self-tested in %.0f ms\n", fpga_design_name(target), ms);

    pthread_mutex_lock(&F.mu);
    F.ms_in[FPGA_NONE] += ms;             /* switching time counts as "nothing loaded" */
    F.cur = ok ? target : FPGA_NONE;
    F.switching = 0;
    F.since = t1;
    F.last_swap = t1;
    if (ok) {
        F.fail_streak = 0;
        F.swaps++;
        F.last_ms = ms;
        F.total_ms += ms;
        if (ms > F.max_ms) F.max_ms = ms;
    } else {
        F.failures++;
        F.fail_streak++;
    }
    pthread_cond_broadcast(&F.changed);
}

static void *policy_main(void *arg)
{
    (void)arg;
    pthread_mutex_lock(&F.mu);
    while (!F.stop) {
        uint64_t now = now_ms();
        fpga_design_t target = F.cur;
        if (F.pol.manual) {
            if (F.want != FPGA_NONE) target = F.want;
        } else if (F.pq_pending > 0) {
            target = FPGA_KECCAK;
        } else if (F.cur != FPGA_AES && now - F.last_pq_end >= F.pol.grace_ms) {
            target = FPGA_AES;
        }
        uint64_t dwell = (uint64_t)F.pol.dwell_ms << (F.fail_streak < 5 ? F.fail_streak : 5);   /* back off after failures */
        if (F.fail_streak && dwell > 60000 && F.pol.dwell_ms <= 60000) dwell = 60000;
        int dwell_ok = F.last_swap == 0 || now - F.last_swap >= dwell;
        if (target != F.cur && dwell_ok) {
            do_switch(target);
            continue;
        }
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 50 * 1000000L;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
        pthread_cond_timedwait(&F.wake, &F.mu, &ts);
    }
    pthread_mutex_unlock(&F.mu);
    return NULL;
}

int fpga_personality_start(const fpga_ops_t *ops, const fpga_policy_t *policy, fpga_design_t initial)
{
    pthread_mutex_lock(&F.mu);
    if (F.active) { pthread_mutex_unlock(&F.mu); return 0; }
    F.ops = *ops;
    F.pol = policy ? *policy : (fpga_policy_t){ 0 };
    if (!policy) { F.pol.dwell_ms = 2000; F.pol.grace_ms = 500; }
    F.cur = initial;
    F.want = FPGA_NONE;
    F.stop = 0;
    F.pq_pending = 0;
    F.last_swap = 0;
    F.last_pq_end = 0;
    F.since = now_ms();
    F.swaps = F.failures = 0;
    F.fail_streak = 0;
    F.last_ms = F.total_ms = F.max_ms = 0;
    memset(F.ms_in, 0, sizeof F.ms_in);
    int rc = pthread_create(&F.th, NULL, policy_main, NULL);
    if (rc == 0) F.active = 1;
    pthread_mutex_unlock(&F.mu);
    return rc == 0 ? 0 : -1;
}

void fpga_personality_stop(void)
{
    pthread_mutex_lock(&F.mu);
    if (!F.active) { pthread_mutex_unlock(&F.mu); return; }
    F.stop = 1;
    pthread_cond_broadcast(&F.wake);
    pthread_mutex_unlock(&F.mu);
    pthread_join(F.th, NULL);
    pthread_mutex_lock(&F.mu);
    F.active = 0;
    pthread_mutex_unlock(&F.mu);
}

int fpga_personality_active(void)
{
    pthread_mutex_lock(&F.mu);
    int a = F.active;
    pthread_mutex_unlock(&F.mu);
    return a;
}

void fpga_pq_begin(void)
{
    pthread_mutex_lock(&F.mu);
    if (F.active) {
        F.pq_pending++;
        pthread_cond_broadcast(&F.wake);
        if (F.pol.wait_ms && !F.pol.manual) {         /* optionally join the Keccak batch */
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_sec += F.pol.wait_ms / 1000;
            ts.tv_nsec += (long)(F.pol.wait_ms % 1000) * 1000000L;
            if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
            while (F.active && F.cur != FPGA_KECCAK)
                if (pthread_cond_timedwait(&F.changed, &F.mu, &ts) != 0) break;
        }
    }
    pthread_mutex_unlock(&F.mu);
}

void fpga_pq_end(void)
{
    pthread_mutex_lock(&F.mu);
    if (F.active) {
        if (F.pq_pending > 0) F.pq_pending--;
        F.last_pq_end = now_ms();
        pthread_cond_broadcast(&F.wake);
    }
    pthread_mutex_unlock(&F.mu);
}

void fpga_request(fpga_design_t d)
{
    pthread_mutex_lock(&F.mu);
    F.pol.manual = d != FPGA_NONE;
    F.want = d;
    pthread_cond_broadcast(&F.wake);
    pthread_mutex_unlock(&F.mu);
}

void fpga_get_stats(fpga_stats_t *out)
{
    pthread_mutex_lock(&F.mu);
    memset(out, 0, sizeof *out);
    out->current = F.cur;
    out->switching = F.switching;
    out->manual = F.pol.manual;
    out->pq_pending = F.pq_pending;
    out->swaps = F.swaps;
    out->swap_failures = F.failures;
    out->last_swap_ms = F.last_ms;
    out->total_swap_ms = F.total_ms;
    out->max_swap_ms = F.max_ms;
    memcpy(out->ms_in, F.ms_in, sizeof F.ms_in);
    if (F.active && !F.switching) out->ms_in[F.cur] += (double)(now_ms() - F.since);
    pthread_mutex_unlock(&F.mu);
}

/*
 * hal_keccak/hal_keccak.c
 * Routes SHA-3 / SHAKE to the FPGA (keccak_hw.c) or software (keccak_sw.c).
 *
 * Why the context buffers the message: the accelerator takes a complete
 * message in one DMA transfer and resets its sponge for the next one, so it
 * cannot absorb in pieces or continue squeezing. The HAL therefore
 *   - collects absorb() calls in RAM,
 *   - at the first squeeze asks the FPGA for up to 127 lanes (1016 bytes)
 *     in one go and serves later squeezes from that cache,
 *   - if more output is needed (or anything fails) it replays the buffered
 *     message into the software sponge, skips what was already served and
 *     carries on, so the caller always sees one consistent stream.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include "hal_keccak.h"
#include "keccak_hw.h"
#include "keccak_sw.h"
#include "../hal/fpga_state.h"
#include "../hal/board_config.h"
#include "../hal/hw_queue.h"
#include "../hal/hal_timing.h"

/* PQ_STATS=1 (demo UI): call-to-result time of each FPGA run and one-shot software hash (hal_timing.h). Asynchronous
 * jobs and incremental software squeezes are counted but not timed. fallback = FPGA busy or failed, served in software. */
enum { HT_KEC_FPGA, HT_KEC_SW, HT_KEC_N };
static ht_slot g_ht_kec[HT_KEC_N] = {
    [HT_KEC_FPGA] = { .engine = "keccak", .backend = "fpga" },
    [HT_KEC_SW]   = { .engine = "keccak", .backend = "software" },
};
#define HT_ON() (ht_enabled() ? (ht_register(g_ht_kec, HT_KEC_N), 1) : 0)

#define MAX_FAILS_BEFORE_DISABLE 3
#define E_VERIFY (-100)              /* FPGA result differed from software (KECCAK_VERIFY=1) */

/* Shared by every thread that calls the HAL: all accessed with __atomic builtins (relaxed is enough, they are
 * independent flags/counters). Settings read from the environment (g_strict ... g_sq_lanes) are written only by
 * hal_keccak_init(), which must not run concurrently with other HAL calls. */
static keccak_backend_t g_backend = KECCAK_BACKEND_SW;
static int  g_hw_ok;                 /* FPGA usable right now */
static int  g_want_hw;               /* FPGA requested: software is only the fallback while it is unusable */
static int  g_verify;                /* KECCAK_VERIFY=1: cross-check every FPGA result with software */
static unsigned g_retry_s = 5;       /* seconds between attempts to bring a dead FPGA back (0 = never) */
static time_t g_last_probe;           /* atomic: read outside g_probe_lock, written inside it */
static pthread_mutex_t g_probe_lock = PTHREAD_MUTEX_INITIALIZER;
#define HW_OK() __atomic_load_n(&g_hw_ok, __ATOMIC_RELAXED)
#define LD(v)    __atomic_load_n(&(v), __ATOMIC_RELAXED)
#define ST(v, x) __atomic_store_n(&(v), (x), __ATOMIC_RELAXED)
static int  g_strict;
static size_t g_min_hw;
static unsigned g_sq_lanes = 63;   /* SHAKE: minimum lanes fetched at the first squeeze (63 = 504 B) */
static int  g_fail_run;
static int  g_warned;
static int  g_suspended;             /* the Keccak bitstream is not loaded (bitstream switching): never touch the FPGA */
static hal_keccak_stats g_stats;
/* The one asynchronous job that may hold the engine (hal_keccak_submit .. hal_keccak_wait / hal_keccak_cancel / lease expiry).
 * Everything below is under g_am. Exactly one of wait, cancel, the lease reaper and shutdown clears `active`, and the one that does
 * calls hwq_leave once: so the queue's hold on the engine is released exactly once per submit that took it. `gen` names the hold,
 * so a job whose lease was reclaimed (and whose engine may belong to someone else now) never finishes someone else's job. */
static pthread_mutex_t g_am = PTHREAD_MUTEX_INITIALIZER;
static struct { int active, finishing; uint64_t gen, deadline_ns; size_t size; pthread_t owner; } g_as;
static unsigned long g_lease_us = 10000;            /* KECCAK_ASYNC_LEASE_US */
static unsigned long g_reclaims;                    /* under g_am */
static _Atomic int g_as_active;                     /* mirror of g_as.active for a lock-free first look */
static void async_reap(void);
static pq_hwq_t g_kq = PQ_HWQ_INIT;     /* bounded-wait queue in front of the FPGA (hal/hw_queue.h) */
static const pq_hwq_cfg_t *kq_board_cfg(void) { const pq_board_t *b = pq_board_get(); return b ? &b->keccak_q : NULL; }
void hal_keccak_hwq_get_stats(pq_hwq_stats_t *s) { hwq_get_stats(&g_kq, s); }
void hal_keccak_hwq_reset_stats(void) { hwq_reset_stats(&g_kq); }
void hal_keccak_hwq_set_cfg_for_test(const pq_hwq_cfg_t *cfg) { hwq_set_cfg(&g_kq, cfg); }
void hal_keccak_hwq_unresolve_for_test(void) { hwq_unresolve(&g_kq); }
unsigned long hal_keccak_async_reclaims(void) { pthread_mutex_lock(&g_am); unsigned long r = g_reclaims; pthread_mutex_unlock(&g_am); return r; }

#define STAT_INC(f, n) __atomic_add_fetch(&g_stats.f, (n), __ATOMIC_RELAXED)

static void *xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) { fprintf(stderr, "hal_keccak: out of memory\n"); abort(); }
    return p;
}

/* Known-answer test run before the FPGA is trusted: messages that are not a multiple of the
 * 8/16-byte bus width, fixed and extendable output. A wrong or mis-laid-out result (for example
 * a DMA/port width mismatch) must never be used for cryptography, so it counts as "unavailable". */
static int hw_selftest(void) {
    static const struct { int mode; size_t len; unsigned lanes; } t[] = {
        { KECCAK_MODE_SHA3_256, 3, 4 },  { KECCAK_MODE_SHAKE128, 16, 16 },
        { KECCAK_MODE_SHA3_512, 17, 8 }, { KECCAK_MODE_SHAKE256, 40, 21 } };
    uint8_t msg[40], hw[KECCAK_MAX_OUT_BYTES], sw[KECCAK_MAX_OUT_BYTES];
    for (unsigned i = 0; i < sizeof msg; i++) msg[i] = (uint8_t)(i * 7 + 3);
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
        int rc;
        /* another thread/process may be using the accelerator right now: wait a little, it is not a fault */
        for (int tries = 0; (rc = keccak_hw_run(t[i].mode, msg, t[i].len, hw, t[i].lanes)) == KECCAK_E_BUSY && tries < 200; tries++)
            usleep(1000);
        if (rc != KECCAK_OK) return rc;
        keccak_sw_hash(t[i].mode, msg, t[i].len, sw, (size_t)t[i].lanes * 8);
        if (memcmp(hw, sw, (size_t)t[i].lanes * 8)) return E_VERIFY;
    }
    return KECCAK_OK;
}

/* Open the FPGA and self-test it. Returns 0 if it is usable. */
static int hw_bringup(void) {
    int rc = keccak_hw_open();
    if (rc == KECCAK_OK && (rc = hw_selftest()) != KECCAK_OK) keccak_hw_close();
    return rc;
}

/* While the FPGA is unusable, look again every g_retry_s seconds (bitstream loaded later, a
 * transient fault gone, ...). Only a device that passes the self-test is switched back on. */
static void maybe_reenable(void) {
    if (HW_OK() || !g_want_hw || !g_retry_s || LD(g_suspended)) return;
    if (fpga_state_is("keccak") == 0) return;        /* the loader says another design is loaded */
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    if (ts.tv_sec - LD(g_last_probe) < (time_t)g_retry_s) return;
    if (pthread_mutex_trylock(&g_probe_lock) != 0) return;
    ST(g_last_probe, ts.tv_sec);
    if (keccak_hw_close_if_idle() != KECCAK_OK) {    /* an asynchronous job is in flight: never unmap under it, ask again later */
        pthread_mutex_unlock(&g_probe_lock);
        return;
    }
    if (hw_bringup() == KECCAK_OK) {
        ST(g_fail_run, 0);
        ST(g_backend, KECCAK_BACKEND_HW);
        __atomic_store_n(&g_hw_ok, 1, __ATOMIC_RELAXED);
        fprintf(stderr, "hal_keccak: FPGA available again - using it\n");
    }
    pthread_mutex_unlock(&g_probe_lock);
}

keccak_backend_t hal_keccak_init(keccak_backend_t req) {
    const char *e;
    g_strict = (e = getenv("KECCAK_STRICT")) && *e && *e != '0';
    g_verify = (e = getenv("KECCAK_VERIFY")) && *e && *e != '0';
    g_retry_s = (e = getenv("KECCAK_RETRY_SEC")) && *e ? (unsigned)strtoul(e, NULL, 0) : 5;
    {   /* messages below this go to software: KECCAK_MIN_HW_BYTES if set (0 included), else the board config's keccak_min_hw_bytes */
        const pq_board_t *b = pq_board_get();
        g_min_hw = (e = getenv("KECCAK_MIN_HW_BYTES")) && *e ? strtoul(e, NULL, 0) : (b ? (size_t)b->keccak_min_hw_bytes : 0);
    }
    g_sq_lanes = 63;
    g_lease_us = (e = getenv("KECCAK_ASYNC_LEASE_US")) && *e ? strtoul(e, NULL, 0) : 10000;
    if ((e = getenv("KECCAK_SQUEEZE_LANES")) && *e) {
        unsigned long v = strtoul(e, NULL, 0);
        if (v >= 1 && v <= KECCAK_MAX_OUT_LANES) g_sq_lanes = (unsigned)v;
    }

    if (req == KECCAK_BACKEND_AUTO) {
        e = getenv("KECCAK_BACKEND");
        if (e && !strcmp(e, "sw")) req = KECCAK_BACKEND_SW;
        else if (e && !strcmp(e, "hw")) req = KECCAK_BACKEND_HW;
    }
    ST(g_hw_ok, 0); ST(g_fail_run, 0); ST(g_warned, 0);
    g_want_hw = req != KECCAK_BACKEND_SW;
    ST(g_last_probe, 0);
    if (g_want_hw && fpga_state_is("keccak") == 0) {
        fprintf(stderr, "hal_keccak: %s says the Keccak design is not loaded - using software until it is\n",
                fpga_state_path());
    } else if (g_want_hw) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        ST(g_last_probe, ts.tv_sec);
        int rc = hw_bringup();
        if (rc == KECCAK_OK) ST(g_hw_ok, 1);
        else {
            fprintf(stderr, "hal_keccak: FPGA unavailable (%d): %s - using software%s\n", rc,
                    rc == E_VERIFY ? "self-test failed (wrong FPGA output)" :
                    rc == KECCAK_E_BUSY ? "in use by another process (or lock file unusable)" : keccak_hw_last_error(),
                    g_retry_s ? ", will retry" : "");
            if (g_strict) abort();
        }
    }
    ST(g_backend, HW_OK() ? KECCAK_BACKEND_HW : KECCAK_BACKEND_SW);
    return LD(g_backend);
}

/* Bitstream switching (hal/fpga_personality.c). Suspend: from now on every call is served in software, the
 * retry timer is off, a job in progress gets up to ~1 s to finish (KECCAK_SUSPEND_WAIT_MS overrides, for tests),
 * then the FPGA mapping is dropped - but ONLY if the engine is idle at that moment (checked and unmapped under
 * the driver lock). If a job is still in flight the suspend is ABANDONED: nothing is unmapped, the previous
 * state (g_suspended, g_hw_ok, backend) is restored, the driver keeps using the hardware and KECCAK_E_BUSY is
 * returned; the caller must not load another bitstream and may ask again later. No retry loop here.
 * Resume: open and self-test the FPGA again (only once the Keccak design is loaded); KECCAK_OK = it is used
 * again; KECCAK_E_BUSY = a job is in flight, nothing changed. */
int hal_keccak_hw_suspend(void) {
    unsigned wait_ms = 1000;
    const char *e = getenv("KECCAK_SUSPEND_WAIT_MS");
    if (e && *e) wait_ms = (unsigned)strtoul(e, NULL, 0);
    int prev_susp = LD(g_suspended), prev_ok = __atomic_load_n(&g_hw_ok, __ATOMIC_RELAXED);
    keccak_backend_t prev_be = LD(g_backend);
    ST(g_suspended, 1);
    __atomic_store_n(&g_hw_ok, 0, __ATOMIC_RELAXED);
    ST(g_backend, KECCAK_BACKEND_SW);
    for (unsigned i = 0; i < wait_ms && keccak_hw_busy(); i++) { async_reap(); usleep(1000); }   /* a leaked async job does not block the switch */
    pthread_mutex_lock(&g_probe_lock);               /* not while maybe_reenable is bringing it up */
    int rc = keccak_hw_close_if_idle();
    if (rc != KECCAK_OK) {                           /* abandon: leave everything as it was */
        __atomic_store_n(&g_hw_ok, prev_ok, __ATOMIC_RELAXED);
        ST(g_backend, prev_be);
        ST(g_suspended, prev_susp);
    }
    pthread_mutex_unlock(&g_probe_lock);
    if (rc != KECCAK_OK) {
        fprintf(stderr, "hal_keccak: suspend refused - a Keccak job is still in flight, hardware stays in use\n");
        return KECCAK_E_BUSY;
    }
    return KECCAK_OK;
}

int hal_keccak_hw_resume(void) {
    if (!g_want_hw) { ST(g_suspended, 0); return KECCAK_E_NODEV; }
    pthread_mutex_lock(&g_probe_lock);
    if (keccak_hw_close_if_idle() != KECCAK_OK) {    /* a job is in flight: do not unmap under it, change nothing */
        pthread_mutex_unlock(&g_probe_lock);
        fprintf(stderr, "hal_keccak: resume refused - a Keccak job is still in flight\n");
        return KECCAK_E_BUSY;
    }
    int rc = hw_bringup();
    if (rc == KECCAK_OK) {
        ST(g_fail_run, 0);
        ST(g_backend, KECCAK_BACKEND_HW);
        __atomic_store_n(&g_hw_ok, 1, __ATOMIC_RELAXED);
    }
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    ST(g_last_probe, ts.tv_sec);
    ST(g_suspended, 0);
    pthread_mutex_unlock(&g_probe_lock);
    fprintf(stderr, "hal_keccak: %s\n", rc == KECCAK_OK ? "FPGA self-test passed - using it"
                                                     : "FPGA self-test failed after loading the Keccak design - using software");
    return rc;
}

void hal_keccak_shutdown(void) {
    g_want_hw = 0;
    keccak_hw_close();
    pthread_mutex_lock(&g_am);                /* a job still submitted: the driver is closed under it, release the queue's hold */
    if (g_as.active) { size_t sz = g_as.size; g_as.gen++; g_as.active = 0; g_as.finishing = 0; atomic_store(&g_as_active, 0); hwq_leave(&g_kq, kq_board_cfg(), sz, 0); }
    pthread_mutex_unlock(&g_am);
    ST(g_hw_ok, 0);
    ST(g_backend, KECCAK_BACKEND_SW);
}

keccak_backend_t hal_keccak_backend(void) { return LD(g_backend); }

void hal_keccak_get_stats(hal_keccak_stats *s) {
    s->hw_calls     = LD(g_stats.hw_calls);
    s->hw_bytes_in  = LD(g_stats.hw_bytes_in);
    s->hw_fail      = LD(g_stats.hw_fail);
    s->sw_calls     = LD(g_stats.sw_calls);
    s->hw_busy      = LD(g_stats.hw_busy);
}
void hal_keccak_reset_stats(void) {
    ST(g_stats.hw_calls, 0); ST(g_stats.hw_bytes_in, 0); ST(g_stats.hw_fail, 0);
    ST(g_stats.sw_calls, 0); ST(g_stats.hw_busy, 0);
}

/* Common failure handling for any FPGA attempt. */
static void hw_failed(int rc) {
    if (LD(g_suspended)) return;      /* a call that raced with a bitstream switch: not an FPGA fault */
    STAT_INC(hw_fail, 1);
    if (HT_ON()) ht_fallback();
    if (g_strict) {
        fprintf(stderr, "hal_keccak: FPGA error %d: %s\n", rc, keccak_hw_last_error());
        abort();
    }
    if (!__atomic_exchange_n(&g_warned, 1, __ATOMIC_RELAXED)) {
        fprintf(stderr, "hal_keccak: FPGA error %d (%s) - falling back to software\n",
                rc, keccak_hw_last_error());
    }
    int run = __atomic_add_fetch(&g_fail_run, 1, __ATOMIC_RELAXED);
    if (run >= MAX_FAILS_BEFORE_DISABLE) {
        __atomic_store_n(&g_hw_ok, 0, __ATOMIC_RELAXED);
        ST(g_backend, KECCAK_BACKEND_SW);
        fprintf(stderr, "hal_keccak: FPGA disabled after %d consecutive failures%s\n", run,
                g_retry_s ? " (will retry)" : "");
    }
}

/* The engine is held by an asynchronous job whose lease ran out (the caller never called wait/cancel): finish it, throw the result
 * away and give the engine back. Called before every attempt to take the engine. */
static void async_reap(void) {
    if (!atomic_load_explicit(&g_as_active, memory_order_relaxed) || !g_lease_us) return;
    pthread_mutex_lock(&g_am);
    if (g_as.active && !g_as.finishing && hwq_now_ns() > g_as.deadline_ns) {
        uint8_t scratch[KECCAK_MAX_OUT_BYTES];
        int rc = keccak_hw_finish(scratch);              /* waits for the transfer (bounded by the driver timeout), releases the driver */
        size_t sz = g_as.size;
        g_as.gen++; g_as.active = 0; atomic_store(&g_as_active, 0);
        hwq_leave(&g_kq, kq_board_cfg(), sz, 0);
        if (!g_reclaims++) fprintf(stderr, "hal_keccak: an asynchronous job was neither waited on nor cancelled within %lu us: engine reclaimed\n", g_lease_us);
        pthread_mutex_unlock(&g_am);
        if (rc != KECCAK_OK && rc != KECCAK_E_ARG) hw_failed(rc);
        return;
    }
    pthread_mutex_unlock(&g_am);
}
/* 1 = the calling thread itself holds the engine with a submitted job: waiting for the engine could never succeed. */
static int async_held_by_me(void) {
    if (!atomic_load_explicit(&g_as_active, memory_order_relaxed)) return 0;
    pthread_mutex_lock(&g_am);
    int r = g_as.active && pthread_equal(g_as.owner, pthread_self());
    pthread_mutex_unlock(&g_am);
    return r;
}
/* Take the engine through the queue for a job of `size` bytes: HWQ_GO, or a software verdict (the counters are already updated). */
static int engine_gate(size_t size) {
    async_reap();
    if (async_held_by_me()) { hwq_note_fallback(&g_kq, kq_board_cfg()); STAT_INC(hw_busy, 1); if (HT_ON()) ht_fallback(); return HWQ_SW_BUSY; }
    int gate = hwq_enter(&g_kq, kq_board_cfg(), size);
    if (gate == HWQ_SW_BUSY) { STAT_INC(hw_busy, 1); if (HT_ON()) ht_fallback(); }
    return gate;
}

/* Try the FPGA for one complete message. 0 = success. */
static int hw_try(int mode, const uint8_t *in, size_t inlen, uint8_t *out, unsigned lanes) {
    maybe_reenable();
    if (!HW_OK() || inlen == 0 || inlen < g_min_hw || inlen > keccak_hw_max_input() ||
        lanes < 1 || lanes > KECCAK_MAX_OUT_LANES)
        return -1;
    int ht = HT_ON();
    uint64_t t0 = ht ? ht_now_ns() : 0;                 /* includes any wait in the queue: call-to-result */
    int gate = engine_gate(inlen);                        /* small, or busy and not worth waiting: software (-1) */
    if (gate != HWQ_GO) return -1;
    int rc = keccak_hw_run(mode, in, inlen, out, lanes);
    hwq_leave(&g_kq, kq_board_cfg(), inlen, rc == KECCAK_OK);
    if (rc == KECCAK_E_BUSY) { STAT_INC(hw_busy, 1); if (ht) ht_fallback(); return -1; }   /* FPGA in use by another process: not a failure */
    if (rc == KECCAK_OK && g_verify) {        /* KECCAK_VERIFY=1: never hand out an unchecked result */
        uint8_t ref[KECCAK_MAX_OUT_BYTES];
        keccak_sw_hash(mode, in, inlen, ref, (size_t)lanes * 8);
        if (memcmp(ref, out, (size_t)lanes * 8)) {
            fprintf(stderr, "hal_keccak: FPGA result differs from software (mode %d, %zu bytes)\n", mode, inlen);
            rc = E_VERIFY;
        }
    }
    if (rc != KECCAK_OK) { hw_failed(rc); return -1; }
    ST(g_fail_run, 0);
    STAT_INC(hw_calls, 1);
    STAT_INC(hw_bytes_in, inlen);
    if (ht) ht_record(&g_ht_kec[HT_KEC_FPGA], ht_now_ns() - t0, inlen);
    return 0;
}

/* ------------------------------------------------------------------ */
/* one-shot                                                            */
/* ------------------------------------------------------------------ */
int hal_keccak_hash(int mode, const uint8_t *in, size_t inlen,
                    uint8_t *out, size_t outlen) {
    if (mode < 0 || mode >= KECCAK_NUM_MODES) return -1;
    if (outlen == 0) return 0;

    uint8_t tmp[KECCAK_MAX_OUT_BYTES];
    size_t lanes = (outlen + 7) / 8;
    if (lanes <= KECCAK_MAX_OUT_LANES && hw_try(mode, in, inlen, tmp, (unsigned)lanes) == 0) {
        memcpy(out, tmp, outlen);
        return 0;
    }
    STAT_INC(sw_calls, 1);
    if (!HT_ON()) return keccak_sw_hash(mode, in, inlen, out, outlen);
    uint64_t t0 = ht_now_ns();
    int r = keccak_sw_hash(mode, in, inlen, out, outlen);
    ht_record(&g_ht_kec[HT_KEC_SW], ht_now_ns() - t0, inlen);
    return r;
}

/* ------------------------------------------------------------------ */
/* asynchronous one-shot                                               */
/* ------------------------------------------------------------------ */
int hal_keccak_submit(hal_keccak_job *j, int mode, const uint8_t *in, size_t inlen,
                      uint8_t *out, size_t outlen) {
    j->mode = mode; j->in = in; j->inlen = inlen; j->out = out; j->outlen = outlen; j->hw = 0;
    if (mode < 0 || mode >= KECCAK_NUM_MODES) return -1;
    if (outlen == 0) return 0;

    size_t lanes = (outlen + 7) / 8;
    maybe_reenable();
    if (HW_OK() && !g_verify && inlen != 0 && inlen >= g_min_hw && inlen <= keccak_hw_max_input() &&
        lanes <= KECCAK_MAX_OUT_LANES && engine_gate(inlen) == HWQ_GO) {      /* same gate as the synchronous path */
        int rc = keccak_hw_start(mode, in, inlen, (unsigned)lanes);
        if (rc == KECCAK_OK) {
            pthread_mutex_lock(&g_am);                          /* the queue's hold on the engine now belongs to this job */
            g_as.active = 1; g_as.finishing = 0; j->gen = ++g_as.gen; g_as.size = inlen; g_as.owner = pthread_self();
            g_as.deadline_ns = hwq_now_ns() + (uint64_t)g_lease_us * 1000u;
            atomic_store(&g_as_active, 1);
            pthread_mutex_unlock(&g_am);
            j->hw = 1; return 0;
        }
        hwq_leave(&g_kq, kq_board_cfg(), inlen, 0);             /* could not start: the engine goes back at once */
        if (rc == KECCAK_E_BUSY) { STAT_INC(hw_busy, 1); if (HT_ON()) ht_fallback(); }
        else hw_failed(rc);
    }
    STAT_INC(sw_calls, 1);                    /* software now: the job is complete on return */
    if (HT_ON()) ht_count(&g_ht_kec[HT_KEC_SW], inlen);
    return keccak_sw_hash(mode, in, inlen, out, outlen);
}

/* Take this job's hold of the engine for finishing it: 1 = it is ours (nobody reclaimed it), 0 = the lease ran out / it was cancelled. */
static int async_claim(const hal_keccak_job *j) {
    pthread_mutex_lock(&g_am);
    int mine = g_as.active && !g_as.finishing && g_as.gen == j->gen;
    if (mine) g_as.finishing = 1;                      /* the reaper leaves it alone from here */
    pthread_mutex_unlock(&g_am);
    return mine;
}
/* The job is over (finished or abandoned): release the driver's and the queue's hold. */
static void async_release(size_t size, int served) {
    pthread_mutex_lock(&g_am);
    g_as.active = 0; g_as.finishing = 0; atomic_store(&g_as_active, 0);
    pthread_mutex_unlock(&g_am);
    hwq_leave(&g_kq, kq_board_cfg(), size, served);
}

int hal_keccak_poll(hal_keccak_job *j) {
    if (!j->hw) return 1;
    pthread_mutex_lock(&g_am);
    int mine = g_as.active && g_as.gen == j->gen;
    pthread_mutex_unlock(&g_am);
    if (!mine) return 1;                      /* reclaimed: wait will redo it in software at once */
    return keccak_hw_poll() != 0;             /* errors count as "ready": wait reports them */
}

int hal_keccak_wait(hal_keccak_job *j) {
    if (!j->hw) return 0;
    j->hw = 0;
    if (!async_claim(j)) {                    /* the lease ran out and the engine was taken back: do it in software */
        STAT_INC(sw_calls, 1);
        return keccak_sw_hash(j->mode, j->in, j->inlen, j->out, j->outlen);
    }
    int rc = keccak_hw_finish(j->tmp);
    async_release(j->inlen, rc == KECCAK_OK);
    if (rc == KECCAK_OK) {
        memcpy(j->out, j->tmp, j->outlen);
        ST(g_fail_run, 0);
        STAT_INC(hw_calls, 1);
        STAT_INC(hw_bytes_in, j->inlen);
        if (HT_ON()) ht_count(&g_ht_kec[HT_KEC_FPGA], j->inlen);
        return 0;
    }
    hw_failed(rc);                            /* redo it in software from the kept input */
    STAT_INC(sw_calls, 1);
    if (HT_ON()) ht_count(&g_ht_kec[HT_KEC_SW], j->inlen);
    return keccak_sw_hash(j->mode, j->in, j->inlen, j->out, j->outlen);
}

int hal_keccak_cancel(hal_keccak_job *j) {
    if (!j->hw) return 0;
    j->hw = 0;
    if (!async_claim(j)) return 0;            /* already reclaimed: nothing is held */
    uint8_t scratch[KECCAK_MAX_OUT_BYTES];
    keccak_hw_finish(scratch);                /* the transfer cannot be stopped: let it end, drop the result */
    async_release(j->inlen, 0);
    return 0;
}

/* ------------------------------------------------------------------ */
/* incremental                                                         */
/* ------------------------------------------------------------------ */
struct hal_keccak_ctx {
    int      mode;
    uint8_t *buf;                 /* absorbed message (until switched to SW) */
    size_t   len, cap;
    int      finalized;
    int      use_sw;              /* sponge is in software from now on */
    keccak_sw_ctx sw;
    uint8_t  cache[KECCAK_MAX_OUT_BYTES];   /* FPGA output */
    size_t   cache_len;
    size_t   served;              /* bytes returned to the caller so far */
};

hal_keccak_ctx *hal_keccak_ctx_new(int mode) {
    if (mode < 0 || mode >= KECCAK_NUM_MODES) return NULL;
    hal_keccak_ctx *c = xmalloc(sizeof *c);
    memset(c, 0, sizeof *c);
    c->mode = mode;
    return c;
}

void hal_keccak_ctx_free(hal_keccak_ctx *c) {
    if (!c) return;
    free(c->buf);
    memset(c, 0, sizeof *c);       /* state may hold secrets */
    free(c);
}

hal_keccak_ctx *hal_keccak_ctx_clone(const hal_keccak_ctx *src) {
    hal_keccak_ctx *c = xmalloc(sizeof *c);
    memcpy(c, src, sizeof *c);
    c->buf = NULL;
    if (src->buf) {
        c->buf = xmalloc(src->cap);
        memcpy(c->buf, src->buf, src->len);
    }
    return c;
}

void hal_keccak_ctx_reset(hal_keccak_ctx *c) {
    int mode = c->mode;
    free(c->buf);
    memset(c, 0, sizeof *c);
    c->mode = mode;
}

/* Move the sponge to software, replaying the buffered message. */
static void switch_to_sw(hal_keccak_ctx *c) {
    if (c->use_sw) return;
    keccak_sw_init(&c->sw, c->mode);
    if (c->len) keccak_sw_absorb(&c->sw, c->buf, c->len);
    free(c->buf);
    c->buf = NULL; c->len = c->cap = 0;
    c->use_sw = 1;
    if (c->finalized) keccak_sw_finalize(&c->sw);
}

void hal_keccak_absorb(hal_keccak_ctx *c, const uint8_t *in, size_t len) {
    if (!len) return;
    if (c->use_sw) { keccak_sw_absorb(&c->sw, in, len); return; }
    maybe_reenable();
    if (c->len + len > keccak_hw_max_input() || !HW_OK()) {
        /* too big for one DMA buffer, or no FPGA: stream it in software */
        switch_to_sw(c);
        keccak_sw_absorb(&c->sw, in, len);
        return;
    }
    if (c->len + len > c->cap) {
        size_t ncap = c->cap ? c->cap : 256;
        while (ncap < c->len + len) ncap *= 2;
        uint8_t *nb = xmalloc(ncap);
        if (c->len) memcpy(nb, c->buf, c->len);
        free(c->buf);
        c->buf = nb; c->cap = ncap;
    }
    memcpy(c->buf + c->len, in, len);
    c->len += len;
}

void hal_keccak_finalize(hal_keccak_ctx *c) {
    if (c->finalized) return;
    c->finalized = 1;
    if (c->use_sw) keccak_sw_finalize(&c->sw);
}

void hal_keccak_squeeze(hal_keccak_ctx *c, uint8_t *out, size_t len) {
    if (!c->finalized) hal_keccak_finalize(c);
    if (!len) return;

    if (!c->use_sw && c->cache_len == 0) {
        /* first squeeze: one FPGA run produces everything the cache can hold */
        size_t dig = keccak_digest_len(c->mode);
        unsigned lanes = (unsigned)((dig + 7) / 8);
        if (!dig) {                      /* SHAKE: at least what is asked, at least g_sq_lanes */
            size_t want = (len + 7) / 8;
            lanes = g_sq_lanes;
            if (want > lanes) lanes = want > KECCAK_MAX_OUT_LANES ? KECCAK_MAX_OUT_LANES : (unsigned)want;
        }
        if (hw_try(c->mode, c->buf, c->len, c->cache, lanes) == 0)
            c->cache_len = dig ? dig : (size_t)lanes * 8;
        else
            switch_to_sw(c);
    }

    if (!c->use_sw) {
        size_t n = c->cache_len - c->served;
        if (n > len) n = len;
        memcpy(out, c->cache + c->served, n);
        c->served += n; out += n; len -= n;
        if (!len) return;
        /* cache exhausted: continue the same stream in software */
        switch_to_sw(c);
        uint8_t skip[64];
        size_t todo = c->served;
        while (todo) {
            size_t k = todo < sizeof skip ? todo : sizeof skip;
            keccak_sw_squeeze(&c->sw, skip, k);
            todo -= k;
        }
        memset(skip, 0, sizeof skip);
    }
    STAT_INC(sw_calls, 1);
    if (HT_ON()) ht_count(&g_ht_kec[HT_KEC_SW], len);
    keccak_sw_squeeze(&c->sw, out, len);
    c->served += len;
}

#ifndef PQ_PERCALL_H
#define PQ_PERCALL_H

/*
 * pq_percall.h -- switches and helpers that cut the CPU-side cost of one small accelerator call (header only, like
 * board_config.h; one state per process through weak symbols). Description, counts and the RTL evidence: docs/hardware/PERCALL_OVERHEAD.md.
 *
 *   PQ_PERCALL=old       every optimisation of this file OFF: the code behaves as before (for A/B runs on the board).
 *                        Anything else or unset: the optimisations below are available.
 *   PQ_SINGLE_OWNER=1    this process is the ONLY user of the accelerators (no other process, and nothing that bypasses the
 *                        HAL). Turns on: no cross-process flock (the in-process mutex stays), the register shadow (no rewrite
 *                        of registers that already hold the value), no BUSY poll between INIT and STREAM (AES).
 *                        pq_single_owner_set(1) does the same from code (a gateway that owns the hardware calls it once at start).
 *   PQ_CACHE_SYNC=user|sysfs   how the cached DMA buffer is cleaned / invalidated: "user" = DC CVAC / DC CIVAC on the buffer's
 *                        virtual addresses (aarch64 only), "sysfs" = the u-dma-buf sync_for_* attributes (a system call each).
 *                        Default: user on aarch64, sysfs elsewhere (armv7 PYNQ-Z2). "user" on another architecture is refused.
 *   PQ_SMALL_UNCACHED_BYTES=N   messages below N bytes use the uncached alias of the DMA buffer (no cache maintenance at all);
 *                        default: the board config's small_uncached_below_bytes; 0 = never.
 *   PQ_WAIT_US=N         polling mode: do not read the completion status for the first N us after the start (default: half of
 *                        the modelled job time, hal/poll_model.h; 0 = read at once, as before).
 *
 * Everything here is OFF in "PQ_PERCALL=old" and in a process that sets none of the variables, except what is documented as
 * safe for every process (fewer status reads, no MM2S status wait, user-space cache maintenance on aarch64).
 */
#include <stdatomic.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PQ_PC_WEAK __attribute__((weak))

/* ---- master switch ---- */
PQ_PC_WEAK _Atomic int pq_pc_state;                 /* 0 = not read, 1 = old, 2 = new */
static inline int pq_percall_new(void) {
    int s = atomic_load_explicit(&pq_pc_state, memory_order_acquire);
    if (!s) {
        const char *e = getenv("PQ_PERCALL");
        s = (e && strcmp(e, "old") == 0) ? 1 : 2;
        atomic_store_explicit(&pq_pc_state, s, memory_order_release);
    }
    return s == 2;
}

/* ---- single owner + lifetime lock ----
 * "Single owner" = this process is the only user of the accelerators. It is made SAFE by a lifetime lock: the first time an engine is
 * used, the process takes that engine's lock file with flock(LOCK_EX | LOCK_NB) and keeps the descriptor (O_CLOEXEC) until it exits.
 *   - The lock is held  -> the per-call flock is skipped (the in-process mutexes / hw_queue still serialise threads), the register shadow,
 *     the INIT->STREAM BUSY-poll skip and arm-ahead may be used.
 *   - The lock is held by someone else (or the file is unusable) -> the engine runs in SOFTWARE in this process, correct but slower; it
 *     never touches the registers. One log line; the next attempt is at most once per second, so a process started while another holds
 *     the lock picks the FPGA up after the holder exits.
 *   - A forked child never uses the engines (the register state belongs to the parent): software only; it closes its copy of the descriptor,
 *     so a long-lived child cannot keep the lock after the parent exited.
 * Configured: PQ_SINGLE_OWNER=1 / 0; unset or empty = the board preset's single_owner_default (on for kr260_combined only). PQ_PERCALL=old
 * switches it off with the other optimisations. With it off, hal.c / keccak_hw.c keep the per-call LOCK_NB flock (never blocking), so such a
 * process coexists with a lifetime holder: it simply finds the lock taken and uses software. */
#include <pthread.h>
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include "board_config.h"
#ifndef HAL_LOCKFILE_DEFAULT
#define HAL_LOCKFILE_DEFAULT "/run/aes_gcm_hw.lock"
#endif

PQ_PC_WEAK _Atomic int pq_so_state;                 /* 0 = not read, 1 = off, 2 = on (configured) */
static inline int pq_single_owner_cfg(void) {
    if (!pq_percall_new()) return 0;
    int s = atomic_load_explicit(&pq_so_state, memory_order_acquire);
    if (!s) {
        const char *e = getenv("PQ_SINGLE_OWNER");
        if (e && e[0] == '1' && !e[1]) s = 2;
        else if (e && e[0] == '0' && !e[1]) s = 1;
        else { const pq_board_t *b = pq_board_get(); s = (b && b->single_owner_default) ? 2 : 1; }
        atomic_store_explicit(&pq_so_state, s, memory_order_release);
    }
    return s == 2;
}
static inline void pq_single_owner_set(int on) { atomic_store_explicit(&pq_so_state, on ? 2 : 1, memory_order_release); }

typedef struct {
    pthread_mutex_t m;
    _Atomic int     state;          /* 0 untried, 1 owner, 2 denied (retry at next_ns), 3 forked child (never) */
    int             fd;             /* under m */
    pid_t           pid;            /* the process that took the lock */
    uint64_t        next_ns;        /* under m: no new attempt before this (CLOCK_MONOTONIC) */
    _Atomic unsigned long denied;   /* calls sent to software because the lock is held elsewhere / unusable / we are a forked child */
    _Atomic int     logged;
} pq_owner_t;
#define PQ_OWNER_INIT { PTHREAD_MUTEX_INITIALIZER, 0, -1, 0, 0, 0, 0 }
PQ_PC_WEAK pq_owner_t pq_ost_aes = PQ_OWNER_INIT, pq_ost_keccak = PQ_OWNER_INIT;
PQ_PC_WEAK pthread_once_t pq_owner_once = PTHREAD_ONCE_INIT;

static inline uint64_t pq_owner_now_ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec; }
static inline void pq_owner_atfork_child(void) {
    pq_owner_t *o[2] = { &pq_ost_aes, &pq_ost_keccak };
    for (int i = 0; i < 2; i++) {
        pthread_mutex_t fresh = PTHREAD_MUTEX_INITIALIZER; o[i]->m = fresh;      /* only the forking thread survives */
        if (o[i]->fd >= 0) { close(o[i]->fd); o[i]->fd = -1; }                    /* closing our copy does NOT release the parent's lock */
        atomic_store(&o[i]->state, 3);
    }
}
static inline int pq_owner_format(char *buf, size_t n);
/* one line at exit (stderr) once a lifetime lock was attempted: who owned which engine and how many calls went to software because of it */
static inline void pq_owner_atexit(void) {
    if (!atomic_load(&pq_ost_aes.state) && !atomic_load(&pq_ost_keccak.state)) return;
    char b[300]; pq_owner_format(b, sizeof b); fprintf(stderr, "hal: %s\n", b);
}
static inline void pq_owner_atfork_register(void) { pthread_atfork(NULL, NULL, pq_owner_atfork_child); atexit(pq_owner_atexit); }

/* 1 = this process owns the engine whose lock file is `path` (taken now or earlier) and is the process that took it; 0 = it must use software. */
static inline int pq_owner_try(pq_owner_t *o, const char *name, const char *path) {
    int st = atomic_load_explicit(&o->state, memory_order_acquire);
    if (st == 1) return 1;
    if (st == 3) { atomic_fetch_add_explicit(&o->denied, 1, memory_order_relaxed); return 0; }
    pthread_mutex_lock(&o->m);
    st = atomic_load_explicit(&o->state, memory_order_relaxed);
    if (st == 3) { pthread_mutex_unlock(&o->m); atomic_fetch_add_explicit(&o->denied, 1, memory_order_relaxed); return 0; }
    if (st != 1) {
        uint64_t now = pq_owner_now_ns();
        if (st == 2 && now < o->next_ns) { pthread_mutex_unlock(&o->m); atomic_fetch_add_explicit(&o->denied, 1, memory_order_relaxed); return 0; }
        pthread_once(&pq_owner_once, pq_owner_atfork_register);
        int fd = open(path, O_CREAT | O_RDWR | O_CLOEXEC, 0600), r = -1, err = errno;
        if (fd >= 0) { do r = flock(fd, LOCK_EX | LOCK_NB); while (r < 0 && errno == EINTR); err = errno; }
        if (fd >= 0 && r == 0) {
            o->fd = fd; o->pid = getpid(); atomic_store_explicit(&o->state, 1, memory_order_release);
            if (!atomic_exchange(&o->logged, 1)) { /* silent on success: the exit line says it */ }
        } else {
            if (fd >= 0) close(fd);
            o->next_ns = now + 1000000000ull; atomic_store_explicit(&o->state, 2, memory_order_release);
            if (!atomic_exchange(&o->logged, 1))
                fprintf(stderr, "hal: %s engine: lifetime lock %s %s (%s): this process uses SOFTWARE for it (retrying once per second)\n", name, path,
                        fd < 0 ? "cannot be opened" : "is held by another process", strerror(err));
        }
        st = atomic_load_explicit(&o->state, memory_order_relaxed);
    }
    pthread_mutex_unlock(&o->m);
    if (st != 1) { atomic_fetch_add_explicit(&o->denied, 1, memory_order_relaxed); return 0; }
    return 1;
}
static inline const char *pq_owner_path_env(const char *env, const char *dflt) { const char *p = getenv(env); return (p && *p) ? p : dflt; }
/* The two engines: configured AND the lifetime lock is held by this process. These are what hal.c, the AES backends and keccak_hw.c ask. */
static inline int pq_owner_aes(void) {
    if (!pq_single_owner_cfg()) return 0;
    return pq_owner_try(&pq_ost_aes, "AES", pq_owner_path_env("AES_GCM_LOCKFILE", HAL_LOCKFILE_DEFAULT));
}
/* Keccak: the lock file name differs between the real and the simulated driver (KECCAK_LOCKFILE_DEFAULT in keccak_hw.c), so it is passed in. */
static inline int pq_owner_keccak_try(const char *dflt_path) {
    if (!pq_single_owner_cfg()) return 0;
    return pq_owner_try(&pq_ost_keccak, "Keccak", pq_owner_path_env("KECCAK_LOCKFILE", dflt_path));
}
/* "Is the process configured as single owner": the old name, used where only the configuration matters (arm-ahead needs both, see keccak_hw.c). */
static inline int pq_single_owner(void) { return pq_single_owner_cfg(); }

/* Summary for logs and benchmarks. owner: 1 yes, 0 no (not tried / denied), -1 = not configured. */
typedef struct { int aes_owner, keccak_owner; unsigned long aes_denied, keccak_denied; } pq_owner_stats_t;
static inline void pq_owner_get_stats(pq_owner_stats_t *s) {
    int cfg = pq_single_owner_cfg();
    s->aes_owner    = !cfg ? -1 : atomic_load(&pq_ost_aes.state) == 1;
    s->keccak_owner = !cfg ? -1 : atomic_load(&pq_ost_keccak.state) == 1;
    s->aes_denied = atomic_load(&pq_ost_aes.denied); s->keccak_denied = atomic_load(&pq_ost_keccak.denied);
}
static inline int pq_owner_format(char *buf, size_t n) {
    pq_owner_stats_t s; pq_owner_get_stats(&s);
    if (s.aes_owner < 0) return snprintf(buf, n, "lifetime_lock=off");
    return snprintf(buf, n, "lifetime_lock aes_owner=%s aes_sw_calls_lock_held_elsewhere=%lu keccak_owner=%s keccak_sw_calls_lock_held_elsewhere=%lu",
                    s.aes_owner ? "yes" : "no", s.aes_denied, s.keccak_owner ? "yes" : "no", s.keccak_denied);
}
/* Tests: drop the locks and forget everything (also the configuration). */
static inline void pq_owner_reset_for_test(void) {
    pq_owner_t *o[2] = { &pq_ost_aes, &pq_ost_keccak };
    for (int i = 0; i < 2; i++) {
        pthread_mutex_lock(&o[i]->m);
        if (o[i]->fd >= 0) { close(o[i]->fd); o[i]->fd = -1; }
        atomic_store(&o[i]->state, 0); o[i]->next_ns = 0; atomic_store(&o[i]->denied, 0); atomic_store(&o[i]->logged, 0);
        pthread_mutex_unlock(&o[i]->m);
    }
}
/* tests: forget everything that was read from the environment */
static inline void pq_percall_reset_for_test(void) { atomic_store(&pq_pc_state, 0); atomic_store(&pq_so_state, 0); }

/* ---- register shadow: the value last written to a register of an accelerator window, so an unchanged value is not written again.
 * Only used when pq_single_owner(): another process, or the other backend, could change the register behind our back. The
 * caller holds the hardware lock (the HAL's), which is what makes the shadow race-free. Words index = offset / 4 inside a 0x80
 * window. The AES core shadow holds KEY (secret): it is wiped on every invalidation. */
#define PQ_SHADOW_WORDS 32
typedef struct { uint32_t v[PQ_SHADOW_WORDS]; uint32_t valid; } pq_shadow_t;     /* valid: one bit per word */
static inline int  pq_shadow_hit(const pq_shadow_t *s, unsigned off, uint32_t v) { unsigned i = off >> 2; return i < PQ_SHADOW_WORDS && (s->valid >> i & 1u) && s->v[i] == v; }
static inline void pq_shadow_set(pq_shadow_t *s, unsigned off, uint32_t v) { unsigned i = off >> 2; if (i < PQ_SHADOW_WORDS) { s->v[i] = v; s->valid |= 1u << i; } }
static inline void pq_shadow_drop(pq_shadow_t *s, unsigned off) { unsigned i = off >> 2; if (i < PQ_SHADOW_WORDS) { s->v[i] = 0; s->valid &= ~(1u << i); } }
static inline void pq_shadow_wipe(pq_shadow_t *s) { volatile uint32_t *p = s->v; for (int i = 0; i < PQ_SHADOW_WORDS; i++) p[i] = 0; s->valid = 0; }

/* The AES core's register shadow, shared by the AXI-Lite and the DMA backend (both write KEY / NONCE; the DMA one also the
 * lengths): one object per process, so neither backend can leave the other with a wrong belief. */
PQ_PC_WEAK pq_shadow_t pq_aes_core_shadow;
static inline void pq_aes_shadow_invalidate(void) { pq_shadow_wipe(&pq_aes_core_shadow); }

/* ---- cache maintenance on the buffer's virtual addresses (the "user" method) ----
 * aarch64: DC CVAC (clean to the point of coherency) before the DMA reads, DC CIVAC (clean + invalidate) before the CPU reads the
 * result, one DSB SY after. DC IVAC is not allowed at EL0, hence CIVAC: it is only correct because the CPU never leaves a DIRTY
 * line in a result area (every wipe is followed by a clean), so the "clean" half writes nothing. Line size from CTR_EL0.DminLine. */
typedef struct {
    void (*clean)(const void *va, size_t len);         /* write the lines back to memory (DC CVAC) */
    void (*flush)(const void *va, size_t len);         /* write back and drop the lines (DC CIVAC) */
} pq_cache_ops_t;
PQ_PC_WEAK const pq_cache_ops_t *pq_cache_ops_test;  /* tests: a fake cache replaces the instructions */

#if defined(__aarch64__)
static inline size_t pq_dcache_line(void) {
    static _Atomic size_t line;
    size_t l = atomic_load_explicit(&line, memory_order_relaxed);
    if (!l) { uint64_t ctr; __asm__ __volatile__("mrs %0, ctr_el0" : "=r"(ctr)); l = (size_t)4 << ((ctr >> 16) & 0xF); atomic_store_explicit(&line, l, memory_order_relaxed); }
    return l;
}
static inline void pq_dc_clean(const void *va, size_t len) {
    size_t l = pq_dcache_line(); uintptr_t a = (uintptr_t)va & ~(uintptr_t)(l - 1), e = (uintptr_t)va + len;
    for (; a < e; a += l) __asm__ __volatile__("dc cvac, %0" : : "r"(a) : "memory");
    __asm__ __volatile__("dsb sy" : : : "memory");
}
static inline void pq_dc_flush(const void *va, size_t len) {
    size_t l = pq_dcache_line(); uintptr_t a = (uintptr_t)va & ~(uintptr_t)(l - 1), e = (uintptr_t)va + len;
    for (; a < e; a += l) __asm__ __volatile__("dc civac, %0" : : "r"(a) : "memory");
    __asm__ __volatile__("dsb sy" : : : "memory");
}
#define PQ_CACHE_USER_HW 1
#else
#define PQ_CACHE_USER_HW 0
static inline void pq_dc_clean(const void *va, size_t len) { (void)va; (void)len; }
static inline void pq_dc_flush(const void *va, size_t len) { (void)va; (void)len; }
#endif

/* 1 = clean/invalidate with the instructions (or the test ops), 0 = the u-dma-buf sysfs attributes. Decided once per process. */
PQ_PC_WEAK _Atomic int pq_cs_state;                 /* 0 = not read, 1 = sysfs, 2 = user */
static inline int pq_cache_user(void) {
    if (pq_cache_ops_test) return 1;
    int s = atomic_load_explicit(&pq_cs_state, memory_order_acquire);
    if (!s) {
        const char *e = getenv("PQ_CACHE_SYNC");
        int want_user = PQ_CACHE_USER_HW && pq_percall_new();
        if (e && !strcmp(e, "sysfs")) want_user = 0;
        else if (e && !strcmp(e, "user")) {
            if (!PQ_CACHE_USER_HW) fprintf(stderr, "hal: PQ_CACHE_SYNC=user needs aarch64, using the u-dma-buf sysfs sync\n");
            else want_user = 1;
        } else if (e && *e && strcmp(e, "user")) fprintf(stderr, "hal: ignoring PQ_CACHE_SYNC=\"%s\" (user|sysfs)\n", e);
        s = want_user ? 2 : 1;
        atomic_store_explicit(&pq_cs_state, s, memory_order_release);
    }
    return s == 2;
}
static inline void pq_cache_clean(const void *va, size_t len) { if (pq_cache_ops_test) pq_cache_ops_test->clean(va, len); else pq_dc_clean(va, len); }
static inline void pq_cache_flush(const void *va, size_t len) { if (pq_cache_ops_test) pq_cache_ops_test->flush(va, len); else pq_dc_flush(va, len); }
static inline void pq_cache_reset_for_test(void) { atomic_store(&pq_cs_state, 0); }

/* ---- small messages: the uncached alias of the DMA buffer, no cache maintenance ---- */
static inline size_t pq_small_uncached_bytes(size_t board_default) {
    if (!pq_percall_new()) return 0;
    const char *e = getenv("PQ_SMALL_UNCACHED_BYTES");
    if (e && *e) { char *end; unsigned long long v = strtoull(e, &end, 0); if (!*end && e[0] != '-') return (size_t)v; }
    return board_default;
}

/* ---- first look at the completion status (polling mode) ---- */
PQ_PC_WEAK _Atomic long pq_wait_env;                /* -2 = not read, -1 = unset, else the PQ_WAIT_US value (0 initial = not read) */
static inline unsigned pq_wait_first_us(double modelled_us) {
    if (!pq_percall_new()) return 0;
    long w = atomic_load_explicit(&pq_wait_env, memory_order_relaxed);
    if (!w) {
        const char *e = getenv("PQ_WAIT_US");
        char *end; unsigned long v = (e && *e) ? strtoul(e, &end, 0) : 0;
        w = (e && *e && !*end && e[0] != '-') ? (long)v + 1 : -1;      /* stored +1 so that 0 means "not read" */
        atomic_store_explicit(&pq_wait_env, w, memory_order_relaxed);
    }
    if (w > 0) return (unsigned)(w - 1);
    double t = modelled_us * 0.5;
    return t > 0 ? (unsigned)t : 0;
}
static inline void pq_wait_reset_for_test(void) { atomic_store(&pq_wait_env, 0); }
/* 1 = PQ_WAIT_US was set explicitly (value in *us). The Keccak driver waits ONLY then: its modelled job time is an unfitted estimate (setup_us),
 * and a first look that is later than the real completion is pure added latency. */
static inline int pq_wait_explicit(unsigned *us) {
    if (!pq_percall_new()) return 0;
    (void)pq_wait_first_us(0);                         /* makes sure the environment was read */
    long w = atomic_load_explicit(&pq_wait_env, memory_order_relaxed);
    if (w > 0) { *us = (unsigned)(w - 1); return 1; }
    return 0;
}

#endif /* PQ_PERCALL_H */

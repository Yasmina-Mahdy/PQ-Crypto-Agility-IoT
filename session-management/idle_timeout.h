#ifndef IDLE_TIMEOUT_H
#define IDLE_TIMEOUT_H

/*
 * idle_timeout.h -- when to close an idle gateway -> server connection.
 *
 * Keeping an idle connection costs a little per second; closing it means paying a new
 * handshake when it is needed again. The rules (and where they come from):
 *
 *  1. Break-even (ski rental; Karlin et al. 1994, applied to connections by Cohen, Kaplan &
 *     Zwick, "Connection Caching", STOC 1999): keep waiting until the wait has cost about
 *     one re-open, then close -- never worse than twice the best choice in hindsight. So a
 *     connection whose handshake costs more waits longer: the PQ timeout is the classical
 *     one times (PQ handshake cost / classical handshake cost), measured on this machine.
 *  2. Start at 120 s, never below 10 s (Mogul, "The Case for Persistent-Connection HTTP",
 *     DEC WRL 95/4: much of the reuse needs timeouts above ~10 s; ~120 s kept most of it).
 *  3. Adapt per connection by doubling / halving (MBET, Ryu, Cheney & Braun, PAM 2001: gaps
 *     between messages persist): re-opened within one timeout of an idle close = closed too
 *     early -> double; two idle closes in a row followed by longer gaps -> halve.
 *  4. Cap at 30 min, and send a keep-alive every ~2 min while open (Wang et al., SIGCOMM 2011:
 *     some networks drop idle TCP connections after 255 s). Keep-alives are not "use".
 *
 * Pure functions on a small struct; times in milliseconds from any monotonic clock.
 */

#include <stdint.h>

#define IDLE_DEFAULT_INIT_MS      120000u
#define IDLE_DEFAULT_MIN_MS        10000u
#define IDLE_DEFAULT_MAX_MS      1800000u
#define IDLE_DEFAULT_KEEPALIVE_MS 120000u
#define IDLE_RATIO_MAX            50.0

typedef struct {
    uint32_t timeout_ms;        /* current idle timeout */
    uint32_t min_ms, max_ms;
    int      closed_by_idle;    /* the last close was an idle timeout */
    uint64_t closed_at_ms;
    int      long_gaps;         /* idle closes in a row that were not followed by a quick re-open */
} idle_timer_t;

/* PQ handshake cost / classical handshake cost, clamped to [1, IDLE_RATIO_MAX]. */
static inline double idle_cost_ratio(double cls_cost, double pq_cost)
{
    if (cls_cost <= 0 || pq_cost <= 0) return 1.0;
    double r = pq_cost / cls_cost;
    return r < 1.0 ? 1.0 : (r > IDLE_RATIO_MAX ? IDLE_RATIO_MAX : r);
}

static inline uint32_t idle_clamp(uint64_t v, uint32_t lo, uint32_t hi)
{
    return v < lo ? lo : (v > hi ? hi : (uint32_t)v);
}

/* A connection's starting timeout: init_ms x cost_ratio (1 for classical), within [min, max]. */
static inline void idle_init(idle_timer_t *t, uint32_t init_ms, double cost_ratio,
                             uint32_t min_ms, uint32_t max_ms)
{
    t->min_ms = min_ms;
    t->max_ms = max_ms;
    t->timeout_ms = idle_clamp((uint64_t)((double)init_ms * (cost_ratio < 1.0 ? 1.0 : cost_ratio)), min_ms, max_ms);
    t->closed_by_idle = 0;
    t->closed_at_ms = 0;
    t->long_gaps = 0;
}

/* 1 when an open connection, last used at last_use_ms, has been idle long enough to close. */
static inline int idle_expired(const idle_timer_t *t, uint64_t last_use_ms, uint64_t now_ms)
{
    return now_ms >= last_use_ms && now_ms - last_use_ms >= t->timeout_ms;
}

/* The connection was closed for being idle. */
static inline void idle_on_idle_close(idle_timer_t *t, uint64_t now_ms)
{
    t->closed_by_idle = 1;
    t->closed_at_ms = now_ms;
}

/* The connection is needed again. Returns +1 if the timeout doubled (closed too early),
 * -1 if it halved (repeatedly idle with nothing following), 0 if unchanged. */
static inline int idle_on_reopen(idle_timer_t *t, uint64_t now_ms)
{
    int change = 0;
    if (t->closed_by_idle) {
        uint64_t gap = now_ms - t->closed_at_ms;
        if (gap < t->timeout_ms) {
            uint32_t before = t->timeout_ms;
            t->timeout_ms = idle_clamp((uint64_t)t->timeout_ms * 2, t->min_ms, t->max_ms);
            t->long_gaps = 0;
            change = t->timeout_ms != before ? +1 : 0;
        } else if (++t->long_gaps >= 2) {
            uint32_t before = t->timeout_ms;
            t->timeout_ms = idle_clamp(t->timeout_ms / 2, t->min_ms, t->max_ms);
            t->long_gaps = 0;
            change = t->timeout_ms != before ? -1 : 0;
        }
    }
    t->closed_by_idle = 0;
    return change;
}

#endif /* IDLE_TIMEOUT_H */

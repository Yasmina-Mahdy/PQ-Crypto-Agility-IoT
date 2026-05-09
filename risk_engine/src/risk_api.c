#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <limits.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>

#include "risk_engine.h"
#include "risk_internal.h"
#include "risk_scores.h"
#include "risk_ers.h"
#include "risk_decision.h"
#include "risk_collect.h"

/* ── Internal function declarations ─────────────────────────────────────── */
void          risk_session_store_init(void);
int           risk_session_create(const char *, const char *, const char *,
                                   BoundaryID, long);
SessionState *risk_session_get(const char *);
int           risk_session_delete(const char *);
SessionState *risk_session_get_by_index(int);
int           risk_session_get_index(const char *);

int  risk_config_load(const char *, GatewayConfig *);
int  risk_config_validate(const GatewayConfig *);
void risk_config_set_defaults(GatewayConfig *);

/* ── Global state — owned exclusively by this file ───────────────────────
 *
 * REVIEW LATER: iterating the session store under g_session_mutex blocks
 * risk_get_decision for the duration of the scoring loop. Acceptable for the
 * prototype with few sessions. For production, consider per-session mutexes
 * or a lock-free session store.
 * ──────────────────────────────────────────────────────────────────────── */
static GatewayConfig     g_config;
static InterfaceStats    g_iface_tb1;
static InterfaceStats    g_iface_tb2;
static DeviceIfaceState  g_dev_ifaces[MAX_SESSIONS];

/* REVIEW LATER: g_available_modes not yet wired to Crypto Engine team.
 * Defaulting to all two active modes until they call risk_set_available_modes. */
static kem_mode_t        g_available_modes[MAX_CRYPTO_MODES];
static int               g_available_modes_count = 0;

static rekey_callback_fn g_rekey_callback  = NULL;
static pthread_t         g_fast_watch_thread;
static pthread_t         g_full_score_thread;
static volatile int      g_running          = 0;
static pthread_mutex_t   g_session_mutex    = PTHREAD_MUTEX_INITIALIZER;

/* ── Internal helpers ────────────────────────────────────────────────────── */

static const char *iface_for_boundary(int boundary_id)
{
    return (boundary_id == (int)TB2) ? g_config.tb2_interface
                                     : g_config.tb1_interface;
}

static InterfaceStats *iface_stats_for_boundary(int boundary_id)
{
    return (boundary_id == (int)TB2) ? &g_iface_tb2 : &g_iface_tb1;
}

/* Collect all three data sources for one session slot and compute deltas.
 * Caller must hold g_session_mutex. Advances prev = curr after computing.
 * Returns an initialised AnomalyInputs and TxPatternInputs via out-params. */
static void collect_and_compute(SessionState    *s,
                                 int              slot,
                                 long             now,
                                 AnomalyInputs   *anomaly_out,
                                 TxPatternInputs *tx_out)
{
    InterfaceStats *iface      = iface_stats_for_boundary(s->boundary_id);
    const char     *iface_name = iface_for_boundary(s->boundary_id);

    /* Refresh current counters */
    risk_collect_interface_stats(iface_name, iface);
    risk_collect_retransmit_stats(iface);
    risk_collect_device_iface_stats(s->device_ip, iface_name, &g_dev_ifaces[slot]);

    /* Compute deltas — guard unsigned wraparound by clamping to 0 */
    long rx_delta  = (iface->rx_packets_curr >= iface->rx_packets_prev)
                   ? (long)(iface->rx_packets_curr - iface->rx_packets_prev) : 0L;
    long err_delta = (iface->rx_errors_curr  >= iface->rx_errors_prev)
                   ? (long)(iface->rx_errors_curr  - iface->rx_errors_prev)  : 0L;
    long drp_delta = (iface->rx_drop_curr    >= iface->rx_drop_prev)
                   ? (long)(iface->rx_drop_curr    - iface->rx_drop_prev)    : 0L;
    long ret_delta = (iface->retransmit_curr >= iface->retransmit_prev)
                   ? (long)(iface->retransmit_curr - iface->retransmit_prev) : 0L;

    long pkt_delta  = (g_dev_ifaces[slot].packets_curr >= g_dev_ifaces[slot].packets_prev)
                    ? (long)(g_dev_ifaces[slot].packets_curr - g_dev_ifaces[slot].packets_prev) : 0L;
    long byte_delta = (g_dev_ifaces[slot].bytes_curr   >= g_dev_ifaces[slot].bytes_prev)
                    ? (long)(g_dev_ifaces[slot].bytes_curr   - g_dev_ifaces[slot].bytes_prev)   : 0L;

    long time_delta = (iface->last_poll_time > 0)
                    ? (now - iface->last_poll_time)
                    : (long)g_config.full_score_interval_seconds;
    if (time_delta <= 0) time_delta = 1;

    *anomaly_out = compute_anomaly_inputs(rx_delta, err_delta, drp_delta, ret_delta);
    *tx_out      = compute_tx_inputs(pkt_delta, byte_delta, time_delta);

    /* Advance prev = curr */
    iface->rx_packets_prev  = iface->rx_packets_curr;
    iface->rx_errors_prev   = iface->rx_errors_curr;
    iface->rx_drop_prev     = iface->rx_drop_curr;
    iface->retransmit_prev  = iface->retransmit_curr;
    iface->last_poll_time   = now;

    g_dev_ifaces[slot].packets_prev  = g_dev_ifaces[slot].packets_curr;
    g_dev_ifaces[slot].bytes_prev    = g_dev_ifaces[slot].bytes_curr;
    g_dev_ifaces[slot].last_read_time = now;
}

/* Update the intra-session learning window if it has not yet closed. */
static void maybe_close_learning_window(SessionState *s, long now,
                                         const TxPatternInputs *tx)
{
    if (s->learning_window_complete) return;
    if (now - s->start_time < (long)g_config.learning_window_seconds) return;

    s->learning_window_complete  = 1;
    s->baseline_packet_rate      = tx->current_packet_rate;
    s->baseline_packet_size_avg  = tx->current_packet_size_avg;
    fprintf(stderr,
            "[risk] session '%s' learning window closed"
            " (baseline: %.1f pps, %.1f B/pkt)\n",
            s->session_id,
            s->baseline_packet_rate,
            s->baseline_packet_size_avg);
}

/* Run a full scoring cycle for one session slot. Caller holds mutex. */
static RiskDecision score_session(SessionState *s, int slot, long now)
{
    AnomalyInputs   anomaly;
    TxPatternInputs tx;
    collect_and_compute(s, slot, now, &anomaly, &tx);
    maybe_close_learning_window(s, now, &tx);

    long      age = now - s->start_time;
    ERSResult ers = compute_ers(age, &anomaly, &tx, s, &g_config);
    RiskDecision d = compute_decision(s->session_id, &ers, s, &g_config);

    s->last_crs_score           = ers.ers;
    s->score_session_age        = ers.session_age_score;
    s->score_behavioral_anomaly = ers.anomaly_score;
    s->score_tx_pattern         = ers.tx_pattern_score;
    s->boundary_weight_applied  = ers.boundary_weight;
    s->last_recommended_mode    = d.recommended_mode;
    s->rekey_required           = d.rekey_required;
    s->last_scored              = now;
    s->full_score_requested     = 0;

    return d;
}

/* ── Fast-watch loop ─────────────────────────────────────────────────────
 * Wakes every fast_watch_interval_seconds.
 * Reads a quick iptables + /proc snapshot per session.
 * If packet or error delta exceeds the threshold, requests a full score.
 * ──────────────────────────────────────────────────────────────────────── */
static void *risk_fast_watch_loop(void *arg)
{
    (void)arg;
    while (g_running) {
        sleep((unsigned int)g_config.fast_watch_interval_seconds);
        if (!g_running) break;

        long now = risk_collect_current_time();

        for (int i = 0; i < MAX_SESSIONS; i++) {
            pthread_mutex_lock(&g_session_mutex);
            SessionState *s = risk_session_get_by_index(i);
            if (!s) { pthread_mutex_unlock(&g_session_mutex); continue; }

            const char     *iface_name = iface_for_boundary(s->boundary_id);
            InterfaceStats *iface      = iface_stats_for_boundary(s->boundary_id);

            /* Quick read — just enough to detect a spike */
            risk_collect_interface_stats(iface_name, iface);
            risk_collect_device_iface_stats(s->device_ip, iface_name, &g_dev_ifaces[i]);

            long err_delta = (iface->rx_errors_curr >= iface->rx_errors_prev)
                           ? (long)(iface->rx_errors_curr - iface->rx_errors_prev) : 0L;
            long pkt_delta = (g_dev_ifaces[i].packets_curr >= g_dev_ifaces[i].packets_prev)
                           ? (long)(g_dev_ifaces[i].packets_curr - g_dev_ifaces[i].packets_prev) : 0L;

            if (pkt_delta > (long)g_config.fast_watch_pkt_threshold ||
                err_delta  > (long)g_config.fast_watch_err_threshold) {
                s->full_score_requested = 1;
            }
            (void)now;

            pthread_mutex_unlock(&g_session_mutex);
        }
    }
    return NULL;
}

/* ── Full-score loop ─────────────────────────────────────────────────────
 * Wakes every full_score_interval_seconds.
 * Scores every session that has full_score_requested=1 OR has not been
 * scored within the full interval.
 * Fires the rekey callback when warranted.
 *
 * REVIEW LATER: iterating session store under mutex blocks risk_get_decision.
 * Acceptable for prototype. For production, use per-session mutex.
 * ──────────────────────────────────────────────────────────────────────── */
static void *risk_full_score_loop(void *arg)
{
    (void)arg;
    while (g_running) {
        sleep((unsigned int)g_config.full_score_interval_seconds);
        if (!g_running) break;

        long now = risk_collect_current_time();

        for (int i = 0; i < MAX_SESSIONS; i++) {
            pthread_mutex_lock(&g_session_mutex);
            SessionState *s = risk_session_get_by_index(i);
            if (!s) { pthread_mutex_unlock(&g_session_mutex); continue; }

            long since_last = (s->last_scored > 0) ? (now - s->last_scored) : LONG_MAX;
            int  due        = s->full_score_requested
                           || since_last >= (long)g_config.full_score_interval_seconds;

            if (!due) { pthread_mutex_unlock(&g_session_mutex); continue; }

            RiskDecision d = score_session(s, i, now);

            /* Copy session_id before releasing lock (d.session_id is a copy) */
            char sid[16];
            memcpy(sid, s->session_id, 16);
            float score = d.crs_score;
            int   rekey = d.rekey_required;

            pthread_mutex_unlock(&g_session_mutex);

            if (rekey && g_rekey_callback)
                g_rekey_callback(sid, score);
        }
    }
    return NULL;
}

/* ══════════════════════════════════════════════════════════════════════════
 * Public API
 * ════════════════════════════════════════════════════════════════════════ */

int risk_engine_init(const char *config_path)
{
    risk_config_set_defaults(&g_config);

    if (config_path) {
        if (risk_config_load(config_path, &g_config) != 0) {
            fprintf(stderr, "risk_engine_init: failed to load '%s', using defaults\n",
                    config_path);
            risk_config_set_defaults(&g_config);
        } else if (risk_config_validate(&g_config) != 0) {
            fprintf(stderr, "risk_engine_init: config invalid, using defaults\n");
            risk_config_set_defaults(&g_config);
        }
    }

    risk_session_store_init();

    memset(&g_iface_tb1,  0, sizeof(g_iface_tb1));
    memset(&g_iface_tb2,  0, sizeof(g_iface_tb2));
    memset(g_dev_ifaces,  0, sizeof(g_dev_ifaces));
    strncpy(g_iface_tb1.interface_name, g_config.tb1_interface, IFACE_NAME_MAX - 1);
    strncpy(g_iface_tb2.interface_name, g_config.tb2_interface, IFACE_NAME_MAX - 1);

    /* Default: both active modes available until Crypto Engine team calls
     * risk_set_available_modes with the hardware-confirmed list. */
    g_available_modes[0]    = CRYPTO_MODE_CLASSICAL;
    g_available_modes[1]    = CRYPTO_MODE_PQ;
    g_available_modes_count = 2;
    g_config.available_modes[0]    = CRYPTO_MODE_CLASSICAL;
    g_config.available_modes[1]    = CRYPTO_MODE_PQ;
    g_config.available_modes_count = 2;

    g_rekey_callback = NULL;
    g_running        = 0;

    pthread_mutex_init(&g_session_mutex, NULL);

    if (risk_collect_init_chain() != 0)
        fprintf(stderr, "[risk] warning: iptables chain init failed"
                " (need root for real traffic counting)\n");

    return 0;
}

int risk_engine_start(void)
{
    if (g_running) {
        fprintf(stderr, "risk_engine_start: already running\n");
        return -1;
    }
    g_running = 1;

    if (pthread_create(&g_fast_watch_thread, NULL, risk_fast_watch_loop, NULL) != 0) {
        g_running = 0;
        fprintf(stderr, "risk_engine_start: failed to start fast-watch thread\n");
        return -1;
    }
    if (pthread_create(&g_full_score_thread, NULL, risk_full_score_loop, NULL) != 0) {
        g_running = 0;
        pthread_join(g_fast_watch_thread, NULL);
        fprintf(stderr, "risk_engine_start: failed to start full-score thread\n");
        return -1;
    }

    fprintf(stderr, "[risk] started (fast-watch=%ds, full-score=%ds)\n",
            g_config.fast_watch_interval_seconds,
            g_config.full_score_interval_seconds);
    return 0;
}

int risk_engine_stop(void)
{
    if (!g_running) return 0;
    g_running = 0;
    pthread_join(g_fast_watch_thread, NULL);
    pthread_join(g_full_score_thread, NULL);
    pthread_mutex_destroy(&g_session_mutex);
    risk_collect_destroy_chain();
    fprintf(stderr, "[risk] stopped\n");
    return 0;
}

int risk_session_start(const char *session_id,
                       const char *device_id,
                       const char *device_ip,
                       BoundaryID  boundary,
                       long        start_timestamp)
{
    if (!session_id || !device_id || !device_ip) return -1;

    /* session_id must fit in char[16] with null terminator (max 15 printable chars) */
    size_t idlen = strlen(session_id);
    if (idlen == 0 || idlen > 15) {
        fprintf(stderr,
                "risk_session_start: session_id must be 1-15 chars, got %zu\n", idlen);
        return -1;
    }

    pthread_mutex_lock(&g_session_mutex);
    int rc = risk_session_create(session_id, device_id, device_ip, boundary,
                                  start_timestamp);
    int slot = (rc == 0) ? risk_session_get_index(session_id) : -1;

    if (slot >= 0) {
        /* Seed prev with an initial /proc and iptables snapshot so the first
         * delta is meaningful rather than being the full cumulative counter. */
        const char     *iface_name = iface_for_boundary((int)boundary);
        InterfaceStats *iface      = iface_stats_for_boundary((int)boundary);
        risk_collect_interface_stats(iface_name, iface);
        risk_collect_retransmit_stats(iface);

        memset(&g_dev_ifaces[slot], 0, sizeof(g_dev_ifaces[slot]));
        strncpy(g_dev_ifaces[slot].device_ip, device_ip,
                sizeof(g_dev_ifaces[slot].device_ip) - 1);
        risk_collect_device_iface_stats(device_ip, iface_name, &g_dev_ifaces[slot]);

        /* Advance prev = curr so deltas start at 0 */
        iface->rx_packets_prev  = iface->rx_packets_curr;
        iface->rx_errors_prev   = iface->rx_errors_curr;
        iface->rx_drop_prev     = iface->rx_drop_curr;
        iface->retransmit_prev  = iface->retransmit_curr;
        iface->last_poll_time   = start_timestamp;

        g_dev_ifaces[slot].packets_prev = g_dev_ifaces[slot].packets_curr;
        g_dev_ifaces[slot].bytes_prev   = g_dev_ifaces[slot].bytes_curr;
    }
    pthread_mutex_unlock(&g_session_mutex);

    if (rc != 0) return -1;

    /* Set up iptables counting rule (outside mutex — popen may block briefly) */
    if (risk_collect_setup_device_rule(device_ip, iface_for_boundary((int)boundary)) != 0)
        fprintf(stderr, "[risk] warning: iptables rule for %s failed"
                " (need root for real traffic counting)\n", device_ip);

    return 0;
}

/*
 * risk_get_decision — synchronous pull API.
 *
 * Collects fresh data right now, computes ERS and decision, updates session
 * state, and returns the result. Does not wait for the background loop.
 * This gives Session Manager an immediately current decision on demand.
 */
RiskDecision risk_get_decision(const char *session_id)
{
    RiskDecision def;
    memset(&def, 0, sizeof(def));
    def.recommended_mode = CRYPTO_MODE_CLASSICAL;   /* safe conservative default */

    if (!session_id) return def;

    pthread_mutex_lock(&g_session_mutex);

    SessionState *s = risk_session_get(session_id);
    if (!s) {
        pthread_mutex_unlock(&g_session_mutex);
        return def;
    }

    int slot = risk_session_get_index(session_id);
    long now  = risk_collect_current_time();

    RiskDecision d = score_session(s, slot, now);

    pthread_mutex_unlock(&g_session_mutex);
    return d;
}

int risk_session_end(const char *session_id, const char *reason)
{
    if (!session_id) return -1;

    pthread_mutex_lock(&g_session_mutex);
    SessionState *s = risk_session_get(session_id);
    if (!s) {
        pthread_mutex_unlock(&g_session_mutex);
        fprintf(stderr, "risk_session_end: session '%s' not found\n", session_id);
        return -1;
    }

    char device_ip[46];
    int  boundary_id = s->boundary_id;
    strncpy(device_ip, s->device_ip, sizeof(device_ip) - 1);

    fprintf(stderr, "[risk] session '%s' ended (%s) — final ERS=%.1f\n",
            session_id, reason ? reason : "unspecified", s->last_crs_score);

    risk_session_delete(session_id);
    pthread_mutex_unlock(&g_session_mutex);

    risk_collect_teardown_device_rule(device_ip, iface_for_boundary(boundary_id));
    return 0;
}

int risk_set_available_modes(kem_mode_t *modes, int count)
{
    if (!modes || count < 1 || count > MAX_CRYPTO_MODES) {
        fprintf(stderr, "risk_set_available_modes: count must be 1–%d\n",
                MAX_CRYPTO_MODES);
        return -1;
    }
    pthread_mutex_lock(&g_session_mutex);
    memcpy(g_available_modes, modes, (size_t)count * sizeof(kem_mode_t));
    g_available_modes_count = count;
    memcpy(g_config.available_modes, modes, (size_t)count * sizeof(kem_mode_t));
    g_config.available_modes_count = count;
    pthread_mutex_unlock(&g_session_mutex);
    return 0;
}

int risk_register_rekey_callback(rekey_callback_fn callback)
{
    if (!callback) return -1;
    g_rekey_callback = callback;
    return 0;
}

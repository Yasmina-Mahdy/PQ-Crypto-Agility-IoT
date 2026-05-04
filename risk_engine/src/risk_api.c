#include <stdio.h>
#include <string.h>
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
 * REVIEW LATER: thread safety — all session store accesses from the scoring
 * loop thread and from the public API calls (risk_session_start,
 * risk_get_decision) need mutex protection.
 * For prototype single-threaded testing the mutex is present but the
 * scoringloop is the only writer, so races are unlikely.
 * Before integration with Session Manager team: audit every call site and
 * ensure the lock is held whenever g_store is read or written.
 * ──────────────────────────────────────────────────────────────────────── */
static GatewayConfig     g_config;
static InterfaceStats    g_iface_tb1;
static InterfaceStats    g_iface_tb2;
static DeviceIfaceState  g_dev_ifaces[MAX_SESSIONS];  /* indexed same as session store */
static rekey_callback_fn g_rekey_callback  = NULL;
static pthread_t         g_scoring_thread;
static volatile int      g_scoring_running = 0;
static pthread_mutex_t   g_session_mutex   = PTHREAD_MUTEX_INITIALIZER;

/* ── Scoring loop ────────────────────────────────────────────────────────── */

static void *risk_scoring_loop(void *arg)
{
    (void)arg;

    while (g_scoring_running) {
        long now = (long)time(NULL);

        /* Collect gateway-wide interface counters for both boundaries */
        risk_collect_interface_stats(g_config.tb1_interface, &g_iface_tb1);
        risk_collect_retransmit_stats(&g_iface_tb1);
        risk_collect_interface_stats(g_config.tb2_interface, &g_iface_tb2);
        risk_collect_retransmit_stats(&g_iface_tb2);

        pthread_mutex_lock(&g_session_mutex);

        for (int i = 0; i < MAX_SESSIONS; i++) {
            SessionState *s = risk_session_get_by_index(i);
            if (!s) continue;

            /* Interface for this session's boundary */
            InterfaceStats *iface = (s->boundary_id == (int)TB2)
                                    ? &g_iface_tb2 : &g_iface_tb1;
            const char *iface_name = (s->boundary_id == (int)TB2)
                                     ? g_config.tb2_interface
                                     : g_config.tb1_interface;

            /* Per-device iptables counters */
            risk_collect_device_iface_stats(s->device_ip, iface_name,
                                             &g_dev_ifaces[i]);

            /* ── Compute deltas (guard unsigned wraparound → treat as 0) ── */
            long rx_delta = (iface->rx_packets_curr >= iface->rx_packets_prev)
                          ? (long)(iface->rx_packets_curr - iface->rx_packets_prev) : 0L;
            long err_delta = (iface->rx_errors_curr >= iface->rx_errors_prev)
                           ? (long)(iface->rx_errors_curr  - iface->rx_errors_prev)  : 0L;
            long drop_delta = (iface->rx_drop_curr >= iface->rx_drop_prev)
                            ? (long)(iface->rx_drop_curr   - iface->rx_drop_prev)    : 0L;
            long ret_delta  = (iface->retransmit_curr >= iface->retransmit_prev)
                            ? (long)(iface->retransmit_curr - iface->retransmit_prev) : 0L;
            long pkt_delta  = (g_dev_ifaces[i].packets_curr >= g_dev_ifaces[i].packets_prev)
                            ? (long)(g_dev_ifaces[i].packets_curr - g_dev_ifaces[i].packets_prev) : 0L;
            long byte_delta = (g_dev_ifaces[i].bytes_curr >= g_dev_ifaces[i].bytes_prev)
                            ? (long)(g_dev_ifaces[i].bytes_curr   - g_dev_ifaces[i].bytes_prev)   : 0L;

            /* Skip scoring on the very first poll cycle — no meaningful deltas yet */
            if (iface->last_poll_time == 0) goto advance_prev;

            long time_delta = (long)g_config.scoring_interval_seconds;

            /* ── Update intra-session learning window ── */
            if (!s->learning_window_complete) {
                if (time_delta > 0) {
                    float rate = (float)pkt_delta / (float)time_delta;
                    float size = (pkt_delta > 0)
                               ? (float)byte_delta / (float)pkt_delta : 0.0f;
                    s->learning_sample_count++;
                    s->learning_rate_sum += rate;
                    s->learning_size_sum += size;
                }
                if (now - s->start_time >= (long)g_config.learning_window_seconds) {
                    s->learning_window_complete = 1;
                    if (s->learning_sample_count > 0) {
                        s->baseline_packet_rate =
                            s->learning_rate_sum / (float)s->learning_sample_count;
                        s->baseline_packet_size_avg =
                            s->learning_size_sum / (float)s->learning_sample_count;
                    }
                    fprintf(stderr,
                            "[risk] session '%s' learning window closed"
                            " (baseline: %.1f pps, %.1f B/pkt)\n",
                            s->session_id,
                            s->baseline_packet_rate,
                            s->baseline_packet_size_avg);
                }
            }

            /* ── Score ── */
            {
                long age = now - s->start_time;
                AnomalyInputs  anomaly = compute_anomaly_inputs(rx_delta, err_delta,
                                                                 drop_delta, ret_delta);
                TxPatternInputs tx     = compute_tx_inputs(pkt_delta, byte_delta,
                                                           time_delta);
                ERSResult    ers = compute_ers(age, &anomaly, &tx, s, &g_config);
                RiskDecision d   = compute_decision(s->session_id, &ers, s, &g_config);

                /* Write scoring output back to session state */
                s->last_crs_score           = ers.ers;
                s->score_session_age        = ers.session_age_score;
                s->score_behavioral_anomaly = ers.anomaly_score;
                s->score_tx_pattern         = ers.tx_pattern_score;
                s->boundary_weight_applied  = ers.boundary_weight;
                s->last_recommended_mode    = d.recommended_mode;
                s->rekey_required           = d.rekey_required;
                s->last_scored              = now;

                if (d.rekey_required && g_rekey_callback)
                    g_rekey_callback(s->session_id, ers.ers);
            }

advance_prev:
            /* Slide prev ← curr for the next cycle */
            iface->rx_packets_prev  = iface->rx_packets_curr;
            iface->rx_errors_prev   = iface->rx_errors_curr;
            iface->rx_drop_prev     = iface->rx_drop_curr;
            iface->retransmit_prev  = iface->retransmit_curr;
            g_dev_ifaces[i].packets_prev = g_dev_ifaces[i].packets_curr;
            g_dev_ifaces[i].bytes_prev   = g_dev_ifaces[i].bytes_curr;
            g_dev_ifaces[i].last_read_time = now;
        }

        g_iface_tb1.last_poll_time = now;
        g_iface_tb2.last_poll_time = now;

        pthread_mutex_unlock(&g_session_mutex);

        sleep((unsigned int)g_config.scoring_interval_seconds);
    }
    return NULL;
}

/* ── Public API ──────────────────────────────────────────────────────────── */

/*
 * risk_engine_init — load config, initialise the session store, and set up
 * the iptables counting chain.
 * Must be called once at gateway startup before any other risk_* function.
 */
int risk_engine_init(const char *config_path, const char *db_path)
{
    risk_config_set_defaults(&g_config);

    if (config_path) {
        if (risk_config_load(config_path, &g_config) != 0) {
            fprintf(stderr, "risk_engine_init: failed to load config '%s'\n",
                    config_path);
            return -1;
        }
        if (risk_config_validate(&g_config) != 0) {
            fprintf(stderr, "risk_engine_init: config validation failed\n");
            return -1;
        }
    }

    if (db_path)
        strncpy(g_config.db_path, db_path, sizeof(g_config.db_path) - 1);

    memset(&g_iface_tb1,  0, sizeof(g_iface_tb1));
    memset(&g_iface_tb2,  0, sizeof(g_iface_tb2));
    memset(g_dev_ifaces,  0, sizeof(g_dev_ifaces));
    strncpy(g_iface_tb1.interface_name, g_config.tb1_interface, IFACE_NAME_MAX - 1);
    strncpy(g_iface_tb2.interface_name, g_config.tb2_interface, IFACE_NAME_MAX - 1);

    risk_session_store_init();

    /* One-time iptables chain setup — requires root */
    if (risk_collect_init_chain() != 0) {
        fprintf(stderr,
                "risk_engine_init: iptables chain init failed"
                " (are we running as root?)\n");
        /* non-fatal for development/testing — collect will just return -1 */
    }

    return 0;
}

/*
 * risk_engine_start — launch the background scoring loop thread.
 */
int risk_engine_start(void)
{
    if (g_scoring_running) {
        fprintf(stderr, "risk_engine_start: already running\n");
        return -1;
    }
    g_scoring_running = 1;
    if (pthread_create(&g_scoring_thread, NULL, risk_scoring_loop, NULL) != 0) {
        g_scoring_running = 0;
        fprintf(stderr, "risk_engine_start: pthread_create failed\n");
        return -1;
    }
    fprintf(stderr, "[risk] scoring loop started (interval: %ds)\n",
            g_config.scoring_interval_seconds);
    return 0;
}

/*
 * risk_engine_stop — signal the scoring loop to stop and join the thread.
 */
int risk_engine_stop(void)
{
    if (!g_scoring_running) return 0;
    g_scoring_running = 0;
    pthread_join(g_scoring_thread, NULL);
    risk_collect_destroy_chain();
    fprintf(stderr, "[risk] scoring loop stopped\n");
    return 0;
}

/*
 * risk_session_start — register a new session and set up its iptables rule.
 */
int risk_session_start(const char *session_id,
                       const char *device_id,
                       const char *device_ip,
                       BoundaryID  boundary,
                       long        start_timestamp)
{
    if (!session_id || !device_id || !device_ip) return -1;

    pthread_mutex_lock(&g_session_mutex);

    int rc = risk_session_create(session_id, device_id, device_ip,
                                  boundary, start_timestamp);
    if (rc != 0) {
        pthread_mutex_unlock(&g_session_mutex);
        return -1;
    }

    int slot = risk_session_get_index(session_id);
    if (slot >= 0) {
        memset(&g_dev_ifaces[slot], 0, sizeof(g_dev_ifaces[slot]));
        strncpy(g_dev_ifaces[slot].device_ip, device_ip,
                sizeof(g_dev_ifaces[slot].device_ip) - 1);
    }

    pthread_mutex_unlock(&g_session_mutex);

    /* Set up per-device iptables counting rule (outside mutex — may block) */
    const char *iface = (boundary == TB2) ? g_config.tb2_interface
                                           : g_config.tb1_interface;
    if (risk_collect_setup_device_rule(device_ip, iface) != 0)
        fprintf(stderr,
                "[risk] warning: iptables rule setup failed for %s"
                " (traffic counters will be zero)\n", device_ip);

    return 0;
}

/*
 * risk_get_decision — return the latest scoring result for a session (pull API).
 *
 * Reads directly from the session state written by the scoring loop.
 * Returns a zeroed RiskDecision with CLASSICAL mode if session not found.
 */
RiskDecision risk_get_decision(const char *session_id)
{
    RiskDecision d;
    memset(&d, 0, sizeof(d));
    d.recommended_mode = CRYPTO_MODE_CLASSICAL;   /* conservative default */

    if (!session_id) return d;

    pthread_mutex_lock(&g_session_mutex);
    SessionState *s = risk_session_get(session_id);
    if (s) {
        strncpy(d.session_id, s->session_id, sizeof(d.session_id) - 1);
        d.crs_score             = s->last_crs_score;
        d.recommended_mode      = s->last_recommended_mode;
        d.rekey_required        = s->rekey_required;
        d.score_timestamp       = s->last_scored;
        d.component_session_age = s->score_session_age;
        d.component_anomaly     = s->score_behavioral_anomaly;
        d.component_tx_pattern  = s->score_tx_pattern;
        d.boundary_weight_applied = s->boundary_weight_applied;
    }
    pthread_mutex_unlock(&g_session_mutex);
    return d;
}

/*
 * risk_session_end — deregister a session and remove its iptables rule.
 *
 * REVIEW LATER: this is where risk_profile_update_on_session_end() will be
 * called once the profile store is implemented, to persist cross-session
 * behavioural baselines.
 */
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

    /* Tear down iptables rule (outside mutex — may block) */
    const char *iface = (boundary_id == (int)TB2) ? g_config.tb2_interface
                                                   : g_config.tb1_interface;
    risk_collect_teardown_device_rule(device_ip, iface);

    return 0;
}

/*
 * risk_set_available_modes — tell the Risk Engine which crypto modes the
 * hardware currently supports. Called by Crypto Engine at startup and on
 * hardware state changes.
 */
int risk_set_available_modes(kem_mode_t *modes, int count)
{
    if (!modes || count < 0 || count > MAX_CRYPTO_MODES) {
        fprintf(stderr, "risk_set_available_modes: invalid arguments\n");
        return -1;
    }
    pthread_mutex_lock(&g_session_mutex);
    memcpy(g_config.available_modes, modes,
           (size_t)count * sizeof(kem_mode_t));
    g_config.available_modes_count = count;
    pthread_mutex_unlock(&g_session_mutex);
    return 0;
}

/*
 * risk_register_rekey_callback — register a push-API callback for rekey events.
 * The callback is invoked from the scoring loop thread.
 */
int risk_register_rekey_callback(rekey_callback_fn callback)
{
    if (!callback) return -1;
    g_rekey_callback = callback;
    return 0;
}

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <limits.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <math.h>

#include "risk_engine.h"
#include "risk_internal.h"
#include "risk_scores.h"
#include "risk_ers.h"
#include "risk_decision.h"
#include "risk_collect.h"
#include "risk_dss.h"

/* ── Internal session-store function declarations ────────────────────────── */
void          risk_session_store_init(void);
int           risk_session_create(const uint8_t *, const char *, const char *,
                                   BoundaryID, long);
SessionState *risk_session_get(const uint8_t *);
int           risk_session_delete(const uint8_t *);
SessionState *risk_session_get_by_index(int);
int           risk_session_get_index(const uint8_t *);

int  risk_config_load(const char *, GatewayConfig *);
int  risk_config_validate(const GatewayConfig *);
void risk_config_set_defaults(GatewayConfig *);

/* ── Global state ────────────────────────────────────────────────────────────
 *
 * REVIEW LATER: iterating the session store under g_session_mutex blocks
 * risk_evaluate() for the full duration of the scoring loop. Acceptable for
 * the prototype (few sessions). For production, use per-session mutexes.
 * ──────────────────────────────────────────────────────────────────────── */
static GatewayConfig     g_config;
static InterfaceStats    g_iface_tb1;
static InterfaceStats    g_iface_tb2;
static DeviceIfaceState  g_dev_ifaces[MAX_SESSIONS];
static DssRegistry       g_dss_registry; /* Phase 4 — loaded in risk_engine_init() */
static DssRegistry       g_server_dss_registry; /* Server->Gateway mirror registry */

/* REVIEW LATER: g_available_modes not yet set by Crypto Engine team.
 * Defaulting to Classical + PQ until they call the (internal) set function. */
static risk_mode_t       g_available_modes[MAX_CRYPTO_MODES];
static int               g_available_modes_count = 0;

static risk_rekey_fn     g_rekey_callback  = NULL;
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

/*
 * update_socket_anomaly — Phase 3: attempt the per-socket TCP_INFO anomaly
 * path for this session. Sets s->anomaly_source and, when it succeeds,
 * s->score_socket_anomaly (which compute_ers() reads in preference to the
 * host-wide anomaly_out this same scoring cycle already computed).
 *
 * Falls back to RISK_ANOMALY_SOURCE_HOST_WIDE_DEGRADED — never crashes —
 * when no fd is registered, or getsockopt(TCP_INFO) fails (e.g. the caller
 * closed the fd: EBADF).
 */
static void update_socket_anomaly(SessionState *s, long pkt_delta)
{
    if (s->registered_fd < 0) {
        s->anomaly_source = RISK_ANOMALY_SOURCE_HOST_WIDE_DEGRADED;
        return;
    }

    SocketTcpInfo curr;
    if (risk_collect_socket_tcp_info(s->registered_fd, &curr) != 0) {
        s->anomaly_source = RISK_ANOMALY_SOURCE_HOST_WIDE_DEGRADED;
        return;
    }

    if (!s->tcp_info_seeded) {
        /* First successful read: seed the baseline, no delta yet this cycle
         * (same pattern as InterfaceStats' first-read seeding). */
        s->tcp_info_prev        = curr;
        s->tcp_info_seeded      = 1;
        s->score_socket_anomaly = 0.0f;
        s->anomaly_source       = RISK_ANOMALY_SOURCE_PER_SOCKET;
        return;
    }

    long retrans_delta = (curr.total_retrans >= s->tcp_info_prev.total_retrans)
                       ? (long)(curr.total_retrans - s->tcp_info_prev.total_retrans) : 0L;
    long loss_delta = (curr.lost >= s->tcp_info_prev.lost)
                     ? (long)(curr.lost - s->tcp_info_prev.lost) : 0L;

    /* Same "too few samples to trust a rate" reasoning as the host-wide
     * path's anomaly_min_packet_sample gate. */
    SocketAnomalyInputs sai = {0};
    if (pkt_delta > 0 && pkt_delta >= (long)g_config.anomaly_min_packet_sample) {
        sai.retransmit_rate = (float)retrans_delta / (float)pkt_delta;
        sai.loss_rate       = (float)loss_delta     / (float)pkt_delta;
    }
    /* RTT variance ratio is instantaneous (not a delta) — always computable. */
    sai.rtt_spike_ratio = (float)curr.rttvar_us / (float)(curr.rtt_us > 0 ? curr.rtt_us : 1);

    s->score_socket_anomaly = score_socket_anomaly(&sai, &g_config);
    s->anomaly_source       = RISK_ANOMALY_SOURCE_PER_SOCKET;
    s->tcp_info_prev        = curr;
}

/*
 * update_declaration_mismatch — Phase 4 part 3: score how far this cycle's
 * observed application traffic (from risk_report_app_msg()) falls outside
 * the declared session_type's envelope. No-op (score stays 0) if DSS is
 * disabled, the session never declared a known session_type, or nothing
 * was reported this cycle — there's nothing to compare against.
 */
static void update_declaration_mismatch(SessionState *s, long time_delta)
{
    long count      = s->app_msg_count;
    long bytes      = s->app_msg_bytes;
    long dev_to_gw  = s->app_msg_bytes_dev_to_gw;
    s->app_msg_count          = 0;
    s->app_msg_bytes          = 0;
    s->app_msg_bytes_dev_to_gw = 0;

    if (!g_config.dss_enabled || !s->session_type_known || !s->session_type[0] ||
        count <= 0 || time_delta <= 0) {
        s->score_declaration_mismatch = 0.0f;
        return;
    }

    DeclarationObserved obs;
    obs.have_data = 1;
    obs.observed_rate_hz  = (float)count / (float)time_delta;
    obs.observed_size_avg = (float)bytes / (float)count;
    obs.observed_direction_ratio = (bytes > 0) ? (float)dev_to_gw / (float)bytes : 0.0f;

    DssResult dss = risk_dss_lookup(s->session_type, &g_dss_registry, &g_config);
    s->score_declaration_mismatch = score_declaration_mismatch(&obs, dss.entry, &g_config);
}

/* Collect current interface + device counters, compute deltas, advance prev. */
static void collect_and_compute(SessionState    *s,
                                 int              slot,
                                 long             now,
                                 AnomalyInputs   *anomaly_out,
                                 TxPatternInputs *tx_out)
{
    InterfaceStats *iface      = iface_stats_for_boundary(s->boundary_id);
    const char     *iface_name = iface_for_boundary(s->boundary_id);

    risk_collect_interface_stats(iface_name, iface);
    risk_collect_retransmit_stats(iface);
    risk_collect_device_iface_stats(s->device_ip, iface_name, &g_dev_ifaces[slot]);

    long rx_delta  = (iface->rx_packets_curr >= iface->rx_packets_prev)
                   ? (long)(iface->rx_packets_curr - iface->rx_packets_prev) : 0L;
    long err_delta = (iface->rx_errors_curr  >= iface->rx_errors_prev)
                   ? (long)(iface->rx_errors_curr  - iface->rx_errors_prev)  : 0L;
    long drp_delta = (iface->rx_drop_curr    >= iface->rx_drop_prev)
                   ? (long)(iface->rx_drop_curr    - iface->rx_drop_prev)    : 0L;
    long ret_delta = (iface->retransmit_curr >= iface->retransmit_prev)
                   ? (long)(iface->retransmit_curr - iface->retransmit_prev) : 0L;
    /* tx_pattern uses app-reported counters from risk_report_tx — no root needed */
    long pkt_delta  = s->tx_app_packets;
    long byte_delta = s->tx_app_bytes;
    s->tx_app_packets = 0;
    s->tx_app_bytes   = 0;

    long time_delta = (iface->last_poll_time > 0)
                    ? (now - iface->last_poll_time)
                    : (long)g_config.full_score_interval_seconds;
    if (time_delta <= 0) time_delta = 1;

    /* Host-wide anomaly inputs — computed unconditionally so they're ready
     * as the Phase 3 fallback the moment update_socket_anomaly() (below)
     * reports RISK_ANOMALY_SOURCE_HOST_WIDE_DEGRADED. */
    *anomaly_out = compute_anomaly_inputs(rx_delta, err_delta, drp_delta, ret_delta,
                                           g_config.anomaly_min_packet_sample);
    update_socket_anomaly(s, pkt_delta);
    update_declaration_mismatch(s, time_delta);
    *tx_out      = compute_tx_inputs(pkt_delta, byte_delta, time_delta);
    fprintf(stderr, "[risk:dbg] pkt_delta=%ld byte_delta=%ld time=%lds → rate=%.1fpps size=%.1fB\n",
            pkt_delta, byte_delta, time_delta, tx_out->current_packet_rate, tx_out->current_packet_size_avg);

    iface->rx_packets_prev  = iface->rx_packets_curr;
    iface->rx_errors_prev   = iface->rx_errors_curr;
    iface->rx_drop_prev     = iface->rx_drop_curr;
    iface->tx_packets_prev  = iface->tx_packets_curr;
    iface->tx_bytes_prev    = iface->tx_bytes_curr;
    iface->retransmit_prev  = iface->retransmit_curr;
    iface->last_poll_time   = now;

    g_dev_ifaces[slot].packets_prev   = g_dev_ifaces[slot].packets_curr;
    g_dev_ifaces[slot].bytes_prev     = g_dev_ifaces[slot].bytes_curr;
    g_dev_ifaces[slot].last_read_time = now;
}

/*
 * update_learning_window — accumulate one traffic sample toward the
 * intra-session baseline, and close the window once the timer has elapsed
 * AND at least one real-traffic sample has been observed.
 *
 * Idle intervals (current_packet_rate == 0) are not sampled — counting them
 * would drag a freshly-started session's baseline toward zero and, via the
 * upper<=0 guard in score_tx_pattern, permanently disable tx-pattern scoring
 * for it. If the window's nominal time elapses with zero real samples, the
 * window simply stays open until traffic actually starts.
 *
 * Mean and (population) variance are computed from running sums — the same
 * incremental approach already prototyped in tests/synthetic_runner.c, now
 * wired into the real scoring path instead of only the test harness.
 */
static void update_learning_window(SessionState *s, long now,
                                    const TxPatternInputs *tx)
{
    if (s->learning_window_complete) return;

    if (tx->current_packet_rate > 0.0f) {
        s->learning_sample_count++;
        s->learning_rate_sum   += tx->current_packet_rate;
        s->learning_size_sum   += tx->current_packet_size_avg;
        s->learning_rate_sumsq += tx->current_packet_rate * tx->current_packet_rate;
        s->learning_size_sumsq += tx->current_packet_size_avg * tx->current_packet_size_avg;
    }

    if (now - s->start_time < (long)g_config.learning_window_seconds) return;
    if (s->learning_sample_count < 1) return; /* keep waiting for real traffic */

    s->learning_window_complete = 1;
    s->learning_window_end_time = now;

    float n = (float)s->learning_sample_count;
    s->baseline_packet_rate     = s->learning_rate_sum / n;
    s->baseline_packet_size_avg = s->learning_size_sum / n;

    if (s->learning_sample_count >= 2) {
        float rate_var = s->learning_rate_sumsq / n
                        - s->baseline_packet_rate * s->baseline_packet_rate;
        float size_var = s->learning_size_sumsq / n
                        - s->baseline_packet_size_avg * s->baseline_packet_size_avg;
        s->baseline_packet_rate_stddev = rate_var > 0.0f ? sqrtf(rate_var) : 0.0f;
        s->baseline_packet_size_stddev = size_var > 0.0f ? sqrtf(size_var) : 0.0f;
    }

    fprintf(stderr, "[risk] session learning window closed"
            " (n=%d, baseline: %.1f\xc2\xb1%.1f pps, %.1f\xc2\xb1%.1f B/pkt)\n",
            s->learning_sample_count,
            s->baseline_packet_rate, s->baseline_packet_rate_stddev,
            s->baseline_packet_size_avg, s->baseline_packet_size_stddev);
}

/* Full scoring cycle for one session slot — caller holds mutex. */
static RiskDecision score_session(SessionState *s, int slot, long now)
{
    AnomalyInputs   anomaly;
    TxPatternInputs tx;
    collect_and_compute(s, slot, now, &anomaly, &tx);
    update_learning_window(s, now, &tx);

    long         age = now - s->start_time;
    ERSResult    ers = compute_ers(age, &anomaly, &tx, s, &g_config);
    RiskDecision d   = compute_decision(s->session_id, &ers, s, &g_config);

    /* d.crs_score, not ers.ers: compute_decision() blends in DSS for the
     * linear model (Phase 4) — ers.ers alone would silently drop that
     * blend from the persisted/logged score. */
    s->last_crs_score           = d.crs_score;
    s->score_session_age        = ers.session_age_score;
    s->score_behavioral_anomaly = ers.anomaly_score;
    s->score_tx_pattern         = ers.tx_pattern_score;
    s->score_key_wear           = ers.key_wear_score;
    s->score_declaration_mismatch = ers.declaration_mismatch_score;
    s->boundary_weight_applied  = ers.boundary_weight;
    s->last_recommended_mode    = d.recommended_mode;
    s->rekey_required           = d.rekey_required;
    s->last_scored              = now;
    s->full_score_requested     = 0;
    s->override_reason          = d.override_reason;
    return d;
}

/* ── Fast-watch loop ─────────────────────────────────────────────────────── */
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

            risk_collect_interface_stats(iface_name, iface);
            risk_collect_device_iface_stats(s->device_ip, iface_name, &g_dev_ifaces[i]);

            long err_delta = (iface->rx_errors_curr >= iface->rx_errors_prev)
                           ? (long)(iface->rx_errors_curr - iface->rx_errors_prev) : 0L;
            long pkt_delta = (g_dev_ifaces[i].packets_curr >= g_dev_ifaces[i].packets_prev)
                           ? (long)(g_dev_ifaces[i].packets_curr - g_dev_ifaces[i].packets_prev) : 0L;

            if (pkt_delta > (long)g_config.fast_watch_pkt_threshold ||
                err_delta  > (long)g_config.fast_watch_err_threshold)
                s->full_score_requested = 1;

            (void)now;
            pthread_mutex_unlock(&g_session_mutex);
        }
    }
    return NULL;
}

/* ── Full-score loop ─────────────────────────────────────────────────────────
 * REVIEW LATER: iterating session store under mutex blocks risk_evaluate()
 * for the duration of the loop. Acceptable for prototype. For production,
 * use per-session mutex or lock-free structure.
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
            int  due = s->full_score_requested
                    || since_last >= (long)g_config.full_score_interval_seconds;
            if (!due) { pthread_mutex_unlock(&g_session_mutex); continue; }

            RiskDecision d = score_session(s, i, now);

            uint8_t sid[16];
            memcpy(sid, s->session_id, 16);
            int   rekey    = d.rekey_required;
            int   new_mode = risk_mode_to_kem_mode(d.recommended_mode);

            fprintf(stderr,
                "[risk] ERS=%5.1f  age=%5.1f  anomaly=%5.1f  tx=%5.1f"
                "  bw=%.2f  → %-10s%s\n",
                d.crs_score,
                d.component_session_age, d.component_anomaly, d.component_tx_pattern,
                d.boundary_weight_applied,
                d.recommended_mode == CRYPTO_MODE_PQ ? "PQ" : "Classical",
                rekey ? "  *** REKEY ***" : "");

            pthread_mutex_unlock(&g_session_mutex);

            if (rekey && g_rekey_callback)
                g_rekey_callback(sid, new_mode);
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
            fprintf(stderr, "[risk] failed to load '%s', using defaults\n",
                    config_path);
            risk_config_set_defaults(&g_config);
        } else if (risk_config_validate(&g_config) != 0) {
            fprintf(stderr, "[risk] config invalid, using defaults\n");
            risk_config_set_defaults(&g_config);
        }
    }

    risk_session_store_init();

    /* Phase 4: load the DSS registry unconditionally — cheap, and ready the
     * moment dss_enabled is turned on without needing a re-init. A failed
     * load still leaves g_dss_registry usable (loaded=0, fallback triple
     * only) rather than uninitialized — see risk_dss_load_registry(). */
    if (risk_dss_load_registry(g_config.session_registry_path, &g_dss_registry) != 0)
        fprintf(stderr, "[risk] session registry load failed from '%s' — "
                        "DSS lookups will use the worst-case fallback for every session\n",
                g_config.session_registry_path);

    /* Mirror registry for the Server->Gateway declaring direction (see
     * risk_internal.h's server_session_registry_path comment). Same
     * unconditional-load / fail-closed-fallback treatment as the device
     * registry above. */
    if (risk_dss_load_registry(g_config.server_session_registry_path, &g_server_dss_registry) != 0)
        fprintf(stderr, "[risk] server session registry load failed from '%s' — "
                        "server-declared DSS lookups will use the worst-case fallback\n",
                g_config.server_session_registry_path);

    memset(&g_iface_tb1,  0, sizeof(g_iface_tb1));
    memset(&g_iface_tb2,  0, sizeof(g_iface_tb2));
    memset(g_dev_ifaces,  0, sizeof(g_dev_ifaces));
    strncpy(g_iface_tb1.interface_name, g_config.tb1_interface, IFACE_NAME_MAX - 1);
    strncpy(g_iface_tb2.interface_name, g_config.tb2_interface, IFACE_NAME_MAX - 1);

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
        fprintf(stderr, "[risk] iptables chain init failed\n");

    return 0;
}

int risk_engine_start(void)
{
    if (g_running) return -1;
    g_running = 1;

    if (pthread_create(&g_fast_watch_thread, NULL, risk_fast_watch_loop, NULL) != 0) {
        g_running = 0;
        return -1;
    }
    if (pthread_create(&g_full_score_thread, NULL, risk_full_score_loop, NULL) != 0) {
        g_running = 0;
        pthread_join(g_fast_watch_thread, NULL);
        return -1;
    }
    fprintf(stderr, "[risk] started (fast=%ds, full=%ds)\n",
            g_config.fast_watch_interval_seconds,
            g_config.full_score_interval_seconds);
    return 0;
}

int risk_register_rekey_callback(risk_rekey_fn callback)
{
    if (!callback) return -1;
    g_rekey_callback = callback;
    return 0;
}

/*
 * risk_evaluate_ex — register a session and return the initial KEM mode.
 * See risk_engine.h for the full doc comment (Phase 4 behaviour, the
 * dss_enabled gate, and the cross-team wire-protocol note).
 *
 * Derives device_id from session_id (hex-encoded) since the gateway team
 * does not provide a stable device identifier at this call site.
 *
 * Uses device_ip from the caller for iptables-based tx_pattern scoring.
 * Falls back to "0.0.0.0" (no iptables tracking) when device_ip is NULL.
 */
int risk_evaluate_ex2(const uint8_t *session_id,
                      int            trust_boundary,
                      time_t         session_created,
                      const char    *device_ip,
                      const char    *session_type,
                      const char    *server_session_type)
{
    if (!session_id) return 0;   /* safe default: Classical */

    BoundaryID boundary  = risk_boundary_from_int(trust_boundary);
    const char *iface    = iface_for_boundary((int)boundary);

    char device_id[33];
    for (int i = 0; i < 16; i++)
        snprintf(device_id + i * 2, 3, "%02x", session_id[i]);
    device_id[32] = '\0';

    const char *ip = (device_ip && device_ip[0]) ? device_ip : "0.0.0.0";

    pthread_mutex_lock(&g_session_mutex);

    int rc = risk_session_create(session_id, device_id, ip,
                                  boundary, (long)session_created);
    int slot = (rc == 0) ? risk_session_get_index(session_id) : -1;

    if (slot >= 0) {
        /* Seed prev counters so the first delta is 0, not cumulative. */
        InterfaceStats *if_stats = iface_stats_for_boundary((int)boundary);
        risk_collect_interface_stats(iface, if_stats);
        risk_collect_retransmit_stats(if_stats);

        memset(&g_dev_ifaces[slot], 0, sizeof(g_dev_ifaces[slot]));
        strncpy(g_dev_ifaces[slot].device_ip, ip,
                sizeof(g_dev_ifaces[slot].device_ip) - 1);
        risk_collect_device_iface_stats(ip, iface, &g_dev_ifaces[slot]);

        if_stats->rx_packets_prev  = if_stats->rx_packets_curr;
        if_stats->rx_errors_prev   = if_stats->rx_errors_curr;
        if_stats->rx_drop_prev     = if_stats->rx_drop_curr;
        if_stats->tx_packets_prev  = if_stats->tx_packets_curr;
        if_stats->tx_bytes_prev    = if_stats->tx_bytes_curr;
        if_stats->retransmit_prev  = if_stats->retransmit_curr;
        if_stats->last_poll_time   = (long)session_created;

        g_dev_ifaces[slot].packets_prev = g_dev_ifaces[slot].packets_curr;
        g_dev_ifaces[slot].bytes_prev   = g_dev_ifaces[slot].bytes_curr;
    }

    int result = 0;   /* Classical — safe default */
    if (slot >= 0) {
        SessionState *s = risk_session_get_by_index(slot);
        if (s) {
            /* Phase 4: DSS evaluated once, here, before any application
             * byte — gated by dss_enabled so existing deployments (default
             * false) see zero behaviour change. */
            if (g_config.dss_enabled) {
                DssResult dss = risk_dss_lookup(session_type, &g_dss_registry, &g_config);
                s->dss_score = dss.dss_score;
                s->session_type_known = dss.known;
                strncpy(s->session_type, session_type ? session_type : "",
                        sizeof(s->session_type) - 1);

                /* Mutual declaration: if the Server also declared a session
                 * type (server_session_type, looked up in the mirror
                 * registry), fold its DSS in too. "DSS may only go up" —
                 * same rule risk_redeclare_session_type() already applies —
                 * so the combined score is whichever side is more
                 * sensitive, never an average that could dilute either
                 * side's signal. */
                if (server_session_type) {
                    DssResult srv_dss = risk_dss_lookup(server_session_type,
                                                        &g_server_dss_registry, &g_config);
                    if (srv_dss.dss_score > s->dss_score) {
                        s->dss_score = srv_dss.dss_score;
                        s->session_type_known = srv_dss.known;
                    }
                }
            }

            long now = risk_collect_current_time();
            RiskDecision d = score_session(s, slot, now);
            result = risk_mode_to_kem_mode(d.recommended_mode);
        }
    }

    pthread_mutex_unlock(&g_session_mutex);
    return result;
}

int risk_evaluate_ex(const uint8_t *session_id,
                     int            trust_boundary,
                     time_t         session_created,
                     const char    *device_ip,
                     const char    *session_type)
{
    return risk_evaluate_ex2(session_id, trust_boundary, session_created, device_ip,
                             session_type, NULL);
}

int risk_evaluate(const uint8_t *session_id,
                  int            trust_boundary,
                  time_t         session_created,
                  const char    *device_ip)
{
    return risk_evaluate_ex2(session_id, trust_boundary, session_created, device_ip, NULL, NULL);
}

static int envelope_from_dss_result(const DssResult *dss, RiskSessionEnvelope *out)
{
    memset(out, 0, sizeof(*out));
    out->known = dss->known;
    out->dss_score = dss->dss_score;
    if (dss->entry) {
        out->msg_size_min     = dss->entry->envelope_msg_size_min;
        out->msg_size_max     = dss->entry->envelope_msg_size_max;
        out->rate_min_hz      = dss->entry->envelope_rate_min_hz;
        out->rate_max_hz      = dss->entry->envelope_rate_max_hz;
        out->direction_ratio  = dss->entry->envelope_direction_ratio;
    }
    return dss->known ? 0 : -1;
}

int risk_get_session_envelope(const char *session_type, RiskSessionEnvelope *out)
{
    if (!out) return -1;
    DssResult dss = risk_dss_lookup(session_type, &g_dss_registry, &g_config);
    return envelope_from_dss_result(&dss, out);
}

int risk_get_server_session_envelope(const char *server_session_type, RiskSessionEnvelope *out)
{
    if (!out) return -1;
    DssResult dss = risk_dss_lookup(server_session_type, &g_server_dss_registry, &g_config);
    return envelope_from_dss_result(&dss, out);
}

void risk_redeclare_session_type(const uint8_t *session_id, const char *session_type)
{
    if (!session_id || !session_type) return;
    if (!g_config.dss_enabled) return;

    pthread_mutex_lock(&g_session_mutex);
    SessionState *s = risk_session_get(session_id);
    if (s) {
        DssResult dss = risk_dss_lookup(session_type, &g_dss_registry, &g_config);
        if (dss.dss_score > s->dss_score) {
            s->dss_score = dss.dss_score;
            s->session_type_known = dss.known;
            strncpy(s->session_type, session_type, sizeof(s->session_type) - 1);
        } else {
            fprintf(stderr,
                    "[risk] redeclaration to '%s' (dss=%.1f) ignored — does not exceed "
                    "current dss_score=%.1f; DSS may only increase mid-session\n",
                    session_type, dss.dss_score, s->dss_score);
        }
    }
    pthread_mutex_unlock(&g_session_mutex);
}

void risk_report_app_msg(const uint8_t *session_id, int direction, long len, int app_msg_type)
{
    (void)app_msg_type; /* reserved — no per-message-type envelope yet */
    if (!session_id || len < 0) return;

    pthread_mutex_lock(&g_session_mutex);
    SessionState *s = risk_session_get(session_id);
    if (s) {
        s->app_msg_count++;
        s->app_msg_bytes += len;
        if (direction == 0) /* device -> gateway */
            s->app_msg_bytes_dev_to_gw += len;
    }
    pthread_mutex_unlock(&g_session_mutex);
}

void risk_session_close(const uint8_t *session_id)
{
    if (!session_id) return;

    pthread_mutex_lock(&g_session_mutex);
    SessionState *s = risk_session_get(session_id);
    if (!s) {
        fprintf(stderr, "[risk] risk_session_close: session not found\n");
        pthread_mutex_unlock(&g_session_mutex);
        return;
    }

    char device_ip[46];
    int  boundary_id = s->boundary_id;
    strncpy(device_ip, s->device_ip, sizeof(device_ip) - 1);

    fprintf(stderr, "[risk] session closed — final ERS=%.1f\n", s->last_crs_score);
    risk_session_delete(session_id);
    pthread_mutex_unlock(&g_session_mutex);

    /* Teardown iptables rule only if a real IP was registered */
    if (strcmp(device_ip, "0.0.0.0") != 0)
        risk_collect_teardown_device_rule(device_ip, iface_for_boundary(boundary_id));
}

void risk_report_tx(const uint8_t *session_id, long packets, long bytes)
{
    if (!session_id) return;
    pthread_mutex_lock(&g_session_mutex);
    SessionState *s = risk_session_get(session_id);
    if (s) {
        s->tx_app_packets += packets;
        s->tx_app_bytes   += bytes;

        /* Key-wear counters: independent of tx_app_packets/tx_app_bytes
         * above (which reset every scoring cycle) — these only reset on a
         * real rekey (risk_notify_rekeyed). Saturate instead of wrapping:
         * a wraparound would make key-wear silently drop back to a low
         * score, which is the opposite of fail-closed. */
        if (packets > 0) {
            uint64_t p = (uint64_t)packets;
            s->messages_under_current_key =
                (UINT64_MAX - s->messages_under_current_key < p)
                    ? UINT64_MAX : s->messages_under_current_key + p;
        }
        if (bytes > 0) {
            uint64_t b = (uint64_t)bytes;
            s->bytes_under_current_key =
                (UINT64_MAX - s->bytes_under_current_key < b)
                    ? UINT64_MAX : s->bytes_under_current_key + b;
        }
    }
    pthread_mutex_unlock(&g_session_mutex);
}

void risk_register_socket(const uint8_t *session_id, int fd)
{
    if (!session_id || fd < 0) return;
    pthread_mutex_lock(&g_session_mutex);
    SessionState *s = risk_session_get(session_id);
    if (s) {
        s->registered_fd   = fd;
        s->tcp_info_seeded = 0; /* re-seed: a new fd has no prior TCP_INFO baseline */
    }
    pthread_mutex_unlock(&g_session_mutex);
}

void risk_notify_rekeyed(const uint8_t *session_id)
{
    if (!session_id) return;
    pthread_mutex_lock(&g_session_mutex);
    SessionState *s = risk_session_get(session_id);
    if (s) {
        s->bytes_under_current_key    = 0;
        s->messages_under_current_key = 0;
        fprintf(stderr, "[risk] key-wear counters reset after rekey\n");
    }
    pthread_mutex_unlock(&g_session_mutex);
}

void risk_engine_stop(void)
{
    if (!g_running) return;
    g_running = 0;
    pthread_join(g_fast_watch_thread, NULL);
    pthread_join(g_full_score_thread, NULL);
    pthread_mutex_destroy(&g_session_mutex);
    risk_collect_destroy_chain();
    fprintf(stderr, "[risk] stopped\n");
}

int risk_get_session_score(const uint8_t *session_id, RiskDecision *out)
{
    if (!session_id || !out) return -1;
    pthread_mutex_lock(&g_session_mutex);
    SessionState *s = risk_session_get(session_id);
    if (!s || s->last_scored == 0) {
        pthread_mutex_unlock(&g_session_mutex);
        return -1;
    }
    memset(out, 0, sizeof(*out));
    memcpy(out->session_id, s->session_id, 16);
    out->crs_score               = s->last_crs_score;
    out->recommended_mode        = s->last_recommended_mode;
    out->rekey_required          = s->rekey_required;
    out->score_timestamp         = s->last_scored;
    out->component_session_age   = s->score_session_age;
    out->component_anomaly       = s->score_behavioral_anomaly;
    out->component_tx_pattern    = s->score_tx_pattern;
    out->component_key_wear      = s->score_key_wear;
    out->component_declaration_mismatch = s->score_declaration_mismatch;
    out->boundary_weight_applied = s->boundary_weight_applied;
    out->override_reason         = s->override_reason;
    out->anomaly_source          = s->anomaly_source;
    out->dss_score               = s->dss_score;
    out->session_type_known      = s->session_type_known;
    out->floor_applied           = g_config.dss_enabled &&
                                    (s->dss_score >= g_config.dss_pq_required_floor);
    pthread_mutex_unlock(&g_session_mutex);
    return 0;
}

/* ── Internal: allow Crypto Engine team to override available modes ─────── */
int risk_set_available_modes(risk_mode_t *modes, int count)
{
    if (!modes || count < 1 || count > MAX_CRYPTO_MODES) return -1;
    pthread_mutex_lock(&g_session_mutex);
    memcpy(g_available_modes, modes, (size_t)count * sizeof(risk_mode_t));
    g_available_modes_count = count;
    memcpy(g_config.available_modes, modes, (size_t)count * sizeof(risk_mode_t));
    g_config.available_modes_count = count;
    pthread_mutex_unlock(&g_session_mutex);
    return 0;
}

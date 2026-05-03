#ifndef RISK_INTERNAL_H
#define RISK_INTERNAL_H

/*
 * risk_internal.h — Internal structs for the Risk Assessment Module
 *
 * NOT included by other teams. Only risk_engine source files include this.
 * The Risk Engine owns all session state in SessionState; it does not depend
 * on the shared session_ctx_t from common/session_ctx.h.
 */

#include "risk_engine.h"

/* Maximum concurrent sessions the prototype supports */
#define MAX_SESSIONS 256

/* Maximum length of a Linux interface name (IFNAMSIZ = 16) */
#define IFACE_NAME_MAX 16

/* Maximum number of crypto modes the engine tracks */
#define MAX_CRYPTO_MODES 3

/* -------------------------------------------------------------------------
 * SessionState — one entry per active session, owned by the Risk Engine.
 * Stored in a flat array in risk_session.c. Keyed by session_id string.
 * Created on risk_session_start, cleared on risk_session_end.
 * ------------------------------------------------------------------------- */
typedef struct {
    char       session_id[16];  /* string key used for all lookups */
    char       device_id[128];  /* stable device identifier — used to look up DeviceProfile */
    char       device_ip[46];   /* current device IP (IPv4 or IPv6) — used for iptables counters */
    BoundaryID boundary_id;     /* which network boundary this session crosses */
    long       start_time;      /* unix timestamp of session establishment */

    /* ── Category 1: Session Age ────────────────────────────────────────── */
    float      score_session_age;        /* last computed session age sub-score [0, 100] */

    /* ── Category 2: Behavioral Anomaly Signal ──────────────────────────── */
    float      score_behavioral_anomaly; /* last computed anomaly sub-score [0, 100] */

    /* ── Category 3: Transmission Pattern ──────────────────────────────── */
    float      baseline_packet_rate;     /* packets/sec mean learned during learning window */
    float      baseline_packet_size_avg; /* bytes/packet mean learned during learning window */
    int        learning_window_complete; /* 1 once learning_window_seconds has elapsed */
    long       learning_window_end_time; /* unix time when learning window closed */
    float      learning_rate_sum;        /* running sum for incremental mean computation */
    float      learning_size_sum;        /* running sum for incremental mean computation */
    int        learning_sample_count;    /* number of samples collected so far */
    float      score_tx_pattern;         /* last computed tx pattern deviation sub-score [0, 100] */

    /* ── Category 4: Network Boundary Context ───────────────────────────── */
    float      boundary_weight_applied;  /* boundary multiplier used in last scoring cycle */

    /* ── Scoring output — updated each scoring interval ─────────────────── */
    float      last_crs_score;           /* last composite risk score [0, 100] */
    CryptoMode last_recommended_mode;    /* last recommended crypto mode */
    int        rekey_required;           /* 1 if rekey is needed this cycle */
    long       last_scored;              /* unix time of last completed scoring cycle */

    int        active;                   /* 1 if this slot is occupied, 0 if free */
} SessionState;

/* -------------------------------------------------------------------------
 * InterfaceStats — gateway-wide per-interface counters from /proc/net/dev
 * and /proc/net/snmp. One entry per monitored interface (tb1, tb2).
 * ------------------------------------------------------------------------- */
typedef struct {
    char interface_name[IFACE_NAME_MAX]; /* Linux interface name, e.g. "eth0" */

    /* previous poll snapshot — from /proc/net/dev on last read */
    unsigned long long rx_packets_prev;
    unsigned long long rx_errors_prev;
    unsigned long long rx_drop_prev;
    unsigned long long tx_packets_prev;

    /* previous TCP retransmit count — from /proc/net/snmp RetransSegs */
    unsigned long long retransmit_prev;

    /* current poll snapshot — filled by risk_collect_interface_stats */
    unsigned long long rx_packets_curr;
    unsigned long long rx_errors_curr;
    unsigned long long rx_drop_curr;
    unsigned long long tx_packets_curr;

    /* current TCP retransmit count — filled by risk_collect_retransmit_stats */
    unsigned long long retransmit_curr;

    long last_poll_time;                 /* unix time of the most recent poll */
} InterfaceStats;

/* -------------------------------------------------------------------------
 * DeviceIfaceState — per-device traffic counters from iptables.
 * One entry per active session (keyed by device_ip).
 * ------------------------------------------------------------------------- */
typedef struct {
    char device_ip[46];

    unsigned long long packets_prev;
    unsigned long long bytes_prev;

    unsigned long long packets_curr;
    unsigned long long bytes_curr;

    long last_read_time;
} DeviceIfaceState;

/* -------------------------------------------------------------------------
 * DeviceProfile — persistent cross-session device behavior baseline.
 * Stored in SQLite, keyed by device_id.
 * ------------------------------------------------------------------------- */
typedef struct {
    char  device_id[128];

    int   profile_established;       /* 1 once sessions_recorded >= profile_min_sessions */
    int   sessions_recorded;

    float hist_avg_packet_rate;      /* mean packets/sec across recorded sessions */
    float hist_avg_packet_size;      /* mean packet size (bytes) across recorded sessions */
    float hist_avg_session_duration; /* mean session duration (seconds) */

    float packet_rate_upper;         /* upper normal bound (mean + 2*stddev) */
    float packet_rate_lower;         /* lower normal bound (mean - 2*stddev) */
    float packet_size_upper;
    float packet_size_lower;

    /* Welford running variance accumulators for stable stddev estimation */
    float packet_rate_m2;
    float packet_size_m2;

    long  last_updated;
} DeviceProfile;

/* -------------------------------------------------------------------------
 * GatewayConfig — loaded from risk_config.json at startup, read-only after
 * ------------------------------------------------------------------------- */
typedef struct {
    char tb1_interface[IFACE_NAME_MAX]; /* Linux interface name for TB1 boundary */
    char tb2_interface[IFACE_NAME_MAX]; /* Linux interface name for TB2 boundary */

    float boundary_risk_weight_tb1;
    float boundary_risk_weight_tb2;

    int   learning_window_seconds;
    int   scoring_interval_seconds;
    int   profile_min_sessions;

    float w_session_age;            /* ERS weight — must sum to 1.0 with the others */
    float w_anomaly;
    float w_tx_pattern;

    float threshold_classical;      /* CRS ≤ this → CLASSICAL */
    float threshold_pq;             /* CRS ≤ this → PQ; above → HYBRID */

    float rekey_delta_threshold;
    float rekey_absolute_threshold;

    CryptoMode available_modes[MAX_CRYPTO_MODES];
    int        available_modes_count;

    char db_path[256];
} GatewayConfig;

#endif /* RISK_INTERNAL_H */

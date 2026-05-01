#ifndef RISK_INTERNAL_H
#define RISK_INTERNAL_H

/*
 * risk_internal.h — Internal structs for the Risk Assessment Module
 *
 * NOT included by other teams. Only risk_engine source files include this.
 *
 * Session state is owned by the shared session_ctx_t from common/session_ctx.h.
 * All risk-engine-specific session fields are stored in the re_* fields of that
 * struct. The risk engine holds an array of pointers to session_ctx_t; it does
 * NOT own the memory — Session Manager allocates and frees the structs.
 */

#include "risk_engine.h"
#include "../../common/session_ctx.h"

/* Maximum concurrent sessions the prototype supports */
#define MAX_SESSIONS 256

/* Maximum length of a Linux interface name (IFNAMSIZ = 16) */
#define IFACE_NAME_MAX 16

/* Maximum number of crypto modes the engine tracks */
#define MAX_CRYPTO_MODES 3

/* -------------------------------------------------------------------------
 * InterfaceStats — gateway-wide per-interface counters from /proc/net/dev
 * and /proc/net/snmp. One entry per monitored interface (tb1, tb2).
 * Keyed by interface_name.
 * ------------------------------------------------------------------------- */
typedef struct {
    char interface_name[IFACE_NAME_MAX]; /* Linux interface name, e.g. "eth0" */

    /* previous poll snapshot — from /proc/net/dev on last read */
    unsigned long long rx_packets_prev;  /* cumulative rx packet count */
    unsigned long long rx_errors_prev;   /* cumulative rx error count */
    unsigned long long rx_drop_prev;     /* cumulative rx drop count */
    unsigned long long tx_packets_prev;  /* cumulative tx packet count */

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
 * Requires an iptables counting rule to be inserted on session_start.
 * ------------------------------------------------------------------------- */
typedef struct {
    char device_ip[46];             /* device IP address used in iptables rule */

    /* previous iptables counter snapshot */
    unsigned long long packets_prev;/* cumulative packet count for this device IP */
    unsigned long long bytes_prev;  /* cumulative byte count for this device IP */

    /* current iptables counter snapshot — filled by risk_collect_device_iface_stats */
    unsigned long long packets_curr;
    unsigned long long bytes_curr;

    long last_read_time;            /* unix time of the most recent iptables read */
} DeviceIfaceState;

/* -------------------------------------------------------------------------
 * DeviceProfile — persistent cross-session device behavior baseline.
 * Stored in SQLite, keyed by device_id (matches session_ctx_t.re_device_id).
 * Updated on every risk_session_end via incremental mean.
 * ------------------------------------------------------------------------- */
typedef struct {
    char  device_id[128];           /* stable device identifier — primary key in SQLite */

    int   profile_established;      /* 1 once sessions_recorded >= profile_min_sessions */
    int   sessions_recorded;        /* total sessions used to build this profile */

    /* historical averages — updated via incremental mean each session end */
    float hist_avg_packet_rate;     /* mean packets/sec across all recorded sessions */
    float hist_avg_packet_size;     /* mean packet size (bytes) across all sessions */
    float hist_avg_session_duration;/* mean session length (seconds) */

    /* behavioral bounds — mean ± 2*stddev approximation, updated each session end */
    float packet_rate_upper;        /* upper normal bound for packet rate */
    float packet_rate_lower;        /* lower normal bound for packet rate */
    float packet_size_upper;        /* upper normal bound for packet size */
    float packet_size_lower;        /* lower normal bound for packet size */

    /* running variance accumulators (Welford's method) for stable stddev estimation */
    float packet_rate_m2;           /* sum of squared deviations for packet rate */
    float packet_size_m2;           /* sum of squared deviations for packet size */

    long  last_updated;             /* unix time of last profile update */
} DeviceProfile;

/* -------------------------------------------------------------------------
 * GatewayConfig — loaded from risk_config.json at startup, read-only after that
 * ------------------------------------------------------------------------- */
typedef struct {
    /* interface names used only for data collection — NOT routing config */
    char tb1_interface[IFACE_NAME_MAX]; /* Linux interface name for TB1 boundary */
    char tb2_interface[IFACE_NAME_MAX]; /* Linux interface name for TB2 boundary */

    /* boundary risk multipliers — applied as final step in ERS computation */
    float boundary_risk_weight_tb1; /* multiplier for TB1 sessions (typically 1.0) */
    float boundary_risk_weight_tb2; /* multiplier for TB2 sessions (typically > 1.0) */

    /* timing parameters */
    int   learning_window_seconds;  /* seconds before intra-session baseline is trusted */
    int   scoring_interval_seconds; /* how often the scoring loop runs (seconds) */

    /* profile parameters */
    int   profile_min_sessions;     /* sessions required before DeviceProfile is trusted */

    /* ERS weights — must sum to 1.0, validated at load time */
    float w_session_age;            /* weight for session age score */
    float w_anomaly;                /* weight for behavioral anomaly score */
    float w_tx_pattern;             /* weight for tx pattern deviation score */

    /* CRS → CryptoMode thresholds */
    float threshold_classical;      /* CRS below this → CLASSICAL */
    float threshold_pq;             /* CRS below this (and above classical) → PQ */
                                    /* CRS at or above threshold_pq → HYBRID */

    /* rekey trigger parameters */
    float rekey_delta_threshold;    /* score change since last cycle that triggers rekey */
    float rekey_absolute_threshold; /* absolute score level that triggers rekey on upward cross */

    /* available hardware modes — populated by risk_set_available_modes */
    CryptoMode available_modes[MAX_CRYPTO_MODES];
    int        available_modes_count;

    /* database path for device profiles */
    char db_path[256];
} GatewayConfig;

#endif /* RISK_INTERNAL_H */

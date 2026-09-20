#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <math.h>

#include "risk_internal.h"

/* Maximum bytes we will read from a config file */
#define JSON_MAX_BYTES 4096

/* Tolerance for floating-point weight sum check */
#define WEIGHT_SUM_TOL 0.001f

/* ── Minimal flat-JSON helpers ───────────────────────────────────────────────
 * Only handles the top-level object in risk_config.json.
 * Not a general-purpose JSON parser.
 *
 * find_key: locates the value portion of "key": <value> in the buffer.
 * Returns a pointer to the first character of <value>, or NULL if not found.
 * The search pattern includes surrounding quotes so "w_anomaly" won't match
 * a key like "w_anomaly_old".
 * --------------------------------------------------------------------------- */
static const char *find_key(const char *json, const char *key)
{
    char pattern[128];
    snprintf(pattern, sizeof(pattern), "\"%s\"", key);

    const char *pos = strstr(json, pattern);
    if (!pos)
        return NULL;

    pos += strlen(pattern);

    /* skip whitespace between key and colon */
    while (*pos == ' ' || *pos == '\t' || *pos == '\n' || *pos == '\r')
        pos++;
    if (*pos != ':')
        return NULL;
    pos++;

    /* skip whitespace between colon and value */
    while (*pos == ' ' || *pos == '\t' || *pos == '\n' || *pos == '\r')
        pos++;

    return pos;
}

/* Reads a quoted string value into out[0..out_size-1] (null-terminated).
 * Returns 0 on success, -1 if key not found or value is not a string. */
static int json_get_string(const char *json, const char *key,
                            char *out, size_t out_size)
{
    const char *val = find_key(json, key);
    if (!val || *val != '"')
        return -1;

    val++; /* skip opening quote */
    size_t i = 0;
    while (*val && *val != '"' && i < out_size - 1)
        out[i++] = *val++;
    out[i] = '\0';
    return (*val == '"') ? 0 : -1;
}

/* Reads a numeric float value.
 * Returns 0 on success, -1 if key not found or value not parseable. */
static int json_get_float(const char *json, const char *key, float *out)
{
    const char *val = find_key(json, key);
    if (!val)
        return -1;
    return (sscanf(val, "%f", out) == 1) ? 0 : -1;
}

/* Reads a numeric int value.
 * Returns 0 on success, -1 if key not found or value not parseable. */
static int json_get_int(const char *json, const char *key, int *out)
{
    const char *val = find_key(json, key);
    if (!val)
        return -1;
    return (sscanf(val, "%d", out) == 1) ? 0 : -1;
}

/* Reads a numeric uint64_t value (key-wear limits can exceed INT32_MAX).
 * Uses strtoull rather than sscanf("%llu", ...) since uint64_t isn't
 * guaranteed to be exactly "unsigned long long" on every platform.
 * Returns 0 on success, -1 if key not found or value not parseable. */
static int json_get_u64(const char *json, const char *key, uint64_t *out)
{
    const char *val = find_key(json, key);
    if (!val)
        return -1;
    char *end = NULL;
    unsigned long long v = strtoull(val, &end, 10);
    if (end == val) return -1;
    *out = (uint64_t)v;
    return 0;
}

/* ── Public API ──────────────────────────────────────────────────────────── */

/*
 * risk_config_set_defaults — fill config with compile-time safe defaults.
 * Called first by risk_config_load so missing JSON keys keep their defaults.
 * May also be called standalone in tests.
 */
void risk_config_set_defaults(GatewayConfig *config)
{
    memset(config, 0, sizeof(*config));

    strncpy(config->tb1_interface, "eth0", IFACE_NAME_MAX - 1);
    strncpy(config->tb2_interface, "eth1", IFACE_NAME_MAX - 1);

    config->boundary_risk_weight_tb1 = 1.0f;
    config->boundary_risk_weight_tb2 = 1.3f;
    config->learning_window_seconds = 60;
    config->profile_min_sessions = 3;

    /* Phase 2: w_session_age demoted to a small re-auth-freshness term;
     * w_key_wear now carries the load age used to (RISK_SYSTEM.md §4.2).
     * Still sums to 1.0: 0.05 + 0.325 + 0.325 + 0.30. */
    config->w_session_age = 0.05f;
    config->w_anomaly = 0.325f;
    config->w_tx_pattern = 0.325f;
    config->w_key_wear = 0.30f;

    config->threshold_classical = 40.0f;

    /* Phase 2 key-wear limits — POLICY PLACEHOLDERS set well below the cited
     * hard ceilings (see risk_scores.c::score_key_wear() for the exact
     * NIST SP 800-38D / RFC 8446 citations and RISK_SYSTEM.md §7):
     *   bytes:    2^32 = 4,294,967,296  (~4.3 GB; hard ceiling ~389 GB)
     *   messages: 2^20 = 1,048,576      (hard ceiling ~23.7e6 records) */
    config->key_wear_bytes_limit = 4294967296ULL;
    config->key_wear_msgs_limit  = 1048576ULL;

    /* Phase 1: log-odds ERS model — see RISK_SYSTEM.md §7 for the derivation
     * of every placeholder value below. Default model stays "linear" until
     * a later phase's gate approves the switch. */
    strncpy(config->ers_model, "linear", sizeof(config->ers_model) - 1);

    /* Both boundary blocks hold identical placeholder weights for now;
     * boundary_logit_bias_tb1/tb2 carry the per-boundary difference.
     * Phase 2: w_age demoted to match the linear model's freshness-only
     * role; w_key_wear added at the same magnitude as w_anomaly/w_tx. */
    config->ers_logit_tb1_w0        = -4.6f;
    config->ers_logit_tb1_w_age     = 1.5f;
    config->ers_logit_tb1_w_anomaly = 5.8f;
    config->ers_logit_tb1_w_tx      = 5.8f;
    config->ers_logit_tb1_w_key_wear = 5.8f;

    config->ers_logit_tb2_w0        = -4.6f;
    config->ers_logit_tb2_w_age     = 1.5f;
    config->ers_logit_tb2_w_anomaly = 5.8f;
    config->ers_logit_tb2_w_tx      = 5.8f;
    config->ers_logit_tb2_w_key_wear = 5.8f;

    /* ln(1.3) — reproduces boundary_risk_weight_tb2's multiplier exactly in
     * odds-space, so the (also unvalidated) TB2 prior isn't re-guessed. */
    config->boundary_logit_bias_tb1 = 0.0f;
    config->boundary_logit_bias_tb2 = 0.2624f;

    config->saturation_override_threshold = 90.0f;

    /* Phase 3: per-socket anomaly scoring — PLACEHOLDER maxes/weights, not
     * calibrated. Weights mirror the host-wide path's 0.30/0.30/0.40
     * emphasis (retransmit weighted highest, as the most direct signal). */
    config->socket_w_retransmit   = 0.40f;
    config->socket_w_loss         = 0.30f;
    config->socket_w_rtt_spike    = 0.30f;
    config->socket_retransmit_max = 0.10f; /* same ceiling as the host-wide retransmit_max */
    config->socket_loss_max       = 0.05f; /* same ceiling as the host-wide drop_max */
    config->socket_rtt_spike_max  = 0.5f;  /* rttvar/rtt >= 0.5 saturates: high jitter relative to RTT itself */

    config->anomaly_min_packet_sample = 20;

    config->fast_watch_interval_seconds = 2;
    config->full_score_interval_seconds = 10;
    config->fast_watch_pkt_threshold    = 10000;
    config->fast_watch_err_threshold    = 100;

    config->available_modes_count = 0;
}

/*
 * risk_config_load — load and parse a JSON config file into config.
 * Calls risk_config_set_defaults first, then overrides keys present in the file.
 * Missing keys silently retain their defaults.
 * Does NOT call risk_config_validate — caller must do that.
 *
 * Returns 0 on success, -1 on I/O or parse error (logged to stderr).
 */
int risk_config_load(const char *config_path, GatewayConfig *config)
{
    if (!config_path || !config) {
        fprintf(stderr, "risk_config_load: NULL argument\n");
        return -1;
    }

    risk_config_set_defaults(config);

    FILE *f = fopen(config_path, "r");
    if (!f) {
        fprintf(stderr, "risk_config_load: cannot open '%s': %s\n",
                config_path, strerror(errno));
        return -1;
    }

    if (fseek(f, 0, SEEK_END) != 0) {
        fprintf(stderr, "risk_config_load: fseek failed: %s\n", strerror(errno));
        fclose(f);
        return -1;
    }
    long fsize = ftell(f);
    rewind(f);

    if (fsize <= 0 || fsize > JSON_MAX_BYTES) {
        fprintf(stderr, "risk_config_load: file size %ld out of range (max %d)\n",
                fsize, JSON_MAX_BYTES);
        fclose(f);
        return -1;
    }

    char *buf = malloc((size_t)fsize + 1);
    if (!buf) {
        fprintf(stderr, "risk_config_load: out of memory\n");
        fclose(f);
        return -1;
    }

    size_t nread = fread(buf, 1, (size_t)fsize, f);
    fclose(f);
    buf[nread] = '\0';

    /* Override defaults with any keys found in the file.
     * A missing key is not an error — the default stands. */
    json_get_string(buf, "tb1_interface", config->tb1_interface, IFACE_NAME_MAX);
    json_get_string(buf, "tb2_interface", config->tb2_interface, IFACE_NAME_MAX);
    json_get_float(buf, "boundary_risk_weight_tb1", &config->boundary_risk_weight_tb1);
    json_get_float(buf, "boundary_risk_weight_tb2", &config->boundary_risk_weight_tb2);
    json_get_int(buf, "learning_window_seconds", &config->learning_window_seconds);
    json_get_int(buf, "profile_min_sessions", &config->profile_min_sessions);
    json_get_float(buf, "w_session_age", &config->w_session_age);
    json_get_float(buf, "w_anomaly", &config->w_anomaly);
    json_get_float(buf, "w_tx_pattern", &config->w_tx_pattern);
    json_get_float(buf, "w_key_wear", &config->w_key_wear);
    json_get_float(buf, "threshold_classical", &config->threshold_classical);

    json_get_u64(buf, "key_wear_bytes_limit", &config->key_wear_bytes_limit);
    json_get_u64(buf, "key_wear_msgs_limit",  &config->key_wear_msgs_limit);
    json_get_float(buf, "ers_logit.tb1.w_key_wear", &config->ers_logit_tb1_w_key_wear);
    json_get_float(buf, "ers_logit.tb2.w_key_wear", &config->ers_logit_tb2_w_key_wear);

    json_get_string(buf, "ers_model", config->ers_model, sizeof(config->ers_model));
    json_get_float(buf, "ers_logit.tb1.w0",        &config->ers_logit_tb1_w0);
    json_get_float(buf, "ers_logit.tb1.w_age",     &config->ers_logit_tb1_w_age);
    json_get_float(buf, "ers_logit.tb1.w_anomaly", &config->ers_logit_tb1_w_anomaly);
    json_get_float(buf, "ers_logit.tb1.w_tx",      &config->ers_logit_tb1_w_tx);
    json_get_float(buf, "ers_logit.tb2.w0",        &config->ers_logit_tb2_w0);
    json_get_float(buf, "ers_logit.tb2.w_age",     &config->ers_logit_tb2_w_age);
    json_get_float(buf, "ers_logit.tb2.w_anomaly", &config->ers_logit_tb2_w_anomaly);
    json_get_float(buf, "ers_logit.tb2.w_tx",      &config->ers_logit_tb2_w_tx);
    json_get_float(buf, "boundary_logit_bias_tb1", &config->boundary_logit_bias_tb1);
    json_get_float(buf, "boundary_logit_bias_tb2", &config->boundary_logit_bias_tb2);
    json_get_float(buf, "saturation_override_threshold", &config->saturation_override_threshold);

    json_get_float(buf, "socket_w_retransmit",   &config->socket_w_retransmit);
    json_get_float(buf, "socket_w_loss",         &config->socket_w_loss);
    json_get_float(buf, "socket_w_rtt_spike",    &config->socket_w_rtt_spike);
    json_get_float(buf, "socket_retransmit_max", &config->socket_retransmit_max);
    json_get_float(buf, "socket_loss_max",       &config->socket_loss_max);
    json_get_float(buf, "socket_rtt_spike_max",  &config->socket_rtt_spike_max);

    json_get_int  (buf, "anomaly_min_packet_sample", &config->anomaly_min_packet_sample);
    json_get_int  (buf, "fast_watch_interval_seconds", &config->fast_watch_interval_seconds);
    json_get_int  (buf, "full_score_interval_seconds",  &config->full_score_interval_seconds);
    json_get_int  (buf, "fast_watch_pkt_threshold",    &config->fast_watch_pkt_threshold);
    json_get_int  (buf, "fast_watch_err_threshold",    &config->fast_watch_err_threshold);

    free(buf);
    return 0;
}

/*
 * risk_config_validate — check semantic correctness of a loaded config.
 * Logs every violation to stderr so the operator can fix them all at once.
 * Returns 0 if all checks pass, -1 if any check fails.
 */
int risk_config_validate(const GatewayConfig *config)
{
    int ok = 1;

    /* ERS weights must sum to 1.0 */
    float wsum = config->w_session_age + config->w_anomaly + config->w_tx_pattern
               + config->w_key_wear;
    if (fabsf(wsum - 1.0f) > WEIGHT_SUM_TOL) {
        fprintf(stderr,
                "risk_config_validate: ERS weights sum to %.6f, must equal 1.0 "
                "(w_session_age=%.2f + w_anomaly=%.2f + w_tx_pattern=%.2f + w_key_wear=%.2f)\n",
                wsum,
                config->w_session_age, config->w_anomaly, config->w_tx_pattern,
                config->w_key_wear);
        ok = 0;
    }

    /* Phase 3: per-socket anomaly weights must also sum to 1.0 */
    float socket_wsum = config->socket_w_retransmit + config->socket_w_loss
                       + config->socket_w_rtt_spike;
    if (fabsf(socket_wsum - 1.0f) > WEIGHT_SUM_TOL) {
        fprintf(stderr,
                "risk_config_validate: socket anomaly weights sum to %.6f, must equal 1.0 "
                "(socket_w_retransmit=%.2f + socket_w_loss=%.2f + socket_w_rtt_spike=%.2f)\n",
                socket_wsum, config->socket_w_retransmit, config->socket_w_loss,
                config->socket_w_rtt_spike);
        ok = 0;
    }
    if (config->socket_retransmit_max <= 0.0f || config->socket_loss_max <= 0.0f ||
        config->socket_rtt_spike_max <= 0.0f) {
        fprintf(stderr,
                "risk_config_validate: socket_retransmit_max/socket_loss_max/"
                "socket_rtt_spike_max must all be > 0\n");
        ok = 0;
    }

    /* Key-wear limits must be reachable policy budgets, not zero/unset */
    if (config->key_wear_bytes_limit == 0) {
        fprintf(stderr, "risk_config_validate: key_wear_bytes_limit must be > 0\n");
        ok = 0;
    }
    if (config->key_wear_msgs_limit == 0) {
        fprintf(stderr, "risk_config_validate: key_wear_msgs_limit must be > 0\n");
        ok = 0;
    }

    /* Threshold must be in (0, 100) */
    if (config->threshold_classical <= 0.0f || config->threshold_classical >= 100.0f) {
        fprintf(stderr,
                "risk_config_validate: threshold_classical (%.1f) must be in (0, 100)\n",
                config->threshold_classical);
        ok = 0;
    }

    /* Interface names must be non-empty */
    if (config->tb1_interface[0] == '\0') {
        fprintf(stderr, "risk_config_validate: tb1_interface is empty\n");
        ok = 0;
    }
    if (config->tb2_interface[0] == '\0') {
        fprintf(stderr, "risk_config_validate: tb2_interface is empty\n");
        ok = 0;
    }

    /* Full-score interval must be positive */
    if (config->full_score_interval_seconds <= 0) {
        fprintf(stderr,
                "risk_config_validate: full_score_interval_seconds must be > 0, got %d\n",
                config->full_score_interval_seconds);
        ok = 0;
    }

    /* Learning window must allow at least one full-score cycle to sample it,
     * or the window closes before a single sample can be collected. */
    if (config->learning_window_seconds < config->full_score_interval_seconds) {
        fprintf(stderr,
                "risk_config_validate: learning_window_seconds (%d) must be >= "
                "full_score_interval_seconds (%d)\n",
                config->learning_window_seconds, config->full_score_interval_seconds);
        ok = 0;
    }

    /* Need at least 3 sessions before a device profile is trusted */
    if (config->profile_min_sessions < 3) {
        fprintf(stderr,
                "risk_config_validate: profile_min_sessions must be >= 3, got %d\n",
                config->profile_min_sessions);
        ok = 0;
    }

    /* ers_model must be one of the two known values */
    if (strcmp(config->ers_model, "linear") != 0 && strcmp(config->ers_model, "logit") != 0) {
        fprintf(stderr,
                "risk_config_validate: ers_model '%s' must be \"linear\" or \"logit\"\n",
                config->ers_model);
        ok = 0;
    }

    /* Saturation override threshold must be a reachable sub-score, i.e. (0, 100] */
    if (config->saturation_override_threshold <= 0.0f ||
        config->saturation_override_threshold > 100.0f) {
        fprintf(stderr,
                "risk_config_validate: saturation_override_threshold (%.1f) must be in (0, 100]\n",
                config->saturation_override_threshold);
        ok = 0;
    }

    /* Anomaly rates computed from too few packets are statistically noisy
     * (e.g. 1 retransmit out of 3 packets = 33%) */
    if (config->anomaly_min_packet_sample <= 0) {
        fprintf(stderr,
                "risk_config_validate: anomaly_min_packet_sample must be > 0, got %d\n",
                config->anomaly_min_packet_sample);
        ok = 0;
    }

    return ok ? 0 : -1;
}

/*
 * risk_config_print — dump config to stderr for verification at startup.
 */
void risk_config_print(const GatewayConfig *config)
{
    fprintf(stderr, "=== GatewayConfig ===\n");
    fprintf(stderr, "  tb1_interface:            %s\n", config->tb1_interface);
    fprintf(stderr, "  tb2_interface:            %s\n", config->tb2_interface);
    fprintf(stderr, "  boundary_weight_tb1:      %.2f\n", config->boundary_risk_weight_tb1);
    fprintf(stderr, "  boundary_weight_tb2:      %.2f\n", config->boundary_risk_weight_tb2);
    fprintf(stderr, "  learning_window_s:        %d\n", config->learning_window_seconds);
    fprintf(stderr, "  full_score_interval_s:    %d\n", config->full_score_interval_seconds);
    fprintf(stderr, "  fast_watch_interval_s:    %d\n", config->fast_watch_interval_seconds);
    fprintf(stderr, "  profile_min_sessions:     %d\n", config->profile_min_sessions);
    fprintf(stderr, "  w_session_age:            %.2f\n", config->w_session_age);
    fprintf(stderr, "  w_anomaly:                %.2f\n", config->w_anomaly);
    fprintf(stderr, "  w_tx_pattern:             %.2f\n", config->w_tx_pattern);
    fprintf(stderr, "  w_key_wear:               %.2f\n", config->w_key_wear);
    fprintf(stderr, "  key_wear_bytes_limit:     %llu\n",
            (unsigned long long)config->key_wear_bytes_limit);
    fprintf(stderr, "  key_wear_msgs_limit:      %llu\n",
            (unsigned long long)config->key_wear_msgs_limit);
    fprintf(stderr, "  threshold_classical:      %.1f\n", config->threshold_classical);
    fprintf(stderr, "  ers_model:                %s\n", config->ers_model);
    fprintf(stderr, "  saturation_override_thr:  %.1f\n", config->saturation_override_threshold);
    fprintf(stderr, "  anomaly_min_pkt_sample:   %d\n", config->anomaly_min_packet_sample);
    fprintf(stderr, "  socket_w (retx/loss/rtt): %.2f / %.2f / %.2f\n",
            config->socket_w_retransmit, config->socket_w_loss, config->socket_w_rtt_spike);
    fprintf(stderr, "=====================\n");
}

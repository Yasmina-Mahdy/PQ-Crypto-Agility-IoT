#ifndef RISK_DSS_H
#define RISK_DSS_H

/*
 * risk_dss.h — Data Sensitivity Score (DSS), ported from the prototype on
 * feat/application-specific-parameter-sharing (docs/risk/parameter-sharing.md).
 *
 * DSS = clamp(horizon_base[h] * reversibility_modifier[r] + aggregation_addend[a], 0, 100)
 *
 * Every constant (the three axis tables AND the 17-entry registry) is
 * config-driven — see risk_config.c for the dss_horizon_base,
 * dss_reversibility_modifier, and dss_aggregation_addend tables, and
 * risk_engine/config/session_registry.json for the registry. Nothing here
 * is hardcoded, per CLAUDE_CODE_RISK_REDESIGN_PROMPT.md Phase 4 part 1 step 2.
 */

#include "risk_internal.h"

#define DSS_SESSION_TYPE_MAX 64
#define DSS_REGISTRY_MAX     32

typedef enum {
    DSS_HORIZON_EPHEMERAL  = 0,
    DSS_HORIZON_SHORT_TERM = 1,
    DSS_HORIZON_LONG_TERM  = 2,
    DSS_HORIZON_PERMANENT  = 3
} dss_horizon_t;

typedef enum {
    DSS_REV_RECOVERABLE  = 0,
    DSS_REV_PARTIAL      = 1,
    DSS_REV_IRREVERSIBLE = 2,
    DSS_REV_RESERVED     = 3  /* prototype's 4th slot — see risk_dss.c comment */
} dss_reversibility_t;

typedef enum {
    DSS_AGG_ONE_OFF   = 0,
    DSS_AGG_RECURRING = 1
} dss_aggregation_t;

/* One registry entry — sensitivity classification plus the Phase 4 part 3
 * expected traffic envelope (all envelope_* fields are PLACEHOLDER,
 * uncalibrated order-of-magnitude guesses — see session_registry.json). */
typedef struct {
    char session_type[DSS_SESSION_TYPE_MAX];
    dss_horizon_t       horizon;
    dss_reversibility_t reversibility;
    dss_aggregation_t   aggregation;

    long  envelope_msg_size_min;   /* bytes */
    long  envelope_msg_size_max;   /* bytes */
    float envelope_rate_min_hz;    /* messages/sec */
    float envelope_rate_max_hz;    /* messages/sec */
    float envelope_direction_ratio; /* fraction of bytes device->gateway, [0,1] */
} DssRegistryEntry;

typedef struct {
    DssRegistryEntry entries[DSS_REGISTRY_MAX];
    int count;

    /* Conservative-by-failure fallback triple (config-driven — see
     * "unknown_fallback" in session_registry.json). Used whenever
     * session_type is NULL or not found in entries[]. */
    dss_horizon_t       fallback_horizon;
    dss_reversibility_t fallback_reversibility;
    dss_aggregation_t   fallback_aggregation;

    int loaded; /* 0 if the registry file failed to load — lookups then
                 * always return the fallback triple with known=0, which is
                 * still fail-closed-correct, just without a real envelope. */
} DssRegistry;

typedef struct {
    float dss_score;              /* [0, 100] */
    int   known;                  /* 0 if session_type was NULL/unregistered */
    const DssRegistryEntry *entry; /* NULL if known == 0 (no envelope to check) */
} DssResult;

/* Loads session_registry.json into *out. Returns 0 on success, -1 on any
 * failure (missing file, malformed JSON) — *out is still populated with a
 * safe fallback triple and loaded=0, never left uninitialized. */
int risk_dss_load_registry(const char *path, DssRegistry *out);

/* Looks up session_type in registry. NULL or unregistered session_type maps
 * to the registry's fallback triple (worst-case, per the prototype's
 * "conservative-by-failure" fix — RISK_SYSTEM.md §5.4 item 1) with
 * known = 0. Pure function — no I/O. */
DssResult risk_dss_lookup(const char *session_type, const DssRegistry *registry,
                          const GatewayConfig *config);

/* Pure DSS formula. config supplies the three axis tables
 * (dss_horizon_base/dss_reversibility_modifier/dss_aggregation_addend). */
float risk_dss_score(dss_horizon_t h, dss_reversibility_t r, dss_aggregation_t a,
                     const GatewayConfig *config);

#endif /* RISK_DSS_H */

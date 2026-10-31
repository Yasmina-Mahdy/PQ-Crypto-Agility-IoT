#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#include "risk_dss.h"

#define REGISTRY_JSON_MAX_BYTES 16384

static float clampf(float v, float lo, float hi)
{
    return v < lo ? lo : v > hi ? hi : v;
}

/*
 * risk_dss_score — the ported formula, exactly as documented in
 * RISK_SYSTEM.md §5.2 / the parameter-sharing prototype. Every constant
 * comes from config, not a hardcoded table.
 */
float risk_dss_score(dss_horizon_t h, dss_reversibility_t r, dss_aggregation_t a,
                     const GatewayConfig *config)
{
    if (!config) return 100.0f; /* fail closed: no config means no basis to say "safe" */

    float raw = config->dss_horizon_base[h] * config->dss_reversibility_modifier[r]
              + config->dss_aggregation_addend[a];
    return clampf(raw, 0.0f, 100.0f);
}

/* ── Minimal array-of-objects JSON reader ────────────────────────────────
 * Purpose-built for session_registry.json's one fixed shape (a top-level
 * "unknown_fallback" object and a "session_types" array of flat objects,
 * no nesting inside an entry). Not a general JSON parser — same philosophy
 * as risk_config.c's find_key()/json_get_*(), duplicated in miniature here
 * rather than shared across translation units for two files that don't
 * otherwise need a common dependency.
 * ------------------------------------------------------------------------ */

static const char *dss_find_key(const char *json, const char *key)
{
    char pattern[128];
    snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    const char *pos = strstr(json, pattern);
    if (!pos) return NULL;
    pos += strlen(pattern);
    while (*pos == ' ' || *pos == '\t' || *pos == '\n' || *pos == '\r') pos++;
    if (*pos != ':') return NULL;
    pos++;
    while (*pos == ' ' || *pos == '\t' || *pos == '\n' || *pos == '\r') pos++;
    return pos;
}

static int dss_get_string(const char *json, const char *key, char *out, size_t out_size)
{
    const char *val = dss_find_key(json, key);
    if (!val || *val != '"') return -1;
    val++;
    size_t i = 0;
    while (*val && *val != '"' && i < out_size - 1) out[i++] = *val++;
    out[i] = '\0';
    return (*val == '"') ? 0 : -1;
}

static int dss_get_long(const char *json, const char *key, long *out)
{
    const char *val = dss_find_key(json, key);
    if (!val) return -1;
    return (sscanf(val, "%ld", out) == 1) ? 0 : -1;
}

static int dss_get_float(const char *json, const char *key, float *out)
{
    const char *val = dss_find_key(json, key);
    if (!val) return -1;
    return (sscanf(val, "%f", out) == 1) ? 0 : -1;
}

static dss_horizon_t horizon_from_string(const char *s)
{
    if (!strcmp(s, "ephemeral"))  return DSS_HORIZON_EPHEMERAL;
    if (!strcmp(s, "short_term")) return DSS_HORIZON_SHORT_TERM;
    if (!strcmp(s, "long_term"))  return DSS_HORIZON_LONG_TERM;
    return DSS_HORIZON_PERMANENT; /* unrecognized string -> worst case, fail closed */
}

static dss_reversibility_t reversibility_from_string(const char *s)
{
    if (!strcmp(s, "recoverable")) return DSS_REV_RECOVERABLE;
    if (!strcmp(s, "partially_recoverable") || !strcmp(s, "partial")) return DSS_REV_PARTIAL;
    if (!strcmp(s, "irreversible")) return DSS_REV_IRREVERSIBLE;
    return DSS_REV_IRREVERSIBLE; /* unrecognized -> worst case, not RESERVED */
}

static dss_aggregation_t aggregation_from_string(const char *s)
{
    if (!strcmp(s, "one_off")) return DSS_AGG_ONE_OFF;
    return DSS_AGG_RECURRING; /* unrecognized -> worst case */
}

/* Parses one flat {...} object (the substring from '{' to its matching
 * '}', no nested braces inside) into *entry. Returns 0 on success. */
static int parse_registry_entry(const char *block, DssRegistryEntry *entry)
{
    memset(entry, 0, sizeof(*entry));

    char horizon_str[32] = {0}, rev_str[32] = {0}, agg_str[32] = {0};
    if (dss_get_string(block, "session_type", entry->session_type, sizeof(entry->session_type)) != 0)
        return -1;
    if (dss_get_string(block, "horizon", horizon_str, sizeof(horizon_str)) != 0)
        return -1;
    if (dss_get_string(block, "reversibility", rev_str, sizeof(rev_str)) != 0)
        return -1;
    if (dss_get_string(block, "aggregation", agg_str, sizeof(agg_str)) != 0)
        return -1;

    entry->horizon       = horizon_from_string(horizon_str);
    entry->reversibility = reversibility_from_string(rev_str);
    entry->aggregation   = aggregation_from_string(agg_str);

    /* Envelope fields are optional-but-expected; missing ones stay 0,
     * which score_declaration_mismatch() treats as "no envelope configured
     * for this channel" and skips scoring it (see risk_scores.c). */
    dss_get_long(block, "envelope_msg_size_min", &entry->envelope_msg_size_min);
    dss_get_long(block, "envelope_msg_size_max", &entry->envelope_msg_size_max);
    dss_get_float(block, "envelope_rate_min_hz", &entry->envelope_rate_min_hz);
    dss_get_float(block, "envelope_rate_max_hz", &entry->envelope_rate_max_hz);
    dss_get_float(block, "envelope_direction_ratio", &entry->envelope_direction_ratio);

    return 0;
}

static void set_default_fallback(DssRegistry *out)
{
    /* Fallback-of-the-fallback if the registry file itself can't be read:
     * still the conservative-by-failure triple, just not config-sourced. */
    out->fallback_horizon       = DSS_HORIZON_PERMANENT;
    out->fallback_reversibility = DSS_REV_IRREVERSIBLE;
    out->fallback_aggregation   = DSS_AGG_RECURRING;
}

int risk_dss_load_registry(const char *path, DssRegistry *out)
{
    memset(out, 0, sizeof(*out));
    set_default_fallback(out);
    out->loaded = 0;

    if (!path) return -1;

    FILE *f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "risk_dss_load_registry: cannot open '%s': %s\n",
                path, strerror(errno));
        return -1;
    }

    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    long fsize = ftell(f);
    rewind(f);
    if (fsize <= 0 || fsize > REGISTRY_JSON_MAX_BYTES) {
        fprintf(stderr, "risk_dss_load_registry: file size %ld out of range (max %d)\n",
                fsize, REGISTRY_JSON_MAX_BYTES);
        fclose(f);
        return -1;
    }

    char *buf = malloc((size_t)fsize + 1);
    if (!buf) { fclose(f); return -1; }
    size_t nread = fread(buf, 1, (size_t)fsize, f);
    fclose(f);
    buf[nread] = '\0';

    /* Top-level "unknown_fallback" object */
    const char *fb = dss_find_key(buf, "unknown_fallback");
    if (fb) {
        char horizon_str[32] = {0}, rev_str[32] = {0}, agg_str[32] = {0};
        if (dss_get_string(fb, "horizon", horizon_str, sizeof(horizon_str)) == 0)
            out->fallback_horizon = horizon_from_string(horizon_str);
        if (dss_get_string(fb, "reversibility", rev_str, sizeof(rev_str)) == 0)
            out->fallback_reversibility = reversibility_from_string(rev_str);
        if (dss_get_string(fb, "aggregation", agg_str, sizeof(agg_str)) == 0)
            out->fallback_aggregation = aggregation_from_string(agg_str);
    }

    /* "session_types": [ {...}, {...}, ... ] — split into per-entry blocks
     * by simple brace matching. Entries have no nested braces, so each
     * '{' ... next '}' pair is exactly one entry. */
    const char *arr = dss_find_key(buf, "session_types");
    if (!arr || *arr != '[') {
        fprintf(stderr, "risk_dss_load_registry: 'session_types' array not found in %s\n", path);
        free(buf);
        return -1;
    }

    const char *p = arr;
    while (out->count < DSS_REGISTRY_MAX) {
        const char *open = strchr(p, '{');
        if (!open) break;
        const char *close = strchr(open, '}');
        if (!close) break;

        /* Stop once we've passed the array's closing ']' with no more entries */
        const char *arr_close = strchr(arr, ']');
        if (arr_close && open > arr_close) break;

        size_t block_len = (size_t)(close - open) + 1;
        char *block = malloc(block_len + 1);
        if (!block) break;
        memcpy(block, open, block_len);
        block[block_len] = '\0';

        if (parse_registry_entry(block, &out->entries[out->count]) == 0)
            out->count++;
        else
            fprintf(stderr, "risk_dss_load_registry: skipping malformed entry near byte %ld\n",
                    (long)(open - buf));

        free(block);
        p = close + 1;
    }

    free(buf);

    if (out->count == 0) {
        fprintf(stderr, "risk_dss_load_registry: no valid entries parsed from %s\n", path);
        return -1;
    }

    out->loaded = 1;
    return 0;
}

DssResult risk_dss_lookup(const char *session_type, const DssRegistry *registry,
                          const GatewayConfig *config)
{
    DssResult r = {0};

    if (session_type && registry) {
        for (int i = 0; i < registry->count; i++) {
            if (strcmp(registry->entries[i].session_type, session_type) == 0) {
                r.known = 1;
                r.entry = &registry->entries[i];
                r.dss_score = risk_dss_score(r.entry->horizon, r.entry->reversibility,
                                             r.entry->aggregation, config);
                return r;
            }
        }
    }

    /* NULL, unregistered, or no registry at all: conservative-by-failure
     * fallback triple — worst case, not an all-zero "safe" default. */
    dss_horizon_t h       = registry ? registry->fallback_horizon       : DSS_HORIZON_PERMANENT;
    dss_reversibility_t rv = registry ? registry->fallback_reversibility : DSS_REV_IRREVERSIBLE;
    dss_aggregation_t a   = registry ? registry->fallback_aggregation   : DSS_AGG_RECURRING;

    r.known = 0;
    r.entry = NULL; /* no envelope to check declaration_mismatch against */
    r.dss_score = risk_dss_score(h, rv, a, config);
    return r;
}

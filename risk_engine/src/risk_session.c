#include <stdio.h>
#include <string.h>

#include "risk_internal.h"

/*
 * risk_session.c — In-memory session store for the Risk Engine.
 *
 * The store is a flat array of SessionSlot entries.  Each slot holds:
 *   - a string copy of session_id (for O(n) lookup by string key)
 *   - a pointer to the session_ctx_t allocated and owned by Session Manager
 *
 * The Risk Engine does NOT allocate or free session_ctx_t memory.
 * It only reads and writes the re_* fields within the context.
 *
 * Maximum capacity: MAX_SESSIONS (256) concurrent sessions.
 * This is acceptable for a gateway prototype; a production system would
 * use a hash table.
 */

/* ── Internal store layout ───────────────────────────────────────────────── */

typedef struct {
    char           sid[64];   /* string session_id — the lookup key */
    session_ctx_t *ctx;       /* pointer to ctx owned by Session Manager */
} SessionSlot;

static SessionSlot g_store[MAX_SESSIONS];
static int         g_initialized = 0;

/* ── Public functions ────────────────────────────────────────────────────── */

/*
 * risk_session_store_init — zero the store.
 * Must be called once before any other session store function.
 * Called by risk_engine_init; safe to call again (idempotent for tests).
 */
void risk_session_store_init(void)
{
    memset(g_store, 0, sizeof(g_store));
    g_initialized = 1;
}

/*
 * risk_session_create — register a new session and initialise its re_* fields.
 *
 * Finds a free slot, stores the ctx pointer, then writes the risk-engine
 * identity fields into ctx->re_*.  All crypto fields in ctx are left
 * untouched — those belong to Session Manager and Crypto Engine.
 *
 * Returns 0 on success.
 * Returns -1 if the store is full or session_id is already registered.
 */
int risk_session_create(const char    *session_id,
                        session_ctx_t *ctx,
                        const char    *device_id,
                        const char    *device_ip,
                        BoundaryID     boundary,
                        long           start_timestamp)
{
    if (!g_initialized) {
        fprintf(stderr, "risk_session_create: store not initialised\n");
        return -1;
    }
    if (!session_id || !ctx || !device_id || !device_ip) {
        fprintf(stderr, "risk_session_create: NULL argument\n");
        return -1;
    }

    /* Reject duplicates */
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (g_store[i].ctx && strncmp(g_store[i].sid, session_id, 63) == 0) {
            fprintf(stderr,
                    "risk_session_create: session_id '%s' already registered\n",
                    session_id);
            return -1;
        }
    }

    /* Find a free slot */
    int slot = -1;
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (!g_store[i].ctx) {
            slot = i;
            break;
        }
    }
    if (slot == -1) {
        fprintf(stderr, "risk_session_create: session store full (%d slots)\n",
                MAX_SESSIONS);
        return -1;
    }

    /* Store the lookup key and pointer */
    strncpy(g_store[slot].sid, session_id, sizeof(g_store[slot].sid) - 1);
    g_store[slot].sid[sizeof(g_store[slot].sid) - 1] = '\0';
    g_store[slot].ctx = ctx;

    /* ── Initialise risk engine fields in the context ──────────────────────
     * We write ONLY the re_* fields.  The ctx's crypto state (aes_key,
     * kem_mode, sig_mode, etc.) is already set by Session Manager / Crypto
     * Engine and must not be touched here.
     * ───────────────────────────────────────────────────────────────────── */

    /* Identity & routing */
    strncpy(ctx->re_device_id, device_id, sizeof(ctx->re_device_id) - 1);
    ctx->re_device_id[sizeof(ctx->re_device_id) - 1] = '\0';

    strncpy(ctx->re_device_ip, device_ip, sizeof(ctx->re_device_ip) - 1);
    ctx->re_device_ip[sizeof(ctx->re_device_ip) - 1] = '\0';

    /* Category 4: Network Boundary */
    ctx->re_boundary_id           = (int)boundary;
    ctx->re_boundary_weight_applied = 0.0f;

    /* Category 1: Session Age */
    ctx->re_start_time            = start_timestamp;
    ctx->re_score_session_age     = 0.0f;

    /* Category 2: Behavioral Anomaly — no initial state needed */
    ctx->re_score_behavioral_anomaly = 0.0f;

    /* Category 3: Transmission Pattern — learning window starts now */
    ctx->re_baseline_packet_rate     = 0.0f;
    ctx->re_baseline_packet_size_avg = 0.0f;
    ctx->re_learning_window_complete = 0;
    ctx->re_learning_window_end_time = start_timestamp; /* set properly by scoring loop with config */
    ctx->re_learning_rate_sum        = 0.0f;
    ctx->re_learning_size_sum        = 0.0f;
    ctx->re_learning_sample_count    = 0;
    ctx->re_score_tx_pattern         = 0.0f;

    /* Scoring output — zeroed until first scoring cycle completes */
    ctx->re_last_crs_score    = 0.0f;
    ctx->re_recommended_mode  = 0;  /* CLASSICAL — conservative default */
    ctx->re_rekey_required    = 0;
    ctx->re_last_scored       = 0;

    ctx->re_active            = 1;

    return 0;
}

/*
 * risk_session_get — look up a session by its string session_id.
 *
 * Returns a pointer to the session_ctx_t on success, NULL if not found.
 * The pointer is still owned by Session Manager; do not free it.
 */
session_ctx_t *risk_session_get(const char *session_id)
{
    if (!g_initialized || !session_id)
        return NULL;

    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (g_store[i].ctx &&
            strncmp(g_store[i].sid, session_id, 63) == 0) {
            return g_store[i].ctx;
        }
    }
    return NULL;
}

/*
 * risk_session_delete — remove a session from the store.
 *
 * Clears the slot (nulls the pointer and wipes the key) and resets
 * re_active on the ctx so the scoring loop skips it.
 * Does NOT free the ctx — that is Session Manager's responsibility.
 *
 * Returns 0 on success, -1 if session_id not found.
 */
int risk_session_delete(const char *session_id)
{
    if (!g_initialized || !session_id)
        return -1;

    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (g_store[i].ctx &&
            strncmp(g_store[i].sid, session_id, 63) == 0) {
            g_store[i].ctx->re_active = 0;
            g_store[i].ctx = NULL;
            memset(g_store[i].sid, 0, sizeof(g_store[i].sid));
            return 0;
        }
    }

    fprintf(stderr, "risk_session_delete: session_id '%s' not found\n",
            session_id);
    return -1;
}

/*
 * risk_session_count — return the number of currently active sessions.
 */
int risk_session_count(void)
{
    if (!g_initialized)
        return 0;

    int count = 0;
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (g_store[i].ctx)
            count++;
    }
    return count;
}

/*
 * risk_session_get_by_index — retrieve the ctx pointer at a given store index.
 *
 * Used by the scoring loop to iterate all active sessions without
 * knowing their session_id strings.
 * Returns NULL if the slot is empty or index is out of range.
 */
session_ctx_t *risk_session_get_by_index(int index)
{
    if (!g_initialized || index < 0 || index >= MAX_SESSIONS)
        return NULL;
    return g_store[index].ctx;
}

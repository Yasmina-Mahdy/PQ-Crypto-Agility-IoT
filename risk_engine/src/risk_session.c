#include <stdio.h>
#include <string.h>

#include "risk_internal.h"

/*
 * risk_session.c — In-memory session store for the Risk Engine.
 *
 * session_id is uint8_t[16] (binary) to match session_ctx_t.session_id
 * from the Session Manager. All comparisons use memcmp, all copies use memcpy.
 */

static SessionState g_store[MAX_SESSIONS];
static int          g_initialized = 0;

void risk_session_store_init(void)
{
    memset(g_store, 0, sizeof(g_store));
    g_initialized = 1;
}

int risk_session_create(const uint8_t *session_id,
                        const char    *device_id,
                        const char    *device_ip,
                        BoundaryID     boundary,
                        long           start_timestamp)
{
    if (!g_initialized) {
        fprintf(stderr, "risk_session_create: store not initialised\n");
        return -1;
    }
    if (!session_id || !device_id || !device_ip) {
        fprintf(stderr, "risk_session_create: NULL argument\n");
        return -1;
    }

    /* Reject duplicates */
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (g_store[i].active &&
            memcmp(g_store[i].session_id, session_id, 16) == 0) {
            fprintf(stderr, "risk_session_create: session_id already exists\n");
            return -1;
        }
    }

    /* Find a free slot */
    int slot = -1;
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (!g_store[i].active) { slot = i; break; }
    }
    if (slot == -1) {
        fprintf(stderr, "risk_session_create: store full (%d slots)\n",
                MAX_SESSIONS);
        return -1;
    }

    SessionState *s = &g_store[slot];
    memset(s, 0, sizeof(*s));

    memcpy(s->session_id, session_id, 16);
    strncpy(s->device_id, device_id, sizeof(s->device_id) - 1);
    strncpy(s->device_ip, device_ip, sizeof(s->device_ip) - 1);

    s->boundary_id            = boundary;
    s->start_time             = start_timestamp;
    s->last_recommended_mode  = CRYPTO_MODE_CLASSICAL;
    s->registered_fd          = -1; /* 0 is a valid fd (stdin) — must not default to it */
    s->active                 = 1;
    return 0;
}

SessionState *risk_session_get(const uint8_t *session_id)
{
    if (!g_initialized || !session_id) return NULL;
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (g_store[i].active &&
            memcmp(g_store[i].session_id, session_id, 16) == 0)
            return &g_store[i];
    }
    return NULL;
}

int risk_session_delete(const uint8_t *session_id)
{
    if (!g_initialized || !session_id) return -1;
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (g_store[i].active &&
            memcmp(g_store[i].session_id, session_id, 16) == 0) {
            memset(&g_store[i], 0, sizeof(g_store[i]));
            return 0;
        }
    }
    fprintf(stderr, "risk_session_delete: session_id not found\n");
    return -1;
}

int risk_session_count(void)
{
    if (!g_initialized) return 0;
    int count = 0;
    for (int i = 0; i < MAX_SESSIONS; i++)
        if (g_store[i].active) count++;
    return count;
}

SessionState *risk_session_get_by_index(int index)
{
    if (!g_initialized || index < 0 || index >= MAX_SESSIONS) return NULL;
    return g_store[index].active ? &g_store[index] : NULL;
}

int risk_session_get_index(const uint8_t *session_id)
{
    if (!g_initialized || !session_id) return -1;
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (g_store[i].active &&
            memcmp(g_store[i].session_id, session_id, 16) == 0)
            return i;
    }
    return -1;
}

#include <stdio.h>
#include <string.h>

#include "risk_internal.h"

/*
 * risk_session.c — In-memory session store for the Risk Engine.
 * Flat array of SessionState values. Slots are freed by setting active = 0.
 */

static SessionState g_store[MAX_SESSIONS];
static int g_initialized = 0;

/*
 * risk_session_store_init — zero the store.
 * Must be called once before any other session store function.
 */
void risk_session_store_init(void)
{
    memset(g_store, 0, sizeof(g_store));
    g_initialized = 1;
}

/*
 * risk_session_create — initialise a new SessionState slot.
 * Returns 0 on success, -1 if the store is full or session_id already exists.
 */
int risk_session_create(const char *session_id,
                        const char *device_id,
                        const char *device_ip,
                        BoundaryID boundary,
                        long start_timestamp)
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
            strncmp(g_store[i].session_id, session_id, 63) == 0) {
            fprintf(stderr,
                    "risk_session_create: session_id '%s' already exists\n",
                    session_id);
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

    strncpy(s->session_id, session_id, sizeof(s->session_id) - 1);
    strncpy(s->device_id, device_id, sizeof(s->device_id) - 1);
    strncpy(s->device_ip, device_ip, sizeof(s->device_ip) - 1);

    s->boundary_id = boundary;
    s->start_time = start_timestamp;

    /* All scores start at 0; recommended_mode defaults to CLASSICAL (0) */
    s->last_recommended_mode = CRYPTO_MODE_CLASSICAL;
    s->active = 1;

    return 0;
}

/*
 * risk_session_get — look up a session by session_id string.
 * Returns a pointer to the SessionState on success, NULL if not found.
 */
SessionState *risk_session_get(const char *session_id)
{
    if (!g_initialized || !session_id)
        return NULL;

    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (g_store[i].active &&
            strncmp(g_store[i].session_id, session_id, 63) == 0)
            return &g_store[i];
    }
    return NULL;
}

/*
 * risk_session_delete — mark a slot as free.
 * Returns 0 on success, -1 if session_id not found.
 */
int risk_session_delete(const char *session_id)
{
    if (!g_initialized || !session_id)
        return -1;

    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (g_store[i].active &&
            strncmp(g_store[i].session_id, session_id, 63) == 0) {
            memset(&g_store[i], 0, sizeof(g_store[i]));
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
    if (!g_initialized) return 0;
    int count = 0;
    for (int i = 0; i < MAX_SESSIONS; i++)
        if (g_store[i].active) count++;
    return count;
}

/*
 * risk_session_get_by_index — retrieve a slot pointer for iteration.
 * Used by the scoring loop to walk all active sessions.
 * Returns NULL if the slot is empty or index is out of range.
 */
SessionState *risk_session_get_by_index(int index)
{
    if (!g_initialized || index < 0 || index >= MAX_SESSIONS)
        return NULL;
    return g_store[index].active ? &g_store[index] : NULL;
}

/*
 * risk_session_get_index — return the array index of a session by session_id.
 * Used by risk_api.c to map session_id → dev_ifaces[] slot.
 * Returns -1 if not found.
 */
int risk_session_get_index(const char *session_id)
{
    if (!g_initialized || !session_id) return -1;
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (g_store[i].active &&
            strncmp(g_store[i].session_id, session_id, 63) == 0)
            return i;
    }
    return -1;
}

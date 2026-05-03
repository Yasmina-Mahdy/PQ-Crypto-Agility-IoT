#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "risk_internal.h"
#include "test_utils.h"

void           risk_session_store_init(void);
int            risk_session_create(const char *session_id, const char *device_id,
                                    const char *device_ip, BoundaryID boundary,
                                    long start_timestamp);
SessionState  *risk_session_get(const char *session_id);
int            risk_session_delete(const char *session_id);
int            risk_session_count(void);
SessionState  *risk_session_get_by_index(int index);

/* ══════════════════════════════════════════════════════════════════════════
 * Test cases
 * ════════════════════════════════════════════════════════════════════════ */

TEST(create_and_retrieve_session)
{
    risk_session_store_init();
    ASSERT_EQ_INT(risk_session_create("sess-001", "device-A", "192.168.1.10",
                                       TB1, 1000L), 0);
    SessionState *s = risk_session_get("sess-001");
    ASSERT_NOT_NULL(s);
    ASSERT_EQ_STR(s->session_id, "sess-001");
    ASSERT_EQ_STR(s->device_id,  "device-A");
    ASSERT_EQ_STR(s->device_ip,  "192.168.1.10");
    ASSERT_EQ_INT(s->boundary_id, (int)TB1);
    ASSERT_EQ_INT((int)s->start_time, 1000);
}

TEST(fields_initialised_correctly)
{
    risk_session_store_init();
    risk_session_create("sess-init", "device-B", "10.0.0.5", TB2, 5000L);
    SessionState *s = risk_session_get("sess-init");
    ASSERT_NOT_NULL(s);

    /* Scores zeroed */
    ASSERT_EQ_FLOAT(s->last_crs_score,           0.0f, 1e-6f);
    ASSERT_EQ_FLOAT(s->score_session_age,         0.0f, 1e-6f);
    ASSERT_EQ_FLOAT(s->score_behavioral_anomaly,  0.0f, 1e-6f);
    ASSERT_EQ_FLOAT(s->score_tx_pattern,          0.0f, 1e-6f);

    /* Defaults */
    ASSERT_EQ_INT(s->last_recommended_mode, (int)CRYPTO_MODE_CLASSICAL);
    ASSERT_EQ_INT(s->rekey_required,        0);
    ASSERT_EQ_INT(s->learning_window_complete, 0);
    ASSERT_EQ_INT(s->learning_sample_count,    0);
    ASSERT_EQ_INT(s->active,                   1);
}

TEST(get_nonexistent_session_returns_null)
{
    risk_session_store_init();
    ASSERT_NULL(risk_session_get("does-not-exist"));
}

TEST(delete_removes_session)
{
    risk_session_store_init();
    risk_session_create("sess-del", "device-D", "172.16.0.1", TB1, 3000L);
    ASSERT_NOT_NULL(risk_session_get("sess-del"));
    ASSERT_EQ_INT(risk_session_delete("sess-del"), 0);
    ASSERT_NULL(risk_session_get("sess-del"));
}

TEST(delete_nonexistent_returns_error)
{
    risk_session_store_init();
    ASSERT_EQ_INT(risk_session_delete("ghost"), -1);
}

TEST(duplicate_session_id_rejected)
{
    risk_session_store_init();
    ASSERT_EQ_INT(risk_session_create("sess-dup", "dev-1", "1.1.1.1", TB1, 100L), 0);
    ASSERT_EQ_INT(risk_session_create("sess-dup", "dev-2", "2.2.2.2", TB1, 200L), -1);
    /* Original must still be intact */
    SessionState *s = risk_session_get("sess-dup");
    ASSERT_NOT_NULL(s);
    ASSERT_EQ_STR(s->device_id, "dev-1");
}

TEST(session_count_tracks_creates_and_deletes)
{
    risk_session_store_init();
    ASSERT_EQ_INT(risk_session_count(), 0);

    risk_session_create("s1", "d1", "1.0.0.1", TB1, 1L);
    ASSERT_EQ_INT(risk_session_count(), 1);
    risk_session_create("s2", "d2", "1.0.0.2", TB1, 2L);
    risk_session_create("s3", "d3", "1.0.0.3", TB2, 3L);
    ASSERT_EQ_INT(risk_session_count(), 3);

    risk_session_delete("s2");
    ASSERT_EQ_INT(risk_session_count(), 2);
}

TEST(store_respects_max_capacity)
{
    risk_session_store_init();
    char sid[32];
    for (int i = 0; i < MAX_SESSIONS; i++) {
        snprintf(sid, sizeof(sid), "sess-%04d", i);
        ASSERT_EQ_INT(risk_session_create(sid, "dev", "1.2.3.4", TB1, (long)i), 0);
    }
    ASSERT_EQ_INT(risk_session_count(), MAX_SESSIONS);
    ASSERT_EQ_INT(risk_session_create("overflow", "dev", "1.2.3.4", TB1, 9999L), -1);
}

TEST(freed_slot_can_be_reused)
{
    risk_session_store_init();
    risk_session_create("slot-a", "d", "1.0.0.1", TB1, 1L);
    risk_session_delete("slot-a");
    ASSERT_EQ_INT(risk_session_count(), 0);
    ASSERT_EQ_INT(risk_session_create("slot-b", "d", "1.0.0.2", TB1, 2L), 0);
    ASSERT_EQ_INT(risk_session_count(), 1);
}

TEST(get_by_index_returns_active_slot)
{
    risk_session_store_init();
    risk_session_create("idx-test", "dev", "5.5.5.5", TB2, 100L);
    /* Find the slot by iterating indexes */
    SessionState *found = NULL;
    for (int i = 0; i < MAX_SESSIONS; i++) {
        SessionState *s = risk_session_get_by_index(i);
        if (s && strncmp(s->session_id, "idx-test", 8) == 0) {
            found = s; break;
        }
    }
    ASSERT_NOT_NULL(found);
    ASSERT_EQ_STR(found->device_id, "dev");
}

/* ══════════════════════════════════════════════════════════════════════════
 * Entry point
 * ════════════════════════════════════════════════════════════════════════ */

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++)
        if (__builtin_strcmp(argv[i], "--integration") == 0)
            g_integration_mode = 1;

    printf("=== test_session ===\n");

    RUN_TEST(create_and_retrieve_session);
    RUN_TEST(fields_initialised_correctly);
    RUN_TEST(get_nonexistent_session_returns_null);
    RUN_TEST(delete_removes_session);
    RUN_TEST(delete_nonexistent_returns_error);
    RUN_TEST(duplicate_session_id_rejected);
    RUN_TEST(session_count_tracks_creates_and_deletes);
    RUN_TEST(store_respects_max_capacity);
    RUN_TEST(freed_slot_can_be_reused);
    RUN_TEST(get_by_index_returns_active_slot);

    PRINT_TEST_RESULTS();
    return TEST_EXIT_CODE();
}

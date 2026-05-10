#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "risk_internal.h"
#include "test_utils.h"

void           risk_session_store_init(void);
int            risk_session_create(const uint8_t *session_id, const char *device_id,
                                    const char *device_ip, BoundaryID boundary,
                                    long start_timestamp);
SessionState  *risk_session_get(const uint8_t *session_id);
int            risk_session_delete(const uint8_t *session_id);
int            risk_session_count(void);
SessionState  *risk_session_get_by_index(int index);

/* Standard test session IDs — binary, 16 bytes each */
static const uint8_t SID1[16] = {0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
                                   0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F,0x10};
static const uint8_t SID2[16] = {0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,
                                   0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F,0x20};
static const uint8_t SID3[16] = {0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,
                                   0x29,0x2A,0x2B,0x2C,0x2D,0x2E,0x2F,0x30};
static const uint8_t SID_GHOST[16] = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
                                        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};

TEST(create_and_retrieve_session)
{
    risk_session_store_init();
    ASSERT_EQ_INT(risk_session_create(SID1, "device-A", "192.168.1.10", TB1, 1000L), 0);
    SessionState *s = risk_session_get(SID1);
    ASSERT_NOT_NULL(s);
    ASSERT_EQ_INT(memcmp(s->session_id, SID1, 16), 0);
    ASSERT_EQ_STR(s->device_id, "device-A");
    ASSERT_EQ_INT(s->boundary_id, (int)TB1);
    ASSERT_EQ_INT((int)s->start_time, 1000);
}

TEST(fields_initialised_correctly)
{
    risk_session_store_init();
    risk_session_create(SID1, "device-B", "10.0.0.5", TB2, 5000L);
    SessionState *s = risk_session_get(SID1);
    ASSERT_NOT_NULL(s);
    ASSERT_EQ_FLOAT(s->last_crs_score, 0.0f, 1e-6f);
    ASSERT_EQ_INT(s->last_recommended_mode, (int)CRYPTO_MODE_CLASSICAL);
    ASSERT_EQ_INT(s->rekey_required, 0);
    ASSERT_EQ_INT(s->learning_window_complete, 0);
    ASSERT_EQ_INT(s->active, 1);
}

TEST(get_nonexistent_session_returns_null)
{
    risk_session_store_init();
    ASSERT_NULL(risk_session_get(SID_GHOST));
}

TEST(delete_removes_session)
{
    risk_session_store_init();
    risk_session_create(SID1, "device-D", "172.16.0.1", TB1, 3000L);
    ASSERT_NOT_NULL(risk_session_get(SID1));
    ASSERT_EQ_INT(risk_session_delete(SID1), 0);
    ASSERT_NULL(risk_session_get(SID1));
}

TEST(delete_nonexistent_returns_error)
{
    risk_session_store_init();
    ASSERT_EQ_INT(risk_session_delete(SID_GHOST), -1);
}

TEST(duplicate_session_id_rejected)
{
    risk_session_store_init();
    ASSERT_EQ_INT(risk_session_create(SID1, "dev-1", "1.1.1.1", TB1, 100L), 0);
    ASSERT_EQ_INT(risk_session_create(SID1, "dev-2", "2.2.2.2", TB1, 200L), -1);
    SessionState *s = risk_session_get(SID1);
    ASSERT_NOT_NULL(s);
    ASSERT_EQ_STR(s->device_id, "dev-1");
}

TEST(session_count_tracks_creates_and_deletes)
{
    risk_session_store_init();
    ASSERT_EQ_INT(risk_session_count(), 0);
    risk_session_create(SID1, "d1", "1.0.0.1", TB1, 1L);
    ASSERT_EQ_INT(risk_session_count(), 1);
    risk_session_create(SID2, "d2", "1.0.0.2", TB1, 2L);
    risk_session_create(SID3, "d3", "1.0.0.3", TB2, 3L);
    ASSERT_EQ_INT(risk_session_count(), 3);
    risk_session_delete(SID2);
    ASSERT_EQ_INT(risk_session_count(), 2);
}

TEST(store_respects_max_capacity)
{
    risk_session_store_init();
    uint8_t sid[16];
    for (int i = 0; i < MAX_SESSIONS; i++) {
        memset(sid, 0, 16);
        sid[0] = (uint8_t)(i >> 8);
        sid[1] = (uint8_t)(i & 0xFF);
        ASSERT_EQ_INT(risk_session_create(sid, "dev", "1.2.3.4", TB1, (long)i), 0);
    }
    ASSERT_EQ_INT(risk_session_count(), MAX_SESSIONS);
    uint8_t overflow[16];
    memset(overflow, 0xAB, 16);
    ASSERT_EQ_INT(risk_session_create(overflow, "dev", "1.2.3.4", TB1, 9999L), -1);
}

TEST(freed_slot_can_be_reused)
{
    risk_session_store_init();
    risk_session_create(SID1, "d", "1.0.0.1", TB1, 1L);
    risk_session_delete(SID1);
    ASSERT_EQ_INT(risk_session_count(), 0);
    ASSERT_EQ_INT(risk_session_create(SID2, "d", "1.0.0.2", TB1, 2L), 0);
    ASSERT_EQ_INT(risk_session_count(), 1);
}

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
    PRINT_TEST_RESULTS();
    return TEST_EXIT_CODE();
}

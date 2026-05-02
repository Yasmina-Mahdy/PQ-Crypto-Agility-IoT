#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "risk_internal.h"
#include "test_utils.h"

/* Functions under test — defined in src/risk_session.c */
void           risk_session_store_init(void);
int            risk_session_create(const char *session_id, session_ctx_t *ctx,
                                    const char *device_id, const char *device_ip,
                                    BoundaryID boundary, long start_timestamp);
session_ctx_t *risk_session_get(const char *session_id);
int            risk_session_delete(const char *session_id);
int            risk_session_count(void);
session_ctx_t *risk_session_get_by_index(int index);

/* ── Helper: make a zeroed ctx on the stack (simulates Session Manager alloc) */
static session_ctx_t make_ctx(void)
{
    session_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    return ctx;
}

/* ══════════════════════════════════════════════════════════════════════════
 * Test cases
 * ════════════════════════════════════════════════════════════════════════ */

/* A session created with valid args can be retrieved by session_id */
TEST(create_and_retrieve_session)
{
    risk_session_store_init();

    session_ctx_t ctx = make_ctx();
    ASSERT_EQ_INT(risk_session_create("sess-001", &ctx,
                                       "device-A", "192.168.1.10",
                                       TB1, 1000L), 0);

    session_ctx_t *found = risk_session_get("sess-001");
    ASSERT_NOT_NULL(found);
    ASSERT_EQ_INT(found == &ctx, 1);           /* same pointer, not a copy */
}

/* risk engine writes re_* fields correctly on create */
TEST(re_fields_initialised_correctly)
{
    risk_session_store_init();

    session_ctx_t ctx = make_ctx();
    risk_session_create("sess-re", &ctx,
                         "device-B", "10.0.0.5",
                         TB2, 5000L);

    session_ctx_t *s = risk_session_get("sess-re");
    ASSERT_NOT_NULL(s);

    /* Identity */
    ASSERT_EQ_STR(s->re_device_id, "device-B");
    ASSERT_EQ_STR(s->re_device_ip, "10.0.0.5");

    /* Category 1: Session Age */
    ASSERT_EQ_INT((int)s->re_start_time, 5000);
    ASSERT_EQ_FLOAT(s->re_score_session_age, 0.0f, 1e-6f);

    /* Category 4: Network Boundary */
    ASSERT_EQ_INT(s->re_boundary_id, (int)TB2);

    /* Scoring output — conservative defaults before first cycle */
    ASSERT_EQ_FLOAT(s->re_last_crs_score, 0.0f, 1e-6f);
    ASSERT_EQ_INT(s->re_recommended_mode, 0);  /* CLASSICAL */
    ASSERT_EQ_INT(s->re_rekey_required,   0);
    ASSERT_EQ_INT(s->re_active,           1);

    /* Learning window not yet complete */
    ASSERT_EQ_INT(s->re_learning_window_complete, 0);
    ASSERT_EQ_INT(s->re_learning_sample_count,    0);
}

/* Crypto fields (aes_key, kem_mode, etc.) are not touched by the risk engine */
TEST(crypto_fields_not_modified)
{
    risk_session_store_init();

    session_ctx_t ctx = make_ctx();
    /* Simulate Session Manager / Crypto Engine having set crypto fields */
    ctx.kem_mode = KEM_PQ;
    ctx.sig_mode = SIG_PQ;
    ctx.seq_num  = 42;
    ctx.aes_key[0] = 0xAB;

    risk_session_create("sess-crypto", &ctx,
                         "device-C", "10.0.0.6",
                         TB1, 2000L);

    session_ctx_t *s = risk_session_get("sess-crypto");
    ASSERT_NOT_NULL(s);

    /* These must be exactly as the "Session Manager" left them */
    ASSERT_EQ_INT(s->kem_mode,    (int)KEM_PQ);
    ASSERT_EQ_INT(s->sig_mode,    (int)SIG_PQ);
    ASSERT_EQ_INT((int)s->seq_num, 42);
    ASSERT_EQ_INT(s->aes_key[0],  0xAB);
}

/* Looking up a session_id that was never registered returns NULL */
TEST(get_nonexistent_session_returns_null)
{
    risk_session_store_init();
    ASSERT_NULL(risk_session_get("does-not-exist"));
}

/* Deleting a session removes it from the store */
TEST(delete_removes_session)
{
    risk_session_store_init();

    session_ctx_t ctx = make_ctx();
    risk_session_create("sess-del", &ctx,
                         "device-D", "172.16.0.1",
                         TB1, 3000L);

    ASSERT_NOT_NULL(risk_session_get("sess-del"));
    ASSERT_EQ_INT(risk_session_delete("sess-del"), 0);
    ASSERT_NULL(risk_session_get("sess-del"));

    /* re_active must be cleared on the ctx itself */
    ASSERT_EQ_INT(ctx.re_active, 0);
}

/* Deleting a session_id that was never registered returns -1 */
TEST(delete_nonexistent_returns_error)
{
    risk_session_store_init();
    ASSERT_EQ_INT(risk_session_delete("ghost"), -1);
}

/* Registering the same session_id twice returns -1 on the second call */
TEST(duplicate_session_id_rejected)
{
    risk_session_store_init();

    session_ctx_t ctx1 = make_ctx();
    session_ctx_t ctx2 = make_ctx();

    ASSERT_EQ_INT(risk_session_create("sess-dup", &ctx1,
                                       "dev-1", "1.1.1.1",
                                       TB1, 100L), 0);
    ASSERT_EQ_INT(risk_session_create("sess-dup", &ctx2,
                                       "dev-2", "2.2.2.2",
                                       TB1, 200L), -1);

    /* Original registration must still be intact */
    ASSERT_EQ_INT(risk_session_get("sess-dup") == &ctx1, 1);
}

/* risk_session_count reflects creates and deletes correctly */
TEST(session_count_tracks_creates_and_deletes)
{
    risk_session_store_init();
    ASSERT_EQ_INT(risk_session_count(), 0);

    session_ctx_t a = make_ctx(), b = make_ctx(), c = make_ctx();
    risk_session_create("s1", &a, "d1", "1.0.0.1", TB1, 1L);
    ASSERT_EQ_INT(risk_session_count(), 1);

    risk_session_create("s2", &b, "d2", "1.0.0.2", TB1, 2L);
    risk_session_create("s3", &c, "d3", "1.0.0.3", TB2, 3L);
    ASSERT_EQ_INT(risk_session_count(), 3);

    risk_session_delete("s2");
    ASSERT_EQ_INT(risk_session_count(), 2);
}

/* Filling the store to MAX_SESSIONS and then adding one more returns -1 */
TEST(store_respects_max_capacity)
{
    risk_session_store_init();

    /* Allocate MAX_SESSIONS contexts on the heap to avoid blowing the stack */
    session_ctx_t *ctxs = calloc(MAX_SESSIONS, sizeof(session_ctx_t));
    ASSERT_NOT_NULL(ctxs);

    char sid[32];
    for (int i = 0; i < MAX_SESSIONS; i++) {
        snprintf(sid, sizeof(sid), "sess-%04d", i);
        ASSERT_EQ_INT(risk_session_create(sid, &ctxs[i],
                                          "dev", "1.2.3.4",
                                          TB1, (long)i), 0);
    }
    ASSERT_EQ_INT(risk_session_count(), MAX_SESSIONS);

    /* One more must fail */
    session_ctx_t overflow = make_ctx();
    ASSERT_EQ_INT(risk_session_create("overflow", &overflow,
                                       "dev", "1.2.3.4",
                                       TB1, 9999L), -1);

    free(ctxs);
}

/* A slot freed by delete can be reused for a new session */
TEST(freed_slot_can_be_reused)
{
    risk_session_store_init();

    session_ctx_t a = make_ctx();
    risk_session_create("slot-a", &a, "d", "1.0.0.1", TB1, 1L);
    risk_session_delete("slot-a");
    ASSERT_EQ_INT(risk_session_count(), 0);

    session_ctx_t b = make_ctx();
    ASSERT_EQ_INT(risk_session_create("slot-b", &b, "d", "1.0.0.2", TB1, 2L), 0);
    ASSERT_EQ_INT(risk_session_count(), 1);
}

/* ══════════════════════════════════════════════════════════════════════════
 * Entry point
 * ════════════════════════════════════════════════════════════════════════ */

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--integration") == 0)
            g_integration_mode = 1;
    }

    printf("=== test_session ===\n");

    RUN_TEST(create_and_retrieve_session);
    RUN_TEST(re_fields_initialised_correctly);
    RUN_TEST(crypto_fields_not_modified);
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

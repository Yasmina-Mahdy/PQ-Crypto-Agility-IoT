/*
 * gateway_risk_patch.c — Risk Engine integration patch for gateway.c
 *
 * This file shows the EXACT changes to make in gateway.c.
 * It compiles against risk_engine.h alone — no gateway headers needed —
 * so `make patch` verifies type compatibility independently.
 *
 * Required additions to gateway.c:
 *   #include "risk_engine/include/risk_engine.h"
 *
 * Link flags:
 *   -Lrisk_engine -lrisk -lm -lpthread
 *   (or link against risk_engine/librisk.a directly)
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <time.h>

#include "include/risk_engine.h"

/* ══════════════════════════════════════════════════════════════════════════
 * Forward-declare only what we need from gateway.c for type-checking.
 * Do NOT re-declare in gateway.c — these already exist there.
 * ════════════════════════════════════════════════════════════════════════ */

/* Minimal stub of the fields we touch in gw_ctx_t
 * (actual definition stays in gateway.c unchanged) */
typedef int wire_kem_mode_t;
typedef int wire_sig_mode_t;

typedef struct {
    struct {
        uint8_t session_id[16];  /* matches sess.session_id from session_ctx_t */
    } sess;
    time_t          session_created; /* unix timestamp set in step 1 / run_handshake */
    int             trust_boundary;  /* 0 = IoT (TB1), 1 = Cloud (TB2) */
    wire_kem_mode_t kem_mode;        /* KEM_CLASSICAL=0 or KEM_PQ=1 */
    wire_sig_mode_t sig_mode;        /* SIG_CLASSICAL=0 or SIG_PQ=1 */
} gw_ctx_t;

/* ── CHANGE 1: Rekey callback ────────────────────────────────────────────────
 * Add this function BEFORE main() in gateway.c.
 * The volatile flag is the minimal safe approach for a single-session
 * prototype. For a multi-session production system, use a condition variable
 * or a pipe to wake the gateway's event loop.
 *
 * REVIEW LATER: replace volatile flag with pthread_cond_signal or a
 * self-pipe before production use.
 * ─────────────────────────────────────────────────────────────────────────── */
static volatile int    g_rekey_pending    = 0;
static uint8_t         g_rekey_session_id[16];
static int             g_rekey_new_mode   = 0;

static void on_risk_rekey(const uint8_t *session_id, int new_kem_mode)
{
    /*
     * Called from Risk Engine background thread — keep this short.
     * Do NOT call risk_evaluate() or any locking function here.
     */
    memcpy(g_rekey_session_id, session_id, 16);
    g_rekey_new_mode  = new_kem_mode;
    g_rekey_pending   = 1;
}

/* ── CHANGE 2: Risk startup ──────────────────────────────────────────────────
 * Call from main() BEFORE the accept() loop:
 *
 *   integrate_risk_startup();
 * ─────────────────────────────────────────────────────────────────────────── */
static void integrate_risk_startup(void)
{
    if (risk_engine_init("risk_engine/config/risk_config.json") < 0) {
        fprintf(stderr, "[GW] Risk engine init failed — defaulting to Classical\n");
        /* Non-fatal: gateway continues; all sessions default to Classical */
    }
    risk_register_rekey_callback(on_risk_rekey);
    risk_engine_start();
}

/* ── CHANGE 3: Replace step2_evaluate_risk() body ───────────────────────────
 *
 * Current stub in gateway.c:
 *   static void step2_evaluate_risk(gw_ctx_t *g) {
 *       log_info("Using supported modes from Server (no risk escalation)");
 *   }
 *
 * Replace the body with the three lines below.
 * The session_id and other fields are already populated by step 1.
 * ─────────────────────────────────────────────────────────────────────────── */
static void step2_evaluate_risk(gw_ctx_t *g)
{
    int recommended_kem = risk_evaluate(
        g->sess.session_id,  /* uint8_t[16] — already set in step 1          */
        g->trust_boundary,   /* 0 = IoT / TB1,  1 = Cloud / TB2             */
        g->session_created   /* time_t — set when run_handshake() is entered */
    );

    /* Cast int return directly to wire_kem_mode_t (values 0/1 match exactly) */
    g->kem_mode = (wire_kem_mode_t)recommended_kem;
    g->sig_mode = (recommended_kem == 1) ? 1 : 0;  /* SIG_PQ=1, SIG_CLASSICAL=0 */

    printf("  [GW]  Risk engine recommends KEM=%s\n",
           recommended_kem == 1 ? "PQ" : "Classical");
}

/* ── CHANGE 4: Check rekey flag in data_loop() ───────────────────────────────
 * Inside data_loop's for-loop, after recv_encrypted_payload, add:
 *
 *   if (g_rekey_pending &&
 *       memcmp(g_rekey_session_id, g->sess.session_id, 16) == 0) {
 *       g_rekey_pending = 0;
 *       g->kem_mode = (wire_kem_mode_t)g_rekey_new_mode;
 *       g->sig_mode = (g_rekey_new_mode == 1) ? SIG_PQ : SIG_CLASSICAL;
 *       if (request_rekey(g) < 0) return -1;
 *   }
 * ─────────────────────────────────────────────────────────────────────────── */

/* ── CHANGE 5: Session cleanup ───────────────────────────────────────────────
 * In the cleanup block (before session_destroy), add:
 *
 *   risk_session_close(g->sess.session_id);
 * ─────────────────────────────────────────────────────────────────────────── */

/* ── CHANGE 6: Gateway shutdown ──────────────────────────────────────────────
 * At the end of main(), add:
 *
 *   risk_engine_stop();
 * ─────────────────────────────────────────────────────────────────────────── */

/* ── Compilation smoke-test ──────────────────────────────────────────────────
 * main() here just verifies the types compile; it is not run in production.
 * ─────────────────────────────────────────────────────────────────────────── */
int main(void)
{
    /* Type-check: confirm risk_evaluate parameters match gw_ctx_t fields */
    gw_ctx_t g;
    memset(&g, 0, sizeof(g));
    g.trust_boundary  = 1;
    g.session_created = time(NULL);

    integrate_risk_startup();
    step2_evaluate_risk(&g);
    risk_session_close(g.sess.session_id);
    risk_engine_stop();

    printf("gateway_risk_patch: type-check passed\n");
    return 0;
}

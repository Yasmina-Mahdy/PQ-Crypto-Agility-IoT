#ifndef MOCK_GATEWAY_H
#define MOCK_GATEWAY_H
/* Mock gateway: drives a session through the public API the way gateway.c would.
 * It implements the IF-4 callback (counts, can be told to fail) and forwards data only when allowed. */
#include "risk_v2.h"
#include "tm.h"

typedef struct {
    rv2_engine *eng; uint64_t sid;
    int escalations, fail_next, rekeys;
    uint64_t last_sid; uint32_t last_trigger; char last_reason[24];
    long fwd_classical, fwd_pq, dropped;
} mock_gw;

static inline int mg_escalate(void *ctx, uint64_t sid, uint32_t trigger, const char *reason) {
    mock_gw *g = ctx;
    g->escalations++; g->last_sid = sid; g->last_trigger = trigger; snprintf(g->last_reason, sizeof g->last_reason, "%s", reason);
    if (g->fail_next) { g->fail_next = 0; return 1; }
    return 0;   /* real gateway: fresh ML-KEM-768 exchange, HKDF with old context, switch at agreed record, confirm */
}
static inline void mg_init(mock_gw *g, const char *policy, const char *registry) {
    memset(g, 0, sizeof *g);
    rv2_engine_cfg c; memset(&c, 0, sizeof c);
    c.policy_path = policy; c.registry_path = registry; c.clock = rv2_clock_fixed(&g_days);
    c.verifier.verify = stub_verify; c.verifier.ctx = (void *)KEY; c.log = g_sink;
    c.escalate = mg_escalate; c.escalate_ctx = g;
    char err[200]; g->eng = rv2_engine_create(&c, err, sizeof err);
}
static inline int mg_connect(mock_gw *g, const char *cls, const char *types, const char *declared, int dev_pq, int up_pq) {
    rv2_session_result r = open_sess(g->eng, cls, types, declared, dev_pq, up_pq);
    g->sid = r.session_id; return r.reason == RV2_OK;
}
/* Returns 1 if the stream is being served. */
static inline int mg_open(mock_gw *g, uint32_t id, const char *type, rv2_initiator who) {
    rv2_open_result r; rv2_open_stream(g->eng, g->sid, id, type, who, &r);
    return r.action != RV2_ACT_REFUSE;
}
/* Forward one record if the engine allows it; account wear; rekey when asked. Returns 1 if forwarded. */
static inline int mg_send(mock_gw *g, uint32_t id, uint64_t bytes) {
    rv2_mode m = RV2_MODE_CLASSICAL;
    if (rv2_stream_data_allowed(g->eng, g->sid, id) != 1) { g->dropped++; return 0; }
    rv2_wear_report w;
    rv2_account_traffic(g->eng, g->sid, bytes, 1, &w);
    if (w.state == RV2_WEAR_AT_LIMIT) { g->dropped++; return 0; }
    rv2_session_mode(g->eng, g->sid, &m);
    if (m == RV2_MODE_PQ) g->fwd_pq++; else g->fwd_classical++;
    if (w.state == RV2_WEAR_REQUEST) { g->rekeys++; rv2_notify_rekeyed(g->eng, g->sid); }   /* derive-only or fresh exchange per w.fresh_exchange */
    return 1;
}
#endif

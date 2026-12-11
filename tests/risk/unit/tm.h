#ifndef TM_H
#define TM_H
/* Shared test helpers: stub-signed manifests and an engine harness with a fixed clock and log capture. */
#include "stub_verifier.h"
#include "rv2_engine.h"
#include "tu.h"

static const char *KEY = "test-key";

static inline rv2_manifest mk(const char *cls, const char *serial, const char *types, const char *expires, const char *key) {
    rv2_manifest m; memset(&m, 0, sizeof m);
    strcpy(m.device_id, "dev-1"); strcpy(m.device_class, cls); strcpy(m.certificate_serial, serial);
    strcpy(m.registry_version, "2026-10-29-proposed"); strcpy(m.issued_by, "test-ca"); strcpy(m.issued_on, "2026-10-01"); strcpy(m.expires_on, expires);
    char tmp[512]; strcpy(tmp, types);
    char *sp; for (char *t = strtok_r(tmp, ",", &sp); t; t = strtok_r(NULL, ",", &sp)) strcpy(m.stream_types[m.n_types++], t);
    char msg[8192]; size_t n = rv2_manifest_signed_bytes(&m, msg, sizeof msg);
    stub_sign(key, msg, n, m.signature);
    return m;
}

/* ---- engine harness ---- */
static double g_days;                 /* fixed clock, days since 1970 */
static char g_log[1 << 20]; static size_t g_loglen;
static void g_sink(void *ctx, const char *line) {
    (void)ctx; size_t n = strlen(line);
    if (g_loglen + n + 2 < sizeof g_log) { memcpy(g_log + g_loglen, line, n); g_loglen += n; g_log[g_loglen++] = '\n'; g_log[g_loglen] = 0; }
}
static inline void harness_reset(void) { rv2_date_to_days("2026-10-29", &g_days); g_loglen = 0; g_log[0] = 0; }
static inline void advance_years(double y) { g_days += y * 365.25; }

static inline rv2_engine *mk_engine_with(const char *policy, const char *registry, int logging) {
    rv2_engine_cfg c; memset(&c, 0, sizeof c);
    c.policy_path = policy; c.registry_path = registry;
    c.clock = rv2_clock_fixed(&g_days);
    c.verifier.verify = stub_verify; c.verifier.ctx = (void *)KEY;
    if (logging) c.log = g_sink;
    char err[200];
    return rv2_engine_create(&c, err, sizeof err);
}
#define CATALOGUE CFG("registry/medical_catalogue.json")
#define ACCEPT_POLICY FIX("policy_acceptance.json")
static inline rv2_engine *mk_engine(void) { return mk_engine_with(ACCEPT_POLICY, CATALOGUE, 1); }

/* Open a session. types = manifest stream types, declared = declared at open (both comma-separated). Stream ids 1..n. */
static inline rv2_session_result open_sess(rv2_engine *e, const char *cls, const char *types, const char *declared, int dev_pq, int up_pq) {
    static rv2_manifest m; rv2_session_req rq; rv2_decl d[RV2_MAX_DECL]; static char names[RV2_MAX_DECL][64]; char tmp[512]; size_t n = 0;
    rv2_session_result res;
    m = mk(cls, "SN-1", types, "2027-01-01", KEY);
    strcpy(tmp, declared);
    for (char *t = strtok(tmp, ","); t && n < RV2_MAX_DECL; t = strtok(NULL, ",")) { strcpy(names[n], t); d[n].stream_id = (uint32_t)n + 1; d[n].stream_type = names[n]; n++; }
    memset(&rq, 0, sizeof rq);
    rq.manifest = &m; rq.presented_cert_serial = "SN-1"; rq.device_pq = dev_pq; rq.upstream_pq = up_pq; rq.decls = d; rq.n_decls = n;
    rv2_open_session(e, &rq, &res);
    return res;
}

/* Mock gateway: executes escalations successfully, counts them. */
static int g_escalations;
static inline rv2_open_result gw_open(rv2_engine *e, uint64_t sid, uint32_t id, const char *type, rv2_initiator who) {
    rv2_open_result r; rv2_open_stream(e, sid, id, type, who, &r);
    if (r.action == RV2_ACT_ESCALATE) { g_escalations++; rv2_escalation_done(e, sid, 1); }
    return r;
}
#endif

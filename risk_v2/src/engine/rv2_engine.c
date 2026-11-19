#include "rv2_engine.h"
#include "rv2_platform.h"
#include "../core/rv2_json.h"
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NBUCKETS 256

typedef struct rv2_stream {
    uint32_t id; char type[64];
    rv2_horizon h; rv2_reversibility r; rv2_aggregation a;
    int entry_version; char registry_version[64];
    rv2_initiator opener; double open_days;
    rv2_eval ev; int undecided; rv2_mode mode; char reason[24];
    int unlabelled;                /* opened PQ-required because labelling failed; cleared if the registry later learns the type */
    struct rv2_stream *next;
} rv2_stream;

typedef struct rv2_pend {          /* Phase 7: stream parked until its unknown type is labelled */
    uint32_t id; char type[64]; rv2_initiator opener; struct rv2_pend *next;
} rv2_pend;

typedef struct rv2_session {
    uint64_t id; rv2_manifest manifest;
    int device_pq, upstream_pq;
    rv2_mode mode;                 /* committed: only ever goes up */
    int escalating; uint32_t trigger;
    rv2_stream *streams;
    rv2_pend *pend;
    rv2_wear wear;
    double key_since_days;         /* when the current key was installed (engine clock) */
    char ef_logged[8][64]; int n_ef_logged;   /* enrolled_for admissions already logged in this session (one line per type) */
    struct rv2_session *next;
} rv2_session;

struct rv2_engine {
    rv2_mutex *mu;
    rv2_clock clock; rv2_manifest_verifier verifier; rv2_log_fn log; void *log_ctx;
    rv2_escalate_fn escalate; void *escalate_ctx;
    int have_policy; rv2_policy policy; rv2_registry_holder reg; int test_mode; size_t max_pending;
    struct { char device[64], type[64]; } *ef; size_t nef, capef;   /* enrolled_for */
    uint64_t next_sid, seq, alerts;
    rv2_session *buckets[NBUCKETS];
};

/* ---- helpers (all called with the lock held) ---- */
static void elog(rv2_engine *e, const char *fmt, ...) {
    char body[900], line[1000]; va_list ap;
    va_start(ap, fmt); vsnprintf(body, sizeof body, fmt, ap); va_end(ap);
    snprintf(line, sizeof line, "rv2 seq=%llu t=%.5f %s", (unsigned long long)++e->seq, e->clock.days(e->clock.ctx), body);
    if (e->log) e->log(e->log_ctx, line);
}
static void alert(rv2_engine *e, const char *code, uint64_t sid, uint32_t stream, const char *type) {
    e->alerts++;
    elog(e, "ev=alert code=%s sess=%llu stream=%u type=%s", code, (unsigned long long)sid, stream, type ? type : "-");
}
static void wear_init(const rv2_engine *e, rv2_wear *w) {   /* v1 placeholders if no policy: 2^32 bytes, 2^20 records */
    if (e->have_policy) rv2_wear_init(w, e->policy.wear_bytes_limit, e->policy.wear_records_limit, e->policy.wear_request_fraction);
    else rv2_wear_init(w, RV2_WEAR_DEFAULT_BYTES, RV2_WEAR_DEFAULT_RECORDS, RV2_WEAR_DEFAULT_FRACTION);
}
static double now_days(rv2_engine *e) { return e->clock.days(e->clock.ctx); }
static double now_years(rv2_engine *e) { return e->have_policy ? rv2_clock_years(&e->clock, &e->policy) : 0.0; }
static rv2_session *find(rv2_engine *e, uint64_t sid) {
    for (rv2_session *s = e->buckets[sid % NBUCKETS]; s; s = s->next) if (s->id == sid) return s;
    return NULL;
}
static rv2_stream *find_stream(rv2_session *s, uint32_t id) {
    for (rv2_stream *t = s->streams; t; t = t->next) if (t->id == id) return t;
    return NULL;
}
static void unlink_stream(rv2_session *s, rv2_stream *t) {
    for (rv2_stream **p = &s->streams; *p; p = &(*p)->next) if (*p == t) { *p = t->next; free(t); return; }
}
static rv2_pend *find_pend(rv2_session *s, uint32_t id) {
    for (rv2_pend *p = s->pend; p; p = p->next) if (p->id == id) return p;
    return NULL;
}
static size_t count_pend(const rv2_session *s) { size_t n = 0; for (rv2_pend *p = s->pend; p; p = p->next) n++; return n; }
static void unlink_pend(rv2_session *s, rv2_pend *p) {
    for (rv2_pend **q = &s->pend; *q; q = &(*q)->next) if (*q == p) { *q = p->next; free(p); return; }
}
static rv2_mode target(const rv2_session *s) { return s->escalating ? RV2_MODE_PQ : s->mode; }
static int pq_possible(const rv2_session *s) { return s->device_pq && s->upstream_pq; }   /* both hops (FR-10) */
static const char *reg_version(rv2_engine *e) { return e->reg.cur ? e->reg.cur->version : "none"; }

static void evaluate(rv2_engine *e, rv2_stream *t, const char *reason) {
    strncpy(t->reason, reason, sizeof t->reason - 1);
    if (e->have_policy && rv2_evaluate(&e->policy, t->h, t->r, t->a, now_years(e), &t->ev) == 0) {
        t->undecided = 0;
        if (t->ev.mode == RV2_MODE_PQ) t->mode = RV2_MODE_PQ;   /* stream mode only rises */
    } else { t->undecided = 1; t->mode = RV2_MODE_PQ; }          /* NFR-6: cannot decide -> PQ required */
}
static void log_decision(rv2_engine *e, uint64_t sid, const rv2_stream *t, const char *ev, const char *action) {
    elog(e, "ev=%s sess=%llu stream=%u type=%s tier=%s L=%.6g f_now=%.6g f_nowL=%.6g p_q=%.6g q=%.6g rho=%.6g mode=%s action=%s reason=%s policy=%s registry=%s entry_v=%d%s",
         ev, (unsigned long long)sid, t->id, t->type, t->undecided ? "unknown" : rv2_tier_name(t->ev.tier), t->ev.L, t->ev.f_now, t->ev.f_now_l,
         t->ev.p_q, t->ev.q, t->ev.rho, rv2_mode_name(t->mode), action, t->reason,
         t->undecided ? "none" : t->ev.policy_version, t->registry_version, t->entry_version,
         (!t->undecided && t->ev.clamped) ? " clamped=1" : "");   /* the curve was evaluated past its last point (flat tail) */
}
static void refuse(rv2_engine *e, uint64_t sid, uint32_t id, const char *type, rv2_reason why, int do_alert, rv2_open_result *res, rv2_mode sm) {
    memset(res, 0, sizeof *res);
    res->action = RV2_ACT_REFUSE; res->reason = why; res->session_mode = sm; res->alert = do_alert;
    elog(e, "ev=stream_refused sess=%llu stream=%u type=%s reason_code=%s", (unsigned long long)sid, id, type ? type : "-", rv2_reason_name(why));
    if (do_alert) alert(e, rv2_reason_name(why), sid, id, type);
}

/* Creates the stream and decides it. unlabelled != 0: the type has no registry entry because labelling failed; the stream is
 * PQ-required with tier "unknown" (never Classical). */
static void admit(rv2_engine *e, rv2_session *s, uint32_t id, const char *type, rv2_initiator opener, const rv2_entry *ent,
                  int unlabelled, int initial, const char *reason, rv2_open_result *res) {
    rv2_stream *t = calloc(1, sizeof *t);
    if (!t) { refuse(e, s->id, id, type, RV2_REJ_BAD_SESSION, 1, res, target(s)); return; }
    t->id = id; strncpy(t->type, type, sizeof t->type - 1); t->opener = opener; t->open_days = now_days(e);
    snprintf(t->registry_version, sizeof t->registry_version, "%s", reg_version(e));
    if (ent) { t->h = ent->horizon; t->r = ent->reversibility; t->a = ent->aggregation; t->entry_version = ent->version; }
    if (unlabelled) { t->unlabelled = 1; t->undecided = 1; t->mode = RV2_MODE_PQ; strncpy(t->reason, reason, sizeof t->reason - 1); }
    else evaluate(e, t, reason);
    if (t->mode == RV2_MODE_PQ && !pq_possible(s)) {          /* FR-12: never silently run on Classical */
        free(t); refuse(e, s->id, id, type, RV2_REJ_PEER_CANNOT_PQ, 1, res, target(s)); return;
    }
    t->next = s->streams; s->streams = t;
    memset(res, 0, sizeof *res);
    res->stream_mode = t->mode;
    const char *act = "none";
    if (t->mode == RV2_MODE_PQ && s->mode == RV2_MODE_CLASSICAL) {
        if (initial) s->mode = RV2_MODE_PQ;                   /* starting mode, no escalation event */
        else if (!s->escalating) { s->escalating = 1; s->trigger = id; res->action = RV2_ACT_ESCALATE; act = "escalate"; }
    }
    res->session_mode = target(s);
    res->data_allowed = t->mode <= s->mode;
    log_decision(e, s->id, t, initial ? "session_stream" : "stream_open", act);
}

static int ef_has(rv2_engine *e, const char *dev, const char *type) {
    for (size_t i = 0; i < e->nef; i++) if (!strcmp(e->ef[i].device, dev) && !strcmp(e->ef[i].type, type)) return 1;
    return 0;
}
int rv2_key_age_due(rv2_engine *e, uint64_t sid) {
    int due = 0;
    if (!e) return 0;
    rv2_mutex_lock(e->mu);
    rv2_session *s = find(e, sid);
    if (s && e->have_policy && e->policy.wear_key_age_seconds > 0)
        due = (now_days(e) - s->key_since_days) * RV2_SECONDS_PER_DAY >= e->policy.wear_key_age_seconds - 0.001;   /* ms tolerance: the clock is a double of days */
    rv2_mutex_unlock(e->mu);
    return due;
}
int rv2_enrolled_for_add(rv2_engine *e, const char *dev, const char *type) {
    if (!e || !dev || !type || !dev[0] || !type[0] || strlen(dev) > 63 || strlen(type) > 63) return -1;
    int rc = 0;
    rv2_mutex_lock(e->mu);
    if (!ef_has(e, dev, type)) {
        if (e->nef == e->capef) {
            size_t nc = e->capef ? e->capef * 2 : 16;
            void *p = realloc(e->ef, nc * sizeof *e->ef);
            if (!p) rc = -1; else { e->ef = p; e->capef = nc; }
        }
        if (rc == 0) { snprintf(e->ef[e->nef].device, 64, "%s", dev); snprintf(e->ef[e->nef].type, 64, "%s", type); e->nef++;
                       elog(e, "ev=enrolled_for_added device=%s type=%s", dev, type); }
    }
    rv2_mutex_unlock(e->mu);
    return rc;
}
int rv2_enrolled_for_has(rv2_engine *e, const char *dev, const char *type) {
    int r; if (!e || !dev || !type) return 0;
    rv2_mutex_lock(e->mu); r = ef_has(e, dev, type); rv2_mutex_unlock(e->mu); return r;
}
size_t rv2_enrolled_for_count(rv2_engine *e) { size_t n; if (!e) return 0; rv2_mutex_lock(e->mu); n = e->nef; rv2_mutex_unlock(e->mu); return n; }
int rv2_enrolled_for_get(rv2_engine *e, size_t i, char *device, char *type) {   /* both buffers: >= 64 bytes */
    int ok = 0;
    if (!e || !device || !type) return -1;
    rv2_mutex_lock(e->mu);
    if (i < e->nef) { memcpy(device, e->ef[i].device, 64); memcpy(type, e->ef[i].type, 64); ok = 1; }
    rv2_mutex_unlock(e->mu);
    return ok ? 0 : -1;
}
int rv2_enrolled_for_load(rv2_engine *e, const char *path, char *err, size_t errlen) {
    char *txt; size_t len;
    if (!e || !path) return -1;
    if (rv2_read_file(path, &txt, &len) < 0) return 1;
    rv2_jnode *root = rv2_json_parse(txt, err, errlen); free(txt);
    if (!root) return -1;
    const rv2_jnode *arr = rv2_json_get(root, "enrolled_for");
    int rc = 0;
    if (root->t != J_OBJ || root->n != 1 || !arr || arr->t != J_ARR) { snprintf(err, errlen, "enrolled_for: expected {\"enrolled_for\": [...]}"); rc = -1; }
    for (size_t i = 0; rc == 0 && i < arr->n; i++) {
        const rv2_jnode *o = arr->kids[i], *d = o->t == J_OBJ ? rv2_json_get(o, "device") : NULL, *t = o->t == J_OBJ ? rv2_json_get(o, "type") : NULL;
        if (!d || !t || d->t != J_STR || t->t != J_STR || o->n != 2 || !d->str[0] || !t->str[0] || strlen(d->str) > 63 || strlen(t->str) > 63) { snprintf(err, errlen, "enrolled_for: entry %zu is not {device, type}", i); rc = -1; }
    }
    if (rc == 0) {
        rv2_mutex_lock(e->mu); e->nef = 0; rv2_mutex_unlock(e->mu);
        for (size_t i = 0; i < arr->n; i++) rv2_enrolled_for_add(e, rv2_json_get(arr->kids[i], "device")->str, rv2_json_get(arr->kids[i], "type")->str);
    }
    rv2_json_free(root);
    return rc;
}

/* Core of IF-2. `initial` = declared at session open (sets starting mode, never escalates). */
static void open_one(rv2_engine *e, rv2_session *s, uint32_t id, const char *type, rv2_initiator opener, int initial, rv2_open_result *res) {
    const rv2_entry *ent = NULL; int al = 0; rv2_reason r;
    if (!type || !type[0]) { refuse(e, s->id, id, "-", RV2_REJ_TYPE_UNDEFINED, 1, res, target(s)); return; }
    if (find_stream(s, id)) { refuse(e, s->id, id, type, RV2_REJ_STREAM_ID_IN_USE, 0, res, target(s)); return; }
    if (e->reg.cur) {
        r = rv2_lookup_stream(e->reg.cur, &s->manifest, s->manifest.device_class, type, opener, &ent, &al);
        if (r == RV2_REJ_TYPE_NOT_IN_MANIFEST && opener == RV2_INIT_DEVICE && ef_has(e, s->manifest.device_id, type) && s->manifest.n_types < RV2_MAX_MTYPES) {
            rv2_manifest m2 = s->manifest;                    /* admitted as if listed: the type was enrolled for this device (P1-3) */
            snprintf(m2.stream_types[m2.n_types++], sizeof m2.stream_types[0], "%s", type);
            ent = NULL; al = 0;
            r = rv2_lookup_stream(e->reg.cur, &m2, m2.device_class, type, opener, &ent, &al);
            if (r == RV2_OK) {
                int seen = 0;
                for (int i = 0; i < s->n_ef_logged; i++) if (!strcmp(s->ef_logged[i], type)) seen = 1;
                if (!seen) {
                    if (s->n_ef_logged < 8) snprintf(s->ef_logged[s->n_ef_logged++], sizeof s->ef_logged[0], "%s", type);
                    elog(e, "ev=admitted sess=%llu stream=%u type=%s admitted=enrolled_for device=%s", (unsigned long long)s->id, id, type, s->manifest.device_id);
                }
            }
        }
        if (r != RV2_OK) { refuse(e, s->id, id, type, r, 1, res, target(s)); return; }
        if (al) alert(e, "deprecated_type", s->id, id, type);
    }
    admit(e, s, id, type, opener, ent, 0, initial, initial ? "session_open" : "stream_open", res);
}

/* ---- lifecycle ---- */
rv2_engine *rv2_engine_create(const rv2_engine_cfg *cfg, char *err, size_t errlen) {
    rv2_engine *e = calloc(1, sizeof *e);
    char m[300] = "";
    if (err && errlen) err[0] = 0;
    if (!e || !(e->mu = rv2_mutex_new())) { free(e); return NULL; }
    e->clock = cfg->clock.days ? cfg->clock : rv2_clock_system();
    e->verifier = cfg->verifier; e->log = cfg->log; e->log_ctx = cfg->log_ctx; e->escalate = cfg->escalate; e->escalate_ctx = cfg->escalate_ctx; e->test_mode = cfg->test_mode; e->next_sid = 1;
    e->max_pending = (cfg->max_pending && cfg->max_pending < RV2_MAX_PENDING) ? cfg->max_pending : RV2_MAX_PENDING;
    if (cfg->policy_path && !rv2_policy_load(cfg->policy_path, &e->policy, m, sizeof m)) {
        if (rv2_policy_check_span(&e->policy, rv2_clock_years(&e->clock, &e->policy), m, sizeof m) == 0) e->have_policy = 1;
        else if (err) snprintf(err, errlen, "%s", m);
    }
    else if (err) snprintf(err, errlen, "%s", m[0] ? m : "no policy path");
    rv2_registry_holder_reload(&e->reg, cfg->registry_path ? cfg->registry_path : "", e->test_mode, floor(now_days(e)), m, sizeof m);
    if (!e->reg.cur && err && !err[0]) snprintf(err, errlen, "%s", m);
    if (e->have_policy && e->policy.warnings[0]) elog(e, "ev=policy_warning text=%s", e->policy.warnings);
    elog(e, "ev=engine_start decidable=%d policy=%s registry=%s", e->have_policy && e->reg.cur != NULL, e->have_policy ? e->policy.version : "none", reg_version(e));
    return e;
}
void rv2_engine_destroy(rv2_engine *e) {
    if (!e) return;
    for (int b = 0; b < NBUCKETS; b++)
        for (rv2_session *s = e->buckets[b], *n; s; s = n) { n = s->next; while (s->streams) unlink_stream(s, s->streams); while (s->pend) unlink_pend(s, s->pend); free(s); }
    rv2_registry_holder_free(&e->reg);
    free(e->ef);
    rv2_mutex_free(e->mu); free(e);
}
double rv2_engine_tick_hours(rv2_engine *e) {
    double h = 0;
    if (!e) return 0;
    rv2_mutex_lock(e->mu); if (e->have_policy) h = e->policy.calendar_tick_hours; rv2_mutex_unlock(e->mu);
    return h;
}
int rv2_engine_decidable(const rv2_engine *e) { return e && e->have_policy && e->reg.cur; }
uint64_t rv2_alert_count(rv2_engine *e) { if (!e) return 0; rv2_mutex_lock(e->mu); uint64_t a = e->alerts; rv2_mutex_unlock(e->mu); return a; }

int rv2_open_session(rv2_engine *e, const rv2_session_req *req, rv2_session_result *res) {
    if (!e || !req || !res || !req->manifest || req->n_decls > RV2_MAX_DECL || (req->n_decls && !req->decls)) return -1;
    memset(res, 0, sizeof *res);
    rv2_mutex_lock(e->mu);
    int al;
    res->reason = rv2_manifest_check(req->manifest, &e->verifier, req->presented_cert_serial, floor(now_days(e)), &al);
    if (res->reason != RV2_OK) {
        elog(e, "ev=session_refused device=%s reason_code=%s", req->manifest->device_id, rv2_reason_name(res->reason));
        alert(e, rv2_reason_name(res->reason), 0, 0, NULL);
        rv2_mutex_unlock(e->mu); return 0;
    }
    rv2_session *s = calloc(1, sizeof *s);
    if (!s) { rv2_mutex_unlock(e->mu); return -1; }
    wear_init(e, &s->wear);
    s->key_since_days = now_days(e);
    if (req->start_pq) s->mode = RV2_MODE_PQ;
    s->id = e->next_sid++; s->manifest = *req->manifest; s->device_pq = req->device_pq; s->upstream_pq = req->upstream_pq;
    s->next = e->buckets[s->id % NBUCKETS]; e->buckets[s->id % NBUCKETS] = s;
    elog(e, "ev=session_open sess=%llu device=%s class=%s device_pq=%d upstream_pq=%d", (unsigned long long)s->id, s->manifest.device_id, s->manifest.device_class, s->device_pq, s->upstream_pq);
    for (size_t i = 0; i < req->n_decls; i++) open_one(e, s, req->decls[i].stream_id, req->decls[i].stream_type, RV2_INIT_DEVICE, 1, &res->streams[i]);
    res->session_id = s->id; res->session_mode = target(s);
    for (size_t i = 0; i < req->n_decls; i++) { res->streams[i].session_mode = s->mode; res->streams[i].data_allowed = res->streams[i].action != RV2_ACT_REFUSE; }
    rv2_mutex_unlock(e->mu);
    return 0;
}

/* IF-4 tail shared by every open path: runs the escalate callback outside the lock. */
static void run_escalation(rv2_engine *e, uint64_t sid, uint32_t id, const char *why, rv2_open_result *res) {
    if (res->action == RV2_ACT_ESCALATE && e->escalate) {
        int ok = e->escalate(e->escalate_ctx, sid, id, why) == 0;
        rv2_escalation_done(e, sid, ok);
        if (ok) { res->data_allowed = 1; res->session_mode = RV2_MODE_PQ; }
        else { res->action = RV2_ACT_REFUSE; res->reason = RV2_REJ_ESCALATION_FAILED; res->alert = 1; }
    }
}

int rv2_open_stream_ex(rv2_engine *e, uint64_t sid, uint32_t id, const char *type, rv2_initiator opener, int allow_pending, rv2_open_result *res) {
    if (!res) return -1;
    memset(res, 0, sizeof *res); res->action = RV2_ACT_REFUSE; res->reason = RV2_REJ_BAD_SESSION;
    if (!e || (opener != RV2_INIT_DEVICE && opener != RV2_INIT_SERVER)) return -1;
    rv2_mutex_lock(e->mu);
    rv2_session *s = find(e, sid);
    if (!s) refuse(e, sid, id, type, RV2_REJ_BAD_SESSION, 0, res, RV2_MODE_CLASSICAL);
    else if (allow_pending && opener == RV2_INIT_DEVICE && type && type[0] && e->reg.cur && !find_stream(s, id) && !find_pend(s, id) &&
             (allow_pending == RV2_PENDING_DECLARED_UNDEFINED || !rv2_registry_find(e->reg.cur, type)) && count_pend(s) < e->max_pending) {
        rv2_pend *p = calloc(1, sizeof *p);
        if (!p) refuse(e, sid, id, type, RV2_REJ_BAD_SESSION, 1, res, target(s));
        else {
            p->id = id; strncpy(p->type, type, sizeof p->type - 1); p->opener = opener; p->next = s->pend; s->pend = p;
            memset(res, 0, sizeof *res);
            res->action = RV2_ACT_PENDING_LABEL; res->stream_mode = RV2_MODE_PQ; res->session_mode = target(s); res->data_allowed = 0; res->alert = 1;
            elog(e, "ev=stream_pending sess=%llu stream=%u type=%s", (unsigned long long)sid, id, type);
            alert(e, "unknown_type_pending", sid, id, type);
        }
    } else open_one(e, s, id, type, opener, 0, res);
    rv2_mutex_unlock(e->mu);
    run_escalation(e, sid, id, "stream_open", res);
    return 0;
}
int rv2_open_stream(rv2_engine *e, uint64_t sid, uint32_t id, const char *type, rv2_initiator opener, rv2_open_result *res) {
    return rv2_open_stream_ex(e, sid, id, type, opener, 0, res);
}

int rv2_resolve_pending(rv2_engine *e, uint64_t sid, uint32_t id, rv2_open_result *res) {
    if (!res) return -1;
    memset(res, 0, sizeof *res); res->action = RV2_ACT_REFUSE; res->reason = RV2_REJ_BAD_SESSION;
    if (!e) return -1;
    int rc = 0;
    rv2_mutex_lock(e->mu);
    rv2_session *s = find(e, sid); rv2_pend *p = s ? find_pend(s, id) : NULL;
    if (!p) rc = -1;
    else {
        const rv2_entry *ent = e->reg.cur ? rv2_registry_find(e->reg.cur, p->type) : NULL;
        char type[64]; rv2_initiator opener = p->opener;
        snprintf(type, sizeof type, "%s", p->type);
        if (!ent) rc = -2;                                       /* still unknown: stays parked */
        else {
            unlink_pend(s, p);
            alert(e, "unlisted_type_enrolled", sid, id, type);   /* manifest exemption used: the manifest should be re-issued */
            if (ent->status == RV2_ST_WITHDRAWN) refuse(e, sid, id, type, RV2_REJ_TYPE_WITHDRAWN, 1, res, target(s));
            else if (!rv2_entry_class_allowed(ent, s->manifest.device_class)) refuse(e, sid, id, type, RV2_REJ_TYPE_NOT_ALLOWED_FOR_CLASS, 1, res, target(s));
            else if (ent->initiator != RV2_INIT_EITHER && ent->initiator != opener) refuse(e, sid, id, type, RV2_REJ_WRONG_INITIATOR, 1, res, target(s));
            else admit(e, s, id, type, opener, ent, 0, 0, "label_ready", res);
        }
    }
    rv2_mutex_unlock(e->mu);
    if (rc == 0) run_escalation(e, sid, id, "label_ready", res);
    return rc;
}

int rv2_fail_pending(rv2_engine *e, uint64_t sid, uint32_t id, rv2_open_result *res) {
    if (!res) return -1;
    memset(res, 0, sizeof *res); res->action = RV2_ACT_REFUSE; res->reason = RV2_REJ_BAD_SESSION;
    if (!e) return -1;
    int rc = 0;
    rv2_mutex_lock(e->mu);
    rv2_session *s = find(e, sid); rv2_pend *p = s ? find_pend(s, id) : NULL;
    if (!p) rc = -1;
    else {
        char type[64]; rv2_initiator opener = p->opener;
        snprintf(type, sizeof type, "%s", p->type);
        unlink_pend(s, p);
        alert(e, "label_failed", sid, id, type);
        admit(e, s, id, type, opener, NULL, 1, 0, "label_failed", res);
    }
    rv2_mutex_unlock(e->mu);
    if (rc == 0) run_escalation(e, sid, id, "label_failed", res);
    return rc;
}

int rv2_session_device_class(rv2_engine *e, uint64_t sid, char *out, size_t cap) {
    int rc = -1;
    if (!e || !out || !cap) return -1;
    rv2_mutex_lock(e->mu);
    rv2_session *s = find(e, sid);
    if (s && strlen(s->manifest.device_class) < cap) { strcpy(out, s->manifest.device_class); rc = 0; }
    rv2_mutex_unlock(e->mu);
    return rc;
}

int rv2_close_stream(rv2_engine *e, uint64_t sid, uint32_t id) {
    int rc = -1;
    if (!e) return -1;
    rv2_mutex_lock(e->mu);
    rv2_session *s = find(e, sid); rv2_stream *t = s ? find_stream(s, id) : NULL;
    if (t) { elog(e, "ev=stream_close sess=%llu stream=%u type=%s session_mode=%s", (unsigned long long)sid, id, t->type, rv2_mode_name(s->mode)); unlink_stream(s, t); rc = 0; }
    else if (s && find_pend(s, id)) { elog(e, "ev=stream_close sess=%llu stream=%u type=%s pending=1", (unsigned long long)sid, id, find_pend(s, id)->type); unlink_pend(s, find_pend(s, id)); rc = 0; }
    rv2_mutex_unlock(e->mu);
    return rc;
}
int rv2_close_session(rv2_engine *e, uint64_t sid) {
    int rc = -1;
    if (!e) return -1;
    rv2_mutex_lock(e->mu);
    for (rv2_session **p = &e->buckets[sid % NBUCKETS]; *p; p = &(*p)->next)
        if ((*p)->id == sid) {
            rv2_session *s = *p; *p = s->next;
            while (s->streams) unlink_stream(s, s->streams);
            while (s->pend) unlink_pend(s, s->pend);
            free(s); elog(e, "ev=session_close sess=%llu", (unsigned long long)sid); rc = 0; break;
        }
    rv2_mutex_unlock(e->mu);
    return rc;
}

int rv2_escalation_done(rv2_engine *e, uint64_t sid, int ok) {
    int rc = -1;
    if (!e) return -1;
    rv2_mutex_lock(e->mu);
    rv2_session *s = find(e, sid);
    if (s && s->escalating) {
        s->escalating = 0; rc = 0;
        if (ok) { s->mode = RV2_MODE_PQ; elog(e, "ev=escalation_done sess=%llu ok=1 trigger=%u session_mode=pq", (unsigned long long)sid, s->trigger); }
        else {
            elog(e, "ev=escalation_done sess=%llu ok=0 trigger=%u session_mode=%s", (unsigned long long)sid, s->trigger, rv2_mode_name(s->mode));
            alert(e, "escalation_failed", sid, s->trigger, NULL);
            for (rv2_stream *t = s->streams, *n; t; t = n) {      /* streams that needed PQ are refused, others continue */
                n = t->next;
                if (t->mode == RV2_MODE_PQ && s->mode == RV2_MODE_CLASSICAL) { elog(e, "ev=stream_refused sess=%llu stream=%u type=%s reason_code=escalation_failed", (unsigned long long)sid, t->id, t->type); unlink_stream(s, t); }
            }
        }
    }
    rv2_mutex_unlock(e->mu);
    return rc;
}

int rv2_stream_data_allowed(rv2_engine *e, uint64_t sid, uint32_t id) {
    int rc = -1;
    if (!e) return -1;
    rv2_mutex_lock(e->mu);
    rv2_session *s = find(e, sid); rv2_stream *t = s ? find_stream(s, id) : NULL;
    if (t) rc = t->mode <= s->mode;
    rv2_mutex_unlock(e->mu);
    return rc;
}
int rv2_session_mode(rv2_engine *e, uint64_t sid, rv2_mode *m) {
    int rc = -1;
    if (!e || !m) return -1;
    rv2_mutex_lock(e->mu);
    rv2_session *s = find(e, sid);
    if (s) { *m = s->mode; rc = 0; }
    rv2_mutex_unlock(e->mu);
    return rc;
}
int rv2_query_stream(rv2_engine *e, uint64_t sid, uint32_t id, rv2_explanation *out) {
    int rc = -1;
    if (!e || !out) return -1;
    rv2_mutex_lock(e->mu);
    rv2_session *s = find(e, sid); rv2_stream *t = s ? find_stream(s, id) : NULL;
    if (t) {
        memset(out, 0, sizeof *out);
        memcpy(out->stream_type, t->type, sizeof out->stream_type); out->horizon = t->h; out->reversibility = t->r; out->aggregation = t->a;
        out->entry_version = t->entry_version; memcpy(out->registry_version, t->registry_version, sizeof out->registry_version);
        out->eval = t->ev; out->undecided = t->undecided; out->stream_mode = t->mode; memcpy(out->reason, t->reason, sizeof out->reason); rc = 0;
    }
    rv2_mutex_unlock(e->mu);
    return rc;
}

/* ---- re-evaluation: only ever raises ---- */
static int emit(rv2_event *ev, size_t cap, int n, rv2_ev_kind k, uint64_t sid, uint32_t stream, const char *reason, rv2_reason why) {
    if ((size_t)n < cap) { memset(&ev[n], 0, sizeof ev[n]); ev[n].kind = k; ev[n].session_id = sid; ev[n].stream_id = stream; ev[n].refuse = why; snprintf(ev[n].reason, sizeof ev[n].reason, "%s", reason); }
    return n + 1;   /* count may exceed cap; callers size cap generously */
}
static int reevaluate(rv2_engine *e, const char *reason, rv2_event *ev, size_t cap) {
    int n = 0;
    for (int b = 0; b < NBUCKETS; b++)
        for (rv2_session *s = e->buckets[b]; s; s = s->next) {
            size_t ns = 0; for (rv2_stream *c = s->streams; c; c = c->next) ns++;
            if (cap - (size_t)n < ns) { if (ns) elog(e, "ev=reeval_truncated sess=%llu reason=%s", (unsigned long long)s->id, reason); continue; }   /* not enough event room: retry next tick */
            for (rv2_stream *t = s->streams, *nx; t; t = nx) {
                nx = t->next;
                const rv2_entry *ent = e->reg.cur ? rv2_registry_find(e->reg.cur, t->type) : NULL;
                if (t->unlabelled && !ent) continue;                /* labelling failed and still no entry: stays PQ-required */
                if (ent && t->unlabelled) t->unlabelled = 0;        /* the registry learned the type: from now on rho decides (mode only rises) */
                if (ent && ent->status != RV2_ST_WITHDRAWN) {      /* withdrawn/missing: keep last evaluation (NFR-6) */
                    t->h = ent->horizon; t->r = ent->reversibility; t->a = ent->aggregation; t->entry_version = ent->version;
                    snprintf(t->registry_version, sizeof t->registry_version, "%s", reg_version(e));
                }
                rv2_mode before = t->mode;
                evaluate(e, t, reason);
                if (t->mode == before) continue;                  /* log only decisions that change something */
                if (s->mode == RV2_MODE_CLASSICAL && !pq_possible(s)) {
                    log_decision(e, s->id, t, "reeval", "refuse"); alert(e, "peer_cannot_pq", s->id, t->id, t->type);
                    n = emit(ev, cap, n, RV2_EV_STREAM_CLOSED, s->id, t->id, reason, RV2_REJ_PEER_CANNOT_PQ);
                    unlink_stream(s, t); continue;
                }
                if (s->mode == RV2_MODE_CLASSICAL && !s->escalating) {
                    s->escalating = 1; s->trigger = t->id;
                    log_decision(e, s->id, t, "reeval", "escalate");
                    n = emit(ev, cap, n, RV2_EV_ESCALATE, s->id, t->id, reason, RV2_OK);
                } else log_decision(e, s->id, t, "reeval", "none");
            }
        }
    return n;
}
static size_t count_streams(rv2_engine *e) {
    size_t n = 0;
    for (int b = 0; b < NBUCKETS; b++) for (rv2_session *s = e->buckets[b]; s; s = s->next) for (rv2_stream *t = s->streams; t; t = t->next) n++;
    return n;
}
/* After the lock is released: run the IF-4 callback for each escalation event, then copy events out. */
static int finish_events(rv2_engine *e, rv2_event *tmp, int n, rv2_event *out, size_t cap) {
    for (int i = 0; i < n && e->escalate; i++) {
        if (tmp[i].kind != RV2_EV_ESCALATE) continue;
        int ok = e->escalate(e->escalate_ctx, tmp[i].session_id, tmp[i].stream_id, tmp[i].reason) == 0;
        rv2_escalation_done(e, tmp[i].session_id, ok);
        if (ok) tmp[i].handled = 1; else { tmp[i].kind = RV2_EV_STREAM_CLOSED; tmp[i].refuse = RV2_REJ_ESCALATION_FAILED; }
    }
    for (int i = 0; out && i < n && (size_t)i < cap; i++) out[i] = tmp[i];
    free(tmp);
    return n;
}
int rv2_tick(rv2_engine *e, rv2_event *ev, size_t cap) {
    if (!e) return -1;
    rv2_mutex_lock(e->mu);
    size_t tcap = e->escalate ? count_streams(e) : (ev ? cap : 0);
    rv2_event *tmp = calloc(tcap + 1, sizeof *tmp);
    int n = (e->have_policy && tmp) ? reevaluate(e, "calendar_tick", tmp, tcap) : 0;
    rv2_mutex_unlock(e->mu);
    return tmp ? finish_events(e, tmp, n, ev, cap) : -1;
}
int rv2_reload(rv2_engine *e, const char *pol, const char *reg, rv2_event *ev, size_t cap, char *err, size_t errlen) {
    if (!e) return -1;
    rv2_policy np; rv2_registry *nr = NULL;
    rv2_mutex_lock(e->mu);
    if (pol && (rv2_policy_load(pol, &np, err, errlen) || rv2_policy_check_span(&np, rv2_clock_years(&e->clock, &np), err, errlen))) { elog(e, "ev=reload_failed what=policy"); rv2_mutex_unlock(e->mu); return -1; }
    if (reg) {
        nr = calloc(1, sizeof *nr);
        if (!nr || rv2_registry_load(reg, e->test_mode, floor(now_days(e)), nr, err, errlen)) { free(nr); elog(e, "ev=reload_failed what=registry"); rv2_mutex_unlock(e->mu); return -1; }
    }
    if (pol) { e->policy = np; e->have_policy = 1; if (np.warnings[0]) elog(e, "ev=policy_warning text=%s", np.warnings); }
    if (nr) { if (e->reg.cur) { rv2_registry_free(e->reg.cur); free(e->reg.cur); } e->reg.cur = nr; }
    if (pol)   /* new wear limits apply to existing sessions' counters */
        for (int b = 0; b < NBUCKETS; b++) for (rv2_session *s = e->buckets[b]; s; s = s->next) {
            rv2_wear fresh; wear_init(e, &fresh);
            s->wear.bytes_limit = fresh.bytes_limit; s->wear.records_limit = fresh.records_limit; s->wear.bytes_req = fresh.bytes_req; s->wear.records_req = fresh.records_req;
        }
    elog(e, "ev=reload_ok policy=%s registry=%s", e->have_policy ? e->policy.version : "none", reg_version(e));
    size_t tcap = e->escalate ? count_streams(e) : (ev ? cap : 0);
    rv2_event *tmp = calloc(tcap + 1, sizeof *tmp);
    int n = tmp ? reevaluate(e, "policy_reload", tmp, tcap) : 0;
    rv2_mutex_unlock(e->mu);
    return tmp ? finish_events(e, tmp, n, ev, cap) : -1;
}

int rv2_set_capability(rv2_engine *e, uint64_t sid, rv2_hop hop, int can_pq) {
    int rc = -1;
    if (!e || (hop != RV2_HOP_DEVICE && hop != RV2_HOP_UPSTREAM)) return -1;
    rv2_mutex_lock(e->mu);
    rv2_session *s = find(e, sid);
    if (s) {
        if (hop == RV2_HOP_DEVICE) s->device_pq = !!can_pq; else s->upstream_pq = !!can_pq;
        elog(e, "ev=capability sess=%llu hop=%s can_pq=%d", (unsigned long long)sid, hop == RV2_HOP_DEVICE ? "device" : "upstream", !!can_pq);
        rc = 0;
    }
    rv2_mutex_unlock(e->mu);
    return rc;
}

int rv2_account_traffic(rv2_engine *e, uint64_t sid, uint64_t bytes, uint64_t records, rv2_wear_report *out) {
    int rc = -1;
    if (!e || !out) return -1;
    rv2_mutex_lock(e->mu);
    rv2_session *s = find(e, sid);
    if (s) {
        out->state = rv2_wear_add(&s->wear, bytes, records);
        out->bytes = s->wear.bytes; out->records = s->wear.records; out->fresh_exchange = e->have_policy ? e->policy.wear_rekey_fresh_exchange : 0;
        if (out->state == RV2_WEAR_REQUEST) elog(e, "ev=rekey_request sess=%llu bytes=%llu records=%llu fresh_exchange=%d session_mode=%s", (unsigned long long)sid,
                                                 (unsigned long long)out->bytes, (unsigned long long)out->records, out->fresh_exchange, rv2_mode_name(s->mode));
        if (out->state == RV2_WEAR_AT_LIMIT) elog(e, "ev=wear_limit sess=%llu", (unsigned long long)sid);
        rc = 0;
    }
    rv2_mutex_unlock(e->mu);
    return rc;
}
int rv2_notify_rekeyed(rv2_engine *e, uint64_t sid) {
    int rc = -1;
    if (!e) return -1;
    rv2_mutex_lock(e->mu);
    rv2_session *s = find(e, sid);
    if (s) { rv2_wear_reset(&s->wear); s->key_since_days = now_days(e); elog(e, "ev=rekeyed sess=%llu session_mode=%s", (unsigned long long)sid, rv2_mode_name(s->mode)); rc = 0; }   /* mode untouched */
    rv2_mutex_unlock(e->mu);
    return rc;
}

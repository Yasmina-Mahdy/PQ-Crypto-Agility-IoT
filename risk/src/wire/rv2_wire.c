#include "rv2_wire.h"
#include <stdio.h>
#include <string.h>

static uint32_t get32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* ---- gateway side ---- */
void rv2_wire_init(rv2_wire *w, rv2_engine *eng, uint64_t sid, rv2_peer_role peer, rv2_wire_escalate_fn esc, void *ctx) {
    memset(w, 0, sizeof *w);
    w->held_timeout_ms = RV2_WIRE_HELD_TIMEOUT_MS; w->label_timeout_ms = RV2_WIRE_LABEL_TIMEOUT_MS;
    w->eng = eng; w->sid = sid; w->peer = peer; w->escalate = esc; w->escalate_ctx = ctx;
    w->max_pending = RV2_MAX_PENDING;
}
void rv2_wire_set_max_pending(rv2_wire *w, size_t n) { if (w && n >= 1 && n <= RV2_MAX_PENDING) w->max_pending = n; }
static rv2_wire_slot *slot_of(rv2_wire *w, uint32_t id) {
    for (size_t i = 0; i < RV2_WIRE_MAX_STREAMS; i++) if (w->slots[i].state && w->slots[i].id == id) return &w->slots[i];
    return NULL;
}
static rv2_wire_slot *slot_free(rv2_wire *w) {
    for (size_t i = 0; i < RV2_WIRE_MAX_STREAMS; i++) if (!w->slots[i].state) return &w->slots[i];
    return NULL;
}
static void queue(rv2_wire *w, size_t n) { /* n = bytes already written at out[n_out]; 0 = could not build */ 
    if (!n) { w->fatal = 1; return; }
    w->out_len[w->n_out++] = n;
}
static uint8_t *next_out(rv2_wire *w) {
    if (w->n_out >= RV2_WIRE_OUT_MAX) { w->fatal = 1; static uint8_t sink[RV2_WIRE_CTL_MAX]; return sink; }
    return w->out[w->n_out];
}
static void reply_accept(rv2_wire *w, uint32_t id) { uint8_t *o = next_out(w); if (w->n_out < RV2_WIRE_OUT_MAX) queue(w, rv2_wire_build_accept(o, RV2_WIRE_CTL_MAX, id)); }
static void reply_refuse(rv2_wire *w, uint32_t id, uint8_t why) { uint8_t *o = next_out(w); w->refused++; if (w->n_out < RV2_WIRE_OUT_MAX) queue(w, rv2_wire_build_refuse(o, RV2_WIRE_CTL_MAX, id, why)); }

static uint8_t map_reason(rv2_reason r) {
    switch (r) {
    case RV2_REJ_TYPE_UNDEFINED: return RV2_WR_TYPE_UNDEFINED; case RV2_REJ_TYPE_WITHDRAWN: return RV2_WR_TYPE_WITHDRAWN;
    case RV2_REJ_TYPE_NOT_IN_MANIFEST: return RV2_WR_NOT_IN_MANIFEST; case RV2_REJ_TYPE_NOT_ALLOWED_FOR_CLASS: return RV2_WR_NOT_ALLOWED_FOR_CLASS;
    case RV2_REJ_WRONG_INITIATOR: return RV2_WR_WRONG_INITIATOR; case RV2_REJ_PEER_CANNOT_PQ: return RV2_WR_PEER_CANNOT_PQ;
    case RV2_REJ_STREAM_ID_IN_USE: return RV2_WR_STREAM_ID_IN_USE; case RV2_REJ_ESCALATION_FAILED: return RV2_WR_ESCALATION_FAILED;
    default: return RV2_WR_BAD_SESSION;
    }
}

/* Release held streams the engine now allows (after a successful escalation). */
static void release_held(rv2_wire *w) {
    for (size_t i = 0; i < RV2_WIRE_MAX_STREAMS; i++)
        if (w->slots[i].state == 2 && rv2_stream_data_allowed(w->eng, w->sid, w->slots[i].id) == 1) { w->slots[i].state = 1; reply_accept(w, w->slots[i].id); }
}

int rv2_wire_escalation_finished(rv2_wire *w, int ok, uint64_t now_ms) {
    (void)now_ms;
    if (!w || !w->escalating) return -1;
    w->escalating = 0;
    rv2_escalation_done(w->eng, w->sid, ok);
    if (ok) { release_held(w); return 0; }
    /* Failure rule: nothing is half-switched, so the whole session is closed; the streams that needed PQ are refused first. */
    for (size_t i = 0; i < RV2_WIRE_MAX_STREAMS; i++)
        if (w->slots[i].state == 2 && rv2_stream_data_allowed(w->eng, w->sid, w->slots[i].id) == -1) { reply_refuse(w, w->slots[i].id, RV2_WR_ESCALATION_FAILED); w->slots[i].state = 0; }
    w->fatal = 1;
    return 0;
}

/* Shared by a normal OPEN and by a parked stream that has just been decided. */
static void apply_open(rv2_wire *w, rv2_wire_slot *sl, uint32_t id, const rv2_open_result *r, uint64_t now) {
    if (r->action == RV2_ACT_REFUSE) { sl->state = 0; reply_refuse(w, id, map_reason(r->reason)); return; }
    sl->held_since_ms = now;
    if (r->action == RV2_ACT_NONE && r->data_allowed) { sl->state = 1; reply_accept(w, id); return; }
    sl->state = 2;                                                    /* held until the session is PQ */
    if (r->action != RV2_ACT_ESCALATE) return;                         /* another escalation is already running */
    w->escalating = 1;
    int rc = w->escalate ? w->escalate(w->escalate_ctx, id) : 1;
    if (rc == 0) rv2_wire_escalation_finished(w, 1, now);
    else if (rc != 2) rv2_wire_escalation_finished(w, 0, now);        /* 2 = async: finished later */
}

static void handle_open(rv2_wire *w, const uint8_t *p, size_t len, uint64_t now) {
    uint32_t id = len >= 5 ? get32(p + 1) : 0;
    if (len < 5) { w->fatal = 1; return; }                           /* cannot even name the stream */
    rv2_wire_ctl c;
    if (rv2_wire_ctl_parse(p, len, &c)) { w->malformed++; reply_refuse(w, id, RV2_WR_MALFORMED); return; }
    if (id == 0) { reply_refuse(w, 0, RV2_WR_BAD_STREAM_ID); return; }
    if (((id & RV2_STREAM_SERVER_BIT) != 0) != (c.initiator_server != 0)) { reply_refuse(w, id, RV2_WR_BAD_STREAM_ID); return; }
    if (c.initiator_server != (w->peer == RV2_PEER_SERVER)) { reply_refuse(w, id, RV2_WR_WRONG_INITIATOR); return; }
    if (slot_of(w, id)) { reply_refuse(w, id, RV2_WR_STREAM_ID_IN_USE); return; }
    rv2_wire_slot *sl = slot_free(w);
    if (!sl) { reply_refuse(w, id, RV2_WR_TABLE_FULL); return; }
    rv2_open_result r;
    if (c.declared_undefined && w->peer != RV2_PEER_DEVICE) { reply_refuse(w, id, RV2_WR_TYPE_UNDEFINED); return; }   /* only a device declares "undefined" */
    int allow = c.declared_undefined ? RV2_PENDING_DECLARED_UNDEFINED : 0;   /* only "undefined" triggers labelling */
    if (allow) { size_t np = 0; for (size_t i = 0; i < RV2_MAX_PENDING; i++) np += w->pend[i].used; if (np >= w->max_pending) { reply_refuse(w, id, RV2_WR_TABLE_FULL); return; } }
    if (rv2_open_stream_ex(w->eng, w->sid, id, c.type, c.initiator_server ? RV2_INIT_SERVER : RV2_INIT_DEVICE, allow, &r) != 0) { reply_refuse(w, id, RV2_WR_BAD_SESSION); return; }
    sl->id = id;
    if (r.action == RV2_ACT_PENDING_LABEL) {
        for (size_t i = 0; i < RV2_MAX_PENDING; i++)
            if (!w->pend[i].used) {
                rv2_wire_pending *pp = &w->pend[i]; memset(pp, 0, sizeof *pp);
                pp->used = 1; pp->id = id; memcpy(pp->type, c.type, sizeof pp->type); pp->desc = c.desc;
                rv2_session_device_class(w->eng, w->sid, pp->device_class, sizeof pp->device_class);
                sl->state = 3; sl->held_since_ms = now;                         /* held: no ACCEPT, no data, until the label is ready or fails */
                rv2_wire_label_ready(w, id, now);                                /* the registry may know the name already: then rho decides now, no JEV */
                return;
            }
        w->fatal = 1; return;                                                    /* cannot happen: the engine caps parked streams the same way */
    }
    apply_open(w, sl, id, &r, now);
}

static void drop_pend(rv2_wire *w, uint32_t id) {
    for (size_t i = 0; i < RV2_MAX_PENDING; i++) if (w->pend[i].used && w->pend[i].id == id) memset(&w->pend[i], 0, sizeof w->pend[i]);
}
size_t rv2_wire_pending_count(const rv2_wire *w) {
    size_t n = 0; for (size_t i = 0; w && i < RV2_MAX_PENDING; i++) n += w->pend[i].used; return n;
}
rv2_wire_pending *rv2_wire_pending_get(rv2_wire *w, size_t k) {
    for (size_t i = 0; w && i < RV2_MAX_PENDING; i++) if (w->pend[i].used && k-- == 0) return &w->pend[i];
    return NULL;
}
void rv2_wire_set_timeouts(rv2_wire *w, uint64_t held_ms, uint64_t label_ms) { if (w) { w->held_timeout_ms = held_ms; w->label_timeout_ms = label_ms; } }
static void refuse_parked(rv2_wire *w, rv2_wire_slot *sl, uint32_t id, uint8_t why) {
    drop_pend(w, id);
    rv2_close_stream(w->eng, w->sid, id);                     /* drops the engine's parked stream */
    sl->state = 0; reply_refuse(w, id, why);
}
int rv2_wire_label_failed(rv2_wire *w, uint32_t id, uint64_t now) {
    rv2_wire_slot *sl = w ? slot_of(w, id) : NULL;
    (void)now;
    if (!sl || sl->state != 3) return -1;
    refuse_parked(w, sl, id, RV2_WR_LABEL_FAILED);            /* never established: no data ever flowed on it */
    return 0;
}
int rv2_wire_label_refuse(rv2_wire *w, uint32_t id) {
    rv2_wire_slot *sl = w ? slot_of(w, id) : NULL;
    if (!sl || sl->state != 3) return -1;
    refuse_parked(w, sl, id, RV2_WR_LABEL_UNAVAILABLE);
    return 0;
}
int rv2_wire_label_pq_for_now(rv2_wire *w, uint32_t id, uint64_t now) {
    rv2_wire_slot *sl = w ? slot_of(w, id) : NULL; rv2_open_result r;
    if (!sl || sl->state != 3) return -1;
    drop_pend(w, id);
    if (rv2_fail_pending(w->eng, w->sid, id, &r) != 0) { sl->state = 0; reply_refuse(w, id, RV2_WR_BAD_SESSION); return 0; }
    apply_open(w, sl, id, &r, now);                           /* PQ-required: escalates a Classical session, refused only if a hop cannot do PQ */
    return 0;
}
int rv2_wire_label_retry(rv2_wire *w, uint32_t id, uint64_t retry_at) {
    for (size_t i = 0; w && i < RV2_MAX_PENDING; i++)
        if (w->pend[i].used && w->pend[i].id == id) { w->pend[i].submitted = 0; w->pend[i].retry_at_ms = retry_at; w->pend[i].attempts++; return 0; }
    return -1;
}
int rv2_wire_label_ready(rv2_wire *w, uint32_t id, uint64_t now) {
    rv2_wire_slot *sl = w ? slot_of(w, id) : NULL; rv2_open_result r;
    if (!sl || sl->state != 3) return -1;
    int rc = rv2_resolve_pending(w->eng, w->sid, id, &r);
    if (rc == -2) return 0;                                   /* still unknown: stays parked for the labeller */
    drop_pend(w, id);
    if (rc != 0) { sl->state = 0; reply_refuse(w, id, RV2_WR_BAD_SESSION); return 0; }
    apply_open(w, sl, id, &r, now);
    return 0;
}

rv2_wire_verdict rv2_wire_on_plaintext(rv2_wire *w, const uint8_t *pt, size_t len, uint64_t now,
                                       uint32_t *sid_out, const uint8_t **data, size_t *dlen) {
    uint32_t id; const uint8_t *p; size_t n;
    if (!w || w->fatal || rv2_wire_get_record(pt, len, &id, &p, &n)) { if (w) w->fatal = 1; return RV2_WIRE_FATAL; }
    if (id != 0) {
        rv2_wire_slot *sl = slot_of(w, id);
        if (!sl || sl->state != 1) { if (++w->dropped > RV2_WIRE_MAX_DROPS) { w->fatal = 1; return RV2_WIRE_FATAL; } return RV2_WIRE_DROP; }
        if (sid_out) *sid_out = id;
        if (data) *data = p;
        if (dlen) *dlen = n;
        return RV2_WIRE_DELIVER;
    }
    if (n < 1) { w->fatal = 1; return RV2_WIRE_FATAL; }
    switch (p[0]) {
    case RV2_OP_OPEN: handle_open(w, p, n, now); break;
    case RV2_OP_CLOSE: {
        rv2_wire_ctl c; rv2_wire_slot *sl;
        if (rv2_wire_ctl_parse(p, n, &c)) { w->fatal = 1; break; }
        if ((sl = slot_of(w, c.id))) { rv2_close_stream(w->eng, w->sid, c.id); if (sl->state == 3) drop_pend(w, c.id); sl->state = 0; }
        else w->malformed++;
        break;
    }
    case RV2_OP_ACCEPT: case RV2_OP_REFUSE: w->malformed++; break;    /* the gateway opens no streams in 5a */
    default: w->fatal = 1; break;
    }
    return w->fatal ? RV2_WIRE_FATAL : RV2_WIRE_CONSUMED;
}

int rv2_wire_poll(rv2_wire *w, uint64_t now) {
    int expired = 0;
    if (!w) return 0;
    for (size_t i = 0; i < RV2_WIRE_MAX_STREAMS; i++)
        if (w->slots[i].state == 3 && w->label_timeout_ms && now - w->slots[i].held_since_ms >= w->label_timeout_ms) {
            refuse_parked(w, &w->slots[i], w->slots[i].id, RV2_WR_LABEL_UNAVAILABLE);   /* optional cap on waiting for JEV */
            expired++;
        } else if (w->slots[i].state == 2 && now - w->slots[i].held_since_ms >= w->held_timeout_ms) {
            rv2_close_stream(w->eng, w->sid, w->slots[i].id);
            reply_refuse(w, w->slots[i].id, RV2_WR_HELD_TIMEOUT);
            w->slots[i].state = 0; expired++;
        }
    return expired;
}
int rv2_wire_stream_open(const rv2_wire *w, uint32_t id) {
    for (size_t i = 0; w && i < RV2_WIRE_MAX_STREAMS; i++) if (w->slots[i].state == 1 && w->slots[i].id == id) return 1;
    return 0;
}
uint32_t rv2_wire_first_open(const rv2_wire *w) {
    for (size_t i = 0; w && i < RV2_WIRE_MAX_STREAMS; i++) if (w->slots[i].state == 1) return w->slots[i].id;
    return 0;
}
size_t rv2_wire_out_count(const rv2_wire *w) { return w ? w->n_out : 0; }
const uint8_t *rv2_wire_out_get(const rv2_wire *w, size_t i, size_t *len) {
    if (!w || i >= w->n_out) return NULL;
    if (len) *len = w->out_len[i];
    return w->out[i];
}
void rv2_wire_out_clear(rv2_wire *w) { if (w) w->n_out = 0; }
void rv2_wire_close(rv2_wire *w) { if (w && w->eng) { rv2_close_session(w->eng, w->sid); } if (w) memset(w->slots, 0, sizeof w->slots); }

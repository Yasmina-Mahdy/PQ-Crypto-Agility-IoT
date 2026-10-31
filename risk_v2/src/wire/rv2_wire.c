#include "rv2_wire.h"
#include <string.h>

static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static uint32_t get32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

const char *rv2_wire_reason_name(unsigned r) {
    static const char *const n[RV2_WR_COUNT] = { "none", "type_undefined", "type_withdrawn", "type_not_in_manifest", "type_not_allowed_for_class",
        "wrong_initiator", "peer_cannot_pq", "stream_id_in_use", "bad_session", "escalation_failed", "malformed", "table_full", "held_timeout", "bad_stream_id" };
    return r < RV2_WR_COUNT ? n[r] : "unknown";
}

/* ---- codec ---- */
int rv2_wire_type_valid(const uint8_t *s, size_t n) {
    if (!s || n == 0 || n > RV2_WIRE_MAX_TYPE || s[0] == '-' || s[n - 1] == '-') return 0;
    for (size_t i = 0; i < n; i++) {
        int ok = (s[i] >= 'a' && s[i] <= 'z') || (s[i] >= '0' && s[i] <= '9') || s[i] == '-';
        if (!ok || (s[i] == '-' && i + 1 < n && s[i + 1] == '-')) return 0;
    }
    return 1;
}
size_t rv2_wire_put_record(uint8_t *out, size_t cap, uint32_t id, const uint8_t *data, size_t len) {
    if (!out || (len && !data) || len > cap || cap - len < 4) return 0;
    put32(out, id); if (len) memcpy(out + 4, data, len);
    return len + 4;
}
int rv2_wire_get_record(const uint8_t *pt, size_t len, uint32_t *id, const uint8_t **data, size_t *dlen) {
    if (!pt || len < 4) return -1;
    if (id) *id = get32(pt);
    if (data) *data = pt + 4;
    if (dlen) *dlen = len - 4;
    return 0;
}
size_t rv2_wire_build_open(uint8_t *out, size_t cap, uint32_t id, int server, const char *type) {
    size_t tl = type ? strlen(type) : 0;
    if (!out || !rv2_wire_type_valid((const uint8_t *)type, tl) || cap < 4 + 7 + tl) return 0;
    put32(out, 0); out[4] = RV2_OP_OPEN; put32(out + 5, id); out[9] = server ? 1 : 0; out[10] = (uint8_t)tl; memcpy(out + 11, type, tl);
    return 11 + tl;
}
size_t rv2_wire_build_close(uint8_t *out, size_t cap, uint32_t id) {
    if (!out || cap < 9) return 0;
    put32(out, 0); out[4] = RV2_OP_CLOSE; put32(out + 5, id); return 9;
}
size_t rv2_wire_build_accept(uint8_t *out, size_t cap, uint32_t id) {
    if (!out || cap < 9) return 0;
    put32(out, 0); out[4] = RV2_OP_ACCEPT; put32(out + 5, id); return 9;
}
size_t rv2_wire_build_refuse(uint8_t *out, size_t cap, uint32_t id, uint8_t reason) {
    if (!out || cap < 10) return 0;
    put32(out, 0); out[4] = RV2_OP_REFUSE; put32(out + 5, id); out[9] = reason; return 10;
}
int rv2_wire_ctl_parse(const uint8_t *p, size_t len, rv2_wire_ctl *c) {
    if (!p || !c || len < 1) return -1;
    memset(c, 0, sizeof *c); c->op = p[0];
    switch (p[0]) {
    case RV2_OP_OPEN: {
        if (len < 7) return -1;
        size_t tl = p[6];
        if (len != 7 + tl || p[5] > 1 || !rv2_wire_type_valid(p + 7, tl)) return -1;
        c->id = get32(p + 1); c->initiator_server = p[5]; memcpy(c->type, p + 7, tl); return 0;
    }
    case RV2_OP_CLOSE: case RV2_OP_ACCEPT: if (len != 5) return -1; c->id = get32(p + 1); return 0;
    case RV2_OP_REFUSE: if (len != 6) return -1; c->id = get32(p + 1); c->reason = p[5]; return 0;
    }
    return -1;
}

/* ---- gateway side ---- */
void rv2_wire_init(rv2_wire *w, rv2_engine *eng, uint64_t sid, rv2_peer_role peer, rv2_wire_escalate_fn esc, void *ctx) {
    memset(w, 0, sizeof *w);
    w->eng = eng; w->sid = sid; w->peer = peer; w->escalate = esc; w->escalate_ctx = ctx;
}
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
    if (rv2_open_stream(w->eng, w->sid, id, c.type, c.initiator_server ? RV2_INIT_SERVER : RV2_INIT_DEVICE, &r) != 0) { reply_refuse(w, id, RV2_WR_BAD_SESSION); return; }
    if (r.action == RV2_ACT_REFUSE) { reply_refuse(w, id, map_reason(r.reason)); return; }
    sl->id = id; sl->held_since_ms = now;
    if (r.action == RV2_ACT_NONE && r.data_allowed) { sl->state = 1; reply_accept(w, id); return; }
    sl->state = 2;                                                    /* held until the session is PQ */
    if (r.action != RV2_ACT_ESCALATE) return;                          /* another escalation is already running */
    w->escalating = 1;
    int rc = w->escalate ? w->escalate(w->escalate_ctx, id) : 1;
    if (rc == 0) rv2_wire_escalation_finished(w, 1, now);
    else if (rc != 2) rv2_wire_escalation_finished(w, 0, now);        /* 2 = async: finished later */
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
        if ((sl = slot_of(w, c.id))) { rv2_close_stream(w->eng, w->sid, c.id); sl->state = 0; }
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
        if (w->slots[i].state == 2 && now - w->slots[i].held_since_ms >= RV2_WIRE_HELD_TIMEOUT_MS) {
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

/* ---- peer side ---- */
void rv2_wire_peer_note_request(rv2_wire_peer *p, uint32_t id) {
    if (p->n < 8) { p->id[p->n] = id; p->st[p->n++] = 1; }
}
int rv2_wire_peer_on_ctl(rv2_wire_peer *p, const uint8_t *payload, size_t len, rv2_wire_ctl *out) {
    rv2_wire_ctl c;
    if (rv2_wire_ctl_parse(payload, len, &c)) return -1;
    if (out) *out = c;
    if (c.op != RV2_OP_ACCEPT && c.op != RV2_OP_REFUSE) return c.op;
    for (size_t i = 0; i < p->n; i++)
        if (p->id[i] == c.id && p->st[i] == 1) { p->st[i] = c.op == RV2_OP_ACCEPT ? 2 : 3; return c.op; }
    return -1;                                                         /* answer for a stream we never requested */
}
uint32_t rv2_wire_peer_first_accepted(const rv2_wire_peer *p) {
    for (size_t i = 0; i < p->n; i++) if (p->st[i] == 2) return p->id[i];
    return 0;
}
int rv2_wire_peer_accepted(const rv2_wire_peer *p, uint32_t id) {
    for (size_t i = 0; i < p->n; i++) if (p->id[i] == id && p->st[i] == 2) return 1;
    return 0;
}

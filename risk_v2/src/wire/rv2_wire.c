#include "rv2_wire.h"
#include <string.h>

static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static uint32_t get32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

const char *rv2_wire_reason_name(unsigned r) {
    static const char *const n[RV2_WR_COUNT] = { "none", "type_undefined", "type_withdrawn", "type_not_in_manifest", "type_not_allowed_for_class",
        "wrong_initiator", "peer_cannot_pq", "stream_id_in_use", "bad_session", "escalation_failed", "malformed", "table_full", "held_timeout", "bad_stream_id",
        "label_failed", "label_unavailable" };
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
static int desc_str_ok(const char *s) {
    size_t n = s ? strlen(s) : 0;
    if (n == 0 || n > RV2_WIRE_DESC_STR) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == ' ' || c == '_' || c == '-' || c == '/' || c == '&')) return 0;
    }
    return 1;
}

/* ---- CBOR subset (RFC 8949): definite-length map / array / uint / text only, shortest-form integers. Canonical on write, strict on read. ---- */
typedef struct { uint8_t *o; size_t cap, n; int bad; } cb_w;
static void cb_put(cb_w *w, unsigned major, uint32_t v) {
    uint8_t h[5]; size_t k;
    if (v < 24) { h[0] = (uint8_t)(major << 5 | v); k = 1; }
    else if (v <= 0xFFu) { h[0] = (uint8_t)(major << 5 | 24); h[1] = (uint8_t)v; k = 2; }
    else if (v <= 0xFFFFu) { h[0] = (uint8_t)(major << 5 | 25); h[1] = (uint8_t)(v >> 8); h[2] = (uint8_t)v; k = 3; }
    else { h[0] = (uint8_t)(major << 5 | 26); h[1] = (uint8_t)(v >> 24); h[2] = (uint8_t)(v >> 16); h[3] = (uint8_t)(v >> 8); h[4] = (uint8_t)v; k = 5; }
    if (w->cap - w->n < k) { w->bad = 1; return; }
    memcpy(w->o + w->n, h, k); w->n += k;
}
/* "mdc:<digits>" (1..10 digits, fits uint32) -> 1 and *code; otherwise 0. */
static int mdc_code(const char *s, uint32_t *code) {
    size_t n; uint64_t v = 0;
    if (strncmp(s, "mdc:", 4)) return 0;
    n = strlen(s + 4);
    if (n < 1 || n > 10) return 0;
    for (size_t i = 0; i < n; i++) { if (s[4 + i] < '0' || s[4 + i] > '9') return 0; v = v * 10 + (uint64_t)(s[4 + i] - '0'); }
    if (v > 0xFFFFFFFFull) return 0;
    *code = (uint32_t)v; return 1;
}
static void cb_item(cb_w *w, const char *s) {    /* a code (uint) or a text */
    uint32_t code; size_t l = s ? strlen(s) : 0;
    if (s && mdc_code(s, &code)) { cb_put(w, 0, code); return; }
    if (!desc_str_ok(s)) { w->bad = 1; return; }
    cb_put(w, 3, (uint32_t)l);
    if (w->cap - w->n < l) { w->bad = 1; return; }
    memcpy(w->o + w->n, s, l); w->n += l;
}
static size_t desc_encode(uint8_t *o, size_t cap, const char *type, const rv2_wire_desc *d) {
    cb_w w = { o, cap, 0, 0 };
    if (!d || d->n_fields < 1 || d->n_fields > RV2_WIRE_DESC_FIELDS) return 0;
    if (d->has_direction && (d->direction < 0 || d->direction > 1)) return 0;
    cb_put(&w, 5, d->has_direction ? 5u : 4u);
    cb_put(&w, 0, 1); cb_put(&w, 3, (uint32_t)strlen(type));   /* the caller validated the name: [a-z0-9-], up to 63 */
    if (w.cap - w.n < strlen(type)) w.bad = 1; else { memcpy(w.o + w.n, type, strlen(type)); w.n += strlen(type); }
    cb_put(&w, 0, 2); cb_item(&w, d->device);
    cb_put(&w, 0, 3); cb_put(&w, 4, (uint32_t)d->n_fields);
    for (size_t i = 0; i < d->n_fields; i++) cb_item(&w, d->fields[i]);
    cb_put(&w, 0, 4); cb_item(&w, d->department);
    if (d->has_direction) { cb_put(&w, 0, 5); cb_put(&w, 0, (uint32_t)d->direction); }
    return (w.bad || w.n > RV2_WIRE_DESC_MAX) ? 0 : w.n;
}
size_t rv2_wire_build_open_desc(uint8_t *out, size_t cap, uint32_t id, int server, const char *type, const rv2_wire_desc *d) {
    uint8_t cb[RV2_WIRE_DESC_MAX]; size_t base = rv2_wire_build_open(out, cap, id, server, type), dn;
    if (!base) return 0;
    dn = desc_encode(cb, sizeof cb, type, d);
    if (!dn || cap < base + 2 + dn) return 0;
    out[base] = (uint8_t)dn; out[base + 1] = (uint8_t)(dn >> 8);
    memcpy(out + base + 2, cb, dn);
    return base + 2 + dn;
}
size_t rv2_wire_build_open_undefined(uint8_t *out, size_t cap, uint32_t id, const char *name, const rv2_wire_desc *d) {
    uint8_t cb[RV2_WIRE_DESC_MAX]; size_t base, dn, nl = name ? strlen(name) : 0;
    if (!rv2_wire_type_valid((const uint8_t *)name, nl) || !strcmp(name, RV2_WIRE_UNDEFINED_TYPE) || (id & RV2_STREAM_SERVER_BIT)) return 0;
    base = rv2_wire_build_open(out, cap, id, 0, RV2_WIRE_UNDEFINED_TYPE);
    if (!base) return 0;
    dn = desc_encode(cb, sizeof cb, name, d);                 /* key 1 = the proposed name */
    if (!dn || cap < base + 2 + dn) return 0;
    out[base] = (uint8_t)dn; out[base + 1] = (uint8_t)(dn >> 8);
    memcpy(out + base + 2, cb, dn);
    return base + 2 + dn;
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
/* Strict CBOR reader. Every function returns 0 on success, -1 on anything it does not accept. */
typedef struct { const uint8_t *p; size_t len, off; } cb_r;
static int cb_head(cb_r *r, unsigned *major, uint32_t *v) {
    uint8_t b; unsigned ai; size_t k; uint32_t x = 0;
    if (r->off >= r->len) return -1;
    b = r->p[r->off++]; ai = b & 31u; *major = b >> 5;
    if (ai >= 27) return -1;                            /* 64-bit values, reserved, indefinite length (31) */
    if (ai < 24) { *v = ai; return 0; }
    k = ai == 24 ? 1 : ai == 25 ? 2 : 4;
    if (r->len - r->off < k) return -1;
    for (size_t i = 0; i < k; i++) x = x << 8 | r->p[r->off++];
    if ((k == 1 && x < 24) || (k == 2 && x <= 0xFFu) || (k == 4 && x <= 0xFFFFu)) return -1;   /* not the shortest form */
    *v = x; return 0;
}
static int cb_text(cb_r *r, char *dst, uint32_t l) {
    if (l < 1 || l > RV2_WIRE_DESC_STR || r->len - r->off < l) return -1;
    memcpy(dst, r->p + r->off, l); dst[l] = 0; r->off += l;
    return desc_str_ok(dst) ? 0 : -1;
}
static int cb_item_read(cb_r *r, char *dst) {          /* uint code -> "mdc:<n>", or text */
    unsigned m; uint32_t v; char tmp[11]; size_t n = 0;
    if (cb_head(r, &m, &v)) return -1;
    if (m == 3) return cb_text(r, dst, v);
    if (m != 0) return -1;
    do { tmp[n++] = (char)('0' + v % 10); v /= 10; } while (v);
    memcpy(dst, "mdc:", 4);
    for (size_t i = 0; i < n; i++) dst[4 + i] = tmp[n - 1 - i];
    dst[4 + n] = 0;
    return 0;
}
static int cb_key(cb_r *r, uint32_t want) {
    unsigned m; uint32_t v;
    return (cb_head(r, &m, &v) || m != 0 || v != want) ? -1 : 0;
}
/* type = the OPEN type. For "undefined", key 1 (the proposed name) is written to proposed instead of being compared. */
static int desc_parse(const uint8_t *p, size_t len, const char *type, rv2_wire_desc *d, char *proposed) {
    cb_r r; unsigned m; uint32_t v, nmap; size_t dl; char t[RV2_WIRE_MAX_TYPE + 1];
    memset(d, 0, sizeof *d);
    if (len < 2) return -1;
    dl = (size_t)p[0] | (size_t)p[1] << 8;
    if (dl < 1 || dl > RV2_WIRE_DESC_MAX || len - 2 != dl) return -1;       /* desc_len must match the rest of the OPEN exactly */
    r.p = p + 2; r.len = dl; r.off = 0;
    if (cb_head(&r, &m, &nmap) || m != 5 || (nmap != 4 && nmap != 5)) return -1;   /* keys 1-4, optionally 5, in this order: unknown or repeated keys fail */
    if (cb_key(&r, 1) || cb_head(&r, &m, &v) || m != 3 || v < 1 || v > RV2_WIRE_MAX_TYPE || r.len - r.off < v) return -1;
    memcpy(t, r.p + r.off, v); t[v] = 0; r.off += v;
    if (!strcmp(type, RV2_WIRE_UNDEFINED_TYPE)) {                            /* key 1 = the proposed name: a valid name, never "undefined" */
        if (!rv2_wire_type_valid((const uint8_t *)t, v) || !strcmp(t, RV2_WIRE_UNDEFINED_TYPE)) return -1;
        memcpy(proposed, t, (size_t)v + 1);
    } else if (strcmp(t, type)) return -1;                                   /* key 1 must equal the OPEN type */
    if (cb_key(&r, 2) || cb_item_read(&r, d->device)) return -1;
    if (cb_key(&r, 3) || cb_head(&r, &m, &v) || m != 4 || v < 1 || v > RV2_WIRE_DESC_FIELDS) return -1;
    d->n_fields = v;
    for (size_t i = 0; i < d->n_fields; i++) if (cb_item_read(&r, d->fields[i])) return -1;
    if (cb_key(&r, 4) || cb_head(&r, &m, &v) || m != 3 || cb_text(&r, d->department, v)) return -1;
    if (nmap == 5) {
        if (cb_key(&r, 5) || cb_head(&r, &m, &v) || m != 0 || v > 1) return -1;
        d->has_direction = 1; d->direction = (int)v;
    }
    if (r.off != r.len) return -1;
    memcpy(d->data_class, "telemetry", 10);
    d->present = 1;
    return 0;
}
int rv2_wire_ctl_parse(const uint8_t *p, size_t len, rv2_wire_ctl *c) {
    if (!p || !c || len < 1) return -1;
    memset(c, 0, sizeof *c); c->op = p[0];
    switch (p[0]) {
    case RV2_OP_OPEN: {
        if (len < 7) return -1;
        size_t tl = p[6];
        if (len < 7 + tl || p[5] > 1 || !rv2_wire_type_valid(p + 7, tl)) return -1;
        memcpy(c->type, p + 7, tl); c->type[tl] = 0;
        if (len > 7 + tl) {                                                      /* trailing bytes must be a valid declaration */
            char proposed[RV2_WIRE_MAX_TYPE + 1];
            if (desc_parse(p + 7 + tl, len - 7 - tl, c->type, &c->desc, proposed)) return -1;
            if (!strcmp(c->type, RV2_WIRE_UNDEFINED_TYPE)) { memcpy(c->type, proposed, sizeof proposed); c->declared_undefined = 1; }
        } else if (!strcmp(c->type, RV2_WIRE_UNDEFINED_TYPE)) return -1;       /* "undefined" without a declaration */
        c->id = get32(p + 1); c->initiator_server = p[5]; return 0;
    }
    case RV2_OP_CLOSE: case RV2_OP_ACCEPT: if (len != 5) return -1; c->id = get32(p + 1); return 0;
    case RV2_OP_REFUSE: if (len != 6) return -1; c->id = get32(p + 1); c->reason = p[5]; return 0;
    }
    return -1;
}

/* ---- gateway side ---- */
void rv2_wire_init(rv2_wire *w, rv2_engine *eng, uint64_t sid, rv2_peer_role peer, rv2_wire_escalate_fn esc, void *ctx) {
    memset(w, 0, sizeof *w);
    w->held_timeout_ms = RV2_WIRE_HELD_TIMEOUT_MS; w->label_timeout_ms = RV2_WIRE_LABEL_TIMEOUT_MS;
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
    if (allow) { size_t np = 0; for (size_t i = 0; i < RV2_MAX_PENDING; i++) np += w->pend[i].used; if (np >= RV2_MAX_PENDING) { reply_refuse(w, id, RV2_WR_TABLE_FULL); return; } }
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

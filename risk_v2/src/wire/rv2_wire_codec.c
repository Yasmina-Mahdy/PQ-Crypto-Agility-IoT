/* Risk v2 stream layer: the parts that need no engine, so a device (ESP32 firmware, PC stand-in) can link them without the risk engine:
 * record framing, the OPEN / CLOSE / ACCEPT / REFUSE codec with the strict CBOR declaration, and the device ("peer") side bookkeeping.
 * The gateway side (rv2_wire.c) uses these and the engine. */
#include "rv2_wire.h"
#include <stdio.h>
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
    if (d->has_kind && (d->kind < 0 || d->kind > 3)) return 0;
    if (d->has_retention && (d->retention < 0 || d->retention > 3)) return 0;
    cb_put(&w, 5, 4u + (d->has_direction ? 1u : 0u) + (d->has_kind ? 1u : 0u) + (d->has_retention ? 1u : 0u));
    cb_put(&w, 0, 1); cb_put(&w, 3, (uint32_t)strlen(type));   /* the caller validated the name: [a-z0-9-], up to 63 */
    if (w.cap - w.n < strlen(type)) w.bad = 1; else { memcpy(w.o + w.n, type, strlen(type)); w.n += strlen(type); }
    cb_put(&w, 0, 2); cb_item(&w, d->device);
    cb_put(&w, 0, 3); cb_put(&w, 4, (uint32_t)d->n_fields);
    for (size_t i = 0; i < d->n_fields; i++) cb_item(&w, d->fields[i]);
    cb_put(&w, 0, 4); cb_item(&w, d->department);
    if (d->has_direction) { cb_put(&w, 0, 5); cb_put(&w, 0, (uint32_t)d->direction); }
    if (d->has_kind) { cb_put(&w, 0, 6); cb_put(&w, 0, (uint32_t)d->kind); }
    if (d->has_retention) { cb_put(&w, 0, 7); cb_put(&w, 0, (uint32_t)d->retention); }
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
    if (cb_head(&r, &m, &nmap) || m != 5 || nmap < 4 || nmap > 7) return -1;   /* keys 1-4, then optionally 5, 6, 7, always in this order: unknown or repeated keys fail */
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
    for (uint32_t left = nmap - 4; left; left--) {         /* the optional keys, ascending: 5 direction, 6 kind, 7 retention */
        unsigned km; uint32_t kv, key;
        if (cb_head(&r, &km, &key) || km != 0 || key < 5 || key > 7) return -1;
        if ((key == 5 && (d->has_direction || d->has_kind || d->has_retention)) || (key == 6 && (d->has_kind || d->has_retention)) || (key == 7 && d->has_retention)) return -1;   /* repeated or out of order */
        if (cb_head(&r, &m, &kv) || m != 0 || kv > (key == 5 ? 1u : 3u)) return -1;
        if (key == 5) { d->has_direction = 1; d->direction = (int)kv; }
        else if (key == 6) { d->has_kind = 1; d->kind = (int)kv; }
        else { d->has_retention = 1; d->retention = (int)kv; }
    }
    if (r.off != r.len) return -1;
    { static const char *const KIND[4] = { "telemetry", "event", "log", "config" };
      snprintf(d->data_class, sizeof d->data_class, "%s", KIND[d->has_kind ? d->kind : 0]); }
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

/* "NAME:DEVICE:FIELD,FIELD:DEPARTMENT" (the --open-undefined syntax of server.c and l2_device_pc) -> proposed name + declaration. 0 / -1. */
int rv2_wire_parse_undefined_spec(const char *spec, char *name, size_t cap, rv2_wire_desc *d) {
    char buf[512], *parts[4];
    int k = 0;
    if (!spec) return -1;
    snprintf(buf, sizeof(buf), "%s", spec);
    for (char *t = buf, *cc; k < 4 && t; t = cc) { cc = strchr(t, ':'); if (cc) *cc++ = '\0'; parts[k++] = t; }
    if (k != 4) return -1;
    memset(d, 0, sizeof(*d));
    snprintf(name, cap, "%s", parts[0]);
    snprintf(d->device, sizeof(d->device), "%s", parts[1]);
    snprintf(d->department, sizeof(d->department), "%s", parts[3]);
    for (char *f = strtok(parts[2], ","); f && d->n_fields < RV2_WIRE_DESC_FIELDS; f = strtok(NULL, ","))
        snprintf(d->fields[d->n_fields++], sizeof(d->fields[0]), "%s", f);
    d->present = 1;
    return 0;
}

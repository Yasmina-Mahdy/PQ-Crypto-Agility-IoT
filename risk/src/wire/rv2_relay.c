/*
 * rv2_relay.c - the stream layer for a gateway that sits between two hops (device and
 * server): forwards stream opens and accepts, and escalates either hop to post-quantum.
 */
#include "rv2_relay.h"
#include <string.h>

static rv2_hop other(rv2_hop h) { return h == RV2_HOP_DEVICE ? RV2_HOP_UPSTREAM : RV2_HOP_DEVICE; }
static uint32_t get32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

void rv2_relay_init(rv2_relay *r, rv2_engine *eng, uint64_t sid, int pq_dev, int pq_up, rv2_relay_escalate_fn esc, void *ctx) {
    memset(r, 0, sizeof *r);
    r->eng = eng; r->sid = sid; r->escalate = esc; r->escalate_ctx = ctx;
    r->hop_pq[RV2_HOP_DEVICE] = pq_dev != 0; r->hop_pq[RV2_HOP_UPSTREAM] = pq_up != 0;
}
static rv2_relay_slot *slot_of(rv2_relay *r, uint32_t id) {
    for (size_t i = 0; i < RV2_WIRE_MAX_STREAMS; i++) if (r->slots[i].state && r->slots[i].id == id) return &r->slots[i];
    return NULL;
}
static rv2_relay_slot *slot_free(rv2_relay *r) {
    for (size_t i = 0; i < RV2_WIRE_MAX_STREAMS; i++) if (!r->slots[i].state) return &r->slots[i];
    return NULL;
}
/* n = bytes of a record already built into the slot returned by next(); 0 = could not build */
static uint8_t *next(rv2_relay *r, rv2_hop h) {
    if (r->n_out[h] >= RV2_RELAY_OUT_MAX) { r->fatal = 1; static uint8_t sink[RV2_WIRE_CTL_MAX]; return sink; }
    return r->out[h][r->n_out[h]];
}
static void commit(rv2_relay *r, rv2_hop h, size_t n) {
    if (!n || r->n_out[h] >= RV2_RELAY_OUT_MAX) { r->fatal = 1; return; }
    r->out_len[h][r->n_out[h]++] = n;
}
static void q_accept(rv2_relay *r, rv2_hop h, uint32_t id) { commit(r, h, rv2_wire_build_accept(next(r, h), RV2_WIRE_CTL_MAX, id)); }
static void q_refuse(rv2_relay *r, rv2_hop h, uint32_t id, uint8_t why) { r->refused++; commit(r, h, rv2_wire_build_refuse(next(r, h), RV2_WIRE_CTL_MAX, id, why)); }
static void q_close(rv2_relay *r, rv2_hop h, uint32_t id) { commit(r, h, rv2_wire_build_close(next(r, h), RV2_WIRE_CTL_MAX, id)); }
static void q_open(rv2_relay *r, rv2_hop h, rv2_relay_slot *s) {
    commit(r, h, rv2_wire_build_open(next(r, h), RV2_WIRE_CTL_MAX, s->id, s->origin == RV2_HOP_UPSTREAM, s->type));
}

static uint8_t map_reason(rv2_reason x) {
    switch (x) {
    case RV2_REJ_TYPE_UNDEFINED: return RV2_WR_TYPE_UNDEFINED; case RV2_REJ_TYPE_WITHDRAWN: return RV2_WR_TYPE_WITHDRAWN;
    case RV2_REJ_TYPE_NOT_IN_MANIFEST: return RV2_WR_NOT_IN_MANIFEST; case RV2_REJ_TYPE_NOT_ALLOWED_FOR_CLASS: return RV2_WR_NOT_ALLOWED_FOR_CLASS;
    case RV2_REJ_WRONG_INITIATOR: return RV2_WR_WRONG_INITIATOR; case RV2_REJ_PEER_CANNOT_PQ: return RV2_WR_PEER_CANNOT_PQ;
    case RV2_REJ_STREAM_ID_IN_USE: return RV2_WR_STREAM_ID_IN_USE; case RV2_REJ_ESCALATION_FAILED: return RV2_WR_ESCALATION_FAILED;
    default: return RV2_WR_BAD_SESSION;
    }
}

/* The engine allows this stream: ask the other hop's peer to open it too. Only now does anything cross the relay. */
static void forward_open(rv2_relay *r, rv2_relay_slot *s, uint64_t now) {
    s->state = 2; s->since_ms = now;
    q_open(r, other((rv2_hop)s->origin), s);
}
static void release_held(rv2_relay *r, uint64_t now) {
    for (size_t i = 0; i < RV2_WIRE_MAX_STREAMS; i++)
        if (r->slots[i].state == 1 && rv2_stream_data_allowed(r->eng, r->sid, r->slots[i].id) == 1) forward_open(r, &r->slots[i], now);
}
/* Both hops finished (or one failed): tell the engine once. */
static void round_done(rv2_relay *r, int ok, uint64_t now) {
    r->escalating = 0;
    rv2_escalation_done(r->eng, r->sid, ok);
    if (ok) { release_held(r, now); return; }
    for (size_t i = 0; i < RV2_WIRE_MAX_STREAMS; i++)
        if (r->slots[i].state == 1) { q_refuse(r, (rv2_hop)r->slots[i].origin, r->slots[i].id, RV2_WR_ESCALATION_FAILED); r->slots[i].state = 0; }
    r->fatal = 1;
}
static void check_round(rv2_relay *r, uint64_t now) {
    if (!r->escalating || r->hop_busy[0] || r->hop_busy[1]) return;
    round_done(r, r->hop_pq[0] && r->hop_pq[1], now);
}
static void start_round(rv2_relay *r, uint32_t trigger, uint64_t now) {
    r->escalating = 1;
    for (int h = 0; h < 2 && !r->fatal; h++) {
        if (r->hop_pq[h]) continue;
        int rc = r->escalate ? r->escalate(r->escalate_ctx, (rv2_hop)h, trigger) : 1;
        if (rc == 0) r->hop_pq[h] = 1;
        else if (rc == 2) r->hop_busy[h] = 1;
        else { r->hop_busy[0] = r->hop_busy[1] = 0; round_done(r, 0, now); return; }   /* failure: whole session */
    }
    check_round(r, now);
}
int rv2_relay_hop_escalated(rv2_relay *r, rv2_hop hop, int ok, uint64_t now) {
    if (!r || (hop != RV2_HOP_DEVICE && hop != RV2_HOP_UPSTREAM) || !r->hop_busy[hop]) return -1;
    r->hop_busy[hop] = 0;
    if (!ok) { r->hop_busy[0] = r->hop_busy[1] = 0; round_done(r, 0, now); return 0; }
    r->hop_pq[hop] = 1;
    check_round(r, now);
    return 0;
}

static void handle_open(rv2_relay *r, rv2_hop from, const uint8_t *p, size_t len, uint64_t now) {
    if (len < 5) { r->fatal = 1; return; }
    uint32_t id = get32(p + 1); rv2_wire_ctl c;
    if (rv2_wire_ctl_parse(p, len, &c)) { r->malformed++; q_refuse(r, from, id, RV2_WR_MALFORMED); return; }
    if (id == 0 || ((id & RV2_STREAM_SERVER_BIT) != 0) != (c.initiator_server != 0)) { q_refuse(r, from, id, RV2_WR_BAD_STREAM_ID); return; }
    if (c.initiator_server != (from == RV2_HOP_UPSTREAM)) { q_refuse(r, from, id, RV2_WR_WRONG_INITIATOR); return; }
    if (slot_of(r, id)) { q_refuse(r, from, id, RV2_WR_STREAM_ID_IN_USE); return; }
    rv2_relay_slot *s = slot_free(r);
    if (!s) { q_refuse(r, from, id, RV2_WR_TABLE_FULL); return; }
    rv2_open_result res;
    if (rv2_open_stream(r->eng, r->sid, id, c.type, c.initiator_server ? RV2_INIT_SERVER : RV2_INIT_DEVICE, &res) != 0) { q_refuse(r, from, id, RV2_WR_BAD_SESSION); return; }
    if (res.action == RV2_ACT_REFUSE) { q_refuse(r, from, id, map_reason(res.reason)); return; }   /* FR-12: nothing forwarded */
    s->id = id; s->origin = (uint8_t)from; s->since_ms = now; memcpy(s->type, c.type, sizeof s->type);
    if (res.action == RV2_ACT_NONE && res.data_allowed && !(res.session_mode == RV2_MODE_PQ && !(r->hop_pq[0] && r->hop_pq[1]))) { forward_open(r, s, now); return; }
    s->state = 1;                                                    /* held until both hops run PQ */
    if (res.action == RV2_ACT_ESCALATE) start_round(r, id, now);
    else if (res.action == RV2_ACT_NONE && !r->escalating) start_round(r, id, now);   /* session PQ but a hop is not: bring it up before forwarding */
}

rv2_wire_verdict rv2_relay_on_plaintext(rv2_relay *r, rv2_hop from, const uint8_t *pt, size_t len, uint64_t now,
                                        uint32_t *sid_out, const uint8_t **data, size_t *dlen) {
    uint32_t id; const uint8_t *p; size_t n;
    if (!r || r->fatal || (from != RV2_HOP_DEVICE && from != RV2_HOP_UPSTREAM) || rv2_wire_get_record(pt, len, &id, &p, &n)) { if (r) r->fatal = 1; return RV2_WIRE_FATAL; }
    if (id != 0) {
        rv2_relay_slot *s = slot_of(r, id);
        if (!s || s->state != 3) { if (++r->dropped > RV2_WIRE_MAX_DROPS) { r->fatal = 1; return RV2_WIRE_FATAL; } return RV2_WIRE_DROP; }
        if (rv2_stream_data_allowed(r->eng, r->sid, id) != 1) { r->violations++; return RV2_WIRE_DROP; }
        rv2_mode m = RV2_MODE_CLASSICAL;
        if (rv2_session_mode(r->eng, r->sid, &m) != 0 || (m == RV2_MODE_PQ && !(r->hop_pq[0] && r->hop_pq[1]))) { r->violations++; return RV2_WIRE_DROP; }
        r->forwarded++;
        if (sid_out) *sid_out = id;
        if (data) *data = p;
        if (dlen) *dlen = n;
        return RV2_WIRE_DELIVER;
    }
    if (n < 1) { r->fatal = 1; return RV2_WIRE_FATAL; }
    rv2_wire_ctl c; rv2_relay_slot *s;
    switch (p[0]) {
    case RV2_OP_OPEN: handle_open(r, from, p, n, now); break;
    case RV2_OP_ACCEPT: case RV2_OP_REFUSE:
        if (rv2_wire_ctl_parse(p, n, &c)) { r->fatal = 1; break; }
        s = slot_of(r, c.id);
        if (!s || s->state != 2 || s->origin == from) { r->malformed++; break; }   /* answer for something we did not ask */
        if (c.op == RV2_OP_ACCEPT) { s->state = 3; q_accept(r, (rv2_hop)s->origin, s->id); }
        else {                                                    /* the other hop's peer refused: refuse the opener, nothing stays open */
            q_refuse(r, (rv2_hop)s->origin, s->id, c.reason && c.reason < RV2_WR_COUNT ? c.reason : RV2_WR_PEER_CANNOT_PQ);
            rv2_close_stream(r->eng, r->sid, s->id); s->state = 0;
        }
        break;
    case RV2_OP_CLOSE:
        if (rv2_wire_ctl_parse(p, n, &c)) { r->fatal = 1; break; }
        s = slot_of(r, c.id);
        if (!s) r->malformed++;
        else {
            if (s->state >= 2) q_close(r, other(from), s->id);
            rv2_close_stream(r->eng, r->sid, s->id); s->state = 0;
        }
        break;
    default: r->fatal = 1; break;
    }
    return r->fatal ? RV2_WIRE_FATAL : RV2_WIRE_CONSUMED;
}

int rv2_relay_poll(rv2_relay *r, uint64_t now) {
    int expired = 0;
    if (!r) return 0;
    for (size_t i = 0; i < RV2_WIRE_MAX_STREAMS; i++) {
        rv2_relay_slot *s = &r->slots[i];
        if ((s->state == 1 || s->state == 2) && now - s->since_ms >= RV2_WIRE_HELD_TIMEOUT_MS) {
            if (s->state == 2) q_close(r, other((rv2_hop)s->origin), s->id);   /* we already asked the other peer to open it */
            q_refuse(r, (rv2_hop)s->origin, s->id, RV2_WR_HELD_TIMEOUT);
            rv2_close_stream(r->eng, r->sid, s->id); s->state = 0; expired++;
        }
    }
    return expired;
}
int rv2_relay_stream_open(const rv2_relay *r, uint32_t id) {
    for (size_t i = 0; r && i < RV2_WIRE_MAX_STREAMS; i++) if (r->slots[i].state == 3 && r->slots[i].id == id) return 1;
    return 0;
}
size_t rv2_relay_out_count(const rv2_relay *r, rv2_hop h) { return r && (h == 0 || h == 1) ? r->n_out[h] : 0; }
const uint8_t *rv2_relay_out_get(const rv2_relay *r, rv2_hop h, size_t i, size_t *len) {
    if (!r || (h != 0 && h != 1) || i >= r->n_out[h]) return NULL;
    if (len) *len = r->out_len[h][i];
    return r->out[h][i];
}
void rv2_relay_out_clear(rv2_relay *r, rv2_hop h) { if (r && (h == 0 || h == 1)) r->n_out[h] = 0; }
void rv2_relay_close(rv2_relay *r) { if (r && r->eng) rv2_close_session(r->eng, r->sid); if (r) memset(r->slots, 0, sizeof r->slots); }

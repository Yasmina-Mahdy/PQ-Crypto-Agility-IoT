/*
 * l2_stream.c -- reliable ordered byte stream over unreliable L2 frames.
 * See l2_stream.h for the packet format and the design notes.
 */

#include <string.h>
#include "l2_stream.h"

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static uint16_t get16(const uint8_t *p)   { return (uint16_t)(p[0] | (p[1] << 8)); }
static void put32(uint8_t *p, uint32_t v) { put16(p, (uint16_t)v); put16(p + 2, (uint16_t)(v >> 16)); }
static uint32_t get32(const uint8_t *p)   { return (uint32_t)get16(p) | ((uint32_t)get16(p + 2) << 16); }

static void send_pkt(l2s_t *s, uint8_t type, uint16_t seq, const uint8_t *data, size_t len)
{
    uint8_t pkt[L2S_MAX_PKT];
    pkt[0] = (uint8_t)(type | (s->auth_tx ? L2S_TAGGED : 0));
    put32(pkt + 1, s->epoch);
    put32(pkt + 5, s->peer_known ? s->peer_epoch : 0);   /* dst: the run of the peer this is for */
    put16(pkt + 9, seq);
    put16(pkt + 11, (uint16_t)len);
    if (len) memcpy(pkt + L2S_HDR_SIZE, data, len);
    size_t n = L2S_HDR_SIZE + len;
    if (s->auth_tx) {                            /* [ctr][tag]: see l2_stream.h */
        uint8_t mac[32];
        put32(pkt + n, ++s->tx_ctr);
        /* A MAC failure is the same as a lost frame: the retransmit / keepalive timers cover it. */
        if (s->mac(s->key_tx, L2S_KEY_SIZE, pkt, n + L2S_CTR_SIZE, mac) != 0) return;
        memcpy(pkt + n + L2S_CTR_SIZE, mac, L2S_TAG_SIZE);
        n += L2S_TRAILER;
    }
    /* A failed raw send is the same as a lost frame: the retransmit timer covers it. */
    (void)s->raw_send(s->ctx, pkt, n);
    s->last_tx_ms = s->now_ms(s->ctx);
}

void l2s_init(l2s_t *s,
              int (*raw_send)(void *, const uint8_t *, size_t),
              uint32_t (*now_ms)(void *), void *ctx, uint32_t epoch)
{
    memset(s, 0, sizeof(*s));
    s->raw_send = raw_send;
    s->now_ms   = now_ms;
    s->ctx      = ctx;
    s->epoch    = epoch;
    s->rto_ms   = L2S_RTO_MS;
    s->init_ms  = now_ms(ctx);
}

void l2s_set_passive(l2s_t *s, int on) { s->passive = on; }

void l2s_set_quiet(l2s_t *s, int on) { s->quiet = on; }

void l2s_set_auth(l2s_t *s, l2s_mac_fn mac, const uint8_t key_tx[L2S_KEY_SIZE],
                  const uint8_t key_rx[L2S_KEY_SIZE], int peer_has_keys)
{
    s->mac = mac;
    memcpy(s->key_tx, key_tx, L2S_KEY_SIZE);
    memcpy(s->key_rx, key_rx, L2S_KEY_SIZE);
    s->tx_ctr   = 0;
    s->rx_ctr   = 0;
    s->auth_req = 0;
    s->auth_tx  = peer_has_keys ? 1 : 0;
}

int l2s_authenticated(const l2s_t *s) { return s->auth_req; }

int l2s_has_keys(const l2s_t *s) { return s->mac != NULL; }

int l2s_is_old_epoch(const l2s_t *s, uint32_t epoch)
{
    for (int i = 0; i < s->n_old_epoch; i++)
        if (s->old_epoch[i] == epoch) return 1;
    return 0;
}

void l2s_add_old_epoch(l2s_t *s, uint32_t epoch)
{
    if (l2s_is_old_epoch(s, epoch)) return;
    s->old_epoch[s->old_epoch_next] = epoch;
    s->old_epoch_next = (s->old_epoch_next + 1) % L2S_OLD_EPOCHS;
    if (s->n_old_epoch < L2S_OLD_EPOCHS) s->n_old_epoch++;
}

void l2s_hello(l2s_t *s)
{
    send_pkt(s, L2S_HELLO, 0, NULL, 0);
    s->hello_ms   = s->now_ms(s->ctx);
    s->hello_sent = 1;
}

size_t l2s_tx_space(const l2s_t *s) { return L2S_TX_CAP - s->tx_len; }

size_t l2s_write(l2s_t *s, const uint8_t *data, size_t len)
{
    if (s->fin_queued) return 0;
    size_t n = l2s_tx_space(s);
    if (len < n) n = len;
    memcpy(s->tx + s->tx_len, data, n);
    s->tx_len += n;
    return n;
}

size_t l2s_read(l2s_t *s, uint8_t *out, size_t max)
{
    size_t n = s->rx_len < max ? s->rx_len : max;
    memcpy(out, s->rx, n);
    memmove(s->rx, s->rx + n, s->rx_len - n);
    s->rx_len -= n;
    return n;
}

void l2s_consume(l2s_t *s, size_t n)
{
    if (n > s->rx_len) n = s->rx_len;
    memmove(s->rx, s->rx + n, s->rx_len - n);
    s->rx_len -= n;
}

void l2s_close(l2s_t *s) { s->fin_queued = 1; }

int l2s_take_reset(l2s_t *s)
{
    int r = s->peer_reset;
    s->peer_reset = 0;
    return r;
}

int l2s_tx_done(const l2s_t *s)
{
    return s->tx_len == 0 && (!s->fin_queued || s->fin_acked);
}

/* The peer restarted: forget everything exchanged with its previous run. */
static void peer_restarted(l2s_t *s, uint32_t new_epoch)
{
    s->peer_epoch      = new_epoch;
    s->rx_len          = 0;
    s->rx_expected     = 0;
    s->rx_fin          = 0;
    s->tx_len          = 0;
    s->tx_inflight     = 0;
    s->tx_fin_inflight = 0;
    s->tx_seq          = 0;
    s->tx_retries      = 0;
    s->rto_ms          = L2S_RTO_MS;
    s->busy_since_ms   = 0;
    s->fin_queued      = 0;
    s->fin_acked       = 0;
    s->peer_reset      = 1;
}

/* A tagged packet (body = header + data) is authentic and new: tag valid under key_rx, counter
 * above the last one accepted. */
static int tag_ok(l2s_t *s, const uint8_t *pkt, size_t body)
{
    uint8_t mac[32], diff = 0;
    if (s->mac(s->key_rx, L2S_KEY_SIZE, pkt, body + L2S_CTR_SIZE, mac) != 0) return 0;
    for (int i = 0; i < L2S_TAG_SIZE; i++) diff |= (uint8_t)(mac[i] ^ pkt[body + L2S_CTR_SIZE + i]);
    if (diff) return 0;
    uint32_t ctr = get32(pkt + body);
    if (ctr <= s->rx_ctr) return 0;              /* replayed (or older than one already accepted) */
    s->rx_ctr = ctr;
    return 1;
}

void l2s_input(l2s_t *s, const uint8_t *pkt, size_t len)
{
    if (len < L2S_HDR_SIZE) return;
    int      tagged = (pkt[0] & L2S_TAGGED) != 0;
    uint8_t  type   = (uint8_t)(pkt[0] & ~L2S_TAGGED);
    uint32_t epoch  = get32(pkt + 1);
    uint32_t dst    = get32(pkt + 5);
    uint16_t seq    = get16(pkt + 9);
    size_t   dlen   = get16(pkt + 11);
    size_t   body   = L2S_HDR_SIZE + dlen;
    /* Ethernet pads short frames, so trailing bytes beyond the packet are fine. */
    if (dlen > L2S_MSS || body + (tagged ? L2S_TRAILER : 0) > len) return;
    const uint8_t *data = pkt + L2S_HDR_SIZE;

    /* A frame from one of the peer's earlier runs (late, or replayed): not a restart, and
     * not a sign of life either -- drop it before it touches any state. */
    if (l2s_is_old_epoch(s, epoch)) return;

    /* A frame addressed to another run of OURS (dst = the epoch its sender knew us by): the peer
     * sent it to our previous run, before we restarted, and it arrived late. Its seq / ACK numbers
     * belong to that run's stream: taken here, a late DATA would put old bytes into the new
     * stream and a late ACK would acknowledge a segment the peer never got. dst = 0: the sender
     * does not know us yet (see below). */
    if (dst && dst != s->epoch) return;

    if (tagged) {
        /* Only a stream holding the keys can check a tag. One without them ignores tagged
         * frames: they belong to a keyed session it is not part of (e.g. we restarted). */
        if (!s->mac) return;
        /* A valid tag can only come from this session's peer, whose epoch does not change. */
        if (s->peer_known && epoch != s->peer_epoch) return;
        if (!tag_ok(s, pkt, body)) return;
        s->auth_req = 1;                         /* the peer holds the keys: only tagged frames count now */
        s->auth_tx  = 1;
    } else if (s->auth_req) {
        return;                                  /* untagged: anyone on the link could have sent it */
    }

    if (!s->peer_known) {
        s->peer_known = 1;
        s->peer_epoch = epoch;
        /* A segment we sent before knowing the peer carried dst = 0, which the peer does not take
         * (below): resend it now, with dst filled in, rather than after the retransmit timer. */
        if (s->tx_inflight || s->tx_fin_inflight) s->tx_sent_ms = s->now_ms(s->ctx) - s->rto_ms;
    } else if (epoch != s->peer_epoch) {         /* untagged, and the session is not authenticated */
        /* Keys installed (right after the key exchange): from then on a new epoch must come in a
         * tagged frame, even before the peer's first tagged frame has arrived. An untagged claim
         * of a restart is ignored; a peer that really restarted is noticed by its silence
         * (L2S_IDLE_DEAD_MS). Without this, a forged untagged epoch sent in the window between
         * installing the keys and the peer's first tagged frame ended the handshake. */
        if (s->mac) return;
        l2s_add_old_epoch(s, s->peer_epoch);
        peer_restarted(s, epoch);
    }
    s->last_rx_ms = s->now_ms(s->ctx);

    /* dst = 0: the sender has not heard from us yet, so it cannot say which run of ours its stream
     * is for -- this may be a late frame meant for a run of ours that is over. Its stream data
     * and acknowledgements are not taken; we answer with a HELLO (even when quiet) so it learns
     * our epoch and resends at once with dst filled in. HELLOs need no dst. */
    if (!dst && type != L2S_HELLO) {
        if (type == L2S_DATA || type == L2S_FIN) send_pkt(s, L2S_HELLO, 0, NULL, 0);
        return;
    }

    switch (type) {
    case L2S_HELLO:
        break;

    case L2S_DATA:
    case L2S_FIN:
        if (seq == s->rx_expected) {
            if (type == L2S_DATA) {
                if (L2S_RX_CAP - s->rx_len < dlen) {
                    /* No room (the application is not reading): say "alive but full" so the
                     * sender backs off instead of taking our silence for a dead link. The
                     * segment is not taken; the sender retransmits it later. */
                    send_pkt(s, L2S_BUSY, s->rx_expected, NULL, 0);
                    return;
                }
                memcpy(s->rx + s->rx_len, data, dlen);
                s->rx_len += dlen;
                if (dlen) s->quiet = 0;              /* a real conversation: keep it alive */
            } else {
                s->rx_fin = 1;
            }
            s->rx_expected++;
        }
        /* In order, duplicate, or old: always say what we expect next. */
        send_pkt(s, L2S_ACK, s->rx_expected, NULL, 0);
        break;

    case L2S_ACK:
        if ((s->tx_inflight || s->tx_fin_inflight) && seq == (uint16_t)(s->tx_seq + 1)) {
            if (s->tx_fin_inflight) {
                s->tx_fin_inflight = 0;
                s->fin_acked = 1;
            } else {
                memmove(s->tx, s->tx + s->tx_inflight, s->tx_len - s->tx_inflight);
                s->tx_len -= s->tx_inflight;
                s->tx_inflight = 0;
            }
            s->tx_seq++;
            s->tx_retries    = 0;
            s->rto_ms        = L2S_RTO_MS;       /* the peer took it: back to the normal timer */
            s->busy_since_ms = 0;
        }
        break;

    case L2S_BUSY:
        /* The peer is alive but has no room for our in-flight segment: keep it, wait longer
         * before the next try (exponential backoff), and give up only after L2S_BUSY_MAX_MS of
         * continuous "full". A BUSY for any other seq is stale and ignored. */
        if ((s->tx_inflight || s->tx_fin_inflight) && seq == s->tx_seq) {
            uint32_t now = s->now_ms(s->ctx);
            s->tx_retries = 0;                   /* an answer: not the silence MAX_RETRIES is for */
            s->busy_count++;
            if (!s->busy_since_ms) s->busy_since_ms = now ? now : 1u;   /* nonzero: 0 means "not busy" */
            s->rto_ms = s->rto_ms * 2 > L2S_BUSY_RTO_MAX_MS ? L2S_BUSY_RTO_MAX_MS : s->rto_ms * 2;
            s->tx_sent_ms = now;                 /* wait a full rto_ms from this reply */
            if ((int32_t)(now - s->busy_since_ms) >= (int32_t)L2S_BUSY_MAX_MS) s->dead = 1;
        }
        break;

    default:
        break;
    }
}

void l2s_tick(l2s_t *s)
{
    uint32_t now = s->now_ms(s->ctx);

    if (!s->peer_known) {                       /* keep announcing until we hear back */
        /* A quiet stream (an incoming session nobody accepted yet, l2_link.c) that has never taken a
         * frame from its peer would otherwise live forever -- e.g. one created by frames addressed (dst)
         * to another run of ours, which it drops -- and block l2_dial() to that address. It ends after
         * L2S_IDLE_DEAD_MS, like a known peer that falls silent. (A passive stream -- a device listening
         * for its gateway -- waits as long as its application wants.) */
        if (s->quiet && now - s->init_ms >= L2S_IDLE_DEAD_MS) { s->dead = 1; return; }
        if (!s->passive && (!s->hello_sent || now - s->hello_ms >= L2S_RTO_MS)) l2s_hello(s);
    } else {
        if (now - s->last_rx_ms >= L2S_IDLE_DEAD_MS) { s->dead = 1; return; }
        if (!s->quiet && now - s->last_tx_ms >= L2S_KEEPALIVE_MS) send_pkt(s, L2S_HELLO, 0, NULL, 0);
    }

    /* Bounded even if a full peer stops answering BUSY but keeps the link alive otherwise. */
    if (s->busy_since_ms && (int32_t)(now - s->busy_since_ms) >= (int32_t)L2S_BUSY_MAX_MS) { s->dead = 1; return; }

    if (s->tx_inflight || s->tx_fin_inflight) {
        if (now - s->tx_sent_ms < s->rto_ms) return;
        if (++s->tx_retries > L2S_MAX_RETRIES) { s->dead = 1; return; }
        /* fall through to resend the same segment */
    } else if (s->tx_len > 0) {
        s->tx_inflight = s->tx_len < L2S_MSS ? s->tx_len : L2S_MSS;
    } else if (s->fin_queued && !s->fin_acked) {
        s->tx_fin_inflight = 1;
    } else {
        return;
    }

    if (s->tx_fin_inflight) send_pkt(s, L2S_FIN, s->tx_seq, NULL, 0);
    else                    send_pkt(s, L2S_DATA, s->tx_seq, s->tx, s->tx_inflight);
    s->tx_sent_ms = now;
}

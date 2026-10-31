/*
 * l2_stream.c -- reliable ordered byte stream over unreliable L2 frames.
 * See l2_stream.h for the packet format and the design notes.
 */

#include <string.h>
#include "l2_stream.h"

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static uint16_t get16(const uint8_t *p)   { return (uint16_t)(p[0] | (p[1] << 8)); }

static void send_pkt(l2s_t *s, uint8_t type, uint16_t seq, const uint8_t *data, size_t len)
{
    uint8_t pkt[L2S_HDR_SIZE + L2S_MSS];
    pkt[0] = type;
    put16(pkt + 1, s->epoch);
    put16(pkt + 3, seq);
    put16(pkt + 5, (uint16_t)len);
    if (len) memcpy(pkt + L2S_HDR_SIZE, data, len);
    /* A failed raw send is the same as a lost frame: the retransmit timer covers it. */
    (void)s->raw_send(s->ctx, pkt, L2S_HDR_SIZE + len);
    s->last_tx_ms = s->now_ms(s->ctx);
}

void l2s_init(l2s_t *s,
              int (*raw_send)(void *, const uint8_t *, size_t),
              uint32_t (*now_ms)(void *), void *ctx, uint16_t epoch)
{
    memset(s, 0, sizeof(*s));
    s->raw_send = raw_send;
    s->now_ms   = now_ms;
    s->ctx      = ctx;
    s->epoch    = epoch;
}

void l2s_set_passive(l2s_t *s, int on) { s->passive = on; }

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
static void peer_restarted(l2s_t *s, uint16_t new_epoch)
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
    s->fin_queued      = 0;
    s->fin_acked       = 0;
    s->peer_reset      = 1;
}

void l2s_input(l2s_t *s, const uint8_t *pkt, size_t len)
{
    if (len < L2S_HDR_SIZE) return;
    uint8_t  type  = pkt[0];
    uint16_t epoch = get16(pkt + 1);
    uint16_t seq   = get16(pkt + 3);
    size_t   dlen  = get16(pkt + 5);
    /* Ethernet pads short frames, so trailing bytes beyond hdr+dlen are fine. */
    if (dlen > L2S_MSS || L2S_HDR_SIZE + dlen > len) return;
    const uint8_t *data = pkt + L2S_HDR_SIZE;

    if (!s->peer_known) {
        s->peer_known = 1;
        s->peer_epoch = epoch;
    } else if (epoch != s->peer_epoch) {
        peer_restarted(s, epoch);
    }
    s->last_rx_ms = s->now_ms(s->ctx);

    switch (type) {
    case L2S_HELLO:
        break;

    case L2S_DATA:
    case L2S_FIN:
        if (seq == s->rx_expected) {
            if (type == L2S_DATA) {
                if (L2S_RX_CAP - s->rx_len < dlen) return;   /* no room: stay silent, sender retries */
                memcpy(s->rx + s->rx_len, data, dlen);
                s->rx_len += dlen;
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
            s->tx_retries = 0;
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
        if (!s->passive && (!s->hello_sent || now - s->hello_ms >= L2S_RTO_MS)) l2s_hello(s);
    } else {
        if (now - s->last_rx_ms >= L2S_IDLE_DEAD_MS) { s->dead = 1; return; }
        if (now - s->last_tx_ms >= L2S_KEEPALIVE_MS) send_pkt(s, L2S_HELLO, 0, NULL, 0);
    }

    if (s->tx_inflight || s->tx_fin_inflight) {
        if (now - s->tx_sent_ms < L2S_RTO_MS) return;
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

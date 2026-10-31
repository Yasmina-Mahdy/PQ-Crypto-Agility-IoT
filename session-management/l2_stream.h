#ifndef L2_STREAM_H
#define L2_STREAM_H

/*
 * l2_stream.h
 *
 * A tiny reliable, ordered BYTE STREAM on top of unreliable layer-2 frames.
 * Portable C (no POSIX, no sockets): the same file builds on Linux and on the
 * ESP32. The caller supplies a raw_send() callback and feeds received frames to
 * l2s_input(); this file only does the TCP-like jobs that the handshake and the
 * AES-GCM record layer rely on:
 *
 *   - ordered, complete delivery (they reject gaps and replays)
 *   - retransmission when a frame is lost
 *   - connection reset detection (the peer rebooted)
 *
 * It is stop-and-wait (one unacknowledged segment at a time). That is slow, but
 * the link only carries a handshake and small sensor records, and it keeps the
 * code small enough to audit.
 *
 * Packet format (this is the PAYLOAD of an Ethernet frame whose EtherType is
 * L2S_ETHERTYPE; the Ethernet header itself is added by the link backend):
 *
 *   [ type : 1 ][ epoch : 2 LE ][ seq : 2 LE ][ len : 2 LE ][ data : len ]
 *
 *   type   L2S_HELLO  start / (re)announce a stream, no data
 *          L2S_DATA   len bytes of stream data, numbered by seq
 *          L2S_ACK    seq = the next DATA seq the sender of this ACK expects
 *          L2S_FIN    end of stream (consumes one seq, like a zero-length DATA)
 *   epoch  random per boot/per stream; a different epoch from the peer means
 *          "the peer restarted" and resets the receive side.
 *
 * Everything inside `data` is already encrypted by the session layer above;
 * this layer never sees plaintext keys and adds no secrecy of its own.
 *
 * Not thread-safe: use one l2s_t from one thread.
 */

#include <stdint.h>
#include <stddef.h>

#define L2S_ETHERTYPE   0x88B5u    /* IEEE "local experimental" EtherType 1 */
#define L2S_HDR_SIZE    7
#define L2S_MSS         1200       /* data bytes per frame: fits a 1500-byte MTU with margin */
#define L2S_TX_CAP      4096       /* bytes queued for sending */
#define L2S_RX_CAP      4096       /* bytes received but not yet read */
#define L2S_RTO_MS      150        /* retransmit timeout */
#define L2S_MAX_RETRIES 40         /* ~6 s of silence => link considered dead */
#define L2S_KEEPALIVE_MS 1000      /* once the peer is known: a HELLO when we sent nothing for this long */
#define L2S_IDLE_DEAD_MS 6000      /* ...and nothing at all heard from the peer for this long => dead */

enum { L2S_HELLO = 1, L2S_DATA = 2, L2S_ACK = 3, L2S_FIN = 4 };

typedef struct l2s {
    /* callbacks, set by l2s_init() */
    int      (*raw_send)(void *ctx, const uint8_t *pkt, size_t len);  /* 0 on success */
    uint32_t (*now_ms)(void *ctx);                                    /* monotonic ms */
    void      *ctx;

    uint16_t   epoch;           /* ours */
    uint16_t   peer_epoch;      /* theirs, valid once peer_known */
    int        peer_known;

    /* transmit side */
    uint8_t    tx[L2S_TX_CAP];
    size_t     tx_len;          /* queued bytes, tx[0..tx_len) */
    size_t     tx_inflight;     /* bytes at the front of tx currently awaiting an ACK */
    int        tx_fin_inflight; /* the in-flight segment is the FIN */
    uint16_t   tx_seq;          /* seq of the in-flight / next segment */
    uint32_t   tx_sent_ms;
    int        tx_retries;
    int        fin_queued;      /* l2s_close() called */
    int        fin_acked;

    /* receive side */
    uint8_t    rx[L2S_RX_CAP];
    size_t     rx_len;
    uint16_t   rx_expected;
    int        rx_fin;          /* peer's FIN was received in order */

    uint32_t   hello_ms;        /* last HELLO sent; HELLOs repeat until the peer is heard */
    int        hello_sent;
    int        passive;         /* l2s_set_passive(): do not announce, wait for the peer to speak first */
    uint32_t   last_tx_ms;      /* any packet sent (keepalive timing) */
    uint32_t   last_rx_ms;      /* any packet received from the peer (idle-dead timing) */

    int        dead;            /* retries exhausted */
    int        peer_reset;      /* peer restarted since the last l2s_take_reset() */
} l2s_t;

/* epoch should be random per run (e.g. from a CSPRNG or esp_random()). */
void   l2s_init(l2s_t *s,
                int (*raw_send)(void *, const uint8_t *, size_t),
                uint32_t (*now_ms)(void *), void *ctx, uint16_t epoch);

/* Passive (on != 0): l2s_tick() does not announce us; the stream waits until the peer's
 * first packet arrives (a device listening for its gateway). Set right after l2s_init(). */
void   l2s_set_passive(l2s_t *s, int on);

/* Send a HELLO so the peer learns we exist (also re-sent by l2s_tick until
 * the first packet from the peer arrives). */
void   l2s_hello(l2s_t *s);

/* Queue bytes for sending. Returns how many were accepted (0..len). */
size_t l2s_write(l2s_t *s, const uint8_t *data, size_t len);
size_t l2s_tx_space(const l2s_t *s);

/* Take received bytes. Returns how many were copied (0..max). */
size_t l2s_read(l2s_t *s, uint8_t *out, size_t max);

/* Drop n bytes from the front of the receive buffer (after reading s->rx directly). */
void   l2s_consume(l2s_t *s, size_t n);

/* No more data will be written; send FIN once everything queued is acked. */
void   l2s_close(l2s_t *s);

/* Feed one received packet (an Ethernet payload). Malformed packets are ignored. */
void   l2s_input(l2s_t *s, const uint8_t *pkt, size_t len);

/* Drive retransmission and send the next segment. Call every ~20 ms and after
 * l2s_write()/l2s_input(). Once the peer is known it also keeps the link alive: a HELLO
 * after L2S_KEEPALIVE_MS without sending, and `dead` after L2S_IDLE_DEAD_MS without
 * hearing anything, so a vanished peer is noticed even while no data is flowing. */
void   l2s_tick(l2s_t *s);

/* 1 once, after the peer restarted (new epoch). */
int    l2s_take_reset(l2s_t *s);

/* Everything we queued, including FIN, has been acknowledged. */
int    l2s_tx_done(const l2s_t *s);

#endif /* L2_STREAM_H */

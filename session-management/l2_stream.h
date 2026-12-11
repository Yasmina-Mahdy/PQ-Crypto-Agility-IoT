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
 *   - once the session's handshake is done: frame authentication (see below)
 *
 * It is stop-and-wait (one unacknowledged segment at a time). That is slow, but
 * the link only carries a handshake and small sensor records, and it keeps the
 * code small enough to audit.
 *
 * Packet format (this is the PAYLOAD of an Ethernet frame whose EtherType is
 * L2S_ETHERTYPE; the Ethernet header itself is added by the link backend):
 *
 *   [ type : 1 ][ epoch : 4 LE ][ dst : 4 LE ][ seq : 2 LE ][ len : 2 LE ][ data : len ]
 *                                                                           [ ctr : 4 LE ][ tag : 16 ]   (tagged frames only)
 *
 *   type   L2S_HELLO  start / (re)announce a stream, no data
 *          L2S_DATA   len bytes of stream data, numbered by seq
 *          L2S_ACK    seq = the next DATA seq the sender of this ACK expects
 *          L2S_BUSY   "alive, but no room for segment seq": seq = the receiver's next expected
 *                     DATA seq, which it could not take because its receive buffer is full
 *                     (the application is not reading). The sender keeps the segment and
 *                     retries later with exponential backoff (see l2s_tick()) instead of
 *                     declaring the link dead. Tagged like any other frame when frame
 *                     authentication is on; not a session-start packet; a peer that does not
 *                     know this type ignores it (and then sees plain silence, as before).
 *          L2S_FIN    end of stream (consumes one seq, like a zero-length DATA)
 *          | L2S_TAGGED: the ctr/tag trailer follows the data
 *   epoch  random per boot/per stream; a different epoch from the peer means
 *          "the peer restarted" and resets the receive side. 32 bits, so a rebooted
 *          peer that happens to draw its previous epoch again (and is therefore not
 *          seen as restarted) is a 1-in-2^32 event; with 16 bits it was 1 in 65536.
 *          A packet carrying one of the peer's EARLIER epochs (a frame from a run that
 *          is over, arriving late or replayed) is dropped: it must not be taken for
 *          yet another restart, which would tear down the session that replaced it.
 *   dst    the RECEIVER's epoch as the sender knows it (0 = it has not heard from the
 *          receiver yet). The other direction of the same problem: when WE restart, the
 *          peer's late frames to our previous run carry the peer's unchanged epoch, so
 *          `epoch` cannot reveal them -- dst does, and they are dropped (their seq / ACK
 *          numbers belong to the old run's stream). A DATA / FIN / ACK / BUSY with dst = 0 is
 *          not taken either: the receiver answers it with a HELLO, the sender learns the
 *          receiver's epoch and resends at once. HELLOs need no dst.
 *
 * Frame authentication. Without it, anyone on the link could forge any of the above: a
 * frame with a made-up epoch ended the session (denial of service; the data itself is
 * protected by the AES-GCM layer above either way). Right after the handshake's key
 * exchange both sides hand the stream two per-direction keys from the session's key
 * schedule (l2s_set_auth()):
 *
 *   ctr  frame counter, +1 for every tagged frame we send (retransmissions included)
 *   tag  the first 16 bytes of HMAC-SHA256(key, header || data || ctr)
 *
 * A stream that requires tags drops every frame without a valid tag, every frame whose
 * counter is not above the last one accepted (replays), and every epoch change: an
 * authenticated session cannot be ended by an unauthenticated frame. A stream that has the
 * keys but has not yet seen a tagged frame (the gateway, between its key exchange and the
 * device's first tagged frame) still takes untagged frames, but no longer an untagged epoch
 * change: the window in which a forged "I restarted" could end the handshake is closed. The peer really
 * restarting is then noticed by its silence (L2S_IDLE_DEAD_MS), or, on the gateway, by the
 * application once the peer's NEW session completes its handshake (it then closes the old
 * one; see l2_link.h).
 *
 * Switching on, without a flag day and without an unprotected window after the handshake:
 * the gateway derives its keys right after SENDING its key exchange and installs them
 * (peer_has_keys = 0: it keeps sending untagged frames until the first valid tagged frame
 * arrives). The device derives them on READING that key exchange, so it knows the gateway
 * already has them and tags at once (peer_has_keys = 1). From the first valid tagged frame
 * on, a side tags everything and requires tags. Every handshake message after the key
 * exchange -- certificates, CertVerify, Finished -- therefore travels in tagged frames: the
 * device's from the start, the gateway's from the device's first one on. Both directions
 * require tags before either side completes the handshake (the last message each way is
 * tagged). What stays unauthenticated are the hellos and the key exchange themselves, when
 * no key exists yet. Tags before the certificates are checked only bind frames to whoever
 * ran the key exchange; a man in the middle that did so still fails CertVerify / Finished.
 * A stream WITHOUT keys ignores tagged frames: they belong to a keyed session it is not
 * part of (e.g. we restarted). A peer that never tags (built without this) leaves the
 * stream unauthenticated, as before.
 *
 * Everything inside `data` is already encrypted by the session layer above;
 * this layer never sees plaintext keys of that layer and adds no secrecy of its own.
 *
 * Not thread-safe: use one l2s_t from one thread.
 */

#include <stdint.h>
#include <stddef.h>

#define L2S_ETHERTYPE   0x88B5u    /* IEEE "local experimental" EtherType 1 */
#define L2S_HDR_SIZE    13         /* type, epoch, dst, seq, len */
#define L2S_MSS         1200       /* data bytes per frame: fits a 1500-byte MTU with margin */
#define L2S_TAGGED      0x80u      /* type flag: a [ctr][tag] trailer follows the data */
#define L2S_CTR_SIZE    4
#define L2S_TAG_SIZE    16
#define L2S_TRAILER     (L2S_CTR_SIZE + L2S_TAG_SIZE)
#define L2S_MAX_PKT     (L2S_HDR_SIZE + L2S_MSS + L2S_TRAILER)   /* largest packet, for buffers */
#define L2S_KEY_SIZE    32
#define L2S_TX_CAP      4096       /* bytes queued for sending */
#define L2S_RX_CAP      4096       /* bytes received but not yet read */
#define L2S_RTO_MS      150        /* retransmit timeout */
#define L2S_MAX_RETRIES 40         /* ~6 s of silence => link considered dead */
#define L2S_BUSY_RTO_MAX_MS 2400   /* backoff cap while the peer reports it is full (L2S_BUSY) */
#define L2S_BUSY_MAX_MS 60000      /* peer full for this long without taking the segment => dead */
#define L2S_KEEPALIVE_MS 1000      /* once the peer is known: a HELLO when we sent nothing for this long */
#define L2S_IDLE_DEAD_MS 6000      /* ...and nothing at all heard from the peer for this long => dead */
#define L2S_OLD_EPOCHS  4          /* earlier peer epochs remembered (packets carrying them are dropped) */

enum { L2S_HELLO = 1, L2S_DATA = 2, L2S_ACK = 3, L2S_FIN = 4, L2S_BUSY = 5 };

/* HMAC-SHA256 (crypto_api.h's hmac_sha256 has this signature): 32 bytes to out, 0 on success. */
typedef int (*l2s_mac_fn)(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t *out);

typedef struct l2s {
    /* callbacks, set by l2s_init() */
    int      (*raw_send)(void *ctx, const uint8_t *pkt, size_t len);  /* 0 on success */
    uint32_t (*now_ms)(void *ctx);                                    /* monotonic ms */
    void      *ctx;

    uint32_t   epoch;           /* ours */
    uint32_t   peer_epoch;      /* theirs, valid once peer_known */
    int        peer_known;
    uint32_t   old_epoch[L2S_OLD_EPOCHS];   /* the peer's earlier epochs, see l2s_add_old_epoch() */
    int        n_old_epoch;
    int        old_epoch_next;  /* ring position of the next one to overwrite */

    /* frame authentication, see l2s_set_auth() */
    l2s_mac_fn mac;             /* NULL: no keys */
    uint8_t    key_tx[L2S_KEY_SIZE];
    uint8_t    key_rx[L2S_KEY_SIZE];
    int        auth_tx;         /* our frames carry a tag */
    int        auth_req;        /* the peer's frames must carry a valid tag (it has shown it holds the keys) */
    uint32_t   tx_ctr;          /* counter of the last tagged frame sent */
    uint32_t   rx_ctr;          /* highest counter accepted */

    /* transmit side */
    uint8_t    tx[L2S_TX_CAP];
    size_t     tx_len;          /* queued bytes, tx[0..tx_len) */
    size_t     tx_inflight;     /* bytes at the front of tx currently awaiting an ACK */
    int        tx_fin_inflight; /* the in-flight segment is the FIN */
    uint16_t   tx_seq;          /* seq of the in-flight / next segment */
    uint32_t   tx_sent_ms;
    int        tx_retries;      /* retransmissions without any answer (BUSY counts as an answer) */
    uint32_t   rto_ms;          /* current retransmit wait: L2S_RTO_MS, doubled per BUSY up to L2S_BUSY_RTO_MAX_MS */
    uint32_t   busy_since_ms;   /* first BUSY of the current "peer full" spell (nonzero), 0 = not busy */
    uint32_t   busy_count;      /* BUSY replies accepted for our in-flight segment (statistics) */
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
    int        quiet;           /* l2s_set_quiet(): no keepalive HELLOs (ACKs and data still go out) */
    uint32_t   last_tx_ms;      /* any packet sent (keepalive timing) */
    uint32_t   last_rx_ms;      /* any packet received from the peer (idle-dead timing) */
    uint32_t   init_ms;         /* l2s_init() time: a passive / quiet stream whose peer never answers expires */

    int        dead;            /* retries exhausted */
    int        peer_reset;      /* peer restarted since the last l2s_take_reset() */
} l2s_t;

/* epoch should be random per run (e.g. from a CSPRNG or esp_random()). */
void   l2s_init(l2s_t *s,
                int (*raw_send)(void *, const uint8_t *, size_t),
                uint32_t (*now_ms)(void *), void *ctx, uint32_t epoch);

/* Passive (on != 0): l2s_tick() does not announce us; the stream waits until the peer's
 * first packet arrives (a device listening for its gateway). Set right after l2s_init(). */
void   l2s_set_passive(l2s_t *s, int on);

/* Quiet (on != 0): l2s_tick() sends no keepalive HELLOs (ACKs and data still go out) until the
 * peer sends stream data. For an incoming session nobody has accepted yet (l2_link.c): a bare
 * HELLO -- forged, or another link's keepalive -- gets no reply, so two links cannot keep
 * starting sessions off each other's keepalives, and such a session ends after
 * L2S_IDLE_DEAD_MS. A real peer sends its first handshake message at once, which ends the quiet. */
void   l2s_set_quiet(l2s_t *s, int on);

/* Install the frame keys right after the key exchange (see the header comment), once per
 * session: key_tx tags what we send (session_ctx_t.l2_key_enc), key_rx checks what we receive
 * (l2_key_dec). peer_has_keys = 1 on the device (it derives last, on reading the gateway's key
 * exchange: it tags at once), 0 on the gateway (it tags once the device's first valid tagged
 * frame arrives). Calling it again resets the counters: do not, on a rekey. */
void   l2s_set_auth(l2s_t *s, l2s_mac_fn mac, const uint8_t key_tx[L2S_KEY_SIZE],
                    const uint8_t key_rx[L2S_KEY_SIZE], int peer_has_keys);

/* 1 once the peer has proven it holds the keys: from then on, frames without a valid tag
 * (including any epoch change, i.e. a claimed restart) cannot affect this stream. */
int    l2s_authenticated(const l2s_t *s);

/* 1 once l2s_set_auth() installed the keys (even before the peer's first tagged frame): from
 * then on an untagged epoch change is not taken for a restart (l2_link.c relies on this too). */
int    l2s_has_keys(const l2s_t *s);

/* Send a HELLO so the peer learns we exist (also re-sent by l2s_tick until
 * the first packet from the peer arrives). */
void   l2s_hello(l2s_t *s);

/* Queue bytes for sending. Returns how many were accepted (0..len). */
size_t l2s_write(l2s_t *s, const uint8_t *data, size_t len);
/* How many bytes can still be queued for sending. */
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
 * l2s_write()/l2s_input(). The in-flight segment is retransmitted after rto_ms: normally
 * the fixed L2S_RTO_MS (ordinary loss), but each L2S_BUSY reply ("alive but full") doubles
 * it, up to L2S_BUSY_RTO_MAX_MS, and it returns to L2S_RTO_MS once the segment is acked.
 * A BUSY reply also counts as an answer (the retry counter restarts), so a slow reader does
 * not get its peer declared dead after L2S_MAX_RETRIES; a peer that stays full for
 * L2S_BUSY_MAX_MS does (`dead`). Once the peer is known it also keeps the link alive: a HELLO
 * after L2S_KEEPALIVE_MS without sending, and `dead` after L2S_IDLE_DEAD_MS without
 * hearing anything, so a vanished peer is noticed even while no data is flowing. */
void   l2s_tick(l2s_t *s);

/* Epochs of the peer's earlier runs. l2s_input() drops every packet carrying one (a late or
 * replayed frame of a session that is over), and adds the old epoch itself when the peer
 * restarts. Call l2s_add_old_epoch() right after l2s_init() to carry them over from an
 * earlier l2s_t for the same peer (l2s_init() forgets them). The last L2S_OLD_EPOCHS are kept. */
void   l2s_add_old_epoch(l2s_t *s, uint32_t epoch);
/* Return 1 if this epoch is older than the current one (a late frame from before a rekey). */
int    l2s_is_old_epoch(const l2s_t *s, uint32_t epoch);

/* 1 once, after the peer restarted (new epoch). */
int    l2s_take_reset(l2s_t *s);

/* Everything we queued, including FIN, has been acknowledged. */
int    l2s_tx_done(const l2s_t *s);

#endif /* L2_STREAM_H */

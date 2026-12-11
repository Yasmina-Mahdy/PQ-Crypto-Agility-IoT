#ifndef L2_LINK_H
#define L2_LINK_H

/*
 * l2_link.h  (Linux)
 *
 * Gives the existing session code a plain socket fd that is carried over layer 2.
 *
 * gateway.c / server.c / net_utils.h / data_channel.h all work on an `int fd`
 * (read, write, recv(MSG_PEEK), poll). Instead of rewriting them, l2_accept() /
 * l2_dial() return one end of an AF_UNIX stream socketpair; a background thread
 * (the "pump") moves bytes between the other end and reliable layer-2 frames
 * (l2_stream.c). The handshake and the AES-GCM records run unchanged on top.
 * No IP and no TCP are involved on the wire: only Ethernet frames with
 * EtherType 0x88B5.
 *
 * Link specs (the string given to --l2):
 *   "IFACE"            raw Ethernet frames on a real interface (AF_PACKET, needs
 *                      root or CAP_NET_RAW), e.g. "wlx00e030939878"
 *   "unix:OWN,PEER"    datagrams between AF_UNIX socket paths: OWN is ours, PEER the
 *                      one a plain l2_dial() reaches. Same pump, same protocol, no root;
 *                      used by the tests.
 *   "unix:OWN"         the same, without a default peer (a gateway with many devices).
 *
 * Many peers at once: one stream per peer address (MAC, or socket path for unix:) and
 * epoch. A peer's first HELLO / DATA seq 0 starts a session that l2_accept() hands out.
 * A new epoch from a known peer means it restarted -- or that someone on the link claims
 * it did, since nothing about that frame is authenticated:
 *   - a session that is not authenticated yet ends, and the new epoch starts a new one;
 *   - an AUTHENTICATED session (l2_set_frame_keys(), then the peer's first valid tagged
 *     frame) is NOT ended. The new epoch starts a second session with the same address
 *     alongside it. The application replaces the old session only once the new one's
 *     handshake has completed (gateway.c: the router closes the device's previous
 *     connection when the same certificate name connects again), and an old session whose
 *     peer really is gone ends by itself after L2S_IDLE_DEAD_MS of silence.
 * So a forged "I restarted" frame can no longer end an authenticated session.
 */

#include <stddef.h>
#include <stdint.h>
#include "l2_stream.h"

typedef struct l2_link l2_link_t;

/* A peer's link address: a MAC on a real interface, a socket path on unix:. */
typedef struct {
    uint8_t mac[6];
    char    path[108];          /* "" on a real interface */
} l2_addr_t;

/* Open the link. Returns NULL (and prints why) on failure. */
l2_link_t *l2_open(const char *spec);
/* Close the layer-2 link and free it. */
void       l2_close(l2_link_t *l);

/* Wait for a peer to announce itself and start a session. Returns the app-side
 * fd, or -1 on error. timeout_ms < 0 waits forever; 0 -> -1 with errno EAGAIN on timeout.
 * l2_accept_from() also returns the peer's address. */
int l2_accept(l2_link_t *l, int timeout_ms);
/* Wait up to timeout_ms for a peer to start a session. The peer address goes into peer_out. */
int l2_accept_from(l2_link_t *l, int timeout_ms, l2_addr_t *peer_out);

/* Announce ourselves and start a session without waiting for the peer to speak first.
 * l2_dial(): broadcast on a real interface (the first station to answer becomes the peer),
 * the spec's PEER on unix:. l2_dial_addr(): only to `peer` (a gateway reaching one device);
 * -1 with errno EBUSY if a session with that peer is already open.
 * Returns the app-side fd, or -1. Whether anyone answered shows up as data (or a timeout)
 * on the fd. */
int l2_dial(l2_link_t *l);
/* Start a session with the peer at this address. */
int l2_dial_addr(l2_link_t *l, const l2_addr_t *peer);

/* Number of open sessions (accepted, pending or dialled). */
int l2_session_count(l2_link_t *l);

/* Frame authentication for the session behind `fd` (an fd from l2_accept / l2_dial), right
 * after its key exchange, once -- see l2_stream.h. mac = crypto_api.h's hmac_sha256; key_tx =
 * session_ctx_t.l2_key_enc, key_rx = .l2_key_dec. peer_has_keys: 1 on the device (it derives on
 * reading the gateway's key exchange), 0 on the gateway (it derives after sending it). Both
 * directions are then authenticated before the handshake completes. 0, or -1 with errno ENOENT
 * if fd is not one of this link's sessions (e.g. a TCP connection), EINVAL for a bad fd / no mac. */
int l2_set_frame_keys(l2_link_t *l, int fd, l2s_mac_fn mac, const uint8_t key_tx[L2S_KEY_SIZE],
                      const uint8_t key_rx[L2S_KEY_SIZE], int peer_has_keys);

/* 1 if the session behind fd is authenticated (its peer has sent a valid tagged frame). */
int l2_session_authenticated(l2_link_t *l, int fd);

/* "aa:bb:cc:dd:ee:ff" or "unix:/path" (a bare "/path" too). 0 / -1. */
int  l2_parse_addr(const char *s, l2_addr_t *out);
/* Write an address as text (aa:bb:cc:dd:ee:ff, or unix:PATH) into out. */
void l2_format_addr(const l2_addr_t *a, char *out, size_t cap);
/* Return 1 if the two addresses are the same. */
int  l2_addr_equal(const l2_addr_t *a, const l2_addr_t *b);

#endif /* L2_LINK_H */

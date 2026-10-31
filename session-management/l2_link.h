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
 * Many peers at once: one stream per peer address (MAC, or socket path for unix:).
 * A peer's first HELLO / DATA seq 0 starts a session that l2_accept() hands out; a
 * new epoch from a known peer (it restarted) ends that session and starts a new one.
 */

#include <stddef.h>
#include <stdint.h>

typedef struct l2_link l2_link_t;

/* A peer's link address: a MAC on a real interface, a socket path on unix:. */
typedef struct {
    uint8_t mac[6];
    char    path[108];          /* "" on a real interface */
} l2_addr_t;

/* Open the link. Returns NULL (and prints why) on failure. */
l2_link_t *l2_open(const char *spec);
void       l2_close(l2_link_t *l);

/* Wait for a peer to announce itself and start a session. Returns the app-side
 * fd, or -1 on error. timeout_ms < 0 waits forever; 0 -> -1 with errno EAGAIN on timeout.
 * l2_accept_from() also returns the peer's address. */
int l2_accept(l2_link_t *l, int timeout_ms);
int l2_accept_from(l2_link_t *l, int timeout_ms, l2_addr_t *peer_out);

/* Announce ourselves and start a session without waiting for the peer to speak first.
 * l2_dial(): broadcast on a real interface (the first station to answer becomes the peer),
 * the spec's PEER on unix:. l2_dial_addr(): only to `peer` (a gateway reaching one device);
 * -1 with errno EBUSY if a session with that peer is already open.
 * Returns the app-side fd, or -1. Whether anyone answered shows up as data (or a timeout)
 * on the fd. */
int l2_dial(l2_link_t *l);
int l2_dial_addr(l2_link_t *l, const l2_addr_t *peer);

/* Number of open sessions (accepted, pending or dialled). */
int l2_session_count(l2_link_t *l);

/* "aa:bb:cc:dd:ee:ff" or "unix:/path" (a bare "/path" too). 0 / -1. */
int  l2_parse_addr(const char *s, l2_addr_t *out);
void l2_format_addr(const l2_addr_t *a, char *out, size_t cap);
int  l2_addr_equal(const l2_addr_t *a, const l2_addr_t *b);

#endif /* L2_LINK_H */

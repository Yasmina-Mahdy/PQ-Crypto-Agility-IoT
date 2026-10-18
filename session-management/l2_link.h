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
 *   "unix:OWN,PEER"    datagrams between two AF_UNIX socket paths. Same pump,
 *                      same protocol, no root; used by the tests.
 *
 * One peer at a time: the first station heard is locked in by MAC; its restart
 * (new epoch) ends the session and l2_accept() waits for the next one.
 */

typedef struct l2_link l2_link_t;

/* Open the link. Returns NULL (and prints why) on failure. */
l2_link_t *l2_open(const char *spec);
void       l2_close(l2_link_t *l);

/* Wait for a peer to announce itself and start a session. Returns the app-side
 * fd, or -1 on error. timeout_ms < 0 waits forever; 0 -> -1 with errno EAGAIN on timeout. */
int l2_accept(l2_link_t *l, int timeout_ms);

/* Announce ourselves (broadcast HELLO) and start a session without waiting for
 * the peer to speak first. Returns the app-side fd, or -1. */
int l2_dial(l2_link_t *l);

#endif /* L2_LINK_H */

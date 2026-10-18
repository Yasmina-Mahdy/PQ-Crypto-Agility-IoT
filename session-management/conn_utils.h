#ifndef CONN_UTILS_H
#define CONN_UTILS_H

/*
 * conn_utils.h
 *
 * TCP connection setup shared by gateway.c and server.c. Which side dials and
 * which side listens is a startup choice (the handshake roles are separate and
 * stay tied to Server/Gateway identity, not to who opened the socket).
 *
 * Established sockets get TCP keepalive so a session that is meant to stay open
 * for hours is not silently dropped by NAT / firewall idle timers, and so a dead
 * peer is noticed instead of hanging in read() forever.
 */

#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>

/* Keepalive + no Nagle delay (small records). Best-effort: errors are ignored. */
static inline void conn_tune(int fd) {
    int on = 1;
    setsockopt(fd, SOL_SOCKET,  SO_KEEPALIVE, &on, sizeof(on));
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY,  &on, sizeof(on));
#ifdef TCP_KEEPIDLE
    int idle = 30, intvl = 10, cnt = 3;       /* dead peer noticed in ~60 s */
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE,  &idle,  sizeof(idle));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof(intvl));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT,   &cnt,   sizeof(cnt));
#endif
}

/* Dial host:port. Returns a connected, tuned fd, or -1 (error already printed). */
static inline int conn_dial(const char *host, int port) {
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port   = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) <= 0) {
        fprintf(stderr, "Invalid address: %s\n", host);
        return -1;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); return -1; }
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("connect");
        close(fd);
        return -1;
    }
    conn_tune(fd);
    return fd;
}

/* Bind + listen on all interfaces. Returns the listening fd, or -1. */
static inline int conn_listen(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); return -1; }
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port        = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind"); close(fd); return -1; }
    if (listen(fd, 1) < 0) { perror("listen"); close(fd); return -1; }
    return fd;
}

/* Accept one connection. Returns a tuned fd (peer address in ip_out/port_out) or -1. */
static inline int conn_accept(int listen_fd, char ip_out[INET_ADDRSTRLEN], unsigned *port_out) {
    struct sockaddr_in peer;
    socklen_t plen = sizeof(peer);
    int fd = accept(listen_fd, (struct sockaddr *)&peer, &plen);
    if (fd < 0) { perror("accept"); return -1; }
    inet_ntop(AF_INET, &peer.sin_addr, ip_out, INET_ADDRSTRLEN);
    if (port_out) *port_out = ntohs(peer.sin_port);
    conn_tune(fd);
    return fd;
}

#endif /* CONN_UTILS_H */

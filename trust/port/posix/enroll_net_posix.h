#ifndef ENROLL_NET_POSIX_H
#define ENROLL_NET_POSIX_H

/*
 * enroll_net_posix.h — host-side transport for the console's `enroll` /
 * `enroll-fetch` commands (client_console.h), shared by client.c and server.c.
 * The ESP32 uses Wi-Fi instead (firmware/esp32_console/main/net_enroll.c). Include from exactly
 * one translation unit per program: the functions are static.
 *
 * The enrollment service (ca/tools/enroll_server.py) is at
 * $PQ_ENROLL_HOST:$PQ_ENROLL_PORT (port default 9100). Wire format:
 * trust/include/enroll_proto.h.
 */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE   /* getaddrinfo / sockets under -std=c11 */
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netdb.h>
#include <poll.h>
#include <netinet/in.h>

/* Host build: just sleep; a piped console has no keypress to watch for. */
static int host_wait_ms(unsigned ms) { usleep((useconds_t)ms * 1000u); return 0; }

/* One exchange on a connected socket: send `req`, half-close, read the reply until the peer
 * closes. Takes ownership of fd (closes it). Returns 0 / -1. */
static int enroll_xfer(int fd, const uint8_t *req, size_t req_len,
                       uint8_t *resp, size_t resp_cap, size_t *resp_len)
{
    int rc = -1;
    struct timeval tv = { .tv_sec = 10 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    for (size_t off = 0; off < req_len; ) {
        ssize_t w = send(fd, req + off, req_len - off, MSG_NOSIGNAL);
        if (w <= 0) { fprintf(stderr, "send failed: %s\n", strerror(errno)); goto out; }
        off += (size_t)w;
    }
    shutdown(fd, SHUT_WR);
    size_t got = 0;
    for (;;) {
        if (got == resp_cap) { fprintf(stderr, "reply longer than %zu bytes\n", resp_cap); goto out; }
        ssize_t r = recv(fd, resp + got, resp_cap - got, 0);
        if (r < 0) { fprintf(stderr, "receive failed: %s\n", strerror(errno)); goto out; }
        if (r == 0) break;
        got += (size_t)r;
    }
    *resp_len = got;
    rc = 0;
out:
    close(fd);
    return rc;
}

/* Host-side transport for the console's `enroll` / `enroll-fetch` (the ESP32 uses Wi-Fi instead):
 * the enrollment service is at $PQ_ENROLL_HOST:$PQ_ENROLL_PORT (port default 9100). */
static int posix_net_exchange(const uint8_t *req, size_t req_len,
                              uint8_t *resp, size_t resp_cap, size_t *resp_len)
{
    const char *host = getenv("PQ_ENROLL_HOST"), *port = getenv("PQ_ENROLL_PORT");
    if (!host || !*host) { fprintf(stderr, "set PQ_ENROLL_HOST (and optionally PQ_ENROLL_PORT)\n"); return -1; }
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, (port && *port) ? port : "9100", &hints, &res) != 0 || !res) return -1;
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) { freeaddrinfo(res); return -1; }
    struct timeval tv = { .tv_sec = 10 };
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        fprintf(stderr, "connect to %s failed: %s\n", host, strerror(errno));
        close(fd);
        freeaddrinfo(res);
        return -1;
    }
    freeaddrinfo(res);
    return enroll_xfer(fd, req, req_len, resp, resp_cap, resp_len);
}

/*
 * Reverse direction, for a device that has a public address and a CA side that does not:
 * the device LISTENS and the enrollment service dials in (`enroll_server.py --dial HOST:PORT`).
 * The conversation is unchanged — the device still sends the request and reads the reply —
 * only who opened the TCP connection differs. Each exchange waits for one inbound connection.
 * Nothing about a connection is trusted: a forged reply cannot install a certificate, since
 * the device checks it against its baked-in CA key and its own public key.
 */
static int g_enroll_listen_fd = -1;

static inline int enroll_listen(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); return -1; }
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family      = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port        = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(fd, 4) != 0) {
        perror("enrollment listen");
        close(fd);
        return -1;
    }
    g_enroll_listen_fd = fd;
    return 0;
}

#define ENROLL_ACCEPT_WAIT_MS 120000   /* time to start the CA side after the device */

static inline int posix_net_exchange_inbound(const uint8_t *req, size_t req_len,
                                      uint8_t *resp, size_t resp_cap, size_t *resp_len)
{
    if (g_enroll_listen_fd < 0) { fprintf(stderr, "enrollment listener not started\n"); return -1; }
    for (int waited = 0; waited < ENROLL_ACCEPT_WAIT_MS; ) {
        struct pollfd p = { .fd = g_enroll_listen_fd, .events = POLLIN };
        int r = poll(&p, 1, 1000);
        if (r < 0 && errno != EINTR) { perror("poll"); return -1; }
        if (r <= 0) { waited += 1000; continue; }
        int fd = accept(g_enroll_listen_fd, NULL, NULL);
        if (fd < 0) continue;
        /* A connection the CA side already gave up on (it dials again after its own timeout)
         * sits in the queue already closed: skip it instead of failing the exchange. */
        char b;
        if (recv(fd, &b, 1, MSG_PEEK | MSG_DONTWAIT) == 0) { close(fd); continue; }
        return enroll_xfer(fd, req, req_len, resp, resp_cap, resp_len);
    }
    fprintf(stderr, "no connection from the CA side within %d s\n", ENROLL_ACCEPT_WAIT_MS / 1000);
    return -1;
}

#endif /* ENROLL_NET_POSIX_H */

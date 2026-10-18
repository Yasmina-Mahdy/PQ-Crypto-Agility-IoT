#ifndef ENROLL_NET_POSIX_H
#define ENROLL_NET_POSIX_H

/*
 * enroll_net_posix.h — host-side transport for the console's `enroll` /
 * `enroll-fetch` commands (client_console.h), shared by client.c and server.c.
 * The ESP32 uses Wi-Fi instead (esp32/main/net_enroll.c). Include from exactly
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

/* Host build: just sleep; a piped console has no keypress to watch for. */
static int host_wait_ms(unsigned ms) { usleep((useconds_t)ms * 1000u); return 0; }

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
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    int rc = -1;
    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) { fprintf(stderr, "connect to %s failed: %s\n", host, strerror(errno)); goto out; }
    for (size_t off = 0; off < req_len; ) {
        ssize_t w = send(fd, req + off, req_len - off, 0);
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
    freeaddrinfo(res);
    return rc;
}

#endif /* ENROLL_NET_POSIX_H */

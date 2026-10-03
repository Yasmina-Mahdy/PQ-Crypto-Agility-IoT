/*
 * client.c — Client node (trust-anchor verifier)
 *
 * A small wolfSSL-backed node that carries the same build-time trust as the
 * Server and Gateway: the CA public key and its own CA-issued certificate are
 * compiled in (trust/generated/, written by `ca_tool embed --node client`),
 * its secret key lives in a 0600 file. It does not take part in the
 * Gateway <-> Server handshake; it answers "was this certificate issued by
 * OUR CA?" and "is my own baked identity intact?".
 *
 * Only wolfCrypt is linked — no liboqs, libsodium or OpenSSL.
 *
 * Usage:
 *   ./client <classical|pq> <peer_cert.der> [expected_cn]   check a peer cert
 *   ./client --self-test                                    check own identity (cert + key file)
 *   ./client --console                                      interactive command loop on stdin/stdout —
 *                                                           the same loop the ESP32 runs on its UART
 *                                                           (client_console.c); type 'help'
 *
 * Exit status: 0 accepted / self-test passed, 1 rejected / failed, 2 usage.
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

#include "session-management/session_ctx.h"
#include "trust/include/trust_anchor.h"
#include "trust/include/der_min.h"
#include "client_console.h"

#define MAX_CERT_FILE 8192

static const char *mode_name(sig_mode_t m) { return m == SIG_PQ ? "ML-DSA-65" : "Ed25519"; }

static int read_file(const char *path, uint8_t *buf, size_t cap, size_t *len_out)
{
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); return -1; }
    size_t n = fread(buf, 1, cap, f);
    int too_big = (fgetc(f) != EOF);
    fclose(f);
    if (n == 0 || too_big) {
        fprintf(stderr, "%s: empty or larger than %d bytes\n", path, MAX_CERT_FILE);
        return -1;
    }
    *len_out = n;
    return 0;
}

static int check_peer(sig_mode_t mode, const char *path, const char *expected_cn)
{
    uint8_t der[MAX_CERT_FILE];
    size_t der_len;
    if (read_file(path, der, sizeof(der), &der_len) < 0) return 1;

    uint8_t pk[2048];
    size_t pk_len = 0;
    if (trust_verify_peer_cert(mode, der, der_len, expected_cn, pk, sizeof(pk), &pk_len) < 0) {
        printf("REJECTED  %s  (not issued by the baked-in CA, or wrong identity)\n", path);
        return 1;
    }

    char cn[64] = "?";
    der_cert_subject_cn(der, der_len, cn, sizeof(cn));
    printf("ACCEPTED  %s\n", path);
    printf("  algorithm  : %s\n", mode_name(mode));
    printf("  subject CN : %s\n", cn);
    printf("  public key : %zu bytes, starts %02X%02X%02X%02X...\n",
           pk_len, pk[0], pk[1], pk[2], pk[3]);
    return 0;
}

static int self_test(void)
{
    int failed = 0;
    printf("Client identity self-test (node '%s', CN '%s')\n", trust_node_name(), trust_node_cn());
    for (int m = SIG_CLASSICAL; m <= SIG_PQ; m++) {
        uint8_t pk[2048], sk[8192];
        int rc = trust_load_node_identity((sig_mode_t)m, pk, sk);
        printf("  %-9s : %s\n", mode_name((sig_mode_t)m),
               rc == 0 ? "OK (cert verifies under baked CA key, secret key matches cert)" : "FAILED");
        if (rc != 0) failed = 1;
    }
    return failed;
}

static int stdin_getch(void) { return getchar(); }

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

int main(int argc, char *argv[])
{
    if (argc == 2 && strcmp(argv[1], "--self-test") == 0) return self_test();
    if (argc == 2 && strcmp(argv[1], "--console") == 0) {
        client_io_t io = { stdin_getch, 0, posix_net_exchange, host_wait_ms };
        trust_set_trace(stdout);      /* narrate each certificate check, as on the device */
        trust_set_dump(0);            /* summaries only; `info full` shows keys / PEM */
        return client_console_run(&io);
    }

    if (argc >= 3 && argc <= 4) {
        sig_mode_t mode;
        if      (strcmp(argv[1], "classical") == 0) mode = SIG_CLASSICAL;
        else if (strcmp(argv[1], "pq") == 0)        mode = SIG_PQ;
        else goto usage;
        return check_peer(mode, argv[2], argc == 4 ? argv[3] : NULL);
    }

usage:
    fprintf(stderr,
            "usage: %s <classical|pq> <peer_cert.der> [expected_cn]\n"
            "       %s --self-test\n"
            "       %s --console\n", argv[0], argv[0], argv[0]);
    return 2;
}

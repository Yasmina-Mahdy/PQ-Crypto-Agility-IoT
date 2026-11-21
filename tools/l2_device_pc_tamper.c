/*
 * l2_device_pc_tamper -- l2_device_pc with an on-path attacker built into the device's byte stream,
 * for the PQ negotiation tamper tests (scripts/test_l2_e2e_pq.sh). The device hashes the messages it
 * builds / receives into its transcript BEFORE / AFTER this layer, so changing bytes here is exactly
 * what an attacker between the device and the gateway can do on the stream.
 *
 *   TAMPER_HELLO_KEM=<hex>     overwrite supported_kem in the device's outgoing GatewayHello
 *   TAMPER_SERVER_KEM=<dec>    overwrite proposed_kem in the incoming ServerHello
 *   TAMPER_HELLO_SIG=<hex>     overwrite supported_sig in the device's outgoing GatewayHello
 *   TAMPER_SERVER_SIG=<dec>    overwrite proposed_sig in the incoming ServerHello
 *
 *   ./l2_device_pc_tamper <iface | unix:OWN,PEER>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <unistd.h>
#include <poll.h>
#include <errno.h>

#include "session-management/device_session.h"
#include "session-management/protocol.h"
#include "session-management/l2_link.h"

static int env_set(const char *n, long *v, int base)
{
    const char *s = getenv(n);
    if (!s || !*s) return 0;
    *v = strtol(s, NULL, base);
    return 1;
}

static int fd_write_raw(int fd, const uint8_t *b, size_t n)
{
    while (n) { ssize_t w = write(fd, b, n); if (w <= 0) { if (errno == EINTR) continue; return -1; } b += w; n -= (size_t)w; }
    return 0;
}

static int w_type = -1;
static size_t w_pending;                    /* payload bytes still to come for the current frame */

static int fd_write(void *io, const uint8_t *b, size_t n)
{
    int fd = *(int *)io;
    long v;
    if (w_pending == 0 && n == FRAME_HEADER_SIZE) {                         /* a frame header */
        w_type = b[0];
        w_pending = (size_t)b[1] | ((size_t)b[2] << 8) | ((size_t)b[3] << 16) | ((size_t)b[4] << 24);
        return fd_write_raw(fd, b, n);
    }
    if (w_pending && n == w_pending) {                                       /* its payload */
        w_pending = 0;
        if (w_type == MSG_GATEWAY_HELLO && n >= sizeof(msg_gateway_hello_t) &&
            (getenv("TAMPER_HELLO_KEM") || getenv("TAMPER_HELLO_SIG"))) {
            uint8_t copy[sizeof(msg_gateway_hello_t)];
            memcpy(copy, b, sizeof(copy));
            if (env_set("TAMPER_HELLO_KEM", &v, 16)) {
                printf("  [TAMPER] GatewayHello.supported_kem 0x%02x -> 0x%02x in flight\n", copy[offsetof(msg_gateway_hello_t, supported_kem)], (unsigned)v);
                copy[offsetof(msg_gateway_hello_t, supported_kem)] = (uint8_t)v;
            }
            if (env_set("TAMPER_HELLO_SIG", &v, 16)) {
                printf("  [TAMPER] GatewayHello.supported_sig 0x%02x -> 0x%02x in flight\n", copy[offsetof(msg_gateway_hello_t, supported_sig)], (unsigned)v);
                copy[offsetof(msg_gateway_hello_t, supported_sig)] = (uint8_t)v;
            }
            return fd_write_raw(fd, copy, n);
        }
    }
    return fd_write_raw(fd, b, n);
}

static int r_type = -1;
static size_t r_pending;

static int fd_read(void *io, uint8_t *b, size_t n)
{
    int fd = *(int *)io;
    size_t got = 0;
    while (got < n) {
        struct pollfd p = { .fd = fd, .events = POLLIN };
        if (poll(&p, 1, 15000) <= 0) return -1;
        ssize_t r = read(fd, b + got, n - got);
        if (r <= 0) { if (r < 0 && errno == EINTR) continue; return -1; }
        got += (size_t)r;
    }
    long v;
    if (r_pending == 0 && n == FRAME_HEADER_SIZE) {
        r_type = b[0];
        r_pending = (size_t)b[1] | ((size_t)b[2] << 8) | ((size_t)b[3] << 16) | ((size_t)b[4] << 24);
    } else if (r_pending && n == r_pending) {
        r_pending = 0;
        if (r_type == MSG_SERVER_HELLO && n >= sizeof(msg_server_hello_t)) {
            if (env_set("TAMPER_SERVER_KEM", &v, 10)) {
                printf("  [TAMPER] ServerHello.proposed_kem %u -> %ld in flight\n", b[offsetof(msg_server_hello_t, proposed_kem)], v);
                b[offsetof(msg_server_hello_t, proposed_kem)] = (uint8_t)v;
            }
            if (env_set("TAMPER_SERVER_SIG", &v, 10)) {
                printf("  [TAMPER] ServerHello.proposed_sig %u -> %ld in flight\n", b[offsetof(msg_server_hello_t, proposed_sig)], v);
                b[offsetof(msg_server_hello_t, proposed_sig)] = (uint8_t)v;
            }
        }
    }
    return 0;
}

static void say(void *io, const char *m) { (void)io; printf("  [DEV] %s\n", m); }

static l2_link_t *g_link;
/* dev_io_t.l2_keys: as l2_device_pc (io = &fd). Tampering the hello modes does not change these keys. */
static void frame_keys(void *io, const uint8_t tx[32], const uint8_t rx[32])
{
    l2_set_frame_keys(g_link, *(int *)io, hmac_sha256, tx, rx, 1);
}

int main(int argc, char **argv)
{
    if (argc < 2) { fprintf(stderr, "usage: %s <iface | unix:OWN,PEER>\n", argv[0]); return 2; }
    setvbuf(stdout, NULL, _IOLBF, 0);
    l2_link_t *l = l2_open(argv[1]);
    if (!l) return 1;
    g_link = l;
    int fd = l2_dial(l);
    if (fd < 0) return 1;

    dev_io_t io = { .write = fd_write, .read = fd_read, .log = say, .io = &fd, .l2_keys = frame_keys };
    dev_session_t *d = dev_new(&io);
    if (!d) return 1;
    int rc = dev_handshake(d);
    if (rc) { printf("  [DEV] handshake FAILED: %s\n", dev_strerror(rc)); dev_free(d); close(fd); sleep(1); l2_close(l); return 1; }
    printf("  [DEV] handshake completed (tamper had no effect)\n");
    dev_free(d);
    close(fd);
    sleep(1);
    l2_close(l);
    return 0;
}

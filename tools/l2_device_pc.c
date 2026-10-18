/*
 * l2_device_pc -- the ESP32's handshake client (session-management/device_session.c, wolfCrypt
 * only) running on a PC, dialing a gateway over the layer-2 link. Used by `make test-l2-device`
 * to prove the device code interoperates with the real gateway before it goes on the board.
 *
 *   ./l2_device_pc <iface | unix:OWN,PEER> [messages]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <poll.h>
#include <errno.h>

#include "session-management/device_session.h"
#include "session-management/l2_link.h"
#include "trust/include/trust_anchor.h"

static int fd_write(void *io, const uint8_t *b, size_t n)
{
    int fd = *(int *)io;
    while (n) { ssize_t w = write(fd, b, n); if (w <= 0) { if (errno == EINTR) continue; return -1; } b += w; n -= (size_t)w; }
    return 0;
}

static int fd_read(void *io, uint8_t *b, size_t n)
{
    int fd = *(int *)io;
    while (n) {
        struct pollfd p = { .fd = fd, .events = POLLIN };
        int pr = poll(&p, 1, 15000);                    /* a silent peer must not hang us */
        if (pr <= 0) return -1;
        ssize_t r = read(fd, b, n);
        if (r <= 0) { if (r < 0 && errno == EINTR) continue; return -1; }
        b += r; n -= (size_t)r;
    }
    return 0;
}

static void say(void *io, const char *m) { (void)io; printf("  [DEV] %s\n", m); }

int main(int argc, char **argv)
{
    if (argc < 2) { fprintf(stderr, "usage: %s <iface | unix:OWN,PEER> [messages]\n", argv[0]); return 2; }
    int count = argc > 2 ? atoi(argv[2]) : 3;
    setvbuf(stdout, NULL, _IOLBF, 0);

    l2_link_t *l = l2_open(argv[1]);
    if (!l) return 1;
    int fd = l2_dial(l);
    if (fd < 0) return 1;

    dev_io_t io = { .write = fd_write, .read = fd_read, .log = say, .io = &fd };
    dev_session_t *d = dev_new(&io);
    if (!d) return 1;

    int rc = dev_handshake(d);
    if (rc) { printf("  [DEV] handshake FAILED: %s\n", dev_strerror(rc)); return 1; }

    for (int i = 0; i < count; i++) {
        char msg[64];
        int k = snprintf(msg, sizeof(msg), "hello from the device #%d", i);
        if (dev_send(d, (uint8_t *)msg, (size_t)k) != 0) { printf("  [DEV] send failed\n"); return 1; }
        printf("  [DEV] sent encrypted record: %s\n", msg);
        usleep(200 * 1000);
    }
    dev_free(d);
    close(fd);
    sleep(1);
    l2_close(l);
    return 0;
}

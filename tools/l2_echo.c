/*
 * l2_echo -- gateway-side test peer for the ESP32 spike: waits for a layer-2 peer, then echoes
 * every chunk it receives back as "echo: <data>".
 *
 *   gcc -I. -o l2_echo tools/l2_echo.c session-management/l2_link.c session-management/l2_stream.c -lpthread
 *   sudo ./l2_echo wlx00e030939878        (raw frames need root / CAP_NET_RAW)
 *   ./l2_echo unix:OWN,PEER               (no root, local test backend)
 */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "session-management/l2_link.h"

int main(int argc, char **argv)
{
    if (argc != 2) { fprintf(stderr, "usage: %s <iface | unix:OWN,PEER>\n", argv[0]); return 2; }
    setvbuf(stdout, NULL, _IOLBF, 0);
    l2_link_t *l = l2_open(argv[1]);
    if (!l) return 1;
    for (;;) {
        printf("waiting for a layer-2 peer on %s ...\n", argv[1]);
        int fd = l2_accept(l, -1);
        if (fd < 0) return 1;
        printf("peer connected\n");
        char buf[512];
        ssize_t n;
        while ((n = read(fd, buf, sizeof(buf) - 8)) > 0) {
            printf("got %zd bytes: %.*s", n, (int)n, buf);
            if (buf[n - 1] != '\n') putchar('\n');
            char out[600];
            int k = snprintf(out, sizeof(out), "echo: %.*s", (int)n, buf);
            if (write(fd, out, (size_t)k) < 0) break;
        }
        close(fd);
        printf("peer gone\n");
    }
}

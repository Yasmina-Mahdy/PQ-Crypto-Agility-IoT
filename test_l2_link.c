/*
 * test_l2_link.c -- the pump: two l2_link endpoints (AF_UNIX datagram backend,
 * no root) give each side an ordinary stream fd. Checks bulk transfer in both
 * directions and a clean EOF when one side closes.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/socket.h>
#include "session-management/l2_link.h"

#define N 100000
static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FAIL: %s\n", msg); fails++; } else printf("ok:   %s\n", msg); } while (0)

static l2_link_t *LA;
static unsigned char got[N];
static int server_ok;

/* accepting side: read N bytes, send them back reversed, then wait for EOF */
static void *acceptor(void *arg)
{
    (void)arg;
    int fd = l2_accept(LA, 10000);
    if (fd < 0) return NULL;
    size_t r = 0;
    while (r < N) { ssize_t k = read(fd, got + r, N - r); if (k <= 0) break; r += (size_t)k; }
    unsigned char rev[N];
    for (int i = 0; i < N; i++) rev[i] = got[N - 1 - i];
    size_t w = 0;
    while (w < N) { ssize_t k = write(fd, rev + w, N - w); if (k <= 0) break; w += (size_t)k; }
    char c;
    server_ok = (r == N && w == N && read(fd, &c, 1) == 0);   /* EOF once the dialer closes */
    close(fd);
    return NULL;
}

int main(void)
{
    const char *pa = "/tmp/l2test_a.sock", *pb = "/tmp/l2test_b.sock";
    char sa[256], sb[256];
    snprintf(sa, sizeof sa, "unix:%s,%s", pa, pb);
    snprintf(sb, sizeof sb, "unix:%s,%s", pb, pa);
    LA = l2_open(sa);
    l2_link_t *LB = l2_open(sb);
    if (!LA || !LB) { printf("FAIL: open\n"); return 1; }

    pthread_t th;
    pthread_create(&th, NULL, acceptor, NULL);

    int fd = l2_dial(LB);
    CHECK(fd >= 0, "dial returned a fd");

    static unsigned char src[N], back[N];
    for (int i = 0; i < N; i++) src[i] = (unsigned char)(i * 31 + 7);

    /* send and receive at once, like the real full-duplex data loop */
    size_t w = 0, r = 0;
    while (w < N || r < N) {
        if (w < N) { ssize_t k = send(fd, src + w, N - w, MSG_DONTWAIT); if (k > 0) w += (size_t)k; }
        if (r < N) { ssize_t k = recv(fd, back + r, N - r, MSG_DONTWAIT); if (k > 0) r += (size_t)k; }
        usleep(1000);
    }
    int ok = 1;
    for (int i = 0; i < N; i++) if (back[i] != src[N - 1 - i]) { ok = 0; break; }
    CHECK(ok, "100000 bytes crossed the L2 link and came back reversed");

    close(fd);                                        /* -> FIN -> acceptor sees EOF */
    pthread_join(th, NULL);
    CHECK(server_ok, "acceptor got all bytes and a clean EOF when the dialer closed");

    l2_close(LA); l2_close(LB);
    unlink(pa); unlink(pb);
    printf(fails ? "\nFAILED (%d)\n" : "\nALL PASSED\n", fails);
    return fails != 0;
}

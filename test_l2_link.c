/*
 * test_l2_link.c -- the pump: two l2_link endpoints (AF_UNIX datagram backend,
 * no root) give each side an ordinary stream fd. Checks bulk transfer in both
 * directions and a clean EOF when one side closes; then one gateway link with several
 * devices at once, and the gateway dialling a listening device by its address.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <poll.h>
#include <signal.h>
#include <time.h>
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

/* read exactly n bytes, giving up after 5 s */
static int read_all(int fd, void *buf, size_t n)
{
    size_t r = 0;
    while (r < n) {
        struct pollfd p = { .fd = fd, .events = POLLIN };
        if (poll(&p, 1, 5000) <= 0) return -1;
        ssize_t k = read(fd, (char *)buf + r, n - r);
        if (k <= 0) return -1;
        r += (size_t)k;
    }
    return 0;
}

/* One gateway link ("unix:G", no default peer) and three devices. Two devices dial in at
 * once; the gateway accepts both, learns their addresses and talks to each separately. The
 * third device only listens; the gateway reaches it with l2_dial_addr(). */
static void multi_peer(void)
{
    const char *pg = "/tmp/l2test_g.sock", *p1 = "/tmp/l2test_d1.sock",
               *p2 = "/tmp/l2test_d2.sock", *p3 = "/tmp/l2test_d3.sock";
    char sg[128], s1[256], s2[256], s3[128];
    snprintf(sg, sizeof sg, "unix:%s", pg);
    snprintf(s1, sizeof s1, "unix:%s,%s", p1, pg);
    snprintf(s2, sizeof s2, "unix:%s,%s", p2, pg);
    snprintf(s3, sizeof s3, "unix:%s", p3);
    l2_link_t *G = l2_open(sg), *D1 = l2_open(s1), *D2 = l2_open(s2), *D3 = l2_open(s3);
    if (!G || !D1 || !D2 || !D3) { printf("FAIL: open (multi)\n"); fails++; return; }

    int f1 = l2_dial(D1), f2 = l2_dial(D2);
    write(f1, "one", 3);
    write(f2, "two", 3);
    l2_addr_t a, b;
    int g1 = l2_accept_from(G, 5000, &a), g2 = l2_accept_from(G, 5000, &b);
    char x[4] = {0}, y[4] = {0};
    int ok = g1 >= 0 && g2 >= 0 && read_all(g1, x, 3) == 0 && read_all(g2, y, 3) == 0;
    CHECK(ok && l2_session_count(G) == 2, "gateway link holds two device sessions at once");
    int addr_ok = ok && ((!strcmp(a.path, p1) && !strcmp(x, "one") && !strcmp(b.path, p2) && !strcmp(y, "two")) ||
                         (!strcmp(a.path, p2) && !strcmp(x, "two") && !strcmp(b.path, p1) && !strcmp(y, "one")));
    CHECK(addr_ok, "each session carries its own device's bytes and address");

    write(g1, "back-1", 6);
    write(g2, "back-2", 6);
    char r1[7] = {0}, r2[7] = {0};
    int dev_one_is_g1 = !strcmp(x, "one");
    ok = read_all(f1, r1, 6) == 0 && read_all(f2, r2, 6) == 0 &&
         !strcmp(r1, dev_one_is_g1 ? "back-1" : "back-2") && !strcmp(r2, dev_one_is_g1 ? "back-2" : "back-1");
    CHECK(ok, "replies reach the right device");

    l2_addr_t t;
    CHECK(l2_parse_addr(p3, &t) == 0 && l2_dial_addr(G, &a) < 0, "dialling a device already in session is refused");
    int g3 = l2_dial_addr(G, &t);
    int d3 = l2_accept(D3, 5000);                     /* the listening device sees the gateway's HELLO */
    char z[6] = {0};
    ok = g3 >= 0 && d3 >= 0 && write(d3, "hello", 5) == 5 && read_all(g3, z, 5) == 0 && !strcmp(z, "hello");
    CHECK(ok, "gateway dials a listening device by its address");

    char mac_s[32];
    l2_addr_t m;
    CHECK(l2_parse_addr("aa:bb:cc:00:11:22", &m) == 0 && (l2_format_addr(&m, mac_s, sizeof mac_s), !strcmp(mac_s, "aa:bb:cc:00:11:22")),
          "MAC addresses parse and print");

    close(f1); close(f2); close(g1); close(g2); close(g3); close(d3);
    l2_close(D1); l2_close(D2); l2_close(D3); l2_close(G);
    unlink(pg); unlink(p1); unlink(p2); unlink(p3);
}

/* 1.4 at the link level: the accepting application does not read() its fd for 10 s. The
 * socketpair fills, then the stream's receive buffer, so the receiver answers L2S_BUSY and the
 * sender backs off. Before the fix the sender took the silence for a dead link after ~6 s and
 * the session ended. The amount is well above the socketpair buffers on both sides (default
 * SO_SNDBUF ~208 KiB each), so the stream's receive buffer really does fill: proved by the
 * writer still being blocked when the pause ends. */
#define NB (1024 * 1024)
static unsigned char bsrc[NB], bgot[NB];
static volatile size_t bw;              /* bytes the writer got into its fd so far */
static volatile int    bw_err;

static void *busy_writer(void *arg)
{
    int fd = *(int *)arg;
    while (bw < NB) {
        size_t chunk = NB - bw < 4096 ? NB - bw : 4096;     /* small chunks: bw shows the progress */
        ssize_t k = send(fd, bsrc + bw, chunk, MSG_NOSIGNAL);
        if (k <= 0) { bw_err = 1; break; }
        bw += (size_t)k;
    }
    return NULL;
}

static double mono_s(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static void slow_reader(void)
{
    signal(SIGPIPE, SIG_IGN);
    const char *pd = "/tmp/l2test_busy_d.sock", *pg = "/tmp/l2test_busy_g.sock";
    char sd[256], sg[128];
    unlink(pd); unlink(pg);
    snprintf(sd, sizeof sd, "unix:%s,%s", pd, pg);
    snprintf(sg, sizeof sg, "unix:%s", pg);
    l2_link_t *G = l2_open(sg), *D = l2_open(sd);
    if (!G || !D) { printf("FAIL: open (slow reader)\n"); fails++; return; }
    for (int i = 0; i < NB; i++) bsrc[i] = (unsigned char)(i * 13 + 1);

    int fd = l2_dial(D);
    pthread_t th;
    pthread_create(&th, NULL, busy_writer, &fd);
    int g = l2_accept(G, 5000);
    CHECK(fd >= 0 && g >= 0, "slow reader: session up");
    if (fd < 0 || g < 0) { pthread_join(th, NULL); l2_close(D); l2_close(G); return; }

    sleep(10);                                        /* the application does not read */
    size_t w_pause = bw;
    printf("      [1.4] after a 10 s read pause the writer had got %zu of %d bytes in (blocked: %s), sessions %d\n",
           w_pause, NB, w_pause < NB ? "yes" : "no", l2_session_count(G));
    CHECK(w_pause < NB && !bw_err, "slow reader: the backpressure reached the writer (still blocked, no error) after 10 s");
    CHECK(l2_session_count(G) == 1, "slow reader: the session survived 10 s of a full receiver (was: ended after ~6 s)");

    double t0 = mono_s();
    int rd = read_all(g, bgot, NB);
    double dt = mono_s() - t0;
    pthread_join(th, NULL);
    printf("      [1.4] after the pause, %d bytes read in %.2f s\n", NB, dt);
    CHECK(rd == 0 && !bw_err && bw == NB && memcmp(bsrc, bgot, NB) == 0,
          "slow reader: all 1 MiB arrives intact once the application reads again");
    char c = 0;
    CHECK(write(g, "!", 1) == 1 && read_all(fd, &c, 1) == 0 && c == '!' && l2_session_count(G) == 1,
          "slow reader: the same session still carries data afterwards");

    close(fd); close(g);
    l2_close(D); l2_close(G);
    unlink(pd); unlink(pg);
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

    multi_peer();
    slow_reader();

    printf(fails ? "\nFAILED (%d)\n" : "\nALL PASSED\n", fails);
    return fails != 0;
}

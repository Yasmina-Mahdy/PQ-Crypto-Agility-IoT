/*
 * test_l2_stale.c -- the gateway's L2 link and frames from a device's earlier run.
 *
 * A device crashes (no FIN) and comes back at the same address with a new epoch; the gateway
 * replaces its session. A late or replayed frame from the device's PREVIOUS run must then be
 * dropped. Before the fix, one such frame (a keepalive HELLO is enough) counted as yet another
 * restart: it ended the new session and the device was locked out until it retried.
 * A frame with a never-seen epoch still counts as a restart.
 *
 * Includes l2_link.c so that frames can be injected as if they came from the device's address
 * (dispatch() under the link's lock, as the pump calls it). AF_UNIX backend: no root.
 */
#define _GNU_SOURCE
#include "session-management/l2_link.c"
#include "tests/l2_test_hmac.h"
#include <poll.h>
#include <signal.h>

static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FAIL: %s\n", msg); fails++; } else printf("ok:   %s\n", msg); } while (0)

/* Read exactly n bytes from fd within ms. */
static int read_all(int fd, void *buf, size_t n, int ms)
{
    size_t r = 0;
    while (r < n) {
        struct pollfd p = { .fd = fd, .events = POLLIN };
        if (poll(&p, 1, ms) <= 0) return -1;
        ssize_t k = read(fd, (char *)buf + r, n - r);
        if (k <= 0) return -1;
        r += (size_t)k;
    }
    return 0;
}

/* Bytes written on `from` arrive on `to`. */
static int carries(int from, int to)
{
    char got[4];
    if (from < 0 || to < 0 || write(from, "ping", 4) != 4) return 0;
    return read_all(to, got, 4, 3000) == 0 && memcmp(got, "ping", 4) == 0;
}

/* fd reaches EOF (its session ended) within ms. */
static int ends_within(int fd, int ms)
{
    struct pollfd p = { .fd = fd, .events = POLLIN };
    char c;
    return poll(&p, 1, ms) > 0 && read(fd, &c, 1) == 0;
}

/* Our own stream epoch on a link with one session. */
static uint32_t own_epoch(l2_link_t *l)
{
    pthread_mutex_lock(&l->mu);
    uint32_t e = l->peers ? l->peers->s.epoch : 0;
    pthread_mutex_unlock(&l->mu);
    return e;
}

/* A frame from `from_path` reaches the link, as if the pump had received it. */
static int g_inject_dst_zero;                     /* 1: inject with dst = 0 (a sender that does not know us) */
static void inject(l2_link_t *l, const char *from_path, uint8_t type, uint32_t epoch, uint16_t seq)
{
    l2_addr_t src;
    memset(&src, 0, sizeof(src));
    l2_parse_addr(from_path, &src);
    pthread_mutex_lock(&l->mu);
    /* dst = the epoch of our newest live session with that address (what an attacker on the link
     * copies from our frames; a late frame of the device would carry it too), so these frames are
     * dropped for their epoch alone, not for a wrong dst. */
    uint32_t dst = 0;
    for (peer_t *p = l->peers; p; p = p->next)
        if (!g_inject_dst_zero && p->addr_set && !p->dying && l2_addr_equal(&p->addr, &src)) { dst = p->s.epoch; break; }
    uint8_t pkt[L2S_HDR_SIZE] = { type, (uint8_t)epoch, (uint8_t)(epoch >> 8), (uint8_t)(epoch >> 16),
                                  (uint8_t)(epoch >> 24), (uint8_t)dst, (uint8_t)(dst >> 8), (uint8_t)(dst >> 16),
                                  (uint8_t)(dst >> 24), (uint8_t)seq, (uint8_t)(seq >> 8), 0, 0 };
    dispatch(l, pkt, (int)sizeof(pkt), &src);
    pthread_mutex_unlock(&l->mu);
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);                     /* a write to an ended session: a failed check, not a crash */
    char pg[64], pd[64], sg[80], sd[160];
    snprintf(pg, sizeof pg, "/tmp/l2stale_g_%d.sock", (int)getpid());
    snprintf(pd, sizeof pd, "/tmp/l2stale_d_%d.sock", (int)getpid());
    snprintf(sg, sizeof sg, "unix:%s", pg);
    snprintf(sd, sizeof sd, "unix:%s,%s", pd, pg);

    l2_link_t *G = l2_open(sg), *D = l2_open(sd);
    if (!G || !D) { printf("FAIL: cannot open the links\n"); return 1; }

    int d1 = l2_dial(D), g1 = l2_accept(G, 5000);
    CHECK(carries(d1, g1) && carries(g1, d1), "device's first session is up");
    uint32_t e_old = own_epoch(D);

    /* The device crashes: no FIN (its app never closed the session), and it comes back at the same
     * address with a new epoch. */
    l2_close(D);
    close(d1);
    D = l2_open(sd);
    int d2 = l2_dial(D), g2 = l2_accept(G, 5000);
    uint32_t e_new = own_epoch(D);
    CHECK(e_new != e_old && carries(d2, g2) && carries(g2, d2), "the rebooted device gets a new session");
    CHECK(ends_within(g1, 3000), "...and its old session ends at the gateway");

    /* Late / replayed frames of the previous run: a keepalive HELLO, a DATA seq 0 (a start packet)
     * and an ACK. None may touch the new session. */
    inject(G, pd, L2S_HELLO, e_old, 0);
    inject(G, pd, L2S_DATA, e_old, 0);
    inject(G, pd, L2S_ACK, e_old, 1);
    CHECK(carries(d2, g2) && carries(g2, d2) && l2_session_count(G) == 1,
          "frames from the device's previous run leave its new session alone");

    /* Many of them, spread out (a replaying attacker): still nothing. */
    for (int i = 0; i < 20; i++) { inject(G, pd, L2S_HELLO, e_old, 0); usleep(20 * 1000); }
    CHECK(carries(d2, g2) && carries(g2, d2) && l2_session_count(G) == 1,
          "a burst of replayed old frames does not either");

    /* A never-seen epoch from the device's address is a restart (not authenticated at L2: an
     * on-link attacker can still end a session this way -- denial of service, never data). */
    inject(G, pd, L2S_HELLO, e_new ^ 0x80000000u, 0);
    CHECK(ends_within(g2, 3000), "a never-seen epoch still ends an unauthenticated session (restart)");
    close(d2); close(g1); close(g2);
    l2_close(D); l2_close(G);

    /* ── With frame authentication (l2_set_frame_keys after the handshake) ─────────────────────
     * A new epoch no longer ends the session. The gateway replaces it only once the device's new
     * session has completed its handshake (the app closes the old fd), or it ends by silence. */
    static const uint8_t k_gd[32] = { 0x44 }, k_dg[32] = { 0x55 };
    char pe[64], se[160];
    snprintf(pe, sizeof pe, "/tmp/l2stale_e_%d.sock", (int)getpid());
    snprintf(se, sizeof se, "unix:%s,%s", pe, pg);
    G = l2_open(sg);                              /* a fresh gateway link for this part */
    l2_link_t *E = l2_open(se);
    if (!G || !E) { printf("FAIL: cannot open the links\n"); return 1; }
    int e1 = l2_dial(E), h1 = l2_accept(G, 5000);
    CHECK(carries(e1, h1) && carries(h1, e1), "auth: device E's session is up");
    /* The handshake's end: the gateway sent Finished and arms; the device read it and switches on. */
    CHECK(l2_set_frame_keys(G, h1, test_hmac_sha256, k_gd, k_dg, 0) == 0 &&
          l2_set_frame_keys(E, e1, test_hmac_sha256, k_dg, k_gd, 1) == 0, "auth: frame keys installed on both ends");
    CHECK(l2_set_frame_keys(G, 0, test_hmac_sha256, k_gd, k_dg, 0) < 0 && errno == ENOENT,
          "auth: an fd that is not an L2 session (stdin) is refused");
    CHECK(carries(e1, h1) && carries(h1, e1), "auth: data flows with tagged frames");
    for (int i = 0; i < 150 && !(l2_session_authenticated(G, h1) && l2_session_authenticated(E, e1)); i++) usleep(20 * 1000);
    CHECK(l2_session_authenticated(G, h1) && l2_session_authenticated(E, e1), "auth: the session is authenticated at both ends");

    /* Forged "E restarted" frames: untagged, new epochs (and the real one), from E's address. */
    uint32_t e_ep = own_epoch(E);
    inject(G, pe, L2S_HELLO, e_ep ^ 0x40000000u, 0);
    inject(G, pe, L2S_DATA, e_ep ^ 0x40000001u, 0);
    inject(G, pe, L2S_DATA, e_ep, 0);
    inject(G, pe, L2S_ACK, e_ep, 1);
    CHECK(carries(e1, h1) && carries(h1, e1) && !ends_within(h1, 300),
          "auth: forged restart claims do not end the authenticated session");
    int ph = l2_accept(G, 500);
    CHECK(ph < 0, "auth: ...and, naming our live session (dst), they do not even open a new session");
    if (ph >= 0) close(ph);
    g_inject_dst_zero = 1;                        /* the only kind of start frame that can open a session */
    inject(G, pe, L2S_HELLO, e_ep ^ 0x40000002u, 0);
    g_inject_dst_zero = 0;
    CHECK(carries(e1, h1) && carries(h1, e1) && !ends_within(h1, 300),
          "auth: a forged new-session HELLO with dst = 0 does not end the authenticated session either");
    ph = l2_accept(G, 2000);
    CHECK(ph >= 0, "auth: ...it only opens a separate new session, which goes nowhere without a handshake");
    if (ph >= 0) close(ph);                       /* what the gateway does when that handshake fails */
    CHECK(carries(e1, h1) && carries(h1, e1), "auth: the authenticated session carries on after that");

    /* E really restarts (crash, same address, new epoch). */
    l2_close(E);
    close(e1);
    E = l2_open(se);
    int e2 = l2_dial(E), h2 = l2_accept(G, 5000);
    CHECK(h2 >= 0 && carries(e2, h2) && carries(h2, e2), "auth: the restarted E gets a new session alongside the old one");
    CHECK(!ends_within(h1, 300), "auth: the old authenticated session is NOT ended by E's new epoch");
    /* E's new handshake completes -> the app replaces the old session (gateway.c: the router closes it). */
    close(h1);
    usleep(1500 * 1000);
    CHECK(carries(e2, h2) && carries(h2, e2), "auth: after the app replaced it, the new session carries on");
    CHECK(l2_set_frame_keys(G, h2, test_hmac_sha256, k_gd, k_dg, 0) == 0 &&
          l2_set_frame_keys(E, e2, test_hmac_sha256, k_dg, k_gd, 1) == 0 && carries(e2, h2) && carries(h2, e2),
          "auth: the new session is authenticated in turn");

    /* E vanishes for good and nobody replaces its session: it ends by silence. */
    l2_close(E);
    close(e2);
    CHECK(ends_within(h2, L2S_IDLE_DEAD_MS + 3000), "auth: an authenticated session whose peer is gone ends by silence");

    close(h2);
    l2_close(G);
    unlink(pg); unlink(pd); unlink(pe);
    printf(fails ? "\nFAILED (%d)\n" : "\nALL PASSED\n", fails);
    return fails != 0;
}

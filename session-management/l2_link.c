/*
 * l2_link.c -- Linux backend for l2_stream: raw Ethernet (AF_PACKET) or AF_UNIX
 * datagrams, plus the pump thread that exposes the stream as a socketpair fd.
 * See l2_link.h.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <time.h>
#include <poll.h>
#include <pthread.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/random.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>

#include "l2_link.h"
#include "l2_stream.h"

struct l2_link {
    int       raw_fd;
    int       is_packet;
    int       ifindex;
    uint8_t   my_mac[6];
    struct sockaddr_un unix_peer;       /* unix: backend only */

    /* current session */
    l2s_t     s;
    uint8_t   peer_mac[6];
    int       peer_mac_set;
    int       app_fd;                   /* pump's end of the socketpair */
    pthread_t th;
    int       th_started;
};

static const uint8_t BCAST[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

static uint32_t now_ms(void *ctx)
{
    (void)ctx;
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint32_t)(t.tv_sec * 1000u + t.tv_nsec / 1000000u);
}

/* l2s raw_send callback: wrap the L2 payload in an Ethernet header and send. */
static int link_send(void *ctx, const uint8_t *pkt, size_t len)
{
    l2_link_t *l = ctx;
    if (!l->is_packet)
        return sendto(l->raw_fd, pkt, len, 0,
                      (struct sockaddr *)&l->unix_peer, sizeof(l->unix_peer)) < 0 ? -1 : 0;

    uint8_t frame[ETH_HLEN + 46 + L2S_HDR_SIZE + L2S_MSS];
    const uint8_t *dst = l->peer_mac_set ? l->peer_mac : BCAST;
    memcpy(frame, dst, 6);
    memcpy(frame + 6, l->my_mac, 6);
    frame[12] = L2S_ETHERTYPE >> 8;
    frame[13] = L2S_ETHERTYPE & 0xff;
    memcpy(frame + ETH_HLEN, pkt, len);
    size_t flen = ETH_HLEN + len;
    if (flen < ETH_ZLEN) { memset(frame + flen, 0, ETH_ZLEN - flen); flen = ETH_ZLEN; }

    struct sockaddr_ll to = { .sll_family = AF_PACKET, .sll_ifindex = l->ifindex,
                              .sll_halen = 6 };
    memcpy(to.sll_addr, dst, 6);
    return sendto(l->raw_fd, frame, flen, 0, (struct sockaddr *)&to, sizeof(to)) < 0 ? -1 : 0;
}

/*
 * Receive one packet from the link. Returns the L2 payload length (>0) with the
 * sender's MAC in src_mac, 0 if nothing usable (timeout / not ours / our own
 * frame echoed back), -1 on a hard error.
 */
static int link_recv(l2_link_t *l, uint8_t *out, size_t cap, uint8_t src_mac[6], int flags)
{
    if (!l->is_packet) {
        ssize_t r = recv(l->raw_fd, out, cap, flags);
        if (r < 0) return (errno == EAGAIN || errno == EINTR) ? 0 : -1;
        memset(src_mac, 0, 6);
        return (int)r;
    }
    uint8_t frame[ETH_HLEN + 1600];
    struct sockaddr_ll from;
    socklen_t fl = sizeof(from);
    ssize_t r = recvfrom(l->raw_fd, frame, sizeof(frame), flags, (struct sockaddr *)&from, &fl);
    if (r < 0) return (errno == EAGAIN || errno == EINTR) ? 0 : -1;
    if (r <= ETH_HLEN) return 0;
    if (from.sll_pkttype == PACKET_OUTGOING) return 0;            /* our own frame */
    if (memcmp(frame + 6, l->my_mac, 6) == 0) return 0;
    if (((frame[12] << 8) | frame[13]) != (int)L2S_ETHERTYPE) return 0;
    if (memcmp(frame, l->my_mac, 6) != 0 && memcmp(frame, BCAST, 6) != 0) return 0;
    size_t n = (size_t)r - ETH_HLEN;
    if (n > cap) return 0;
    memcpy(out, frame + ETH_HLEN, n);
    memcpy(src_mac, frame + 6, 6);
    return (int)n;
}

l2_link_t *l2_open(const char *spec)
{
    l2_link_t *l = calloc(1, sizeof(*l));
    if (!l) return NULL;

    if (strncmp(spec, "unix:", 5) == 0) {
        char own[108], peer[108];
        const char *comma = strchr(spec + 5, ',');
        if (!comma || (size_t)(comma - (spec + 5)) >= sizeof(own) || strlen(comma + 1) >= sizeof(peer)) {
            fprintf(stderr, "[L2] bad spec '%s' (want unix:OWN,PEER)\n", spec);
            free(l); return NULL;
        }
        snprintf(own, sizeof(own), "%.*s", (int)(comma - (spec + 5)), spec + 5);
        snprintf(peer, sizeof(peer), "%s", comma + 1);
        l->raw_fd = socket(AF_UNIX, SOCK_DGRAM, 0);
        struct sockaddr_un a = { .sun_family = AF_UNIX };
        snprintf(a.sun_path, sizeof(a.sun_path), "%s", own);
        unlink(own);
        if (l->raw_fd < 0 || bind(l->raw_fd, (struct sockaddr *)&a, sizeof(a)) < 0) {
            perror("[L2] unix bind"); if (l->raw_fd >= 0) close(l->raw_fd); free(l); return NULL;
        }
        l->unix_peer.sun_family = AF_UNIX;
        snprintf(l->unix_peer.sun_path, sizeof(l->unix_peer.sun_path), "%s", peer);
        l->peer_mac_set = 1;                       /* meaningless here; stops MAC locking */
        return l;
    }

    l->is_packet = 1;
    l->ifindex = (int)if_nametoindex(spec);
    if (!l->ifindex) { fprintf(stderr, "[L2] no such interface: %s\n", spec); free(l); return NULL; }
    l->raw_fd = socket(AF_PACKET, SOCK_RAW, htons(L2S_ETHERTYPE));
    if (l->raw_fd < 0) {
        fprintf(stderr, "[L2] raw socket: %s (needs root or CAP_NET_RAW)\n", strerror(errno));
        free(l); return NULL;
    }
    struct sockaddr_ll sll = { .sll_family = AF_PACKET, .sll_protocol = htons(L2S_ETHERTYPE),
                               .sll_ifindex = l->ifindex };
    struct ifreq ifr = {0};
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", spec);
    if (bind(l->raw_fd, (struct sockaddr *)&sll, sizeof(sll)) < 0 ||
        ioctl(l->raw_fd, SIOCGIFHWADDR, &ifr) < 0) {
        perror("[L2] bind/ioctl"); close(l->raw_fd); free(l); return NULL;
    }
    memcpy(l->my_mac, ifr.ifr_hwaddr.sa_data, 6);
    printf("  [L2] %s  MAC %02x:%02x:%02x:%02x:%02x:%02x  EtherType 0x%04X\n", spec,
           l->my_mac[0], l->my_mac[1], l->my_mac[2], l->my_mac[3], l->my_mac[4], l->my_mac[5],
           L2S_ETHERTYPE);
    return l;
}

/* ── the pump ─────────────────────────────────────────────────────────────── */

static void *pump_main(void *arg)
{
    l2_link_t *l = arg;
    l2s_t *s = &l->s;
    int app = l->app_fd;
    int app_eof = 0, shut_wr = 0;
    uint32_t eof_ms = 0;
    uint8_t buf[2048];

    for (;;) {
        struct pollfd p[2] = {
            { .fd = l->raw_fd, .events = POLLIN },
            { .fd = app,
              .events = (short)((!app_eof && l2s_tx_space(s) > 0 ? POLLIN : 0) |
                                (s->rx_len > 0 ? POLLOUT : 0)) },
        };
        poll(p, 2, 20);

        /* link -> stream */
        for (int i = 0; i < 16; i++) {
            uint8_t mac[6];
            int n = link_recv(l, buf, sizeof(buf), mac, MSG_DONTWAIT);
            if (n <= 0) break;
            if (!l->peer_mac_set) { memcpy(l->peer_mac, mac, 6); l->peer_mac_set = 1; }
            else if (l->is_packet && memcmp(mac, l->peer_mac, 6) != 0) continue;   /* not our peer */
            l2s_input(s, buf, (size_t)n);
        }

        /* app -> stream */
        if (!app_eof && (p[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            size_t room = l2s_tx_space(s);
            if (room > 0) {
                ssize_t r = read(app, buf, room < sizeof(buf) ? room : sizeof(buf));
                if (r > 0) l2s_write(s, buf, (size_t)r);
                else if (r == 0 || (errno != EINTR && errno != EAGAIN)) {
                    app_eof = 1; l2s_close(s); eof_ms = now_ms(NULL);
                }
            }
        }

        /* stream -> app */
        if (s->rx_len > 0) {
            ssize_t w = send(app, s->rx, s->rx_len, MSG_NOSIGNAL | MSG_DONTWAIT);
            if (w > 0) l2s_consume(s, (size_t)w);
            else if (w < 0 && errno != EAGAIN && errno != EINTR) {   /* app is gone */
                s->rx_len = 0;
                if (!app_eof) { app_eof = 1; l2s_close(s); eof_ms = now_ms(NULL); }
            }
        }
        if (s->rx_len == 0 && s->rx_fin && !shut_wr) { shutdown(app, SHUT_WR); shut_wr = 1; }

        l2s_tick(s);

        if (s->dead || l2s_take_reset(s)) break;                 /* peer vanished or restarted */
        if (app_eof && l2s_tx_done(s) && (s->rx_fin || now_ms(NULL) - eof_ms > 1000)) break;
    }

    shutdown(app, SHUT_RDWR);
    close(app);
    return NULL;
}

static int start_session(l2_link_t *l)
{
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) { perror("[L2] socketpair"); return -1; }
    l->app_fd = sv[1];
    if (pthread_create(&l->th, NULL, pump_main, l) != 0) {
        close(sv[0]); close(sv[1]); return -1;
    }
    l->th_started = 1;
    return sv[0];
}

static void reap(l2_link_t *l)
{
    if (l->th_started) { pthread_join(l->th, NULL); l->th_started = 0; }
}

static uint16_t rand_epoch(void)
{
    uint16_t e = 0;
    if (getrandom(&e, sizeof(e), 0) != sizeof(e)) e = (uint16_t)(now_ms(NULL) ^ getpid());
    return e;
}

int l2_accept(l2_link_t *l, int timeout_ms)
{
    reap(l);
    if (l->is_packet) l->peer_mac_set = 0;

    uint32_t t0 = now_ms(NULL);
    for (;;) {
        int wait = -1;
        if (timeout_ms >= 0) {
            int left = timeout_ms - (int)(now_ms(NULL) - t0);
            if (left <= 0) { errno = EAGAIN; return -1; }
            wait = left;
        }
        struct pollfd p = { .fd = l->raw_fd, .events = POLLIN };
        int pr = poll(&p, 1, wait);
        if (pr < 0 && errno != EINTR) return -1;
        if (pr <= 0) continue;

        uint8_t pkt[2048], mac[6];
        int n = link_recv(l, pkt, sizeof(pkt), mac, MSG_DONTWAIT);
        if (n < 0) return -1;
        if (n < L2S_HDR_SIZE) continue;
        /* A session starts with HELLO, or DATA seq 0. Anything else is a straggler
         * from a session that already ended. */
        uint8_t type = pkt[0];
        uint16_t seq = (uint16_t)(pkt[3] | (pkt[4] << 8));
        if (!(type == L2S_HELLO || (type == L2S_DATA && seq == 0))) continue;

        memcpy(l->peer_mac, mac, 6);
        if (l->is_packet) l->peer_mac_set = 1;
        l2s_init(&l->s, link_send, now_ms, l, rand_epoch());
        l2s_input(&l->s, pkt, (size_t)n);
        if (l->is_packet)
            printf("  [L2] peer %02x:%02x:%02x:%02x:%02x:%02x\n",
                   mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
        return start_session(l);
    }
}

int l2_dial(l2_link_t *l)
{
    reap(l);
    if (l->is_packet) l->peer_mac_set = 0;          /* broadcast until the peer answers */
    l2s_init(&l->s, link_send, now_ms, l, rand_epoch());
    l2s_hello(&l->s);
    return start_session(l);
}

void l2_close(l2_link_t *l)
{
    if (!l) return;
    reap(l);
    close(l->raw_fd);
    free(l);
}

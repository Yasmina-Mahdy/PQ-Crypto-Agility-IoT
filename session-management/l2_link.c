/*
 * l2_link.c -- Linux backend for l2_stream: raw Ethernet (AF_PACKET) or AF_UNIX
 * datagrams, plus the pump thread that exposes each peer's stream as a socketpair fd.
 * See l2_link.h.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stddef.h>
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

#define MAX_PEERS     1024
#define CLOSED_SLOTS  128
#define CLOSED_HOLD_MS 10000     /* stragglers of a closed session are ignored this long */

typedef struct peer {
    struct peer *next;
    l2_link_t   *l;
    l2_addr_t    addr;
    int          addr_set;      /* 0: a broadcast dial still waiting for its first answer */
    l2s_t        s;
    int          app;           /* pump's end of the socketpair */
    int          user;          /* the app's end while an incoming session waits for l2_accept */
    int          pending;
    int          dying;         /* ended (peer restarted); removed on the next pump round */
    int          app_eof, shut_wr;
    uint32_t     eof_ms;
} peer_t;

typedef struct { l2_addr_t addr; uint16_t epoch; uint32_t until; int used; } closed_t;

struct l2_link {
    int       raw_fd;
    int       is_packet;
    int       ifindex;
    uint8_t   my_mac[6];
    int       has_fixed_peer;           /* unix:OWN,PEER */
    l2_addr_t fixed_peer;

    pthread_mutex_t mu;
    pthread_cond_t  cv;                 /* signalled when an incoming session is queued */
    peer_t   *peers;
    int       npeers;
    closed_t  closed[CLOSED_SLOTS];
    int       closed_next;

    pthread_t th;
    int       th_started;
    volatile int stop;
};

static const uint8_t BCAST[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

static uint32_t now_ms(void *ctx)
{
    (void)ctx;
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint32_t)(t.tv_sec * 1000u + t.tv_nsec / 1000000u);
}

static uint16_t rand_epoch(void)
{
    uint16_t e = 0;
    if (getrandom(&e, sizeof(e), 0) != sizeof(e)) e = (uint16_t)(now_ms(NULL) ^ getpid());
    return e;
}

/* ── addresses ────────────────────────────────────────────────────────────── */

int l2_addr_equal(const l2_addr_t *a, const l2_addr_t *b)
{
    if (a->path[0] || b->path[0]) return strcmp(a->path, b->path) == 0;
    return memcmp(a->mac, b->mac, 6) == 0;
}

int l2_parse_addr(const char *s, l2_addr_t *out)
{
    memset(out, 0, sizeof(*out));
    if (!s) return -1;
    while (*s == ' ' || *s == '\t') s++;
    int is_unix = strncmp(s, "unix:", 5) == 0;
    if (is_unix) s += 5;
    if (is_unix || s[0] == '/' || s[0] == '.') {
        size_t n = strcspn(s, " \t\r\n");
        if (n == 0 || n >= sizeof(out->path)) return -1;
        memcpy(out->path, s, n);
        return 0;
    }
    unsigned m[6];
    if (sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6) return -1;
    for (int i = 0; i < 6; i++) out->mac[i] = (uint8_t)m[i];
    return 0;
}

void l2_format_addr(const l2_addr_t *a, char *out, size_t cap)
{
    if (a->path[0]) snprintf(out, cap, "unix:%s", a->path);
    else snprintf(out, cap, "%02x:%02x:%02x:%02x:%02x:%02x",
                  a->mac[0], a->mac[1], a->mac[2], a->mac[3], a->mac[4], a->mac[5]);
}

/* ── the raw link ─────────────────────────────────────────────────────────── */

/* l2s raw_send callback (ctx = the peer): wrap the L2 payload and send it to that peer. */
static int link_send(void *ctx, const uint8_t *pkt, size_t len)
{
    peer_t *p = ctx;
    l2_link_t *l = p->l;
    if (!l->is_packet) {
        const char *path = p->addr_set ? p->addr.path : (l->has_fixed_peer ? l->fixed_peer.path : NULL);
        if (!path || !path[0]) return -1;
        struct sockaddr_un to = { .sun_family = AF_UNIX };
        snprintf(to.sun_path, sizeof(to.sun_path), "%s", path);
        return sendto(l->raw_fd, pkt, len, 0, (struct sockaddr *)&to, sizeof(to)) < 0 ? -1 : 0;
    }

    uint8_t frame[ETH_HLEN + 46 + L2S_HDR_SIZE + L2S_MSS];
    const uint8_t *dst = p->addr_set ? p->addr.mac : BCAST;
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
 * sender's address in src, 0 if nothing usable (nothing waiting / not ours / our own
 * frame echoed back), -1 on a hard error.
 */
static int link_recv(l2_link_t *l, uint8_t *out, size_t cap, l2_addr_t *src)
{
    memset(src, 0, sizeof(*src));
    if (!l->is_packet) {
        struct sockaddr_un from;
        socklen_t fl = sizeof(from);
        memset(&from, 0, sizeof(from));
        ssize_t r = recvfrom(l->raw_fd, out, cap, MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
        if (r < 0) return (errno == EAGAIN || errno == EINTR) ? 0 : -1;
        if (fl <= offsetof(struct sockaddr_un, sun_path) || !from.sun_path[0]) return 0;  /* unbound sender */
        snprintf(src->path, sizeof(src->path), "%s", from.sun_path);
        return (int)r;
    }
    uint8_t frame[ETH_HLEN + 1600];
    struct sockaddr_ll from;
    socklen_t fl = sizeof(from);
    ssize_t r = recvfrom(l->raw_fd, frame, sizeof(frame), MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
    if (r < 0) return (errno == EAGAIN || errno == EINTR) ? 0 : -1;
    if (r <= ETH_HLEN) return 0;
    if (from.sll_pkttype == PACKET_OUTGOING) return 0;            /* our own frame */
    if (memcmp(frame + 6, l->my_mac, 6) == 0) return 0;
    if (((frame[12] << 8) | frame[13]) != (int)L2S_ETHERTYPE) return 0;
    if (memcmp(frame, l->my_mac, 6) != 0 && memcmp(frame, BCAST, 6) != 0) return 0;
    size_t n = (size_t)r - ETH_HLEN;
    if (n > cap) return 0;
    memcpy(out, frame + ETH_HLEN, n);
    memcpy(src->mac, frame + 6, 6);
    return (int)n;
}

/* ── peers (all under l->mu) ──────────────────────────────────────────────── */

static peer_t *find_peer(l2_link_t *l, const l2_addr_t *a)
{
    for (peer_t *p = l->peers; p; p = p->next)
        if (p->addr_set && !p->dying && l2_addr_equal(&p->addr, a)) return p;
    return NULL;
}

static peer_t *new_peer(l2_link_t *l, const l2_addr_t *a)
{
    if (l->npeers >= MAX_PEERS) { errno = EMFILE; return NULL; }
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) return NULL;
    peer_t *p = calloc(1, sizeof(*p));
    if (!p) { close(sv[0]); close(sv[1]); return NULL; }
    p->l = l;
    if (a) { p->addr = *a; p->addr_set = 1; }
    p->user = sv[0];
    p->app  = sv[1];
    l2s_init(&p->s, link_send, now_ms, p, rand_epoch());
    p->next = l->peers;
    l->peers = p;
    l->npeers++;
    return p;
}

static void remember_closed(l2_link_t *l, const peer_t *p)
{
    if (!p->addr_set || !p->s.peer_known) return;
    closed_t *c = &l->closed[l->closed_next];
    l->closed_next = (l->closed_next + 1) % CLOSED_SLOTS;
    c->addr = p->addr;
    c->epoch = p->s.peer_epoch;
    c->until = now_ms(NULL) + CLOSED_HOLD_MS;
    c->used = 1;
}

static int recently_closed(l2_link_t *l, const l2_addr_t *a, uint16_t epoch)
{
    uint32_t now = now_ms(NULL);
    for (int i = 0; i < CLOSED_SLOTS; i++) {
        closed_t *c = &l->closed[i];
        if (c->used && (int32_t)(c->until - now) > 0 && c->epoch == epoch && l2_addr_equal(&c->addr, a))
            return 1;
    }
    return 0;
}

static void free_peer(l2_link_t *l, peer_t *p)
{
    remember_closed(l, p);
    shutdown(p->app, SHUT_RDWR);
    close(p->app);
    if (p->user >= 0) close(p->user);          /* never handed out */
    l->npeers--;
    free(p);
}

static int is_start_packet(const uint8_t *pkt, int n)
{
    if (n < L2S_HDR_SIZE) return 0;
    uint16_t seq = (uint16_t)(pkt[3] | (pkt[4] << 8));
    return pkt[0] == L2S_HELLO || (pkt[0] == L2S_DATA && seq == 0);
}

/* One packet from the link: hand it to its peer's stream, or start an incoming session. */
static void dispatch(l2_link_t *l, const uint8_t *pkt, int n, const l2_addr_t *src)
{
    if (n < L2S_HDR_SIZE) return;
    uint16_t epoch = (uint16_t)(pkt[1] | (pkt[2] << 8));

    peer_t *p = find_peer(l, src);
    if (p) {
        if (p->s.peer_known && epoch != p->s.peer_epoch) {
            p->dying = 1;                        /* the peer restarted: that session is over */
            if (!is_start_packet(pkt, n)) return;
            p = NULL;                            /* ...and this packet starts the next one */
        } else {
            l2s_input(&p->s, pkt, (size_t)n);
            return;
        }
    }
    if (!p) {                                    /* a broadcast dial: the first answer is the peer */
        for (peer_t *q = l->peers; q; q = q->next)
            if (!q->addr_set && !q->dying) {
                q->addr = *src;
                q->addr_set = 1;
                l2s_input(&q->s, pkt, (size_t)n);
                return;
            }
    }
    /* A session starts with HELLO, or DATA seq 0. Anything else is a straggler from a
     * session that already ended; so is a start packet carrying a closed session's epoch. */
    if (!is_start_packet(pkt, n) || recently_closed(l, src, epoch)) return;
    p = new_peer(l, src);
    if (!p) return;
    p->pending = 1;
    l2s_input(&p->s, pkt, (size_t)n);
    pthread_cond_broadcast(&l->cv);
}

/* ── the pump ─────────────────────────────────────────────────────────────── */

/* Move bytes between one peer's socketpair and its stream; 1 when the session is over. */
static int service_peer(peer_t *p)
{
    l2s_t *s = &p->s;
    uint8_t buf[2048];

    if (!p->app_eof && l2s_tx_space(s) > 0) {             /* app -> stream */
        size_t room = l2s_tx_space(s);
        ssize_t r = recv(p->app, buf, room < sizeof(buf) ? room : sizeof(buf), MSG_DONTWAIT);
        if (r > 0) l2s_write(s, buf, (size_t)r);
        else if (r == 0 || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) {
            p->app_eof = 1; l2s_close(s); p->eof_ms = now_ms(NULL);
        }
    }
    if (s->rx_len > 0) {                                   /* stream -> app */
        ssize_t w = send(p->app, s->rx, s->rx_len, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w > 0) l2s_consume(s, (size_t)w);
        else if (w < 0 && errno != EAGAIN && errno != EINTR && errno != EWOULDBLOCK) {   /* app is gone */
            s->rx_len = 0;
            if (!p->app_eof) { p->app_eof = 1; l2s_close(s); p->eof_ms = now_ms(NULL); }
        }
    }
    if (s->rx_len == 0 && s->rx_fin && !p->shut_wr) { shutdown(p->app, SHUT_WR); p->shut_wr = 1; }

    l2s_tick(s);

    if (p->dying || s->dead || l2s_take_reset(s)) return 1;    /* peer vanished or restarted */
    if (p->app_eof && l2s_tx_done(s) && (s->rx_fin || now_ms(NULL) - p->eof_ms > 1000)) return 1;
    return 0;
}

static void *pump_main(void *arg)
{
    l2_link_t *l = arg;
    static __thread struct pollfd pfd[1 + MAX_PEERS];
    uint8_t buf[2048];

    for (;;) {
        pthread_mutex_lock(&l->mu);
        if (l->stop) { pthread_mutex_unlock(&l->mu); break; }
        int n = 0;
        pfd[n++] = (struct pollfd){ .fd = l->raw_fd, .events = POLLIN };
        for (peer_t *p = l->peers; p && n < 1 + MAX_PEERS; p = p->next)
            pfd[n++] = (struct pollfd){ .fd = p->app,
                .events = (short)((!p->app_eof && l2s_tx_space(&p->s) > 0 ? POLLIN : 0) |
                                  (p->s.rx_len > 0 ? POLLOUT : 0)) };
        pthread_mutex_unlock(&l->mu);

        poll(pfd, (nfds_t)n, 20);

        pthread_mutex_lock(&l->mu);
        for (int i = 0; i < 64; i++) {                     /* link -> streams */
            l2_addr_t src;
            int r = link_recv(l, buf, sizeof(buf), &src);
            if (r <= 0) break;
            dispatch(l, buf, r, &src);
        }
        for (peer_t **pp = &l->peers; *pp; ) {
            peer_t *p = *pp;
            if (service_peer(p)) {
                *pp = p->next;
                free_peer(l, p);
            } else {
                pp = &p->next;
            }
        }
        pthread_mutex_unlock(&l->mu);
    }
    return NULL;
}

/* ── public API ───────────────────────────────────────────────────────────── */

l2_link_t *l2_open(const char *spec)
{
    l2_link_t *l = calloc(1, sizeof(*l));
    if (!l) return NULL;
    l->raw_fd = -1;

    if (strncmp(spec, "unix:", 5) == 0) {
        char own[108];
        const char *comma = strchr(spec + 5, ',');
        size_t own_len = comma ? (size_t)(comma - (spec + 5)) : strlen(spec + 5);
        if (own_len == 0 || own_len >= sizeof(own) || (comma && strlen(comma + 1) >= sizeof(l->fixed_peer.path))) {
            fprintf(stderr, "[L2] bad spec '%s' (want unix:OWN or unix:OWN,PEER)\n", spec);
            free(l); return NULL;
        }
        snprintf(own, sizeof(own), "%.*s", (int)own_len, spec + 5);
        if (comma) {
            snprintf(l->fixed_peer.path, sizeof(l->fixed_peer.path), "%s", comma + 1);
            l->has_fixed_peer = 1;
        }
        l->raw_fd = socket(AF_UNIX, SOCK_DGRAM, 0);
        struct sockaddr_un a = { .sun_family = AF_UNIX };
        snprintf(a.sun_path, sizeof(a.sun_path), "%s", own);
        unlink(own);
        if (l->raw_fd < 0 || bind(l->raw_fd, (struct sockaddr *)&a, sizeof(a)) < 0) {
            perror("[L2] unix bind"); if (l->raw_fd >= 0) close(l->raw_fd); free(l); return NULL;
        }
    } else {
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
    }

    pthread_mutex_init(&l->mu, NULL);
    pthread_cond_init(&l->cv, NULL);
    if (pthread_create(&l->th, NULL, pump_main, l) != 0) {
        close(l->raw_fd); free(l); return NULL;
    }
    l->th_started = 1;
    return l;
}

int l2_accept_from(l2_link_t *l, int timeout_ms, l2_addr_t *peer_out)
{
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    if (timeout_ms > 0) {
        deadline.tv_sec  += timeout_ms / 1000;
        deadline.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
        if (deadline.tv_nsec >= 1000000000L) { deadline.tv_sec++; deadline.tv_nsec -= 1000000000L; }
    }
    pthread_mutex_lock(&l->mu);
    for (;;) {
        peer_t *oldest = NULL;                       /* the list is newest-first */
        for (peer_t *p = l->peers; p; p = p->next)
            if (p->pending && !p->dying) oldest = p;
        if (oldest) {
            int fd = oldest->user;
            oldest->user = -1;
            oldest->pending = 0;
            if (peer_out) *peer_out = oldest->addr;
            int packet = l->is_packet;
            l2_addr_t a = oldest->addr;
            pthread_mutex_unlock(&l->mu);
            if (packet) {
                char s[64];
                l2_format_addr(&a, s, sizeof(s));
                printf("  [L2] peer %s\n", s);
            }
            return fd;
        }
        if (timeout_ms == 0) break;
        int rc = timeout_ms < 0 ? pthread_cond_wait(&l->cv, &l->mu)
                                : pthread_cond_timedwait(&l->cv, &l->mu, &deadline);
        if (rc == ETIMEDOUT) break;
    }
    pthread_mutex_unlock(&l->mu);
    errno = EAGAIN;
    return -1;
}

int l2_accept(l2_link_t *l, int timeout_ms)
{
    return l2_accept_from(l, timeout_ms, NULL);
}

static int dial(l2_link_t *l, const l2_addr_t *peer)
{
    pthread_mutex_lock(&l->mu);
    if (peer && find_peer(l, peer)) { pthread_mutex_unlock(&l->mu); errno = EBUSY; return -1; }
    peer_t *p = new_peer(l, peer);
    if (!p) { pthread_mutex_unlock(&l->mu); return -1; }
    int fd = p->user;
    p->user = -1;
    l2s_hello(&p->s);
    pthread_mutex_unlock(&l->mu);
    return fd;
}

int l2_dial(l2_link_t *l)
{
    if (!l->is_packet) {
        if (!l->has_fixed_peer) { fprintf(stderr, "[L2] dial: no peer (want unix:OWN,PEER)\n"); errno = EINVAL; return -1; }
        return dial(l, &l->fixed_peer);
    }
    return dial(l, NULL);                            /* broadcast until the peer answers */
}

int l2_dial_addr(l2_link_t *l, const l2_addr_t *peer)
{
    if (!peer || (l->is_packet ? peer->path[0] != 0 : peer->path[0] == 0)) { errno = EINVAL; return -1; }
    return dial(l, peer);
}

int l2_session_count(l2_link_t *l)
{
    pthread_mutex_lock(&l->mu);
    int n = l->npeers;
    pthread_mutex_unlock(&l->mu);
    return n;
}

void l2_close(l2_link_t *l)
{
    if (!l) return;
    /* Sessions the app already closed get a moment to deliver their last bytes and FIN. */
    for (int i = 0; i < 75 && l->th_started; i++) {
        int closing = 0;
        pthread_mutex_lock(&l->mu);
        for (peer_t *p = l->peers; p; p = p->next) if (p->app_eof && !p->dying) closing = 1;
        pthread_mutex_unlock(&l->mu);
        if (!closing) break;
        usleep(20 * 1000);
    }
    if (l->th_started) {
        pthread_mutex_lock(&l->mu);
        l->stop = 1;
        pthread_mutex_unlock(&l->mu);
        pthread_join(l->th, NULL);
    }
    while (l->peers) {
        peer_t *p = l->peers;
        l->peers = p->next;
        free_peer(l, p);
    }
    close(l->raw_fd);
    pthread_mutex_destroy(&l->mu);
    pthread_cond_destroy(&l->cv);
    free(l);
}

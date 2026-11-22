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
#include <sys/stat.h>
#include <sys/random.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>

#include "l2_link.h"
#include "l2_stream.h"

#define MAX_PEERS     1024
#define CLOSED_SLOTS  128        /* epochs of ended sessions: their late or replayed frames are ignored */

typedef struct peer {
    struct peer *next;
    l2_link_t   *l;
    l2_addr_t    addr;
    int          addr_set;      /* 0: a broadcast dial still waiting for its first answer */
    l2s_t        s;
    int          app;           /* pump's end of the socketpair */
    int          user;          /* the app's end while an incoming session waits for l2_accept */
    dev_t        user_dev;      /* identity of the app's end (fstat), to find this session from */
    ino_t        user_ino;      /* the fd the app holds: see l2_set_frame_keys() */
    int          pending;
    int          dying;         /* ended (peer restarted); removed on the next pump round */
    int          app_eof, shut_wr;
    uint32_t     eof_ms;
} peer_t;

typedef struct { l2_addr_t addr; uint32_t epoch; int used; } closed_t;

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

static uint32_t rand_epoch(void)
{
    uint32_t e = 0;
    if (getrandom(&e, sizeof(e), 0) != sizeof(e)) e = now_ms(NULL) ^ ((uint32_t)getpid() << 16);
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

    uint8_t frame[ETH_HLEN + 46 + L2S_MAX_PKT];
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

/* The session a packet from `a` carrying `epoch` belongs to. A peer can have two sessions at
 * once -- an authenticated one, and a new one it started after restarting that is still in
 * its handshake -- so sessions are told apart by the peer's epoch, not by its address alone. */
static peer_t *find_session(l2_link_t *l, const l2_addr_t *a, uint32_t epoch)
{
    for (peer_t *p = l->peers; p; p = p->next)
        if (p->addr_set && !p->dying && p->s.peer_known && p->s.peer_epoch == epoch && l2_addr_equal(&p->addr, a))
            return p;
    return NULL;
}

/* A session with `a` that we dialled and that has not heard from it yet. */
static peer_t *find_unanswered(l2_link_t *l, const l2_addr_t *a)
{
    for (peer_t *p = l->peers; p; p = p->next)
        if (p->addr_set && !p->dying && !p->s.peer_known && l2_addr_equal(&p->addr, a)) return p;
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
    struct stat st;
    if (fstat(sv[0], &st) == 0) { p->user_dev = st.st_dev; p->user_ino = st.st_ino; }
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
    c->used = 1;
}

/* `epoch` belonged to a session with `a` that has ended. Epochs are 32-bit random and new for
 * every session, so a live peer never comes back with one: no time limit is needed (the slots
 * are recycled, oldest first). */
static int closed_epoch(l2_link_t *l, const l2_addr_t *a, uint32_t epoch)
{
    for (int i = 0; i < CLOSED_SLOTS; i++) {
        closed_t *c = &l->closed[i];
        if (c->used && c->epoch == epoch && l2_addr_equal(&c->addr, a)) return 1;
    }
    return 0;
}

/* A new session with p's peer inherits the epochs of that peer's earlier sessions -- ended ones
 * from the closed list, and `prev`, the session this one replaces (still being torn down) -- so
 * a late or replayed frame from one of them is dropped instead of ending this session too. The
 * stream keeps them for as long as the session lives, whatever happens to the closed list. */
static void inherit_old_epochs(l2_link_t *l, peer_t *p, const peer_t *prev)
{
    for (int i = 0; i < CLOSED_SLOTS; i++) {
        const closed_t *c = &l->closed[i];
        if (c->used && l2_addr_equal(&c->addr, &p->addr)) l2s_add_old_epoch(&p->s, c->epoch);
    }
    if (prev) {                                  /* added last: the most recent, kept for sure */
        for (int i = 0; i < prev->s.n_old_epoch; i++) l2s_add_old_epoch(&p->s, prev->s.old_epoch[i]);
        if (prev->s.peer_known) l2s_add_old_epoch(&p->s, prev->s.peer_epoch);
    }
}

/* `epoch` is one `a` used before: an ended session's, a session's that is being torn down, or
 * one a live session saw it leave behind. Its packets are late or replayed: never a restart. */
static int old_epoch_of(l2_link_t *l, const l2_addr_t *a, uint32_t epoch)
{
    if (closed_epoch(l, a, epoch)) return 1;
    for (peer_t *p = l->peers; p; p = p->next) {
        if (!p->addr_set || !l2_addr_equal(&p->addr, a)) continue;
        if (l2s_is_old_epoch(&p->s, epoch)) return 1;
        if (p->dying && p->s.peer_known && p->s.peer_epoch == epoch) return 1;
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

/* An untagged HELLO, or an untagged DATA with seq 0. A tagged packet never starts a session:
 * it belongs to an authenticated one. */
static int is_start_packet(const uint8_t *pkt, int n)
{
    if (n < L2S_HDR_SIZE) return 0;
    uint16_t seq = (uint16_t)(pkt[9] | (pkt[10] << 8));         /* header: see l2_stream.h */
    return pkt[0] == L2S_HELLO || (pkt[0] == L2S_DATA && seq == 0);
}

/* One packet from the link: hand it to its session's stream, or start an incoming session. */
static void dispatch(l2_link_t *l, const uint8_t *pkt, int n, const l2_addr_t *src)
{
    if (n < L2S_HDR_SIZE) return;
    uint32_t epoch = (uint32_t)pkt[1] | ((uint32_t)pkt[2] << 8) | ((uint32_t)pkt[3] << 16) | ((uint32_t)pkt[4] << 24);

    /* The session this peer runs under this epoch (its stream checks tags itself), or one we
     * dialled that is waiting for the peer's first answer. */
    peer_t *p = find_session(l, src, epoch);
    if (!p) p = find_unanswered(l, src);
    if (p) { l2s_input(&p->s, pkt, (size_t)n); return; }

    /* A tagged packet for no session of ours (e.g. from before WE restarted): nothing can check it. */
    if (pkt[0] & L2S_TAGGED) return;
    /* An epoch of the peer's EARLIER run (a late or replayed frame) is not a restart: taking it
     * for one would end the session that replaced that run. */
    if (old_epoch_of(l, src, epoch)) return;

    /* A new epoch from this address: the peer restarted -- or someone on the link claims so, as
     * nothing about this packet is authenticated. Sessions with the peer that hold no frame
     * keys yet end here, as before: they have nothing to protect yet. A session that has
     * installed its keys (right after the key exchange, even before the peer's first tagged
     * frame) is NOT ended by this claim, like an authenticated one. It stays until the
     * application replaces it, once the new session's handshake has completed (it then closes
     * the old fd), or until the peer falls silent on it (L2S_IDLE_DEAD_MS) -- see l2_link.h. */
    peer_t *prev = NULL;
    for (peer_t *q = l->peers; q; q = q->next)
        if (q->addr_set && !q->dying && l2_addr_equal(&q->addr, src) && !l2s_has_keys(&q->s)) {
            q->dying = 1;
            prev = q;
        }
    for (peer_t *q = l->peers; q; q = q->next)  /* a broadcast dial: the first answer is the peer */
        if (!q->addr_set && !q->dying) {
            q->addr = *src;
            q->addr_set = 1;
            inherit_old_epochs(l, q, prev);
            l2s_input(&q->s, pkt, (size_t)n);
            return;
        }
    /* A session starts with HELLO, or DATA seq 0. Anything else is a straggler from a
     * session that already ended. */
    if (!is_start_packet(pkt, n)) return;
    /* A new session's first frame cannot name one of our epochs (dst): we have not sent anything in it
     * yet. A start packet with dst != 0 that matched none of our sessions above is addressed to a session
     * of ours that is over (or forged): starting a session for it would leave one that drops every frame
     * of its peer (wrong dst) and blocks l2_dial() to that address. */
    {
        uint32_t dst = (uint32_t)pkt[5] | ((uint32_t)pkt[6] << 8) | ((uint32_t)pkt[7] << 16) | ((uint32_t)pkt[8] << 24);
        if (dst) return;
    }
    p = new_peer(l, src);
    if (!p) return;
    inherit_old_epochs(l, p, prev);
    p->pending = 1;
    l2s_set_quiet(&p->s, 1);                     /* until l2_accept hands it out: see l2s_set_quiet */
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
        for (peer_t *p = l->peers; p && n < 1 + MAX_PEERS; p = p->next) {
            short ev = (short)((!p->app_eof && l2s_tx_space(&p->s) > 0 ? POLLIN : 0) |
                               (p->s.rx_len > 0 ? POLLOUT : 0));
            /* Nothing to wait for on this socket (typically: the application closed it and the stream
             * is still finishing, e.g. its FIN unacknowledged): leave it out of the poll (a negative fd
             * is ignored). Otherwise the hung-up socket makes poll() return at once with POLLHUP, every
             * time, and the pump spins at 100 % CPU until the stream ends (up to L2S_IDLE_DEAD_MS).
             * The 20 ms poll timeout still drives this session's timers in service_peer(). */
            pfd[n++] = (struct pollfd){ .fd = ev ? p->app : -1, .events = ev };
        }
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
            l2s_set_quiet(&oldest->s, 0);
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
    if (peer) inherit_old_epochs(l, p, NULL);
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

int l2_set_frame_keys(l2_link_t *l, int fd, l2s_mac_fn mac, const uint8_t key_tx[L2S_KEY_SIZE],
                      const uint8_t key_rx[L2S_KEY_SIZE], int peer_has_keys)
{
    struct stat st;
    if (!mac || fstat(fd, &st) < 0) { errno = EINVAL; return -1; }
    pthread_mutex_lock(&l->mu);
    for (peer_t *p = l->peers; p; p = p->next)
        if (!p->dying && p->user_ino == st.st_ino && p->user_dev == st.st_dev) {
            l2s_set_auth(&p->s, mac, key_tx, key_rx, peer_has_keys);
            pthread_mutex_unlock(&l->mu);
            return 0;
        }
    pthread_mutex_unlock(&l->mu);
    errno = ENOENT;
    return -1;
}

int l2_session_authenticated(l2_link_t *l, int fd)
{
    struct stat st;
    if (fstat(fd, &st) < 0) return 0;
    int r = 0;
    pthread_mutex_lock(&l->mu);
    for (peer_t *p = l->peers; p; p = p->next)
        if (!p->dying && p->user_ino == st.st_ino && p->user_dev == st.st_dev) { r = l2s_authenticated(&p->s); break; }
    pthread_mutex_unlock(&l->mu);
    return r;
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

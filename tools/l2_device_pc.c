/*
 * l2_device_pc -- the ESP32's handshake client (session-management/device_session.c, wolfCrypt
 * only) running on a PC, over the layer-2 link. Used by `make test-l2-e2e` / `test-router-e2e`
 * to prove the device code interoperates with the real gateway before it goes on the board.
 *
 *   ./l2_device_pc <iface | unix:OWN,PEER | unix:OWN> [messages] [options]
 *
 * With no options it dials the gateway, sends `messages` plain records and exits (the original
 * behaviour). Options:
 *   --listen          wait for the gateway to contact us instead of dialling (an idle device
 *                     that is always reachable); the device still starts the handshake
 *   --loop            when a session ends, go back to dialling / listening (until killed)
 *   --to NAME[,NAME]  address messages to that server (a list: each message to the next one, in turn);
 *                     replies are printed
 *   --count N         messages to send (same as the positional number)
 *   --interval MS     between messages (default 200)
 *   --stay S          keep receiving S seconds after the last message (default 0; 3 with --to)
 *   --text T          message text (default "hello from the device"); "#<n>" is appended
 *   --size N          (statistics) each message is exactly N bytes: a filler that depends on the message number, then
 *                     " #<n>". An echo ("echo: <message>") is checked byte for byte and shown as "[len=L ok|BAD]" instead
 *                     of its text. Largest N that survives the echo round trip: 1478 (record limit 1500 on every hop)
 *   --spoof-from NAME also send one message labelled FROM NAME (the gateway must refuse it)
 *   --gw ADDR         with --listen: accept a session only from this gateway address
 *   --open-stream T   (P1-9) speak the risk-v2 stream layer and open stream T (a type in this device's manifest); repeatable, up to 4. Messages
 *                     then ride on the first ACCEPTED stream: [stream][route label][payload]. Without it the device has no stream layer.
 *   --open-undefined NAME:DEVICE:FIELD,FIELD:DEPARTMENT   open an "undefined" stream the gateway has labelled by JEV (same syntax as server.c)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <poll.h>
#include <errno.h>
#include <time.h>

#include "session-management/device_session.h"
#include "session-management/l2_link.h"
#include "session-management/route.h"
#include "risk_v2/include/rv2_wire.h"
#include "trust/include/trust_anchor.h"
#include "Crypto/include/crypto_api.h"        /* hmac_sha256, for the layer-2 frame tags */

static l2_link_t *g_link;                     /* for l2_set_frame_keys() at the key exchange */

/* dev_io_t.l2_keys: authenticate this session's layer-2 frames from the key exchange on (io = &fd). */
static void frame_keys(void *io, const uint8_t tx[32], const uint8_t rx[32])
{
    if (l2_set_frame_keys(g_link, *(int *)io, hmac_sha256, tx, rx, 1) == 0)
        printf("  [DEV] layer-2 frame authentication on (right after the key exchange)\n");
}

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

static long now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long)t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}

static const char *mode_name(int kem) { return kem == KEM_PQ ? "PQ" : "classical"; }

static struct {
    int         listen, loop, count, interval_ms, stay_s, size;
    const char *to, *text, *spoof;
    l2_addr_t   gw;
    int         gw_set;
    const char *stream_arg[4];             /* --open-stream / --open-undefined, in order */
    int         stream_undef[4], nstreams;
} o = { .count = 3, .interval_ms = 200, .stay_s = -1, .text = "hello from the device" };

/* --size: message n = filler (depends on n) + " #<n>", exactly `size` bytes. Returns the length. */
static size_t sized_msg(char *buf, size_t cap, int n, int size)
{
    char tail[24];
    int tl = snprintf(tail, sizeof tail, " #%d", n);
    if (size < tl) size = tl;
    if ((size_t)size > cap) size = (int)cap;
    int fl = size - tl;
    for (int i = 0; i < fl; i++) buf[i] = (char)('a' + (i * 7 + n) % 26);
    memcpy(buf + fl, tail, (size_t)tl);
    return (size_t)size;
}

/* --size: is this "echo: <message n>" exactly what we sent? */
static int echo_ok(const uint8_t *d, size_t len)
{
    if (len < 6 || memcmp(d, "echo: ", 6)) return 0;
    d += 6; len -= 6;
    size_t k = len;
    while (k && d[k - 1] != '#') k--;
    if (!k) return 0;
    int n = 0;                                          /* digits up to the record's end (not NUL-terminated) */
    for (size_t i = k; i < len; i++) { if (d[i] < '0' || d[i] > '9') return 0; n = n * 10 + (d[i] - '0'); }
    char want[1500];
    if (len > sizeof want) return 0;
    size_t wl = sized_msg(want, sizeof want, n, (int)len);
    return wl == len && !memcmp(want, d, len);
}

/* Print one received record. */
static void show(const uint8_t *pt, int len)
{
    route_msg_t m;
    if (route_decode(pt, (size_t)len, &m) == 0) {
        if (m.kind == ROUTE_FROM && o.size > 0) {      /* don't print kilobytes; check them */
            size_t k = m.data_len;
            while (k && m.data[k - 1] != '#') k--;
            printf("  [DEV] <- from %s (%s hop at the sender): echo: [len=%u %s] #%.*s\n", m.name, mode_name(m.kem),
                   (unsigned)m.data_len, echo_ok(m.data, m.data_len) ? "ok" : "BAD", (int)(m.data_len - k), (const char *)m.data + k);
        } else if (m.kind == ROUTE_FROM)
            printf("  [DEV] <- from %s (%s hop at the sender): %.*s\n", m.name, mode_name(m.kem),
                   (int)m.data_len, (const char *)m.data);
        else if (m.kind == ROUTE_ERR)
            printf("  [DEV] <- gateway: cannot deliver to %s -- %s\n", m.name, route_err_name(m.code));
        return;                                         /* keep-alives: nothing to show */
    }
    printf("  [DEV] <- %.*s\n", len, (const char *)pt);
}

static int send_msg(dev_session_t *d, uint8_t kind, const char *name, const char *text, size_t tlen)
{
    uint8_t buf[1500];
    size_t n;
    if (o.nstreams) {                                   /* stream layer: the message rides on the first accepted stream */
        uint32_t id = dev_stream_first_accepted(d);
        if (!id) return -1;
        if (name) { n = route_encode(buf, sizeof buf - 4, kind, name, 0, 0, 0, text, tlen); if (!n) return -1; }
        else { n = tlen; if (n > sizeof buf - 4) return -1; memcpy(buf, text, n); }
        return dev_stream_send(d, id, buf, n);
    }
    if (name) {
        n = route_encode(buf, sizeof buf, kind, name, 0, 0, 0, text, tlen);
        if (!n) return -1;
    } else {
        n = tlen;
        if (n > sizeof buf) return -1;
        memcpy(buf, text, n);
    }
    return dev_send(d, buf, n);
}

/* One session: handshake, the messages, then receive until --stay runs out. 0 = ran to the end. */
static int run_session(int fd)
{
    dev_io_t io = { .write = fd_write, .read = fd_read, .log = say, .io = &fd, .l2_keys = frame_keys };
    dev_session_t *d = dev_new(&io);
    if (!d) return 1;
    if (o.nstreams) dev_enable_streams(d);              /* offer WIRE_CAP_STREAMS in our hello */

    int rc = dev_handshake(d);
    if (rc) { printf("  [DEV] handshake FAILED: %s\n", dev_strerror(rc)); dev_free(d); return 1; }
    if (l2_session_authenticated(g_link, fd))
        printf("  [DEV] layer-2 frames authenticated before the handshake completed\n");
    int kem, sig;
    dev_modes(d, &kem, &sig);
    printf("  [DEV] session up: KEM=%s SIG=%s\n", mode_name(kem), sig == SIG_PQ ? "PQ" : "classical");
    for (int i = 0; i < o.nstreams; i++) {
        int ok;
        if (o.stream_undef[i]) {
            char name[RV2_WIRE_MAX_TYPE + 1]; rv2_wire_desc desc;
            ok = rv2_wire_parse_undefined_spec(o.stream_arg[i], name, sizeof name, &desc) == 0 && dev_stream_open_undefined(d, (uint32_t)i + 1, name, &desc) == 0;
            if (ok) printf("  [DEV] STREAM_OPEN id=%d type=undefined (proposed '%s')\n", i + 1, name);
        } else {
            ok = dev_stream_open(d, (uint32_t)i + 1, o.stream_arg[i]) == 0;
            if (ok) printf("  [DEV] STREAM_OPEN id=%d type=%s\n", i + 1, o.stream_arg[i]);
        }
        if (!ok) { printf("  [DEV] could not open stream %d\n", i + 1); dev_free(d); return 1; }
    }

    if (o.spoof) {
        char t[96];
        snprintf(t, sizeof t, "spoofed message claiming to be %s", o.spoof);
        if (send_msg(d, ROUTE_FROM, o.spoof, t, strlen(t)) == 0) printf("  [DEV] sent a message labelled FROM %s\n", o.spoof);
    }

    int stay = o.stay_s >= 0 ? o.stay_s : (o.to ? 3 : 0);
    int sent = 0, result = 0;
    long next_send = now_ms(), stay_until = 0;
    for (;;) {
        long now = now_ms();
        if (sent < o.count && now >= next_send && (!o.nstreams || dev_stream_first_accepted(d))) {
            char msg[1500];
            size_t ml;
            if (o.size > 0) ml = sized_msg(msg, sizeof msg, sent, o.size);
            else { snprintf(msg, 256, "%s #%d", o.text, sent); ml = strlen(msg); }
            char dest[ROUTE_NAME_MAX + 1];
            const char *to = o.to ? route_pick_dest(o.to, (unsigned)sent, dest, sizeof dest) : NULL;
            if (send_msg(d, ROUTE_TO, to, msg, ml) != 0) { printf("  [DEV] send failed\n"); result = 1; break; }
            if (o.size > 0) printf("  [DEV] sent to %s: [len=%u] #%d\n", to ? to : "(gateway)", (unsigned)ml, sent);
            else if (to) printf("  [DEV] sent to %s: %s\n", to, msg);
            else      printf("  [DEV] sent encrypted record: %s\n", msg);
            sent++;
            next_send = now + o.interval_ms;
            if (sent == o.count) stay_until = now + stay * 1000L;
        }
        if (sent == o.count && now >= stay_until && !o.loop) break;

        long wait = sent < o.count ? next_send - now : (o.loop ? 1000 : stay_until - now);
        if (o.nstreams && !dev_stream_first_accepted(d) && (wait <= 0 || wait > 50)) wait = 50;   /* waiting for the gateway to ACCEPT a stream */
        if (wait < 0) wait = 0;
        struct pollfd p = { .fd = fd, .events = POLLIN };
        if (poll(&p, 1, (int)wait) <= 0) continue;
        uint8_t pt[1501];
        int n = dev_recv(d, pt, sizeof pt - 1);
        if (n < 0) { printf("  [DEV] session closed by the gateway\n"); result = 2; break; }
        if (n > 0) show(pt, n);
    }
    dev_free(d);
    return result;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <iface | unix:OWN,PEER | unix:OWN> [messages] [--listen] [--loop] [--to NAME[,NAME...]]\n"
                        "       [--count N] [--interval MS] [--stay S] [--text T] [--spoof-from NAME] [--gw ADDR]\n", argv[0]);
        return 2;
    }
    for (int i = 2; i < argc; i++) {
        const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
        if      (!strcmp(a, "--listen")) o.listen = 1;
        else if (!strcmp(a, "--loop"))   o.loop = 1;
        else if (!strcmp(a, "--to") && v)         { o.to = v; i++; }
        else if (!strcmp(a, "--count") && v)      { o.count = atoi(v); i++; }
        else if (!strcmp(a, "--interval") && v)   { o.interval_ms = atoi(v); i++; }
        else if (!strcmp(a, "--stay") && v)       { o.stay_s = atoi(v); i++; }
        else if (!strcmp(a, "--text") && v)       { o.text = v; i++; }
        else if (!strcmp(a, "--size") && v)       { o.size = atoi(v); i++; }
        else if (!strcmp(a, "--spoof-from") && v) { o.spoof = v; i++; }
        else if ((!strcmp(a, "--open-stream") || !strcmp(a, "--open-undefined")) && v && o.nstreams < 4) {
            o.stream_undef[o.nstreams] = !strcmp(a, "--open-undefined"); o.stream_arg[o.nstreams++] = v; i++;
        }
        else if (!strcmp(a, "--gw") && v) {
            if (l2_parse_addr(v, &o.gw) < 0) { fprintf(stderr, "bad --gw address '%s'\n", v); return 2; }
            o.gw_set = 1; i++;
        }
        else if (a[0] != '-') o.count = atoi(a);
        else { fprintf(stderr, "unknown option %s\n", a); return 2; }
    }
    setvbuf(stdout, NULL, _IOLBF, 0);

    l2_link_t *l = l2_open(argv[1]);
    if (!l) return 1;
    g_link = l;
    printf("  [DEV] %s, name %s\n", o.listen ? "listening for the gateway" : "dialling the gateway", trust_node_cn());

    int rc;
    do {
        int fd;
        if (o.listen) {
            l2_addr_t from;
            fd = l2_accept_from(l, -1, &from);
            if (fd >= 0 && o.gw_set && !l2_addr_equal(&from, &o.gw)) {
                char s[128];
                l2_format_addr(&from, s, sizeof s);
                printf("  [DEV] ignoring a session from %s (not our gateway)\n", s);
                close(fd);
                rc = 1;
                continue;
            }
            if (fd >= 0) printf("  [DEV] the gateway contacted us -- starting the handshake\n");
        } else {
            fd = l2_dial(l);
        }
        if (fd < 0) { rc = 1; break; }
        rc = run_session(fd);
        close(fd);
        if (o.loop) usleep(200 * 1000);
    } while (o.loop);

    l2_close(l);
    return rc == 2 ? 3 : rc;
}

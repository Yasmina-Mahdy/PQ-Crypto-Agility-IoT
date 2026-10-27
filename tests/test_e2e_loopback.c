/**
 * test_e2e_loopback.c — end-to-end over TCP loopback, X25519 and ML-KEM-768.
 * A gateway thread and a server thread exchange nonces, the server KEM pk and the
 * gateway kem_ct over a real socket, both call kdf_derive (gateway-first pk order),
 * then send bidirectional AEAD traffic and check every payload. Software backend.
 */
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "integ_common.h"

#define PACKETS 25
#define MAXMSG  1500

static int send_all(int fd, const void *b, size_t n) {
    const uint8_t *p = b; while (n) { ssize_t w = send(fd, p, n, 0); if (w <= 0) return -1; p += w; n -= (size_t)w; } return 0;
}
static int recv_all(int fd, void *b, size_t n) {
    uint8_t *p = b; while (n) { ssize_t r = recv(fd, p, n, 0); if (r <= 0) return -1; p += r; n -= (size_t)r; } return 0;
}
static int send_frame(int fd, const void *b, uint32_t n) { return send_all(fd, &n, 4) || send_all(fd, b, n) ? -1 : 0; }
static int recv_frame(int fd, void *b, uint32_t max, uint32_t *n) {
    if (recv_all(fd, n, 4) || *n > max) return -1; return recv_all(fd, b, *n);
}

typedef struct { int fd; kem_mode_t mode; int ok; uint8_t saved_pk[KYBER768_PK_SIZE], saved_ct[KYBER768_CT_SIZE]; } role_t;

static void msg_for(char *buf, size_t *len, const char *who, int i) { *len = (size_t)snprintf(buf, MAXMSG, "%s packet %d", who, i); }

/* Gateway: receives pk, sends ct, derives (PARTY_GATEWAY), sends N, receives N replies. */
static void *gateway(void *a) {
    role_t *r = a; r->ok = 0;
    session_ctx_t s; ig_ctx(&s, r->mode);
    uint8_t buf[MAXMSG + 64], n_gw[NONCE_SIZE], n_peer[NONCE_SIZE], ct[KYBER768_CT_SIZE], sec[32];
    uint32_t n;
    if (recv_frame(r->fd, n_peer, NONCE_SIZE, &n) || n != NONCE_SIZE) return NULL;
    if (generate_nonce(n_gw) != CRYPTO_OK || send_frame(r->fd, n_gw, NONCE_SIZE)) return NULL;
    if (recv_frame(r->fd, r->saved_pk, sizeof r->saved_pk, &n) || n != ig_pk_len(r->mode)) return NULL;
    if (kem_encapsulate(&s, r->saved_pk, ct, sec) != CRYPTO_OK) return NULL;
    memcpy(r->saved_ct, ct, ig_ct_len(r->mode));
    if (send_frame(r->fd, ct, (uint32_t)ig_ct_len(r->mode))) return NULL;
    if (kdf_derive(&s, sec, 32, n_gw, n_peer, ct, ig_ct_len(r->mode),
                   r->saved_pk, ig_pk_len(r->mode), PARTY_GATEWAY) != CRYPTO_OK) return NULL;

    for (int i = 0; i < PACKETS; i++) {
        char m[MAXMSG]; size_t ml; msg_for(m, &ml, "gw", i);
        size_t cl;
        if (aead_encrypt(&s, (uint8_t *)m, ml, buf, &cl, (uint8_t *)"gw", 2) != CRYPTO_OK) return NULL;
        if (send_frame(r->fd, buf, (uint32_t)cl)) return NULL;
        uint32_t rl; uint8_t pt[MAXMSG]; size_t pl;
        if (recv_frame(r->fd, buf, sizeof buf, &rl)) return NULL;
        char exp[MAXMSG]; size_t el; msg_for(exp, &el, "srv", i);
        if (aead_decrypt(&s, buf, rl, pt, &pl, (uint8_t *)"srv", 3) != CRYPTO_OK) return NULL;
        if (pl != el || memcmp(pt, exp, el)) return NULL;
    }
    r->ok = 1; sodium_memzero(sec, 32); return NULL;
}

/* Server: sends nonce, pk; receives nonce, ct; derives (PARTY_PEER); echoes N. */
static void *server(void *a) {
    role_t *r = a; r->ok = 0;
    session_ctx_t s; ig_ctx(&s, r->mode);
    uint8_t buf[MAXMSG + 64], n_gw[NONCE_SIZE], n_peer[NONCE_SIZE], pk[KYBER768_PK_SIZE], sk[KYBER768_SK_SIZE], sec[32];
    uint8_t ct[KYBER768_CT_SIZE]; uint32_t n;
    if (generate_nonce(n_peer) != CRYPTO_OK || send_frame(r->fd, n_peer, NONCE_SIZE)) return NULL;
    if (recv_frame(r->fd, n_gw, NONCE_SIZE, &n) || n != NONCE_SIZE) return NULL;
    if (kem_keypair(&s, pk, sk) != CRYPTO_OK) return NULL;
    memcpy(r->saved_pk, pk, ig_pk_len(r->mode));
    if (send_frame(r->fd, pk, (uint32_t)ig_pk_len(r->mode))) return NULL;
    if (recv_frame(r->fd, ct, sizeof ct, &n) || n != ig_ct_len(r->mode)) return NULL;
    memcpy(r->saved_ct, ct, n);
    if (kem_decapsulate(&s, ct, sk, sec) != CRYPTO_OK) return NULL;
    if (kdf_derive(&s, sec, 32, n_gw, n_peer, ct, ig_ct_len(r->mode),
                   pk, ig_pk_len(r->mode), PARTY_PEER) != CRYPTO_OK) return NULL;

    for (int i = 0; i < PACKETS; i++) {
        uint32_t rl; uint8_t pt[MAXMSG]; size_t pl;
        if (recv_frame(r->fd, buf, sizeof buf, &rl)) return NULL;
        char exp[MAXMSG]; size_t el; msg_for(exp, &el, "gw", i);
        if (aead_decrypt(&s, buf, rl, pt, &pl, (uint8_t *)"gw", 2) != CRYPTO_OK) return NULL;
        if (pl != el || memcmp(pt, exp, el)) return NULL;
        char m[MAXMSG]; size_t ml; msg_for(m, &ml, "srv", i);
        size_t cl;
        if (aead_encrypt(&s, (uint8_t *)m, ml, buf, &cl, (uint8_t *)"srv", 3) != CRYPTO_OK) return NULL;
        if (send_frame(r->fd, buf, (uint32_t)cl)) return NULL;
    }
    r->ok = 1; sodium_memzero(sec, 32); return NULL;
}

static void run(kem_mode_t mode, const char *name) {
    printf("\n=== %s over TCP loopback ===\n", name);
    int ls = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = 0 };
    socklen_t al = sizeof a;
    int ok = bind(ls, (struct sockaddr *)&a, sizeof a) == 0 && listen(ls, 1) == 0 &&
             getsockname(ls, (struct sockaddr *)&a, &al) == 0;
    CHECK("loopback listener ready", ok);
    if (!ok) return;
    int cfd = socket(AF_INET, SOCK_STREAM, 0);
    ok = connect(cfd, (struct sockaddr *)&a, sizeof a) == 0;
    int sfd = accept(ls, NULL, NULL);
    CHECK("connected", ok && sfd >= 0);
    if (!ok || sfd < 0) return;

    static role_t gw, sv;
    memset(&gw, 0, sizeof gw); memset(&sv, 0, sizeof sv);
    gw.fd = sfd; gw.mode = mode;     /* gateway end of the socket */
    sv.fd = cfd; sv.mode = mode;
    pthread_t tg, ts;
    pthread_create(&tg, NULL, gateway, &gw); pthread_create(&ts, NULL, server, &sv);
    pthread_join(tg, NULL); pthread_join(ts, NULL);
    close(cfd); close(sfd); close(ls);

    CHECK("gateway: handshake + 25 packets each way", gw.ok);
    CHECK("server: handshake + 25 packets each way", sv.ok);
    CHECK("kem_ct sent == kem_ct saved by server", memcmp(gw.saved_ct, sv.saved_ct, ig_ct_len(mode)) == 0);
    CHECK("server pk sent == pk saved by gateway", memcmp(gw.saved_pk, sv.saved_pk, ig_pk_len(mode)) == 0);
}

int main(void) {
    if (sodium_init() < 0) return 1;
    run(KEM_CLASSICAL, "X25519");
    run(KEM_PQ, "ML-KEM-768");
    printf("\n%d / %d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}

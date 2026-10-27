/*
 * test_l2_pq_messages.c -- the PQ handshake's messages (ML-KEM-768 + ML-DSA-65, about 22 KB per run) through
 * l2_stream over a lossy, duplicating link, in both directions at once.
 *
 * A PQ certificate (about 5.4 KB) and CertVerify (3.3 KB) are larger than the stream's 1200 B per frame
 * (L2S_MSS) and than its 4096 B send/receive queues (L2S_TX_CAP / L2S_RX_CAP), so every one of them has to be
 * split across several L2 frames and the writer has to wait for the queue to drain. The messages use the real
 * wire framing [type:1][len:4 LE][payload] and the real sizes from protocol.h; the receiver walks the frame
 * headers, so a lost / duplicated / merged / truncated message shows up as a wrong type, length or byte.
 * Also pushes one maximum-size message (MAX_PAYLOAD_SIZE, 16384 B) through.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "session-management/l2_stream.h"
#include "session-management/protocol.h"

#define QMAX 512
typedef struct { uint8_t p[L2S_HDR_SIZE + L2S_MSS]; size_t n; } pkt_t;
typedef struct { pkt_t q[QMAX]; int head, tail; uint32_t *clock; int loss_pct, dup_pct; long sent; } wire_t;

static int wire_send(void *ctx, const uint8_t *pkt, size_t len)
{
    wire_t *w = ctx;
    w->sent++;
    if (rand() % 100 < w->loss_pct) return 0;
    int copies = (rand() % 100 < w->dup_pct) ? 2 : 1;
    while (copies--) {
        int next = (w->tail + 1) % QMAX;
        if (next == w->head) return -1;
        memcpy(w->q[w->tail].p, pkt, len);
        w->q[w->tail].n = len;
        w->tail = next;
    }
    return 0;
}
static uint32_t now_ms(void *ctx) { return *((wire_t *)ctx)->clock; }
static void pump(l2s_t *a, wire_t *a2b, l2s_t *b, wire_t *b2a)
{
    while (a2b->head != a2b->tail) { l2s_input(b, a2b->q[a2b->head].p, a2b->q[a2b->head].n); a2b->head = (a2b->head + 1) % QMAX; }
    while (b2a->head != b2a->tail) { l2s_input(a, b2a->q[b2a->head].p, b2a->q[b2a->head].n); b2a->head = (b2a->head + 1) % QMAX; }
}

static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FAIL: %s\n", msg); fails++; } else printf("ok:   %s\n", msg); } while (0)

typedef struct { uint8_t type; size_t len; } msg_t;

/* the handshake, each direction, with the real sizes (PQ certs are 5430 B, CertVerify is 2 + 3309 B) */
static const msg_t DEV_TO_GW[] = {
    { MSG_GATEWAY_HELLO, sizeof(msg_gateway_hello_t) }, { MSG_CONFIRM_MODE, sizeof(msg_confirm_mode_t) },
    { MSG_KEY_EXCHANGE, sizeof(msg_key_exchange_t) },   { MSG_SIGNED_CERTIFICATE, CERT_MSG_HEADER_SIZE + 5429 },
    { MSG_CERT_VERIFY, CERT_VERIFY_MSG_HEADER_SIZE + 3309 }, { MSG_FINISHED, sizeof(msg_finished_t) },
};
static const msg_t GW_TO_DEV[] = {
    { MSG_SERVER_HELLO, sizeof(msg_server_hello_t) },   { MSG_KEY_EXCHANGE, sizeof(msg_key_exchange_t) },
    { MSG_SIGNED_CERTIFICATE, CERT_MSG_HEADER_SIZE + 5430 }, { MSG_CERT_VERIFY, CERT_VERIFY_MSG_HEADER_SIZE + 3309 },
    { MSG_FINISHED, sizeof(msg_finished_t) },
};

static size_t build(uint8_t *out, const msg_t *m, size_t n, uint8_t seed)
{
    size_t o = 0;
    for (size_t i = 0; i < n; i++) {
        out[o++] = m[i].type;
        out[o++] = (uint8_t)m[i].len; out[o++] = (uint8_t)(m[i].len >> 8); out[o++] = (uint8_t)(m[i].len >> 16); out[o++] = (uint8_t)(m[i].len >> 24);
        for (size_t k = 0; k < m[i].len; k++) out[o++] = (uint8_t)(seed + i * 31 + k * 7);
    }
    return o;
}

/* walk the received stream frame by frame; returns the number of frames that match, or -1 on the first mismatch */
static int walk(const uint8_t *got, size_t got_len, const msg_t *m, size_t n, uint8_t seed)
{
    size_t o = 0;
    for (size_t i = 0; i < n; i++) {
        if (o + FRAME_HEADER_SIZE > got_len) return -1;
        size_t len = (size_t)got[o+1] | ((size_t)got[o+2] << 8) | ((size_t)got[o+3] << 16) | ((size_t)got[o+4] << 24);
        if (got[o] != m[i].type || len != m[i].len) return -1;
        o += FRAME_HEADER_SIZE;
        if (o + len > got_len) return -1;
        for (size_t k = 0; k < len; k++) if (got[o + k] != (uint8_t)(seed + i * 31 + k * 7)) return -1;
        o += len;
    }
    return o == got_len ? (int)n : -1;
}

static void transfer(const char *label, int loss, int dup, unsigned seed,
                     const msg_t *ab, size_t nab, const msg_t *ba, size_t nba)
{
    srand(seed);
    uint32_t clock = 0;
    static wire_t a2b, b2a;
    memset(&a2b, 0, sizeof a2b); memset(&b2a, 0, sizeof b2a);
    a2b.clock = b2a.clock = &clock;
    a2b.loss_pct = b2a.loss_pct = loss; a2b.dup_pct = b2a.dup_pct = dup;
    static l2s_t A, B;
    l2s_init(&A, wire_send, now_ms, &a2b, 0x1111);
    l2s_init(&B, wire_send, now_ms, &b2a, 0x2222);

    static uint8_t srcA[32768], srcB[32768], gotA[32768], gotB[32768];
    size_t NA = build(srcA, ab, nab, 0x11), NB = build(srcB, ba, nba, 0x77);
    size_t offA = 0, offB = 0, rA = 0, rB = 0;
    long steps = 0;
    for (; steps < 4000000; steps++) {
        clock += 10;
        if (offA < NA) offA += l2s_write(&A, srcA + offA, NA - offA);
        if (offB < NB) offB += l2s_write(&B, srcB + offB, NB - offB);
        rB += l2s_read(&B, gotA + rB, sizeof(gotA) - rB);
        rA += l2s_read(&A, gotB + rA, sizeof(gotB) - rA);
        l2s_tick(&A); l2s_tick(&B);
        pump(&A, &a2b, &B, &b2a);
        if (rB == NA && rA == NB && l2s_tx_done(&A) && l2s_tx_done(&B)) break;
    }
    char m[160];
    snprintf(m, sizeof m, "%s: %zu B device->gateway (%zu messages) delivered, framing intact", label, NA, nab);
    CHECK(rB == NA && walk(gotA, rB, ab, nab, 0x11) == (int)nab, m);
    snprintf(m, sizeof m, "%s: %zu B gateway->device (%zu messages) delivered, framing intact", label, NB, nba);
    CHECK(rA == NB && walk(gotB, rA, ba, nba, 0x77) == (int)nba, m);
    CHECK(!A.dead && !B.dead, "link not declared dead");
    printf("  info: %s: %zu B total, %ld L2 packets sent (incl. retransmissions; %zu at least), %.1f s simulated\n",
           label, NA + NB, a2b.sent + b2a.sent, (NA + NB + L2S_MSS - 1) / L2S_MSS, clock / 1000.0);
}

int main(void)
{
    CHECK(5429 + CERT_MSG_HEADER_SIZE > L2S_MSS && 5429 + CERT_MSG_HEADER_SIZE > L2S_TX_CAP,
          "a PQ certificate message is larger than one L2 frame AND than the send queue (must fragment)");
    CHECK(CERT_VERIFY_MSG_HEADER_SIZE + 3309 > L2S_MSS, "a PQ CertVerify is larger than one L2 frame");

    transfer("lossless", 0, 0, 1, DEV_TO_GW, sizeof DEV_TO_GW / sizeof *DEV_TO_GW, GW_TO_DEV, sizeof GW_TO_DEV / sizeof *GW_TO_DEV);
    transfer("30% loss, 10% duplication", 30, 10, 12345, DEV_TO_GW, sizeof DEV_TO_GW / sizeof *DEV_TO_GW, GW_TO_DEV, sizeof GW_TO_DEV / sizeof *GW_TO_DEV);
    transfer("50% loss", 50, 5, 777, DEV_TO_GW, sizeof DEV_TO_GW / sizeof *DEV_TO_GW, GW_TO_DEV, sizeof GW_TO_DEV / sizeof *GW_TO_DEV);

    /* the largest single message the protocol allows (MAX_PAYLOAD_SIZE) */
    static const msg_t BIG[] = { { MSG_SIGNED_CERTIFICATE, MAX_PAYLOAD_SIZE } };
    transfer("one MAX_PAYLOAD_SIZE message, 30% loss", 30, 10, 99, BIG, 1, BIG, 1);

    printf(fails ? "\nFAILED (%d)\n" : "\nALL PASSED\n", fails);
    return fails != 0;
}

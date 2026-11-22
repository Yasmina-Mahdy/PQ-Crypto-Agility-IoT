/*
 * bench_l2_stream.c -- statistics and limits of the layer-2 stream itself (make stats-l2-bench).
 *
 * Simulated wire (loss, duplication, fixed delay, jitter) and simulated clock for the sweeps, so
 * they are deterministic and fast; real CPU time for the cost benchmarks. Frame tags use the real
 * HMAC-SHA256 (libsodium), as the gateway does.
 *
 *   bench_l2_stream [OUTDIR] [--quick]
 *
 *   B1 loss sweep      symmetric loss 0..95 %: success rate, transfer time, retransmissions per
 *                      segment. LIMIT: the loss rate where transfers start dying.
 *   B2 delay sweep     one-way delay 0..4000 ms, lossless: transfer time, wasted retransmissions.
 *                      LIMIT: the round trip where every segment is sent twice (RTT > RTO) and
 *                      where the link is declared dead (RTT beyond the retry budget).
 *   B3 jitter sweep    random extra delay 0..1000 ms per frame (reordering), 5 % loss.
 *   B4 throughput      lossless, no delay, real CPU time: MB/s and frames/s without and with tags.
 *   B5 reject cost     an authenticated receiver flooded with forged frames: ns per rejected frame
 *                      (bad tag, untagged, wrong dst) -> the flood rate one core can absorb.
 *
 * Each writes OUTDIR/bN_*.csv and prints a summary. Exit status 0 unless a benchmark crashed:
 * these measure, they do not assert.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>
#include <sodium.h>
#include "session-management/l2_stream.h"

/* ── HMAC (libsodium; same signature as crypto_api's hmac_sha256) ─────────── */
static int mac_sodium(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t *out)
{
    if (key_len != crypto_auth_hmacsha256_KEYBYTES) return -1;
    return crypto_auth_hmacsha256(out, msg, msg_len, key);
}

/* ── small deterministic RNG (independent of libc rand) ───────────────────── */
static uint64_t rng_s;
static uint32_t rnd(void) { rng_s ^= rng_s << 13; rng_s ^= rng_s >> 7; rng_s ^= rng_s << 17; return (uint32_t)(rng_s >> 11); }
static int pct(int p) { return (int)(rnd() % 10000) < p * 100; }

/* ── simulated wire: every frame gets a release time ──────────────────────── */
#define WMAX 8192
typedef struct { uint8_t p[L2S_MAX_PKT]; uint16_t n; uint32_t at; uint32_t order; } wframe_t;
typedef struct {
    wframe_t *f; int nf;
    uint32_t *clock;
    int loss_pct, dup_pct;
    uint32_t delay_ms, jitter_ms;
    long sent, sent_data, sent_bytes;
    uint32_t order;
} wire_t;

static void wire_put(wire_t *w, const uint8_t *pkt, size_t len)
{
    if (w->nf >= WMAX) return;                                   /* queue full: lost */
    wframe_t *x = &w->f[w->nf++];
    memcpy(x->p, pkt, len); x->n = (uint16_t)len;
    x->at = *w->clock + w->delay_ms + (w->jitter_ms ? rnd() % (w->jitter_ms + 1) : 0);
    x->order = w->order++;
}
static int wire_send(void *ctx, const uint8_t *pkt, size_t len)
{
    wire_t *w = ctx;
    w->sent++; w->sent_bytes += (long)len;
    if ((pkt[0] & ~L2S_TAGGED) == L2S_DATA) w->sent_data++;
    if (pct(w->loss_pct)) return 0;
    wire_put(w, pkt, len);
    if (pct(w->dup_pct)) wire_put(w, pkt, len);
    return 0;
}
static uint32_t now_ms(void *ctx) { return *((wire_t *)ctx)->clock; }

/* deliver every frame due by now, in release order */
static void wire_deliver(wire_t *w, l2s_t *to)
{
    for (;;) {
        int best = -1;
        for (int i = 0; i < w->nf; i++)
            if ((int32_t)(*w->clock - w->f[i].at) >= 0 &&
                (best < 0 || w->f[i].at < w->f[best].at || (w->f[i].at == w->f[best].at && w->f[i].order < w->f[best].order)))
                best = i;
        if (best < 0) return;
        wframe_t x = w->f[best];
        w->f[best] = w->f[--w->nf];
        l2s_input(to, x.p, x.n);
    }
}

typedef struct {
    int ok, dead;
    uint32_t time_ms;
    long data_frames, segments, frames, bytes_on_wire;
} xfer_t;

/* Transfer len bytes A -> B over two simulated wires; B reads as data arrives. */
static void sim_transfer(int loss, int dup, uint32_t delay, uint32_t jitter, int authed, size_t len,
                         uint32_t step_ms, uint32_t limit_ms, xfer_t *r)
{
    static wire_t ab, ba; static l2s_t A, B;
    static wframe_t fab[WMAX], fba[WMAX];
    static uint8_t src[1 << 20], dst[1 << 20];
    uint32_t clock = 1000;
    memset(&ab, 0, sizeof ab); memset(&ba, 0, sizeof ba);
    ab.f = fab; ba.f = fba; ab.clock = ba.clock = &clock;
    ab.loss_pct = ba.loss_pct = loss; ab.dup_pct = ba.dup_pct = dup;
    ab.delay_ms = ba.delay_ms = delay; ab.jitter_ms = ba.jitter_ms = jitter;
    for (size_t i = 0; i < len; i++) src[i] = (uint8_t)(i * 7 + 3);
    l2s_init(&A, wire_send, now_ms, &ab, 0xA0000000u | (rnd() & 0xFFFF));
    l2s_init(&B, wire_send, now_ms, &ba, 0xB0000000u | (rnd() & 0xFFFF));
    if (authed) {
        static const uint8_t k1[32] = { 1 }, k2[32] = { 2 };
        l2s_set_auth(&A, mac_sodium, k1, k2, 1);
        l2s_set_auth(&B, mac_sodium, k2, k1, 1);
    }
    size_t off = 0, got = 0;
    uint32_t t0 = clock;
    while (got < len && !A.dead && !B.dead && clock - t0 < limit_ms) {
        if (off < len) off += l2s_write(&A, src + off, len - off);
        clock += step_ms;
        l2s_tick(&A); l2s_tick(&B);
        wire_deliver(&ab, &B); wire_deliver(&ba, &A);
        got += l2s_read(&B, dst + got, len - got);
    }
    r->ok = got == len && memcmp(src, dst, len) == 0;
    r->dead = A.dead || B.dead;
    r->time_ms = clock - t0;
    r->data_frames = ab.sent_data;
    r->segments = (long)((len + L2S_MSS - 1) / L2S_MSS);
    r->frames = ab.sent + ba.sent;
    r->bytes_on_wire = ab.sent_bytes + ba.sent_bytes;
}

/* ── stats helpers ────────────────────────────────────────────────────────── */
static int cmp_u32(const void *a, const void *b) { uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b; return x < y ? -1 : x > y; }
static uint32_t pctl(uint32_t *v, int n, double q)
{
    if (n <= 0) return 0;
    qsort(v, (size_t)n, sizeof *v, cmp_u32);
    int i = (int)(q * (n - 1) + 0.5);
    return v[i];
}
static double now_s(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

static char g_out[512];
static FILE *csv(const char *name, const char *header)
{
    char p[700];
    snprintf(p, sizeof p, "%s/%s", g_out, name);
    FILE *f = fopen(p, "w");
    if (!f) { perror(p); exit(1); }
    fprintf(f, "%s\n", header);
    return f;
}

/* ── B1: loss sweep ───────────────────────────────────────────────────────── */
static void b1_loss(int seeds, size_t len)
{
    printf("\nB1 loss sweep: %zu bytes A->B, %d seeds per point, symmetric loss, 10 ms steps\n", len, seeds);
    printf("  %5s %8s %10s %10s %12s\n", "loss%", "success", "p50 time", "p95 time", "retx/segment");
    FILE *f = csv("b1_loss.csv", "loss_pct,authed,seeds,success_rate,dead_rate,time_p50_ms,time_p95_ms,retx_per_segment");
    int first_below_99 = -1, first_below_50 = -1;
    for (int authed = 0; authed <= 1; authed++) {
        if (authed) printf("  -- with frame authentication\n");
        for (int loss = 0; loss <= 95; loss += 5) {
            uint32_t t[1024]; int nt = 0, ok = 0, dead = 0; double retx = 0;
            for (int s = 0; s < seeds; s++) {
                rng_s = 0x9E3779B97F4A7C15ull ^ (uint64_t)(loss * 1000 + s + 1) * 0x100000001B3ull;
                xfer_t r; sim_transfer(loss, 0, 0, 0, authed, len, 10, 600000, &r);
                if (r.ok) { ok++; t[nt++] = r.time_ms; retx += (double)(r.data_frames - r.segments) / r.segments; }
                if (r.dead) dead++;
            }
            double sr = (double)ok / seeds;
            uint32_t p50 = pctl(t, nt, .5), p95 = pctl(t, nt, .95);
            printf("  %5d %7.0f%% %9u ms %9u ms %12.2f\n", loss, 100 * sr, p50, p95, ok ? retx / ok : 0);
            fprintf(f, "%d,%d,%d,%.4f,%.4f,%u,%u,%.3f\n", loss, authed, seeds, sr, (double)dead / seeds, p50, p95, ok ? retx / ok : 0);
            if (!authed && first_below_99 < 0 && sr < .99) first_below_99 = loss;
            if (!authed && first_below_50 < 0 && sr < .50) first_below_50 = loss;
        }
    }
    fclose(f);
    printf("  LIMIT: success first below 99%% at %d%% loss, below 50%% at %d%% loss (-1: never)\n",
           first_below_99, first_below_50);
}

/* ── B2: delay sweep ──────────────────────────────────────────────────────── */
static void b2_delay(size_t len)
{
    static const uint32_t d[] = { 0, 5, 10, 25, 50, 70, 74, 75, 76, 80, 100, 150, 200, 300, 500, 1000, 1500,
                                  2000, 2500, 2900, 3000, 3100, 3500, 4000 };
    printf("\nB2 delay sweep: %zu bytes, lossless, one-way delay d (RTT = 2d), 1 ms steps\n", len);
    printf("  %6s %6s %10s %12s %10s %6s\n", "d ms", "RTT", "time", "frames/seg", "goodput", "dead");
    FILE *f = csv("b2_delay.csv", "one_way_ms,rtt_ms,ok,dead,time_ms,data_frames_per_segment,goodput_Bps");
    int first_dup = -1, first_dead = -1;
    for (size_t i = 0; i < sizeof d / sizeof *d; i++) {
        rng_s = 12345 + i;
        xfer_t r; sim_transfer(0, 0, d[i], 0, 0, len, 1, 600000, &r);
        double fps = (double)r.data_frames / r.segments, gp = r.ok ? len / (r.time_ms / 1000.0) : 0;
        printf("  %6u %6u %8u ms %12.2f %8.0f B/s %6s\n", d[i], 2 * d[i], r.time_ms, fps, gp, r.dead ? "DEAD" : "-");
        fprintf(f, "%u,%u,%d,%d,%u,%.3f,%.0f\n", d[i], 2 * d[i], r.ok, r.dead, r.time_ms, fps, gp);
        if (first_dup < 0 && fps >= 1.5) first_dup = (int)(2 * d[i]);
        if (first_dead < 0 && (r.dead || !r.ok)) first_dead = (int)(2 * d[i]);
    }
    fclose(f);
    printf("  LIMIT: segments sent more than once from RTT %d ms (RTO %d ms); transfers fail from RTT %d ms\n",
           first_dup, L2S_RTO_MS, first_dead);
}

/* ── B3: jitter sweep ─────────────────────────────────────────────────────── */
static void b3_jitter(int seeds, size_t len)
{
    static const uint32_t j[] = { 0, 10, 50, 100, 150, 200, 300, 500, 750, 1000, 2000, 3000, 4000, 6000, 8000 };
    printf("\nB3 jitter sweep: %zu bytes, 5%% loss, 5 ms base delay + uniform 0..J ms per frame (reordering), %d seeds\n", len, seeds);
    printf("  %6s %8s %10s %10s %12s\n", "J ms", "success", "p50 time", "p95 time", "frames/seg");
    FILE *f = csv("b3_jitter.csv", "jitter_ms,seeds,success_rate,time_p50_ms,time_p95_ms,data_frames_per_segment");
    for (size_t i = 0; i < sizeof j / sizeof *j; i++) {
        uint32_t t[1024]; int nt = 0, ok = 0; double fps = 0;
        for (int s = 0; s < seeds; s++) {
            rng_s = 777 + i * 1000 + (uint64_t)s;
            xfer_t r; sim_transfer(5, 0, 5, j[i], 0, len, 2, 600000, &r);
            if (r.ok) { ok++; t[nt++] = r.time_ms; fps += (double)r.data_frames / r.segments; }
        }
        uint32_t p50 = pctl(t, nt, .5), p95 = pctl(t, nt, .95);
        printf("  %6u %7.0f%% %8u ms %8u ms %12.2f\n", j[i], 100.0 * ok / seeds, p50, p95, ok ? fps / ok : 0);
        fprintf(f, "%u,%d,%.4f,%u,%u,%.3f\n", j[i], seeds, (double)ok / seeds, p50, p95, ok ? fps / ok : 0);
    }
    fclose(f);
}

/* ── B4: CPU throughput (real time) ───────────────────────────────────────── */
static void b4_throughput(size_t total)
{
    printf("\nB4 throughput: %zu MB, lossless, no delay, real CPU time (both ends on one core)\n", total >> 20);
    FILE *f = csv("b4_throughput.csv", "authed,bytes,seconds,MBps,frames,frames_per_s,us_per_frame");
    double base_us = 0;
    for (int authed = 0; authed <= 1; authed++) {
        static wire_t ab, ba; static l2s_t A, B; static wframe_t fab[WMAX], fba[WMAX];
        static uint8_t buf[L2S_TX_CAP], out[L2S_RX_CAP];
        uint32_t clock = 1000;
        memset(&ab, 0, sizeof ab); memset(&ba, 0, sizeof ba);
        ab.f = fab; ba.f = fba; ab.clock = ba.clock = &clock;
        l2s_init(&A, wire_send, now_ms, &ab, 0xA1);
        l2s_init(&B, wire_send, now_ms, &ba, 0xB1);
        if (authed) {
            static const uint8_t k1[32] = { 1 }, k2[32] = { 2 };
            l2s_set_auth(&A, mac_sodium, k1, k2, 1);
            l2s_set_auth(&B, mac_sodium, k2, k1, 1);
        }
        memset(buf, 0x5A, sizeof buf);
        size_t sent = 0, got = 0;
        double t0 = now_s();
        while (got < total && !A.dead && !B.dead) {
            if (sent < total) { size_t want = total - sent < sizeof buf ? total - sent : sizeof buf; sent += l2s_write(&A, buf, want); }
            l2s_tick(&A);
            wire_deliver(&ab, &B); wire_deliver(&ba, &A);
            got += l2s_read(&B, out, sizeof out);
            clock++;                                             /* keeps keepalive timers quiet */
        }
        double dt = now_s() - t0;
        long frames = ab.sent + ba.sent;
        double us = dt * 1e6 / frames;
        printf("  %-16s %8.1f MB/s %10.0f frames/s %7.2f us/frame%s\n", authed ? "tagged" : "untagged",
               total / dt / 1e6, frames / dt, us, authed ? "" : "");
        if (!authed) base_us = us;
        else printf("  tag + verify cost: %.2f us per frame (%.0f%% more CPU per frame)\n", us - base_us, 100 * (us - base_us) / base_us);
        fprintf(f, "%d,%zu,%.4f,%.2f,%ld,%.0f,%.3f\n", authed, total, dt, total / dt / 1e6, frames, frames / dt, us);
    }
    fclose(f);
}

/* ── B5: cost of rejecting forged frames ──────────────────────────────────── */
static void b5_reject(long n)
{
    printf("\nB5 reject cost: an authenticated receiver, %ld forged frames per kind, real CPU time\n", n);
    FILE *f = csv("b5_reject.csv", "kind,data_bytes,frames,seconds,ns_per_frame,max_frames_per_s_per_core");
    static wire_t ab, ba; static l2s_t A, B; static wframe_t fab[WMAX], fba[WMAX];
    uint32_t clock = 1000;
    memset(&ab, 0, sizeof ab); memset(&ba, 0, sizeof ba);
    ab.f = fab; ba.f = fba; ab.clock = ba.clock = &clock;
    l2s_init(&A, wire_send, now_ms, &ab, 0xA2);
    l2s_init(&B, wire_send, now_ms, &ba, 0xB2);
    static const uint8_t k1[32] = { 1 }, k2[32] = { 2 };
    l2s_set_auth(&A, mac_sodium, k1, k2, 1);
    l2s_set_auth(&B, mac_sodium, k2, k1, 1);
    uint8_t one = 1;
    l2s_write(&A, &one, 1);
    for (int i = 0; i < 20; i++) { clock += 10; l2s_tick(&A); l2s_tick(&B); wire_deliver(&ab, &B); wire_deliver(&ba, &A); }
    if (!l2s_authenticated(&B)) { printf("  setup failed\n"); fclose(f); return; }
    struct { const char *kind; int tagged; int bad_dst; size_t dlen; } k[] = {
        { "bad-tag",   1, 0, 64 },   { "bad-tag",   1, 0, L2S_MSS },
        { "untagged",  0, 0, 64 },   { "untagged",  0, 0, L2S_MSS },
        { "wrong-dst", 1, 1, 64 },
    };
    for (size_t i = 0; i < sizeof k / sizeof *k; i++) {
        uint8_t p[L2S_MAX_PKT];
        memset(p, 0x42, sizeof p);
        p[0] = (uint8_t)(L2S_DATA | (k[i].tagged ? L2S_TAGGED : 0));
        uint32_t ep = A.epoch, dst = k[i].bad_dst ? B.epoch ^ 0x5A5A5A5Au : B.epoch;
        memcpy(p + 1, &ep, 4); memcpy(p + 5, &dst, 4);                 /* little-endian hosts */
        p[9] = (uint8_t)B.rx_expected; p[10] = (uint8_t)(B.rx_expected >> 8);
        p[11] = (uint8_t)k[i].dlen; p[12] = (uint8_t)(k[i].dlen >> 8);
        size_t len = L2S_HDR_SIZE + k[i].dlen + (k[i].tagged ? L2S_TRAILER : 0);
        size_t rl = B.rx_len;
        double t0 = now_s();
        for (long j = 0; j < n; j++) {
            uint32_t ctr = (uint32_t)(B.rx_ctr + 1 + j);
            if (k[i].tagged) memcpy(p + L2S_HDR_SIZE + k[i].dlen, &ctr, 4);
            l2s_input(&B, p, len);
        }
        double dt = now_s() - t0, ns = dt * 1e9 / n;
        printf("  %-10s %5zu B data: %8.0f ns/frame -> %10.0f forged frames/s per core%s\n", k[i].kind, k[i].dlen, ns, 1e9 / ns,
               B.rx_len != rl ? "  (!! accepted)" : "");
        fprintf(f, "%s,%zu,%ld,%.4f,%.1f,%.0f\n", k[i].kind, k[i].dlen, n, dt, ns, 1e9 / ns);
    }
    fclose(f);
}

int main(int argc, char **argv)
{
    int quick = 0;
    snprintf(g_out, sizeof g_out, "build/l2stats/bench");
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--quick")) quick = 1;
        else snprintf(g_out, sizeof g_out, "%s", argv[i]);
    }
    if (sodium_init() < 0) { fprintf(stderr, "sodium_init failed\n"); return 1; }
    char cmd[700];
    snprintf(cmd, sizeof cmd, "mkdir -p '%s'", g_out);
    if (system(cmd) != 0) return 1;
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("bench_l2_stream: MSS %d B, RTO %d ms, %d retries, idle limit %d ms; results in %s%s\n",
           L2S_MSS, L2S_RTO_MS, L2S_MAX_RETRIES, L2S_IDLE_DEAD_MS, g_out, quick ? " (quick)" : "");
    b1_loss(quick ? 10 : 100, 12000);
    b2_delay(12000);
    b3_jitter(quick ? 10 : 100, 12000);
    b4_throughput(quick ? (8u << 20) : (64u << 20));
    b5_reject(quick ? 100000 : 1000000);
    return 0;
}

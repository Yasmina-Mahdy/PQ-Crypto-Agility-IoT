/*
 * hal/keccak/keccak_board_test.c
 * Staged bring-up test for the Keccak accelerator on the KR260.
 *
 * Talks to the FPGA directly through keccak_hw_run() - NEVER through the
 * software fallback - so a pass means the hardware really produced the bytes.
 * The software sponge (keccak_sw.c) is the reference.
 *
 *   stage 0  registers   map regs + DMA buffer, scratch/mode/out_lanes R/W, DMA reset
 *   stage 1  one vector  SHA3-256("abc") against the FIPS-202 value
 *   stage 2  modes x len every mode, lengths around every block boundary
 *   stage 3  squeeze     SHAKE with 1..127 output lanes
 *   stage 4  large       64 KB .. 1 MB messages
 *   stage 5  HAL layer   incremental ctx, repeated squeeze, >1016 byte fallback
 *   stage 6  speed       HW vs SW timing
 *   stage 7  async API   submit/poll/wait, busy fallback, CPU time free during a hash
 *
 * Usage (as root, bitstream loaded):   ./keccak_board_test [-v] [--stage N] [--until N]
 * Exit code 0 only if every executed stage passed.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "keccak_regs.h"
#include "keccak_hw.h"
#include "keccak_sw.h"
#include "hal_keccak.h"

static int g_verbose;
static int g_fail;

#define CHECK(cond, ...)                                  \
    do { if (!(cond)) { g_fail++; printf("  FAIL: " __VA_ARGS__); printf("\n"); return -1; } } while (0)

static const char *MODE_NAME[KECCAK_NUM_MODES] = {
    "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE128", "SHAKE256"};

static uint64_t rng_s = 0x9E3779B97F4A7C15ULL;
static uint8_t rnd8(void) {
    rng_s ^= rng_s << 13; rng_s ^= rng_s >> 7; rng_s ^= rng_s << 17;
    return (uint8_t)(rng_s >> 24);
}
static void fill(uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) p[i] = rnd8(); }

static double now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

static void hexdump(const char *l, const uint8_t *p, size_t n) {
    printf("    %s ", l);
    for (size_t i = 0; i < n && i < 64; i++) printf("%02x", p[i]);
    printf("%s\n", n > 64 ? "..." : "");
}

/* run one message on HW and compare with SW; returns 0 ok */
static int compare_one(int mode, const uint8_t *msg, size_t len, unsigned lanes) {
    uint8_t hw[KECCAK_MAX_OUT_BYTES], sw[KECCAK_MAX_OUT_BYTES];
    int rc = keccak_hw_run(mode, msg, len, hw, lanes);
    CHECK(rc == KECCAK_OK, "%s len=%zu lanes=%u: keccak_hw_run rc=%d  [%s]",
          MODE_NAME[mode], len, lanes, rc, keccak_hw_last_error());
    keccak_sw_hash(mode, msg, len, sw, (size_t)lanes * 8);
    if (memcmp(hw, sw, (size_t)lanes * 8)) {
        g_fail++;
        printf("  FAIL: %s len=%zu lanes=%u: HW != SW\n", MODE_NAME[mode], len, lanes);
        hexdump("hw:", hw, (size_t)lanes * 8);
        hexdump("sw:", sw, (size_t)lanes * 8);
        return -1;
    }
    return 0;
}

/* ---------------- stage 0 ---------------- */
static int stage0(void) {
    int rc = keccak_hw_open();
    CHECK(rc == KECCAK_OK, "keccak_hw_open rc=%d: %s", rc, keccak_hw_last_error());
    printf("  DMA buffer phys=%#lx, max message=%zu bytes\n",
           (unsigned long)keccak_hw_buf_phys(), keccak_hw_max_input());

    keccak_hw_reg_write(1, KECCAK_REG_SCRATCH, 0xA5A5F00Fu);
    uint32_t v = keccak_hw_reg_read(1, KECCAK_REG_SCRATCH);
    CHECK(v == 0xA5A5F00Fu, "keccak scratch reg readback %08x (AXI-Lite path / base address wrong?)", v);
    keccak_hw_reg_write(1, KECCAK_REG_SCRATCH, 0);

    keccak_hw_reg_write(1, KECCAK_REG_MODE, 5);
    keccak_hw_reg_write(1, KECCAK_REG_OUT_LANES, 77);
    CHECK(keccak_hw_reg_read(1, KECCAK_REG_MODE) == 5, "MODE reg readback");
    CHECK(keccak_hw_reg_read(1, KECCAK_REG_OUT_LANES) == 77, "OUT_LANES reg readback");

    keccak_hw_dma_reset();
    uint32_t mm = keccak_hw_reg_read(0, DMA_MM2S_DMASR), s2 = keccak_hw_reg_read(0, DMA_S2MM_DMASR);
    printf("  after reset: MM2S SR=%08x S2MM SR=%08x (halted bit expected)\n", mm, s2);
    CHECK(mm & DMASR_HALTED, "MM2S not halted after reset - DMA not at KECCAK_DMA_BASE?");
    uint32_t st = keccak_hw_reg_read(1, KECCAK_REG_STATUS);
    printf("  keccak STATUS=%08x\n", st);
    CHECK(!(st & KECCAK_ST_NOT_EMPTY), "output FIFO not empty at start");

    /* ID / VERSION / soft reset (B's RTL: ID 0x18 = "KECC", VERSION 0x1C = 0x00010001, CTRL 0x10 bit 0). Checked only when the ID
     * reads "KECC": on an older bitstream these offsets alias real registers, so nothing is written there. */
    {
        uint32_t id = keccak_hw_reg_read(1, KECCAK_REG_ID), ver = keccak_hw_reg_read(1, KECCAK_REG_VERSION);
        printf("  ID=%08x VERSION=%08x (class %d)\n", id, ver, keccak_hw_id_class());
        if (id != KECCAK_ID_VALUE) {
            printf("  ID/VERSION/soft-reset checks skipped: ID is not \"KECC\" (old bitstream? nothing written to 0x10/0x18/0x1C)\n");
        } else {
            CHECK(keccak_hw_version() == ver, "keccak_hw_version() %08x differs from the register %08x", keccak_hw_version(), ver);
            CHECK(KECCAK_VERSION_NUMBER(ver) >= 1, "VERSION number %u", KECCAK_VERSION_NUMBER(ver));
            keccak_hw_reg_write(1, KECCAK_REG_ID, 0xFFFFFFFFu);
            keccak_hw_reg_write(1, KECCAK_REG_VERSION, 0xFFFFFFFFu);
            CHECK(keccak_hw_reg_read(1, KECCAK_REG_ID) == id, "ID changed by a write to 0x18 (it must be read-only)");
            CHECK(keccak_hw_reg_read(1, KECCAK_REG_VERSION) == ver, "VERSION changed by a write to 0x1C (it must be read-only)");
            if (!(ver & KECCAK_VERSION_SOFT_RESET)) {
                printf("  VERSION bit 0 clear: no soft reset in this core, soft-reset checks skipped\n");
            } else {
                keccak_hw_reg_write(1, KECCAK_REG_SCRATCH, 0x5A5A1234u);
                keccak_hw_reg_write(1, KECCAK_REG_MODE, 3);
                keccak_hw_reg_write(1, KECCAK_REG_OUT_LANES, 9);
                int r = keccak_hw_core_reset();
                CHECK(r == 0, "keccak_hw_core_reset rc=%d: %s", r, keccak_hw_last_error());
                CHECK(!(keccak_hw_reg_read(1, KECCAK_REG_CTRL) & KECCAK_CTRL_SOFT_RESET), "CTRL bit 0 still reads 1 after the reset");
                uint32_t st2 = keccak_hw_reg_read(1, KECCAK_REG_STATUS);
                CHECK((st2 & (KECCAK_ST_OVERFLOW | KECCAK_ST_NOT_EMPTY)) == 0 && KECCAK_ST_LEVEL(st2) == 0, "STATUS %08x not cleared by the soft reset", st2);
                CHECK(keccak_hw_reg_read(1, KECCAK_REG_MODE) == 3 && keccak_hw_reg_read(1, KECCAK_REG_OUT_LANES) == 9 &&
                      keccak_hw_reg_read(1, KECCAK_REG_SCRATCH) == 0x5A5A1234u, "MODE / OUT_LANES / SCRATCH not kept by the soft reset");
                keccak_hw_reg_write(1, KECCAK_REG_SCRATCH, 0);
                printf("  soft reset ok: STATUS cleared, MODE/OUT_LANES/SCRATCH kept\n");
            }
        }
    }
    return 0;
}

/* ---------------- stage 1 ---------------- */
static int stage1(void) {
    static const uint8_t exp[32] = {
        0x3a,0x98,0x5d,0xa7,0x4f,0xe2,0x25,0xb2,0x04,0x5c,0x17,0x2d,0x6b,0xd3,0x90,0xbd,
        0x85,0x5f,0x08,0x6e,0x3e,0x9d,0x52,0x5b,0x46,0xbf,0xe2,0x45,0x11,0x43,0x15,0x32};
    uint8_t out[32];
    int rc = keccak_hw_run(KECCAK_MODE_SHA3_256, (const uint8_t *)"abc", 3, out, 4);
    CHECK(rc == KECCAK_OK, "run rc=%d: %s", rc, keccak_hw_last_error());
    hexdump("hw :", out, 32);
    CHECK(!memcmp(out, exp, 32), "SHA3-256(\"abc\") mismatch (see doc: byte order / tkeep section)");
    return 0;
}

/* ---------------- stage 2 ---------------- */
static int stage2(void) {
    static const size_t lens[] = {1,2,3,4,5,6,7,8,9,15,16,17,23,24,25,31,32,33,63,64,65,
        71,72,73,103,104,105,135,136,137,143,144,145,167,168,169,200,271,272,273,335,336,337,500,1000};
    uint8_t *msg = malloc(1024);
    int n = 0;
    for (int m = 0; m < KECCAK_NUM_MODES; m++) {
        unsigned lanes = m < 4 ? (unsigned)((keccak_digest_len(m) + 7) / 8) : 8;
        for (size_t i = 0; i < sizeof lens / sizeof *lens; i++) {
            fill(msg, lens[i]);
            if (compare_one(m, msg, lens[i], lanes)) { free(msg); return -1; }
            n++;
        }
        if (g_verbose) printf("  %s ok\n", MODE_NAME[m]);
    }
    free(msg);
    printf("  %d vectors matched\n", n);
    return 0;
}

/* ---------------- stage 3 ---------------- */
static int stage3(void) {
    static const unsigned lanes[] = {1,2,16,17,18,20,21,22,34,42,43,64,100,126,127};
    uint8_t msg[200];
    int n = 0;
    for (int m = 4; m <= 5; m++)
        for (size_t i = 0; i < sizeof lanes / sizeof *lanes; i++) {
            size_t len = 1 + (i * 13) % 150;
            fill(msg, len);
            if (compare_one(m, msg, len, lanes[i])) return -1;
            n++;
        }
    printf("  %d squeeze lengths matched\n", n);
    return 0;
}

/* ---------------- stage 4 ---------------- */
static int stage4(void) {
    static const size_t sizes[] = {4096, 65536, 65537, 1u << 20};
    size_t max = keccak_hw_max_input();
    uint8_t *msg = malloc(1u << 20);
    for (size_t i = 0; i < sizeof sizes / sizeof *sizes; i++) {
        if (sizes[i] > max) { printf("  skip %zu (> buffer %zu)\n", sizes[i], max); continue; }
        fill(msg, sizes[i]);
        if (compare_one(KECCAK_MODE_SHA3_256, msg, sizes[i], 4) ||
            compare_one(KECCAK_MODE_SHAKE128, msg, sizes[i], 21)) { free(msg); return -1; }
        printf("  %zu bytes ok\n", sizes[i]);
    }
    free(msg);
    return 0;
}

/* ---------------- stage 5 : HAL layer ---------------- */
static int stage5(void) {
    setenv("KECCAK_STRICT", "1", 1);          /* a silent SW fallback would fake a pass */
    hal_keccak_init(KECCAK_BACKEND_HW);
    CHECK(hal_keccak_backend() == KECCAK_BACKEND_HW, "HAL did not select the FPGA backend");
    hal_keccak_reset_stats();

    uint8_t msg[700], a[3000], b[3000];
    fill(msg, sizeof msg);

    /* chunked absorb + several squeezes crossing the 1016-byte cache */
    hal_keccak_ctx *c = hal_keccak_ctx_new(KECCAK_MODE_SHAKE128);
    hal_keccak_absorb(c, msg, 100);
    hal_keccak_absorb(c, msg + 100, 3);
    hal_keccak_absorb(c, msg + 103, sizeof msg - 103);
    hal_keccak_finalize(c);
    size_t got = 0, step[] = {168, 168, 1, 335, 504, 700, 1124};
    for (size_t i = 0; i < sizeof step / sizeof *step; i++) {
        hal_keccak_squeeze(c, a + got, step[i]);
        got += step[i];
    }
    hal_keccak_ctx_free(c);
    keccak_sw_hash(KECCAK_MODE_SHAKE128, msg, sizeof msg, b, got);
    CHECK(!memcmp(a, b, got), "incremental SHAKE128 stream differs from reference");

    /* clone / reset */
    c = hal_keccak_ctx_new(KECCAK_MODE_SHA3_512);
    hal_keccak_absorb(c, msg, 50);
    hal_keccak_ctx *d = hal_keccak_ctx_clone(c);
    hal_keccak_absorb(c, msg + 50, 20);
    hal_keccak_absorb(d, msg + 50, 20);
    hal_keccak_finalize(c); hal_keccak_finalize(d);
    uint8_t x[64], y[64], r[64];
    hal_keccak_squeeze(c, x, 64); hal_keccak_squeeze(d, y, 64);
    keccak_sw_hash(KECCAK_MODE_SHA3_512, msg, 70, r, 64);
    CHECK(!memcmp(x, r, 64) && !memcmp(y, r, 64), "clone result differs");
    hal_keccak_ctx_reset(c);
    hal_keccak_absorb(c, msg, 8);
    hal_keccak_squeeze(c, x, 64);
    keccak_sw_hash(KECCAK_MODE_SHA3_512, msg, 8, r, 64);
    CHECK(!memcmp(x, r, 64), "reset result differs");
    hal_keccak_ctx_free(c); hal_keccak_ctx_free(d);

    /* empty message must work (software handles it) */
    hal_keccak_hash(KECCAK_MODE_SHA3_256, msg, 0, x, 32);
    keccak_sw_hash(KECCAK_MODE_SHA3_256, msg, 0, r, 32);
    CHECK(!memcmp(x, r, 32), "empty message differs");

    hal_keccak_stats s;
    hal_keccak_get_stats(&s);
    printf("  HAL stats: hw_calls=%lu hw_fail=%lu sw_calls=%lu\n", s.hw_calls, s.hw_fail, s.sw_calls);
    CHECK(s.hw_calls >= 3, "HAL did not use the FPGA (hw_calls=%lu)", s.hw_calls);
    CHECK(s.hw_fail == 0, "HAL saw %lu FPGA failures", s.hw_fail);
    return 0;
}

/* ---------------- stage 6 : speed ---------------- */
static int stage6(void) {
    enum { N = 2000 };
    static const size_t sizes[] = {32, 168, 1024, 65536};
    uint8_t *msg = malloc(65536), out[32];
    fill(msg, 65536);
    printf("  %-8s %12s %12s\n", "bytes", "HW us/op", "SW us/op");
    for (size_t i = 0; i < sizeof sizes / sizeof *sizes; i++) {
        int n = sizes[i] >= 65536 ? 50 : N;
        double t0 = now_s();
        for (int k = 0; k < n; k++)
            if (keccak_hw_run(KECCAK_MODE_SHA3_256, msg, sizes[i], out, 4)) { free(msg); CHECK(0, "run failed"); }
        double hw = (now_s() - t0) / n * 1e6;
        t0 = now_s();
        for (int k = 0; k < n; k++) keccak_sw_hash(KECCAK_MODE_SHA3_256, msg, sizes[i], out, 32);
        double sw = (now_s() - t0) / n * 1e6;
        printf("  %-8zu %12.1f %12.1f\n", sizes[i], hw, sw);
    }
    free(msg);
    return 0;
}

/* ---------------- stage 7 : asynchronous API ---------------- */
static int stage7(void) {
    setenv("KECCAK_STRICT", "1", 1);
    hal_keccak_init(KECCAK_BACKEND_HW);
    CHECK(hal_keccak_backend() == KECCAK_BACKEND_HW, "HAL did not select the FPGA backend");
    hal_keccak_reset_stats();

    static const size_t lens[] = {1, 32, 135, 136, 137, 500, 4096, 65536};
    uint8_t *msg = malloc(65536), out[1016], ref[1016];
    fill(msg, 65536);
    int n = 0;
    for (int m = 0; m < KECCAK_NUM_MODES; m++)
        for (size_t i = 0; i < sizeof lens / sizeof *lens; i++) {
            size_t ol = m < 4 ? keccak_digest_len(m) : 168;
            hal_keccak_job j;
            CHECK(hal_keccak_submit(&j, m, msg, lens[i], out, ol) == 0, "submit failed");
            unsigned long spins = 0;
            while (!hal_keccak_poll(&j)) spins++;
            CHECK(hal_keccak_wait(&j) == 0, "wait failed");
            keccak_sw_hash(m, msg, lens[i], ref, ol);
            if (memcmp(out, ref, ol)) { free(msg); CHECK(0, "async %s len %zu differs", MODE_NAME[m], lens[i]); }
            n++;
        }
    printf("  %d async jobs matched\n", n);

    /* second submit while the first is in flight: must fall back to software, both correct */
    uint8_t o1[32], o2[32], r1[32], r2[32], m2[4096];
    fill(m2, sizeof m2);
    hal_keccak_job j1, j2;
    hal_keccak_stats s0, s1;
    hal_keccak_get_stats(&s0);
    hal_keccak_submit(&j1, KECCAK_MODE_SHA3_256, msg, 65536, o1, 32);
    hal_keccak_submit(&j2, KECCAK_MODE_SHA3_256, m2, sizeof m2, o2, 32);
    uint8_t o3[32], r3[32];
    hal_keccak_hash(KECCAK_MODE_SHA3_256, m2, 100, o3, 32);        /* sync call while busy */
    hal_keccak_wait(&j1); hal_keccak_wait(&j2);
    keccak_sw_hash(KECCAK_MODE_SHA3_256, msg, 65536, r1, 32);
    keccak_sw_hash(KECCAK_MODE_SHA3_256, m2, sizeof m2, r2, 32);
    keccak_sw_hash(KECCAK_MODE_SHA3_256, m2, 100, r3, 32);
    hal_keccak_get_stats(&s1);
    CHECK(!memcmp(o1, r1, 32) && !memcmp(o2, r2, 32) && !memcmp(o3, r3, 32),
          "results wrong when a job was already in flight");
    CHECK(s1.hw_fail == s0.hw_fail, "a busy FPGA was counted as a failure");
    printf("  busy handling ok (second and synchronous calls fell back to software)\n");

    /* how much CPU time is free during a hash */
    for (int rep = 0; rep < 3; rep++) {
        hal_keccak_job j;
        double t0 = now_s();
        hal_keccak_submit(&j, KECCAK_MODE_SHA3_256, msg, 65536, out, 32);
        double ts = now_s();
        unsigned long spins = 0;
        while (!hal_keccak_poll(&j)) spins++;
        double tr = now_s();
        hal_keccak_wait(&j);
        double te = now_s();
        if (rep == 2)
            printf("  64 KB hash: submit %.0f us (copy in), CPU free %.0f us, finish %.0f us, total %.0f us\n",
                   (ts - t0) * 1e6, (tr - ts) * 1e6, (te - tr) * 1e6, (te - t0) * 1e6);
    }
    hal_keccak_stats s;
    hal_keccak_get_stats(&s);
    printf("  HAL stats: hw_calls=%lu hw_fail=%lu sw_calls=%lu\n", s.hw_calls, s.hw_fail, s.sw_calls);
    CHECK(s.hw_fail == 0, "HAL saw %lu FPGA failures", s.hw_fail);
    free(msg);
    return 0;
}

int main(int argc, char **argv) {
    int only = -1, until = 7;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-v")) g_verbose = 1;
        else if (!strcmp(argv[i], "--stage") && i + 1 < argc) only = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--until") && i + 1 < argc) until = atoi(argv[++i]);
        else { fprintf(stderr, "usage: %s [-v] [--stage N] [--until N]\n", argv[0]); return 2; }
    }
    static int (*const st[])(void) = {stage0, stage1, stage2, stage3, stage4, stage5, stage6, stage7};
    static const char *const nm[] = {"registers", "single vector", "modes x lengths",
        "squeeze lengths", "large messages", "HAL layer", "speed", "async API"};
    for (int s = 0; s <= until && s <= 7; s++) {
        if (only >= 0 && s != only) continue;
        if (s > 0 && keccak_hw_open() != KECCAK_OK) { printf("cannot open device: %s\n", keccak_hw_last_error()); return 1; }
        printf("[stage %d] %s\n", s, nm[s]);
        if (st[s]() != 0) { printf("[stage %d] FAILED\n", s); return 1; }
        printf("[stage %d] PASS\n", s);
    }
    printf("ALL REQUESTED STAGES PASSED\n");
    return g_fail ? 1 : 0;
}

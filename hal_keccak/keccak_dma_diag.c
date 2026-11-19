/*
 * keccak_dma_diag.c - raw DMA / output-layout diagnostic for the KR260 (run as root).
 *
 * Independent of the HAL: maps the registers and /dev/udmabuf0 itself, sends SHA3-256("abc")
 * and dumps the raw bytes the S2MM channel left in memory. Used to tell apart
 *   - S2MM not writing some bytes (the output area is pre-filled with a marker pattern, so
 *     unwritten bytes keep the marker instead of looking like zeros),
 *   - the core/stream producing the data in a different layout,
 *   - a path that is not repeatable (same request run several times).
 *
 *   make diag && sudo ./keccak_dma_diag
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>
#include <sys/mman.h>
#include "keccak_regs.h"
#include "../hal/board_config.h"

#define OUT_OFF   0x1000u            /* output area inside the buffer */
#define DUMP_BYTES 128u

static volatile uint8_t *g_dma, *g_ip, *g_buf;
static uintptr_t g_phys;
static int g_msb = 1;     /* board config: 32-bit DMA has no *_MSB registers */

static uint32_t rd(volatile uint8_t *b, unsigned o) { return *(volatile uint32_t *)(b + o); }
static void     wr(volatile uint8_t *b, unsigned o, uint32_t v) { *(volatile uint32_t *)(b + o) = v; }

static void *map(int fd, off_t off, size_t len) {
    void *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, off);
    if (p == MAP_FAILED) { perror("mmap"); exit(2); }
    return p;
}

static void put64(unsigned off, uint64_t v) { *(volatile uint64_t *)(g_buf + off) = v; }
static uint64_t get64(unsigned off)         { return *(volatile uint64_t *)(g_buf + off); }

static void dma_reset(void) {
    wr(g_dma, DMA_MM2S_DMACR, DMACR_RESET);
    wr(g_dma, DMA_S2MM_DMACR, DMACR_RESET);
    for (int i = 0; i < 100000; i++)
        if (!(rd(g_dma, DMA_MM2S_DMACR) & DMACR_RESET) && !(rd(g_dma, DMA_S2MM_DMACR) & DMACR_RESET)) break;
}

static int wait_ioc(unsigned sr) {
    struct timespec t0, t;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (;;) {
        uint32_t s = rd(g_dma, sr);
        if (s & (DMASR_IOC_IRQ | DMASR_ERRORS)) return 0;
        clock_gettime(CLOCK_MONOTONIC, &t);
        if ((t.tv_sec - t0.tv_sec) * 1000000000L + (t.tv_nsec - t0.tv_nsec) > 200000000L) return -1;
    }
}

/* One request; returns the bytes S2MM reported. */
static void run(const char *label, unsigned mode, const uint8_t *msg, unsigned inlen,
                unsigned lanes, uint8_t fill) {
    unsigned out_bytes = lanes * 8;
    dma_reset();
    wr(g_ip, KECCAK_REG_STATUS, KECCAK_ST_OVERFLOW);
    while (rd(g_ip, KECCAK_REG_STATUS) & KECCAK_ST_NOT_EMPTY) {   /* drain stale output */
        wr(g_dma, DMA_S2MM_DMACR, DMACR_RS);
        wr(g_dma, DMA_S2MM_DA, (uint32_t)(g_phys + OUT_OFF));
        if (g_msb) wr(g_dma, DMA_S2MM_DA_MSB, 0);
        wr(g_dma, DMA_S2MM_LENGTH, 8);
        if (wait_ioc(DMA_S2MM_DMASR)) break;
        wr(g_dma, DMA_S2MM_DMASR, DMASR_IRQ_CLEAR);
    }

    for (unsigned i = 0; i < DUMP_BYTES; i += 8)
        put64(OUT_OFF + i, 0x0101010101010101ull * fill);
    uint8_t pad[64] = {0};
    memcpy(pad, msg, inlen);
    for (unsigned i = 0; i < ((inlen + 7) & ~7u); i += 8) {
        uint64_t w; memcpy(&w, pad + i, 8);
        put64(i, w);
    }
    __sync_synchronize();

    wr(g_ip, KECCAK_REG_MODE, mode);
    wr(g_ip, KECCAK_REG_OUT_LANES, lanes);
    wr(g_dma, DMA_S2MM_DMACR, DMACR_RS);
    wr(g_dma, DMA_S2MM_DA, (uint32_t)(g_phys + OUT_OFF));
    if (g_msb) wr(g_dma, DMA_S2MM_DA_MSB, 0);
    wr(g_dma, DMA_S2MM_LENGTH, out_bytes);
    wr(g_dma, DMA_MM2S_DMACR, DMACR_RS);
    wr(g_dma, DMA_MM2S_SA, (uint32_t)g_phys);
    if (g_msb) wr(g_dma, DMA_MM2S_SA_MSB, 0);
    wr(g_dma, DMA_MM2S_LENGTH, inlen);
    int t1 = wait_ioc(DMA_S2MM_DMASR);
    int t2 = wait_ioc(DMA_MM2S_DMASR);
    uint32_t s2len = rd(g_dma, DMA_S2MM_LENGTH);
    uint32_t sr_m = rd(g_dma, DMA_MM2S_DMASR), sr_s = rd(g_dma, DMA_S2MM_DMASR);
    uint32_t st = rd(g_ip, KECCAK_REG_STATUS);
    wr(g_dma, DMA_MM2S_DMASR, DMASR_IRQ_CLEAR);
    wr(g_dma, DMA_S2MM_DMASR, DMASR_IRQ_CLEAR);
    __sync_synchronize();

    printf("--- %s: mode %u, in %u B, %u lanes (%u B), prefill 0x%02x\n", label, mode, inlen, lanes, out_bytes, fill);
    printf("    timeout S2MM=%d MM2S=%d  S2MM LENGTH=%u  MM2S SR=%08x S2MM SR=%08x  keccak STATUS=%08x (level %u)\n",
           t1, t2, s2len, sr_m, sr_s, st, KECCAK_ST_LEVEL(st));
    for (unsigned i = 0; i < DUMP_BYTES; i += 16)
        printf("    +%03u: %016llx %016llx%s\n", i, (unsigned long long)get64(OUT_OFF + i),
               (unsigned long long)get64(OUT_OFF + i + 8), i == out_bytes ? "   <- end of requested output" : "");
}

int main(void) {
    /* addresses, DMA width and buffer name from the board config (PQ_BOARD, KECCAK_DMA_BASE/KECCAK_IP_BASE overrides) */
    const pq_board_t *board = pq_board_get();
    unsigned long dma_base = 0, ip_base = 0;
    char why[300];
    if (pq_keccak_bases(board, &dma_base, &ip_base, why, sizeof why) != 0) { fprintf(stderr, "keccak_dma_diag: %s\n", why); return 2; }
    g_msb = board->dma_addr_bits > 32;
    const char *ud_name = pq_keccak_udmabuf(board);
    char ud_dev[96], ud_sys[160];
    snprintf(ud_dev, sizeof ud_dev, "/dev/%s", ud_name);
    snprintf(ud_sys, sizeof ud_sys, "/sys/class/u-dma-buf/%s/phys_addr", ud_name);
    int mem = open("/dev/mem", O_RDWR | O_SYNC);
    int ub  = open(ud_dev, O_RDWR | O_SYNC);
    if (mem < 0 || ub < 0) { perror("open /dev/mem or the u-dma-buf device (run as root, module loaded?)"); return 2; }
    unsigned long phys = 0;
    FILE *f = fopen(ud_sys, "r");
    if (!f || fscanf(f, "%lx", &phys) != 1) { fprintf(stderr, "cannot read %s\n", ud_sys); return 2; }
    fclose(f);
    g_phys = phys;
    g_dma = map(mem, dma_base, KECCAK_MAP_SIZE);
    g_ip  = map(mem, ip_base,  KECCAK_MAP_SIZE);
    g_buf = map(ub, 0, 0x10000);
    printf("buffer phys 0x%lx; expected SHA3-256(\"abc\") = 3a985da74fe225b2 045c172d6bd390bd 855f086e3e9d525b 46bfe24511431532\n", phys);

    const uint8_t abc[3] = { 'a', 'b', 'c' };
    /* same request with different prefill: bytes S2MM does not write keep the prefill */
    run("abc prefill 00", KECCAK_MODE_SHA3_256, abc, 3, 4, 0x00);
    run("abc prefill FF", KECCAK_MODE_SHA3_256, abc, 3, 4, 0xFF);
    run("abc prefill AA", KECCAK_MODE_SHA3_256, abc, 3, 4, 0xAA);
    run("abc prefill 55", KECCAK_MODE_SHA3_256, abc, 3, 4, 0x55);
    /* repeatability: if the bytes change run to run, something is racing */
    run("abc again   00", KECCAK_MODE_SHA3_256, abc, 3, 4, 0x00);
    /* layout: more lanes than a digest shows where the data really sits (SHAKE128 = 1 block) */
    run("abc SHAKE128 16 lanes", KECCAK_MODE_SHAKE128, abc, 3, 16, 0x00);
    run("abc SHAKE128 1 lane", KECCAK_MODE_SHAKE128, abc, 3, 1, 0x00);
    /* does the input side matter? a message that is exactly one 8-byte beat and one that is two */
    const uint8_t m8[8] = {'a','b','c','d','e','f','g','h'}, m16[16] = {'a','b','c','d','e','f','g','h','i','j','k','l','m','n','o','p'};
    run("8-byte message", KECCAK_MODE_SHA3_256, m8, 8, 4, 0x00);
    run("16-byte message", KECCAK_MODE_SHA3_256, m16, 16, 4, 0x00);
    return 0;
}

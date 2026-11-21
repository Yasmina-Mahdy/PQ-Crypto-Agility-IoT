/* read_loops.c - K11, NOT part of the repo. Read loops on /dev/udmabuf0 mapped exactly as AES_GCM_DMA_CACHED=1 maps it
 * (open O_RDWR|O_CLOEXEC without O_SYNC, mmap MAP_SHARED of the whole buffer, hal/aes_gcm_dma.c:196/:215), against the same
 * loops on a malloc buffer. Reads only (the buffer is first filled once by the CPU); no DMA, no FPGA register. Holds the
 * HAL's AES lock. Loops: (1) the HAL's pq_dmabuf_read (32-bit), (2) a plain 32-bit volatile loop, (3) a 64-bit volatile
 * loop, (4) 128-bit ldp pairs, (5) glibc memcpy.
 * cold: udmabuf -> right after a sync_for_cpu write over the range (invalidate, as the HAL does before reading);
 *       malloc  -> after streaming 4 MB through another buffer (evicts the 32 KB L1 and 1 MB L2).
 * warm: the same range read twice, the second read timed. Medians of 50.
 * Cache counters through perf_event_open (no perf binary for this kernel): cycles, instructions, L1D_CACHE (0x04),
 * L1D_CACHE_REFILL (0x03), L2D_CACHE_REFILL (0x17), averaged over 20 reads of 64 KB.
 *   gcc -O2 -Wall -I$HOME/pq-60d98a8 -o read_loops read_loops.c ;  sudo env PQ_BOARD=kr260_combined taskset -c 2 ./read_loops */
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/perf_event.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include "hal/dma_buf.h"

#define REPS 50
static uint8_t *dst, *evict;
static volatile uint8_t sink;
static int g_sync = -1;
static double now_ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e9 + t.tv_nsec; }
static int cmpd(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y); }

static void rd32(uint8_t *d, const volatile uint8_t *s, size_t n) { const volatile uint32_t *p = (const volatile uint32_t *)s; uint32_t *q = (uint32_t *)d; for (size_t i = 0; i < n / 4; i++) q[i] = p[i]; }
static void rd64(uint8_t *d, const volatile uint8_t *s, size_t n) { const volatile uint64_t *p = (const volatile uint64_t *)s; uint64_t *q = (uint64_t *)d; for (size_t i = 0; i < n / 8; i++) q[i] = p[i]; }
static void rdldp(uint8_t *d, const volatile uint8_t *s, size_t n) {
    for (size_t i = 0; i + 16 <= n; i += 16) { uint64_t a, b; __asm__ volatile("ldp %0, %1, [%2]" : "=&r"(a), "=&r"(b) : "r"(s + i) : "memory"); memcpy(d + i, &a, 8); memcpy(d + i + 8, &b, 8); }
}
static void rdmemcpy(uint8_t *d, const volatile uint8_t *s, size_t n) { memcpy(d, (const void *)s, n); }
typedef void (*rdfn)(uint8_t *, const volatile uint8_t *, size_t);
static const rdfn LOOPS[5] = {pq_dmabuf_read, rd32, rd64, rdldp, rdmemcpy};
static const char *LNAME[5] = {"HAL pq_dmabuf_read (32-bit)", "plain 32-bit loop", "64-bit loop", "128-bit ldp", "memcpy"};

static void make_cold(int is_ub, const volatile uint8_t *s, size_t n) {
    if (is_ub) {
        char t[32]; int k = snprintf(t, sizeof t, "0x%08X%08X", 0u, (uint32_t)((n & 0xFFFFFFF0u) | (2u << 2) | 1u));
        if (pwrite(g_sync, t, (size_t)k, 0) != k) { perror("sync_for_cpu"); exit(2); }
    } else {
        for (size_t i = 0; i < (4u << 20); i += 64) evict[i]++;
    }
    (void)s;
}
static double med_mbps(int loop, int is_ub, const volatile uint8_t *s, size_t n, int warm) {
    double t[REPS];
    for (int r = 0; r < REPS; r++) {
        make_cold(is_ub, s, n);
        if (warm) LOOPS[loop](dst, s, n);
        double a = now_ns(); LOOPS[loop](dst, s, n); t[r] = now_ns() - a;
        sink ^= dst[n - 1];
    }
    qsort(t, REPS, sizeof t[0], cmpd);
    return n / (t[REPS / 2] / 1e9) / 1e6;
}
/* perf counters */
static int pfd[5] = {-1, -1, -1, -1, -1};
static long peo(struct perf_event_attr *a, int group) { return syscall(__NR_perf_event_open, a, 0, -1, group, 0); }
static int perf_open(void) {
    uint64_t cfg[5][2] = {{PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES}, {PERF_TYPE_HARDWARE, PERF_COUNT_HW_INSTRUCTIONS},
                          {PERF_TYPE_RAW, 0x04}, {PERF_TYPE_RAW, 0x03}, {PERF_TYPE_RAW, 0x17}};
    for (int i = 0; i < 5; i++) {
        struct perf_event_attr a; memset(&a, 0, sizeof a);
        a.size = sizeof a; a.type = (uint32_t)cfg[i][0]; a.config = cfg[i][1]; a.disabled = i == 0; a.exclude_kernel = 1; a.exclude_hv = 1;
        a.read_format = PERF_FORMAT_GROUP;
        pfd[i] = (int)peo(&a, i == 0 ? -1 : pfd[0]);
        if (pfd[i] < 0) { perror("perf_event_open"); return -1; }
    }
    return 0;
}
static void perf_row(const char *label, int loop, int is_ub, const volatile uint8_t *s, size_t n, int warm) {
    uint64_t sum[5] = {0};
    for (int r = 0; r < 20; r++) {
        make_cold(is_ub, s, n);
        if (warm) LOOPS[loop](dst, s, n);
        ioctl(pfd[0], PERF_EVENT_IOC_RESET, PERF_IOC_FLAG_GROUP);
        ioctl(pfd[0], PERF_EVENT_IOC_ENABLE, PERF_IOC_FLAG_GROUP);
        LOOPS[loop](dst, s, n);
        ioctl(pfd[0], PERF_EVENT_IOC_DISABLE, PERF_IOC_FLAG_GROUP);
        uint64_t buf[1 + 5];
        if (read(pfd[0], buf, sizeof buf) != (ssize_t)sizeof buf) { perror("perf read"); exit(2); }
        for (int i = 0; i < 5; i++) sum[i] += buf[1 + i];
        sink ^= dst[n - 1];
    }
    printf("  %-8s %-6s %-29s cycles %9.0f  instr %9.0f  L1D access %8.0f  L1D refill %7.0f (%5.1f%%)  L2D refill %7.0f\n",
           is_ub ? "udmabuf" : "malloc", warm ? "warm" : "cold", label, sum[0] / 20.0, sum[1] / 20.0, sum[2] / 20.0, sum[3] / 20.0,
           sum[2] ? 100.0 * sum[3] / sum[2] : 0, sum[4] / 20.0);
}

int main(void) {
    int lk = open("/run/aes_gcm_hw.lock", O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (lk < 0 || flock(lk, LOCK_EX | LOCK_NB)) { fprintf(stderr, "AES lock busy: not touching the buffer\n"); return 2; }
    int fd = open("/dev/udmabuf0", O_RDWR | O_CLOEXEC);          /* no O_SYNC = cached mode (hal/aes_gcm_dma.c:196) */
    if (fd < 0) { perror("/dev/udmabuf0"); return 2; }
    size_t bsize = 1048576;
    volatile uint8_t *ub = mmap(NULL, bsize, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ub == MAP_FAILED) { perror("mmap"); return 2; }
    g_sync = open("/sys/class/u-dma-buf/udmabuf0/sync_for_cpu", O_WRONLY | O_CLOEXEC);
    if (g_sync < 0) { perror("sync_for_cpu"); return 2; }
    int sd = open("/sys/class/u-dma-buf/udmabuf0/sync_for_device", O_WRONLY | O_CLOEXEC);
    uint8_t *mal = aligned_alloc(64, 524288);
    dst = aligned_alloc(64, 524288); evict = aligned_alloc(64, 4u << 20);
    for (size_t i = 0; i < 524288; i++) mal[i] = (uint8_t)(i * 7);
    pq_dmabuf_write(ub, mal, 524288);                            /* fill once, then clean it to memory */
    if (sd >= 0) { char t[32]; int k = snprintf(t, sizeof t, "0x%08X%08X", 0u, (uint32_t)((524288u & 0xFFFFFFF0u) | 1u)); if (pwrite(sd, t, (size_t)k, 0) != k) perror("sync_for_device"); close(sd); }
    memset(evict, 1, 4u << 20); memset(dst, 0, 524288);
    static const size_t SZ[3] = {4096, 65536, 524288};
    printf("MB/s, median of %d                        %-6s %10s %10s %10s\n", REPS, "", "4 KB", "64 KB", "512 KB");
    for (int is_ub = 1; is_ub >= 0; is_ub--)
        for (int warm = 0; warm < 2; warm++)
            for (int l = 0; l < 5; l++) {
                printf("%-8s %-5s %-29s", is_ub ? "udmabuf" : "malloc", warm ? "warm" : "cold", LNAME[l]);
                for (int s = 0; s < 3; s++) printf(" %10.1f", med_mbps(l, is_ub, is_ub ? ub : mal, SZ[s], warm));
                printf("\n"); fflush(stdout);
            }
    printf("\nCPU counters per 64 KB read (user space only, average of 20)\n");
    if (perf_open() == 0) {
        int sel[2] = {0, 4};
        for (int is_ub = 1; is_ub >= 0; is_ub--)
            for (int warm = 0; warm < 2; warm++)
                for (int j = 0; j < 2; j++) perf_row(LNAME[sel[j]], sel[j], is_ub, is_ub ? ub : mal, 65536, warm);
    }
    pq_dmabuf_zero(ub, bsize);
    return 0;
}

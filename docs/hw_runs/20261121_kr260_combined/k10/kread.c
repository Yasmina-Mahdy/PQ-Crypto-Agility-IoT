/* kread.c - K10 read micro-test, NOT part of the repo. Reads only; no DMA, no FPGA register is touched. Holds both HAL
 * cross-process locks (/run/aes_gcm_hw.lock, /run/keccak_hw.lock) for the whole run.
 * Part 1 (Keccak buffer): /dev/udmabuf1 mapped as hal_keccak/keccak_hw.c:549-554 maps it (O_RDWR|O_SYNC, MAP_SHARED);
 *   reads of 32 B and 4 KB from the output area (the last 1024 B, OUT_AREA; the 4 KB read ends at the buffer end) with
 *   (a) the AES HAL's 32-bit loop (pq_dmabuf_read from hal/dma_buf.h), (b) a copy of keccak_hw.c's buf_read_w
 *   (aligned ldp pairs, :368-376), (c) glibc memcpy in a child process (keccak_hw.c:312 says it can fault on this memory).
 * Part 2 (AES buffer, cached mode): /dev/udmabuf0 opened WITHOUT O_SYNC as hal/aes_gcm_dma.c:196 does when
 *   AES_GCM_DMA_CACHED=1; 64 KB read with pq_dmabuf_read, warm, and after a sync_for_cpu invalidate of the range written
 *   exactly as dev_sync() (:278-286) writes it (direction 2). Also the O_SYNC mapping for reference.
 * Times: medians of 200 batches; 32 B reads are timed in batches of 1000 reads and divided.
 *   gcc -O2 -Wall -I$HOME/pq-60d98a8 -o kread kread.c ;  sudo env PQ_BOARD=kr260_combined taskset -c 2 ./kread */
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "hal/dma_buf.h"

#define BATCHES 200
static double now_ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e9 + t.tv_nsec; }
static int cmpd(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y); }
static uint8_t dst[65536]; static volatile uint8_t sink;

static void read_ldp(uint8_t *d, const volatile uint8_t *s, size_t n) {   /* = keccak_hw.c buf_read_w, aligned case */
    size_t i = 0;
    for (; i + 16 <= n; i += 16) {
        uint64_t a, b;
        __asm__ volatile("ldp %0, %1, [%2]" : "=&r"(a), "=&r"(b) : "r"(s + i) : "memory");
        memcpy(d + i, &a, 8); memcpy(d + i + 8, &b, 8);
    }
    for (; i < n; i++) d[i] = s[i];
}
static int g_sync_fd = -1; static size_t g_sync_off, g_sync_len;
static void invalidate(void) {                         /* as hal/aes_gcm_dma.c dev_sync(..., dir 2) */
    char t[32]; int n = snprintf(t, sizeof t, "0x%08X%08X", (uint32_t)g_sync_off, (uint32_t)((g_sync_len & 0xFFFFFFF0u) | (2u << 2) | 1u));
    if (pwrite(g_sync_fd, t, (size_t)n, 0) != n) { perror("sync_for_cpu"); exit(2); }
}
/* method: 0 = 32-bit loop, 1 = ldp, 2 = memcpy, 3 = invalidate then 32-bit loop (read part timed), 4 = invalidate only */
static double median_ns(int method, const volatile uint8_t *src, size_t n, int per) {
    double t[BATCHES];
    for (int b = -3; b < BATCHES; b++) {
        double acc = 0;
        if (method >= 3) {                              /* one op per batch entry; time the read and the sync separately */
            double a0 = now_ns(); invalidate(); double a1 = now_ns();
            if (method == 3) pq_dmabuf_read(dst, src, n);
            double a2 = now_ns();
            acc = method == 4 ? a1 - a0 : a2 - a1;
        } else {
            double a0 = now_ns();
            for (int r = 0; r < per; r++) {
                if (method == 0) pq_dmabuf_read(dst, src, n);
                else if (method == 1) read_ldp(dst, src, n);
                else { __sync_synchronize(); memcpy(dst, (const void *)src, n); }
            }
            acc = (now_ns() - a0) / per;
        }
        sink ^= dst[n - 1];
        if (b >= 0) t[b] = acc;
    }
    qsort(t, BATCHES, sizeof t[0], cmpd);
    return t[BATCHES / 2];
}
static void cell(const char *label, int method, const volatile uint8_t *src, size_t n, int per, int child) {
    double v = -1;
    int sig = 0;
    if (!child) v = median_ns(method, src, n, per);
    else {
        int p[2]; if (pipe(p)) { perror("pipe"); exit(2); }
        pid_t c = fork();
        if (c == 0) { close(p[0]); double x = median_ns(method, src, n, per); if (write(p[1], &x, sizeof x) < 0) _exit(3); _exit(0); }
        close(p[1]); if (read(p[0], &v, sizeof v) != (ssize_t)sizeof v) v = -1; close(p[0]);
        int st; waitpid(c, &st, 0); if (WIFSIGNALED(st)) sig = WTERMSIG(st);
    }
    if (v >= 0) printf("  %-46s %7zu B: %10.3f us  (%8.1f MB/s)\n", label, n, v / 1e3, n / (v / 1e9) / 1e6);
    else printf("  %-46s %7zu B: FAILED (%s)\n", label, n, sig ? strsignal(sig) : "error");
    fflush(stdout);
}
static void *map_buf(const char *dev, int osync, size_t *size) {
    char p[96], s[32] = ""; snprintf(p, sizeof p, "/sys/class/u-dma-buf/%s/size", dev);
    FILE *f = fopen(p, "r"); if (!f || !fgets(s, sizeof s, f)) { perror(p); exit(2); } fclose(f);
    *size = strtoull(s, NULL, 0);
    snprintf(p, sizeof p, "/dev/%s", dev);
    int fd = open(p, O_RDWR | O_CLOEXEC | (osync ? O_SYNC : 0));
    if (fd < 0) { perror(p); exit(2); }
    void *m = mmap(NULL, *size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) { perror("mmap"); exit(2); }
    close(fd);
    return m;
}
static void sysfs_print(const char *dev) {
    const char *a[] = {"sync_mode", "quirk_mmap_mode", "dma_coherent"};
    printf("%s:", dev);
    for (int i = 0; i < 3; i++) { char p[96], s[32] = "?"; snprintf(p, sizeof p, "/sys/class/u-dma-buf/%s/%s", dev, a[i]); FILE *f = fopen(p, "r"); if (f) { if (fgets(s, sizeof s, f)) s[strcspn(s, "\n")] = 0; fclose(f); } printf(" %s=%s", a[i], s); }
    printf("\n");
}

int main(void) {
    int la = open("/run/aes_gcm_hw.lock", O_CREAT | O_RDWR | O_CLOEXEC, 0600), lk = open("/run/keccak_hw.lock", O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (la < 0 || lk < 0 || flock(la, LOCK_EX | LOCK_NB) || flock(lk, LOCK_EX | LOCK_NB)) { fprintf(stderr, "an accelerator lock is busy: not touching the buffers\n"); return 2; }
    sysfs_print("udmabuf0"); sysfs_print("udmabuf1");

    size_t ks; volatile uint8_t *kb = map_buf("udmabuf1", 1, &ks);
    printf("\nPart 1: Keccak buffer udmabuf1 (O_SYNC, as keccak_hw.c), output area = last 1024 B\n");
    const volatile uint8_t *o32 = kb + ks - 1024, *o4k = kb + ks - 4096;
    cell("(a) AES HAL 32-bit loop (pq_dmabuf_read)", 0, o32, 32, 1000, 0);
    cell("(b) Keccak HAL ldp pairs (buf_read_w)", 1, o32, 32, 1000, 0);
    cell("(c) glibc memcpy (child process)", 2, o32, 32, 1000, 1);
    cell("(a) AES HAL 32-bit loop (pq_dmabuf_read)", 0, o4k, 4096, 10, 0);
    cell("(b) Keccak HAL ldp pairs (buf_read_w)", 1, o4k, 4096, 10, 0);
    cell("(c) glibc memcpy (child process)", 2, o4k, 4096, 10, 1);

    printf("\nPart 2: AES buffer udmabuf0, 64 KB read with the AES HAL 32-bit loop\n");
    size_t as; volatile uint8_t *ab_sync = map_buf("udmabuf0", 1, &as);
    cell("O_SYNC mapping (default mode)", 0, ab_sync, 65536, 1, 0);
    volatile uint8_t *ab = map_buf("udmabuf0", 0, &as);
    cell("no O_SYNC (cached mode), warm cache", 0, ab, 65536, 1, 0);
    g_sync_fd = open("/sys/class/u-dma-buf/udmabuf0/sync_for_cpu", O_WRONLY | O_CLOEXEC);
    if (g_sync_fd < 0) { perror("sync_for_cpu"); return 2; }
    g_sync_off = 0; g_sync_len = 65536;
    cell("no O_SYNC, read right after sync_for_cpu", 3, ab, 65536, 1, 0);
    cell("  the sync_for_cpu write itself (64 KB)", 4, ab, 65536, 1, 0);
    g_sync_len = 4096;
    cell("no O_SYNC, read right after sync_for_cpu", 3, ab, 4096, 1, 0);
    cell("  the sync_for_cpu write itself (4 KB)", 4, ab, 4096, 1, 0);
    close(g_sync_fd); close(la); close(lk);
    return 0;
}

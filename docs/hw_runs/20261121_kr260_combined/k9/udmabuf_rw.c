/* udmabuf_rw.c - K9 micro-test A, NOT part of the repo. CPU copy speed into and out of /dev/udmabuf0, mapped exactly as
 * hal/aes_gcm_dma.c maps it in its default mode (open O_RDWR|O_CLOEXEC|O_SYNC, mmap of the whole buffer, MAP_SHARED).
 * No DMA is started and no FPGA register is touched. The HAL's cross-process lock (/run/aes_gcm_hw.lock) is held for
 * the whole run so no other HAL user can use the buffer meanwhile; the buffer is zeroed at the end.
 * Copy methods: (1) the HAL's own helpers from hal/dma_buf.h (aligned 32-bit volatile loads/stores, what the AES DMA
 * path does since commit 5a2bfff), (2) glibc memcpy on the mapping (what the code did before), (3) memcpy between two
 * malloc buffers (reference). Each memcpy-on-the-mapping case runs in its own child process, so a fault there costs
 * only that row. Medians of 200 timed runs per cell.
 *   gcc -O2 -Wall -I$HOME/pq-60d98a8 -o udmabuf_rw udmabuf_rw.c
 *   sudo env PQ_BOARD=kr260_combined ./udmabuf_rw */
#define _GNU_SOURCE
#include <errno.h>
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

#define REPS 200
static const size_t SIZES[] = {4096, 65536, 524288};
static volatile uint8_t *ub;     /* the mapping */
static uint8_t *src, *dst, *mal; /* normal memory */

static double now_ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e9 + t.tv_nsec; }
static int cmpd(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y); }
static char sink;

/* op: 0 HAL write, 1 HAL read, 2 HAL zero, 3 memcpy write to mapping, 4 memcpy read from mapping,
 *     5 malloc memcpy write (src -> mal), 6 malloc memcpy read (mal -> dst) */
static double median_mbps(int op, size_t n) {
    double t[REPS];
    for (int r = -5; r < REPS; r++) {                    /* 5 untimed warm-up runs */
        double t0 = now_ns();
        switch (op) {
        case 0: pq_dmabuf_write(ub, src, n); break;
        case 1: pq_dmabuf_read(dst, ub, n); break;
        case 2: pq_dmabuf_zero(ub, n); break;
        case 3: memcpy((void *)ub, src, n); __sync_synchronize(); break;
        case 4: __sync_synchronize(); memcpy(dst, (const void *)ub, n); break;
        case 5: memcpy(mal, src, n); break;
        case 6: memcpy(dst, mal, n); break;
        }
        double t1 = now_ns();
        sink ^= dst[n - 1] ^ mal[n - 1];                  /* keep the copies */
        if (r >= 0) t[r] = t1 - t0;
    }
    qsort(t, REPS, sizeof t[0], cmpd);
    return (double)n / (t[REPS / 2] / 1e9) / 1e6;
}

static void row(const char *name, int op, int in_child) {
    printf("%-34s", name);
    fflush(stdout);
    for (unsigned s = 0; s < sizeof SIZES / sizeof SIZES[0]; s++) {
        if (!in_child) { printf(" %12.1f", median_mbps(op, SIZES[s])); fflush(stdout); continue; }
        int pfd[2];
        if (pipe(pfd)) { perror("pipe"); exit(2); }
        pid_t p = fork();
        if (p == 0) { close(pfd[0]); double v = median_mbps(op, SIZES[s]); if (write(pfd[1], &v, sizeof v) < 0) _exit(3); _exit(0); }
        close(pfd[1]);
        double v = -1; ssize_t got = read(pfd[0], &v, sizeof v); close(pfd[0]);
        int st; waitpid(p, &st, 0);
        if (got == (ssize_t)sizeof v && WIFEXITED(st) && WEXITSTATUS(st) == 0) printf(" %12.1f", v);
        else printf(" %12s", WIFSIGNALED(st) ? strsignal(WTERMSIG(st)) : "failed");
        fflush(stdout);
    }
    printf("\n");
}

static int sysfs(const char *attr, char *out, size_t n) {
    char p[96]; snprintf(p, sizeof p, "/sys/class/u-dma-buf/udmabuf0/%s", attr);
    FILE *f = fopen(p, "r"); if (!f) return -1;
    if (!fgets(out, (int)n, f)) out[0] = 0;
    fclose(f); out[strcspn(out, "\n")] = 0; return 0;
}

int main(void) {
    char smode[32] = "?", size_s[32] = "?", phys[32] = "?";
    sysfs("sync_mode", smode, sizeof smode); sysfs("size", size_s, sizeof size_s); sysfs("phys_addr", phys, sizeof phys);
    printf("udmabuf0: sync_mode=%s size=%s phys_addr=%s\n", smode, size_s, phys);
    size_t bsize = strtoull(size_s, NULL, 0);
    if (strcmp(smode, "2") || bsize < 524288) { fprintf(stderr, "expected sync_mode 2 and >= 512 KiB, not touching it\n"); return 2; }

    int lk = open("/run/aes_gcm_hw.lock", O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (lk < 0 || flock(lk, LOCK_EX | LOCK_NB)) { fprintf(stderr, "AES accelerator lock busy or unavailable: not touching the buffer\n"); return 2; }
    int fd = open("/dev/udmabuf0", O_RDWR | O_CLOEXEC | O_SYNC);        /* exactly as hal/aes_gcm_dma.c:196 (default mode) */
    if (fd < 0) { perror("/dev/udmabuf0"); return 2; }
    void *m = mmap(NULL, bsize, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);  /* as hal/aes_gcm_dma.c:215 */
    if (m == MAP_FAILED) { perror("mmap"); return 2; }
    ub = m;
    src = aligned_alloc(64, 524288); dst = aligned_alloc(64, 524288); mal = aligned_alloc(64, 524288);
    for (size_t i = 0; i < 524288; i++) { src[i] = (uint8_t)(i * 131 + 7); dst[i] = 0; mal[i] = 0; }

    printf("MB/s, median of %d (MB = 1e6 bytes)        %12s %12s %12s\n", REPS, "4 KB", "64 KB", "512 KB");
    row("udmabuf HAL write (32-bit stores)", 0, 0);
    row("udmabuf HAL read  (32-bit loads)", 1, 0);
    row("udmabuf HAL zero  (32-bit stores)", 2, 0);
    row("udmabuf memcpy write", 3, 1);
    row("udmabuf memcpy read", 4, 1);
    row("malloc  memcpy write (reference)", 5, 0);
    row("malloc  memcpy read  (reference)", 6, 0);

    pq_dmabuf_write(ub, src, 4096);                      /* round-trip check of the HAL helpers on the mapping */
    pq_dmabuf_read(dst, ub, 4096);
    printf("HAL helper round trip 4 KB: %s\n", memcmp(src, dst, 4096) ? "MISMATCH" : "identical");
    pq_dmabuf_zero(ub, bsize);                           /* leave the buffer zeroed */
    munmap(m, bsize); close(fd); close(lk);
    return 0;
}

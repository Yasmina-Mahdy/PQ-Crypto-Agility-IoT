/* one_encrypt_16B.c — single 16-byte AXI-Lite encrypt, for strace -T.
 * Scratch tool: calls hal_aes_gcm_hw_encrypt twice (cold, warm) with write(2) markers,
 * then times 2000 calls and the four /dev/mem syscalls on their own (no register access).
 * Build: gcc -O2 -o one_encrypt_16B one_encrypt_16B.c ../hal/aes_gcm_hw.c -I../hal -I../session-management */
#define _POSIX_C_SOURCE 199309L
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include "hal.h"
static double now_us(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec*1e6+t.tv_nsec/1e3; }
static void mark(const char *s){ write(2, s, strlen(s)); }
int main(int argc, char **argv) {
    int bench_only = argc > 1 && !strcmp(argv[1], "--bench");
    session_ctx_t c; memset(&c, 0, sizeof c); c.backend = BACKEND_HW;
    for (int i = 0; i < 32; i++) c.aes_key_enc[i] = (uint8_t)(i + 1);
    for (int i = 0; i < 12; i++) c.iv_seed_enc[i] = (uint8_t)(0xA0 + i);
    uint8_t pt[16], ct[32]; size_t ol;
    for (int i = 0; i < 16; i++) pt[i] = (uint8_t)(i * 7 + 3);
    if (!bench_only) {
        mark("### MARK cold encrypt begin\n");
        double t0 = now_us(); int r = hal_aes_gcm_hw_encrypt(&c, pt, 16, NULL, 0, ct, &ol); double t1 = now_us();
        mark("### MARK cold encrypt end\n");
        mark("### MARK warm encrypt begin\n");
        double t2 = now_us(); int r2 = hal_aes_gcm_hw_encrypt(&c, pt, 16, NULL, 0, ct, &ol); double t3 = now_us();
        mark("### MARK warm encrypt end\n");
        printf("rc=%d/%d  cold %.1f us  warm %.1f us  (under strace if traced)\n", r, r2, t1 - t0, t3 - t2);
        return 0;
    }
    const int N = 2000;
    double t0 = now_us();
    for (int i = 0; i < N; i++) hal_aes_gcm_hw_encrypt(&c, pt, 16, NULL, 0, ct, &ol);
    printf("16 B encrypt, %d calls: %.2f us/call\n", N, (now_us() - t0) / N);
    double to = 0, tm = 0, tc = 0, tu = 0;
    for (int i = 0; i < N; i++) {
        double a = now_us(); int fd = open("/dev/mem", O_RDWR | O_SYNC);
        double b = now_us(); void *m = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0xA0000000UL);
        double d = now_us(); close(fd);
        double e = now_us(); munmap(m, 0x1000);
        double f = now_us();
        to += b - a; tm += d - b; tc += e - d; tu += f - e;
    }
    printf("syscalls per call (no register access): open %.2f  mmap %.2f  close %.2f  munmap %.2f  sum %.2f us\n",
           to / N, tm / N, tc / N, tu / N, (to + tm + tc + tu) / N);
    return 0;
}

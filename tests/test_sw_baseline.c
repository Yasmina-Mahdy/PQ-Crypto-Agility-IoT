/*
 * test_sw_baseline.c - the unaccelerated software baseline (hal/sw_baseline.c).
 *   1. the capability-bit table: NEON/TICK are fine, every AES/PMULL/SHA-1/SHA-256/SHA-512/SHA-3/SM3/SM4 bit is flagged
 *   2. this process: baseline mode, the OpenSSL mask is in the environment, the description says so
 *   3. start-up refusal (the ARM branch compiled on a PC with a fake OPENSSL_armcap_P, run as child processes):
 *        word 0x1 (NEON only)            -> starts, verified=yes
 *        word 0x25 (NEON+AES+PMULL)      -> refuses (exit 70), says which bits
 *        word 0x1d (NEON+AES+SHA1+SHA256)-> refuses
 *        same dirty word with PQ_ACCEL=1 -> starts, says ACCELERATED (the secondary benchmark rows)
 *        OPENSSL_armcap=0x3d preset by the caller -> still re-executed with 0x1 (the caller cannot widen it)
 *   4. software AES-GCM through the HAL is OpenSSL and gives NIST TC14
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include "hal.h"
#include "sw_baseline.h"

static int failures;
#define CHECK(c, m) do { if (c) printf("  ok:   %s\n", m); else { printf("  FAIL: %s\n", m); failures++; } } while (0)

/* run child with an extra env assignment (or NULL), capture stdout+stderr, return exit code */
static int run(const char *exe, const char *env_kv, char *out, size_t n) {
    int p[2]; if (pipe(p)) return -1;
    pid_t pid = fork();
    if (pid == 0) {
        dup2(p[1], 1); dup2(p[1], 2); close(p[0]); close(p[1]);
        unsetenv("OPENSSL_armcap"); unsetenv("PQ_ACCEL"); unsetenv("PQ_BASELINE_QUIET");
        if (env_kv) putenv((char *)env_kv);
        execl(exe, exe, (char *)NULL); _exit(127);
    }
    close(p[1]);
    size_t k = 0; ssize_t r;
    while (k + 1 < n && (r = read(p[0], out + k, n - 1 - k)) > 0) k += (size_t)r;
    out[k] = 0; close(p[0]);
    int st = 0; waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -2;
}

int main(int argc, char **argv) {
    printf("test_sw_baseline\n");
    /* 1 */
    CHECK(pq_sw_baseline_forbidden_bits(PQ_ARMCAP_NEON) == 0, "NEON alone is clean");
    CHECK(pq_sw_baseline_forbidden_bits(PQ_ARMCAP_NEON | PQ_ARMCAP_TICK) == 0, "NEON + TICK are clean");
    unsigned bits[] = {PQ_ARMCAP_AES, PQ_ARMCAP_SHA1, PQ_ARMCAP_SHA256, PQ_ARMCAP_PMULL, PQ_ARMCAP_SHA512, PQ_ARMCAP_SM3, PQ_ARMCAP_SM4, PQ_ARMCAP_SHA3};
    int all = 1; for (unsigned i = 0; i < sizeof bits / sizeof *bits; i++) if (pq_sw_baseline_forbidden_bits(PQ_ARMCAP_NEON | bits[i]) != bits[i]) all = 0;
    CHECK(all, "each of AES, SHA-1, SHA-256, PMULL, SHA-512, SM3, SM4, SHA-3 is flagged");
    CHECK(pq_sw_baseline_forbidden_bits(0x25) == (PQ_ARMCAP_AES | PQ_ARMCAP_PMULL), "0x25 flags exactly AES and PMULL");

    /* 2 */
    CHECK(pq_sw_baseline_mode() == 1, "this process runs in baseline mode");
    CHECK(strstr(pq_sw_baseline_describe(), "mode=baseline") != NULL, "description says mode=baseline");
    const char *e =
#if defined(__aarch64__) || defined(__arm__)
        getenv("OPENSSL_armcap"); CHECK(e && !strcmp(e, "0x1"), "OPENSSL_armcap=0x1 in the environment");
        CHECK(pq_sw_baseline_verify() == 0, "OpenSSL's capability word is clean");
#else
        getenv("OPENSSL_ia32cap"); CHECK(e && e[0] == '~', "OPENSSL_ia32cap mask in the environment (x86 PC)");
#endif
    (void)e;
    printf("  %s\n", pq_sw_baseline_describe());

    /* 3 */
    if (argc >= 4) {
        char out[2048];
        int rc = run(argv[1], NULL, out, sizeof out);
        CHECK(rc == 0 && strstr(out, "HELPER-RUNNING") && strstr(out, "verified=yes") && strstr(out, "OPENSSL_armcap=0x1"), "capability word 0x1 (NEON only): starts, verified=yes");
        rc = run(argv[2], NULL, out, sizeof out);
        CHECK(rc == 70 && !strstr(out, "HELPER-RUNNING") && strstr(out, "REFUSING TO START") && strstr(out, "0x24"), "capability word 0x25 (AES+PMULL): refuses to start (exit 70) and names bits 0x24");
        rc = run(argv[3], NULL, out, sizeof out);
        CHECK(rc == 70 && !strstr(out, "HELPER-RUNNING") && strstr(out, "REFUSING TO START"), "capability word 0x1d (AES+SHA1+SHA256): refuses to start");
        rc = run(argv[2], "PQ_ACCEL=1", out, sizeof out);
        CHECK(rc == 0 && strstr(out, "ACCELERATED") && strstr(out, "mode=0") , "PQ_ACCEL=1 with the dirty word: starts as ACCELERATED (nothing enforced)");
        rc = run(argv[1], "OPENSSL_armcap=0x3d", out, sizeof out);
        CHECK(rc == 0 && strstr(out, "OPENSSL_armcap=0x1") && !strstr(out, "OPENSSL_armcap=0x3d"), "caller's OPENSSL_armcap=0x3d is replaced by 0x1 (re-exec)");
    } else printf("  (ARM-branch child tests skipped: not built on this host)\n");

    /* 4 */
    if (hal_sw_aes_openssl_compiled()) {
        session_ctx_t c; memset(&c, 0, sizeof c);
        uint8_t zero[16] = {0}, o[32]; size_t ol = 0;
        static const uint8_t tc14[32] = {0xce,0xa7,0x40,0x3d,0x4d,0x60,0x6b,0x6e,0x07,0x4e,0xc5,0xd3,0xba,0xf3,0x9d,0x18,
                                         0xd0,0xd1,0xc8,0xa7,0x99,0x99,0x6b,0xf0,0x26,0x5b,0x98,0xb5,0xd4,0x8a,0xb9,0x19};
        CHECK(!strcmp(hal_sw_aes_backend_name(), "openssl"), "HAL software AES-GCM backend is openssl");
        CHECK(hal_aes_gcm_sw_encrypt(&c, zero, 16, NULL, 0, o, &ol) == CRYPTO_OK && ol == 32 && !memcmp(o, tc14, 32), "NIST TC14 under the baseline");
    }
    printf(failures ? "SW BASELINE: %d FAILURE(S)\n" : "SW BASELINE: ALL PASSED\n", failures);
    return failures ? 1 : 0;
}

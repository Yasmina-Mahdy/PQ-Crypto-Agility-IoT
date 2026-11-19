/*
 * test_hal_probe_log.c - when the hardware known-answer probe fails, the log says WHICH path (AXI-Lite / DMA),
 * WHICH operation (hardware error, ciphertext mismatch, tag mismatch, length mismatch) and WHICH vector.
 * A failure is injected into stand-in hardware backends (no /dev/mem), stderr is captured per probe.
 * The probe runs one encrypt vector per path (16-byte PT on AXI-Lite, 200-byte PT on DMA) against the software
 * backend; the software-reference-failure branch cannot be injected from outside and is not covered here.
 * Return codes must be unchanged: any failure -> CRYPTO_ERR_BACKEND, hardware detached; a pass is silent.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sodium.h>
#include "hal.h"

static int failures;
#define CHECK(c, msg) do { if (c) printf("  ok:   %s\n", msg); else { printf("  FAIL: %s\n", msg); failures++; } } while (0)

enum { M_OK, M_ERR, M_CT, M_TAG, M_LEN };
static int axi_mode, dma_mode;

static int inject(int mode, session_ctx_t *c, const uint8_t *p, size_t pl, const uint8_t *a, size_t al, uint8_t *o, size_t *ol) {
    if (mode == M_ERR) return CRYPTO_ERR_BACKEND;
    int r = hal_aes_gcm_sw_encrypt(c, p, pl, a, al, o, ol);
    if (r != CRYPTO_OK) return r;
    if (mode == M_CT)  o[5] ^= 1;
    if (mode == M_TAG) o[*ol - 1] ^= 0x80;
    if (mode == M_LEN) (*ol)--;
    return r;
}
static int axi_enc(session_ctx_t *c, const uint8_t *p, size_t pl, const uint8_t *a, size_t al, uint8_t *o, size_t *ol) { return inject(axi_mode, c, p, pl, a, al, o, ol); }
static int dma_enc(session_ctx_t *c, const uint8_t *p, size_t pl, const uint8_t *a, size_t al, uint8_t *o, size_t *ol) { return inject(dma_mode, c, p, pl, a, al, o, ol); }
static int axi_dec(session_ctx_t *c, const uint8_t *p, size_t pl, const uint8_t *a, size_t al, uint8_t *o, size_t *ol) { return hal_aes_gcm_sw_decrypt(c, p, pl, a, al, o, ol); }
static int dma_dec(session_ctx_t *c, const uint8_t *p, size_t pl, const uint8_t *a, size_t al, uint8_t *o, size_t *ol) { return hal_aes_gcm_sw_decrypt(c, p, pl, a, al, o, ol); }
static int dma_ok(void) { return CRYPTO_OK; }

/* run the probe with stderr captured into log[] */
static int probe_captured(char *log, size_t n) {
    char tmpl[] = "/tmp/test_hal_probe_log_XXXXXX";
    int fd = mkstemp(tmpl);
    fflush(stderr);
    int saved = dup(2);
    dup2(fd, 2);
    int rc = hal_aes_gcm_hw_probe();
    fflush(stderr);
    dup2(saved, 2); close(saved);
    lseek(fd, 0, SEEK_SET);
    ssize_t k = read(fd, log, n - 1);
    log[k < 0 ? 0 : k] = 0;
    close(fd); unlink(tmpl);
    return rc;
}

int main(void) {
    if (sodium_init() < 0) return 1;
    char state[] = "/tmp/test_hal_probe_log_state_XXXXXX";
    close(mkstemp(state)); unlink(state);
    setenv("PQ_FPGA_STATE_FILE", state, 1);
    printf("test_hal_probe_log\n");
    hal_set_hw_backends_for_test(axi_enc, axi_dec, dma_enc, dma_dec, dma_ok);
    char log[4096];

    int rc = probe_captured(log, sizeof log);
    CHECK(rc == CRYPTO_OK && !strstr(log, "probe failed") && strstr(log, "known-answer test passed"), "passing probe: CRYPTO_OK and no failure line");

    static const struct { int mode; const char *op; } ops[] = {
        {M_ERR, "op=hardware encrypt returned -4"}, {M_CT, "op=ciphertext mismatch (first difference at ciphertext byte 5"},
        {M_TAG, "op=tag mismatch (first difference at tag byte 15"}, {M_LEN, "op=output length mismatch"} };
    static const char *vec[2] = {"vector=probe vector (16-byte plaintext, 13-byte AAD, seq 41)",
                                 "vector=probe vector (200-byte plaintext, 13-byte AAD, seq 41)"};
    static const char *pname[2] = {"path=AXI-Lite", "path=DMA"};
    for (int path = 0; path < 2; path++) {
        for (size_t i = 0; i < sizeof ops / sizeof *ops; i++) {
            axi_mode = path == 0 ? ops[i].mode : M_OK;
            dma_mode = path == 1 ? ops[i].mode : M_OK;
            rc = probe_captured(log, sizeof log);
            char m[160];
            snprintf(m, sizeof m, "%s, %s: BACKEND code, detached, log names path + operation + vector", pname[path] + 5, ops[i].op + 3);
            int named = strstr(log, pname[path]) && strstr(log, ops[i].op) && strstr(log, vec[path]);
            int other_path = path == 1 ? strstr(log, "path=AXI-Lite") != NULL : strstr(log, "path=DMA") != NULL;
            CHECK(rc == CRYPTO_ERR_BACKEND && !hal_aes_gcm_hw_attached() && named && !other_path, m);
            if (!named) printf("        log was: %s\n", log);
        }
    }
    axi_mode = dma_mode = M_OK;
    rc = probe_captured(log, sizeof log);
    CHECK(rc == CRYPTO_OK && hal_aes_gcm_hw_attached() && !strstr(log, "probe failed"), "healthy again: probe passes, attached, silent");

    hal_set_hw_backends_for_test(NULL, NULL, NULL, NULL, NULL);
    printf(failures ? "HAL PROBE LOG: %d FAILURE(S)\n" : "HAL PROBE LOG: ALL PASSED\n", failures);
    return failures ? 1 : 0;
}

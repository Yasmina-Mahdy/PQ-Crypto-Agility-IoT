/*
 * test_hal_probe.c -- AES-GCM attach / detach / known-answer probe (hal.h, bitstream switching).
 *
 * Stand-ins for both hardware paths (hal_set_hw_backends_for_test), no /dev/mem:
 *   - correct stand-ins (the software backend) pass the probe on AXI-Lite and DMA, and get attached
 *   - a stand-in with wrong output fails the probe: detached, BACKEND_HW calls served in software
 *   - the probe does not touch the hardware at all when the state file names another design
 *   - after detach, BACKEND_HW calls never reach the hardware paths (counted as SW fallbacks)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sodium.h>
#include "hal.h"

static int failures;
#define CHECK(c, msg) do { if (c) printf("  ok:   %s\n", msg); else { printf("  FAIL: %s\n", msg); failures++; } } while (0)

static int axi_calls, dma_calls, corrupt;

static int axi_enc(session_ctx_t *c, const uint8_t *p, size_t pl, const uint8_t *a, size_t al, uint8_t *o, size_t *ol)
{ axi_calls++; int r = hal_aes_gcm_sw_encrypt(c, p, pl, a, al, o, ol); if (corrupt && r == CRYPTO_OK) o[0] ^= 1; return r; }
static int dma_enc(session_ctx_t *c, const uint8_t *p, size_t pl, const uint8_t *a, size_t al, uint8_t *o, size_t *ol)
{ dma_calls++; return hal_aes_gcm_sw_encrypt(c, p, pl, a, al, o, ol); }
static int axi_dec(session_ctx_t *c, const uint8_t *p, size_t pl, const uint8_t *a, size_t al, uint8_t *o, size_t *ol)
{ axi_calls++; return hal_aes_gcm_sw_decrypt(c, p, pl, a, al, o, ol); }
static int dma_dec(session_ctx_t *c, const uint8_t *p, size_t pl, const uint8_t *a, size_t al, uint8_t *o, size_t *ol)
{ dma_calls++; return hal_aes_gcm_sw_decrypt(c, p, pl, a, al, o, ol); }
static int dma_ok(void) { return CRYPTO_OK; }

static int one_hw_call(void)
{
    session_ctx_t c;
    memset(&c, 0, sizeof c);
    c.backend = BACKEND_HW;
    uint8_t pt[64] = {1}, ct[80];
    size_t n;
    return hal_aes_gcm_encrypt(&c, pt, sizeof pt, NULL, 0, ct, &n);
}

int main(void)
{
    if (sodium_init() < 0) return 1;
    char state[] = "/tmp/test_hal_probe_state_XXXXXX";
    int fd = mkstemp(state);
    if (fd < 0) return 1;
    close(fd);
    unlink(state);                                   /* no file: no loader in use */
    setenv("PQ_FPGA_STATE_FILE", state, 1);
    printf("test_hal_probe\n");

    hal_set_hw_backends_for_test(axi_enc, axi_dec, dma_enc, dma_dec, dma_ok);
    CHECK(hal_aes_gcm_hw_probe() == CRYPTO_OK, "correct accelerator: probe passes");
    CHECK(axi_calls == 1 && dma_calls == 1, "  ...both paths were tested (AXI-Lite and DMA)");
    CHECK(hal_aes_gcm_hw_attached(), "  ...and the hardware is attached");

    hal_reset_stats();
    axi_calls = dma_calls = 0;
    CHECK(one_hw_call() == CRYPTO_OK && dma_calls == 1, "attached: a 64-byte BACKEND_HW call goes to the hardware (DMA)");

    corrupt = 1;
    axi_calls = dma_calls = 0;
    CHECK(hal_aes_gcm_hw_probe() != CRYPTO_OK, "wrong output: probe fails");
    CHECK(!hal_aes_gcm_hw_attached(), "  ...hardware detached");
    corrupt = 0;
    hal_reset_stats();
    axi_calls = dma_calls = 0;
    hal_stats_t st;
    CHECK(one_hw_call() == CRYPTO_OK && axi_calls == 0 && dma_calls == 0, "  ...BACKEND_HW calls do not reach the hardware");
    hal_get_stats(&st);
    CHECK(st.sw_fallback_enc == 1, "  ...served in software (counted as a SW fallback)");

    FILE *f = fopen(state, "w");
    fputs("keccak\n", f);
    fclose(f);
    axi_calls = dma_calls = 0;
    CHECK(hal_aes_gcm_hw_probe() != CRYPTO_OK && axi_calls == 0 && dma_calls == 0,
          "state file says keccak: probe refuses without touching the hardware");
    f = fopen(state, "w");
    fputs("aes\n", f);
    fclose(f);
    CHECK(hal_aes_gcm_hw_probe() == CRYPTO_OK && hal_aes_gcm_hw_attached(), "state file says aes: probe passes, attached");

    CHECK(hal_hw_lock_try() == 0, "detach: take the hardware lock");
    hal_aes_gcm_hw_detach_locked();
    hal_hw_unlock();
    axi_calls = dma_calls = 0;
    CHECK(!hal_aes_gcm_hw_attached() && one_hw_call() == CRYPTO_OK && axi_calls == 0 && dma_calls == 0,
          "after detach: calls served in software, hardware untouched");
    CHECK(hal_aes_gcm_hw_probe() == CRYPTO_OK && hal_aes_gcm_hw_attached(), "probe again: attached again");

    unlink(state);
    printf(failures ? "HAL PROBE: %d FAILURE(S)\n" : "HAL PROBE: ALL PASSED\n", failures);
    return failures ? 1 : 0;
}

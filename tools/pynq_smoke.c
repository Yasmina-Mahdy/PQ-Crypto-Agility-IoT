/*
 * tools/pynq_smoke.c - board smoke test of the HAL as the applications use it (not the raw register test).
 * Prints crypto_aead_aes256gcm_is_available() and the software backend the chooser picked, runs the HAL's
 * hardware known-answer probe (hal_aes_gcm_hw_probe), then sends BACKEND_HW messages through
 * hal_aes_gcm_encrypt/decrypt and checks them against the software backend and the HAL statistics.
 *
 * Build on the board (see docs/hw_runs/2026-11-19_pynqz2_smoke/README.md):
 *   gcc -O2 -Wall -D_FILE_OFFSET_BITS=64 -DHAL_SW_AES_OPENSSL -Ihal -I$SOD/include tools/pynq_smoke.c hal/hal.c \
 *       hal/aes_gcm_sw.c hal/aes_gcm_sw_openssl.c hal/aes_gcm_hw.c hal/aes_gcm_dma.c $SOD/lib/libsodium.a -lcrypto -lpthread
 * Run:  PQ_BOARD=pynqz2 (REQUIRED, the default board is the KR260) as root, overlay loaded. Exit 0 = all passed.
 */
#include <stdio.h>
#include <string.h>
#include <sodium.h>
#include "hal.h"

static int fails;
#define CHECK(c, m) do { if (c) printf("  ok:   %s\n", m); else { printf("  FAIL: %s\n", m); fails++; } } while (0)

int main(void) {
    if (sodium_init() < 0) { printf("sodium_init failed\n"); return 1; }
    printf("libsodium %s: crypto_aead_aes256gcm_is_available() = %d\n", sodium_version_string(), crypto_aead_aes256gcm_is_available());
    printf("hal_sw_aes_openssl_compiled() = %d\n", hal_sw_aes_openssl_compiled());
    printf("hal_sw_aes_backend_name()     = %s\n", hal_sw_aes_backend_name());
    int rc = hal_aes_gcm_hw_probe();
    printf("hal_aes_gcm_hw_probe() = %d\n", rc);
    CHECK(rc == CRYPTO_OK && hal_aes_gcm_hw_attached(), "hardware known-answer probe passed, hardware attached");
    if (rc != CRYPTO_OK) return 1;

    static const size_t sizes[] = {1, 16, 100, 200, 1500, 4096};
    hal_reset_stats();
    for (size_t i = 0; i < sizeof sizes / sizeof *sizes; i++) {
        size_t n = sizes[i];
        uint8_t pt[4096], ad[13], hw_ct[4096 + 16], sw_ct[4096 + 16], dec[4096];
        for (size_t k = 0; k < n; k++) pt[k] = (uint8_t)(k * 7 + 3);
        for (size_t k = 0; k < sizeof ad; k++) ad[k] = (uint8_t)(0x40 + k);
        session_ctx_t h, s, d;
        memset(&h, 0, sizeof h);
        for (int k = 0; k < 32; k++) { h.aes_key_enc[k] = (uint8_t)(k * 11 + 1); h.aes_key_dec[k] = h.aes_key_enc[k]; }
        for (int k = 0; k < 12; k++) { h.iv_seed_enc[k] = (uint8_t)(0xA0 ^ k); h.iv_seed_dec[k] = h.iv_seed_enc[k]; }
        h.seq_num_enc = h.seq_num_dec = 5 + i;
        s = h; d = h;
        h.backend = BACKEND_HW; d.backend = BACKEND_HW; s.backend = BACKEND_SW;
        size_t hl = 0, sl = 0, dl = 0;
        int r1 = hal_aes_gcm_encrypt(&h, pt, n, ad, sizeof ad, hw_ct, &hl);
        int r2 = hal_aes_gcm_encrypt(&s, pt, n, ad, sizeof ad, sw_ct, &sl);
        int r3 = hal_aes_gcm_decrypt(&d, hw_ct, hl, ad, sizeof ad, dec, &dl);
        char m[96];
        snprintf(m, sizeof m, "%4zu-byte message: HW encrypt == SW (%s) encrypt, HW decrypt round trip", n, hal_sw_aes_backend_name());
        CHECK(r1 == CRYPTO_OK && r2 == CRYPTO_OK && r3 == CRYPTO_OK && hl == sl && !memcmp(hw_ct, sw_ct, hl) && dl == n && !memcmp(dec, pt, n), m);
        hw_ct[hl - 1] ^= 1;
        d.seq_num_dec = 5 + i;
        CHECK(hal_aes_gcm_decrypt(&d, hw_ct, hl, ad, sizeof ad, dec, &dl) == CRYPTO_ERR_AUTH, "  ...tampered tag rejected by the hardware path");
    }
    hal_stats_t st; hal_get_stats(&st);
    printf("stats: axi_enc=%llu axi_dec=%llu dma_enc=%llu dma_dec=%llu sw_fallback_enc=%llu sw_fallback_dec=%llu\n",
           (unsigned long long)st.axi_enc, (unsigned long long)st.axi_dec, (unsigned long long)st.dma_enc,
           (unsigned long long)st.dma_dec, (unsigned long long)st.sw_fallback_enc, (unsigned long long)st.sw_fallback_dec);
    CHECK(st.axi_enc > 0 && st.dma_enc > 0 && st.sw_fallback_enc == 0 && st.sw_fallback_dec == 0, "both hardware paths were really used, nothing silently served by software");
    printf(fails ? "PYNQ SMOKE: %d FAILURE(S)\n" : "PYNQ SMOKE: ALL PASSED\n", fails);
    return fails ? 1 : 0;
}

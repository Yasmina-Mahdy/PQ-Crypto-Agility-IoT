/*
 * test_sw_aes_noinit.c - this program never calls sodium_init() itself. The HAL's software backend must still
 * choose libsodium (this PC has AES instructions) and produce NIST TC14, because the chooser initialises
 * libsodium on its own. Without that, crypto_aead_aes256gcm_is_available() reports 0 before sodium_init()
 * and the HAL would silently use OpenSSL.
 */
#include <stdio.h>
#include <string.h>
#include <sodium.h>
#include "hal.h"

int main(void) {
    printf("test_sw_aes_noinit\n");
    hal_sw_aes_force_libsodium_for_test(1);
    const char *name = hal_sw_aes_backend_name();         /* first libsodium contact in this process */
    printf("  libsodium reference selected before any sodium_init() by the program: %s\n", name);
    hal_sw_aes_force_libsodium_for_test(0);
    const char *dflt = hal_sw_aes_backend_name();
    if (sodium_init() < 0) return 1;
    if (!crypto_aead_aes256gcm_is_available()) { printf("SKIP: this CPU has no AES instructions (nothing to choose)\n"); return 0; }
    int fails = 0;
    if (strcmp(name, "libsodium")) { printf("  FAIL: expected \"libsodium\" with the hook on\n"); fails++; } else printf("  ok:   hook on: backend is libsodium (the chooser initialised it)\n");
    if (hal_sw_aes_openssl_compiled() && strcmp(dflt, "openssl")) { printf("  FAIL: default backend is %s, expected \"openssl\"\n", dflt); fails++; } else printf("  ok:   default backend is openssl\n");

    session_ctx_t c; uint8_t zero[32] = {0}, out[32]; size_t ol = 0;
    static const uint8_t tc14[32] = {0xce,0xa7,0x40,0x3d,0x4d,0x60,0x6b,0x6e,0x07,0x4e,0xc5,0xd3,0xba,0xf3,0x9d,0x18,
                                     0xd0,0xd1,0xc8,0xa7,0x99,0x99,0x6b,0xf0,0x26,0x5b,0x98,0xb5,0xd4,0x8a,0xb9,0x19};
    memset(&c, 0, sizeof c);
    if (hal_aes_gcm_sw_encrypt(&c, zero, 16, NULL, 0, out, &ol) == CRYPTO_OK && ol == 32 && !memcmp(out, tc14, 32))
        printf("  ok:   TC14 through the HAL software backend\n");
    else { printf("  FAIL: TC14\n"); fails++; }
    printf(fails ? "SW AES NOINIT: FAILED\n" : "SW AES NOINIT: ALL PASSED\n");
    return fails ? 1 : 0;
}

/*
 * check_libsodium_aes.c
 * Prints whether libsodium can use the CPU's AES-GCM acceleration.
 * crypto_aead_aes256gcm_is_available() must be 1 on the KR260 (ARMv8 crypto
 * extensions); 0 means libsodium's AES-256-GCM is unavailable.
 *
 * Compile (from bench/):
 *   gcc -O2 -o check_libsodium_aes check_libsodium_aes.c \
 *     -I$HOME/PQ-Crypto-Agility-IoT/extern/libsodium/src/libsodium/include \
 *     $HOME/PQ-Crypto-Agility-IoT/extern/libsodium/src/libsodium/.libs/libsodium.a
 */
#include <stdio.h>
#include <sodium.h>

int main(void) {
    if (sodium_init() < 0) {
        fprintf(stderr, "sodium_init failed\n");
        return 2;
    }
    int avail = crypto_aead_aes256gcm_is_available();
    printf("libsodium version:                     %s\n", sodium_version_string());
    printf("crypto_aead_aes256gcm_is_available():  %d\n", avail);
    printf("sodium_runtime_has_armcrypto():        %d\n", sodium_runtime_has_armcrypto());
    return avail == 1 ? 0 : 1;
}

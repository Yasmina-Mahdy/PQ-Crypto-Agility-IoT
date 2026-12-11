/*
 * test_sodium.c - checks that the ARMv7 libsodium build works: AES-256-GCM availability and a ChaCha20-Poly1305 round trip.
 */
#include <stdio.h>
#include <string.h>
#include <sodium.h>
int main(void) {
    if (sodium_init() < 0) return 1;
    int aes = crypto_aead_aes256gcm_is_available();
    unsigned char k[crypto_aead_chacha20poly1305_ietf_KEYBYTES], n[crypto_aead_chacha20poly1305_ietf_NPUBBYTES];
    unsigned char m[32], c[32 + crypto_aead_chacha20poly1305_ietf_ABYTES], d[32]; unsigned long long cl, dl;
    randombytes_buf(k, sizeof k); randombytes_buf(n, sizeof n); randombytes_buf(m, sizeof m);
    crypto_aead_chacha20poly1305_ietf_encrypt(c, &cl, m, sizeof m, (const unsigned char *)"ad", 2, NULL, n, k);
    int ok = crypto_aead_chacha20poly1305_ietf_decrypt(d, &dl, NULL, c, cl, (const unsigned char *)"ad", 2, n, k) == 0
             && dl == sizeof m && !memcmp(d, m, sizeof m);
    c[0] ^= 1;
    ok &= crypto_aead_chacha20poly1305_ietf_decrypt(d, &dl, NULL, c, cl, (const unsigned char *)"ad", 2, n, k) != 0;
    printf("libsodium %s: crypto_aead_aes256gcm_is_available()=%d | ChaCha20-Poly1305 round trip: %s\n",
           sodium_version_string(), aes, ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}

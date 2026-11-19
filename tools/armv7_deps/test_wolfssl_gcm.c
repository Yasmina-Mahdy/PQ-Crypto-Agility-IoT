/* AES-256-GCM via wolfCrypt, NIST GCM spec (McGrew-Viega) Test Case 14:
 * K=0^256, IV=0^96, P=0^128, C=cea7403d4d606b6e074ec5d3baf39d18, T=d0d1c8a799996bf0265b98b5d48ab919 */
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <wolfssl/options.h>
#include <wolfssl/version.h>
#include <wolfssl/wolfcrypt/aes.h>
int main(void) {
    static const byte expC[16] = {0xce,0xa7,0x40,0x3d,0x4d,0x60,0x6b,0x6e,0x07,0x4e,0xc5,0xd3,0xba,0xf3,0x9d,0x18};
    static const byte expT[16] = {0xd0,0xd1,0xc8,0xa7,0x99,0x99,0x6b,0xf0,0x26,0x5b,0x98,0xb5,0xd4,0x8a,0xb9,0x19};
    byte key[32] = {0}, iv[12] = {0}, pt[16] = {0}, ct[16], tag[16], dec[16];
    Aes aes; int ok = 1;
    if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0) return 1;
    if (wc_AesGcmSetKey(&aes, key, sizeof key) != 0) return 1;
    if (wc_AesGcmEncrypt(&aes, ct, pt, sizeof pt, iv, sizeof iv, tag, sizeof tag, NULL, 0) != 0) return 1;
    ok &= !memcmp(ct, expC, 16); ok &= !memcmp(tag, expT, 16);
    if (wc_AesGcmDecrypt(&aes, dec, ct, sizeof ct, iv, sizeof iv, tag, sizeof tag, NULL, 0) != 0) ok = 0;
    ok &= !memcmp(dec, pt, 16);
    tag[0] ^= 1;  /* tampered tag must be rejected */
    ok &= wc_AesGcmDecrypt(&aes, dec, ct, sizeof ct, iv, sizeof iv, tag, sizeof tag, NULL, 0) != 0;
    /* throughput: 1 MiB x 8 */
    static byte big[1 << 20], bo[1 << 20]; struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (int i = 0; i < 8; i++) wc_AesGcmEncrypt(&aes, bo, big, sizeof big, iv, 12, tag, 16, NULL, 0);
    clock_gettime(CLOCK_MONOTONIC, &b);
    double s = (b.tv_sec - a.tv_sec) + (b.tv_nsec - a.tv_nsec) / 1e9;
    printf("wolfSSL %s AES-256-GCM TC14: %s | %.1f MB/s (1 MiB msgs)\n", LIBWOLFSSL_VERSION_STRING, ok ? "PASS" : "FAIL", 8.0 / s);
    wc_AesFree(&aes);
    return ok ? 0 : 1;
}

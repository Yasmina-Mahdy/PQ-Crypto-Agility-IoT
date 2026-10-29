/*
 * hal_keccak/keccak_oqs_test.c
 * End-to-end check of the liboqs <-> FPGA link.
 *
 *   phase A  liboqs with its default SHA-3, deterministic test RNG
 *   phase B  oqs_sha3_hw_install(), same RNG seed, same operations
 *   result   every ML-KEM / ML-DSA output must be byte-identical between A and B,
 *            round trips must succeed, and (with --expect-hw) the FPGA must
 *            actually have been used (hw_calls > 0).
 *
 * Run as root on the board after keccak_board_test passed:
 *     KECCAK_STRICT=1 ./keccak_oqs_test --expect-hw
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <oqs/oqs.h>
#include "oqs_sha3_hw.h"
#include "keccak_sw.h"

#define NALG 6
static const char *KEMS[] = {"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"};
static const char *SIGS[] = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"};

/* deterministic RNG so phase A and phase B see identical "random" bytes */
static uint64_t g_rng;
static void det_rng(uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        g_rng ^= g_rng << 13; g_rng ^= g_rng >> 7; g_rng ^= g_rng << 17;
        out[i] = (uint8_t)(g_rng >> 32);
    }
}
static void reseed(void) {
    g_rng = 0x243F6A8885A308D3ULL;
    OQS_randombytes_custom_algorithm(det_rng);
}

/* digest (reference SHA3-256, independent of the callbacks) of everything produced */
static int run_suite(uint8_t dig[NALG][32]) {
    int n = 0;
    for (int a = 0; a < 3; a++, n++) {
        OQS_KEM *k = OQS_KEM_new(KEMS[a]);
        if (!k) { printf("  %s not enabled in this liboqs build\n", KEMS[a]); memset(dig[n], 0, 32); continue; }
        size_t tot = k->length_public_key + k->length_secret_key + k->length_ciphertext + 2 * k->length_shared_secret;
        uint8_t *pk = malloc(tot), *sk = pk + k->length_public_key, *ct = sk + k->length_secret_key,
                *ss1 = ct + k->length_ciphertext, *ss2 = ss1 + k->length_shared_secret;
        reseed();
        if (OQS_KEM_keypair(k, pk, sk) || OQS_KEM_encaps(k, ct, ss1, pk) || OQS_KEM_decaps(k, ss2, ct, sk) ||
            memcmp(ss1, ss2, k->length_shared_secret)) {
            printf("  %s round trip FAILED\n", KEMS[a]); return -1;
        }
        keccak_sw_hash(KECCAK_MODE_SHA3_256, pk, tot, dig[n], 32);
        free(pk); OQS_KEM_free(k);
    }
    for (int a = 0; a < 3; a++, n++) {
        OQS_SIG *s = OQS_SIG_new(SIGS[a]);
        if (!s) { printf("  %s not enabled in this liboqs build\n", SIGS[a]); memset(dig[n], 0, 32); continue; }
        uint8_t msg[100]; for (int i = 0; i < 100; i++) msg[i] = (uint8_t)(i * 7);
        size_t tot = s->length_public_key + s->length_secret_key + s->length_signature, sl = 0;
        uint8_t *pk = malloc(tot), *sk = pk + s->length_public_key, *sig = sk + s->length_secret_key;
        reseed();
        if (OQS_SIG_keypair(s, pk, sk) || OQS_SIG_sign(s, sig, &sl, msg, sizeof msg, sk) ||
            OQS_SIG_verify(s, msg, sizeof msg, sig, sl, pk)) {
            printf("  %s sign/verify FAILED\n", SIGS[a]); return -1;
        }
        msg[0] ^= 1;
        if (OQS_SIG_verify(s, msg, sizeof msg, sig, sl, pk) == OQS_SUCCESS) {
            printf("  %s accepted a corrupted message\n", SIGS[a]); return -1;
        }
        keccak_sw_hash(KECCAK_MODE_SHA3_256, pk, s->length_public_key, dig[n], 32);
        /* fold the signature in too (hedged signing is deterministic under the test RNG) */
        uint8_t d2[32]; keccak_sw_hash(KECCAK_MODE_SHA3_256, sig, sl, d2, 32);
        for (int i = 0; i < 32; i++) dig[n][i] ^= d2[i];
        free(pk); OQS_SIG_free(s);
    }
    return 0;
}

int main(int argc, char **argv) {
    int expect_hw = argc > 1 && !strcmp(argv[1], "--expect-hw");
    static uint8_t A[NALG][32], B[NALG][32];

    printf("[A] liboqs default SHA-3\n");
    if (run_suite(A)) return 1;

    keccak_backend_t b = oqs_sha3_hw_install(KECCAK_BACKEND_AUTO);
    printf("[B] liboqs via Keccak HAL, backend=%s\n", b == KECCAK_BACKEND_HW ? "FPGA" : "software");
    hal_keccak_reset_stats();
    if (run_suite(B)) return 1;

    hal_keccak_stats s;
    hal_keccak_get_stats(&s);
    printf("    HAL stats: hw_calls=%lu hw_bytes_in=%lu hw_fail=%lu sw_calls=%lu\n",
           s.hw_calls, s.hw_bytes_in, s.hw_fail, s.sw_calls);

    int bad = 0;
    for (int i = 0; i < NALG; i++)
        if (memcmp(A[i], B[i], 32)) { printf("  MISMATCH on algorithm #%d\n", i); bad++; }
    if (bad) { printf("RESULT: FAIL (%d outputs differ)\n", bad); return 1; }
    if (expect_hw && (b != KECCAK_BACKEND_HW || s.hw_calls == 0)) {
        printf("RESULT: FAIL - outputs match but the FPGA was not used.\n"
               "        Check backend selection / liboqs build (see KECCAK_BRINGUP.md section 7).\n");
        return 1;
    }
    printf("RESULT: PASS - ML-KEM and ML-DSA outputs identical with the Keccak HAL\n");
    hal_keccak_shutdown();
    return 0;
}

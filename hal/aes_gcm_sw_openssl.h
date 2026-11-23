/*
 * hal/aes_gcm_sw_openssl.h - OpenSSL EVP AES-256-GCM, the software fallback used when libsodium's
 * AES-256-GCM is unavailable (CPU without AES instructions, e.g. the PYNQ-Z2's Cortex-A9).
 * Compiled only with -DHAL_SW_AES_OPENSSL (optional dependency; see hal/CMakeLists.txt, Makefile).
 * Pure primitives: IV construction, seq_num and error mapping stay in aes_gcm_sw.c.
 */
#ifndef HAL_AES_GCM_SW_OPENSSL_H
#define HAL_AES_GCM_SW_OPENSSL_H
#include <stddef.h>
#include <stdint.h>

/* ct_out gets pt_len bytes of ciphertext followed by the 16-byte tag. 0 = ok, -1 = failure. */
int hal_ossl_gcm_encrypt(const uint8_t key[32], const uint8_t iv[12],
                         const uint8_t *ad, size_t ad_len,
                         const uint8_t *pt, size_t pt_len, uint8_t *ct_out);

/* ct is ciphertext || 16-byte tag, ct_len >= 16 (caller checks). On failure pt_out[0..ct_len-16)
 * is zeroed, like libsodium does. 0 = ok, -1 = authentication (or any other) failure. */
int hal_ossl_gcm_decrypt(const uint8_t key[32], const uint8_t iv[12],
                         const uint8_t *ad, size_t ad_len,
                         const uint8_t *ct, size_t ct_len, uint8_t *pt_out);

/* 1 = baseline mode (see sw_baseline.h), 0 = ACCELERATED (PQ_ACCEL=1). Also keeps sw_baseline.o linked. */
int hal_ossl_baseline_mode(void);
#endif

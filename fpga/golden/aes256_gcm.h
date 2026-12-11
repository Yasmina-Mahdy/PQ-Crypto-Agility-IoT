#pragma once
#include <stdint.h>
#include <stddef.h>

/* CTR mode — exported for debug (print keystream blocks during RTL debugging) */
void AES256_CTR_encrypt(const uint8_t *key, const uint8_t *iv,
                         const uint8_t *pt, size_t pt_len, uint8_t *ct);

/* GHASH — exported for debug */
void GHASH(const uint8_t H[16],
           const uint8_t *aad, size_t aad_len,
           const uint8_t *ct,  size_t ct_len,
           uint8_t tag[16]);

/* Full AES-256-GCM encrypt
 * iv:  12 bytes (96-bit nonce)
 * ct:  caller-allocated, same size as pt
 * tag: caller-allocated, 16 bytes */
void AES256_GCM_encrypt(const uint8_t *key,
                         const uint8_t *iv,
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *pt,  size_t pt_len,
                         uint8_t *ct, uint8_t tag[16]);

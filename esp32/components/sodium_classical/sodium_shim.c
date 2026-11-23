/* The two libsodium helpers the X25519 / Ed25519 files need, without the rest of libsodium (core.c,
 * utils.c, randombytes.c): wiping memory, and random bytes from the ESP32's hardware RNG. */
#include <stddef.h>
#include <stdint.h>
#include "esp_random.h"

void sodium_memzero(void * const pnt, const size_t len)
{
    volatile unsigned char *volatile p = (volatile unsigned char *volatile) pnt;
    size_t i = 0;
    while (i < len) p[i++] = 0U;
}

void randombytes_buf(void * const buf, const size_t size)
{
    esp_fill_random(buf, size);
}

/* 1 if all n bytes are zero; constant time (as libsodium's utils.c) */
int sodium_is_zero(const unsigned char *n, const size_t nlen)
{
    volatile unsigned char d = 0U;
    size_t i;
    for (i = 0U; i < nlen; i++) d |= n[i];
    return 1 & ((d - 1) >> 8);
}

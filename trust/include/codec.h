#ifndef TRUST_CODEC_H
#define TRUST_CODEC_H

/* Tiny text decoders for pasted / stored certificates and requests. */

#include <stddef.h>
#include <stdint.h>

/* Base64 (whitespace and other non-alphabet characters ignored, stops at '=')
 * -> bytes. Returns the length, or -1 if `out` (cap bytes) is too small. */
long trust_b64_decode(const char *s, size_t n, uint8_t *out, size_t cap);

/* Hex (spaces and tabs ignored) -> bytes. Returns the length, or -1 on a bad
 * digit, an odd number of digits, or if `out` is too small. */
long trust_hex_decode(const char *s, size_t n, uint8_t *out, size_t cap);

#endif /* TRUST_CODEC_H */

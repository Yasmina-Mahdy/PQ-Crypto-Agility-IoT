#ifndef TEST_SHIM_WOLF_SHA256_H
#define TEST_SHIM_WOLF_SHA256_H
/* Test shim, NOT wolfSSL: device_session.c only needs a running SHA-256 it can read without disturbing (the handshake transcript).
 * This maps those four calls onto libsodium so the real firmware session code can be built and run on a PC without the wolfSSL sources. */
#include <stdint.h>
#include <sodium.h>
typedef uint32_t word32;
typedef struct { crypto_hash_sha256_state st; } wc_Sha256;
static inline int wc_InitSha256(wc_Sha256 *s) { return crypto_hash_sha256_init(&s->st); }
static inline int wc_Sha256Update(wc_Sha256 *s, const unsigned char *d, word32 n) { return crypto_hash_sha256_update(&s->st, d, n); }
static inline int wc_Sha256GetHash(wc_Sha256 *s, unsigned char *out) { crypto_hash_sha256_state c = s->st; return crypto_hash_sha256_final(&c, out); }
#endif

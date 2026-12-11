#ifndef KECCAK_SW_H
#define KECCAK_SW_H

/*
 * keccak_sw.h
 * Small portable software SHA-3 / SHAKE sponge (incremental).
 * Used by the HAL as (a) the fallback when the FPGA path cannot serve a call
 * and (b) the golden reference in the board tests.
 * Little-endian hosts only (aarch64 / x86).
 */
#include <stdint.h>
#include <stddef.h>

typedef struct {
    uint64_t st[25];
    unsigned rate;      /* bytes */
    unsigned pos;       /* byte position inside the current block */
    uint8_t  pad;       /* domain separation byte: 0x06 SHA-3, 0x1F SHAKE */
    int      squeezing;
} keccak_sw_ctx;

/* mode = KECCAK_MODE_* from keccak_regs.h */
int  keccak_sw_init(keccak_sw_ctx *c, int mode);               /* 0 ok, -1 bad mode */
void keccak_sw_absorb(keccak_sw_ctx *c, const uint8_t *in, size_t len);
/* Finish absorbing in the software Keccak. */
void keccak_sw_finalize(keccak_sw_ctx *c);
/* Read len output bytes from the software Keccak. */
void keccak_sw_squeeze(keccak_sw_ctx *c, uint8_t *out, size_t len);

/* one-shot helper */
int  keccak_sw_hash(int mode, const uint8_t *in, size_t inlen,
                    uint8_t *out, size_t outlen);

/* default digest length in bytes for fixed-output modes (0 for SHAKE) */
size_t keccak_digest_len(int mode);

#endif

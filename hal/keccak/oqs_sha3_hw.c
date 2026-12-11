/*
 * hal/keccak/oqs_sha3_hw.c
 * liboqs SHA-3 callback table backed by hal/keccak (FPGA with SW fallback).
 */

#include <oqs/oqs.h>
#include <oqs/sha3_ops.h>
#include <stdlib.h>
#include "oqs_sha3_hw.h"

/* ML-KEM / ML-DSA expand their matrices with the 4-way SHAKE API, which has its
 * own callback table. Without it those calls would silently stay in software. */
#if defined(__has_include)
#  if __has_include(<oqs/sha3x4_ops.h>)
#    include <oqs/sha3x4_ops.h>
#    define HAVE_X4 1
#  endif
#endif

/* fixed-output hashes: SHA3-256/384/512 */
#define DEFINE_SHA3_FIXED(NAME, CTX_T, MODE, DLEN)                                   \
    static void NAME##_oneshot(uint8_t *o, const uint8_t *i, size_t l) {             \
        hal_keccak_hash(MODE, i, l, o, DLEN);                                        \
    }                                                                                \
    static void NAME##_init(CTX_T *s) { s->ctx = hal_keccak_ctx_new(MODE); }         \
    static void NAME##_absorb(CTX_T *s, const uint8_t *i, size_t l) {                \
        hal_keccak_absorb(s->ctx, i, l);                                             \
    }                                                                                \
    static void NAME##_finalize(uint8_t *o, CTX_T *s) {                              \
        hal_keccak_finalize(s->ctx);                                                 \
        hal_keccak_squeeze(s->ctx, o, DLEN);                                         \
    }                                                                                \
    static void NAME##_release(CTX_T *s) {                                           \
        hal_keccak_ctx_free(s->ctx);                                                 \
        s->ctx = NULL;                                                               \
    }                                                                                \
    static void NAME##_reset(CTX_T *s) { hal_keccak_ctx_reset(s->ctx); }             \
    static void NAME##_clone(CTX_T *d, const CTX_T *s) {                             \
        d->ctx = hal_keccak_ctx_clone(s->ctx);                                       \
    }

/* extendable-output functions: SHAKE128/256 */
#define DEFINE_SHAKE(NAME, CTX_T, MODE)                                              \
    static void NAME##_oneshot(uint8_t *o, size_t ol, const uint8_t *i, size_t il) { \
        hal_keccak_hash(MODE, i, il, o, ol);                                         \
    }                                                                                \
    static void NAME##_init(CTX_T *s) { s->ctx = hal_keccak_ctx_new(MODE); }         \
    static void NAME##_absorb(CTX_T *s, const uint8_t *i, size_t l) {                \
        hal_keccak_absorb(s->ctx, i, l);                                             \
    }                                                                                \
    static void NAME##_finalize(CTX_T *s) { hal_keccak_finalize(s->ctx); }           \
    static void NAME##_squeeze(uint8_t *o, size_t ol, CTX_T *s) {                    \
        hal_keccak_squeeze(s->ctx, o, ol);                                           \
    }                                                                                \
    static void NAME##_release(CTX_T *s) {                                           \
        hal_keccak_ctx_free(s->ctx);                                                 \
        s->ctx = NULL;                                                               \
    }                                                                                \
    static void NAME##_reset(CTX_T *s) { hal_keccak_ctx_reset(s->ctx); }             \
    static void NAME##_clone(CTX_T *d, const CTX_T *s) {                             \
        d->ctx = hal_keccak_ctx_clone(s->ctx);                                       \
    }

DEFINE_SHA3_FIXED(h256, OQS_SHA3_sha3_256_inc_ctx, KECCAK_MODE_SHA3_256, 32)
DEFINE_SHA3_FIXED(h384, OQS_SHA3_sha3_384_inc_ctx, KECCAK_MODE_SHA3_384, 48)
DEFINE_SHA3_FIXED(h512, OQS_SHA3_sha3_512_inc_ctx, KECCAK_MODE_SHA3_512, 64)
DEFINE_SHAKE(s128, OQS_SHA3_shake128_inc_ctx, KECCAK_MODE_SHAKE128)
DEFINE_SHAKE(s256, OQS_SHA3_shake256_inc_ctx, KECCAK_MODE_SHAKE256)

/* liboqs keeps the pointer, so the table must outlive the process' use of it */
static struct OQS_SHA3_callbacks g_cb = {
    .SHA3_sha3_256 = h256_oneshot,
    .SHA3_sha3_256_inc_init = h256_init,
    .SHA3_sha3_256_inc_absorb = h256_absorb,
    .SHA3_sha3_256_inc_finalize = h256_finalize,
    .SHA3_sha3_256_inc_ctx_release = h256_release,
    .SHA3_sha3_256_inc_ctx_reset = h256_reset,
    .SHA3_sha3_256_inc_ctx_clone = h256_clone,

    .SHA3_sha3_384 = h384_oneshot,
    .SHA3_sha3_384_inc_init = h384_init,
    .SHA3_sha3_384_inc_absorb = h384_absorb,
    .SHA3_sha3_384_inc_finalize = h384_finalize,
    .SHA3_sha3_384_inc_ctx_release = h384_release,
    .SHA3_sha3_384_inc_ctx_reset = h384_reset,
    .SHA3_sha3_384_inc_ctx_clone = h384_clone,

    .SHA3_sha3_512 = h512_oneshot,
    .SHA3_sha3_512_inc_init = h512_init,
    .SHA3_sha3_512_inc_absorb = h512_absorb,
    .SHA3_sha3_512_inc_finalize = h512_finalize,
    .SHA3_sha3_512_inc_ctx_release = h512_release,
    .SHA3_sha3_512_inc_ctx_reset = h512_reset,
    .SHA3_sha3_512_inc_ctx_clone = h512_clone,

    .SHA3_shake128 = s128_oneshot,
    .SHA3_shake128_inc_init = s128_init,
    .SHA3_shake128_inc_absorb = s128_absorb,
    .SHA3_shake128_inc_finalize = s128_finalize,
    .SHA3_shake128_inc_squeeze = s128_squeeze,
    .SHA3_shake128_inc_ctx_release = s128_release,
    .SHA3_shake128_inc_ctx_clone = s128_clone,
    .SHA3_shake128_inc_ctx_reset = s128_reset,

    .SHA3_shake256 = s256_oneshot,
    .SHA3_shake256_inc_init = s256_init,
    .SHA3_shake256_inc_absorb = s256_absorb,
    .SHA3_shake256_inc_finalize = s256_finalize,
    .SHA3_shake256_inc_squeeze = s256_squeeze,
    .SHA3_shake256_inc_ctx_release = s256_release,
    .SHA3_shake256_inc_ctx_clone = s256_clone,
    .SHA3_shake256_inc_ctx_reset = s256_reset,
};

#ifdef HAVE_X4
/* 4-way SHAKE = four independent FPGA runs (the core handles one message at a time) */
typedef struct { hal_keccak_ctx *c[4]; } x4_state;

static x4_state *x4_new(int mode) {
    x4_state *x = malloc(sizeof *x);
    if (!x) abort();
    for (int k = 0; k < 4; k++) x->c[k] = hal_keccak_ctx_new(mode);
    return x;
}

#define DEFINE_SHAKE_X4(NAME, CTX_T, MODE)                                                       static void NAME##_oneshot(uint8_t *o0, uint8_t *o1, uint8_t *o2, uint8_t *o3,                                         size_t ol, const uint8_t *i0, const uint8_t *i1,                                            const uint8_t *i2, const uint8_t *i3, size_t il) {                   hal_keccak_hash(MODE, i0, il, o0, ol);                                                      hal_keccak_hash(MODE, i1, il, o1, ol);                                                      hal_keccak_hash(MODE, i2, il, o2, ol);                                                      hal_keccak_hash(MODE, i3, il, o3, ol);                                                  }                                                                                            static void NAME##_init(CTX_T *s) { s->ctx = x4_new(MODE); }                                static void NAME##_absorb(CTX_T *s, const uint8_t *i0, const uint8_t *i1,                                             const uint8_t *i2, const uint8_t *i3, size_t il) {                    x4_state *x = s->ctx;                                                                       hal_keccak_absorb(x->c[0], i0, il); hal_keccak_absorb(x->c[1], i1, il);                     hal_keccak_absorb(x->c[2], i2, il); hal_keccak_absorb(x->c[3], i3, il);                 }                                                                                            static void NAME##_finalize(CTX_T *s) {                                                         x4_state *x = s->ctx;                                                                       for (int k = 0; k < 4; k++) hal_keccak_finalize(x->c[k]);                               }                                                                                            static void NAME##_squeeze(uint8_t *o0, uint8_t *o1, uint8_t *o2, uint8_t *o3,                                         size_t ol, CTX_T *s) {                                               x4_state *x = s->ctx;                                                                       hal_keccak_squeeze(x->c[0], o0, ol); hal_keccak_squeeze(x->c[1], o1, ol);                   hal_keccak_squeeze(x->c[2], o2, ol); hal_keccak_squeeze(x->c[3], o3, ol);               }                                                                                            static void NAME##_release(CTX_T *s) {                                                          x4_state *x = s->ctx;                                                                       if (!x) return;                                                                             for (int k = 0; k < 4; k++) hal_keccak_ctx_free(x->c[k]);                                   free(x);                                                                                    s->ctx = NULL;                                                                          }                                                                                            static void NAME##_reset(CTX_T *s) {                                                            x4_state *x = s->ctx;                                                                       for (int k = 0; k < 4; k++) hal_keccak_ctx_reset(x->c[k]);                              }                                                                                            static void NAME##_clone(CTX_T *d, const CTX_T *s) {                                            const x4_state *x = s->ctx;                                                                 x4_state *y = malloc(sizeof *y);                                                            if (!y) abort();                                                                            for (int k = 0; k < 4; k++) y->c[k] = hal_keccak_ctx_clone(x->c[k]);                        d->ctx = y;                                                                             }

DEFINE_SHAKE_X4(s128x4, OQS_SHA3_shake128_x4_inc_ctx, KECCAK_MODE_SHAKE128)
DEFINE_SHAKE_X4(s256x4, OQS_SHA3_shake256_x4_inc_ctx, KECCAK_MODE_SHAKE256)

static struct OQS_SHA3_x4_callbacks g_cb_x4 = {
    .SHA3_shake128_x4 = s128x4_oneshot,
    .SHA3_shake128_x4_inc_init = s128x4_init,
    .SHA3_shake128_x4_inc_absorb = s128x4_absorb,
    .SHA3_shake128_x4_inc_finalize = s128x4_finalize,
    .SHA3_shake128_x4_inc_squeeze = s128x4_squeeze,
    .SHA3_shake128_x4_inc_ctx_release = s128x4_release,
    .SHA3_shake128_x4_inc_ctx_clone = s128x4_clone,
    .SHA3_shake128_x4_inc_ctx_reset = s128x4_reset,

    .SHA3_shake256_x4 = s256x4_oneshot,
    .SHA3_shake256_x4_inc_init = s256x4_init,
    .SHA3_shake256_x4_inc_absorb = s256x4_absorb,
    .SHA3_shake256_x4_inc_finalize = s256x4_finalize,
    .SHA3_shake256_x4_inc_squeeze = s256x4_squeeze,
    .SHA3_shake256_x4_inc_ctx_release = s256x4_release,
    .SHA3_shake256_x4_inc_ctx_clone = s256x4_clone,
    .SHA3_shake256_x4_inc_ctx_reset = s256x4_reset,
};
#endif /* HAVE_X4 */

keccak_backend_t oqs_sha3_hw_install(keccak_backend_t requested) {
    keccak_backend_t b = hal_keccak_init(requested);
    OQS_SHA3_set_callbacks(&g_cb);
#ifdef HAVE_X4
    OQS_SHA3_x4_set_callbacks(&g_cb_x4);
#endif
    return b;
}

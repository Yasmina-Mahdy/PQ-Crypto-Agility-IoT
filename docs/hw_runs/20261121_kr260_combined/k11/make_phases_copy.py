"""make_phases_copy.py - K11: build ~/k11/aes_gcm_dma_phases.c, a SCRATCH COPY of hal/aes_gcm_dma.c with phase timestamps
(PH(0)..PH(8)) and, under -DK11_CEILING, the ceiling experiment (no input zeroing, no wipe, read loop K11_READ).
Every edit replaces one exact, unique anchor; the script fails if an anchor is missing or not unique. The repo file is
only read."""
import sys
src, dst = sys.argv[1], sys.argv[2]
t = open(src).read()
def rep(old, new):
    global t
    n = t.count(old)
    if n != 1:
        sys.exit(f"anchor found {n} times: {old[:70]!r}")
    t = t.replace(old, new)
HEAD = '''/* K11 SCRATCH COPY of hal/aes_gcm_dma.c (code 60d98a8) with phase timestamps; NOT the HAL. */
#include <time.h>
#include <stdint.h>
uint64_t k11_ph[9];
static inline uint64_t k11_now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec; }
#define PH(i) (k11_ph[(i)] = k11_now())
'''
rep('#include "reg_guard.h"\n', '#include "reg_guard.h"\n' + HEAD + '''
#ifdef K11_CEILING          /* experiment only: read loop chosen at build time */
static inline void k11_read_memcpy(uint8_t *d, const volatile uint8_t *s, size_t n) { __sync_synchronize(); memcpy(d, (const void *)s, n); }
static inline void k11_read_ldp(uint8_t *d, const volatile uint8_t *s, size_t n) {
    __sync_synchronize();
    size_t i = 0;
    if (!((uintptr_t)s & 15))
        for (; i + 16 <= n; i += 16) { uint64_t a, b; __asm__ volatile("ldp %0, %1, [%2]" : "=&r"(a), "=&r"(b) : "r"(s + i) : "memory"); memcpy(d + i, &a, 8); memcpy(d + i + 8, &b, 8); }
    if (i < n) pq_dmabuf_read(d + i, s + i, n - i);
}
#ifndef K11_READ
#define K11_READ k11_read_memcpy
#endif
#ifdef K11_WRITE_MEMCPY     /* extra variant: input written with memcpy too (cached mode only: Normal memory) */
static inline void k11_write_memcpy(volatile uint8_t *d, const uint8_t *s, size_t n) { memcpy((void *)d, s, n); __sync_synchronize(); }
#define K11_WRITE k11_write_memcpy
#endif
#else
#define K11_READ pq_dmabuf_read
#endif
#ifndef K11_WRITE
#define K11_WRITE pq_dmabuf_write
#endif
''')
rep('''    dma_dev_t d;
    int ret = dev_open(&d);
    if (ret != CRYPTO_OK) return ret;

    uint8_t iv[12];
    build_iv(ctx->iv_seed_enc, ctx->seq_num_enc, iv);''', '''    dma_dev_t d;
    int ret = dev_open(&d);
    if (ret != CRYPTO_OK) return ret;
    PH(0);

    uint8_t iv[12];
    build_iv(ctx->iv_seed_enc, ctx->seq_num_enc, iv);''')
rep('''    pq_dmabuf_zero(d->buf, in_len);                       /* aligned word accesses only on the DMA buffer (audit F2) */
''', '''#ifndef K11_CEILING
    pq_dmabuf_zero(d->buf, in_len);                       /* aligned word accesses only on the DMA buffer (audit F2) */
#endif
    PH(1);
''')
rep('''    if (len)     pq_dmabuf_write(d->buf + PAD16(aad_len), in, len);
''', '''    if (len)     K11_WRITE(d->buf + PAD16(aad_len), in, len);
    PH(2);
''')
rep('''    if (dev_sync_for_device(d, 0, out_off + out_len) != CRYPTO_OK) return CRYPTO_ERR_BACKEND;
''', '''    if (dev_sync_for_device(d, 0, out_off + out_len) != CRYPTO_OK) return CRYPTO_ERR_BACKEND;
    PH(3);
''')
rep('''    /* 4. completion */
''', '''    PH(4);
    /* 4. completion */
''')
rep('''    if (gcm_rd(d, AES_REG_STATUS) & AES_STATUS_ERR) goto fail;
    if (dev_sync_for_cpu(d, out_off, out_len) != CRYPTO_OK) goto fail;   /* invalidate before reading the output */
''', '''    if (gcm_rd(d, AES_REG_STATUS) & AES_STATUS_ERR) goto fail;
    PH(5);
    if (dev_sync_for_cpu(d, out_off, out_len) != CRYPTO_OK) goto fail;   /* invalidate before reading the output */
    PH(6);
''')
rep('''        pq_dmabuf_read(ct_out, res, pt_len);
        pq_dmabuf_read(ct_out + pt_len, res + PAD16(pt_len), TAG_BYTES);
        *ct_len_out = pt_len + TAG_BYTES;''', '''        K11_READ(ct_out, res, pt_len);
        K11_READ(ct_out + pt_len, res + PAD16(pt_len), TAG_BYTES);
        PH(7);
        *ct_len_out = pt_len + TAG_BYTES;''')
rep('''    if (ret != CRYPTO_ERR_UNSUPPORTED)                  /* buffer was used (size checked) */
        pq_dmabuf_zero(d.buf, PAD16(ad_len) + PAD16(pt_len)); /* don't leave plaintext in it */
    dev_close(&d);''', '''#ifndef K11_CEILING
    if (ret != CRYPTO_ERR_UNSUPPORTED)                  /* buffer was used (size checked) */
        pq_dmabuf_zero(d.buf, PAD16(ad_len) + PAD16(pt_len)); /* don't leave plaintext in it */
#endif
    PH(8);
    dev_close(&d);''')
open(dst, "w").write(t)
print(f"wrote {dst}: 9 anchors replaced (K11_READ / K11_WRITE switches)")

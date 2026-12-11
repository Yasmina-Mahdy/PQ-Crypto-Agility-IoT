#ifndef PQ_DMA_BUF_H
#define PQ_DMA_BUF_H

/*
 * dma_buf.h -- copies to/from the DMA buffer (/dev/udmabuf*, mapped O_SYNC, i.e. NOT cached by the CPU) that never use
 * memcpy/memset on that region (audit F2). Header only (several builds list the HAL sources by hand).
 *
 * Every access to the buffer is ONE aligned 32-bit volatile load or store. A start or end that is not word aligned
 * (odd offset, odd length) is handled as a head / tail: the aligned word that contains it is read, the wanted bytes
 * are merged in (write) or picked out (read), and the word is written back. So no byte, halfword, unaligned or
 * wide (DC ZVA, ldp/stp, overlapping) access ever reaches the mapping, whatever the pointers and lengths are.
 * The CPU-side buffer (the other end of the copy) may be anything: it is touched with ordinary memcpy of 4 bytes.
 * Results are byte-identical to memcpy/memset; bytes of the buffer outside [dst, dst+n) keep their value.
 *
 * With -DPQ_DMABUF_TRACE every buffer access is reported to pq_dmabuf_trace(addr, size, is_write) (tests only).
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef PQ_DMABUF_TRACE
/* Debug hook: log an access to the DMA buffer (is_write is 1 for a write). */
void pq_dmabuf_trace(const volatile void *addr, unsigned size, int is_write);
#define PQ_DMABUF_NOTE(a, s, w) pq_dmabuf_trace((a), (s), (w))
#else
#define PQ_DMABUF_NOTE(a, s, w) ((void)0)
#endif

static inline uint32_t pq_dmabuf_ld(const volatile uint32_t *p) { PQ_DMABUF_NOTE(p, 4, 0); return *p; }
static inline void     pq_dmabuf_st(volatile uint32_t *p, uint32_t v) { PQ_DMABUF_NOTE(p, 4, 1); *p = v; }

/* Copy n bytes from CPU memory src into the buffer at dst. */
static inline void pq_dmabuf_write(volatile uint8_t *dst, const uint8_t *src, size_t n) {
    uintptr_t a = (uintptr_t)dst;
    while (n) {
        volatile uint32_t *w = (volatile uint32_t *)(a & ~(uintptr_t)3);
        size_t off = (size_t)(a & 3), take = 4 - off < n ? 4 - off : n;
        uint32_t v;
        if (off == 0 && take == 4) memcpy(&v, src, 4);               /* whole aligned word: no read needed */
        else {                                                       /* head or tail: read-modify-write of the word */
            v = pq_dmabuf_ld(w);
            uint8_t b[4]; memcpy(b, &v, 4); memcpy(b + off, src, take); memcpy(&v, b, 4);
        }
        pq_dmabuf_st(w, v);
        a += take; src += take; n -= take;
    }
    __sync_synchronize();                                            /* the data is in place before the DMA is started */
}

/* Copy n bytes out of the buffer at src into CPU memory dst. */
static inline void pq_dmabuf_read(uint8_t *dst, const volatile uint8_t *src, size_t n) {
    __sync_synchronize();                                            /* after the DMA completion, before reading */
    uintptr_t a = (uintptr_t)src;
    while (n) {
        const volatile uint32_t *w = (const volatile uint32_t *)(a & ~(uintptr_t)3);
        size_t off = (size_t)(a & 3), take = 4 - off < n ? 4 - off : n;
        uint32_t v = pq_dmabuf_ld(w);
        uint8_t b[4]; memcpy(b, &v, 4); memcpy(dst, b + off, take);
        a += take; dst += take; n -= take;
    }
}

/* Set n bytes of the buffer at dst to zero. */
static inline void pq_dmabuf_zero(volatile uint8_t *dst, size_t n) {
    uintptr_t a = (uintptr_t)dst;
    while (n) {
        volatile uint32_t *w = (volatile uint32_t *)(a & ~(uintptr_t)3);
        size_t off = (size_t)(a & 3), take = 4 - off < n ? 4 - off : n;
        uint32_t v = 0;
        if (!(off == 0 && take == 4)) {
            v = pq_dmabuf_ld(w);
            uint8_t b[4]; memcpy(b, &v, 4); memset(b + off, 0, take); memcpy(&v, b, 4);
        }
        pq_dmabuf_st(w, v);
        a += take; n -= take;
    }
    __sync_synchronize();
}


/* ---- fast copies (AES_GCM_DMA_COPY=fast / pynqz2 default): plain memcpy / memset on the mapping ----------------------------
 * ONLY valid where the uncached mapping is Normal (non-cacheable) memory: u-dma-buf sync_mode 2 (pgprot_writecombine) on armv7 and arm64. There glibc's
 * memcpy/memset (burst loads/stores, unaligned head/tail handling, no DC ZVA on armv7) cannot fault. It is NOT valid on Device / strongly-ordered memory
 * (sync_mode 1), which is what audit F2 was about; the HAL refuses the uncached backend unless sync_mode is 2 (aes_gcm_dma.c), whatever copy mode is chosen.
 * Same contract as the word-wise helpers: byte-identical results, bytes outside [dst, dst+n) untouched, barrier before the DMA starts / after it ends. */
static inline void pq_dmabuf_write_fast(volatile uint8_t *dst, const uint8_t *src, size_t n) {
    if (n) memcpy((void *)(uintptr_t)dst, src, n);
    __sync_synchronize();
}
static inline void pq_dmabuf_read_fast(uint8_t *dst, const volatile uint8_t *src, size_t n) {
    __sync_synchronize();
    if (n) memcpy(dst, (const void *)(uintptr_t)src, n);
}
static inline void pq_dmabuf_zero_fast(volatile uint8_t *dst, size_t n) {
    if (n) memset((void *)(uintptr_t)dst, 0, n);
    __asm__ __volatile__("" : : "r"(dst) : "memory");             /* the zeros are observable: the compiler may not drop the wipe */
    __sync_synchronize();
}

#endif

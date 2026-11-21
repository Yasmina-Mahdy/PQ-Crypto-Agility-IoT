#ifndef PQ_REG_GUARD_H
#define PQ_REG_GUARD_H

/*
 * reg_guard.h -- bounds check for register offsets in the drivers (header only).
 *
 * B's cores decode only the low address bits, so the register map REPEATS across the window (the Keccak core every 0x20 bytes,
 * the AES core every 0x80): a wrong offset does not fail, it silently reads or writes a real register at the aliased address
 * (AES offset 0x90 would hit the register at 0x10; a stray write to CTRL could be a soft reset). The drivers therefore check every
 * register access in their read/write helpers: the offset must be 4-byte aligned and below the window of the block it addresses.
 * A bad offset NEVER touches the hardware: a read returns PQ_REG_BAD_READ (0xFFFFFFFF), a write does nothing; one line is
 * logged once per process and guard (offset, window, driver), and a counter, readable by tests, counts every bad access.
 * The check is one compare on the inline path; it cannot crash or hang.
 *
 * PQ_REG_OFFSET_OK(off, window) is a constant expression, used in _Static_assert next to every offset constant in the register headers.
 * PQ_AXI_DMA_WINDOW: the AXI DMA register block in direct register mode (highest register S2MM_LENGTH 0x58; 0x60 bytes).
 */
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>

#define PQ_REG_BAD_READ         0xFFFFFFFFu
#define PQ_AXI_DMA_WINDOW       0x60u
#define PQ_REG_OFFSET_OK(off, window)   (((off) % 4u) == 0u && (unsigned long)(off) < (unsigned long)(window))

typedef struct {
    const char    *driver;      /* for the message: "aes dma core", "keccak core", ... */
    unsigned       window;      /* bytes */
    atomic_ulong   bad;         /* bad accesses seen */
    atomic_int     warned;      /* the one-line message was printed */
} pq_regguard_t;
#define PQ_REGGUARD_INIT(driver, window)   { (driver), (window), 0, 0 }

static inline void pq_regguard_bad(pq_regguard_t *g, unsigned long off)
{
    atomic_fetch_add(&g->bad, 1);
    if (!atomic_exchange(&g->warned, 1))
        fprintf(stderr, "%s: register offset %#lx refused (window %#x, offsets must be 4-byte aligned and inside it): "
                        "the hardware repeats its register map across the window, so this would hit a different register; nothing was read or written\n",
                g->driver, off, g->window);
}
/* 1 = fine; 0 = refused (counted, logged once) */
static inline int pq_regguard_ok(pq_regguard_t *g, unsigned long off)
{
    if (__builtin_expect(off < g->window && (off & 3u) == 0, 1)) return 1;
    pq_regguard_bad(g, off);
    return 0;
}
static inline unsigned long pq_regguard_count(pq_regguard_t *g) { return atomic_load(&g->bad); }

#endif /* PQ_REG_GUARD_H */

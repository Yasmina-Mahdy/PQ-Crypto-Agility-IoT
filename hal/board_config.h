#ifndef BOARD_CONFIG_H
#define BOARD_CONFIG_H

/*
 * board_config.h -- per-board hardware constants for the HAL. Header only (several builds list the
 * HAL sources by hand, so a new .c file would break them).
 *
 * Shape: one const struct per board plus a lookup by name. A table of presets (not a pile of
 * #defines) means the board is chosen at run time, from one place, and a board's values can only be
 * used together: a KR260 base address never ends up paired with a PYNQ-Z2 DMA width.
 *
 * Selection (unset = "kr260", exactly the values the HAL always used):
 *   - env  PQ_BOARD=kr260|pynqz2       read on first use
 *   - C    pq_board_select("pynqz2")   call before the first HAL hardware call (or after
 *                                      hal_aes_gcm_*_unmap(), which drops the old mappings)
 * An unknown name is an ERROR, never a fallback: pq_board_select() returns -1, and with an unknown
 * PQ_BOARD pq_board_get() returns NULL, which makes every HW/DMA backend refuse to touch the
 * hardware (the HAL then serves in software). A wrong base address on real hardware can hang the bus.
 *
 * Other knobs (all optional):
 *   AES_GCM_UDMABUF=<name>   AES DMA buffer (u-dma-buf name) instead of the board's
 *   PQ_ID_CHECK=off|warn     ID register check before first use of the AES core (default off)
 */

#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char   *name;            /* "kr260", "pynqz2" */
    unsigned long aes_base;        /* AES-GCM core, AXI-Lite */
    unsigned long dma_base;        /* AXI DMA of the AES design (S_AXI_LITE) */
    const char   *aes_udmabuf;     /* u-dma-buf device of the AES design */
    const char   *keccak_udmabuf;  /* u-dma-buf device of the Keccak design */
    int           dma_addr_bits;   /* 32 or 64: the DMA is built with that address width; at 32
                                    * there are no *_MSB registers and the HAL must not write them */
    unsigned      fclk0_mhz;       /* expected PL clock fclk0 (checked by the loader, informational here) */
} pq_board_t;

/* KR260 = the default; every value is what the HAL used before this file existed.
 * fclk0: 100 MHz is the AES design's clock (the Keccak design runs at 250 MHz in its own
 * bitstream). Keccak buffer: udmabuf0 as in hal_keccak (the combined design moves it to udmabuf1). */
static const pq_board_t PQ_BOARD_KR260  = { "kr260",  0xA0000000UL, 0xA0010000UL, "udmabuf0", "udmabuf0", 64, 100 };
/* PYNQ-Z2: AES-GCM core 0x40000000, axi_dma_0 0x40400000, 32-bit DMA, udmabuf0 (AES, 1 MiB),
 * udmabuf1 (Keccak), fclk0 100 MHz. No UIO nodes: /dev/mem + polling. */
static const pq_board_t PQ_BOARD_PYNQZ2 = { "pynqz2", 0x40000000UL, 0x40400000UL, "udmabuf0", "udmabuf1", 32, 100 };

/* The selection lives in one weak symbol, so every translation unit that includes this header
 * (aes_gcm_hw.c, aes_gcm_dma.c, ...) shares it after linking. */
__attribute__((weak)) _Atomic(const pq_board_t *) pq_board_selected;
__attribute__((weak)) _Atomic int pq_board_env_bad;     /* PQ_BOARD was set to an unknown name */
__attribute__((weak)) _Atomic int pq_id_warned;         /* the ID warning was printed */

static inline const pq_board_t *pq_board_find(const char *name)
{
    if (!name || !*name) return &PQ_BOARD_KR260;
    if (strcmp(name, PQ_BOARD_KR260.name) == 0)  return &PQ_BOARD_KR260;
    if (strcmp(name, PQ_BOARD_PYNQZ2.name) == 0) return &PQ_BOARD_PYNQZ2;
    return NULL;
}

/* 0 = selected; -1 = unknown name (nothing changed). NULL/"" = the default, kr260. */
static inline int pq_board_select(const char *name)
{
    const pq_board_t *b = pq_board_find(name);
    if (!b) return -1;
    atomic_store(&pq_board_env_bad, 0);
    atomic_store(&pq_board_selected, b);
    return 0;
}

/* The board in use, or NULL if PQ_BOARD names an unknown board (reported once on stderr). */
static inline const pq_board_t *pq_board_get(void)
{
    const pq_board_t *b = atomic_load(&pq_board_selected);
    if (b) return b;
    if (atomic_load(&pq_board_env_bad)) return NULL;
    const char *e = getenv("PQ_BOARD");
    b = pq_board_find(e);
    if (!b) {
        if (!atomic_exchange(&pq_board_env_bad, 1))
            fprintf(stderr, "hal: PQ_BOARD=\"%s\" is not a known board (kr260, pynqz2): hardware backends refused\n", e);
        return NULL;
    }
    atomic_store(&pq_board_selected, b);
    return b;
}

/* Forget the selection; the next pq_board_get() reads PQ_BOARD again. For tests. */
static inline void pq_board_reset(void)
{
    atomic_store(&pq_board_selected, NULL);
    atomic_store(&pq_board_env_bad, 0);
}

/* AES DMA buffer name: AES_GCM_UDMABUF if set, else the board's. */
static inline const char *pq_aes_udmabuf(const pq_board_t *b)
{
    const char *e = getenv("AES_GCM_UDMABUF");
    return (e && *e) ? e : b->aes_udmabuf;
}

/* ---- ID register check (AES core; see aes_gcm_regs.h AES_REG_ID) ----
 * Today's bitstreams have NO ID register, so this is OFF by default (the register is not even read)
 * and, when enabled with PQ_ID_CHECK=warn, only prints a warning: it never refuses or fails. */
typedef enum { PQ_ID_MATCH, PQ_ID_BYTESWAPPED, PQ_ID_ABSENT, PQ_ID_UNKNOWN } pq_id_class_t;

static inline pq_id_class_t pq_aes_id_classify(uint32_t id)
{
    if (id == 0x4147434Du) return PQ_ID_MATCH;          /* "AGCM": 'A' in bits 31:24, like the data words */
    if (id == 0x4D434741u) return PQ_ID_BYTESWAPPED;    /* "MCGA" */
    if (id == 0u || id == 0xFFFFFFFFu) return PQ_ID_ABSENT;   /* no ID register / no design behind the address */
    return PQ_ID_UNKNOWN;
}

/* 0 = off (default), 1 = warn. Anything else: off, with a note. */
static inline int pq_id_check_mode(void)
{
    const char *e = getenv("PQ_ID_CHECK");
    if (!e || !*e || strcmp(e, "off") == 0) return 0;
    if (strcmp(e, "warn") == 0) return 1;
    fprintf(stderr, "hal: ignoring PQ_ID_CHECK=\"%s\" (off|warn), ID check stays off\n", e);
    return 0;
}

/* Classify and (once per process) warn. Never fails; returns the class for tests. */
static inline pq_id_class_t pq_aes_id_report(uint32_t id, uint32_t version)
{
    pq_id_class_t c = pq_aes_id_classify(id);
    if (c != PQ_ID_MATCH && !atomic_exchange(&pq_id_warned, 1))
        fprintf(stderr, "hal: AES core ID register reads 0x%08x (expected \"AGCM\" 0x4147434d)%s - continuing (warn-only)\n", id,
                c == PQ_ID_ABSENT ? ": no ID register in this bitstream?" :
                c == PQ_ID_BYTESWAPPED ? ": looks byte-swapped" : "");
    (void)version;
    return c;
}

#endif /* BOARD_CONFIG_H */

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
 *   - env  PQ_BOARD=kr260|kr260_combined|pynqz2   read on first use (names are exact)
 *   - C    pq_board_select("pynqz2")   call before the first HAL hardware call (or after
 *                                      hal_aes_gcm_*_unmap(), which drops the old mappings)
 * An unknown name is an ERROR, never a fallback: pq_board_select() returns -1, and with an unknown
 * PQ_BOARD pq_board_get() returns NULL, which makes every HW/DMA backend refuse to touch the
 * hardware (the HAL then serves in software). A wrong base address on real hardware can hang the bus.
 *
 * Other knobs (all optional):
 *   AES_GCM_UDMABUF=<name>   AES DMA buffer (u-dma-buf name) instead of the board's
 *   PQ_ID_CHECK=off|warn     ID register check (AES and Keccak cores). Default per preset: warn on the combined presets
 *                            (pynqz2, kr260_combined), off on kr260 (single design) and pc. An explicit value always wins,
 *                            both ways. Warn-only: it never refuses to open and never changes behaviour.
 *   KECCAK_DMA_BASE=<addr>, KECCAK_IP_BASE=<addr>
 *                            Keccak register bases (hex or decimal, non-zero, 4 KB aligned) instead of the
 *                            board's; needed for a bitstream whose addresses differ from the preset (a
 *                            combined AES+Keccak design). A bad value is refused, never ignored.
 *   KECCAK_UDMABUF=<name>    Keccak DMA buffer (u-dma-buf name) instead of the board's
 *   KECCAK_DMA_CACHED=1|0    Keccak DMA buffer cacheable (cache clean before the DMA reads, invalidate before the CPU reads the
 *                            result, memcpy copies) or uncached write-combine. Unset or empty: the board's default
 *                            (keccak_dma_cached_default: on for kr260_combined, off for kr260 and pynqz2). 1 needs the u-dma-buf
 *                            buffer (not KECCAK_PHYS_BASE) and sync_mode 0..2 and fails to open otherwise; KECCAK_SAFE=1 forces uncached.
 *   KECCAK_MIN_HW_BYTES=N    messages shorter than N bytes go to software; instead of the board's keccak_min_hw_bytes
 *
 * Presets: "kr260" = the single-design KR260 bitstreams (AES-only or Keccak-only, addresses the HAL always used; default).
 * "kr260_combined" and "pynqz2" = the combined AES+Keccak bitstreams (all four addresses each). A preset whose Keccak
 * addresses are 0 (none today) makes the Keccak hardware refuse to start (software Keccak keeps working) unless BOTH
 * KECCAK_DMA_BASE and KECCAK_IP_BASE are given. It never falls back to the KR260 addresses.
 *
 * Interrupt-driven DMA completion (OFF by default, polling stays the default; see hal/dma_irq.h). Each engine has
 * its own UIO interrupt device, found by NAME in /sys/class/uio/uioN/name (never by number):
 *   AES_GCM_DMA_IRQ=1        AES-GCM DMA waits for the interrupt (after a short poll) instead of polling only
 *   KECCAK_IRQ=1             Keccak DMA likewise
 *   AES_GCM_UIO=<name>, KECCAK_UIO=<name>   UIO name instead of the board's aes_uio / keccak_uio
 *   PQ_IRQ_POLL_US, PQ_IRQ_TIMEOUT_FLOOR_MS   tuning (poll window before sleeping; floor of the sleep timeout)
 *
 * Bounded-wait hardware queue (hal/hw_queue.h; the PQ_HWQ_* lines below the clocks): PQ_HW_QUEUE=0 restores the old "busy engine = software
 * at once" behaviour (also what an uncalibrated preset does).
 */

#include <errno.h>
#include "hw_queue_types.h"
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- Expected PL clocks: the ONE place to edit ----------------------------------------------------------------
 * Plain "#define PQ_CLK_<PRESET>_<AES|KECCAK>_HZ <number>" lines on purpose: scripts/fpga_swap.sh and tools/load_overlay.py
 * read these very lines (grep / regex), so the C code, the shell loader and the Python loader cannot disagree.
 *   pynqz2, kr260_combined: the two clock domains of the combined bitstream, checked together.
 *   kr260 (single design): the SAME pl_clk0 runs at the clock of whichever design is loaded (AES 100 MHz or Keccak
 *     250 MHz, set by that design's overlay); the two values are alternatives, never concurrent.
 * KR260 values are what /sys/kernel/debug/clk/pl0_ref/clk_rate and pl1_ref/clk_rate read (99,999,999 / 249,999,998 Hz,
 * not the nominal 100 / 250 MHz). Keccak may move to 199,999,998 Hz later: change PQ_CLK_KR260_COMBINED_KECCAK_HZ (and
 * the single-design line if that design changes too) and nothing else. PYNQ-Z2: FCLK0 100 MHz (AES), FCLK1 58.823528 MHz (Keccak; 1000 MHz IO PLL / 17, B asked for 60; the kernel may read it back as
 * 58,823,529 Hz, so 58823529 is the expected value, 58,823,528 passes as well). */
#define PQ_CLK_PYNQZ2_AES_HZ            100000000UL
#define PQ_CLK_PYNQZ2_KECCAK_HZ          58823529UL
#define PQ_CLK_KR260_COMBINED_AES_HZ     99999999UL
#define PQ_CLK_KR260_COMBINED_KECCAK_HZ 249999998UL
#define PQ_CLK_KR260_AES_HZ              99999999UL
#define PQ_CLK_KR260_KECCAK_HZ          249999998UL
/* Tolerance of every clock comparison, in parts per million of the expected value: 10000 ppm = 1 %. Real readings are
 * a few Hz off (99,999,999 for 100 MHz: 0.01 ppm), so a correct board passes with a huge margin; 1 % is the margin
 * fpga_swap.sh has always used (so single-design behaviour is unchanged), is far below any clearly wrong clock (50 MHz
 * vs 100 MHz is 500,000 ppm), and still catches a wrong PLL divider (the next step is >= 2 %). */
#define PQ_CLK_TOLERANCE_PPM            10000UL

/* Size below which a call uses the uncached alias of the DMA buffer instead of cache maintenance (both engines, cached DMA mode on
 * kr260_combined). MEASURED 2026-11-23 (the KR260 tuning runs in docs/hw_runs/, percall variants 05 vs 06): with user-space cache maintenance
 * the uncached copy is slower for AES at every size (16 B 4.82 vs 4.18 us, 64 B 6.47 vs 4.12, 256 B 13.6 vs 4.7, 1 KiB 41 vs 5.8) and
 * within noise for Keccak (+-2 % up to 256 B, 5 % slower at 1 KiB), so cached + maintenance wins everywhere: 0 = never use the alias. */
#define PQ_SMALL_UNCACHED_BYTES_KR260_COMBINED 0UL

/* Measured on the KR260 combined design (the KR260 tuning runs in docs/hw_runs/). 0 = not set for the preset: the model defaults apply.
 *   WAKE_US        sleep + interrupt + wake of one job (tools/wakelat part B, 65536 B job): the poll-window strategies' wake cost
 *   REG_READ_NS    one AXI-Lite register read through /dev/mem (tools/wakelat part C); information for the per-call floor
 *   MODEL_*        poll_model.h constants fitted to the DMA "wait" time of PQ_DMA_PROFILE at 16 KiB and 64 KiB (AES), and to the
 *                  Keccak call time at 16 KiB and 64 KiB minus the measured copy and cache-maintenance slope (Keccak) */
/* Default poll-window strategy of kr260_combined (rule b of the KR260 tuning runs in docs/hw_runs/: the only strategy inside the latency limit
 * in every size range; no strategy lowers the CPU per call within the limit, the ones that do cost 23-24 % latency at 64 KiB). */
#define PQ_POLL_MODE_KR260_COMBINED             "poll"
#define PQ_WAKE_US_KR260_COMBINED               54.0
#define PQ_REG_READ_NS_KR260_COMBINED           233UL
#define PQ_MODEL_AES_CYCLES_KR260_COMBINED      1.5
#define PQ_MODEL_AES_SETUP_US_KR260_COMBINED    2.2
#define PQ_MODEL_KECCAK_CYCLES_KR260_COMBINED   28.0

/* ---- Hardware queue settings (bounded wait when an engine is busy; hal/hw_queue.h): the ONE place to edit ----------------------
 * Per preset and engine, plain "#define PQ_HWQ_<PRESET>_<AES|KECCAK>_<NAME> <number>" lines. tools/calibrate_thresholds.py reads a
 * benchmark summary.csv and rewrites exactly these lines (--apply, or a patch with --patch-out), against the PRIMARY
 * (unaccelerated) software row. Meaning of the values: hw_queue_types.h (pq_hwq_cfg_t). HW_* = 0 = NOT calibrated: that engine
 * keeps the old behaviour (busy = software at once). Set PQ_HW_QUEUE=0 to force the old behaviour everywhere. */
#define PQ_HWQ_KR260_AES_MIN_BYTES              0UL
#define PQ_HWQ_KR260_AES_HW_FIXED_NS            0UL
#define PQ_HWQ_KR260_AES_HW_NS_PER_KIB          0UL
#define PQ_HWQ_KR260_AES_SW_FIXED_NS            0UL
#define PQ_HWQ_KR260_AES_SW_NS_PER_KIB          0UL
#define PQ_HWQ_KR260_AES_MAX_WAIT_US            0UL
#define PQ_HWQ_KR260_KECCAK_MIN_BYTES           0UL
#define PQ_HWQ_KR260_KECCAK_HW_FIXED_NS         0UL
#define PQ_HWQ_KR260_KECCAK_HW_NS_PER_KIB       0UL
#define PQ_HWQ_KR260_KECCAK_SW_FIXED_NS         0UL
#define PQ_HWQ_KR260_KECCAK_SW_NS_PER_KIB       0UL
#define PQ_HWQ_KR260_KECCAK_MAX_WAIT_US         0UL
#define PQ_HWQ_KR260_COMBINED_AES_MIN_BYTES     64UL
#define PQ_HWQ_KR260_COMBINED_AES_HW_FIXED_NS   5010UL
#define PQ_HWQ_KR260_COMBINED_AES_HW_NS_PER_KIB 1657UL
#define PQ_HWQ_KR260_COMBINED_AES_SW_FIXED_NS   2475UL
#define PQ_HWQ_KR260_COMBINED_AES_SW_NS_PER_KIB 40870UL
#define PQ_HWQ_KR260_COMBINED_AES_MAX_WAIT_US   2000UL
#define PQ_HWQ_KR260_COMBINED_KECCAK_MIN_BYTES     288UL
#define PQ_HWQ_KR260_COMBINED_KECCAK_HW_FIXED_NS   3598UL
#define PQ_HWQ_KR260_COMBINED_KECCAK_HW_NS_PER_KIB 1094UL
#define PQ_HWQ_KR260_COMBINED_KECCAK_SW_FIXED_NS   1265UL
#define PQ_HWQ_KR260_COMBINED_KECCAK_SW_NS_PER_KIB 12516UL
#define PQ_HWQ_KR260_COMBINED_KECCAK_MAX_WAIT_US   2000UL
#define PQ_HWQ_PYNQZ2_AES_MIN_BYTES             208UL
#define PQ_HWQ_PYNQZ2_AES_HW_FIXED_NS           24096UL
#define PQ_HWQ_PYNQZ2_AES_HW_NS_PER_KIB         7316UL
#define PQ_HWQ_PYNQZ2_AES_SW_FIXED_NS           7536UL
#define PQ_HWQ_PYNQZ2_AES_SW_NS_PER_KIB         95910UL
#define PQ_HWQ_PYNQZ2_AES_MAX_WAIT_US           2000UL
#define PQ_HWQ_PYNQZ2_KECCAK_MIN_BYTES          0UL
#define PQ_HWQ_PYNQZ2_KECCAK_HW_FIXED_NS        15314UL
#define PQ_HWQ_PYNQZ2_KECCAK_HW_NS_PER_KIB      15923UL
#define PQ_HWQ_PYNQZ2_KECCAK_SW_FIXED_NS        12986UL
#define PQ_HWQ_PYNQZ2_KECCAK_SW_NS_PER_KIB      129059UL
#define PQ_HWQ_PYNQZ2_KECCAK_MAX_WAIT_US        2000UL
#define PQ_HWQ_CFG(P, E) { PQ_HWQ_##P##_##E##_MIN_BYTES, PQ_HWQ_##P##_##E##_HW_FIXED_NS, PQ_HWQ_##P##_##E##_HW_NS_PER_KIB, \
                           PQ_HWQ_##P##_##E##_SW_FIXED_NS, PQ_HWQ_##P##_##E##_SW_NS_PER_KIB, PQ_HWQ_##P##_##E##_MAX_WAIT_US }

/* Size below which hal/keccak serves a message in software on the kr260_combined preset. Set to the measured Keccak crossover
 * (288 B, tools/calibrate_thresholds.py on docs/hw_runs/2026-11-24_kr260_bench, lifetime lock + memory poll on; was 256 B, a hand-set
 * break-even, and 608 B before that; the same number as PQ_HWQ_KR260_COMBINED_KECCAK_MIN_BYTES, so the two cut-offs agree).
 * KECCAK_MIN_HW_BYTES=N overrides it at run time. */
#define PQ_KECCAK_MIN_HW_BYTES_KR260_COMBINED 288UL

/* Uncached AES DMA buffer copy mode of the pynqz2 preset: 1 = memcpy/memset (fast), 0 = 32-bit word-wise (audit F2). Only the PYNQ-Z2 (armv7: u-dma-buf
 * sync_mode 2 = pgprot_writecombine = Normal non-cacheable memory, where memcpy cannot fault) has it on; the KR260 presets keep the word-wise copy. */
#define PQ_DMA_FAST_COPY_PYNQZ2 1

typedef struct {
    const char   *name;            /* "kr260", "pynqz2" */
    unsigned long aes_base;        /* AES-GCM core, AXI-Lite */
    unsigned long dma_base;        /* AXI DMA of the AES design (S_AXI_LITE) */
    const char   *aes_udmabuf;     /* u-dma-buf device of the AES design */
    const char   *keccak_udmabuf;  /* u-dma-buf device of the Keccak design */
    int           dma_addr_bits;   /* 32 or 64: the DMA is built with that address width; at 32
                                    * there are no *_MSB registers and the HAL must not write them */
    unsigned      fclk0_mhz;       /* expected PL clock fclk0 (checked by the loader, informational here) */
    unsigned long keccak_dma_base; /* AXI DMA of the Keccak design; 0 = UNSET (no Keccak hardware on this board yet) */
    unsigned long keccak_ip_base;  /* keccak_0 AXI-Lite; 0 = UNSET */
    const char   *aes_uio;         /* name of the AES DMA interrupt device in /sys/class/uio/uioN/name; NULL = none */
    const char   *keccak_uio;      /* same for the Keccak DMA (a combined bitstream has one UIO device per engine) */
    int           aes_irq_chan;    /* DMA channel whose IOC interrupt the UIO device carries: 0 = S2MM (output complete), 1 = MM2S */
    int           keccak_irq_chan;
    const char   *aes_core_uio;    /* register-window UIO nodes of a combined bitstream (informational: the HAL maps registers
                                    * through /dev/mem and does not open these); NULL = the preset has none */
    const char   *keccak_core_uio;
    unsigned long aes_clk_hz;      /* expected AES clock (see the PQ_CLK_* block above), Hz */
    unsigned long keccak_clk_hz;   /* expected Keccak clock, Hz */
    int           id_check_warn_default;   /* 1 = PQ_ID_CHECK defaults to warn on this preset (both engines), 0 = off; an explicit
                                            * PQ_ID_CHECK=off|warn always wins. Warn-only either way: it never refuses to open. */
    int           combined;        /* 1 = the preset is for a combined AES+Keccak bitstream (both engines in the PL at once, nothing to swap) */
    int           keccak_dma_cached_default; /* 1 = the Keccak DMA buffer is mapped cacheable (cache clean / invalidate through the u-dma-buf sync
                                              * attributes, memcpy copies) unless KECCAK_DMA_CACHED says otherwise; 0 = uncached write-combine, as always */
    unsigned long small_uncached_below_bytes; /* cached DMA mode only: a message shorter than this goes through the UNCACHED alias of the DMA buffer,
                                              * so it needs no cache maintenance at all (hal/pq_percall.h). 0 = never. PLACEHOLDER, to be calibrated. */
    unsigned long keccak_min_hw_bytes;       /* messages shorter than this go to software (hal/keccak); 0 = every message may use the FPGA.
                                              * KECCAK_MIN_HW_BYTES overrides it, "0" included. */
    pq_hwq_cfg_t  aes_q;           /* hardware queue settings per engine (PQ_HWQ_* above); all zero = not calibrated */
    pq_hwq_cfg_t  keccak_q;
    double        wake_us;         /* measured sleep+wake cost, PQ_WAKE_US env overrides; 0 = pollwin.h default */
    unsigned long reg_read_ns;     /* measured AXI-Lite read, information only; 0 = not measured */
    double        model_aes_cycles, model_aes_setup_us, model_keccak_cycles;   /* fitted poll_model.h constants; 0 = model default */
    const char   *poll_mode;       /* default PQ_POLL_MODE of the preset (the env var wins); NULL = fixed, as always */
    int           single_owner_default;    /* 1 = this process is the engines' only user BY DEFAULT: it takes each engine's lock file once, for its whole life
                                            * (hal/pq_percall.h, "lifetime lock"); another process then runs that engine in software. PQ_SINGLE_OWNER=0|1 wins. */
    int           keccak_mempoll_default;  /* 1 = Keccak result marker polled in memory by default (PQ_KECCAK_MEMPOLL=0|1 wins) */
    int           dma_fast_copy_default;   /* UNCACHED AES DMA buffer only: 1 = copy with memcpy/memset (hal/dma_buf.h pq_dmabuf_*_fast), 0 = one aligned
                                            * 32-bit access per word (audit F2, the default everywhere else). AES_GCM_DMA_COPY=fast|word wins. Cached mode
                                            * always uses memcpy and ignores this. */
} pq_board_t;

/* KR260 = the default; every value is what the HAL used before this file existed.
 * fclk0: 100 MHz is the AES design's clock (the Keccak design runs at 250 MHz in its own
 * bitstream). Keccak buffer: udmabuf0 as in hal/keccak (the combined design moves it to udmabuf1). */
static const pq_board_t PQ_BOARD_KR260  = { "kr260",  0xA0000000UL, 0xA0010000UL, "udmabuf0", "udmabuf0", 64, 100,
                                          /* Keccak: the values hal/keccak/keccak_regs.h always had (KECCAK_*_BASE_DEFAULT) */
                                          0xA0000000UL, 0xA0010000UL,
                                          /* UIO names the .dtbo must give its interrupt nodes (linux,uio-name); S2MM interrupt */
                                          "aes_dma", "keccak_dma", 0, 0,
                                          NULL, NULL, PQ_CLK_KR260_AES_HZ, PQ_CLK_KR260_KECCAK_HZ, 0 /* single design: ID check off by default, as always */, 0,
                                          0 /* Keccak buffer uncached, as always */, 0, 0 /* no size threshold, as always */,
                                          PQ_HWQ_CFG(KR260, AES), PQ_HWQ_CFG(KR260, KECCAK) };
/* KR260 COMBINED (AES + Keccak in one bitstream; B's address editor): AES core 0xA0000000, AES DMA 0xA0010000,
 * Keccak DMA 0xA0020000, Keccak core 0xA0030000, 64-bit DMAs. The Keccak buffer moves to udmabuf1 (as noted above).
 * UIO: aes_dma / keccak_dma carry the S2MM interrupts, aes_core / keccak_core the register windows. The single-design
 * "kr260" preset above is unchanged and stays the default. */
static const pq_board_t PQ_BOARD_KR260_COMBINED = { "kr260_combined", 0xA0000000UL, 0xA0010000UL, "udmabuf0", "udmabuf1", 64, 100,
                                          0xA0020000UL, 0xA0030000UL,
                                          "aes_dma", "keccak_dma", 0, 0,
                                          "aes_core", "keccak_core", PQ_CLK_KR260_COMBINED_AES_HZ, PQ_CLK_KR260_COMBINED_KECCAK_HZ, 1 /* combined: ID check warns by default */, 1,
                                          1 /* Keccak buffer cached by default (validated on this preset) */,
                                          PQ_SMALL_UNCACHED_BYTES_KR260_COMBINED, PQ_KECCAK_MIN_HW_BYTES_KR260_COMBINED,
                                          PQ_HWQ_CFG(KR260_COMBINED, AES), PQ_HWQ_CFG(KR260_COMBINED, KECCAK),
                                          PQ_WAKE_US_KR260_COMBINED, PQ_REG_READ_NS_KR260_COMBINED,
                                          PQ_MODEL_AES_CYCLES_KR260_COMBINED, PQ_MODEL_AES_SETUP_US_KR260_COMBINED, PQ_MODEL_KECCAK_CYCLES_KR260_COMBINED,
                                          PQ_POLL_MODE_KR260_COMBINED,
                                          1 /* lifetime lock + single-owner fast path ON by default (the KR260 tuning runs in docs/hw_runs/) */, 1 /* Keccak memory poll ON */ };
/* PYNQ-Z2 COMBINED (the old AES-only bitstream, core 0x40000000 / DMA 0x40400000, is retired): AES core 0x43C00000,
 * Keccak core 0x43C10000, AES DMA 0x40400000, Keccak DMA 0x40410000; 32-bit DMAs (no *_MSB registers), udmabuf0 (AES,
 * 1 MiB), udmabuf1 (Keccak), fclk0 100 MHz. UIO as on the KR260 combined preset. */
static const pq_board_t PQ_BOARD_PYNQZ2 = { "pynqz2", 0x43C00000UL, 0x40400000UL, "udmabuf0", "udmabuf1", 32, 100,
                                          0x40410000UL, 0x43C10000UL,
                                          "aes_dma", "keccak_dma", 0, 0,
                                          "aes_core", "keccak_core", PQ_CLK_PYNQZ2_AES_HZ, PQ_CLK_PYNQZ2_KECCAK_HZ, 1 /* combined: ID check warns by default */, 1,
                                          0 /* Keccak buffer uncached unless KECCAK_DMA_CACHED=1 */, 0, 0 /* no size threshold yet */,
                                          PQ_HWQ_CFG(PYNQZ2, AES), PQ_HWQ_CFG(PYNQZ2, KECCAK),
                                          0.0, 0, 0.0, 0.0, 0.0, NULL, 0, 0,
                                          PQ_DMA_FAST_COPY_PYNQZ2 /* uncached AES buffer copied with memcpy: armv7 write-combine = Normal memory, 5.6x faster (docs/hw_runs/2026-11-24_pynqz2_dma-copy) */ };

/* The selection lives in one weak symbol, so every translation unit that includes this header
 * (aes_gcm_hw.c, aes_gcm_dma.c, ...) shares it after linking. */
__attribute__((weak)) _Atomic(const pq_board_t *) pq_board_selected;
__attribute__((weak)) _Atomic int pq_board_env_bad;     /* PQ_BOARD was set to an unknown name */
__attribute__((weak)) _Atomic int pq_id_warned;         /* the ID warning was printed */
__attribute__((weak)) _Atomic int pq_kid_warned;        /* the Keccak ID warning was printed */

static inline const pq_board_t *pq_board_find(const char *name)
{
    if (!name || !*name) return &PQ_BOARD_KR260;
    if (strcmp(name, PQ_BOARD_KR260.name) == 0)  return &PQ_BOARD_KR260;
    if (strcmp(name, PQ_BOARD_PYNQZ2.name) == 0) return &PQ_BOARD_PYNQZ2;
    if (strcmp(name, PQ_BOARD_KR260_COMBINED.name) == 0) return &PQ_BOARD_KR260_COMBINED;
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
            fprintf(stderr, "hal: PQ_BOARD=\"%s\" is not a known board (kr260, kr260_combined, pynqz2): hardware backends refused\n", e);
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

/* 1 if a clock reading is within PQ_CLK_TOLERANCE_PPM of the expected value; 0 if not (also when expected is 0 = unset,
 * or the reading is 0 = unreadable). */
static inline int pq_clock_ok(unsigned long expected_hz, unsigned long read_hz)
{
    if (!expected_hz || !read_hz) return 0;
    unsigned long long diff = read_hz > expected_hz ? read_hz - expected_hz : expected_hz - read_hz;
    return diff * 1000000ULL <= (unsigned long long)expected_hz * PQ_CLK_TOLERANCE_PPM;
}
/* Both clocks of board `b` against the readings: bit 0 = AES clock wrong, bit 1 = Keccak clock wrong; 0 = both fine. */
static inline int pq_clocks_check(const pq_board_t *b, unsigned long aes_read_hz, unsigned long keccak_read_hz)
{
    if (!b) return 3;
    return (pq_clock_ok(b->aes_clk_hz, aes_read_hz) ? 0 : 1) | (pq_clock_ok(b->keccak_clk_hz, keccak_read_hz) ? 0 : 2);
}

/* AES DMA buffer name: AES_GCM_UDMABUF if set, else the board's. */
static inline const char *pq_aes_udmabuf(const pq_board_t *b)
{
    const char *e = getenv("AES_GCM_UDMABUF");
    return (e && *e) ? e : b->aes_udmabuf;
}

/* ---- Keccak register bases ----
 * Parse one address override: hex or decimal, fully consumed, non-zero, 4 KB aligned (mmap needs a page). */
static inline int pq_parse_addr(const char *s, unsigned long *out)
{
    if (!s || *s < '0' || *s > '9') return -1;      /* no sign, no leading blank: strtoul would wrap "-4096" */
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &end, 0);
    if (errno != 0 || end == s || *end != '\0' || v == 0 || (v & 0xFFFul) != 0) return -1;
    *out = v;
    return 0;
}

/* The Keccak DMA and IP bases for board `b`: the board's preset, each replaced by its env override when set.
 * 0 = ok. -1 = refused, with a one-line reason in `why`: unknown board, a bad override, no addresses for this
 * board (unset preset and not both overrides given), or overlapping windows. Never invents an address. */
static inline int pq_keccak_bases(const pq_board_t *b, unsigned long *dma, unsigned long *ip, char *why, size_t n)
{
    const char *ed = getenv("KECCAK_DMA_BASE"), *ei = getenv("KECCAK_IP_BASE");
    unsigned long d, i;
    if (!b) { snprintf(why, n, "PQ_BOARD is not a known board (kr260, kr260_combined, pynqz2): Keccak hardware refused"); return -1; }
    d = b->keccak_dma_base; i = b->keccak_ip_base;
    if (ed && *ed && pq_parse_addr(ed, &d) != 0) {
        snprintf(why, n, "KECCAK_DMA_BASE=\"%s\" is not a valid address (hex or decimal, non-zero, 4 KB aligned): Keccak hardware refused", ed);
        return -1;
    }
    if (ei && *ei && pq_parse_addr(ei, &i) != 0) {
        snprintf(why, n, "KECCAK_IP_BASE=\"%s\" is not a valid address (hex or decimal, non-zero, 4 KB aligned): Keccak hardware refused", ei);
        return -1;
    }
    if (!d || !i) {
        snprintf(why, n, "no Keccak addresses for %s (not set in the board config; set both KECCAK_DMA_BASE and KECCAK_IP_BASE "
                         "once the bitstream's addresses are known): Keccak hardware refused", b->name);
        return -1;
    }
    unsigned long gap = d > i ? d - i : i - d;
    if (gap < 0x10000ul) {                      /* the driver maps a 64 KB window at each base */
        snprintf(why, n, "Keccak DMA base %#lx and IP base %#lx overlap (64 KB windows): Keccak hardware refused", d, i);
        return -1;
    }
    *dma = d; *ip = i;
    return 0;
}

/* Keccak DMA buffer name: KECCAK_UDMABUF if set, else the board's. */
static inline const char *pq_keccak_udmabuf(const pq_board_t *b)
{
    const char *e = getenv("KECCAK_UDMABUF");
    return (e && *e) ? e : b->keccak_udmabuf;
}

/* UIO device name for an engine's DMA interrupt: AES_GCM_UIO / KECCAK_UIO if set, else the board's (may be NULL). */
static inline const char *pq_aes_uio(const pq_board_t *b)
{
    const char *e = getenv("AES_GCM_UIO");
    return (e && *e) ? e : (b ? b->aes_uio : NULL);
}
static inline const char *pq_keccak_uio(const pq_board_t *b)
{
    const char *e = getenv("KECCAK_UIO");
    return (e && *e) ? e : (b ? b->keccak_uio : NULL);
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

/* ---- Keccak core ID register (hal/keccak/keccak_regs.h KECCAK_REG_ID): same classes and same warn-only rule as AES ---- */
#define PQ_KECCAK_ID_VALUE 0x4B454343u         /* "KECC"; keccak_hw.c asserts this equals KECCAK_ID_VALUE */
static inline pq_id_class_t pq_keccak_id_classify(uint32_t id)
{
    if (id == PQ_KECCAK_ID_VALUE) return PQ_ID_MATCH;
    if (id == 0x4343454Bu) return PQ_ID_BYTESWAPPED;      /* "CCEK" */
    if (id == 0u || id == 0xFFFFFFFFu) return PQ_ID_ABSENT;
    return PQ_ID_UNKNOWN;
}

/* 0 = off, 1 = warn. An explicit PQ_ID_CHECK=off|warn wins, in both directions. Unset or empty: the selected preset's default
 * (board_config id_check_warn_default: warn on pynqz2 and kr260_combined, off on kr260 and pc; off if the board is unknown).
 * Anything else: ignored, with a note, and the preset default applies. Warn-only: no caller refuses or changes behaviour. */
static inline int pq_id_check_mode(void)
{
    const char *e = getenv("PQ_ID_CHECK");
    if (e && *e) {
        if (strcmp(e, "off") == 0) return 0;
        if (strcmp(e, "warn") == 0) return 1;
        fprintf(stderr, "hal: ignoring PQ_ID_CHECK=\"%s\" (off|warn), the preset's default applies\n", e);
    }
    const pq_board_t *b = pq_board_get();
    return b ? b->id_check_warn_default : 0;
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

/* Classify and (once per process) warn, like pq_aes_id_report. Never fails; returns the class. The caller decides whether to
 * call it (PQ_ID_CHECK=warn); the class is used for gating the soft reset either way. */
static inline pq_id_class_t pq_keccak_id_report(uint32_t id, uint32_t version)
{
    pq_id_class_t c = pq_keccak_id_classify(id);
    if (c != PQ_ID_MATCH && !atomic_exchange(&pq_kid_warned, 1))
        fprintf(stderr, "hal: Keccak core ID register reads 0x%08x (expected \"KECC\" 0x4b454343)%s - continuing (warn-only), core soft reset will not be used\n", id,
                c == PQ_ID_ABSENT ? ": no ID register in this bitstream?" :
                c == PQ_ID_BYTESWAPPED ? ": looks byte-swapped" : "");
    (void)version;
    return c;
}

#endif /* BOARD_CONFIG_H */

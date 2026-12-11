#pragma once
/*
 * hal/aes_gcm_dma.h
 * DMA backend for the AES-GCM accelerator (stream mode + Xilinx AXI DMA 7.1,
 * simple mode). Same contract as hal_aes_gcm_hw_encrypt/decrypt:
 *   encrypt: ct_out = ciphertext || 16-byte tag, *ct_len_out = pt_len + 16
 *   decrypt: ct = ciphertext || tag; plaintext is written to pt_out only if
 *            the tag matches (CRYPTO_ERR_AUTH otherwise).
 * Returns CRYPTO_ERR_UNSUPPORTED if the request does not fit the DMA buffer.
 *
 * Board setup (see docs/hardware/aes_gcm_dma_design.md):
 *   - AXI DMA S_AXI_LITE at the board's dma_base (board_config.h; Vivado Address Editor)
 *   - u-dma-buf device /dev/<board's aes_udmabuf, default udmabuf0; env AES_GCM_UDMABUF overrides>
 *     (contiguous, mapped uncached via O_SYNC)
 *   - board = PQ_BOARD=kr260|pynqz2 (default kr260); the 32-bit DMA of the PYNQ-Z2 has no *_MSB registers
 */
#include "hal.h"
#include "dma_irq.h"
#include "dma_prof.h"


/* AES-256-GCM encrypt on the FPGA through the DMA path. */
int hal_aes_gcm_dma_encrypt(session_ctx_t *ctx,
                            const uint8_t *pt,  size_t pt_len,
                            const uint8_t *ad,  size_t ad_len,
                            uint8_t *ct_out,   size_t *ct_len_out);

/* AES-256-GCM decrypt on the FPGA through the DMA path. */
int hal_aes_gcm_dma_decrypt(session_ctx_t *ctx,
                            const uint8_t *ct,  size_t ct_len,
                            const uint8_t *ad,  size_t ad_len,
                            uint8_t *pt_out,   size_t *pt_len_out);

/* Initialise (or check) the DMA backend without running an operation: maps the register
 * windows and the buffer on first use. CRYPTO_OK = usable, CRYPTO_ERR_BACKEND otherwise
 * (no /dev/udmabuf0, sync_mode not 2, mapping failure). Used by hal.c to choose AXI-Lite
 * or DMA; safe to call repeatedly and from several threads. */
int hal_aes_gcm_dma_init(void);

/* 1 = the DMA backend uses the cached buffer mode (AES_GCM_DMA_CACHED, default on kr260_combined), 0 = uncached or not
 * initialised. Initialises the backend if needed (as hal_aes_gcm_dma_init). hal.c uses it to pick the default AXI-Lite/DMA
 * threshold after the first successful DMA probe. */
int hal_aes_gcm_dma_cached(void);

/* Per-call cost counters of the DMA backend, always on: register writes / reads (status polls included) and cache maintenance as system
 * calls (u-dma-buf sync_for_*) / as user-space instructions. For the access-count test and the board script (docs/hardware/PERCALL_OVERHEAD.md). */
typedef struct { unsigned long reg_wr, reg_rd, sync_sys, sync_user; } hal_aes_counts_t;
/* Copy out the AES DMA call counters. */
void hal_aes_gcm_dma_counts_get(hal_aes_counts_t *out);
/* Reset the AES DMA call counters. */
void hal_aes_gcm_dma_counts_reset(void);

/* Forget what the DMA backend believes the AXI DMA registers hold (the register shadow of single-owner mode, hal/pq_percall.h). Called by
 * hal.c on a failure and on a re-probe; harmless at any time. Only with the HAL hardware lock held. */
void hal_aes_gcm_dma_shadow_invalidate(void);

/* Unmap the register windows and the buffer and close the descriptors; the next call sets them up
 * again. Only with the HAL hardware lock held (hal.c: bitstream switching). */
void hal_aes_gcm_dma_unmap(void);

/* Interrupt-driven completion (opt-in, polling stays the default; hal/dma_irq.h, hal.c AES_GCM_DMA_IRQ=1).
 * Same contract as hal_aes_gcm_dma_encrypt/decrypt, but IOC_IrqEn is set on the S2MM channel and the wait is a short
 * poll (50 us) followed by a sleep on the AES DMA's UIO device (board config aes_uio, env AES_GCM_UIO, found by name).
 *   - interrupt missed but the job done at the timeout: counted (stats.missed), result correct
 *   - nothing completes within the (job-size scaled) timeout: CRYPTO_ERR_BACKEND, like the polling path
 *   - no such UIO device: CRYPTO_ERR_UNSUPPORTED (reason: hal_aes_gcm_dma_irq_why()) */
int hal_aes_gcm_dma_irq_encrypt(session_ctx_t *ctx,
                                const uint8_t *pt,  size_t pt_len,
                                const uint8_t *ad,  size_t ad_len,
                                uint8_t *ct_out,   size_t *ct_len_out);
/* AES-256-GCM decrypt on the FPGA, waiting for completion by interrupt. */
int hal_aes_gcm_dma_irq_decrypt(session_ctx_t *ctx,
                                const uint8_t *ct,  size_t ct_len,
                                const uint8_t *ad,  size_t ad_len,
                                uint8_t *pt_out,   size_t *pt_len_out);
int         hal_aes_gcm_dma_irq_available(void);   /* UIO device attached and the DMA usable */
const char *hal_aes_gcm_dma_irq_why(void);         /* why not, when unavailable */
void        hal_aes_gcm_dma_irq_get_stats(dma_irq_stats_t *out);
/* Tests: use this fd as the UIO device (-1: look it up by name); poll_us (-1 keeps the default), floor_ms /
 * bytes_per_ms (0 keeps the default) shorten the waits; hook = dma_irq_t test hook (may be NULL). */
void        hal_aes_gcm_dma_irq_reset_for_test(int fd, unsigned poll_us, unsigned floor_ms, unsigned bytes_per_ms,
                                               void (*hook)(void *, int), void *hook_arg);
/* Register accesses refused by the offset check in aes_gcm_dma.c (bad offset: nothing read or written; hal/reg_guard.h). */
unsigned long hal_aes_gcm_dma_reg_bad_count(void);

/* Poll-window strategy of the interrupt path (hal/pollwin.h): "fixed" (default) wakecost predict sleeppoll adaptive poll irq.
 * Environment: PQ_POLL_MODE, PQ_WAKE_US, PQ_POLL_SLACK. This sets it from code. wake_us < 0 keeps the current value. 0 = ok. */
int hal_aes_gcm_dma_irq_set_mode(const char *mode, double wake_us);

/* Per-call timing breakdown (PQ_DMA_PROFILE=1, hal/dma_prof.h): totals since the last reset; printed at exit when enabled. */
int  hal_aes_gcm_dma_profile_enabled(void);
/* Copy out the AES DMA timing profile. */
void hal_aes_gcm_dma_profile_get(pq_dma_prof_t *out);
/* Reset the AES DMA timing profile. */
void hal_aes_gcm_dma_profile_reset(void);
void hal_aes_gcm_dma_opts_reload_for_test(void);   /* tests: re-read PQ_DMA_OPT / PQ_DMA_PROFILE */

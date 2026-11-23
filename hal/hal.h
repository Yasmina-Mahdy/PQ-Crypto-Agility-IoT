#pragma once
#include <stdint.h>
#include <stddef.h>

/*
 * Adjust this path to match your project structure.
 * crypto_api.c uses "session-management/session_ctx.h"
 * so from hal/ the path is:
 */
#include "../session-management/session_ctx.h"
#include "hw_queue_types.h"

/* Return codes — must match crypto_api.h */
#ifndef CRYPTO_OK
#define CRYPTO_OK               0
#define CRYPTO_ERR_GENERAL     -1
#define CRYPTO_ERR_INVALID     -2
#define CRYPTO_ERR_AUTH        -3
#define CRYPTO_ERR_BACKEND     -4
#define CRYPTO_ERR_UNSUPPORTED -5
#endif

/* ================================================================
 * Public HAL interface — this is what the Crypto API calls.
 * Team C never calls libsodium or register writes directly.
 *
 * ct_out for encrypt: caller allocates pt_len + 16 bytes
 *   (libsodium appends 16-byte tag to ciphertext)
 * pt_out for decrypt: caller allocates ct_len - 16 bytes
 * ================================================================ */
int hal_aes_gcm_encrypt(session_ctx_t *ctx,
                         const uint8_t *pt,  size_t pt_len,
                         const uint8_t *ad,  size_t ad_len,
                         uint8_t *ct_out,   size_t *ct_len_out);

int hal_aes_gcm_decrypt(session_ctx_t *ctx,
                         const uint8_t *ct,  size_t ct_len,
                         const uint8_t *ad,  size_t ad_len,
                         uint8_t *pt_out,   size_t *pt_len_out);

/* ================================================================
 * Internal SW/HW functions — not for Team C.
 * hal.c routes to these based on ctx->backend.
 * ================================================================ */
int hal_aes_gcm_sw_encrypt(session_ctx_t *ctx,
                             const uint8_t *pt,  size_t pt_len,
                             const uint8_t *ad,  size_t ad_len,
                             uint8_t *ct_out,   size_t *ct_len_out);

int hal_aes_gcm_sw_decrypt(session_ctx_t *ctx,
                             const uint8_t *ct,  size_t ct_len,
                             const uint8_t *ad,  size_t ad_len,
                             uint8_t *pt_out,   size_t *pt_len_out);

/* Software AES-GCM (aes_gcm_sw.c): OpenSSL whenever it is compiled in (-DHAL_SW_AES_OPENSSL), run with the CPU
 * AES/PMULL/SHA instructions masked (sw_baseline.h); libsodium only in a build without OpenSSL.
 * hal_sw_aes_backend_name(): "openssl", "libsodium" or "none" (neither usable).
 * hal_sw_aes_force_libsodium_for_test(1): unit tests only, use libsodium's AES-GCM (the reference) instead of
 * OpenSSL (no-op when OpenSSL is not compiled in or libsodium's AES is unavailable). Not thread-safe. */
const char *hal_sw_aes_backend_name(void);
int  hal_sw_aes_openssl_compiled(void);
void hal_sw_aes_force_libsodium_for_test(int on);

int hal_aes_gcm_hw_encrypt(session_ctx_t *ctx,
                             const uint8_t *pt,  size_t pt_len,
                             const uint8_t *ad,  size_t ad_len,
                             uint8_t *ct_out,   size_t *ct_len_out);

int hal_aes_gcm_hw_decrypt(session_ctx_t *ctx,
                             const uint8_t *ct,  size_t ct_len,
                             const uint8_t *ad,  size_t ad_len,
                             uint8_t *pt_out,   size_t *pt_len_out);

/* ================================================================
 * Bitstream switching (hal/fpga_personality.c). The AES-GCM and Keccak designs are separate
 * bitstreams at overlapping addresses: AES-GCM register writes while the Keccak design is loaded
 * would program its DMA engine. So the AES hardware is used only while it is "attached":
 *   hal_aes_gcm_hw_detach_locked()  stop using it and drop every mapping. The caller holds the
 *                                   hardware lock (hal_hw_lock_try), so no call is using it; from
 *                                   then on BACKEND_HW calls are served in software.
 *   hal_aes_gcm_hw_probe()          known-answer test: both hardware paths (AXI-Lite and, when the
 *                                   DMA buffer exists, DMA) must produce what the software backend
 *                                   produces. CRYPTO_OK attaches the hardware (and clears an earlier
 *                                   hardware failure); anything else leaves it detached. Takes the
 *                                   hardware lock itself (waits up to ~1 s for it).
 *   hal_aes_gcm_hw_attached()       1 while BACKEND_HW calls may use the hardware.
 * A process that never calls these keeps the old behaviour (attached from the start).
 * ================================================================ */
void hal_aes_gcm_hw_detach_locked(void);
int  hal_aes_gcm_hw_probe(void);
unsigned long hal_aes_gcm_hw_reg_bad_count(void);   /* AXI-Lite register accesses refused by the offset check (nothing read or written) */
int  hal_aes_gcm_hw_attached(void);
void hal_aes_gcm_hw_unmap(void);         /* aes_gcm_hw.c: drop the AXI-Lite mapping (lock held) */

/* ================================================================
 * Test hook (unit tests only).
 * hal.c serialises the hardware backend with a mutex: when it is already in use
 * the call falls back to the SW backend instead of waiting. This hook lets a test
 * substitute the function that stands in for the HW backend (e.g. the SW backend,
 * so nothing opens /dev/mem). Pass NULL, NULL to restore the real HW backend.
 * Not thread-safe: call it before any concurrent use.
 * ================================================================ */
typedef int (*hal_hw_encrypt_fn)(session_ctx_t *ctx, const uint8_t *pt, size_t pt_len,
                                 const uint8_t *ad, size_t ad_len, uint8_t *ct_out, size_t *ct_len_out);
typedef int (*hal_hw_decrypt_fn)(session_ctx_t *ctx, const uint8_t *ct, size_t ct_len,
                                 const uint8_t *ad, size_t ad_len, uint8_t *pt_out, size_t *pt_len_out);
void hal_set_hw_backend_for_test(hal_hw_encrypt_fn enc, hal_hw_decrypt_fn dec);

/* Full test hook: stand-ins for BOTH hardware paths (AXI-Lite and DMA) and for the
 * DMA initialisation probe (return CRYPTO_OK = available, anything else = DMA is
 * unavailable and the call falls back to AXI-Lite). A NULL argument restores that
 * part to the real backend. Also re-reads AES_GCM_DMA_MIN_BYTES and clears the
 * cached DMA probe result. hal_set_hw_backend_for_test() above replaces the
 * AXI-Lite path only and marks DMA unavailable. */
typedef int (*hal_dma_init_fn)(void);
void hal_set_hw_backends_for_test(hal_hw_encrypt_fn axi_enc, hal_hw_decrypt_fn axi_dec,
                                  hal_hw_encrypt_fn dma_enc, hal_hw_decrypt_fn dma_dec,
                                  hal_dma_init_fn dma_init);

/* Re-probe after a hardware failure (see hal.c): test hooks. hal_set_clock_for_test replaces the monotonic
 * millisecond clock the backoff uses (NULL restores the real one); hal_reprobe_count() = probes attempted. */
void     hal_set_clock_for_test(uint64_t (*now_ms)(void));
unsigned hal_reprobe_count(void);

/* ================================================================
 * Hardware lock shared by every user of the accelerator's register file and DMA buffer: an in-process mutex
 * (trylock) followed by flock(LOCK_EX|LOCK_NB) on /run/aes_gcm_hw.lock (env AES_GCM_LOCKFILE overrides). Never
 * blocks. hal_aes_gcm_encrypt/decrypt use it for every BACKEND_HW call; raw-register tools may call it too.
 *   hal_hw_lock_try() returns 0 when the lock is held (release with hal_hw_unlock(), same thread), else
 *   HAL_LOCK_BUSY_THREAD (another thread of this process), HAL_LOCK_BUSY_PROC (another process), or
 *   HAL_LOCK_UNAVAIL (lock file cannot be opened/locked; logged once). The caller must not touch the hardware.
 * ================================================================ */
enum { HAL_LOCK_BUSY_THREAD = 1, HAL_LOCK_BUSY_PROC = 2, HAL_LOCK_UNAVAIL = 3 };
int  hal_hw_lock_try(void);
void hal_hw_unlock(void);
/* Test hook: close the lock descriptor so the next call re-reads AES_GCM_LOCKFILE; enable=0 turns the flock
 * off (hal_set_hw_backends_for_test does this), enable=1 turns it on. */
void hal_hw_lock_reset_for_test(int enable);

/* ================================================================
 * Per-process statistics: which path served each hal_aes_gcm_* call. Lets a test or benchmark prove that a
 * BACKEND_HW call really ran on the accelerator and was not silently served by SW. Counters are atomic and
 * never reset except by hal_reset_stats(). They do not change return codes or session_ctx_t.
 *   axi_*, dma_*     : handled by the AXI-Lite / DMA backend (a CRYPTO_ERR_AUTH result counts: the tag was computed)
 *   sw_fallback_*    : BACKEND_HW call served by SW (busy accelerator, UNSUPPORTED request, failed hardware)
 *   sw_*             : BACKEND_SW call
 *   hw_busy_fallbacks: the subset of sw_fallback_* caused by the accelerator being busy in another thread
 * ================================================================ */
typedef struct {
    uint64_t axi_enc, axi_dec, dma_enc, dma_dec;
    uint64_t sw_fallback_enc, sw_fallback_dec;
    uint64_t sw_enc, sw_dec;
    uint64_t hw_busy_fallbacks;
    uint64_t xproc_busy_fallbacks;   /* subset of sw_fallback_*: cross-process lock held elsewhere, or lock file unusable */
} hal_stats_t;
enum { HAL_STAT_COUNT_ = 10 };
void hal_get_stats(hal_stats_t *out);
void hal_reset_stats(void);

/* ================================================================
 * Bounded-wait hardware queue (hal/hw_queue.h; thresholds and timings in hal/board_config.h PQ_HWQ_*_AES_*, written by
 * tools/calibrate_thresholds.py). A BACKEND_HW call: below the size threshold -> SW; engine free -> hardware; engine busy -> waits
 * only if (expected queue wait + hardware time) < SW time for its size, with a hard cap on the wait, else SW. PQ_HW_QUEUE=0 or an
 * uncalibrated board preset = the old rule (busy -> SW at once). Counters since the last reset: hardware calls, waited calls,
 * fallbacks (busy and not worth waiting / cap ran out), calls below the threshold, total and maximum wait; average wait =
 * wait_ns_total / waited_calls. A call served by SW because the queue said so is also counted in sw_fallback_* (and, when it
 * was busy, hw_busy_fallbacks); a call below the threshold only in sw_fallback_*.
 * ================================================================ */
void hal_hwq_get_stats(pq_hwq_stats_t *out);
void hal_hwq_reset_stats(void);
/* Tests: use these settings (NULL = old behaviour) regardless of board and environment / forget that decision. */
void hal_hwq_set_cfg_for_test(const pq_hwq_cfg_t *cfg);
void hal_hwq_unresolve_for_test(void);

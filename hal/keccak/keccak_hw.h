#ifndef KECCAK_HW_H
#define KECCAK_HW_H

/*
 * keccak_hw.h
 * Low-level driver for the FPGA Keccak accelerator (AXI DMA + keccak_0 IP).
 * One call = one complete message: DDR -> MM2S -> core -> S2MM -> DDR.
 * Nothing here knows about liboqs; see hal_keccak.h for the public HAL.
 */
#include <stdint.h>
#include <stddef.h>
#include "../dma_irq.h"

#define KECCAK_OK            0
#define KECCAK_E_NODEV      -1   /* could not map registers / DMA buffer */
#define KECCAK_E_ARG        -2   /* bad mode / lane count / empty message */
#define KECCAK_E_TOOBIG     -3   /* message larger than the DMA buffer */
#define KECCAK_E_TIMEOUT    -4   /* DMA never completed */
#define KECCAK_E_DMA        -5   /* DMASR reported an error (see last_error) */
#define KECCAK_E_LEN        -6   /* S2MM received fewer bytes than requested */
#define KECCAK_E_STALE      -7   /* output FIFO not empty before start */
#define KECCAK_E_OVERFLOW   -8   /* core reported output FIFO overflow */
#define KECCAK_E_BUSY       -9   /* an asynchronous job is already in flight (not a failure) */
#define KECCAK_E_SRESET    -10   /* the core soft reset did not complete (CTRL bit 0 still 1 after the timeout) */

/* Core soft reset (CTRL bit 0). Issued ONLY when the ID register read KECCAK_ID_VALUE AND VERSION bit 0 (soft reset
 * present) was set at open; for any other ID class (BYTESWAPPED, ABSENT, UNKNOWN) or VERSION bit 0 clear it is skipped and
 * nothing is written. Keeps MODE / OUT_LANES / SCRATCH, so the MODE cache stays valid; does not touch the DMA. Timeout
 * KECCAK_SRESET_TIMEOUT_MS. Recovery after a failed job does: DMA reset (both channels, status cleared), then this. */
#define KECCAK_SRESET_TIMEOUT_MS 10u
int      keccak_hw_core_reset(void);           /* 0 = reset done, 1 = skipped (not gated in), KECCAK_E_SRESET / KECCAK_E_NODEV */
int      keccak_hw_soft_reset_supported(void); /* 1 = ID MATCH and VERSION bit 0 set */
/* Per-call cost counters, always on (a few increments per register access): register writes / reads (the status polls included),
 * flock() calls (lock + unlock), cache maintenance as system calls (u-dma-buf sync_for_*) and as user-space instructions. For the
 * access-count test and the board script; docs/hardware/PERCALL_OVERHEAD.md. Zero in the simulation build. */
typedef struct { unsigned long reg_wr, reg_rd, flock, sync_sys, sync_user,
                 mem_rd,        /* result-marker loads (PQ_KECCAK_MEMPOLL): memory reads that replaced status-register reads */
                 mp_fallbacks,  /* memory polls that ran out of budget and went to the register path (marker value collision, short transfer, error) */
                 arm_hits,      /* calls whose S2MM LENGTH was already armed by the previous call (PQ_KECCAK_ARM_AHEAD) */
                 arm_resets;    /* armed transfers that had to be cancelled (other lane count, drain) */
               } keccak_counts_t;
/* Copy out the Keccak hardware call counters. */
void keccak_hw_counts_get(keccak_counts_t *out);
/* Reset the Keccak hardware call counters. */
void keccak_hw_counts_reset(void);
unsigned long keccak_hw_reg_bad_count(void);  /* register accesses refused by the offset check (bad offset: nothing read or written; hal/reg_guard.h) */
uint32_t keccak_hw_version(void);              /* VERSION read once at open (0 if not read) */
int      keccak_hw_id_class(void);             /* pq_id_class_t of the ID read at open (PQ_ID_ABSENT before open) */

/* Map registers + DMA buffer and reset the DMA. Idempotent. */
int  keccak_hw_open(void);
void keccak_hw_close(void);      /* unconditional: unmaps even under a job in flight (teardown only) */
/* Close ONLY if no job is in flight, decided under the same lock that every register access takes, so a job that
 * starts right after cannot be unmapped (it simply finds the driver closed). KECCAK_OK = closed (or was already);
 * KECCAK_E_BUSY = an asynchronous job is still in flight: nothing was changed, the mapping stays valid and
 * keccak_hw_finish still completes the job. A synchronous keccak_hw_run holds the lock for the whole job, so this
 * waits for it (at most one transfer timeout). */
int  keccak_hw_close_if_idle(void);
/* Return 1 if the Keccak hardware is open. */
int  keccak_hw_is_open(void);
int  keccak_hw_busy(void);       /* 1 while a started job has not been finished */

/*
 * Hash/squeeze one message on the FPGA.
 *   mode       KECCAK_MODE_*
 *   in, inlen  message, inlen >= 1 (the DMA cannot send a 0-byte transfer)
 *   out        receives out_lanes * 8 bytes
 *   out_lanes  1..127
 */
int  keccak_hw_run(int mode, const uint8_t *in, size_t inlen,
                   uint8_t *out, unsigned out_lanes);

/*
 * Asynchronous variant of keccak_hw_run: the CPU is free between start and finish.
 *   keccak_hw_start   copies the message into the DMA buffer and launches the transfer;
 *                     `in` may be reused as soon as it returns. One job at a time:
 *                     KECCAK_E_BUSY if one is already in flight (also from keccak_hw_run).
 *                     Not available with KECCAK_SAFE=1 (returns KECCAK_E_BUSY).
 *   keccak_hw_poll    1 = finished (finish will not block), 0 = still running,
 *                     <0 = error (finish reports it).
 *   keccak_hw_finish  waits if needed and copies out_lanes*8 bytes to `out`.
 * Every successful start must be followed by exactly one finish.
 */
int  keccak_hw_start(int mode, const uint8_t *in, size_t inlen, unsigned out_lanes);
/* Check whether the running job has finished. */
int  keccak_hw_poll(void);
/* Read the result of the finished job into out. */
int  keccak_hw_finish(uint8_t *out);

/* Interrupt-driven completion (opt-in: KECCAK_IRQ=1 makes keccak_hw_run/start use it by default; these force it for
 * one call). A short poll, then a sleep on the engine's UIO device (board config keccak_uio, env KECCAK_UIO, found by
 * name); see hal/dma_irq.h. Nothing completing within the job-size scaled timeout is KECCAK_E_TIMEOUT (hal/keccak
 * records it as an FPGA failure and serves the call in software); done-but-no-interrupt is counted as "missed".
 * KECCAK_E_NODEV if the UIO device is missing. keccak_hw_finish completes a job started with either. */
int  keccak_hw_run_irq(int mode, const uint8_t *in, size_t inlen, uint8_t *out, unsigned out_lanes);
/* Start a job and signal completion by interrupt. */
int  keccak_hw_start_irq(int mode, const uint8_t *in, size_t inlen, unsigned out_lanes);
/* Return 1 if interrupt-driven completion is available. */
int  keccak_hw_irq_available(void);
/* Copy out the interrupt statistics. */
void keccak_hw_irq_get_stats(dma_irq_stats_t *out);
/* Tests: see hal_aes_gcm_dma_irq_reset_for_test */
void keccak_hw_irq_reset_for_test(int fd, unsigned poll_us, unsigned floor_ms, unsigned bytes_per_ms,
                                  void (*hook)(void *, int), void *hook_arg);

/* Largest message keccak_hw_run accepts (DMA buffer size minus output area). */
size_t keccak_hw_max_input(void);

/* Human readable description of the last failure (register dump). */
const char *keccak_hw_last_error(void);

/* Debug helpers used by keccak_board_test */
uint32_t keccak_hw_reg_read(int block /*0=dma 1=ip*/, unsigned off);
/* Write one register of the accelerator (for tests and diagnostics). */
void     keccak_hw_reg_write(int block, unsigned off, uint32_t v);
/* Reset the Keccak DMA engine. */
void     keccak_hw_dma_reset(void);
/* Physical address of the DMA buffer. */
uintptr_t keccak_hw_buf_phys(void);

#endif

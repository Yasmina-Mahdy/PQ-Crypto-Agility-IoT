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

/* Map registers + DMA buffer and reset the DMA. Idempotent. */
int  keccak_hw_open(void);
void keccak_hw_close(void);      /* unconditional: unmaps even under a job in flight (teardown only) */
/* Close ONLY if no job is in flight, decided under the same lock that every register access takes, so a job that
 * starts right after cannot be unmapped (it simply finds the driver closed). KECCAK_OK = closed (or was already);
 * KECCAK_E_BUSY = an asynchronous job is still in flight: nothing was changed, the mapping stays valid and
 * keccak_hw_finish still completes the job. A synchronous keccak_hw_run holds the lock for the whole job, so this
 * waits for it (at most one transfer timeout). */
int  keccak_hw_close_if_idle(void);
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
int  keccak_hw_poll(void);
int  keccak_hw_finish(uint8_t *out);

/* Largest message keccak_hw_run accepts (DMA buffer size minus output area). */
size_t keccak_hw_max_input(void);

/* Human readable description of the last failure (register dump). */
const char *keccak_hw_last_error(void);

/* Debug helpers used by keccak_board_test */
uint32_t keccak_hw_reg_read(int block /*0=dma 1=ip*/, unsigned off);
void     keccak_hw_reg_write(int block, unsigned off, uint32_t v);
void     keccak_hw_dma_reset(void);
uintptr_t keccak_hw_buf_phys(void);

#endif

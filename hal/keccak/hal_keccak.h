#ifndef HAL_KECCAK_H
#define HAL_KECCAK_H

/*
 * hal_keccak.h
 * Public HAL for SHA-3 / SHAKE. Same idea as hal.h for AES-GCM: callers never
 * know whether the FPGA or software produced the bytes.
 *
 *   one-shot      hal_keccak_hash()
 *   incremental   hal_keccak_ctx_* (what liboqs needs, see oqs_sha3_hw.c)
 *
 * Backend selection (hal_keccak_init):
 *   KECCAK_BACKEND_AUTO  env KECCAK_BACKEND=hw|sw|auto, default auto
 *                        (auto = try FPGA, silently fall back to software)
 *   KECCAK_BACKEND_HW    FPGA, falls back to SW per call on error
 *   KECCAK_BACKEND_SW    software only
 * Sharing: one job at a time uses the FPGA. A thread's mutex plus a cross-process flock on
 * /run/keccak_hw.lock (env KECCAK_LOCKFILE) cover each job; if either is taken, or the lock file cannot be
 * opened, the call is served in software (counted in hw_busy). The AES-GCM accelerator has its own lock file.
 * A hal_keccak_ctx / hal_keccak_job must be used by one thread at a time.
 * Other env switches:
 *   KECCAK_STRICT=1        any FPGA error prints the register dump and abort()s
 *                          (use this while bringing the board up - no silent fallback)
 *   KECCAK_MIN_HW_BYTES=N  messages shorter than N bytes go to software. Default: the board config's keccak_min_hw_bytes
 *                          (hal/board_config.h: 1024 PLACEHOLDER on kr260_combined, 0 elsewhere); N=0 means every message.
 *   KECCAK_DMA_CACHED=1|0  Keccak DMA buffer cached (cache maintenance, memcpy) or uncached; default: cached on kr260_combined
 *                          only (see hal/keccak/keccak_hw.c, hal/board_config.h)
 *   KECCAK_RETRY_SEC=N     while the FPGA is unusable, try to bring it back every N seconds
 *                          (default 5, 0 = never). It is only used again after a known-answer self-test.
 *   KECCAK_VERIFY=1        cross-check every FPGA result with software (slow; bring-up / paranoia).
 *                          A mismatch counts as an FPGA failure. Also disables the async submit path.
 *
 * The FPGA is the primary backend. Software is used only while it is unavailable: not requested
 * hardware (KECCAK_BACKEND=sw), missing/unloaded bitstream, no root access, a failed self-test
 * at start-up, or 3 consecutive errors (then the HAL retries as above).
 *   KECCAK_SQUEEZE_LANES=N SHAKE: lanes (8 bytes) fetched from the FPGA at the first squeeze,
 *                          1..127 (default 63 = 504 bytes: 3 SHAKE128 blocks). Smaller is faster per call, but
 *                          output beyond what was fetched is finished in software.
 */
#include <stdint.h>
#include <stddef.h>
#include "keccak_regs.h"
#include "../hw_queue_types.h"

typedef enum {
    KECCAK_BACKEND_AUTO = 0,
    KECCAK_BACKEND_HW   = 1,
    KECCAK_BACKEND_SW   = 2
} keccak_backend_t;

typedef struct {
    unsigned long hw_calls;     /* operations completed on the FPGA */
    unsigned long hw_bytes_in;
    unsigned long hw_fail;      /* FPGA attempts that failed (then fell back) */
    unsigned long sw_calls;     /* operations done in software */
    unsigned long hw_busy;      /* FPGA attempts skipped because another thread/process was using it (served by software; subset of sw_calls) */
} hal_keccak_stats;

/* Returns the backend actually in use (HW or SW). Safe to call repeatedly. */
keccak_backend_t hal_keccak_init(keccak_backend_t requested);
/* Close the Keccak accelerator and free its resources. */
void             hal_keccak_shutdown(void);
/* Bitstream switching (hal/fpga_personality.c): stop using the FPGA (calls go to software; a job in progress
 * gets ~1 s to finish) / open and self-test it again once the Keccak design is loaded.
 * hal_keccak_hw_suspend: KECCAK_OK = suspended, mapping dropped. KECCAK_E_BUSY (-9, keccak_hw.h) = a job is still
 * in flight after the wait: NOT suspended, nothing unmapped, the previous state is restored and the hardware stays
 * in use - the caller must not load another bitstream, and may ask again later. */
int              hal_keccak_hw_suspend(void);
int              hal_keccak_hw_resume(void);   /* KECCAK_OK = FPGA in use again; KECCAK_E_BUSY = job in flight, nothing changed */
keccak_backend_t hal_keccak_backend(void);
/* Copy out the Keccak call statistics. */
void             hal_keccak_get_stats(hal_keccak_stats *s);
/* Reset the Keccak call statistics. */
void             hal_keccak_reset_stats(void);

/* One-shot. mode = KECCAK_MODE_*. outlen is arbitrary (SHAKE) or the digest
 * length (SHA-3). Returns 0, or -1 on bad arguments. */
int hal_keccak_hash(int mode, const uint8_t *in, size_t inlen,
                    uint8_t *out, size_t outlen);

/*
 * Asynchronous one-shot: start a hash, do other work, collect the result.
 *
 *     hal_keccak_job j;
 *     hal_keccak_submit(&j, mode, in, inlen, out, outlen);   // returns quickly
 *     ... CPU work that does not need `out` ...
 *     hal_keccak_wait(&j);                                    // `out` is valid now
 *
 * `in` must stay valid until hal_keccak_wait() (it is needed if the job has to be
 * redone in software). The FPGA runs one job at a time: if it is busy, unavailable,
 * or the message does not fit, submit computes the result in software immediately
 * and the job is already complete - the caller does not have to care which happened.
 * Every submitted job must be waited on exactly once.
 */
typedef struct hal_keccak_job {
    int            mode;
    const uint8_t *in;
    size_t         inlen;
    uint8_t       *out;
    size_t         outlen;
    int            hw;                               /* 1 = FPGA transfer in flight */
    uint64_t       gen;                              /* which hold of the engine this job is (a lease that ran out invalidates it) */
    uint8_t        tmp[KECCAK_MAX_OUT_BYTES];
} hal_keccak_job;

/* Start one hash or XOF job (mode selects SHA3 or SHAKE variant) without waiting for the result. */
int hal_keccak_submit(hal_keccak_job *j, int mode, const uint8_t *in, size_t inlen,
                      uint8_t *out, size_t outlen);
int hal_keccak_poll(hal_keccak_job *j);   /* 1 = result ready, 0 = still running */
int hal_keccak_wait(hal_keccak_job *j);   /* 0 = ok, -1 = bad arguments at submit */
/* Abandon a submitted job instead of waiting for it: the engine is released (after the transfer in flight ends, bounded by the driver
 * timeout), `out` is NOT written. Use it on an error path; a job must be waited on OR cancelled, exactly once. 0 = done. */
int hal_keccak_cancel(hal_keccak_job *j);
/* Lease: a job that is neither waited on nor cancelled within KECCAK_ASYNC_LEASE_US (default 10000 us, 0 = no lease) releases the
 * engine anyway the next time another caller needs it; its later hal_keccak_wait then redoes the hash in software from the kept input,
 * so the result is still right. Reclaimed leases since the process started: */
unsigned long hal_keccak_async_reclaims(void);

/* Incremental. Absorb is buffered; the FPGA runs at the first squeeze. */
typedef struct hal_keccak_ctx hal_keccak_ctx;

/* Create a hashing context for the given mode. */
hal_keccak_ctx *hal_keccak_ctx_new(int mode);
/* Free a hashing context. */
void            hal_keccak_ctx_free(hal_keccak_ctx *c);
/* Copy a hashing context. */
hal_keccak_ctx *hal_keccak_ctx_clone(const hal_keccak_ctx *c);
/* Reset a hashing context to its starting state. */
void            hal_keccak_ctx_reset(hal_keccak_ctx *c);
/* Feed input bytes into the hash. */
void            hal_keccak_absorb(hal_keccak_ctx *c, const uint8_t *in, size_t len);
/* Finish absorbing; the hash can now be read. */
void            hal_keccak_finalize(hal_keccak_ctx *c);
/* Read len output bytes from the finished hash. */
void            hal_keccak_squeeze(hal_keccak_ctx *c, uint8_t *out, size_t len);

/* Bounded-wait hardware queue for the one-shot, incremental and asynchronous paths (hal/hw_queue.h; thresholds and timings in hal/board_config.h
 * PQ_HWQ_*_KECCAK_*, written by tools/calibrate_thresholds.py): below the size threshold -> software; engine free -> FPGA; engine
 * busy -> waits only if (expected queue wait + FPGA time) < software time for that size, with a hard cap, else software.
 * PQ_HW_QUEUE=0 or an uncalibrated preset = the old rule (busy -> software at once). The asynchronous
 * submit/wait pair goes through the same gate (a job holds the engine between submit and wait/cancel/lease expiry): a second caller waits under
 * the same rules instead of falling to software at once; a caller that already holds a job itself goes to software at once (waiting for
 * itself could never succeed). Counters since the last reset (average wait = wait_ns_total / waited_calls). */
void hal_keccak_hwq_get_stats(pq_hwq_stats_t *out);
/* Reset the Keccak hardware queue statistics. */
void hal_keccak_hwq_reset_stats(void);
void hal_keccak_hwq_set_cfg_for_test(const pq_hwq_cfg_t *cfg);   /* NULL = old behaviour; ignores board and environment */
void hal_keccak_hwq_unresolve_for_test(void);

#endif

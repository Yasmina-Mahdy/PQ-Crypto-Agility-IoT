#ifndef HW_QUEUE_TYPES_H
#define HW_QUEUE_TYPES_H
/* Plain types of the bounded-wait hardware queue (hal/hw_queue.h). No includes beyond <stdint.h>, so hal.h and hal_keccak.h can
 * export the counters without pulling in the queue itself. */
#include <stdint.h>

/* Per board and engine, from hal/board_config.h (PQ_HWQ_<PRESET>_<AES|KECCAK>_* lines, written by tools/calibrate_thresholds.py).
 * Size = bytes handed to the engine (AES: payload + AAD; Keccak: absorbed message).
 *   min_bytes        below this the call is served in software, the hardware is not used at all (0 = no lower bound;
 *                    0xFFFFFFFF = the hardware never beats the unaccelerated software: always software)
 *   hw_*, sw_*       time of one call = fixed_ns + ns_per_kib * size / 1024, for the hardware and for the PRIMARY (unaccelerated)
 *                    software; used for the "is waiting worth it" decision only, never for correctness
 *   max_wait_us      hard cap on the time one call may wait for the engine; 0 = cap of 0, i.e. never wait
 * hw_fixed_ns == 0 && hw_ns_per_kib == 0 means "not calibrated": the engine keeps the old behaviour (busy = software at once). */
typedef struct {
    unsigned long min_bytes;
    unsigned long hw_fixed_ns, hw_ns_per_kib;
    unsigned long sw_fixed_ns, sw_ns_per_kib;
    unsigned long max_wait_us;
} pq_hwq_cfg_t;

/* Counters of one engine since the last reset (hal_hwq_get_stats / hal_keccak_hwq_get_stats).
 *   hw_calls       calls served by the hardware through the queue (whether or not they waited)
 *   waited_calls   calls that found the engine busy, queued and then got it (subset of hw_calls unless the hardware failed after)
 *   fallbacks      calls that found the engine busy and went to software: not worth waiting, or the cap ran out
 *   small_sw       calls below min_bytes (software by size, not because of load)
 *   wait_ns_total  sum of the time waited by waited_calls; average wait = wait_ns_total / waited_calls
 *   wait_ns_max    longest single wait (granted or timed out) */
typedef struct {
    uint64_t hw_calls, waited_calls, fallbacks, small_sw, wait_ns_total, wait_ns_max;
} pq_hwq_stats_t;

#endif

/* ktime.c - direct timing of the HAL Keccak calls that liboqs reaches through oqs_sha3_hw.c (no perf on this board).
 * Linked with -Wl,--wrap=hal_keccak_hash,absorb,finalize,squeeze: every such call is bracketed by two clock_gettime(CLOCK_MONOTONIC) reads.
 * The cost of one bracket (two reads) is measured at start-up and subtracted by perf_pq (corrected = raw - calls * overhead). Keccak work done
 * inside liboqs itself (the native routing) cannot be timed this way. Context creation/clone/free/reset are not timed (no hashing in them). */
#define _GNU_SOURCE
#include <stdint.h>
#include <stddef.h>
#include <time.h>
#include "hal_keccak.h"
unsigned long long kt_ns, kt_calls;
static inline unsigned long long nowns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (unsigned long long)t.tv_sec * 1000000000ull + (unsigned long long)t.tv_nsec; }
double kt_pair_ovh_ns(void) {                      /* median-free estimate: mean of 200000 empty brackets */
    unsigned long long t0 = nowns(); volatile unsigned long long sink = 0;
    for (int i = 0; i < 200000; i++) { unsigned long long a = nowns(); sink += nowns() - a; }
    return (double)(nowns() - t0 - 0) / 200000.0;
}
int __real_hal_keccak_hash(int mode, const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen);
void __real_hal_keccak_absorb(hal_keccak_ctx *c, const uint8_t *in, size_t len);
void __real_hal_keccak_finalize(hal_keccak_ctx *c);
void __real_hal_keccak_squeeze(hal_keccak_ctx *c, uint8_t *out, size_t len);
int __wrap_hal_keccak_hash(int mode, const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen) {
    unsigned long long a = nowns(); int r = __real_hal_keccak_hash(mode, in, inlen, out, outlen); kt_ns += nowns() - a; kt_calls++; return r; }
void __wrap_hal_keccak_absorb(hal_keccak_ctx *c, const uint8_t *in, size_t len) {
    unsigned long long a = nowns(); __real_hal_keccak_absorb(c, in, len); kt_ns += nowns() - a; kt_calls++; }
void __wrap_hal_keccak_finalize(hal_keccak_ctx *c) {
    unsigned long long a = nowns(); __real_hal_keccak_finalize(c); kt_ns += nowns() - a; kt_calls++; }
void __wrap_hal_keccak_squeeze(hal_keccak_ctx *c, uint8_t *out, size_t len) {
    unsigned long long a = nowns(); __real_hal_keccak_squeeze(c, out, len); kt_ns += nowns() - a; kt_calls++; }

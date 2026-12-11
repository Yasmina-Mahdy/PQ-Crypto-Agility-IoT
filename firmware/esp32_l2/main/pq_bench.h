/*
 * pq_bench.h -- on-device measurement of the PQ handshake's costs. Compiled only with CONFIG_PQ_BENCH
 * (menuconfig: PQ-IoT device handshake -> "Run the PQ measurement harness"; default off), so a normal
 * build contains none of it.
 *
 *   pq_bench_crypto()       before Wi-Fi: keygen / decapsulate / sign / verify timings, each in its own
 *                           task so the stack high-water mark and the heap low-water mark belong to
 *                           that one operation
 *   pq_bench_hs_begin/end() around dev_handshake(): handshake wall time, free heap before and after,
 *                           minimum free heap during, the calling task's stack high-water mark
 *   pq_bench_report()       prints one results table with everything measured so far
 */
#ifndef PQ_BENCH_H
#define PQ_BENCH_H

#ifdef CONFIG_PQ_BENCH
/* Time the crypto operations on the device and print the results. */
void pq_bench_crypto(void);
/* Start timing a handshake. */
void pq_bench_hs_begin(void);
/* Stop timing the handshake; rc is the handshake result. */
void pq_bench_hs_end(int rc);
/* Print the benchmark results. */
void pq_bench_report(void);
#else
static inline void pq_bench_crypto(void) {}
static inline void pq_bench_hs_begin(void) {}
static inline void pq_bench_hs_end(int rc) { (void)rc; }
static inline void pq_bench_report(void) {}
#endif

#endif /* PQ_BENCH_H */

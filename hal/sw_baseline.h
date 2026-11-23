/*
 * hal/sw_baseline.h - the UNACCELERATED software baseline.
 *
 * Decision: the software numbers the thesis leads with use NO dedicated CPU crypto instructions (AES, PMULL,
 * SHA-1, SHA-256; also SHA-512/SHA-3 where present). NEON (general SIMD) stays on. For OpenSSL that is selected
 * at process start with OPENSSL_armcap=0x1; this module sets it before any OpenSSL call, VERIFIES it through
 * OpenSSL's capability word (OPENSSL_armcap_P) and refuses to start when any AES/PMULL/SHA bit is set.
 *
 * It runs by itself, as a constructor (priority 101) that is compiled into the OpenSSL AES-GCM backend
 * (aes_gcm_sw_openssl.c #includes sw_baseline.c), so gateway, server, the HAL tests and pqbench get it without touching their main().
 * If the environment is not yet right it sets it and re-executes the same program once: a shared libcrypto reads
 * OPENSSL_armcap while it is loaded, which is before any constructor of the program.
 *
 * Environment:
 *   PQ_ACCEL=1            ACCELERATED run (the secondary benchmark rows): nothing is masked, nothing is verified;
 *                         the log line says ACCELERATED. Never set it for the baseline.
 *   PQ_BASELINE_QUIET=1   do not print the capability log (the line is still available from pq_sw_baseline_describe()).
 * Build: -DPQ_BASELINE_STRICT=1 (the Makefile/CMake set it for the prefix builds of tools/build_openssl.sh): on ARM
 * a libcrypto whose capability word cannot be read (a shared system OpenSSL) is refused instead of warned about.
 */
#ifndef HAL_SW_BASELINE_H
#define HAL_SW_BASELINE_H
#ifdef __cplusplus
extern "C" {
#endif

/* OpenSSL OPENSSL_armcap_P bits (crypto/arm_arch.h) */
#define PQ_ARMCAP_NEON    (1u << 0)
#define PQ_ARMCAP_TICK    (1u << 1)
#define PQ_ARMCAP_AES     (1u << 2)
#define PQ_ARMCAP_SHA1    (1u << 3)
#define PQ_ARMCAP_SHA256  (1u << 4)
#define PQ_ARMCAP_PMULL   (1u << 5)
#define PQ_ARMCAP_SHA512  (1u << 6)
#define PQ_ARMCAP_SM3     (1u << 9)
#define PQ_ARMCAP_SM4     (1u << 10)
#define PQ_ARMCAP_SHA3    (1u << 11)
/* every dedicated crypto-instruction bit: none of them may be set in the baseline */
#define PQ_ARMCAP_CRYPTO  (PQ_ARMCAP_AES | PQ_ARMCAP_SHA1 | PQ_ARMCAP_SHA256 | PQ_ARMCAP_PMULL | PQ_ARMCAP_SHA512 | \
                           PQ_ARMCAP_SM3 | PQ_ARMCAP_SM4 | PQ_ARMCAP_SHA3)

/* Pure check: the crypto bits that are set in cap (0 = the word is clean). */
unsigned pq_sw_baseline_forbidden_bits(unsigned cap);

/* 1 = baseline mode (CPU crypto instructions masked and, where it can be read, verified), 0 = ACCELERATED (PQ_ACCEL=1). */
int pq_sw_baseline_mode(void);

/* One line, no newline, for logs and benchmark metadata, e.g.
 * "mode=baseline arch=aarch64 OPENSSL_armcap=0x1 armcap_P=0x1 verified=yes openssl=\"OpenSSL 3.5.5 27 Jan 2026\"". */
const char *pq_sw_baseline_describe(void);

/* Re-run the check against the live capability word (tests). 0 = ok, -1 = a crypto bit is set. */
int pq_sw_baseline_verify(void);

#ifdef __cplusplus
}
#endif
#endif

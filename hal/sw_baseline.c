/* hal/sw_baseline.c - see sw_baseline.h. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/crypto.h>
#include "sw_baseline.h"

/* PQ_BASELINE_FORCE_ARM: the unit test compiles the ARM branch on a PC and supplies its own OPENSSL_armcap_P. */
#if defined(__aarch64__) || defined(__arm__) || defined(PQ_BASELINE_FORCE_ARM)
#define BL_ARM 1
/* OpenSSL's capability word. A static libcrypto exports it; a shared one hides it (weak: NULL then). */
extern unsigned int OPENSSL_armcap_P __attribute__((weak));
#elif defined(__x86_64__) || defined(__i386__)
#define BL_X86 1
#endif

static int  g_accel;
static int  g_verified __attribute__((unused));          /* 1 = the capability word was read and is clean */
static char g_desc[320];

#ifdef BL_ARM
#define BL_ARCH "arm"
#elif defined(BL_X86)
#define BL_ARCH "x86"
#else
#define BL_ARCH "other"
#endif

unsigned pq_sw_baseline_forbidden_bits(unsigned cap) { return cap & PQ_ARMCAP_CRYPTO; }
int pq_sw_baseline_mode(void) { return g_accel ? 0 : 1; }
const char *pq_sw_baseline_describe(void) { return g_desc; }

int pq_sw_baseline_verify(void) {
#ifdef BL_ARM
    if (&OPENSSL_armcap_P) return pq_sw_baseline_forbidden_bits(OPENSSL_armcap_P) ? -1 : 0;
#endif
    return 0;
}

static void die(const char *why) {
    fprintf(stderr, "[pq-baseline] REFUSING TO START: %s\n", why);
    _exit(70);
}

/* Constructor, before main() and (static libcrypto) before OpenSSL's own constructor. glibc passes argc/argv/envp. */
__attribute__((constructor(101)))
static void baseline_ctor(int argc, char **argv, char **envp) {
    (void)argc; (void)envp;
    const char *acc = getenv("PQ_ACCEL");
    g_accel = acc && acc[0] == '1';
    const char *ver = OpenSSL_version(OPENSSL_VERSION);
    char capstr[64] = "";

    if (g_accel) {
        snprintf(g_desc, sizeof g_desc, "mode=ACCELERATED (PQ_ACCEL=1) arch=" BL_ARCH " cpu-crypto-instructions=as-detected openssl=\"%s\"", ver);
    } else {
#ifdef BL_ARM
        const char *e = getenv("OPENSSL_armcap");
        if (!e || strtoul(e, NULL, 0) != PQ_ARMCAP_NEON) {
            /* not selected yet (or something else selected): set NEON only and start over, once */
            if (setenv("OPENSSL_armcap", "0x1", 1) != 0) die("cannot set OPENSSL_armcap");
            execv("/proc/self/exe", argv);
            die("cannot re-execute with OPENSSL_armcap=0x1");
        }
        if (&OPENSSL_armcap_P) {
            unsigned cap = OPENSSL_armcap_P, bad = pq_sw_baseline_forbidden_bits(cap);
            snprintf(capstr, sizeof capstr, " armcap_P=0x%x", cap);
            if (bad) {
                fprintf(stderr, "[pq-baseline] OpenSSL capability word 0x%x has crypto-instruction bits 0x%x set\n", cap, bad);
                die("AES/PMULL/SHA instructions are enabled in OpenSSL (expected NEON only)");
            }
            g_verified = 1;
        } else {
#ifdef PQ_BASELINE_STRICT
            die("OPENSSL_armcap_P is not readable (shared libcrypto): the baseline cannot be verified; "
                "build with the static OpenSSL from tools/build_openssl.sh");
#else
            fprintf(stderr, "[pq-baseline] WARNING: OPENSSL_armcap_P not readable (shared libcrypto): the baseline is set but NOT verified\n");
#endif
        }
        snprintf(g_desc, sizeof g_desc, "mode=baseline arch=arm OPENSSL_armcap=0x1%s verified=%s openssl=\"%s\"",
                 capstr, g_verified ? "yes" : "no", ver);
#elif defined(BL_X86)
        /* x86 (the PC, development only): clear PCLMULQDQ+AES-NI (LV0), SHA+VAES+VPCLMULQDQ (LV1), SHA512 (LV2).
         * OpenSSL's x86 capability vector is not exported, so this is NOT verifiable here (verified=no). */
        static const char mask[] = "~0x200000200000000:~0x60020000000:~0x100000000";
        const char *e = getenv("OPENSSL_ia32cap");
        if (!e || strcmp(e, mask) != 0) {
            if (setenv("OPENSSL_ia32cap", mask, 1) != 0) die("cannot set OPENSSL_ia32cap");
            execv("/proc/self/exe", argv);
            die("cannot re-execute with OPENSSL_ia32cap");
        }
        snprintf(g_desc, sizeof g_desc, "mode=baseline arch=x86 OPENSSL_ia32cap=%s verified=no(not readable on x86) openssl=\"%s\"", mask, ver);
#else
        snprintf(g_desc, sizeof g_desc, "mode=baseline arch=other (no mask known) verified=no openssl=\"%s\"", ver);
#endif
    }
    const char *q = getenv("PQ_BASELINE_QUIET");
    if (!(q && q[0] == '1')) fprintf(stderr, "[pq-baseline] %s\n", g_desc);
}

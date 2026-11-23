/*
 * sw_baseline_arm_helper.c - hal/sw_baseline.c compiled with the ARM branch on a PC (-DPQ_BASELINE_FORCE_ARM), with a
 * fake OpenSSL capability word (-DTEST_ARMCAP=<value>). Only the constructor of sw_baseline.c matters; main() prints
 * what it ended up with. Used by test_sw_baseline.c to prove the start-up check REFUSES a word with AES/PMULL/SHA bits.
 */
#include <stdio.h>
#include <stdlib.h>
#include "sw_baseline.h"

unsigned int OPENSSL_armcap_P = TEST_ARMCAP;

int main(void) {
    const char *e = getenv("OPENSSL_armcap");
    printf("HELPER-RUNNING mode=%d OPENSSL_armcap=%s\n", pq_sw_baseline_mode(), e ? e : "(unset)");
    return 0;
}

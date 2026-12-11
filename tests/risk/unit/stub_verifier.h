#ifndef STUB_VERIFIER_H
#define STUB_VERIFIER_H
/* TEST-ONLY manifest verifier: accepts signatures made with the known test key. Not cryptography. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "rv2_registry.h"

static inline void stub_sign(const char *key, const char *msg, size_t n, char *out /* >= 24 */) {
    uint64_t h = 1469598103934665603ULL;
    for (const char *k = key; *k; k++) { h ^= (uint8_t)*k; h *= 1099511628211ULL; }
    for (size_t i = 0; i < n; i++) { h ^= (uint8_t)msg[i]; h *= 1099511628211ULL; }
    snprintf(out, 24, "stub-%016llx", (unsigned long long)h);
}
static inline int stub_verify(void *ctx, const char *msg, size_t n, const char *sig, const char *issued_by) {
    char want[24]; (void)issued_by;
    stub_sign((const char *)ctx, msg, n, want);
    return strcmp(want, sig) == 0;
}
#endif

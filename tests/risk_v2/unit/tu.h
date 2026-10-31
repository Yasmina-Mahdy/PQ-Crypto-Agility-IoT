#ifndef TU_H
#define TU_H
/* Tiny test helpers: each check prints "PASS name" / "FAIL name". */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int tu_fail;
#define CHECK(name, cond) do { int ok_ = !!(cond); printf("%s %s\n", ok_ ? "PASS" : "FAIL", name); if (!ok_) tu_fail++; } while (0)
#define NEAR(a, b, tol) (fabs((a) - (b)) <= (tol))
#define FIX(f) RV2_ROOT "/tests/risk_v2/fixtures/" f
#define CFG(f) RV2_ROOT "/risk_v2/config/" f

/* Read a file, replace the first occurrence of `from` with `to`; returns malloc'd text or NULL if `from` absent. */
static inline char *tu_replace(const char *path, const char *from, const char *to) {
    FILE *f = fopen(path, "rb"); if (!f) return NULL;
    char *b = calloc(1, 1 << 16); size_t n = fread(b, 1, (1 << 16) - 1, f); fclose(f); b[n] = 0;
    char *at = strstr(b, from);
    if (!at) { free(b); return NULL; }
    char *o = calloc(1, 1 << 16);
    memcpy(o, b, (size_t)(at - b)); strcat(o, to); strcat(o, at + strlen(from));
    free(b); return o;
}
#endif

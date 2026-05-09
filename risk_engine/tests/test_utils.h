#ifndef TEST_UTILS_H
#define TEST_UTILS_H

/*
 * test_utils.h — Shared test infrastructure for risk_engine unit tests.
 *
 * All globals are static so each test binary gets its own independent copy.
 * This means test files compile and run cleanly in isolation.
 *
 * Usage pattern in each test file:
 *
 *   TEST(my_test) {
 *       ASSERT_EQ_INT(foo(), 42);
 *   }
 *
 *   // in main():
 *   RUN_TEST(my_test);
 *   PRINT_TEST_RESULTS();
 *   return TEST_EXIT_CODE();
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

/* ── Global counters ─────────────────────────────────────────────────────── */
static int g_tests_passed    = 0;
static int g_tests_failed    = 0;
static int g_integration_mode = 0; /* set to 1 by main() when --integration passed */
static int _cur_test_failed  = 0;  /* reset by RUN_TEST before each test body */

/* ── Internal failure reporter ───────────────────────────────────────────── */
static inline void _fail_at(const char *file, int line, const char *msg)
{
    printf("    ASSERT FAILED  %s:%d — %s\n", file, line, msg);
    _cur_test_failed = 1;
}

/* ── Assertion macros ────────────────────────────────────────────────────── */

#define ASSERT_EQ_FLOAT(a, b, tol) do {                                     \
    float _a = (float)(a), _b = (float)(b), _t = (float)(tol);             \
    if (fabsf(_a - _b) > _t) {                                              \
        char _buf[128];                                                      \
        snprintf(_buf, sizeof(_buf),                                         \
                 "%.6f != %.6f  (tol=%.6f)", _a, _b, _t);                  \
        _fail_at(__FILE__, __LINE__, _buf);                                  \
    }                                                                        \
} while(0)

#define ASSERT_EQ_INT(a, b) do {                                            \
    int _a = (a), _b = (b);                                                 \
    if (_a != _b) {                                                         \
        char _buf[64];                                                       \
        snprintf(_buf, sizeof(_buf), "%d != %d", _a, _b);                  \
        _fail_at(__FILE__, __LINE__, _buf);                                  \
    }                                                                        \
} while(0)

#define ASSERT_NOT_NULL(p) do {                                             \
    if ((p) == NULL)                                                        \
        _fail_at(__FILE__, __LINE__, "expected non-NULL, got NULL");        \
} while(0)

#define ASSERT_NULL(p) do {                                                 \
    if ((p) != NULL)                                                        \
        _fail_at(__FILE__, __LINE__, "expected NULL, got non-NULL");        \
} while(0)

#define ASSERT_EQ_STR(a, b) do {                                            \
    if (strcmp((a), (b)) != 0) {                                            \
        char _buf[256];                                                      \
        snprintf(_buf, sizeof(_buf), "'%s' != '%s'", (a), (b));            \
        _fail_at(__FILE__, __LINE__, _buf);                                  \
    }                                                                        \
} while(0)

/* ── TEST / RUN_TEST ─────────────────────────────────────────────────────── */

/* TEST(name) { ... } — defines a static void test_name(void) function */
#define TEST(name) static void test_##name(void)

/* RUN_TEST(name) — resets failure flag, runs test_name(), updates counters */
#define RUN_TEST(name) do {                                                 \
    _cur_test_failed = 0;                                                   \
    test_##name();                                                          \
    if (_cur_test_failed) {                                                 \
        g_tests_failed++;                                                   \
        printf("FAIL  " #name "\n");                                        \
    } else {                                                                \
        g_tests_passed++;                                                   \
        printf("PASS  " #name "\n");                                        \
    }                                                                       \
} while(0)

/* SKIP_INTEGRATION() — early-return from the current test unless
 * --integration was passed on the command line */
#define SKIP_INTEGRATION() do {                                             \
    if (!g_integration_mode) {                                              \
        printf("  SKIP  (integration test — run with --integration)\n");   \
        return;                                                             \
    }                                                                       \
} while(0)

/* ── Reporting ───────────────────────────────────────────────────────────── */

#define PRINT_TEST_RESULTS() \
    printf("\n%d passed, %d failed\n", g_tests_passed, g_tests_failed)

#define TEST_EXIT_CODE() (g_tests_failed > 0 ? 1 : 0)

#endif /* TEST_UTILS_H */

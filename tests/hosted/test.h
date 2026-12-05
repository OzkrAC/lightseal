/*
 * test.h, hosted: the part of lightc's tests/test.h that lightseal's
 * suites use, on the C library.
 *
 * The suites are written once, against lightc's harness. ./configure
 * hosted and ./configure ctcheck build them with the C library instead,
 * so that the sanitizers' runtimes can run them, and put this directory
 * before lightc's on the include path, so `#include "test.h"` finds this
 * file. The macros mean what lightc's do: a failed TEST_ASSERT is counted
 * and the test goes on, a failed TEST_REQUIRE also returns from the
 * function it is in, and arguments name the tests to run.
 *
 * What differs: every test runs in the suite's own process, not a child,
 * so a sanitizer's report ends the suite at the first one, with its stack
 * trace; and there are no time limits, so TEST_RUN_TIMEOUT is TEST_RUN.
 */

#ifndef LIGHTSEAL_HOSTED_TEST_H
#define LIGHTSEAL_HOSTED_TEST_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int _test_passed = 0;
static int _test_failed = 0;
static int _test_skipped = 0;
static int _test_current_failed = 0;
static int _test_current_skipped = 0;
static char **_test_names = NULL;
static int _test_name_count = 0;
static int _test_names_matched = 0;

static inline void _test_fail(const char *file, int line, const char *text) {
    printf("%s:%d: FAIL: %s\n", file, line, text);
    _test_current_failed++;
}

#define TEST_ASSERT(expr)                                           \
    do {                                                            \
        if (!(expr)) {                                              \
            _test_fail(__FILE__, __LINE__, #expr);                  \
        }                                                           \
    } while (0)

#define TEST_REQUIRE(expr)                                          \
    do {                                                            \
        if (!(expr)) {                                              \
            _test_fail(__FILE__, __LINE__, #expr);                  \
            return;                                                 \
        }                                                           \
    } while (0)

/* The operands are integers, enums or bools here; both are printed as
 * 64-bit numbers when they differ. */
#define _TEST_COMPARE(a, b, op, text, on_fail)                      \
    do {                                                            \
        long long _test_a = (long long)(a);                         \
        long long _test_b = (long long)(b);                         \
        if (!(_test_a op _test_b)) {                                \
            _test_fail(__FILE__, __LINE__, text);                   \
            printf("    left:  %lld\n    right: %lld\n", _test_a, _test_b); \
            on_fail;                                                \
        }                                                           \
    } while (0)

#define TEST_ASSERT_EQ(a, b)   _TEST_COMPARE(a, b, ==, #a " == " #b, (void)0)
#define TEST_ASSERT_NEQ(a, b)  _TEST_COMPARE(a, b, !=, #a " != " #b, (void)0)
#define TEST_REQUIRE_EQ(a, b)  _TEST_COMPARE(a, b, ==, #a " == " #b, return)
#define TEST_REQUIRE_NEQ(a, b) _TEST_COMPARE(a, b, !=, #a " != " #b, return)

#define TEST_SKIP(reason)                                           \
    do {                                                            \
        printf("  SKIP: %s\n", reason);                             \
        _test_current_skipped = 1;                                  \
        return;                                                     \
    } while (0)

static inline void test_init(int argc, char **argv) {
    _test_names = argv + 1;
    _test_name_count = argc > 1 ? argc - 1 : 0;
}

static inline void _test_run(void (*test_fn)(void), const char *name) {
    if (_test_name_count > 0) {
        bool selected = false;
        for (int i = 0; i < _test_name_count; i++) {
            if (strcmp(_test_names[i], name) == 0) {
                selected = true;
                _test_names_matched++;
            }
        }
        if (!selected) {
            return;
        }
    }
    printf("RUN  %s\n", name);
    fflush(stdout);
    _test_current_failed = 0;
    _test_current_skipped = 0;
    test_fn();
    if (_test_current_failed > 0) {
        _test_failed++;
        printf("FAIL %s\n", name);
    } else if (_test_current_skipped) {
        _test_skipped++;
    } else {
        _test_passed++;
        printf("PASS %s\n", name);
    }
}

#define TEST_RUN(test_fn) _test_run(test_fn, #test_fn)
#define TEST_RUN_TIMEOUT(test_fn, ms) _test_run(test_fn, #test_fn)

static inline int test_main(void) {
    printf("%d passed, %d failed, %d skipped\n", _test_passed, _test_failed, _test_skipped);
    if (_test_names_matched < _test_name_count) {
        printf("FAIL: a name on the command line matches no test\n");
        return 1;
    }
    return _test_failed > 0 ? 1 : 0;
}

#endif /* LIGHTSEAL_HOSTED_TEST_H */

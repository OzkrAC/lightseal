/*
 * common.h: what lightseal's suites share. Each suite includes "test.h"
 * first, which is lightc's harness in a freestanding build and
 * tests/hosted/test.h in a hosted one, then this.
 *
 * Nothing here calls the C library or lightc, so that a suite compiles
 * the same in both.
 */

#ifndef LIGHTSEAL_TEST_COMMON_H
#define LIGHTSEAL_TEST_COMMON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "keccak.h"

/* The value of a hex digit, or 16 for anything else. */
static inline uint32_t test_hex_digit(char c) {
    if (c >= '0' && c <= '9') {
        return (uint32_t)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return (uint32_t)(c - 'a') + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return (uint32_t)(c - 'A') + 10;
    }
    return 16;
}

/* The number of bytes that a string of hex digits holds. */
static inline size_t test_hex_length(const char *hex) {
    size_t digits = 0;
    while (hex[digits] != '\0') {
        digits++;
    }
    return digits / 2;
}

/*
 * Write the bytes of a string of hex digits at out, and return how many.
 * A string that holds more than capacity bytes, an odd number of digits or
 * anything but digits gives SIZE_MAX, which no check then matches.
 */
static inline size_t test_hex(uint8_t *out, size_t capacity, const char *hex) {
    size_t length = 0;
    while (hex[0] != '\0') {
        uint32_t high = test_hex_digit(hex[0]);
        uint32_t low = hex[1] != '\0' ? test_hex_digit(hex[1]) : 16;
        if (high > 15 || low > 15 || length >= capacity) {
            return SIZE_MAX;
        }
        out[length++] = (uint8_t)(high << 4 | low);
        hex += 2;
    }
    return length;
}

static inline bool test_bytes_equal(const uint8_t *a, const uint8_t *b, size_t length) {
    uint32_t difference = 0;
    for (size_t i = 0; i < length; i++) {
        difference |= (uint32_t)(a[i] ^ b[i]);
    }
    return difference == 0;
}

/* Whether the length bytes at `bytes` are the ones a hex string holds, no
 * more and no fewer. */
static inline bool test_bytes_are(const uint8_t *bytes, size_t length, const char *hex) {
    if (test_hex_length(hex) != length) {
        return false;
    }
    for (size_t i = 0; i < length; i++) {
        uint32_t high = test_hex_digit(hex[2 * i]);
        uint32_t low = test_hex_digit(hex[2 * i + 1]);
        if (high > 15 || low > 15 || bytes[i] != (uint8_t)(high << 4 | low)) {
            return false;
        }
    }
    return true;
}

static inline bool test_all_zero(const uint8_t *bytes, size_t length) {
    uint32_t any = 0;
    for (size_t i = 0; i < length; i++) {
        any |= bytes[i];
    }
    return any == 0;
}

static inline void test_copy(uint8_t *to, const uint8_t *from, size_t length) {
    for (size_t i = 0; i < length; i++) {
        to[i] = from[i];
    }
}

static inline void test_fill(uint8_t *to, uint8_t value, size_t length) {
    for (size_t i = 0; i < length; i++) {
        to[i] = value;
    }
}

/* Whether the SHA3-256 of the bytes is the one a hex string holds: how
 * the vector files give a large output. */
static inline bool test_hash_is(const uint8_t *bytes, size_t length, const char *hex) {
    uint8_t digest[LSL_SHA3_256_BYTES];
    lsl_sha3_256(bytes, length, digest);
    return test_bytes_are(digest, sizeof digest, hex);
}

/*
 * Bytes that are the same in every run and look random: SHAKE256 of
 * "lightseal test" and a stream number. For keys and messages whose
 * values do not matter but must not repeat between uses.
 */
static inline void test_bytes(uint8_t *out, size_t length, uint32_t stream) {
    uint8_t input[20] = "lightseal test";
    input[16] = (uint8_t)stream;
    input[17] = (uint8_t)(stream >> 8);
    input[18] = (uint8_t)(stream >> 16);
    input[19] = (uint8_t)(stream >> 24);
    lsl_shake256(input, sizeof input, out, length);
}

/*
 * A source of random bytes that repeats, for the calls that take one
 * (src/random.h): the output of SHAKE256 for a stream number, a piece at
 * a time. `budget` is how many more calls succeed: the suites set it low
 * to see what a call does when the kernel gives no random bytes.
 */
typedef struct {
    lsl_keccak xof;
    uint32_t budget;
} test_random;

static inline void test_random_start(test_random *source, uint32_t stream) {
    uint8_t input[20] = "lightseal random";
    input[17] = (uint8_t)stream;
    input[18] = (uint8_t)(stream >> 8);
    input[19] = (uint8_t)(stream >> 16);
    lsl_keccak_start(&source->xof, LSL_SHAKE256_RATE);
    lsl_keccak_absorb(&source->xof, input, sizeof input);
    lsl_shake_finish(&source->xof);
    source->budget = UINT32_MAX;
}

static inline bool test_random_next(void *context, uint8_t *buffer, size_t length) {
    test_random *source = context;
    if (source->budget == 0) {
        return false;
    }
    source->budget--;
    lsl_keccak_squeeze(&source->xof, buffer, length);
    return true;
}

/* Whether the environment asks for the short run: LIGHTSEAL_TEST_QUICK=1.
 * The suites that take long, as under an emulator, then check part of
 * their vectors (docs/testing.md). */
static inline bool test_quick(char **envp) {
    static const char name[] = "LIGHTSEAL_TEST_QUICK=1";
    for (size_t i = 0; envp != NULL && envp[i] != NULL; i++) {
        size_t j = 0;
        while (name[j] != '\0' && envp[i][j] == name[j]) {
            j++;
        }
        if (name[j] == '\0' && envp[i][j] == '\0') {
            return true;
        }
    }
    return false;
}

#endif /* LIGHTSEAL_TEST_COMMON_H */

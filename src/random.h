/*
 * random.h: where lightseal's random bytes come from. Internal.
 *
 * The public calls draw from the kernel, through lc_random_bytes. The
 * calls underneath them take the source as an argument, so that the
 * suites can give one that repeats and check outputs byte for byte; no
 * public call does (docs/design.md, D7).
 */

#ifndef LIGHTSEAL_RANDOM_H
#define LIGHTSEAL_RANDOM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* A source of random bytes: fill the length bytes at buffer and return
 * true, or return false, after which the caller uses none of them. */
typedef bool (*lsl_random_function)(void *context, uint8_t *buffer, size_t length);

/* The kernel's random bytes, as lc_random_bytes gives them
 * (<lightc/random.h>). context is not used. False, with buffer wiped,
 * when lc_random_bytes fails. */
[[nodiscard]] bool lsl_random_system(void *context, uint8_t *buffer, size_t length);

#endif /* LIGHTSEAL_RANDOM_H */

/*
 * ct.h: what lightseal's sources share for handling secrets: wiping them,
 * comparing and choosing between them without a branch, and the marks the
 * constant-time checks read.
 *
 * The rule of every source here (docs/design.md, P4): no branch, no memory
 * index and no division depends on a secret. A secret is a private key, a
 * shared secret, a message being encapsulated or sealed, or anything
 * computed from one that has not been published. Lengths, public keys and
 * ciphertexts are public.
 *
 * Compilers know that a value built as 0 - (x & 1) is all zeros or all
 * ones, and may turn the arithmetic that uses it back into a branch, as
 * clang did to Kyber's reference code in 2024 ("clangover"). lsl_ct_hide32
 * and lsl_ct_hide64 pass a value through an empty asm statement, after
 * which the compiler knows nothing of its range, so what selects on it
 * stays arithmetic. Every mask made from a secret goes through one.
 *
 * Two of the checks of docs/testing.md, "Constant time", read the marks
 * below; both run tests/ct_check.c, which marks every secret before it
 * calls the library:
 *
 *   - LSL_CT_CHECK_MSAN: ./configure ctcheck builds with clang's
 *     MemorySanitizer, which reports each branch and each address that
 *     depends on a marked byte, from clang's instrumented code. There the
 *     hide functions are the identity, as MemorySanitizer takes the result
 *     of an asm statement for defined, and lsl_ct_inherit carries a mark
 *     where MemorySanitizer loses it.
 *   - LSL_CT_CHECK_VALGRIND: ./configure ctgrind builds without a
 *     sanitizer and runs under valgrind's memcheck, which reports the same
 *     from the machine code itself, as GCC or clang wrote it at the
 *     release build's optimization level.
 *
 * The other two checks need no marks: ci/ct-trace.sh compares the blocks
 * of machine code that the release build runs for different secrets, and
 * ci/no-division.sh looks for division instructions in its objects.
 *
 * The few values that are published on purpose, such as whether a tag was
 * right, go through lsl_ct_public first. In every other build the marks
 * are nothing.
 */

#ifndef LIGHTSEAL_CT_H
#define LIGHTSEAL_CT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if defined(LSL_CT_CHECK_VALGRIND)
#include <valgrind/memcheck.h>
/* Mark the length bytes at pointer secret: from here the check reports a
 * branch or an address computed from them. */
#define lsl_ct_secret(pointer, length) ((void)VALGRIND_MAKE_MEM_UNDEFINED((pointer), (length)))
/* Mark the length bytes at pointer public again: they are about to be
 * published, or branched on by design. */
#define lsl_ct_public(pointer, length) ((void)VALGRIND_MAKE_MEM_DEFINED((pointer), (length)))
/* memcheck takes every bit above a secret one for secret after an
 * addition, so it needs no help to follow a secret. */
#define lsl_ct_inherit(to, to_length, from, from_length) \
    ((void)(to), (void)(to_length), (void)(from), (void)(from_length))
#elif defined(LSL_CT_CHECK_MSAN)
#include <sanitizer/msan_interface.h>
#define lsl_ct_secret(pointer, length) (__msan_allocated_memory((pointer), (length)))
#define lsl_ct_public(pointer, length) (__msan_unpoison((pointer), (length)))
/*
 * Mark the to_length bytes at to secret if any of the from_length bytes
 * at from is: what was computed from a secret is one.
 *
 * MemorySanitizer follows a mark bit by bit, and exactly so through XOR,
 * AND, OR and shifts. Through an addition, a subtraction or a
 * multiplication it gives the result the marks of the operands' bits and
 * no more, though a carry takes a secret bit into every bit above it. So
 * the high bits of such a result come out unmarked: the sign of a
 * difference, the quotient that a multiplication and a shift give, a
 * number rounded to its top bits. Where the library makes a secret that
 * way, it says so with this, and the check goes on from there.
 */
#define lsl_ct_inherit(to, to_length, from, from_length)        \
    do {                                                        \
        if (__msan_test_shadow((from), (from_length)) != -1) {  \
            __msan_allocated_memory((to), (to_length));         \
        }                                                       \
    } while (0)
#else
#define lsl_ct_secret(pointer, length) ((void)(pointer), (void)(length))
#define lsl_ct_public(pointer, length) ((void)(pointer), (void)(length))
#define lsl_ct_inherit(to, to_length, from, from_length) \
    ((void)(to), (void)(to_length), (void)(from), (void)(from_length))
#endif

/* x, with its range hidden from the compiler. */
static inline uint32_t lsl_ct_hide32(uint32_t x) {
#ifndef LSL_CT_CHECK_MSAN
    __asm__("" : "+r"(x));
#endif
    return x;
}

/* x, with its range hidden from the compiler. */
static inline uint64_t lsl_ct_hide64(uint64_t x) {
#ifndef LSL_CT_CHECK_MSAN
    __asm__("" : "+r"(x));
#endif
    return x;
}

/* All ones if x is not 0, else 0. */
static inline uint32_t lsl_ct_mask_nonzero32(uint32_t x) {
    /* x | -x has its top bit set exactly when x is not 0. */
    uint32_t top = (x | (0u - x)) >> 31;
    uint32_t mask = 0u - lsl_ct_hide32(top);
    lsl_ct_inherit(&mask, sizeof mask, &x, sizeof x);
    return mask;
}

/* All ones if x is not 0, else 0. */
static inline uint64_t lsl_ct_mask_nonzero64(uint64_t x) {
    uint64_t top = (x | (0u - x)) >> 63;
    uint64_t mask = 0u - lsl_ct_hide64(top);
    lsl_ct_inherit(&mask, sizeof mask, &x, sizeof x);
    return mask;
}

/* a where mask is all ones, b where it is 0. */
static inline uint32_t lsl_ct_select32(uint32_t mask, uint32_t a, uint32_t b) {
    return b ^ (mask & (a ^ b));
}

/* a where mask is all ones, b where it is 0. */
static inline uint64_t lsl_ct_select64(uint64_t mask, uint64_t a, uint64_t b) {
    return b ^ (mask & (a ^ b));
}

/*
 * 0 if the length bytes at a and at b are the same, else all ones, in a
 * time that depends on length alone. The result is still secret: select on
 * it, or publish it with lsl_ct_public before branching on it.
 */
static inline uint32_t lsl_ct_differ(const uint8_t *a, const uint8_t *b, size_t length) {
    uint32_t difference = 0;
    for (size_t i = 0; i < length; i++) {
        difference |= (uint32_t)(a[i] ^ b[i]);
    }
    return lsl_ct_mask_nonzero32(difference);
}

/*
 * Copy the length bytes at source over those at destination where mask is
 * all ones, and leave them where it is 0, touching the same bytes either
 * way.
 */
static inline void lsl_ct_copy_if(uint32_t mask, uint8_t *destination, const uint8_t *source, size_t length) {
    uint8_t m = (uint8_t)lsl_ct_hide32(mask);
    for (size_t i = 0; i < length; i++) {
        destination[i] ^= (uint8_t)(m & (destination[i] ^ source[i]));
    }
}

/*
 * Write zeros over the length bytes at pointer, in a way the compiler
 * cannot remove.
 *
 * A plain fill of a buffer that is not read again is a dead store, and GCC
 * deletes it at -O2 and -Os. The empty asm statement after the stores says
 * it may read any memory, so the stores before it stay.
 */
static inline void lsl_wipe(void *pointer, size_t length) {
    uint8_t *p = (uint8_t *)pointer;
    for (size_t i = 0; i < length; i++) {
        p[i] = 0;
    }
    __asm__ volatile("" : : "r"(p) : "memory");
}

/* --- Bytes and words --- */

static inline uint32_t lsl_load_le32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static inline uint64_t lsl_load_le64(const uint8_t *p) {
    return (uint64_t)lsl_load_le32(p) | (uint64_t)lsl_load_le32(p + 4) << 32;
}

static inline void lsl_store_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static inline void lsl_store_le64(uint8_t *p, uint64_t v) {
    lsl_store_le32(p, (uint32_t)v);
    lsl_store_le32(p + 4, (uint32_t)(v >> 32));
}

#endif /* LIGHTSEAL_CT_H */

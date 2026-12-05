/*
 * What the fuzz targets share.
 *
 * A target is a libFuzzer program: LLVMFuzzerTestOneInput gets bytes that
 * the fuzzer chose, does something with the library that those bytes
 * decide, and says what must hold with FUZZ_REQUIRE. The sanitizers say
 * the rest: a read or write outside a buffer, a use of what was not
 * written, undefined arithmetic.
 *
 * What a target checks does not depend on the time or on the kernel's
 * random bytes: keys, messages and the bytes a sealer draws are SHAKE256
 * of a name, the same in every run, so an input that fails once fails
 * again, and a corpus that the fuzzer found stays good. Where a target
 * calls lsl_seal, which draws from the kernel, it says so, and what it
 * checks holds for every draw.
 *
 * Where a buffer's size matters, the target takes it from malloc with the
 * exact size, so that AddressSanitizer sees the first byte written or
 * read past it.
 */

#ifndef LIGHTSEAL_FUZZ_H
#define LIGHTSEAL_FUZZ_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <lightseal/lightseal.h>

#include "keccak.h"
#include "seal.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/* Stop when something that must hold does not: libFuzzer then keeps the
 * input as a file and prints its bytes. */
#define FUZZ_REQUIRE(condition)                                                          \
    do {                                                                                 \
        if (!(condition)) {                                                              \
            fprintf(stderr, "%s:%d: does not hold: %s\n", __FILE__, __LINE__, #condition); \
            abort();                                                                     \
        }                                                                                \
    } while (0)

/* The input, read from its start. Past its end, every read gives zeros. */
typedef struct {
    const uint8_t *data;
    size_t length;
    size_t at;
} fuzz_input;

/* The next 1 to 4 bytes as a number, low byte first. */
static inline uint32_t fuzz_take(fuzz_input *input, uint32_t bytes) {
    uint32_t value = 0;
    for (uint32_t i = 0; i < bytes; i++) {
        if (input->at < input->length) {
            value |= (uint32_t)input->data[input->at++] << (8 * i);
        }
    }
    return value;
}

static inline size_t fuzz_left(const fuzz_input *input) {
    return input->length - input->at;
}

/* Bytes that are the same in every run: SHAKE256 of a name. */
static inline void fuzz_bytes(void *out, size_t length, const char *name) {
    lsl_keccak sponge;
    lsl_keccak_start(&sponge, LSL_SHAKE256_RATE);
    lsl_keccak_absorb(&sponge, "lightseal fuzz ", 15);
    lsl_keccak_absorb(&sponge, name, strlen(name));
    lsl_shake_finish(&sponge);
    lsl_keccak_squeeze(&sponge, out, length);
}

/* The same as a source of "random" bytes for lsl_seal_start_with: the
 * context is an lsl_keccak that fuzz_random_start started. */
static inline void fuzz_random_start(lsl_keccak *source, const char *name) {
    lsl_keccak_start(source, LSL_SHAKE256_RATE);
    lsl_keccak_absorb(source, "lightseal fuzz random ", 22);
    lsl_keccak_absorb(source, name, strlen(name));
    lsl_shake_finish(source);
}

static inline bool fuzz_random_next(void *context, uint8_t *buffer, size_t length) {
    lsl_keccak_squeeze(context, buffer, length);
    return true;
}

/* Seal a whole message as lsl_seal does, with the bytes of a name where
 * lsl_seal draws random ones. Returns the sealed length; the capacity
 * must be enough. */
static inline size_t fuzz_seal(uint8_t *sealed, size_t capacity, const uint8_t *message, size_t length,
                               const uint8_t *const *recipients, uint32_t recipient_count,
                               const uint8_t *shared_key, const char *name) {
    lsl_keccak source;
    lsl_stream stream;
    const size_t needed = lsl_sealed_bytes(length, recipient_count);
    FUZZ_REQUIRE(needed != 0 && needed <= capacity);
    fuzz_random_start(&source, name);
    FUZZ_REQUIRE(lsl_seal_start_with(&stream, sealed, capacity, recipients, recipient_count, shared_key,
                                     fuzz_random_next, &source) == LSL_OK);
    size_t at = LSL_HEADER_BYTES(recipient_count), done = 0;
    for (;;) {
        const bool last = length - done <= LSL_CHUNK_BYTES;
        const size_t piece = last ? length - done : LSL_CHUNK_BYTES;
        FUZZ_REQUIRE(lsl_seal_chunk(&stream, sealed + at, message + done, piece, last) == LSL_OK);
        at += piece + LSL_CHUNK_OVERHEAD;
        done += piece;
        if (last) {
            break;
        }
    }
    FUZZ_REQUIRE(at == needed);
    return at;
}

/*
 * Change a sealed message as the input says, in place: up to eight
 * changes, each one a byte that says which and then its numbers.
 *
 *   0  XOR a byte with a value           3  copy a run of bytes onto another
 *   1  cut the message to a length       4  set a byte to a value
 *   2  add up to 64 bytes at the end     others: no change
 *
 * capacity is at least length + 8 * 64. Returns the new length.
 */
static inline size_t fuzz_change(uint8_t *bytes, size_t length, size_t capacity, fuzz_input *input) {
    for (uint32_t i = 0; i < 8 && fuzz_left(input) > 0; i++) {
        const uint32_t kind = fuzz_take(input, 1);
        if (kind == 0 && length > 0) {
            const size_t at = fuzz_take(input, 4) % length;
            bytes[at] ^= (uint8_t)fuzz_take(input, 1);
        } else if (kind == 1) {
            length = fuzz_take(input, 4) % (length + 1);
        } else if (kind == 2) {
            size_t more = 1 + fuzz_take(input, 1) % 64;
            if (more > capacity - length) {
                more = capacity - length;
            }
            for (size_t j = 0; j < more; j++) {
                bytes[length + j] = (uint8_t)fuzz_take(input, 1);
            }
            length += more;
        } else if (kind == 3 && length > 0) {
            const size_t from = fuzz_take(input, 4) % length, to = fuzz_take(input, 4) % length;
            size_t run = 1 + fuzz_take(input, 4) % length;
            if (run > length - from) {
                run = length - from;
            }
            if (run > length - to) {
                run = length - to;
            }
            memmove(bytes + to, bytes + from, run);
        } else if (kind == 4 && length > 0) {
            const size_t at = fuzz_take(input, 4) % length;
            bytes[at] = (uint8_t)fuzz_take(input, 1);
        }
    }
    return length;
}

/* Whether a buffer that held `marker` in every byte before a call that
 * failed still gives nothing of a message: each byte is the marker or
 * zero. */
static inline bool fuzz_nothing_given(const uint8_t *bytes, size_t length, uint8_t marker) {
    for (size_t i = 0; i < length; i++) {
        if (bytes[i] != marker && bytes[i] != 0) {
            return false;
        }
    }
    return true;
}

#endif /* LIGHTSEAL_FUZZ_H */

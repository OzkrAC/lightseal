/*
 * fuzz_roundtrip: any message, sealed and opened again by each pair of
 * calls, comes back as it was.
 *
 * The input is the message, up to two chunks of it. Its first byte is
 * taken off as a number of options: bit 0, the wrong shared key is tried
 * too; bit 1, the chunks are sealed and opened where they lie.
 *
 * What must hold:
 *
 *   - lsl_seal writes exactly lsl_sealed_bytes(length, 0) bytes, into a
 *     buffer of that size, and nothing into one a byte smaller;
 *   - what lsl_seal wrote opens whole and a chunk at a time, and what
 *     was sealed a chunk at a time opens whole;
 *   - with another shared key nothing opens, and nothing is given.
 *
 * Every buffer is of its exact size, from malloc. lsl_seal draws its 32
 * random bytes from the kernel; none of this depends on what they are.
 *
 * FUZZ_RUNS: 3000
 */

#include "fuzz.h"

#define FULL (LSL_CHUNK_BYTES + LSL_CHUNK_OVERHEAD)

static uint8_t shared_key[LSL_SHARED_KEY_BYTES], other_key[LSL_SHARED_KEY_BYTES];

int LLVMFuzzerInitialize(int *argc, char ***argv);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    fuzz_bytes(shared_key, sizeof shared_key, "shared key");
    fuzz_bytes(other_key, sizeof other_key, "other shared key");
    return 0;
}

static uint8_t *exactly(size_t length, uint8_t marker) {
    uint8_t *bytes = malloc(length);
    FUZZ_REQUIRE(bytes != nullptr);
    if (length > 0) {
        memset(bytes, marker, length);
    }
    return bytes;
}

static bool equal(const uint8_t *a, const uint8_t *b, size_t length) {
    return length == 0 || memcmp(a, b, length) == 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    fuzz_input input = { data, size, 0 };
    const uint32_t options = fuzz_take(&input, 1);
    const size_t length = fuzz_left(&input);
    uint8_t *message = exactly(length, 0);
    if (length > 0) {
        memcpy(message, data + input.at, length);
    }

    /* Whole. */
    const size_t needed = lsl_sealed_bytes(length, 0);
    FUZZ_REQUIRE(needed == LSL_HEADER_BYTES(0) + length + LSL_CHUNK_OVERHEAD * (length > LSL_CHUNK_BYTES ? 2 : 1));
    uint8_t *sealed = exactly(needed, 0xee);
    uint8_t *short_buffer = exactly(needed - 1, 0xee);
    size_t sealed_length = 99;
    FUZZ_REQUIRE(lsl_seal(short_buffer, needed - 1, &sealed_length, message, length, nullptr, 0, shared_key) ==
                 LSL_ERROR_CAPACITY);
    FUZZ_REQUIRE(sealed_length == 0);
    for (size_t i = 0; i < needed - 1; i++) {
        FUZZ_REQUIRE(short_buffer[i] == 0xee);
    }
    free(short_buffer);
    FUZZ_REQUIRE(lsl_seal(sealed, needed, &sealed_length, message, length, nullptr, 0, shared_key) == LSL_OK);
    FUZZ_REQUIRE(sealed_length == needed);

    uint8_t *opened = exactly(length, 0xee);
    size_t opened_length = 99;
    FUZZ_REQUIRE(lsl_open(opened, length, &opened_length, sealed, needed, nullptr, shared_key) == LSL_OK);
    FUZZ_REQUIRE(opened_length == length && equal(opened, message, length));

    if ((options & 1) != 0) {
        memset(opened, 0xee, length);
        FUZZ_REQUIRE(lsl_open(opened, length, &opened_length, sealed, needed, nullptr, other_key) ==
                     LSL_ERROR_AUTHENTICATION);
        FUZZ_REQUIRE(opened_length == 0);
        for (size_t i = 0; i < length; i++) {
            FUZZ_REQUIRE(opened[i] == 0xee);
        }
    }

    /* What lsl_seal wrote, opened a chunk at a time. */
    lsl_stream stream;
    size_t header_length = 0;
    FUZZ_REQUIRE(lsl_header_length(sealed, &header_length) == LSL_OK && header_length == LSL_HEADER_BYTES(0));
    FUZZ_REQUIRE(lsl_open_start(&stream, sealed, header_length, nullptr, shared_key) == LSL_OK);
    const bool in_place = (options & 2) != 0;
    for (size_t done = 0;;) {
        const bool last = length - done <= LSL_CHUNK_BYTES;
        const size_t piece = last ? length - done : LSL_CHUNK_BYTES;
        const uint8_t *from = sealed + header_length + done + (done / LSL_CHUNK_BYTES) * LSL_CHUNK_OVERHEAD;
        uint8_t *chunk = exactly(piece + LSL_CHUNK_OVERHEAD, 0);
        memcpy(chunk, from, piece + LSL_CHUNK_OVERHEAD);
        uint8_t *out = in_place ? chunk : exactly(piece, 0xee);
        FUZZ_REQUIRE(lsl_open_chunk(&stream, out, chunk, piece + LSL_CHUNK_OVERHEAD, last) == LSL_OK);
        FUZZ_REQUIRE(equal(out, message + done, piece));
        if (!in_place) {
            free(out);
        }
        free(chunk);
        done += piece;
        if (last) {
            break;
        }
    }

    /* Sealed a chunk at a time, opened whole. */
    uint8_t *pieces = exactly(needed, 0xee);
    FUZZ_REQUIRE(lsl_seal_start(&stream, pieces, LSL_HEADER_BYTES(0), nullptr, 0, shared_key) == LSL_OK);
    size_t at = LSL_HEADER_BYTES(0);
    for (size_t done = 0;;) {
        const bool last = length - done <= LSL_CHUNK_BYTES;
        const size_t piece = last ? length - done : LSL_CHUNK_BYTES;
        uint8_t *chunk = exactly(piece + LSL_CHUNK_OVERHEAD, 0);
        if (piece > 0) {
            memcpy(chunk, message + done, piece);
        }
        if (in_place) {
            FUZZ_REQUIRE(lsl_seal_chunk(&stream, chunk, chunk, piece, last) == LSL_OK);
        } else {
            uint8_t *plain = exactly(piece, 0);
            if (piece > 0) {
                memcpy(plain, message + done, piece);
            }
            FUZZ_REQUIRE(lsl_seal_chunk(&stream, chunk, plain, piece, last) == LSL_OK);
            free(plain);
        }
        memcpy(pieces + at, chunk, piece + LSL_CHUNK_OVERHEAD);
        free(chunk);
        at += piece + LSL_CHUNK_OVERHEAD;
        done += piece;
        if (last) {
            break;
        }
    }
    FUZZ_REQUIRE(at == needed);
    memset(opened, 0xee, length);
    FUZZ_REQUIRE(lsl_open(opened, length, &opened_length, pieces, needed, nullptr, shared_key) == LSL_OK);
    FUZZ_REQUIRE(opened_length == length && equal(opened, message, length));

    free(pieces);
    free(opened);
    free(sealed);
    free(message);
    return 0;
}

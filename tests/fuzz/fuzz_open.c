/*
 * fuzz_open: bytes that claim to be a sealed message, given to every call
 * that opens one.
 *
 * The first byte of the input, modulo 6, says what the rest is:
 *
 *   0 to 3   the sealed message itself. Bit 0 says whether the opener
 *            holds a shared key, bit 1 whether it holds a key pair.
 *   4        changes (fuzz_change) to a message of 300 bytes that was
 *            sealed with the shared key
 *   5        changes to one of two chunks, 65,536 and 200 bytes
 *
 * What must hold, whatever the bytes are:
 *
 *   - lsl_open, and the calls that open a chunk at a time on the same
 *     bytes, give the same status and the same message;
 *   - a message that was changed does not open, and one that was not
 *     opens to what was sealed;
 *   - of a message that does not open nothing is given: its length is 0,
 *     and the buffer holds zeros or what it held before;
 *   - a buffer of exactly the message's length is enough, and one byte
 *     less gives LSL_ERROR_CAPACITY.
 *
 * FUZZ_RUNS: 6000
 */

#include "fuzz.h"

#define FULL (LSL_CHUNK_BYTES + LSL_CHUNK_OVERHEAD)
#define SMALL_BYTES 300
#define LARGE_BYTES (LSL_CHUNK_BYTES + 200)
#define ROOM (8 * 64)

typedef struct {
    const uint8_t *message;
    size_t length;
    uint8_t *sealed;
    size_t sealed_length;
} sealed_template;

static uint8_t shared_key[LSL_SHARED_KEY_BYTES];
static lsl_keypair pair;
static uint8_t plain[LARGE_BYTES];
static uint8_t small_sealed[LSL_HEADER_BYTES(0) + SMALL_BYTES + LSL_CHUNK_OVERHEAD];
static uint8_t large_sealed[LSL_HEADER_BYTES(0) + LARGE_BYTES + 2 * LSL_CHUNK_OVERHEAD];
static sealed_template templates[2];
static uint8_t work[sizeof large_sealed + ROOM];

int LLVMFuzzerInitialize(int *argc, char ***argv);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    uint8_t secret[LSL_SECRET_KEY_BYTES];
    fuzz_bytes(shared_key, sizeof shared_key, "shared key");
    fuzz_bytes(secret, sizeof secret, "secret key");
    fuzz_bytes(plain, sizeof plain, "message");
    lsl_keypair_expand(&pair, secret);
    templates[0] = (sealed_template){ plain, SMALL_BYTES, small_sealed, 0 };
    templates[1] = (sealed_template){ plain, LARGE_BYTES, large_sealed, 0 };
    templates[0].sealed_length =
        fuzz_seal(small_sealed, sizeof small_sealed, plain, SMALL_BYTES, nullptr, 0, shared_key, "small");
    templates[1].sealed_length =
        fuzz_seal(large_sealed, sizeof large_sealed, plain, LARGE_BYTES, nullptr, 0, shared_key, "large");
    return 0;
}

/* A buffer of exactly that many bytes, every one the marker. */
static uint8_t *exactly(size_t length, uint8_t marker) {
    uint8_t *bytes = malloc(length);
    FUZZ_REQUIRE(bytes != nullptr);
    if (length > 0) {
        memset(bytes, marker, length);
    }
    return bytes;
}

static uint8_t *copy_of(const uint8_t *from, size_t length) {
    uint8_t *bytes = malloc(length);
    FUZZ_REQUIRE(bytes != nullptr);
    if (length > 0) {
        memcpy(bytes, from, length);
    }
    return bytes;
}

/*
 * Open a message as a program that reads it from a file does: the first
 * 64 bytes, then the header, then a chunk at a time, each in a buffer of
 * its own size. The message goes to out, which has room for it; when a
 * step fails, nothing does.
 */
static lsl_status open_in_pieces(uint8_t *out, size_t *out_length, const uint8_t *sealed, size_t sealed_length,
                                 const lsl_keypair *keypair, const uint8_t *key) {
    *out_length = 0;
    if (sealed_length < LSL_PRELUDE_BYTES) {
        return LSL_ERROR_FORMAT;
    }
    uint8_t *prelude = copy_of(sealed, LSL_PRELUDE_BYTES);
    size_t header_length = 99;
    lsl_status status = lsl_header_length(prelude, &header_length);
    free(prelude);
    if (status != LSL_OK) {
        FUZZ_REQUIRE(status == LSL_ERROR_FORMAT && header_length == 0);
        return status;
    }
    if (header_length > sealed_length) {
        return LSL_ERROR_FORMAT;
    }

    lsl_stream stream;
    uint8_t *header = copy_of(sealed, header_length);
    status = lsl_open_start(&stream, header, header_length, keypair, key);
    free(header);
    if (status != LSL_OK) {
        /* A stream that did not start holds nothing. */
        static const lsl_stream none;
        FUZZ_REQUIRE(memcmp(&stream, &none, sizeof stream) == 0);
        return status;
    }

    const uint8_t *in = sealed + header_length;
    size_t left = sealed_length - header_length, written = 0;
    if (left < LSL_CHUNK_OVERHEAD) {
        lsl_stream_wipe(&stream);
        return LSL_ERROR_FORMAT;
    }
    for (;;) {
        const size_t now = left < FULL ? left : FULL;
        const bool last = left == now;
        if (now < LSL_CHUNK_OVERHEAD) {
            lsl_stream_wipe(&stream);
            status = LSL_ERROR_FORMAT;
            break;
        }
        uint8_t *piece = copy_of(in, now);
        uint8_t *opened = exactly(now - LSL_CHUNK_OVERHEAD, 0xee);
        status = lsl_open_chunk(&stream, opened, piece, now, last);
        if (status == LSL_OK && now > LSL_CHUNK_OVERHEAD) {
            memcpy(out + written, opened, now - LSL_CHUNK_OVERHEAD);
        } else if (status != LSL_OK) {
            FUZZ_REQUIRE(fuzz_nothing_given(opened, now - LSL_CHUNK_OVERHEAD, 0xee));
        }
        free(opened);
        free(piece);
        if (status != LSL_OK) {
            break;
        }
        written += now - LSL_CHUNK_OVERHEAD;
        in += now;
        left -= now;
        if (last) {
            *out_length = written;
            return LSL_OK;
        }
    }
    /* A stream that failed has ended. */
    uint8_t byte[LSL_CHUNK_OVERHEAD] = { 0 }, none;
    FUZZ_REQUIRE(lsl_open_chunk(&stream, &none, byte, sizeof byte, true) == LSL_ERROR_ARGUMENT);
    return status;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    fuzz_input input = { data, size, 0 };
    const uint32_t selector = fuzz_take(&input, 1) % 6;
    const lsl_keypair *keypair = nullptr;
    const uint8_t *key = shared_key;
    const sealed_template *from = nullptr;
    const uint8_t *bytes;
    size_t length;
    bool unchanged = false;

    if (selector < 4) {
        key = (selector & 1) != 0 ? shared_key : nullptr;
        keypair = (selector & 2) != 0 ? &pair : nullptr;
        length = fuzz_left(&input);
        bytes = length > 0 ? data + input.at : work;
    } else {
        from = &templates[selector - 4];
        memcpy(work, from->sealed, from->sealed_length);
        length = fuzz_change(work, from->sealed_length, sizeof work, &input);
        unchanged = length == from->sealed_length && memcmp(work, from->sealed, length) == 0;
        bytes = work;
    }

    /* The sealed bytes and the room for the message, each of its exact
     * size. No message is longer than its sealed bytes. */
    uint8_t *sealed = copy_of(bytes, length);
    uint8_t *whole = exactly(length, 0xee);
    uint8_t *pieces = exactly(length, 0xee);
    size_t whole_length = 99, pieces_length = 99;

    const lsl_status status = lsl_open(whole, length, &whole_length, sealed, length, keypair, key);
    if (from != nullptr) {
        FUZZ_REQUIRE((status == LSL_OK) == unchanged);
    }
    if (status == LSL_OK) {
        FUZZ_REQUIRE(from != nullptr && whole_length == from->length);
        FUZZ_REQUIRE(whole_length == 0 || memcmp(whole, from->message, whole_length) == 0);
    } else {
        FUZZ_REQUIRE(whole_length == 0);
        FUZZ_REQUIRE(fuzz_nothing_given(whole, length, 0xee));
    }

    /* A chunk at a time: the same status, the same message. */
    const lsl_status status_pieces = open_in_pieces(pieces, &pieces_length, sealed, length, keypair, key);
    FUZZ_REQUIRE(status_pieces == status);
    FUZZ_REQUIRE(pieces_length == whole_length);
    FUZZ_REQUIRE(whole_length == 0 || memcmp(pieces, whole, whole_length) == 0);

    /* Room for exactly the message, and for one byte less. */
    if (status == LSL_OK) {
        uint8_t *exact = exactly(whole_length, 0xee);
        size_t exact_length = 99;
        FUZZ_REQUIRE(lsl_open(exact, whole_length, &exact_length, sealed, length, keypair, key) == LSL_OK);
        FUZZ_REQUIRE(exact_length == whole_length);
        FUZZ_REQUIRE(whole_length == 0 || memcmp(exact, whole, whole_length) == 0);
        free(exact);
        if (whole_length > 0) {
            uint8_t *less = exactly(whole_length - 1, 0xee);
            FUZZ_REQUIRE(lsl_open(less, whole_length - 1, &exact_length, sealed, length, keypair, key) ==
                         LSL_ERROR_CAPACITY);
            FUZZ_REQUIRE(exact_length == 0);
            FUZZ_REQUIRE(fuzz_nothing_given(less, whole_length - 1, 0xee));
            free(less);
        }
    }

    free(pieces);
    free(whole);
    free(sealed);
    return 0;
}

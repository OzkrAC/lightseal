/*
 * fuzz_stream: the calls that seal and open a message a chunk at a time,
 * in any order and with any lengths, against a model of what
 * <lightseal/lightseal.h> says of them.
 *
 * The input is a list of steps, up to 16, each a byte that says which
 * and then its numbers:
 *
 *   0  seal a chunk: one of six lengths around a chunk's, last or not
 *   1  open one of the chunks sealed so far: as it is, with a byte
 *      changed, or cut; said to be the last or not
 *   2  start opening again, from the header
 *   3  wipe the stream that opens
 *   4  give each stream to the call for the other direction
 *   5  give a call a null pointer where it needs bytes
 *
 * The model knows how many chunks each stream has done and whether it
 * has ended, and from that what every call returns:
 *
 *   - a chunk that is not the last is full, and the last one is empty
 *     only when it is the first; a call that breaks this changes nothing;
 *   - a chunk opens only at the place it was sealed at, with the mark it
 *     was sealed with, and unchanged;
 *   - a stream ends with its last chunk and with the first failure of
 *     the format or of a tag, and a stream that ended refuses every call.
 *
 * Every buffer is of its exact size, from malloc.
 *
 * FUZZ_RUNS: 3000
 */

#include "fuzz.h"

#define FULL (LSL_CHUNK_BYTES + LSL_CHUNK_OVERHEAD)
#define SLOTS 8
#define STEPS 16

typedef struct {
    uint8_t *sealed;
    size_t length;   /* of the chunk before it was sealed */
    uint64_t index;  /* how many chunks were sealed before it */
    bool last;
} sealed_chunk;

static uint8_t shared_key[LSL_SHARED_KEY_BYTES];
static uint8_t plain[LSL_CHUNK_BYTES + 1];

int LLVMFuzzerInitialize(int *argc, char ***argv);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    fuzz_bytes(shared_key, sizeof shared_key, "shared key");
    fuzz_bytes(plain, sizeof plain, "chunks");
    return 0;
}

/* Every byte of a stream that ended is zero. */
static bool is_wiped(const lsl_stream *stream) {
    static const lsl_stream none;
    return memcmp(stream, &none, sizeof none) == 0;
}

/* What a stream holds, without the bytes between its fields. */
static bool same(const lsl_stream *a, const lsl_stream *b) {
    return memcmp(a->key, b->key, sizeof a->key) == 0 && a->chunks == b->chunks && a->state == b->state;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const size_t lengths[6] = { 0, 1, 100, LSL_CHUNK_BYTES - 1, LSL_CHUNK_BYTES, LSL_CHUNK_BYTES + 1 };
    fuzz_input input = { data, size, 0 };
    sealed_chunk slots[SLOTS] = { 0 };
    uint32_t slot_count = 0;
    uint8_t header[LSL_HEADER_BYTES(0)];
    lsl_keccak source;
    lsl_stream sealing, opening;

    fuzz_random_start(&source, "stream");
    FUZZ_REQUIRE(lsl_seal_start_with(&sealing, header, sizeof header, nullptr, 0, shared_key, fuzz_random_next,
                                     &source) == LSL_OK);
    FUZZ_REQUIRE(lsl_open_start(&opening, header, sizeof header, nullptr, shared_key) == LSL_OK);
    /* The model. */
    bool sealing_alive = true, opening_alive = true;
    uint64_t sealed_count = 0, opened_count = 0;

    for (uint32_t step = 0; step < STEPS && fuzz_left(&input) > 0; step++) {
        const uint32_t kind = fuzz_take(&input, 1) % 6;
        if (kind == 0) {
            const size_t length = lengths[fuzz_take(&input, 1) % 6];
            const bool last = (fuzz_take(&input, 1) & 1) != 0;
            uint8_t *sealed = malloc(length + LSL_CHUNK_OVERHEAD);
            FUZZ_REQUIRE(sealed != nullptr);
            memset(sealed, 0xee, length + LSL_CHUNK_OVERHEAD);
            const lsl_stream before = sealing;
            const lsl_status status = lsl_seal_chunk(&sealing, sealed, plain, length, last);

            const bool fits = last ? length <= LSL_CHUNK_BYTES && (length > 0 || sealed_count == 0)
                                   : length == LSL_CHUNK_BYTES;
            if (!sealing_alive || !fits) {
                FUZZ_REQUIRE(status == LSL_ERROR_ARGUMENT);
                FUZZ_REQUIRE(same(&sealing, &before));
                for (size_t i = 0; i < length + LSL_CHUNK_OVERHEAD; i++) {
                    FUZZ_REQUIRE(sealed[i] == 0xee);
                }
                free(sealed);
                continue;
            }
            FUZZ_REQUIRE(status == LSL_OK);
            sealed_chunk *slot = &slots[slot_count < SLOTS ? slot_count++ : sealed_count % SLOTS];
            free(slot->sealed);
            *slot = (sealed_chunk){ sealed, length, sealed_count, last };
            sealed_count++;
            if (last) {
                sealing_alive = false;
                FUZZ_REQUIRE(is_wiped(&sealing));
            }
        } else if (kind == 1) {
            if (slot_count == 0) {
                continue;
            }
            const sealed_chunk *slot = &slots[fuzz_take(&input, 1) % slot_count];
            const bool last = (fuzz_take(&input, 1) & 1) != 0;
            const uint32_t how = fuzz_take(&input, 1) % 5;
            const size_t whole = slot->length + LSL_CHUNK_OVERHEAD;
            size_t given = whole;
            bool changed = false;
            if (how == 1) {
                given = whole - 1;
            } else if (how == 2) {
                given = LSL_CHUNK_OVERHEAD;
            } else if (how == 3) {
                given = fuzz_take(&input, 1) % LSL_CHUNK_OVERHEAD;
            }
            uint8_t *sealed = malloc(given);
            FUZZ_REQUIRE(sealed != nullptr);
            if (given > 0) {
                memcpy(sealed, slot->sealed, given);
            }
            if (how == 4) {
                sealed[fuzz_take(&input, 4) % given] ^= (uint8_t)(1u << (fuzz_take(&input, 1) % 8));
                changed = true;
            }
            const size_t room = given >= LSL_CHUNK_OVERHEAD ? given - LSL_CHUNK_OVERHEAD : 0;
            uint8_t *opened = malloc(room);
            FUZZ_REQUIRE(opened != nullptr);
            if (room > 0) {
                memset(opened, 0xee, room);
            }
            const lsl_stream before = opening;
            const lsl_status status = lsl_open_chunk(&opening, opened, sealed, given, last);

            if (!opening_alive || (!last && given != FULL)) {
                /* Not a call the stream takes: nothing changes. */
                FUZZ_REQUIRE(status == LSL_ERROR_ARGUMENT);
                FUZZ_REQUIRE(same(&opening, &before));
                FUZZ_REQUIRE(fuzz_nothing_given(opened, room, 0xee));
            } else if (given < LSL_CHUNK_OVERHEAD || given > FULL ||
                       (given == LSL_CHUNK_OVERHEAD && opened_count > 0)) {
                /* Not a chunk that the format has. */
                FUZZ_REQUIRE(status == LSL_ERROR_FORMAT);
                FUZZ_REQUIRE(is_wiped(&opening));
                opening_alive = false;
            } else if (given == whole && !changed && slot->index == opened_count && slot->last == last) {
                FUZZ_REQUIRE(status == LSL_OK);
                FUZZ_REQUIRE(room == 0 || memcmp(opened, plain, room) == 0);
                opened_count++;
                if (last) {
                    opening_alive = false;
                    FUZZ_REQUIRE(is_wiped(&opening));
                }
            } else {
                /* Another chunk's place or mark, or other bytes. */
                FUZZ_REQUIRE(status == LSL_ERROR_AUTHENTICATION);
                FUZZ_REQUIRE(is_wiped(&opening));
                for (size_t i = 0; i < room; i++) {
                    FUZZ_REQUIRE(opened[i] == 0);
                }
                opening_alive = false;
            }
            free(opened);
            free(sealed);
        } else if (kind == 2) {
            FUZZ_REQUIRE(lsl_open_start(&opening, header, sizeof header, nullptr, shared_key) == LSL_OK);
            opening_alive = true;
            opened_count = 0;
        } else if (kind == 3) {
            lsl_stream_wipe(&opening);
            FUZZ_REQUIRE(is_wiped(&opening));
            opening_alive = false;
        } else if (kind == 4) {
            /* A stream that seals does not open, and the other way; each
             * stays as it was. */
            uint8_t chunk[100 + LSL_CHUNK_OVERHEAD], out[100 + LSL_CHUNK_OVERHEAD];
            const lsl_stream sealing_before = sealing, opening_before = opening;
            memset(chunk, 0x11, sizeof chunk);
            FUZZ_REQUIRE(lsl_open_chunk(&sealing, out, chunk, sizeof chunk, true) == LSL_ERROR_ARGUMENT);
            FUZZ_REQUIRE(lsl_seal_chunk(&opening, out, chunk, 100, true) == LSL_ERROR_ARGUMENT);
            FUZZ_REQUIRE(same(&sealing, &sealing_before));
            FUZZ_REQUIRE(same(&opening, &opening_before));
        } else {
            uint8_t chunk[100 + LSL_CHUNK_OVERHEAD], out[100 + LSL_CHUNK_OVERHEAD];
            const lsl_stream sealing_before = sealing, opening_before = opening;
            memset(chunk, 0x11, sizeof chunk);
            FUZZ_REQUIRE(lsl_seal_chunk(&sealing, nullptr, chunk, 100, true) == LSL_ERROR_ARGUMENT);
            FUZZ_REQUIRE(lsl_seal_chunk(&sealing, out, nullptr, 100, true) == LSL_ERROR_ARGUMENT);
            FUZZ_REQUIRE(lsl_seal_chunk(nullptr, out, chunk, 100, true) == LSL_ERROR_ARGUMENT);
            FUZZ_REQUIRE(lsl_open_chunk(&opening, nullptr, chunk, sizeof chunk, true) == LSL_ERROR_ARGUMENT);
            FUZZ_REQUIRE(lsl_open_chunk(&opening, out, nullptr, sizeof chunk, true) == LSL_ERROR_ARGUMENT);
            FUZZ_REQUIRE(lsl_open_chunk(nullptr, out, chunk, sizeof chunk, true) == LSL_ERROR_ARGUMENT);
            FUZZ_REQUIRE(same(&sealing, &sealing_before));
            FUZZ_REQUIRE(same(&opening, &opening_before));
        }
    }

    for (uint32_t i = 0; i < slot_count; i++) {
        free(slots[i].sealed);
    }
    lsl_stream_wipe(&sealing);
    lsl_stream_wipe(&opening);
    return 0;
}

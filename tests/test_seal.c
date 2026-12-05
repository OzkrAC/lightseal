/*
 * test_seal: sealed messages, of src/seal.c, against docs/format.md.
 *
 * First the bytes: a header and its chunks are made again here from the
 * document, with the hash, the cipher and the KEM called directly, and
 * compared with what the library wrote, for a source of random bytes that
 * repeats. Then what opening promises: every length round-trips, every
 * recipient opens and nobody else does, and a message that was changed in
 * any bit, cut anywhere, extended, or put together from the chunks of
 * others is refused, with nothing given out.
 *
 * Opening a message sealed to a public key costs a decapsulation, about
 * 20 ms, so the tests that try thousands of changes use messages sealed
 * with a shared key alone, which cost none, and the ones for stanzas try
 * a chosen few. Three key pairs are expanded in main, before the first
 * test.
 */

#include "test.h"
#include "common.h"

#include <lightseal/lightseal.h>

#include "chacha20poly1305.h"
#include "hybrid.h"
#include "keccak.h"
#include "seal.h"

#include "vectors/format_vectors.h"

#define MESSAGE_MAX 200000
#define FULL (LSL_CHUNK_BYTES + LSL_CHUNK_OVERHEAD)

static lsl_keypair alice, bob, eve;
static uint8_t alice_public[LSL_PUBLIC_KEY_BYTES], bob_public[LSL_PUBLIC_KEY_BYTES];
static uint8_t shared_key[LSL_SHARED_KEY_BYTES], other_shared_key[LSL_SHARED_KEY_BYTES];

static uint8_t message[MESSAGE_MAX];
static uint8_t opened[MESSAGE_MAX + 1];
static uint8_t sealed[LSL_HEADER_BYTES(2) + MESSAGE_MAX + 4 * LSL_CHUNK_OVERHEAD + FULL];
static uint8_t built[LSL_HEADER_BYTES(2) + 4096];

/* --- The format, from docs/format.md --- */

/* A label: the text, then zeros to 32 bytes. */
static void label(uint8_t out[32], const char *text) {
    size_t i = 0;
    for (; text[i] != '\0'; i++) {
        out[i] = (uint8_t)text[i];
    }
    for (; i < 32; i++) {
        out[i] = 0;
    }
}

/* SHAKE256(label || message key || shared key || SHA3-512(header before
 * its tag)), 32 bytes: the header's tag and the chunks' key, by label. A
 * key that is not there is 32 zero bytes. */
static void derive(uint8_t out[32], const char *text, const uint8_t *message_key, const uint8_t *shared,
                   const uint8_t *header, size_t hashed) {
    uint8_t input[32 + 32 + 32 + 64] = { 0 };
    label(input, text);
    if (message_key != nullptr) {
        test_copy(input + 32, message_key, 32);
    }
    if (shared != nullptr) {
        test_copy(input + 64, shared, 32);
    }
    lsl_sha3_512(header, hashed, input + 96);
    lsl_shake256(input, sizeof input, out, 32);
}

/* A chunk's nonce: three zero bytes, the number of chunks before it as
 * 64 bits, high byte first, and 1 for the last chunk or 0. */
static void chunk_nonce(uint8_t nonce[12], uint64_t index, bool last) {
    nonce[0] = nonce[1] = nonce[2] = 0;
    for (uint32_t i = 0; i < 8; i++) {
        nonce[3 + i] = (uint8_t)(index >> (56 - 8 * i));
    }
    nonce[11] = last ? 1 : 0;
}

static void store16(uint8_t *out, uint32_t value) {
    out[0] = (uint8_t)value;
    out[1] = (uint8_t)(value >> 8);
}

static void store32(uint8_t *out, uint32_t value) {
    store16(out, value);
    store16(out + 2, value >> 16);
}

/* --- Sizes --- */

static void test_sizes(void) {
    TEST_ASSERT_EQ(LSL_CHUNK_BYTES, 65536);
    TEST_ASSERT_EQ(LSL_CHUNK_OVERHEAD, 16);
    TEST_ASSERT_EQ(LSL_PRELUDE_BYTES, 64);
    TEST_ASSERT_EQ(LSL_STANZA_BYTES, 8 + 23320 + 48);
    TEST_ASSERT_EQ(LSL_HEADER_BYTES(0), (size_t)96);
    TEST_ASSERT_EQ(LSL_HEADER_BYTES(1), (size_t)(96 + 23376));
    TEST_ASSERT_EQ(LSL_HEADER_BYTES(3), (size_t)(96 + 3 * 23376));

    static const struct {
        size_t length;
        size_t chunks;
    } cases[] = {
        { 0, 1 }, { 1, 1 }, { 65535, 1 }, { 65536, 1 }, { 65537, 2 }, { 131072, 2 }, { 131073, 3 }, { 1u << 30, 16384 },
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        for (uint32_t n = 0; n < 3; n++) {
            TEST_ASSERT_EQ(lsl_sealed_bytes(cases[i].length, n),
                           LSL_HEADER_BYTES(n) + cases[i].length + 16 * cases[i].chunks);
        }
    }
    TEST_ASSERT_EQ(lsl_sealed_bytes(5, LSL_RECIPIENTS_MAX), LSL_HEADER_BYTES(65535) + 5 + 16);
    /* Too many recipients, and lengths that no size_t holds sealed. */
    TEST_ASSERT_EQ(lsl_sealed_bytes(5, LSL_RECIPIENTS_MAX + 1), (size_t)0);
    TEST_ASSERT_EQ(lsl_sealed_bytes(5, UINT32_MAX), (size_t)0);
    TEST_ASSERT_EQ(lsl_sealed_bytes(SIZE_MAX, 0), (size_t)0);
    TEST_ASSERT_EQ(lsl_sealed_bytes(SIZE_MAX - 96, 0), (size_t)0);
    TEST_ASSERT_EQ(lsl_sealed_bytes(SIZE_MAX - 96 - 16, 0), (size_t)0);
}

/* --- The bytes of a header --- */

static void test_header_of_a_shared_key_message(void) {
    test_random source, again;
    lsl_stream stream;
    uint8_t header[96], nonce[32], tag[32], key[32], next_a[16], next_b[16];
    test_random_start(&source, 1);
    test_random_start(&again, 1);
    TEST_REQUIRE_EQ(lsl_seal_start_with(&stream, header, sizeof header, nullptr, 0, shared_key, test_random_next,
                                        &source),
                    LSL_OK);

    /* The 64 bytes that say what follows: the name, two zero bytes, version
     * 1, the flags with bit 0 for the shared key, a zero byte, no
     * stanzas, the header's length in 8 bytes, 8 zero bytes, and 32
     * random bytes, the first that were drawn. */
    static const uint8_t start[32] = {
        'l', 'i', 'g', 'h', 't', 's', 'e', 'a', 'l', 0, 0, 1, 0x01, 0, 0, 0, 96, 0, 0, 0, 0, 0, 0, 0,
    };
    TEST_REQUIRE(test_random_next(&again, nonce, sizeof nonce));
    TEST_ASSERT(test_bytes_equal(header, start, 32));
    TEST_ASSERT(test_bytes_equal(header + 32, nonce, 32));

    /* The tag, and the key of the chunks: with no stanza, the message's
     * key is zeros. */
    derive(tag, "lightseal v1 header tag", nullptr, shared_key, header, 64);
    TEST_ASSERT(test_bytes_equal(header + 64, tag, 32));
    derive(key, "lightseal v1 payload key", nullptr, shared_key, header, 64);
    TEST_ASSERT(test_bytes_equal(stream.key, key, 32));
    TEST_ASSERT_EQ(stream.chunks, 0u);

    /* Nothing more was drawn than the 32 bytes. */
    TEST_REQUIRE(test_random_next(&source, next_a, sizeof next_a));
    TEST_REQUIRE(test_random_next(&again, next_b, sizeof next_b));
    TEST_ASSERT(test_bytes_equal(next_a, next_b, sizeof next_a));
}

static void test_header_with_a_recipient(void) {
    static uint8_t header[LSL_HEADER_BYTES(1)], ciphertext[LSL_KEM_CIPHERTEXT_BYTES];
    const uint8_t *recipients[1] = { alice_public };
    for (uint32_t with_shared = 0; with_shared < 2; with_shared++) {
        const uint8_t *shared = with_shared ? shared_key : nullptr;
        test_random source, again;
        lsl_stream stream;
        uint8_t nonce[32], message_key[32], seed[184], kem_secret[32], wrap_input[64], wrap_key[32];
        uint8_t wrapped[48], tag[32], key[32];
        static const uint8_t zero_nonce[12] = { 0 };
        test_random_start(&source, 2 + with_shared);
        test_random_start(&again, 2 + with_shared);
        TEST_REQUIRE_EQ(lsl_seal_start_with(&stream, header, sizeof header, recipients, 1, shared, test_random_next,
                                            &source),
                        LSL_OK);

        /* The draws, in order: the nonce, the message's key, and 184
         * bytes for the one recipient's KEM ciphertext. */
        TEST_REQUIRE(test_random_next(&again, nonce, sizeof nonce));
        TEST_REQUIRE(test_random_next(&again, message_key, sizeof message_key));
        TEST_REQUIRE(test_random_next(&again, seed, sizeof seed));

        /* One stanza, and a header of 64 + 23376 + 32 = 23472 = 0x5bb0
         * bytes. */
        uint8_t start[32] = { 'l', 'i', 'g', 'h', 't', 's', 'e', 'a', 'l', 0, 0, 1, 0, 0, 1, 0, 0xb0, 0x5b };
        start[12] = with_shared ? 0x01 : 0x00;
        TEST_ASSERT(test_bytes_equal(header, start, 32));
        TEST_ASSERT(test_bytes_equal(header + 32, nonce, 32));

        /* The stanza: kind 1, 16 zero bits, and the length of its body,
         * 23320 + 32 + 16 = 23368 = 0x5b48. */
        static const uint8_t stanza_head[8] = { 1, 0, 0, 0, 0x48, 0x5b, 0, 0 };
        TEST_ASSERT(test_bytes_equal(header + 64, stanza_head, 8));

        /* Its body: the KEM ciphertext for the recipient, then the
         * message's key sealed under SHAKE256(label || KEM secret) with a
         * nonce of zeros and no associated data. */
        TEST_REQUIRE(lsl_kem_encapsulate_seeded(ciphertext, kem_secret, alice_public, seed));
        TEST_ASSERT(test_bytes_equal(header + 72, ciphertext, sizeof ciphertext));
        label(wrap_input, "lightseal v1 wrap key");
        test_copy(wrap_input + 32, kem_secret, 32);
        lsl_shake256(wrap_input, sizeof wrap_input, wrap_key, 32);
        TEST_REQUIRE(lsl_aead_seal(wrap_key, zero_nonce, nullptr, 0, message_key, 32, wrapped, wrapped + 32));
        TEST_ASSERT(test_bytes_equal(header + 72 + 23320, wrapped, 48));

        /* The tag over everything before it, and the chunks' key. */
        const size_t hashed = sizeof header - 32;
        derive(tag, "lightseal v1 header tag", message_key, shared, header, hashed);
        TEST_ASSERT(test_bytes_equal(header + hashed, tag, 32));
        derive(key, "lightseal v1 payload key", message_key, shared, header, hashed);
        TEST_ASSERT(test_bytes_equal(stream.key, key, 32));
    }
}

/* The chunks: each LSL_CHUNK_BYTES of the message sealed with the chunks'
 * key, no associated data, and a nonce that counts them and marks the
 * last; the tag follows each. */
static void test_chunks_are_counted_and_the_last_is_marked(void) {
    const size_t length = 2 * LSL_CHUNK_BYTES + 1;
    size_t sealed_length = 0;
    uint8_t key[32], nonce[12];
    TEST_REQUIRE_EQ(lsl_seal(sealed, sizeof sealed, &sealed_length, message, length, nullptr, 0, shared_key), LSL_OK);
    TEST_REQUIRE_EQ(sealed_length, 96 + length + 3 * 16);
    derive(key, "lightseal v1 payload key", nullptr, shared_key, sealed, 64);

    const uint8_t *chunk = sealed + 96;
    chunk_nonce(nonce, 0, false);
    TEST_ASSERT(lsl_aead_open(key, nonce, nullptr, 0, chunk, LSL_CHUNK_BYTES, chunk + LSL_CHUNK_BYTES, opened));
    TEST_ASSERT(test_bytes_equal(opened, message, LSL_CHUNK_BYTES));
    chunk += FULL;
    chunk_nonce(nonce, 1, false);
    TEST_ASSERT(lsl_aead_open(key, nonce, nullptr, 0, chunk, LSL_CHUNK_BYTES, chunk + LSL_CHUNK_BYTES, opened));
    TEST_ASSERT(test_bytes_equal(opened, message + LSL_CHUNK_BYTES, LSL_CHUNK_BYTES));
    chunk += FULL;
    chunk_nonce(nonce, 2, true);
    TEST_ASSERT(lsl_aead_open(key, nonce, nullptr, 0, chunk, 1, chunk + 1, opened));
    TEST_ASSERT_EQ(opened[0], message[2 * LSL_CHUNK_BYTES]);
    /* Without the mark it is not the last chunk's tag. */
    chunk_nonce(nonce, 2, false);
    TEST_ASSERT(!lsl_aead_open(key, nonce, nullptr, 0, chunk, 1, chunk + 1, opened));

    /* The counter is the nonce's bytes 3 to 10, high byte first. */
    chunk_nonce(nonce, 0x0102030405060708u, true);
    static const uint8_t expect[12] = { 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 1 };
    TEST_ASSERT(test_bytes_equal(nonce, expect, 12));
}

/* --- Round trips --- */

static const size_t lengths[] = { 0, 1, 15, 65535, 65536, 65537, 131072, 131073, MESSAGE_MAX };

static void test_every_length_with_a_shared_key(void) {
    for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
        const size_t length = lengths[i];
        size_t sealed_length = 0, opened_length = 99;
        TEST_REQUIRE_EQ(lsl_seal(sealed, sizeof sealed, &sealed_length, message, length, nullptr, 0, shared_key),
                        LSL_OK);
        TEST_ASSERT_EQ(sealed_length, lsl_sealed_bytes(length, 0));
        test_fill(opened, 0xee, sizeof opened);
        TEST_REQUIRE_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, nullptr, shared_key),
                        LSL_OK);
        TEST_ASSERT_EQ(opened_length, length);
        TEST_ASSERT(test_bytes_equal(opened, message, length));
        /* Nothing is written past the message. */
        TEST_ASSERT_EQ(opened[length], 0xee);

        /* A key pair that is given and not needed changes nothing. */
        TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, &alice, shared_key),
                       LSL_OK);
        TEST_ASSERT_EQ(opened_length, length);

        /* The exact capacity is enough; one byte less is not, and then
         * nothing is given out. */
        TEST_ASSERT_EQ(lsl_open(opened, length, &opened_length, sealed, sealed_length, nullptr, shared_key), LSL_OK);
        if (length > 0) {
            test_fill(opened, 0xee, length);
            TEST_ASSERT_EQ(lsl_open(opened, length - 1, &opened_length, sealed, sealed_length, nullptr, shared_key),
                           LSL_ERROR_CAPACITY);
            TEST_ASSERT_EQ(opened_length, (size_t)0);
            /* What was written of the chunks before the one that did not
             * fit is wiped. */
            size_t whole_chunks = (length - 1) / LSL_CHUNK_BYTES * LSL_CHUNK_BYTES;
            TEST_ASSERT(test_all_zero(opened, whole_chunks));
        }
    }
}

static void test_recipients_open_and_others_do_not(void) {
    const uint8_t *recipients[2] = { alice_public, bob_public };
    static const struct {
        uint32_t count;
        bool shared;
        size_t length;
    } cases[] = {
        { 1, false, 0 }, { 1, false, 65537 }, { 1, true, 1 }, { 2, false, 15 }, { 2, true, 131073 },
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        const uint32_t count = cases[i].count;
        const size_t length = cases[i].length;
        const uint8_t *shared = cases[i].shared ? shared_key : nullptr;
        size_t sealed_length = 0, opened_length = 99;
        TEST_REQUIRE_EQ(lsl_seal(sealed, sizeof sealed, &sealed_length, message, length, recipients, count, shared),
                        LSL_OK);
        TEST_ASSERT_EQ(sealed_length, lsl_sealed_bytes(length, count));

        /* alice always; bob when the message has his stanza, the second;
         * eve never. */
        const lsl_keypair *openers[3] = { &alice, &bob, &eve };
        for (uint32_t who = 0; who < 3; who++) {
            lsl_status expect = who < count ? LSL_OK : LSL_ERROR_NOT_RECIPIENT;
            test_fill(opened, 0xee, length + 1);
            TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, openers[who], shared),
                           expect);
            if (expect == LSL_OK) {
                TEST_ASSERT_EQ(opened_length, length);
                TEST_ASSERT(test_bytes_equal(opened, message, length));
            } else {
                TEST_ASSERT_EQ(opened_length, (size_t)0);
                TEST_ASSERT_EQ(opened[0], 0xee);
            }
        }
        /* A message with stanzas needs a key pair, whatever else is given. */
        TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, nullptr, shared),
                       LSL_ERROR_NOT_RECIPIENT);
        /* The shared key is needed when the message has one, and must
         * not be given when it has none. */
        TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, &alice,
                                cases[i].shared ? nullptr : shared_key),
                       LSL_ERROR_SHARED_KEY);
        if (cases[i].shared) {
            /* The right key pair and another shared key. */
            TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, &alice,
                                    other_shared_key),
                           LSL_ERROR_AUTHENTICATION);
            TEST_ASSERT_EQ(opened_length, (size_t)0);
        }
    }
}

static void test_shared_key_rules(void) {
    size_t sealed_length = 0, opened_length = 99;
    TEST_REQUIRE_EQ(lsl_seal(sealed, sizeof sealed, &sealed_length, message, 300, nullptr, 0, shared_key), LSL_OK);
    test_fill(opened, 0xee, 301);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, nullptr, nullptr),
                   LSL_ERROR_SHARED_KEY);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, &alice, nullptr),
                   LSL_ERROR_SHARED_KEY);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, nullptr, other_shared_key),
                   LSL_ERROR_AUTHENTICATION);
    TEST_ASSERT_EQ(opened_length, (size_t)0);
    TEST_ASSERT_EQ(opened[0], 0xee);

    /* Every bit of the shared key counts. */
    uint8_t near[32];
    uint32_t opened_with_a_wrong_key = 0;
    for (uint32_t bit = 0; bit < 256; bit++) {
        test_copy(near, shared_key, 32);
        near[bit / 8] ^= (uint8_t)(1u << (bit % 8));
        if (lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, nullptr, near) == LSL_OK) {
            opened_with_a_wrong_key++;
        }
    }
    TEST_ASSERT_EQ(opened_with_a_wrong_key, 0u);

    /* Two messages for one shared key have nothing in common after the
     * first 32 bytes: each has its own nonce, so its own keys. */
    static uint8_t second[96 + 300 + 16];
    size_t second_length = 0;
    TEST_REQUIRE_EQ(lsl_seal(second, sizeof second, &second_length, message, 300, nullptr, 0, shared_key), LSL_OK);
    TEST_ASSERT(test_bytes_equal(second, sealed, 32));
    TEST_ASSERT(!test_bytes_equal(second + 32, sealed + 32, 32));
    TEST_ASSERT(!test_bytes_equal(second + 64, sealed + 64, 32));
    TEST_ASSERT(!test_bytes_equal(second + 96, sealed + 96, 300));
    /* So the chunk of one does not open under the header of the other. */
    test_copy(second + 96, sealed + 96, 316);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, second, second_length, nullptr, shared_key),
                   LSL_ERROR_AUTHENTICATION);
}

/* --- What sealing refuses --- */

static void test_sealing_refuses(void) {
    const uint8_t *recipients[2] = { alice_public, bob_public };
    size_t sealed_length = 99;

    /* Nobody to open it. */
    TEST_ASSERT_EQ(lsl_seal(sealed, sizeof sealed, &sealed_length, message, 10, nullptr, 0, nullptr),
                   LSL_ERROR_ARGUMENT);
    TEST_ASSERT_EQ(sealed_length, (size_t)0);
    TEST_ASSERT_EQ(lsl_seal(sealed, sizeof sealed, &sealed_length, message, 10, recipients, 0, nullptr),
                   LSL_ERROR_ARGUMENT);
    /* Null pointers where bytes are needed. */
    TEST_ASSERT_EQ(lsl_seal(nullptr, sizeof sealed, &sealed_length, message, 10, nullptr, 0, shared_key),
                   LSL_ERROR_ARGUMENT);
    TEST_ASSERT_EQ(lsl_seal(sealed, sizeof sealed, nullptr, message, 10, nullptr, 0, shared_key),
                   LSL_ERROR_ARGUMENT);
    TEST_ASSERT_EQ(lsl_seal(sealed, sizeof sealed, &sealed_length, nullptr, 10, nullptr, 0, shared_key),
                   LSL_ERROR_ARGUMENT);
    TEST_ASSERT_EQ(lsl_seal(sealed, sizeof sealed, &sealed_length, message, 10, nullptr, 1, shared_key),
                   LSL_ERROR_ARGUMENT);
    /* More recipients than a header counts. */
    TEST_ASSERT_EQ(lsl_seal(sealed, sizeof sealed, &sealed_length, message, 10, recipients, LSL_RECIPIENTS_MAX + 1,
                            shared_key),
                   LSL_ERROR_ARGUMENT);

    /* A buffer one byte short: nothing is written. */
    const size_t needed = lsl_sealed_bytes(10, 0);
    test_fill(sealed, 0xee, needed);
    TEST_ASSERT_EQ(lsl_seal(sealed, needed - 1, &sealed_length, message, 10, nullptr, 0, shared_key),
                   LSL_ERROR_CAPACITY);
    TEST_ASSERT_EQ(sealed_length, (size_t)0);
    TEST_ASSERT_EQ(sealed[0], 0xee);
    TEST_ASSERT_EQ(lsl_seal(sealed, needed, &sealed_length, message, 10, nullptr, 0, shared_key), LSL_OK);
    TEST_ASSERT_EQ(sealed_length, needed);

    /* A recipient that is null, and one whose key is damaged: found
     * before anything is drawn or written, also when it is the second. */
    static uint8_t damaged[LSL_PUBLIC_KEY_BYTES];
    test_copy(damaged, bob_public, sizeof damaged);
    damaged[0] = 0xff;
    damaged[1] |= 0x0f;
    const uint8_t *with_null[2] = { alice_public, nullptr };
    const uint8_t *with_damaged[2] = { alice_public, damaged };
    test_fill(sealed, 0xee, 64);
    TEST_ASSERT_EQ(lsl_seal(sealed, sizeof sealed, &sealed_length, message, 10, with_null, 2, nullptr),
                   LSL_ERROR_ARGUMENT);
    TEST_ASSERT_EQ(lsl_seal(sealed, sizeof sealed, &sealed_length, message, 10, with_damaged, 2, nullptr),
                   LSL_ERROR_PUBLIC_KEY);
    TEST_ASSERT_EQ(sealed_length, (size_t)0);
    TEST_ASSERT_EQ(sealed[0], 0xee);
}

/* When the source of random bytes fails, at any of its draws, there is no
 * header and no stream: both are zeros. */
static void test_no_random_bytes_no_header(void) {
    static uint8_t header[LSL_HEADER_BYTES(2)];
    const uint8_t *recipients[2] = { alice_public, bob_public };
    for (uint32_t count = 0; count <= 2; count++) {
        /* The nonce; then, with recipients, the message's key and one
         * draw for each. */
        const uint32_t draws = count == 0 ? 1 : 2 + count;
        for (uint32_t budget = 0; budget <= draws; budget++) {
            test_random source;
            lsl_stream stream;
            test_random_start(&source, 20 + count);
            source.budget = budget;
            test_fill(header, 0xee, sizeof header);
            test_fill((uint8_t *)&stream, 0xee, sizeof stream);
            lsl_status status = lsl_seal_start_with(&stream, header, sizeof header, recipients, count, shared_key,
                                                    test_random_next, &source);
            if (budget < draws) {
                TEST_ASSERT_EQ(status, LSL_ERROR_RANDOM);
                TEST_ASSERT(test_all_zero(header, LSL_HEADER_BYTES(count)));
                TEST_ASSERT(test_all_zero((const uint8_t *)&stream, sizeof stream));
                uint8_t chunk[32];
                TEST_ASSERT_EQ(lsl_seal_chunk(&stream, chunk, message, 5, true), LSL_ERROR_ARGUMENT);
            } else {
                TEST_ASSERT_EQ(status, LSL_OK);
                TEST_ASSERT_EQ(source.budget, 0u);
            }
        }
    }
}

/* --- What opening refuses --- */

/* A message sealed with a shared key, 100 bytes, with every one of its
 * bits changed in turn: none opens, and each fails as its place says. */
static void test_every_changed_bit_is_refused(void) {
    size_t sealed_length = 0, opened_length = 99;
    TEST_REQUIRE_EQ(lsl_seal(sealed, sizeof sealed, &sealed_length, message, 100, nullptr, 0, shared_key), LSL_OK);
    TEST_REQUIRE_EQ(sealed_length, (size_t)(96 + 100 + 16));
    uint32_t wrong = 0;
    for (size_t at = 0; at < sealed_length; at++) {
        for (uint32_t bit = 0; bit < 8; bit++) {
            sealed[at] ^= (uint8_t)(1u << bit);
            test_fill(opened, 0xee, 100);
            lsl_status status = lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, nullptr,
                                         shared_key);
            sealed[at] ^= (uint8_t)(1u << bit);

            lsl_status expect;
            if (at == 12 && bit == 0) {
                /* The flag of the shared key, cleared: a message with no
                 * stanza and no shared key is not a message. */
                expect = LSL_ERROR_FORMAT;
            } else if (at < 32) {
                /* The name, the version, the unused flags and bytes, the
                 * count of stanzas and the header's length. */
                expect = LSL_ERROR_FORMAT;
            } else {
                /* The nonce, the header's tag, the chunk and its tag. */
                expect = LSL_ERROR_AUTHENTICATION;
            }
            /* Nothing is given out: the buffer is as it was, or zeros. */
            bool untouched = test_all_zero(opened, 100) || opened[0] == 0xee;
            if (status != expect || opened_length != 0 || !untouched) {
                wrong++;
                TEST_ASSERT_EQ(at, SIZE_MAX);
            }
        }
    }
    TEST_ASSERT_EQ(wrong, 0u);
    /* And unchanged it still opens. */
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, nullptr, shared_key), LSL_OK);
    TEST_ASSERT(opened_length == 100 && test_bytes_equal(opened, message, 100));
}

/* A message sealed to alice: its stanza's first 8 bytes changed in every
 * bit, and a bit in each part of the stanza's body, of the tag and of the
 * chunk. */
static void test_a_changed_stanza_is_refused(void) {
    const uint8_t *recipients[1] = { alice_public };
    size_t sealed_length = 0, opened_length = 99;
    TEST_REQUIRE_EQ(lsl_seal(sealed, sizeof sealed, &sealed_length, message, 50, recipients, 1, nullptr), LSL_OK);
    TEST_REQUIRE_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, &alice, nullptr), LSL_OK);

    /* The kind, the 16 zero bits and the length. A kind that is not 1 is
     * a stanza for a key of another kind, passed over, so the message is
     * then not for alice; the rest breaks the header's shape. */
    uint32_t wrong = 0;
    for (size_t at = 64; at < 72; at++) {
        for (uint32_t bit = 0; bit < 8; bit++) {
            sealed[at] ^= (uint8_t)(1u << bit);
            lsl_status status = lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, &alice, nullptr);
            sealed[at] ^= (uint8_t)(1u << bit);
            lsl_status expect = at < 66 ? LSL_ERROR_NOT_RECIPIENT : LSL_ERROR_FORMAT;
            wrong += status != expect || opened_length != 0;
        }
    }
    TEST_ASSERT_EQ(wrong, 0u);

    /* The body: ML-KEM's ciphertext, FrodoKEM's, the X448 key, the
     * sealed key of the message and its tag. Any change gives another
     * key to unwrap with, or another thing to unwrap, and the stanza no
     * longer opens. */
    static const size_t in_body[] = {
        72, 72 + 800, 72 + 1567, 72 + 1568, 72 + 1568 + 9000, 72 + 1568 + 21695, 72 + 23264, 72 + 23319,
        72 + 23320, 72 + 23320 + 31, 72 + 23320 + 32, 72 + 23320 + 47,
    };
    for (size_t i = 0; i < sizeof in_body / sizeof in_body[0]; i++) {
        sealed[in_body[i]] ^= 0x04;
        TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, &alice, nullptr),
                       LSL_ERROR_NOT_RECIPIENT);
        TEST_ASSERT_EQ(opened_length, (size_t)0);
        sealed[in_body[i]] ^= 0x04;
    }

    /* The nonce, the header's tag, the chunk and the chunk's tag: the
     * stanza opens, and the check after it fails. */
    const size_t header_length = LSL_HEADER_BYTES(1);
    static const size_t offsets_from_header_end[] = { 0, 49, 65 };
    const size_t after[] = { 32, 63, header_length - 32, header_length - 1 };
    for (size_t i = 0; i < sizeof after / sizeof after[0]; i++) {
        sealed[after[i]] ^= 0x80;
        TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, &alice, nullptr),
                       LSL_ERROR_AUTHENTICATION);
        sealed[after[i]] ^= 0x80;
    }
    for (size_t i = 0; i < sizeof offsets_from_header_end / sizeof offsets_from_header_end[0]; i++) {
        sealed[header_length + offsets_from_header_end[i]] ^= 0x01;
        test_fill(opened, 0xee, 50);
        TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, &alice, nullptr),
                       LSL_ERROR_AUTHENTICATION);
        TEST_ASSERT(test_all_zero(opened, 50) || opened[0] == 0xee);
        sealed[header_length + offsets_from_header_end[i]] ^= 0x01;
    }

    /* The flag of a shared key, set on a message that has none. */
    sealed[12] ^= 0x01;
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, &alice, nullptr),
                   LSL_ERROR_SHARED_KEY);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, &alice, shared_key),
                   LSL_ERROR_AUTHENTICATION);
    sealed[12] ^= 0x01;

    /* A key pair that was wiped is the caller's mistake, not the
     * message's. */
    static lsl_keypair wiped;
    test_fill((uint8_t *)&wiped, 0, sizeof wiped);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, &wiped, nullptr),
                   LSL_ERROR_ARGUMENT);

    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, &alice, nullptr), LSL_OK);
    TEST_ASSERT(opened_length == 50 && test_bytes_equal(opened, message, 50));
}

/* A message of three chunks, cut, extended and rearranged. */
static void test_cut_extended_and_rearranged(void) {
    const size_t length = 2 * LSL_CHUNK_BYTES + 1;
    size_t sealed_length = 0, opened_length = 99;
    TEST_REQUIRE_EQ(lsl_seal(sealed, sizeof sealed, &sealed_length, message, length, nullptr, 0, shared_key), LSL_OK);
    const size_t total = sealed_length;
    TEST_REQUIRE(total + FULL + 16 <= sizeof sealed);

    /* Cut by 1 to 17 bytes: into the last chunk's tag, to nothing left of
     * it, and one byte into the chunk before. */
    for (size_t cut = 1; cut <= 17; cut++) {
        lsl_status status = lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, total - cut, nullptr, shared_key);
        /* With all 17 bytes of the last chunk gone, the chunk before is
         * taken for the last; with less left than a tag, the lengths do
         * not add up. */
        TEST_ASSERT_EQ(status, cut == 17 ? LSL_ERROR_AUTHENTICATION : LSL_ERROR_FORMAT);
        TEST_ASSERT_EQ(opened_length, (size_t)0);
    }
    /* What was opened before the failure is wiped: nothing is given out
     * of a message that does not open whole. */
    test_fill(opened, 0xee, length);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, total - 17, nullptr, shared_key),
                   LSL_ERROR_AUTHENTICATION);
    TEST_ASSERT(test_all_zero(opened, 2 * LSL_CHUNK_BYTES));

    /* Cut at the end of the first chunk, in the middle of the second, at
     * the end of the header, inside the header and inside the prelude. */
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, 96 + FULL, nullptr, shared_key),
                   LSL_ERROR_AUTHENTICATION);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, 96 + FULL + 500, nullptr, shared_key),
                   LSL_ERROR_AUTHENTICATION);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, 96, nullptr, shared_key), LSL_ERROR_FORMAT);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, 96 + 15, nullptr, shared_key),
                   LSL_ERROR_FORMAT);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, 95, nullptr, shared_key), LSL_ERROR_FORMAT);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, 64, nullptr, shared_key), LSL_ERROR_FORMAT);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, 63, nullptr, shared_key), LSL_ERROR_FORMAT);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, 0, nullptr, shared_key), LSL_ERROR_FORMAT);

    /* Extended: by a byte, by a tag's length, by a whole chunk of zeros,
     * and by its own last chunk again. */
    test_fill(sealed + total, 0, FULL + 16);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, total + 1, nullptr, shared_key),
                   LSL_ERROR_AUTHENTICATION);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, total + 16, nullptr, shared_key),
                   LSL_ERROR_AUTHENTICATION);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX + 1, &opened_length, sealed, total + FULL, nullptr, shared_key),
                   LSL_ERROR_AUTHENTICATION);
    test_copy(sealed + total, sealed + total - 17, 17);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, total + 17, nullptr, shared_key),
                   LSL_ERROR_AUTHENTICATION);
    TEST_ASSERT_EQ(opened_length, (size_t)0);

    /* The first two chunks, which are both full, in the other order. */
    static uint8_t swap[FULL];
    test_copy(swap, sealed + 96, FULL);
    test_copy(sealed + 96, sealed + 96 + FULL, FULL);
    test_copy(sealed + 96 + FULL, swap, FULL);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, total, nullptr, shared_key),
                   LSL_ERROR_AUTHENTICATION);
    /* The first chunk twice: once in its place, where it opens, and once
     * in the second's. */
    test_copy(sealed + 96, swap, FULL);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, total, nullptr, shared_key),
                   LSL_ERROR_AUTHENTICATION);
    TEST_ASSERT_EQ(opened_length, (size_t)0);
}

/* A message of exactly one full chunk and an empty message, each cut and
 * extended: the last chunk may be full, and is empty only when alone. */
static void test_the_edges_of_the_last_chunk(void) {
    size_t sealed_length = 0, opened_length = 99;
    TEST_REQUIRE_EQ(lsl_seal(sealed, sizeof sealed, &sealed_length, message, LSL_CHUNK_BYTES, nullptr, 0, shared_key),
                    LSL_OK);
    TEST_REQUIRE_EQ(sealed_length, (size_t)(96 + FULL));
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, nullptr, shared_key), LSL_OK);
    TEST_ASSERT_EQ(opened_length, (size_t)LSL_CHUNK_BYTES);

    /* A full chunk that was sealed as the last, followed by an empty
     * chunk sealed by someone who has the key: 16 more bytes. The format
     * has one way to write a message, and this is not it. */
    uint8_t key[32], nonce[12];
    derive(key, "lightseal v1 payload key", nullptr, shared_key, sealed, 64);
    chunk_nonce(nonce, 0, false);
    TEST_REQUIRE(lsl_aead_seal(key, nonce, nullptr, 0, message, LSL_CHUNK_BYTES, sealed + 96,
                               sealed + 96 + LSL_CHUNK_BYTES));
    chunk_nonce(nonce, 1, true);
    TEST_REQUIRE(lsl_aead_seal(key, nonce, nullptr, 0, nullptr, 0, sealed + 96 + FULL, sealed + 96 + FULL));
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, 96 + FULL + 16, nullptr, shared_key),
                   LSL_ERROR_FORMAT);
    TEST_ASSERT_EQ(opened_length, (size_t)0);

    /* The empty message: a header and one tag. */
    TEST_REQUIRE_EQ(lsl_seal(sealed, sizeof sealed, &sealed_length, nullptr, 0, nullptr, 0, shared_key), LSL_OK);
    TEST_REQUIRE_EQ(sealed_length, (size_t)(96 + 16));
    TEST_ASSERT_EQ(lsl_open(nullptr, 0, &opened_length, sealed, sealed_length, nullptr, shared_key), LSL_OK);
    TEST_ASSERT_EQ(opened_length, (size_t)0);
    sealed[96 + 3] ^= 1;
    TEST_ASSERT_EQ(lsl_open(nullptr, 0, &opened_length, sealed, sealed_length, nullptr, shared_key),
                   LSL_ERROR_AUTHENTICATION);
    sealed[96 + 3] ^= 1;
    /* A message that is not empty, with no buffer to put it in. */
    TEST_REQUIRE_EQ(lsl_seal(sealed, sizeof sealed, &sealed_length, message, 1, nullptr, 0, shared_key), LSL_OK);
    TEST_ASSERT_EQ(lsl_open(nullptr, 0, &opened_length, sealed, sealed_length, nullptr, shared_key),
                   LSL_ERROR_CAPACITY);
    TEST_ASSERT_EQ(lsl_open(nullptr, 5, &opened_length, sealed, sealed_length, nullptr, shared_key),
                   LSL_ERROR_ARGUMENT);
    TEST_ASSERT_EQ(lsl_open(opened, 5, nullptr, sealed, sealed_length, nullptr, shared_key), LSL_ERROR_ARGUMENT);
    TEST_ASSERT_EQ(lsl_open(opened, 5, &opened_length, nullptr, sealed_length, nullptr, shared_key),
                   LSL_ERROR_ARGUMENT);
}

/* --- Headers that the library does not write --- */

static void test_header_length(void) {
    uint8_t prelude[64] = { 'l', 'i', 'g', 'h', 't', 's', 'e', 'a', 'l', 0, 0, 1, 0x01, 0, 0, 0, 96 };
    size_t length = 99;
    TEST_ASSERT_EQ(lsl_header_length(prelude, &length), LSL_OK);
    TEST_ASSERT_EQ(length, (size_t)96);

    /* Each of the first 12 bytes is part of the name or the version. */
    for (uint32_t at = 0; at < 12; at++) {
        prelude[at] ^= 0x20;
        TEST_ASSERT_EQ(lsl_header_length(prelude, &length), LSL_ERROR_FORMAT);
        TEST_ASSERT_EQ(length, (size_t)0);
        prelude[at] ^= 0x20;
    }
    /* Version 2 is not read by a library that knows version 1. */
    prelude[11] = 2;
    TEST_ASSERT_EQ(lsl_header_length(prelude, &length), LSL_ERROR_FORMAT);
    prelude[11] = 1;
    /* The flags this version does not define, the zero byte and the 8
     * reserved bytes must be zeros. */
    for (uint32_t bit = 1; bit < 8; bit++) {
        prelude[12] = (uint8_t)(1 | 1u << bit);
        TEST_ASSERT_EQ(lsl_header_length(prelude, &length), LSL_ERROR_FORMAT);
    }
    prelude[12] = 1;
    prelude[13] = 1;
    TEST_ASSERT_EQ(lsl_header_length(prelude, &length), LSL_ERROR_FORMAT);
    prelude[13] = 0;
    for (uint32_t at = 24; at < 32; at++) {
        prelude[at] = 0x80;
        TEST_ASSERT_EQ(lsl_header_length(prelude, &length), LSL_ERROR_FORMAT);
        prelude[at] = 0;
    }
    /* The nonce can be anything. */
    test_fill(prelude + 32, 0xff, 32);
    TEST_ASSERT_EQ(lsl_header_length(prelude, &length), LSL_OK);

    /* The length: no less than the prelude, 8 bytes for each stanza the
     * count gives, and the tag. */
    prelude[16] = 95;
    TEST_ASSERT_EQ(lsl_header_length(prelude, &length), LSL_ERROR_FORMAT);
    prelude[16] = 0;
    TEST_ASSERT_EQ(lsl_header_length(prelude, &length), LSL_ERROR_FORMAT);
    prelude[14] = 3;
    prelude[16] = 96 + 23;
    TEST_ASSERT_EQ(lsl_header_length(prelude, &length), LSL_ERROR_FORMAT);
    prelude[16] = 96 + 24;
    TEST_ASSERT_EQ(lsl_header_length(prelude, &length), LSL_OK);
    TEST_ASSERT_EQ(length, (size_t)(96 + 24));
    /* A count of 65535 and the largest length there is. */
    prelude[14] = 0xff;
    prelude[15] = 0xff;
    test_fill(prelude + 16, 0xff, 8);
    TEST_ASSERT_EQ(lsl_header_length(prelude, &length), LSL_OK);
    TEST_ASSERT_EQ(length, SIZE_MAX);
    /* Which no message is as long as: opening says so. */
    size_t opened_length = 99;
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, prelude, sizeof prelude, nullptr, shared_key),
                   LSL_ERROR_FORMAT);
}

/* Write a chunk for a header that was built by hand: the whole message
 * as its one chunk. Returns the sealed length. */
static size_t finish_built(size_t header_length, const uint8_t *message_key, const uint8_t *shared,
                           size_t message_length) {
    uint8_t key[32], nonce[12];
    derive(built + header_length - 32, "lightseal v1 header tag", message_key, shared, built, header_length - 32);
    derive(key, "lightseal v1 payload key", message_key, shared, built, header_length - 32);
    chunk_nonce(nonce, 0, true);
    TEST_ASSERT(lsl_aead_seal(key, nonce, nullptr, 0, message, message_length, built + header_length,
                              built + header_length + message_length));
    return header_length + message_length + 16;
}

/* A stanza of a kind this version does not know is for a key of another
 * kind: it is passed over, whatever is in it, and the tag covers it. */
static void test_stanzas_of_another_kind_are_passed_over(void) {
    static uint8_t real[LSL_HEADER_BYTES(1)];
    const uint8_t *recipients[1] = { alice_public };
    test_random source, again;
    lsl_stream stream;
    uint8_t nonce[32], message_key[32];
    size_t opened_length = 99;
    test_random_start(&source, 30);
    test_random_start(&again, 30);
    TEST_REQUIRE_EQ(lsl_seal_start_with(&stream, real, sizeof real, recipients, 1, nullptr, test_random_next, &source),
                    LSL_OK);
    TEST_REQUIRE(test_random_next(&again, nonce, sizeof nonce));
    TEST_REQUIRE(test_random_next(&again, message_key, sizeof message_key));

    /* Three stanzas: one of kind 0x7777 with five bytes, alice's, and one
     * of kind 2 with none. */
    const size_t header_length = 64 + (8 + 5) + LSL_STANZA_BYTES + 8 + 32;
    const size_t first = 64, second = first + 13, third = second + LSL_STANZA_BYTES;
    test_copy(built, real, 64);
    store16(built + 14, 3);
    store32(built + 16, (uint32_t)header_length);
    store16(built + first, 0x7777);
    store16(built + first + 2, 0);
    store32(built + first + 4, 5);
    test_copy(built + first + 8, (const uint8_t *)"hello", 5);
    test_copy(built + second, real + 64, LSL_STANZA_BYTES);
    store16(built + third, 2);
    store16(built + third + 2, 0);
    store32(built + third + 4, 0);
    const size_t total = finish_built(header_length, message_key, nullptr, 100);

    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, built, total, &alice, nullptr), LSL_OK);
    TEST_ASSERT(opened_length == 100 && test_bytes_equal(opened, message, 100));
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, built, total, &bob, nullptr),
                   LSL_ERROR_NOT_RECIPIENT);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, built, total, nullptr, nullptr),
                   LSL_ERROR_NOT_RECIPIENT);

    /* What the other stanzas hold is under the tag: a byte of one's body,
     * or its kind made another unknown kind. */
    built[first + 8] ^= 1;
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, built, total, &alice, nullptr),
                   LSL_ERROR_AUTHENTICATION);
    built[first + 8] ^= 1;
    built[third] = 3;
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, built, total, &alice, nullptr),
                   LSL_ERROR_AUTHENTICATION);
    built[third] = 2;

    /* Shapes that are not a header. The 16 bits after a kind are not
     * zeros. */
    built[first + 2] = 1;
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, built, total, &alice, nullptr), LSL_ERROR_FORMAT);
    built[first + 2] = 0;
    /* A stanza's length runs past where the tag starts. */
    store32(built + third + 4, 1);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, built, total, &alice, nullptr), LSL_ERROR_FORMAT);
    store32(built + third + 4, 0xffffffffu);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, built, total, &alice, nullptr), LSL_ERROR_FORMAT);
    store32(built + third + 4, 0);
    /* A stanza's length is off by one, so the next starts in the wrong
     * place. */
    store32(built + first + 4, 6);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, built, total, &alice, nullptr), LSL_ERROR_FORMAT);
    store32(built + first + 4, 5);
    /* A stanza of kind 1 with a body of another length. */
    store16(built + third, 1);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, built, total, &alice, nullptr), LSL_ERROR_FORMAT);
    store16(built + third, 2);
    /* The count gives one stanza more than there is, or one fewer. */
    store16(built + 14, 4);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, built, total, &alice, nullptr), LSL_ERROR_FORMAT);
    store16(built + 14, 2);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, built, total, &alice, nullptr), LSL_ERROR_FORMAT);
    store16(built + 14, 3);
    /* The header's length gives less than the stanzas take. */
    store32(built + 16, (uint32_t)header_length - 1);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, built, total, &alice, nullptr), LSL_ERROR_FORMAT);
    store32(built + 16, (uint32_t)header_length);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, built, total, &alice, nullptr), LSL_OK);

    /* Stanzas of other kinds alone: nothing here carries the message's
     * key to alice, with or without a shared key. */
    const size_t alone = 64 + (8 + 5) + 32;
    test_copy(built, real, 64);
    built[12] = 0x01;
    store16(built + 14, 1);
    store32(built + 16, (uint32_t)alone);
    store16(built + 64, 0x7777);
    store16(built + 66, 0);
    store32(built + 68, 5);
    test_copy(built + 72, (const uint8_t *)"hello", 5);
    const size_t alone_total = finish_built(alone, nullptr, shared_key, 100);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, built, alone_total, &alice, shared_key),
                   LSL_ERROR_NOT_RECIPIENT);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, built, alone_total, nullptr, shared_key),
                   LSL_ERROR_NOT_RECIPIENT);

    /* No stanza and no shared key: nothing keys the message. */
    test_copy(built, real, 64);
    built[12] = 0;
    store16(built + 14, 0);
    store32(built + 16, 96);
    const size_t none_total = finish_built(96, nullptr, nullptr, 100);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, built, none_total, &alice, nullptr),
                   LSL_ERROR_FORMAT);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, built, none_total, nullptr, nullptr),
                   LSL_ERROR_FORMAT);
}

/* A stanza whose X448 part is a point of small order is one that no
 * key opens and no sealing makes (docs/format.md, The KEM). It is passed
 * over like a stanza for someone else: the stanza after it still opens,
 * and alone it makes a message for nobody. */
static void test_a_stanza_with_a_point_of_small_order_is_passed_over(void) {
    static uint8_t real[LSL_HEADER_BYTES(1)];
    const uint8_t *recipients[1] = { alice_public };
    test_random source, again;
    lsl_stream stream;
    uint8_t nonce[32], message_key[32];
    size_t opened_length = 99;
    test_random_start(&source, 31);
    test_random_start(&again, 31);
    TEST_REQUIRE_EQ(lsl_seal_start_with(&stream, real, sizeof real, recipients, 1, nullptr, test_random_next, &source),
                    LSL_OK);
    TEST_REQUIRE(test_random_next(&again, nonce, sizeof nonce));
    TEST_REQUIRE(test_random_next(&again, message_key, sizeof message_key));

    /* Two stanzas: alice's with the point 1 where its X448 key was, then
     * alice's as it was sealed. */
    const size_t first = 64, second = first + LSL_STANZA_BYTES;
    const size_t point = first + 8 + 1568 + 21696;
    size_t header_length = 64 + 2 * LSL_STANZA_BYTES + 32;
    test_copy(built, real, 64);
    store16(built + 14, 2);
    store32(built + 16, (uint32_t)header_length);
    test_copy(built + first, real + 64, LSL_STANZA_BYTES);
    test_fill(built + point, 0, 56);
    built[point] = 1;
    test_copy(built + second, real + 64, LSL_STANZA_BYTES);
    size_t total = finish_built(header_length, message_key, nullptr, 100);

    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, built, total, &alice, nullptr), LSL_OK);
    TEST_ASSERT(opened_length == 100 && test_bytes_equal(opened, message, 100));
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, built, total, &bob, nullptr),
                   LSL_ERROR_NOT_RECIPIENT);

    /* That stanza alone. */
    header_length = 64 + LSL_STANZA_BYTES + 32;
    store16(built + 14, 1);
    store32(built + 16, (uint32_t)header_length);
    total = finish_built(header_length, message_key, nullptr, 100);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, built, total, &alice, nullptr),
                   LSL_ERROR_NOT_RECIPIENT);
    TEST_ASSERT_EQ(opened_length, (size_t)0);

    /* And with the point as it was sealed, the same bytes open. */
    test_copy(built + first, real + 64, LSL_STANZA_BYTES);
    total = finish_built(header_length, message_key, nullptr, 100);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, built, total, &alice, nullptr), LSL_OK);
    TEST_ASSERT(opened_length == 100 && test_bytes_equal(opened, message, 100));
}

/* A message sealed to the same key twice, and to two keys in either
 * order: each holder opens it by the first stanza that is theirs. */
static void test_stanza_order_does_not_matter(void) {
    const uint8_t *twice[2] = { alice_public, alice_public };
    const uint8_t *reversed[2] = { bob_public, alice_public };
    size_t sealed_length = 0, opened_length = 99;
    TEST_REQUIRE_EQ(lsl_seal(sealed, sizeof sealed, &sealed_length, message, 40, twice, 2, nullptr), LSL_OK);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, &alice, nullptr), LSL_OK);
    /* With the first of her stanzas damaged, the second still opens for
     * her: but the header was changed, so the tag does not match. */
    sealed[72 + 5] ^= 1;
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, &alice, nullptr),
                   LSL_ERROR_AUTHENTICATION);

    TEST_REQUIRE_EQ(lsl_seal(sealed, sizeof sealed, &sealed_length, message, 40, reversed, 2, nullptr), LSL_OK);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, &alice, nullptr), LSL_OK);
    TEST_ASSERT(opened_length == 40 && test_bytes_equal(opened, message, 40));
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, sealed_length, &bob, nullptr), LSL_OK);
    TEST_ASSERT(opened_length == 40 && test_bytes_equal(opened, message, 40));
}

/* --- A chunk at a time --- */

static uint8_t c0[FULL], c1[FULL], c2[100 + 16], piece[LSL_CHUNK_BYTES + 16];

static void test_sealing_a_chunk_at_a_time(void) {
    lsl_stream stream;
    uint8_t header[96];
    size_t opened_length = 99;
    TEST_REQUIRE_EQ(lsl_seal_start(&stream, header, sizeof header, nullptr, 0, shared_key), LSL_OK);

    /* A chunk that is not the last must be full, and the last no longer
     * than a chunk. Nothing is written and the stream goes on. */
    test_fill(c0, 0xee, sizeof c0);
    TEST_ASSERT_EQ(lsl_seal_chunk(&stream, c0, message, 100, false), LSL_ERROR_ARGUMENT);
    TEST_ASSERT_EQ(lsl_seal_chunk(&stream, c0, message, LSL_CHUNK_BYTES + 1, false), LSL_ERROR_ARGUMENT);
    TEST_ASSERT_EQ(lsl_seal_chunk(&stream, c0, message, LSL_CHUNK_BYTES + 1, true), LSL_ERROR_ARGUMENT);
    TEST_ASSERT_EQ(lsl_seal_chunk(&stream, nullptr, message, LSL_CHUNK_BYTES, false), LSL_ERROR_ARGUMENT);
    TEST_ASSERT_EQ(lsl_seal_chunk(&stream, c0, nullptr, LSL_CHUNK_BYTES, false), LSL_ERROR_ARGUMENT);
    TEST_ASSERT_EQ(lsl_seal_chunk(nullptr, c0, message, LSL_CHUNK_BYTES, false), LSL_ERROR_ARGUMENT);
    TEST_ASSERT_EQ(c0[0], 0xee);
    TEST_ASSERT_EQ(lsl_seal_chunk(&stream, c0, message, LSL_CHUNK_BYTES, false), LSL_OK);
    /* After a chunk, the last one is not empty. */
    TEST_ASSERT_EQ(lsl_seal_chunk(&stream, c1, message, 0, true), LSL_ERROR_ARGUMENT);
    TEST_ASSERT_EQ(lsl_seal_chunk(&stream, c1, message + LSL_CHUNK_BYTES, LSL_CHUNK_BYTES, false), LSL_OK);
    TEST_ASSERT_EQ(lsl_seal_chunk(&stream, c2, message + 2 * LSL_CHUNK_BYTES, 100, true), LSL_OK);
    /* The stream ended with its last chunk, and holds nothing. */
    TEST_ASSERT(test_all_zero((const uint8_t *)&stream, sizeof stream));
    TEST_ASSERT_EQ(lsl_seal_chunk(&stream, c2, message, 100, true), LSL_ERROR_ARGUMENT);

    /* Put together, it is what lsl_open opens. */
    test_copy(sealed, header, 96);
    test_copy(sealed + 96, c0, FULL);
    test_copy(sealed + 96 + FULL, c1, FULL);
    test_copy(sealed + 96 + 2 * FULL, c2, 116);
    TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, 96 + 2 * FULL + 116, nullptr, shared_key),
                   LSL_OK);
    TEST_ASSERT(opened_length == 2 * LSL_CHUNK_BYTES + 100 && test_bytes_equal(opened, message, opened_length));

    /* And a chunk at a time. */
    lsl_stream opening;
    size_t header_length = 0;
    TEST_REQUIRE_EQ(lsl_header_length(header, &header_length), LSL_OK);
    TEST_REQUIRE_EQ(header_length, (size_t)96);
    TEST_REQUIRE_EQ(lsl_open_start(&opening, header, header_length, nullptr, shared_key), LSL_OK);
    /* A chunk that is not the last has one length; the stream goes on. */
    TEST_ASSERT_EQ(lsl_open_chunk(&opening, piece, c2, 116, false), LSL_ERROR_ARGUMENT);
    TEST_ASSERT_EQ(lsl_open_chunk(&opening, nullptr, c0, FULL, false), LSL_ERROR_ARGUMENT);
    TEST_ASSERT_EQ(lsl_open_chunk(&opening, piece, nullptr, FULL, false), LSL_ERROR_ARGUMENT);
    TEST_ASSERT_EQ(lsl_open_chunk(&opening, piece, c0, FULL, false), LSL_OK);
    TEST_ASSERT(test_bytes_equal(piece, message, LSL_CHUNK_BYTES));
    TEST_ASSERT_EQ(lsl_open_chunk(&opening, piece, c1, FULL, false), LSL_OK);
    TEST_ASSERT(test_bytes_equal(piece, message + LSL_CHUNK_BYTES, LSL_CHUNK_BYTES));
    TEST_ASSERT_EQ(lsl_open_chunk(&opening, piece, c2, 116, true), LSL_OK);
    TEST_ASSERT(test_bytes_equal(piece, message + 2 * LSL_CHUNK_BYTES, 100));
    TEST_ASSERT(test_all_zero((const uint8_t *)&opening, sizeof opening));
    TEST_ASSERT_EQ(lsl_open_chunk(&opening, piece, c2, 116, true), LSL_ERROR_ARGUMENT);

    /* Out of order: the second chunk first. The stream ends there, and
     * the chunk's place holds zeros. */
    TEST_REQUIRE_EQ(lsl_open_start(&opening, header, header_length, nullptr, shared_key), LSL_OK);
    test_fill(piece, 0xee, sizeof piece);
    TEST_ASSERT_EQ(lsl_open_chunk(&opening, piece, c1, FULL, false), LSL_ERROR_AUTHENTICATION);
    TEST_ASSERT(test_all_zero(piece, LSL_CHUNK_BYTES));
    TEST_ASSERT(test_all_zero((const uint8_t *)&opening, sizeof opening));
    TEST_ASSERT_EQ(lsl_open_chunk(&opening, piece, c0, FULL, false), LSL_ERROR_ARGUMENT);

    /* The first chunk twice. */
    TEST_REQUIRE_EQ(lsl_open_start(&opening, header, header_length, nullptr, shared_key), LSL_OK);
    TEST_ASSERT_EQ(lsl_open_chunk(&opening, piece, c0, FULL, false), LSL_OK);
    TEST_ASSERT_EQ(lsl_open_chunk(&opening, piece, c0, FULL, false), LSL_ERROR_AUTHENTICATION);

    /* Cut after the second chunk: it was not sealed as the last. */
    TEST_REQUIRE_EQ(lsl_open_start(&opening, header, header_length, nullptr, shared_key), LSL_OK);
    TEST_ASSERT_EQ(lsl_open_chunk(&opening, piece, c0, FULL, false), LSL_OK);
    TEST_ASSERT_EQ(lsl_open_chunk(&opening, piece, c1, FULL, true), LSL_ERROR_AUTHENTICATION);

    /* The last chunk taken for one in the middle, and the other way. */
    TEST_REQUIRE_EQ(lsl_open_start(&opening, header, header_length, nullptr, shared_key), LSL_OK);
    TEST_ASSERT_EQ(lsl_open_chunk(&opening, piece, c0, FULL, true), LSL_ERROR_AUTHENTICATION);

    /* A last chunk shorter than a tag, longer than a chunk, or empty
     * after another: not a chunk, and the stream ends. */
    TEST_REQUIRE_EQ(lsl_open_start(&opening, header, header_length, nullptr, shared_key), LSL_OK);
    TEST_ASSERT_EQ(lsl_open_chunk(&opening, piece, c0, 15, true), LSL_ERROR_FORMAT);
    TEST_ASSERT_EQ(lsl_open_chunk(&opening, piece, c0, FULL, false), LSL_ERROR_ARGUMENT);
    TEST_REQUIRE_EQ(lsl_open_start(&opening, header, header_length, nullptr, shared_key), LSL_OK);
    TEST_ASSERT_EQ(lsl_open_chunk(&opening, piece, sealed, FULL + 1, true), LSL_ERROR_FORMAT);
    TEST_REQUIRE_EQ(lsl_open_start(&opening, header, header_length, nullptr, shared_key), LSL_OK);
    TEST_ASSERT_EQ(lsl_open_chunk(&opening, piece, c0, FULL, false), LSL_OK);
    TEST_ASSERT_EQ(lsl_open_chunk(&opening, piece, c2 + 100, 16, true), LSL_ERROR_FORMAT);

    /* A stream that seals does not open, and one that opens does not
     * seal; one that was wiped does neither. */
    TEST_REQUIRE_EQ(lsl_seal_start(&stream, header, sizeof header, nullptr, 0, shared_key), LSL_OK);
    TEST_ASSERT_EQ(lsl_open_chunk(&stream, piece, c0, FULL, false), LSL_ERROR_ARGUMENT);
    TEST_REQUIRE_EQ(lsl_open_start(&opening, header, sizeof header, nullptr, shared_key), LSL_OK);
    TEST_ASSERT_EQ(lsl_seal_chunk(&opening, piece, message, 10, true), LSL_ERROR_ARGUMENT);
    lsl_stream_wipe(&stream);
    lsl_stream_wipe(&opening);
    TEST_ASSERT(test_all_zero((const uint8_t *)&stream, sizeof stream));
    TEST_ASSERT_EQ(lsl_seal_chunk(&stream, piece, message, 10, true), LSL_ERROR_ARGUMENT);
    TEST_ASSERT_EQ(lsl_open_chunk(&opening, piece, c0, FULL, false), LSL_ERROR_ARGUMENT);
}

/* A chunk may be sealed, and opened, where it lies. */
static void test_chunks_in_place(void) {
    lsl_stream stream, opening;
    uint8_t header[96];
    TEST_REQUIRE_EQ(lsl_seal_start(&stream, header, sizeof header, nullptr, 0, shared_key), LSL_OK);
    test_copy(piece, message, LSL_CHUNK_BYTES);
    TEST_ASSERT_EQ(lsl_seal_chunk(&stream, piece, piece, LSL_CHUNK_BYTES, true), LSL_OK);
    TEST_ASSERT(!test_bytes_equal(piece, message, LSL_CHUNK_BYTES));
    TEST_REQUIRE_EQ(lsl_open_start(&opening, header, sizeof header, nullptr, shared_key), LSL_OK);
    TEST_ASSERT_EQ(lsl_open_chunk(&opening, piece, piece, FULL, true), LSL_OK);
    TEST_ASSERT(test_bytes_equal(piece, message, LSL_CHUNK_BYTES));

    /* An empty message is one chunk of a tag alone. */
    uint8_t only[16], nothing = 0x55;
    TEST_REQUIRE_EQ(lsl_seal_start(&stream, header, sizeof header, nullptr, 0, shared_key), LSL_OK);
    TEST_ASSERT_EQ(lsl_seal_chunk(&stream, only, nullptr, 0, true), LSL_OK);
    TEST_REQUIRE_EQ(lsl_open_start(&opening, header, sizeof header, nullptr, shared_key), LSL_OK);
    TEST_ASSERT_EQ(lsl_open_chunk(&opening, &nothing, only, 16, true), LSL_OK);
    TEST_ASSERT_EQ(nothing, 0x55);
}

static void test_opening_a_header_refuses(void) {
    lsl_stream stream;
    uint8_t header[96];
    TEST_REQUIRE_EQ(lsl_seal_start(&stream, header, sizeof header, nullptr, 0, shared_key), LSL_OK);
    lsl_stream opening;
    TEST_ASSERT_EQ(lsl_open_start(nullptr, header, 96, nullptr, shared_key), LSL_ERROR_ARGUMENT);
    TEST_ASSERT_EQ(lsl_open_start(&opening, nullptr, 96, nullptr, shared_key), LSL_ERROR_ARGUMENT);
    /* The length given must be the header's own. */
    TEST_ASSERT_EQ(lsl_open_start(&opening, header, 95, nullptr, shared_key), LSL_ERROR_FORMAT);
    TEST_ASSERT_EQ(lsl_open_start(&opening, header, 97, nullptr, shared_key), LSL_ERROR_FORMAT);
    TEST_ASSERT_EQ(lsl_open_start(&opening, header, 10, nullptr, shared_key), LSL_ERROR_FORMAT);
    /* A stream that did not start is zeros. */
    test_fill((uint8_t *)&opening, 0xee, sizeof opening);
    TEST_ASSERT_EQ(lsl_open_start(&opening, header, 96, nullptr, other_shared_key), LSL_ERROR_AUTHENTICATION);
    TEST_ASSERT(test_all_zero((const uint8_t *)&opening, sizeof opening));
    TEST_ASSERT_EQ(lsl_open_start(&opening, header, 96, nullptr, nullptr), LSL_ERROR_SHARED_KEY);
    TEST_ASSERT_EQ(lsl_open_start(&opening, header, 96, nullptr, shared_key), LSL_OK);
    TEST_ASSERT(test_bytes_equal(opening.key, stream.key, 32));

    /* Starting to seal refuses what lsl_seal refuses. */
    TEST_ASSERT_EQ(lsl_seal_start(nullptr, header, 96, nullptr, 0, shared_key), LSL_ERROR_ARGUMENT);
    TEST_ASSERT_EQ(lsl_seal_start(&stream, nullptr, 96, nullptr, 0, shared_key), LSL_ERROR_ARGUMENT);
    TEST_ASSERT_EQ(lsl_seal_start(&stream, header, 96, nullptr, 0, nullptr), LSL_ERROR_ARGUMENT);
    test_fill(header, 0xee, sizeof header);
    TEST_ASSERT_EQ(lsl_seal_start(&stream, header, 95, nullptr, 0, shared_key), LSL_ERROR_CAPACITY);
    TEST_ASSERT_EQ(header[0], 0xee);
    TEST_ASSERT(test_all_zero((const uint8_t *)&stream, sizeof stream));
}

/*
 * Whole sealed messages against the answers of the reference
 * (tests/vectors/format_vectors.h), which was written from docs/format.md
 * in another language: the header from a source of random bytes that
 * repeats, then the chunks, byte for byte. The keys, the shared key and
 * the message are the ones main makes, which the reference makes too.
 */
static void test_the_answers_of_the_reference(void) {
    const uint8_t *recipients[2] = { alice_public, bob_public };
    const lsl_keypair *pairs[2] = { &alice, &bob };
    for (size_t i = 0; i < sizeof format_sealed_vectors / sizeof format_sealed_vectors[0]; i++) {
        const struct format_sealed_vector *v = &format_sealed_vectors[i];
        const uint8_t *shared = v->shared ? shared_key : nullptr;
        test_random source;
        lsl_stream stream;
        TEST_REQUIRE(v->length <= MESSAGE_MAX && v->recipients <= 2);
        test_random_start(&source, v->random_stream);
        TEST_REQUIRE_EQ(lsl_seal_start_with(&stream, sealed, sizeof sealed, recipients, v->recipients, shared,
                                            test_random_next, &source),
                        LSL_OK);
        size_t total = LSL_HEADER_BYTES(v->recipients);
        size_t done = 0;
        bool last = false;
        while (!last) {
            const size_t left = v->length - done;
            last = left <= LSL_CHUNK_BYTES;
            const size_t now = last ? left : LSL_CHUNK_BYTES;
            TEST_REQUIRE_EQ(lsl_seal_chunk(&stream, sealed + total, message + done, now, last), LSL_OK);
            total += now + LSL_CHUNK_OVERHEAD;
            done += now;
        }
        TEST_ASSERT_EQ(total, lsl_sealed_bytes(v->length, v->recipients));
        TEST_ASSERT(test_hash_is(sealed, total, v->sealed_hash));

        /* And each recipient opens it. */
        const uint32_t openers = v->recipients > 0 ? v->recipients : 1;
        for (uint32_t r = 0; r < openers; r++) {
            size_t opened_length = 0;
            TEST_ASSERT_EQ(lsl_open(opened, MESSAGE_MAX, &opened_length, sealed, total,
                                    v->recipients > 0 ? pairs[r] : nullptr, shared),
                           LSL_OK);
            TEST_ASSERT_EQ(opened_length, v->length);
            TEST_ASSERT(test_bytes_equal(opened, message, v->length));
        }
    }
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    uint8_t secret[LSL_SECRET_KEY_BYTES];
    test_bytes(secret, sizeof secret, 1);
    lsl_keypair_expand(&alice, secret);
    test_bytes(secret, sizeof secret, 2);
    lsl_keypair_expand(&bob, secret);
    test_bytes(secret, sizeof secret, 3);
    lsl_keypair_expand(&eve, secret);
    lsl_keypair_public_key(&alice, alice_public);
    lsl_keypair_public_key(&bob, bob_public);
    test_bytes(shared_key, sizeof shared_key, 4);
    test_bytes(other_shared_key, sizeof other_shared_key, 5);
    test_bytes(message, sizeof message, 6);

    TEST_RUN(test_sizes);
    TEST_RUN(test_header_of_a_shared_key_message);
    TEST_RUN_TIMEOUT(test_header_with_a_recipient, 300000);
    TEST_RUN(test_chunks_are_counted_and_the_last_is_marked);
    TEST_RUN_TIMEOUT(test_every_length_with_a_shared_key, 120000);
    TEST_RUN_TIMEOUT(test_recipients_open_and_others_do_not, 600000);
    TEST_RUN_TIMEOUT(test_shared_key_rules, 120000);
    TEST_RUN_TIMEOUT(test_sealing_refuses, 120000);
    TEST_RUN_TIMEOUT(test_no_random_bytes_no_header, 300000);
    TEST_RUN_TIMEOUT(test_every_changed_bit_is_refused, 120000);
    TEST_RUN_TIMEOUT(test_a_changed_stanza_is_refused, 600000);
    TEST_RUN_TIMEOUT(test_cut_extended_and_rearranged, 120000);
    TEST_RUN(test_the_edges_of_the_last_chunk);
    TEST_RUN(test_header_length);
    TEST_RUN_TIMEOUT(test_stanzas_of_another_kind_are_passed_over, 600000);
    TEST_RUN_TIMEOUT(test_a_stanza_with_a_point_of_small_order_is_passed_over, 300000);
    TEST_RUN_TIMEOUT(test_stanza_order_does_not_matter, 300000);
    TEST_RUN_TIMEOUT(test_sealing_a_chunk_at_a_time, 120000);
    TEST_RUN(test_chunks_in_place);
    TEST_RUN(test_opening_a_header_refuses);
    TEST_RUN_TIMEOUT(test_the_answers_of_the_reference, 600000);
    return test_main();
}

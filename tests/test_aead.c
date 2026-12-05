/*
 * test_aead: ChaCha20, Poly1305 and the AEAD made of them, of
 * src/chacha20poly1305.c.
 *
 * The parts are checked against RFC 8439's own examples: the ChaCha20
 * block of 2.3.2, the encryption of 2.4.2 and the Poly1305 tag of 2.5.2.
 * The AEAD is checked against Project Wycheproof's vectors
 * (tests/vectors/chacha20poly1305_vectors.h): the RFC's example, random
 * cases of many lengths, and the cases made to catch a wrong Poly1305,
 * where a limb or a carry is at its edge, and a wrong comparison of tags.
 * Each one that is to be accepted is sealed and opened, and each one that
 * is not is refused, with nothing given out.
 */

#include "test.h"
#include "common.h"
#include "chacha20poly1305.h"
#include "vectors/chacha20poly1305_vectors.h"

/* The longest message and associated data among the vectors is 513. */
#define MAX_BYTES 1024

static uint8_t key[64], nonce[64], aad[MAX_BYTES], message[MAX_BYTES], expected[MAX_BYTES], tag[64];
static uint8_t out[MAX_BYTES], out_tag[16];

static void test_rfc8439_chacha20_block(void) {
    uint8_t block[64];
    for (uint32_t i = 0; i < 32; i++) {
        key[i] = (uint8_t)i;
    }
    TEST_REQUIRE_EQ(test_hex(nonce, 12, "000000090000004a00000000"), 12);
    lsl_chacha20_block(key, 1, nonce, block);
    TEST_ASSERT(test_bytes_are(block, 64,
                               "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
                               "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"));
}

static const char sunscreen[] = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for "
                                "the future, sunscreen would be it.";
static const char sunscreen_ciphertext[] =
    "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b357"
    "1639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
    "5af90bbf74a35be6b40b8eedf2785e42874d";

static void test_rfc8439_chacha20_encryption(void) {
    const size_t length = sizeof sunscreen - 1;
    TEST_REQUIRE_EQ(length, 114);
    for (uint32_t i = 0; i < 32; i++) {
        key[i] = (uint8_t)i;
    }
    TEST_REQUIRE_EQ(test_hex(nonce, 12, "000000000000004a00000000"), 12);
    lsl_chacha20_xor(key, 1, nonce, (const uint8_t *)sunscreen, length, out);
    TEST_ASSERT(test_bytes_are(out, length, sunscreen_ciphertext));

    /* In place, back to the text. */
    lsl_chacha20_xor(key, 1, nonce, out, length, out);
    TEST_ASSERT(test_bytes_equal(out, (const uint8_t *)sunscreen, length));

    /* The key stream goes on from block to block: the first 64 bytes from
     * block 1 and the rest from block 2 are the whole. */
    lsl_chacha20_xor(key, 1, nonce, (const uint8_t *)sunscreen, 64, out);
    lsl_chacha20_xor(key, 2, nonce, (const uint8_t *)sunscreen + 64, length - 64, out + 64);
    TEST_ASSERT(test_bytes_are(out, length, sunscreen_ciphertext));

    /* The stream is the blocks: XOR of zeros is lsl_chacha20_block. */
    uint8_t zeros[130] = { 0 }, stream[130], block[64];
    lsl_chacha20_xor(key, 7, nonce, zeros, sizeof zeros, stream);
    for (uint32_t i = 0; i < 3; i++) {
        lsl_chacha20_block(key, 7 + i, nonce, block);
        size_t now = i < 2 ? 64 : sizeof zeros - 128;
        TEST_ASSERT(test_bytes_equal(stream + 64 * i, block, now));
    }
}

static void test_rfc8439_poly1305(void) {
    static const char text[] = "Cryptographic Forum Research Group";
    uint8_t one_time_key[32], mac[16];
    TEST_REQUIRE_EQ(test_hex(one_time_key, 32, "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"),
                    32);
    lsl_poly1305(one_time_key, (const uint8_t *)text, sizeof text - 1, mac);
    TEST_ASSERT(test_bytes_are(mac, 16, "a8061dc1305136c6c22b8baf0c0127a9"));
}

/* Read one vector into the buffers above, and return the message's
 * length, or SIZE_MAX if a field is not what the vectors' header says. */
static size_t read_vector(const struct chacha20poly1305_vector *v, size_t *aad_length) {
    size_t length = test_hex(message, sizeof message, v->message);
    *aad_length = test_hex(aad, sizeof aad, v->aad);
    if (test_hex(key, sizeof key, v->key) != 32 || test_hex(nonce, sizeof nonce, v->nonce) != 12 ||
        test_hex(tag, sizeof tag, v->tag) != 16 || length == SIZE_MAX || *aad_length == SIZE_MAX ||
        test_hex(expected, sizeof expected, v->ciphertext) != length) {
        return SIZE_MAX;
    }
    return length;
}

static void test_wycheproof_vectors(void) {
    size_t count = sizeof chacha20poly1305_vectors / sizeof chacha20poly1305_vectors[0];
    size_t accepted = 0, refused = 0;
    for (size_t i = 0; i < count; i++) {
        const struct chacha20poly1305_vector *v = &chacha20poly1305_vectors[i];
        size_t aad_length;
        size_t length = read_vector(v, &aad_length);
        TEST_REQUIRE_NEQ(length, SIZE_MAX);
        bool right = true;

        if (v->valid) {
            accepted++;
            /* Sealing gives the ciphertext and the tag. */
            right = lsl_aead_seal(key, nonce, aad, aad_length, message, length, out, out_tag) &&
                    test_bytes_equal(out, expected, length) && test_bytes_equal(out_tag, tag, 16);
            /* Opening gives the message. */
            test_fill(out, 0xee, length);
            right = right && lsl_aead_open(key, nonce, aad, aad_length, expected, length, tag, out) &&
                    test_bytes_equal(out, message, length);
        } else {
            refused++;
            /* Opening refuses, and leaves zeros where the message would be. */
            test_fill(out, 0xee, length);
            right = !lsl_aead_open(key, nonce, aad, aad_length, expected, length, tag, out) &&
                    test_all_zero(out, length);
        }
        if (!right) {
            /* Which one, by Wycheproof's number for it. */
            TEST_ASSERT_EQ(v->id, 0);
        }
    }
    /* All of Wycheproof's cases with a 12-byte nonce. */
    TEST_ASSERT_EQ(accepted, 256);
    TEST_ASSERT_EQ(refused, 60);
}

/* Opening in place, and what a refused open leaves: zeros over the
 * ciphertext too, when the two are one buffer. */
static void test_open_in_place(void) {
    const struct chacha20poly1305_vector *v = &chacha20poly1305_vectors[0];
    size_t aad_length;
    size_t length = read_vector(v, &aad_length);
    TEST_REQUIRE(length != SIZE_MAX && length > 0 && v->valid);

    test_copy(out, message, length);
    TEST_ASSERT(lsl_aead_seal(key, nonce, aad, aad_length, out, length, out, out_tag));
    TEST_ASSERT(test_bytes_equal(out, expected, length));
    TEST_ASSERT(test_bytes_equal(out_tag, tag, 16));
    TEST_ASSERT(lsl_aead_open(key, nonce, aad, aad_length, out, length, out_tag, out));
    TEST_ASSERT(test_bytes_equal(out, message, length));

    test_copy(out, expected, length);
    out_tag[3] ^= 0x10;
    TEST_ASSERT(!lsl_aead_open(key, nonce, aad, aad_length, out, length, out_tag, out));
    TEST_ASSERT(test_all_zero(out, length));
}

/* Every bit of the tag, of the ciphertext, of the associated data and of
 * the nonce and key is part of what the tag covers. */
static void test_every_changed_bit_is_refused(void) {
    const size_t length = 67, aad_length = 21;
    test_bytes(key, 32, 1);
    test_bytes(nonce, 12, 2);
    test_bytes(aad, aad_length, 3);
    test_bytes(message, length, 4);
    TEST_REQUIRE(lsl_aead_seal(key, nonce, aad, aad_length, message, length, expected, tag));
    TEST_REQUIRE(lsl_aead_open(key, nonce, aad, aad_length, expected, length, tag, out));

    struct {
        uint8_t *bytes;
        size_t length;
    } parts[5] = { { tag, 16 }, { expected, length }, { aad, aad_length }, { nonce, 12 }, { key, 32 } };
    uint32_t opened = 0;
    for (uint32_t p = 0; p < 5; p++) {
        for (size_t at = 0; at < parts[p].length; at++) {
            for (uint32_t bit = 0; bit < 8; bit++) {
                parts[p].bytes[at] ^= (uint8_t)(1u << bit);
                if (lsl_aead_open(key, nonce, aad, aad_length, expected, length, tag, out)) {
                    opened++;
                }
                parts[p].bytes[at] ^= (uint8_t)(1u << bit);
            }
        }
    }
    TEST_ASSERT_EQ(opened, 0);
    /* Shorter or longer by a byte, of the message or of the data. */
    TEST_ASSERT(!lsl_aead_open(key, nonce, aad, aad_length, expected, length - 1, tag, out));
    TEST_ASSERT(!lsl_aead_open(key, nonce, aad, aad_length - 1, expected, length, tag, out));
    TEST_ASSERT(!lsl_aead_open(key, nonce, aad, aad_length + 1, expected, length, tag, out));
    /* A byte moved from the data to the message keeps the bytes and
     * changes the lengths, which the tag covers too. */
    aad[aad_length] = expected[0];
    TEST_ASSERT(!lsl_aead_open(key, nonce, aad, aad_length + 1, expected + 1, length - 1, tag, out));
    TEST_ASSERT(lsl_aead_open(key, nonce, aad, aad_length, expected, length, tag, out));
    TEST_ASSERT(test_bytes_equal(out, message, length));
}

/* Messages of every length from none to past four blocks, with data of
 * lengths around Poly1305's 16-byte blocks. */
static void test_every_length_round_trips(void) {
    test_bytes(key, 32, 5);
    test_bytes(nonce, 12, 6);
    test_bytes(aad, 64, 7);
    test_bytes(message, 300, 8);
    static const size_t aad_lengths[] = { 0, 1, 15, 16, 17, 31, 32, 33, 64 };
    for (size_t length = 0; length <= 300; length++) {
        for (size_t a = 0; a < sizeof aad_lengths / sizeof aad_lengths[0]; a++) {
            bool right = lsl_aead_seal(key, nonce, aad, aad_lengths[a], message, length, expected, tag) &&
                         lsl_aead_open(key, nonce, aad, aad_lengths[a], expected, length, tag, out) &&
                         test_bytes_equal(out, message, length);
            /* The ciphertext is the message under the key stream from
             * block 1, whatever the data. */
            lsl_chacha20_xor(key, 1, nonce, message, length, out);
            right = right && test_bytes_equal(out, expected, length);
            if (!right) {
                TEST_ASSERT_EQ(length, SIZE_MAX);
            }
        }
    }
}

/* Nothing to seal and nothing to bind: null pointers with zero lengths. */
static void test_empty_message_and_null_pointers(void) {
    uint8_t empty_tag[16], again[16], byte = 0x55;
    test_bytes(key, 32, 9);
    test_bytes(nonce, 12, 10);
    TEST_ASSERT(lsl_aead_seal(key, nonce, nullptr, 0, nullptr, 0, nullptr, empty_tag));
    TEST_ASSERT(lsl_aead_open(key, nonce, nullptr, 0, nullptr, 0, empty_tag, nullptr));
    /* The same from pointers that are not null. */
    TEST_ASSERT(lsl_aead_seal(key, nonce, &byte, 0, &byte, 0, &byte, again));
    TEST_ASSERT(test_bytes_equal(empty_tag, again, 16));
    TEST_ASSERT_EQ(byte, 0x55);
    empty_tag[0] ^= 1;
    TEST_ASSERT(!lsl_aead_open(key, nonce, nullptr, 0, nullptr, 0, empty_tag, nullptr));
}

/* A length over RFC 8439's limit is refused before anything is read or
 * written, so the buffers here can be a byte long. */
static void test_seal_refuses_a_length_over_the_limit(void) {
    uint8_t byte = 0x55, small_tag[16] = { 0 };
    test_bytes(key, 32, 11);
    test_bytes(nonce, 12, 12);
    const size_t over = (size_t)LSL_AEAD_MAX_BYTES + 1;
    TEST_ASSERT(!lsl_aead_seal(key, nonce, nullptr, 0, &byte, over, &byte, small_tag));
    TEST_ASSERT_EQ(byte, 0x55);
    TEST_ASSERT(test_all_zero(small_tag, 16));
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    TEST_RUN(test_rfc8439_chacha20_block);
    TEST_RUN(test_rfc8439_chacha20_encryption);
    TEST_RUN(test_rfc8439_poly1305);
    TEST_RUN(test_wycheproof_vectors);
    TEST_RUN(test_open_in_place);
    TEST_RUN(test_every_changed_bit_is_refused);
    TEST_RUN(test_every_length_round_trips);
    TEST_RUN(test_empty_message_and_null_pointers);
    TEST_RUN(test_seal_refuses_a_length_over_the_limit);
    return test_main();
}

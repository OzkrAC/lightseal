/*
 * test_keccak: SHA3-256, SHA3-512, SHAKE128 and SHAKE256 of src/keccak.c.
 *
 * The answers come from two places. The first test has the examples that
 * NIST publishes with FIPS 202: the empty message, "abc", and the 1600
 * bits 0xa3 a3 ... of its sample pages. The second has
 * tests/vectors/keccak_vectors.h, made with Python's hashlib (which is
 * OpenSSL's SHA-3) over messages whose lengths lie around every rate and
 * its multiples, where the padding and the block boundaries are.
 *
 * The rest are what the sponge promises: bytes absorbed in pieces give
 * what the bytes absorbed at once give, and output squeezed in pieces is
 * the output squeezed at once.
 */

#include "test.h"
#include "common.h"
#include "keccak.h"
#include "vectors/keccak_vectors.h"

/* The message of the vectors: byte i is (167 i + 13) mod 256. */
static void message(uint8_t *out, size_t length) {
    for (size_t i = 0; i < length; i++) {
        out[i] = (uint8_t)(i * 167 + 13);
    }
}

static uint8_t input[10000];
static uint8_t output[1024];
static uint8_t pieces[1024];

static void test_fips202_examples(void) {
    uint8_t digest[64];
    static const uint8_t abc[3] = { 'a', 'b', 'c' };

    lsl_sha3_256(nullptr, 0, digest);
    TEST_ASSERT(test_bytes_are(digest, 32, "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"));
    lsl_sha3_512(nullptr, 0, digest);
    TEST_ASSERT(test_bytes_are(digest, 64,
                               "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"
                               "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"));
    lsl_shake128(nullptr, 0, digest, 32);
    TEST_ASSERT(test_bytes_are(digest, 32, "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"));
    lsl_shake256(nullptr, 0, digest, 32);
    TEST_ASSERT(test_bytes_are(digest, 32, "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"));

    lsl_sha3_256(abc, sizeof abc, digest);
    TEST_ASSERT(test_bytes_are(digest, 32, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"));
    lsl_sha3_512(abc, sizeof abc, digest);
    TEST_ASSERT(test_bytes_are(digest, 64,
                               "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
                               "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"));

    /* The 1600-bit message of NIST's sample pages: 200 bytes of 0xa3. */
    test_fill(input, 0xa3, 200);
    lsl_sha3_256(input, 200, digest);
    TEST_ASSERT(test_bytes_are(digest, 32, "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787"));
    lsl_shake128(input, 200, digest, 32);
    TEST_ASSERT(test_bytes_are(digest, 32, "131ab8d2b594946b9c81333f9bb6e0ce75c3b93104fa3469d3917457385da037"));
    lsl_shake256(input, 200, digest, 32);
    TEST_ASSERT(test_bytes_are(digest, 32, "cd8a920ed141aa0407a22d59288652e9d9f1a7ee0c1e7c1ca699424da84a904d"));
}

static void test_vectors_from_hashlib(void) {
    size_t count = sizeof keccak_vectors / sizeof keccak_vectors[0];
    TEST_ASSERT(count > 200);
    for (size_t i = 0; i < count; i++) {
        const struct keccak_vector *v = &keccak_vectors[i];
        size_t out_length = test_hex_length(v->output);
        TEST_REQUIRE(v->length <= sizeof input && out_length <= sizeof output);
        message(input, v->length);
        switch (v->function) {
        case LSL_TEST_SHA3_256:
            TEST_REQUIRE_EQ(out_length, 32);
            lsl_sha3_256(input, v->length, output);
            break;
        case LSL_TEST_SHA3_512:
            TEST_REQUIRE_EQ(out_length, 64);
            lsl_sha3_512(input, v->length, output);
            break;
        case LSL_TEST_SHAKE128:
            lsl_shake128(input, v->length, output, out_length);
            break;
        default:
            lsl_shake256(input, v->length, output, out_length);
            break;
        }
        if (!test_bytes_are(output, out_length, v->output)) {
            /* Which one, as the row's number and its message's length. */
            TEST_ASSERT_EQ(i, SIZE_MAX);
            TEST_ASSERT_EQ(v->length, UINT32_MAX);
        }
    }
}

static const uint32_t rates[4] = { LSL_SHA3_256_RATE, LSL_SHA3_512_RATE, LSL_SHAKE128_RATE, LSL_SHAKE256_RATE };

/* Finish a sponge of a rate as the function with that rate does. SHA3-256
 * and SHAKE256 share a rate, so `shake` says which. */
static void finish(lsl_keccak *sponge, bool shake) {
    if (shake) {
        lsl_shake_finish(sponge);
    } else {
        lsl_sha3_finish(sponge);
    }
}

static void test_absorb_in_pieces(void) {
    const size_t length = 700;
    message(input, length);
    for (uint32_t r = 0; r < 4; r++) {
        for (uint32_t shake = 0; shake < 2; shake++) {
            lsl_keccak whole;
            lsl_keccak_start(&whole, rates[r]);
            lsl_keccak_absorb(&whole, input, length);
            finish(&whole, shake != 0);
            lsl_keccak_squeeze(&whole, output, 64);

            /* Pieces of one size, for every size up to past the rate. */
            for (size_t piece = 1; piece <= rates[r] + 3; piece++) {
                lsl_keccak sponge;
                lsl_keccak_start(&sponge, rates[r]);
                for (size_t done = 0; done < length; done += piece) {
                    size_t now = length - done < piece ? length - done : piece;
                    lsl_keccak_absorb(&sponge, input + done, now);
                }
                finish(&sponge, shake != 0);
                lsl_keccak_squeeze(&sponge, pieces, 64);
                TEST_ASSERT(test_bytes_equal(pieces, output, 64));
            }

            /* Pieces of changing sizes, empty ones among them. */
            lsl_keccak sponge;
            lsl_keccak_start(&sponge, rates[r]);
            size_t done = 0, step = 0;
            while (done < length) {
                size_t now = (step * 37 + 5 * r) % 211;
                now = length - done < now ? length - done : now;
                lsl_keccak_absorb(&sponge, input + done, now);
                lsl_keccak_absorb(&sponge, input, 0);
                done += now;
                step++;
            }
            finish(&sponge, shake != 0);
            lsl_keccak_squeeze(&sponge, pieces, 64);
            TEST_ASSERT(test_bytes_equal(pieces, output, 64));
        }
    }
}

static void test_squeeze_in_pieces(void) {
    const size_t out_length = 1000;
    message(input, 300);
    for (uint32_t r = 2; r < 4; r++) {
        lsl_keccak whole;
        lsl_keccak_start(&whole, rates[r]);
        lsl_keccak_absorb(&whole, input, 300);
        lsl_shake_finish(&whole);
        lsl_keccak_squeeze(&whole, output, out_length);

        /* The one-call functions give the same. */
        if (rates[r] == LSL_SHAKE128_RATE) {
            lsl_shake128(input, 300, pieces, out_length);
        } else {
            lsl_shake256(input, 300, pieces, out_length);
        }
        TEST_ASSERT(test_bytes_equal(pieces, output, out_length));

        for (size_t piece = 1; piece <= rates[r] + 3; piece++) {
            lsl_keccak sponge;
            lsl_keccak_start(&sponge, rates[r]);
            lsl_keccak_absorb(&sponge, input, 300);
            lsl_shake_finish(&sponge);
            test_fill(pieces, 0, out_length);
            for (size_t done = 0; done < out_length; done += piece) {
                size_t now = out_length - done < piece ? out_length - done : piece;
                lsl_keccak_squeeze(&sponge, pieces + done, now);
                lsl_keccak_squeeze(&sponge, pieces + done, 0);
            }
            TEST_ASSERT(test_bytes_equal(pieces, output, out_length));
        }
    }
}

/* A message that ends one byte before a block's end takes the suffix and
 * the padding's last bit in the same byte: 0x86 for SHA-3, 0x9f for
 * SHAKE. One that fills the block takes a block of padding alone. Both
 * are among the vectors; this checks that neighbours differ, as a sponge
 * that dropped the padding block would not. */
static void test_lengths_around_a_block_differ(void) {
    uint8_t a[32], b[32], c[32];
    test_fill(input, 0, 400);
    for (uint32_t r = 0; r < 4; r++) {
        lsl_keccak sponge;
        uint8_t *outs[3] = { a, b, c };
        for (uint32_t k = 0; k < 3; k++) {
            lsl_keccak_start(&sponge, rates[r]);
            lsl_keccak_absorb(&sponge, input, rates[r] - 1 + k);
            lsl_sha3_finish(&sponge);
            lsl_keccak_squeeze(&sponge, outs[k], 32);
        }
        TEST_ASSERT(!test_bytes_equal(a, b, 32));
        TEST_ASSERT(!test_bytes_equal(b, c, 32));
        TEST_ASSERT(!test_bytes_equal(a, c, 32));
    }
}

/* SHA-3 and SHAKE differ in the suffix alone, so the two of one rate give
 * different output for one message. */
static void test_sha3_and_shake_are_separate(void) {
    uint8_t a[32], b[32];
    message(input, 50);
    lsl_sha3_256(input, 50, a);
    lsl_shake256(input, 50, b, 32);
    TEST_ASSERT(!test_bytes_equal(a, b, 32));
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    TEST_RUN(test_fips202_examples);
    TEST_RUN(test_vectors_from_hashlib);
    TEST_RUN(test_absorb_in_pieces);
    TEST_RUN(test_squeeze_in_pieces);
    TEST_RUN(test_lengths_around_a_block_differ);
    TEST_RUN(test_sha3_and_shake_are_separate);
    return test_main();
}

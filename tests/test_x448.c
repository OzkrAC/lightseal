/*
 * test_x448: the function X448 of src/x448.c.
 *
 * Against RFC 7748: the two examples of 5.2, the same function iterated
 * once and a thousand times, and the key exchange of 6.2. Against Project
 * Wycheproof's 498 cases with a point of 56 bytes
 * (tests/vectors/x448_vectors.h): points on the twist, points of small
 * order, coordinates that are not reduced, and the scalars and points
 * that put a field element at its edges, where a carry or a reduction
 * left out shows.
 *
 * Wycheproof marks about half of its cases "acceptable": inputs that a
 * library may refuse. RFC 7748 computes a result for every input, and so
 * does lsl_x448; the answer Wycheproof gives for them is that result.
 * lsl_x448 also says when the result is all zeros, which lightseal
 * refuses (docs/format.md, The KEM), and the suite checks that it says
 * so for the points of small order and for no other.
 */

#include "test.h"
#include "common.h"
#include "x448.h"
#include "vectors/x448_vectors.h"

#define N LSL_X448_BYTES

static void test_rfc7748_examples(void) {
    uint8_t scalar[N], point[N], out[N];

    TEST_REQUIRE_EQ(test_hex(scalar, N,
                             "3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121"
                             "700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3"),
                    N);
    TEST_REQUIRE_EQ(test_hex(point, N,
                             "06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9"
                             "814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086"),
                    N);
    TEST_ASSERT(lsl_x448(out, scalar, point));
    TEST_ASSERT(test_bytes_are(out, N,
                               "ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239f"
                               "e14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f"));

    TEST_REQUIRE_EQ(test_hex(scalar, N,
                             "203d494428b8399352665ddca42f9de8fef600908e0d461cb021f8c5"
                             "38345dd77c3e4806e25f46d3315c44e0a5b4371282dd2c8d5be3095f"),
                    N);
    TEST_REQUIRE_EQ(test_hex(point, N,
                             "0fbcc2f993cd56d3305b0b7d9e55d4c1a8fb5dbb52f8e9a1e9b6201b"
                             "165d015894e56c4d3570bee52fe205e28a78b91cdfbde71ce8d157db"),
                    N);
    TEST_ASSERT(lsl_x448(out, scalar, point));
    TEST_ASSERT(test_bytes_are(out, N,
                               "884a02576239ff7a2f2f63b2db6a9ff37047ac13568e1e30fe63c4a7"
                               "ad1b3ee3a5700df34321d62077e63633c575c1c954514e99da7c179d"));
}

/* RFC 7748, 5.2: start with k = u = 5; each round, k becomes X448(k, u)
 * and u the k before it. */
static void test_rfc7748_iterated(void) {
    uint8_t k[N] = { 5 }, u[N] = { 5 }, next[N];
    for (uint32_t i = 0; i < 1000; i++) {
        TEST_REQUIRE(lsl_x448(next, k, u));
        test_copy(u, k, N);
        test_copy(k, next, N);
        if (i == 0) {
            TEST_ASSERT(test_bytes_are(k, N,
                                       "3f482c8a9f19b01e6c46ee9711d9dc14fd4bf67af30765c2ae2b846a"
                                       "4d23a8cd0db897086239492caf350b51f833868b9bc2b3bca9cf4113"));
        }
    }
    TEST_ASSERT(test_bytes_are(k, N,
                               "aa3b4749d55b9daf1e5b00288826c467274ce3ebbdd5c17b975e09d4"
                               "af6c67cf10d087202db88286e2b79fceea3ec353ef54faa26e219f38"));
}

static void test_rfc7748_key_exchange(void) {
    uint8_t a[N], b[N], a_public[N], b_public[N], shared_a[N], shared_b[N];
    TEST_REQUIRE_EQ(test_hex(a, N,
                             "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d"
                             "d9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b"),
                    N);
    TEST_REQUIRE_EQ(test_hex(b, N,
                             "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d"
                             "6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d"),
                    N);
    lsl_x448_base(a_public, a);
    lsl_x448_base(b_public, b);
    TEST_ASSERT(test_bytes_are(a_public, N,
                               "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c"
                               "22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0"));
    TEST_ASSERT(test_bytes_are(b_public, N,
                               "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b430"
                               "27d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609"));
    TEST_ASSERT(lsl_x448(shared_a, a, b_public));
    TEST_ASSERT(lsl_x448(shared_b, b, a_public));
    TEST_ASSERT(test_bytes_are(shared_a, N,
                               "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282b"
                               "b60c0b56fd2464c335543936521c24403085d59a449a5037514a879d"));
    TEST_ASSERT(test_bytes_equal(shared_a, shared_b, N));
}

static void test_wycheproof_vectors(void) {
    size_t count = sizeof x448_vectors / sizeof x448_vectors[0];
    TEST_ASSERT_EQ(count, 498);
    size_t zeros = 0;
    for (size_t i = 0; i < count; i++) {
        const struct x448_vector *v = &x448_vectors[i];
        uint8_t scalar[N], point[N], out[N];
        TEST_REQUIRE_EQ(test_hex(scalar, N, v->scalar), N);
        TEST_REQUIRE_EQ(test_hex(point, N, v->point), N);
        const bool nonzero = lsl_x448(out, scalar, point);
        if (!test_bytes_are(out, N, v->shared)) {
            /* Which one, by Wycheproof's number for it. */
            TEST_ASSERT_EQ(v->id, 0);
        }
        /* It says so when the result is all zeros, and that is when the
         * point is one of small order. */
        const bool zero = test_all_zero(out, N);
        if (nonzero == zero || lsl_x448_small_order(point) != zero) {
            TEST_ASSERT_EQ(v->id, 0);
        }
        zeros += zero ? 1 : 0;
    }
    TEST_ASSERT_EQ(zeros, 11);
}

/*
 * The points of small order: 0, 1 and p - 1, and the two other ways to
 * write 0 and 1 in 56 bytes, p and p + 1. Every scalar takes them to
 * zero, and lsl_x448 says so. Their neighbours are ordinary points.
 */
static void test_points_of_small_order(void) {
    static const char *const small[5] = {
        "00000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000",
        "01000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000",
        "feffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "feffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "feffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "00000000000000000000000000000000000000000000000000000000"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    };
    static const char *const ordinary[5] = {
        /* 2, p - 2, p + 2, the base point, and 2^448 - 1. */
        "02000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000",
        "fdffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "feffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "01000000000000000000000000000000000000000000000000000000"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "05000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    };
    for (uint32_t i = 0; i < 5; i++) {
        uint8_t point[N], scalar[N], out[N];
        TEST_REQUIRE_EQ(test_hex(point, N, small[i]), N);
        TEST_ASSERT(lsl_x448_small_order(point));
        for (uint32_t j = 0; j < 8; j++) {
            test_bytes(scalar, N, 500 + 8 * i + j);
            test_fill(out, 0xa5, N);
            TEST_ASSERT(!lsl_x448(out, scalar, point));
            TEST_ASSERT(test_all_zero(out, N));
        }

        TEST_REQUIRE_EQ(test_hex(point, N, ordinary[i]), N);
        TEST_ASSERT(!lsl_x448_small_order(point));
        test_bytes(scalar, N, 600 + i);
        TEST_ASSERT(lsl_x448(out, scalar, point));
        TEST_ASSERT(!test_all_zero(out, N));
    }

    /* No point that a key generation gives is one of them. */
    for (uint32_t i = 0; i < 20; i++) {
        uint8_t scalar[N], point[N];
        test_bytes(scalar, N, 700 + i);
        lsl_x448_base(point, scalar);
        TEST_ASSERT(!lsl_x448_small_order(point));
    }
}

/* The base-point function is the general one with u = 5, for scalars of
 * every clamping: the bits the clamp clears and sets are among them. */
static void test_base_is_the_point_5(void) {
    static const uint8_t five[N] = { 5 };
    for (uint32_t i = 0; i < 16; i++) {
        uint8_t scalar[N], by_base[N], by_point[N];
        test_bytes(scalar, N, 100 + i);
        scalar[0] = (uint8_t)((scalar[0] & 0xfc) | (i & 3));
        scalar[55] = (uint8_t)((scalar[55] & 0x7f) | (i >> 2 & 1) << 7);
        lsl_x448_base(by_base, scalar);
        TEST_ASSERT(lsl_x448(by_point, scalar, five));
        TEST_ASSERT(test_bytes_equal(by_base, by_point, N));
    }
}

/* The clamp: bits 0 and 1 of the scalar do not count, and bit 447 counts
 * as set. Every bit of the point counts, and a point of p or more counts
 * as what it is modulo p. */
static void test_ignored_bits(void) {
    uint8_t scalar[N], point[N], out[N], other[N], changed[N];
    test_bytes(scalar, N, 200);
    test_bytes(point, N, 201);
    TEST_ASSERT(lsl_x448(out, scalar, point));

    for (uint32_t low = 0; low < 4; low++) {
        for (uint32_t high = 0; high < 2; high++) {
            test_copy(changed, scalar, N);
            changed[0] = (uint8_t)((changed[0] & 0xfc) | low);
            changed[55] = (uint8_t)((changed[55] & 0x7f) | high << 7);
            TEST_ASSERT(lsl_x448(other, changed, point));
            TEST_ASSERT(test_bytes_equal(other, out, N));
        }
    }

    /* Every other bit of either counts. */
    test_copy(changed, scalar, N);
    changed[0] ^= 0x04;
    TEST_ASSERT(lsl_x448(other, changed, point));
    TEST_ASSERT(!test_bytes_equal(other, out, N));
    test_copy(changed, scalar, N);
    changed[55] ^= 0x40;
    TEST_ASSERT(lsl_x448(other, changed, point));
    TEST_ASSERT(!test_bytes_equal(other, out, N));
    test_copy(changed, point, N);
    changed[55] ^= 0x80;
    TEST_ASSERT(lsl_x448(other, scalar, changed));
    TEST_ASSERT(!test_bytes_equal(other, out, N));
    test_copy(changed, point, N);
    changed[0] ^= 0x01;
    TEST_ASSERT(lsl_x448(other, scalar, changed));
    TEST_ASSERT(!test_bytes_equal(other, out, N));

    /* 7 and p + 7 are one point: p + 7 is 6 in the low half and ones in
     * the high half. */
    uint8_t seven[N] = { 7 }, seven_and_p[N];
    test_fill(seven_and_p, 0, 28);
    test_fill(seven_and_p + 28, 0xff, 28);
    seven_and_p[0] = 6;
    TEST_ASSERT(lsl_x448(out, scalar, seven));
    TEST_ASSERT(lsl_x448(other, scalar, seven_and_p));
    TEST_ASSERT(test_bytes_equal(other, out, N));
}

/* The result may be written over the scalar or over the point. */
static void test_output_may_be_an_input(void) {
    uint8_t scalar[N], point[N], out[N], in_place[N];
    test_bytes(scalar, N, 300);
    test_bytes(point, N, 301);
    TEST_ASSERT(lsl_x448(out, scalar, point));

    test_copy(in_place, scalar, N);
    TEST_ASSERT(lsl_x448(in_place, in_place, point));
    TEST_ASSERT(test_bytes_equal(in_place, out, N));

    test_copy(in_place, point, N);
    TEST_ASSERT(lsl_x448(in_place, scalar, in_place));
    TEST_ASSERT(test_bytes_equal(in_place, out, N));

    lsl_x448_base(out, scalar);
    test_copy(in_place, scalar, N);
    lsl_x448_base(in_place, in_place);
    TEST_ASSERT(test_bytes_equal(in_place, out, N));
}

/* Two sides agree for keys of every kind: a (b G) is b (a G). */
static void test_key_exchange_agrees(void) {
    for (uint32_t i = 0; i < 30; i++) {
        uint8_t a[N], b[N], a_public[N], b_public[N], shared_a[N], shared_b[N];
        test_bytes(a, N, 400 + 2 * i);
        test_bytes(b, N, 401 + 2 * i);
        lsl_x448_base(a_public, a);
        lsl_x448_base(b_public, b);
        TEST_ASSERT(lsl_x448(shared_a, a, b_public));
        TEST_ASSERT(lsl_x448(shared_b, b, a_public));
        TEST_ASSERT(test_bytes_equal(shared_a, shared_b, N));
        TEST_ASSERT(!test_all_zero(shared_a, N));
        TEST_ASSERT(!test_bytes_equal(a_public, b_public, N));
    }
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    TEST_RUN(test_rfc7748_examples);
    TEST_RUN_TIMEOUT(test_rfc7748_iterated, 300000);
    TEST_RUN(test_rfc7748_key_exchange);
    TEST_RUN_TIMEOUT(test_wycheproof_vectors, 300000);
    TEST_RUN_TIMEOUT(test_points_of_small_order, 120000);
    TEST_RUN(test_base_is_the_point_5);
    TEST_RUN(test_ignored_bits);
    TEST_RUN(test_output_may_be_an_input);
    TEST_RUN_TIMEOUT(test_key_exchange_agrees, 120000);
    return test_main();
}

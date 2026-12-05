/*
 * test_mlkem: ML-KEM-768 and ML-KEM-1024 of src/mlkem.c.
 *
 * Two kinds of test. The first kind takes the source itself in, with its
 * static functions, and checks each step against what FIPS 203 defines it
 * to be, computed here the slow and obvious way: the division by q for
 * every dividend the source says it is exact for, the tables of powers,
 * compression, the number-theoretic transform against schoolbook
 * multiplication, and both samplers against their algorithms.
 *
 * The second kind runs the mechanism against other people's answers
 * (tests/vectors/mlkem_vectors.h): NIST's ACVP vectors for key
 * generation, encapsulation, decapsulation and the two key checks, and
 * Project Wycheproof's, which add encapsulation keys with numbers not
 * below q and ciphertexts changed where a careless comparison would not
 * look. tests/hosted/oracle.c compares with OpenSSL besides, on inputs
 * drawn at random (docs/testing.md).
 */

#include "test.h"
#include "common.h"

/* The source, for its static functions. The suite then links nothing of
 * mlkem.o from the library: every name it needs is defined here. */
#include "../src/mlkem.c"

#include "vectors/mlkem_vectors.h"

static uint8_t ek[LSL_MLKEM1024_PUBLIC_KEY_BYTES];
static uint8_t dk[LSL_MLKEM1024_SECRET_KEY_BYTES];
static uint8_t ct[LSL_MLKEM1024_CIPHERTEXT_BYTES];
static uint8_t changed[LSL_MLKEM1024_CIPHERTEXT_BYTES];

/* --- The steps, against their definitions --- */

/* divide_q and reduce for every a below 2^28: the quotient and remainder
 * are counted up beside a, so nothing here divides either. */
static void test_divide_q_is_exact_below_2_28(void) {
    uint32_t quotient = 0, remainder = 0, wrong = 0;
    for (uint32_t a = 0; a < (1u << 28); a++) {
        wrong += divide_q(a) != quotient;
        wrong += reduce(a) != remainder;
        remainder++;
        if (remainder == Q) {
            remainder = 0;
            quotient++;
        }
    }
    TEST_ASSERT_EQ(wrong, 0u);
}

static void test_field_arithmetic(void) {
    uint32_t wrong = 0;
    for (uint32_t a = 0; a < Q; a++) {
        for (uint32_t b = a % 7; b < Q; b += 7) {
            wrong += field_add((uint16_t)a, (uint16_t)b) != (a + b) % Q;
            wrong += field_subtract((uint16_t)a, (uint16_t)b) != (a + Q - b) % Q;
            wrong += field_multiply((uint16_t)a, (uint16_t)b) != (a * b) % Q;
        }
    }
    TEST_ASSERT_EQ(wrong, 0u);
}

/* BitRev7 of 4.3: the 7 bits of i in the other order. */
static uint32_t bit_reverse_7(uint32_t i) {
    uint32_t r = 0;
    for (uint32_t bit = 0; bit < 7; bit++) {
        r |= (i >> bit & 1) << (6 - bit);
    }
    return r;
}

static uint32_t power_of_17(uint32_t exponent) {
    uint32_t value = 1;
    for (uint32_t i = 0; i < exponent; i++) {
        value = value * 17 % Q;
    }
    return value;
}

static void test_tables_are_the_powers_of_17(void) {
    /* 17 is a 256th root of unity modulo q, and no lower power of it is 1. */
    TEST_ASSERT_EQ(power_of_17(256), 1u);
    TEST_ASSERT_EQ(power_of_17(128), Q - 1);
    for (uint32_t i = 0; i < 128; i++) {
        TEST_ASSERT_EQ(zeta_powers[i], power_of_17(bit_reverse_7(i)));
        TEST_ASSERT_EQ(gamma_powers[i], power_of_17(2 * bit_reverse_7(i) + 1));
    }
    /* 3303 is what ntt_inverse multiplies by: 128^-1. */
    TEST_ASSERT_EQ(3303u * 128 % Q, 1u);
}

/* 4.2.1: Compress_d(x) is 2^d x / q rounded to the nearest whole number,
 * halves up, modulo 2^d, and Decompress_d(y) is q y / 2^d rounded the same
 * way. n / m so rounded is (2 n + m) / (2 m) rounded down. */
static void test_compression_is_rounding(void) {
    static const uint32_t widths[] = { 1, 4, 5, 10, 11 };
    uint32_t wrong = 0, too_far = 0;
    for (uint32_t w = 0; w < sizeof widths / sizeof widths[0]; w++) {
        const uint32_t d = widths[w];
        for (uint32_t x = 0; x < Q; x++) {
            uint64_t rounded = ((uint64_t)x << (d + 1)) + Q;
            uint32_t expect = (uint32_t)(rounded / (2 * Q)) & ((1u << d) - 1);
            wrong += compress((uint16_t)x, d) != expect;

            /* Back again it lands within q / 2^(d+1), rounded, of x. */
            uint32_t back = decompress((uint16_t)expect, d);
            uint32_t distance = back > x ? back - x : x - back;
            distance = distance > Q / 2 ? Q - distance : distance;
            too_far += distance > (Q + (1u << d)) >> (d + 1);
            too_far += back >= Q;
        }
        for (uint32_t y = 0; y < 1u << d; y++) {
            uint32_t expect = (2 * Q * y + (1u << d)) >> (d + 1);
            wrong += decompress((uint16_t)y, d) != expect;
            /* A number that was decompressed compresses to itself. */
            wrong += compress((uint16_t)expect, d) != y;
        }
    }
    TEST_ASSERT_EQ(wrong, 0u);
    TEST_ASSERT_EQ(too_far, 0u);
}

/* A polynomial with coefficients below q, the same in every run. */
static void some_poly(poly *f, uint32_t stream) {
    uint8_t bytes[2 * N];
    test_bytes(bytes, sizeof bytes, stream);
    for (uint32_t j = 0; j < N; j++) {
        f->c[j] = (uint16_t)((bytes[2 * j] | (uint32_t)bytes[2 * j + 1] << 8) % Q);
    }
}

static bool poly_equal(const poly *f, const poly *g) {
    uint32_t difference = 0;
    for (uint32_t j = 0; j < N; j++) {
        difference |= (uint32_t)(f->c[j] ^ g->c[j]);
    }
    return difference == 0;
}

/* f g in the ring: modulo X^256 + 1, so X^256 is -1. */
static void schoolbook(poly *h, const poly *f, const poly *g) {
    static int64_t sum[N];
    for (uint32_t k = 0; k < N; k++) {
        sum[k] = 0;
    }
    for (uint32_t i = 0; i < N; i++) {
        for (uint32_t j = 0; j < N; j++) {
            int64_t term = (int64_t)f->c[i] * g->c[j];
            if (i + j < N) {
                sum[i + j] += term;
            } else {
                sum[i + j - N] -= term;
            }
        }
    }
    for (uint32_t k = 0; k < N; k++) {
        int64_t r = sum[k] % (int64_t)Q;
        h->c[k] = (uint16_t)(r < 0 ? r + (int64_t)Q : r);
    }
}

static void test_ntt_against_schoolbook_multiplication(void) {
    for (uint32_t round = 0; round < 20; round++) {
        poly f, g, f_hat, g_hat, h, expect;
        some_poly(&f, 1000 + 2 * round);
        some_poly(&g, 1001 + 2 * round);
        if (round == 0) {
            /* The edges: every coefficient the largest there is. */
            for (uint32_t j = 0; j < N; j++) {
                f.c[j] = (uint16_t)(Q - 1);
                g.c[j] = (uint16_t)(Q - 1);
            }
        }
        f_hat = f;
        g_hat = g;
        ntt(&f_hat);
        ntt(&g_hat);

        /* Every coefficient stays below q. */
        uint32_t out_of_range = 0;
        for (uint32_t j = 0; j < N; j++) {
            out_of_range += f_hat.c[j] >= Q;
        }
        TEST_ASSERT_EQ(out_of_range, 0u);

        /* The transform comes back. */
        poly back = f_hat;
        ntt_inverse(&back);
        TEST_ASSERT(poly_equal(&back, &f));

        /* The product of the transforms is the transform of the product. */
        poly_zero(&h);
        multiply_ntts_add(&h, &f_hat, &g_hat);
        ntt_inverse(&h);
        schoolbook(&expect, &f, &g);
        TEST_ASSERT(poly_equal(&h, &expect));

        /* And it is added to what h held. */
        poly sum = f_hat;
        multiply_ntts_add(&sum, &f_hat, &g_hat);
        ntt_inverse(&sum);
        poly_add(&expect, &f);
        TEST_ASSERT(poly_equal(&sum, &expect));
    }
}

/* Algorithm 8 with eta = 2 on the 128 bytes of PRF(sigma, counter):
 * coefficient i is bits 4i and 4i+1 added, less bits 4i+2 and 4i+3. */
static void test_cbd_sampler_is_algorithm_8(void) {
    uint32_t seen[5] = { 0 };
    for (uint32_t round = 0; round < 40; round++) {
        uint8_t input[33], bytes[128];
        poly f;
        test_bytes(input, 32, 2000 + round);
        input[32] = (uint8_t)(round * 7);
        lsl_shake256(input, sizeof input, bytes, sizeof bytes);
        sample_cbd2(&f, input, input[32]);
        uint32_t wrong = 0;
        for (uint32_t i = 0; i < N; i++) {
            uint32_t bit[4];
            for (uint32_t j = 0; j < 4; j++) {
                uint32_t at = 4 * i + j;
                bit[j] = bytes[at / 8] >> (at % 8) & 1;
            }
            uint32_t expect = (bit[0] + bit[1] + Q - bit[2] - bit[3]) % Q;
            wrong += f.c[i] != expect;
            seen[(expect + 2) % Q]++;
        }
        TEST_ASSERT_EQ(wrong, 0u);
    }
    /* All five values turn up: -2, -1, 0, 1 and 2. */
    for (uint32_t v = 0; v < 5; v++) {
        TEST_ASSERT(seen[v] > 100);
    }
}

/* Algorithm 7 on the stream of XOF(rho, first, second): each three bytes
 * give two 12-bit numbers, and those below q are kept, in order. */
static void test_matrix_sampler_is_algorithm_7(void) {
    static uint8_t stream[3 * 700];
    for (uint32_t round = 0; round < 40; round++) {
        uint8_t input[34];
        poly a, expect;
        test_bytes(input, 32, 3000 + round);
        input[32] = (uint8_t)(round % 4);
        input[33] = (uint8_t)(round / 4 % 4);
        lsl_shake128(input, sizeof input, stream, sizeof stream);
        uint32_t j = 0;
        for (size_t at = 0; at < sizeof stream && j < N; at += 3) {
            uint32_t d1 = stream[at] + 256 * (stream[at + 1] % 16u);
            uint32_t d2 = stream[at + 1] / 16u + 16 * (uint32_t)stream[at + 2];
            if (d1 < Q) {
                expect.c[j++] = (uint16_t)d1;
            }
            if (d2 < Q && j < N) {
                expect.c[j++] = (uint16_t)d2;
            }
        }
        TEST_REQUIRE_EQ(j, (uint32_t)N);
        sample_ntt(&a, input, input[32], input[33]);
        TEST_ASSERT(poly_equal(&a, &expect));
    }
}

/* ByteEncode and ByteDecode: bit i of the 256 d bits is bit i mod d of
 * coefficient i / d, and byte b holds bits 8b to 8b + 7, low bit first. */
static void test_packing_is_bit_by_bit(void) {
    static const uint32_t widths[] = { 1, 4, 5, 10, 11, 12 };
    for (uint32_t w = 0; w < sizeof widths / sizeof widths[0]; w++) {
        const uint32_t d = widths[w];
        poly f, back;
        uint8_t packed[32 * 12], expect[32 * 12] = { 0 };
        some_poly(&f, 4000 + w);
        for (uint32_t j = 0; j < N; j++) {
            f.c[j] &= (uint16_t)((1u << d) - 1);
        }
        for (uint32_t i = 0; i < N * d; i++) {
            expect[i / 8] |= (uint8_t)((f.c[i / d] >> (i % d) & 1) << (i % 8));
        }
        pack_bits(packed, &f, d);
        TEST_ASSERT(test_bytes_equal(packed, expect, 32 * d));
        unpack_bits(&back, packed, d);
        TEST_ASSERT(poly_equal(&back, &f));
    }
    /* ByteDecode_12 takes each number modulo q. */
    uint8_t ones[32 * 12];
    poly f;
    test_fill(ones, 0xff, sizeof ones);
    unpack_12(&f, ones);
    for (uint32_t j = 0; j < N; j++) {
        TEST_ASSERT_EQ(f.c[j], 4095 % Q);
    }
}

/* --- The mechanism, by parameter set --- */

static size_t ek_bytes(uint32_t set) {
    return set == 768 ? LSL_MLKEM768_PUBLIC_KEY_BYTES : LSL_MLKEM1024_PUBLIC_KEY_BYTES;
}

static size_t dk_bytes(uint32_t set) {
    return set == 768 ? LSL_MLKEM768_SECRET_KEY_BYTES : LSL_MLKEM1024_SECRET_KEY_BYTES;
}

static size_t ct_bytes(uint32_t set) {
    return set == 768 ? LSL_MLKEM768_CIPHERTEXT_BYTES : LSL_MLKEM1024_CIPHERTEXT_BYTES;
}

static void set_keygen(uint32_t set, uint8_t *public_key, uint8_t *secret_key, const uint8_t seed[64]) {
    if (set == 768) {
        lsl_mlkem768_keygen(public_key, secret_key, seed);
    } else {
        lsl_mlkem1024_keygen(public_key, secret_key, seed);
    }
}

static bool set_key_valid(uint32_t set, const uint8_t *public_key) {
    return set == 768 ? lsl_mlkem768_public_key_valid(public_key) : lsl_mlkem1024_public_key_valid(public_key);
}

static bool set_encapsulate(uint32_t set, uint8_t *ciphertext, uint8_t secret[32], const uint8_t *public_key,
                            const uint8_t m[32]) {
    return set == 768 ? lsl_mlkem768_encapsulate(ciphertext, secret, public_key, m)
                      : lsl_mlkem1024_encapsulate(ciphertext, secret, public_key, m);
}

static bool set_decapsulate(uint32_t set, uint8_t secret[32], const uint8_t *secret_key,
                            const uint8_t *ciphertext) {
    return set == 768 ? lsl_mlkem768_decapsulate(secret, secret_key, ciphertext)
                      : lsl_mlkem1024_decapsulate(secret, secret_key, ciphertext);
}

static const uint32_t sets[2] = { 768, 1024 };

static void test_sizes(void) {
    /* Table 3 of FIPS 203. */
    TEST_ASSERT_EQ(PUBLIC_KEY_BYTES(mlkem768.k), (size_t)LSL_MLKEM768_PUBLIC_KEY_BYTES);
    TEST_ASSERT_EQ(PUBLIC_KEY_BYTES(mlkem1024.k), (size_t)LSL_MLKEM1024_PUBLIC_KEY_BYTES);
    TEST_ASSERT_EQ(CIPHERTEXT_BYTES(&mlkem768), (size_t)LSL_MLKEM768_CIPHERTEXT_BYTES);
    TEST_ASSERT_EQ(CIPHERTEXT_BYTES(&mlkem1024), (size_t)LSL_MLKEM1024_CIPHERTEXT_BYTES);
    TEST_ASSERT_EQ(PKE_SECRET_BYTES(mlkem768.k) + PUBLIC_KEY_BYTES(mlkem768.k) + 64,
                   (size_t)LSL_MLKEM768_SECRET_KEY_BYTES);
    TEST_ASSERT_EQ(PKE_SECRET_BYTES(mlkem1024.k) + PUBLIC_KEY_BYTES(mlkem1024.k) + 64,
                   (size_t)LSL_MLKEM1024_SECRET_KEY_BYTES);
}

/* --- Other people's answers --- */

static void test_key_generation_vectors(void) {
    size_t count = sizeof mlkem_keygen_vectors / sizeof mlkem_keygen_vectors[0];
    /* 25 of NIST's and 100 of Wycheproof's for each set. */
    TEST_ASSERT_EQ(count, 250);
    for (size_t i = 0; i < count; i++) {
        const struct mlkem_keygen_vector *v = &mlkem_keygen_vectors[i];
        uint8_t seed[64];
        TEST_REQUIRE_EQ(test_hex(seed, sizeof seed, v->seed), 64);
        set_keygen(v->set, ek, dk, seed);
        if (!test_hash_is(ek, ek_bytes(v->set), v->ek_hash) || !test_hash_is(dk, dk_bytes(v->set), v->dk_hash)) {
            TEST_ASSERT_EQ(i, SIZE_MAX);
        }
    }
}

static void test_encapsulation_vectors(void) {
    size_t count = sizeof mlkem_encaps_vectors / sizeof mlkem_encaps_vectors[0];
    size_t accepted = 0, refused = 0;
    for (size_t i = 0; i < count; i++) {
        const struct mlkem_encaps_vector *v = &mlkem_encaps_vectors[i];
        uint8_t m[32], secret[32];
        TEST_REQUIRE_EQ(test_hex(ek, sizeof ek, v->ek), ek_bytes(v->set));
        TEST_REQUIRE_EQ(test_hex(m, sizeof m, v->m), 32);
        bool right;
        if (v->valid) {
            accepted++;
            right = set_key_valid(v->set, ek) && set_encapsulate(v->set, ct, secret, ek, m) &&
                    test_hash_is(ct, ct_bytes(v->set), v->c_hash) && test_bytes_are(secret, 32, v->k);
        } else {
            /* A number of the key is not below q: refused, by the check
             * and by encapsulation itself. */
            refused++;
            right = !set_key_valid(v->set, ek) && !set_encapsulate(v->set, ct, secret, ek, m);
        }
        if (!right) {
            TEST_ASSERT_EQ(i, SIZE_MAX);
        }
    }
    /* 25 of NIST's for each set; and of Wycheproof's keys with a number not
     * below q, the 12 and 16 it marks as made to overflow and 5 more for
     * each set. */
    TEST_ASSERT_EQ(accepted, 50);
    TEST_ASSERT_EQ(refused, 38);
}

static void test_decapsulation_vectors(void) {
    size_t count = sizeof mlkem_decaps_vectors / sizeof mlkem_decaps_vectors[0];
    size_t accepted = 0, refused = 0;
    for (size_t i = 0; i < count; i++) {
        const struct mlkem_decaps_vector *v = &mlkem_decaps_vectors[i];
        uint8_t secret[32];
        TEST_REQUIRE_EQ(test_hex(dk, sizeof dk, v->dk), dk_bytes(v->set));
        TEST_REQUIRE_EQ(test_hex(ct, sizeof ct, v->c), ct_bytes(v->set));
        bool right;
        if (v->valid) {
            accepted++;
            right = set_decapsulate(v->set, secret, dk, ct) && test_bytes_are(secret, 32, v->k);
        } else {
            /* The key does not hold the hash of its encapsulation key. */
            refused++;
            right = !set_decapsulate(v->set, secret, dk, ct);
        }
        if (!right) {
            TEST_ASSERT_EQ(i, SIZE_MAX);
        }
    }
    /* 10 of NIST's and 3 of Wycheproof's for each set, half of NIST's with
     * a ciphertext that was changed; and Wycheproof's damaged keys. */
    TEST_ASSERT_EQ(accepted, 26);
    TEST_ASSERT_EQ(refused, 4);
}

static void test_seeded_decapsulation_vectors(void) {
    size_t count = sizeof mlkem_seeded_vectors / sizeof mlkem_seeded_vectors[0];
    /* Of Wycheproof's: the 1 against a comparison that stops at a zero
     * byte, the 8 and 9 changed ciphertexts, and 10 plain ones, for each
     * set. */
    TEST_ASSERT_EQ(count, 39);
    for (size_t i = 0; i < count; i++) {
        const struct mlkem_seeded_vector *v = &mlkem_seeded_vectors[i];
        uint8_t seed[64], secret[32];
        TEST_REQUIRE_EQ(test_hex(seed, sizeof seed, v->seed), 64);
        TEST_REQUIRE_EQ(test_hex(ct, sizeof ct, v->c), ct_bytes(v->set));
        set_keygen(v->set, ek, dk, seed);
        if (!test_hash_is(ek, ek_bytes(v->set), v->ek_hash) || !set_decapsulate(v->set, secret, dk, ct) ||
            !test_bytes_are(secret, 32, v->k)) {
            TEST_ASSERT_EQ(i, SIZE_MAX);
        }
    }
}

static void test_key_check_vectors(void) {
    size_t count = sizeof mlkem_check_vectors / sizeof mlkem_check_vectors[0];
    TEST_ASSERT_EQ(count, 40);
    test_fill(ct, 0, sizeof ct);
    for (size_t i = 0; i < count; i++) {
        const struct mlkem_check_vector *v = &mlkem_check_vectors[i];
        uint8_t secret[32];
        bool passed;
        if (v->decapsulation) {
            /* The check of 7.3 is decapsulation's own, whatever the
             * ciphertext. */
            TEST_REQUIRE_EQ(test_hex(dk, sizeof dk, v->key), dk_bytes(v->set));
            passed = set_decapsulate(v->set, secret, dk, ct);
        } else {
            TEST_REQUIRE_EQ(test_hex(ek, sizeof ek, v->key), ek_bytes(v->set));
            passed = set_key_valid(v->set, ek);
        }
        if (passed != v->valid) {
            TEST_ASSERT_EQ(i, SIZE_MAX);
        }
    }
}

/* --- What the keys and the rejection are --- */

/* Algorithm 16 and Algorithm 13: the decapsulation key ends with the
 * encapsulation key, its SHA3-256 and z, and the encapsulation key ends
 * with rho, the first half of G(d || k), where the byte k is what the
 * final standard added to the draft's G(d). */
static void test_keys_hold_what_fips_203_says(void) {
    for (uint32_t s = 0; s < 2; s++) {
        const uint32_t set = sets[s];
        const uint32_t k = set == 768 ? 3 : 4;
        const size_t pke = 384 * (size_t)k;
        uint8_t seed[64], g_input[33], g[64], h[32];
        test_bytes(seed, sizeof seed, 5000 + s);
        set_keygen(set, ek, dk, seed);

        TEST_ASSERT(test_bytes_equal(dk + pke, ek, ek_bytes(set)));
        lsl_sha3_256(ek, ek_bytes(set), h);
        TEST_ASSERT(test_bytes_equal(dk + pke + ek_bytes(set), h, 32));
        TEST_ASSERT(test_bytes_equal(dk + pke + ek_bytes(set) + 32, seed + 32, 32));

        test_copy(g_input, seed, 32);
        g_input[32] = (uint8_t)k;
        lsl_sha3_512(g_input, sizeof g_input, g);
        TEST_ASSERT(test_bytes_equal(ek + pke, g, 32));

        TEST_ASSERT(set_key_valid(set, ek));
    }
}

/* Both sides get one secret; m decides the ciphertext and the secret; and
 * a ciphertext changed in any bit gives J(z || c), SHAKE256 of the key's
 * last 32 bytes and the changed ciphertext, and never an error. */
static void test_round_trips_and_implicit_rejection(void) {
    for (uint32_t s = 0; s < 2; s++) {
        const uint32_t set = sets[s];
        const size_t length = ct_bytes(set);
        for (uint32_t round = 0; round < 8; round++) {
            uint8_t seed[64], m[32], secret[32], opened[32], other[32];
            test_bytes(seed, sizeof seed, 6000 + 100 * s + round);
            test_bytes(m, sizeof m, 6050 + 100 * s + round);
            set_keygen(set, ek, dk, seed);
            TEST_REQUIRE(set_encapsulate(set, ct, secret, ek, m));
            TEST_REQUIRE(set_decapsulate(set, opened, dk, ct));
            TEST_ASSERT(test_bytes_equal(secret, opened, 32));

            /* The same m gives the same; another m gives another. */
            TEST_REQUIRE(set_encapsulate(set, changed, other, ek, m));
            TEST_ASSERT(test_bytes_equal(changed, ct, length) && test_bytes_equal(other, secret, 32));
            m[round] ^= 1;
            TEST_REQUIRE(set_encapsulate(set, changed, other, ek, m));
            TEST_ASSERT(!test_bytes_equal(changed, ct, length) && !test_bytes_equal(other, secret, 32));

            /* One bit changed, at places spread over the ciphertext with
             * its first and last bytes among them. */
            const uint8_t *z = dk + dk_bytes(set) - 32;
            for (uint32_t i = 0; i < 24; i++) {
                size_t at = i == 0 ? 0 : i == 1 ? length - 1 : (i * 2654435761u + round) % length;
                test_copy(changed, ct, length);
                changed[at] ^= (uint8_t)(1u << (i % 8));

                lsl_keccak j;
                uint8_t rejection[32];
                lsl_keccak_start(&j, LSL_SHAKE256_RATE);
                lsl_keccak_absorb(&j, z, 32);
                lsl_keccak_absorb(&j, changed, length);
                lsl_shake_finish(&j);
                lsl_keccak_squeeze(&j, rejection, sizeof rejection);

                TEST_REQUIRE(set_decapsulate(set, opened, dk, changed));
                TEST_ASSERT(test_bytes_equal(opened, rejection, 32));
                TEST_ASSERT(!test_bytes_equal(opened, secret, 32));
            }
        }
    }
}

/* A decapsulation key that was wiped, or changed in the encapsulation key
 * it holds or in that key's hash, is refused; one changed in z or in the
 * K-PKE key is not, as nothing in it says so. */
static void test_decapsulation_checks_its_key(void) {
    for (uint32_t s = 0; s < 2; s++) {
        const uint32_t set = sets[s];
        const size_t pke = 384 * (size_t)(set == 768 ? 3 : 4);
        uint8_t seed[64], m[32], secret[32], opened[32];
        test_bytes(seed, sizeof seed, 7000 + s);
        test_bytes(m, sizeof m, 7010 + s);
        set_keygen(set, ek, dk, seed);
        TEST_REQUIRE(set_encapsulate(set, ct, secret, ek, m));

        dk[pke + 5] ^= 0x40;
        TEST_ASSERT(!set_decapsulate(set, opened, dk, ct));
        dk[pke + 5] ^= 0x40;
        dk[pke + ek_bytes(set) + 31] ^= 0x01;
        TEST_ASSERT(!set_decapsulate(set, opened, dk, ct));
        dk[pke + ek_bytes(set) + 31] ^= 0x01;
        dk[dk_bytes(set) - 1] ^= 0x01;
        TEST_ASSERT(set_decapsulate(set, opened, dk, ct));
        TEST_ASSERT(test_bytes_equal(opened, secret, 32));
        dk[dk_bytes(set) - 1] ^= 0x01;

        test_fill(dk, 0, sizeof dk);
        TEST_ASSERT(!set_decapsulate(set, opened, dk, ct));
    }
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    /* 2^28 dividends: seconds at -O0 or under an emulator. */
    TEST_RUN_TIMEOUT(test_divide_q_is_exact_below_2_28, 600000);
    TEST_RUN_TIMEOUT(test_field_arithmetic, 120000);
    TEST_RUN(test_tables_are_the_powers_of_17);
    TEST_RUN(test_compression_is_rounding);
    TEST_RUN_TIMEOUT(test_ntt_against_schoolbook_multiplication, 120000);
    TEST_RUN(test_cbd_sampler_is_algorithm_8);
    TEST_RUN(test_matrix_sampler_is_algorithm_7);
    TEST_RUN(test_packing_is_bit_by_bit);
    TEST_RUN(test_sizes);
    TEST_RUN_TIMEOUT(test_key_generation_vectors, 120000);
    TEST_RUN_TIMEOUT(test_encapsulation_vectors, 120000);
    TEST_RUN_TIMEOUT(test_decapsulation_vectors, 120000);
    TEST_RUN_TIMEOUT(test_seeded_decapsulation_vectors, 120000);
    TEST_RUN_TIMEOUT(test_key_check_vectors, 120000);
    TEST_RUN(test_keys_hold_what_fips_203_says);
    TEST_RUN_TIMEOUT(test_round_trips_and_implicit_rejection, 120000);
    TEST_RUN(test_decapsulation_checks_its_key);
    return test_main();
}

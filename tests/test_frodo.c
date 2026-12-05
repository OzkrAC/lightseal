/*
 * test_frodo: FrodoKEM-976-SHAKE and FrodoKEM-1344-SHAKE of src/frodo.c.
 *
 * The answers are FrodoKEM's own: the 100 known-answer tests of each
 * parameter set that its authors publish (tests/vectors/frodo_vectors.h
 * holds their random bytes, the hashes of the keys and ciphertexts they
 * give, and the shared secrets). Each is run whole: key generation,
 * encapsulation and decapsulation.
 *
 * The rest takes the source in, with its static functions, and checks
 * the steps against draft-longa-cfrg-frodokem-03: the error sampler
 * against the distribution of the draft's Table 4, for every one of its
 * 2^16 inputs; Encode and Decode; a row of the matrix A; what a secret
 * key holds; and what decapsulation gives for a ciphertext that was
 * changed.
 *
 * One operation of FrodoKEM-1344 takes about 20 ms on a laptop, most of
 * it SHAKE128 making the matrix, so the known answers take seconds, and
 * many times that without optimization or under an emulator.
 * LIGHTSEAL_TEST_QUICK=1 runs every tenth of them (docs/testing.md).
 */

#include "test.h"
#include "common.h"

/* The source, for its static functions. The suite then links nothing of
 * frodo.o from the library: every name it needs is defined here. */
#include "../src/frodo.c"

#include "vectors/frodo_vectors.h"

static bool quick = false;

static uint8_t pk[LSL_FRODO1344_PUBLIC_KEY_BYTES];
static uint8_t sk[LSL_FRODO1344_SECRET_KEY_BYTES];
static uint8_t ct[LSL_FRODO1344_CIPHERTEXT_BYTES];
static uint8_t other[LSL_FRODO1344_CIPHERTEXT_BYTES];

static const parameters *const sets[2] = { &frodo976, &frodo1344 };

static void set_keygen(const parameters *p, uint8_t *public_key, uint8_t *secret_key, const uint8_t *seed) {
    if (p->n == 976) {
        lsl_frodo976_keygen(public_key, secret_key, seed);
    } else {
        lsl_frodo1344_keygen(public_key, secret_key, seed);
    }
}

static void set_encapsulate(const parameters *p, uint8_t *ciphertext, uint8_t *secret, const uint8_t *public_key,
                            const uint8_t *seed) {
    if (p->n == 976) {
        lsl_frodo976_encapsulate(ciphertext, secret, public_key, seed);
    } else {
        lsl_frodo1344_encapsulate(ciphertext, secret, public_key, seed);
    }
}

static void set_decapsulate(const parameters *p, uint8_t *secret, const uint8_t *secret_key,
                            const uint8_t *ciphertext) {
    if (p->n == 976) {
        lsl_frodo976_decapsulate(secret, secret_key, ciphertext);
    } else {
        lsl_frodo1344_decapsulate(secret, secret_key, ciphertext);
    }
}

static size_t secret_key_bytes(const parameters *p) {
    return p->sec + PUBLIC_KEY_BYTES(p) + MATRIX_BYTES(p) + p->sec;
}

static size_t ciphertext_bytes(const parameters *p) {
    return C1_C2_BYTES(p) + p->salt;
}

static void test_sizes(void) {
    /* Table 2 of the draft. */
    TEST_ASSERT_EQ(PUBLIC_KEY_BYTES(&frodo976), (size_t)LSL_FRODO976_PUBLIC_KEY_BYTES);
    TEST_ASSERT_EQ(PUBLIC_KEY_BYTES(&frodo1344), (size_t)LSL_FRODO1344_PUBLIC_KEY_BYTES);
    TEST_ASSERT_EQ(secret_key_bytes(&frodo976), (size_t)LSL_FRODO976_SECRET_KEY_BYTES);
    TEST_ASSERT_EQ(secret_key_bytes(&frodo1344), (size_t)LSL_FRODO1344_SECRET_KEY_BYTES);
    TEST_ASSERT_EQ(ciphertext_bytes(&frodo976), (size_t)LSL_FRODO976_CIPHERTEXT_BYTES);
    TEST_ASSERT_EQ(ciphertext_bytes(&frodo1344), (size_t)LSL_FRODO1344_CIPHERTEXT_BYTES);
    TEST_ASSERT_EQ(frodo976.sec, (uint32_t)LSL_FRODO976_SHARED_SECRET_BYTES);
    TEST_ASSERT_EQ(frodo1344.sec, (uint32_t)LSL_FRODO1344_SHARED_SECRET_BYTES);
    TEST_ASSERT_EQ(frodo976.sec + frodo976.seed_se + SEED_A_BYTES, (uint32_t)LSL_FRODO976_KEYGEN_SEED_BYTES);
    TEST_ASSERT_EQ(frodo1344.sec + frodo1344.seed_se + SEED_A_BYTES, (uint32_t)LSL_FRODO1344_KEYGEN_SEED_BYTES);
    TEST_ASSERT_EQ(frodo976.sec + frodo976.salt, (uint32_t)LSL_FRODO976_ENCAPS_SEED_BYTES);
    TEST_ASSERT_EQ(frodo1344.sec + frodo1344.salt, (uint32_t)LSL_FRODO1344_ENCAPS_SEED_BYTES);
    /* The message matrix carries the lensec bytes of u: 64 entries of B bits. */
    TEST_ASSERT_EQ(NBAR * NBAR * frodo976.extracted, 8 * frodo976.sec);
    TEST_ASSERT_EQ(NBAR * NBAR * frodo1344.extracted, 8 * frodo1344.sec);
}

/* --- The error sampler --- */

/* Table 4: of the 2^16 values of r, how many give 0, and how many give
 * each of +1 to +d, which is also how many give each of -1 to -d. */
static const uint32_t table4_976[11] = { 11278, 10277, 7774, 4882, 2545, 1101, 396, 118, 29, 6, 1 };
static const uint32_t table4_1344[7] = { 18286, 14320, 6876, 2023, 364, 40, 2 };

static void test_sampler_gives_the_distribution_of_table_4(void) {
    for (uint32_t s = 0; s < 2; s++) {
        const parameters *p = sets[s];
        const uint32_t *want = s == 0 ? table4_976 : table4_1344;
        const int32_t d = (int32_t)p->steps;
        uint32_t plus[16] = { 0 }, minus[16] = { 0 }, out_of_range = 0, not_the_definition = 0;
        for (uint32_t r = 0; r < 65536; r++) {
            int32_t e = (int16_t)sample(p, (uint16_t)r);

            /* The draft's Sample, with its comparisons as comparisons:
             * the count of table entries below t, negated when bit 0 of r
             * is set. */
            int32_t t = (int32_t)(r >> 1), expect = 0;
            for (int32_t i = 0; i < d; i++) {
                if (t > p->table[i]) {
                    expect++;
                }
            }
            if (r & 1) {
                expect = -expect;
            }
            not_the_definition += e != expect;

            if (e < -d || e > d) {
                out_of_range++;
            } else if (e >= 0) {
                plus[e]++;
            } else {
                minus[-e]++;
            }
        }
        TEST_ASSERT_EQ(out_of_range, 0u);
        TEST_ASSERT_EQ(not_the_definition, 0u);
        /* Zero comes from either sign, so its count is whole in plus[0]. */
        TEST_ASSERT_EQ(plus[0], want[0]);
        uint32_t total = plus[0];
        for (int32_t i = 1; i <= d; i++) {
            TEST_ASSERT_EQ(plus[i], want[i]);
            TEST_ASSERT_EQ(minus[i], want[i]);
            total += plus[i] + minus[i];
        }
        TEST_ASSERT_EQ(total, 65536u);
    }
}

/* SampleMatrix reads the XOF's output two bytes at a time, low byte
 * first, whatever the size of the pieces it is asked for. */
static void test_sampler_reads_the_stream_in_order(void) {
    for (uint32_t s = 0; s < 2; s++) {
        const parameters *p = sets[s];
        uint8_t seed[64], input[65];
        static uint8_t stream[2 * 300];
        static uint16_t whole[300], parts[300];
        lsl_keccak xof;
        test_bytes(seed, sizeof seed, 100 + s);

        input[0] = 0x96;
        test_copy(input + 1, seed, p->seed_se);
        lsl_shake256(input, 1 + p->seed_se, stream, sizeof stream);

        sample_start(p, &xof, 0x96, seed);
        sample_many(p, &xof, whole, 300);
        uint32_t wrong = 0;
        for (uint32_t i = 0; i < 300; i++) {
            uint16_t r = (uint16_t)(stream[2 * i] | (uint32_t)stream[2 * i + 1] << 8);
            wrong += whole[i] != sample(p, r);
        }
        TEST_ASSERT_EQ(wrong, 0u);

        sample_start(p, &xof, 0x96, seed);
        sample_many(p, &xof, parts, 1);
        sample_many(p, &xof, parts + 1, 64);
        sample_many(p, &xof, parts + 65, 135);
        sample_many(p, &xof, parts + 200, 100);
        TEST_ASSERT(test_bytes_equal((const uint8_t *)parts, (const uint8_t *)whole, sizeof whole));

        /* The other prefix gives another stream. */
        sample_start(p, &xof, 0x5f, seed);
        sample_many(p, &xof, parts, 300);
        TEST_ASSERT(!test_bytes_equal((const uint8_t *)parts, (const uint8_t *)whole, sizeof whole));
    }
}

/* --- Encode and Decode --- */

/* Encode(u): entry i holds bits B i to B i + B - 1 of u, the first the
 * least significant, times 2^(16 - B). Decode rounds an entry to the
 * nearest multiple of 2^(16 - B), so an error below half of that either
 * way changes nothing. */
static void test_encode_and_decode(void) {
    for (uint32_t s = 0; s < 2; s++) {
        const parameters *p = sets[s];
        const uint32_t b = p->extracted;
        for (uint32_t round = 0; round < 50; round++) {
            uint8_t u[32], back[32], noise[2 * NBAR * NBAR];
            uint16_t v[NBAR * NBAR] = { 0 };
            test_bytes(u, sizeof u, 200 + 10 * round + s);
            test_bytes(noise, sizeof noise, 205 + 10 * round + s);
            encode_add(p, v, u);

            uint32_t wrong = 0;
            for (uint32_t i = 0; i < NBAR * NBAR; i++) {
                uint32_t value = 0;
                for (uint32_t l = 0; l < b; l++) {
                    uint32_t at = b * i + l;
                    value |= (uint32_t)(u[at / 8] >> (at % 8) & 1) << l;
                }
                wrong += v[i] != (uint16_t)(value << (16 - b));
            }
            TEST_ASSERT_EQ(wrong, 0u);

            decode(p, back, v);
            TEST_ASSERT(test_bytes_equal(back, u, p->sec));

            /* encode_add adds to what its matrix held: here, to errors. */
            uint16_t noisy[NBAR * NBAR];
            const int32_t half = 1 << (15 - b);
            for (uint32_t i = 0; i < NBAR * NBAR; i++) {
                /* An error from -(half - 1) to half - 1, and for round 0
                 * the two largest that still decode: -half and half - 1. */
                int32_t e = (int32_t)((noise[2 * i] | (uint32_t)noise[2 * i + 1] << 8) % (uint32_t)(2 * half - 1)) -
                            (half - 1);
                if (round == 0) {
                    e = i % 2 == 0 ? -half : half - 1;
                }
                noisy[i] = (uint16_t)e;
            }
            encode_add(p, noisy, u);
            decode(p, back, noisy);
            TEST_ASSERT(test_bytes_equal(back, u, p->sec));

            /* One step further and the entry decodes to its neighbour. */
            noisy[0] = (uint16_t)(v[0] + half);
            decode(p, back, noisy);
            TEST_ASSERT(!test_bytes_equal(back, u, p->sec));
        }
    }
}

/* --- The matrix A --- */

/* Row i of A is SHAKE128(i as two bytes, low first, then seedA), read as
 * n 16-bit numbers, low byte first. */
static void test_matrix_row_is_shake128(void) {
    static uint16_t row[N_MAX];
    static uint8_t stream[2 * N_MAX];
    for (uint32_t s = 0; s < 2; s++) {
        const parameters *p = sets[s];
        uint8_t input[2 + SEED_A_BYTES];
        test_bytes(input + 2, SEED_A_BYTES, 300 + s);
        static const uint32_t indexes[] = { 0, 1, 255, 256, 975, 1343 };
        for (uint32_t k = 0; k < sizeof indexes / sizeof indexes[0]; k++) {
            if (indexes[k] >= p->n) {
                continue;
            }
            input[0] = (uint8_t)indexes[k];
            input[1] = (uint8_t)(indexes[k] >> 8);
            lsl_shake128(input, sizeof input, stream, 2 * (size_t)p->n);
            matrix_row(p, row, input + 2, indexes[k]);
            uint32_t wrong = 0;
            for (uint32_t j = 0; j < p->n; j++) {
                wrong += row[j] != (uint16_t)(stream[2 * j] | (uint32_t)stream[2 * j + 1] << 8);
            }
            TEST_ASSERT_EQ(wrong, 0u);
        }
    }
}

/* --- The mechanism --- */

static void known_answers(const parameters *p) {
    const uint32_t set = p->n;
    const size_t count = sizeof frodo_vectors / sizeof frodo_vectors[0];
    size_t seen = 0, ran = 0;
    for (size_t i = 0; i < count; i++) {
        const struct frodo_vector *v = &frodo_vectors[i];
        if (v->set != set) {
            continue;
        }
        seen++;
        if (quick && (seen - 1) % 10 != 0) {
            continue;
        }
        ran++;
        uint8_t keygen_seed[LSL_FRODO1344_KEYGEN_SEED_BYTES], encaps_seed[LSL_FRODO1344_ENCAPS_SEED_BYTES];
        uint8_t secret[32], opened[32];
        TEST_REQUIRE_EQ(test_hex(keygen_seed, sizeof keygen_seed, v->keygen_seed),
                        p->sec + p->seed_se + SEED_A_BYTES);
        TEST_REQUIRE_EQ(test_hex(encaps_seed, sizeof encaps_seed, v->encaps_seed), p->sec + p->salt);

        set_keygen(p, pk, sk, keygen_seed);
        set_encapsulate(p, ct, secret, pk, encaps_seed);
        set_decapsulate(p, opened, sk, ct);
        if (!test_hash_is(pk, PUBLIC_KEY_BYTES(p), v->pk_hash) || !test_hash_is(sk, secret_key_bytes(p), v->sk_hash) ||
            !test_hash_is(ct, ciphertext_bytes(p), v->ct_hash) || !test_bytes_are(secret, p->sec, v->ss) ||
            !test_bytes_are(opened, p->sec, v->ss)) {
            /* Which one, counted from 1 within its set. */
            TEST_ASSERT_EQ(seen, 0);
        }
    }
    TEST_ASSERT_EQ(seen, 100);
    TEST_ASSERT_EQ(ran, quick ? 10 : 100);
}

static void test_known_answers_976(void) {
    known_answers(&frodo976);
}

static void test_known_answers_1344(void) {
    known_answers(&frodo1344);
}

/* 7.1: sk is s, the public key, S^T and pkh; the public key starts with
 * seedA, 16 bytes of SHAKE256(z); pkh is SHAKE256 of the public key; and
 * every entry of S^T is an error, from -d to d. */
static void test_keys_hold_what_the_draft_says(void) {
    for (uint32_t s = 0; s < 2; s++) {
        const parameters *p = sets[s];
        uint8_t seed[LSL_FRODO1344_KEYGEN_SEED_BYTES], hash[32];
        test_bytes(seed, sizeof seed, 400 + s);
        set_keygen(p, pk, sk, seed);

        const uint8_t *z = seed + p->sec + p->seed_se;
        lsl_shake256(z, SEED_A_BYTES, hash, SEED_A_BYTES);
        TEST_ASSERT(test_bytes_equal(pk, hash, SEED_A_BYTES));

        TEST_ASSERT(test_bytes_equal(sk, seed, p->sec));
        TEST_ASSERT(test_bytes_equal(sk + p->sec, pk, PUBLIC_KEY_BYTES(p)));
        lsl_shake256(pk, PUBLIC_KEY_BYTES(p), hash, p->sec);
        TEST_ASSERT(test_bytes_equal(sk + secret_key_bytes(p) - p->sec, hash, p->sec));

        const uint8_t *st = sk + p->sec + PUBLIC_KEY_BYTES(p);
        uint32_t too_large = 0, nonzero = 0;
        for (size_t i = 0; i < NBAR * (size_t)p->n; i++) {
            int32_t e = (int16_t)load_le16(st + 2 * i);
            too_large += e < -(int32_t)p->steps || e > (int32_t)p->steps;
            nonzero += e != 0;
        }
        TEST_ASSERT_EQ(too_large, 0u);
        TEST_ASSERT(nonzero > NBAR * p->n / 2);
    }
}

/* Encapsulation is decided by u and the salt, and a ciphertext ends with
 * its salt. Decapsulation of a ciphertext changed in any part gives
 * SHAKE256(changed ciphertext || s), with s the secret key's first bytes,
 * and never an error. */
static void test_changed_ciphertexts_give_the_rejection_secret(void) {
    for (uint32_t s = 0; s < 2; s++) {
        const parameters *p = sets[s];
        const size_t length = ciphertext_bytes(p);
        uint8_t keygen_seed[LSL_FRODO1344_KEYGEN_SEED_BYTES], encaps_seed[LSL_FRODO1344_ENCAPS_SEED_BYTES];
        uint8_t secret[32], opened[32], again[32], rejection[32];
        test_bytes(keygen_seed, sizeof keygen_seed, 500 + s);
        test_bytes(encaps_seed, sizeof encaps_seed, 510 + s);
        set_keygen(p, pk, sk, keygen_seed);
        set_encapsulate(p, ct, secret, pk, encaps_seed);
        TEST_ASSERT(test_bytes_equal(ct + C1_C2_BYTES(p), encaps_seed + p->sec, p->salt));
        set_decapsulate(p, opened, sk, ct);
        TEST_ASSERT(test_bytes_equal(opened, secret, p->sec));

        /* The same randomness gives the same ciphertext; another u or
         * another salt gives another, and another secret. */
        set_encapsulate(p, other, again, pk, encaps_seed);
        TEST_ASSERT(test_bytes_equal(other, ct, length) && test_bytes_equal(again, secret, p->sec));
        encaps_seed[0] ^= 1;
        set_encapsulate(p, other, again, pk, encaps_seed);
        TEST_ASSERT(!test_bytes_equal(other, ct, C1_C2_BYTES(p)) && !test_bytes_equal(again, secret, p->sec));
        encaps_seed[0] ^= 1;
        encaps_seed[p->sec] ^= 1;
        set_encapsulate(p, other, again, pk, encaps_seed);
        TEST_ASSERT(!test_bytes_equal(other, ct, C1_C2_BYTES(p)) && !test_bytes_equal(again, secret, p->sec));

        /* One bit changed: in c1's first and last bytes, in c2's first
         * and last, in the salt's first and last. */
        const size_t places[6] = {
            0, MATRIX_BYTES(p) - 1, MATRIX_BYTES(p), C1_C2_BYTES(p) - 1, C1_C2_BYTES(p), length - 1,
        };
        for (uint32_t k = 0; k < 6; k++) {
            test_copy(other, ct, length);
            other[places[k]] ^= (uint8_t)(1u << (k + 1));

            lsl_keccak hash;
            lsl_keccak_start(&hash, LSL_SHAKE256_RATE);
            lsl_keccak_absorb(&hash, other, length);
            lsl_keccak_absorb(&hash, sk, p->sec);
            lsl_shake_finish(&hash);
            lsl_keccak_squeeze(&hash, rejection, p->sec);

            set_decapsulate(p, opened, sk, other);
            TEST_ASSERT(test_bytes_equal(opened, rejection, p->sec));
            TEST_ASSERT(!test_bytes_equal(opened, secret, p->sec));
        }

        /* A key pair that differs in s alone has the same public key and
         * the same S, so it opens the ciphertext: s is only what rejection
         * hashes. One that differs in seedSE has another S, and gives
         * another secret. */
        keygen_seed[0] ^= 1;
        set_keygen(p, other, sk, keygen_seed);
        TEST_ASSERT(test_bytes_equal(other, pk, PUBLIC_KEY_BYTES(p)));
        set_decapsulate(p, opened, sk, ct);
        TEST_ASSERT(test_bytes_equal(opened, secret, p->sec));
        keygen_seed[p->sec] ^= 1;
        set_keygen(p, other, sk, keygen_seed);
        TEST_ASSERT(!test_bytes_equal(other, pk, PUBLIC_KEY_BYTES(p)));
        set_decapsulate(p, opened, sk, ct);
        TEST_ASSERT(!test_bytes_equal(opened, secret, p->sec));
    }
}

int main(int argc, char **argv, char **envp) {
    test_init(argc, argv);
    quick = test_quick(envp);
    TEST_RUN(test_sizes);
    TEST_RUN(test_sampler_gives_the_distribution_of_table_4);
    TEST_RUN(test_sampler_reads_the_stream_in_order);
    TEST_RUN(test_encode_and_decode);
    TEST_RUN(test_matrix_row_is_shake128);
    /* A hundred key pairs, encapsulations and decapsulations each. */
    TEST_RUN_TIMEOUT(test_known_answers_976, 1200000);
    TEST_RUN_TIMEOUT(test_known_answers_1344, 1200000);
    TEST_RUN_TIMEOUT(test_keys_hold_what_the_draft_says, 120000);
    TEST_RUN_TIMEOUT(test_changed_ciphertexts_give_the_rejection_secret, 300000);
    return test_main();
}

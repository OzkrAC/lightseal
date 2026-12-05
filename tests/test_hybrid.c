/*
 * test_hybrid: lightseal's keys and its key encapsulation mechanism, of
 * src/hybrid.c, against docs/format.md.
 *
 * The three algorithms have suites of their own. What is checked here is
 * how they are put together, by doing it again from the document with the
 * three algorithms called one at a time: what a secret key expands to,
 * where the parts of a public key and of a ciphertext lie, and the hash
 * that makes the shared secret. Then what the calls promise: a changed
 * ciphertext or another key gives another secret and no error, a damaged
 * public key, a point of small order and a wiped key pair are refused,
 * and nothing is left in an output when a call fails.
 *
 * Two key pairs are expanded in main, before the first test, and every
 * test reads them: an expansion takes as long as twenty tests otherwise
 * would.
 */

#include "test.h"
#include "common.h"

#include <lightseal/lightseal.h>

#include "frodo.h"
#include "hybrid.h"
#include "keccak.h"
#include "mlkem.h"
#include "x448.h"

#include "vectors/format_vectors.h"

static uint8_t alice_secret[LSL_SECRET_KEY_BYTES], bob_secret[LSL_SECRET_KEY_BYTES];
static lsl_keypair alice, bob;
static uint8_t alice_public[LSL_PUBLIC_KEY_BYTES], bob_public[LSL_PUBLIC_KEY_BYTES];

static uint8_t ciphertext[LSL_KEM_CIPHERTEXT_BYTES], changed[LSL_KEM_CIPHERTEXT_BYTES];
static uint8_t other_public[LSL_PUBLIC_KEY_BYTES];
static lsl_keypair scratch;

/* A label as docs/format.md gives them: the text, then zeros to 32 bytes. */
static void label(uint8_t out[32], const char *text) {
    size_t i = 0;
    for (; text[i] != '\0'; i++) {
        out[i] = (uint8_t)text[i];
    }
    for (; i < 32; i++) {
        out[i] = 0;
    }
}

static void test_sizes(void) {
    TEST_ASSERT_EQ(LSL_SECRET_KEY_BYTES, 32);
    TEST_ASSERT_EQ(LSL_PUBLIC_KEY_BYTES, 1568 + 21520 + 56);
    TEST_ASSERT_EQ(LSL_KEM_CIPHERTEXT_BYTES, 1568 + 21696 + 56);
    TEST_ASSERT_EQ(LSL_KEM_SHARED_SECRET_BYTES, 32);
    TEST_ASSERT_EQ(sizeof(lsl_keypair), (size_t)46368);
    TEST_ASSERT_EQ(LSL_KEYPAIR_SEED_BYTES, 64 + 112 + 56);
    TEST_ASSERT_EQ(LSL_KEM_ENCAPS_SEED_BYTES, 32 + 96 + 56);
}

/* docs/format.md, Keys: SHAKE256(label || secret key) gives ML-KEM's d and
 * z, FrodoKEM's s, seedSE and z, and X448's scalar, 232 bytes in that
 * order; the public key is the three public keys in the same order. */
static void test_a_secret_key_expands_as_the_format_says(void) {
    static uint8_t mlkem_public[LSL_MLKEM1024_PUBLIC_KEY_BYTES], mlkem_secret[LSL_MLKEM1024_SECRET_KEY_BYTES];
    static uint8_t frodo_public[LSL_FRODO1344_PUBLIC_KEY_BYTES], frodo_secret[LSL_FRODO1344_SECRET_KEY_BYTES];
    uint8_t input[64], seeds[232], x448_public[56];

    label(input, "lightseal KEM 1 secret key");
    test_copy(input + 32, alice_secret, 32);
    lsl_shake256(input, sizeof input, seeds, sizeof seeds);

    lsl_mlkem1024_keygen(mlkem_public, mlkem_secret, seeds);
    lsl_frodo1344_keygen(frodo_public, frodo_secret, seeds + 64);
    lsl_x448_base(x448_public, seeds + 64 + 112);

    TEST_ASSERT(test_bytes_equal(alice.mlkem, mlkem_secret, sizeof mlkem_secret));
    TEST_ASSERT(test_bytes_equal(alice.frodo, frodo_secret, sizeof frodo_secret));
    TEST_ASSERT(test_bytes_equal(alice.x448_secret, seeds + 64 + 112, 56));
    TEST_ASSERT(test_bytes_equal(alice.x448_public, x448_public, 56));

    TEST_ASSERT(test_bytes_equal(alice_public, mlkem_public, sizeof mlkem_public));
    TEST_ASSERT(test_bytes_equal(alice_public + 1568, frodo_public, sizeof frodo_public));
    TEST_ASSERT(test_bytes_equal(alice_public + 1568 + 21520, x448_public, 56));
    TEST_ASSERT_EQ(LSL_PUBLIC_FRODO_OFFSET, 1568);
    TEST_ASSERT_EQ(LSL_PUBLIC_X448_OFFSET, 1568 + 21520);
}

static void test_expansion_repeats_and_keys_differ(void) {
    lsl_keypair_expand(&scratch, alice_secret);
    TEST_ASSERT(test_bytes_equal((const uint8_t *)&scratch, (const uint8_t *)&alice, sizeof alice));

    /* One bit of the secret key changes all three public keys. */
    uint8_t secret[32];
    test_copy(secret, alice_secret, 32);
    secret[31] ^= 0x80;
    lsl_keypair_expand(&scratch, secret);
    lsl_keypair_public_key(&scratch, other_public);
    TEST_ASSERT(!test_bytes_equal(other_public, alice_public, 1568));
    TEST_ASSERT(!test_bytes_equal(other_public + 1568, alice_public + 1568, 21520));
    TEST_ASSERT(!test_bytes_equal(other_public + 1568 + 21520, alice_public + 1568 + 21520, 56));
    TEST_ASSERT_EQ(lsl_public_key_check(other_public), LSL_OK);

    lsl_keypair_wipe(&scratch);
    TEST_ASSERT(test_all_zero((const uint8_t *)&scratch, sizeof scratch));
}

static void test_public_key_check(void) {
    TEST_ASSERT_EQ(lsl_public_key_check(alice_public), LSL_OK);
    TEST_ASSERT_EQ(lsl_public_key_check(bob_public), LSL_OK);

    /* ML-KEM's part holds 12-bit numbers below 3329. The first one made
     * 4095, or the last one of the last polynomial, is refused. */
    test_copy(other_public, alice_public, sizeof other_public);
    other_public[0] = 0xff;
    other_public[1] |= 0x0f;
    TEST_ASSERT_EQ(lsl_public_key_check(other_public), LSL_ERROR_PUBLIC_KEY);
    test_copy(other_public, alice_public, sizeof other_public);
    other_public[1534] |= 0xf0;
    other_public[1535] = 0xff;
    TEST_ASSERT_EQ(lsl_public_key_check(other_public), LSL_ERROR_PUBLIC_KEY);
    /* 3329 itself, the least number that is refused: 0xd01. */
    test_copy(other_public, alice_public, sizeof other_public);
    other_public[0] = 0x01;
    other_public[1] = (uint8_t)((other_public[1] & 0xf0) | 0x0d);
    TEST_ASSERT_EQ(lsl_public_key_check(other_public), LSL_ERROR_PUBLIC_KEY);
    other_public[0] = 0x00;
    TEST_ASSERT_EQ(lsl_public_key_check(other_public), LSL_OK);

    /* ML-KEM's seed of the matrix and every byte of FrodoKEM's key can be
     * anything, and so can X448's but for the points of small order
     * (test_points_of_small_order_are_refused). */
    test_copy(other_public, alice_public, sizeof other_public);
    test_fill(other_public + 1536, 0xff, sizeof other_public - 1536);
    TEST_ASSERT_EQ(lsl_public_key_check(other_public), LSL_OK);
    test_fill(other_public + 1536, 0x00, sizeof other_public - 1536 - 56);
    TEST_ASSERT_EQ(lsl_public_key_check(other_public), LSL_OK);
    test_fill(other_public + 1568 + 21520, 0x00, 56);
    other_public[1568 + 21520] = 2;
    TEST_ASSERT_EQ(lsl_public_key_check(other_public), LSL_OK);
}

static void test_a_damaged_public_key_is_refused(void) {
    uint8_t secret[32], seed[LSL_KEM_ENCAPS_SEED_BYTES];
    test_bytes(seed, sizeof seed, 10);
    test_copy(other_public, alice_public, sizeof other_public);
    other_public[0] = 0xff;
    other_public[1] |= 0x0f;

    test_fill(ciphertext, 0xee, sizeof ciphertext);
    test_fill(secret, 0xee, sizeof secret);
    TEST_ASSERT_EQ(lsl_kem_encapsulate(ciphertext, secret, other_public), LSL_ERROR_PUBLIC_KEY);
    TEST_ASSERT(test_all_zero(ciphertext, sizeof ciphertext));
    TEST_ASSERT(test_all_zero(secret, sizeof secret));

    test_fill(ciphertext, 0xee, sizeof ciphertext);
    test_fill(secret, 0xee, sizeof secret);
    TEST_ASSERT(!lsl_kem_encapsulate_seeded(ciphertext, secret, other_public, seed));
    TEST_ASSERT(test_all_zero(ciphertext, sizeof ciphertext));
    TEST_ASSERT(test_all_zero(secret, sizeof secret));
}

/* docs/format.md, Fingerprints: SHAKE256(label || public key), 32 bytes. */
static void test_fingerprint(void) {
    static uint8_t input[32 + LSL_PUBLIC_KEY_BYTES];
    uint8_t fingerprint[32], expect[32], other[32];
    label(input, "lightseal KEM 1 fingerprint");
    test_copy(input + 32, alice_public, LSL_PUBLIC_KEY_BYTES);
    lsl_shake256(input, sizeof input, expect, 32);
    lsl_public_key_fingerprint(fingerprint, alice_public);
    TEST_ASSERT(test_bytes_equal(fingerprint, expect, 32));

    lsl_public_key_fingerprint(other, bob_public);
    TEST_ASSERT(!test_bytes_equal(other, fingerprint, 32));

    /* Every part of the key is in it: its first byte, one of FrodoKEM's
     * and its last. */
    static const size_t places[3] = { 0, 1568 + 10000, LSL_PUBLIC_KEY_BYTES - 1 };
    for (uint32_t i = 0; i < 3; i++) {
        test_copy(other_public, alice_public, sizeof other_public);
        other_public[places[i]] ^= 1;
        lsl_public_key_fingerprint(other, other_public);
        TEST_ASSERT(!test_bytes_equal(other, fingerprint, 32));
    }
}

/*
 * docs/format.md, The KEM, done here one algorithm at a time: the secret
 * that the key pair's three parts and the ciphertext's three parts give.
 * SHA3-256 of ML-KEM's secret, FrodoKEM's, X448's, the ciphertext, the
 * public key and the label.
 */
static void secret_by_parts(uint8_t secret[32], const lsl_keypair *keypair, const uint8_t *public_key,
                            const uint8_t *kem_ciphertext) {
    uint8_t parts[32 + 32 + 56], kem_label[32];
    lsl_keccak hash;
    TEST_ASSERT(lsl_mlkem1024_decapsulate(parts, keypair->mlkem, kem_ciphertext));
    lsl_frodo1344_decapsulate(parts + 32, keypair->frodo, kem_ciphertext + 1568);
    TEST_ASSERT(lsl_x448(parts + 64, keypair->x448_secret, kem_ciphertext + 1568 + 21696));
    label(kem_label, "lightseal KEM 1");

    lsl_keccak_start(&hash, LSL_SHA3_256_RATE);
    lsl_keccak_absorb(&hash, parts, sizeof parts);
    lsl_keccak_absorb(&hash, kem_ciphertext, LSL_KEM_CIPHERTEXT_BYTES);
    lsl_keccak_absorb(&hash, public_key, LSL_PUBLIC_KEY_BYTES);
    lsl_keccak_absorb(&hash, kem_label, sizeof kem_label);
    lsl_sha3_finish(&hash);
    lsl_keccak_squeeze(&hash, secret, 32);
}

/* Encapsulation with its 184 random bytes given: ML-KEM takes the first
 * 32 as m, FrodoKEM the next 96 as u and salt, and the last 56 are the
 * scalar of the X448 key whose public key ends the ciphertext. */
static void test_encapsulation_is_the_three_side_by_side(void) {
    static uint8_t mlkem_ciphertext[LSL_MLKEM1024_CIPHERTEXT_BYTES], frodo_ciphertext[LSL_FRODO1344_CIPHERTEXT_BYTES];
    uint8_t seed[LSL_KEM_ENCAPS_SEED_BYTES], secret[32], opened[32], expect[32];
    uint8_t parts[120], x448_ciphertext[56], kem_label[32];
    test_bytes(seed, sizeof seed, 20);

    TEST_REQUIRE(lsl_kem_encapsulate_seeded(ciphertext, secret, alice_public, seed));

    TEST_REQUIRE(lsl_mlkem1024_encapsulate(mlkem_ciphertext, parts, alice_public, seed));
    lsl_frodo1344_encapsulate(frodo_ciphertext, parts + 32, alice_public + 1568, seed + 32);
    lsl_x448_base(x448_ciphertext, seed + 32 + 96);
    TEST_ASSERT(lsl_x448(parts + 64, seed + 32 + 96, alice_public + 1568 + 21520));

    TEST_ASSERT(test_bytes_equal(ciphertext, mlkem_ciphertext, sizeof mlkem_ciphertext));
    TEST_ASSERT(test_bytes_equal(ciphertext + 1568, frodo_ciphertext, sizeof frodo_ciphertext));
    TEST_ASSERT(test_bytes_equal(ciphertext + 1568 + 21696, x448_ciphertext, 56));
    TEST_ASSERT_EQ(LSL_CIPHERTEXT_FRODO_OFFSET, 1568);
    TEST_ASSERT_EQ(LSL_CIPHERTEXT_X448_OFFSET, 1568 + 21696);

    lsl_keccak hash;
    label(kem_label, "lightseal KEM 1");
    lsl_keccak_start(&hash, LSL_SHA3_256_RATE);
    lsl_keccak_absorb(&hash, parts, sizeof parts);
    lsl_keccak_absorb(&hash, ciphertext, sizeof ciphertext);
    lsl_keccak_absorb(&hash, alice_public, sizeof alice_public);
    lsl_keccak_absorb(&hash, kem_label, sizeof kem_label);
    lsl_sha3_finish(&hash);
    lsl_keccak_squeeze(&hash, expect, 32);
    TEST_ASSERT(test_bytes_equal(secret, expect, 32));

    /* The other side gets the same, and so does doing it by parts. */
    TEST_ASSERT_EQ(lsl_kem_decapsulate(opened, &alice, ciphertext), LSL_OK);
    TEST_ASSERT(test_bytes_equal(opened, secret, 32));
    secret_by_parts(expect, &alice, alice_public, ciphertext);
    TEST_ASSERT(test_bytes_equal(expect, secret, 32));

    /* The same seed gives the same; a seed changed in any of its three
     * parts changes that part of the ciphertext, and the secret. */
    uint8_t again[32];
    TEST_REQUIRE(lsl_kem_encapsulate_seeded(changed, again, alice_public, seed));
    TEST_ASSERT(test_bytes_equal(changed, ciphertext, sizeof ciphertext) && test_bytes_equal(again, secret, 32));
    static const size_t seed_places[3] = { 0, 32, 183 };
    static const size_t part_starts[4] = { 0, 1568, 1568 + 21696, LSL_KEM_CIPHERTEXT_BYTES };
    for (uint32_t part = 0; part < 3; part++) {
        seed[seed_places[part]] ^= 0x10;
        TEST_REQUIRE(lsl_kem_encapsulate_seeded(changed, again, alice_public, seed));
        seed[seed_places[part]] ^= 0x10;
        TEST_ASSERT(!test_bytes_equal(again, secret, 32));
        for (uint32_t k = 0; k < 3; k++) {
            bool same = test_bytes_equal(changed + part_starts[k], ciphertext + part_starts[k],
                                         part_starts[k + 1] - part_starts[k]);
            TEST_ASSERT_EQ(same, k != part);
        }
    }
}

static void test_both_sides_agree_and_ciphertexts_are_new(void) {
    uint8_t secret[32], opened[32], secret_2[32];
    TEST_REQUIRE_EQ(lsl_kem_encapsulate(ciphertext, secret, alice_public), LSL_OK);
    TEST_REQUIRE_EQ(lsl_kem_decapsulate(opened, &alice, ciphertext), LSL_OK);
    TEST_ASSERT(test_bytes_equal(opened, secret, 32));
    TEST_ASSERT(!test_all_zero(secret, 32));

    /* Random bytes are drawn each time: all three parts are new. */
    TEST_REQUIRE_EQ(lsl_kem_encapsulate(changed, secret_2, alice_public), LSL_OK);
    TEST_ASSERT(!test_bytes_equal(secret_2, secret, 32));
    TEST_ASSERT(!test_bytes_equal(changed, ciphertext, 1568));
    TEST_ASSERT(!test_bytes_equal(changed + 1568, ciphertext + 1568, 21696));
    TEST_ASSERT(!test_bytes_equal(changed + 1568 + 21696, ciphertext + 1568 + 21696, 56));

    /* For bob's key, bob gets it and alice does not. */
    TEST_REQUIRE_EQ(lsl_kem_encapsulate(ciphertext, secret, bob_public), LSL_OK);
    TEST_REQUIRE_EQ(lsl_kem_decapsulate(opened, &bob, ciphertext), LSL_OK);
    TEST_ASSERT(test_bytes_equal(opened, secret, 32));
    TEST_REQUIRE_EQ(lsl_kem_decapsulate(opened, &alice, ciphertext), LSL_OK);
    TEST_ASSERT(!test_bytes_equal(opened, secret, 32));
}

/* A ciphertext changed in any of its three parts is no error: it gives
 * another secret, the same each time, which is what the format says the
 * parts give. So does a part that only one algorithm reads: no part can
 * be changed without the secret changing. */
static void test_a_changed_ciphertext_gives_another_secret(void) {
    uint8_t seed[LSL_KEM_ENCAPS_SEED_BYTES], secret[32], opened[32], again[32], expect[32];
    uint8_t seen[8][32];
    test_bytes(seed, sizeof seed, 30);
    TEST_REQUIRE(lsl_kem_encapsulate_seeded(ciphertext, secret, alice_public, seed));

    /* The first and last byte of each part, and inside each. */
    static const size_t places[8] = {
        0, 700, 1567, 1568, 1568 + 12345, 1568 + 21695, 1568 + 21696, LSL_KEM_CIPHERTEXT_BYTES - 1,
    };
    for (uint32_t i = 0; i < 8; i++) {
        test_copy(changed, ciphertext, sizeof changed);
        changed[places[i]] ^= 0x04;
        TEST_ASSERT_EQ(lsl_kem_decapsulate(opened, &alice, changed), LSL_OK);
        TEST_ASSERT_EQ(lsl_kem_decapsulate(again, &alice, changed), LSL_OK);
        secret_by_parts(expect, &alice, alice_public, changed);
        TEST_ASSERT(test_bytes_equal(opened, again, 32));
        TEST_ASSERT(test_bytes_equal(opened, expect, 32));
        TEST_ASSERT(!test_bytes_equal(opened, secret, 32));
        test_copy(seen[i], opened, 32);
        for (uint32_t before = 0; before < i; before++) {
            TEST_ASSERT(!test_bytes_equal(seen[before], opened, 32));
        }
    }

    /* Two ways to write one point: 7, and p + 7, which is 6 in the low
     * half and ones in the high half. X448 gives one value for both. The
     * secret differs all the same: the ciphertext is hashed. */
    uint8_t *point = changed + 1568 + 21696;
    uint8_t dh[56], dh_again[56];
    test_copy(changed, ciphertext, sizeof changed);
    test_fill(point, 0, 56);
    point[0] = 7;
    TEST_ASSERT(lsl_x448(dh, alice.x448_secret, point));
    TEST_ASSERT_EQ(lsl_kem_decapsulate(opened, &alice, changed), LSL_OK);
    test_fill(point + 28, 0xff, 28);
    point[0] = 6;
    TEST_ASSERT(lsl_x448(dh_again, alice.x448_secret, point));
    TEST_ASSERT(test_bytes_equal(dh, dh_again, 56));
    TEST_ASSERT_EQ(lsl_kem_decapsulate(again, &alice, changed), LSL_OK);
    TEST_ASSERT(!test_bytes_equal(opened, again, 32));
}

/* The five ways to write a point of small order: 0, 1, p - 1, p and
 * p + 1. X448 gives all zeros for them whatever the scalar. */
static void small_order_point(uint8_t point[56], uint32_t which) {
    test_fill(point, which < 2 ? 0x00 : 0xff, 56);
    switch (which) {
    case 0: /* 0 */
        break;
    case 1: /* 1 */
        point[0] = 1;
        break;
    case 2: /* p - 1 */
        point[0] = 0xfe;
        point[28] = 0xfe;
        break;
    case 3: /* p */
        point[28] = 0xfe;
        break;
    default: /* p + 1 = 2^448 - 2^224 */
        test_fill(point, 0x00, 28);
        break;
    }
}

/* X448 gives all zeros for the points of small order, and lightseal
 * refuses them (docs/format.md, The KEM): as the public key's last part,
 * where every sender's value would be the same, and as the ciphertext's,
 * which no encapsulation makes. */
static void test_points_of_small_order_are_refused(void) {
    uint8_t seed[LSL_KEM_ENCAPS_SEED_BYTES], secret[32], opened[32], weak_secret[32];
    test_bytes(seed, sizeof seed, 40);
    TEST_REQUIRE(lsl_kem_encapsulate_seeded(ciphertext, secret, alice_public, seed));

    for (uint32_t which = 0; which < 5; which++) {
        /* In a ciphertext. */
        test_copy(changed, ciphertext, sizeof changed);
        small_order_point(changed + 1568 + 21696, which);
        TEST_ASSERT(lsl_x448_small_order(changed + 1568 + 21696));
        test_fill(opened, 0xa5, sizeof opened);
        TEST_ASSERT_EQ(lsl_kem_decapsulate(opened, &alice, changed), LSL_ERROR_CIPHERTEXT);
        TEST_ASSERT(test_all_zero(opened, sizeof opened));

        /* In a public key: the check, and both ways to encapsulate. */
        test_copy(other_public, alice_public, sizeof other_public);
        small_order_point(other_public + 1568 + 21520, which);
        TEST_ASSERT_EQ(lsl_public_key_check(other_public), LSL_ERROR_PUBLIC_KEY);
        test_fill(changed, 0xa5, sizeof changed);
        test_fill(weak_secret, 0xa5, sizeof weak_secret);
        TEST_ASSERT(!lsl_kem_encapsulate_seeded(changed, weak_secret, other_public, seed));
        TEST_ASSERT(test_all_zero(changed, sizeof changed));
        TEST_ASSERT(test_all_zero(weak_secret, sizeof weak_secret));
        test_fill(changed, 0xa5, sizeof changed);
        test_fill(weak_secret, 0xa5, sizeof weak_secret);
        TEST_ASSERT_EQ(lsl_kem_encapsulate(changed, weak_secret, other_public), LSL_ERROR_PUBLIC_KEY);
        TEST_ASSERT(test_all_zero(changed, sizeof changed));
        TEST_ASSERT(test_all_zero(weak_secret, sizeof weak_secret));
    }

    /* The point 2 is an ordinary one, in either place. */
    test_copy(changed, ciphertext, sizeof changed);
    test_fill(changed + 1568 + 21696, 0, 56);
    changed[1568 + 21696] = 2;
    TEST_ASSERT_EQ(lsl_kem_decapsulate(opened, &alice, changed), LSL_OK);
    TEST_ASSERT(!test_bytes_equal(opened, secret, 32));
    test_copy(other_public, alice_public, sizeof other_public);
    test_fill(other_public + 1568 + 21520, 0, 56);
    other_public[1568 + 21520] = 2;
    TEST_ASSERT_EQ(lsl_public_key_check(other_public), LSL_OK);
    TEST_REQUIRE(lsl_kem_encapsulate_seeded(changed, weak_secret, other_public, seed));
    TEST_ASSERT(!test_all_zero(weak_secret, 32));
    TEST_ASSERT(!test_bytes_equal(weak_secret, secret, 32));
}

/* A key pair of zeros is one that everybody knows: refused, with nothing
 * in the output. So is one whose ML-KEM key was overwritten. */
static void test_a_wiped_key_pair_is_refused(void) {
    uint8_t seed[LSL_KEM_ENCAPS_SEED_BYTES], secret[32], opened[32];
    test_bytes(seed, sizeof seed, 50);
    TEST_REQUIRE(lsl_kem_encapsulate_seeded(ciphertext, secret, alice_public, seed));

    test_fill((uint8_t *)&scratch, 0, sizeof scratch);
    test_fill(opened, 0xee, sizeof opened);
    TEST_ASSERT_EQ(lsl_kem_decapsulate(opened, &scratch, ciphertext), LSL_ERROR_ARGUMENT);
    TEST_ASSERT(test_all_zero(opened, 32));

    scratch = alice;
    lsl_keypair_wipe(&scratch);
    TEST_ASSERT_EQ(lsl_kem_decapsulate(opened, &scratch, ciphertext), LSL_ERROR_ARGUMENT);

    scratch = alice;
    scratch.mlkem[1536 + 100] ^= 1;
    test_fill(opened, 0xee, sizeof opened);
    TEST_ASSERT_EQ(lsl_kem_decapsulate(opened, &scratch, ciphertext), LSL_ERROR_ARGUMENT);
    TEST_ASSERT(test_all_zero(opened, 32));
}

static void test_generated_keys_are_random(void) {
    uint8_t a[32] = { 0 }, b[32] = { 0 };
    TEST_ASSERT_EQ(lsl_secret_key_generate(a), LSL_OK);
    TEST_ASSERT_EQ(lsl_secret_key_generate(b), LSL_OK);
    TEST_ASSERT(!test_all_zero(a, 32) && !test_all_zero(b, 32) && !test_bytes_equal(a, b, 32));
    uint8_t c[32] = { 0 }, d[32] = { 0 };
    TEST_ASSERT_EQ(lsl_shared_key_generate(c), LSL_OK);
    TEST_ASSERT_EQ(lsl_shared_key_generate(d), LSL_OK);
    TEST_ASSERT(!test_all_zero(c, 32) && !test_bytes_equal(c, d, 32) && !test_bytes_equal(a, c, 32));
}

static bool text_equal(const char *a, const char *b) {
    size_t i = 0;
    while (a[i] != '\0' && a[i] == b[i]) {
        i++;
    }
    return a[i] == b[i];
}

static void test_every_status_has_its_own_text(void) {
    static const lsl_status all[] = {
        LSL_OK,          LSL_ERROR_RANDOM,     LSL_ERROR_PUBLIC_KEY,    LSL_ERROR_ARGUMENT,       LSL_ERROR_CAPACITY,
        LSL_ERROR_FORMAT, LSL_ERROR_SHARED_KEY, LSL_ERROR_NOT_RECIPIENT, LSL_ERROR_AUTHENTICATION, LSL_ERROR_CIPHERTEXT,
    };
    const size_t count = sizeof all / sizeof all[0];
    TEST_ASSERT_EQ(LSL_OK, 0);
    for (size_t i = 0; i < count; i++) {
        const char *text = lsl_status_text(all[i]);
        TEST_REQUIRE(text != nullptr);
        TEST_ASSERT(text[0] != '\0');
        TEST_ASSERT(!text_equal(text, "unknown status"));
        for (size_t j = 0; j < i; j++) {
            TEST_ASSERT(!text_equal(text, lsl_status_text(all[j])));
        }
        /* No period and no newline at the end. */
        size_t length = 0;
        while (text[length] != '\0') {
            length++;
        }
        TEST_ASSERT(text[length - 1] != '.' && text[length - 1] != '\n');
    }
    TEST_ASSERT(text_equal(lsl_status_text((lsl_status)1000), "unknown status"));
}

/* lsl_bytes_wipe zeroes the bytes it is given and no others. */
static void test_bytes_wipe(void) {
    uint8_t bytes[67];
    for (size_t length = 0; length <= 64; length++) {
        test_fill(bytes, 0xee, sizeof bytes);
        lsl_bytes_wipe(bytes + 1, length);
        TEST_ASSERT_EQ(bytes[0], 0xee);
        TEST_ASSERT(test_all_zero(bytes + 1, length));
        for (size_t i = 1 + length; i < sizeof bytes; i++) {
            TEST_ASSERT_EQ(bytes[i], 0xee);
        }
    }
    lsl_bytes_wipe(nullptr, 0);
}

/*
 * The keys and the KEM against the answers of the reference
 * (tests/vectors/format_vectors.h), which was written from docs/format.md
 * and the specifications, in another language: public keys,
 * fingerprints, ciphertexts and shared secrets, byte for byte.
 */
static void test_the_answers_of_the_reference(void) {
    for (size_t i = 0; i < sizeof format_key_vectors / sizeof format_key_vectors[0]; i++) {
        const struct format_key_vector *v = &format_key_vectors[i];
        uint8_t secret[LSL_SECRET_KEY_BYTES], fingerprint[LSL_FINGERPRINT_BYTES];
        test_bytes(secret, sizeof secret, v->secret_stream);
        lsl_keypair_expand(&scratch, secret);
        lsl_keypair_public_key(&scratch, other_public);
        TEST_ASSERT(test_hash_is(other_public, sizeof other_public, v->public_key_hash));
        lsl_public_key_fingerprint(fingerprint, other_public);
        TEST_ASSERT(test_bytes_are(fingerprint, sizeof fingerprint, v->fingerprint));
    }
    for (size_t i = 0; i < sizeof format_kem_vectors / sizeof format_kem_vectors[0]; i++) {
        const struct format_kem_vector *v = &format_kem_vectors[i];
        uint8_t secret[LSL_SECRET_KEY_BYTES], seed[LSL_KEM_ENCAPS_SEED_BYTES];
        uint8_t made[LSL_KEM_SHARED_SECRET_BYTES], opened[LSL_KEM_SHARED_SECRET_BYTES];
        test_bytes(secret, sizeof secret, v->secret_stream);
        test_bytes(seed, sizeof seed, v->seed_stream);
        lsl_keypair_expand(&scratch, secret);
        lsl_keypair_public_key(&scratch, other_public);
        TEST_REQUIRE(lsl_kem_encapsulate_seeded(ciphertext, made, other_public, seed));
        TEST_ASSERT(test_hash_is(ciphertext, sizeof ciphertext, v->ciphertext_hash));
        TEST_ASSERT(test_bytes_are(made, sizeof made, v->shared_secret));
        TEST_REQUIRE_EQ(lsl_kem_decapsulate(opened, &scratch, ciphertext), LSL_OK);
        TEST_ASSERT(test_bytes_are(opened, sizeof opened, v->shared_secret));
    }
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    test_bytes(alice_secret, sizeof alice_secret, 1);
    test_bytes(bob_secret, sizeof bob_secret, 2);
    lsl_keypair_expand(&alice, alice_secret);
    lsl_keypair_expand(&bob, bob_secret);
    lsl_keypair_public_key(&alice, alice_public);
    lsl_keypair_public_key(&bob, bob_public);

    TEST_RUN(test_sizes);
    TEST_RUN_TIMEOUT(test_a_secret_key_expands_as_the_format_says, 120000);
    TEST_RUN_TIMEOUT(test_expansion_repeats_and_keys_differ, 120000);
    TEST_RUN(test_public_key_check);
    TEST_RUN(test_a_damaged_public_key_is_refused);
    TEST_RUN(test_fingerprint);
    TEST_RUN_TIMEOUT(test_encapsulation_is_the_three_side_by_side, 300000);
    TEST_RUN_TIMEOUT(test_both_sides_agree_and_ciphertexts_are_new, 300000);
    TEST_RUN_TIMEOUT(test_a_changed_ciphertext_gives_another_secret, 300000);
    TEST_RUN_TIMEOUT(test_points_of_small_order_are_refused, 300000);
    TEST_RUN_TIMEOUT(test_a_wiped_key_pair_is_refused, 120000);
    TEST_RUN(test_generated_keys_are_random);
    TEST_RUN(test_bytes_wipe);
    TEST_RUN(test_every_status_has_its_own_text);
    TEST_RUN_TIMEOUT(test_the_answers_of_the_reference, 300000);
    return test_main();
}

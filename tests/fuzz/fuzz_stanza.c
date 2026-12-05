/*
 * fuzz_stanza: changed public keys, changed KEM ciphertexts and changed
 * messages that were sealed to a public key.
 *
 * The first byte of the input, modulo 5, says what the changes that
 * follow (fuzz_change) are made to:
 *
 *   0  a message of 100 bytes sealed to a key pair
 *   1  one sealed to it and with a shared key
 *   2  one sealed to another key pair and then to it: two stanzas
 *   3  a KEM ciphertext for it
 *   4  its public key
 *
 * When that byte is 200 to 224, one of the five strings that say a
 * point of small order (docs/format.md, Keys) is put first where the
 * X448 point is, in the key pair's own stanza, in the ciphertext or in
 * the public key: the byte less 200, divided by 5, says which. No run of
 * changes to single bytes would ever make one of those strings, and they
 * are the one thing a KEM ciphertext can be refused for.
 *
 * What must hold:
 *
 *   - a message that was changed does not open, and nothing of it is
 *     given; one that was not opens to what was sealed; one with a point
 *     of small order in its stanza and no other change is not for this
 *     key;
 *   - a KEM ciphertext is refused, with nothing given, exactly when its
 *     X448 part is one of the five strings; every other gives a secret,
 *     and only the one that was made gives the secret that was made with
 *     it;
 *   - lsl_public_key_check accepts a key exactly when each of the 1024
 *     numbers of its ML-KEM part is below 3329 and its X448 part is none
 *     of the five strings, and lsl_kem_encapsulate refuses the keys it
 *     refuses, with nothing written.
 *
 * The five strings and the places of the points are written out here,
 * from docs/format.md, and not asked of the library.
 *
 * Every run costs a KEM operation or two, of some 25 ms each without the
 * sanitizers, so this target runs far fewer inputs than the others.
 *
 * FUZZ_RUNS: 40
 */

#include "fuzz.h"

#include "hybrid.h"

#define MESSAGE_BYTES 100
#define ROOM (8 * 64)

/* docs/format.md: a point is 56 bytes, at 23088 of a public key and at
 * 23264 of a KEM ciphertext, which starts a stanza's body, 8 bytes into
 * the stanza; a stanza is 23376 bytes and the first is at 64. */
#define POINT_BYTES 56
#define POINT_IN_PUBLIC_KEY 23088
#define POINT_IN_CIPHERTEXT 23264
#define POINT_IN_SEALED(stanza) (64 + (size_t)(stanza) * 23376 + 8 + POINT_IN_CIPHERTEXT)

typedef struct {
    uint8_t *sealed;
    size_t sealed_length;
    const uint8_t *shared_key;
    uint32_t own_stanza; /* which stanza is the key pair's */
} sealed_template;

static lsl_keypair pair, other;
static uint8_t public_key[LSL_PUBLIC_KEY_BYTES], other_public[LSL_PUBLIC_KEY_BYTES];
static uint8_t shared_key[LSL_SHARED_KEY_BYTES];
static uint8_t plain[MESSAGE_BYTES];
static uint8_t sealed_bytes[3][LSL_HEADER_BYTES(2) + MESSAGE_BYTES + LSL_CHUNK_OVERHEAD];
static sealed_template templates[3];
static uint8_t kem_ciphertext[LSL_KEM_CIPHERTEXT_BYTES], kem_secret[LSL_KEM_SHARED_SECRET_BYTES];
static uint8_t work[LSL_HEADER_BYTES(2) + MESSAGE_BYTES + LSL_CHUNK_OVERHEAD + ROOM];

int LLVMFuzzerInitialize(int *argc, char ***argv);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    uint8_t secret[LSL_SECRET_KEY_BYTES], seed[LSL_KEM_ENCAPS_SEED_BYTES];
    fuzz_bytes(secret, sizeof secret, "secret key");
    lsl_keypair_expand(&pair, secret);
    lsl_keypair_public_key(&pair, public_key);
    fuzz_bytes(secret, sizeof secret, "other secret key");
    lsl_keypair_expand(&other, secret);
    lsl_keypair_public_key(&other, other_public);
    fuzz_bytes(shared_key, sizeof shared_key, "shared key");
    fuzz_bytes(plain, sizeof plain, "message");

    const uint8_t *one[1] = { public_key };
    const uint8_t *two[2] = { other_public, public_key };
    templates[0] = (sealed_template){ sealed_bytes[0], 0, nullptr, 0 };
    templates[1] = (sealed_template){ sealed_bytes[1], 0, shared_key, 0 };
    templates[2] = (sealed_template){ sealed_bytes[2], 0, nullptr, 1 };
    templates[0].sealed_length =
        fuzz_seal(sealed_bytes[0], sizeof sealed_bytes[0], plain, sizeof plain, one, 1, nullptr, "one");
    templates[1].sealed_length =
        fuzz_seal(sealed_bytes[1], sizeof sealed_bytes[1], plain, sizeof plain, one, 1, shared_key, "one, shared");
    templates[2].sealed_length =
        fuzz_seal(sealed_bytes[2], sizeof sealed_bytes[2], plain, sizeof plain, two, 2, nullptr, "two");

    fuzz_bytes(seed, sizeof seed, "ciphertext");
    FUZZ_REQUIRE(lsl_kem_encapsulate_seeded(kem_ciphertext, kem_secret, public_key, seed));
    return 0;
}

static bool all_zero(const uint8_t *bytes, size_t length) {
    uint8_t any = 0;
    for (size_t i = 0; i < length; i++) {
        any |= bytes[i];
    }
    return any == 0;
}

/*
 * The five strings that say a point of small order, by number: 0, 1,
 * p - 1, p and p + 1, for p = 2^448 - 2^224 - 1, low byte first. p is
 * every bit but bit 224, the lowest of byte 28.
 */
static void small_order_point(uint8_t point[POINT_BYTES], uint32_t which) {
    static const uint8_t first[5] = { 0x00, 0x01, 0xfe, 0xff, 0x00 };
    static const uint8_t low[5] = { 0x00, 0x00, 0xff, 0xff, 0x00 };
    static const uint8_t middle[5] = { 0x00, 0x00, 0xfe, 0xfe, 0xff };
    static const uint8_t high[5] = { 0x00, 0x00, 0xff, 0xff, 0xff };
    point[0] = first[which];
    memset(point + 1, low[which], 27);
    point[28] = middle[which];
    memset(point + 29, high[which], 27);
}

static bool small_order(const uint8_t point[POINT_BYTES]) {
    for (uint32_t which = 0; which < 5; which++) {
        uint8_t small[POINT_BYTES];
        small_order_point(small, which);
        if (memcmp(point, small, POINT_BYTES) == 0) {
            return true;
        }
    }
    return false;
}

/* Changes to bytes of a fixed length, after the point at `point_at` was
 * made the one that `plant` says (1 to 5; 0 for none): what fuzz_change
 * cut off stays as it was, and what it added is dropped. Returns whether the bytes differ
 * from what they were. */
static bool change_fixed(uint8_t *out, const uint8_t *from, size_t length, size_t point_at, uint32_t plant,
                         fuzz_input *input) {
    static uint8_t scratch[LSL_KEM_CIPHERTEXT_BYTES + ROOM];
    memcpy(scratch, from, length);
    if (plant >= 1 && plant <= 5) {
        small_order_point(scratch + point_at, plant - 1);
    }
    size_t changed_length = fuzz_change(scratch, length, sizeof scratch, input);
    if (changed_length > length) {
        changed_length = length;
    }
    memcpy(out, from, length);
    memcpy(out, scratch, changed_length);
    return memcmp(out, from, length) != 0;
}

static void sealed_message(const sealed_template *from, uint32_t plant, fuzz_input *input) {
    static uint8_t planted[sizeof work];
    memcpy(work, from->sealed, from->sealed_length);
    if (plant >= 1 && plant <= 5) {
        small_order_point(work + POINT_IN_SEALED(from->own_stanza), plant - 1);
    }
    memcpy(planted, work, from->sealed_length);
    const size_t length = fuzz_change(work, from->sealed_length, sizeof work, input);
    const bool unchanged = length == from->sealed_length && memcmp(work, from->sealed, length) == 0;
    /* The point alone: the stanza is passed over, and there is no other
     * for this key pair. */
    const bool point_alone = !unchanged && length == from->sealed_length && memcmp(work, planted, length) == 0;

    uint8_t *sealed = malloc(length);
    uint8_t *opened = malloc(length);
    FUZZ_REQUIRE(sealed != nullptr && opened != nullptr);
    if (length > 0) {
        memcpy(sealed, work, length);
        memset(opened, 0xee, length);
    }
    size_t opened_length = 99;
    const lsl_status status = lsl_open(opened, length, &opened_length, sealed, length, &pair, from->shared_key);
    FUZZ_REQUIRE((status == LSL_OK) == unchanged);
    FUZZ_REQUIRE(!point_alone || status == LSL_ERROR_NOT_RECIPIENT);
    if (status == LSL_OK) {
        FUZZ_REQUIRE(opened_length == MESSAGE_BYTES && memcmp(opened, plain, MESSAGE_BYTES) == 0);
    } else {
        FUZZ_REQUIRE(opened_length == 0);
        FUZZ_REQUIRE(fuzz_nothing_given(opened, length, 0xee));
        /* A wrong key pair, a missing shared key or a null pointer is
         * never what is wrong with these. */
        FUZZ_REQUIRE(status == LSL_ERROR_FORMAT || status == LSL_ERROR_NOT_RECIPIENT ||
                     status == LSL_ERROR_AUTHENTICATION || status == LSL_ERROR_SHARED_KEY);
        /* LSL_ERROR_SHARED_KEY only for the flag of the shared key. */
        FUZZ_REQUIRE(status != LSL_ERROR_SHARED_KEY ||
                     (length > 12 && ((sealed[12] & 1) != 0) != (from->shared_key != nullptr)));
    }
    free(opened);
    free(sealed);
}

static void ciphertext(uint32_t plant, fuzz_input *input) {
    uint8_t *changed = malloc(LSL_KEM_CIPHERTEXT_BYTES);
    FUZZ_REQUIRE(changed != nullptr);
    const bool differs =
        change_fixed(changed, kem_ciphertext, LSL_KEM_CIPHERTEXT_BYTES, POINT_IN_CIPHERTEXT, plant, input);
    uint8_t secret[LSL_KEM_SHARED_SECRET_BYTES];
    memset(secret, 0xee, sizeof secret);
    const lsl_status status = lsl_kem_decapsulate(secret, &pair, changed);
    if (small_order(changed + POINT_IN_CIPHERTEXT)) {
        FUZZ_REQUIRE(status == LSL_ERROR_CIPHERTEXT);
        FUZZ_REQUIRE(all_zero(secret, sizeof secret));
    } else {
        FUZZ_REQUIRE(status == LSL_OK);
        FUZZ_REQUIRE((memcmp(secret, kem_secret, sizeof secret) != 0) == differs);
    }
    free(changed);
}

static void key(uint32_t plant, fuzz_input *input) {
    uint8_t *changed = malloc(LSL_PUBLIC_KEY_BYTES);
    uint8_t *made = malloc(LSL_KEM_CIPHERTEXT_BYTES);
    FUZZ_REQUIRE(changed != nullptr && made != nullptr);
    const bool differs = change_fixed(changed, public_key, LSL_PUBLIC_KEY_BYTES, POINT_IN_PUBLIC_KEY, plant, input);

    /* The ML-KEM part starts with 4 x 256 numbers of 12 bits, low bits
     * first. FIPS 203 wants each below q = 3329. The X448 part must not
     * be a point of small order. The rest of the key can be any bytes. */
    bool reduced = true;
    for (uint32_t i = 0; i < 1024; i++) {
        const uint8_t *three = changed + (i / 2) * 3;
        const uint32_t number = (i % 2) == 0 ? (three[0] | ((uint32_t)three[1] & 0x0f) << 8)
                                             : (three[1] >> 4 | (uint32_t)three[2] << 4);
        reduced = reduced && number < 3329;
    }
    const bool sound = reduced && !small_order(changed + POINT_IN_PUBLIC_KEY);
    const lsl_status expected = sound ? LSL_OK : LSL_ERROR_PUBLIC_KEY;
    FUZZ_REQUIRE(lsl_public_key_check(changed) == expected);

    uint8_t secret[LSL_KEM_SHARED_SECRET_BYTES], opened[LSL_KEM_SHARED_SECRET_BYTES];
    memset(made, 0xee, LSL_KEM_CIPHERTEXT_BYTES);
    memset(secret, 0xee, sizeof secret);
    FUZZ_REQUIRE(lsl_kem_encapsulate(made, secret, changed) == expected);
    if (!sound) {
        FUZZ_REQUIRE(all_zero(made, LSL_KEM_CIPHERTEXT_BYTES) && all_zero(secret, sizeof secret));
    } else if (!differs) {
        /* To the key as it was: its holder gets the secret. */
        FUZZ_REQUIRE(lsl_kem_decapsulate(opened, &pair, made) == LSL_OK);
        FUZZ_REQUIRE(memcmp(opened, secret, sizeof secret) == 0);
    }
    free(made);
    free(changed);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    fuzz_input input = { data, size, 0 };
    const uint32_t first = fuzz_take(&input, 1);
    const uint32_t selector = first % 5, plant = first >= 200 && first < 225 ? 1 + (first - 200) / 5 : 0;
    if (selector < 3) {
        sealed_message(&templates[selector], plant, &input);
    } else if (selector == 3) {
        ciphertext(plant, &input);
    } else {
        key(plant, &input);
    }
    return 0;
}

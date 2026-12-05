/*
 * oracle: lightseal against OpenSSL, on inputs drawn at random.
 *
 * The suites compare the library with published vectors, which are a
 * fixed set. This program compares it with an implementation that shares
 * no code with it, on thousands of inputs that no vector has:
 *
 *   SHA3-256, SHA3-512,   every length to 700 bytes, which passes each
 *   SHAKE128, SHAKE256    rate several times, and longer ones; in one
 *                         call and in pieces
 *   ChaCha20-Poly1305     every length to 300 bytes and longer ones,
 *                         with associated data; each side opens what the
 *                         other sealed and refuses what was changed
 *   X448                  random points and chosen ones: not reduced,
 *                         near the modulus, of small order
 *   ML-KEM-768 and -1024  a key pair from its seed, a ciphertext from
 *                         its randomness, and the secret that a changed
 *                         ciphertext gives
 *   KEM 1                 the ML-KEM and X448 parts of a public key
 *                         and of a ciphertext, and the shared secret,
 *                         put together here as docs/format.md says
 *   sealed messages       opened here from docs/format.md with OpenSSL's
 *                         hash and cipher, written here and opened by
 *                         the library, and changed: both then refuse
 *
 * OpenSSL has no FrodoKEM. That part is the library's own in the last
 * two, and tests/test_frodo.c compares it with the known answers of the
 * reference implementation.
 *
 * Usage: oracle [SEED [ROUNDS]]
 *
 * Every input comes from SHAKE256 of the seed, a number (1 when none is
 * given), so a run that fails can be run again. ROUNDS multiplies the
 * number of cases of each part; 1 is what ninja test runs.
 *
 * It needs OpenSSL 3.5 or newer, the first with ML-KEM; ./configure
 * hosted builds it only when it finds one.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include <lightseal/lightseal.h>

#include "chacha20poly1305.h"
#include "frodo.h"
#include "hybrid.h"
#include "keccak.h"
#include "mlkem.h"
#include "x448.h"

#define MESSAGE_MAX 200000

static uint32_t failures;
static uint32_t rounds = 1;
static lsl_keccak inputs;

/* --- Inputs and results --- */

static void draw(void *out, size_t length) {
    lsl_keccak_squeeze(&inputs, out, length);
}

/* A number below bound, which is not 0. */
static uint32_t draw_below(uint32_t bound) {
    uint8_t bytes[4];
    draw(bytes, sizeof bytes);
    uint32_t value = bytes[0] | (uint32_t)bytes[1] << 8 | (uint32_t)bytes[2] << 16 | (uint32_t)bytes[3] << 24;
    return value % bound;
}

static void expect(bool holds, const char *what) {
    if (!holds) {
        failures++;
        if (failures <= 20) {
            printf("FAIL: %s\n", what);
        }
    }
}

static void expect_equal(const uint8_t *ours, const uint8_t *theirs, size_t length, const char *what) {
    expect(length == 0 || memcmp(ours, theirs, length) == 0, what);
}

/* A call of OpenSSL's that has no reason to fail: when it does, there is
 * nothing to compare with, and the program ends with status 2. */
static void need(bool worked, const char *what) {
    if (!worked) {
        printf("OpenSSL: %s failed\n", what);
        exit(2);
    }
}

static bool all_zero(const uint8_t *bytes, size_t length) {
    uint8_t any = 0;
    for (size_t i = 0; i < length; i++) {
        any |= bytes[i];
    }
    return any == 0;
}

/* --- OpenSSL's side --- */

/* A hash, or length bytes of an extendable one. */
static void openssl_hash(const EVP_MD *kind, bool extendable, const uint8_t *data, size_t data_length, uint8_t *out,
                         size_t length) {
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    need(context != NULL, "EVP_MD_CTX_new");
    need(EVP_DigestInit_ex(context, kind, NULL) > 0, "EVP_DigestInit_ex");
    need(EVP_DigestUpdate(context, data, data_length) > 0, "EVP_DigestUpdate");
    if (extendable) {
        need(EVP_DigestFinalXOF(context, out, length) > 0, "EVP_DigestFinalXOF");
    } else {
        unsigned int written = 0;
        need(EVP_DigestFinal_ex(context, out, &written) > 0 && written == length, "EVP_DigestFinal_ex");
    }
    EVP_MD_CTX_free(context);
}

static void openssl_aead_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_length,
                              const uint8_t *plaintext, size_t length, uint8_t *ciphertext, uint8_t tag[16]) {
    EVP_CIPHER_CTX *context = EVP_CIPHER_CTX_new();
    int written = 0;
    uint8_t none[1];
    need(context != NULL, "EVP_CIPHER_CTX_new");
    need(EVP_EncryptInit_ex(context, EVP_chacha20_poly1305(), NULL, key, nonce) > 0, "EVP_EncryptInit_ex");
    if (aad_length != 0) {
        need(EVP_EncryptUpdate(context, NULL, &written, aad, (int)aad_length) > 0, "EVP_EncryptUpdate, data");
    }
    if (length != 0) {
        need(EVP_EncryptUpdate(context, ciphertext, &written, plaintext, (int)length) > 0, "EVP_EncryptUpdate");
    }
    need(EVP_EncryptFinal_ex(context, none, &written) > 0, "EVP_EncryptFinal_ex");
    need(EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_GET_TAG, 16, tag) > 0, "EVP_CTRL_AEAD_GET_TAG");
    EVP_CIPHER_CTX_free(context);
}

/* Returns whether the tag was the one of these bytes. */
static bool openssl_aead_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_length,
                              const uint8_t *ciphertext, size_t length, const uint8_t tag[16], uint8_t *plaintext) {
    EVP_CIPHER_CTX *context = EVP_CIPHER_CTX_new();
    int written = 0;
    uint8_t none[1], tag_copy[16];
    memcpy(tag_copy, tag, 16);
    need(context != NULL, "EVP_CIPHER_CTX_new");
    need(EVP_DecryptInit_ex(context, EVP_chacha20_poly1305(), NULL, key, nonce) > 0, "EVP_DecryptInit_ex");
    need(EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_SET_TAG, 16, tag_copy) > 0, "EVP_CTRL_AEAD_SET_TAG");
    if (aad_length != 0) {
        need(EVP_DecryptUpdate(context, NULL, &written, aad, (int)aad_length) > 0, "EVP_DecryptUpdate, data");
    }
    if (length != 0) {
        need(EVP_DecryptUpdate(context, plaintext, &written, ciphertext, (int)length) > 0, "EVP_DecryptUpdate");
    }
    bool matches = EVP_DecryptFinal_ex(context, none, &written) > 0;
    EVP_CIPHER_CTX_free(context);
    return matches;
}

/* The public key of a scalar. */
static void openssl_x448_public(uint8_t out[56], const uint8_t scalar[56]) {
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X448, NULL, scalar, 56);
    size_t length = 56;
    need(key != NULL, "EVP_PKEY_new_raw_private_key");
    need(EVP_PKEY_get_raw_public_key(key, out, &length) > 0 && length == 56, "EVP_PKEY_get_raw_public_key");
    EVP_PKEY_free(key);
}

/* The shared value of a scalar and a point. OpenSSL refuses to give the
 * one that is all zeros, which a point of small order makes: then this
 * returns false. */
static bool openssl_x448(uint8_t out[56], const uint8_t scalar[56], const uint8_t point[56]) {
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X448, NULL, scalar, 56);
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X448, NULL, point, 56);
    need(key != NULL && peer != NULL, "EVP_PKEY_new_raw_private_key or _public_key");
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new(key, NULL);
    size_t length = 56;
    need(context != NULL, "EVP_PKEY_CTX_new");
    need(EVP_PKEY_derive_init(context) > 0, "EVP_PKEY_derive_init");
    need(EVP_PKEY_derive_set_peer(context, peer) > 0, "EVP_PKEY_derive_set_peer");
    bool given = EVP_PKEY_derive(context, out, &length) > 0 && length == 56;
    EVP_PKEY_CTX_free(context);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(key);
    return given;
}

/* An ML-KEM key pair from its seed, d || z of FIPS 203. */
static EVP_PKEY *openssl_mlkem_from_seed(const char *name, const uint8_t seed[64]) {
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
    EVP_PKEY *key = NULL;
    uint8_t seed_copy[64];
    memcpy(seed_copy, seed, 64);
    OSSL_PARAM parameters[] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, seed_copy, 64),
        OSSL_PARAM_construct_end(),
    };
    need(context != NULL, "EVP_PKEY_CTX_new_from_name");
    need(EVP_PKEY_fromdata_init(context) > 0, "EVP_PKEY_fromdata_init");
    need(EVP_PKEY_fromdata(context, &key, EVP_PKEY_KEYPAIR, parameters) > 0, "EVP_PKEY_fromdata, seed");
    EVP_PKEY_CTX_free(context);
    return key;
}

/* An ML-KEM public key from its bytes, or NULL when OpenSSL refuses
 * them. */
static EVP_PKEY *openssl_mlkem_from_public(const char *name, const uint8_t *public_key, size_t length) {
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
    EVP_PKEY *key = NULL;
    uint8_t copy[LSL_MLKEM1024_PUBLIC_KEY_BYTES];
    memcpy(copy, public_key, length);
    OSSL_PARAM parameters[] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, copy, length),
        OSSL_PARAM_construct_end(),
    };
    need(context != NULL, "EVP_PKEY_CTX_new_from_name");
    need(EVP_PKEY_fromdata_init(context) > 0, "EVP_PKEY_fromdata_init");
    if (EVP_PKEY_fromdata(context, &key, EVP_PKEY_PUBLIC_KEY, parameters) <= 0) {
        key = NULL;
    }
    EVP_PKEY_CTX_free(context);
    return key;
}

static void openssl_key_bytes(const EVP_PKEY *key, const char *which, uint8_t *out, size_t length) {
    size_t written = 0;
    need(EVP_PKEY_get_octet_string_param(key, which, out, length, &written) > 0 && written == length,
         "EVP_PKEY_get_octet_string_param");
}

/* Encapsulate to a key with the 32 bytes m of FIPS 203 given. */
static void openssl_mlkem_encapsulate(EVP_PKEY *key, const uint8_t m[32], uint8_t *ciphertext,
                                      size_t ciphertext_length, uint8_t secret[32]) {
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    uint8_t m_copy[32];
    memcpy(m_copy, m, 32);
    OSSL_PARAM parameters[] = {
        OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, m_copy, 32),
        OSSL_PARAM_construct_end(),
    };
    size_t written = ciphertext_length, secret_length = 32;
    need(context != NULL, "EVP_PKEY_CTX_new_from_pkey");
    need(EVP_PKEY_encapsulate_init(context, parameters) > 0, "EVP_PKEY_encapsulate_init");
    need(EVP_PKEY_encapsulate(context, ciphertext, &written, secret, &secret_length) > 0 &&
             written == ciphertext_length && secret_length == 32,
         "EVP_PKEY_encapsulate");
    EVP_PKEY_CTX_free(context);
}

static void openssl_mlkem_decapsulate(EVP_PKEY *key, const uint8_t *ciphertext, size_t ciphertext_length,
                                      uint8_t secret[32]) {
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    size_t secret_length = 32;
    need(context != NULL, "EVP_PKEY_CTX_new_from_pkey");
    need(EVP_PKEY_decapsulate_init(context, NULL) > 0, "EVP_PKEY_decapsulate_init");
    need(EVP_PKEY_decapsulate(context, secret, &secret_length, ciphertext, ciphertext_length) > 0 &&
             secret_length == 32,
         "EVP_PKEY_decapsulate");
    EVP_PKEY_CTX_free(context);
}

/* --- The hashes --- */

static uint8_t hash_message[100000], ours[4096], theirs[4096];

static void compare_hashes_of(size_t length) {
    draw(hash_message, length);
    const uint8_t *data = hash_message;

    lsl_sha3_256(data, length, ours);
    openssl_hash(EVP_sha3_256(), false, data, length, theirs, 32);
    expect_equal(ours, theirs, 32, "SHA3-256");
    lsl_sha3_512(data, length, ours);
    openssl_hash(EVP_sha3_512(), false, data, length, theirs, 64);
    expect_equal(ours, theirs, 64, "SHA3-512");

    size_t out_length = 1 + draw_below(1000);
    lsl_shake128(data, length, ours, out_length);
    openssl_hash(EVP_shake128(), true, data, length, theirs, out_length);
    expect_equal(ours, theirs, out_length, "SHAKE128");
    out_length = 1 + draw_below(1000);
    lsl_shake256(data, length, ours, out_length);
    openssl_hash(EVP_shake256(), true, data, length, theirs, out_length);
    expect_equal(ours, theirs, out_length, "SHAKE256");

    /* The same, taken in and given out in pieces of any size. */
    lsl_keccak sponge;
    lsl_keccak_start(&sponge, LSL_SHAKE256_RATE);
    for (size_t at = 0; at < length;) {
        size_t piece = 1 + draw_below(300);
        if (piece > length - at) {
            piece = length - at;
        }
        lsl_keccak_absorb(&sponge, data + at, piece);
        at += piece;
    }
    lsl_shake_finish(&sponge);
    for (size_t at = 0; at < out_length;) {
        size_t piece = 1 + draw_below(300);
        if (piece > out_length - at) {
            piece = out_length - at;
        }
        lsl_keccak_squeeze(&sponge, ours + at, piece);
        at += piece;
    }
    expect_equal(ours, theirs, out_length, "SHAKE256 in pieces");

    lsl_keccak_start(&sponge, LSL_SHA3_512_RATE);
    for (size_t at = 0; at < length;) {
        size_t piece = 1 + draw_below(100);
        if (piece > length - at) {
            piece = length - at;
        }
        lsl_keccak_absorb(&sponge, data + at, piece);
        at += piece;
    }
    lsl_sha3_finish(&sponge);
    lsl_keccak_squeeze(&sponge, ours, 64);
    openssl_hash(EVP_sha3_512(), false, data, length, theirs, 64);
    expect_equal(ours, theirs, 64, "SHA3-512 in pieces");
}

static void compare_hashes(void) {
    uint32_t cases = 0;
    for (uint32_t round = 0; round < rounds; round++) {
        for (size_t length = 0; length <= 700; length++, cases++) {
            compare_hashes_of(length);
        }
        for (uint32_t i = 0; i < 40; i++, cases++) {
            compare_hashes_of(draw_below(sizeof hash_message + 1));
        }
    }
    printf("hashes: %u messages, 6 comparisons of each\n", cases);
}

/* --- The cipher --- */

static uint8_t plain[70000], sealed_ours[70000], sealed_theirs[70000], back[70000];

static void compare_aead_of(size_t length) {
    uint8_t key[32], nonce[12], aad[64], tag_ours[16], tag_theirs[16];
    size_t aad_length = draw_below(sizeof aad + 1);
    draw(key, sizeof key);
    draw(nonce, sizeof nonce);
    draw(aad, sizeof aad);
    draw(plain, length);

    expect(lsl_aead_seal(key, nonce, aad, aad_length, plain, length, sealed_ours, tag_ours), "lsl_aead_seal");
    openssl_aead_seal(key, nonce, aad, aad_length, plain, length, sealed_theirs, tag_theirs);
    expect_equal(sealed_ours, sealed_theirs, length, "ChaCha20-Poly1305 ciphertext");
    expect_equal(tag_ours, tag_theirs, 16, "ChaCha20-Poly1305 tag");

    /* Each side opens what the other sealed. */
    expect(lsl_aead_open(key, nonce, aad, aad_length, sealed_theirs, length, tag_theirs, back), "lsl_aead_open");
    expect_equal(back, plain, length, "lsl_aead_open, plaintext");
    expect(openssl_aead_open(key, nonce, aad, aad_length, sealed_ours, length, tag_ours, back), "OpenSSL opens ours");
    expect_equal(back, plain, length, "OpenSSL opens ours, plaintext");

    /* One bit changed, in the tag, the ciphertext, the associated data
     * or the nonce: both refuse. */
    uint32_t where = draw_below(4);
    uint8_t bit = (uint8_t)(1u << draw_below(8));
    if (where == 1 && length == 0) {
        where = 0;
    }
    if (where == 2 && aad_length == 0) {
        where = 0;
    }
    if (where == 0) {
        tag_ours[draw_below(16)] ^= bit;
    } else if (where == 1) {
        sealed_ours[draw_below((uint32_t)length)] ^= bit;
    } else if (where == 2) {
        aad[draw_below((uint32_t)aad_length)] ^= bit;
    } else {
        nonce[draw_below(12)] ^= bit;
    }
    expect(!lsl_aead_open(key, nonce, aad, aad_length, sealed_ours, length, tag_ours, back),
           "lsl_aead_open accepted a change");
    expect(all_zero(back, length), "lsl_aead_open left bytes of what it refused");
    expect(!openssl_aead_open(key, nonce, aad, aad_length, sealed_ours, length, tag_ours, back),
           "OpenSSL accepted a change");
}

static void compare_aead(void) {
    uint32_t cases = 0;
    for (uint32_t round = 0; round < rounds; round++) {
        for (size_t length = 0; length <= 300; length++, cases++) {
            compare_aead_of(length);
        }
        /* A chunk of a sealed message, the lengths beside it, and any. */
        static const size_t more[] = { 65535, 65536, 65537, 70000 };
        for (uint32_t i = 0; i < 4; i++, cases++) {
            compare_aead_of(more[i]);
        }
        for (uint32_t i = 0; i < 60; i++, cases++) {
            compare_aead_of(draw_below(sizeof plain + 1));
        }
    }
    printf("ChaCha20-Poly1305: %u messages\n", cases);
}

/* --- X448 --- */

/* One of the five ways to write a point of small order in 56 bytes: 0,
 * 1, p - 1, p and p + 1, for p = 2^448 - 2^224 - 1. */
static void small_order_point(uint8_t point[56], uint32_t which) {
    memset(point, which < 2 ? 0x00 : 0xff, 56);
    switch (which) {
    case 0:
        break;
    case 1:
        point[0] = 1;
        break;
    case 2:
        point[0] = 0xfe;
        point[28] = 0xfe;
        break;
    case 3:
        point[28] = 0xfe;
        break;
    default:
        memset(point, 0x00, 28);
        break;
    }
}

static void compare_x448(void) {
    uint32_t compared = 0, zeros = 0;
    const uint32_t cases = 2000 * rounds;
    for (uint32_t i = 0; i < cases; i++) {
        uint8_t scalar[56], point[56], result_ours[56], result_theirs[56], public_ours[56], public_theirs[56];
        draw(scalar, sizeof scalar);
        draw(point, sizeof point);
        switch (i % 16) {
        case 1: /* Not reduced: p + 2 and the 17 numbers after it. */
            memset(point, 0x00, 28);
            memset(point + 28, 0xff, 28);
            point[0] = (uint8_t)(1 + draw_below(18));
            break;
        case 2: /* The top bit, which X448 reads and X25519 does not. */
            point[55] |= 0x80;
            break;
        case 3: /* Near p, on either side: p - 1 and p among them. */
            memset(point + 1, 0xff, 55);
            point[28] = 0xfe;
            break;
        case 4: /* Small numbers: 0 and 1 among them. */
            memset(point + 1, 0, 55);
            break;
        case 5: /* Of small order. */
            small_order_point(point, draw_below(5));
            break;
        case 6: /* Scalars at the edges of the clamping. */
            memset(scalar, draw_below(2) ? 0xff : 0x00, 56);
            break;
        default:
            break;
        }

        /* OpenSSL refuses to give a value that is all zeros, and so does
         * lightseal: lsl_x448 says so, and lsl_x448_small_order tells
         * from the point alone. */
        const bool ours = lsl_x448(result_ours, scalar, point);
        const bool theirs = openssl_x448(result_theirs, scalar, point);
        expect(ours == theirs, "X448: one side refused and the other did not");
        expect(lsl_x448_small_order(point) == !theirs, "X448: lsl_x448_small_order and OpenSSL disagree");
        if (theirs) {
            expect_equal(result_ours, result_theirs, 56, "X448");
            compared++;
        } else {
            expect(all_zero(result_ours, 56), "X448: OpenSSL refused, and ours is not zeros");
            zeros++;
        }
        lsl_x448_base(public_ours, scalar);
        openssl_x448_public(public_theirs, scalar);
        expect_equal(public_ours, public_theirs, 56, "X448 public key");
    }
    expect(zeros >= cases / 16, "X448: too few points of small order were tried");
    printf("X448: %u shared values compared, %u more all zeros and refused by both\n", compared, zeros);
}

/* --- ML-KEM --- */

static void compare_mlkem(const char *name, bool large) {
    const size_t public_length = large ? LSL_MLKEM1024_PUBLIC_KEY_BYTES : LSL_MLKEM768_PUBLIC_KEY_BYTES;
    const size_t secret_length = large ? LSL_MLKEM1024_SECRET_KEY_BYTES : LSL_MLKEM768_SECRET_KEY_BYTES;
    const size_t ciphertext_length = large ? LSL_MLKEM1024_CIPHERTEXT_BYTES : LSL_MLKEM768_CIPHERTEXT_BYTES;
    const uint32_t cases = 300 * rounds;
    uint32_t refused = 0;
    for (uint32_t i = 0; i < cases; i++) {
        uint8_t seed[64], m[32];
        uint8_t public_ours[LSL_MLKEM1024_PUBLIC_KEY_BYTES], public_theirs[LSL_MLKEM1024_PUBLIC_KEY_BYTES];
        uint8_t secret_ours[LSL_MLKEM1024_SECRET_KEY_BYTES], secret_theirs[LSL_MLKEM1024_SECRET_KEY_BYTES];
        uint8_t ciphertext_ours[LSL_MLKEM1024_CIPHERTEXT_BYTES], ciphertext_theirs[LSL_MLKEM1024_CIPHERTEXT_BYTES];
        uint8_t shared_ours[32], shared_theirs[32], opened[32];
        draw(seed, sizeof seed);
        draw(m, sizeof m);

        /* The key pair of a seed. */
        if (large) {
            lsl_mlkem1024_keygen(public_ours, secret_ours, seed);
        } else {
            lsl_mlkem768_keygen(public_ours, secret_ours, seed);
        }
        EVP_PKEY *key = openssl_mlkem_from_seed(name, seed);
        openssl_key_bytes(key, OSSL_PKEY_PARAM_PUB_KEY, public_theirs, public_length);
        openssl_key_bytes(key, OSSL_PKEY_PARAM_PRIV_KEY, secret_theirs, secret_length);
        expect_equal(public_ours, public_theirs, public_length, "ML-KEM encapsulation key");
        expect_equal(secret_ours, secret_theirs, secret_length, "ML-KEM decapsulation key");

        /* The ciphertext and the secret of a key and 32 bytes; OpenSSL
         * encapsulates to the public key alone, as a sender does. */
        EVP_PKEY *public_only = openssl_mlkem_from_public(name, public_ours, public_length);
        need(public_only != NULL, "EVP_PKEY_fromdata, public key");
        openssl_mlkem_encapsulate(public_only, m, ciphertext_theirs, ciphertext_length, shared_theirs);
        bool made = large ? lsl_mlkem1024_encapsulate(ciphertext_ours, shared_ours, public_ours, m)
                          : lsl_mlkem768_encapsulate(ciphertext_ours, shared_ours, public_ours, m);
        expect(made, "ML-KEM encapsulation refused a good key");
        expect_equal(ciphertext_ours, ciphertext_theirs, ciphertext_length, "ML-KEM ciphertext");
        expect_equal(shared_ours, shared_theirs, 32, "ML-KEM shared secret");

        bool opens = large ? lsl_mlkem1024_decapsulate(opened, secret_ours, ciphertext_theirs)
                           : lsl_mlkem768_decapsulate(opened, secret_ours, ciphertext_theirs);
        expect(opens, "ML-KEM decapsulation refused a good key");
        expect_equal(opened, shared_theirs, 32, "ML-KEM decapsulation");

        /* A ciphertext with a bit changed, or any bytes at all: the
         * secret that FIPS 203 gives then, the same on both sides, and
         * not the one that was sent. */
        if (i % 4 == 0) {
            draw(ciphertext_ours, ciphertext_length);
        } else {
            ciphertext_ours[draw_below((uint32_t)ciphertext_length)] ^= (uint8_t)(1u << draw_below(8));
        }
        opens = large ? lsl_mlkem1024_decapsulate(opened, secret_ours, ciphertext_ours)
                      : lsl_mlkem768_decapsulate(opened, secret_ours, ciphertext_ours);
        expect(opens, "ML-KEM decapsulation refused a good key");
        openssl_mlkem_decapsulate(key, ciphertext_ours, ciphertext_length, shared_theirs);
        expect_equal(opened, shared_theirs, 32, "ML-KEM secret of a changed ciphertext");
        expect(memcmp(opened, shared_ours, 32) != 0, "ML-KEM: a changed ciphertext gave the secret that was sent");

        /* A key with a number that is not below q, in any of its places:
         * both refuse it. */
        if (i % 8 == 0) {
            const uint32_t coefficients = (uint32_t)(public_length - 32) * 8 / 12;
            const uint32_t at = draw_below(coefficients) * 12;
            const uint32_t value = 3329 + draw_below(4096 - 3329);
            for (uint32_t bit = 0; bit < 12; bit++) {
                const uint32_t position = at + bit;
                public_ours[position / 8] &= (uint8_t)~(1u << (position % 8));
                public_ours[position / 8] |= (uint8_t)((value >> bit & 1) << (position % 8));
            }
            made = large ? lsl_mlkem1024_encapsulate(ciphertext_ours, shared_ours, public_ours, m)
                         : lsl_mlkem768_encapsulate(ciphertext_ours, shared_ours, public_ours, m);
            expect(!made, "ML-KEM encapsulation accepted a key with a number not below q");
            EVP_PKEY *bad = openssl_mlkem_from_public(name, public_ours, public_length);
            expect(bad == NULL, "OpenSSL accepted a key with a number not below q");
            EVP_PKEY_free(bad);
            refused++;
        }
        EVP_PKEY_free(public_only);
        EVP_PKEY_free(key);
    }
    printf("%s: %u key pairs, ciphertexts and changed ciphertexts; %u bad keys refused by both\n", name, cases,
           refused);
}

/* --- KEM 1 and sealed messages, put together as docs/format.md says --- */

/* A label: the text, then zeros to 32 bytes. */
static void label(uint8_t out[32], const char *text) {
    memset(out, 0, 32);
    memcpy(out, text, strlen(text));
}

static lsl_keypair pair;
static uint8_t pair_public[LSL_PUBLIC_KEY_BYTES];
static uint8_t frodo_secret_key[LSL_FRODO1344_SECRET_KEY_BYTES];
static uint8_t kem_ciphertext[LSL_KEM_CIPHERTEXT_BYTES];

static void compare_kem(void) {
    const uint32_t cases = 12 * rounds;
    for (uint32_t i = 0; i < cases; i++) {
        uint8_t secret[LSL_SECRET_KEY_BYTES], expand_input[32 + LSL_SECRET_KEY_BYTES], expanded[232];
        static uint8_t part[LSL_FRODO1344_PUBLIC_KEY_BYTES];
        draw(secret, sizeof secret);
        lsl_keypair_expand(&pair, secret);
        lsl_keypair_public_key(&pair, pair_public);

        /* The secret key, 32 bytes, expands to the seeds of the three:
         * 64 bytes for ML-KEM-1024, 112 for FrodoKEM-1344 and the X448
         * scalar, 56. */
        label(expand_input, "lightseal KEM 1 secret key");
        memcpy(expand_input + 32, secret, sizeof secret);
        openssl_hash(EVP_shake256(), true, expand_input, sizeof expand_input, expanded, sizeof expanded);

        EVP_PKEY *mlkem = openssl_mlkem_from_seed("ML-KEM-1024", expanded);
        openssl_key_bytes(mlkem, OSSL_PKEY_PARAM_PUB_KEY, part, LSL_MLKEM1024_PUBLIC_KEY_BYTES);
        expect_equal(pair_public + LSL_PUBLIC_MLKEM_OFFSET, part, LSL_MLKEM1024_PUBLIC_KEY_BYTES,
                     "KEM 1 public key, ML-KEM part");
        lsl_frodo1344_keygen(part, frodo_secret_key, expanded + 64);
        expect_equal(pair_public + LSL_PUBLIC_FRODO_OFFSET, part, LSL_FRODO1344_PUBLIC_KEY_BYTES,
                     "KEM 1 public key, FrodoKEM part");
        const uint8_t *scalar = expanded + 64 + 112;
        openssl_x448_public(part, scalar);
        expect_equal(pair_public + LSL_PUBLIC_X448_OFFSET, part, 56, "KEM 1 public key, X448 part");
        expect(lsl_public_key_check(pair_public) == LSL_OK, "lsl_public_key_check refused a key it made");

        /* The fingerprint. */
        static uint8_t fingerprint_input[32 + LSL_PUBLIC_KEY_BYTES];
        uint8_t fingerprint_ours[LSL_FINGERPRINT_BYTES], fingerprint_theirs[LSL_FINGERPRINT_BYTES];
        label(fingerprint_input, "lightseal KEM 1 fingerprint");
        memcpy(fingerprint_input + 32, pair_public, sizeof pair_public);
        openssl_hash(EVP_shake256(), true, fingerprint_input, sizeof fingerprint_input, fingerprint_theirs,
                     sizeof fingerprint_theirs);
        lsl_public_key_fingerprint(fingerprint_ours, pair_public);
        expect_equal(fingerprint_ours, fingerprint_theirs, sizeof fingerprint_ours, "fingerprint");

        /* A ciphertext from 184 bytes: 32 for ML-KEM, 96 for FrodoKEM
         * and the X448 scalar of the sender, 56. */
        uint8_t seed[LSL_KEM_ENCAPS_SEED_BYTES], shared_ours[32], shared_theirs[32], opened[32];
        uint8_t mlkem_ciphertext[LSL_MLKEM1024_CIPHERTEXT_BYTES], mlkem_shared[32], frodo_shared[32], x_shared[56];
        uint8_t x_public[56];
        draw(seed, sizeof seed);
        expect(lsl_kem_encapsulate_seeded(kem_ciphertext, shared_ours, pair_public, seed),
               "lsl_kem_encapsulate_seeded");

        EVP_PKEY *mlkem_public = openssl_mlkem_from_public("ML-KEM-1024", pair_public,
                                                           LSL_MLKEM1024_PUBLIC_KEY_BYTES);
        need(mlkem_public != NULL, "EVP_PKEY_fromdata, public key");
        openssl_mlkem_encapsulate(mlkem_public, seed, mlkem_ciphertext, sizeof mlkem_ciphertext, mlkem_shared);
        expect_equal(kem_ciphertext + LSL_CIPHERTEXT_MLKEM_OFFSET, mlkem_ciphertext, sizeof mlkem_ciphertext,
                     "KEM 1 ciphertext, ML-KEM part");
        const uint8_t *sender_scalar = seed + 32 + 96;
        openssl_x448_public(x_public, sender_scalar);
        expect_equal(kem_ciphertext + LSL_CIPHERTEXT_X448_OFFSET, x_public, 56, "KEM 1 ciphertext, X448 part");
        need(openssl_x448(x_shared, sender_scalar, pair_public + LSL_PUBLIC_X448_OFFSET), "X448");
        /* FrodoKEM's secret, as the holder of the key gets it. */
        lsl_frodo1344_decapsulate(frodo_shared, frodo_secret_key, kem_ciphertext + LSL_CIPHERTEXT_FRODO_OFFSET);

        /* The shared secret: SHA3-256 of the three secrets, the whole
         * ciphertext, the whole public key and the label. */
        static uint8_t combined[120 + LSL_KEM_CIPHERTEXT_BYTES + LSL_PUBLIC_KEY_BYTES + 32];
        memcpy(combined, mlkem_shared, 32);
        memcpy(combined + 32, frodo_shared, 32);
        memcpy(combined + 64, x_shared, 56);
        memcpy(combined + 120, kem_ciphertext, sizeof kem_ciphertext);
        memcpy(combined + 120 + sizeof kem_ciphertext, pair_public, sizeof pair_public);
        label(combined + 120 + sizeof kem_ciphertext + sizeof pair_public, "lightseal KEM 1");
        openssl_hash(EVP_sha3_256(), false, combined, sizeof combined, shared_theirs, 32);
        expect_equal(shared_ours, shared_theirs, 32, "KEM 1 shared secret");

        expect(lsl_kem_decapsulate(opened, &pair, kem_ciphertext) == LSL_OK, "lsl_kem_decapsulate");
        expect_equal(opened, shared_theirs, 32, "KEM 1 shared secret, decapsulated");

        /* The ML-KEM part changed: OpenSSL's secret for it goes into the
         * same hash, with the changed ciphertext. */
        kem_ciphertext[draw_below(LSL_MLKEM1024_CIPHERTEXT_BYTES)] ^= (uint8_t)(1u << draw_below(8));
        openssl_mlkem_decapsulate(mlkem, kem_ciphertext, LSL_MLKEM1024_CIPHERTEXT_BYTES, mlkem_shared);
        memcpy(combined, mlkem_shared, 32);
        memcpy(combined + 120, kem_ciphertext, sizeof kem_ciphertext);
        openssl_hash(EVP_sha3_256(), false, combined, sizeof combined, shared_theirs, 32);
        expect(lsl_kem_decapsulate(opened, &pair, kem_ciphertext) == LSL_OK, "lsl_kem_decapsulate, changed");
        expect_equal(opened, shared_theirs, 32, "KEM 1 shared secret of a changed ciphertext");
        expect(memcmp(opened, shared_ours, 32) != 0, "KEM 1: a changed ciphertext gave the secret that was sent");

        EVP_PKEY_free(mlkem_public);
        EVP_PKEY_free(mlkem);
    }
    printf("KEM 1: %u key pairs and ciphertexts\n", cases);
}

/* SHAKE256(label || message key || shared key || SHA3-512(header before
 * its tag)), 32 bytes. A key that is not there is 32 zero bytes. */
static void derive(uint8_t out[32], const char *text, const uint8_t *message_key, const uint8_t *shared_key,
                   const uint8_t *header, size_t hashed) {
    uint8_t input[32 + 32 + 32 + 64] = { 0 };
    label(input, text);
    if (message_key != NULL) {
        memcpy(input + 32, message_key, 32);
    }
    if (shared_key != NULL) {
        memcpy(input + 64, shared_key, 32);
    }
    openssl_hash(EVP_sha3_512(), false, header, hashed, input + 96, 64);
    openssl_hash(EVP_shake256(), true, input, sizeof input, out, 32);
}

static void chunk_nonce(uint8_t nonce[12], uint64_t index, bool last) {
    memset(nonce, 0, 3);
    for (uint32_t i = 0; i < 8; i++) {
        nonce[3 + i] = (uint8_t)(index >> (56 - 8 * i));
    }
    nonce[11] = last ? 1 : 0;
}

static uint64_t load_le(const uint8_t *bytes, uint32_t count) {
    uint64_t value = 0;
    for (uint32_t i = 0; i < count; i++) {
        value |= (uint64_t)bytes[i] << (8 * i);
    }
    return value;
}

static void store_le(uint8_t *bytes, uint64_t value, uint32_t count) {
    for (uint32_t i = 0; i < count; i++) {
        bytes[i] = (uint8_t)(value >> (8 * i));
    }
}

/* The wrap key of a stanza: SHAKE256(label || KEM secret), 32 bytes. */
static void wrap_key_of(uint8_t wrap_key[32], const uint8_t kem_secret[32]) {
    uint8_t input[64];
    label(input, "lightseal v1 wrap key");
    memcpy(input + 32, kem_secret, 32);
    openssl_hash(EVP_shake256(), true, input, sizeof input, wrap_key, 32);
}

/*
 * Open a sealed message as docs/format.md says, with OpenSSL's hash and
 * cipher. Only the KEM of a stanza is the library's (lsl_kem_decapsulate,
 * which compare_kem compares). Returns whether it opened; then out holds
 * the message and *out_length its length.
 */
static bool reference_open(uint8_t *out, size_t *out_length, const uint8_t *sealed, size_t sealed_length,
                           const lsl_keypair *keypair, const uint8_t *shared_key) {
    static const uint8_t name[12] = { 'l', 'i', 'g', 'h', 't', 's', 'e', 'a', 'l', 0, 0, 1 };
    static const uint8_t zero_nonce[12] = { 0 };
    *out_length = 0;
    if (sealed_length < 96 || memcmp(sealed, name, 12) != 0) {
        return false;
    }
    const bool shared = (sealed[12] & 1) != 0;
    if ((sealed[12] & 0xfe) != 0 || sealed[13] != 0 || load_le(sealed + 24, 8) != 0) {
        return false;
    }
    const uint32_t stanzas = (uint32_t)load_le(sealed + 14, 2);
    const uint64_t header_length = load_le(sealed + 16, 8);
    if (header_length < 96 || header_length > sealed_length || (stanzas == 0 && !shared)) {
        return false;
    }
    if (shared != (shared_key != NULL)) {
        return false;
    }

    /* The stanzas: the first of kind 1 that opens with the key pair
     * gives the message's key. */
    const uint64_t tag_at = header_length - 32;
    uint64_t at = 64;
    uint8_t message_key[32];
    bool have_key = false;
    for (uint32_t i = 0; i < stanzas; i++) {
        if (tag_at - at < 8) {
            return false;
        }
        const uint32_t kind = (uint32_t)load_le(sealed + at, 2);
        const uint64_t body = load_le(sealed + at + 4, 4);
        if (load_le(sealed + at + 2, 2) != 0 || body > tag_at - at - 8) {
            return false;
        }
        if (kind == 1) {
            if (body != LSL_KEM_CIPHERTEXT_BYTES + 48) {
                return false;
            }
            if (keypair != NULL && !have_key) {
                const uint8_t *stanza = sealed + at + 8;
                uint8_t kem_secret[32], wrap_key[32];
                /* A stanza whose X448 part is a point of small order is
                 * nobody's: passed over. */
                const lsl_status unwrapped = lsl_kem_decapsulate(kem_secret, keypair, stanza);
                if (unwrapped == LSL_OK) {
                    wrap_key_of(wrap_key, kem_secret);
                    have_key = openssl_aead_open(wrap_key, zero_nonce, NULL, 0, stanza + LSL_KEM_CIPHERTEXT_BYTES,
                                                 32, stanza + LSL_KEM_CIPHERTEXT_BYTES + 32, message_key);
                } else if (unwrapped != LSL_ERROR_CIPHERTEXT) {
                    return false;
                }
            }
        }
        at += 8 + body;
    }
    if (at != tag_at || (stanzas != 0 && !have_key)) {
        return false;
    }

    uint8_t tag[32], key[32], nonce[12];
    derive(tag, "lightseal v1 header tag", have_key ? message_key : NULL, shared_key, sealed, tag_at);
    if (memcmp(tag, sealed + tag_at, 32) != 0) {
        return false;
    }
    derive(key, "lightseal v1 payload key", have_key ? message_key : NULL, shared_key, sealed, tag_at);

    /* The chunks: 65536 bytes and a tag each, but the last, which has
     * from 1 byte to 65536, or none when it is the only one. */
    const uint8_t *chunk = sealed + header_length;
    size_t left = sealed_length - header_length, written = 0;
    for (uint64_t index = 0;; index++) {
        if (left < 16) {
            return false;
        }
        const bool last = left <= LSL_CHUNK_BYTES + 16;
        const size_t length = last ? left - 16 : LSL_CHUNK_BYTES;
        if (last && length == 0 && index != 0) {
            return false;
        }
        chunk_nonce(nonce, index, last);
        if (!openssl_aead_open(key, nonce, NULL, 0, chunk, length, chunk + length, out + written)) {
            return false;
        }
        written += length;
        chunk += length + 16;
        left -= length + 16;
        if (last) {
            break;
        }
    }
    *out_length = written;
    return true;
}

/*
 * Write a sealed message as docs/format.md says, with OpenSSL's hash and
 * cipher, to a recipient (or none) and with a shared key (or none). The
 * recipient's KEM ciphertext is the library's. Returns the length.
 */
static size_t reference_seal(uint8_t *sealed, const uint8_t *message, size_t length, const uint8_t *recipient,
                             const uint8_t *shared_key) {
    static const uint8_t zero_nonce[12] = { 0 };
    const size_t header_length = 64 + (recipient != NULL ? 8 + LSL_KEM_CIPHERTEXT_BYTES + 48 : 0) + 32;
    uint8_t message_key[32], key[32], nonce[12];

    memset(sealed, 0, 64);
    memcpy(sealed, "lightseal", 9);
    sealed[11] = 1;
    sealed[12] = shared_key != NULL ? 1 : 0;
    store_le(sealed + 14, recipient != NULL ? 1 : 0, 2);
    store_le(sealed + 16, header_length, 8);
    draw(sealed + 32, 32);
    if (recipient != NULL) {
        uint8_t seed[LSL_KEM_ENCAPS_SEED_BYTES], kem_secret[32], wrap_key[32];
        uint8_t *stanza = sealed + 64;
        draw(message_key, sizeof message_key);
        draw(seed, sizeof seed);
        store_le(stanza, 1, 2);
        store_le(stanza + 2, 0, 2);
        store_le(stanza + 4, LSL_KEM_CIPHERTEXT_BYTES + 48, 4);
        expect(lsl_kem_encapsulate_seeded(stanza + 8, kem_secret, recipient, seed), "lsl_kem_encapsulate_seeded");
        wrap_key_of(wrap_key, kem_secret);
        openssl_aead_seal(wrap_key, zero_nonce, NULL, 0, message_key, 32, stanza + 8 + LSL_KEM_CIPHERTEXT_BYTES,
                          stanza + 8 + LSL_KEM_CIPHERTEXT_BYTES + 32);
    }
    const uint8_t *message_key_or_none = recipient != NULL ? message_key : NULL;
    derive(sealed + header_length - 32, "lightseal v1 header tag", message_key_or_none, shared_key, sealed,
           header_length - 32);
    derive(key, "lightseal v1 payload key", message_key_or_none, shared_key, sealed, header_length - 32);

    uint8_t *chunk = sealed + header_length;
    size_t left = length;
    for (uint64_t index = 0;; index++) {
        const bool last = left <= LSL_CHUNK_BYTES;
        const size_t piece = last ? left : LSL_CHUNK_BYTES;
        chunk_nonce(nonce, index, last);
        openssl_aead_seal(key, nonce, NULL, 0, message + (length - left), piece, chunk, chunk + piece);
        chunk += piece + 16;
        left -= piece;
        if (last) {
            break;
        }
    }
    return (size_t)(chunk - sealed);
}

static uint8_t message[MESSAGE_MAX], opened_ours[MESSAGE_MAX], opened_theirs[MESSAGE_MAX];
static uint8_t sealed[LSL_HEADER_BYTES(2) + MESSAGE_MAX + 5 * LSL_CHUNK_OVERHEAD];

/* A length of any size, more often at the edges of a chunk. */
static size_t draw_length(void) {
    static const size_t edges[] = { 0, 1, 65535, 65536, 65537, 131071, 131072, 131073, MESSAGE_MAX };
    if (draw_below(3) == 0) {
        return edges[draw_below(sizeof edges / sizeof edges[0])];
    }
    return draw_below(draw_below(4) == 0 ? MESSAGE_MAX + 1 : 3000);
}

/* One message each way, then with changes: both open it or both refuse. */
static void compare_sealed_with(const lsl_keypair *keypair, const uint8_t *recipient, const uint8_t *shared_key,
                                uint32_t changes) {
    const uint8_t *recipients[1] = { recipient };
    const uint32_t count = recipient != NULL ? 1 : 0;
    const size_t length = draw_length();
    size_t sealed_length = 0, length_ours = 0, length_theirs = 0;
    draw(message, length);

    /* Written here, opened by the library. */
    sealed_length = reference_seal(sealed, message, length, recipient, shared_key);
    expect(sealed_length == lsl_sealed_bytes(length, count), "lsl_sealed_bytes");
    expect(lsl_open(opened_ours, sizeof opened_ours, &length_ours, sealed, sealed_length, keypair, shared_key) ==
               LSL_OK,
           "lsl_open refused a message written from the format");
    expect(length_ours == length, "lsl_open, length");
    expect_equal(opened_ours, message, length, "lsl_open, message");

    /* Sealed by the library, opened here. */
    expect(lsl_seal(sealed, sizeof sealed, &sealed_length, message, length, recipients, count, shared_key) == LSL_OK,
           "lsl_seal");
    expect(reference_open(opened_theirs, &length_theirs, sealed, sealed_length, keypair, shared_key),
           "a message of lsl_seal did not open by the format");
    expect(length_theirs == length, "opened by the format, length");
    expect_equal(opened_theirs, message, length, "opened by the format, message");

    /* Changed: a bit anywhere, a bit in the first 64 bytes, a cut, or
     * bytes added. Whatever it is, the two agree on whether the message
     * opens, and a changed message does not. */
    for (uint32_t i = 0; i < changes; i++) {
        size_t changed_length = sealed_length;
        size_t at = 0;
        uint8_t bit = 0;
        const uint32_t kind = draw_below(4);
        if (kind == 0) {
            at = draw_below((uint32_t)sealed_length);
            bit = (uint8_t)(1u << draw_below(8));
        } else if (kind == 1) {
            at = draw_below(64);
            bit = (uint8_t)(1u << draw_below(8));
        } else if (kind == 2) {
            changed_length = draw_below((uint32_t)sealed_length);
        } else {
            changed_length = sealed_length + 1 + draw_below(32);
            draw(sealed + sealed_length, changed_length - sealed_length);
        }
        sealed[at] ^= bit;
        const bool opens_ours = lsl_open(opened_ours, sizeof opened_ours, &length_ours, sealed, changed_length,
                                         keypair, shared_key) == LSL_OK;
        const bool opens_theirs = reference_open(opened_theirs, &length_theirs, sealed, changed_length, keypair,
                                                 shared_key);
        sealed[at] ^= bit;
        expect(opens_ours == opens_theirs, "the library and the format disagree on a changed message");
        expect(!opens_ours, "lsl_open opened a changed message");
        expect(length_ours == 0, "lsl_open gave a length for a message it refused");
    }
}

static void compare_sealed(void) {
    uint8_t secret[LSL_SECRET_KEY_BYTES], shared_key[LSL_SHARED_KEY_BYTES];
    draw(secret, sizeof secret);
    draw(shared_key, sizeof shared_key);
    lsl_keypair_expand(&pair, secret);
    lsl_keypair_public_key(&pair, pair_public);

    /* With a shared key alone a message costs no KEM, so there are many
     * of them and many changes of each; with a recipient, a few. */
    const uint32_t with_shared = 150 * rounds, with_recipient = 6 * rounds;
    for (uint32_t i = 0; i < with_shared; i++) {
        compare_sealed_with(NULL, NULL, shared_key, 40);
    }
    for (uint32_t i = 0; i < with_recipient; i++) {
        compare_sealed_with(&pair, pair_public, i % 2 == 0 ? NULL : shared_key, 3);
    }
    printf("sealed messages: %u with a shared key, 40 changes of each; %u to a recipient, 3 changes of each\n",
           with_shared, with_recipient);
}

int main(int argc, char **argv) {
    const char *seed = argc > 1 ? argv[1] : "1";
    if (argc > 2) {
        rounds = (uint32_t)strtoul(argv[2], NULL, 10);
    }
    if (argc > 3 || rounds == 0 || rounds > 100000) {
        printf("Usage: %s [SEED [ROUNDS]]\n", argv[0]);
        return 2;
    }
    lsl_keccak_start(&inputs, LSL_SHAKE256_RATE);
    lsl_keccak_absorb(&inputs, "lightseal oracle ", 17);
    lsl_keccak_absorb(&inputs, seed, strlen(seed));
    lsl_shake_finish(&inputs);
    printf("seed %s, rounds %u\n", seed, rounds);

    compare_hashes();
    compare_aead();
    compare_x448();
    compare_mlkem("ML-KEM-768", false);
    compare_mlkem("ML-KEM-1024", true);
    compare_kem();
    compare_sealed();

    if (failures != 0) {
        printf("RESULT: FAIL (%u differences; run again with seed %s)\n", failures, seed);
        return 1;
    }
    printf("RESULT: PASS\n");
    return 0;
}

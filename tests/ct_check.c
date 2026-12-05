/*
 * ct_check: the check of the rule that no branch and no memory address in
 * the library depends on a secret (docs/design.md, P4; docs/testing.md).
 *
 * Every secret that goes into a call is marked first: secret keys, seeds,
 * shared keys, the messages. A tool that follows marked bytes through the
 * computation then stops the program at the first branch or address made
 * from one. Two tools read the same marks (src/ct.h):
 *
 *   - clang's MemorySanitizer: ./configure ctcheck && ninja test
 *   - valgrind's memcheck, on machine code compiled as the release build
 *     compiles it: ./configure ctgrind && ninja test
 *
 * ci/ct-check.sh runs both at every optimization level, with the third
 * check, ci/ct-trace.sh, which needs no marks.
 *
 * The program also looks at what comes out of each call. What the format
 * publishes (public keys, ciphertexts, sealed messages) must come out
 * with no mark, which shows that the library's own marks cover it; what
 * stays secret (shared secrets, opened messages) must come out with every
 * byte marked, which shows that the tool followed the secret all the way
 * through. Then the results are compared, as in any test.
 *
 * Usage: ct_check          the check: exits 0 and prints RESULT: PASS
 *        ct_check branch   branches on a secret, on purpose
 *        ct_check index    reads a table at a secret index, on purpose
 *
 * The last two are how the check is checked: the tool must stop each of
 * them with a report, and the build fails if it does not.
 */

#include <stdio.h>
#include <string.h>

#include <lightseal/lightseal.h>

#include "chacha20poly1305.h"
#include "ct.h"
#include "frodo.h"
#include "hybrid.h"
#include "keccak.h"
#include "mlkem.h"
#include "x448.h"

/* --- The marks, read back --- */

#if defined(LSL_CT_CHECK_MSAN)

/* Whether a byte has a mark. */
static bool marked(const uint8_t *byte) {
    return __msan_test_shadow(byte, 1) != -1;
}

#elif defined(LSL_CT_CHECK_VALGRIND)

static bool marked(const uint8_t *byte) {
    uint8_t bits = 0;
    (void)VALGRIND_GET_VBITS(byte, &bits, 1);
    return bits != 0;
}

#else
#error "ct_check is built with LSL_CT_CHECK_MSAN or LSL_CT_CHECK_VALGRIND (docs/testing.md)"
#endif

static uint32_t failures;

static void expect(bool holds, const char *what) {
    if (!holds) {
        failures++;
        printf("FAIL: %s\n", what);
    }
}

/* How many of the bytes have a mark. */
static size_t marks(const void *bytes, size_t length) {
    size_t count = 0;
    for (size_t i = 0; i < length; i++) {
        count += marked((const uint8_t *)bytes + i) ? 1 : 0;
    }
    return count;
}

static void expect_public(const void *bytes, size_t length, const char *what) {
    const size_t count = marks(bytes, length);
    if (count != 0) {
        failures++;
        printf("FAIL: %s: %zu of %zu bytes came out marked secret\n", what, count, length);
    }
}

static void expect_secret(const void *bytes, size_t length, const char *what) {
    const size_t count = marks(bytes, length);
    if (count != length) {
        failures++;
        printf("FAIL: %s: only %zu of %zu bytes came out marked secret\n", what, count, length);
    }
}

/* Whether two secrets are equal, which the test may know: it compares
 * copies whose marks were taken off. */
static bool same(const void *a, const void *b, size_t length) {
    static uint8_t copy_a[70000], copy_b[70000];
    if (length > sizeof copy_a) {
        return false;
    }
    memcpy(copy_a, a, length);
    memcpy(copy_b, b, length);
    lsl_ct_public(copy_a, length);
    lsl_ct_public(copy_b, length);
    return memcmp(copy_a, copy_b, length) == 0;
}

/* Bytes that are the same in every run: SHAKE256 of a name. They are
 * public until something marks them. */
static void bytes(void *out, size_t length, const char *name) {
    lsl_keccak sponge;
    lsl_keccak_start(&sponge, LSL_SHAKE256_RATE);
    lsl_keccak_absorb(&sponge, "lightseal ct_check ", 19);
    lsl_keccak_absorb(&sponge, name, strlen(name));
    lsl_shake_finish(&sponge);
    lsl_keccak_squeeze(&sponge, out, length);
}

static void secret_bytes(void *out, size_t length, const char *name) {
    bytes(out, length, name);
    lsl_ct_secret(out, length);
}

/* --- The cipher and the curve --- */

static uint8_t plain[70000], sealed[70000], opened[70000];

static void check_aead(void) {
    static const size_t lengths[] = { 0, 1, 63, 64, 65, 1000, 70000 };
    uint8_t key[32], nonce[12], aad[20], tag[16];
    bytes(nonce, sizeof nonce, "aead nonce");
    bytes(aad, sizeof aad, "aead data");
    for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
        const size_t length = lengths[i];
        secret_bytes(key, sizeof key, "aead key");
        secret_bytes(plain, length, "aead message");

        expect(lsl_aead_seal(key, nonce, aad, sizeof aad, plain, length, sealed, tag), "lsl_aead_seal");
        expect_public(sealed, length, "sealed bytes");
        expect_public(tag, sizeof tag, "tag");

        expect(lsl_aead_open(key, nonce, aad, sizeof aad, sealed, length, tag, opened), "lsl_aead_open");
        expect_secret(opened, length, "opened bytes");
        expect(same(opened, plain, length), "lsl_aead_open gives the message");

        /* A wrong tag: refused, which the caller is told, and nothing of
         * the message is left. */
        tag[5] ^= 0x10;
        expect(!lsl_aead_open(key, nonce, aad, sizeof aad, sealed, length, tag, opened), "a wrong tag is refused");
        expect_public(opened, length, "what a refused message leaves");
    }
}

static void check_x448(void) {
    uint8_t scalar[LSL_X448_BYTES], other_scalar[LSL_X448_BYTES], point[LSL_X448_BYTES];
    uint8_t public_key[LSL_X448_BYTES], shared[LSL_X448_BYTES], shared_other[LSL_X448_BYTES];
    secret_bytes(scalar, sizeof scalar, "x448 scalar");
    secret_bytes(other_scalar, sizeof other_scalar, "x448 other scalar");

    /* A public key is made from a secret; the one who made it publishes
     * it, as lsl_keypair_expand does. */
    lsl_x448_base(public_key, scalar);
    expect_secret(public_key, sizeof public_key, "x448 public key before it is published");
    lsl_ct_public(public_key, sizeof public_key);
    lsl_x448_base(point, other_scalar);
    lsl_ct_public(point, sizeof point);

    /* Whether the value is all zeros is public, and the function says
     * so: branching on what it returns is no leak. The value is not. */
    expect(lsl_x448(shared, scalar, point), "x448: an ordinary point is not refused");
    expect(lsl_x448(shared_other, other_scalar, public_key), "x448: nor is the other side's");
    expect_secret(shared, sizeof shared, "x448 shared value");
    expect(same(shared, shared_other, sizeof shared), "x448: both sides get one value");

    /* A point of small order gives zeros for every scalar, with no
     * branch on the way, and the function says that it did. */
    memset(point, 0, sizeof point);
    expect(!lsl_x448(shared, scalar, point), "x448: a point of small order is refused");
    uint8_t zeros[LSL_X448_BYTES] = { 0 };
    expect(same(shared, zeros, sizeof shared), "x448: a point of small order gives zeros");
}

/* --- The two KEMs --- */

static void check_mlkem(bool large) {
    const size_t public_length = large ? LSL_MLKEM1024_PUBLIC_KEY_BYTES : LSL_MLKEM768_PUBLIC_KEY_BYTES;
    const size_t secret_length = large ? LSL_MLKEM1024_SECRET_KEY_BYTES : LSL_MLKEM768_SECRET_KEY_BYTES;
    const size_t ciphertext_length = large ? LSL_MLKEM1024_CIPHERTEXT_BYTES : LSL_MLKEM768_CIPHERTEXT_BYTES;
    const size_t pke_length = secret_length - public_length - 64;
    uint8_t seed[64], m[32];
    uint8_t public_key[LSL_MLKEM1024_PUBLIC_KEY_BYTES], secret_key[LSL_MLKEM1024_SECRET_KEY_BYTES];
    uint8_t ciphertext[LSL_MLKEM1024_CIPHERTEXT_BYTES], shared[32], decapsulated[32];
    secret_bytes(seed, sizeof seed, large ? "mlkem1024 seed" : "mlkem768 seed");
    secret_bytes(m, sizeof m, large ? "mlkem1024 m" : "mlkem768 m");

    if (large) {
        lsl_mlkem1024_keygen(public_key, secret_key, seed);
    } else {
        lsl_mlkem768_keygen(public_key, secret_key, seed);
    }
    /* The decapsulation key: the secret vector, then the public key and
     * its hash, then z. */
    expect_public(public_key, public_length, "ML-KEM encapsulation key");
    expect_secret(secret_key, pke_length, "ML-KEM decapsulation key, the secret vector");
    expect_public(secret_key + pke_length, public_length + 32, "ML-KEM decapsulation key, the public part");
    expect_secret(secret_key + secret_length - 32, 32, "ML-KEM decapsulation key, z");

    const bool made = large ? lsl_mlkem1024_encapsulate(ciphertext, shared, public_key, m)
                            : lsl_mlkem768_encapsulate(ciphertext, shared, public_key, m);
    expect(made, "ML-KEM encapsulation");
    expect_public(ciphertext, ciphertext_length, "ML-KEM ciphertext");
    expect_secret(shared, sizeof shared, "ML-KEM shared secret");

    bool opens = large ? lsl_mlkem1024_decapsulate(decapsulated, secret_key, ciphertext)
                       : lsl_mlkem768_decapsulate(decapsulated, secret_key, ciphertext);
    expect(opens, "ML-KEM decapsulation");
    expect_secret(decapsulated, sizeof decapsulated, "ML-KEM decapsulated secret");
    expect(same(decapsulated, shared, 32), "ML-KEM: both sides get one secret");

    /* A changed ciphertext takes the other way through decapsulation,
     * which must be the same way to the tool: whether a ciphertext was
     * rejected is a secret. */
    ciphertext[7] ^= 0x20;
    opens = large ? lsl_mlkem1024_decapsulate(decapsulated, secret_key, ciphertext)
                  : lsl_mlkem768_decapsulate(decapsulated, secret_key, ciphertext);
    expect(opens, "ML-KEM decapsulation of a changed ciphertext");
    expect_secret(decapsulated, sizeof decapsulated, "ML-KEM secret of a changed ciphertext");
    expect(!same(decapsulated, shared, 32), "ML-KEM: a changed ciphertext gives another secret");
}

static uint8_t frodo_public[LSL_FRODO1344_PUBLIC_KEY_BYTES], frodo_secret[LSL_FRODO1344_SECRET_KEY_BYTES];
static uint8_t frodo_ciphertext[LSL_FRODO1344_CIPHERTEXT_BYTES];

static void check_frodo(bool large) {
    const size_t public_length = large ? LSL_FRODO1344_PUBLIC_KEY_BYTES : LSL_FRODO976_PUBLIC_KEY_BYTES;
    const size_t secret_length = large ? LSL_FRODO1344_SECRET_KEY_BYTES : LSL_FRODO976_SECRET_KEY_BYTES;
    const size_t ciphertext_length = large ? LSL_FRODO1344_CIPHERTEXT_BYTES : LSL_FRODO976_CIPHERTEXT_BYTES;
    const size_t sec = large ? 32 : 24;
    uint8_t keygen_seed[LSL_FRODO1344_KEYGEN_SEED_BYTES], encaps_seed[LSL_FRODO1344_ENCAPS_SEED_BYTES];
    uint8_t shared[32], decapsulated[32];
    secret_bytes(keygen_seed, sizeof keygen_seed, large ? "frodo1344 seed" : "frodo976 seed");
    secret_bytes(encaps_seed, sizeof encaps_seed, large ? "frodo1344 u" : "frodo976 u");

    if (large) {
        lsl_frodo1344_keygen(frodo_public, frodo_secret, keygen_seed);
    } else {
        lsl_frodo976_keygen(frodo_public, frodo_secret, keygen_seed);
    }
    /* The secret key: s, the public key, the matrix S, and the hash of
     * the public key. */
    const size_t matrix_length = secret_length - sec - public_length - sec;
    expect_public(frodo_public, public_length, "FrodoKEM public key");
    expect_secret(frodo_secret, sec, "FrodoKEM secret key, s");
    expect_public(frodo_secret + sec, public_length, "FrodoKEM secret key, the public key in it");
    expect_public(frodo_secret + secret_length - sec, sec, "FrodoKEM secret key, the hash of the public key");
    expect_secret(frodo_secret + sec + public_length, matrix_length, "FrodoKEM secret key, the matrix S");

    if (large) {
        lsl_frodo1344_encapsulate(frodo_ciphertext, shared, frodo_public, encaps_seed);
    } else {
        lsl_frodo976_encapsulate(frodo_ciphertext, shared, frodo_public, encaps_seed);
    }
    expect_public(frodo_ciphertext, ciphertext_length, "FrodoKEM ciphertext");
    expect_secret(shared, sec, "FrodoKEM shared secret");

    if (large) {
        lsl_frodo1344_decapsulate(decapsulated, frodo_secret, frodo_ciphertext);
    } else {
        lsl_frodo976_decapsulate(decapsulated, frodo_secret, frodo_ciphertext);
    }
    expect_secret(decapsulated, sec, "FrodoKEM decapsulated secret");
    expect(same(decapsulated, shared, sec), "FrodoKEM: both sides get one secret");

    /* Changed in the first matrix, in the second, and in the salt. */
    static const size_t from_end[3] = { 3000, 100, 5 };
    for (uint32_t i = 0; i < 3; i++) {
        const size_t at = ciphertext_length - from_end[i];
        frodo_ciphertext[at] ^= 0x01;
        if (large) {
            lsl_frodo1344_decapsulate(decapsulated, frodo_secret, frodo_ciphertext);
        } else {
            lsl_frodo976_decapsulate(decapsulated, frodo_secret, frodo_ciphertext);
        }
        frodo_ciphertext[at] ^= 0x01;
        expect_secret(decapsulated, sec, "FrodoKEM secret of a changed ciphertext");
        expect(!same(decapsulated, shared, sec), "FrodoKEM: a changed ciphertext gives another secret");
    }
}

/* --- The library's own KEM, and sealed messages --- */

static lsl_keypair alice, bob;
static uint8_t alice_public[LSL_PUBLIC_KEY_BYTES], bob_public[LSL_PUBLIC_KEY_BYTES];
static uint8_t kem_ciphertext[LSL_KEM_CIPHERTEXT_BYTES];

static void check_kem(void) {
    uint8_t secret[LSL_SECRET_KEY_BYTES], seed[LSL_KEM_ENCAPS_SEED_BYTES];
    uint8_t shared[LSL_KEM_SHARED_SECRET_BYTES], decapsulated[LSL_KEM_SHARED_SECRET_BYTES];

    /* A key from the kernel comes marked: random.c marks what it draws. */
    expect(lsl_secret_key_generate(secret) == LSL_OK, "lsl_secret_key_generate");
    expect_secret(secret, sizeof secret, "a generated secret key");
    lsl_keypair_expand(&bob, secret);
    lsl_keypair_public_key(&bob, bob_public);
    expect_public(bob_public, sizeof bob_public, "the public key of a generated key");

    secret_bytes(secret, sizeof secret, "alice");
    lsl_keypair_expand(&alice, secret);
    lsl_keypair_public_key(&alice, alice_public);
    expect_public(alice_public, sizeof alice_public, "public key");
    expect_secret(alice.x448_secret, sizeof alice.x448_secret, "the key pair's X448 scalar");
    expect_public(alice.x448_public, sizeof alice.x448_public, "the key pair's X448 public key");
    expect(lsl_public_key_check(alice_public) == LSL_OK, "lsl_public_key_check");

    secret_bytes(seed, sizeof seed, "kem seed");
    expect(lsl_kem_encapsulate_seeded(kem_ciphertext, shared, alice_public, seed), "lsl_kem_encapsulate_seeded");
    expect_public(kem_ciphertext, sizeof kem_ciphertext, "KEM 1 ciphertext");
    expect_secret(shared, sizeof shared, "KEM 1 shared secret");
    expect(lsl_kem_decapsulate(decapsulated, &alice, kem_ciphertext) == LSL_OK, "lsl_kem_decapsulate");
    expect_secret(decapsulated, sizeof decapsulated, "KEM 1 decapsulated secret");
    expect(same(decapsulated, shared, sizeof shared), "KEM 1: both sides get one secret");

    /* With the kernel's bytes. */
    expect(lsl_kem_encapsulate(kem_ciphertext, shared, alice_public) == LSL_OK, "lsl_kem_encapsulate");
    expect_public(kem_ciphertext, sizeof kem_ciphertext, "KEM 1 ciphertext, kernel's bytes");
    expect_secret(shared, sizeof shared, "KEM 1 shared secret, kernel's bytes");
    expect(lsl_kem_decapsulate(decapsulated, &alice, kem_ciphertext) == LSL_OK, "lsl_kem_decapsulate");
    expect(same(decapsulated, shared, sizeof shared), "KEM 1: both sides get one secret, kernel's bytes");

    /* Changed in each of its three parts, and for a key pair that it was
     * not made for. */
    static const size_t at[3] = { 100, LSL_CIPHERTEXT_FRODO_OFFSET + 9000, LSL_CIPHERTEXT_X448_OFFSET + 3 };
    for (uint32_t i = 0; i < 3; i++) {
        kem_ciphertext[at[i]] ^= 0x40;
        expect(lsl_kem_decapsulate(decapsulated, &alice, kem_ciphertext) == LSL_OK, "lsl_kem_decapsulate, changed");
        kem_ciphertext[at[i]] ^= 0x40;
        expect_secret(decapsulated, sizeof decapsulated, "KEM 1 secret of a changed ciphertext");
        expect(!same(decapsulated, shared, sizeof shared), "KEM 1: a changed ciphertext gives another secret");
    }
    expect(lsl_kem_decapsulate(decapsulated, &bob, kem_ciphertext) == LSL_OK, "lsl_kem_decapsulate, other key");
    expect(!same(decapsulated, shared, sizeof shared), "KEM 1: another key pair gets another secret");
}

static uint8_t message[70000], message_sealed[LSL_HEADER_BYTES(2) + 70000 + 2 * LSL_CHUNK_OVERHEAD];
static uint8_t message_opened[70000];

static void check_sealed(void) {
    static const size_t lengths[] = { 0, 300, 70000 };
    uint8_t shared_key[LSL_SHARED_KEY_BYTES], other_key[LSL_SHARED_KEY_BYTES];
    const uint8_t *to_alice[1] = { alice_public };
    const uint8_t *to_both[2] = { bob_public, alice_public };
    secret_bytes(shared_key, sizeof shared_key, "shared key");
    expect(lsl_shared_key_generate(other_key) == LSL_OK, "lsl_shared_key_generate");
    expect_secret(other_key, sizeof other_key, "a generated shared key");

    static const struct {
        const char *name;
        uint32_t recipients; /* 0, 1: alice, 2: bob and then alice */
        bool shared;
    } cases[] = {
        { "a shared key", 0, true },
        { "a recipient", 1, false },
        { "a recipient and a shared key", 1, true },
        { "two recipients", 2, false },
    };
    for (size_t c = 0; c < sizeof cases / sizeof cases[0]; c++) {
        const uint8_t *const *recipients = cases[c].recipients == 2 ? to_both : to_alice;
        const lsl_keypair *keypair = cases[c].recipients > 0 ? &alice : nullptr;
        const uint8_t *key = cases[c].shared ? shared_key : nullptr;
        for (size_t l = 0; l < sizeof lengths / sizeof lengths[0]; l++) {
            const size_t length = lengths[l];
            size_t sealed_length = 0, opened_length = 0;
            secret_bytes(message, length, "message");

            expect(lsl_seal(message_sealed, sizeof message_sealed, &sealed_length, message, length, recipients,
                            cases[c].recipients, key) == LSL_OK,
                   cases[c].name);
            expect(sealed_length == lsl_sealed_bytes(length, cases[c].recipients), "the sealed length");
            expect_public(message_sealed, sealed_length, "a sealed message");

            expect(lsl_open(message_opened, sizeof message_opened, &opened_length, message_sealed, sealed_length,
                            keypair, key) == LSL_OK,
                   "lsl_open");
            expect(opened_length == length, "the opened length");
            expect_secret(message_opened, length, "an opened message");
            expect(same(message_opened, message, length), "lsl_open gives the message");

            /* Each way of not opening, which the caller is told: a byte of
             * the last chunk changed, a byte of the header's tag, another
             * shared key, and a key pair that it was not sealed to. */
            message_sealed[sealed_length - 1] ^= 1;
            expect(lsl_open(message_opened, sizeof message_opened, &opened_length, message_sealed, sealed_length,
                            keypair, key) == LSL_ERROR_AUTHENTICATION,
                   "a changed chunk is refused");
            expect_public(message_opened, length, "what a refused message leaves");
            message_sealed[sealed_length - 1] ^= 1;
            const size_t tag_at = LSL_HEADER_BYTES(cases[c].recipients) - 1;
            message_sealed[tag_at] ^= 1;
            expect(lsl_open(message_opened, sizeof message_opened, &opened_length, message_sealed, sealed_length,
                            keypair, key) == LSL_ERROR_AUTHENTICATION,
                   "a changed header is refused");
            message_sealed[tag_at] ^= 1;
            if (cases[c].shared) {
                expect(lsl_open(message_opened, sizeof message_opened, &opened_length, message_sealed,
                                sealed_length, keypair, other_key) == LSL_ERROR_AUTHENTICATION,
                       "another shared key is refused");
            }
            if (cases[c].recipients == 1) {
                expect(lsl_open(message_opened, sizeof message_opened, &opened_length, message_sealed,
                                sealed_length, &bob, key) == LSL_ERROR_NOT_RECIPIENT,
                       "another key pair is no recipient");
            }
        }
    }
}

/* --- What the tool must stop --- */

[[gnu::noinline]] static void say(const char *what) {
    puts(what);
}

static int leak(bool by_index) {
    /* A table that is filled when the program runs, so that no compiler
     * makes arithmetic of reading it. */
    static uint8_t table[256];
    uint8_t secret[32];
    bytes(table, sizeof table, "table");
    secret_bytes(secret, sizeof secret, "leak");
    if (by_index) {
        uint8_t entry = table[secret[0]];
        lsl_ct_public(&entry, sizeof entry);
        printf("the table's entry is %u\n", entry);
    } else if ((secret[0] & 1) != 0) {
        /* Two calls on one side and one on the other, so that no compiler
         * makes the branch a choice between two strings. */
        say("the secret is odd,");
        say("and the branch on it was taken");
    } else {
        say("the secret is even");
    }
    printf("RESULT: the tool let a secret through\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "branch") == 0) {
        return leak(false);
    }
    if (argc == 2 && strcmp(argv[1], "index") == 0) {
        return leak(true);
    }
    if (argc != 1) {
        printf("Usage: %s [branch|index]\n", argv[0]);
        return 2;
    }
    check_aead();
    check_x448();
    check_mlkem(false);
    check_mlkem(true);
    check_frodo(false);
    check_frodo(true);
    check_kem();
    check_sealed();
    if (failures != 0) {
        printf("RESULT: FAIL (%u)\n", failures);
        return 1;
    }
    printf("RESULT: PASS\n");
    return 0;
}

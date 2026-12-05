/*
 * ct_trace: one call of the library, on secrets that a digit chooses, for
 * ci/ct-trace.sh (docs/testing.md).
 *
 * The script runs this program under an emulator that records every
 * block of machine code a program executes, once for each of several
 * digits, and compares the records. They must be the same: whatever the
 * secrets are, the processor executes the same instructions in the same
 * order, and only the bytes they work on differ. A branch on a secret
 * that a compiler put where the source has none shows there, in the code
 * that is shipped, which the checks of tests/ct_check.c do not see.
 *
 * Usage: ct_trace OPERATION DIGIT
 *
 * Everything that is public in an operation is the same for every digit:
 * lengths, public keys, and the key pair where the code may branch on its
 * public part. Everything secret is SHAKE256 of the operation's name and
 * the digit. An odd digit also changes one bit of the ciphertext that a
 * decapsulation is given, so half of the digits take the way of a
 * rejected ciphertext, which must be the way of a good one.
 *
 * This file keeps the rule it checks. The whole program is recorded, so
 * nothing here may branch on the digit either, or on anything made from
 * it: no comparison of results, no early return. It checks only what a
 * call returns when that is public. Whether the calls compute the right
 * bytes is what the suites are for.
 *
 * ML-KEM's key generation is not here, nor lsl_keypair_expand, which
 * calls it: it draws its matrix by rejection from rho, which is public
 * and different for every key, so two keys never give one record.
 * tests/ct_check.c covers it.
 *
 * The operation "leak" branches on the digit, on purpose: its records
 * must differ, and the script fails if they do not.
 */

#include <lightseal/lightseal.h>

#include "chacha20poly1305.h"
#include "frodo.h"
#include "hybrid.h"
#include "keccak.h"
#include "mlkem.h"
#include "seal.h"
#include "x448.h"

#define MESSAGE_BYTES 70000

static size_t length_of(const char *text) {
    size_t length = 0;
    while (text[length] != '\0') {
        length++;
    }
    return length;
}

static bool same_text(const char *a, const char *b) {
    size_t i = 0;
    while (a[i] != '\0' && a[i] == b[i]) {
        i++;
    }
    return a[i] == b[i];
}

/* SHAKE256("lightseal ct_trace" || name || 0 || tag): the same bytes in
 * every run with that name and tag. */
static void derive(void *out, size_t length, const char *name, uint8_t tag) {
    static const uint8_t zero = 0;
    lsl_keccak sponge;
    lsl_keccak_start(&sponge, LSL_SHAKE256_RATE);
    lsl_keccak_absorb(&sponge, "lightseal ct_trace", 18);
    lsl_keccak_absorb(&sponge, name, length_of(name));
    lsl_keccak_absorb(&sponge, &zero, 1);
    lsl_keccak_absorb(&sponge, &tag, 1);
    lsl_shake_finish(&sponge);
    lsl_keccak_squeeze(&sponge, out, length);
}

/* What is public: the same for every digit. */
static void fixed(void *out, size_t length, const char *name) {
    derive(out, length, name, 0xff);
}

/* An lsl_random_function over a sponge that derive-like bytes come from. */
static bool next_bytes(void *context, uint8_t *buffer, size_t length) {
    lsl_keccak_squeeze(context, buffer, length);
    return true;
}

static uint8_t message[MESSAGE_BYTES], sealed[LSL_HEADER_BYTES(1) + MESSAGE_BYTES + 2 * LSL_CHUNK_OVERHEAD];
static uint8_t opened[MESSAGE_BYTES];
static lsl_keypair pair;
static uint8_t public_key[LSL_PUBLIC_KEY_BYTES];
static uint8_t kem_ciphertext[LSL_KEM_CIPHERTEXT_BYTES];
static uint8_t frodo_public[LSL_FRODO1344_PUBLIC_KEY_BYTES], frodo_secret[LSL_FRODO1344_SECRET_KEY_BYTES];
static uint8_t frodo_ciphertext[LSL_FRODO1344_CIPHERTEXT_BYTES];

/* The cipher: a key and 1000 bytes sealed, and opened again. */
static int aead(uint8_t digit) {
    uint8_t key[32], nonce[12], aad[16], tag[16];
    derive(key, sizeof key, "aead key", digit);
    derive(message, 1000, "aead message", digit);
    fixed(nonce, sizeof nonce, "aead nonce");
    fixed(aad, sizeof aad, "aead data");
    if (!lsl_aead_seal(key, nonce, aad, sizeof aad, message, 1000, sealed, tag)) {
        return 3;
    }
    return lsl_aead_open(key, nonce, aad, sizeof aad, sealed, 1000, tag, opened) ? 0 : 3;
}

/* A scalar's public key, and its shared value with a point. */
static int x448(uint8_t digit) {
    uint8_t scalar[LSL_X448_BYTES], point[LSL_X448_BYTES], out[LSL_X448_BYTES];
    derive(scalar, sizeof scalar, "x448 scalar", digit);
    fixed(point, sizeof point, "x448 point");
    lsl_x448_base(out, scalar);
    return lsl_x448(out, scalar, point) ? 0 : 3;
}

/* ML-KEM-1024 with the key pair of a fixed seed: a ciphertext for the
 * digit's 32 bytes, changed in a bit when the digit is odd, decapsulated. */
static int mlkem(uint8_t digit) {
    uint8_t seed[64], m[32], shared[32];
    static uint8_t encapsulation_key[LSL_MLKEM1024_PUBLIC_KEY_BYTES];
    static uint8_t decapsulation_key[LSL_MLKEM1024_SECRET_KEY_BYTES];
    static uint8_t ciphertext[LSL_MLKEM1024_CIPHERTEXT_BYTES];
    fixed(seed, sizeof seed, "mlkem seed");
    derive(m, sizeof m, "mlkem m", digit);
    lsl_mlkem1024_keygen(encapsulation_key, decapsulation_key, seed);
    if (!lsl_mlkem1024_encapsulate(ciphertext, shared, encapsulation_key, m)) {
        return 3;
    }
    ciphertext[700] ^= (uint8_t)(digit & 1);
    return lsl_mlkem1024_decapsulate(shared, decapsulation_key, ciphertext) ? 0 : 3;
}

/* FrodoKEM-1344, all of it from the digit: FrodoKEM branches on nothing
 * of a key, so the key pair is the digit's too. */
static int frodo(uint8_t digit) {
    uint8_t keygen_seed[LSL_FRODO1344_KEYGEN_SEED_BYTES], encaps_seed[LSL_FRODO1344_ENCAPS_SEED_BYTES];
    uint8_t shared[LSL_FRODO1344_SHARED_SECRET_BYTES];
    derive(keygen_seed, sizeof keygen_seed, "frodo seed", digit);
    derive(encaps_seed, sizeof encaps_seed, "frodo u", digit);
    lsl_frodo1344_keygen(frodo_public, frodo_secret, keygen_seed);
    lsl_frodo1344_encapsulate(frodo_ciphertext, shared, frodo_public, encaps_seed);
    frodo_ciphertext[9000] ^= (uint8_t)(digit & 1);
    lsl_frodo1344_decapsulate(shared, frodo_secret, frodo_ciphertext);
    return 0;
}

/* The key pair of a fixed secret key: ML-KEM's part makes the record
 * depend on the key, so every digit gets the same one. */
static void fixed_keypair(void) {
    uint8_t secret[LSL_SECRET_KEY_BYTES];
    fixed(secret, sizeof secret, "secret key");
    lsl_keypair_expand(&pair, secret);
    lsl_keypair_public_key(&pair, public_key);
}

/* KEM 1: a ciphertext for the digit's 184 bytes, decapsulated; an odd
 * digit changes a bit in one of its parts first. */
static int kem(uint8_t digit) {
    /* A place in ML-KEM's part, two in FrodoKEM's, one in X448's. */
    static const uint32_t places[4] = { 9, LSL_CIPHERTEXT_FRODO_OFFSET + 4000, LSL_CIPHERTEXT_FRODO_OFFSET + 21690,
                                        LSL_CIPHERTEXT_X448_OFFSET + 31 };
    uint8_t seed[LSL_KEM_ENCAPS_SEED_BYTES], shared[LSL_KEM_SHARED_SECRET_BYTES];
    fixed_keypair();
    derive(seed, sizeof seed, "kem seed", digit);
    if (!lsl_kem_encapsulate_seeded(kem_ciphertext, shared, public_key, seed)) {
        return 3;
    }
    kem_ciphertext[places[(digit >> 1) & 3]] ^= (uint8_t)((digit & 1) << 2);
    return lsl_kem_decapsulate(shared, &pair, kem_ciphertext) == LSL_OK ? 0 : 3;
}

/* A message of two chunks sealed to the fixed key pair and with a shared
 * key, and opened: the shared key, the message and every byte that
 * sealing draws are the digit's. */
static int seal(uint8_t digit) {
    uint8_t shared_key[LSL_SHARED_KEY_BYTES];
    const uint8_t *recipients[1] = { public_key };
    lsl_keccak source;
    lsl_stream stream;
    size_t opened_length = 0;
    fixed_keypair();
    derive(shared_key, sizeof shared_key, "shared key", digit);
    derive(message, sizeof message, "message", digit);
    lsl_keccak_start(&source, LSL_SHAKE256_RATE);
    lsl_keccak_absorb(&source, "lightseal ct_trace drawn", 24);
    lsl_keccak_absorb(&source, &digit, 1);
    lsl_shake_finish(&source);

    if (lsl_seal_start_with(&stream, sealed, sizeof sealed, recipients, 1, shared_key, next_bytes, &source) !=
        LSL_OK) {
        return 3;
    }
    uint8_t *chunk = sealed + LSL_HEADER_BYTES(1);
    if (lsl_seal_chunk(&stream, chunk, message, LSL_CHUNK_BYTES, false) != LSL_OK) {
        return 3;
    }
    chunk += LSL_CHUNK_BYTES + LSL_CHUNK_OVERHEAD;
    if (lsl_seal_chunk(&stream, chunk, message + LSL_CHUNK_BYTES, MESSAGE_BYTES - LSL_CHUNK_BYTES, true) != LSL_OK) {
        return 3;
    }
    return lsl_open(opened, sizeof opened, &opened_length, sealed, sizeof sealed, &pair, shared_key) == LSL_OK ? 0
                                                                                                                : 3;
}

/* What the script must see: a branch on the digit. */
static int leak(uint8_t digit) {
    static volatile uint32_t taken;
    if ((digit & 1) != 0) {
        taken = taken + 1;
        taken = taken + 2;
    }
    return 0;
}

int main(int argc, char **argv) {
    static const struct {
        const char *name;
        int (*run)(uint8_t digit);
    } operations[] = {
        { "aead", aead }, { "x448", x448 }, { "mlkem", mlkem }, { "frodo", frodo },
        { "kem", kem },   { "seal", seal },     { "leak", leak },
    };
    if (argc != 3 || argv[2][0] < '0' || argv[2][0] > '9' || argv[2][1] != '\0') {
        return 2;
    }
    const uint8_t digit = (uint8_t)(argv[2][0] - '0');
    for (size_t i = 0; i < sizeof operations / sizeof operations[0]; i++) {
        if (same_text(argv[1], operations[i].name)) {
            return operations[i].run(digit);
        }
    }
    return 2;
}

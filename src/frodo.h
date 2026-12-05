/*
 * frodo.h: FrodoKEM-976-SHAKE and FrodoKEM-1344-SHAKE, the key
 * encapsulation mechanism built on plain learning with errors: a lattice
 * with no ring or module structure. Internal to lightseal, which uses
 * one of them as the unstructured-lattice leg of its hybrid key
 * encapsulation (docs/design.md, D2).
 *
 * This is the standard variant of FrodoKEM, the one with a salt in every
 * ciphertext, which sets no limit on the ciphertexts made for one public
 * key; the ephemeral variant, eFrodoKEM, is not here. The algorithms are
 * those of draft-longa-cfrg-frodokem-03, and the outputs are checked
 * against the known answers that FrodoKEM's authors publish
 * (docs/testing.md).
 *
 * As in mlkem.h, these functions take their randomness as arguments and
 * draw none. None makes a system call or allocates. Each uses up to
 * 48 KiB of stack and wipes what it held of a secret before it returns.
 */

#ifndef LIGHTSEAL_FRODO_H
#define LIGHTSEAL_FRODO_H

#include <stddef.h>
#include <stdint.h>

/* The sizes of the draft's Table 6, in bytes. */
#define LSL_FRODO976_PUBLIC_KEY_BYTES     15632
#define LSL_FRODO976_SECRET_KEY_BYTES     31296
#define LSL_FRODO976_CIPHERTEXT_BYTES     15792
#define LSL_FRODO976_SHARED_SECRET_BYTES  24
#define LSL_FRODO1344_PUBLIC_KEY_BYTES    21520
#define LSL_FRODO1344_SECRET_KEY_BYTES    43088
#define LSL_FRODO1344_CIPHERTEXT_BYTES    21696
#define LSL_FRODO1344_SHARED_SECRET_BYTES 32

/* Key generation's randomness: the draft's s, then its seedSE, then its
 * z, of 24, 48 and 16 bytes for FrodoKEM-976, and 32, 64 and 16 for
 * FrodoKEM-1344. */
#define LSL_FRODO976_KEYGEN_SEED_BYTES  88
#define LSL_FRODO1344_KEYGEN_SEED_BYTES 112

/* Encapsulation's randomness: the draft's u, then its salt, of 24 and 48
 * bytes for FrodoKEM-976, and 32 and 64 for FrodoKEM-1344. */
#define LSL_FRODO976_ENCAPS_SEED_BYTES  72
#define LSL_FRODO1344_ENCAPS_SEED_BYTES 96

/*
 * Write the public key and the secret key that the seed gives:
 * KeyGenInternal(s, seedSE, z) of the draft's 7.1.1.
 *
 * The seed must be bytes that nobody else can guess, and it is all a key
 * pair is: the same seed gives the same keys again.
 */
void lsl_frodo976_keygen(uint8_t public_key[LSL_FRODO976_PUBLIC_KEY_BYTES],
                         uint8_t secret_key[LSL_FRODO976_SECRET_KEY_BYTES],
                         const uint8_t seed[LSL_FRODO976_KEYGEN_SEED_BYTES]);
void lsl_frodo1344_keygen(uint8_t public_key[LSL_FRODO1344_PUBLIC_KEY_BYTES],
                          uint8_t secret_key[LSL_FRODO1344_SECRET_KEY_BYTES],
                          const uint8_t seed[LSL_FRODO1344_KEYGEN_SEED_BYTES]);

/*
 * Write a ciphertext for public_key and the shared secret it carries: the
 * encapsulation of the draft's 7.2, with u and salt taken from the seed.
 *
 * The seed must be fresh bytes; its first part, u, must be bytes that
 * nobody else can guess, and the rest, the salt, is sent in the
 * ciphertext. Every string of the right length is a public key, so there
 * is nothing to check and no failure.
 */
void lsl_frodo976_encapsulate(uint8_t ciphertext[LSL_FRODO976_CIPHERTEXT_BYTES],
                              uint8_t shared_secret[LSL_FRODO976_SHARED_SECRET_BYTES],
                              const uint8_t public_key[LSL_FRODO976_PUBLIC_KEY_BYTES],
                              const uint8_t seed[LSL_FRODO976_ENCAPS_SEED_BYTES]);
void lsl_frodo1344_encapsulate(uint8_t ciphertext[LSL_FRODO1344_CIPHERTEXT_BYTES],
                               uint8_t shared_secret[LSL_FRODO1344_SHARED_SECRET_BYTES],
                               const uint8_t public_key[LSL_FRODO1344_PUBLIC_KEY_BYTES],
                               const uint8_t seed[LSL_FRODO1344_ENCAPS_SEED_BYTES]);

/*
 * Write the shared secret that ciphertext carries for secret_key: the
 * decapsulation of the draft's 7.3.
 *
 * As in ML-KEM, a ciphertext that was not made for this key gives no
 * error: it gives a shared secret that depends on the key and the
 * ciphertext and that no one else can compute, in the same time as a good
 * one.
 */
void lsl_frodo976_decapsulate(uint8_t shared_secret[LSL_FRODO976_SHARED_SECRET_BYTES],
                              const uint8_t secret_key[LSL_FRODO976_SECRET_KEY_BYTES],
                              const uint8_t ciphertext[LSL_FRODO976_CIPHERTEXT_BYTES]);
void lsl_frodo1344_decapsulate(uint8_t shared_secret[LSL_FRODO1344_SHARED_SECRET_BYTES],
                               const uint8_t secret_key[LSL_FRODO1344_SECRET_KEY_BYTES],
                               const uint8_t ciphertext[LSL_FRODO1344_CIPHERTEXT_BYTES]);

#endif /* LIGHTSEAL_FRODO_H */

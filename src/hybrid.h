/*
 * hybrid.h: lightseal's key encapsulation mechanism with its randomness
 * given, and where the parts of its keys and ciphertexts lie. Internal:
 * the public calls are in <lightseal/lightseal.h>.
 *
 * The mechanism is ML-KEM-1024, FrodoKEM-1344-SHAKE and X448 side by
 * side, each with its own key and its own part of the ciphertext, and one
 * hash over everything for the shared secret (docs/design.md, D3;
 * docs/format.md gives the bytes).
 */

#ifndef LIGHTSEAL_HYBRID_H
#define LIGHTSEAL_HYBRID_H

#include <lightseal/lightseal.h>

#include "frodo.h"
#include "mlkem.h"
#include "x448.h"

/* A public key: ML-KEM's, then FrodoKEM's, then X448's. */
#define LSL_PUBLIC_MLKEM_OFFSET 0
#define LSL_PUBLIC_FRODO_OFFSET LSL_MLKEM1024_PUBLIC_KEY_BYTES
#define LSL_PUBLIC_X448_OFFSET  (LSL_MLKEM1024_PUBLIC_KEY_BYTES + LSL_FRODO1344_PUBLIC_KEY_BYTES)

/* A ciphertext, in the same order. */
#define LSL_CIPHERTEXT_MLKEM_OFFSET 0
#define LSL_CIPHERTEXT_FRODO_OFFSET LSL_MLKEM1024_CIPHERTEXT_BYTES
#define LSL_CIPHERTEXT_X448_OFFSET  (LSL_MLKEM1024_CIPHERTEXT_BYTES + LSL_FRODO1344_CIPHERTEXT_BYTES)

static_assert(LSL_PUBLIC_X448_OFFSET + LSL_X448_BYTES == LSL_PUBLIC_KEY_BYTES);
static_assert(LSL_CIPHERTEXT_X448_OFFSET + LSL_X448_BYTES == LSL_KEM_CIPHERTEXT_BYTES);

/* What a secret key expands to: ML-KEM's d and z, FrodoKEM's s, seedSE
 * and z, and X448's scalar. */
#define LSL_KEYPAIR_SEED_BYTES \
    (LSL_MLKEM_KEYGEN_SEED_BYTES + LSL_FRODO1344_KEYGEN_SEED_BYTES + LSL_X448_BYTES)

static_assert(LSL_KEYPAIR_SEED_BYTES == 232);

/* Encapsulation's randomness: ML-KEM's m, FrodoKEM's u and salt, and the
 * scalar of the X448 key made for this ciphertext. */
#define LSL_KEM_ENCAPS_SEED_BYTES \
    (LSL_MLKEM_ENCAPS_SEED_BYTES + LSL_FRODO1344_ENCAPS_SEED_BYTES + LSL_X448_BYTES)

static_assert(LSL_KEM_ENCAPS_SEED_BYTES == 184);

/*
 * lsl_kem_encapsulate with its 184 random bytes given: the same seed and
 * public key always give the same ciphertext and secret. For the suites,
 * which check them byte for byte; a program calls lsl_kem_encapsulate.
 *
 * The seed must be fresh bytes that nobody else can guess. False, with
 * ciphertext and shared_secret wiped, when the public key fails
 * lsl_public_key_check: ML-KEM refuses its part, or X448 gives all zeros
 * for its part.
 */
[[nodiscard, gnu::nonnull]]
bool lsl_kem_encapsulate_seeded(uint8_t ciphertext[LSL_KEM_CIPHERTEXT_BYTES],
                                uint8_t shared_secret[LSL_KEM_SHARED_SECRET_BYTES],
                                const uint8_t public_key[LSL_PUBLIC_KEY_BYTES],
                                const uint8_t seed[LSL_KEM_ENCAPS_SEED_BYTES]);

#endif /* LIGHTSEAL_HYBRID_H */

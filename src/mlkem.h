/*
 * mlkem.h: ML-KEM-768 and ML-KEM-1024, the module-lattice key
 * encapsulation mechanism of FIPS 203. Internal to lightseal, which uses
 * one of them as the structured-lattice leg of its hybrid key
 * encapsulation (docs/design.md, D2).
 *
 * These are FIPS 203's "internal" functions: they take their randomness as
 * arguments and draw none, so the same inputs always give the same
 * outputs, which is what the test vectors check. lightseal's own key
 * generation and encapsulation give them fresh random bytes
 * (src/hybrid.c).
 *
 * None of these calls makes a system call or allocates. Each uses under
 * 16 KiB of stack and wipes what it held of a secret before it returns.
 */

#ifndef LIGHTSEAL_MLKEM_H
#define LIGHTSEAL_MLKEM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The sizes of FIPS 203's Table 3, in bytes. */
#define LSL_MLKEM768_PUBLIC_KEY_BYTES  1184
#define LSL_MLKEM768_SECRET_KEY_BYTES  2400
#define LSL_MLKEM768_CIPHERTEXT_BYTES  1088
#define LSL_MLKEM1024_PUBLIC_KEY_BYTES 1568
#define LSL_MLKEM1024_SECRET_KEY_BYTES 3168
#define LSL_MLKEM1024_CIPHERTEXT_BYTES 1568

/* The shared secret key, for both. */
#define LSL_MLKEM_SHARED_SECRET_BYTES 32

/* Key generation's randomness: FIPS 203's d, then its z, 32 bytes each. */
#define LSL_MLKEM_KEYGEN_SEED_BYTES 64

/* Encapsulation's randomness: FIPS 203's m. */
#define LSL_MLKEM_ENCAPS_SEED_BYTES 32

/*
 * Write the encapsulation key and the decapsulation key that the seed
 * gives: ML-KEM.KeyGen_internal(d, z) of FIPS 203, Algorithm 16, with d
 * the seed's first 32 bytes and z its last 32.
 *
 * The seed must be 64 bytes that nobody else can guess, and it is all a
 * key pair is: the same seed gives the same keys again.
 */
void lsl_mlkem768_keygen(uint8_t public_key[LSL_MLKEM768_PUBLIC_KEY_BYTES],
                         uint8_t secret_key[LSL_MLKEM768_SECRET_KEY_BYTES],
                         const uint8_t seed[LSL_MLKEM_KEYGEN_SEED_BYTES]);
void lsl_mlkem1024_keygen(uint8_t public_key[LSL_MLKEM1024_PUBLIC_KEY_BYTES],
                          uint8_t secret_key[LSL_MLKEM1024_SECRET_KEY_BYTES],
                          const uint8_t seed[LSL_MLKEM_KEYGEN_SEED_BYTES]);

/*
 * Check an encapsulation key received from elsewhere, as FIPS 203, 7.2
 * requires before it is used: true when every one of its coefficients is
 * below q (the modulus check). The length is the type's.
 */
[[nodiscard]] bool lsl_mlkem768_public_key_valid(const uint8_t public_key[LSL_MLKEM768_PUBLIC_KEY_BYTES]);
[[nodiscard]] bool lsl_mlkem1024_public_key_valid(const uint8_t public_key[LSL_MLKEM1024_PUBLIC_KEY_BYTES]);

/*
 * Write a ciphertext for public_key and the shared secret it carries:
 * ML-KEM.Encaps_internal(ek, m) of FIPS 203, Algorithm 17, with m the
 * seed.
 *
 * The seed must be 32 fresh bytes that nobody else can guess. False, with
 * nothing written, when the key fails lsl_mlkem768_public_key_valid.
 */
[[nodiscard]] bool lsl_mlkem768_encapsulate(uint8_t ciphertext[LSL_MLKEM768_CIPHERTEXT_BYTES],
                                            uint8_t shared_secret[LSL_MLKEM_SHARED_SECRET_BYTES],
                                            const uint8_t public_key[LSL_MLKEM768_PUBLIC_KEY_BYTES],
                                            const uint8_t seed[LSL_MLKEM_ENCAPS_SEED_BYTES]);
[[nodiscard]] bool lsl_mlkem1024_encapsulate(uint8_t ciphertext[LSL_MLKEM1024_CIPHERTEXT_BYTES],
                                             uint8_t shared_secret[LSL_MLKEM_SHARED_SECRET_BYTES],
                                             const uint8_t public_key[LSL_MLKEM1024_PUBLIC_KEY_BYTES],
                                             const uint8_t seed[LSL_MLKEM_ENCAPS_SEED_BYTES]);

/*
 * Write the shared secret that ciphertext carries for secret_key:
 * ML-KEM.Decaps_internal(dk, c) of FIPS 203, Algorithm 18.
 *
 * A ciphertext that was not made for this key gives no error: it gives a
 * shared secret that depends on the key and the ciphertext and that no
 * one else can compute ("implicit rejection"), in the same time as a good
 * one. False, with nothing written, only when the decapsulation key itself
 * is damaged: the hash it holds of its encapsulation key is not that
 * key's (the hash check of FIPS 203, 7.3).
 */
[[nodiscard]] bool lsl_mlkem768_decapsulate(uint8_t shared_secret[LSL_MLKEM_SHARED_SECRET_BYTES],
                                            const uint8_t secret_key[LSL_MLKEM768_SECRET_KEY_BYTES],
                                            const uint8_t ciphertext[LSL_MLKEM768_CIPHERTEXT_BYTES]);
[[nodiscard]] bool lsl_mlkem1024_decapsulate(uint8_t shared_secret[LSL_MLKEM_SHARED_SECRET_BYTES],
                                             const uint8_t secret_key[LSL_MLKEM1024_SECRET_KEY_BYTES],
                                             const uint8_t ciphertext[LSL_MLKEM1024_CIPHERTEXT_BYTES]);

#endif /* LIGHTSEAL_MLKEM_H */

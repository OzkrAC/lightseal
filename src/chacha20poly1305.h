/*
 * chacha20poly1305.h: the AEAD of RFC 8439, ChaCha20-Poly1305. Internal to
 * lightseal, which seals each chunk of a payload and each wrapped file key
 * with it.
 *
 * Why this cipher: ChaCha20 and Poly1305 are additions, rotations, XORs
 * and multiplications of words, with no table indexed by a secret, so
 * plain C runs them in constant time (docs/design.md, D8).
 *
 * A nonce must never repeat under one key: with two messages under one key
 * and nonce, their XOR and the key of the tags are lost. lightseal never
 * draws a nonce at random: each key seals a counted sequence of chunks, or
 * exactly one message.
 */

#ifndef LIGHTSEAL_CHACHA20POLY1305_H
#define LIGHTSEAL_CHACHA20POLY1305_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define LSL_AEAD_KEY_BYTES   32
#define LSL_AEAD_NONCE_BYTES 12
#define LSL_AEAD_TAG_BYTES   16

/* The most bytes one call seals or opens: RFC 8439's limit, 2^32 - 1
 * blocks of 64 bytes after the block that keys the tag. */
#define LSL_AEAD_MAX_BYTES 274877906880u

/*
 * Seal the length bytes at plaintext under key and nonce: write their
 * ciphertext, as many bytes, at ciphertext, and at tag the tag of the
 * aad_length bytes at aad and the ciphertext.
 *
 * ciphertext may be plaintext itself, to seal in place; no other overlap
 * is allowed. With a length of 0 either may be NULL, and aad may be NULL
 * with an aad_length of 0. False, with nothing written, when length is
 * over LSL_AEAD_MAX_BYTES; true otherwise.
 */
[[nodiscard]] bool lsl_aead_seal(const uint8_t key[LSL_AEAD_KEY_BYTES],
                                 const uint8_t nonce[LSL_AEAD_NONCE_BYTES],
                                 const uint8_t *aad, size_t aad_length,
                                 const uint8_t *plaintext, size_t length,
                                 uint8_t *ciphertext, uint8_t tag[LSL_AEAD_TAG_BYTES]);

/*
 * Open the length bytes at ciphertext under key and nonce: check tag
 * against the aad and the ciphertext, in constant time, and only if it is
 * right write the plaintext, as many bytes, at plaintext.
 *
 * True when the tag is right. False when it is wrong, or length is over
 * LSL_AEAD_MAX_BYTES: then the length bytes at plaintext are zeros, also
 * when plaintext is ciphertext itself, and no byte of plaintext was ever
 * written. plaintext may be ciphertext, to open in place; no other
 * overlap is allowed.
 */
[[nodiscard]] bool lsl_aead_open(const uint8_t key[LSL_AEAD_KEY_BYTES],
                                 const uint8_t nonce[LSL_AEAD_NONCE_BYTES],
                                 const uint8_t *aad, size_t aad_length,
                                 const uint8_t *ciphertext, size_t length,
                                 const uint8_t tag[LSL_AEAD_TAG_BYTES], uint8_t *plaintext);

/* --- The parts, for tests/test_aead.c, which checks each against the
 * RFC's own vectors. Nothing else in lightseal calls them. --- */

/* Write the 64 bytes of the ChaCha20 block of key, counter and nonce
 * (RFC 8439, 2.3). */
void lsl_chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t block[64]);

/* XOR the length bytes at input with ChaCha20's key stream from the block
 * `counter` on, into output, which may be input (RFC 8439, 2.4). */
void lsl_chacha20_xor(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12],
                      const uint8_t *input, size_t length, uint8_t *output);

/* Write the Poly1305 tag of the length bytes at message under the one-time
 * key (RFC 8439, 2.5). */
void lsl_poly1305(const uint8_t key[32], const uint8_t *message, size_t length, uint8_t tag[16]);

#endif /* LIGHTSEAL_CHACHA20POLY1305_H */

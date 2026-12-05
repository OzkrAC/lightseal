/*
 * keccak.h: SHA-3 and SHAKE, as FIPS 202 gives them. Internal to
 * lightseal: ML-KEM and FrodoKEM are built on them, and so are the
 * combiner and the key schedule of the sealed format.
 *
 * All of them are one sponge over Keccak-f[1600]: bytes are absorbed a
 * block of `rate` bytes at a time, a suffix and padding end the message,
 * and output is squeezed a block at a time. SHA3-256 and SHA3-512 are
 * fixed-length digests; SHAKE128 and SHAKE256 give as much output as is
 * asked for, in pieces of any size.
 *
 * None of these calls makes a system call, allocates or fails. A sponge
 * that held a secret is wiped by its owner, with lsl_wipe.
 */

#ifndef LIGHTSEAL_KECCAK_H
#define LIGHTSEAL_KECCAK_H

#include <stddef.h>
#include <stdint.h>

#define LSL_SHA3_256_BYTES 32
#define LSL_SHA3_512_BYTES 64

/* The bytes of a block: 200 less twice the security strength in bytes. */
#define LSL_SHAKE128_RATE 168
#define LSL_SHAKE256_RATE 136
#define LSL_SHA3_256_RATE 136
#define LSL_SHA3_512_RATE 72

/*
 * A sponge in progress: 208 bytes, on the caller's stack or anywhere else.
 * state is Keccak's 25 lanes, rate the bytes of a block, and position the
 * bytes of the current block already absorbed, or already squeezed.
 */
typedef struct {
    uint64_t state[25];
    uint32_t rate;
    uint32_t position;
} lsl_keccak;

/* Begin a sponge of the given rate, one of the LSL_*_RATE values, that has
 * absorbed nothing. */
void lsl_keccak_start(lsl_keccak *sponge, uint32_t rate);

/* Absorb the length bytes at data. Pieces of any length add up to the
 * bytes they hold in order. */
void lsl_keccak_absorb(lsl_keccak *sponge, const void *data, size_t length);

/* End the message of a SHAKE128 or SHAKE256 sponge: after it, only
 * lsl_keccak_squeeze may be called. */
void lsl_shake_finish(lsl_keccak *sponge);

/* End the message of a SHA3-256 or SHA3-512 sponge: after it, only
 * lsl_keccak_squeeze may be called, for the digest's bytes. */
void lsl_sha3_finish(lsl_keccak *sponge);

/* Write the next length bytes of output at out. Pieces of any length give
 * the same bytes as one call for all of them. */
void lsl_keccak_squeeze(lsl_keccak *sponge, void *out, size_t length);

/* The SHA3-256 digest of the length bytes at data. */
void lsl_sha3_256(const void *data, size_t length, uint8_t digest[LSL_SHA3_256_BYTES]);

/* The SHA3-512 digest of the length bytes at data. */
void lsl_sha3_512(const void *data, size_t length, uint8_t digest[LSL_SHA3_512_BYTES]);

/* The first out_length bytes of SHAKE128 of the length bytes at data. */
void lsl_shake128(const void *data, size_t length, void *out, size_t out_length);

/* The first out_length bytes of SHAKE256 of the length bytes at data. */
void lsl_shake256(const void *data, size_t length, void *out, size_t out_length);

#endif /* LIGHTSEAL_KECCAK_H */

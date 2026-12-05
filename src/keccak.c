/*
 * keccak.c: the Keccak-f[1600] permutation and the sponge of FIPS 202
 * over it: SHA3-256, SHA3-512, SHAKE128 and SHAKE256. No system call, no
 * allocation and no state but the caller's lsl_keccak.
 *
 * The state is 25 lanes of 64 bits, lane (x, y) at index x + 5 y. A byte
 * string maps onto it with byte i in lane i / 8, at bits 8 (i % 8) and up
 * (FIPS 202, 3.1.2 and B.1): lanes are little-endian, so bytes are XORed
 * in and read out with shifts, and no address needs an alignment.
 *
 * Nothing here branches on or indexes by the bytes absorbed: the
 * permutation is XOR, AND, NOT and rotations by fixed counts, and the
 * sponge's loops run on lengths alone. So a secret may be absorbed.
 */

#include "keccak.h"
#include "ct.h"

/* --- 3.2.5: the round constants --- */

/* RC[i] of the step iota, from the bits rc(j + 7 i) of Algorithm 5. */
static const uint64_t round_constant[24] = {
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
};

static inline uint64_t rotl64(uint64_t x, uint32_t n) {
    return (x << n) | (x >> (64 - n));
}

/* --- 3.3 and 3.4: Keccak-f[1600], 24 rounds of theta, rho, pi, chi, iota --- */

static void keccak_f1600(uint64_t a[25]) {
    for (uint32_t round = 0; round < 24; round++) {
        uint64_t b[25];

        /* theta (3.2.1): each lane takes the parity of two columns, the
         * one before it and, rotated by one bit, the one after. */
        uint64_t c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
        uint64_t c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
        uint64_t c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
        uint64_t c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
        uint64_t c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];
        uint64_t d0 = c4 ^ rotl64(c1, 1);
        uint64_t d1 = c0 ^ rotl64(c2, 1);
        uint64_t d2 = c1 ^ rotl64(c3, 1);
        uint64_t d3 = c2 ^ rotl64(c4, 1);
        uint64_t d4 = c3 ^ rotl64(c0, 1);

        /* rho and pi (3.2.2, 3.2.3): lane (x, y) is rotated by its offset
         * of Table 2 and moves to (y, 2 x + 3 y), so each line is
         * b[y + 5 ((2 x + 3 y) % 5)] = rotl64(a[x + 5 y] ^ d[x], offset). */
        b[ 0] = a[ 0] ^ d0;
        b[ 1] = rotl64(a[ 6] ^ d1, 44);
        b[ 2] = rotl64(a[12] ^ d2, 43);
        b[ 3] = rotl64(a[18] ^ d3, 21);
        b[ 4] = rotl64(a[24] ^ d4, 14);
        b[ 5] = rotl64(a[ 3] ^ d3, 28);
        b[ 6] = rotl64(a[ 9] ^ d4, 20);
        b[ 7] = rotl64(a[10] ^ d0,  3);
        b[ 8] = rotl64(a[16] ^ d1, 45);
        b[ 9] = rotl64(a[22] ^ d2, 61);
        b[10] = rotl64(a[ 1] ^ d1,  1);
        b[11] = rotl64(a[ 7] ^ d2,  6);
        b[12] = rotl64(a[13] ^ d3, 25);
        b[13] = rotl64(a[19] ^ d4,  8);
        b[14] = rotl64(a[20] ^ d0, 18);
        b[15] = rotl64(a[ 4] ^ d4, 27);
        b[16] = rotl64(a[ 5] ^ d0, 36);
        b[17] = rotl64(a[11] ^ d1, 10);
        b[18] = rotl64(a[17] ^ d2, 15);
        b[19] = rotl64(a[23] ^ d3, 56);
        b[20] = rotl64(a[ 2] ^ d2, 62);
        b[21] = rotl64(a[ 8] ^ d3, 55);
        b[22] = rotl64(a[14] ^ d4, 39);
        b[23] = rotl64(a[15] ^ d0, 41);
        b[24] = rotl64(a[21] ^ d1,  2);

        /* chi (3.2.4): each lane takes in the two after it in its row. */
        a[ 0] = b[ 0] ^ (~b[ 1] & b[ 2]);
        a[ 1] = b[ 1] ^ (~b[ 2] & b[ 3]);
        a[ 2] = b[ 2] ^ (~b[ 3] & b[ 4]);
        a[ 3] = b[ 3] ^ (~b[ 4] & b[ 0]);
        a[ 4] = b[ 4] ^ (~b[ 0] & b[ 1]);
        a[ 5] = b[ 5] ^ (~b[ 6] & b[ 7]);
        a[ 6] = b[ 6] ^ (~b[ 7] & b[ 8]);
        a[ 7] = b[ 7] ^ (~b[ 8] & b[ 9]);
        a[ 8] = b[ 8] ^ (~b[ 9] & b[ 5]);
        a[ 9] = b[ 9] ^ (~b[ 5] & b[ 6]);
        a[10] = b[10] ^ (~b[11] & b[12]);
        a[11] = b[11] ^ (~b[12] & b[13]);
        a[12] = b[12] ^ (~b[13] & b[14]);
        a[13] = b[13] ^ (~b[14] & b[10]);
        a[14] = b[14] ^ (~b[10] & b[11]);
        a[15] = b[15] ^ (~b[16] & b[17]);
        a[16] = b[16] ^ (~b[17] & b[18]);
        a[17] = b[17] ^ (~b[18] & b[19]);
        a[18] = b[18] ^ (~b[19] & b[15]);
        a[19] = b[19] ^ (~b[15] & b[16]);
        a[20] = b[20] ^ (~b[21] & b[22]);
        a[21] = b[21] ^ (~b[22] & b[23]);
        a[22] = b[22] ^ (~b[23] & b[24]);
        a[23] = b[23] ^ (~b[24] & b[20]);
        a[24] = b[24] ^ (~b[20] & b[21]);

        /* iota (3.2.5). */
        a[0] ^= round_constant[round];
    }
}

/* --- 4: the sponge --- */

/* The domain suffix and the first bit of pad10*1, as one byte (B.2): the
 * bits 01 and 1 for SHA-3, the bits 1111 and 1 for SHAKE. */
#define SUFFIX_SHA3  0x06
#define SUFFIX_SHAKE 0x1f

void lsl_keccak_start(lsl_keccak *sponge, uint32_t rate) {
    for (size_t i = 0; i < 25; i++) {
        sponge->state[i] = 0;
    }
    sponge->rate = rate;
    sponge->position = 0;
}

void lsl_keccak_absorb(lsl_keccak *sponge, const void *data, size_t length) {
    const uint8_t *bytes = data;
    uint32_t position = sponge->position;
    const uint32_t rate = sponge->rate;

    while (length > 0) {
        /* Whole lanes while the block and the input allow, then bytes. */
        if ((position & 7) == 0 && length >= 8 && rate - position >= 8) {
            sponge->state[position >> 3] ^= lsl_load_le64(bytes);
            bytes += 8;
            length -= 8;
            position += 8;
        } else {
            sponge->state[position >> 3] ^= (uint64_t)*bytes << (8 * (position & 7));
            bytes++;
            length--;
            position++;
        }
        if (position == rate) {
            keccak_f1600(sponge->state);
            position = 0;
        }
    }
    sponge->position = position;
}

/* End the message: the suffix after its last byte, the last bit of the
 * padding at the end of the block, and the permutation. position is then
 * the count of bytes squeezed from the block. */
static void sponge_finish(lsl_keccak *sponge, uint8_t suffix) {
    uint32_t position = sponge->position;
    uint32_t last = sponge->rate - 1;
    sponge->state[position >> 3] ^= (uint64_t)suffix << (8 * (position & 7));
    sponge->state[last >> 3] ^= (uint64_t)0x80 << (8 * (last & 7));
    keccak_f1600(sponge->state);
    sponge->position = 0;
}

void lsl_shake_finish(lsl_keccak *sponge) {
    sponge_finish(sponge, SUFFIX_SHAKE);
}

void lsl_sha3_finish(lsl_keccak *sponge) {
    sponge_finish(sponge, SUFFIX_SHA3);
}

void lsl_keccak_squeeze(lsl_keccak *sponge, void *out, size_t length) {
    uint8_t *bytes = out;
    uint32_t position = sponge->position;
    const uint32_t rate = sponge->rate;

    while (length > 0) {
        if (position == rate) {
            keccak_f1600(sponge->state);
            position = 0;
        }
        if ((position & 7) == 0 && length >= 8 && rate - position >= 8) {
            lsl_store_le64(bytes, sponge->state[position >> 3]);
            bytes += 8;
            length -= 8;
            position += 8;
        } else {
            *bytes = (uint8_t)(sponge->state[position >> 3] >> (8 * (position & 7)));
            bytes++;
            length--;
            position++;
        }
    }
    sponge->position = position;
}

/* --- 6: the functions --- */

void lsl_sha3_256(const void *data, size_t length, uint8_t digest[LSL_SHA3_256_BYTES]) {
    lsl_keccak sponge;
    lsl_keccak_start(&sponge, LSL_SHA3_256_RATE);
    lsl_keccak_absorb(&sponge, data, length);
    lsl_sha3_finish(&sponge);
    lsl_keccak_squeeze(&sponge, digest, LSL_SHA3_256_BYTES);
    lsl_wipe(&sponge, sizeof sponge);
}

void lsl_sha3_512(const void *data, size_t length, uint8_t digest[LSL_SHA3_512_BYTES]) {
    lsl_keccak sponge;
    lsl_keccak_start(&sponge, LSL_SHA3_512_RATE);
    lsl_keccak_absorb(&sponge, data, length);
    lsl_sha3_finish(&sponge);
    lsl_keccak_squeeze(&sponge, digest, LSL_SHA3_512_BYTES);
    lsl_wipe(&sponge, sizeof sponge);
}

void lsl_shake128(const void *data, size_t length, void *out, size_t out_length) {
    lsl_keccak sponge;
    lsl_keccak_start(&sponge, LSL_SHAKE128_RATE);
    lsl_keccak_absorb(&sponge, data, length);
    lsl_shake_finish(&sponge);
    lsl_keccak_squeeze(&sponge, out, out_length);
    lsl_wipe(&sponge, sizeof sponge);
}

void lsl_shake256(const void *data, size_t length, void *out, size_t out_length) {
    lsl_keccak sponge;
    lsl_keccak_start(&sponge, LSL_SHAKE256_RATE);
    lsl_keccak_absorb(&sponge, data, length);
    lsl_shake_finish(&sponge);
    lsl_keccak_squeeze(&sponge, out, out_length);
    lsl_wipe(&sponge, sizeof sponge);
}

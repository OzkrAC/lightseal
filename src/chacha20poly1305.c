/*
 * chacha20poly1305.c: ChaCha20, Poly1305 and their AEAD, as RFC 8439 gives
 * them. No system call, no allocation, no state.
 *
 * Nothing here branches on or indexes by a key, a plaintext or a tag: the
 * cipher is additions, XORs and rotations of 32-bit words, the
 * authenticator is multiplications and additions of 26-bit limbs, and the
 * tag is compared with lsl_ct_differ. Every block of key stream and every
 * authenticator state is wiped before its function returns.
 */

#include "chacha20poly1305.h"
#include "ct.h"

/* --- 2.1 to 2.4: ChaCha20 --- */

static inline uint32_t rotl32(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32 - n));
}

/* The quarter round of 2.1, on four words of the state. */
#define QUARTER_ROUND(a, b, c, d)                                               \
    do {                                                                        \
        (a) += (b); (d) ^= (a); (d) = rotl32((d), 16);                          \
        (c) += (d); (b) ^= (c); (b) = rotl32((b), 12);                          \
        (a) += (b); (d) ^= (a); (d) = rotl32((d), 8);                           \
        (c) += (d); (b) ^= (c); (b) = rotl32((b), 7);                           \
    } while (0)

/* The state of 2.3: four constants, the key's eight words, the block
 * counter and the nonce's three words, each little-endian. */
static void chacha20_state(uint32_t state[16], const uint8_t key[32], uint32_t counter, const uint8_t nonce[12]) {
    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;
    for (size_t i = 0; i < 8; i++) {
        state[4 + i] = lsl_load_le32(key + 4 * i);
    }
    state[12] = counter;
    state[13] = lsl_load_le32(nonce);
    state[14] = lsl_load_le32(nonce + 4);
    state[15] = lsl_load_le32(nonce + 8);
}

/* The block function of 2.3: 20 rounds, as 10 of a column round and a
 * diagonal round, then the state added back, serialized little-endian. */
static void chacha20_block_words(const uint32_t state[16], uint8_t block[64]) {
    uint32_t x[16];
    for (size_t i = 0; i < 16; i++) {
        x[i] = state[i];
    }
    for (size_t round = 0; round < 10; round++) {
        QUARTER_ROUND(x[0], x[4], x[8], x[12]);
        QUARTER_ROUND(x[1], x[5], x[9], x[13]);
        QUARTER_ROUND(x[2], x[6], x[10], x[14]);
        QUARTER_ROUND(x[3], x[7], x[11], x[15]);
        QUARTER_ROUND(x[0], x[5], x[10], x[15]);
        QUARTER_ROUND(x[1], x[6], x[11], x[12]);
        QUARTER_ROUND(x[2], x[7], x[8], x[13]);
        QUARTER_ROUND(x[3], x[4], x[9], x[14]);
    }
    for (size_t i = 0; i < 16; i++) {
        lsl_store_le32(block + 4 * i, x[i] + state[i]);
    }
    lsl_wipe(x, sizeof x);
}

void lsl_chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t block[64]) {
    uint32_t state[16];
    chacha20_state(state, key, counter, nonce);
    chacha20_block_words(state, block);
    lsl_wipe(state, sizeof state);
}

void lsl_chacha20_xor(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12],
                      const uint8_t *input, size_t length, uint8_t *output) {
    uint32_t state[16];
    uint8_t block[64];
    chacha20_state(state, key, counter, nonce);
    while (length > 0) {
        size_t take = length < 64 ? length : 64;
        chacha20_block_words(state, block);
        for (size_t i = 0; i < take; i++) {
            output[i] = (uint8_t)(input[i] ^ block[i]);
        }
        state[12]++;
        input += take;
        output += take;
        length -= take;
    }
    lsl_wipe(state, sizeof state);
    lsl_wipe(block, sizeof block);
}

/* --- 2.5: Poly1305 --- */

/*
 * The authenticator in progress. The accumulator h and the key's r are
 * numbers below 2^130, held as five limbs of 26 bits, least significant
 * first, so that the product of two limbs, and a sum of five such
 * products, fits a 64-bit word. s[i] is 5 r[i + 1]: a limb product that
 * lands at 2^130 or above wraps to the bottom times 5, as 2^130 = 5
 * modulo the prime 2^130 - 5. pad is the key's second half, added at the
 * end.
 */
typedef struct {
    uint32_t r[5];
    uint32_t s[4];
    uint32_t h[5];
    uint32_t pad[4];
    uint8_t buffer[16];
    size_t buffered;
} poly1305;

#define LIMB_MASK 0x3ffffffu

static void poly1305_start(poly1305 *state, const uint8_t key[32]) {
    /* r is clamped as 2.5.1 says: the top four bits of bytes 3, 7, 11 and
     * 15 and the bottom two of bytes 4, 8 and 12 are cleared. Each mask
     * below is 26 ones less the cleared bits that fall in its limb. */
    state->r[0] = lsl_load_le32(key) & 0x3ffffff;
    state->r[1] = (lsl_load_le32(key + 3) >> 2) & 0x3ffff03;
    state->r[2] = (lsl_load_le32(key + 6) >> 4) & 0x3ffc0ff;
    state->r[3] = (lsl_load_le32(key + 9) >> 6) & 0x3f03fff;
    state->r[4] = (lsl_load_le32(key + 12) >> 8) & 0x00fffff;
    for (size_t i = 0; i < 4; i++) {
        state->s[i] = state->r[i + 1] * 5;
        state->pad[i] = lsl_load_le32(key + 16 + 4 * i);
    }
    for (size_t i = 0; i < 5; i++) {
        state->h[i] = 0;
    }
    state->buffered = 0;
}

/*
 * Take in count blocks of 16 bytes: for each, h = (h + block) r, with the
 * block read as a little-endian number and high_bit, 2^128, set above it:
 * 1 << 24 in the top limb for a whole block, 0 for the last, short one,
 * which carries its own 1 byte.
 *
 * Bounds: on entry h[0], h[2], h[3] and h[4] are below 2^26 and h[1] below
 * 2^26 + 2^6; r's limbs are below 2^26, r[4] below 2^20, and s's below
 * 5 2^26. With a block added, each h limb is below 2^27 + 2^6, so each d
 * is below 5 (2^27 + 2^6) 5 2^26 < 2^58 and fits its word with the carry
 * into it. The last carry, out of d4, whose terms hold no s, is below
 * 2^30, so 5 times it and h0 fit 32 bits, and leave h1 below 2^26 + 2^6.
 */
static void poly1305_blocks(poly1305 *state, const uint8_t *message, size_t count, uint32_t high_bit) {
    const uint32_t r0 = state->r[0], r1 = state->r[1], r2 = state->r[2], r3 = state->r[3], r4 = state->r[4];
    const uint32_t s1 = state->s[0], s2 = state->s[1], s3 = state->s[2], s4 = state->s[3];
    uint32_t h0 = state->h[0], h1 = state->h[1], h2 = state->h[2], h3 = state->h[3], h4 = state->h[4];

    for (; count > 0; count--, message += 16) {
        h0 += lsl_load_le32(message) & LIMB_MASK;
        h1 += (lsl_load_le32(message + 3) >> 2) & LIMB_MASK;
        h2 += (lsl_load_le32(message + 6) >> 4) & LIMB_MASK;
        h3 += (lsl_load_le32(message + 9) >> 6) & LIMB_MASK;
        h4 += (lsl_load_le32(message + 12) >> 8) | high_bit;

        uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
        uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
        uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
        uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
        uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

        /* Carry each limb into the next, and the top one, times 5, into
         * the bottom. h1 is left up to 2^6 over 26 bits. */
        uint64_t carry = d0 >> 26;
        h0 = (uint32_t)d0 & LIMB_MASK;
        d1 += carry;
        carry = d1 >> 26;
        h1 = (uint32_t)d1 & LIMB_MASK;
        d2 += carry;
        carry = d2 >> 26;
        h2 = (uint32_t)d2 & LIMB_MASK;
        d3 += carry;
        carry = d3 >> 26;
        h3 = (uint32_t)d3 & LIMB_MASK;
        d4 += carry;
        carry = d4 >> 26;
        h4 = (uint32_t)d4 & LIMB_MASK;
        h0 += (uint32_t)carry * 5;
        h1 += h0 >> 26;
        h0 &= LIMB_MASK;
    }

    state->h[0] = h0;
    state->h[1] = h1;
    state->h[2] = h2;
    state->h[3] = h3;
    state->h[4] = h4;
}

static void poly1305_add(poly1305 *state, const uint8_t *message, size_t length) {
    /* No bytes: message may then be NULL, which no arithmetic may touch. */
    if (length == 0) {
        return;
    }
    /* Fill and take in a block in progress first. */
    if (state->buffered > 0) {
        size_t take = 16 - state->buffered;
        if (take > length) {
            take = length;
        }
        for (size_t i = 0; i < take; i++) {
            state->buffer[state->buffered + i] = message[i];
        }
        state->buffered += take;
        message += take;
        length -= take;
        if (state->buffered < 16) {
            return;
        }
        poly1305_blocks(state, state->buffer, 1, 1u << 24);
        state->buffered = 0;
    }
    size_t whole = length / 16;
    poly1305_blocks(state, message, whole, 1u << 24);
    message += 16 * whole;
    length -= 16 * whole;
    for (size_t i = 0; i < length; i++) {
        state->buffer[i] = message[i];
    }
    state->buffered = length;
}

static void poly1305_finish(poly1305 *state, uint8_t tag[16]) {
    /* A last block of fewer than 16 bytes gets a 1 byte after them and
     * zeros to 16, and no 2^128 bit (2.5.1). */
    if (state->buffered > 0) {
        state->buffer[state->buffered] = 1;
        for (size_t i = state->buffered + 1; i < 16; i++) {
            state->buffer[i] = 0;
        }
        poly1305_blocks(state, state->buffer, 1, 0);
    }

    uint32_t h0 = state->h[0], h1 = state->h[1], h2 = state->h[2], h3 = state->h[3], h4 = state->h[4];

    /* Carry h fully: every limb below 2^26. Only h1 can be over on entry,
     * by less than 2^6, and when it is, what stays in it is below 2^6, so
     * the carry that comes round into it at the end cannot take it over
     * again; when it is not, no limb carries at all. */
    uint32_t carry = h1 >> 26;
    h1 &= LIMB_MASK;
    h2 += carry;
    carry = h2 >> 26;
    h2 &= LIMB_MASK;
    h3 += carry;
    carry = h3 >> 26;
    h3 &= LIMB_MASK;
    h4 += carry;
    carry = h4 >> 26;
    h4 &= LIMB_MASK;
    h0 += carry * 5;
    carry = h0 >> 26;
    h0 &= LIMB_MASK;
    h1 += carry;

    /* h is now below 2^130, so below 2 p. g = h - p = h + 5 - 2^130: its
     * top limb goes negative exactly when h < p. */
    uint32_t g0 = h0 + 5;
    carry = g0 >> 26;
    g0 &= LIMB_MASK;
    uint32_t g1 = h1 + carry;
    carry = g1 >> 26;
    g1 &= LIMB_MASK;
    uint32_t g2 = h2 + carry;
    carry = g2 >> 26;
    g2 &= LIMB_MASK;
    uint32_t g3 = h3 + carry;
    carry = g3 >> 26;
    g3 &= LIMB_MASK;
    uint32_t g4 = h4 + carry - (1u << 26);

    /* Take g when it is not negative: h was p or more. */
    uint32_t take_g = lsl_ct_hide32((g4 >> 31) - 1);
    h0 = lsl_ct_select32(take_g, g0, h0);
    h1 = lsl_ct_select32(take_g, g1, h1);
    h2 = lsl_ct_select32(take_g, g2, h2);
    h3 = lsl_ct_select32(take_g, g3, h3);
    h4 = lsl_ct_select32(take_g, g4, h4);

    /* h modulo 2^128 as four 32-bit words, then the tag: h + pad modulo
     * 2^128, little-endian. */
    uint32_t w0 = h0 | h1 << 26;
    uint32_t w1 = h1 >> 6 | h2 << 20;
    uint32_t w2 = h2 >> 12 | h3 << 14;
    uint32_t w3 = h3 >> 18 | h4 << 8;

    uint64_t sum = (uint64_t)w0 + state->pad[0];
    lsl_store_le32(tag, (uint32_t)sum);
    sum = (uint64_t)w1 + state->pad[1] + (sum >> 32);
    lsl_store_le32(tag + 4, (uint32_t)sum);
    sum = (uint64_t)w2 + state->pad[2] + (sum >> 32);
    lsl_store_le32(tag + 8, (uint32_t)sum);
    sum = (uint64_t)w3 + state->pad[3] + (sum >> 32);
    lsl_store_le32(tag + 12, (uint32_t)sum);

    lsl_wipe(state, sizeof *state);
}

void lsl_poly1305(const uint8_t key[32], const uint8_t *message, size_t length, uint8_t tag[16]) {
    poly1305 state;
    poly1305_start(&state, key);
    poly1305_add(&state, message, length);
    poly1305_finish(&state, tag);
}

/* --- 2.8: the AEAD --- */

/*
 * The tag of 2.8: Poly1305, keyed with the first 32 bytes of ChaCha20's
 * block 0, of the aad and the ciphertext, each followed by zeros to a
 * multiple of 16 bytes, then their two lengths as 64-bit little-endian
 * numbers.
 */
static void aead_tag(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_length,
                     const uint8_t *ciphertext, size_t length, uint8_t tag[16]) {
    static const uint8_t zeros[16] = { 0 };
    uint8_t block[64];
    uint8_t lengths[16];
    poly1305 state;

    lsl_chacha20_block(key, 0, nonce, block);
    poly1305_start(&state, block);
    lsl_wipe(block, sizeof block);

    poly1305_add(&state, aad, aad_length);
    poly1305_add(&state, zeros, (16 - aad_length % 16) % 16);
    poly1305_add(&state, ciphertext, length);
    poly1305_add(&state, zeros, (16 - length % 16) % 16);
    lsl_store_le64(lengths, (uint64_t)aad_length);
    lsl_store_le64(lengths + 8, (uint64_t)length);
    poly1305_add(&state, lengths, sizeof lengths);
    poly1305_finish(&state, tag);
}

bool lsl_aead_seal(const uint8_t key[LSL_AEAD_KEY_BYTES], const uint8_t nonce[LSL_AEAD_NONCE_BYTES],
                   const uint8_t *aad, size_t aad_length, const uint8_t *plaintext, size_t length,
                   uint8_t *ciphertext, uint8_t tag[LSL_AEAD_TAG_BYTES]) {
    if (length > LSL_AEAD_MAX_BYTES) {
        return false;
    }
    lsl_chacha20_xor(key, 1, nonce, plaintext, length, ciphertext);
    aead_tag(key, nonce, aad, aad_length, ciphertext, length, tag);
    /* What was sealed is what gets sent: public from here on. */
    lsl_ct_public(ciphertext, length);
    lsl_ct_public(tag, LSL_AEAD_TAG_BYTES);
    return true;
}

bool lsl_aead_open(const uint8_t key[LSL_AEAD_KEY_BYTES], const uint8_t nonce[LSL_AEAD_NONCE_BYTES],
                   const uint8_t *aad, size_t aad_length, const uint8_t *ciphertext, size_t length,
                   const uint8_t tag[LSL_AEAD_TAG_BYTES], uint8_t *plaintext) {
    if (length > LSL_AEAD_MAX_BYTES) {
        lsl_wipe(plaintext, length);
        return false;
    }
    uint8_t expected[LSL_AEAD_TAG_BYTES];
    aead_tag(key, nonce, aad, aad_length, ciphertext, length, expected);
    uint32_t wrong = lsl_ct_differ(expected, tag, LSL_AEAD_TAG_BYTES);
    lsl_wipe(expected, sizeof expected);
    /* Whether the tag was right is what the caller is told, so it is
     * public from here. */
    lsl_ct_public(&wrong, sizeof wrong);
    if (wrong != 0) {
        lsl_wipe(plaintext, length);
        return false;
    }
    lsl_chacha20_xor(key, 1, nonce, ciphertext, length, plaintext);
    return true;
}

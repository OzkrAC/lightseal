/*
 * x448.c: X448 as RFC 7748 gives it. No system call, no allocation, no
 * state.
 *
 * The arithmetic is modulo p = 2^448 - 2^224 - 1. A field element is
 * eight limbs of 56 bits, least significant first: f[0] + 2^56 f[1] + ...
 * + 2^392 f[7]. Modulo p, 2^448 is 2^224 + 1, and 2^224 is the place of
 * limb 4: what lands at limb 8 + i goes to limb i and to limb i + 4, and
 * what that puts at limb 8 or above goes round once more. Products of two
 * limbs are 128 bits wide, which x86_64 and aarch64 both multiply
 * natively.
 *
 * Limbs are allowed to run over 56 bits between multiplications:
 *   - fe_multiply, fe_square and fe_multiply_small give limbs below
 *     2^56 + 2^13 ("carried");
 *   - fe_add of two carried elements gives limbs below 2^57 + 2^14;
 *   - fe_subtract of a carried element from one with limbs below 2^57
 *     gives limbs below 2^58;
 *   - fe_multiply and fe_square take limbs below 2^59.
 * The ladder below keeps to these, as the comments in it say.
 *
 * The scalar decides nothing but the bits that the ladder's conditional
 * swaps select on, through a mask: no branch and no address depends on it.
 */

#include "x448.h"
#include "ct.h"

/* -std=c23 -Wpedantic rejects the type without __extension__. */
__extension__ typedef unsigned __int128 uint128;

#define LIMBS 8
typedef uint64_t fe[LIMBS];

#define MASK56 0xffffffffffffffu

/* --- Field elements --- */

static void fe_copy(fe h, const fe f) {
    for (size_t i = 0; i < LIMBS; i++) {
        h[i] = f[i];
    }
}

/* h = the 448 bits at s, little-endian: seven bytes a limb. A value of p
 * or more is taken as it is: the arithmetic reduces it. */
static void fe_from_bytes(fe h, const uint8_t s[56]) {
    for (size_t i = 0; i < LIMBS - 1; i++) {
        h[i] = lsl_load_le64(s + 7 * i) & MASK56;
    }
    h[7] = lsl_load_le64(s + 48) >> 8;
}

/* s = f modulo p, the one value from 0 to p - 1, as 56 bytes
 * little-endian. f is carried. */
static void fe_to_bytes(uint8_t s[56], const fe f) {
    fe h;
    uint64_t carry;
    fe_copy(h, f);

    /* Two passes take every limb below 2^56, so h below 2^448. The first
     * leaves limbs 0 and 4 over by the carry that came round, 1 at most;
     * when it came round, what was left below it is small, so the second
     * pass carries nothing round. */
    for (int pass = 0; pass < 2; pass++) {
        carry = 0;
        for (size_t i = 0; i < LIMBS; i++) {
            h[i] += carry;
            carry = h[i] >> 56;
            h[i] &= MASK56;
        }
        h[0] += carry;
        h[4] += carry;
    }

    /* q is 1 when h >= p, which is when h + 2^224 + 1 reaches 2^448. */
    carry = 1;
    for (size_t i = 0; i < LIMBS; i++) {
        carry = (h[i] + carry + (i == 4 ? 1 : 0)) >> 56;
    }
    const uint64_t q = carry;

    /* h - q p = h + q (2^224 + 1) - 2^448 q: add q at limbs 0 and 4,
     * carry, and drop bit 448. */
    h[0] += q;
    h[4] += q;
    carry = 0;
    for (size_t i = 0; i < LIMBS; i++) {
        h[i] += carry;
        carry = h[i] >> 56;
        h[i] &= MASK56;
    }

    for (size_t i = 0; i < LIMBS; i++) {
        for (size_t j = 0; j < 7; j++) {
            s[7 * i + j] = (uint8_t)(h[i] >> (8 * j));
        }
    }
    lsl_wipe(h, sizeof h);
}

/* h = f + g, limb by limb, with no carry. */
static void fe_add(fe h, const fe f, const fe g) {
    for (size_t i = 0; i < LIMBS; i++) {
        h[i] = f[i] + g[i];
    }
}

/* h = f - g, as f + 2 p - g limb by limb, so no limb goes below 0 while
 * g's limbs are below 2^57 - 4, as a carried element's are. The limbs of
 * p are 2^56 - 1, but for limb 4, which is 2^56 - 2. */
static void fe_subtract(fe h, const fe f, const fe g) {
    for (size_t i = 0; i < LIMBS; i++) {
        h[i] = f[i] + (i == 4 ? 0x1fffffffffffffcu : 0x1fffffffffffffeu) - g[i];
    }
}

/*
 * Carry eight 128-bit limbs, each below 2^123, into h, carried. The
 * carry out of limb 7 is below 2^68; it goes to limbs 0 and 4, and what
 * those two then carry on, below 2^13, stays in limbs 1 and 5.
 */
static void fe_carry(fe h, uint128 r[LIMBS]) {
    for (size_t i = 0; i < LIMBS - 1; i++) {
        r[i + 1] += r[i] >> 56;
        r[i] &= MASK56;
    }
    const uint128 round = r[7] >> 56;
    r[7] &= MASK56;
    r[0] += round;
    r[4] += round;
    r[1] += r[0] >> 56;
    r[0] &= MASK56;
    r[5] += r[4] >> 56;
    r[4] &= MASK56;
    for (size_t i = 0; i < LIMBS; i++) {
        h[i] = (uint64_t)r[i];
    }
}

/*
 * h = f g. h may be f or g.
 *
 * c is the product before reduction, fifteen limbs. With limbs below
 * 2^59 a product is below 2^118, and no limb of r sums more than
 * eighteen of them, so each stays below 2^123.
 */
static void fe_multiply(fe h, const fe f, const fe g) {
    uint128 c[2 * LIMBS - 1], r[LIMBS];
    for (size_t i = 0; i < 2 * LIMBS - 1; i++) {
        c[i] = 0;
    }
    for (size_t i = 0; i < LIMBS; i++) {
        for (size_t j = 0; j < LIMBS; j++) {
            c[i + j] += (uint128)f[i] * g[j];
        }
    }

    /* Limbs 8 to 11 go to i - 8 and i - 4. Limbs 12 to 14 go to i - 8
     * and i - 4, which is 8 to 10 and goes on to i - 12 and i - 8: once
     * to i - 12, twice to i - 8. */
    r[0] = c[0] + c[8] + c[12];
    r[1] = c[1] + c[9] + c[13];
    r[2] = c[2] + c[10] + c[14];
    r[3] = c[3] + c[11];
    r[4] = c[4] + c[8] + 2 * c[12];
    r[5] = c[5] + c[9] + 2 * c[13];
    r[6] = c[6] + c[10] + 2 * c[14];
    r[7] = c[7] + c[11];

    fe_carry(h, r);
    lsl_wipe(c, sizeof c);
    lsl_wipe(r, sizeof r);
}

/* h = f^2. h may be f. */
static void fe_square(fe h, const fe f) {
    fe_multiply(h, f, f);
}

/* h = f^(2^count), count squarings, count at least 1. h may be f. */
static void fe_square_times(fe h, const fe f, int count) {
    fe_square(h, f);
    for (int i = 1; i < count; i++) {
        fe_square(h, h);
    }
}

/* h = small f, for a small below 2^32. h may be f. */
static void fe_multiply_small(fe h, const fe f, uint64_t small) {
    uint128 r[LIMBS];
    for (size_t i = 0; i < LIMBS; i++) {
        r[i] = (uint128)f[i] * small;
    }
    fe_carry(h, r);
    lsl_wipe(r, sizeof r);
}

/*
 * h = 1 / f, as f^(p - 2) = f^(2^448 - 2^224 - 3), by Fermat's little
 * theorem; 0 for f = 0. In binary the exponent is 223 ones, a zero, 222
 * ones, a zero and a one, so the chain makes f^(2^222 - 1) and joins two
 * of them: 447 squarings and 13 multiplications, each comment giving the
 * exponent reached. h may be f.
 */
static void fe_invert(fe h, const fe f) {
    fe x3, x, t;

    fe_square(t, f);
    fe_multiply(t, t, f);          /* 2^2 - 1 */
    fe_square(t, t);
    fe_multiply(x3, t, f);         /* 2^3 - 1 */
    fe_square_times(t, x3, 3);
    fe_multiply(t, t, x3);         /* 2^6 - 1 */
    fe_square_times(x, t, 6);
    fe_multiply(t, x, t);          /* 2^12 - 1 */
    fe_square_times(x, t, 12);
    fe_multiply(t, x, t);          /* 2^24 - 1 */
    fe_square_times(t, t, 3);
    fe_multiply(t, t, x3);         /* 2^27 - 1 */
    fe_square_times(x, t, 27);
    fe_multiply(t, x, t);          /* 2^54 - 1 */
    fe_square_times(x, t, 54);
    fe_multiply(t, x, t);          /* 2^108 - 1 */
    fe_square_times(t, t, 3);
    fe_multiply(t, t, x3);         /* 2^111 - 1 */
    fe_square_times(x, t, 111);
    fe_multiply(x, x, t);          /* 2^222 - 1 */
    fe_square(t, x);
    fe_multiply(t, t, f);          /* 2^223 - 1 */
    fe_square_times(t, t, 223);
    fe_multiply(t, t, x);          /* 2^446 - 2^222 - 1 */
    fe_square_times(t, t, 2);
    fe_multiply(h, t, f);          /* 2^448 - 2^224 - 3 */

    lsl_wipe(x3, sizeof x3);
    lsl_wipe(x, sizeof x);
    lsl_wipe(t, sizeof t);
}

/* Swap f and g where swap is 1, and leave them where it is 0, touching
 * both either way. */
static void fe_swap_if(uint64_t swap, fe f, fe g) {
    uint64_t mask = 0u - lsl_ct_hide64(swap);
    for (size_t i = 0; i < LIMBS; i++) {
        uint64_t t = mask & (f[i] ^ g[i]);
        f[i] ^= t;
        g[i] ^= t;
    }
}

/* --- RFC 7748, 5: the function --- */

bool lsl_x448(uint8_t out[LSL_X448_BYTES], const uint8_t scalar[LSL_X448_BYTES],
              const uint8_t point[LSL_X448_BYTES]) {
    uint8_t e[LSL_X448_BYTES];
    fe x1, x2, z2, x3, z3, a, aa, b, bb, c, d, da, cb, t;

    /* decodeScalar448: the low two bits cleared and the top bit set. */
    for (size_t i = 0; i < LSL_X448_BYTES; i++) {
        e[i] = scalar[i];
    }
    e[0] &= 252;
    e[55] |= 128;

    fe_from_bytes(x1, point);
    fe_copy(x3, x1);
    for (size_t i = 0; i < LIMBS; i++) {
        x2[i] = 0;
        z2[i] = 0;
        z3[i] = 0;
    }
    x2[0] = 1;
    z3[0] = 1;

    /* The Montgomery ladder, from bit 447 down. Each step is the RFC's,
     * with its names. x2, z2, x3 and z3 are carried at the top of every
     * step, so a and c are below 2^57 + 2^14 and b, d and t below 2^58:
     * all below the 2^59 that a product takes. */
    uint64_t swap = 0;
    for (int bit = 447; bit >= 0; bit--) {
        uint64_t k = (uint64_t)(e[bit >> 3] >> (bit & 7)) & 1;
        swap ^= k;
        fe_swap_if(swap, x2, x3);
        fe_swap_if(swap, z2, z3);
        swap = k;

        fe_add(a, x2, z2);
        fe_square(aa, a);
        fe_subtract(b, x2, z2);
        fe_square(bb, b);
        fe_subtract(t, aa, bb);          /* E */
        fe_add(c, x3, z3);
        fe_subtract(d, x3, z3);
        fe_multiply(da, d, a);
        fe_multiply(cb, c, b);
        fe_add(x3, da, cb);
        fe_square(x3, x3);
        fe_subtract(z3, da, cb);
        fe_square(z3, z3);
        fe_multiply(z3, x1, z3);
        fe_multiply(x2, aa, bb);
        fe_multiply_small(z2, t, 39081); /* a24 E, carried */
        fe_add(z2, aa, z2);
        fe_multiply(z2, t, z2);
    }
    fe_swap_if(swap, x2, x3);
    fe_swap_if(swap, z2, z3);

    fe_invert(z2, z2);
    fe_multiply(x2, x2, z2);
    fe_to_bytes(out, x2);

    /* Whether the result is all zeros. That much of it is public: it is
     * so for the points of small order, whatever the scalar, and for
     * other points only when the scalar is the curve's own order, which
     * one scalar in 2^446 is. */
    uint32_t any = 0;
    for (size_t i = 0; i < LSL_X448_BYTES; i++) {
        any |= out[i];
    }
    uint32_t nonzero = lsl_ct_mask_nonzero32(any);
    lsl_ct_public(&nonzero, sizeof nonzero);

    lsl_wipe(e, sizeof e);
    lsl_wipe(&swap, sizeof swap);
    lsl_wipe(&any, sizeof any);
    lsl_wipe(x1, sizeof x1);
    lsl_wipe(x2, sizeof x2);
    lsl_wipe(z2, sizeof z2);
    lsl_wipe(x3, sizeof x3);
    lsl_wipe(z3, sizeof z3);
    lsl_wipe(a, sizeof a);
    lsl_wipe(aa, sizeof aa);
    lsl_wipe(b, sizeof b);
    lsl_wipe(bb, sizeof bb);
    lsl_wipe(c, sizeof c);
    lsl_wipe(d, sizeof d);
    lsl_wipe(da, sizeof da);
    lsl_wipe(cb, sizeof cb);
    lsl_wipe(t, sizeof t);
    return nonzero != 0;
}

void lsl_x448_base(uint8_t out[LSL_X448_BYTES], const uint8_t scalar[LSL_X448_BYTES]) {
    static const uint8_t base[LSL_X448_BYTES] = { 5 };
    /* The base point has a large order: no scalar that a hash or the
     * kernel gives takes it to zero. */
    (void)lsl_x448(out, scalar, base);
}

bool lsl_x448_small_order(const uint8_t point[LSL_X448_BYTES]) {
    fe u;
    uint8_t s[LSL_X448_BYTES];
    fe_from_bytes(u, point);
    fe_to_bytes(s, u);

    /* 0 and 1 are zeros after the lowest bit. p - 1 is 2^448 - 2^224 - 2:
     * every bit set but bit 0 and bit 224, the lowest of byte 28. */
    uint32_t zero_or_one = s[0] >> 1;
    uint32_t minus_one = s[0] ^ 0xfe;
    for (size_t i = 1; i < LSL_X448_BYTES; i++) {
        zero_or_one |= s[i];
        minus_one |= s[i] ^ (i == 28 ? 0xfe : 0xff);
    }
    return zero_or_one == 0 || minus_one == 0;
}

/*
 * mlkem.c: ML-KEM-768 and ML-KEM-1024 as FIPS 203 gives them. No system
 * call, no allocation, no state.
 *
 * The functions below are the standard's algorithms, named in their
 * comments, over its parameters n = 256 and q = 3329; the two parameter
 * sets differ in the module's rank k and the bits a ciphertext keeps of
 * each coefficient, and both take eta1 = eta2 = 2. ML-KEM-512, whose eta1
 * is 3, is not here.
 *
 * Coefficients are held as numbers from 0 to q - 1 in 16-bit words, and
 * every sum or product is reduced at once, by divide_q, a division by q
 * done as one multiplication and a shift, which is exact for every value
 * below 2^28. So there is no conditional subtraction to select with and
 * no division instruction, whose time depends on its operands (the
 * KyberSlash defect of Kyber's reference code). The two places that do
 * select on a secret, the message's bits in pke_encrypt and the shared
 * secret at the end of kem_decapsulate, go through the barriers of ct.h.
 * Only the matrix, which is public, is sampled by rejection.
 */

#include "mlkem.h"
#include "ct.h"
#include "keccak.h"

#define N 256
#define Q 3329u

/* The most the rank k can be, in ML-KEM-1024. */
#define K_MAX 4

/* The parameters of Table 2 that differ between the two sets. */
typedef struct {
    uint32_t k;  /* the rank of the module: vectors of k polynomials */
    uint32_t du; /* the bits kept of each coefficient of u */
    uint32_t dv; /* the bits kept of each coefficient of v */
} parameters;

static const parameters mlkem768 = { .k = 3, .du = 10, .dv = 4 };
static const parameters mlkem1024 = { .k = 4, .du = 11, .dv = 5 };

/* A polynomial of the ring, or its NTT: 256 coefficients, each from 0 to
 * q - 1. */
typedef struct {
    uint16_t c[N];
} poly;

/* --- Arithmetic modulo q --- */

/*
 * a / q rounded down, for a below 2^28, with no division.
 *
 * 330282857 is 2^40 / q rounded up, and 330282857 q - 2^40 is 3177, so
 * a 330282857 / 2^40 is a / q plus a 3177 / (q 2^40). That addition is
 * below 1 / q while a is below 2^40 / 3177, about 2^28.3, and a / q is
 * below the next whole number by 1 / q or more, so the sum rounds down to
 * the same whole number. tests/test_mlkem.c checks every a below 2^28.
 */
static inline uint32_t divide_q(uint32_t a) {
    return (uint32_t)(((uint64_t)a * 330282857u) >> 40);
}

/* a modulo q, for a below 2^28. */
static inline uint16_t reduce(uint32_t a) {
    return (uint16_t)(a - Q * divide_q(a));
}

static inline uint16_t field_add(uint16_t a, uint16_t b) {
    return reduce((uint32_t)a + b);
}

static inline uint16_t field_subtract(uint16_t a, uint16_t b) {
    return reduce((uint32_t)a + Q - b);
}

static inline uint16_t field_multiply(uint16_t a, uint16_t b) {
    return reduce((uint32_t)a * b);
}

/* --- 4.3: the number-theoretic transform --- */

/* zeta^BitRev7(i) modulo q for i from 0 to 127, with zeta = 17, a
 * primitive 256th root of unity (Appendix A). */
static const uint16_t zeta_powers[128] = {
       1, 1729, 2580, 3289, 2642,  630, 1897,  848,
    1062, 1919,  193,  797, 2786, 3260,  569, 1746,
     296, 2447, 1339, 1476, 3046,   56, 2240, 1333,
    1426, 2094,  535, 2882, 2393, 2879, 1974,  821,
     289,  331, 3253, 1756, 1197, 2304, 2277, 2055,
     650, 1977, 2513,  632, 2865,   33, 1320, 1915,
    2319, 1435,  807,  452, 1438, 2868, 1534, 2402,
    2647, 2617, 1481,  648, 2474, 3110, 1227,  910,
      17, 2761,  583, 2649, 1637,  723, 2288, 1100,
    1409, 2662, 3281,  233,  756, 2156, 3015, 3050,
    1703, 1651, 2789, 1789, 1847,  952, 1461, 2687,
     939, 2308, 2437, 2388,  733, 2337,  268,  641,
    1584, 2298, 2037, 3220,  375, 2549, 2090, 1645,
    1063,  319, 2773,  757, 2099,  561, 2466, 2594,
    2804, 1092,  403, 1026, 1143, 2150, 2775,  886,
    1722, 1212, 1874, 1029, 2110, 2935,  885, 2154,
};

/* zeta^(2 BitRev7(i) + 1) modulo q for i from 0 to 127 (Appendix A). */
static const uint16_t gamma_powers[128] = {
      17, 3312, 2761,  568,  583, 2746, 2649,  680,
    1637, 1692,  723, 2606, 2288, 1041, 1100, 2229,
    1409, 1920, 2662,  667, 3281,   48,  233, 3096,
     756, 2573, 2156, 1173, 3015,  314, 3050,  279,
    1703, 1626, 1651, 1678, 2789,  540, 1789, 1540,
    1847, 1482,  952, 2377, 1461, 1868, 2687,  642,
     939, 2390, 2308, 1021, 2437,  892, 2388,  941,
     733, 2596, 2337,  992,  268, 3061,  641, 2688,
    1584, 1745, 2298, 1031, 2037, 1292, 3220,  109,
     375, 2954, 2549,  780, 2090, 1239, 1645, 1684,
    1063, 2266,  319, 3010, 2773,  556,  757, 2572,
    2099, 1230,  561, 2768, 2466,  863, 2594,  735,
    2804,  525, 1092, 2237,  403, 2926, 1026, 2303,
    1143, 2186, 2150, 1179, 2775,  554,  886, 2443,
    1722, 1607, 1212, 2117, 1874, 1455, 1029, 2300,
    2110, 1219, 2935,  394,  885, 2444, 2154, 1175,
};

/* Algorithm 9, NTT: f becomes its NTT, in place. */
static void ntt(poly *f) {
    uint32_t i = 1;
    for (uint32_t length = 128; length >= 2; length /= 2) {
        for (uint32_t start = 0; start < N; start += 2 * length) {
            uint16_t zeta = zeta_powers[i++];
            for (uint32_t j = start; j < start + length; j++) {
                uint16_t t = field_multiply(zeta, f->c[j + length]);
                f->c[j + length] = field_subtract(f->c[j], t);
                f->c[j] = field_add(f->c[j], t);
            }
        }
    }
}

/* Algorithm 10, NTT^-1: an NTT becomes its polynomial, in place. */
static void ntt_inverse(poly *f) {
    uint32_t i = 127;
    for (uint32_t length = 2; length <= 128; length *= 2) {
        for (uint32_t start = 0; start < N; start += 2 * length) {
            uint16_t zeta = zeta_powers[i--];
            for (uint32_t j = start; j < start + length; j++) {
                uint16_t t = f->c[j];
                f->c[j] = field_add(t, f->c[j + length]);
                f->c[j + length] = field_multiply(zeta, field_subtract(f->c[j + length], t));
            }
        }
    }
    /* 3303 is 128^-1 modulo q. */
    for (uint32_t j = 0; j < N; j++) {
        f->c[j] = field_multiply(f->c[j], 3303);
    }
}

/*
 * h = h + f g, for f, g and h in the NTT domain: Algorithm 11,
 * MultiplyNTTs, with Algorithm 12, BaseCaseMultiply, for each of the 128
 * pairs of coefficients, added to h.
 *
 * Each reduce takes the sum of two products of numbers below q, which is
 * below 2 q^2, about 2^24.4.
 */
static void multiply_ntts_add(poly *h, const poly *f, const poly *g) {
    for (uint32_t i = 0; i < 128; i++) {
        uint32_t a0 = f->c[2 * i], a1 = f->c[2 * i + 1];
        uint32_t b0 = g->c[2 * i], b1 = g->c[2 * i + 1];
        uint32_t c0 = reduce(a0 * b0 + (uint32_t)reduce(a1 * b1) * gamma_powers[i]);
        uint32_t c1 = reduce(a0 * b1 + a1 * b0);
        h->c[2 * i] = field_add(h->c[2 * i], (uint16_t)c0);
        h->c[2 * i + 1] = field_add(h->c[2 * i + 1], (uint16_t)c1);
    }
}

static void poly_add(poly *h, const poly *f) {
    for (uint32_t j = 0; j < N; j++) {
        h->c[j] = field_add(h->c[j], f->c[j]);
    }
}

static void poly_zero(poly *h) {
    for (uint32_t j = 0; j < N; j++) {
        h->c[j] = 0;
    }
}

/* --- 4.2.2: sampling --- */

/*
 * Algorithm 7, SampleNTT: a becomes the NTT of a polynomial drawn
 * uniformly from the XOF's output for rho, first and second, each three
 * bytes giving two 12-bit numbers, kept when below q.
 *
 * The matrix is public: rho is in the encapsulation key. So this is the
 * one place that branches on the bytes it reads.
 */
static void sample_ntt(poly *a, const uint8_t rho[32], uint8_t first, uint8_t second) {
    lsl_keccak xof;
    uint8_t block[LSL_SHAKE128_RATE];
    uint8_t indexes[2] = { first, second };

    lsl_keccak_start(&xof, LSL_SHAKE128_RATE);
    lsl_keccak_absorb(&xof, rho, 32);
    lsl_keccak_absorb(&xof, indexes, 2);
    lsl_shake_finish(&xof);

    uint32_t j = 0;
    while (j < N) {
        /* A block is 56 groups of three bytes. */
        lsl_keccak_squeeze(&xof, block, sizeof block);
        for (uint32_t at = 0; at < sizeof block && j < N; at += 3) {
            uint32_t d1 = block[at] | (uint32_t)(block[at + 1] & 0x0f) << 8;
            uint32_t d2 = block[at + 1] >> 4 | (uint32_t)block[at + 2] << 4;
            if (d1 < Q) {
                a->c[j++] = (uint16_t)d1;
            }
            if (d2 < Q && j < N) {
                a->c[j++] = (uint16_t)d2;
            }
        }
    }
}

/*
 * f = SamplePolyCBD_2(PRF_2(sigma, counter)): Algorithm 8 on the 128 bytes
 * of SHAKE256(sigma || counter). Each coefficient is the sum of two bits
 * less the sum of the next two, from -2 to 2, modulo q: a byte gives two
 * coefficients, its low four bits the first.
 */
static void sample_cbd2(poly *f, const uint8_t sigma[32], uint8_t counter) {
    uint8_t input[33];
    uint8_t bytes[128];

    for (uint32_t i = 0; i < 32; i++) {
        input[i] = sigma[i];
    }
    input[32] = counter;
    lsl_shake256(input, sizeof input, bytes, sizeof bytes);

    for (uint32_t i = 0; i < 128; i++) {
        uint32_t b = bytes[i];
        for (uint32_t half = 0; half < 2; half++) {
            uint32_t x = (b & 1) + ((b >> 1) & 1);
            uint32_t y = ((b >> 2) & 1) + ((b >> 3) & 1);
            f->c[2 * i + half] = reduce(x + Q - y);
            b >>= 4;
        }
    }
    lsl_wipe(input, sizeof input);
    lsl_wipe(bytes, sizeof bytes);
}

/* --- 4.2.1: compression and encoding --- */

/* Compress_d(x): 2^d x / q rounded to the nearest whole number, modulo
 * 2^d. q is odd, so no value lies halfway, and adding (q - 1) / 2 before
 * dividing rounds to nearest. The dividend is below 2^24. */
static inline uint16_t compress(uint16_t x, uint32_t d) {
    return (uint16_t)(divide_q(((uint32_t)x << d) + 1664) & ((1u << d) - 1));
}

/* Decompress_d(y): q y / 2^d rounded to the nearest whole number, halves
 * up. */
static inline uint16_t decompress(uint16_t y, uint32_t d) {
    return (uint16_t)(((uint32_t)y * Q + (1u << (d - 1))) >> d);
}

/* Algorithm 5, ByteEncode_d: the low d bits of each coefficient, 256 d
 * bits in all, as 32 d bytes, least significant bit first. */
static void pack_bits(uint8_t *out, const poly *f, uint32_t d) {
    uint32_t held = 0, bits = 0;
    for (uint32_t j = 0; j < N; j++) {
        held |= (uint32_t)f->c[j] << bits;
        bits += d;
        while (bits >= 8) {
            *out++ = (uint8_t)held;
            held >>= 8;
            bits -= 8;
        }
    }
}

/* Algorithm 6, ByteDecode_d, for d below 12: 256 numbers of d bits from
 * 32 d bytes. */
static void unpack_bits(poly *f, const uint8_t *in, uint32_t d) {
    uint32_t held = 0, bits = 0;
    for (uint32_t j = 0; j < N; j++) {
        while (bits < d) {
            held |= (uint32_t)*in++ << bits;
            bits += 8;
        }
        f->c[j] = (uint16_t)(held & ((1u << d) - 1));
        held >>= d;
        bits -= d;
    }
}

/* ByteEncode_d(Compress_d(f)). */
static void pack_compressed(uint8_t *out, const poly *f, uint32_t d) {
    poly compressed;
    for (uint32_t j = 0; j < N; j++) {
        compressed.c[j] = compress(f->c[j], d);
    }
    pack_bits(out, &compressed, d);
    lsl_wipe(&compressed, sizeof compressed);
}

/* Decompress_d(ByteDecode_d(in)). */
static void unpack_compressed(poly *f, const uint8_t *in, uint32_t d) {
    unpack_bits(f, in, d);
    for (uint32_t j = 0; j < N; j++) {
        f->c[j] = decompress(f->c[j], d);
    }
}

/* ByteDecode_12, which takes each 12-bit number modulo q. */
static void unpack_12(poly *f, const uint8_t *in) {
    unpack_bits(f, in, 12);
    for (uint32_t j = 0; j < N; j++) {
        f->c[j] = reduce(f->c[j]);
    }
}

/* --- 5: the public-key encryption scheme K-PKE --- */

/*
 * Algorithm 13, K-PKE.KeyGen: from d, write the encryption key, 384 k + 32
 * bytes, at public_key, and the decryption key, 384 k bytes, at secret.
 */
static void pke_keygen(const parameters *p, uint8_t *public_key, uint8_t *secret, const uint8_t d[32]) {
    const uint32_t k = p->k;
    uint8_t g_input[33];
    uint8_t rho_sigma[64];
    poly s[K_MAX], e, a, t;

    /* (rho, sigma) = G(d || k). */
    for (uint32_t i = 0; i < 32; i++) {
        g_input[i] = d[i];
    }
    g_input[32] = (uint8_t)k;
    lsl_sha3_512(g_input, sizeof g_input, rho_sigma);
    /* rho is public from here on: it is the end of the encryption key,
     * and the sampler of the matrix branches on what it gives. */
    lsl_ct_public(rho_sigma, 32);
    const uint8_t *rho = rho_sigma;
    const uint8_t *sigma = rho_sigma + 32;

    /* s, then e, each of k polynomials, with N counting from 0. */
    uint8_t counter = 0;
    for (uint32_t i = 0; i < k; i++) {
        sample_cbd2(&s[i], sigma, counter++);
        ntt(&s[i]);
    }
    /* t = A s + e in the NTT domain, a row at a time: A[i][j] is
     * SampleNTT(rho || j || i). */
    for (uint32_t i = 0; i < k; i++) {
        sample_cbd2(&e, sigma, counter++);
        ntt(&e);
        t = e;
        for (uint32_t j = 0; j < k; j++) {
            sample_ntt(&a, rho, (uint8_t)j, (uint8_t)i);
            multiply_ntts_add(&t, &a, &s[j]);
        }
        pack_bits(public_key + 384 * i, &t, 12);
    }
    for (uint32_t i = 0; i < 32; i++) {
        public_key[384 * k + i] = rho[i];
    }
    /* So is the rest of the encryption key, t. */
    lsl_ct_public(public_key, 384 * (size_t)k + 32);
    for (uint32_t i = 0; i < k; i++) {
        pack_bits(secret + 384 * i, &s[i], 12);
    }

    lsl_wipe(g_input, sizeof g_input);
    lsl_wipe(rho_sigma, sizeof rho_sigma);
    lsl_wipe(s, sizeof s);
    lsl_wipe(&e, sizeof e);
    lsl_wipe(&t, sizeof t);
}

/*
 * Algorithm 14, K-PKE.Encrypt: write at ciphertext the encryption of the
 * 32-byte message m under public_key with the randomness r.
 */
static void pke_encrypt(const parameters *p, uint8_t *ciphertext, const uint8_t *public_key,
                        const uint8_t m[32], const uint8_t r[32]) {
    const uint32_t k = p->k;
    const uint8_t *rho = public_key + 384 * k;
    poly y[K_MAX], e, a, u, v, mu;

    /* y, then e1, each of k polynomials, then e2, with N counting from 0. */
    uint8_t counter = 0;
    for (uint32_t i = 0; i < k; i++) {
        sample_cbd2(&y[i], r, counter++);
        ntt(&y[i]);
    }

    /* u = NTT^-1(A^T y) + e1, a row at a time: the entry of A^T at
     * (i, j) is A[j][i], SampleNTT(rho || i || j). */
    for (uint32_t i = 0; i < k; i++) {
        poly_zero(&u);
        for (uint32_t j = 0; j < k; j++) {
            sample_ntt(&a, rho, (uint8_t)i, (uint8_t)j);
            multiply_ntts_add(&u, &a, &y[j]);
        }
        ntt_inverse(&u);
        sample_cbd2(&e, r, counter++);
        poly_add(&u, &e);
        pack_compressed(ciphertext + 32 * p->du * i, &u, p->du);
    }

    /* v = NTT^-1(t^T y) + e2 + mu. */
    poly_zero(&v);
    for (uint32_t i = 0; i < k; i++) {
        unpack_12(&a, public_key + 384 * i);
        multiply_ntts_add(&v, &a, &y[i]);
    }
    ntt_inverse(&v);
    sample_cbd2(&e, r, counter);
    poly_add(&v, &e);

    /* mu = Decompress_1(ByteDecode_1(m)): 1665, q / 2 rounded up, where
     * the message's bit is 1, and 0 where it is 0. The bit goes through a
     * barrier, so that the compiler cannot make the choice a branch. */
    for (uint32_t i = 0; i < 32; i++) {
        for (uint32_t bit = 0; bit < 8; bit++) {
            uint32_t one = lsl_ct_hide32((uint32_t)(m[i] >> bit) & 1);
            mu.c[8 * i + bit] = (uint16_t)((0u - one) & 1665);
        }
    }
    poly_add(&v, &mu);
    pack_compressed(ciphertext + 32 * p->du * k, &v, p->dv);

    lsl_wipe(y, sizeof y);
    lsl_wipe(&e, sizeof e);
    lsl_wipe(&u, sizeof u);
    lsl_wipe(&v, sizeof v);
    lsl_wipe(&mu, sizeof mu);
}

/*
 * Algorithm 15, K-PKE.Decrypt: write at m the 32-byte message that
 * ciphertext holds for the decryption key at secret.
 */
static void pke_decrypt(const parameters *p, uint8_t m[32], const uint8_t *secret, const uint8_t *ciphertext) {
    const uint32_t k = p->k;
    poly u, s, v, w;

    /* w = v - NTT^-1(s^T NTT(u)). */
    poly_zero(&w);
    for (uint32_t i = 0; i < k; i++) {
        unpack_compressed(&u, ciphertext + 32 * p->du * i, p->du);
        ntt(&u);
        unpack_12(&s, secret + 384 * i);
        multiply_ntts_add(&w, &s, &u);
    }
    ntt_inverse(&w);
    unpack_compressed(&v, ciphertext + 32 * p->du * k, p->dv);
    for (uint32_t j = 0; j < N; j++) {
        w.c[j] = field_subtract(v.c[j], w.c[j]);
    }

    /* m = ByteEncode_1(Compress_1(w)): a bit is 1 where the coefficient
     * is nearer q / 2 than 0. */
    for (uint32_t i = 0; i < 32; i++) {
        uint32_t byte = 0;
        for (uint32_t bit = 0; bit < 8; bit++) {
            byte |= (uint32_t)compress(w.c[8 * i + bit], 1) << bit;
        }
        m[i] = (uint8_t)byte;
    }
    /* Rounded from numbers that the secret key made (ct.h). */
    lsl_ct_inherit(m, 32, &w, sizeof w);

    lsl_wipe(&u, sizeof u);
    lsl_wipe(&s, sizeof s);
    lsl_wipe(&v, sizeof v);
    lsl_wipe(&w, sizeof w);
}

/* --- 6: the internal algorithms of ML-KEM --- */

/* The bytes of an encapsulation key, and of the K-PKE keys inside it. */
#define PKE_SECRET_BYTES(k) (384 * (size_t)(k))
#define PUBLIC_KEY_BYTES(k) (384 * (size_t)(k) + 32)
#define CIPHERTEXT_BYTES(p) (32 * ((size_t)(p)->du * (p)->k + (p)->dv))

/*
 * Algorithm 16, ML-KEM.KeyGen_internal(d, z). The decapsulation key is
 * the K-PKE decryption key, the encapsulation key, its SHA3-256 hash and
 * z, in that order.
 */
static void kem_keygen(const parameters *p, uint8_t *public_key, uint8_t *secret_key, const uint8_t seed[64]) {
    const size_t pke_bytes = PKE_SECRET_BYTES(p->k);
    const size_t public_bytes = PUBLIC_KEY_BYTES(p->k);

    pke_keygen(p, public_key, secret_key, seed);
    for (size_t i = 0; i < public_bytes; i++) {
        secret_key[pke_bytes + i] = public_key[i];
    }
    lsl_sha3_256(public_key, public_bytes, secret_key + pke_bytes + public_bytes);
    for (size_t i = 0; i < 32; i++) {
        secret_key[pke_bytes + public_bytes + 32 + i] = seed[32 + i];
    }
}

/* The modulus check of 7.2: every 12-bit number of the key's first
 * 384 k bytes is below q, so decoding and encoding them changes nothing.
 * The key is public, so this may branch on it. */
static bool public_key_valid(const parameters *p, const uint8_t *public_key) {
    poly t;
    for (uint32_t i = 0; i < p->k; i++) {
        unpack_bits(&t, public_key + 384 * i, 12);
        for (uint32_t j = 0; j < N; j++) {
            if (t.c[j] >= Q) {
                return false;
            }
        }
    }
    return true;
}

/* Algorithm 17, ML-KEM.Encaps_internal(ek, m), after the check of 7.2. */
static bool kem_encapsulate(const parameters *p, uint8_t *ciphertext, uint8_t shared_secret[32],
                            const uint8_t *public_key, const uint8_t m[32]) {
    uint8_t g_input[64];
    uint8_t key_r[64];

    if (!public_key_valid(p, public_key)) {
        return false;
    }

    /* (K, r) = G(m || H(ek)). */
    for (uint32_t i = 0; i < 32; i++) {
        g_input[i] = m[i];
    }
    lsl_sha3_256(public_key, PUBLIC_KEY_BYTES(p->k), g_input + 32);
    lsl_sha3_512(g_input, sizeof g_input, key_r);

    pke_encrypt(p, ciphertext, public_key, m, key_r + 32);
    /* The ciphertext is public from here on. */
    lsl_ct_public(ciphertext, CIPHERTEXT_BYTES(p));
    for (uint32_t i = 0; i < 32; i++) {
        shared_secret[i] = key_r[i];
    }

    lsl_wipe(g_input, sizeof g_input);
    lsl_wipe(key_r, sizeof key_r);
    return true;
}

/* Algorithm 18, ML-KEM.Decaps_internal(dk, c), after the hash check of
 * 7.3. */
static bool kem_decapsulate(const parameters *p, uint8_t shared_secret[32], const uint8_t *secret_key,
                            const uint8_t *ciphertext) {
    const size_t public_bytes = PUBLIC_KEY_BYTES(p->k);
    const size_t ciphertext_bytes = CIPHERTEXT_BYTES(p);
    const uint8_t *pke_secret = secret_key;
    const uint8_t *public_key = secret_key + PKE_SECRET_BYTES(p->k);
    const uint8_t *h = public_key + public_bytes;
    const uint8_t *z = h + 32;
    uint8_t m[32];
    uint8_t g_input[64];
    uint8_t key_r[64];
    uint8_t rejection[32];
    uint8_t again[LSL_MLKEM1024_CIPHERTEXT_BYTES];
    lsl_keccak j;

    /* The key must hold the hash of the encapsulation key it holds. Both
     * are public, and so is whether they agree. */
    lsl_sha3_256(public_key, public_bytes, g_input);
    uint32_t damaged = lsl_ct_differ(g_input, h, 32);
    lsl_ct_public(&damaged, sizeof damaged);
    if (damaged != 0) {
        return false;
    }

    /* m' = K-PKE.Decrypt(dk, c), and (K', r') = G(m' || h). */
    pke_decrypt(p, m, pke_secret, ciphertext);
    for (uint32_t i = 0; i < 32; i++) {
        g_input[i] = m[i];
        g_input[32 + i] = h[i];
    }
    lsl_sha3_512(g_input, sizeof g_input, key_r);

    /* The key given when the ciphertext is rejected: J(z || c), 32 bytes
     * of SHAKE256. */
    lsl_keccak_start(&j, LSL_SHAKE256_RATE);
    lsl_keccak_absorb(&j, z, 32);
    lsl_keccak_absorb(&j, ciphertext, ciphertext_bytes);
    lsl_shake_finish(&j);
    lsl_keccak_squeeze(&j, rejection, sizeof rejection);

    /* Encrypt m' again with r'. A ciphertext made by Encaps comes out the
     * same; any other is rejected, by giving the other key, with no branch
     * on which. */
    pke_encrypt(p, again, public_key, m, key_r + 32);
    /* Unlike the one that came, the ciphertext made again is a secret:
     * whether the two agree is what an attacker asks (ct.h). */
    lsl_ct_inherit(again, ciphertext_bytes, m, sizeof m);
    uint32_t rejected = lsl_ct_differ(ciphertext, again, ciphertext_bytes);
    for (uint32_t i = 0; i < 32; i++) {
        shared_secret[i] = key_r[i];
    }
    lsl_ct_copy_if(rejected, shared_secret, rejection, 32);

    lsl_wipe(m, sizeof m);
    lsl_wipe(g_input, sizeof g_input);
    lsl_wipe(key_r, sizeof key_r);
    lsl_wipe(rejection, sizeof rejection);
    lsl_wipe(again, sizeof again);
    lsl_wipe(&j, sizeof j);
    lsl_wipe(&rejected, sizeof rejected);
    return true;
}

/* --- The two parameter sets --- */

void lsl_mlkem768_keygen(uint8_t public_key[LSL_MLKEM768_PUBLIC_KEY_BYTES],
                         uint8_t secret_key[LSL_MLKEM768_SECRET_KEY_BYTES],
                         const uint8_t seed[LSL_MLKEM_KEYGEN_SEED_BYTES]) {
    kem_keygen(&mlkem768, public_key, secret_key, seed);
}

bool lsl_mlkem768_public_key_valid(const uint8_t public_key[LSL_MLKEM768_PUBLIC_KEY_BYTES]) {
    return public_key_valid(&mlkem768, public_key);
}

bool lsl_mlkem768_encapsulate(uint8_t ciphertext[LSL_MLKEM768_CIPHERTEXT_BYTES],
                              uint8_t shared_secret[LSL_MLKEM_SHARED_SECRET_BYTES],
                              const uint8_t public_key[LSL_MLKEM768_PUBLIC_KEY_BYTES],
                              const uint8_t seed[LSL_MLKEM_ENCAPS_SEED_BYTES]) {
    return kem_encapsulate(&mlkem768, ciphertext, shared_secret, public_key, seed);
}

bool lsl_mlkem768_decapsulate(uint8_t shared_secret[LSL_MLKEM_SHARED_SECRET_BYTES],
                              const uint8_t secret_key[LSL_MLKEM768_SECRET_KEY_BYTES],
                              const uint8_t ciphertext[LSL_MLKEM768_CIPHERTEXT_BYTES]) {
    return kem_decapsulate(&mlkem768, shared_secret, secret_key, ciphertext);
}

void lsl_mlkem1024_keygen(uint8_t public_key[LSL_MLKEM1024_PUBLIC_KEY_BYTES],
                          uint8_t secret_key[LSL_MLKEM1024_SECRET_KEY_BYTES],
                          const uint8_t seed[LSL_MLKEM_KEYGEN_SEED_BYTES]) {
    kem_keygen(&mlkem1024, public_key, secret_key, seed);
}

bool lsl_mlkem1024_public_key_valid(const uint8_t public_key[LSL_MLKEM1024_PUBLIC_KEY_BYTES]) {
    return public_key_valid(&mlkem1024, public_key);
}

bool lsl_mlkem1024_encapsulate(uint8_t ciphertext[LSL_MLKEM1024_CIPHERTEXT_BYTES],
                               uint8_t shared_secret[LSL_MLKEM_SHARED_SECRET_BYTES],
                               const uint8_t public_key[LSL_MLKEM1024_PUBLIC_KEY_BYTES],
                               const uint8_t seed[LSL_MLKEM_ENCAPS_SEED_BYTES]) {
    return kem_encapsulate(&mlkem1024, ciphertext, shared_secret, public_key, seed);
}

bool lsl_mlkem1024_decapsulate(uint8_t shared_secret[LSL_MLKEM_SHARED_SECRET_BYTES],
                               const uint8_t secret_key[LSL_MLKEM1024_SECRET_KEY_BYTES],
                               const uint8_t ciphertext[LSL_MLKEM1024_CIPHERTEXT_BYTES]) {
    return kem_decapsulate(&mlkem1024, shared_secret, secret_key, ciphertext);
}

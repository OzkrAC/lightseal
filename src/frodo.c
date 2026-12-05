/*
 * frodo.c: FrodoKEM-976-SHAKE and FrodoKEM-1344-SHAKE as
 * draft-longa-cfrg-frodokem-03 gives them. No system call, no allocation,
 * no state.
 *
 * Both parameter sets work modulo q = 2^16, so a matrix entry is a 16-bit
 * word and its arithmetic is the word's own: there is nothing to reduce.
 * They differ in the dimension n, in the bits B that an entry of the
 * 8 x 8 message matrix carries, in the error distribution and in the
 * lengths of the seeds. FrodoKEM-640, whose q is 2^15, is not here.
 *
 * The matrix A, n x n, is never held whole: it would be 3.6 MiB for
 * n = 1344. Its rows come one at a time from SHAKE128, and each is used
 * and dropped, which is what keeps these functions to 48 KiB of stack.
 *
 * Nothing branches on a secret or indexes with one. The error sampler
 * compares against every entry of its table, and the comparison is a
 * subtraction's sign. Decapsulation chooses the shared secret with a mask.
 * The matrix A is public: its seed is in the public key.
 */

#include "frodo.h"
#include "ct.h"
#include "keccak.h"

/* The draft's nHat: the message matrix is NBAR x NBAR, the secrets
 * NBAR x n or n x NBAR. */
#define NBAR 8

/* The most n can be, in FrodoKEM-1344. */
#define N_MAX 1344

/* The bytes of seedA, the seed of the matrix A. */
#define SEED_A_BYTES 16

/* The parameters of the draft's Tables 1, 2 and 5 that differ between the
 * two sets. Lengths are in bytes. */
typedef struct {
    uint32_t n;            /* the dimension of the lattice */
    uint32_t extracted;    /* B: the bits a message matrix entry carries */
    uint32_t sec;          /* lensec: s, u, k, pkh and the shared secret */
    uint32_t seed_se;      /* lenSE: the seed of the secret and error */
    uint32_t salt;         /* lensalt */
    uint32_t steps;        /* d: the largest error is +-d */
    const uint16_t *table; /* T_X(0) to T_X(d - 1) */
} parameters;

/* Table 5. T_X(d), 32767, is left out: no 15-bit number is above it, and
 * the sampler never reads it. */
static const uint16_t table976[10] = {
    5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766,
};
static const uint16_t table1344[6] = {
    9142, 23462, 30338, 32361, 32725, 32765,
};

static const parameters frodo976 = {
    .n = 976, .extracted = 3, .sec = 24, .seed_se = 48, .salt = 48, .steps = 10, .table = table976,
};
static const parameters frodo1344 = {
    .n = 1344, .extracted = 4, .sec = 32, .seed_se = 64, .salt = 64, .steps = 6, .table = table1344,
};

/* The bytes of Pack's output for an NBAR x n or n x NBAR matrix, of the
 * public key and of c1 || c2. */
#define MATRIX_BYTES(p) (2 * NBAR * (size_t)(p)->n)
#define PUBLIC_KEY_BYTES(p) (SEED_A_BYTES + MATRIX_BYTES(p))
#define C1_C2_BYTES(p) (MATRIX_BYTES(p) + 2 * NBAR * NBAR)

static inline uint16_t load_le16(const uint8_t *in) {
    return (uint16_t)(in[0] | (uint32_t)in[1] << 8);
}

/* An entry as Pack writes it and Unpack reads it (6.4), for D = 16: its
 * 16 bits from the most significant down, so the high byte first. */
static inline uint16_t load_be16(const uint8_t *in) {
    return (uint16_t)((uint32_t)in[0] << 8 | in[1]);
}

static inline void store_be16(uint8_t *out, uint16_t value) {
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

/* --- 6.5 and 6.6: the error distribution --- */

/*
 * Sample(r): the error that the 16 random bits r give. Bits 1 to 15 are a
 * number t, and the size of the error is how many of T_X(0) to T_X(d - 1)
 * are below t; bit 0 is its sign. The result is modulo 2^16.
 *
 * T_X(i) and t are both below 2^15, so T_X(i) - t as a 16-bit word has
 * its top bit set exactly when t is the larger.
 */
static inline uint16_t sample(const parameters *p, uint16_t r) {
    uint32_t t = r >> 1;
    uint32_t e = 0;
    for (uint32_t i = 0; i < p->steps; i++) {
        e += (uint32_t)(uint16_t)(p->table[i] - t) >> 15;
    }
    uint32_t negative = 0u - (r & 1u);
    return (uint16_t)((e ^ negative) - negative);
}

/* SampleMatrix on the next 16 * count bits of the XOF: count errors, in
 * the order the matrix's rows are read. */
static void sample_many(const parameters *p, lsl_keccak *xof, uint16_t *out, size_t count) {
    uint8_t bytes[128];
    while (count > 0) {
        size_t now = count < sizeof bytes / 2 ? count : sizeof bytes / 2;
        lsl_keccak_squeeze(xof, bytes, 2 * now);
        for (size_t i = 0; i < now; i++) {
            out[i] = sample(p, load_le16(bytes + 2 * i));
        }
        /* Made by comparing: the sign of a difference (ct.h). */
        lsl_ct_inherit(out, 2 * now, bytes, 2 * now);
        out += now;
        count -= now;
    }
    lsl_wipe(bytes, sizeof bytes);
}

/* Start the XOF of the secrets and errors: SHAKE256(prefix || seedSE),
 * with the prefix 0x5F in key generation and 0x96 in encapsulation. */
static void sample_start(const parameters *p, lsl_keccak *xof, uint8_t prefix, const uint8_t *seed_se) {
    lsl_keccak_start(xof, LSL_SHAKE256_RATE);
    lsl_keccak_absorb(xof, &prefix, 1);
    lsl_keccak_absorb(xof, seed_se, p->seed_se);
    lsl_shake_finish(xof);
}

/* --- 6.7.2: the matrix A --- */

/* Row `index` of A = Gen(seedA): the n 16-bit numbers that
 * SHAKE128(index || seedA) gives, the index as two bytes, low byte first. */
static void matrix_row(const parameters *p, uint16_t row[N_MAX], const uint8_t seed_a[SEED_A_BYTES],
                       uint32_t index) {
    uint8_t input[2 + SEED_A_BYTES];
    input[0] = (uint8_t)index;
    input[1] = (uint8_t)(index >> 8);
    for (uint32_t i = 0; i < SEED_A_BYTES; i++) {
        input[2 + i] = seed_a[i];
    }
    /* The bytes go where the words will be, and each word is then read
     * from its own two bytes, so no second buffer is held. */
    uint8_t *bytes = (uint8_t *)row;
    lsl_shake128(input, sizeof input, bytes, 2 * (size_t)p->n);
    for (uint32_t j = 0; j < p->n; j++) {
        row[j] = load_le16(bytes + 2 * j);
    }
}

/* --- 6.3: the message matrix --- */

/* v = v + Encode(u): entry by entry, the next B bits of u, the first as
 * the least significant, moved to the top of the 16-bit word. */
static void encode_add(const parameters *p, uint16_t v[NBAR * NBAR], const uint8_t *u) {
    const uint32_t b = p->extracted;
    uint32_t held = 0, bits = 0;
    for (uint32_t i = 0; i < NBAR * NBAR; i++) {
        while (bits < b) {
            held |= (uint32_t)*u++ << bits;
            bits += 8;
        }
        v[i] = (uint16_t)(v[i] + ((held & ((1u << b) - 1)) << (16 - b)));
        held >>= b;
        bits -= b;
    }
    lsl_wipe(&held, sizeof held);
}

/* u = Decode(m): each entry rounded to its top B bits, which are written
 * the least significant first. 8 * B bytes. */
static void decode(const parameters *p, uint8_t *u, const uint16_t m[NBAR * NBAR]) {
    const uint32_t b = p->extracted;
    uint8_t *const start = u;
    uint32_t held = 0, bits = 0;
    for (uint32_t i = 0; i < NBAR * NBAR; i++) {
        uint32_t rounded = (((uint32_t)m[i] + (1u << (15 - b))) >> (16 - b)) & ((1u << b) - 1);
        held |= rounded << bits;
        bits += b;
        while (bits >= 8) {
            *u++ = (uint8_t)held;
            held >>= 8;
            bits -= 8;
        }
    }
    /* Rounded to their top bits after an addition (ct.h). */
    lsl_ct_inherit(start, (size_t)(u - start), m, sizeof(uint16_t) * NBAR * NBAR);
    lsl_wipe(&held, sizeof held);
}

/* --- 7: the key encapsulation mechanism --- */

/* KeyGenInternal(s, seedSE, z), 7.1.1. */
static void keygen(const parameters *p, uint8_t *public_key, uint8_t *secret_key, const uint8_t *seed) {
    const uint32_t n = p->n;
    const uint8_t *s = seed;
    const uint8_t *seed_se = s + p->sec;
    const uint8_t *z = seed_se + p->seed_se;
    uint16_t st[NBAR * N_MAX]; /* S^T, NBAR x n */
    uint16_t row[N_MAX];
    uint16_t e[NBAR];
    lsl_keccak xof;

    /* seedA = SHAKE256(z, 128 bits). It is public from here on. */
    uint8_t *seed_a = public_key;
    lsl_shake256(z, SEED_A_BYTES, seed_a, SEED_A_BYTES);
    lsl_ct_public(seed_a, SEED_A_BYTES);

    /* S^T first, then E a row at a time as B's rows are made. */
    sample_start(p, &xof, 0x5f, seed_se);
    sample_many(p, &xof, st, NBAR * (size_t)n);

    /* B = A S + E, packed as it is made: row i of B is row i of A times
     * S, plus row i of E. */
    uint8_t *b = public_key + SEED_A_BYTES;
    for (uint32_t i = 0; i < n; i++) {
        matrix_row(p, row, seed_a, i);
        sample_many(p, &xof, e, NBAR);
        for (uint32_t j = 0; j < NBAR; j++) {
            const uint16_t *column = st + (size_t)j * n;
            uint32_t sum = e[j];
            for (uint32_t k = 0; k < n; k++) {
                sum += (uint32_t)row[k] * column[k];
            }
            store_be16(b + 2 * ((size_t)NBAR * i + j), (uint16_t)sum);
        }
    }
    /* B is public from here on, as seedA is: the two are the public key. */
    lsl_ct_public(b, MATRIX_BYTES(p));

    /* sk = s || seedA || b || S^T || pkh, each entry of S^T as two bytes,
     * low byte first, and pkh = SHAKE256(seedA || b). */
    const size_t public_bytes = PUBLIC_KEY_BYTES(p);
    uint8_t *out = secret_key;
    for (uint32_t i = 0; i < p->sec; i++) {
        *out++ = s[i];
    }
    for (size_t i = 0; i < public_bytes; i++) {
        *out++ = public_key[i];
    }
    for (size_t i = 0; i < NBAR * (size_t)n; i++) {
        *out++ = (uint8_t)st[i];
        *out++ = (uint8_t)(st[i] >> 8);
    }
    lsl_shake256(public_key, public_bytes, out, p->sec);

    lsl_wipe(st, sizeof st);
    lsl_wipe(e, sizeof e);
    lsl_wipe(&xof, sizeof xof);
}

/*
 * The encryption inside encapsulation and decapsulation (7.2 and 7.3):
 * c1 || c2 for the message u under public_key, with S', E' and E'' drawn
 * from seedSE.
 *
 * With `out`, the bytes are written there. With `expected`, they are
 * compared with the bytes there and not kept. The result is 0 when
 * everything compared was equal, and all ones otherwise.
 */
static uint32_t encrypt(const parameters *p, uint8_t *out, const uint8_t *expected, const uint8_t *public_key,
                        const uint8_t *seed_se, const uint8_t *u) {
    const uint32_t n = p->n;
    const uint8_t *seed_a = public_key;
    const uint8_t *b = public_key + SEED_A_BYTES;
    uint16_t sp[NBAR * N_MAX]; /* S', NBAR x n */
    uint16_t bp[NBAR * N_MAX]; /* B' = S' A + E', NBAR x n */
    uint16_t v[NBAR * NBAR];   /* V = S' B + E'', then C = V + Encode(u) */
    uint16_t row[N_MAX];
    lsl_keccak xof;

    /* S', then E' into B', then E'' into V. */
    sample_start(p, &xof, 0x96, seed_se);
    sample_many(p, &xof, sp, NBAR * (size_t)n);
    sample_many(p, &xof, bp, NBAR * (size_t)n);
    sample_many(p, &xof, v, NBAR * NBAR);

    /* B' = S' A + E': row k of A, times column k of S', is added to every
     * row of B'. */
    for (uint32_t k = 0; k < n; k++) {
        matrix_row(p, row, seed_a, k);
        for (uint32_t i = 0; i < NBAR; i++) {
            uint16_t *target = bp + (size_t)i * n;
            uint32_t factor = sp[(size_t)i * n + k];
            for (uint32_t j = 0; j < n; j++) {
                target[j] = (uint16_t)(target[j] + factor * row[j]);
            }
        }
    }

    /* V = S' B + E'': row k of B, which the public key holds packed,
     * times column k of S'. */
    for (uint32_t k = 0; k < n; k++) {
        uint32_t b_row[NBAR];
        for (uint32_t j = 0; j < NBAR; j++) {
            b_row[j] = load_be16(b + 2 * ((size_t)NBAR * k + j));
        }
        for (uint32_t i = 0; i < NBAR; i++) {
            uint32_t factor = sp[(size_t)i * n + k];
            for (uint32_t j = 0; j < NBAR; j++) {
                v[NBAR * i + j] = (uint16_t)(v[NBAR * i + j] + factor * b_row[j]);
            }
        }
    }
    encode_add(p, v, u);

    /* c1 = Pack(B') and c2 = Pack(C). */
    uint32_t difference = 0;
    const size_t c1_words = NBAR * (size_t)n;
    for (size_t i = 0; i < c1_words + NBAR * NBAR; i++) {
        uint16_t word = i < c1_words ? bp[i] : v[i - c1_words];
        if (out != nullptr) {
            store_be16(out + 2 * i, word);
        }
        if (expected != nullptr) {
            difference |= (uint32_t)(word ^ load_be16(expected + 2 * i));
        }
    }

    lsl_wipe(sp, sizeof sp);
    lsl_wipe(bp, sizeof bp);
    lsl_wipe(v, sizeof v);
    lsl_wipe(&xof, sizeof xof);
    return lsl_ct_mask_nonzero32(difference);
}

/* seedSE || k = SHAKE256(pkh || u || salt): what encapsulation and
 * decapsulation derive from the message. seedSE's lenSE bytes, then k's
 * lensec, are written at seed_se_k. */
static void derive(const parameters *p, uint8_t *seed_se_k, const uint8_t *pkh, const uint8_t *u,
                   const uint8_t *salt) {
    lsl_keccak hash;
    lsl_keccak_start(&hash, LSL_SHAKE256_RATE);
    lsl_keccak_absorb(&hash, pkh, p->sec);
    lsl_keccak_absorb(&hash, u, p->sec);
    lsl_keccak_absorb(&hash, salt, p->salt);
    lsl_shake_finish(&hash);
    lsl_keccak_squeeze(&hash, seed_se_k, p->seed_se + p->sec);
    lsl_wipe(&hash, sizeof hash);
}

/* ss = SHAKE256(c1 || c2 || salt || k): the whole ciphertext, then k. */
static void shared(const parameters *p, uint8_t *shared_secret, const uint8_t *ciphertext, const uint8_t *k) {
    lsl_keccak hash;
    lsl_keccak_start(&hash, LSL_SHAKE256_RATE);
    lsl_keccak_absorb(&hash, ciphertext, C1_C2_BYTES(p) + p->salt);
    lsl_keccak_absorb(&hash, k, p->sec);
    lsl_shake_finish(&hash);
    lsl_keccak_squeeze(&hash, shared_secret, p->sec);
    lsl_wipe(&hash, sizeof hash);
}

/* The most lenSE + lensec can be, and the most lensec. */
#define SEED_SE_K_MAX (64 + 32)
#define SEC_MAX 32

/* Encapsulation, 7.2, with u and salt given. */
static void encapsulate(const parameters *p, uint8_t *ciphertext, uint8_t *shared_secret,
                        const uint8_t *public_key, const uint8_t *seed) {
    const uint8_t *u = seed;
    const uint8_t *salt = seed + p->sec;
    uint8_t pkh[SEC_MAX];
    uint8_t seed_se_k[SEED_SE_K_MAX];

    lsl_shake256(public_key, PUBLIC_KEY_BYTES(p), pkh, p->sec);
    derive(p, seed_se_k, pkh, u, salt);
    (void)encrypt(p, ciphertext, nullptr, public_key, seed_se_k, u);
    for (uint32_t i = 0; i < p->salt; i++) {
        ciphertext[C1_C2_BYTES(p) + i] = salt[i];
    }
    /* The ciphertext is public from here on. */
    lsl_ct_public(ciphertext, C1_C2_BYTES(p) + p->salt);
    shared(p, shared_secret, ciphertext, seed_se_k + p->seed_se);

    lsl_wipe(seed_se_k, sizeof seed_se_k);
}

/* Decapsulation, 7.3. */
static void decapsulate(const parameters *p, uint8_t *shared_secret, const uint8_t *secret_key,
                        const uint8_t *ciphertext) {
    const uint32_t n = p->n;
    const uint8_t *s = secret_key;
    const uint8_t *public_key = s + p->sec;
    const uint8_t *st = public_key + PUBLIC_KEY_BYTES(p); /* S^T, low bytes first */
    const uint8_t *pkh = st + MATRIX_BYTES(p);
    const uint8_t *c1 = ciphertext;
    const uint8_t *c2 = c1 + MATRIX_BYTES(p);
    const uint8_t *salt = c2 + 2 * NBAR * NBAR;
    uint16_t m[NBAR * NBAR];
    uint8_t u[SEC_MAX];
    uint8_t seed_se_k[SEED_SE_K_MAX];

    /* M = C - B' S: the entry at (i, j) is C's, less row i of B' times
     * row j of S^T. Both are read where they lie. */
    for (uint32_t i = 0; i < NBAR; i++) {
        for (uint32_t j = 0; j < NBAR; j++) {
            const uint8_t *b_row = c1 + 2 * (size_t)i * n;
            const uint8_t *s_row = st + 2 * (size_t)j * n;
            uint32_t sum = 0;
            for (uint32_t k = 0; k < n; k++) {
                sum += (uint32_t)load_be16(b_row + 2 * k) * load_le16(s_row + 2 * k);
            }
            m[NBAR * i + j] = (uint16_t)(load_be16(c2 + 2 * (NBAR * i + j)) - sum);
        }
    }
    decode(p, u, m);

    /* Encrypt u' again as Encaps would have, and compare. A ciphertext
     * that Encaps made comes out the same and gives k'; any other gives
     * s in its place, with no branch on which. */
    derive(p, seed_se_k, pkh, u, salt);
    uint32_t rejected = encrypt(p, nullptr, ciphertext, public_key, seed_se_k, u);
    uint8_t *k = seed_se_k + p->seed_se;
    lsl_ct_copy_if(rejected, k, s, p->sec);
    shared(p, shared_secret, ciphertext, k);

    lsl_wipe(m, sizeof m);
    lsl_wipe(u, sizeof u);
    lsl_wipe(seed_se_k, sizeof seed_se_k);
    lsl_wipe(&rejected, sizeof rejected);
}

/* --- The two parameter sets --- */

void lsl_frodo976_keygen(uint8_t public_key[LSL_FRODO976_PUBLIC_KEY_BYTES],
                         uint8_t secret_key[LSL_FRODO976_SECRET_KEY_BYTES],
                         const uint8_t seed[LSL_FRODO976_KEYGEN_SEED_BYTES]) {
    keygen(&frodo976, public_key, secret_key, seed);
}

void lsl_frodo976_encapsulate(uint8_t ciphertext[LSL_FRODO976_CIPHERTEXT_BYTES],
                              uint8_t shared_secret[LSL_FRODO976_SHARED_SECRET_BYTES],
                              const uint8_t public_key[LSL_FRODO976_PUBLIC_KEY_BYTES],
                              const uint8_t seed[LSL_FRODO976_ENCAPS_SEED_BYTES]) {
    encapsulate(&frodo976, ciphertext, shared_secret, public_key, seed);
}

void lsl_frodo976_decapsulate(uint8_t shared_secret[LSL_FRODO976_SHARED_SECRET_BYTES],
                              const uint8_t secret_key[LSL_FRODO976_SECRET_KEY_BYTES],
                              const uint8_t ciphertext[LSL_FRODO976_CIPHERTEXT_BYTES]) {
    decapsulate(&frodo976, shared_secret, secret_key, ciphertext);
}

void lsl_frodo1344_keygen(uint8_t public_key[LSL_FRODO1344_PUBLIC_KEY_BYTES],
                          uint8_t secret_key[LSL_FRODO1344_SECRET_KEY_BYTES],
                          const uint8_t seed[LSL_FRODO1344_KEYGEN_SEED_BYTES]) {
    keygen(&frodo1344, public_key, secret_key, seed);
}

void lsl_frodo1344_encapsulate(uint8_t ciphertext[LSL_FRODO1344_CIPHERTEXT_BYTES],
                               uint8_t shared_secret[LSL_FRODO1344_SHARED_SECRET_BYTES],
                               const uint8_t public_key[LSL_FRODO1344_PUBLIC_KEY_BYTES],
                               const uint8_t seed[LSL_FRODO1344_ENCAPS_SEED_BYTES]) {
    encapsulate(&frodo1344, ciphertext, shared_secret, public_key, seed);
}

void lsl_frodo1344_decapsulate(uint8_t shared_secret[LSL_FRODO1344_SHARED_SECRET_BYTES],
                               const uint8_t secret_key[LSL_FRODO1344_SECRET_KEY_BYTES],
                               const uint8_t ciphertext[LSL_FRODO1344_CIPHERTEXT_BYTES]) {
    decapsulate(&frodo1344, shared_secret, secret_key, ciphertext);
}

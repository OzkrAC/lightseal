/*
 * hybrid.c: keys, and the key encapsulation mechanism made of ML-KEM-1024,
 * FrodoKEM-1344 and X448 (docs/design.md, D2 and D3; docs/format.md,
 * Keys and The KEM).
 *
 * Each of the three runs whole and on its own: its own key pair, its own
 * randomness, its own part of the ciphertext. What joins them is one
 * SHA3-256 over the three shared secrets, the whole ciphertext, the whole
 * public key and a label. With every ciphertext and public key in the
 * hash, the result is a secret while any one of the three is a sound
 * mechanism, whatever the other two turn out to be, and it is tied to
 * this ciphertext and this public key and no other.
 */

#include "hybrid.h"
#include "ct.h"
#include "keccak.h"
#include "random.h"

/* The labels are 32-byte fields: the text, then zeros. Each use of a hash
 * in lightseal has its own, so no two uses can be given the same input
 * (docs/format.md, Labels). */
static const uint8_t label_secret_key[32] = "lightseal KEM 1 secret key";
static const uint8_t label_kem[32] = "lightseal KEM 1";
static const uint8_t label_fingerprint[32] = "lightseal KEM 1 fingerprint";

/* Where ML-KEM-1024's decapsulation key holds its encapsulation key
 * (FIPS 203, Algorithm 16: after the 384 k bytes of the K-PKE key), and
 * FrodoKEM-1344's secret key its public key (after s). */
#define MLKEM_PUBLIC_IN_SECRET 1536
#define FRODO_PUBLIC_IN_SECRET 32

/* --- Keys --- */

lsl_status lsl_secret_key_generate(uint8_t secret_key[LSL_SECRET_KEY_BYTES]) {
    return lsl_random_system(nullptr, secret_key, LSL_SECRET_KEY_BYTES) ? LSL_OK : LSL_ERROR_RANDOM;
}

lsl_status lsl_shared_key_generate(uint8_t shared_key[LSL_SHARED_KEY_BYTES]) {
    return lsl_random_system(nullptr, shared_key, LSL_SHARED_KEY_BYTES) ? LSL_OK : LSL_ERROR_RANDOM;
}

void lsl_keypair_expand(lsl_keypair *keypair, const uint8_t secret_key[LSL_SECRET_KEY_BYTES]) {
    uint8_t seeds[LSL_KEYPAIR_SEED_BYTES];
    uint8_t mlkem_public[LSL_MLKEM1024_PUBLIC_KEY_BYTES];
    uint8_t frodo_public[LSL_FRODO1344_PUBLIC_KEY_BYTES];
    lsl_keccak expand;

    /* SHAKE256(label || secret key): ML-KEM's seed, then FrodoKEM's, then
     * X448's scalar. */
    lsl_keccak_start(&expand, LSL_SHAKE256_RATE);
    lsl_keccak_absorb(&expand, label_secret_key, sizeof label_secret_key);
    lsl_keccak_absorb(&expand, secret_key, LSL_SECRET_KEY_BYTES);
    lsl_shake_finish(&expand);
    lsl_keccak_squeeze(&expand, seeds, sizeof seeds);

    const uint8_t *mlkem_seed = seeds;
    const uint8_t *frodo_seed = mlkem_seed + LSL_MLKEM_KEYGEN_SEED_BYTES;
    const uint8_t *scalar = frodo_seed + LSL_FRODO1344_KEYGEN_SEED_BYTES;

    /* The two secret keys hold their public keys, so the copies that key
     * generation also writes are dropped. */
    lsl_mlkem1024_keygen(mlkem_public, keypair->mlkem, mlkem_seed);
    lsl_frodo1344_keygen(frodo_public, keypair->frodo, frodo_seed);
    for (size_t i = 0; i < LSL_X448_BYTES; i++) {
        keypair->x448_secret[i] = scalar[i];
    }
    lsl_x448_base(keypair->x448_public, scalar);
    lsl_ct_public(keypair->x448_public, LSL_X448_BYTES);

    lsl_wipe(seeds, sizeof seeds);
    lsl_wipe(&expand, sizeof expand);
}

void lsl_keypair_public_key(const lsl_keypair *keypair, uint8_t public_key[LSL_PUBLIC_KEY_BYTES]) {
    const uint8_t *mlkem = keypair->mlkem + MLKEM_PUBLIC_IN_SECRET;
    const uint8_t *frodo = keypair->frodo + FRODO_PUBLIC_IN_SECRET;
    for (size_t i = 0; i < LSL_MLKEM1024_PUBLIC_KEY_BYTES; i++) {
        public_key[LSL_PUBLIC_MLKEM_OFFSET + i] = mlkem[i];
    }
    for (size_t i = 0; i < LSL_FRODO1344_PUBLIC_KEY_BYTES; i++) {
        public_key[LSL_PUBLIC_FRODO_OFFSET + i] = frodo[i];
    }
    for (size_t i = 0; i < LSL_X448_BYTES; i++) {
        public_key[LSL_PUBLIC_X448_OFFSET + i] = keypair->x448_public[i];
    }
}

void lsl_keypair_wipe(lsl_keypair *keypair) {
    lsl_wipe(keypair, sizeof *keypair);
}

void lsl_bytes_wipe(void *bytes, size_t length) {
    lsl_wipe(bytes, length);
}

lsl_status lsl_public_key_check(const uint8_t public_key[LSL_PUBLIC_KEY_BYTES]) {
    /* ML-KEM's part must hold numbers below q (FIPS 203, 7.2). Every
     * string is a FrodoKEM public key. X448's part must not be a point
     * of small order, which gives every sender the same value: zeros. */
    if (!lsl_mlkem1024_public_key_valid(public_key + LSL_PUBLIC_MLKEM_OFFSET) ||
        lsl_x448_small_order(public_key + LSL_PUBLIC_X448_OFFSET)) {
        return LSL_ERROR_PUBLIC_KEY;
    }
    return LSL_OK;
}

void lsl_public_key_fingerprint(uint8_t fingerprint[LSL_FINGERPRINT_BYTES],
                                const uint8_t public_key[LSL_PUBLIC_KEY_BYTES]) {
    lsl_keccak hash;
    lsl_keccak_start(&hash, LSL_SHAKE256_RATE);
    lsl_keccak_absorb(&hash, label_fingerprint, sizeof label_fingerprint);
    lsl_keccak_absorb(&hash, public_key, LSL_PUBLIC_KEY_BYTES);
    lsl_shake_finish(&hash);
    lsl_keccak_squeeze(&hash, fingerprint, LSL_FINGERPRINT_BYTES);
}

/* --- The key encapsulation mechanism --- */

/*
 * The shared secret: SHA3-256 of the three shared secrets, the
 * ciphertext, the public key and the label, in that order, ML-KEM's part
 * first in each, then FrodoKEM's, then X448's. Every field has one
 * length, so the bytes hashed can be read back in one way only.
 *
 * The public key is given in its three parts, since a key pair holds them
 * apart.
 */
static void combine(uint8_t shared_secret[LSL_KEM_SHARED_SECRET_BYTES],
                    const uint8_t mlkem_secret[LSL_MLKEM_SHARED_SECRET_BYTES],
                    const uint8_t frodo_secret[LSL_FRODO1344_SHARED_SECRET_BYTES],
                    const uint8_t x448_secret[LSL_X448_BYTES],
                    const uint8_t ciphertext[LSL_KEM_CIPHERTEXT_BYTES],
                    const uint8_t mlkem_public[LSL_MLKEM1024_PUBLIC_KEY_BYTES],
                    const uint8_t frodo_public[LSL_FRODO1344_PUBLIC_KEY_BYTES],
                    const uint8_t x448_public[LSL_X448_BYTES]) {
    lsl_keccak hash;
    lsl_keccak_start(&hash, LSL_SHA3_256_RATE);
    lsl_keccak_absorb(&hash, mlkem_secret, LSL_MLKEM_SHARED_SECRET_BYTES);
    lsl_keccak_absorb(&hash, frodo_secret, LSL_FRODO1344_SHARED_SECRET_BYTES);
    lsl_keccak_absorb(&hash, x448_secret, LSL_X448_BYTES);
    lsl_keccak_absorb(&hash, ciphertext, LSL_KEM_CIPHERTEXT_BYTES);
    lsl_keccak_absorb(&hash, mlkem_public, LSL_MLKEM1024_PUBLIC_KEY_BYTES);
    lsl_keccak_absorb(&hash, frodo_public, LSL_FRODO1344_PUBLIC_KEY_BYTES);
    lsl_keccak_absorb(&hash, x448_public, LSL_X448_BYTES);
    lsl_keccak_absorb(&hash, label_kem, sizeof label_kem);
    lsl_sha3_finish(&hash);
    lsl_keccak_squeeze(&hash, shared_secret, LSL_KEM_SHARED_SECRET_BYTES);
    lsl_wipe(&hash, sizeof hash);
}

bool lsl_kem_encapsulate_seeded(uint8_t ciphertext[LSL_KEM_CIPHERTEXT_BYTES],
                                uint8_t shared_secret[LSL_KEM_SHARED_SECRET_BYTES],
                                const uint8_t public_key[LSL_PUBLIC_KEY_BYTES],
                                const uint8_t seed[LSL_KEM_ENCAPS_SEED_BYTES]) {
    const uint8_t *mlkem_public = public_key + LSL_PUBLIC_MLKEM_OFFSET;
    const uint8_t *frodo_public = public_key + LSL_PUBLIC_FRODO_OFFSET;
    const uint8_t *x448_public = public_key + LSL_PUBLIC_X448_OFFSET;
    const uint8_t *mlkem_seed = seed;
    const uint8_t *frodo_seed = mlkem_seed + LSL_MLKEM_ENCAPS_SEED_BYTES;
    const uint8_t *scalar = frodo_seed + LSL_FRODO1344_ENCAPS_SEED_BYTES;
    uint8_t mlkem_secret[LSL_MLKEM_SHARED_SECRET_BYTES];
    uint8_t frodo_secret[LSL_FRODO1344_SHARED_SECRET_BYTES];
    uint8_t x448_secret[LSL_X448_BYTES];

    /* ML-KEM goes first: it is the one that can refuse the key. */
    if (!lsl_mlkem1024_encapsulate(ciphertext + LSL_CIPHERTEXT_MLKEM_OFFSET, mlkem_secret, mlkem_public,
                                   mlkem_seed)) {
        lsl_wipe(ciphertext, LSL_KEM_CIPHERTEXT_BYTES);
        lsl_wipe(shared_secret, LSL_KEM_SHARED_SECRET_BYTES);
        return false;
    }
    lsl_frodo1344_encapsulate(ciphertext + LSL_CIPHERTEXT_FRODO_OFFSET, frodo_secret, frodo_public, frodo_seed);

    /* X448 as a mechanism: a key pair made for this ciphertext alone,
     * whose public key is the ciphertext and whose shared secret is the
     * Diffie-Hellman value with the recipient's key. That value is all
     * zeros for the few recipient keys that are points of small order,
     * which no key generation gives: such a key is refused (RFC 7748,
     * 6.2; docs/format.md, The KEM). */
    uint8_t *x448_ciphertext = ciphertext + LSL_CIPHERTEXT_X448_OFFSET;
    lsl_x448_base(x448_ciphertext, scalar);
    lsl_ct_public(x448_ciphertext, LSL_X448_BYTES);
    const bool sound = lsl_x448(x448_secret, scalar, x448_public);

    if (sound) {
        combine(shared_secret, mlkem_secret, frodo_secret, x448_secret, ciphertext, mlkem_public, frodo_public,
                x448_public);
    } else {
        lsl_wipe(ciphertext, LSL_KEM_CIPHERTEXT_BYTES);
        lsl_wipe(shared_secret, LSL_KEM_SHARED_SECRET_BYTES);
    }

    lsl_wipe(mlkem_secret, sizeof mlkem_secret);
    lsl_wipe(frodo_secret, sizeof frodo_secret);
    lsl_wipe(x448_secret, sizeof x448_secret);
    return sound;
}

lsl_status lsl_kem_encapsulate(uint8_t ciphertext[LSL_KEM_CIPHERTEXT_BYTES],
                               uint8_t shared_secret[LSL_KEM_SHARED_SECRET_BYTES],
                               const uint8_t public_key[LSL_PUBLIC_KEY_BYTES]) {
    uint8_t seed[LSL_KEM_ENCAPS_SEED_BYTES];
    lsl_status status = LSL_OK;

    if (lsl_public_key_check(public_key) != LSL_OK) {
        status = LSL_ERROR_PUBLIC_KEY;
    } else if (!lsl_random_system(nullptr, seed, sizeof seed)) {
        status = LSL_ERROR_RANDOM;
    } else if (!lsl_kem_encapsulate_seeded(ciphertext, shared_secret, public_key, seed)) {
        status = LSL_ERROR_PUBLIC_KEY;
    }
    if (status != LSL_OK) {
        lsl_wipe(ciphertext, LSL_KEM_CIPHERTEXT_BYTES);
        lsl_wipe(shared_secret, LSL_KEM_SHARED_SECRET_BYTES);
    }
    lsl_wipe(seed, sizeof seed);
    return status;
}

lsl_status lsl_kem_decapsulate(uint8_t shared_secret[LSL_KEM_SHARED_SECRET_BYTES], const lsl_keypair *keypair,
                               const uint8_t ciphertext[LSL_KEM_CIPHERTEXT_BYTES]) {
    uint8_t mlkem_secret[LSL_MLKEM_SHARED_SECRET_BYTES];
    uint8_t frodo_secret[LSL_FRODO1344_SHARED_SECRET_BYTES];
    uint8_t x448_secret[LSL_X448_BYTES];

    /* ML-KEM checks the key it is given (FIPS 203, 7.3): one that was
     * wiped or never expanded fails here, before anything is derived
     * from it, since a key pair of zeros is one that everybody knows. */
    if (!lsl_mlkem1024_decapsulate(mlkem_secret, keypair->mlkem, ciphertext + LSL_CIPHERTEXT_MLKEM_OFFSET)) {
        lsl_wipe(shared_secret, LSL_KEM_SHARED_SECRET_BYTES);
        return LSL_ERROR_ARGUMENT;
    }
    lsl_frodo1344_decapsulate(frodo_secret, keypair->frodo, ciphertext + LSL_CIPHERTEXT_FRODO_OFFSET);

    /* X448 gives all zeros when the ciphertext's point is one of small
     * order. No encapsulation makes such a ciphertext, anyone can see
     * that it is one, and it is refused (RFC 7748, 6.2). The two lattice
     * parts never refuse a ciphertext: this is the one that can. */
    const bool sound =
        lsl_x448(x448_secret, keypair->x448_secret, ciphertext + LSL_CIPHERTEXT_X448_OFFSET);

    if (sound) {
        combine(shared_secret, mlkem_secret, frodo_secret, x448_secret, ciphertext,
                keypair->mlkem + MLKEM_PUBLIC_IN_SECRET, keypair->frodo + FRODO_PUBLIC_IN_SECRET,
                keypair->x448_public);
    } else {
        lsl_wipe(shared_secret, LSL_KEM_SHARED_SECRET_BYTES);
    }

    lsl_wipe(mlkem_secret, sizeof mlkem_secret);
    lsl_wipe(frodo_secret, sizeof frodo_secret);
    lsl_wipe(x448_secret, sizeof x448_secret);
    return sound ? LSL_OK : LSL_ERROR_CIPHERTEXT;
}

/* --- Statuses --- */

const char *lsl_status_text(lsl_status status) {
    switch (status) {
    case LSL_OK:
        return "no error";
    case LSL_ERROR_RANDOM:
        return "the kernel gave no random bytes";
    case LSL_ERROR_PUBLIC_KEY:
        return "a public key is damaged or is not a public key";
    case LSL_ERROR_ARGUMENT:
        return "the call was given something it cannot work with";
    case LSL_ERROR_CAPACITY:
        return "the output buffer is too small";
    case LSL_ERROR_FORMAT:
        return "not a sealed message that this version reads, or one cut short";
    case LSL_ERROR_SHARED_KEY:
        return "the message needs a shared key and none was given, or was sealed without one";
    case LSL_ERROR_NOT_RECIPIENT:
        return "the message was not sealed to this key";
    case LSL_ERROR_AUTHENTICATION:
        return "the message was changed or damaged, or the shared key is not the one it was sealed with";
    case LSL_ERROR_CIPHERTEXT:
        return "a ciphertext is one that no encapsulation makes";
    }
    return "unknown status";
}

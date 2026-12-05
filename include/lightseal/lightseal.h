/*
 * lightseal: encryption to public keys, and with shared keys, that is
 * meant to hold against a quantum computer and against a failure of any
 * one of the problems it rests on.
 *
 * Three things are here, each built on the one before:
 *
 *   keys      A secret key is 32 random bytes. Its public key is three
 *             public keys in a row: ML-KEM-1024's (FIPS 203, a structured
 *             lattice), FrodoKEM-1344's (plain learning with errors, a
 *             lattice with no structure) and X448's (an elliptic curve).
 *
 *   the KEM   lsl_kem_encapsulate makes a ciphertext for a public key and
 *             the 32-byte secret it carries, and lsl_kem_decapsulate gets
 *             the secret back with the secret key. The secret is a hash
 *             of all three algorithms' secrets, ciphertexts and public
 *             keys, so it stays unknown while any one of the three holds.
 *
 *   sealing   lsl_seal encrypts a message to any number of public keys, to
 *             a shared key that both sides already hold, or to both, and
 *             lsl_open decrypts it. lsl_seal_start and lsl_seal_chunk, and
 *             lsl_open_start and lsl_open_chunk, do the same for a message
 *             that is not in memory whole, 64 KiB at a time.
 *
 * docs/design.md says why these algorithms and what is promised;
 * docs/format.md gives every byte of a key and of a sealed message.
 *
 * What it does not do: it does not say who sealed a message. Anyone with
 * a public key can seal to it. A shared key is the one thing here that
 * tells the opener something about the sealer: that they held it too.
 *
 * No call here allocates. None makes a system call but those that draw
 * random bytes, from the kernel (lc_random_bytes, <lightc/random.h>);
 * each says so. The calls that work with a secret key or seal to a public
 * key use up to 64 KiB of stack; lightc's default coroutine stack is that
 * size, so call them from a thread, or a coroutine made with more. Time
 * taken and memory touched do not depend on secret keys, shared keys or
 * the bytes sealed, only on lengths and on what is public
 * (docs/design.md, P4).
 */

#ifndef LIGHTSEAL_H
#define LIGHTSEAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The version of this library, as MAJOR.MINOR.PATCH. The formats have
 * their own version, which is in every key file and sealed message. */
#define LSL_VERSION_MAJOR 0
#define LSL_VERSION_MINOR 1
#define LSL_VERSION_PATCH 0
#define LSL_VERSION_STRING "0.1.0"

/* What a call reports. LSL_OK is 0; every failure leaves its outputs
 * wiped or untouched, as the call says, and none holds part of a result. */
typedef enum lsl_status {
    LSL_OK = 0,

    /* The kernel gave no random bytes (lc_random_bytes failed, as under a
     * seccomp filter that refuses getrandom). Nothing was made. */
    LSL_ERROR_RANDOM,

    /* A public key is not one: ML-KEM's part of it holds a number that no
     * key generation writes, or X448's part is a point of small order,
     * with which every sender's secret would be the same. The file it
     * came from is damaged, or is not a public key. */
    LSL_ERROR_PUBLIC_KEY,

    /* The call was given what it cannot work with: no recipient and no
     * shared key, more recipients than a header counts, a chunk of the
     * wrong size, a stream that has ended or was never started, a key
     * pair that lsl_keypair_expand did not make, or NULL where the call
     * needs bytes to read or a place to write. */
    LSL_ERROR_ARGUMENT,

    /* The output buffer is too small for the result. */
    LSL_ERROR_CAPACITY,

    /* The bytes are not a sealed message of a version this library
     * reads, or their lengths do not add up: cut short, or not one. */
    LSL_ERROR_FORMAT,

    /* The message was sealed with a shared key and none was given, or
     * without one and one was given. */
    LSL_ERROR_SHARED_KEY,

    /* The message was not sealed to this secret key: none of its stanzas
     * opens with it, or it has stanzas and no secret key was given. */
    LSL_ERROR_NOT_RECIPIENT,

    /* A check failed: the header's tag or a chunk's. The message was
     * changed or damaged after it was sealed, its chunks are out of
     * order or cut short, or the shared key is not the one it was sealed
     * with. Nothing of the failed part is given out. */
    LSL_ERROR_AUTHENTICATION,

    /* A KEM ciphertext is one that no encapsulation makes: X448's part of
     * it is a point of small order, which gives every key pair the same
     * value. Only lsl_kem_decapsulate reports it; opening a message
     * passes over a stanza of this kind as one that is not for this key. */
    LSL_ERROR_CIPHERTEXT,
} lsl_status;

/* A sentence for a status, in English, with no period and no newline,
 * as in "the message was not sealed to this key". Never NULL. */
const char *lsl_status_text(lsl_status status);

/* --- Keys --- */

/* A secret key: 32 bytes from lsl_secret_key_generate. It is all there is
 * to keep: the public key and everything else come from it. */
#define LSL_SECRET_KEY_BYTES 32

/* A public key: ML-KEM-1024's encapsulation key (1568 bytes), then
 * FrodoKEM-1344's public key (21520), then X448's (56). */
#define LSL_PUBLIC_KEY_BYTES 23144

/* A shared key: 32 bytes from lsl_shared_key_generate, which both sides
 * hold before any message. Not a password: see lsl_shared_key_generate. */
#define LSL_SHARED_KEY_BYTES 32

/* A public key's fingerprint: 32 bytes that stand for it when people
 * compare keys. */
#define LSL_FINGERPRINT_BYTES 32

/*
 * A secret key made ready for use: the keys of the three algorithms that
 * it expands to. It holds secrets: wipe it with lsl_keypair_wipe when
 * done. Its fields are the library's own; 46368 bytes.
 */
typedef struct lsl_keypair {
    uint8_t mlkem[3168];     /* ML-KEM-1024's decapsulation key */
    uint8_t frodo[43088];    /* FrodoKEM-1344's secret key */
    uint8_t x448_secret[56]; /* X448's scalar */
    uint8_t x448_public[56]; /* and its public key */
} lsl_keypair;

/*
 * Write a new secret key: 32 random bytes from the kernel.
 *
 * LSL_ERROR_RANDOM, with secret_key wiped, when the kernel gives none.
 */
[[nodiscard, gnu::nonnull]]
lsl_status lsl_secret_key_generate(uint8_t secret_key[LSL_SECRET_KEY_BYTES]);

/*
 * Write a new shared key: 32 random bytes from the kernel.
 *
 * A shared key must come from here, or from 32 bytes as hard to guess:
 * it is used as it is, with no stretching, so a password or anything
 * derived from one alone is not a shared key, and a message sealed with
 * one can be opened by guessing it.
 *
 * LSL_ERROR_RANDOM, with shared_key wiped, when the kernel gives none.
 */
[[nodiscard, gnu::nonnull]]
lsl_status lsl_shared_key_generate(uint8_t shared_key[LSL_SHARED_KEY_BYTES]);

/*
 * Expand a secret key into the key pair it stands for. The same secret
 * key always gives the same pair. This is the slow part of using a
 * secret key, about as long as opening one message, so a program that
 * opens many keeps the pair.
 */
[[gnu::nonnull]]
void lsl_keypair_expand(lsl_keypair *keypair, const uint8_t secret_key[LSL_SECRET_KEY_BYTES]);

/* Write the public key of a key pair: what others seal to. */
[[gnu::nonnull]]
void lsl_keypair_public_key(const lsl_keypair *keypair, uint8_t public_key[LSL_PUBLIC_KEY_BYTES]);

/* Overwrite a key pair with zeros, in a way the compiler does not
 * remove. */
[[gnu::nonnull]]
void lsl_keypair_wipe(lsl_keypair *keypair);

/*
 * Overwrite length bytes with zeros, in a way the compiler does not
 * remove: for a secret key, a shared key, a KEM's secret or a message in
 * a buffer of the caller's that is done with. A plain fill of a buffer
 * that is not read again is one that compilers delete. length may be 0.
 */
void lsl_bytes_wipe(void *bytes, size_t length);

/*
 * Check a public key that came from elsewhere: LSL_OK, or
 * LSL_ERROR_PUBLIC_KEY when it is not one any secret key gives. The calls
 * that take a public key make this check themselves; it is here for a
 * program that wants to refuse a bad key when it is read, not when it is
 * used.
 *
 * It finds damage, not forgery: a key that passes may still be someone
 * else's. Compare fingerprints for that.
 */
[[nodiscard, gnu::nonnull]]
lsl_status lsl_public_key_check(const uint8_t public_key[LSL_PUBLIC_KEY_BYTES]);

/*
 * Write a public key's fingerprint: 32 bytes that differ for any two
 * public keys anyone can find. Two people who read each other the same
 * fingerprint, or its first 16 bytes, hold the same public key.
 */
[[gnu::nonnull]]
void lsl_public_key_fingerprint(uint8_t fingerprint[LSL_FINGERPRINT_BYTES],
                                const uint8_t public_key[LSL_PUBLIC_KEY_BYTES]);

/* --- The key encapsulation mechanism --- */

/* A ciphertext: ML-KEM-1024's (1568 bytes), then FrodoKEM-1344's
 * (21696), then an X448 public key made for it (56). */
#define LSL_KEM_CIPHERTEXT_BYTES 23320

/* The secret a ciphertext carries. */
#define LSL_KEM_SHARED_SECRET_BYTES 32

/*
 * Make a ciphertext for public_key and the secret it carries, from 184
 * random bytes of the kernel's. Only the holder of the secret key can get
 * the secret from the ciphertext, while any one of the three algorithms
 * holds.
 *
 * The secret is 32 bytes that are as good as random to everyone else. Use
 * it as a key, or derive keys from it; it says nothing about who made the
 * ciphertext.
 *
 * LSL_ERROR_PUBLIC_KEY when the key fails lsl_public_key_check, and
 * LSL_ERROR_RANDOM when the kernel gives no random bytes; ciphertext and
 * shared_secret are then wiped.
 */
[[nodiscard, gnu::nonnull]]
lsl_status lsl_kem_encapsulate(uint8_t ciphertext[LSL_KEM_CIPHERTEXT_BYTES],
                               uint8_t shared_secret[LSL_KEM_SHARED_SECRET_BYTES],
                               const uint8_t public_key[LSL_PUBLIC_KEY_BYTES]);

/*
 * Write the secret that ciphertext carries for keypair.
 *
 * A bad ciphertext is not a failure, with one exception. One that was
 * not made for this key, or that was changed, gives 32 bytes that match
 * nobody's and that nobody else can compute, in the same time as a good
 * one: what uses the secret next, such as an authenticated decryption, is
 * what finds out.
 *
 * The exception is LSL_ERROR_CIPHERTEXT, with shared_secret wiped, when
 * X448's part of the ciphertext is a point of small order: anyone can see
 * that it is, and no encapsulation makes one. LSL_ERROR_ARGUMENT, with
 * shared_secret wiped, when keypair is not one that lsl_keypair_expand
 * made: wiped, never expanded, or overwritten.
 */
[[nodiscard, gnu::nonnull]]
lsl_status lsl_kem_decapsulate(uint8_t shared_secret[LSL_KEM_SHARED_SECRET_BYTES], const lsl_keypair *keypair,
                               const uint8_t ciphertext[LSL_KEM_CIPHERTEXT_BYTES]);

/* --- Sealed messages --- */

/*
 * A sealed message is a header and then the message in chunks:
 *
 *   header   LSL_HEADER_BYTES(n) bytes for n recipients: 64 bytes that
 *            say what follows, one stanza for each recipient, which
 *            carries the message's key to that recipient alone, and a
 *            tag that ties the header to the keys.
 *   chunks   each LSL_CHUNK_BYTES of the message, sealed, which adds
 *            LSL_CHUNK_OVERHEAD bytes. The last chunk holds what is left,
 *            which is nothing only when the message is empty.
 *
 * It is lsl_sealed_bytes(length, n) bytes for a message of that length
 * and n recipients, and reveals that length, the number of recipients and
 * whether a shared key was used; it does not name the recipients.
 */

/* The bytes of the message in every chunk but the last. */
#define LSL_CHUNK_BYTES 65536

/* What sealing adds to a chunk. */
#define LSL_CHUNK_OVERHEAD 16

/* The first bytes of a header, from which lsl_header_length tells the
 * length of all of it. */
#define LSL_PRELUDE_BYTES 64

/* A stanza: 8 bytes that say what it is and how long, a KEM ciphertext
 * and the message's key sealed with the ciphertext's secret. */
#define LSL_STANZA_BYTES (8 + LSL_KEM_CIPHERTEXT_BYTES + 32 + 16)

/* The most recipients a message can have. */
#define LSL_RECIPIENTS_MAX 65535

/* The bytes of the header of a message sealed to `recipients` public
 * keys. */
#define LSL_HEADER_BYTES(recipients) \
    ((size_t)LSL_PRELUDE_BYTES + (size_t)(recipients) * LSL_STANZA_BYTES + 32)

/*
 * The bytes of a whole sealed message: the header for recipient_count
 * recipients, and message_length bytes in chunks. 0 when that is more
 * than a size_t holds or recipient_count is above LSL_RECIPIENTS_MAX.
 */
size_t lsl_sealed_bytes(size_t message_length, uint32_t recipient_count);

/*
 * Seal a message that is in memory.
 *
 * recipients is recipient_count pointers, each to a public key of
 * LSL_PUBLIC_KEY_BYTES; the holder of any one of their secret keys can
 * open the message. shared_key is NULL, or a key of LSL_SHARED_KEY_BYTES
 * that the opener must also give. With both, the opener needs a secret
 * key and the shared key. There must be a recipient or a shared key.
 *
 * sealed gets lsl_sealed_bytes(message_length, recipient_count) bytes,
 * and *sealed_length that number; sealed must not overlap message, which
 * may be NULL when message_length is 0. It draws 32 random bytes from the
 * kernel, and when there are recipients 32 more and then 184 for each.
 *
 * LSL_ERROR_ARGUMENT with no recipient and no shared key, or with too
 * many recipients; LSL_ERROR_CAPACITY when sealed_capacity is too small;
 * LSL_ERROR_PUBLIC_KEY when a recipient's key fails lsl_public_key_check;
 * LSL_ERROR_RANDOM when the kernel gives no random bytes. On every
 * failure *sealed_length is 0 and whatever was written to sealed is
 * wiped.
 */
[[nodiscard]]
lsl_status lsl_seal(uint8_t *sealed, size_t sealed_capacity, size_t *sealed_length, const uint8_t *message,
                    size_t message_length, const uint8_t *const *recipients, uint32_t recipient_count,
                    const uint8_t *shared_key);

/*
 * Open a sealed message that is in memory.
 *
 * keypair is NULL, or the key pair of a secret key the message was sealed
 * to. shared_key is NULL, or the shared key it was sealed with. A message
 * sealed to recipients needs keypair; one sealed with a shared key needs
 * shared_key, and one sealed without must not be given one.
 *
 * message gets the message, at most sealed_length bytes less the header
 * and the chunks' overhead, and *message_length its length; message must
 * not overlap sealed, and may be NULL when message_capacity is 0, which
 * is enough for an empty message.
 *
 * LSL_ERROR_FORMAT when the bytes are not a sealed message;
 * LSL_ERROR_SHARED_KEY, LSL_ERROR_NOT_RECIPIENT and
 * LSL_ERROR_AUTHENTICATION as their comments say; LSL_ERROR_CAPACITY when
 * message_capacity is too small. On every failure *message_length is 0
 * and whatever was written to message is wiped: a message is given out
 * whole and checked, or not at all.
 */
[[nodiscard]]
lsl_status lsl_open(uint8_t *message, size_t message_capacity, size_t *message_length, const uint8_t *sealed,
                    size_t sealed_length, const lsl_keypair *keypair, const uint8_t *shared_key);

/*
 * A message being sealed or opened a chunk at a time. Its fields are the
 * library's own. It holds the message's key until the last chunk is done
 * or a call fails; lsl_stream_wipe clears one that is given up before
 * that.
 */
typedef struct lsl_stream {
    uint8_t  key[32];
    uint64_t chunks; /* the chunks done so far */
    uint32_t state;
} lsl_stream;

/*
 * Start sealing: write the header of a message for these recipients and
 * this shared key, as lsl_seal takes them, and make stream ready for
 * lsl_seal_chunk.
 *
 * header gets LSL_HEADER_BYTES(recipient_count) bytes. The random bytes
 * and the failures are lsl_seal's, with header_capacity for
 * sealed_capacity; on failure the header written so far is wiped and the
 * stream is not started.
 */
[[nodiscard]]
lsl_status lsl_seal_start(lsl_stream *stream, uint8_t *header, size_t header_capacity,
                          const uint8_t *const *recipients, uint32_t recipient_count, const uint8_t *shared_key);

/*
 * Seal the next chunk of the message: sealed gets length +
 * LSL_CHUNK_OVERHEAD bytes, to be written after the header and the
 * chunks before it. sealed may be the same pointer as chunk, with room
 * for the overhead; it must not overlap it otherwise.
 *
 * Every chunk but the last is LSL_CHUNK_BYTES long; `last` marks the last
 * one, which is 1 to LSL_CHUNK_BYTES long, or empty when it is the only
 * chunk. So the caller must know that a chunk is the last when it seals
 * it: read ahead. The stream ends with the last chunk.
 *
 * LSL_ERROR_ARGUMENT, with nothing written and the stream as it was, when
 * the length breaks that rule, the stream is not one that is sealing, or
 * a pointer is NULL; chunk may be NULL when length is 0.
 */
[[nodiscard]]
lsl_status lsl_seal_chunk(lsl_stream *stream, uint8_t *sealed, const uint8_t *chunk, size_t length, bool last);

/*
 * From the first LSL_PRELUDE_BYTES of a sealed message, write the length
 * of its whole header at *header_length, so that the header can be read
 * and given to lsl_open_start.
 *
 * LSL_ERROR_FORMAT when they do not start a sealed message of a version
 * this library reads, or give a length no header has. The length comes
 * from the message, which nothing has checked yet: a program that reads
 * messages from strangers sets its own limit on it before it reads or
 * allocates that much (a header is LSL_HEADER_BYTES(n) for n recipients).
 */
[[nodiscard, gnu::nonnull]]
lsl_status lsl_header_length(const uint8_t prelude[LSL_PRELUDE_BYTES], size_t *header_length);

/*
 * Start opening: check a whole header, of the length lsl_header_length
 * gave, find the message's key with keypair and shared_key, as lsl_open
 * takes them, and make stream ready for lsl_open_chunk.
 *
 * LSL_ERROR_FORMAT, LSL_ERROR_SHARED_KEY, LSL_ERROR_NOT_RECIPIENT and
 * LSL_ERROR_AUTHENTICATION as their comments say, and LSL_ERROR_ARGUMENT
 * for a key pair that lsl_keypair_expand did not make; the stream is then
 * not started.
 */
[[nodiscard]]
lsl_status lsl_open_start(lsl_stream *stream, const uint8_t *header, size_t header_length,
                          const lsl_keypair *keypair, const uint8_t *shared_key);

/*
 * Open the next chunk: sealed is the next sealed_length bytes after the
 * header and the chunks before, and chunk gets sealed_length -
 * LSL_CHUNK_OVERHEAD bytes of the message. chunk may be the same pointer
 * as sealed; it must not overlap it otherwise.
 *
 * Every sealed chunk but the last is LSL_CHUNK_BYTES + LSL_CHUNK_OVERHEAD
 * long, and `last` says that nothing follows this one. The bytes of a
 * chunk are given out only when the chunk is whole, in its place and
 * unchanged, so what has been opened so far is always a true start of the
 * message; that it is the whole message is known only when the chunk
 * opened with `last` succeeds. A program that acts on a message before
 * that acts on a message that may have been cut.
 *
 * LSL_ERROR_ARGUMENT, with the stream as it was, when a chunk that is not
 * the last has another length, the stream is not one that is opening, or
 * a pointer is NULL: chunk too, even for the empty chunk of an empty
 * message, which writes nothing there.
 * LSL_ERROR_FORMAT when the last chunk is shorter than the overhead,
 * longer than a chunk, or empty after other chunks. LSL_ERROR_AUTHENTICATION
 * when the chunk fails its check. After those two the stream has ended
 * and chunk is wiped.
 */
[[nodiscard]]
lsl_status lsl_open_chunk(lsl_stream *stream, uint8_t *chunk, const uint8_t *sealed, size_t sealed_length,
                          bool last);

/* Overwrite a stream, and the key it holds, with zeros. */
[[gnu::nonnull]]
void lsl_stream_wipe(lsl_stream *stream);

#endif /* LIGHTSEAL_H */

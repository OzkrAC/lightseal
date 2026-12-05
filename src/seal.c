/*
 * seal.c: sealed messages (docs/format.md, Sealed messages).
 *
 * A message has one key of its own, 32 random bytes, which no one keeps:
 * each recipient's stanza carries it, sealed with the secret of a KEM
 * ciphertext made for that recipient. The key that seals the chunks comes
 * from the message's key, the shared key if there is one, and a hash of
 * the whole header; so does the header's tag. A message sealed with a
 * shared key alone has no stanzas and no key of its own, and the header's
 * random nonce is what makes its keys new.
 *
 * So a header that was changed in any byte, or a shared key that is not
 * the sealer's, gives another tag and another chunk key, and the tag is
 * checked before any chunk is opened. The tag also pins the keys: no two
 * sets of keys that anyone can find give one header the same tag, so
 * every recipient of a message opens the same message or none.
 */

#include "seal.h"
#include "chacha20poly1305.h"
#include "ct.h"
#include "hybrid.h"
#include "keccak.h"

static const uint8_t label_wrap_key[32] = "lightseal v1 wrap key";
static const uint8_t label_header_tag[32] = "lightseal v1 header tag";
static const uint8_t label_payload_key[32] = "lightseal v1 payload key";

/* The first 12 bytes of every header: the name, two zero bytes, and the
 * version of the format. */
static const uint8_t magic[12] = { 'l', 'i', 'g', 'h', 't', 's', 'e', 'a', 'l', 0, 0, LSL_FORMAT_VERSION };

/* Where the fields of the 64-byte prelude lie. */
#define PRELUDE_FLAGS    12
#define PRELUDE_ZERO     13 /* one byte, 0 */
#define PRELUDE_COUNT    14 /* the stanzas: 16 bits, low byte first */
#define PRELUDE_LENGTH   16 /* the header's length: 64 bits, low byte first */
#define PRELUDE_RESERVED 24 /* 8 bytes, 0 */
#define PRELUDE_NONCE    32 /* 32 random bytes */

/* A stanza's first 8 bytes: its kind in 16 bits, 16 bits of 0, and the
 * length of the body that follows in 32, each low byte first. */
#define STANZA_HEAD_BYTES 8

/* The states of a stream. */
enum { STREAM_IDLE = 0, STREAM_SEALING = 1, STREAM_OPENING = 2 };

static inline uint32_t load_le16(const uint8_t *in) {
    return in[0] | (uint32_t)in[1] << 8;
}

static inline void store_le16(uint8_t *out, uint32_t value) {
    out[0] = (uint8_t)value;
    out[1] = (uint8_t)(value >> 8);
}

/* SHAKE256(label || message key || shared key || header hash), 32 bytes:
 * the header's tag and the chunks' key, by label. A message with no
 * stanzas has 32 zero bytes for its key, and one with no shared key has
 * 32 zero bytes for that; the header's count and flag, which the hash
 * covers, say which. */
static void derive(uint8_t out[32], const uint8_t label[32], const uint8_t message_key[32],
                   const uint8_t *shared_key, const uint8_t header_hash[LSL_SHA3_512_BYTES]) {
    static const uint8_t no_shared_key[LSL_SHARED_KEY_BYTES] = { 0 };
    lsl_keccak hash;
    lsl_keccak_start(&hash, LSL_SHAKE256_RATE);
    lsl_keccak_absorb(&hash, label, 32);
    lsl_keccak_absorb(&hash, message_key, 32);
    lsl_keccak_absorb(&hash, shared_key != nullptr ? shared_key : no_shared_key, LSL_SHARED_KEY_BYTES);
    lsl_keccak_absorb(&hash, header_hash, LSL_SHA3_512_BYTES);
    lsl_shake_finish(&hash);
    lsl_keccak_squeeze(&hash, out, 32);
    lsl_wipe(&hash, sizeof hash);
}

/* The key that seals the message's key in a stanza: SHAKE256(label ||
 * KEM shared secret), 32 bytes. It is used once, so the nonce is zeros. */
static void derive_wrap_key(uint8_t wrap_key[32], const uint8_t kem_secret[LSL_KEM_SHARED_SECRET_BYTES]) {
    lsl_keccak hash;
    lsl_keccak_start(&hash, LSL_SHAKE256_RATE);
    lsl_keccak_absorb(&hash, label_wrap_key, sizeof label_wrap_key);
    lsl_keccak_absorb(&hash, kem_secret, LSL_KEM_SHARED_SECRET_BYTES);
    lsl_shake_finish(&hash);
    lsl_keccak_squeeze(&hash, wrap_key, 32);
    lsl_wipe(&hash, sizeof hash);
}

static const uint8_t zero_nonce[LSL_AEAD_NONCE_BYTES] = { 0 };

/* A chunk's nonce: the number of chunks before it in 11 bytes, high byte
 * first, and a byte that is 1 for the last chunk and 0 for the others. */
static void chunk_nonce(uint8_t nonce[LSL_AEAD_NONCE_BYTES], uint64_t chunks, bool last) {
    nonce[0] = 0;
    nonce[1] = 0;
    nonce[2] = 0;
    for (uint32_t i = 0; i < 8; i++) {
        nonce[3 + i] = (uint8_t)(chunks >> (56 - 8 * i));
    }
    nonce[11] = last ? 1 : 0;
}

void lsl_stream_wipe(lsl_stream *stream) {
    lsl_wipe(stream, sizeof *stream);
}

size_t lsl_sealed_bytes(size_t message_length, uint32_t recipient_count) {
    if (recipient_count > LSL_RECIPIENTS_MAX) {
        return 0;
    }
    size_t chunks = message_length / LSL_CHUNK_BYTES + (message_length % LSL_CHUNK_BYTES != 0);
    if (chunks == 0) {
        chunks = 1;
    }
    size_t total;
    if (__builtin_mul_overflow(chunks, (size_t)LSL_CHUNK_OVERHEAD, &total) ||
        __builtin_add_overflow(total, message_length, &total) ||
        __builtin_add_overflow(total, LSL_HEADER_BYTES(recipient_count), &total)) {
        return 0;
    }
    return total;
}

/* --- Sealing --- */

lsl_status lsl_seal_start_with(lsl_stream *stream, uint8_t *header, size_t header_capacity,
                               const uint8_t *const *recipients, uint32_t recipient_count,
                               const uint8_t *shared_key, lsl_random_function random, void *random_context) {
    if (stream == nullptr || header == nullptr || recipient_count > LSL_RECIPIENTS_MAX ||
        (recipient_count > 0 && recipients == nullptr) || (recipient_count == 0 && shared_key == nullptr)) {
        return LSL_ERROR_ARGUMENT;
    }
    lsl_stream_wipe(stream);

    const size_t header_length = LSL_HEADER_BYTES(recipient_count);
    if (header_capacity < header_length) {
        return LSL_ERROR_CAPACITY;
    }
    /* Every key is checked before anything is drawn or written. */
    for (uint32_t i = 0; i < recipient_count; i++) {
        if (recipients[i] == nullptr) {
            return LSL_ERROR_ARGUMENT;
        }
        if (lsl_public_key_check(recipients[i]) != LSL_OK) {
            return LSL_ERROR_PUBLIC_KEY;
        }
    }

    uint8_t message_key[32] = { 0 };
    uint8_t seed[LSL_KEM_ENCAPS_SEED_BYTES];
    uint8_t kem_secret[LSL_KEM_SHARED_SECRET_BYTES];
    uint8_t wrap_key[32];
    uint8_t header_hash[LSL_SHA3_512_BYTES];
    lsl_status status = LSL_OK;

    /* The prelude. */
    for (size_t i = 0; i < sizeof magic; i++) {
        header[i] = magic[i];
    }
    header[PRELUDE_FLAGS] = shared_key != nullptr ? LSL_FLAG_SHARED_KEY : 0;
    header[PRELUDE_ZERO] = 0;
    store_le16(header + PRELUDE_COUNT, recipient_count);
    lsl_store_le64(header + PRELUDE_LENGTH, header_length);
    lsl_store_le64(header + PRELUDE_RESERVED, 0);
    if (!random(random_context, header + PRELUDE_NONCE, 32)) {
        status = LSL_ERROR_RANDOM;
    }
    if (status == LSL_OK && recipient_count > 0 && !random(random_context, message_key, sizeof message_key)) {
        status = LSL_ERROR_RANDOM;
    }

    /* A stanza for each recipient: a KEM ciphertext for its key, and the
     * message's key sealed with the ciphertext's secret. */
    uint8_t *stanza = header + LSL_PRELUDE_BYTES;
    for (uint32_t i = 0; status == LSL_OK && i < recipient_count; i++) {
        uint8_t *ciphertext = stanza + STANZA_HEAD_BYTES;
        uint8_t *wrapped = ciphertext + LSL_KEM_CIPHERTEXT_BYTES;
        store_le16(stanza, LSL_STANZA_KEM1);
        store_le16(stanza + 2, 0);
        lsl_store_le32(stanza + 4, LSL_STANZA_KEM1_BODY_BYTES);

        if (!random(random_context, seed, sizeof seed)) {
            status = LSL_ERROR_RANDOM;
        } else if (!lsl_kem_encapsulate_seeded(ciphertext, kem_secret, recipients[i], seed)) {
            status = LSL_ERROR_PUBLIC_KEY;
        } else {
            derive_wrap_key(wrap_key, kem_secret);
            if (!lsl_aead_seal(wrap_key, zero_nonce, nullptr, 0, message_key, sizeof message_key, wrapped,
                               wrapped + sizeof message_key)) {
                status = LSL_ERROR_ARGUMENT;
            }
        }
        stanza += LSL_STANZA_BYTES;
    }

    /* The tag over all of it, and the key of the chunks. */
    if (status == LSL_OK) {
        lsl_sha3_512(header, header_length - LSL_HEADER_TAG_BYTES, header_hash);
        derive(header + header_length - LSL_HEADER_TAG_BYTES, label_header_tag, message_key, shared_key,
               header_hash);
        derive(stream->key, label_payload_key, message_key, shared_key, header_hash);
        stream->chunks = 0;
        stream->state = STREAM_SEALING;
        /* The header is what gets sent: its nonce, which was drawn as a
         * secret is, and its tag, which was made from the keys, are
         * public from here on. */
        lsl_ct_public(header, header_length);
    } else {
        lsl_wipe(header, header_length);
        lsl_stream_wipe(stream);
    }

    lsl_wipe(message_key, sizeof message_key);
    lsl_wipe(seed, sizeof seed);
    lsl_wipe(kem_secret, sizeof kem_secret);
    lsl_wipe(wrap_key, sizeof wrap_key);
    return status;
}

lsl_status lsl_seal_start(lsl_stream *stream, uint8_t *header, size_t header_capacity,
                          const uint8_t *const *recipients, uint32_t recipient_count, const uint8_t *shared_key) {
    return lsl_seal_start_with(stream, header, header_capacity, recipients, recipient_count, shared_key,
                               lsl_random_system, nullptr);
}

lsl_status lsl_seal_chunk(lsl_stream *stream, uint8_t *sealed, const uint8_t *chunk, size_t length, bool last) {
    if (stream == nullptr || stream->state != STREAM_SEALING || sealed == nullptr ||
        (chunk == nullptr && length > 0)) {
        return LSL_ERROR_ARGUMENT;
    }
    /* Every chunk but the last is full, and the last is empty only when
     * it is the first. */
    if (last ? (length > LSL_CHUNK_BYTES || (length == 0 && stream->chunks > 0)) : length != LSL_CHUNK_BYTES) {
        return LSL_ERROR_ARGUMENT;
    }

    uint8_t nonce[LSL_AEAD_NONCE_BYTES];
    chunk_nonce(nonce, stream->chunks, last);
    if (!lsl_aead_seal(stream->key, nonce, nullptr, 0, chunk, length, sealed, sealed + length)) {
        return LSL_ERROR_ARGUMENT;
    }
    stream->chunks++;
    if (last) {
        lsl_stream_wipe(stream);
    }
    return LSL_OK;
}

lsl_status lsl_seal(uint8_t *sealed, size_t sealed_capacity, size_t *sealed_length, const uint8_t *message,
                    size_t message_length, const uint8_t *const *recipients, uint32_t recipient_count,
                    const uint8_t *shared_key) {
    if (sealed_length == nullptr) {
        return LSL_ERROR_ARGUMENT;
    }
    *sealed_length = 0;
    if (sealed == nullptr || (message == nullptr && message_length > 0)) {
        return LSL_ERROR_ARGUMENT;
    }
    const size_t total = lsl_sealed_bytes(message_length, recipient_count);
    if (total == 0) {
        return LSL_ERROR_ARGUMENT;
    }
    if (recipient_count == 0 && shared_key == nullptr) {
        return LSL_ERROR_ARGUMENT;
    }
    if (sealed_capacity < total) {
        return LSL_ERROR_CAPACITY;
    }

    lsl_stream stream;
    lsl_status status = lsl_seal_start(&stream, sealed, sealed_capacity, recipients, recipient_count, shared_key);
    if (status != LSL_OK) {
        return status;
    }
    uint8_t *out = sealed + LSL_HEADER_BYTES(recipient_count);
    size_t done = 0;
    for (;;) {
        size_t left = message_length - done;
        size_t now = left < LSL_CHUNK_BYTES ? left : LSL_CHUNK_BYTES;
        bool last = left == now;
        /* A message of no bytes may come as a null pointer. */
        status = lsl_seal_chunk(&stream, out, now > 0 ? message + done : nullptr, now, last);
        if (status != LSL_OK) {
            lsl_wipe(sealed, total);
            lsl_stream_wipe(&stream);
            return status;
        }
        out += now + LSL_CHUNK_OVERHEAD;
        done += now;
        if (last) {
            break;
        }
    }
    *sealed_length = total;
    return LSL_OK;
}

/* --- Opening --- */

lsl_status lsl_header_length(const uint8_t prelude[LSL_PRELUDE_BYTES], size_t *header_length) {
    *header_length = 0;
    for (size_t i = 0; i < sizeof magic; i++) {
        if (prelude[i] != magic[i]) {
            return LSL_ERROR_FORMAT;
        }
    }
    if ((prelude[PRELUDE_FLAGS] & ~LSL_FLAG_SHARED_KEY) != 0 || prelude[PRELUDE_ZERO] != 0 ||
        lsl_load_le64(prelude + PRELUDE_RESERVED) != 0) {
        return LSL_ERROR_FORMAT;
    }
    const uint64_t count = load_le16(prelude + PRELUDE_COUNT);
    const uint64_t length = lsl_load_le64(prelude + PRELUDE_LENGTH);
    /* The least a header with that many stanzas can be, and no more than
     * a size_t holds. */
    if (length < LSL_PRELUDE_BYTES + count * STANZA_HEAD_BYTES + LSL_HEADER_TAG_BYTES ||
        length != (uint64_t)(size_t)length) {
        return LSL_ERROR_FORMAT;
    }
    *header_length = (size_t)length;
    return LSL_OK;
}

lsl_status lsl_open_start(lsl_stream *stream, const uint8_t *header, size_t header_length,
                          const lsl_keypair *keypair, const uint8_t *shared_key) {
    if (stream == nullptr || header == nullptr) {
        return LSL_ERROR_ARGUMENT;
    }
    lsl_stream_wipe(stream);

    /* The header's shape first, all of it, before any key is used. */
    size_t stated_length;
    if (header_length < LSL_PRELUDE_BYTES || lsl_header_length(header, &stated_length) != LSL_OK ||
        stated_length != header_length) {
        return LSL_ERROR_FORMAT;
    }
    const bool wants_shared_key = (header[PRELUDE_FLAGS] & LSL_FLAG_SHARED_KEY) != 0;
    const uint32_t count = load_le16(header + PRELUDE_COUNT);
    const size_t stanzas_end = header_length - LSL_HEADER_TAG_BYTES;

    size_t offset = LSL_PRELUDE_BYTES;
    for (uint32_t i = 0; i < count; i++) {
        if (stanzas_end - offset < STANZA_HEAD_BYTES) {
            return LSL_ERROR_FORMAT;
        }
        const uint32_t kind = load_le16(header + offset);
        const uint32_t zero = load_le16(header + offset + 2);
        const uint64_t body = lsl_load_le32(header + offset + 4);
        offset += STANZA_HEAD_BYTES;
        if (zero != 0 || body > stanzas_end - offset ||
            (kind == LSL_STANZA_KEM1 && body != LSL_STANZA_KEM1_BODY_BYTES)) {
            return LSL_ERROR_FORMAT;
        }
        offset += (size_t)body;
    }
    /* The stanzas end where the tag starts, and something keys the
     * message. */
    if (offset != stanzas_end || (count == 0 && !wants_shared_key)) {
        return LSL_ERROR_FORMAT;
    }
    if (wants_shared_key != (shared_key != nullptr)) {
        return LSL_ERROR_SHARED_KEY;
    }

    uint8_t message_key[32] = { 0 };
    uint8_t kem_secret[LSL_KEM_SHARED_SECRET_BYTES];
    uint8_t wrap_key[32];
    uint8_t header_hash[LSL_SHA3_512_BYTES];
    uint8_t tag[LSL_HEADER_TAG_BYTES];
    lsl_status status = LSL_OK;

    /* The message's key, from the first stanza that opens with this key
     * pair. A stanza of a kind this version does not know is passed
     * over: it is for a key of another kind. */
    if (count > 0) {
        status = LSL_ERROR_NOT_RECIPIENT;
        offset = LSL_PRELUDE_BYTES;
        for (uint32_t i = 0; keypair != nullptr && i < count; i++) {
            const uint32_t kind = load_le16(header + offset);
            const size_t body = lsl_load_le32(header + offset + 4);
            const uint8_t *ciphertext = header + offset + STANZA_HEAD_BYTES;
            offset += STANZA_HEAD_BYTES + body;
            if (kind != LSL_STANZA_KEM1) {
                continue;
            }
            const lsl_status unwrapped = lsl_kem_decapsulate(kem_secret, keypair, ciphertext);
            if (unwrapped == LSL_ERROR_CIPHERTEXT) {
                /* A ciphertext that nobody's key opens: not for this one. */
                continue;
            }
            if (unwrapped != LSL_OK) {
                status = LSL_ERROR_ARGUMENT;
                break;
            }
            derive_wrap_key(wrap_key, kem_secret);
            const uint8_t *wrapped = ciphertext + LSL_KEM_CIPHERTEXT_BYTES;
            if (lsl_aead_open(wrap_key, zero_nonce, nullptr, 0, wrapped, sizeof message_key,
                              wrapped + sizeof message_key, message_key)) {
                status = LSL_OK;
                break;
            }
        }
    }

    /* The tag, which the message's key, the shared key and every byte of
     * the header before it must all agree with. */
    if (status == LSL_OK) {
        lsl_sha3_512(header, stanzas_end, header_hash);
        derive(tag, label_header_tag, message_key, shared_key, header_hash);
        uint32_t differs = lsl_ct_differ(tag, header + stanzas_end, LSL_HEADER_TAG_BYTES);
        lsl_ct_public(&differs, sizeof differs);
        if (differs != 0) {
            status = LSL_ERROR_AUTHENTICATION;
        }
    }
    if (status == LSL_OK) {
        derive(stream->key, label_payload_key, message_key, shared_key, header_hash);
        stream->chunks = 0;
        stream->state = STREAM_OPENING;
    }

    lsl_wipe(message_key, sizeof message_key);
    lsl_wipe(kem_secret, sizeof kem_secret);
    lsl_wipe(wrap_key, sizeof wrap_key);
    lsl_wipe(header_hash, sizeof header_hash);
    lsl_wipe(tag, sizeof tag);
    return status;
}

lsl_status lsl_open_chunk(lsl_stream *stream, uint8_t *chunk, const uint8_t *sealed, size_t sealed_length,
                          bool last) {
    if (stream == nullptr || stream->state != STREAM_OPENING || sealed == nullptr || chunk == nullptr) {
        return LSL_ERROR_ARGUMENT;
    }
    if (!last && sealed_length != LSL_CHUNK_BYTES + LSL_CHUNK_OVERHEAD) {
        return LSL_ERROR_ARGUMENT;
    }
    /* The last chunk: whole, no longer than a chunk, and empty only when
     * it is the first. */
    if (sealed_length < LSL_CHUNK_OVERHEAD || sealed_length > LSL_CHUNK_BYTES + LSL_CHUNK_OVERHEAD ||
        (sealed_length == LSL_CHUNK_OVERHEAD && stream->chunks > 0)) {
        lsl_stream_wipe(stream);
        return LSL_ERROR_FORMAT;
    }

    const size_t length = sealed_length - LSL_CHUNK_OVERHEAD;
    uint8_t nonce[LSL_AEAD_NONCE_BYTES];
    chunk_nonce(nonce, stream->chunks, last);
    if (!lsl_aead_open(stream->key, nonce, nullptr, 0, sealed, length, sealed + length, chunk)) {
        lsl_stream_wipe(stream);
        return LSL_ERROR_AUTHENTICATION;
    }
    stream->chunks++;
    if (last) {
        lsl_stream_wipe(stream);
    }
    return LSL_OK;
}

lsl_status lsl_open(uint8_t *message, size_t message_capacity, size_t *message_length, const uint8_t *sealed,
                    size_t sealed_length, const lsl_keypair *keypair, const uint8_t *shared_key) {
    if (message_length == nullptr) {
        return LSL_ERROR_ARGUMENT;
    }
    *message_length = 0;
    if (sealed == nullptr || (message == nullptr && message_capacity > 0)) {
        return LSL_ERROR_ARGUMENT;
    }

    size_t header_length;
    if (sealed_length < LSL_PRELUDE_BYTES || lsl_header_length(sealed, &header_length) != LSL_OK ||
        header_length > sealed_length) {
        return LSL_ERROR_FORMAT;
    }
    lsl_stream stream;
    lsl_status status = lsl_open_start(&stream, sealed, header_length, keypair, shared_key);
    if (status != LSL_OK) {
        return status;
    }

    /* The chunks: all full but the last, which is what is left. */
    const size_t full = LSL_CHUNK_BYTES + LSL_CHUNK_OVERHEAD;
    const uint8_t *in = sealed + header_length;
    size_t left = sealed_length - header_length;
    size_t written = 0;
    if (left < LSL_CHUNK_OVERHEAD) {
        status = LSL_ERROR_FORMAT;
    }
    while (status == LSL_OK) {
        size_t now = left < full ? left : full;
        bool last = left == now;
        if (now < LSL_CHUNK_OVERHEAD) {
            status = LSL_ERROR_FORMAT;
        } else if (message_capacity - written < now - LSL_CHUNK_OVERHEAD) {
            status = LSL_ERROR_CAPACITY;
        } else {
            /* A message of no bytes may come with no buffer; the tag is
             * still checked, into a byte of our own. */
            uint8_t none;
            status = lsl_open_chunk(&stream, message != nullptr ? message + written : &none, in, now, last);
        }
        if (status != LSL_OK) {
            break;
        }
        written += now - LSL_CHUNK_OVERHEAD;
        in += now;
        left -= now;
        if (last) {
            *message_length = written;
            return LSL_OK;
        }
    }

    /* Nothing of a message that failed is given out. */
    if (message != nullptr) {
        lsl_wipe(message, written);
    }
    lsl_stream_wipe(&stream);
    return status;
}

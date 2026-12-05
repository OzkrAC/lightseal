/*
 * seal.h: sealing with the source of random bytes given, and the numbers
 * of the sealed format. Internal: the public calls are in
 * <lightseal/lightseal.h>, and docs/format.md gives the format.
 */

#ifndef LIGHTSEAL_SEAL_H
#define LIGHTSEAL_SEAL_H

#include <lightseal/lightseal.h>

#include "random.h"

/* The version of the sealed format that this library writes and reads:
 * byte 11 of a header. */
#define LSL_FORMAT_VERSION 1

/* Byte 12 of a header: bit 0 is set when the message was sealed with a
 * shared key. The other bits are 0. */
#define LSL_FLAG_SHARED_KEY 0x01

/* The kind of stanza that carries the message's key to a public key of
 * lightseal's KEM 1: ML-KEM-1024, FrodoKEM-1344 and X448. */
#define LSL_STANZA_KEM1 1

/* The bytes of such a stanza after its 8 of kind and length: the KEM
 * ciphertext, the 32 bytes of the message's key sealed, and their tag. */
#define LSL_STANZA_KEM1_BODY_BYTES (LSL_KEM_CIPHERTEXT_BYTES + 32 + 16)

/* The header's last bytes: its tag. */
#define LSL_HEADER_TAG_BYTES 32

static_assert(LSL_STANZA_BYTES == 8 + LSL_STANZA_KEM1_BODY_BYTES);

/*
 * lsl_seal_start with its random bytes drawn from `random`: 32 for the
 * header's nonce, then, with recipients, 32 for the message's key and 184
 * for each recipient in turn (as lsl_kem_encapsulate_seeded takes them).
 * For the suites, which give a source that repeats and check headers byte
 * for byte; a program calls lsl_seal_start.
 */
[[nodiscard]]
lsl_status lsl_seal_start_with(lsl_stream *stream, uint8_t *header, size_t header_capacity,
                               const uint8_t *const *recipients, uint32_t recipient_count,
                               const uint8_t *shared_key, lsl_random_function random, void *random_context);

#endif /* LIGHTSEAL_SEAL_H */

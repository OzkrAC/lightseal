/*
 * test_stack: the bound that <lightseal/lightseal.h> gives on the stack
 * its calls use, 64 KiB.
 *
 * Every public call that works with a secret key or seals to a public key
 * is run on a thread that was asked a stack of that size, with lightc's
 * guard page below it. A call that needed more would run into the guard
 * page, and the test would be killed by SIGSEGV. lightc rounds a thread's
 * mapping up to whole pages, so with pages of 4 KiB the thread has up to
 * 1.4 KiB more than was asked, and the thread's own function takes a few
 * hundred bytes of it: the test is of the bound within a page, not to the
 * byte.
 *
 * The deepest of them is lsl_keypair_expand, about 49 KB, nearly all of
 * it FrodoKEM's matrices of 8 x 1344 words (docs/testing.md has the
 * numbers of each build and how they were taken).
 *
 * A hosted build has no lightc to make the thread, and its frames are not
 * the library's: AddressSanitizer puts red zones around every array. So
 * there the test is skipped.
 */

#include "test.h"
#include "common.h"

#include <lightseal/lightseal.h>

#ifndef LSL_HOSTED

#include <lightc/thread.h>

#define STACK_BYTES (64 * 1024)
#define MESSAGE_BYTES 70000

/* Everything the calls read and write that is not their own frames lies
 * here, off the small stack. */
static lsl_keypair alice, bob;
static uint8_t alice_public[LSL_PUBLIC_KEY_BYTES], bob_public[LSL_PUBLIC_KEY_BYTES];
static uint8_t ciphertext[LSL_KEM_CIPHERTEXT_BYTES];
static uint8_t message[MESSAGE_BYTES], opened[MESSAGE_BYTES];
static uint8_t sealed[LSL_HEADER_BYTES(2) + MESSAGE_BYTES + 2 * LSL_CHUNK_OVERHEAD];
static uint8_t header[LSL_HEADER_BYTES(1)], chunk[LSL_CHUNK_BYTES + LSL_CHUNK_OVERHEAD];

/* Returns 0, or the number of the step that went wrong. */
static int32_t every_call(void *argument) {
    (void)argument;
    uint8_t secret[LSL_SECRET_KEY_BYTES], shared_key[LSL_SHARED_KEY_BYTES], fingerprint[LSL_FINGERPRINT_BYTES];
    uint8_t kem_secret[32], kem_opened[32];
    size_t sealed_length = 0, opened_length = 0, header_length = 0;
    lsl_stream stream;

    if (lsl_secret_key_generate(secret) != LSL_OK || lsl_shared_key_generate(shared_key) != LSL_OK) {
        return 1;
    }
    lsl_keypair_expand(&alice, secret);
    lsl_keypair_public_key(&alice, alice_public);
    test_bytes(secret, sizeof secret, 2);
    lsl_keypair_expand(&bob, secret);
    lsl_keypair_public_key(&bob, bob_public);
    if (lsl_public_key_check(alice_public) != LSL_OK) {
        return 2;
    }
    lsl_public_key_fingerprint(fingerprint, alice_public);

    if (lsl_kem_encapsulate(ciphertext, kem_secret, alice_public) != LSL_OK ||
        lsl_kem_decapsulate(kem_opened, &alice, ciphertext) != LSL_OK ||
        !test_bytes_equal(kem_secret, kem_opened, 32)) {
        return 3;
    }

    /* Two recipients and a shared key, two chunks; opened by the second
     * recipient, who tries the first stanza before its own. */
    const uint8_t *recipients[2] = { alice_public, bob_public };
    test_bytes(message, sizeof message, 3);
    if (lsl_seal(sealed, sizeof sealed, &sealed_length, message, sizeof message, recipients, 2, shared_key) != LSL_OK) {
        return 4;
    }
    if (lsl_open(opened, sizeof opened, &opened_length, sealed, sealed_length, &bob, shared_key) != LSL_OK ||
        opened_length != sizeof message || !test_bytes_equal(opened, message, sizeof message)) {
        return 5;
    }

    /* A chunk at a time. */
    if (lsl_seal_start(&stream, header, sizeof header, recipients, 1, nullptr) != LSL_OK ||
        lsl_seal_chunk(&stream, chunk, message, 1000, true) != LSL_OK) {
        return 6;
    }
    if (lsl_header_length(header, &header_length) != LSL_OK || header_length != sizeof header ||
        lsl_open_start(&stream, header, header_length, &alice, nullptr) != LSL_OK ||
        lsl_open_chunk(&stream, chunk, chunk, 1000 + LSL_CHUNK_OVERHEAD, true) != LSL_OK ||
        !test_bytes_equal(chunk, message, 1000)) {
        return 7;
    }

    lsl_keypair_wipe(&alice);
    lsl_keypair_wipe(&bob);
    return 0;
}

static void test_every_call_runs_on_64_kib_of_stack(void) {
    /* lightc raises a stack that a signal frame of this machine would
     * take more than half of. Then the thread would have more than was
     * asked, and the test would show nothing. */
    TEST_REQUIRE(lc_thread_min_stack_size() <= STACK_BYTES);
    lc_thread thread;
    lc_result created = lc_thread_create_with_stack(&thread, every_call, nullptr, STACK_BYTES);
    TEST_REQUIRE_OK(created);
    lc_result joined = lc_thread_join_result(&thread);
    TEST_REQUIRE_OK(joined);
    TEST_ASSERT_EQ(joined.value, 0);
}

#else /* LSL_HOSTED */

static void test_every_call_runs_on_64_kib_of_stack(void) {
    TEST_SKIP("a hosted build has no lightc thread, and the sanitizers' frames are not the library's");
}

#endif

int main(int argc, char **argv) {
    test_init(argc, argv);
    TEST_RUN_TIMEOUT(test_every_call_runs_on_64_kib_of_stack, 600000);
    return test_main();
}

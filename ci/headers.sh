#!/bin/sh
# lightseal — public header check
#
# Compiles include/lightseal/lightseal.h alone, as the one #include of a
# translation unit, so that a header that uses something it does not
# include fails, with -ffreestanding -Wall -Wextra -Werror:
#
#   - as C23 (-std=c2x on compilers older than GCC 14) with -Wpedantic;
#   - as C17 without -Wpedantic, with a compiler that takes C23's
#     [[attribute]] syntax in C17 as an extension, with the gnu:: names
#     the header uses, as GCC 14 and clang do. A compiler that rejects it
#     gets only the C23 compile, and the script says so: GCC 13 is one,
#     since it takes [[nodiscard]] in C17 and not [[gnu::nonnull]].
#
# Then a program that calls every function the header declares is
# compiled the same ways, so that a declaration that no longer parses, or
# no longer takes what its comment says, fails here and not in a user's
# build.
#
# Usage, from any directory: sh ci/headers.sh [CC...]
# CC defaults to gcc. It exits 1 if any compile failed, after trying every
# compiler.

set -eu

# CDPATH= keeps cd from looking up "ci/.." in the caller's CDPATH.
CDPATH= cd -- "$(dirname -- "$0")/.."

[ $# -gt 0 ] || set -- gcc

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

printf '#include <lightseal/lightseal.h>\n' > "$work/alone.c"
cat > "$work/calls.c" <<'EOF_CALLS'
#include <lightseal/lightseal.h>

static lsl_keypair pair;
static uint8_t public_key[LSL_PUBLIC_KEY_BYTES], ciphertext[LSL_KEM_CIPHERTEXT_BYTES];
static uint8_t sealed[LSL_HEADER_BYTES(1) + 100 + LSL_CHUNK_OVERHEAD], message[100];

int every_call(void);

int every_call(void) {
    uint8_t secret[LSL_SECRET_KEY_BYTES], shared[LSL_SHARED_KEY_BYTES], fingerprint[LSL_FINGERPRINT_BYTES];
    uint8_t kem_secret[LSL_KEM_SHARED_SECRET_BYTES];
    const uint8_t *recipients[1] = { public_key };
    size_t length = 0, header_length = 0;
    lsl_stream stream;
    lsl_status status = lsl_secret_key_generate(secret);
    if (status == LSL_OK) {
        status = lsl_shared_key_generate(shared);
    }
    lsl_keypair_expand(&pair, secret);
    lsl_keypair_public_key(&pair, public_key);
    lsl_public_key_fingerprint(fingerprint, public_key);
    if (status == LSL_OK) {
        status = lsl_public_key_check(public_key);
    }
    if (status == LSL_OK) {
        status = lsl_kem_encapsulate(ciphertext, kem_secret, public_key);
    }
    if (status == LSL_OK) {
        status = lsl_kem_decapsulate(kem_secret, &pair, ciphertext);
    }
    if (status == LSL_OK) {
        status = lsl_seal(sealed, sizeof sealed, &length, message, sizeof message, recipients, 1, shared);
    }
    if (status == LSL_OK) {
        status = lsl_open(message, sizeof message, &length, sealed, lsl_sealed_bytes(sizeof message, 1), &pair, shared);
    }
    if (status == LSL_OK) {
        status = lsl_seal_start(&stream, sealed, sizeof sealed, recipients, 1, shared);
    }
    if (status == LSL_OK) {
        status = lsl_seal_chunk(&stream, sealed + LSL_HEADER_BYTES(1), message, sizeof message, true);
    }
    if (status == LSL_OK) {
        status = lsl_header_length(sealed, &header_length);
    }
    if (status == LSL_OK) {
        status = lsl_open_start(&stream, sealed, header_length, &pair, shared);
    }
    if (status == LSL_OK) {
        status = lsl_open_chunk(&stream, message, sealed + header_length, sizeof message + LSL_CHUNK_OVERHEAD, true);
    }
    lsl_stream_wipe(&stream);
    lsl_keypair_wipe(&pair);
    lsl_bytes_wipe(secret, sizeof secret);
    lsl_bytes_wipe(shared, sizeof shared);
    return lsl_status_text(status)[0] != '\0' && LSL_VERSION_MAJOR + LSL_VERSION_MINOR + LSL_VERSION_PATCH >= 0 &&
           LSL_VERSION_STRING[0] != '\0' && LSL_RECIPIENTS_MAX == 65535 && LSL_STANZA_BYTES == 23376 &&
           LSL_PRELUDE_BYTES == 64 && LSL_CHUNK_BYTES == 65536;
}
EOF_CALLS

failed=0
for cc in "$@"; do
    if ! command -v "$cc" >/dev/null 2>&1; then
        echo "FAIL  $cc: not installed"
        failed=1
        continue
    fi
    if "$cc" -std=c23 -x c -E /dev/null >/dev/null 2>&1; then c23=-std=c23; else c23=-std=c2x; fi
    printf 'void f(void);\n[[nodiscard, gnu::nonnull]] int g(int *p);\n' > "$work/probe.c"
    standards="$c23:-Wpedantic"
    if "$cc" -std=c17 -Werror -fsyntax-only "$work/probe.c" >/dev/null 2>&1; then
        standards="$standards -std=c17:"
    else
        echo "      $cc rejects [[attributes]] in C17: C23 only"
    fi
    for standard in $standards; do
        flags="${standard%%:*} ${standard#*:}"
        for unit in alone calls; do
            if "$cc" $flags -ffreestanding -Wall -Wextra -Werror -Iinclude -c "$work/$unit.c" -o "$work/$unit.o" 2> "$work/errors"; then
                echo "ok    $cc ${standard%%:*}: $unit"
            else
                echo "FAIL  $cc ${standard%%:*}: $unit"
                sed 's/^/      /' "$work/errors" | head -n 20
                failed=1
            fi
        done
    done
done
exit $failed

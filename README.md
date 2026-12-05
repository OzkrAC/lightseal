# lightseal

Encryption to public keys that does not rest on one hard problem. A file
sealed with lightseal stays sealed while any one of three unrelated
algorithms holds: ML-KEM-1024, FrodoKEM-1344 and X448. A key shared in
advance can be added, for those who can deliver one, and then it stays
sealed even if all three fall.

It is a small library and a command-line tool, written in freestanding C
on [lightc](https://github.com/OzkrAC/lightc): no C library, no
allocation, no other dependency, about 4,000 lines, every primitive
its own.

## Why

Data encrypted to a public key today can be recorded today and decrypted
whenever the encryption fails. A large quantum computer makes RSA and
elliptic curves fail, and that is expected within planning horizons. The
standard replacement, ML-KEM, rests on lattices with algebraic structure,
and in late 2026 confidence in that structure went down: not because
anything broke, but because a new attack showed the structure helps an
attacker more than was known.

There is nothing better to switch to. What there is, is not having to
choose: combine the standard with an elliptic curve and with a second
post-quantum scheme of another design, so that one failure is not enough.
On the web that costs latency on every connection. For a file it costs
23 KB for each recipient, once.

## What it is

|                       |                                                                                                                                                                 |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Public-key encryption | ML-KEM-1024 (FIPS 203) + FrodoKEM-1344-SHAKE (the salted scheme of draft-longa-cfrg-frodokem-03) + X448 (RFC 7748), all three in every key and every ciphertext |
| Combiner              | one SHA3-256 over the three shared secrets, the whole ciphertext, the whole public key and a label                                                              |
| Payload               | ChaCha20-Poly1305 in 64 KiB chunks, any number of recipients, streaming in constant memory                                                                      |
| Shared key            | an optional 256-bit key held by both sides, mixed into the same derivation                                                                                      |
| Secret key            | 32 bytes                                                                                                                                                        |
| Public key            | 23,144 bytes                                                                                                                                                    |
| Added to a message    | 96 bytes, 23,376 for each recipient, 16 for each 64 KiB                                                                                                         |

What the three cover between them:

| If this happens                                   | What still holds                                   |
| ------------------------------------------------- | -------------------------------------------------- |
| A quantum computer is built                       | ML-KEM and FrodoKEM                                |
| Structured lattices fall                          | FrodoKEM, and X448 until a quantum computer exists |
| Both lattice schemes fall to an ordinary computer | X448                                               |
| Elliptic curves fall early                        | ML-KEM and FrodoKEM                                |
| All lattices fall to a quantum computer           | only a shared key                                  |

FrodoKEM answers attacks on ML-KEM's structure, not an attack on lattices
as such. A scheme from another family (HQC) closes it when its standard
exists.

## The tool

    $ lightseal keygen -o alice.key
    lightseal: the secret key is in alice.key and its public key in alice.key.pub
    lightseal: fingerprint: d247 3ed6 d9d7 484c 382c a8b4 87d2 0f39 a3ba 0c80 01f2 6595 d593 c199 da3a 5f73

    $ lightseal seal -r alice.key.pub -o notes.sealed notes.txt
    $ lightseal open -i alice.key -o opened.txt notes.sealed

`-r` may be given many times. `-o` makes a new file and never writes
over one. With a shared key as well:

    $ lightseal shared -o team.key
    $ lightseal seal -r alice.key.pub -k team.key -o both.sealed notes.txt
    $ lightseal open -i alice.key -k team.key both.sealed

or with a shared key alone (`seal -k team.key`), which needs no public
keys at all. Every command reads standard input and writes standard
output when it is given no file, so it works in a pipe:

    $ tar -c photos | lightseal seal -r alice.key.pub > photos.sealed

`lightseal help` has the rest. Three things to know:

- A sealed message does not say who sealed it. Anyone with your public
  key can seal to you.
- Compare fingerprints with a key's owner by another way than the key
  came. The fingerprint is all that ties a public key to a person.
- `open` writes each part of a message once that part is checked. Into a
  pipe, bytes may have gone out before a later part turns out damaged:
  whatever reads them must wait for exit status 0.

## The library

One header, [`<lightseal/lightseal.h>`](include/lightseal/lightseal.h),

```c
#include <lightseal/lightseal.h>

static lsl_keypair pair; /* 46 KiB: keep it off small stacks */
static uint8_t public_key[LSL_PUBLIC_KEY_BYTES];
static uint8_t sealed[LSL_HEADER_BYTES(1) + 5 + LSL_CHUNK_OVERHEAD];

int main(void) {
    /* The recipient, once: a secret key to keep, a public key to give out. */
    uint8_t secret_key[LSL_SECRET_KEY_BYTES];
    if (lsl_secret_key_generate(secret_key) != LSL_OK) {
        return 1;
    }
    lsl_keypair_expand(&pair, secret_key);
    lsl_keypair_public_key(&pair, public_key);

    /* The sender, who has the public key and nothing else. */
    const uint8_t message[5] = { 'h', 'e', 'l', 'l', 'o' };
    const uint8_t *recipients[] = { public_key };
    size_t sealed_length = 0;
    lsl_status status =
        lsl_seal(sealed, sizeof sealed, &sealed_length, message, sizeof message, recipients, 1, nullptr);

    /* The recipient. The message comes out whole and checked, or not at all. */
    uint8_t opened[5];
    size_t opened_length = 0;
    if (status == LSL_OK) {
        status = lsl_open(opened, sizeof opened, &opened_length, sealed, sealed_length, &pair, nullptr);
    }

    lsl_keypair_wipe(&pair);
    lsl_bytes_wipe(secret_key, sizeof secret_key);
    return status == LSL_OK && opened_length == sizeof message ? 0 : 1;
}
```

Linked with lightc, that program is a 42 KB static executable.
`lsl_seal_start` and `lsl_seal_chunk`, and their `open` counterparts, do
the same 64 KiB at a time. `lsl_kem_encapsulate` and `lsl_kem_decapsulate`
give the three-algorithm key exchange by itself.
[tools/lightseal/main.c](tools/lightseal/main.c) uses all of it.

No call allocates. The only system call is `getrandom`. The calls that
use a secret key need up to 64 KiB of stack.

FrodoKEM is nearly all of the time and of the size: X448 is half a
millisecond of each operation. It is the price of not depending on
ML-KEM alone.

## What it does not do

- **Sign.** There is no sender authentication.
- **Forward secrecy.** A stolen secret key opens every message ever sealed
  to it.
- **Passwords.** A shared key is 32 random bytes, used as they are.
- **Hide sizes.** A sealed message shows its length and how many
  recipients it has.
- **Negotiate.** One suite, fixed. A new one would be a new key type.

## Building

It needs Linux on x86_64 or aarch64, GCC 14 or newer, and ninja.

    git submodule update --init
    ./configure
    ninja
    ninja test

`build/lightseal` is the tool and `build/liblightseal.a` the library.
`./configure` takes a mode (`debug`, `release`, `tiny`, `ubsan`, `hosted`,
`ctcheck`, `ctgrind`) and reads `CC`, `CFLAGS` and others; its first lines
say how. A cross build runs its tests under an emulator:

    CC=aarch64-linux-gnu-gcc RUNNER=qemu-aarch64 ./configure
    ninja && LIGHTSEAL_TEST_QUICK=1 ninja test

## How it is checked

- Every primitive against its specification's published answers: NIST's
  ACVP vectors and Project Wycheproof for ML-KEM, the reference
  implementation's known answers for FrodoKEM, RFC vectors and Wycheproof
  for X448 and ChaCha20-Poly1305.
- The whole against OpenSSL 3.5, which shares no code with it, in both
  directions, on random inputs.
- The whole again against a second implementation written from the
  documents, in Python ([tools/reference/](tools/reference/)), FrodoKEM
  included: keys, ciphertexts and sealed messages agree byte for byte,
  and each opens what the other sealed.
- Fuzzing of everything that reads untrusted bytes, under
  AddressSanitizer and UndefinedBehaviorSanitizer.
- 413 cases through the tool.
- Constant time, by four different methods, three of which have been
  run, because compilers have turned constant-time C into leaking
  machine code in each of the last three years.
- Each of these checks against defects planted on purpose.

## License

MIT. See [LICENSE](LICENSE).

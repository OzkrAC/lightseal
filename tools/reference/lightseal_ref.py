#!/usr/bin/env python3
"""lightseal_ref: lightseal's formats a second time, in Python.

Written from the documents and not from the library's sources:
docs/format.md for keys, the KEM, sealed messages and key files; FIPS 203
for ML-KEM-1024; draft-longa-cfrg-frodokem-03 for FrodoKEM-1344-SHAKE;
RFC 7748 for X448; RFC 8439 for ChaCha20-Poly1305. SHA-3 and SHAKE are
Python's hashlib. It shares no code with the library, so where the two
give the same bytes, the document says enough to write a lightseal that
reads the library's, and the library does what the document says
(docs/testing.md, The reference).

    python3 -I lightseal_ref.py vectors
        Write tests/vectors/format_vectors.h, the known answers that
        tests/test_hybrid.c and tests/test_seal.c check, to standard
        output.
    python3 -I lightseal_ref.py public KEYFILE
        Write the public key of a secret key file, as bytes in hex.
    python3 -I lightseal_ref.py fingerprint KEYFILE
        Write the fingerprint of a public or secret key file, as the tool
        prints it.
    python3 -I lightseal_ref.py seal [-r PUBLICFILE]... [-k SHAREDFILE] INPUT OUTPUT
    python3 -I lightseal_ref.py open [-i KEYFILE] [-k SHAREDFILE] INPUT OUTPUT
        Seal and open, as the tool does. open exits 1 for a message that
        does not open.

tests/reference/run.sh runs these against the tool, in both directions.

NOT FOR SECRETS THAT MATTER. This is a reference to compare with. Its
arithmetic is Python's integers, whose time depends on their values, its
comparisons stop at the first difference, and it wipes nothing. It is also
slow: about a second for each use of FrodoKEM.

It needs Python 3 and its standard library, nothing else. It was written
for 3.8 and newer and has been run with 3.14.
"""

import hashlib
import os
import struct
import sys
from operator import mul


def shake128(data, length):
    return hashlib.shake_128(data).digest(length)


def shake256(data, length):
    return hashlib.shake_256(data).digest(length)


def sha3_256(data):
    return hashlib.sha3_256(data).digest()


def sha3_512(data):
    return hashlib.sha3_512(data).digest()


# --- ChaCha20-Poly1305, RFC 8439 ---

def _quarter(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xffffffff
    x = s[d] ^ s[a]
    s[d] = ((x << 16) & 0xffffffff) | (x >> 16)
    s[c] = (s[c] + s[d]) & 0xffffffff
    x = s[b] ^ s[c]
    s[b] = ((x << 12) & 0xffffffff) | (x >> 20)
    s[a] = (s[a] + s[b]) & 0xffffffff
    x = s[d] ^ s[a]
    s[d] = ((x << 8) & 0xffffffff) | (x >> 24)
    s[c] = (s[c] + s[d]) & 0xffffffff
    x = s[b] ^ s[c]
    s[b] = ((x << 7) & 0xffffffff) | (x >> 25)


def chacha20_block(key, counter, nonce):
    """2.3: the 64 bytes of key stream for one counter."""
    start = list(struct.unpack('<4I', b'expand 32-byte k')) + list(struct.unpack('<8I', key))
    start += [counter] + list(struct.unpack('<3I', nonce))
    s = start[:]
    for _ in range(10):
        _quarter(s, 0, 4, 8, 12)
        _quarter(s, 1, 5, 9, 13)
        _quarter(s, 2, 6, 10, 14)
        _quarter(s, 3, 7, 11, 15)
        _quarter(s, 0, 5, 10, 15)
        _quarter(s, 1, 6, 11, 12)
        _quarter(s, 2, 7, 8, 13)
        _quarter(s, 3, 4, 9, 14)
    return struct.pack('<16I', *[(a + b) & 0xffffffff for a, b in zip(s, start)])


def chacha20_xor(key, counter, nonce, data):
    """2.4: data XOR the key stream that starts at counter."""
    out = bytearray()
    for offset in range(0, len(data), 64):
        piece = data[offset:offset + 64]
        stream = chacha20_block(key, counter + offset // 64, nonce)[:len(piece)]
        out += (int.from_bytes(piece, 'little') ^ int.from_bytes(stream, 'little')).to_bytes(len(piece), 'little')
    return bytes(out)


def poly1305(key, message):
    """2.5: the 16-byte tag of a message under a one-time key."""
    r = int.from_bytes(key[:16], 'little') & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(key[16:32], 'little')
    p = (1 << 130) - 5
    total = 0
    for offset in range(0, len(message), 16):
        block = message[offset:offset + 16]
        total = (total + int.from_bytes(block, 'little') + (1 << (8 * len(block)))) * r % p
    return ((total + s) & ((1 << 128) - 1)).to_bytes(16, 'little')


def _aead_tag(key, nonce, ciphertext):
    """2.8, with no associated data."""
    one_time = chacha20_block(key, 0, nonce)[:32]
    padding = bytes(-len(ciphertext) % 16)
    return poly1305(one_time, ciphertext + padding + struct.pack('<QQ', 0, len(ciphertext)))


def aead_seal(key, nonce, plaintext):
    ciphertext = chacha20_xor(key, 1, nonce, plaintext)
    return ciphertext + _aead_tag(key, nonce, ciphertext)


def aead_open(key, nonce, sealed):
    """The plaintext, or None when the tag is not the right one."""
    if len(sealed) < 16:
        return None
    ciphertext, tag = sealed[:-16], sealed[-16:]
    if _aead_tag(key, nonce, ciphertext) != tag:
        return None
    return chacha20_xor(key, 1, nonce, ciphertext)


# --- X448, RFC 7748 ---

P448 = 2**448 - 2**224 - 1
BASE_POINT = (5).to_bytes(56, 'little')


def x448(scalar, point):
    """5: the Montgomery ladder, as the RFC writes it."""
    k = bytearray(scalar)
    k[0] &= 252
    k[55] |= 128
    k = int.from_bytes(k, 'little')
    p = P448
    u = int.from_bytes(point, 'little') % p
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in range(447, -1, -1):
        bit = (k >> t) & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a = (x2 + z2) % p
        aa = a * a % p
        b = (x2 - z2) % p
        bb = b * b % p
        e = (aa - bb) % p
        c = (x3 + z3) % p
        d = (x3 - z3) % p
        da = d * a % p
        cb = c * b % p
        x3 = (da + cb) ** 2 % p
        z3 = x1 * (da - cb) ** 2 % p
        x2 = aa * bb % p
        z2 = e * (aa + 39081 * e) % p
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(56, 'little')


def x448_small_order(point):
    """Whether the point is 0, 1 or p - 1 modulo p: the points for which
    X448 gives all zeros whatever the scalar."""
    return int.from_bytes(point, 'little') % P448 in (0, 1, P448 - 1)


# --- ML-KEM-1024, FIPS 203 ---

Q = 3329
MLKEM_K = 4
MLKEM_ETA1 = 2
MLKEM_ETA2 = 2
MLKEM_DU = 11
MLKEM_DV = 5


def _bit_reverse_7(i):
    return int('{:07b}'.format(i)[::-1], 2)


ZETAS = [pow(17, _bit_reverse_7(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * _bit_reverse_7(i) + 1, Q) for i in range(128)]


def ntt(f):
    """Algorithm 9."""
    f = list(f)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            zeta = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def ntt_inverse(f):
    """Algorithm 10."""
    f = list(f)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, 256, 2 * length):
            zeta = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = zeta * (f[j + length] - t) % Q
        length *= 2
    return [x * 3303 % Q for x in f]


def multiply_ntts(f, g):
    """Algorithms 11 and 12."""
    h = [0] * 256
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * GAMMAS[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def _add(f, g):
    return [(a + b) % Q for a, b in zip(f, g)]


def sample_ntt(seed):
    """Algorithm 7: a polynomial from SHAKE128 of 34 bytes, by rejection."""
    length = 1008
    while True:
        stream = shake128(seed, length)
        out = []
        for offset in range(0, length - 2, 3):
            d1 = stream[offset] + 256 * (stream[offset + 1] % 16)
            d2 = stream[offset + 1] // 16 + 16 * stream[offset + 2]
            if d1 < Q:
                out.append(d1)
            if d2 < Q:
                out.append(d2)
            if len(out) >= 256:
                return out[:256]
        length *= 2


def sample_cbd(data, eta):
    """Algorithm 8."""
    bits = int.from_bytes(data, 'little')
    out = []
    for i in range(256):
        x = sum((bits >> (2 * i * eta + j)) & 1 for j in range(eta))
        y = sum((bits >> (2 * i * eta + eta + j)) & 1 for j in range(eta))
        out.append((x - y) % Q)
    return out


def byte_encode(f, d):
    """Algorithm 5."""
    total = 0
    for i, x in enumerate(f):
        total |= x << (i * d)
    return total.to_bytes(32 * d, 'little')


def byte_decode(data, d):
    """Algorithm 6, without its reduction for d = 12: see public_key_check."""
    total = int.from_bytes(data, 'little')
    return [(total >> (i * d)) & ((1 << d) - 1) for i in range(256)]


def compress(x, d):
    """4.7: x * 2^d / q rounded, half up, modulo 2^d."""
    return ((2 * x << d) + Q) // (2 * Q) % (1 << d)


def decompress(y, d):
    """4.8: y * q / 2^d rounded, half up."""
    return (2 * y * Q + (1 << d)) >> (d + 1)


def _prf(seed, counter, eta):
    return shake256(seed + bytes([counter]), 64 * eta)


def _mlkem_matrix(rho):
    """A[i][j] is sampled from rho, then j, then i."""
    return [[sample_ntt(rho + bytes([j, i])) for j in range(MLKEM_K)] for i in range(MLKEM_K)]


def _pke_keygen(d):
    """Algorithm 13."""
    k = MLKEM_K
    seeds = sha3_512(d + bytes([k]))
    rho, sigma = seeds[:32], seeds[32:]
    a = _mlkem_matrix(rho)
    s = [ntt(sample_cbd(_prf(sigma, i, MLKEM_ETA1), MLKEM_ETA1)) for i in range(k)]
    e = [ntt(sample_cbd(_prf(sigma, k + i, MLKEM_ETA1), MLKEM_ETA1)) for i in range(k)]
    t = []
    for i in range(k):
        total = e[i]
        for j in range(k):
            total = _add(total, multiply_ntts(a[i][j], s[j]))
        t.append(total)
    return b''.join(byte_encode(f, 12) for f in t) + rho, b''.join(byte_encode(f, 12) for f in s)


def _pke_encrypt(ek, m, r):
    """Algorithm 14."""
    k = MLKEM_K
    t = [byte_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(k)]
    a = _mlkem_matrix(ek[384 * k:])
    y = [ntt(sample_cbd(_prf(r, i, MLKEM_ETA1), MLKEM_ETA1)) for i in range(k)]
    e1 = [sample_cbd(_prf(r, k + i, MLKEM_ETA2), MLKEM_ETA2) for i in range(k)]
    e2 = sample_cbd(_prf(r, 2 * k, MLKEM_ETA2), MLKEM_ETA2)
    u = []
    for i in range(k):
        total = [0] * 256
        for j in range(k):
            total = _add(total, multiply_ntts(a[j][i], y[j]))
        u.append(_add(ntt_inverse(total), e1[i]))
    mu = [decompress(bit, 1) for bit in byte_decode(m, 1)]
    total = [0] * 256
    for i in range(k):
        total = _add(total, multiply_ntts(t[i], y[i]))
    v = _add(_add(ntt_inverse(total), e2), mu)
    c1 = b''.join(byte_encode([compress(x, MLKEM_DU) for x in f], MLKEM_DU) for f in u)
    return c1 + byte_encode([compress(x, MLKEM_DV) for x in v], MLKEM_DV)


def _pke_decrypt(dk, c):
    """Algorithm 15."""
    k = MLKEM_K
    step = 32 * MLKEM_DU
    u = [[decompress(x, MLKEM_DU) for x in byte_decode(c[step * i:step * (i + 1)], MLKEM_DU)] for i in range(k)]
    v = [decompress(x, MLKEM_DV) for x in byte_decode(c[step * k:], MLKEM_DV)]
    s = [byte_decode(dk[384 * i:384 * (i + 1)], 12) for i in range(k)]
    total = [0] * 256
    for i in range(k):
        total = _add(total, multiply_ntts(s[i], ntt(u[i])))
    w = [(a - b) % Q for a, b in zip(v, ntt_inverse(total))]
    return byte_encode([compress(x, 1) for x in w], 1)


def mlkem_keygen(d, z):
    """Algorithm 16: the encapsulation key and the decapsulation key."""
    ek, dk = _pke_keygen(d)
    return ek, dk + ek + sha3_256(ek) + z


def mlkem_encapsulate(ek, m):
    """Algorithm 17: the ciphertext and the shared secret."""
    seeds = sha3_512(m + sha3_256(ek))
    return _pke_encrypt(ek, m, seeds[32:]), seeds[:32]


def mlkem_decapsulate(dk, c):
    """Algorithm 18."""
    k = MLKEM_K
    dk_pke, ek = dk[:384 * k], dk[384 * k:768 * k + 32]
    h, z = dk[768 * k + 32:768 * k + 64], dk[768 * k + 64:]
    m = _pke_decrypt(dk_pke, c)
    seeds = sha3_512(m + h)
    if _pke_encrypt(ek, m, seeds[32:]) != c:
        return shake256(z + c, 32)
    return seeds[:32]


# --- FrodoKEM-1344-SHAKE, draft-longa-cfrg-frodokem-03 ---

FRODO_N = 1344
FRODO_NBAR = 8
FRODO_B = 4
FRODO_CDF = (9142, 23462, 30338, 32361, 32725, 32765, 32767)


def _frodo_sample_one(r):
    """6.5: the low bit is the sign, the rest is compared with the table."""
    t = r >> 1
    e = sum(1 for bound in FRODO_CDF if t > bound)
    return -e if r & 1 else e


FRODO_SAMPLE = [_frodo_sample_one(r) for r in range(1 << 16)]


def _frodo_samples(data):
    return [FRODO_SAMPLE[r] for r in struct.unpack('<%dH' % (len(data) // 2), data)]


def _frodo_matrix(seed_a):
    """6.6.2: row i of A is SHAKE128 of i, as 16 bits, and seedA."""
    n = FRODO_N
    return [struct.unpack('<%dH' % n, shake128(struct.pack('<H', i) + seed_a, 2 * n)) for i in range(n)]


def _frodo_pack(values):
    """6.1, for 16-bit entries: each one, the high byte first."""
    return struct.pack('>%dH' % len(values), *[v & 0xffff for v in values])


def _frodo_unpack(data):
    return struct.unpack('>%dH' % (len(data) // 2), data)


def _frodo_encode(u):
    """6.2: each 4 bits of u, the first as the lowest, at the top of an entry."""
    bits = int.from_bytes(u, 'little')
    return [((bits >> (FRODO_B * i)) & 15) << (16 - FRODO_B) for i in range(FRODO_NBAR * FRODO_NBAR)]


def _frodo_decode(m):
    """6.2: each entry rounded to its top 4 bits."""
    bits = 0
    for i, x in enumerate(m):
        bits |= ((((x & 0xffff) + (1 << (15 - FRODO_B))) >> (16 - FRODO_B)) & 15) << (FRODO_B * i)
    return bits.to_bytes(FRODO_NBAR * FRODO_NBAR * FRODO_B // 8, 'little')


def frodo_keygen(s, seed_se, z):
    """7.1: the public key and the secret key."""
    n, nbar = FRODO_N, FRODO_NBAR
    seed_a = shake256(z, 16)
    a = _frodo_matrix(seed_a)
    samples = _frodo_samples(shake256(b'\x5f' + seed_se, 4 * n * nbar))
    s_transposed = samples[:n * nbar]  # nbar rows of n
    e = samples[n * nbar:]             # n rows of nbar
    columns = [s_transposed[j * n:(j + 1) * n] for j in range(nbar)]
    b = []
    for i in range(n):
        row = a[i]
        for j in range(nbar):
            b.append(sum(map(mul, row, columns[j])) + e[i * nbar + j])
    public_key = seed_a + _frodo_pack(b)
    stored = struct.pack('<%dH' % (n * nbar), *[x & 0xffff for x in s_transposed])
    return public_key, s + public_key + stored + shake256(public_key, 32)


def _frodo_encrypt(public_key, seed_se, u):
    """c1 and c2 for the message u, with S', E' and E'' from seedSE."""
    n, nbar = FRODO_N, FRODO_NBAR
    a = _frodo_matrix(public_key[:16])
    b = _frodo_unpack(public_key[16:])  # n rows of nbar
    samples = _frodo_samples(shake256(b'\x96' + seed_se, 2 * (2 * nbar * n + nbar * nbar)))
    s_prime = [samples[i * n:(i + 1) * n] for i in range(nbar)]
    e_prime = samples[nbar * n:2 * nbar * n]
    e_second = samples[2 * nbar * n:]
    a_columns = list(zip(*a))
    b_prime = []
    for i in range(nbar):
        row = s_prime[i]
        for j in range(n):
            b_prime.append(sum(map(mul, row, a_columns[j])) + e_prime[i * n + j])
    b_columns = [b[j::nbar] for j in range(nbar)]
    encoded = _frodo_encode(u)
    c = []
    for i in range(nbar):
        for j in range(nbar):
            c.append(sum(map(mul, s_prime[i], b_columns[j])) + e_second[i * nbar + j] + encoded[i * nbar + j])
    return _frodo_pack(b_prime), _frodo_pack(c)


def frodo_encapsulate(public_key, u, salt):
    """7.2: the ciphertext and the shared secret."""
    seeds = shake256(shake256(public_key, 32) + u + salt, 96)
    c1, c2 = _frodo_encrypt(public_key, seeds[:64], u)
    return c1 + c2 + salt, shake256(c1 + c2 + salt + seeds[64:], 32)


def frodo_decapsulate(secret_key, ciphertext):
    """7.3."""
    n, nbar = FRODO_N, FRODO_NBAR
    public_bytes = 16 + 2 * n * nbar
    s = secret_key[:32]
    public_key = secret_key[32:32 + public_bytes]
    s_transposed = struct.unpack('<%dh' % (n * nbar), secret_key[32 + public_bytes:-32])
    public_key_hash = secret_key[-32:]
    c1, c2 = ciphertext[:2 * nbar * n], ciphertext[2 * nbar * n:2 * nbar * n + 2 * nbar * nbar]
    salt = ciphertext[2 * nbar * n + 2 * nbar * nbar:]
    b_prime = _frodo_unpack(c1)
    c = _frodo_unpack(c2)
    m = []
    for i in range(nbar):
        row = b_prime[i * n:(i + 1) * n]
        for j in range(nbar):
            m.append(c[i * nbar + j] - sum(map(mul, row, s_transposed[j * n:(j + 1) * n])))
    u = _frodo_decode(m)
    seeds = shake256(public_key_hash + u + salt, 96)
    k = seeds[64:]
    if _frodo_encrypt(public_key, seeds[:64], u) != (c1, c2):
        k = s
    return shake256(c1 + c2 + salt + k, 32)


# --- docs/format.md: keys, fingerprints and the KEM ---

PUBLIC_KEY_BYTES = 23144
KEM_CIPHERTEXT_BYTES = 23320


def label(text):
    return text.encode('ascii') + bytes(32 - len(text))


class Keys:
    """A secret key, expanded."""

    def __init__(self, secret_key):
        seeds = shake256(label('lightseal KEM 1 secret key') + secret_key, 232)
        mlkem_public, self.mlkem = mlkem_keygen(seeds[0:32], seeds[32:64])
        frodo_public, self.frodo = frodo_keygen(seeds[64:96], seeds[96:160], seeds[160:176])
        self.x448 = seeds[176:232]
        self.public = mlkem_public + frodo_public + x448(self.x448, BASE_POINT)


def fingerprint(public_key):
    return shake256(label('lightseal KEM 1 fingerprint') + public_key, 32)


def public_key_check(public_key):
    """Whether each of the 1024 numbers of the ML-KEM part is below q, and
    the X448 part is not a point of small order."""
    if len(public_key) != PUBLIC_KEY_BYTES or x448_small_order(public_key[23088:]):
        return False
    return all(x < Q for i in range(MLKEM_K) for x in byte_decode(public_key[384 * i:384 * (i + 1)], 12))


def kem_encapsulate(public_key, seed):
    """The ciphertext and the shared secret, from 184 random bytes. An
    X448 value of all zeros is refused: ValueError."""
    mlkem_public, frodo_public, x_public = public_key[:1568], public_key[1568:23088], public_key[23088:]
    mlkem_ciphertext, mlkem_secret = mlkem_encapsulate(mlkem_public, seed[0:32])
    frodo_ciphertext, frodo_secret = frodo_encapsulate(frodo_public, seed[32:64], seed[64:128])
    scalar = seed[128:184]
    ciphertext = mlkem_ciphertext + frodo_ciphertext + x448(scalar, BASE_POINT)
    x_secret = x448(scalar, x_public)
    if not any(x_secret):
        raise ValueError('the public key holds a point of small order')
    secrets = mlkem_secret + frodo_secret + x_secret
    return ciphertext, sha3_256(secrets + ciphertext + public_key + label('lightseal KEM 1'))


def kem_decapsulate(keys, ciphertext):
    """The shared secret, or None for a ciphertext whose X448 value is all
    zeros, which is refused."""
    x_secret = x448(keys.x448, ciphertext[23264:])
    if not any(x_secret):
        return None
    secrets = mlkem_decapsulate(keys.mlkem, ciphertext[:1568])
    secrets += frodo_decapsulate(keys.frodo, ciphertext[1568:23264])
    secrets += x_secret
    return sha3_256(secrets + ciphertext + keys.public + label('lightseal KEM 1'))


# --- docs/format.md: sealed messages ---

CHUNK = 65536
STANZA_BODY = KEM_CIPHERTEXT_BYTES + 32 + 16


class DoesNotOpen(Exception):
    """A sealed message that is refused; the text says at which rule."""


def _derive(text, message_key, shared_key, header_hash):
    return shake256(label(text) + message_key + (shared_key or bytes(32)) + header_hash, 32)


def _chunk_nonce(index, last):
    return bytes(3) + struct.pack('>Q', index) + bytes([1 if last else 0])


def seal(message, recipients, shared_key, random):
    """A sealed message. random(n) gives n random bytes; they are drawn in
    the order the library draws them, so that the same bytes give the same
    message: 32 for the nonce, then, with recipients, 32 for the message's
    key and 184 for each recipient in turn."""
    if not recipients and shared_key is None:
        raise ValueError('no recipient and no shared key')
    header_length = 64 + len(recipients) * (8 + STANZA_BODY) + 32
    header = b'lightseal\x00\x00\x01' + bytes([1 if shared_key is not None else 0, 0])
    header += struct.pack('<HQ', len(recipients), header_length) + bytes(8) + random(32)
    message_key = random(32) if recipients else bytes(32)
    for public_key in recipients:
        if not public_key_check(public_key):
            raise ValueError('a public key is damaged')
        ciphertext, secret = kem_encapsulate(public_key, random(184))
        wrap_key = shake256(label('lightseal v1 wrap key') + secret, 32)
        header += struct.pack('<HHI', 1, 0, STANZA_BODY) + ciphertext + aead_seal(wrap_key, bytes(12), message_key)
    header_hash = sha3_512(header)
    out = [header, _derive('lightseal v1 header tag', message_key, shared_key, header_hash)]
    key = _derive('lightseal v1 payload key', message_key, shared_key, header_hash)
    chunks = [message[offset:offset + CHUNK] for offset in range(0, len(message), CHUNK)] or [b'']
    for index, chunk in enumerate(chunks):
        out.append(aead_seal(key, _chunk_nonce(index, index == len(chunks) - 1), chunk))
    return b''.join(out)


def open_sealed(sealed, keys, shared_key):
    """The message, or DoesNotOpen. Every rule of "What a reader refuses"."""
    if len(sealed) < 64 or sealed[:12] != b'lightseal\x00\x00\x01':
        raise DoesNotOpen('not a sealed message of version 1')
    flags = sealed[12]
    if flags & ~1 or sealed[13] != 0 or sealed[24:32] != bytes(8):
        raise DoesNotOpen('a field that must be zero is not')
    count, header_length = struct.unpack('<HQ', sealed[14:24])
    if header_length < 64 + 8 * count + 32 or header_length > len(sealed):
        raise DoesNotOpen('the header has no such length')
    end = header_length - 32
    offset = 64
    bodies = []
    for _ in range(count):
        if end - offset < 8:
            raise DoesNotOpen('a stanza runs into the tag')
        kind, zero, length = struct.unpack('<HHI', sealed[offset:offset + 8])
        offset += 8
        if zero != 0 or length > end - offset or (kind == 1 and length != STANZA_BODY):
            raise DoesNotOpen('a stanza is not one')
        if kind == 1:
            bodies.append(sealed[offset:offset + length])
        offset += length
    if offset != end or (count == 0 and not flags & 1):
        raise DoesNotOpen('the stanzas do not end at the tag, or nothing keys the message')
    if bool(flags & 1) != (shared_key is not None):
        raise DoesNotOpen('sealed with a shared key and none given, or the other way round')

    message_key = bytes(32)
    if count:
        for body in bodies if keys is not None else []:
            secret = kem_decapsulate(keys, body[:KEM_CIPHERTEXT_BYTES])
            if secret is None:
                continue
            wrap_key = shake256(label('lightseal v1 wrap key') + secret, 32)
            opened = aead_open(wrap_key, bytes(12), body[KEM_CIPHERTEXT_BYTES:])
            if opened is not None:
                message_key = opened
                break
        else:
            raise DoesNotOpen('not sealed to this secret key')

    header_hash = sha3_512(sealed[:end])
    if _derive('lightseal v1 header tag', message_key, shared_key, header_hash) != sealed[end:header_length]:
        raise DoesNotOpen('the header was changed, or the shared key is another')
    key = _derive('lightseal v1 payload key', message_key, shared_key, header_hash)

    out = []
    rest = sealed[header_length:]
    index = 0
    while True:
        last = len(rest) <= CHUNK + 16
        piece = rest[:CHUNK + 16]
        if len(piece) < 16 or (len(piece) == 16 and index > 0):
            raise DoesNotOpen('the message ends before its last chunk')
        chunk = aead_open(key, _chunk_nonce(index, last), piece)
        if chunk is None:
            raise DoesNotOpen('chunk %d was changed, moved or cut' % index)
        out.append(chunk)
        if last:
            return b''.join(out)
        rest = rest[CHUNK + 16:]
        index += 1


# --- docs/format.md: key files ---

KEY_FILES = {
    'lightseal-secret-key-v1:': 32,
    'lightseal-public-key-v1:': PUBLIC_KEY_BYTES,
    'lightseal-shared-key-v1:': 32,
}


def key_file_read(path):
    """The label and the bytes of a key file."""
    with open(path, 'rb') as file:
        text = file.read().decode('ascii')
    lines = text.split('\n')
    while lines and (lines[0].strip(' \t\r') == '' or lines[0].startswith('#')):
        lines.pop(0)
    rest = '\n'.join(lines)
    for name, length in KEY_FILES.items():
        if rest.startswith(name):
            digits = rest[len(name):].translate({ord(c): None for c in ' \t\r\n'})
            key = bytes.fromhex(digits)
            if len(key) != length:
                raise ValueError('%s: a key of %d bytes, not %d' % (path, len(key), length))
            return name, key
    raise ValueError('%s: not a key file' % path)


def key_file_expect(path, name):
    found, key = key_file_read(path)
    if found != name:
        raise ValueError('%s: %s where %s was expected' % (path, found, name))
    return key


def fingerprint_text(public_key):
    digits = fingerprint(public_key).hex()
    return ' '.join(digits[i:i + 4] for i in range(0, 64, 4))


# --- The known answers of tests/vectors/format_vectors.h ---

def test_bytes(length, stream):
    """tests/common.h: bytes that are the same in every run."""
    return shake256(b'lightseal test\x00\x00' + struct.pack('<I', stream), length)


class TestRandom:
    """tests/common.h: a source of random bytes that repeats."""

    def __init__(self, stream):
        self.seed = b'lightseal random\x00' + struct.pack('<I', stream)[:3]
        self.given = 0

    def __call__(self, length):
        self.given += length
        return shake256(self.seed, self.given)[-length:]


VECTORS_HEAD = '''/*
 * format_vectors.h: known answers for lightseal's own formats.
 *
 * Generated by tools/reference/lightseal_ref.py vectors. Do not edit:
 * change the generator and run it again.
 *
 * The answers are the reference's, a second implementation written from
 * docs/format.md and the algorithms' specifications, in Python, which
 * shares no code with the library (docs/testing.md, The reference). The
 * inputs are the suites' own: test_bytes and test_random of
 * tests/common.h, by their stream numbers.
 *
 * Bytes are written as hex digits in strings, which tests/common.h reads.
 * What is long is given by its SHA3-256.
 */

#ifndef LIGHTSEAL_TEST_FORMAT_VECTORS_H
#define LIGHTSEAL_TEST_FORMAT_VECTORS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
'''


def vectors():
    out = [VECTORS_HEAD]
    secrets = {1: test_bytes(32, 1), 2: test_bytes(32, 2)}
    keys = {stream: Keys(secret) for stream, secret in secrets.items()}

    out.append('''
/* A secret key, test_bytes(32, secret_stream): the SHA3-256 of its public
 * key, and the public key's fingerprint. */
struct format_key_vector {
    uint32_t secret_stream;
    const char *public_key_hash, *fingerprint;
};

static const struct format_key_vector format_key_vectors[] = {''')
    for stream in (1, 2):
        public = keys[stream].public
        out.append('    { %d, "%s",\n      "%s" },' % (stream, sha3_256(public).hex(), fingerprint(public).hex()))
    out.append('};')

    out.append('''
/* A KEM ciphertext for the public key of test_bytes(32, secret_stream),
 * made from the 184 bytes test_bytes(184, seed_stream): its SHA3-256, and
 * the shared secret. */
struct format_kem_vector {
    uint32_t secret_stream, seed_stream;
    const char *ciphertext_hash, *shared_secret;
};

static const struct format_kem_vector format_kem_vectors[] = {''')
    for stream, seed_stream in ((1, 100), (2, 101)):
        ciphertext, secret = kem_encapsulate(keys[stream].public, test_bytes(184, seed_stream))
        if kem_decapsulate(keys[stream], ciphertext) != secret:
            raise SystemExit('the reference does not open its own ciphertext')
        out.append('    { %d, %d, "%s",\n      "%s" },' % (stream, seed_stream, sha3_256(ciphertext).hex(), secret.hex()))
    out.append('};')

    out.append('''
/* A sealed message: the first `length` bytes of test_bytes(200000, 6),
 * sealed with the random bytes of test_random(random_stream), to the
 * public keys of test_bytes(32, 1) and then of test_bytes(32, 2) as
 * `recipients` says (0, 1 or 2 of them), and with the shared key
 * test_bytes(32, 4) when `shared` is set. The SHA3-256 of all of it. */
struct format_sealed_vector {
    uint32_t random_stream, recipients;
    bool shared;
    size_t length;
    const char *sealed_hash;
};

static const struct format_sealed_vector format_sealed_vectors[] = {''')
    message = test_bytes(200000, 6)
    shared = test_bytes(32, 4)
    cases = ((200, 0, True, 0), (201, 0, True, 65536), (202, 1, False, 5), (203, 1, True, 65537), (204, 2, False, 131072),
             (205, 2, True, 200000))
    for random_stream, recipients, with_shared, length in cases:
        to = [keys[1].public, keys[2].public][:recipients]
        sealed = seal(message[:length], to, shared if with_shared else None, TestRandom(random_stream))
        for stream in (1, 2)[:recipients] or (None,):
            opened = open_sealed(sealed, keys[stream] if stream else None, shared if with_shared else None)
            if opened != message[:length]:
                raise SystemExit('the reference does not open its own message')
        out.append('    { %d, %d, %s, %d,\n      "%s" },'
                   % (random_stream, recipients, 'true' if with_shared else 'false', length, sha3_256(sealed).hex()))
    out.append('};')
    out.append('\n#endif /* LIGHTSEAL_TEST_FORMAT_VECTORS_H */')
    sys.stdout.write('\n'.join(out) + '\n')


# --- The command line ---

def main(arguments):
    usage = __doc__ or ''
    if not arguments:
        sys.stderr.write(usage)
        return 2
    command, rest = arguments[0], arguments[1:]
    if command == 'vectors' and not rest:
        vectors()
        return 0
    if command == 'public' and len(rest) == 1:
        print(Keys(key_file_expect(rest[0], 'lightseal-secret-key-v1:')).public.hex())
        return 0
    if command == 'fingerprint' and len(rest) == 1:
        name, key = key_file_read(rest[0])
        if name == 'lightseal-secret-key-v1:':
            key = Keys(key).public
        elif name != 'lightseal-public-key-v1:':
            raise ValueError('%s: not a public or secret key' % rest[0])
        elif not public_key_check(key):
            raise ValueError('%s: a public key is damaged' % rest[0])
        print(fingerprint_text(key))
        return 0
    if command in ('seal', 'open'):
        recipients, secret, shared = [], None, None
        while len(rest) >= 2 and rest[0] in ('-r', '-i', '-k'):
            if rest[0] == '-r':
                recipients.append(key_file_expect(rest[1], 'lightseal-public-key-v1:'))
            elif rest[0] == '-i':
                secret = key_file_expect(rest[1], 'lightseal-secret-key-v1:')
            else:
                shared = key_file_expect(rest[1], 'lightseal-shared-key-v1:')
            rest = rest[2:]
        if len(rest) == 2:
            with open(rest[0], 'rb') as file:
                data = file.read()
            if command == 'seal':
                result = seal(data, recipients, shared, os.urandom)
            else:
                try:
                    result = open_sealed(data, Keys(secret) if secret is not None else None, shared)
                except DoesNotOpen as reason:
                    sys.stderr.write('lightseal_ref: %s does not open: %s\n' % (rest[0], reason))
                    return 1
            with open(rest[1], 'xb') as file:
                file.write(result)
            return 0
    sys.stderr.write(usage)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

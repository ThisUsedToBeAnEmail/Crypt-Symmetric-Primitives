#!/usr/bin/env python3
"""Writes t/data/blake2b.txt: known answers from implementations that are not ours.

Most come from Python's hashlib. The counter rows need a preset counter, which
hashlib has no door for, so they come from the small BLAKE2b below, which is
first checked against hashlib on everything else it can do.

    python3 tools/blake2b-vectors.py > t/data/blake2b.txt
"""
import hashlib
import struct

M = (1 << 64) - 1
IV = [0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
      0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179]
SIGMA = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
]


def rotr(x, n):
    return ((x >> n) | (x << (64 - n))) & M


def compress(h, block, t, last):
    m = struct.unpack('<16Q', block)
    v = h[:] + IV[:]
    v[12] ^= t & M
    v[13] ^= t >> 64
    if last:
        v[14] ^= M

    def g(a, b, c, d, x, y):
        v[a] = (v[a] + v[b] + x) & M
        v[d] = rotr(v[d] ^ v[a], 32)
        v[c] = (v[c] + v[d]) & M
        v[b] = rotr(v[b] ^ v[c], 24)
        v[a] = (v[a] + v[b] + y) & M
        v[d] = rotr(v[d] ^ v[a], 16)
        v[c] = (v[c] + v[d]) & M
        v[b] = rotr(v[b] ^ v[c], 63)

    for r in range(12):
        s = SIGMA[r % 10]
        g(0, 4, 8, 12, m[s[0]], m[s[1]])
        g(1, 5, 9, 13, m[s[2]], m[s[3]])
        g(2, 6, 10, 14, m[s[4]], m[s[5]])
        g(3, 7, 11, 15, m[s[6]], m[s[7]])
        g(0, 5, 10, 15, m[s[8]], m[s[9]])
        g(1, 6, 11, 12, m[s[10]], m[s[11]])
        g(2, 7, 8, 13, m[s[12]], m[s[13]])
        g(3, 4, 9, 14, m[s[14]], m[s[15]])
    return [h[i] ^ v[i] ^ v[i + 8] for i in range(8)]


def blake2b(data, size=64, key=b'', counter=0):
    h = IV[:]
    h[0] ^= 0x01010000 ^ (len(key) << 8) ^ size
    if key:
        data = key.ljust(128, b'\0') + data
    t = counter
    while len(data) > 128:
        t = (t + 128) & ((1 << 128) - 1)
        h = compress(h, data[:128], t, False)
        data = data[128:]
    t = (t + len(data)) & ((1 << 128) - 1)
    h = compress(h, data.ljust(128, b'\0'), t, True)
    return struct.pack('<8Q', *h)[:size]


def long_hash(data, size):
    """H' of RFC 9106 section 3.3, built on hashlib."""
    prefix = struct.pack('<I', size)
    if size <= 64:
        return hashlib.blake2b(prefix + data, digest_size=size).digest()
    v = hashlib.blake2b(prefix + data).digest()
    out = v[:32]
    left = size - 32
    while left > 64:
        v = hashlib.blake2b(v).digest()
        out += v[:32]
        left -= 32
    return out + hashlib.blake2b(v, digest_size=left).digest()


def hx(b):
    return b.hex() if b else '-'


key64 = bytes(range(64))
rows = []

for n in list(range(0, 300, 7)) + [127, 128, 129, 255, 256, 257]:
    data = bytes((i * 31 + n) & 255 for i in range(n))
    for size, key in ((64, b''), (32, b''), (64, key64), (17, key64[:5])):
        assert blake2b(data, size, key) == hashlib.blake2b(data, digest_size=size, key=key).digest(), (n, size)

rows.append('# The RFC 7693 appendix A vector and the empty message.')
for data in (b'abc', b''):
    rows.append('hash\t64\t-\t%s\t%s' % (hx(data), hashlib.blake2b(data).hexdigest()))

rows.append('# The reference known answer table, unkeyed: input is bytes 0 to n-1.')
for n in range(256):
    data = bytes(range(n))
    rows.append('hash\t64\t-\t%s\t%s' % (hx(data), hashlib.blake2b(data).hexdigest()))

rows.append('# The reference known answer table, keyed: the key is bytes 0 to 63.')
for n in range(256):
    data = bytes(range(n))
    rows.append('hash\t64\t%s\t%s\t%s' % (hx(key64), hx(data), hashlib.blake2b(data, key=key64).hexdigest()))

rows.append('# Output and key lengths.')
data = bytes(range(200))
for size in (1, 2, 20, 31, 32, 33, 48, 63, 64):
    for key in (b'', key64[:1], key64[:32], key64[:63]):
        rows.append('hash\t%d\t%s\t%s\t%s' % (size, hx(key), hx(data),
                    hashlib.blake2b(data, digest_size=size, key=key).hexdigest()))

rows.append('# Salt and personalisation.')
salts = (b'', b's', b'0123456789abcdef')
for salt in salts:
    for person in (b'', b'p', b'piclock stream\0\1'):
        for size, key in ((64, b''), (32, key64[:32])):
            for data in (b'', bytes(range(129))):
                rows.append('param\t%d\t%s\t%s\t%s\t%s\t%s' % (size, hx(key), hx(salt), hx(person), hx(data),
                            hashlib.blake2b(data, digest_size=size, key=key, salt=salt, person=person).hexdigest()))

rows.append('# The long hash of RFC 9106.')
for size in (1, 4, 32, 63, 64, 65, 96, 97, 128, 129, 1024):
    for data in (b'', b'abc', bytes(range(72))):
        rows.append('long\t%d\t%s\t%s' % (size, hx(data), long_hash(data, size).hex()))

rows.append('# A preset counter, to carry from the low half into the high.')
for low, high, n in ((0, 0, 100), ((1 << 64) - 64, 0, 100), ((1 << 64) - 64, 0, 300),
                     ((1 << 64) - 128, 0, 128), ((1 << 64) - 128, 0, 129), ((1 << 64) - 1, 7, 1),
                     (5, 9, 0)):
    data = bytes((i * 7 + 3) & 255 for i in range(n))
    rows.append('counter\t%s\t%s\t%s\t%s' % (struct.pack('<Q', low).hex(), struct.pack('<Q', high).hex(),
                hx(data), blake2b(data, counter=low | (high << 64)).hex()))

print('\n'.join(rows))

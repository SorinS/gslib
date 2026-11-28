"""SHA-3 and SHAKE digests of every message length from 0 to 300 bytes,
for test/sha3_sponge.goose, which absorbs and squeezes them in pieces
that cross lane (8-byte) and block boundaries at every rate. hashlib
(FIPS 202) is the reference.

The message of length n is bytes (i * 131 + 7) % 251 for i < n, which the
test computes itself, so only the digests are stored: per length one line

    n sha3-224 sha3-256 sha3-384 sha3-512 shake128(n, 64) shake256(n, 64)

and at the end, for a few lengths, SHAKE output of 3 blocks and more:

    long bits n outlen digest

    python3 scripts/sha3_vectors.py   # writes test/vectors/sha3.txt
"""

import hashlib
import os

ROOT = os.path.normpath(os.path.join(os.path.dirname(__file__), ".."))


def msg(n):
    return bytes((i * 131 + 7) % 251 for i in range(n))


def main():
    lines = []
    for n in range(301):
        m = msg(n)
        parts = [str(n)]
        for bits in (224, 256, 384, 512):
            parts.append(hashlib.new(f"sha3_{bits}", m).hexdigest())
        for bits in (128, 256):
            parts.append(hashlib.new(f"shake_{bits}", m).hexdigest(64))
        lines.append(" ".join(parts))
    for n in (0, 135, 136, 167, 168, 300):
        for bits in (128, 256):
            outn = 3 * (200 - bits // 4) + 17
            lines.append(f"long {bits} {n} {outn} {hashlib.new(f'shake_{bits}', msg(n)).hexdigest(outn)}")
    with open(os.path.join(ROOT, "test", "vectors", "sha3.txt"), "w") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()

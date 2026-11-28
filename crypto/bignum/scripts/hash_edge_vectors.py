"""MD5, SHA-1, SHA-2, BLAKE2, HMAC and PBKDF2 at every length that meets a
block boundary, for test/hash_edge.goose. hashlib and hmac are the
reference.

The message of length n is bytes (i * 131 + 7) % 251 for i < n, which the
test computes itself, so only the digests are stored. Lines:

    n md5 sha1 sha224 sha256 sha384 sha512 sha512_224 sha512_256 blake2b blake2s

for every n from 0 to 300 and for longer ones around 4-block groups (the
SHA-2 code compresses four blocks at a time on x86-64) and 16 KiB;

    hmac name keylen msglen digest

with keys of bytes (i * 7 + 3) % 256 around the block size, and

    pbkdf2 name iter dklen dk

with the password "password" and the salt "saltSALTsalt", output lengths
that end inside the second and third hash-length block.

    python3 scripts/hash_edge_vectors.py   # writes test/vectors/hash_edge.txt
"""

import hashlib
import hmac
import os

ROOT = os.path.normpath(os.path.join(os.path.dirname(__file__), ".."))

HASHES = ["md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha512_224", "sha512_256", "blake2b", "blake2s"]
LONG = [383, 384, 385, 447, 448, 449, 511, 512, 513, 575, 576, 577, 1023, 1024, 1025, 1151, 1152, 1153,
        2047, 2048, 2049, 4095, 4096, 4097, 16383, 16384, 16385]


def msg(n):
    return bytes((i * 131 + 7) % 251 for i in range(n))


def key(n):
    return bytes((i * 7 + 3) % 256 for i in range(n))


def main():
    lines = []
    for n in list(range(301)) + LONG:
        m = msg(n)
        lines.append(" ".join([str(n)] + [hashlib.new(h, m).hexdigest() for h in HASHES]))
    for h in ["md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha512_224", "sha512_256"]:
        for kl in (0, 1, 20, 63, 64, 65, 127, 128, 129, 200):
            for ml in (0, 1, 55, 56, 64, 111, 112, 128, 1000):
                d = hmac.new(key(kl), msg(ml), h).hexdigest()
                lines.append(f"hmac {h} {kl} {ml} {d}")
    for h in ["sha1", "sha224", "sha256", "sha384", "sha512", "sha512_224", "sha512_256", "md5"]:
        hl = hashlib.new(h).digest_size
        for it in (1, 2, 3, 1000):
            for dk in (1, hl - 1, hl, hl + 1, 2 * hl + 5):
                d = hashlib.pbkdf2_hmac(h, b"password", b"saltSALTsalt", it, dk).hex()
                lines.append(f"pbkdf2 {h} {it} {dk} {d}")
    with open(os.path.join(ROOT, "test", "vectors", "hash_edge.txt"), "w") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()

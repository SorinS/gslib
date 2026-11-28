"""P-256's precomputed table for ec.goose's fx_mul_base_p256: entry 32 i + j
(i < 43, j < 32) is (j + 1) 2^(6 i) G, affine, x then y, each in Montgomery
form (times 2^256 mod p) as four 64-bit limbs, least significant first.
43 windows of 6 bits, signed (Booth), cover a scalar below 2^256.

    python3 scripts/p256_table.py           # prints p256_table.goose
    python3 scripts/p256_table.py --write   # writes it beside ec.goose
"""

import os
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
WINDOWS, WIDTH = 43, 6


def add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    (x1, y1), (x2, y2) = p, q
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p == q:
        lam = (3 * x1 * x1 - 3) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P


def on_curve(pt):
    x, y = pt
    return (y * y - (x * x * x - 3 * x + B)) % P == 0


def limbs(v):
    m = v * 2**256 % P
    return [(m >> (64 * i)) & (2**64 - 1) for i in range(4)]


def table():
    words = []
    base = G
    for i in range(WINDOWS):
        acc = None
        for j in range(2**(WIDTH - 1)):
            acc = add(acc, base)
            assert acc is not None and on_curve(acc)
            words += limbs(acc[0]) + limbs(acc[1])
        for _ in range(WIDTH):
            base = add(base, base)
    return words


def source(words):
    out = ["// bignum.p256_table: the multiples of P-256's base point that ec.goose's",
           "// fx_mul_base_p256 adds, made by scripts/p256_table.py: entry 32 i + j",
           "// (i < 43, j < 32) is (j + 1) 2^(6 i) G, affine, x then y, each in",
           "// Montgomery form (x 2^256 mod p) as four 64-bit limbs, least",
           "// significant first: eight words an entry, 88 KiB in all.",
           "",
           "namespace bignum;",
           "",
           f"let P256_G_TABLE: u64[{len(words)}] = ["]
    for at in range(0, len(words), 4):
        out.append("    " + ", ".join(f"0x{w:016x}" for w in words[at:at + 4]) + ",")
    out.append("];")
    return "\n".join(out) + "\n"


def main():
    text = source(table())
    if "--write" in sys.argv[1:]:
        with open(os.path.join(ROOT, "p256_table.goose"), "w") as f:
            f.write(text)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()

"""Edge cases for BigInt's 64-bit word kernels (bigint_edge.txt).

The multiplication, squaring and division pair the u32 limbs into u64
words, so the cases are built in words: runs of all-ones words, 2^(64k)
plus or minus 1, odd limb counts (a top word half full), sizes on both
sides of the Karatsuba thresholds, divisors whose top word is just above
or below 2^63 (no normalizing shift, or a shift of one bit, after
pairing), and dividends q b + r built so that the quotient's words are
all 2^64 - 1 or the remainder is b - 1, where the quotient word's
estimate needs its correction. A separate random stream from
gen_vectors.py's, so neither changes the other's files.

Used by gen_vectors.py, or run alone: python3 scripts/bigint_edge_vectors.py
"""

import os
import random
import sys

sys.path.insert(0, os.path.dirname(__file__))

rng = random.Random(20261124)
M64 = (1 << 64) - 1


def h(x):
    return "-" + format(-x, "x") if x < 0 else format(x, "x")


def word():
    r = rng.random()
    if r < 0.25:
        return M64
    if r < 0.35:
        return 0
    if r < 0.45:
        return rng.choice([1, 1 << 63, (1 << 63) - 1, (1 << 63) + 1, M64 - 1, 1 << 32, (1 << 32) - 1])
    return rng.getrandbits(64)


def words(n):
    """n words, the top one nonzero."""
    x = 0
    for i in range(n):
        x |= word() << (64 * i)
    top = word() or 1
    return (x & ((1 << (64 * (n - 1))) - 1)) | top << (64 * (n - 1))


def edge(n):
    """A number of about n words from one of the edge families."""
    k = rng.choice([
        lambda: (1 << (64 * n)) - 1,
        lambda: (1 << (64 * n)) + 1,
        lambda: (1 << (64 * n)) - (1 << 32),
        lambda: 1 << (64 * n - 32),                  # odd limb count
        lambda: (1 << (64 * n - 32)) - 1,
        lambda: rng.getrandbits(64 * n - 32) | 1 << (64 * n - 33),
        lambda: words(n),
        lambda: words(n),
        lambda: words(n),
    ])
    return k()


def divisor(n):
    """n words, the top word chosen around 2^63 and 2^64."""
    top = rng.choice([1 << 63, (1 << 63) + 1, (1 << 63) - 1, M64, M64 - 1, 1, 3,
                      rng.getrandbits(64) | 1 << 63, rng.getrandbits(63) | 1 << 62,
                      rng.getrandbits(32) | 1 << 31])
    low = 0
    for i in range(n - 1):
        low |= word() << (64 * i)
    return top << (64 * (n - 1)) | low


def sign(x):
    return -x if rng.random() < 0.25 else x


# Möller and Granlund's 3-by-2 division as bignum.goose's div_3by2 does it,
# to find the top words that take its rarer corrections: 1 when the final
# "remainder >= divisor" step runs, 2 when it runs with the remainder's
# high word equal to d1 (decided by the low words).
def recip_3by2(d1, d0):
    v = ((1 << 128) - 1) // d1 - (1 << 64)
    p = (d1 * v + d0) & M64
    if p < d0:
        v -= 1
        if p >= d1:
            v -= 1
            p -= d1
        p = (p - d1) & M64
    t = v * d0
    p = (p + (t >> 64)) & M64
    if p < t >> 64:
        v -= 1
        if (p, t & M64) >= (d1, d0):
            v -= 1
    return v


def correction_3by2(u, d):
    u2, u1, u0, d1, d0 = u >> 128, (u >> 64) & M64, u & M64, d >> 64, d & M64
    v = recip_3by2(d1, d0)
    q = v * u2 + (u2 << 64 | u1)
    q1, q0 = (q >> 64) & M64, q & M64
    r = (((u1 - q1 * d1) & M64) << 64 | u0) - d0 * q1 - d
    r &= (1 << 128) - 1
    if r >> 64 >= q0:
        r = (r + d) & ((1 << 128) - 1)
    if r >= d:
        return 2 if r >> 64 == d1 else 1
    return 0


def corrections(kind, count):
    """(u, d): three words u over a normalized two-word d whose quotient
    word takes the given correction."""
    found = []
    while len(found) < count:
        d1 = rng.choice([1 << 63, (1 << 63) + 1, M64, rng.getrandbits(64) | 1 << 63])
        d0 = rng.choice([0, 1, rng.getrandbits(8), rng.getrandbits(64)])
        d = d1 << 64 | d0
        q = rng.choice([M64, M64 - 1, rng.getrandbits(64), 1, 2])
        r = rng.choice([d - 1, rng.getrandbits(64), rng.getrandbits(8), 0, rng.randrange(d)])
        u = q * d + r
        if u >> 192 == 0 and correction_3by2(u, d) == kind:
            found.append((u, d))
    return found


def divmod_line(a, b):
    q = abs(a) // abs(b)
    if (a < 0) != (b < 0):
        q = -q
    return f"divmod {h(a)} {h(b)} {h(q)} {h(a - b * q)}"


def generate():
    out = []
    # Products and squares from 1 to 200 words, past both thresholds.
    for n in list(range(1, 21)) + [31, 32, 33, 47, 63, 64, 65, 79, 80, 81, 100, 128, 161, 200]:
        for _ in range(2 if n <= 20 else 1):
            a, b = sign(edge(n)), sign(edge(rng.randint(1, n)))
            out.append(f"mul {h(a)} {h(b)} {h(a * b)}")
            out.append(f"mul {h(b)} {h(a)} {h(a * b)}")
            out.append(f"sqr {h(a)} {h(a * a)}")
    # Unbalanced products: a long operand in chunks of the short one.
    for n, m in [(70, 33), (100, 32), (150, 40), (257, 64), (65, 32)]:
        a, b = edge(n), edge(m)
        out.append(f"mul {h(a)} {h(b)} {h(a * b)}")
    # Divisions by one word.
    for _ in range(40):
        b = sign(divisor(1))
        a = sign(edge(rng.randint(1, 12)))
        out.append(divmod_line(a, b))
    # Divisions by n words: random dividends and q b + r with extreme q, r.
    for _ in range(300):
        n = rng.choice([2, 2, 3, 3, 4, 5, 7, 8, 16, 33])
        m = rng.choice([0, 1, 1, 2, 3, 5, 9, 20])
        b = divisor(n)
        kind = rng.random()
        if kind < 0.3:
            a = edge(n + m)
        else:
            q = rng.choice([
                (1 << (64 * (m + 1))) - 1,
                words(m + 1),
                1 << (64 * m),
                ((1 << (64 * (m + 1))) - 1) ^ rng.getrandbits(64),
            ])
            r = rng.choice([0, b - 1, rng.randrange(b), b - (1 << 64) if b > 1 << 64 else b - 1])
            a = q * b + r
        out.append(divmod_line(sign(a), sign(b)))
    # Quotient words that take div_3by2's corrections, alone (a 2-word
    # divisor) and as the top words of longer operands, whose lower words
    # can make the quotient word one too large (the add-back).
    for kind in [1, 2]:
        for u, d in corrections(kind, 12):
            out.append(divmod_line(u, d))
            n = rng.randint(1, 6)
            k = n + rng.randint(0, 4)
            a = u << (64 * k) | words(k)
            b = d << (64 * n) | rng.choice([words(n), (1 << (64 * n)) - 1, rng.getrandbits(64 * n)])
            out.append(divmod_line(a, b))
    # Odd moduli of 1 to 40 words for modpow's Montgomery path.
    for n in [1, 1, 2, 3, 4, 5, 8, 16, 31, 32, 33, 40]:
        m = edge(n) | 1
        if m < 3:
            m = 3
        e = rng.choice([1, 2, 3, rng.getrandbits(64), rng.getrandbits(64 * min(n, 4)), M64])
        b = rng.choice([0, 1, m - 1, rng.randrange(m), edge(n + 1)])
        out.append(f"modpow {h(b)} {h(e)} {h(m)} {h(pow(b, e, m))}")
    # Shifts and sums at word boundaries.
    for _ in range(60):
        a, b = sign(edge(rng.randint(1, 40))), sign(edge(rng.randint(1, 40)))
        k = rng.choice([0, 1, 31, 32, 33, 63, 64, 65, 127, 128, rng.randint(0, 3000)])
        out.append(f"add {h(a)} {h(b)} {h(a + b)}")
        out.append(f"sub {h(a)} {h(b)} {h(a - b)}")
        out.append(f"shl {h(a)} {h(k)} {h(a << k)}")
        out.append(f"shr {h(a)} {h(k)} {h(a >> k)}")
    return {"bigint_edge.txt": out}


if __name__ == "__main__":
    import gen_vectors
    for name, lines in generate().items():
        gen_vectors.write(name, lines)

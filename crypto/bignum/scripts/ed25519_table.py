"""The Ed25519 base-point tables of ed25519.goose, each point in the form a
mixed addition takes, (y + x, y - x, 2 d x y), each coordinate as five
limbs in radix 2^51:

- ED_BTAB, for signing: entry (i, j) is (j + 1) 256^i B for i < 32 and
  j < 8;
- ED_BNAF and ED_BNAF128, for verification: entry j is (2 j + 1) B and
  (2 j + 1) 2^128 B for j < 64, the odd multiples a width-8 NAF digit
  selects.

    python3 scripts/ed25519_table.py

rewrites the tables between their BEGIN and END markers in ed25519.goose, and
prints the limbs of the constants above it (ED_D, ED_D2, ED_BX, ED_BY,
ED_BT) to check against or paste.
"""

import os
import re

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")

P = 2**255 - 19
D = -121665 * pow(121666, -1, P) % P
BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
BY = 46316835694926478169428394003475163141307993866256225615783033603165251855960
W = [51] * 5


def add(p, q):
    (x1, y1), (x2, y2) = p, q
    t = D * x1 * x2 * y1 * y2 % P
    return ((x1 * y2 + y1 * x2) * pow(1 + t, -1, P) % P,
            (y1 * y2 + x1 * x2) * pow(1 - t, -1, P) % P)


def limbs(v):
    out = []
    for w in W:
        out.append(v & ((1 << w) - 1))
        v >>= w
    return out


def niels(q):
    x, y = q
    return limbs((y + x) % P) + limbs((y - x) % P) + limbs(2 * D * x * y % P)


def replace(src, name, typ, rows):
    table = (f"// BEGIN {name} (scripts/ed25519_table.py)\n"
             f"let {name}: {typ} = [\n" + "\n".join(rows) + "\n];\n"
             f"// END {name}\n")
    src, n = re.subn(rf"// BEGIN {name} .*?// END {name}\n", lambda _: table, src, flags=re.S)
    assert n == 1, f"no {name} markers in ed25519.goose"
    return src


def main():
    assert (-BX * BX + BY * BY - 1 - D * BX * BX * BY * BY) % P == 0
    for name, v in [("ED_D", D), ("ED_D2", 2 * D % P), ("ED_BX", BX), ("ED_BY", BY),
                    ("ED_BT", BX * BY % P), ("ED_SQRTM1", pow(2, (P - 1) // 4, P))]:
        print(f"let {name}: Fe = Fe {{ v: [{', '.join(map(str, limbs(v)))}] }};")
    rows = []
    base = (BX, BY)
    for i in range(32):
        q = base
        for j in range(8):
            rows.append("    " + ", ".join(map(str, niels(q))) + ",")
            q = add(q, base)
        for _ in range(8):
            base = add(base, base)
    def odd_multiples(p):
        rows, q, p2 = [], p, add(p, p)
        for j in range(64):
            rows.append("    " + ", ".join(map(str, niels(q))) + ",")
            q = add(q, p2)
        return rows
    odd = odd_multiples((BX, BY))
    b128 = (BX, BY)
    for _ in range(128):
        b128 = add(b128, b128)
    odd128 = odd_multiples(b128)
    path = os.path.join(ROOT, "ed25519.goose")
    src = open(path).read()
    src = replace(src, "ED_BTAB", "u64[3840]", rows)
    src = replace(src, "ED_BNAF", "u64[960]", odd)
    src = replace(src, "ED_BNAF128", "u64[960]", odd128)
    open(path, "w").write(src)


if __name__ == "__main__":
    main()

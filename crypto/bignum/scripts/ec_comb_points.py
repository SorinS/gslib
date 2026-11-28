"""The comb tables of every curve in ec.goose: with d = bits / 4 rounded up
(a quarter of the scalar's width), entry t (1 to 15) is the sum of G, 2^d G,
2^2d G and 2^3d G for the bits of t, in affine coordinates, as the hex
string x || y (each as wide as p's hex) that ec_curve takes after gy.

    python3 scripts/ec_comb_points.py           # prints one block per curve
    python3 scripts/ec_comb_points.py --write   # rewrites them in ec.goose

The curves' constants are read from ec.goose.
"""

import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
CURVE = re.compile(r"(fn (\w+)\(\) -> Curve \{\s*ec_curve\(\d+, (\d+), \d+,((?:\s*\"[0-9a-f]*\",)+))"
                   r"(\s*\[(?:\s*\"[0-9a-f]*\",?)+\])")


def affine_add(P, Q, a, p):
    if P is None:
        return Q
    if Q is None:
        return P
    (x1, y1), (x2, y2) = P, Q
    if x1 == x2 and (y1 + y2) % p == 0:
        return None
    if P == Q:
        l = (3 * x1 * x1 + a) * pow(2 * y1, -1, p) % p
    else:
        l = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (l * l - x1 - x2) % p
    return x3, (l * (x1 - x3) - y1) % p


def table(bits, hexes):
    p_hex, a_hex, n_hex, b_hex, gx_hex, gy_hex = hexes
    p = int(p_hex, 16)
    a = (p - 3) if a_hex == "" else int(a_hex, 16)
    d = (bits + 3) // 4
    teeth = [(int(gx_hex, 16), int(gy_hex, 16))]
    for _ in range(3):
        P = teeth[-1]
        for _ in range(d):
            P = affine_add(P, P, a, p)
        teeth.append(P)
    out = []
    for t in range(1, 16):
        S = None
        for i in range(4):
            if t >> i & 1:
                S = affine_add(S, teeth[i], a, p)
        out.append(f"{S[0]:0{len(p_hex)}x}{S[1]:0{len(p_hex)}x}")
    return out


def literal(entries):
    return "\n        [" + ",\n         ".join(f'"{e}"' for e in entries) + "]"


def main():
    path = os.path.join(ROOT, "ec.goose")
    src = open(path).read()

    def repl(m):
        hexes = re.findall(r"\"([0-9a-f]*)\"", m.group(4))[:6]
        return m.group(1) + literal(table(int(m.group(3)), hexes))

    if "--write" in sys.argv:
        new, count = CURVE.subn(repl, src)
        open(path, "w").write(new)
        print(f"{count} curves written")
        return
    for m in CURVE.finditer(src):
        hexes = re.findall(r"\"([0-9a-f]*)\"", m.group(4))[:6]
        print(m.group(2) + literal(table(int(m.group(3)), hexes)))


if __name__ == "__main__":
    main()

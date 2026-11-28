// bignum.x25519: Diffie-Hellman over Curve25519 (RFC 7748), constant time.
//
// A field element of GF(2^255 - 19) is five unsigned limbs in radix 2^51,
// as in curve25519-donna-c64 and curve25519-dalek: a multiplication takes
// 25 128-bit products (cpu::mul_wide, a mul/umulh pair), summed per
// column as high and low words with add_carry, and folds limb i + j >= 5
// back as a factor 19 (2^255 == 19). Every function runs the same
// operations whatever the values: the ladder takes 255 fixed steps and
// swaps with masks, never a branch on a secret.
//
// Limb bounds. "Reduced" means every limb below 2^51 + 2^18, which is
// what fe_mul, fe_sq, fe_sub, fe_mul_a24, fe_carry and fe_from_bytes
// return. fe_mul and fe_sq accept limbs below 2^54: then 19 g[j] < 2^59
// fits a word, a column sums to under 2^115, and column 4, which has no
// factor 19, stays under 2^111, so the 19 (c4 >> 51) folded into limb 0
// fits too. fe_add does not carry: the sum of up to four reduced values
// may go into a multiplication. fe_sub adds 16 p before subtracting, so it
// accepts a subtrahend with limbs up to 2^55 - 304, and it carries;
// fe_sub_lazy adds 2 p and does not carry, for a reduced subtrahend.

namespace bignum;

import std;
import crypto.bignum.ct;
import entropy;
import crypto.bignum.cpu;

struct Fe { v: u64[5] }

let FE_MASK: u64 = 0x7ffffffffffff;         // 2^51 - 1

fn fe_zero() -> Fe { Fe { v: [0; 5] } }

fn fe_one() -> Fe {
    var r = fe_zero();
    r.v[0] = 1;
    return r;
}

fn fe_small(x: i64) -> Fe {
    assert(x >= 0);
    var r = fe_zero();
    r.v[0] = x as u64;
    return r;
}

// f + g, limb by limb, with no carry.
fn fe_add(f: Fe, g: Fe) -> Fe {
    var r = fe_zero();
    for i in 5 { r.v[i] = f.v[i] + g.v[i]; }
    return r;
}

// Limbs below 2^64 down to reduced ones (< 2^51 + 2^18): each limb's
// bits from 51 up move to the next, the top limb's times 19 to limb 0.
fn fe_carry_limbs(v0: u64, v1: u64, v2: u64, v3: u64, v4: u64) -> Fe {
    let c0 = v0 >> 51; let c1 = v1 >> 51; let c2 = v2 >> 51; let c3 = v3 >> 51; let c4 = v4 >> 51;
    return Fe { v: [(v0 & FE_MASK) + 19 * c4, (v1 & FE_MASK) + c0, (v2 & FE_MASK) + c1,
                    (v3 & FE_MASK) + c2, (v4 & FE_MASK) + c3] };
}

fn fe_carry(h: Fe&) { h = fe_carry_limbs(h.v[0], h.v[1], h.v[2], h.v[3], h.v[4]); }

// f - g for f's limbs below 2^63 and g's up to 2^55 - 304: f + 16 p - g, whose limbs cannot go
// below zero (16 p's are 2^55 - 304 and 2^55 - 16), then carried.
fn fe_sub(f: Fe, g: Fe) -> Fe {
    return fe_carry_limbs(f.v[0] + 36028797018963664 - g.v[0], f.v[1] + 36028797018963952 - g.v[1],
                          f.v[2] + 36028797018963952 - g.v[2], f.v[3] + 36028797018963952 - g.v[3],
                          f.v[4] + 36028797018963952 - g.v[4]);
}

// f - g for a reduced g, without a carry: f + 2 p - g, whose limbs cannot
// go below zero (2 p's are 2^52 - 38 and 2^52 - 2, above a reduced limb)
// and stay below f's + 2^52. For a reduced f, the result may go into a
// multiplication.
fn fe_sub_lazy(f: Fe, g: Fe) -> Fe {
    return Fe { v: [f.v[0] + 4503599627370458 - g.v[0], f.v[1] + 4503599627370494 - g.v[1],
                    f.v[2] + 4503599627370494 - g.v[2], f.v[3] + 4503599627370494 - g.v[3],
                    f.v[4] + 4503599627370494 - g.v[4]] };
}

// hi:lo + a b, a 128-bit accumulator.
inline fn fe_mac(hi: u64, lo: u64, a: u64, b: u64) -> u64, u64 {
    let ph, pl = cpu::mul_wide(a, b);
    let s, c = cpu::add_carry(lo, pl, 0);
    return hi + ph + c, s;
}

// Five 128-bit columns (hi, lo) down to reduced limbs: each column's bits
// from 51 up, a word for columns below 2^115, carried into the next; the
// last one's times 19 into limb 0, then limb 0's excess into limb 1.
inline fn fe_reduce_wide(h0: u64, l0: u64, h1: u64, l1: u64, h2: u64, l2: u64,
                         h3: u64, l3: u64, h4: u64, l4: u64) -> Fe {
    let r0 = l0 & FE_MASK;
    let k1, c1 = cpu::add_carry(l1, (h0 << 13) | (l0 >> 51), 0);
    let j1 = h1 + c1;
    let r1 = k1 & FE_MASK;
    let k2, c2 = cpu::add_carry(l2, (j1 << 13) | (k1 >> 51), 0);
    let j2 = h2 + c2;
    let r2 = k2 & FE_MASK;
    let k3, c3 = cpu::add_carry(l3, (j2 << 13) | (k2 >> 51), 0);
    let j3 = h3 + c3;
    let r3 = k3 & FE_MASK;
    let k4, c4 = cpu::add_carry(l4, (j3 << 13) | (k3 >> 51), 0);
    let j4 = h4 + c4;
    let r4 = k4 & FE_MASK;
    let s0 = r0 + 19 * ((j4 << 13) | (k4 >> 51));     // < 2^51 + 2^63.6
    return Fe { v: [s0 & FE_MASK, r1 + (s0 >> 51), r2, r3, r4] };
}

// h = f * g for limbs below 2^54: column k collects f[i] g[j] for
// i + j == k, and 19 f[i] g[j] for i + j == k + 5.
inline fn fe_mul(f: Fe, g: Fe) -> Fe {
    let f0 = f.v[0]; let f1 = f.v[1]; let f2 = f.v[2]; let f3 = f.v[3]; let f4 = f.v[4];
    let g0 = g.v[0]; let g1 = g.v[1]; let g2 = g.v[2]; let g3 = g.v[3]; let g4 = g.v[4];
    let g1s = 19 * g1; let g2s = 19 * g2; let g3s = 19 * g3; let g4s = 19 * g4;
    var h0, l0 = cpu::mul_wide(f0, g0);
    h0, l0 = fe_mac(h0, l0, f1, g4s);
    h0, l0 = fe_mac(h0, l0, f2, g3s);
    h0, l0 = fe_mac(h0, l0, f3, g2s);
    h0, l0 = fe_mac(h0, l0, f4, g1s);
    var h1, l1 = cpu::mul_wide(f0, g1);
    h1, l1 = fe_mac(h1, l1, f1, g0);
    h1, l1 = fe_mac(h1, l1, f2, g4s);
    h1, l1 = fe_mac(h1, l1, f3, g3s);
    h1, l1 = fe_mac(h1, l1, f4, g2s);
    var h2, l2 = cpu::mul_wide(f0, g2);
    h2, l2 = fe_mac(h2, l2, f1, g1);
    h2, l2 = fe_mac(h2, l2, f2, g0);
    h2, l2 = fe_mac(h2, l2, f3, g4s);
    h2, l2 = fe_mac(h2, l2, f4, g3s);
    var h3, l3 = cpu::mul_wide(f0, g3);
    h3, l3 = fe_mac(h3, l3, f1, g2);
    h3, l3 = fe_mac(h3, l3, f2, g1);
    h3, l3 = fe_mac(h3, l3, f3, g0);
    h3, l3 = fe_mac(h3, l3, f4, g4s);
    var h4, l4 = cpu::mul_wide(f0, g4);
    h4, l4 = fe_mac(h4, l4, f1, g3);
    h4, l4 = fe_mac(h4, l4, f2, g2);
    h4, l4 = fe_mac(h4, l4, f3, g1);
    h4, l4 = fe_mac(h4, l4, f4, g0);
    return fe_reduce_wide(h0, l0, h1, l1, h2, l2, h3, l3, h4, l4);
}

// f * f for limbs below 2^54: each cross product once, with one factor
// doubled (2 f[i] < 2^55, 38 f[i] < 2^60), so 15 products for 25.
inline fn fe_sq(f: Fe) -> Fe {
    let f0 = f.v[0]; let f1 = f.v[1]; let f2 = f.v[2]; let f3 = f.v[3]; let f4 = f.v[4];
    let d0 = 2 * f0; let d1 = 2 * f1; let d2 = 2 * f2; let d4 = 2 * f4;
    let f3s = 19 * f3; let f4s = 19 * f4;
    var h0, l0 = cpu::mul_wide(f0, f0);
    h0, l0 = fe_mac(h0, l0, d1, f4s);
    h0, l0 = fe_mac(h0, l0, d2, f3s);
    var h1, l1 = cpu::mul_wide(f3, f3s);
    h1, l1 = fe_mac(h1, l1, d0, f1);
    h1, l1 = fe_mac(h1, l1, d2, f4s);
    var h2, l2 = cpu::mul_wide(f1, f1);
    h2, l2 = fe_mac(h2, l2, d0, f2);
    h2, l2 = fe_mac(h2, l2, d4, f3s);
    var h3, l3 = cpu::mul_wide(f4, f4s);
    h3, l3 = fe_mac(h3, l3, d0, f3);
    h3, l3 = fe_mac(h3, l3, d1, f2);
    var h4, l4 = cpu::mul_wide(f2, f2);
    h4, l4 = fe_mac(h4, l4, d0, f4);
    h4, l4 = fe_mac(h4, l4, d1, f3);
    return fe_reduce_wide(h0, l0, h1, l1, h2, l2, h3, l3, h4, l4);
}

// f^(2^n)
fn fe_sqn(f: Fe, n: i64) -> Fe {
    var r = f;
    for i in n { r = fe_sq(r); }
    return r;
}

// f * 121665, the curve constant (A - 2) / 4, for limbs below 2^54
// (each product needs 128 bits: 121665 > 2^16).
fn fe_mul_a24(f: Fe) -> Fe {
    let h0, l0 = cpu::mul_wide(f.v[0], 121665);
    let h1, l1 = cpu::mul_wide(f.v[1], 121665);
    let h2, l2 = cpu::mul_wide(f.v[2], 121665);
    let h3, l3 = cpu::mul_wide(f.v[3], 121665);
    let h4, l4 = cpu::mul_wide(f.v[4], 121665);
    return fe_reduce_wide(h0, l0, h1, l1, h2, l2, h3, l3, h4, l4);
}

// f^(p - 2) == 1/f (and 0 for 0), by the ref10 addition chain.
fn fe_invert(z: Fe) -> Fe {
    let z2 = fe_sq(z);                                   // 2
    let z9 = fe_mul(z, fe_sqn(z2, 2));                   // 9
    let z11 = fe_mul(z2, z9);                            // 11
    let z_5 = fe_mul(z9, fe_sq(z11));                    // 2^5 - 1
    let z_10 = fe_mul(fe_sqn(z_5, 5), z_5);              // 2^10 - 1
    let z_20 = fe_mul(fe_sqn(z_10, 10), z_10);           // 2^20 - 1
    let z_40 = fe_mul(fe_sqn(z_20, 20), z_20);           // 2^40 - 1
    let z_50 = fe_mul(fe_sqn(z_40, 10), z_10);           // 2^50 - 1
    let z_100 = fe_mul(fe_sqn(z_50, 50), z_50);          // 2^100 - 1
    let z_200 = fe_mul(fe_sqn(z_100, 100), z_100);       // 2^200 - 1
    let z_250 = fe_mul(fe_sqn(z_200, 50), z_50);         // 2^250 - 1
    return fe_mul(fe_sqn(z_250, 5), z11);                // 2^255 - 21 == p - 2
}

// Swaps f and g when bit is 1.
fn fe_cswap(f: Fe&, g: Fe&, bit: i64) {
    let mask = 0 - (bit as! u64);
    for i in 5 {
        let t = mask & (f.v[i] ^ g.v[i]);
        f.v[i] ^= t;
        g.v[i] ^= t;
    }
}

// 32 little-endian bytes, the top bit ignored (RFC 7748 §5).
fn fe_from_bytes(s: const u8[:]) -> Fe {
    assert(s.len == 32);
    var w: u64[4] = [0; 4];
    for i in 32 { w[i / 8] = w[i / 8] | (s[i] as u64) << (8 * (i % 8)); }
    return Fe { v: [w[0] & FE_MASK, ((w[0] >> 51) | (w[1] << 13)) & FE_MASK,
                    ((w[1] >> 38) | (w[2] << 26)) & FE_MASK, ((w[2] >> 25) | (w[3] << 39)) & FE_MASK,
                    (w[3] >> 12) & FE_MASK] };
}

// The canonical encoding, fully reduced into [0, p).
fn fe_to_bytes(f: Fe) -> u8[32] {
    var h = f;
    fe_carry(h);                                     // now h < 2 p
    // q = 1 when h >= p, the carry out of h + 19 at bit 255.
    var q = (h.v[0] + 19) >> 51;
    for i in 1..5 { q = (h.v[i] + q) >> 51; }
    h.v[0] += 19 * q;
    for i in 4 {
        h.v[i + 1] += h.v[i] >> 51;
        h.v[i] = h.v[i] & FE_MASK;
    }
    h.v[4] = h.v[4] & FE_MASK;                       // drop 2^255, which q already took off
    let w: u64[4] = [h.v[0] | (h.v[1] << 51), (h.v[1] >> 13) | (h.v[2] << 38),
                     (h.v[2] >> 26) | (h.v[3] << 25), (h.v[3] >> 39) | (h.v[4] << 12)];
    var out: u8[32] = [0; 32];
    for i in 32 { out[i] = (w[i / 8] >> (8 * (i % 8))) as! u8; }
    return out;
}

// The X25519 function: scalar times the point with u-coordinate u.
fn x25519(scalar: const u8[:], u: const u8[:]) -> u8[32] {
    assert(scalar.len == 32 && u.len == 32);
    var k: u8[32] = [0; 32];
    for i in 32 { k[i] = scalar[i]; }
    k[0] = k[0] & 248;
    k[31] = (k[31] & 127) | 64;

    let x1 = fe_from_bytes(u);
    var x2 = fe_one();
    var z2 = fe_zero();
    var x3 = x1;
    var z3 = fe_one();
    var swap = 0;
    var t = 255;
    while t > 0 {
        t--;
        let bit: i64 = (k[t / 8] >> (t % 8)) & 1;
        swap ^= bit;
        fe_cswap(x2, x3, swap);
        fe_cswap(z2, z3, swap);
        swap = bit;
        // RFC 7748's step, 5M + 4S + one multiplication by a24. Every
        // subtrahend is a reduced value (an input, or a product), so the
        // differences need no carry, and no sum here adds more than two
        // reduced values before it is multiplied.
        let a = fe_add(x2, z2);
        let aa = fe_sq(a);
        let b = fe_sub_lazy(x2, z2);
        let bb = fe_sq(b);
        let e = fe_sub_lazy(aa, bb);
        let c = fe_add(x3, z3);
        let d = fe_sub_lazy(x3, z3);
        let da = fe_mul(d, a);
        let cb = fe_mul(c, b);
        x3 = fe_sq(fe_add(da, cb));
        z3 = fe_mul(x1, fe_sq(fe_sub_lazy(da, cb)));
        x2 = fe_mul(aa, bb);
        z2 = fe_mul(e, fe_add(aa, fe_mul_a24(e)));
    }
    fe_cswap(x2, x3, swap);
    fe_cswap(z2, z3, swap);
    return fe_to_bytes(fe_mul(x2, fe_invert(z2)));
}

// The public key for a private scalar: scalar times the base point u = 9.
fn x25519_base(scalar: const u8[:]) -> u8[32] {
    var nine: u8[32] = [0; 32];
    nine[0] = 9;
    return x25519(scalar, nine);
}

// A fresh key pair from the OS's entropy: private, public.
fn x25519_keypair() -> u8[32], u8[32] {
    var sk: u8[32] = [0; 32];
    entropy::random_bytes(sk);
    return sk, x25519_base(sk);
}

// The shared secret of a key exchange, and whether it is usable: an
// all-zero result means the peer sent a low-order point (RFC 7748 §6.1),
// and a protocol must then abort.
fn x25519_shared(sk: const u8[:], peer: const u8[:]) -> u8[32], bool {
    let s = x25519(sk, peer);
    let zero: u8[32] = [0; 32];
    return s, ct_eq_bytes(s, zero) == 0;
}

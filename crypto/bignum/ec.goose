// bignum.ec: the NIST curves P-224, P-256, P-384 and P-521 (y^2 = x^3 -
// 3x + b over a prime field) and the Brainpool curves brainpoolP256r1,
// P384r1 and P512r1 (y^2 = x^3 + ax + b, RFC 5639): ECDH key agreement,
// and ECDSA with SHA-224 on P-224, SHA-256 on P-256 and brainpoolP256r1,
// SHA-384 on P-384 and brainpoolP384r1 and SHA-512 on P-521 and
// brainpoolP512r1, its nonces derived deterministically (RFC 6979).
//
// One generic implementation serves all eight: field elements are 32-bit
// limbs of the curve's width rounded up to an even count (8, 12, 16 or 18:
// P-224 is carried in 8 limbs and P-521 in 18), so that they pair into
// 64-bit limbs. They are in Montgomery form with R = 2^(32 nl), except
// P-521's, which are in plain form (R = 1) and reduced as p = 2^521 - 1
// allows. Points are projective and added and doubled by the complete
// formulas of Renes, Costello and Batina (2016: algorithms 4 and 6 for a =
// -3, 1 and 3 for any a), which have no exceptional cases, so the point at
// infinity needs no branch. Scalar multiplications and inversions run in
// the fixed-width engine below (field elements u64[nl / 2], multiplied
// with cpu::mul_wide; one copy of the code for each width), so the C
// compiler sees every loop's length:
// - k * p: windows over the full scalar width (signed 5-bit ones in
//   Jacobian coordinates on the a = -3 curves, 4-bit ones elsewhere), the
//   table read by scanning, so its time does not depend on the scalar or
//   the point;
// - k * G (keys, signing): a comb with four teeth and the same scanning,
//   its 15 points precomputed in affine form (scripts/ec_comb_points.py)
//   and added by the mixed Jacobian formula on the a = -3 curves; on
//   P-256, signed 6-bit windows over a table of 43 x 32 precomputed
//   multiples (p256_table.goose), 43 mixed additions and no doublings;
// - u1 G + u2 Q (verification, public scalars): the comb interleaved with
//   a width-5 NAF (sliding windows on the other curves), in variable time.
// docs/performance.md has the reasons and measurements.

namespace bignum;

import std;
import crypto.bignum;
import crypto.bignum.ct;
import crypto.bignum.mont;
import crypto.bignum.hmac;
import entropy;
import crypto.bignum.cpu;
import crypto.bignum.p256_table;

// The field prime p and group order n with their Montgomery constants, and
// p - 2, n - 2 for inversion by Fermat. a, b, b3 = 3b, gx and gy are in
// Montgomery form, as are the comb's points tx, ty; a_is_minus3 picks the
// faster addition (public). For P-521 the field's "Montgomery form" is the
// plain one: r2p is 1, and fmul multiplies mod p without a factor 1/R.
struct Curve {
    nl: i64, len: i64, bits: i64, hash: i64,     // 32-bit limbs (even), bytes and bits of n, the signing hash
    p: u32[..18], p0i: u32, r2p: u32[..18], pm2: u32[..18],
    n: u32[..18], n0i: u32, r2n: u32[..18], nm2: u32[..18],
    a: u32[..18], b: u32[..18], b3: u32[..18], gx: u32[..18], gy: u32[..18],
    tx: u32[..18][15], ty: u32[..18][15],        // the comb's entries 1 to 15, affine (fx_comb_table)
    a_is_minus3: bool,
}

// Projective (X : Y : Z), Montgomery form; (0 : 1 : 0) is infinity.
struct EcPoint { x: u32[..18], y: u32[..18], z: u32[..18] }

fn ec_zero(c: const Curve&) -> u32[..18] {
    var r: u32[..18] = [];
    r.resize(c.nl, 0);
    return r;
}

fn ec_limbs(c: const Curve&, v) -> u32[..18] {
    var r = ec_zero(c);
    for i in v.mag.len { r[i] = v.mag[i]; }
    return r;
}

fn ec_hex(c: const Curve&, s: const u8[:]) -> u32[..18] {
    let v, ok = parse(s, 16);
    assert(ok);
    return ec_limbs(c, v);
}

// True for P-521, whose p = 2^521 - 1 has its own multiplication (public).
fn ec_is_p521(c: const Curve&) -> bool {
    if c.nl != 18 || c.p[16] != 0x1ff || c.p[17] != 0 { return false; }
    for i in 16 { if c.p[i] != 0xffffffff { return false; } }
    return true;
}

// True for P-256 and P-521, whose primes have their own reduction: the
// engine's "special" flag for the field (public).
fn ec_special(c: const Curve&) -> bool {
    if ec_is_p521(c) { return true; }
    let p256: u32[8] = [0xffffffff, 0xffffffff, 0xffffffff, 0, 0, 0, 1, 0xffffffff];
    return c.nl == 8 && c.p[..] == p256[..];
}

// The multiplication of the fixed-width engine, T being u64[N]: mont.goose's
// mont_mul64 (CIOS with mul_wide and add_carry), or with special set
// (for p, not n) P-256's p256_mul, of the same result, or P-521's
// p521_mul, the plain product mod p. m0i is -1/m mod 2^64.
fn fx_mont<T>(r: T&, a: const T&, b: const T&, m: const T&, m0i: u64, special: bool) {
    mont_mul64(r, a, b, m, m0i);
}

fn fx_mont(r: u64[4]&, a: const u64[4]&, b: const u64[4]&, m: const u64[4]&, m0i: u64, special: bool) {
    if special { p256_mul(r, a, b); } else { mont_mul64(r, a, b, m, m0i); }
}

fn fx_mont(r: u64[9]&, a: const u64[9]&, b: const u64[9]&, m: const u64[9]&, m0i: u64, special: bool) {
    if special { p521_mul(r, a, b); } else { mont_mul64(r, a, b, m, m0i); }
}

// r = a a the same way, with the square's own shape (mont_sqr64: each
// cross product once, doubled; or p521_sqr). Each width names the double
// width that mont_sqr64 needs for the square.
fn fx_sqr<T>(r: T&, a: const T&, m: const T&, m0i: u64, special: bool) {
    mont_mul64(r, a, a, m, m0i);
}

fn fx_sqr(r: u64[4]&, a: const u64[4]&, m: const u64[4]&, m0i: u64, special: bool) {
    if special { p256_sqr(r, a); } else { mont_mul64(r, a, a, m, m0i); }
}

fn fx_sqr(r: u64[6]&, a: const u64[6]&, m: const u64[6]&, m0i: u64, special: bool) {
    let w: u64[12] = [0; 12];
    mont_sqr64(r, a, m, m0i, w);
}

fn fx_sqr(r: u64[8]&, a: const u64[8]&, m: const u64[8]&, m0i: u64, special: bool) {
    let w: u64[16] = [0; 16];
    mont_sqr64(r, a, m, m0i, w);
}

fn fx_sqr(r: u64[9]&, a: const u64[9]&, m: const u64[9]&, m0i: u64, special: bool) {
    if special { p521_sqr(r, a); return; }
    let w: u64[18] = [0; 18];
    mont_sqr64(r, a, m, m0i, w);
}

// Montgomery multiplication mod P-256's p = 2^256 - 2^224 + 2^192 + 2^96 -
// 1, R = 2^256, as mont_mul64 computes it but with p's shape: -1/p mod 2^64
// is 1, so the factor of each reduction step is the low limb t0 itself,
// and t + t0 p = (t - t0) + t0 (p + 1) with p + 1 = 2^96 + (2^64 - 2^32 +
// 1) 2^192: the low limb cancels, and the step adds t0 2^32 (a shift) and
// t0 (2^64 - 2^32 + 1) (one word product) to the limbs above. 20 word
// products where mont_mul64 takes 32. Same time for every input.
fn p256_mul(r: u64[4]&, a: const u64[4]&, b: const u64[4]&) {
    var t: u64[8] = [0; 8];
    for i in 4 {
        let bi = b[i];
        var c: u64 = 0;
        for j in 4 {
            let ph, pl = cpu::mul_wide(a[j], bi);
            let s1, c1 = cpu::add_carry(t[i + j], pl, 0);
            let s2, c2 = cpu::add_carry(s1, c, 0);
            t[i + j] = s2;
            c = ph + c1 + c2;
        }
        t[i + 4] = c;
    }
    p256_reduce(r, t);
}

// r = a^2 / R mod p: the square's ten word products (as mont_sqr64), then
// four reduction steps of one product each: 14 where mont_mul64 takes 32.
fn p256_sqr(r: u64[4]&, a: const u64[4]&) {
    var t: u64[8] = [0; 8];
    for i in 3 {
        let ai = a[i];
        var c: u64 = 0;
        for j in i + 1..4 {
            let ph, pl = cpu::mul_wide(ai, a[j]);
            let s1, c1 = cpu::add_carry(t[i + j], pl, 0);
            let s2, c2 = cpu::add_carry(s1, c, 0);
            t[i + j] = s2;
            c = ph + c1 + c2;
        }
        t[i + 4] = c;
    }
    var top: u64 = 0;
    for k in 8 {
        let x = t[k];
        t[k] = (x << 1) | top;
        top = x >> 63;
    }
    var c: u64 = 0;
    for i in 4 {
        let ph, pl = cpu::mul_wide(a[i], a[i]);
        let s1, c1 = cpu::add_carry(t[2 * i], pl, c);
        t[2 * i] = s1;
        let s2, c2 = cpu::add_carry(t[2 * i + 1], ph, c1);
        t[2 * i + 1] = s2;
        c = c2;
    }
    p256_reduce(r, t);
}

// r = t / R mod p for t < p R: the low half's reduction, (lo + M p) / 2^256
// <= p by four of p256_step, plus the high half (below p): below 2p, and
// one conditional subtraction.
fn p256_reduce(r: u64[4]&, t: const u64[8]&) {
    var w: u64[6] = [t[0], t[1], t[2], t[3], 0, 0];
    for i in 4 { p256_step(w); }
    var c: u64 = 0;
    for i in 4 {
        let si, ki = cpu::add_carry(w[i], t[4 + i], c);
        w[i] = si;
        c = ki;
    }
    p256_out(r, w[0], w[1], w[2], w[3], c);
}

// One reduction step of p256_mul on t (limbs 0 to 5, t[5] the carry
// above t[4]): t = (t + t[0] p) / 2^64.
fn p256_step(t: u64[6]&) {
    let mi = t[0];
    let ph, pl = cpu::mul_wide(mi, 0xffffffff00000001);
    let s0, k0 = cpu::add_carry(t[1], mi << 32, 0);
    let s1, k1 = cpu::add_carry(t[2], mi >> 32, k0);
    let s2, k2 = cpu::add_carry(t[3], pl, k1);
    let s3, k3 = cpu::add_carry(t[4], ph, k2);
    t[0] = s0;
    t[1] = s1;
    t[2] = s2;
    t[3] = s3;
    t[4] = t[5] + k3;
    t[5] = 0;
}

// r = hi:x mod p for hi:x < 2p.
fn p256_out(r: u64[4]&, x0: u64, x1: u64, x2: u64, x3: u64, hi: u64) {
    r[0] = x0;
    r[1] = x1;
    r[2] = x2;
    r[3] = x3;
    let p: u64[4] = [0xffffffffffffffff, 0xffffffff, 0, 0xffffffff00000001];
    cond_sub64(r, hi, p);
}

// a b mod p for p = 2^521 - 1 and a, b < p (P-521's field elements are in
// plain form): the 1042-bit product t = hi 2^521 + lo is hi + lo mod p, as
// 2^521 = 1. No Montgomery reduction: 81 word products and the fold.
fn p521_mul(r: u64[9]&, a: const u64[9]&, b: const u64[9]&) {
    var t: u64[18] = [0; 18];
    for i in 9 {
        let bi = b[i];
        var c: u64 = 0;
        for j in 9 {
            let ph, pl = cpu::mul_wide(a[j], bi);
            let s1, c1 = cpu::add_carry(t[i + j], pl, 0);
            let s2, c2 = cpu::add_carry(s1, c, 0);
            t[i + j] = s2;
            c = ph + c1 + c2;
        }
        t[i + 9] = c;
    }
    p521_fold(r, t);
}

// a^2 mod p: the products a[i] a[j], i < j, once and doubled, then the
// squares a[i]^2 (as mont_sqr64), 45 word products, and the fold.
fn p521_sqr(r: u64[9]&, a: const u64[9]&) {
    var t: u64[18] = [0; 18];
    for i in 8 {
        let ai = a[i];
        var c: u64 = 0;
        for j in i + 1..9 {
            let ph, pl = cpu::mul_wide(ai, a[j]);
            let s1, c1 = cpu::add_carry(t[i + j], pl, 0);
            let s2, c2 = cpu::add_carry(s1, c, 0);
            t[i + j] = s2;
            c = ph + c1 + c2;
        }
        t[i + 9] = c;
    }
    var top: u64 = 0;
    for k in 18 {
        let x = t[k];
        t[k] = (x << 1) | top;
        top = x >> 63;
    }
    var c: u64 = 0;
    for i in 9 {
        let ph, pl = cpu::mul_wide(a[i], a[i]);
        let s1, c1 = cpu::add_carry(t[2 * i], pl, c);
        t[2 * i] = s1;
        let s2, c2 = cpu::add_carry(t[2 * i + 1], ph, c1);
        t[2 * i + 1] = s2;
        c = c2;
    }
    p521_fold(r, t);
}

// r = t mod p for t < 2^1042: lo + hi with hi = t >> 521 (limb i: bits 9..
// of t[8 + i], then t[9 + i]'s low 9 bits) is below 2^522; folding bit 521
// once more leaves at most p, and p, which stands for 0, is taken off.
// Shifts and additions only, in the same time for every input.
fn p521_fold(r: u64[9]&, t: const u64[18]&) {
    var c: u64 = 0;
    for i in 9 {
        let lo = if i < 8 { t[i] } else { t[8] & 0x1ff };
        let hi = (t[8 + i] >> 9) | (t[9 + i] << 55);
        let s, ci = cpu::add_carry(lo, hi, c);
        r[i] = s;
        c = ci;
    }
    var f = r[8] >> 9;
    r[8] &= 0x1ff;
    for i in 9 {
        let s, ci = cpu::add_carry(r[i], f, 0);
        r[i] = s;
        f = ci;
    }
    var p: u64[9] = [0xffffffffffffffff; 9];
    p[8] = 0x1ff;
    cond_sub64(r, 0, p);
}

// Field arithmetic mod p. The multiplication runs in the engine at the
// curve's width, a fixed size for each (the width is public).
fn fmul(c: const Curve&, a: const u32[:], b: const u32[:]) -> u32[..18] {
    var r = ec_zero(c);
    const for <N> in [4, 6, 8, 9] {
        if c.nl == 2 * N {
            let z: u64[N] = [0; N];
            fmul_at(c, r[..], a, b, z);
        }
    }
    return r;
}

fn fmul_at<T>(c: const Curve&, r: u32[:], a: const u32[:], b: const u32[:], z: T) {
    var x = z;
    var y = z;
    var m = z;
    load64(x, a);
    load64(y, b);
    load64(m, c.p[..]);
    var t = z;
    fx_mont(t, x, y, m, mont_m0i64(c.p[..]), ec_special(c));
    store64(r, t);
}

fn fadd(c: const Curve&, a: const u32[:], b: const u32[:]) -> u32[..18] {
    var r = ec_zero(c);
    ct_mod_add(r[..], a, b, c.p[..]);
    return r;
}

fn fsub(c: const Curve&, a: const u32[:], b: const u32[:]) -> u32[..18] {
    var r = ec_zero(c);
    ct_mod_sub(r[..], a, b, c.p[..]);
    return r;
}

fn to_mont(c: const Curve&, a: const u32[:]) -> u32[..18] { fmul(c, a, c.r2p[..]) }

fn from_mont(c: const Curve&, a: const u32[:]) -> u32[..18] {
    var one = ec_zero(c);
    one[0] = 1;
    return fmul(c, a, one[..]);
}

// 1/a mod p in normal form (0 for 0), by Fermat at the curve's width.
fn finv(c: const Curve&, a: const u32[:]) -> u32[..18] {
    return fx_inv(c, a, c.p[..], c.r2p[..], c.pm2[..], ec_special(c));
}

// Arithmetic mod n, in normal form.
fn nmul(c: const Curve&, a: const u32[:], b: const u32[:]) -> u32[..18] {
    var r = ec_zero(c);
    const for <N> in [4, 6, 8, 9] {
        if c.nl == 2 * N {
            let z: u64[N] = [0; N];
            nmul_at(c, r[..], a, b, z);
        }
    }
    return r;
}

// a b / R, then times R^2 / R: a b mod n, on 64-bit limbs.
fn nmul_at<T>(c: const Curve&, r: u32[:], a: const u32[:], b: const u32[:], z: T) {
    var x = z;
    var y = z;
    var m = z;
    var r2 = z;
    load64(x, a);
    load64(y, b);
    load64(m, c.n[..]);
    load64(r2, c.r2n[..]);
    let m0i = mont_m0i64(c.n[..]);
    var t = z;
    mont_mul64(t, x, y, m, m0i);
    var u = z;
    mont_mul64(u, t, r2, m, m0i);
    store64(r, u);
}

fn nadd(c: const Curve&, a: const u32[:], b: const u32[:]) -> u32[..18] {
    var r = ec_zero(c);
    ct_mod_add(r[..], a, b, c.n[..]);
    return r;
}

fn ninv(c: const Curve&, a: const u32[:]) -> u32[..18] {
    return fx_inv(c, a, c.n[..], c.r2n[..], c.nm2[..], false);
}

// x mod n for x < 2n, as any value below p is (p < 2n on every curve here:
// n is within 2 sqrt(p) of p, the cofactor being 1).
fn nreduce(c: const Curve&, x: const u32[:]) -> u32[..18] {
    var r = ec_zero(c);
    for i in c.nl { r[i] = x[i]; }
    ct_cond_sub(r[..], 0, c.n[..]);
    return r;
}

// x -= 2, for any x >= 2 (the borrow runs through, as P-224's prime ends
// in ...0001).
fn ec_sub2(x: u32[:]) {
    var borrow: u64 = 2;
    for i in x.len {
        let t = x[i] - borrow;
        x[i] = t as! u32;
        borrow = (t >> 32) & 1;
    }
}

// R^2 mod m, R = 2^(32 nl), for an m whose top limb may be zero (P-224's
// and P-521's): mont_r2 at the width of m's nonzero limbs, then 64
// doublings for each limb more.
fn ec_r2(c: const Curve&, m: const u32[:]) -> u32[..18] {
    var t = c.nl;
    while m[t - 1] == 0 { t--; }
    var r = ec_zero(c);
    mont_r2(r[..t], m[..t]);
    for i in 64 * (c.nl - t) { ct_mod_double(r[..], m); }
    return r;
}

// A curve from its hex constants; an empty a means a = -3. comb holds the
// comb's entries 1 to 15 as x || y, from scripts/ec_comb_points.py.
fn ec_curve(nl: i64, bits: i64, hash: i64, p: const u8[:], a: const u8[:], n: const u8[:],
            b: const u8[:], gx: const u8[:], gy: const u8[:], comb: const u8[:][15]) -> Curve {
    var c = Curve {
        nl: nl, len: (bits + 7) / 8, bits: bits, hash: hash,
        p: [], p0i: 0, r2p: [], pm2: [], n: [], n0i: 0, r2n: [], nm2: [],
        a: [], b: [], b3: [], gx: [], gy: [], tx: [[]; 15], ty: [[]; 15], a_is_minus3: a.len == 0,
    };
    c.p = ec_hex(c, p);
    c.n = ec_hex(c, n);
    c.p0i = mont_m0i(c.p[0]);
    c.n0i = mont_m0i(c.n[0]);
    c.r2p = ec_r2(c, c.p[..]);
    if ec_is_p521(c) {
        c.r2p = ec_zero(c);                      // plain form: R = 1
        c.r2p[0] = 1;
    }
    c.r2n = ec_r2(c, c.n[..]);
    c.pm2 = c.p;
    ec_sub2(c.pm2[..]);
    c.nm2 = c.n;
    ec_sub2(c.nm2[..]);
    if c.a_is_minus3 {
        var three = ec_zero(c);
        three[0] = 3;
        c.a = fsub(c, ec_zero(c)[..], to_mont(c, three[..])[..]);
    } else {
        c.a = to_mont(c, ec_hex(c, a)[..]);
    }
    c.b = to_mont(c, ec_hex(c, b)[..]);
    c.b3 = fadd(c, fadd(c, c.b[..], c.b[..])[..], c.b[..]);
    c.gx = to_mont(c, ec_hex(c, gx)[..]);
    c.gy = to_mont(c, ec_hex(c, gy)[..]);
    for i in 15 {
        let h = comb[i].len / 2;
        c.tx[i] = to_mont(c, ec_hex(c, comb[i][..h])[..]);
        c.ty[i] = to_mont(c, ec_hex(c, comb[i][h..])[..]);
    }
    return c;
}

// secp224r1 (FIPS 186-4 D.1.2.2), signing with SHA-224.
fn p224() -> Curve {
    ec_curve(8, 224, 224,
        "ffffffffffffffffffffffffffffffff000000000000000000000001",
        "",
        "ffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3d",
        "b4050a850c04b3abf54132565044b0b7d7bfd8ba270b39432355ffb4",
        "b70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21",
        "bd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34",
        ["b70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21bd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34",
         "1f49bbb0f99bc52242df8d8a2a43bca7664d40ce5efd9675666ebbe99812dd4eb8d321dc858f185310d0ece8608436e66229e0b892dc9c43",
         "eedcccd8c2a74816e9a3bbce8a3f559eed1cb362f16d3e678d5d8eb85cb379ba910a17313865468fafecabf2b4bf65f9dff19f90ed50266d",
         "0499aa8a5f8ebeefec27a4e13a0b91fb2991fab0a00641966cab26e36916f6d4338c5b81d77aae82f70684d929610d54507510407766af5d",
         "932b56be7685a3dd323ae4d1c8b1086000905e82d4ea95ac3b1f15c6523e80f019062afdec76dbe2a8a741665960f390f09ef93dea25dbbf",
         "c391b45c84725c363f37347c1ba4a01c83531b5d0f822fdd26732c731efb7890ede244c393da7e222a7fddfbcde19dfaecbbd5e1b2d6ad24",
         "2610b39409f849ff8d33c2c98b7cd11beca79159bb4c9e90ca217da1fe67e4e820b112966c079b753c89cdbb7b2c46b4fb44d1352ac64da0",
         "05c73240899b4779b7619a3e7c4cc71b61d16f5c6ee28cae2df5312d72855882b08394641fab2116fd5618615165c56bda9f7f6382c73e3a",
         "41c98768fb0c1db89da93489a3e074a98ca8d00fb50469182f161c090e5e03408738a71cfe2d3fbf59e63dce9ffbca6855e5ea05fb32da81",
         "cb0c5d0dc34f24e03ab9f738beb84430137a5dd2f6dab22b2333e87fc40331df8938819281d688bcbe50185ba5c3fa2044764a7df0c8fda5",
         "1765bf22a5a9841a0c83fb4884daade92bd26909a3b89530796f0f60e2a215d96113694c1edba8b14e2f23bc6c67cec16f772a9ee75db09e",
         "6c7e4be83bbde3c8ae85fada74feade88696410552571e509fb5efb3286d2db3ee9a60a2946c53b582f4b47ce2495a6539ff9f51160f4652",
         "215619e9cc0057bcefba6f47f6d00995183b13926c40bbd5081a44afe7e3f4b0982db98631b93cdfe8b5f11c54a3694f6f8bc94d3b0df45e",
         "c813132f4c07e91c29819435d2c6ac38f36ff8a1d8b17048ab3e1c7b1e28ebf18562bcf5426ba5cc967408781030579fea2891425503b11f",
         "f1aef351497c58ff17036691a97306cd91d28b5e4c9f31997cc864ebeea7471f96255874a684435bd693dead073b1402dbdd1f2d600564ff"])
}

// secp256r1 (FIPS 186-4 D.1.2.3), signing with SHA-256.
fn p256() -> Curve {
    ec_curve(8, 256, 256,
        "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
        "",
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
        ["6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
         "0fa822bc2811aaa58492592e326e25de29493baaad651f7e90e75cb48e14db63bff44ae8f5dba80d6f4ad4bcb3df188b34b1a65050fe82f5e41124545f462ee7",
         "300a4bbc89d6726fb257c0de95e02789e96c98fd0d35f1fa93391ce2097992af72aac7e0d09b46447f1ddb25ff1e3c6f5bb1eeada9d806a5aa54a291c08127a0",
         "447d739beedb5e67fb982fd588c6766efc35ff7dc297eac357c84fc9d789bd852d4825ab834131eee12e9d953a4aaff73d349b95a7fae5000c7e33c972e25b32",
         "ef9519328a9c72ffddc6068bb91dfc60ef7fbd2b1a0a11b713949c932a1d367f611e9fc37dbb2c9bc1ee9807022c219c23183b0895ca1740196035a77376d8a8",
         "550663797b51f5d87dea6482e11238bf2936df5ec6c9bc36cae2b1920b57f4bc157164848aecb8510afa40018d9d50e59fb3d576dbdefbe144ffe216348a964c",
         "eb5d7745b21141eaa2e8f483f43e43917ccd84e70d715f26e48ecafffc5cde01eafd72ebdbecc17b0990e6a158006cee85f22cfe2844b645cac917e2731a3479",
         "a6d39677a78492762736ff8344315fc596439591a3c6b94a6cf20ffb313728be674f84749b0b881666b8babd2d27ecdf824a920c2284059bf2bab833c357f5f4",
         "4e769e7672c9ddad31855f7db8c7fedb74e02f080203a56b2df48c04677c8a3e42b99082de8306631ec0057206947281fb9ae16f3b9122a5a4c36165b824bbb0",
         "78878ef61c6ce04d7fdc1ca008a1c478d1f89e799c0ce1316ef95150dda868b9b6cb3f5d7b72c321de53142c12309def6ace570ebde08d4f9c62b9121fe0d976",
         "0c88bc4d716b1287595c5220812ffcae5b82dd5bd54fb4967f991ed2c31a3573dd5ddea3f3901dc618d1b5b39c04e6aa7c8181f4df2564f33a57bf635f48aca8",
         "68f344af6b317466efe0a423083e49f343a0a28c42ba792fe96a79fb3e72ad0c31b9c405f8540a20604ed93c24d67ff3668bfc2271f5c626cdfe17db3fb24d4a",
         "4052bf4b6f461db9663c62c3edbad7a00d1a10144ec39c28d36b4789a2582e7ffecf4d5190b0fc61862be6bd71d70cc8e724f33999bfcc5b235a27c3188d25eb",
         "1eddbae2c802e41a123202a8f62bff7aafdf5cc08526a7a474346c10a1d4cfac43104d86560ebcfc0c45f45273db33a036e06b7e4c7019178fa0af2dd603f844",
         "b48e26b484f7a21c0a4a46fb6aaf363a66b0de3225c4744b9615b5110d1d78e5fac015404d4d3dab64131bcdfed6f668c004e4048b7b0f9806ebb0f621a01b2d"])
}

// secp384r1 (FIPS 186-4 D.1.2.4), signing with SHA-384.
fn p384() -> Curve {
    ec_curve(12, 384, 384,
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
        "",
        "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
        "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
        "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
        "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
        ["aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab73617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
         "f532389a060cbd1bd6e98b0d37ca7abc4360390918141b1a4b58808b3f8686a92c3e0c91558717db39c1b328d8ee21c9b9d2852cc3b38e696f04caa2de3a82babd22cfb2a2124163bc40ce5abe64360331ea31b1085a4e9a7a7e183923d86ecd",
         "528ef1670a5f2cabc3decd0c86f06145bbbc4fd017a31b22da9d54835faefa4ff8f4be1132cdf03c264e5246eb09a0e57b9b1fbe7bccf56c5803eaa11a1dcf14f8b76fdd631d058dbd60cab4c87fed22550538a809cb75248a1e9858c14f0dd6",
         "c19e0b4c800119c440f7f9e706421279b42a31af8a3e297ddb2987894d10ddeaba065458a4f52d78a628b09aaa03bd5316f3fdbf0356b301e5a0191d1f5b77f6577a30eae3567af9c1c7cad135f6ebf2af68aa6de639d858822d0fc5e6c88c41",
         "aab8bb9f0fdc3088567a6233cd6ce3a39bb183b270b375ddd37de424b860fae69097dbb1c6cb001730991560aa13390948942f81314f6d28f0af01d1282050b5f6005fc815eb04ac6d955bb3c9747bf3ebdf73f2d62faa4416c5b981600ad5a6",
         "7334a936a9a6a0527022f802cb367444ce0fba3077c0f03f54ba4599567d63422347d2c89ef281c8202211217716605e7ffceff7f632c9261f7c5c367cbd4ccd8e5d9b897d0e017a9e2eee8f697a92800a64d519c2bd0efab5461f68d658a01a",
         "dc916c17960e090efafce26e0381ef13bf88de7f4862b95425651d105052dd32451c707a371a2ca5300ae2e60e758344266e8a40d69eca0ab3d92ea4701c295252d154b80ba04a3540896478cc16069795c01ff19b42441bed17cc44026b0889",
         "b2d1055817cbaa12211905035f4972d7097da395a23096863d8b29dbd08848c2f33a450ad156f761e4bfc2c04905ca71354cd872c3c6cbd2237c0dba3cfd056bf82be8f52e6236c09b475d744ecf1a68e87ab07c6924666fddcebb55753ee324",
         "00b19ac8fdfebfec30b0a9e8611ef638103df7855c20155847fc87faf0712210197d6958819cf0438d104d24708d4ceea72f91059ee360311418fe25e9f6edc4cdbb3cd2e754220d68810282636164c5bb7c969c2228ff5fd40e8d6fd201e03e",
         "3f9561e08bf0b27e136df36b75203a3617e9411f685e926dc3b6ac4be86c46bd2cc0245197d53ffd64d2c273b769737a0b06f006396295874b1a5a20412ab641cfced6646f52e4cbea0887478554e014c34be586f9867a60dd6ff8d527e990a7",
         "9fd7b010df0f66d715274e5b8980f137539f94ad522c2931b83a186188e95532325c51e7785d3ef7044c0dd285651f82321aa9a3b9260225795f6fa3c9739246929226bd149033de0a806b54be8a04e3d44eba4525d7d211e4a7b94a4064e4c0",
         "36a543eea87a68f72caebbd316ee3e13ebd1cff84c6a99642e4c29567d49c7802901b5191d92898349bcc2f58b707b8ef277bacda50ee41cd349ab0378a6784758eaff048fbd85d191235072d4b3394d1510e7d43ef2267e75b41c29b569946d",
         "026e0dc2e8cb7aebe2b067caa08b6a513afcbd796d01a5a8ebb31209dc7c421de92cdc5ab483283d10b056585f863bbdae8866bad8ef24e14be256378c7461a5d68d1ffc1f3443d817ea270110781e4564c15facd8c6cf36d8c3502902dde18a",
         "b03dfa54c52afa2d14dafc3981a73dc7df459ea1c42bf748ef98fdde8fd8d8171a29f8ef6c8f83d3ac3a78d0d265a91c2ce2885a0e6d85f2aafd1fcfce6d908af5f8a2d18accf229ef5d900678f602ddcd120b2b41fd72cacc406f6e6c0d2ce7",
         "1264cb335766c96a59cfca7155977d234bc2fdcff983ac6ca8206169c48b5ab0c8c12e757ffcd01e89109a0ec62666de119ebeeea1a1a376d94ad8fac53b4f69b66717a065a5f248cbf7190cffb1975831d28707e4483ec56b6913812e014b4b"])
}

// secp521r1 (FIPS 186-4 D.1.2.5), signing with SHA-512.
fn p521() -> Curve {
    ec_curve(18, 521, 512,
        "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "",
        "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
        "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
        "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
        "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
        ["00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
         "00c21ccfbf17e32a93cbd0ac2f8d6daf7c23b6f992cc8ceb431338b4cfe4a4005eea889980bf73d92d11512e973ed3e0c2706ca52cc16b7fb4901036eb9b66fd07ca0014db813b03625350cfe1fda62beccb07fe9f3b73e7d4d98b5d25e6b77f9a1237f4efc1de8b8cf39fbc25d0297697512873e82d7171595a72af7bd9d6f12f508cca",
         "00c114c2fff6cc1914cc528998b992e08d38ad42c78dfcb5417f55c4bd5349ac273b0b3dba85817e7a6d9e331ef492e7353874522753606854d6415a1c9b9b27bd61011f7b968f51edf610b417f8a6d4bd43373d4b7b60a025c858d9058a74edd56bdf5d732db0650a29a69ba6e03696cc47fbb8162b512fc5e5a65935b26fb0767e9645",
         "003999c13124479115ce7fde007761f54643554a9d1cdb699aeec305e12b71c3c5204a92d9bf09919ef9d0ac68b58a5b7c7f6cdd6bb564fd36f55f56b5a41bc0fa7701590ff53eb11534ea4d07190a204ab3b12b1945580a305505f9a8489b5c06c4e3cd9ccd7687be378127c7b5adf6744d40111353ccd394b370ac25f890e1c271ac2d",
         "01aee9cdb3534a8be3225bf8327e1c8b0c617c5662f3877f46f5f7b76431b02fcc037e39e7f2f670b47647603671fab18a04c43c7b25031d657a877d4edd9179854800d7bc8797bb1026f28977a4de70cd95f64c4bc30989c8e9301e01c99023c30118498a9ce16b850f45e931dd232b99b5b52e1f970352533ff3dba2d7092e9d264420",
         "00d130934c99bca825ed5bf8f01f66aa6f1621fe630571ee68b1d3c0b3fb7a0b9d1c858e87bbc73fda0ff579893dfaf83aeb6c2f3132fcb9819998ea09342be9edf80136836e906a3438695ba10063608c02ff3c847cfd06c12ce0bb98879df8aa5cbc1c8a58b405a758d2f4b716d6898b6130effdc336c9de5b80cee4309850913022f2",
         "01dd56873f58e81ef5d36b635c4704a14df029bbf572da3e72e6e41f07899cb90101e0d041c7a164749077b56e98f043421da506da0cdae5e0f7ac8fe351259ce02d01f28f2146bec5e64a9b550dd50b42f73a827e6370ce8fbd3b1af9ad685c06b74002ef43e017d72113b711edf3b1cbac2fe191aab5810a1117fd77abe79e5cf9e33f",
         "008850730ca1ff01f6a9882e9886e70ce5c4806c7003509ed794a519395fd5ed6b044c892ea6105a5effe0b239d40ce7c62d647089fb989edd8c05a704cc2934ed820017cd02ae3d561553f86bdc8428777b2bceb47f6b9536bb770a16b10da1a67bf59cdd663f53e19b2ed76f488252cb09e525c1ab078cfd454b5090a78a16dbcc5484",
         "0063d6173e6bb40f9ebff0591c5931fbea5cec941760d7d48c2fd29a29d7d378f64010062c9349fb9f2445969dcac60f4f99574f0c233e98cd1f1e3633a01579d15a00b045533092571b66e46f80c483c7caaff371eeb72864dcf3e06b96b30bdc4db601f1d6d89169a21e57f3d04c768c069a1d9a3f82ce32510f26220f4f395a984a72",
         "01b35193a9acaf2ea4d16d78690702b5867ab5b41bf813f1a7da4393b92b7a1504742d54c4b06e00afb913f5e5eb026ea20ada73032b57e2803e49ae452187140dad01d0b8ef02cce514276630159749c4700f4ce99434a2e913498e544f52491e373aab4c9b4581df3d6d99d7c4fc6d78fc8a1d73a70a44e28e57b62a1563f7a6b186cb",
         "01c2720bd9e0957050463fa1889e037b493d8b1b2c505f0c02fc84e1f75fa20dc12d4b6d66cacbe842e7c8ddef315c9941bc1a357f05f74d977be99805a6b9e6ffc9012cac2fecbf5abbb4af6866fa5d3c86080147e964d18d0650d3954d1d090c05fecff42e8fd5ab5f51152c01a52d4045f1bde05a30a2226a8f941a1f337893ab9309",
         "01aafe29f0494d45e83eb9becb07eceafacccb40c77334bb5a3e3896c61aff4f95504948947f256af225041af6243f31e42de28e00df1f5f9f46846dc3d2e5537747000f1155296a2cc8cb1835cb356d8b1fb7e2b92cb0a62b2ba7c51da474d570e0cbeaba87ae0748465e68189ec9465f220d773017f1150a71052683fb71b36b5578db",
         "003a867950294f179a17158e2437ce89b02644ec057303f0c7cc3a69ebb2920ccddb5480888b405aed3603c4dd67ae9be5ca765e43e9cb49c6d77f9c9d9b6ed0f60401b81b510d0f598899bd375b2cb23f66f2c748958c58a7cba7cad1c5fb53fd87478d12b4920fc1e53aa3774171bf3642b1a5531e4068dcc158a9f78540329f193dd9",
         "0168bfb571e072655e0bc162794eb3515e7b265189f495a572f05dbdf5adb6f77cdb7701d45dd58b839de9294eedf655f6fa997140b5cd708dcdfe96299d52007e41010fcbca551a361898a88e3c01281d7a8550a7e3fc72955392f010a9851376a392d4c01ef0affa4e6c06bab9995a700fcd7b3df5b283390a9cc7f0d2b863bda82a6b",
         "004ec2e66fa950341cdef80974c4aa27c499782bc8006e202211da3424806b358bbf32d2ea645377b7141be20f6aabd9b426b783170dbcb9b55bc8a4cd403ab7111501e1db046c59d588100560e889ce50858bce2b17d66c64a01186ef14ea68342f218f616f505eae1fe06384b739ce6205256bd4b80af483ad7484082cb95b24ae60c3"])
}

// brainpoolP256r1 (RFC 5639 §3.4), signing with SHA-256.
fn bp256() -> Curve {
    ec_curve(8, 256, 256,
        "a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377",
        "7d5a0975fc2c3057eef67530417affe7fb8055c126dc5c6ce94a4b44f330b5d9",
        "a9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e82974856a7",
        "26dc5c6ce94a4b44f330b5d9bbd77cbf958416295cf7e1ce6bccdc18ff8c07b6",
        "8bd2aeb9cb7e57cb2c4b482ffc81b7afb9de27e1e3bd23c23a4453bd9ace3262",
        "547ef835c3dac4fd97f8461a14611dc9c27745132ded8e545c1d54c72f046997",
        ["8bd2aeb9cb7e57cb2c4b482ffc81b7afb9de27e1e3bd23c23a4453bd9ace3262547ef835c3dac4fd97f8461a14611dc9c27745132ded8e545c1d54c72f046997",
         "136419e3a67d29685a7673434aaa1cc83b32e8ea3b8350668855184204631f6007d0dc361277c83d3d9066c0bb112d72c6372b306ca5e1b7d70e5c8586314d01",
         "0acb74baad171e6a5b4937320fe1df297e121601e458b37dd71ccd88b0564c142d2698c194d69c25e4e5730b9b999ad8622145198e4d68cdabde53b5141ed9e2",
         "4a14c0303b856c94b44385117f87ed9d1200ca9b11006590eb6b651cf58472c97b81e470dae2d5efe63873498b47cc5ed544a068cd732117529c5cd628f852d1",
         "732801456dd325b3cc5a01f35c621528655356548b69665a21b3058a1e46689084cd768790b88fc3dd4377f18b6ce46c64600aacf335b3ceb6dc74788dcb230d",
         "a5724c640598f7d1b7f2d664505482d0f52e93cc964781fd032e1c5820f7e70d02ee7e750e536cf891cd6a0ae6c0d74a3791e716cab9c285efc6f1e47a22cd16",
         "20742bfa372cda79bf92487c7048b19525e03e0e8cc5a8fb66cad6953aabcf3d9f41e814601f2110450189ae304fd52d225753a3d2a60e4a913e20985fdbca32",
         "635872217af20aaa27c02a8ad97c626dbdf752198773980cbeff68802cf3238c4304ea6f1a626ca6b9143f09a975138a6750f15ed5ffa7fcb9f40d86d059f9f6",
         "074da5735796669774ec62b13285d625af388db0f5a595f9ac4e29089497ca6f58efe7e4352857ba80b1e1b97c977277e9bece1ee703351a06426abca7dd7b9b",
         "9deb727c3c77d5f7c28ffe84fce1a62ff11ead3b0dea6d72210fd6f9b293ee9e8e689258c612e8d4fa666c6144c23135de07088e3d692b03a7a754d92b1cae7f",
         "3f683de6b29e9ff5aeb283ef9a8ce7877c1ce2a290b0ec728d3f68e3a1f242a01afb32b60dff3bcc4e887e6a83d8a50cc048234cc98130ea85622cbfe6788a3b",
         "93f4df3a507db1b262b98c73803e35fb2f153d533c982faa1e48167bff45e7bf818adbb309ddfc9b15f0f1f081c103ee42ed2c05949df0da73d767be2cbc02fb",
         "058c5faacfcd47dc7ca417126657ee4eebc47521745a5b45c46faf03e7bb4be938f7abb3b22620673f5efee61c0051db7c4f2e1008f50c6ce7a70cf68923a3ce",
         "451526a2ff450a63175ce68bbb67e3bb0b0f69892032f4b5e1dc213dd4644ffe38145cde070860a87b6370e7e6eaaec11614e4a92ecd9cfe09c73fc886947736",
         "a4b52856c983c6932e7fb5a75803674bae09ba6c975793ca2f58a4ca21eb5b3a0f7396335764f7be5a880ffbf0f9d7f554f04b66bd4457158fde187dbee52c7c"])
}

// brainpoolP384r1 (RFC 5639 §3.6), signing with SHA-384.
fn bp384() -> Curve {
    ec_curve(12, 384, 384,
        "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b412b1da197fb71123acd3a729901d1a71874700133107ec53",
        "7bc382c63d8c150c3c72080ace05afa0c2bea28e4fb22787139165efba91f90f8aa5814a503ad4eb04a8c7dd22ce2826",
        "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b31f166e6cac0425a7cf3ab6af6b7fc3103b883202e9046565",
        "04a8c7dd22ce28268b39b55416f0447c2fb77de107dcd2a62e880ea53eeb62d57cb4390295dbc9943ab78696fa504c11",
        "1d1c64f068cf45ffa2a63a81b7c13f6b8847a3e77ef14fe3db7fcafe0cbd10e8e826e03436d646aaef87b2e247d4af1e",
        "8abe1d7520f9c2a45cb1eb8e95cfd55262b70b29feec5864e19c054ff99129280e4646217791811142820341263c5315",
        ["1d1c64f068cf45ffa2a63a81b7c13f6b8847a3e77ef14fe3db7fcafe0cbd10e8e826e03436d646aaef87b2e247d4af1e8abe1d7520f9c2a45cb1eb8e95cfd55262b70b29feec5864e19c054ff99129280e4646217791811142820341263c5315",
         "6805a4e591bc5e5d736464f23410302ecb949f8557176d8bea59b702b3968c2fe49b964240963b623eabb6097b13de62683ada314da2f247d58e253a999e3daf3dcfa9129df187b983f6b281ad438f1feb1a73ba6ee3308e74b19767a3f51e56",
         "671f7db2c3170ce4a00256a1ab8d7f2fee9f03b75f5223d1130133826dffa9e199b5b729906a7860560141f3288a9d94003ef5d8ebde9bd7a098dcda72a30d1d545c6eb22d827a775a76f2262ee5341644e99926c63d4f49975947d5572ce837",
         "2369dbb6397c99f18974b5688e81af98df4ddaccbb1fdc04e18a5d2d02c7f72702a353bc5345a9466bf550b04d994b046f47b11daa3b124f93b08775925ff0a8127368f10742fa8fcd41cae93334ce6643f143e6500cb2c10ee188bb14504c85",
         "7ca039720424e29b4b661582e3e118f2626441c61a0fceed9d41b2f75e305d6497d9ee5ad31cbb2be96b8c7bc4dcecf268ef9180090353bd7b089dc0f0bb86f02bc37a851e964f857a1a31ae87ace1dc30824ce91465d25802e1628858a2512b",
         "6891daac2314bdc71c995ccd1e4447798109162b1fd07d0b0d3d83b305ab83eed497d81849deec2047371ab9ee9ca2854aa1c4bebb04232aef3b906cdc8a4a0ed3540718907cd997234a3daab4d89f36886d910626489fc1a7617c23c6782204",
         "4fe27bb985fb6a4b6a60c0e9b4bb8466e6f23ee226bdb75e67a07e78492a2d9b4726edfb3001e33e0314bbecef7332cf4a57de6a047340f68dd0d3c8007dfe2aa3e4940d7d138b060642d7490d2144019fc0fd1e46a3cf0f4d94c51d9a5243f3",
         "58207c45666a81e537359504199c8fb691d3a45300d2a7454f9411ba82df2bcc4f8fe27277fa6410372031b7c12fe5e564024c6dd08b6e18ec88c58885d84dd3e2652a05dbe0778c2cc1a19feff89e71da97004db76d268ec6c911e27fbec12a",
         "0465f6a7ff36022ad3d9accff503bec2b3a5d8026ffd1749be26bc076fbc7125beb87cd56d7e896a01a5d88d73d87dc64a219ad1ab2a3e4374c8df19afee84da47a9abe0c8101eca9d1629816a4c7702ab4a6ae684888fb265bb5ba84c596924",
         "01adb21fc08b544c69b6a2ad39690c69b111589df3f361e26e415f02cba24677ecca2e03c69afd3b2f943be839d6af8f59fe1806a42834722d605d9687a3687487a35201790726f0afddccfc51974c502ed8b0ddc88ac0c7f0ed75fc32720de4",
         "867335f6686dc3ee4015341020b2028f8002f9c71999b204734ec1bf806d70ba6aee736a4b4d871145359691b0ec7e983b2673b29596ecf9b186b9dc16bca50d2f803001668dc3825886380252037dc4dd9a118cf58bb0662040dbc0c740266e",
         "00a106e8e59af6f96b8ea70d9c2ad7142590c1aa7b0d2013d75c9fa54889e01439054918d2f451090ce28dfd1d39203d6ffe5a4234a3c7d7944481127224541e0bf9c4d39ed59261a98f18489c924614299e3c2d5d4c6eb405ea7d3a8af628dc",
         "7a9925039128af00fac97d84b8d735c0f39fa164e1ce5df27d067182ba5b2499acd720245f967f8daeba132704dabba3041fa954c3f848d17826a155fccb537b02a2d8bd650380a26ba57472c5fe9b9bd2781cf76f887945e8f7485bfb94f129",
         "05b9fa42bef913f70a5f77025ca9c6cc15e494356934b32868053ad66892a9e05ee22a459ce667925918f6cf12111b804799853bee32cfd3d54135dbeb33d1f4d5d759fd1f3e8413c8985ebef81f2990b9c5d55b8483127075f13a39ef4da8e6",
         "5b8b71a56d6cd7ee673e466f7aaa6b2bf69f98ccfa99d76969ea1a33d45a9a4c7b70362885dc27abf3a0a04a4f468f3e12944ab64ef0d878aee40cab4bd8e44bdf22719acd4226ca3cc2febbe04d2a0aaf142b0e7da6cde6b318cc18276b43a5"])
}

// brainpoolP512r1 (RFC 5639 §3.7), signing with SHA-512.
fn bp512() -> Curve {
    ec_curve(16, 512, 512,
        "aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca703308717d4d9b009bc66842aecda12ae6a380e62881ff2f2d82c68528aa6056583a48f3",
        "7830a3318b603b89e2327145ac234cc594cbdd8d3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94ca",
        "aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca70330870553e5c414ca92619418661197fac10471db1d381085ddaddb58796829ca90069",
        "3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94cadc083e67984050b75ebae5dd2809bd638016f723",
        "81aee4bdd82ed9645a21322e9c4c6a9385ed9f70b5d916c1b43b62eef4d0098eff3b1f78e2d0d48d50d1687b93b97d5f7c6d5047406a5e688b352209bcb9f822",
        "7dde385d566332ecc0eabfa9cf7822fdf209f70024a57b1aa000c55b881f8111b2dcde494a5f485e5bca4bd88a2763aed1ca2b2fa8f0540678cd1e0f3ad80892",
        ["81aee4bdd82ed9645a21322e9c4c6a9385ed9f70b5d916c1b43b62eef4d0098eff3b1f78e2d0d48d50d1687b93b97d5f7c6d5047406a5e688b352209bcb9f8227dde385d566332ecc0eabfa9cf7822fdf209f70024a57b1aa000c55b881f8111b2dcde494a5f485e5bca4bd88a2763aed1ca2b2fa8f0540678cd1e0f3ad80892",
         "99b80a160886133e049b0021cd2446e988484192d78485c8bc50f8cf0c138df7319107d81f7d7a952def679aa37398dc62264dbf8e7bf823192425b7041a99020c1352ca170be87ad8c4839810c352b116973bf46106fca30b7e6b2be4d95cbe28f1e29f557c9caab59c828a0ba1306eadcef528380e5a0a749205aa3bcb8774",
         "75ac19b33fa5ac7764dd7fda2bb371915311e40318911ee2001adc20d4e8038fe381202cf13b17e6cab6c9cde3ab4ec34e45448c65a359495c62d9f8b7061f330322a263eeddfd01f119fe7237340be95a8fa28a632f03b6efda2b7ecc1dce1da49e29b9004190de0d96ecfc56c788049f0978470965d6a91e68afb673d3bc68",
         "7b5913f766c4ed95d5262ce1b8f1b2afc056fd658f28487079a83d9b945e84601bae0f47aca3b94e97502f33730a37219d189c5408ac7da5ca448127ef66efb53b4d8e454ffc593a3727ea1eea20b708c21fca9161306af0e46656a75fc450a8fb4edb0dbc57887724ec6f844eb496c33e9470f8da0092c9d610453cc2f45872",
         "6de512ef384b83ac4eaed4c2ac3eaaa38b98bb44f18cb5421d1025c44f00675d67084ccbdc9e39b94280fd915ecfb1367dddd8b25ab03cd380a0b7fcafe473b348c2dfc6731860fdf6514e39e1d6722ff004e64cba87015abccef52edfa78b8dd7226f30cbbd5523b9355630e714c2f1792bd371fa8137f2f2ddc8ee93117f9b",
         "9208caaaf5d943c55156bf0c4ed5b477640327d6b98ef9aa552c53f10b10e28958f76fbcfa5a85e822e8ebecb85e2b1960bc430f03c22a671532c023785d47c40d9ecef2260113811fb2083f5c12cfd4294d6d1fbce34f5e823c57d75589bbe45c4f56e97442d2a411087a583060a3e68ba481daf10776c1c36d3948825d95ab",
         "2fbd5c3c069ab1e3e26e7ed30cb56422b72da5367ff81fdac17b5bbf8ca6feb5b5d3aa57da191678b2d565f8e2c6c18fa55814987e70717360c72b2d7a3ee6581f1f723db5f8894bdb81109553a099acafb737c8c1702ad1599d98cb88505135e0dee90b51e4a1e9d64277493c4ba0bd956128a587bdb8167f0d0dd001163bbb",
         "07255cb8fb217ef74383ba6d19590b9018414a7367b30b8676d099de289796d80d921d79066727550930e38a30cb402ec62dba3f159b5d6e521ec9f72596ba2891693249bf545d573db18d862421a166abeeafd6d288df0217b1d801a1a4b506a80649d64372e6ac0147c01a39a5a40728b976e45dff80a6303785b7fec235e6",
         "a820fa0a3fcdf693549c06dff192ed9c78252e84bdbfeb2302ef029853eceb6f8c37dd99f374c704390275f35d983417fbbb4b8f0cffa0aafb3120ecc0f4c946867f659ba74ec67f073bce0b315ed56dda3a5267af28340ca00e7c141ffe1313cf2042cee58d445d7c76d1085e5f15f5937deaa170bcff56c11ece1c57a93144",
         "8da948c1f6e5aaa20ab98cb3e2574e877558d37090005c59790395caf0c8f35cf7aa179566e88fe518fbf18caeaeac621ed2d3df6f0ee33398a96b8b2fb207e9755b57990d0134f0e84fdd44f5af8b8814fc5956981e7139a2f29217d1e04c861398cc81ca61c5d333d095318e5cfcf2a3eb1e06eb5c3822c8b97d216fcf3ad7",
         "8be49406925b1259325aad3397c6d688d169326d945f8e642da8ae42318e66a787bdce586024f7efe381eafeca6d4a57c6cb3673ce6fdabea68c6d495bd3655c81105fa25f40b04066d3ce5119a6707f3e65da31bc85c403f755374f7364e5c02ed2b88413d19508f093ce86679719e3305a68eb0b7d39a57d660196e43614ac",
         "83fe3f0a213a6348aca4620c00a03f8f16fb3217be028ae6244d0cfe19c0dbda7d22286f8f31c3c0d2f735e1c89f8f4e54c41cab8c0ea4434e536704b7c81aa68059d35894a35e4fdac23de73b5536b9770d31335c3bc15b34eebd6ab8be8b7e125bcbd4f87a3b2caa28e2ee71ff32ef45e3cac9168f1adf54de7000293a00fe",
         "3ae31310cdde5e071e3265f16ce90c8423b2d2662a44a633395389bc918be55c4b4a875c956d3458b436c13f8e1e749fe3be07817f08c457eb6adb14143d1774a2b48d8f41c8eaf0e78539a8e7b7fb032a7eef972857c07a29892d70a503395cd8110a5d01574c94bb997d6597e7ea0fb51bbf5d85b7902d2ab45bdb3cd980e5",
         "19a5d4a26afa749f5c3a1577008ca781db612d456cceb6499aa5214ffd6085edf0e76eebae0e6dcfb2e63657be53f322368770bec985e9b1411d11eed527fa0e9bc3707c9cecff173832b28b04f569b499ea8ad127dfd3659ecee8c5c73ed56e3e333f32abddf444da26d2b0868c4a4e1bba67273cf2a84cfd7cfe8243f71c7e",
         "0b046d327d6c29d8026185faf05cc5144ffb21d49a1cad9c4f96cd0da511b948d63ae1938a087addb0e2b047d1de6f879cd0907a00d5ce7149057f95a66ad7bf2247d12429f6ca5aa1cc42501f9b96d4cb747a812b551030b68a0fe6c9f02d28433343c956f40de6eed0012ee290ca9df5d2865dc4975110f99efc87c89c243d"])
}

// secp256k1 (SEC 2 §2.4.1), a = 0, signing with SHA-256: Bitcoin's
// curve, which KMIP's Recommended Curve names.
fn secp256k1() -> Curve {
    ec_curve(8, 256, 256,
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
        "00",
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
        "0000000000000000000000000000000000000000000000000000000000000007",
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
        ["79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
         "3322d401243c4e2582a2147c104d6ecbf774d163db0f5e5313b7e0e742d0e6bd56e70797e9664ef5bfb019bc4ddaf9b72805f63ea2873af624f3a2e96c28b2a0",
         "583fdfd9846dd99d9b8890856a8a9e738f17f31467e99549dca81127829d122aabc6232f2ff57d819f92d2d6572a47a6b44685a3b734b37af3c7719e63c4eac4",
         "8f68b9d2f63b5f339239c1ad981f162ee88c5678723ea3351b7b444c9ec4c0da662a9f2dba063986de1d90c2b6be215dbbea2cfe95510bfdf23cbf79501fff82",
         "8b300e513eff872cdaa6d12df54a3e332f27ce937be77e3e63c5e885114cbf091cec30677f43c0cc446f0d466b8238ea08f6a7aa9aaf716926c6ff28b3b10a39",
         "90922d88fe3ae2f4e1ddadfe9c510774bc26893d9b5cfe37ba16ce6a075e90707b1903f6742108a98d101fa7533c615d06d74475fce8f4bc653943cc5c08824a",
         "1edd0bb1c5131b306395e20e74cf531fe400bc041c7584ba1bcfa45c6ebdc96c31e03b2bfba373e4f75062f6ee6dd8c9e490d6f02724d11ca117161be358cf9e",
         "eaa649f21f51bdbae7be4ae34ce6e5217a58fdce7f47f9aa7f3b58fa2120e2b3be3279ed5bbbb03ac69a80f89879aa5a01a6b965f13f7e59d47a5305ba5ad93d",
         "160cb0f6d064c5896e0ee131766584ee6caf7d6b33524832cf291a3327bb4d716920c375c4ff16e1d1378b49ccf75cc2e3f2d4681aab720e9d5de55417136e8d",
         "1702da3e208736c5462aa9b3b321d965fe4d7bf39cc37faf3eef9e961a9ee611468c1fd8bc626c80088e897c680d92f16dbcd7667ea858f5fba57bbf3a545ceb",
         "4cd3a93c1f8c9bf83c7b45417f33b54cc5873c1999bc3c36b40f85c7b188660ad2de0386c68ace5c576d89870ffe35b77a167dd62edd2f33f8dce38033099cb0",
         "4d9a0f89c62c2291a048ca14f2bfb4c8e23c5f2ac589607b9a9e0a726658bb088cb831219b57975a95442e5685a3c00f1ea7a8b59f2c35cd427b5f310f827294",
         "6a496013016d3e81442fda14a05a831f6d3ea47cf4f0d3cb4333f0da51f5cf67578edf083e79c23a046ed81a61199ba85ff3a66e4a0d5ff1f647318ce52e0f48",
         "d89460540efd22c9c4749dc96205647cc0045d337497bb15b8f996f83ea01ea7af8a741269c3645cca281d35235de1a9cb13f3108be06e3a062dcb0912774ad5",
         "52de253afbb83870b6fffffcddeb356b0262b204ea0dda768808ca5fbeb8b1e23a270d6fd36fb8db0ff834d738e421ea89686278002f03ed961f40c08f8d21ea"])
}

fn ec_infinity(c: const Curve&) -> EcPoint {
    var y = ec_zero(c);
    y[0] = 1;
    return EcPoint { x: ec_zero(c), y: to_mont(c, y[..]), z: ec_zero(c) };
}

fn ec_generator(c: const Curve&) -> EcPoint {
    var z = ec_zero(c);
    z[0] = 1;
    return EcPoint { x: c.gx, y: c.gy, z: to_mont(c, z[..]) };
}

// p + q by the complete formulas: algorithm 4 of Renes, Costello and Batina
// when a = -3, else their algorithm 1. The choice is the curve's, public.
fn ec_add(c: const Curve&, p: const EcPoint&, q: const EcPoint&) -> EcPoint {
    if c.a_is_minus3 { return ec_add_m3(c, p, q); }
    return ec_add_any(c, p, q);
}

// Algorithm 4 (a = -3): 12 multiplications and 2 by b.
fn ec_add_m3(c: const Curve&, p: const EcPoint&, q: const EcPoint&) -> EcPoint {
    var t0 = fmul(c, p.x[..], q.x[..]);
    var t1 = fmul(c, p.y[..], q.y[..]);
    var t2 = fmul(c, p.z[..], q.z[..]);
    var t3 = fadd(c, p.x[..], p.y[..]);
    var t4 = fadd(c, q.x[..], q.y[..]);
    t3 = fmul(c, t3[..], t4[..]);
    t4 = fadd(c, t0[..], t1[..]);
    t3 = fsub(c, t3[..], t4[..]);
    t4 = fadd(c, p.y[..], p.z[..]);
    var x3 = fadd(c, q.y[..], q.z[..]);
    t4 = fmul(c, t4[..], x3[..]);
    x3 = fadd(c, t1[..], t2[..]);
    t4 = fsub(c, t4[..], x3[..]);
    x3 = fadd(c, p.x[..], p.z[..]);
    var y3 = fadd(c, q.x[..], q.z[..]);
    x3 = fmul(c, x3[..], y3[..]);
    y3 = fadd(c, t0[..], t2[..]);
    y3 = fsub(c, x3[..], y3[..]);
    var z3 = fmul(c, c.b[..], t2[..]);
    x3 = fsub(c, y3[..], z3[..]);
    z3 = fadd(c, x3[..], x3[..]);
    x3 = fadd(c, x3[..], z3[..]);
    z3 = fsub(c, t1[..], x3[..]);
    x3 = fadd(c, t1[..], x3[..]);
    y3 = fmul(c, c.b[..], y3[..]);
    t1 = fadd(c, t2[..], t2[..]);
    t2 = fadd(c, t1[..], t2[..]);
    y3 = fsub(c, y3[..], t2[..]);
    y3 = fsub(c, y3[..], t0[..]);
    t1 = fadd(c, y3[..], y3[..]);
    y3 = fadd(c, t1[..], y3[..]);
    t1 = fadd(c, t0[..], t0[..]);
    t0 = fadd(c, t1[..], t0[..]);
    t0 = fsub(c, t0[..], t2[..]);
    t1 = fmul(c, t4[..], y3[..]);
    t2 = fmul(c, t0[..], y3[..]);
    y3 = fmul(c, x3[..], z3[..]);
    y3 = fadd(c, y3[..], t2[..]);
    x3 = fmul(c, t3[..], x3[..]);
    x3 = fsub(c, x3[..], t1[..]);
    z3 = fmul(c, t4[..], z3[..]);
    t1 = fmul(c, t3[..], t0[..]);
    z3 = fadd(c, z3[..], t1[..]);
    return EcPoint { x: x3, y: y3, z: z3 };
}

// Algorithm 1 (any a): 12 multiplications, 3 by a and 2 by b3 = 3b.
fn ec_add_any(c: const Curve&, p: const EcPoint&, q: const EcPoint&) -> EcPoint {
    var t0 = fmul(c, p.x[..], q.x[..]);
    var t1 = fmul(c, p.y[..], q.y[..]);
    var t2 = fmul(c, p.z[..], q.z[..]);
    var t3 = fadd(c, p.x[..], p.y[..]);
    var t4 = fadd(c, q.x[..], q.y[..]);
    t3 = fmul(c, t3[..], t4[..]);
    t4 = fadd(c, t0[..], t1[..]);
    t3 = fsub(c, t3[..], t4[..]);                // X1 Y2 + X2 Y1
    t4 = fadd(c, p.x[..], p.z[..]);
    var t5 = fadd(c, q.x[..], q.z[..]);
    t4 = fmul(c, t4[..], t5[..]);
    t5 = fadd(c, t0[..], t2[..]);
    t4 = fsub(c, t4[..], t5[..]);                // X1 Z2 + X2 Z1
    t5 = fadd(c, p.y[..], p.z[..]);
    var x3 = fadd(c, q.y[..], q.z[..]);
    t5 = fmul(c, t5[..], x3[..]);
    x3 = fadd(c, t1[..], t2[..]);
    t5 = fsub(c, t5[..], x3[..]);                // Y1 Z2 + Y2 Z1
    var z3 = fmul(c, c.a[..], t4[..]);
    x3 = fmul(c, c.b3[..], t2[..]);
    z3 = fadd(c, x3[..], z3[..]);
    x3 = fsub(c, t1[..], z3[..]);
    z3 = fadd(c, t1[..], z3[..]);
    var y3 = fmul(c, x3[..], z3[..]);
    t1 = fadd(c, t0[..], t0[..]);
    t1 = fadd(c, t1[..], t0[..]);
    t2 = fmul(c, c.a[..], t2[..]);
    t4 = fmul(c, c.b3[..], t4[..]);
    t1 = fadd(c, t1[..], t2[..]);
    t2 = fsub(c, t0[..], t2[..]);
    t2 = fmul(c, c.a[..], t2[..]);
    t4 = fadd(c, t4[..], t2[..]);
    t0 = fmul(c, t1[..], t4[..]);
    y3 = fadd(c, y3[..], t0[..]);
    t0 = fmul(c, t5[..], t4[..]);
    x3 = fmul(c, t3[..], x3[..]);
    x3 = fsub(c, x3[..], t0[..]);
    t0 = fmul(c, t3[..], t1[..]);
    z3 = fmul(c, t5[..], z3[..]);
    z3 = fadd(c, z3[..], t0[..]);
    return EcPoint { x: x3, y: y3, z: z3 };
}

// The fixed-width engine. Scalar multiplication and inversion run on
// field elements of type T = u64[nl / 2], multiplied with cpu::mul_wide
// and added with add_carry, so every loop has a length the C compiler
// knows and no value goes through the variable-width u32[..18] of the
// functions above. Each entry point picks T from the curve's width, with
// a const for over the widths (public). bits is the scalars' width (n's),
// which sets the number of windows and the comb's spacing.
struct FCurve<T> { p: T, p0i: u64, a: T, b: T, b3: T, one: T, m3: bool, special: bool, bits: i64 }
struct FPoint<T> { x: T, y: T, z: T }

// dst = src's limbs paired, as many as dst holds, and back.
fn fx_load<T>(dst: T&, src: const u32[:]) { load64(dst, src); }

fn fx_put<T>(dst: u32[:], src: const T&) { store64(dst, src); }

// The curve's constants at the width of z.
fn fx_curve<T>(c: const Curve&, z: T) -> FCurve<T> {
    var k = FCurve { p: z, p0i: mont_m0i64(c.p[..]), a: z, b: z, b3: z, one: z, m3: c.a_is_minus3,
                     special: ec_special(c), bits: c.bits };
    fx_load(k.p, c.p[..]);
    fx_load(k.a, c.a[..]);
    fx_load(k.b, c.b[..]);
    fx_load(k.b3, c.b3[..]);
    let inf = ec_infinity(c);              // its y is 1 in Montgomery form
    fx_load(k.one, inf.y[..]);
    return k;
}

fn fx_point<T>(p: const EcPoint&, z: T) -> FPoint<T> {
    var r = FPoint { x: z, y: z, z: z };
    fx_load(r.x, p.x[..]);
    fx_load(r.y, p.y[..]);
    fx_load(r.z, p.z[..]);
    return r;
}

fn fx_store<T>(c: const Curve&, p: const FPoint<T>&) -> EcPoint {
    var r = ec_infinity(c);
    fx_put(r.x[..], p.x);
    fx_put(r.y[..], p.y);
    fx_put(r.z[..], p.z);
    return r;
}

fn fxm<T>(k: const FCurve<T>&, a: const T&, b: const T&) -> T {
    var r = a;
    fx_mont(r, a, b, k.p, k.p0i, k.special);
    return r;
}

// a^2, by the dedicated squaring.
fn fxq<T>(k: const FCurve<T>&, a: const T&) -> T {
    var r = a;
    fx_sqr(r, a, k.p, k.p0i, k.special);
    return r;
}

fn fxa<T>(k: const FCurve<T>&, a: const T&, b: const T&) -> T {
    var r = a;
    fx_add_mod(r, a, b, k.p);
    return r;
}

fn fxs<T>(k: const FCurve<T>&, a: const T&, b: const T&) -> T {
    var r = a;
    fx_sub_mod(r, a, b, k.p);
    return r;
}

// r = a + b mod p and a - b mod p, for a, b < p.
fn fx_add_mod<T>(r: T&, a: const T&, b: const T&, p: const T&) {
    var c: u64 = 0;
    for i in r.len {
        let si, ci = cpu::add_carry(a[i], b[i], c);
        r[i] = si;
        c = ci;
    }
    cond_sub64(r, c, p);
}

fn fx_sub_mod<T>(r: T&, a: const T&, b: const T&, p: const T&) {
    var borrow: u64 = 0;
    for i in r.len {
        let di, bi = cpu::sub_borrow(a[i], b[i], borrow);
        r[i] = di;
        borrow = bi;
    }
    // Add p back when the subtraction went below zero.
    let mask = 0 - borrow;
    var c: u64 = 0;
    for i in r.len {
        let si, ci = cpu::add_carry(r[i], p[i] & mask, c);
        r[i] = si;
        c = ci;
    }
}

// p + q and 2p by the complete formulas of Renes, Costello and Batina:
// algorithms 4 and 6 when a = -3, else 1 and 3 (12 multiplications for an
// addition, 8 and 3 squarings for a doubling). None has an exceptional
// case, so infinity and p = q need no branch.
fn fx_add<T>(k: const FCurve<T>&, p: const FPoint<T>&, q: const FPoint<T>&) -> FPoint<T> {
    if k.m3 { return fx_add_m3(k, p, q); }
    return fx_add_any(k, p, q);
}

fn fx_dbl<T>(k: const FCurve<T>&, p: const FPoint<T>&) -> FPoint<T> {
    if k.m3 { return fx_dbl_m3(k, p); }
    return fx_dbl_any(k, p);
}

fn fx_add_m3<T>(k: const FCurve<T>&, p: const FPoint<T>&, q: const FPoint<T>&) -> FPoint<T> {
    var t0 = fxm(k, p.x, q.x);
    var t1 = fxm(k, p.y, q.y);
    var t2 = fxm(k, p.z, q.z);
    var t3 = fxa(k, p.x, p.y);
    var t4 = fxa(k, q.x, q.y);
    t3 = fxm(k, t3, t4);
    t4 = fxa(k, t0, t1);
    t3 = fxs(k, t3, t4);
    t4 = fxa(k, p.y, p.z);
    var x3 = fxa(k, q.y, q.z);
    t4 = fxm(k, t4, x3);
    x3 = fxa(k, t1, t2);
    t4 = fxs(k, t4, x3);
    x3 = fxa(k, p.x, p.z);
    var y3 = fxa(k, q.x, q.z);
    x3 = fxm(k, x3, y3);
    y3 = fxa(k, t0, t2);
    y3 = fxs(k, x3, y3);
    var z3 = fxm(k, k.b, t2);
    x3 = fxs(k, y3, z3);
    z3 = fxa(k, x3, x3);
    x3 = fxa(k, x3, z3);
    z3 = fxs(k, t1, x3);
    x3 = fxa(k, t1, x3);
    y3 = fxm(k, k.b, y3);
    t1 = fxa(k, t2, t2);
    t2 = fxa(k, t1, t2);
    y3 = fxs(k, y3, t2);
    y3 = fxs(k, y3, t0);
    t1 = fxa(k, y3, y3);
    y3 = fxa(k, t1, y3);
    t1 = fxa(k, t0, t0);
    t0 = fxa(k, t1, t0);
    t0 = fxs(k, t0, t2);
    t1 = fxm(k, t4, y3);
    t2 = fxm(k, t0, y3);
    y3 = fxm(k, x3, z3);
    y3 = fxa(k, y3, t2);
    x3 = fxm(k, t3, x3);
    x3 = fxs(k, x3, t1);
    z3 = fxm(k, t4, z3);
    t1 = fxm(k, t3, t0);
    z3 = fxa(k, z3, t1);
    return FPoint { x: x3, y: y3, z: z3 };
}

fn fx_add_any<T>(k: const FCurve<T>&, p: const FPoint<T>&, q: const FPoint<T>&) -> FPoint<T> {
    var t0 = fxm(k, p.x, q.x);
    var t1 = fxm(k, p.y, q.y);
    var t2 = fxm(k, p.z, q.z);
    var t3 = fxa(k, p.x, p.y);
    var t4 = fxa(k, q.x, q.y);
    t3 = fxm(k, t3, t4);
    t4 = fxa(k, t0, t1);
    t3 = fxs(k, t3, t4);                // X1 Y2 + X2 Y1
    t4 = fxa(k, p.x, p.z);
    var t5 = fxa(k, q.x, q.z);
    t4 = fxm(k, t4, t5);
    t5 = fxa(k, t0, t2);
    t4 = fxs(k, t4, t5);                // X1 Z2 + X2 Z1
    t5 = fxa(k, p.y, p.z);
    var x3 = fxa(k, q.y, q.z);
    t5 = fxm(k, t5, x3);
    x3 = fxa(k, t1, t2);
    t5 = fxs(k, t5, x3);                // Y1 Z2 + Y2 Z1
    var z3 = fxm(k, k.a, t4);
    x3 = fxm(k, k.b3, t2);
    z3 = fxa(k, x3, z3);
    x3 = fxs(k, t1, z3);
    z3 = fxa(k, t1, z3);
    var y3 = fxm(k, x3, z3);
    t1 = fxa(k, t0, t0);
    t1 = fxa(k, t1, t0);
    t2 = fxm(k, k.a, t2);
    t4 = fxm(k, k.b3, t4);
    t1 = fxa(k, t1, t2);
    t2 = fxs(k, t0, t2);
    t2 = fxm(k, k.a, t2);
    t4 = fxa(k, t4, t2);
    t0 = fxm(k, t1, t4);
    y3 = fxa(k, y3, t0);
    t0 = fxm(k, t5, t4);
    x3 = fxm(k, t3, x3);
    x3 = fxs(k, x3, t0);
    t0 = fxm(k, t3, t1);
    z3 = fxm(k, t5, z3);
    z3 = fxa(k, z3, t0);
    return FPoint { x: x3, y: y3, z: z3 };
}

fn fx_dbl_m3<T>(k: const FCurve<T>&, p: const FPoint<T>&) -> FPoint<T> {
    var t0 = fxq(k, p.x);
    var t1 = fxq(k, p.y);
    var t2 = fxq(k, p.z);
    var t3 = fxm(k, p.x, p.y);
    t3 = fxa(k, t3, t3);
    var z3 = fxm(k, p.x, p.z);
    z3 = fxa(k, z3, z3);
    var y3 = fxm(k, k.b, t2);
    y3 = fxs(k, y3, z3);
    var x3 = fxa(k, y3, y3);
    y3 = fxa(k, x3, y3);
    x3 = fxs(k, t1, y3);
    y3 = fxa(k, t1, y3);
    y3 = fxm(k, x3, y3);
    x3 = fxm(k, x3, t3);
    t3 = fxa(k, t2, t2);
    t2 = fxa(k, t2, t3);
    z3 = fxm(k, k.b, z3);
    z3 = fxs(k, z3, t2);
    z3 = fxs(k, z3, t0);
    t3 = fxa(k, z3, z3);
    z3 = fxa(k, z3, t3);
    t3 = fxa(k, t0, t0);
    t0 = fxa(k, t3, t0);
    t0 = fxs(k, t0, t2);
    t0 = fxm(k, t0, z3);
    y3 = fxa(k, y3, t0);
    t0 = fxm(k, p.y, p.z);
    t0 = fxa(k, t0, t0);
    z3 = fxm(k, t0, z3);
    x3 = fxs(k, x3, z3);
    z3 = fxm(k, t0, t1);
    z3 = fxa(k, z3, z3);
    z3 = fxa(k, z3, z3);
    return FPoint { x: x3, y: y3, z: z3 };
}

fn fx_dbl_any<T>(k: const FCurve<T>&, p: const FPoint<T>&) -> FPoint<T> {
    var t0 = fxq(k, p.x);
    var t1 = fxq(k, p.y);
    var t2 = fxq(k, p.z);
    var t3 = fxm(k, p.x, p.y);
    t3 = fxa(k, t3, t3);
    var z3 = fxm(k, p.x, p.z);
    z3 = fxa(k, z3, z3);
    var x3 = fxm(k, k.a, z3);
    var y3 = fxm(k, k.b3, t2);
    y3 = fxa(k, x3, y3);
    x3 = fxs(k, t1, y3);
    y3 = fxa(k, t1, y3);
    y3 = fxm(k, x3, y3);
    x3 = fxm(k, t3, x3);
    z3 = fxm(k, k.b3, z3);
    t2 = fxm(k, k.a, t2);
    t3 = fxs(k, t0, t2);
    t3 = fxm(k, k.a, t3);
    t3 = fxa(k, t3, z3);
    z3 = fxa(k, t0, t0);
    t0 = fxa(k, z3, t0);
    t0 = fxa(k, t0, t2);
    t0 = fxm(k, t0, t3);
    y3 = fxa(k, y3, t0);
    t2 = fxm(k, p.y, p.z);
    t2 = fxa(k, t2, t2);
    t0 = fxm(k, t2, t3);
    x3 = fxs(k, x3, t0);
    z3 = fxm(k, t2, t1);
    z3 = fxa(k, z3, z3);
    z3 = fxa(k, z3, z3);
    return FPoint { x: x3, y: y3, z: z3 };
}

// dst = src when mask is all ones.
fn fx_select<T>(dst: FPoint<T>&, src: const FPoint<T>&, mask: u32) {
    fx_sel(dst.x, src.x, mask);
    fx_sel(dst.y, src.y, mask);
    fx_sel(dst.z, src.z, mask);
}

fn fx_sel<T>(dst: T&, src: const T&, mask: u32) {
    let m: u64 = mask;
    let m2 = m | m << 32;
    for i in dst.len { dst[i] = dst[i] ^ (m2 & (src[i] ^ dst[i])); }
}

// Jacobian coordinates (X : Y : Z), x = X/Z^2 and y = Y/Z^3, Z = 0 for the
// point at infinity, for the curves with a = -3. Their doubling (EFD
// dbl-2001-b, 3M + 5S) costs about two thirds of the complete formula's
// (8M + 3S), and doublings are four in five of the operations of k p.
// The addition (EFD add-2007-bl, 11M + 5S) is not complete: it is wrong
// for p = q and for an input at infinity. Infinity is selected around it
// in constant time (fx_jadd); p = q cannot happen in the window method
// for a scalar below n (the accumulator, a multiple 16 a of p with 16 a +
// w <= s < n, never equals the w p added to it unless both are 0), and
// p = -q gives infinity correctly (Z3 = 0).
fn fx_jdbl<T>(k: const FCurve<T>&, p: const FPoint<T>&) -> FPoint<T> {
    let delta = fxq(k, p.z);
    let gamma = fxq(k, p.y);
    let beta = fxm(k, p.x, gamma);
    let xm = fxs(k, p.x, delta);
    let xp = fxa(k, p.x, delta);
    let a1 = fxm(k, xm, xp);
    let a2 = fxa(k, a1, a1);
    let alpha = fxa(k, a2, a1);                        // 3 (X - delta)(X + delta)
    let b2 = fxa(k, beta, beta);
    let b4 = fxa(k, b2, b2);
    let b8 = fxa(k, b4, b4);
    let aa = fxq(k, alpha);
    let x3 = fxs(k, aa, b8);
    let yz = fxa(k, p.y, p.z);
    let yz2 = fxq(k, yz);
    let z1 = fxs(k, yz2, gamma);
    let z3 = fxs(k, z1, delta);                        // 2 Y Z
    let g2 = fxq(k, gamma);
    let g4 = fxa(k, g2, g2);
    let g8a = fxa(k, g4, g4);
    let g8 = fxa(k, g8a, g8a);
    let bx = fxs(k, b4, x3);
    let ab = fxm(k, alpha, bx);
    let y3 = fxs(k, ab, g8);
    return FPoint { x: x3, y: y3, z: z3 };
}

// p + q for p != q (Jacobian, add-2007-bl), with p or q at infinity taken
// care of by selection: the time is the same in every case.
fn fx_jadd<T>(k: const FCurve<T>&, p: const FPoint<T>&, q: const FPoint<T>&) -> FPoint<T> {
    let z1z1 = fxq(k, p.z);
    let z2z2 = fxq(k, q.z);
    let u1 = fxm(k, p.x, z2z2);
    let u2 = fxm(k, q.x, z1z1);
    let t1 = fxm(k, p.y, q.z);
    let s1 = fxm(k, t1, z2z2);
    let t2 = fxm(k, q.y, p.z);
    let s2 = fxm(k, t2, z1z1);
    let h = fxs(k, u2, u1);
    let r1 = fxs(k, s2, s1);
    var out = fx_jadd_hr(k, p, q, z1z1, z2z2, u1, s1, h, r1);
    fx_select(out, q, ct_mask(fx_is_zero(p.z)));
    fx_select(out, p, ct_mask(fx_is_zero(q.z)));
    return out;
}

// The rest of add-2007-bl from H = U2 - U1 and S2 - S1.
fn fx_jadd_hr<T>(k: const FCurve<T>&, p: const FPoint<T>&, q: const FPoint<T>&, z1z1: const T&, z2z2: const T&,
                 u1: const T&, s1: const T&, h: const T&, r1: const T&) -> FPoint<T> {
    let h2 = fxa(k, h, h);
    let i = fxq(k, h2);
    let j = fxm(k, h, i);
    let r = fxa(k, r1, r1);
    let v = fxm(k, u1, i);
    let rr = fxq(k, r);
    let x1 = fxs(k, rr, j);
    let v2 = fxa(k, v, v);
    let x3 = fxs(k, x1, v2);
    let vx = fxs(k, v, x3);
    let y1 = fxm(k, r, vx);
    let sj = fxm(k, s1, j);
    let sj2 = fxa(k, sj, sj);
    let y3 = fxs(k, y1, sj2);
    let zs = fxa(k, p.z, q.z);
    let zs2 = fxq(k, zs);
    let z1 = fxs(k, zs2, z1z1);
    let z2 = fxs(k, z1, z2z2);
    let z3 = fxm(k, z2, h);
    return FPoint { x: x3, y: y3, z: z3 };
}

// p + q for an affine q (Z = 1: the comb's entries), Jacobian (EFD
// madd-2007-bl, 7M + 4S against add-2007-bl's 11M + 5S). Not complete,
// as fx_jadd: p at infinity is selected around it (giving q), and p = q
// and p = -q do not occur in the comb (fx_mul_base_jac). The time is the
// same in every case.
fn fx_jmadd<T>(k: const FCurve<T>&, p: const FPoint<T>&, q: const FPoint<T>&) -> FPoint<T> {
    let z1z1 = fxq(k, p.z);
    let u2 = fxm(k, q.x, z1z1);
    let z3z = fxm(k, p.z, z1z1);
    let s2 = fxm(k, q.y, z3z);
    let h = fxs(k, u2, p.x);
    let r1 = fxs(k, s2, p.y);
    var out = fx_jmadd_hr(k, p, z1z1, h, r1);
    fx_select(out, q, ct_mask(fx_is_zero(p.z)));
    return out;
}

// The rest of madd-2007-bl from H = U2 - X1 and S2 - Y1.
fn fx_jmadd_hr<T>(k: const FCurve<T>&, p: const FPoint<T>&, z1z1: const T&, h: const T&, r1: const T&) -> FPoint<T> {
    let hh = fxq(k, h);
    let i2 = fxa(k, hh, hh);
    let i = fxa(k, i2, i2);                            // 4 H^2
    let j = fxm(k, h, i);
    let r = fxa(k, r1, r1);
    let v = fxm(k, p.x, i);
    let rr = fxq(k, r);
    let x1 = fxs(k, rr, j);
    let v2 = fxa(k, v, v);
    let x3 = fxs(k, x1, v2);
    let vx = fxs(k, v, x3);
    let y1 = fxm(k, r, vx);
    let yj = fxm(k, p.y, j);
    let yj2 = fxa(k, yj, yj);
    let y3 = fxs(k, y1, yj2);
    let zh = fxa(k, p.z, h);
    let zh2 = fxq(k, zh);
    let z1 = fxs(k, zh2, z1z1);
    let z3 = fxs(k, z1, hh);                           // 2 Z1 H
    return FPoint { x: x3, y: y3, z: z3 };
}

// s * G by the comb in Jacobian coordinates (a = -3): d doublings
// (fx_jdbl) and d mixed additions of the table's affine entries. The
// column's entry is found by scanning the whole table, the addition is
// done for every column, and a column of 0 (no entry) keeps the
// accumulator by selection, so the time does not depend on s. The mixed
// addition's exceptions cannot occur: before the addition at column j the
// accumulator is A G with A = sum over t of 2^(t d) a_t, a_t the even
// number (s_t >> j) & ~1 (s_t the scalar's t-th d-bit part), and the entry
// is E G, E = sum of 2^(t d) c_t with bits c_t; A + E <= s < n, so A G =
// +-E G only when A = E = 0 (each a_t even, each c_t a bit), the case of
// column 0 with the accumulator at infinity.
fn fx_mul_base_jac<T>(k: const FCurve<T>&, tab: const FPoint<T>[16]&, s: const u32[:]) -> FPoint<T> {
    let d = (k.bits + 3) / 4;
    var acc = tab[0];
    var j = d;
    while j > 0 {
        j--;
        let dbl = fx_jdbl(k, acc);
        acc = dbl;
        let col = comb_digit(s, j, d);
        var sel = tab[1];
        for t in 2..16 {
            let m = ct_mask(ct_eq_u32(col, t as! u32));
            fx_sel(sel.x, tab[t].x, m);
            fx_sel(sel.y, tab[t].y, m);
        }
        let sum = fx_jmadd(k, acc, sel);
        fx_select(acc, sum, ct_mask(ct_is_zero_u32(col) ^ 1));
    }
    return fx_from_jac(k, acc);
}

// s * G from a curve's own precomputed table into q, true; false where it
// has none. Only P-256 has one: the one curve of its width with its own
// field code (special).
fn fx_mul_base_table<T>(k: const FCurve<T>&, c: const Curve&, s: const u32[:], q: FPoint<T>&) -> bool {
    return false;
}

fn fx_mul_base_table(k: const FCurve<u64[4]>&, c: const Curve&, s: const u32[:], q: FPoint<u64[4]>&) -> bool {
    if !k.special { return false; }
    q = fx_mul_base_p256(k, c.n[..8], s);
    return true;
}

// s * G on P-256 from its precomputed table (p256_table.goose): 43 signed
// 6-bit windows (ec_booth6), each digit's entry |d| 2^(6 w) G found by
// scanning the window's 32 entries, negated by mask for d < 0, and added
// by the mixed formula (fx_jmadd): 43 additions and no doublings where
// the comb takes 64 of each. The time depends on nothing in s. s is taken
// mod n first (one masked subtraction: s < 2^256 < 2n), and then the
// addition's exceptions cannot occur: before window w the accumulator is A
// G with |A| <= 2^(6w - 1), the entry d 2^(6w) G with 1 <= |d| <= 32, and A
// = +-d 2^(6w) mod n has no solution below the top window, both sides being
// below n / 2; in the top one A + d 2^252 = s < n rules it out. A digit of
// 0 keeps the accumulator by selection, and the accumulator at infinity
// takes the entry (fx_jmadd).
fn fx_mul_base_p256(k: const FCurve<u64[4]>&, n: const u32[:], s0: const u32[:]) -> FPoint<u64[4]> {
    assert(s0.len == 8 && n.len == 8);
    var s: u32[8] = [0; 8];
    for i in 8 { s[i] = s0[i]; }
    ct_cond_sub(s[..], 0, n);
    var zero = k.one;
    for &x in zero { x = 0; }
    var acc = fx_jinf(k);
    for w in 43 {
        let sign, digit = ec_booth6(s[..], w);
        var q = FPoint { x: zero, y: zero, z: k.one };
        let row = P256_G_TABLE[256 * w..256 * w + 256];
        for j in 32 {
            let m32: u64 = ct_mask(ct_eq_u32(digit, j as! u32 + 1));
            let m = m32 | m32 << 32;
            let e = row[8 * j..8 * j + 8];
            for t in 4 {
                q.x[t] |= e[t] & m;
                q.y[t] |= e[4 + t] & m;
            }
        }
        let ny = fxs(k, zero, q.y);
        fx_sel(q.y, ny, ct_mask(sign));
        let sum = fx_jmadd(k, acc, q);
        fx_select(acc, sum, ct_mask(ct_is_zero_u32(digit) ^ 1));
    }
    return fx_from_jac(k, acc);
}

// 1 if every limb of a is zero, else 0.
fn fx_is_zero<T>(a: const T&) -> u32 {
    var acc = a[0];
    for i in 1..a.len { acc |= a[i]; }
    return fx_word_zero(acc);
}

fn fx_word_zero(x: u64) -> u32 { ct_is_zero_u32((x | x >> 32) as! u32) }

// Between the projective (X : Y : Z) of EcPoint and FPoint (x = X/Z) and
// Jacobian: (X Z : Y Z^2 : Z) and back (X Z : Y : Z^3).
fn fx_to_jac<T>(k: const FCurve<T>&, p: const FPoint<T>&) -> FPoint<T> {
    let z2 = fxq(k, p.z);
    let x = fxm(k, p.x, p.z);
    let y = fxm(k, p.y, z2);
    return FPoint { x: x, y: y, z: p.z };
}

fn fx_from_jac<T>(k: const FCurve<T>&, p: const FPoint<T>&) -> FPoint<T> {
    let z2 = fxq(k, p.z);
    let x = fxm(k, p.x, p.z);
    let z = fxm(k, z2, p.z);
    return FPoint { x: x, y: p.y, z: z };
}

// fx_mul in Jacobian coordinates (a = -3), with signed 5-bit windows
// (Booth's recoding): digits in [-16, 16], so a table of 0 to 16 p, built
// by doublings for the even entries and additions of p for the odd ones
// (never p + p), and bits / 5 + 1 additions where 4-bit windows take bits
// / 4. The table is scanned whole and the digit's sign applied by masked
// negation, so the time depends on neither s nor p. Before the addition
// of window i's digit d the accumulator is 32 A p, 32 A + d the scalar's
// part from window i up. Above the last window 32 A < n / 32 + 32, so it
// equals +-d p only when both are 0 (the addition selects around
// infinity); in the last one 32 A = n + d can happen with d < 0 (s = n +
// 2d, as n - 18 for P-521), a doubling: that addition is fx_jadd_complete.
fn fx_mul_jac<T>(k: const FCurve<T>&, s: const u32[:], pp: const FPoint<T>&) -> FPoint<T> {
    let p = fx_to_jac(k, pp);
    let inf = fx_jinf(k);
    var tab: FPoint<T>[17] = [inf; 17];
    tab[1] = p;
    for i in 1..9 {
        tab[2 * i] = fx_jdbl(k, tab[i]);
        if i < 8 { tab[2 * i + 1] = fx_jadd(k, tab[2 * i], p); }
    }
    var zero = k.one;
    for &x in zero { x = 0; }
    var acc = inf;
    let wn = k.bits / 5 + 1;
    var w = wn;
    while w > 0 {
        w--;
        if w < wn - 1 {
            for j in 5 {
                let d = fx_jdbl(k, acc);
                acc = d;
            }
        }
        let sign, digit = ec_booth(s, w);
        var sel = inf;
        for j in 17 { fx_select(sel, tab[j], ct_mask(ct_eq_u32(digit, j as! u32))); }
        let ny = fxs(k, zero, sel.y);
        fx_sel(sel.y, ny, ct_mask(sign));
        if w > 0 {
            let sum = fx_jadd(k, acc, sel);
            acc = sum;
        } else {
            let sum = fx_jadd_complete(k, acc, sel);
            acc = sum;
        }
    }
    return fx_from_jac(k, acc);
}

// fx_jadd made complete, for the one addition of fx_mul_jac where p = q
// can occur: the doubling is computed too, and selected when H = 0 and S2
// = S1 with neither input at infinity. Constant time.
fn fx_jadd_complete<T>(k: const FCurve<T>&, p: const FPoint<T>&, q: const FPoint<T>&) -> FPoint<T> {
    var out = fx_jadd(k, p, q);
    let z1z1 = fxq(k, p.z);
    let z2z2 = fxq(k, q.z);
    let u1 = fxm(k, p.x, z2z2);
    let u2 = fxm(k, q.x, z1z1);
    let t1 = fxm(k, p.y, q.z);
    let s1 = fxm(k, t1, z2z2);
    let t2 = fxm(k, q.y, p.z);
    let s2 = fxm(k, t2, z1z1);
    let h = fxs(k, u2, u1);
    let r1 = fxs(k, s2, s1);
    let same = fx_is_zero(h) & fx_is_zero(r1) & (fx_is_zero(p.z) ^ 1) & (fx_is_zero(q.z) ^ 1);
    let d = fx_jdbl(k, p);
    fx_select(out, d, ct_mask(same));
    return out;
}

// Window w of s in Booth's signed form: the six bits 5w - 1 to 5w + 4 (bits
// past s's ends read as 0) give a sign and a digit in [0, 16], in constant
// time (BoringSSL's ec_GFp_nistp_recode_scalar_bits). s = sum over w of
// +-digit 32^w.
fn ec_booth(s: const u32[:], w: i64) -> u32, u32 {
    var v: u32 = 0;
    for t in 6 {
        let i = 5 * w - 1 + t;
        if i >= 0 && i < 32 * s.len { v |= ec_bit(s, i) << (t as! u32); }
    }
    let m = 0 - (v >> 5);                              // all ones when negative
    var d = (63 - v) & m | v & (m ^ 0xffffffff);
    d = (d >> 1) + (d & 1);
    return m & 1, d;
}

// ec_booth for 6-bit windows: the seven bits 6w - 1 to 6w + 5 give a sign
// and a digit in [0, 32]; s = sum over w of +-digit 64^w.
fn ec_booth6(s: const u32[:], w: i64) -> u32, u32 {
    var v: u32 = 0;
    for t in 7 {
        let i = 6 * w - 1 + t;
        if i >= 0 && i < 32 * s.len { v |= ec_bit(s, i) << (t as! u32); }
    }
    let m = 0 - (v >> 6);                              // all ones when negative
    var d = (127 - v) & m | v & (m ^ 0xffffffff);
    d = (d >> 1) + (d & 1);
    return m & 1, d;
}

// s * p: 4-bit windows over the full width of the scalars (n's), the
// table read by scanning, so the time depends on neither s nor p.
fn fx_mul<T>(k: const FCurve<T>&, s: const u32[:], p: const FPoint<T>&) -> FPoint<T> {
    if k.m3 { return fx_mul_jac(k, s, p); }
    var zero = k.one;
    for &x in zero { x = 0; }
    let inf = FPoint { x: zero, y: k.one, z: zero };
    var tab: FPoint<T>[16] = [inf; 16];
    tab[1] = p;
    for i in 2..16 { tab[i] = fx_add(k, tab[i - 1], p); }
    var acc = inf;
    var w = (k.bits + 3) / 4;
    while w > 0 {
        w--;
        for j in 4 {
            let d = fx_dbl(k, acc);
            acc = d;
        }
        let win = exp_window(s, w);
        var sel = inf;
        for j in 16 { fx_select(sel, tab[j], ct_mask(ct_eq_u32(win, j as! u32))); }
        let sum = fx_add(k, acc, sel);
        acc = sum;
    }
    return acc;
}

// x^e mod m in normal form, for a public exponent e (p - 2, n - 2 or (p +
// 1) / 4): 4-bit windows from e's top nonzero one, the table indexed by
// e's digits; r2 is R^2 mod m.
fn fx_pow<T>(x: const T&, e: const u32[:], m: const T&, m0i: u64, r2: const T&, special: bool) -> T {
    var one = x;
    for &v in one { v = 0; }
    one[0] = 1;
    var xm = x;
    fx_mont(xm, x, r2, m, m0i, special);
    var rm = x;
    fx_mont(rm, one, r2, m, m0i, special);       // 1 in Montgomery form
    var tab: T[16] = [rm; 16];
    for i in 1..16 { fx_mont(tab[i], tab[i - 1], xm, m, m0i, special); }
    var acc = rm;
    var w = 8 * e.len;
    while w > 0 && exp_window(e, w - 1) == 0 { w--; }
    while w > 0 {
        w--;
        for j in 4 {
            var t = acc;
            fx_sqr(t, acc, m, m0i, special);
            acc = t;
        }
        var t = acc;
        fx_mont(t, acc, tab[exp_window(e, w)], m, m0i, special);
        acc = t;
    }
    var r = acc;
    fx_mont(r, acc, one, m, m0i, special);
    return r;
}

// a^e mod m at the curve's width, a and the result in normal form.
fn fx_inv(c: const Curve&, a: const u32[:], m: const u32[:], r2: const u32[:],
          e: const u32[:], special: bool) -> u32[..18] {
    var r = ec_zero(c);
    const for <N> in [4, 6, 8, 9] {
        if c.nl == 2 * N {
            let z: u64[N] = [0; N];
            fx_inv_at(r[..], z, a, m, r2, e, special);
        }
    }
    return r;
}

// fx_inv with field elements of the type of z.
fn fx_inv_at<T>(r: u32[:], z: T, a: const u32[:], m: const u32[:], r2: const u32[:],
                e: const u32[:], special: bool) {
    var x = z;
    var mf = z;
    var r2f = z;
    fx_load(x, a);
    fx_load(mf, m);
    fx_load(r2f, r2);
    let v = fx_pow(x, e, mf, mont_m0i64(m), r2f, special);
    fx_put(r, v);
}

// Bit i of s.
fn ec_bit(s: const u32[:], i: i64) -> u32 { (s[i / 32] >> (i % 32) as! u32) & 1 }

// Column j of a comb with four teeth over s, d apart: bits j, j + d,
// j + 2d and j + 3d of s.
fn comb_digit(s: const u32[:], j: i64, d: i64) -> u32 {
    ec_bit(s, j) | ec_bit(s, j + d) << 1 | ec_bit(s, j + 2 * d) << 2 | ec_bit(s, j + 3 * d) << 3
}

// The comb's table: entry t is the sum of G, 2^d G, 2^2d G and 2^3d G for
// the bits of t, d = bits / 4 rounded up; entries 1 to 15 are the curve's
// precomputed affine points, with Z = 1, and entry 0 is infinity.
fn fx_comb_table<T>(k: const FCurve<T>&, c: const Curve&, z: T) -> FPoint<T>[16] {
    var zero = k.one;
    for &x in zero { x = 0; }
    let inf = FPoint { x: zero, y: k.one, z: zero };
    var tab: FPoint<T>[16] = [inf; 16];
    for t in 1..16 {
        var g = FPoint { x: z, y: z, z: k.one };
        fx_load(g.x, c.tx[t - 1][..]);
        fx_load(g.y, c.ty[t - 1][..]);
        tab[t] = g;
    }
    return tab;
}

// s * G by the comb (Lim and Lee), d a quarter of the scalars' width: d
// doublings and d additions, the table read by scanning, so the time does
// not depend on s.
fn fx_mul_base<T>(k: const FCurve<T>&, tab: const FPoint<T>[16]&, s: const u32[:]) -> FPoint<T> {
    let d = (k.bits + 3) / 4;
    var acc = tab[0];
    var j = d;
    while j > 0 {
        j--;
        let dbl = fx_dbl(k, acc);
        acc = dbl;
        let col = comb_digit(s, j, d);
        var sel = tab[0];
        for t in 16 { fx_select(sel, tab[t], ct_mask(ct_eq_u32(col, t as! u32))); }
        let sum = fx_add(k, acc, sel);
        acc = sum;
    }
    return acc;
}

// u1 G + u2 q for public u1 and u2, as ECDSA verification needs, in
// variable time: the comb for u1, interleaved with sliding windows of up
// to five bits over u2 and the odd multiples q, 3q, ..., 31q.
fn fx_mul2_vartime<T>(k: const FCurve<T>&, tab: const FPoint<T>[16]&, u1: const u32[:], q: const FPoint<T>&,
              u2: const u32[:]) -> FPoint<T> {
    var odd: FPoint<T>[16] = [q; 16];
    let q2 = fx_dbl(k, q);
    for i in 1..16 { odd[i] = fx_add(k, odd[i - 1], q2); }
    // digit[j] = v (odd) where a window of u2 with value v ends at bit j.
    let bits = k.bits;
    var digit: u8[576] = [0; 576];
    var i = bits - 1;
    while i >= 0 {
        if ec_bit(u2, i) == 0 { i--; continue; }
        var j = if i >= 4 { i - 4 } else { 0 };
        while ec_bit(u2, j) == 0 { j++; }
        var v: u32 = 0;
        for b in j..i + 1 { v |= ec_bit(u2, b) << (b - j) as! u32; }
        digit[j] = v as! u8;
        i = j - 1;
    }
    let d = (k.bits + 3) / 4;
    var acc = tab[0];
    i = bits;
    while i > 0 {
        i--;
        let dbl = fx_dbl(k, acc);
        acc = dbl;
        if i < d {
            let col = comb_digit(u1, i, d);
            if col != 0 {
                let sum = fx_add(k, acc, tab[col]);
                acc = sum;
            }
        }
        if digit[i] != 0 {
            let sum = fx_add(k, acc, odd[(digit[i] - 1) / 2]);
            acc = sum;
        }
    }
    return acc;
}

// fx_jadd for public points, made complete by branching: an input at
// infinity gives the other, H = 0 means p = +-q, a doubling or infinity.
// Variable time.
fn fx_jadd_vartime<T>(k: const FCurve<T>&, p: const FPoint<T>&, q: const FPoint<T>&) -> FPoint<T> {
    if fx_is_zero(p.z) == 1 { return q; }
    if fx_is_zero(q.z) == 1 { return p; }
    let z1z1 = fxq(k, p.z);
    let z2z2 = fxq(k, q.z);
    let u1 = fxm(k, p.x, z2z2);
    let u2 = fxm(k, q.x, z1z1);
    let t1 = fxm(k, p.y, q.z);
    let s1 = fxm(k, t1, z2z2);
    let t2 = fxm(k, q.y, p.z);
    let s2 = fxm(k, t2, z1z1);
    let h = fxs(k, u2, u1);
    let r1 = fxs(k, s2, s1);
    if fx_is_zero(h) == 1 {
        if fx_is_zero(r1) == 1 { return fx_jdbl(k, p); }
        return fx_jinf(k);
    }
    return fx_jadd_hr(k, p, q, z1z1, z2z2, u1, s1, h, r1);
}

// fx_jmadd for public points, complete by branching as fx_jadd_vartime.
fn fx_jmadd_vartime<T>(k: const FCurve<T>&, p: const FPoint<T>&, q: const FPoint<T>&) -> FPoint<T> {
    if fx_is_zero(p.z) == 1 { return q; }
    let z1z1 = fxq(k, p.z);
    let u2 = fxm(k, q.x, z1z1);
    let z3z = fxm(k, p.z, z1z1);
    let s2 = fxm(k, q.y, z3z);
    let h = fxs(k, u2, p.x);
    let r1 = fxs(k, s2, p.y);
    if fx_is_zero(h) == 1 {
        if fx_is_zero(r1) == 1 { return fx_jdbl(k, p); }
        return fx_jinf(k);
    }
    return fx_jmadd_hr(k, p, z1z1, h, r1);
}

// The point at infinity in Jacobian coordinates: (1 : 1 : 0).
fn fx_jinf<T>(k: const FCurve<T>&) -> FPoint<T> {
    var zero = k.one;
    for &x in zero { x = 0; }
    return FPoint { x: k.one, y: k.one, z: zero };
}

// -p: (X : -Y : Z).
fn fx_neg<T>(k: const FCurve<T>&, p: const FPoint<T>&) -> FPoint<T> {
    var zero = k.one;
    for &x in zero { x = 0; }
    return FPoint { x: p.x, y: fxs(k, zero, p.y), z: p.z };
}

// The width-5 NAF of s (public), for s < 2^bits: naf[i] is 0 or odd in
// [-15, 15], s = sum of naf[i] 2^i, and of any five consecutive digits at
// most one is nonzero. Bits past s's limbs read as 0.
fn ec_wnaf_vartime(naf: i8[:], s: const u32[:], bits: i64) {
    for &v in naf { v = 0; }
    let width = 32 * s.len;
    var carry: u32 = 0;
    var i = 0;
    while i <= bits {
        let b = if i < width { ec_bit(s, i) } else { 0 };
        if b == carry { i++; continue; }
        var word: u32 = carry;
        for t in 5 {
            if i + t < width { word += ec_bit(s, i + t) << (t as! u32); }
        }
        carry = (word >> 4) & 1;
        let wv: i64 = word;
        let cv: i64 = carry;
        naf[i] = (wv - (cv << 5)) as! i8;
        i += 5;
    }
}

// u1 G + u2 q for public u1 and u2 (ECDSA verification) on the a = -3
// curves, in Jacobian coordinates and variable time: the comb for u1 with
// the table's affine entries added by fx_jmadd_vartime, interleaved with
// the width-5 NAF of u2 over q, 3q, ..., 15q (Jacobian) or their
// negatives; the doublings are shared. The additions branch on their
// exceptions, all of them public.
fn fx_mul2_jac_vartime<T>(k: const FCurve<T>&, tab: const FPoint<T>[16]&, u1: const u32[:],
                          q: const FPoint<T>&, u2: const u32[:]) -> FPoint<T> {
    let qj = fx_to_jac(k, q);
    var odd: FPoint<T>[8] = [qj; 8];
    let q2 = fx_jdbl(k, qj);
    for i in 1..8 { odd[i] = fx_jadd_vartime(k, odd[i - 1], q2); }
    var naf: i8[577] = [0; 577];
    ec_wnaf_vartime(naf[..], u2, k.bits);
    let d = (k.bits + 3) / 4;
    var acc = fx_jinf(k);
    var i = k.bits + 1;
    while i > 0 {
        i--;
        if fx_is_zero(acc.z) == 0 {
            let dbl = fx_jdbl(k, acc);
            acc = dbl;
        }
        if i < d {
            let col = comb_digit(u1, i, d);
            if col != 0 {
                let sum = fx_jmadd_vartime(k, acc, tab[col]);
                acc = sum;
            }
        }
        let w: i64 = naf[i];
        if w > 0 {
            let sum = fx_jadd_vartime(k, acc, odd[(w - 1) / 2]);
            acc = sum;
        } else if w < 0 {
            let neg = fx_neg(k, odd[(-w - 1) / 2]);
            let sum = fx_jadd_vartime(k, acc, neg);
            acc = sum;
        }
    }
    return fx_from_jac(k, acc);
}

// k * G for a scalar of the curve's width, in constant time.
fn ec_mul_base(c: const Curve&, k: const u32[:]) -> EcPoint {
    assert(k.len == c.nl);
    var r = ec_infinity(c);
    const for <N> in [4, 6, 8, 9] {
        if c.nl == 2 * N {
            let z: u64[N] = [0; N];
            r = ec_mul_base_at(c, k, z);
        }
    }
    return r;
}

fn ec_mul_base_at<T>(c: const Curve&, k: const u32[:], z: T) -> EcPoint {
    let fc = fx_curve(c, z);
    var q = FPoint { x: z, y: z, z: z };
    if fx_mul_base_table(fc, c, k, q) { return fx_store(c, q); }
    let tab = fx_comb_table(fc, c, z);
    if fc.m3 {
        let qj = fx_mul_base_jac(fc, tab, k);
        return fx_store(c, qj);
    }
    let q = fx_mul_base(fc, tab, k);
    return fx_store(c, q);
}

// u1 G + u2 q, in variable time: for public scalars only.
fn ec_mul2_vartime(c: const Curve&, u1: const u32[:], q: const EcPoint&, u2: const u32[:]) -> EcPoint {
    assert(u1.len == c.nl && u2.len == c.nl);
    var r = ec_infinity(c);
    const for <N> in [4, 6, 8, 9] {
        if c.nl == 2 * N {
            let z: u64[N] = [0; N];
            r = ec_mul2_at_vartime(c, u1, q, u2, z);
        }
    }
    return r;
}

fn ec_mul2_at_vartime<T>(c: const Curve&, u1: const u32[:], q: const EcPoint&, u2: const u32[:], z: T) -> EcPoint {
    let fc = fx_curve(c, z);
    let tab = fx_comb_table(fc, c, z);
    let fq = fx_point(q, z);
    if fc.m3 {
        let pj = fx_mul2_jac_vartime(fc, tab, u1, fq, u2);
        return fx_store(c, pj);
    }
    let pt = fx_mul2_vartime(fc, tab, u1, fq, u2);
    return fx_store(c, pt);
}

// k * p for a scalar of the curve's width, in constant time.
fn ec_mul(c: const Curve&, k: const u32[:], p: const EcPoint&) -> EcPoint {
    var r = ec_infinity(c);
    const for <N> in [4, 6, 8, 9] {
        if c.nl == 2 * N {
            let z: u64[N] = [0; N];
            r = ec_mul_at(c, k, p, z);
        }
    }
    return r;
}

fn ec_mul_at<T>(c: const Curve&, k: const u32[:], p: const EcPoint&, z: T) -> EcPoint {
    let fc = fx_curve(c, z);
    let fp = fx_point(p, z);
    let q = fx_mul(fc, k, fp);
    return fx_store(c, q);
}

// Affine x and y in normal form, and false for infinity.
fn ec_affine(c: const Curve&, p: const EcPoint&) -> u32[..18], u32[..18], bool {
    let z = from_mont(c, p.z[..]);
    let ok = ct_is_zero(z[..]) == 0;
    let zi = to_mont(c, finv(c, z[..])[..]);
    let x = from_mont(c, fmul(c, p.x[..], zi[..])[..]);
    let y = from_mont(c, fmul(c, p.y[..], zi[..])[..]);
    return x, y, ok;
}

// The uncompressed encoding 04 || x || y (SEC 1 §2.3.3), as TLS sends it.
fn ec_encode(c: const Curve&, p: const EcPoint&) -> u8[>..] {
    let x, y, ok = ec_affine(c, p);
    assert(ok);
    var out: u8[>..] = [];
    out.resize(1 + 2 * c.len, 0);
    out[0] = 4;
    be_from_limbs(out[1..1 + c.len], x[..]);
    be_from_limbs(out[1 + c.len..], y[..]);
    return out;
}

// x^3 + ax + b, for x in Montgomery form.
fn ec_rhs(c: const Curve&, xm: const u32[:]) -> u32[..18] {
    let x2 = fmul(c, xm, xm);
    let x3 = fmul(c, x2[..], xm);
    let ax = fmul(c, c.a[..], xm);
    return fadd(c, fadd(c, x3[..], ax[..])[..], c.b[..]);
}

// A point from its uncompressed encoding, checked to lie on the curve
// (which, with cofactor 1, also puts it in the group). Public data.
fn ec_decode(c: const Curve&, s: const u8[:]) -> EcPoint, bool {
    var p = ec_infinity(c);
    if s.len != 1 + 2 * c.len || s[0] != 4 { return p, false; }
    var x = ec_zero(c);
    var y = ec_zero(c);
    limbs_from_be(x[..], s[1..1 + c.len]);
    limbs_from_be(y[..], s[1 + c.len..]);
    if ct_lt(x[..], c.p[..]) == 0 || ct_lt(y[..], c.p[..]) == 0 { return p, false; }
    let xm = to_mont(c, x[..]);
    let ym = to_mont(c, y[..]);
    // y^2 == x^3 + ax + b
    let lhs = fmul(c, ym[..], ym[..]);
    let rhs = ec_rhs(c, xm[..]);
    if ct_eq(lhs[..], rhs[..]) == 0 { return p, false; }
    p.x = xm;
    p.y = ym;
    var one = ec_zero(c);
    one[0] = 1;
    p.z = to_mont(c, one[..]);
    return p, true;
}

// -p: (X : -Y : Z).
fn ec_neg(c: const Curve&, p: const EcPoint&) -> EcPoint {
    return EcPoint { x: p.x, y: fsub(c, ec_zero(c)[..], p.y[..]), z: p.z };
}

// The compressed encoding 02 or 03 (y's parity) || x (SEC 1 §2.3.3).
fn ec_encode_compressed(c: const Curve&, p: const EcPoint&) -> u8[>..] {
    let x, y, ok = ec_affine(c, p);
    assert(ok);
    var out: u8[>..] = [];
    out.resize(1 + c.len, 0);
    out[0] = 2 | ((y[0] & 1) as! u8);
    be_from_limbs(out[1..], x[..]);
    return out;
}

// A point from its compressed encoding (SEC 1 §2.3.4): y the square root
// of x^3 + ax + b of the parity asked, v^((p+1)/4) as p = 3 (mod 4) on
// P-256, P-384, P-521 and the three Brainpool curves (false on P-224,
// whose p is not). False for an x not below p or with no point. Public data.
fn ec_decode_compressed(c: const Curve&, s: const u8[:]) -> EcPoint, bool {
    var p = ec_infinity(c);
    if s.len != 1 + c.len || (s[0] != 2 && s[0] != 3) || c.p[0] & 3 != 3 { return p, false; }
    var x = ec_zero(c);
    limbs_from_be(x[..], s[1..]);
    if ct_lt(x[..], c.p[..]) == 0 { return p, false; }
    let xm = to_mont(c, x[..]);
    let rhs = ec_rhs(c, xm[..]);
    // (p + 1) / 4 = (p >> 2) + 1, as p = 3 (mod 4).
    var e = ec_zero(c);
    for i in c.nl {
        e[i] = c.p[i] >> 2;
        if i + 1 < c.nl { e[i] = e[i] | c.p[i + 1] << 30; }
    }
    var carry: u64 = 1;
    for i in c.nl {
        let t = e[i] + carry;
        e[i] = t as! u32;
        carry = t >> 32;
    }
    let y = fx_inv(c, from_mont(c, rhs[..])[..], c.p[..], c.r2p[..], e[..], ec_special(c));
    var ym = to_mont(c, y[..]);
    if ct_eq(fmul(c, ym[..], ym[..])[..], rhs[..]) == 0 { return p, false; }
    if (y[0] & 1) != (s[0] & 1) { ym = fsub(c, ec_zero(c)[..], ym[..]); }
    p.x = xm;
    p.y = ym;
    var one = ec_zero(c);
    one[0] = 1;
    p.z = to_mont(c, one[..]);
    return p, true;
}

// A private scalar from its big-endian bytes; false unless 1 <= k < n.
fn ec_scalar(c: const Curve&, sk: const u8[:]) -> u32[..18], bool {
    var k = ec_zero(c);
    if sk.len != c.len { return k, false; }
    limbs_from_be(k[..], sk);
    let ok = (ct_lt(k[..], c.n[..]) & (ct_is_zero(k[..]) ^ 1)) == 1;
    return k, ok;
}

// The public key for a private key: 1 + 2 * len bytes.
fn ec_public_key(c: const Curve&, sk: const u8[:]) -> u8[>..] {
    let k, ok = ec_scalar(c, sk);
    assert(ok);
    let pt = ec_mul_base(c, k[..]);
    return ec_encode(c, pt);
}

// A fresh key pair from the OS's entropy: private (len bytes), public.
fn ec_keypair(c: const Curve&) -> u8[>..], u8[>..] {
    var sk: u8[>..] = [];
    sk.resize(c.len, 0);
    loop {
        entropy::random_bytes(sk);
        let k, ok = ec_scalar(c, sk);
        if ok { break; }
    }
    return sk, ec_public_key(c, sk);
}

// ECDH: the x-coordinate of sk * peer (len bytes), and false when the
// peer's key is not a valid point or the private key is out of range.
fn ecdh_shared(c: const Curve&, sk: const u8[:], peer: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let q, okq = ec_decode(c, peer);
    let k, okk = ec_scalar(c, sk);
    if !okq || !okk { return out, false; }
    let pt = ec_mul(c, k[..], q);
    let x, y, ok = ec_affine(c, pt);
    if !ok { return out, false; }
    out.resize(c.len, 0);
    be_from_limbs(out, x[..]);
    return out, true;
}

// The leftmost bits of a string, as many as the order has, as a scalar
// (bits2int of RFC 6979 §2.3.2).
fn ec_bits2int(c: const Curve&, h: const u8[:]) -> u32[..18] {
    var e = ec_zero(c);
    let nb = ::min(h.len, c.len);
    limbs_from_be(e[..], h[..nb]);
    let excess = 8 * nb - c.bits;
    if excess > 0 {
        let sh: u32 = excess as! u32;
        for i in c.nl {
            let hi: u32 = if i + 1 < c.nl { e[i + 1] << (32 - sh) } else { 0 };
            e[i] = (e[i] >> sh) | hi;
        }
    }
    return e;
}

// ECDSA signature of msg, hashed with the curve's hash: r || s, each len
// bytes. The nonce comes from HMAC-DRBG over the key and the hash (RFC
// 6979 §3.2), so signing needs no randomness and repeats exactly.
fn ecdsa_sign(c: const Curve&, sk: const u8[:], msg: const u8[:]) -> u8[>..] {
    let h = hash_bits(c.hash, msg);
    return ecdsa_sign_digest(c, sk, h, c.hash);
}

// ECDSA over a digest made by the hash `hash_id` (a bignum.hmac id), which
// RFC 6979's HMAC-DRBG then uses too. A digest of another length (a
// caller's own, as PKCS #11's CKM_ECDSA takes) is taken as bits2int
// takes any: its leftmost bits, as many as the order has.
fn ecdsa_sign_digest(c: const Curve&, sk: const u8[:], h: const u8[:], hash_id: i64) -> u8[>..] {
    let d, okd = ec_scalar(c, sk);
    assert(okd);
    assert(h.len > 0);
    let e = nreduce(c, ec_bits2int(c, h)[..]);
    let hl = hash_len(hash_id);
    var h1: u8[>..] = [];
    h1.resize(c.len, 0);
    be_from_limbs(h1, e[..]);
    var v: u8[>..] = [];
    v.resize(hl, 1);
    var k: u8[>..] = [];
    k.resize(hl, 0);
    var m: u8[>..] = [];
    for round in 2 {
        m.clear();
        m.append(v);
        m.push(round as! u8);
        m.append(sk);
        m.append(h1);
        let nk = hmac(hash_id, k, m);
        k = copy(nk);
        let nv = hmac(hash_id, k, v);
        v = copy(nv);
    }
    loop {
        // T: HMAC blocks until there are as many bits as the order has.
        var tt: u8[>..] = [];
        while tt.len < c.len {
            let nv = hmac(hash_id, k, v);
            v = copy(nv);
            tt.append(v);
        }
        let kk = ec_bits2int(c, tt);
        let okk = (ct_lt(kk[..], c.n[..]) & (ct_is_zero(kk[..]) ^ 1)) == 1;
        if okk {
            let kg = ec_mul_base(c, kk[..]);
            let x, y, ok = ec_affine(c, kg);
            let r = nreduce(c, x[..]);
            if ct_is_zero(r[..]) == 0 {
                let s = nmul(c, ninv(c, kk[..])[..], nadd(c, e[..], nmul(c, r[..], d[..])[..])[..]);
                if ct_is_zero(s[..]) == 0 {
                    var sig: u8[>..] = [];
                    sig.resize(2 * c.len, 0);
                    be_from_limbs(sig[..c.len], r[..]);
                    be_from_limbs(sig[c.len..], s[..]);
                    return sig;
                }
            }
        }
        m.clear();
        m.append(v);
        m.push(0);
        let nk = hmac(hash_id, k, m);
        k = copy(nk);
        let nv = hmac(hash_id, k, v);
        v = copy(nv);
    }
}

// Verifies an r || s signature on a digest made by any hash.
fn ecdsa_verify_digest(c: const Curve&, pk: const u8[:], digest: const u8[:], sig: const u8[:]) -> bool {
    if sig.len != 2 * c.len { return false; }
    let q, okq = ec_decode(c, pk);
    let r, okr = ec_scalar(c, sig[..c.len]);
    let s, oks = ec_scalar(c, sig[c.len..]);
    if !okq || !okr || !oks { return false; }
    let e = nreduce(c, ec_bits2int(c, digest)[..]);
    let w = ninv(c, s[..]);
    let u1 = nmul(c, e[..], w[..]);
    let u2 = nmul(c, r[..], w[..]);
    let pt = ec_mul2_vartime(c, u1[..], q, u2[..]);
    return ec_x_is(c, pt, r[..]);
}

// Whether x(p) mod n = r for a projective p (x = X/Z), without inverting
// Z: as x < p < 2n, x mod n = r means x = r, or x = r + n when r + n < p;
// and x = v means X = v Z. False at infinity. Public data.
fn ec_x_is(c: const Curve&, p: const EcPoint&, r: const u32[:]) -> bool {
    if ct_is_zero(p.z[..]) == 1 { return false; }
    if ct_eq(fmul(c, to_mont(c, r)[..], p.z[..])[..], p.x[..]) == 1 { return true; }
    var rn = ec_zero(c);
    let carry = ct_add(rn[..], r, c.n[..]);
    if carry != 0 || ct_lt(rn[..], c.p[..]) == 0 { return false; }
    return ct_eq(fmul(c, to_mont(c, rn[..])[..], p.z[..])[..], p.x[..]) == 1;
}

// Verifies an r || s signature on msg, hashed with the curve's hash.
fn ecdsa_verify(c: const Curve&, pk: const u8[:], msg: const u8[:], sig: const u8[:]) -> bool {
    ecdsa_verify_digest(c, pk, hash_bits(c.hash, msg), sig)
}

// r || s as the DER SEQUENCE { INTEGER r, INTEGER s } of TLS and X.509.
fn der_uint(out: u8[>..]&, v: const u8[:]) {
    var i = 0;
    while i < v.len - 1 && v[i] == 0 { i++; }
    let lead0 = v[i] >= 0x80;
    out.push(2);
    out.push((v.len - i + (if lead0 { 1 } else { 0 })) as! u8);
    if lead0 { out.push(0); }
    out.append(v[i..]);
}

fn ecdsa_sig_to_der(raw: const u8[:]) -> u8[>..] {
    assert(raw.len % 2 == 0 && raw.len <= 132);
    let half = raw.len / 2;
    var body: u8[>..] = [];
    der_uint(body, raw[..half]);
    der_uint(body, raw[half..]);
    var out: u8[>..] = [];
    out.push(0x30);
    if body.len >= 128 { out.push(0x81); }      // P-521's and brainpoolP512r1's can pass 127 bytes
    out.push(body.len as! u8);
    out.append(body);
    return out;
}

// Reads one minimally encoded non-negative INTEGER of at most len bytes
// into out (right-aligned); returns the offset after it, or -1.
fn der_read_uint(der: const u8[:], at: i64, out: u8[:]) -> i64 {
    if at + 2 > der.len || der[at] != 2 { return -1; }
    let n: i64 = der[at + 1];
    let start = at + 2;
    if n == 0 || n >= 128 || start + n > der.len { return -1; }
    if der[start] >= 0x80 { return -1; }                         // negative
    if n > 1 && der[start] == 0 && der[start + 1] < 0x80 { return -1; }   // not minimal
    var v = der[start..start + n];
    if v.len > 1 && v[0] == 0 { v = v[1..]; }
    if v.len > out.len { return -1; }
    for i in out.len { out[i] = 0; }
    for i in v.len { out[out.len - v.len + i] = v[i]; }
    return start + n;
}

// A DER signature back to r || s of 2 * len bytes; strict, so a signature
// has exactly one accepted encoding.
fn ecdsa_sig_from_der(c: const Curve&, der: const u8[:]) -> u8[>..], bool {
    let raw, ok = sig_from_der(c.len, der);
    return raw, ok;
}

// The same for any width of r and s.
fn sig_from_der(len: i64, der: const u8[:]) -> u8[>..], bool {
    var raw: u8[>..] = [];
    raw.resize(2 * len, 0);
    // The SEQUENCE's length in the short form, or 0x81 and a byte >= 128.
    var hdr = 2;
    var ok = der.len >= 2 && der[0] == 0x30;
    if ok && der[1] == 0x81 {
        ok = der.len >= 3 && der[2] >= 128 && der[2] as i64 + 3 == der.len;
        hdr = 3;
    } else if ok {
        ok = der[1] < 128 && der[1] as i64 + 2 == der.len;
    }
    if ok {
        let mid = der_read_uint(der, hdr, raw[..len]);
        ok = mid >= 0 && der_read_uint(der, mid, raw[len..]) == der.len;
    }
    if !ok { raw.clear(); }
    return raw, ok;
}

// bignum: arbitrary-precision signed integers.
//
// A BigInt is a sign and a magnitude of 32-bit limbs, least significant
// first, always normalized: no leading zero limbs, and zero is never
// negative. Multiplication, division and modpow pair the limbs into 64-bit
// words on the way in (the word kernels below), with 128-bit products from
// cpu::mul_wide; addition, subtraction and shifts read and write limb
// pairs as words in place. Every carry is explicit.
//
// The public functions take untyped (generic) parameters, which bind a
// variable or a temporary by reference, so `add(mul(a, b), c)` copies
// nothing. Results are fresh values built in place at their destination.
// Goose rejects `x = add(x, y)` (the result would be built over its own
// input): use the in-place forms (`add_to`, `mul_to`, ...) or assign
// `copy()` of a separate result.
//
// This layer is variable-time: never use it on secret data. Its time
// follows the values (their lengths, an exponent's bits, a quotient's
// corrections), so it is for public values only. Secrets go through the
// constant-time layer:
// - `bignum.ct`: masks, selects, swaps, comparisons, fixed-width add and
//   subtract;
// - `bignum.mont`: Montgomery arithmetic, reduction, `mont_modexp`;
// - `bignum.x25519` and `bignum.x448`, and `bignum.ed25519` and
//   `bignum.ed448` signing;
// - `bignum.ec`: ECDH and ECDSA signing on the NIST curves;
// - `bignum.rsa`: key generation, key loading, the private-key operation
//   (CRT, blinded) and encryption; `bignum.dsa` signing and `bignum.ffdh`,
//   all built on `ct` and `mont`;
// - `bignum.aes`, `bignum.gcm`, `bignum.ccm`, `bignum.camellia`, `bignum.cmac`,
//   `bignum.des`, `bignum.mlkem`, `bignum.mldsa` and `bignum.slhdsa`
//   need no bignum, and are constant time themselves (SLH-DSA's secrets
//   only enter hashes; what it branches on is in the signature).
// What still uses this layer outside it works on public values only:
// RSA signature verification, DSA's domain parameters and verification,
// and the like; scripts/ct_audit.py lists each use and why.

namespace bignum;

import std;
import crypto.bignum.mont;
import crypto.bignum.cpu;

struct BigInt { neg: bool, mag: u32[>..] }

let BASE: u64 = 4294967296;          // 2^32
let MASK32: u64 = 4294967295;

// ---------------------------------------------------------------------------
// Magnitude kernels: little-endian limb slices, results in growable arrays.

fn mag_trim(m: u32[>..]&) {
    while m.len > 0 && m[m.len - 1] == 0 { m.pop(); }
}

fn mag_cmp(a: const u32[:], b: const u32[:]) -> i64 {
    if a.len != b.len { return if a.len < b.len { -1 } else { 1 }; }
    var i = a.len;
    while i > 0 {
        i--;
        if a[i] != b[i] { return if a[i] < b[i] { -1 } else { 1 }; }
    }
    return 0;
}

// r = x + y over x's width (y.len <= x.len == r.len), returns the carry
// out: pairs of limbs as words while y lasts, so one add_carry per two
// limbs, then the carry through x's rest and a copy. The C compiler
// loads and stores each pair as one word; four words to an iteration
// halve the loop's overhead and let it chain the four carries in fewer
// instructions than one word at a time.
fn add_limbs(r: u32[:], x: const u32[:], y: const u32[:]) -> u64 {
    assert(r.len == x.len && y.len <= x.len);
    var c: u64 = 0;
    var i = 0;
    while i + 7 < y.len {
        let x0: u64 = x[i];
        let x1: u64 = x[i + 1];
        let x2: u64 = x[i + 2];
        let x3: u64 = x[i + 3];
        let x4: u64 = x[i + 4];
        let x5: u64 = x[i + 5];
        let x6: u64 = x[i + 6];
        let x7: u64 = x[i + 7];
        let y0: u64 = y[i];
        let y1: u64 = y[i + 1];
        let y2: u64 = y[i + 2];
        let y3: u64 = y[i + 3];
        let y4: u64 = y[i + 4];
        let y5: u64 = y[i + 5];
        let y6: u64 = y[i + 6];
        let y7: u64 = y[i + 7];
        let s0, c0 = cpu::add_carry(x0 | x1 << 32, y0 | y1 << 32, c);
        let s1, c1 = cpu::add_carry(x2 | x3 << 32, y2 | y3 << 32, c0);
        let s2, c2 = cpu::add_carry(x4 | x5 << 32, y4 | y5 << 32, c1);
        let s3, c3 = cpu::add_carry(x6 | x7 << 32, y6 | y7 << 32, c2);
        r[i] = s0 as! u32;
        r[i + 1] = (s0 >> 32) as! u32;
        r[i + 2] = s1 as! u32;
        r[i + 3] = (s1 >> 32) as! u32;
        r[i + 4] = s2 as! u32;
        r[i + 5] = (s2 >> 32) as! u32;
        r[i + 6] = s3 as! u32;
        r[i + 7] = (s3 >> 32) as! u32;
        c = c3;
        i += 8;
    }
    while i + 1 < y.len {
        let xl: u64 = x[i];
        let xh: u64 = x[i + 1];
        let yl: u64 = y[i];
        let yh: u64 = y[i + 1];
        let s, c1 = cpu::add_carry(xl | xh << 32, yl | yh << 32, c);
        r[i] = s as! u32;
        r[i + 1] = (s >> 32) as! u32;
        c = c1;
        i += 2;
    }
    if i < y.len {
        let t = x[i] + (y[i] as u64) + c;
        r[i] = t as! u32;
        c = t >> 32;
        i++;
    }
    while c != 0 && i < x.len {
        let t = x[i] + c;
        r[i] = t as! u32;
        c = t >> 32;
        i++;
    }
    copy_from(r[i..], x[i..]);
    return c;
}

// r = x - y over x's width (y.len <= x.len == r.len), returns the borrow
// out; as add_limbs.
fn sub_limbs(r: u32[:], x: const u32[:], y: const u32[:]) -> u64 {
    assert(r.len == x.len && y.len <= x.len);
    var b: u64 = 0;
    var i = 0;
    while i + 7 < y.len {
        let x0: u64 = x[i];
        let x1: u64 = x[i + 1];
        let x2: u64 = x[i + 2];
        let x3: u64 = x[i + 3];
        let x4: u64 = x[i + 4];
        let x5: u64 = x[i + 5];
        let x6: u64 = x[i + 6];
        let x7: u64 = x[i + 7];
        let y0: u64 = y[i];
        let y1: u64 = y[i + 1];
        let y2: u64 = y[i + 2];
        let y3: u64 = y[i + 3];
        let y4: u64 = y[i + 4];
        let y5: u64 = y[i + 5];
        let y6: u64 = y[i + 6];
        let y7: u64 = y[i + 7];
        let d0, b0 = cpu::sub_borrow(x0 | x1 << 32, y0 | y1 << 32, b);
        let d1, b1 = cpu::sub_borrow(x2 | x3 << 32, y2 | y3 << 32, b0);
        let d2, b2 = cpu::sub_borrow(x4 | x5 << 32, y4 | y5 << 32, b1);
        let d3, b3 = cpu::sub_borrow(x6 | x7 << 32, y6 | y7 << 32, b2);
        r[i] = d0 as! u32;
        r[i + 1] = (d0 >> 32) as! u32;
        r[i + 2] = d1 as! u32;
        r[i + 3] = (d1 >> 32) as! u32;
        r[i + 4] = d2 as! u32;
        r[i + 5] = (d2 >> 32) as! u32;
        r[i + 6] = d3 as! u32;
        r[i + 7] = (d3 >> 32) as! u32;
        b = b3;
        i += 8;
    }
    while i + 1 < y.len {
        let xl: u64 = x[i];
        let xh: u64 = x[i + 1];
        let yl: u64 = y[i];
        let yh: u64 = y[i + 1];
        let d, b1 = cpu::sub_borrow(xl | xh << 32, yl | yh << 32, b);
        r[i] = d as! u32;
        r[i + 1] = (d >> 32) as! u32;
        b = b1;
        i += 2;
    }
    if i < y.len {
        let xi: u64 = x[i];
        let t = xi - y[i] - b;                 // wraps below zero
        r[i] = t as! u32;
        b = t >> 63;
        i++;
    }
    while b != 0 && i < x.len {
        let xi: u64 = x[i];
        let t = xi - b;
        r[i] = t as! u32;
        b = t >> 63;
        i++;
    }
    copy_from(r[i..], x[i..]);
    return b;
}

// out = a + b
fn mag_add(out: u32[>..]&, a: const u32[:], b: const u32[:]) {
    let x = if a.len >= b.len { a } else { b };
    let y = if a.len >= b.len { b } else { a };
    out.clear();
    out.resize(x.len + 1, 0);
    let c = add_limbs(out[..x.len], x, y);
    if c == 0 { out.pop(); } else { out[x.len] = c as! u32; }
}

// out = a - b, for a >= b
fn mag_sub(out: u32[>..]&, a: const u32[:], b: const u32[:]) {
    out.clear();
    out.resize(a.len, 0);
    sub_limbs(out, a, b);
    mag_trim(out);
}

// r += a over the whole width of r (a.len <= r.len); returns the carry out.
fn add_into(r: u32[:], a: const u32[:]) -> u64 {
    var carry: u64 = 0;
    for i in r.len {
        if i >= a.len && carry == 0 { break; }
        let ai: u64 = if i < a.len { a[i] } else { 0 };
        let t = r[i] + ai + carry;
        r[i] = t as! u32;
        carry = t >> 32;
    }
    return carry;
}

// r -= a over the whole width of r (a.len <= r.len); returns the borrow out.
fn sub_into(r: u32[:], a: const u32[:]) -> u64 {
    var borrow: u64 = 0;
    for i in r.len {
        if i >= a.len && borrow == 0 { break; }
        let ri: u64 = r[i];
        let ai: u64 = if i < a.len { a[i] } else { 0 };
        let t = ri - ai - borrow;
        r[i] = t as! u32;
        borrow = t >> 63;
    }
    return borrow;
}

// out = a * a, on words.
fn mag_sqr(out: u32[>..]&, a: const u32[:]) {
    out.clear();
    if a.len == 0 { return; }
    let n = (a.len + 1) / 2;
    var w: u64[>..<] = [];
    w.resize(3 * n, 0);
    pack(w[..n], a);
    w_sqr_kara(w[n..], w[..n], w);
    unpack(out, w[n..]);
}

// out = a * b, on words.
fn mag_mul(out: u32[>..]&, a: const u32[:], b: const u32[:]) {
    out.clear();
    if a.len == 0 || b.len == 0 { return; }
    let x = if a.len >= b.len { a } else { b };
    let y = if a.len >= b.len { b } else { a };
    let nx = (x.len + 1) / 2;
    let ny = (y.len + 1) / 2;
    var w: u64[>..<] = [];
    w.resize(2 * (nx + ny), 0);
    pack(w[..nx], x);
    pack(w[nx..nx + ny], y);
    w_mul_kara(w[nx + ny..], w[..nx], w[nx..nx + ny], w);
    unpack(out, w[nx + ny..]);
}

// m = m * f + a, in place.
fn mag_mul_add_small(m: u32[>..]&, f: u32, a: u32) {
    var carry: u64 = a;
    for &limb in m {
        let t = limb * (f as u64) + carry;
        limb = t as! u32;
        carry = t >> 32;
    }
    if carry > 0 { m.push(carry as! u32); }
}

// q = a / d, returning a % d.
fn mag_divmod_small(q: u32[>..]&, a: const u32[:], d: u32) -> u32 {
    assert(d != 0);
    q.clear();
    q.resize(a.len, 0);
    var rem: u64 = 0;
    var i = a.len;
    while i > 0 {
        i--;
        let cur = rem << 32 | a[i];
        q[i] = (cur / d) as! u32;
        rem = cur % d;
    }
    mag_trim(q);
    return rem as! u32;
}

// m = m / d in place, returning the remainder.
fn mag_div_small_in(m: u32[>..]&, d: u32) -> u32 {
    assert(d != 0);
    var rem: u64 = 0;
    var i = m.len;
    while i > 0 {
        i--;
        let cur = rem << 32 | m[i];
        m[i] = (cur / d) as! u32;
        rem = cur % d;
    }
    mag_trim(m);
    return rem as! u32;
}

// q = a / b, r = a % b, for b != 0, on words: one div_2by1 per word for a
// one-word divisor, else Knuth's Algorithm D (TAOCP 4.3.1) on the
// normalized operands (w_div_knuth).
fn mag_divmod(q: u32[>..]&, r: u32[>..]&, a: const u32[:], b: const u32[:]) {
    assert(b.len > 0);
    q.clear();
    r.clear();
    if mag_cmp(a, b) < 0 {
        r.append(a);
        return;
    }
    let na = (a.len + 1) / 2;
    let nb = (b.len + 1) / 2;
    // u: a and a word above it; d: b; the quotient's na - nb + 1 words.
    var w: u64[>..<] = [];
    w.resize(2 * na + 2, 0);
    let u = w[..na + 1];
    let d = w[na + 1..na + 1 + nb];
    let qw = w[na + 1 + nb..];
    pack(u[..na], a);
    pack(d, b);
    if nb == 1 {
        let rw = w_div_1(qw, u[..na], d[0]);
        unpack(q, qw);
        r.push(rw as! u32);
        r.push((rw >> 32) as! u32);
        mag_trim(r);
        return;
    }
    let s = clz(d[nb - 1]);
    w_shl_in(d, s);
    w_shl_in(u, s);
    w_div_knuth(qw, u, d);
    w_shr_in(u[..nb], s);
    unpack(q, qw);
    unpack(r, u[..nb]);
}

// r = a << s for 0 < s < 32, r.len == a.len + 1. Each limb of r depends
// on two of a, not on a carry, so the C compiler vectorizes the loop.
fn shl_limbs(r: u32[:], a: const u32[:], s: i64) {
    assert(r.len == a.len + 1 && a.len > 0);
    let up = r[1..a.len];
    let lo = a[..a.len - 1];
    let hi = a[1..];
    assert(up.len == lo.len && hi.len == lo.len);
    for i in lo.len { up[i] = hi[i] << s | lo[i] >> (32 - s); }
    r[0] = a[0] << s;
    r[a.len] = a[a.len - 1] >> (32 - s);
}

// r = a >> s for 0 < s < 32, r.len == a.len; as shl_limbs.
fn shr_limbs(r: u32[:], a: const u32[:], s: i64) {
    assert(r.len == a.len && a.len > 0);
    let lo = a[..a.len - 1];
    let hi = a[1..];
    assert(r.len > lo.len && hi.len == lo.len);
    for i in lo.len { r[i] = lo[i] >> s | hi[i] << (32 - s); }
    r[a.len - 1] = a[a.len - 1] >> s;
}

// out = a << bits
fn mag_shl(out: u32[>..]&, a: const u32[:], bits: i64) {
    out.clear();
    if a.len == 0 { return; }
    let limbs = bits / 32;
    let s = bits % 32;
    out.resize(limbs + a.len + 1, 0);
    if s == 0 {
        copy_from(out[limbs..limbs + a.len], a);
    } else {
        shl_limbs(out[limbs..], a, s);
    }
    if out[out.len - 1] == 0 { out.pop(); }
}

// out = a >> bits
fn mag_shr(out: u32[>..]&, a: const u32[:], bits: i64) {
    out.clear();
    let limbs = bits / 32;
    let s = bits % 32;
    if limbs >= a.len { return; }
    let src = a[limbs..];
    out.resize(src.len, 0);
    if s == 0 { copy_from(out, src); } else { shr_limbs(out, src, s); }
    mag_trim(out);
}

// ---------------------------------------------------------------------------
// Word kernels: the multiplication and division on 64-bit words, two limbs
// to a word, each product of two words 128 bits wide (cpu::mul_wide) and
// the carries from add_carry and sub_borrow: a quarter of the 32-bit
// limbs' word products. The magnitudes stay u32 limbs, which the other
// modules read; the operands are paired into words on the data stack on
// the way in and split on the way out, a linear cost.

let WORD_MAX: u64 = 18446744073709551615;

// Below this many words in the shorter operand (the operand, for a square),
// schoolbook multiplication beats Karatsuba (see examples/bench.goose).
let KARA_WORDS: i64 = 32;
let KARA_SQR_WORDS: i64 = 80;

// w = m's limbs paired into words, w.len == (m.len + 1) / 2 (an odd count
// leaves the top word half full).
fn pack(w: u64[:], m: const u32[:]) {
    let h = m.len / 2;
    assert(w.len == (m.len + 1) / 2);
    for i in h {
        let lo: u64 = m[2 * i];
        let hi: u64 = m[2 * i + 1];
        w[i] = lo | hi << 32;
    }
    if h < w.len { w[h] = m[m.len - 1]; }
}

// out = the value of the words w.
fn unpack(out: u32[>..]&, w: const u64[:]) {
    out.clear();
    out.resize(2 * w.len, 0);
    for i in w.len {
        out[2 * i] = w[i] as! u32;
        out[2 * i + 1] = (w[i] >> 32) as! u32;
    }
    mag_trim(out);
}

// r = a b for one word b, r.len == a.len; returns the carry word.
fn w_mul_1(r: u64[:], a: const u64[:], b: u64) -> u64 {
    assert(r.len == a.len);
    var c: u64 = 0;
    for j in a.len {
        let ph, pl = cpu::mul_wide(a[j], b);
        let s, c1 = cpu::add_carry(pl, c, 0);
        r[j] = s;
        c = ph + c1;
    }
    return c;
}

// r += a b for one word b, r.len == a.len; returns the carry word.
fn w_addmul_1(r: u64[:], a: const u64[:], b: u64) -> u64 {
    assert(r.len == a.len);
    var c: u64 = 0;
    for j in a.len {
        let ph, pl = cpu::mul_wide(a[j], b);
        let s1, c1 = cpu::add_carry(pl, r[j], 0);
        let s2, c2 = cpu::add_carry(s1, c, 0);
        r[j] = s2;
        c = ph + c1 + c2;
    }
    return c;
}

// r -= a b for one word b, r.len == a.len; returns the word borrowed out
// (below 2^64, as a b < 2^64 B^a.len). The product's carry and the
// subtraction's borrow are separate chains, each one addition long per
// word, and meet at the end. Two words a pass: within a pass each chain
// stays in the flags (adcs, sbcs; adc, sbb), and is turned into a value
// once per two words rather than at every word.
fn w_submul_1(r: u64[:], a: const u64[:], b: u64) -> u64 {
    assert(r.len == a.len);
    let n = a.len;
    var c: u64 = 0;
    var br: u64 = 0;
    var j = 0;
    while j + 1 < n {
        let h0, l0 = cpu::mul_wide(a[j], b);
        let h1, l1 = cpu::mul_wide(a[j + 1], b);
        let s0, k0 = cpu::add_carry(l0, c, 0);
        let s1, k1 = cpu::add_carry(l1, h0, k0);
        c = h1 + k1;
        let d0, b0 = cpu::sub_borrow(r[j], s0, br);
        let d1, b1 = cpu::sub_borrow(r[j + 1], s1, b0);
        r[j] = d0;
        r[j + 1] = d1;
        br = b1;
        j += 2;
    }
    if j < n {
        let ph, pl = cpu::mul_wide(a[j], b);
        let s, c1 = cpu::add_carry(pl, c, 0);
        c = ph + c1;
        let d, b1 = cpu::sub_borrow(r[j], s, br);
        r[j] = d;
        br = b1;
    }
    return c + br;
}

// r += a over r's width (a.len <= r.len); returns the carry out.
fn w_add_into(r: u64[:], a: const u64[:]) -> u64 {
    assert(a.len <= r.len);
    var c: u64 = 0;
    for i in a.len {
        let s, c1 = cpu::add_carry(r[i], a[i], c);
        r[i] = s;
        c = c1;
    }
    var i = a.len;
    while c != 0 && i < r.len {
        let s = r[i] + 1;
        r[i] = s;
        if s != 0 { c = 0; }
        i++;
    }
    return c;
}

// r -= a over r's width (a.len <= r.len); returns the borrow out.
fn w_sub_into(r: u64[:], a: const u64[:]) -> u64 {
    assert(a.len <= r.len);
    var b: u64 = 0;
    for i in a.len {
        let d, b1 = cpu::sub_borrow(r[i], a[i], b);
        r[i] = d;
        b = b1;
    }
    var i = a.len;
    while b != 0 && i < r.len {
        let d = r[i];
        r[i] = d - 1;
        if d != 0 { b = 0; }
        i++;
    }
    return b;
}

// r[..a.len] += a (b0 + b1 B) + c, a.len > 0, the sum's two words above
// written to r[a.len] (r.len == a.len + 1, not read) and returned: two
// rows at once, the second a word behind the first. Each row's carry is its own
// chain, two additions long per word, so the two run side by side where
// one row at a time waits on its carry at every word.
fn w_addmul_2(r: u64[:], a: const u64[:], b0: u64, b1: u64, c: u64) -> u64 {
    let n = a.len;
    assert(n > 0 && r.len == n + 1);
    let lo = a[..n - 1];
    let hi = a[1..];
    let rr = r[1..n];
    assert(hi.len == lo.len && rr.len == lo.len);
    let ph, pl = cpu::mul_wide(a[0], b0);
    let s1, k1 = cpu::add_carry(r[0], pl, 0);
    let s2, k2 = cpu::add_carry(s1, c, 0);
    r[0] = s2;
    var c0 = ph + k1 + k2;              // row 0's carry into r[j + 1]
    var c1: u64 = 0;                    // row 1's
    for j in lo.len {
        let h0, l0 = cpu::mul_wide(hi[j], b0);
        let h1, l1 = cpu::mul_wide(lo[j], b1);
        let s1, k1 = cpu::add_carry(rr[j], l0, 0);
        let s2, k2 = cpu::add_carry(s1, c0, 0);
        c0 = h0 + k1 + k2;
        let t1, m1 = cpu::add_carry(s2, l1, 0);
        let t2, m2 = cpu::add_carry(t1, c1, 0);
        c1 = h1 + m1 + m2;
        rr[j] = t2;
    }
    let h1, l1 = cpu::mul_wide(a[n - 1], b1);
    let t1, m1 = cpu::add_carry(c0, l1, 0);
    let t2, m2 = cpu::add_carry(t1, c1, 0);
    r[n] = t2;
    return h1 + m1 + m2;
}

// r = a b, r.len == a.len + b.len, a.len >= b.len > 0: rows of a by the
// words of b, the first a plain product, then two at a time.
fn w_mul_school(r: u64[:], a: const u64[:], b: const u64[:]) {
    let n = a.len;
    assert(r.len == n + b.len && b.len > 0);
    r[n] = w_mul_1(r[..n], a, b[0]);
    var i = 1;
    while i + 1 < b.len {
        r[i + n + 1] = w_addmul_2(r[i..i + n + 1], a, b[i], b[i + 1], 0);
        i += 2;
    }
    if i < b.len { r[i + n] = w_addmul_1(r[i..i + n], a, b[i]); }
}

// r = a^2, r.len == 2 a.len > 0: each cross product a[i] a[j] (i < j)
// once, then one pass that doubles them and adds the squares a[i]^2 on the
// diagonal. About half the word products of w_mul_school.
fn w_sqr_school(r: u64[:], a: const u64[:]) {
    let n = a.len;
    assert(n > 0 && r.len == 2 * n);
    r[0] = 0;
    r[2 * n - 1] = 0;
    if n > 1 {
        r[n] = w_mul_1(r[1..n], a[1..], a[0]);
        // Rows i and i + 1 together: a[i + 1] a[i] alone, then a[i + 2..]
        // by both.
        var i = 1;
        while i + 2 < n {
            let ph, pl = cpu::mul_wide(a[i + 1], a[i]);
            let s, k = cpu::add_carry(r[2 * i + 1], pl, 0);
            r[2 * i + 1] = s;
            r[i + n + 1] = w_addmul_2(r[2 * i + 2..i + n + 1], a[i + 2..], a[i], a[i + 1], ph + k);
            i += 2;
        }
        if i + 1 < n { r[i + n] = w_addmul_1(r[2 * i + 1..i + n], a[i + 1..], a[i]); }
    }
    var top: u64 = 0;
    var c: u64 = 0;
    for i in n {
        let d = r[2 * i..2 * i + 2];
        let lo = d[0];
        let hi = d[1];
        let ph, pl = cpu::mul_wide(a[i], a[i]);
        let s1, c1 = cpu::add_carry(lo << 1 | top, pl, c);
        let s2, c2 = cpu::add_carry(hi << 1 | lo >> 63, ph, c1);
        d[0] = s1;
        d[1] = s2;
        top = hi >> 63;
        c = c2;
    }
}

// r = a b, r.len == a.len + b.len, a.len >= b.len > 0, by Karatsuba's
// method down to the schoolbook. Temporaries live on `scratch`, which each
// activation leaves as it found it.
recursive fn w_mul_kara(r: u64[:], a: const u64[:], b: const u64[:], scratch: u64[>..<]&) {
    if b.len < KARA_WORDS { w_mul_school(r, a, b); return; }
    let mark = scratch.len;
    if 2 * b.len <= a.len {
        // Unbalanced: a in chunks of b's length, each product added in.
        for &x in r { x = 0; }
        for i in 2 * b.len { scratch.push(0); }
        let t = scratch[mark..];
        var off = 0;
        while off < a.len {
            let n = ::min(b.len, a.len - off);
            let tt = t[..n + b.len];
            if n >= b.len { w_mul_kara(tt, a[off..off + n], b, scratch); }
            else { w_mul_kara(tt, b, a[off..off + n], scratch); }
            w_add_into(r[off..], tt);
            off += n;
        }
        scratch.resize(mark);
        return;
    }
    // a = a1 * B^h + a0, b = b1 * B^h + b0, with b.len > h.
    let h = a.len / 2;
    let a0 = a[..h];
    let a1 = a[h..];
    let b0 = b[..h];
    let b1 = b[h..];
    w_mul_kara(r[..2 * h], a0, b0, scratch);             // z0
    w_mul_kara(r[2 * h..], a1, b1, scratch);             // z2
    let la = a1.len + 1;
    let lb = ::max(h, b1.len) + 1;
    for i in 2 * (la + lb) { scratch.push(0); }
    let sa = scratch[mark..mark + la];
    let sb = scratch[mark + la..mark + la + lb];
    let t = scratch[mark + la + lb..];
    copy_from(sa[..a1.len], a1);
    w_add_into(sa, a0);
    copy_from(sb[..b1.len], b1);
    w_add_into(sb, b0);
    w_mul_kara(t, sa, sb, scratch);                      // (a0 + a1)(b0 + b1)
    w_sub_into(t, r[..2 * h]);
    w_sub_into(t, r[2 * h..]);                           // z1, which fits r[h..]
    let room = r.len - h;
    w_add_into(r[h..], t[..::min(t.len, room)]);
    scratch.resize(mark);
}

// r = a^2, r.len == 2 a.len, by Karatsuba's identity for squares:
// (a1 B^h + a0)^2 = z2 B^2h + ((a0 + a1)^2 - z0 - z2) B^h + z0, with three
// half-size squarings.
recursive fn w_sqr_kara(r: u64[:], a: const u64[:], scratch: u64[>..<]&) {
    if a.len < KARA_SQR_WORDS { w_sqr_school(r, a); return; }
    let mark = scratch.len;
    let h = a.len / 2;
    let a0 = a[..h];
    let a1 = a[h..];
    w_sqr_kara(r[..2 * h], a0, scratch);                 // z0
    w_sqr_kara(r[2 * h..], a1, scratch);                 // z2
    let la = a1.len + 1;
    for i in 3 * la { scratch.push(0); }
    let sa = scratch[mark..mark + la];
    let t = scratch[mark + la..];
    copy_from(sa[..a1.len], a1);
    w_add_into(sa, a0);
    w_sqr_kara(t, sa, scratch);                          // (a0 + a1)^2
    w_sub_into(t, r[..2 * h]);
    w_sub_into(t, r[2 * h..]);                           // z1, which fits r[h..]
    let room = r.len - h;
    w_add_into(r[h..], t[..::min(t.len, room)]);
    scratch.resize(mark);
}

// r = a b on limbs, r.len == a.len + b.len, a.len >= b.len > 0, through
// words: for callers that hold limb slices (text conversion, modpow).
fn mul_limbs(r: u32[:], a: const u32[:], b: const u32[:]) {
    let na = (a.len + 1) / 2;
    let nb = (b.len + 1) / 2;
    var w: u64[>..<] = [];
    w.resize(2 * (na + nb), 0);
    pack(w[..na], a);
    pack(w[na..na + nb], b);
    let p = w[na + nb..];
    w_mul_kara(p, w[..na], w[na..na + nb], w);
    // The top limb of an odd count is zero.
    for i in r.len { r[i] = (p[i / 2] >> (32 * (i % 2))) as! u32; }
}

// floor((u1 2^64 + u0) / d) for a normalized d (top bit set) and u1 < d:
// Hacker's Delight's divlu, two 64-by-32-bit steps on the hardware's
// division. Only for reciprocals, once per division.
fn div_words(u1: u64, u0: u64, d: u64) -> u64 {
    let d1 = d >> 32;
    let d0 = d & MASK32;
    let n1 = u0 >> 32;
    let n0 = u0 & MASK32;
    var q1 = u1 / d1;
    var rh = u1 - q1 * d1;
    while q1 >= BASE || q1 * d0 > (rh << 32 | n1) {
        q1--;
        rh += d1;
        if rh >= BASE { break; }
    }
    let u21 = (u1 << 32 | n1) - q1 * d;           // mod 2^64, below d
    var q0 = u21 / d1;
    rh = u21 - q0 * d1;
    while q0 >= BASE || q0 * d0 > (rh << 32 | n0) {
        q0--;
        rh += d1;
        if rh >= BASE { break; }
    }
    return q1 << 32 | q0;
}

// floor((2^128 - 1) / d) - 2^64 for a normalized d: the reciprocal that
// turns a division by d into two multiplications (Möller and Granlund,
// *Improved division by invariant integers*, IEEE TC 2011).
fn recip_word(d: u64) -> u64 { div_words(~d, WORD_MAX, d) }

// floor((2^192 - 1) / (d1 2^64 + d0)) - 2^64 for a normalized d1: Möller
// and Granlund's Algorithm 6, from d1's reciprocal.
fn recip_3by2(d1: u64, d0: u64) -> u64 {
    var v = recip_word(d1);
    var p = d1 * v + d0;
    if p < d0 {
        v--;
        if p >= d1 { v--; p -= d1; }
        p -= d1;
    }
    let t1, t0 = cpu::mul_wide(v, d0);
    p += t1;
    if p < t1 {
        v--;
        if p > d1 || (p == d1 && t0 >= d0) { v--; }
    }
    return v;
}

// u1 2^64 + u0 divided by a normalized d with reciprocal v, u1 < d: the
// quotient and remainder (Möller and Granlund, Algorithm 4).
fn div_2by1(u1: u64, u0: u64, d: u64, v: u64) -> u64, u64 {
    let ph, pl = cpu::mul_wide(v, u1);
    let q0, c = cpu::add_carry(pl, u0, 0);
    var q = ph + u1 + c + 1;
    var r = u0 - q * d;
    if r > q0 { q--; r += d; }
    if r >= d { q++; r -= d; }
    return q, r;
}

// (u2 u1 u0) divided by (d1 d0), d1 normalized, v = recip_3by2(d1, d0) and
// (u2 u1) < (d1 d0): the quotient word and the two-word remainder (Möller
// and Granlund, Algorithm 5). Exact, where Knuth's estimate from two words
// over one may be two too large.
fn div_3by2(u2: u64, u1: u64, u0: u64, d1: u64, d0: u64, v: u64) -> u64, u64, u64 {
    let ph, pl = cpu::mul_wide(v, u2);
    let q0, c = cpu::add_carry(pl, u1, 0);
    var q = ph + u2 + c;
    let t1, t0 = cpu::mul_wide(d0, q);
    // (r1 r0) = (u1 - q d1, u0) - (t1 t0) - (d1 d0), mod 2^128
    let x0, b0 = cpu::sub_borrow(u0, t0, 0);
    let x1, b1 = cpu::sub_borrow(u1 - q * d1, t1, b0);
    var r0, b2 = cpu::sub_borrow(x0, d0, 0);
    var r1, b3 = cpu::sub_borrow(x1, d1, b2);
    q++;
    if r1 >= q0 {
        q--;
        let s0, k = cpu::add_carry(r0, d0, 0);
        r0 = s0;
        r1 = r1 + d1 + k;
    }
    if r1 > d1 || (r1 == d1 && r0 >= d0) {
        q++;
        let s0, k = cpu::sub_borrow(r0, d0, 0);
        r0 = s0;
        r1 = r1 - d1 - k;
    }
    return q, r1, r0;
}

// x <<= s in place, 0 <= s < 64; the bits shifted out are lost.
fn w_shl_in(x: u64[:], s: i64) {
    if s == 0 || x.len == 0 { return; }
    var i = x.len - 1;
    while i > 0 {
        x[i] = x[i] << s | x[i - 1] >> (64 - s);
        i--;
    }
    x[0] = x[0] << s;
}

// x >>= s in place, 0 <= s < 64.
fn w_shr_in(x: u64[:], s: i64) {
    if s == 0 || x.len == 0 { return; }
    for i in x.len - 1 { x[i] = x[i] >> s | x[i + 1] << (64 - s); }
    x[x.len - 1] = x[x.len - 1] >> s;
}

// q = u / d for one word d > 0, returning the remainder: d normalized by s
// bits and u shifted as it is read, one div_2by1 per word.
fn w_div_1(q: u64[:], u: const u64[:], d: u64) -> u64 {
    assert(q.len == u.len && u.len > 0);
    let s = clz(d);
    let dn = d << s;
    let v = recip_word(dn);
    var r: u64 = if s == 0 { 0 } else { u[u.len - 1] >> (64 - s) };
    var i = u.len;
    while i > 0 {
        i--;
        var x = u[i] << s;
        if s > 0 && i > 0 { x = x | u[i - 1] >> (64 - s); }
        let qi, ri = div_2by1(r, x, dn, v);
        q[i] = qi;
        r = ri;
    }
    return r >> s;
}

// q = u / d and u = u % d in place (the remainder in u[..d.len]), for d
// normalized, d.len >= 2, u.len == q.len + d.len and u's top word below
// d's: Knuth's Algorithm D on words. Each quotient word is div_3by2's on
// u's top three words, exact for those or one too large, and the
// multiply-subtract covers only d's other words, its borrow taken from
// div_3by2's remainder (GMP's sbpi1_div_qr).
fn w_div_knuth(q: u64[:], u: u64[:], d: const u64[:]) {
    let n = d.len;
    assert(n >= 2 && u.len == q.len + n);
    let d1 = d[n - 1];
    let d0 = d[n - 2];
    let v = recip_3by2(d1, d0);
    let dlo = d[..n - 2];
    var jj = q.len;
    while jj > 0 {
        jj--;
        let w = u[jj..jj + n + 1];
        assert(w.len == n + 1);
        let u2 = w[n];
        let u1 = w[n - 1];
        if u2 == d1 && u1 == d0 {
            // (u2 u1) == (d1 d0): the quotient word is 2^64 - 1, exactly.
            w_submul_1(w[..n], d, WORD_MAX);
            q[jj] = WORD_MAX;
            continue;
        }
        var qh, r1, r0 = div_3by2(u2, u1, w[n - 2], d1, d0, v);
        let c = w_submul_1(w[..n - 2], dlo, qh);
        let s0, b0 = cpu::sub_borrow(r0, c, 0);
        let s1, b1 = cpu::sub_borrow(r1, b0, 0);
        w[n - 2] = s0;
        w[n - 1] = s1;
        if b1 != 0 {
            // qh was one too large: add d back (the carry out cancels).
            qh--;
            w_add_into(w[..n], d);
        }
        q[jj] = qh;
    }
}

// ---------------------------------------------------------------------------
// Construction and conversion.

fn zero() -> BigInt { BigInt { neg: false, mag: [] } }

fn one() -> BigInt { big(1) }

fn from_u64(v: u64) -> BigInt {
    var r = BigInt { neg: false, mag: [] };
    var x = v;
    while x > 0 { r.mag.push(x as! u32); x = x >> 32; }
    return r;
}

fn big(v: i64) -> BigInt {
    var r = BigInt { neg: v < 0, mag: [] };
    var x: u64 = if v < 0 { 0 - (v as! u64) } else { v as! u64 };
    while x > 0 { r.mag.push(x as! u32); x = x >> 32; }
    return r;
}

// The value of little-endian u32 limbs, as any array of them.
fn big_of(xs) -> BigInt {
    var r = zero();
    for x in xs { r.mag.push(x); }
    mag_trim(r.mag);
    return r;
}

// The value as an i64, and whether it fits.
fn to_i64(a) -> i64, bool {
    if a.mag.len > 2 { return 0, false; }
    var m: u64 = 0;
    if a.mag.len > 0 { m = a.mag[0]; }
    if a.mag.len > 1 { m = m | (a.mag[1] as u64) << 32; }
    if a.neg {
        if m > 9223372036854775808 { return 0, false; }
        return (0 - m) as! i64, true;
    }
    if m > 9223372036854775807 { return 0, false; }
    return m as! i64, true;
}

// The value as a u64, and whether it fits.
fn to_u64(a) -> u64, bool {
    if a.neg || a.mag.len > 2 { return 0, false; }
    var m: u64 = 0;
    if a.mag.len > 0 { m = a.mag[0]; }
    if a.mag.len > 1 { m = m | (a.mag[1] as u64) << 32; }
    return m, true;
}

// The nearest f64, give or take rounding in the low limbs.
fn to_f64(a) -> f64 {
    var r = 0.0;
    var i = a.mag.len;
    while i > 0 { i--; r = r * 4294967296.0 + a.mag[i]; }
    return if a.neg { -r } else { r };
}

fn is_zero(a) -> bool { a.mag.len == 0 }
fn is_neg(a) -> bool { a.neg }
fn is_odd(a) -> bool { a.mag.len > 0 && a.mag[0] & 1 != 0 }
fn is_even(a) -> bool { !is_odd(a) }

// -1, 0 or 1.
fn sign(a) -> i64 { if a.mag.len == 0 { 0 } else if a.neg { -1 } else { 1 } }

fn neg(a) -> BigInt {
    var r = copy(a);
    r.neg = !a.neg && a.mag.len > 0;
    return r;
}

fn abs(a) -> BigInt {
    var r = copy(a);
    r.neg = false;
    return r;
}

// ---------------------------------------------------------------------------
// Comparison.

fn cmp(a, b) -> i64 {
    if a.neg != b.neg { return if a.neg { -1 } else { 1 }; }
    let c = mag_cmp(a.mag, b.mag);
    return if a.neg { -c } else { c };
}

fn eq(a, b) -> bool { a.neg == b.neg && a.mag == b.mag }
fn ne(a, b) -> bool { !eq(a, b) }
fn lt(a, b) -> bool { cmp(a, b) < 0 }
fn le(a, b) -> bool { cmp(a, b) <= 0 }
fn gt(a, b) -> bool { cmp(a, b) > 0 }
fn ge(a, b) -> bool { cmp(a, b) >= 0 }

// Compares with a machine integer.
fn cmp_i64(a, v: i64) -> i64 {
    let b = big(v);
    return cmp(a, b);
}

// ---------------------------------------------------------------------------
// Arithmetic.

// r = (an ? -a : a) + (bn ? -b : b)
fn add_signed(r: BigInt&, a: const u32[:], an: bool, b: const u32[:], bn: bool) {
    if an == bn {
        mag_add(r.mag, a, b);
        r.neg = an;
    } else if mag_cmp(a, b) >= 0 {
        mag_sub(r.mag, a, b);
        r.neg = an;
    } else {
        mag_sub(r.mag, b, a);
        r.neg = bn;
    }
    if r.mag.len == 0 { r.neg = false; }
}

fn add(a, b) -> BigInt {
    var r = zero();
    add_signed(r, a.mag, a.neg, b.mag, b.neg);
    return r;
}

fn sub(a, b) -> BigInt {
    var r = zero();
    add_signed(r, a.mag, a.neg, b.mag, !b.neg);
    return r;
}

// Equal magnitudes (mul(x, x), or two equal values) take the squaring,
// found by a comparison that usually stops at the first limb.
fn mul(a, b) -> BigInt {
    var r = zero();
    if a.mag == b.mag { mag_sqr(r.mag, a.mag); } else { mag_mul(r.mag, a.mag, b.mag); }
    r.neg = r.mag.len > 0 && a.neg != b.neg;
    return r;
}

fn sqr(a) -> BigInt {
    var r = zero();
    mag_sqr(r.mag, a.mag);
    return r;
}

// Truncating division: the quotient rounds toward zero and the remainder
// has the dividend's sign, as in C. Aborts when b is zero.
fn divmod(a, b) -> BigInt, BigInt {
    assert(b.mag.len > 0);
    var q = zero();
    var r = zero();
    mag_divmod(q.mag, r.mag, a.mag, b.mag);
    q.neg = q.mag.len > 0 && a.neg != b.neg;
    r.neg = r.mag.len > 0 && a.neg;
    return q, r;
}

fn div(a, b) -> BigInt {
    assert(b.mag.len > 0);
    var q = zero();
    var r: u32[>..] = [];
    mag_divmod(q.mag, r, a.mag, b.mag);
    q.neg = q.mag.len > 0 && a.neg != b.neg;
    return q;
}

fn rem(a, b) -> BigInt {
    assert(b.mag.len > 0);
    var q: u32[>..] = [];
    var r = zero();
    mag_divmod(q, r.mag, a.mag, b.mag);
    r.neg = r.mag.len > 0 && a.neg;
    return r;
}

// Floor division: the quotient rounds down and the remainder has the
// divisor's sign, as in Python. Aborts when b is zero.
fn divmod_floor(a, b) -> BigInt, BigInt {
    var q, r = divmod(a, b);
    if r.mag.len > 0 && r.neg != b.neg {
        add_i64_to(q, -1);
        add_to(r, b);
    }
    return q, r;
}

fn div_floor(a, b) -> BigInt {
    var q, r = divmod(a, b);
    if r.mag.len > 0 && r.neg != b.neg { add_i64_to(q, -1); }
    return q;
}

// a mod b with the divisor's sign: in [0, b) for b > 0.
fn mod_floor(a, b) -> BigInt {
    var r = rem(a, b);
    if r.mag.len > 0 && r.neg != b.neg { add_to(r, b); }
    return r;
}

// ---------------------------------------------------------------------------
// In-place arithmetic: x is a variable, updated without a fresh result.

// x = x + (bn ? -b : b)
fn add_signed_to(x: BigInt&, b: const u32[:], bn: bool) {
    if x.neg == bn || x.mag.len == 0 {
        if x.mag.len == 0 { x.neg = bn; }
        while x.mag.len < b.len { x.mag.push(0); }
        let c = add_into(x.mag, b);
        if c > 0 { x.mag.push(c as! u32); }
    } else if mag_cmp(x.mag, b) >= 0 {
        sub_into(x.mag, b);
        mag_trim(x.mag);
    } else {
        // |x| < |b|: x = b - x, limb by limb in place.
        while x.mag.len < b.len { x.mag.push(0); }
        var borrow: u64 = 0;
        for i in b.len {
            let bi: u64 = b[i];
            let t = bi - x.mag[i] - borrow;
            x.mag[i] = t as! u32;
            borrow = t >> 63;
        }
        mag_trim(x.mag);
        x.neg = bn;
    }
    if x.mag.len == 0 { x.neg = false; }
}

// x += y
fn add_to(x: BigInt&, y) {
    if y.mag.len == 0 { return; }
    let t = copy(y.mag);        // y may be x itself
    add_signed_to(x, t, y.neg);
}

// x -= y
fn sub_from(x: BigInt&, y) {
    if y.mag.len == 0 { return; }
    let t = copy(y.mag);
    add_signed_to(x, t, !y.neg);
}

// x += v
fn add_i64_to(x: BigInt&, v: i64) {
    let t = big(v);
    add_signed_to(x, t.mag, t.neg);
}

// x *= y
fn mul_to(x: BigInt&, y) {
    let p = mul(x, y);
    x.mag = copy(p.mag);
    x.neg = p.neg;
}

// x = x * f + a, for x >= 0: the inner step of factorials and parsing.
fn mul_add_small_to(x: BigInt&, f: u32, a: u32) {
    assert(!x.neg);
    mag_mul_add_small(x.mag, f, a);
}

// x /= d (truncating), returning |x| % d.
fn div_small_to(x: BigInt&, d: u32) -> u32 {
    let r = mag_div_small_in(x.mag, d);
    if x.mag.len == 0 { x.neg = false; }
    return r;
}

// ---------------------------------------------------------------------------
// Bits. Shifts and the bitwise operators treat negative numbers as
// infinite two's complement, as Python does: shr rounds down and
// bit_and(-1, x) == x.

// The number of bits in |a|; 0 for zero.
fn bit_len(a) -> i64 {
    if a.mag.len == 0 { return 0; }
    return (a.mag.len - 1) * 32 + 64 - clz(a.mag[a.mag.len - 1]);
}

fn shl(a, n: i64) -> BigInt {
    assert(n >= 0);
    var r = zero();
    mag_shl(r.mag, a.mag, n);
    r.neg = a.neg && r.mag.len > 0;
    return r;
}

fn shr(a, n: i64) -> BigInt {
    assert(n >= 0);
    var r = zero();
    if !a.neg {
        mag_shr(r.mag, a.mag, n);
        return r;
    }
    // floor(-m / 2^n) == -(((m - 1) >> n) + 1)
    var m1: u32[>..] = [];
    let one_limb: u32[1] = [1];
    mag_sub(m1, a.mag, one_limb);
    mag_shr(r.mag, m1, n);
    mag_mul_add_small(r.mag, 1, 1);
    r.neg = true;
    return r;
}

// out = the n low limbs of a in two's complement.
fn to_twos(out: u32[>..]&, a: const u32[:], an: bool, n: i64) {
    out.clear();
    if !an {
        for i in n { out.push(if i < a.len { a[i] } else { 0 }); }
        return;
    }
    // -m == ~(m - 1)
    var borrow: u64 = 1;
    for i in n {
        let ai: u64 = if i < a.len { a[i] } else { 0 };
        let t = ai - borrow;
        borrow = t >> 63;
        out.push(~(t as! u32));
    }
}

// r = the value of the two's-complement limbs t.
fn from_twos(r: BigInt&, t: u32[:]) {
    r.mag.clear();
    r.neg = t.len > 0 && t[t.len - 1] >> 31 != 0;
    if r.neg {
        // m == ~t + 1
        var carry: u64 = 1;
        for x in t {
            let s = (~x) + carry;
            r.mag.push(s as! u32);
            carry = s >> 32;
        }
    } else {
        for x in t { r.mag.push(x); }
    }
    mag_trim(r.mag);
    if r.mag.len == 0 { r.neg = false; }
}

fn bit_and(a, b) -> BigInt {
    let n = ::max(a.mag.len, b.mag.len) + 1;
    var ta: u32[>..] = [];
    to_twos(ta, a.mag, a.neg, n);
    var tb: u32[>..] = [];
    to_twos(tb, b.mag, b.neg, n);
    for i in n { ta[i] = ta[i] & tb[i]; }
    var r = zero();
    from_twos(r, ta);
    return r;
}

fn bit_or(a, b) -> BigInt {
    let n = ::max(a.mag.len, b.mag.len) + 1;
    var ta: u32[>..] = [];
    to_twos(ta, a.mag, a.neg, n);
    var tb: u32[>..] = [];
    to_twos(tb, b.mag, b.neg, n);
    for i in n { ta[i] = ta[i] | tb[i]; }
    var r = zero();
    from_twos(r, ta);
    return r;
}

fn bit_xor(a, b) -> BigInt {
    let n = ::max(a.mag.len, b.mag.len) + 1;
    var ta: u32[>..] = [];
    to_twos(ta, a.mag, a.neg, n);
    var tb: u32[>..] = [];
    to_twos(tb, b.mag, b.neg, n);
    for i in n { ta[i] = ta[i] ^ tb[i]; }
    var r = zero();
    from_twos(r, ta);
    return r;
}

// ~a == -a - 1
fn bit_not(a) -> BigInt {
    var r = neg(a);
    add_i64_to(r, -1);
    return r;
}

// Bit i of a in two's complement.
fn test_bit(a, i: i64) -> bool {
    assert(i >= 0);
    let limb = i / 32;
    let n = ::max(a.mag.len, limb + 1) + 1;
    var t: u32[>..] = [];
    to_twos(t, a.mag, a.neg, n);
    return t[limb] >> (i % 32) & 1 != 0;
}

// ---------------------------------------------------------------------------
// Number theory.

// a^e
fn pow(a, e: u64) -> BigInt {
    var r = one();
    var base = copy(a);
    var k = e;
    while k > 0 {
        if k & 1 != 0 { mul_to(r, base); }
        k = k >> 1;
        if k > 0 { mul_to(base, base); }
    }
    return r;
}

// x = x mod m, in [0, m) for m > 0.
fn mod_to(x: BigInt&, m) {
    let r = mod_floor(x, m);
    x.mag = copy(r.mag);
    x.neg = r.neg;
}

// The left-to-right sliding-window schedule of e (e > 0) for windows of
// up to w bits: pairs of the squarings to do and then the odd window
// value to multiply by (0: squarings only, at the end). The first pair's
// squarings are of 1, so its value starts the result instead.
fn window_steps(steps: i64[>..]&, e: const u32[:], bits: i64, w: i64) {
    steps.clear();
    var i = bits - 1;
    var pending = 0;
    while i >= 0 {
        if (e[i / 32] >> (i % 32)) & 1 == 0 { pending++; i--; continue; }
        var j = ::max(i - w + 1, 0);
        while (e[j / 32] >> (j % 32)) & 1 == 0 { j++; }
        var v = 0;
        var k = i;
        while k >= j { v = 2 * v + ((e[k / 32] >> (k % 32)) & 1); k--; }
        steps.push(pending + i - j + 1);
        steps.push(v);
        pending = 0;
        i = j - 1;
    }
    if pending > 0 { steps.push(pending); steps.push(0); }
}

// The window width for an exponent of `bits` bits: a table of 2^(w-1) odd
// powers, against the multiplications it saves.
fn window_bits(bits: i64) -> i64 {
    if bits <= 32 { 1 } else if bits <= 256 { 4 } else if bits <= 1024 { 5 } else { 6 }
}

// -1/m0 mod 2^64 for odd m0: Newton's iteration, each step doubling the
// bits that are right (m0 is its own inverse mod 8).
fn w_m0i(m0: u64) -> u64 {
    var x = m0;
    for i in 5 { x = x * (2 - m0 * x); }
    return 0 - x;
}

// r = t / R mod m for odd m and t < m R, R = 2^(64 m.len); t has 2 m.len
// words and is overwritten. Montgomery reduction, a row of m per word,
// two rows at a time as in w_addmul_2: row i + 1's factor needs t[i + 1]
// after row i, which its first two words settle, and the rest of the two
// rows run side by side.
fn w_redc(r: u64[:], t: u64[:], m: const u64[:], m0i: u64) {
    let n = m.len;
    assert(t.len == 2 * n && r.len == n);
    let hi = m[::min(2, n)..];                         // empty for n == 1
    let lo = m[1..1 + hi.len];
    var extra: u64 = 0;
    var i = 0;
    while i + 1 < n {
        let mi0 = t[i] * m0i;
        let h0, l0 = cpu::mul_wide(m[0], mi0);
        let z0, k0 = cpu::add_carry(t[i], l0, 0);              // z0 == 0
        let h1, l1 = cpu::mul_wide(m[1], mi0);
        let u1, k1 = cpu::add_carry(t[i + 1], l1, 0);
        let u2, k2 = cpu::add_carry(u1, h0 + k0, 0);
        var c0 = h1 + k1 + k2;
        let mi1 = u2 * m0i;
        let h2, l2 = cpu::mul_wide(m[0], mi1);
        let z1, k3 = cpu::add_carry(u2, l2, 0);                // z1 == 0
        var c1 = h2 + k3;
        let rest = t[i + 2..i + n];
        assert(rest.len == hi.len);
        for j in hi.len {
            let p1, q1 = cpu::mul_wide(hi[j], mi0);
            let p2, q2 = cpu::mul_wide(lo[j], mi1);
            let s1, e1 = cpu::add_carry(rest[j], q1, 0);
            let s2, e2 = cpu::add_carry(s1, c0, 0);
            c0 = p1 + e1 + e2;
            let s3, e3 = cpu::add_carry(s2, q2, 0);
            let s4, e4 = cpu::add_carry(s3, c1, 0);
            c1 = p2 + e3 + e4;
            rest[j] = s4;
        }
        let ph, pl = cpu::mul_wide(m[n - 1], mi1);
        let a1, f1 = cpu::add_carry(t[i + n], c0, extra);
        let a2, f2 = cpu::add_carry(a1, pl, 0);
        let a3, f3 = cpu::add_carry(a2, c1, 0);
        t[i + n] = a3;
        let b1, f4 = cpu::add_carry(t[i + n + 1], ph + f2 + f3, f1);
        t[i + n + 1] = b1;
        extra = f4;
        i += 2;
    }
    if i < n {
        let row = t[i..i + n + 1];
        assert(row.len == n + 1);
        let c = w_addmul_1(row[..n], m, row[0] * m0i);
        let s, k = cpu::add_carry(row[n], c, extra);
        row[n] = s;
        extra = k;
    }
    // t[n..] + extra R is below 2m: subtract m once if it is m or more.
    let hi = t[n..];
    var ge = extra != 0;
    if !ge {
        ge = true;
        var k = n;
        while k > 0 {
            k--;
            if hi[k] != m[k] { ge = hi[k] > m[k]; break; }
        }
    }
    if ge { w_sub_into(hi, m); }
    copy_from(r, hi);
}

// r = a b / R mod m (r apart from a and b), through t (2 m.len words).
fn mont_mul_v(r: u64[:], a: const u64[:], b: const u64[:], m: const u64[:], m0i: u64,
              t: u64[:], scratch: u64[>..<]&) {
    w_mul_kara(t, a, b, scratch);
    w_redc(r, t, m, m0i);
}

fn mont_sqr_v(r: u64[:], a: const u64[:], m: const u64[:], m0i: u64, t: u64[:], scratch: u64[>..<]&) {
    w_sqr_kara(t, a, scratch);
    w_redc(r, t, m, m0i);
}

// b^e mod m for odd m > 1, 0 <= b < m and e > 0: the sliding window over
// Montgomery products on words, a square costing about half a product.
fn modpow_odd(b, e, m) -> BigInt {
    let n = (m.mag.len + 1) / 2;
    let bits = bit_len(e);
    let w = window_bits(bits);
    let odd = 1 << (w - 1);
    var steps: i64[>..] = [];
    window_steps(steps, e.mag, bits, w);
    // m, then tab[k] = b^(2k+1) R mod m, the accumulator, a spare, the
    // square of b and the double-width product; Karatsuba's scratch above.
    var buf: u64[>..<] = [];
    buf.resize((odd + 6) * n, 0);
    let mw = buf[..n];
    let tab = buf[n..(odd + 1) * n];
    let acc = buf[(odd + 1) * n..(odd + 2) * n];
    let tmp = buf[(odd + 2) * n..(odd + 3) * n];
    let b2 = buf[(odd + 3) * n..(odd + 4) * n];
    let t = buf[(odd + 4) * n..(odd + 6) * n];
    pack(mw, m.mag);
    let m0i = w_m0i(mw[0]);
    let br = mod_floor(shl(b, 64 * n), m);              // b R mod m
    pack(tab[..(br.mag.len + 1) / 2], br.mag);
    mont_sqr_v(b2, tab[..n], mw, m0i, t, buf);
    for k in 1..odd {
        mont_mul_v(tab[k * n..(k + 1) * n], tab[(k - 1) * n..k * n], b2, mw, m0i, t, buf);
    }
    let v0 = steps[1];
    copy_from(acc, tab[(v0 / 2) * n..(v0 / 2 + 1) * n]);
    var s = 2;
    while s < steps.len {
        for q in steps[s] {
            mont_sqr_v(tmp, acc, mw, m0i, t, buf);
            copy_from(acc, tmp);
        }
        let v = steps[s + 1];
        if v != 0 {
            mont_mul_v(tmp, acc, tab[(v / 2) * n..(v / 2 + 1) * n], mw, m0i, t, buf);
            copy_from(acc, tmp);
        }
        s += 2;
    }
    // Out of Montgomery form: acc / R.
    for &x in t { x = 0; }
    copy_from(t[..n], acc);
    w_redc(tmp, t, mw, m0i);
    var r = zero();
    unpack(r.mag, tmp);
    return r;
}

// b^e mod m, for e >= 0 and m > 0; in [0, m). Variable-time: an odd
// modulus takes Montgomery products with a sliding window, an even one
// the same window over products and divisions.
fn modpow(b, e, m) -> BigInt {
    assert(!e.neg && m.mag.len > 0 && !m.neg);
    if e.mag.len == 0 || (m.mag.len == 1 && m.mag[0] == 1) { return mod_floor(one(), m); }
    let base = mod_floor(b, m);
    if is_odd(m) { return modpow_odd(base, e, m); }
    let bits = bit_len(e);
    let w = window_bits(bits);
    let odd = 1 << (w - 1);
    let n = m.mag.len;
    var steps: i64[>..] = [];
    window_steps(steps, e.mag, bits, w);
    // tab[k] = b^(2k+1) mod m, each in n limbs.
    var tab: u32[>..] = [];
    tab.resize(odd * n, 0);
    copy_from(tab[..base.mag.len], base.mag);
    var b2 = mul(base, base);
    mod_to(b2, m);
    var p = copy(base);
    for k in 1..odd {
        mul_to(p, b2);
        mod_to(p, m);
        copy_from(tab[k * n..k * n + p.mag.len], p.mag);
    }
    let v0 = steps[1];
    var r = big_of(tab[(v0 / 2) * n..(v0 / 2 + 1) * n]);
    var s = 2;
    while s < steps.len {
        for q in steps[s] {
            mul_to(r, r);
            mod_to(r, m);
        }
        let v = steps[s + 1];
        if v != 0 {
            mul_to(r, big_of(tab[(v / 2) * n..(v / 2 + 1) * n]));
            mod_to(r, m);
        }
        s += 2;
    }
    return r;
}

// The bit-by-bit square-and-multiply that modpow replaced, kept as the
// reference its tests compare with.
fn modpow_simple(b, e, m) -> BigInt {
    assert(!e.neg && m.mag.len > 0 && !m.neg);
    var r = mod_floor(one(), m);
    let base = mod_floor(b, m);
    var i = bit_len(e);
    while i > 0 {
        i--;
        mul_to(r, r);
        mod_to(r, m);
        if e.mag[i / 32] >> (i % 32) & 1 != 0 {
            mul_to(r, base);
            mod_to(r, m);
        }
    }
    return r;
}

// The greatest common divisor, >= 0; gcd(0, 0) == 0.
fn gcd(a, b) -> BigInt {
    var x = abs(a);
    var y = abs(b);
    while y.mag.len > 0 {
        let r = rem(x, y);
        x = copy(y);
        y = copy(r);
    }
    return x;
}

// The least common multiple, >= 0; 0 when either is zero.
fn lcm(a, b) -> BigInt {
    if a.mag.len == 0 || b.mag.len == 0 { return zero(); }
    let g = gcd(a, b);
    var r = div(mul(a, b), g);
    r.neg = false;
    return r;
}

// g, x, y with a*x + b*y == g == gcd(a, b).
fn ext_gcd(a, b) -> BigInt, BigInt, BigInt {
    var old_r = copy(a);
    var r = copy(b);
    var old_s = one();
    var s = zero();
    var old_t = zero();
    var t = one();
    while r.mag.len > 0 {
        let q, rr = divmod_floor(old_r, r);
        old_r = copy(r);
        r = copy(rr);
        let ns = sub(old_s, mul(q, s));
        old_s = copy(s);
        s = copy(ns);
        let nt = sub(old_t, mul(q, t));
        old_t = copy(t);
        t = copy(nt);
    }
    if old_r.neg {
        old_r.neg = false;
        old_s.neg = !old_s.neg && old_s.mag.len > 0;
        old_t.neg = !old_t.neg && old_t.mag.len > 0;
    }
    return old_r, old_s, old_t;
}

// The inverse of a modulo m > 0, in [0, m), and whether it exists, in
// variable time: Euclid's algorithm on (m, a mod m), keeping only a's
// cofactor, in Lehmer's form (Knuth 4.5.2, Algorithm L). The quotients
// come from the leading 62 bits in single precision for as long as both
// bounds agree on them, and are applied to the full numbers as one 2x2
// step: about 30 bits of progress per step for a few multiplications by
// one-word factors, where each plain step takes a long division.
fn modinv(a, m) -> BigInt, bool {
    assert(m.mag.len > 0 && !m.neg);
    var r0 = copy(m);
    var r1 = mod_floor(a, m);
    var s0 = zero();
    var s1 = one();
    while r1.mag.len > 0 {
        let h = bit_len(r0);
        let sh = if h > 62 { h - 62 } else { 0 };
        var x = low_i64(shr(r0, sh));
        var y = low_i64(shr(r1, sh));
        var ca: i64 = 1;
        var cb: i64 = 0;
        var cc: i64 = 0;
        var cd: i64 = 1;
        while y + cc > 0 && y + cd > 0 && x + ca >= 0 && x + cb >= 0 {
            let q = (x + ca) / (y + cc);
            if q != (x + cb) / (y + cd) { break; }
            let t1 = ca - q * cc;
            ca = cc;
            cc = t1;
            let t2 = cb - q * cd;
            cb = cd;
            cd = t2;
            let t3 = x - q * y;
            x = y;
            y = t3;
        }
        if cb == 0 {
            // No quotient was sure: one plain step.
            let q, r = divmod_floor(r0, r1);
            let ns = sub(s0, mul(q, s1));
            r0 = copy(r1);
            r1 = copy(r);
            s0 = copy(s1);
            s1 = copy(ns);
        } else {
            let nr0 = add(mul(r0, big(ca)), mul(r1, big(cb)));
            let nr1 = add(mul(r0, big(cc)), mul(r1, big(cd)));
            let ns0 = add(mul(s0, big(ca)), mul(s1, big(cb)));
            let ns1 = add(mul(s0, big(cc)), mul(s1, big(cd)));
            r0 = copy(nr0);
            r1 = copy(nr1);
            s0 = copy(ns0);
            s1 = copy(ns1);
        }
    }
    if !(r0.mag.len == 1 && r0.mag[0] == 1) { return zero(), false; }
    return mod_floor(s0, m), true;
}

// The low 63 bits of a >= 0 below 2^63, as an i64.
fn low_i64(a) -> i64 {
    var v: u64 = 0;
    if a.mag.len > 0 { v = a.mag[0]; }
    if a.mag.len > 1 { let h: u64 = a.mag[1]; v |= h << 32; }
    return v as! i64;
}

// floor(sqrt(a)), for a >= 0.
fn isqrt(a) -> BigInt {
    assert(!a.neg);
    if a.mag.len == 0 { return zero(); }
    // Newton's iteration from above: x0 = 2^ceil(bits/2) >= sqrt(a).
    var x = shl(one(), (bit_len(a) + 1) / 2);
    while true {
        var y = div(a, x);
        add_to(y, x);
        let z = shr(y, 1);
        if cmp(z, x) >= 0 { break; }
        x = copy(z);
    }
    return x;
}

// ---------------------------------------------------------------------------
// Text and bytes.

fn digit_value(c: u8) -> i64 {
    if c >= '0' && c <= '9' { return c - '0'; }
    if c >= 'a' && c <= 'z' { return c - 'a' + 10; }
    if c >= 'A' && c <= 'Z' { return c - 'A' + 10; }
    return 99;
}

// The largest k with base^k < 2^32, and base^k.
fn chunk_of(base: i64) -> i64, u64 {
    var k = 0;
    var p: u64 = 1;
    while p * (base as u64) < BASE { p = p * (base as u64); k++; }
    return k, p;
}

// Below these sizes text converts chunk by chunk, in quadratic time;
// above them it splits in halves at powers of base^k (k digits to a
// chunk), so the time is that of the multiplications and divisions.
let TEXT_SPLIT_LIMBS: i64 = 40;
let TEXT_SPLIT_DIGITS: i64 = 1600;

// The powers pk^(2^i) of a chunk's base, flat in buf, the i-th starting
// at at[i] and ending at at[i + 1], up to the first with more than
// `limbs` limbs.
fn chunk_powers(buf: u32[>..]&, at: i64[>..]&, pk: u64, limbs: i64) {
    buf.clear();
    at.clear();
    at.push(0);
    buf.push(pk as! u32);
    at.push(1);
    while at[at.len - 1] - at[at.len - 2] <= limbs {
        var sq: u32[>..] = [];
        mag_sqr(sq, buf[at[at.len - 2]..at[at.len - 1]]);
        buf.append(sq);
        at.push(buf.len);
    }
}

// The value of digits, chunk by chunk, and false at a digit not of base.
fn parse_small(r: u32[>..]&, digits: const u8[:], base: i64, k: i64) -> bool {
    r.clear();
    var i = 0;
    while i < digits.len {
        var chunk: u64 = 0;
        var mult: u64 = 1;
        var n = 0;
        while n < k && i < digits.len {
            let d = digit_value(digits[i]);
            if d >= base { return false; }
            chunk = chunk * (base as u64) + (d as u64);
            mult = mult * (base as u64);
            i++;
            n++;
        }
        mag_mul_add_small(r, mult as! u32, chunk as! u32);
    }
    mag_trim(r);
    return true;
}

// r = the value of digits: the high digits times pk^(2^L), plus the low
// k 2^L digits, for the largest such split. The low part waits on
// scratch while the high part is parsed. False at a digit not of base.
recursive fn parse_rec(r: u32[>..]&, digits: const u8[:], base: i64, k: i64,
                       pw: const u32[:], at: const i64[:], scratch: u32[>..<]&) -> bool {
    if digits.len < TEXT_SPLIT_DIGITS { return parse_small(r, digits, base, k); }
    var lv = 0;
    while k << (lv + 1) < digits.len { lv++; }
    let cut = digits.len - (k << lv);
    let mark = scratch.len;
    if !parse_rec(r, digits[cut..], base, k, pw, at, scratch) { return false; }
    let nlo = r.len;
    scratch.append(r);
    if !parse_rec(r, digits[..cut], base, k, pw, at, scratch) { scratch.resize(mark); return false; }
    let p = pw[at[lv]..at[lv + 1]];
    let nprod = r.len + p.len;
    for i in nprod { scratch.push(0); }
    let lo = scratch[mark..mark + nlo];
    let prod = scratch[mark + nlo..];
    if r.len >= p.len { mul_limbs(prod, r, p); } else { mul_limbs(prod, p, r); }
    r.clear();
    r.append(prod);
    if r.len < nlo { r.resize(nlo, 0); }
    r.push(0);
    add_into(r[..], lo);
    mag_trim(r);
    scratch.resize(mark);
    return true;
}

// Parses an optional sign and the digits of s in base 2..36 (a "0x"
// prefix is allowed in base 16), and whether s was well formed.
fn parse(s: const u8[:], base: i64 = 10) -> BigInt, bool {
    assert(base >= 2 && base <= 36);
    var r = zero();
    var i = 0;
    var negative = false;
    if i < s.len && (s[i] == '-' || s[i] == '+') { negative = s[i] == '-'; i++; }
    if base == 16 && i + 1 < s.len && s[i] == '0' && (s[i + 1] == 'x' || s[i + 1] == 'X') { i += 2; }
    if i >= s.len { return r, false; }
    let digits = s[i..];
    let k, pk = chunk_of(base);
    var ok = true;
    if digits.len < TEXT_SPLIT_DIGITS {
        ok = parse_small(r.mag, digits, base, k);
    } else {
        var pw: u32[>..] = [];
        var at: i64[>..] = [];
        chunk_powers(pw, at, pk, digits.len / k / 2 + 1);
        var scratch: u32[>..<] = [];
        ok = parse_rec(r.mag, digits, base, k, pw, at, scratch);
    }
    if !ok { return zero(), false; }
    r.neg = negative && r.mag.len > 0;
    return r, true;
}

// Appends a's digits, chunk by chunk; with width > 0, exactly width
// chunks (leading zeros), else without leading zeros (a > 0).
fn format_small(out: u8[>..]&, a: const u32[:], base: i64, k: i64, pk: u64, width: i64) {
    var work: u32[>..] = [];
    work.append(a);
    mag_trim(work);
    var chunks: u32[>..] = [];
    while work.len > 0 { chunks.push(mag_div_small_in(work, pk as! u32)); }
    while chunks.len < width { chunks.push(0); }
    var i = chunks.len;
    while i > 0 {
        i--;
        let nd = if width == 0 && i == chunks.len - 1 { 0 } else { k };
        format_uint(out, chunks[i], base, nd, '0');
    }
}

// Appends a (> 0 when width is 0), split at pk^(2^L): the quotient's
// digits, then the remainder's, padded to its 2^L chunks. With width > 0
// (a power of two), a is below pk^width and fills exactly width chunks.
// The quotient and remainder wait on scratch.
recursive fn format_rec(out: u8[>..]&, a: const u32[:], base: i64, k: i64, pk: u64, width: i64,
                        pw: const u32[:], at: const i64[:], scratch: u32[>..<]&) {
    if a.len < TEXT_SPLIT_LIMBS || width == 1 { format_small(out, a, base, k, pk, width); return; }
    var lv = 0;
    if width > 0 {
        while 2 << lv < width { lv++; }
    } else {
        while lv + 2 < at.len && 2 * (at[lv + 2] - at[lv + 1]) <= a.len + 1 { lv++; }
    }
    var top = a.len;
    while top > 0 && a[top - 1] == 0 { top--; }
    let mark = scratch.len;
    var nq = 0;
    {
        var q: u32[>..] = [];
        var r: u32[>..] = [];
        mag_divmod(q, r, a[..top], pw[at[lv]..at[lv + 1]]);
        nq = q.len;
        scratch.append(q);
        scratch.append(r);
    }
    let end = scratch.len;
    let half = 1 << lv;
    format_rec(out, scratch[mark..mark + nq], base, k, pk, if width > 0 { half } else { 0 }, pw, at, scratch);
    format_rec(out, scratch[mark + nq..end], base, k, pk, half, pw, at, scratch);
    scratch.resize(mark);
}

// Appends a in base 2..36, lowercase.
fn format_base(out: u8[>..]&, a, base: i64) {
    assert(base >= 2 && base <= 36);
    if a.mag.len == 0 { out.push('0'); return; }
    if a.neg { out.push('-'); }
    let k, pk = chunk_of(base);
    if a.mag.len < TEXT_SPLIT_LIMBS {
        format_small(out, a.mag, base, k, pk, 0);
        return;
    }
    var pw: u32[>..] = [];
    var at: i64[>..] = [];
    chunk_powers(pw, at, pk, a.mag.len / 2 + 1);
    var scratch: u32[>..<] = [];
    format_rec(out, a.mag, base, k, pk, 0, pw, at, scratch);
}

fn to_str(a, base: i64 = 10) -> u8[>..] {
    var out: u8[>..] = [];
    format_base(out, a, base);
    return out;
}

fn to_hex(a) -> u8[>..] { to_str(a, 16) }

// print(x), str(x) and format(out, x) render a BigInt in decimal.
fn format(out: u8[>..]&, v: const BigInt&) { format_base(out, v, 10); }

// The unsigned big-endian integer in bytes.
fn from_bytes_be(bytes: const u8[:]) -> BigInt {
    var r = zero();
    var i = bytes.len;
    while i > 0 {
        var limb: u32 = 0;
        var sh = 0;
        while sh < 32 && i > 0 {
            i--;
            limb = limb | (bytes[i] as u32) << sh;
            sh += 8;
        }
        r.mag.push(limb);
    }
    mag_trim(r.mag);
    return r;
}

// The unsigned little-endian integer in bytes.
fn from_bytes_le(bytes: const u8[:]) -> BigInt {
    var r = zero();
    var i = 0;
    while i < bytes.len {
        var limb: u32 = 0;
        var sh = 0;
        while sh < 32 && i < bytes.len {
            limb = limb | (bytes[i] as u32) << sh;
            sh += 8;
            i++;
        }
        r.mag.push(limb);
    }
    mag_trim(r.mag);
    return r;
}

fn byte_at(a, i: i64) -> u8 {
    let limb = i / 4;
    if limb >= a.mag.len { return 0; }
    return (a.mag[limb] >> (i % 4 * 8)) as! u8;
}

// a >= 0 as exactly `width` big-endian bytes; aborts if it does not fit.
fn to_bytes_be(a, width: i64) -> u8[>..] {
    assert(!a.neg && bit_len(a) <= 8 * width);
    var out: u8[>..] = [];
    var i = width;
    while i > 0 { i--; out.push(byte_at(a, i)); }
    return out;
}

// a >= 0 as exactly `width` little-endian bytes; aborts if it does not fit.
fn to_bytes_le(a, width: i64) -> u8[>..] {
    assert(!a.neg && bit_len(a) <= 8 * width);
    var out: u8[>..] = [];
    for i in width { out.push(byte_at(a, i)); }
    return out;
}

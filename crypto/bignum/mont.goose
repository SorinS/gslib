// bignum.mont: constant-time modular arithmetic for an odd modulus m, over
// u32[:] limbs of m's width (little-endian, as in BigInt). Montgomery
// multiplication (CIOS), R^2 mod m by doubling, reduction of a wider
// number, and a fixed-window exponentiation whose table is read by
// scanning every entry. The loops depend on lengths only, which are
// public; values of m, the operands and the exponent are not branched on.
// Here R = 2^(32 * m.len).

namespace bignum;

import std;
import crypto.bignum.ct;
import crypto.bignum.cpu;

// -1/m mod 2^32 for odd m0, by Newton's iteration (each step doubles the
// correct low bits; m0 is its own inverse mod 8).
fn mont_m0i(m0: u32) -> u32 {
    var x = m0;
    for i in 4 { x = x * (2 - m0 * x); }
    return 0 - x;
}

// -1/m mod 2^64 for odd m, from its low two limbs: Newton's iteration, as
// mont_m0i, for the 64-bit limbs below.
fn mont_m0i64(m: const u32[:]) -> u64 {
    let lo: u64 = m[0];
    let hi: u64 = m[1];
    let q = lo | hi << 32;
    var x = q;
    for i in 5 { x = x * (2 - q * x); }
    return 0 - x;
}

// Montgomery multiplication on 64-bit limbs, T being u64[N]: r = a b /
// 2^(64 N) mod m for a, b < m, m0i = -1/m mod 2^64. Each product of two
// limbs is 128 bits wide (cpu::mul_wide) and the carries come from
// add_carry, so a multiplication takes a quarter of the word products of
// mont_mul's 32-bit limbs; with N known to the C compiler the loops unroll.
fn mont_mul64<T>(r: T&, a: const T&, b: const T&, m: const T&, m0i: u64) {
    let n = m.len;
    var t = r;
    for &x in t { x = 0; }
    var hi: u64 = 0;
    for i in n {
        let bi = b[i];
        var c: u64 = 0;
        for j in n {
            let ph, pl = cpu::mul_wide(a[j], bi);
            let s1, c1 = cpu::add_carry(t[j], pl, 0);
            let s2, c2 = cpu::add_carry(s1, c, 0);
            t[j] = s2;
            c = ph + c1 + c2;
        }
        let s, top = cpu::add_carry(hi, c, 0);
        hi = s;
        // Add mi * m, which makes the low limb zero, and shift down a limb.
        let mi = t[0] * m0i;
        let mh, ml = cpu::mul_wide(mi, m[0]);
        let s0, c0 = cpu::add_carry(t[0], ml, 0);
        c = mh + c0;
        for j in 1..n {
            let ph, pl = cpu::mul_wide(mi, m[j]);
            let s1, c1 = cpu::add_carry(t[j], pl, 0);
            let s2, c2 = cpu::add_carry(s1, c, 0);
            t[j - 1] = s2;
            c = ph + c1 + c2;
        }
        let s3, c3 = cpu::add_carry(hi, c, 0);
        t[n - 1] = s3;
        hi = top + c3;
    }
    // t < 2m: one conditional subtraction.
    cond_sub64(t, hi, m);
    r = t;
}

// r = a^2 / 2^(64 N) mod m, as mont_mul64(r, a, a, ...) but with the
// square's own shape: the products a[i] a[j], i < j, once and doubled,
// then the squares a[i]^2, then the reduction, about 3/4 of the word
// products. W is u64[2 N], w zero, for the double-width square.
fn mont_sqr64<T, W>(r: T&, a: const T&, m: const T&, m0i: u64, w: W) {
    let n = m.len;
    var t = w;
    for i in n - 1 {
        let ai = a[i];
        var c: u64 = 0;
        for j in i + 1..n {
            let ph, pl = cpu::mul_wide(ai, a[j]);
            let s1, c1 = cpu::add_carry(t[i + j], pl, 0);
            let s2, c2 = cpu::add_carry(s1, c, 0);
            t[i + j] = s2;
            c = ph + c1 + c2;
        }
        t[i + n] = c;
    }
    var top: u64 = 0;
    for k in 2 * n {
        let x = t[k];
        t[k] = (x << 1) | top;
        top = x >> 63;
    }
    var c: u64 = 0;
    for i in n {
        let ph, pl = cpu::mul_wide(a[i], a[i]);
        let s1, c1 = cpu::add_carry(t[2 * i], pl, c);
        t[2 * i] = s1;
        let s2, c2 = cpu::add_carry(t[2 * i + 1], ph, c1);
        t[2 * i + 1] = s2;
        c = c2;
    }
    // a^2 < 2^(128 N), so nothing carries out. Reduce: mi m added at limb
    // i clears it; hi carries above limb i + N.
    var hi: u64 = 0;
    for i in n {
        let mi = t[i] * m0i;
        var cr: u64 = 0;
        for j in n {
            let ph, pl = cpu::mul_wide(mi, m[j]);
            let s1, c1 = cpu::add_carry(t[i + j], pl, 0);
            let s2, c2 = cpu::add_carry(s1, cr, 0);
            t[i + j] = s2;
            cr = ph + c1 + c2;
        }
        let s, c3 = cpu::add_carry(t[i + n], cr, hi);
        t[i + n] = s;
        hi = c3;
    }
    for i in n { r[i] = t[i + n]; }
    cond_sub64(r, hi, m);
}

// r = r - m when hi:r >= m, else r unchanged, in the same time either way.
fn cond_sub64<T>(r: T&, hi: u64, m: const T&) {
    var d = r;
    var borrow: u64 = 0;
    for i in r.len {
        let di, bi = cpu::sub_borrow(r[i], m[i], borrow);
        d[i] = di;
        borrow = bi;
    }
    let lt, below = cpu::sub_borrow(hi, borrow, 0);            // hi:r < m: keep r
    let keep = 0 - below;
    for i in r.len { r[i] = d[i] ^ (keep & (r[i] ^ d[i])); }
}

// Pairs of 32-bit limbs into 64-bit ones and back, dst's width or src's.
fn load64<T>(dst: T&, src: const u32[:]) {
    for i in dst.len {
        let lo: u64 = src[2 * i];
        let hi: u64 = src[2 * i + 1];
        dst[i] = lo | hi << 32;
    }
}

fn store64<T>(dst: u32[:], src: const T&) {
    for i in src.len {
        dst[2 * i] = src[i] as! u32;
        dst[2 * i + 1] = (src[i] >> 32) as! u32;
    }
}

// r = a * b / R mod m, for a, b < m. t is scratch of m.len + 2 limbs; r
// may be the same storage as a or b only through a copy.
fn mont_mul(r: u32[:], a: const u32[:], b: const u32[:], m: const u32[:], m0i: u32, t: u32[:]) {
    let n = m.len;
    assert(a.len == n && b.len == n && r.len == n && t.len == n + 2);
    for &x in t { x = 0; }
    for i in n {
        let bi: u64 = b[i];
        var c: u64 = 0;
        for j in n {
            let aj: u64 = a[j];
            let s = t[j] + aj * bi + c;
            t[j] = s as! u32;
            c = s >> 32;
        }
        let s = t[n] + c;
        t[n] = s as! u32;
        t[n + 1] = (s >> 32) as! u32;
        // Add mi * m, which makes the low limb zero, and shift down a limb.
        let mi: u64 = t[0] * m0i;
        let m0: u64 = m[0];
        c = (t[0] + mi * m0) >> 32;
        for j in 1..n {
            let mj: u64 = m[j];
            let s2 = t[j] + mi * mj + c;
            t[j - 1] = s2 as! u32;
            c = s2 >> 32;
        }
        let s3 = t[n] + c;
        t[n - 1] = s3 as! u32;
        t[n] = t[n + 1] + (s3 >> 32) as! u32;
    }
    // t < 2m: one conditional subtraction.
    ct_cond_sub(t[..n], t[n], m);
    for i in n { r[i] = t[i]; }
}

// r = 2r mod m, for r < m.
fn ct_mod_double(r: u32[:], m: const u32[:]) {
    var hi: u32 = 0;
    for i in r.len {
        let x = r[i];
        r[i] = (x << 1) | hi;
        hi = x >> 31;
    }
    ct_cond_sub(r, hi, m);
}

// r = R^2 mod m, for m > 1. With m's top limb nonzero (the usual case),
// 2^(32 (n - 1)) < m, and 32 doublings take it to R mod m; writing 32 n =
// a 2^s with a odd, a more doublings make R 2^a, and s Montgomery
// squarings (each doubling the exponent of 2) R 2^(32 n) = R^2: about 50
// steps where doubling 1 takes 64 n. The counts depend on n alone.
fn mont_r2(r: u32[:], m: const u32[:]) {
    let n = m.len;
    assert(r.len == n);
    for &x in r { x = 0; }
    if m[n - 1] == 0 {
        r[0] = 1;
        for i in 64 * n { ct_mod_double(r, m); }
        return;
    }
    r[n - 1] = 1;
    for i in 32 { ct_mod_double(r, m); }                 // R mod m
    var s = 0;
    var a = 32 * n;
    while a % 2 == 0 { a /= 2; s++; }
    for i in a { ct_mod_double(r, m); }                  // R 2^a
    var sq: u32[>..] = [];
    sq.resize(2 * n + 2, 0);
    let x = sq[..n];
    let scratch = sq[n..];
    var done = false;
    const for <N> in [8, 16, 24, 32, 48, 64] {
        if n == 2 * N {
            let z: u64[N] = [0; N];
            mont_square64(r, m, s, z);
            done = true;
        }
    }
    if done { return; }
    let m0i = mont_m0i(m[0]);
    for i in s {
        for j in n { x[j] = r[j]; }
        mont_mul(r, x, x, m, m0i, scratch);
    }
}

// r = r^(2^s) / R^(2^s - 1) mod m, s Montgomery squarings, on 64-bit limbs
// of the type of z (R is the same with an even m.len).
fn mont_square64<T>(r: u32[:], m: const u32[:], s: i64, z: T) {
    var x = z;
    var mm = z;
    load64(x, r);
    load64(mm, m);
    let m0i = mont_m0i64(m);
    for i in s {
        var y = x;
        mont_mul64(y, x, x, mm, m0i);
        x = y;
    }
    store64(r, x);
}

// r = x mod m for x of any width (m > 1), shifting x in a bit at a time
// from the top: r = 2r + bit, reduced, keeps r < m.
fn ct_reduce(r: u32[:], x: const u32[:], m: const u32[:]) {
    assert(r.len == m.len);
    for &v in r { v = 0; }
    var i = x.len;
    while i > 0 {
        i--;
        var k = 32;
        while k > 0 {
            k--;
            var carry = (x[i] >> k) & 1;
            for j in r.len {
                let v = r[j];
                r[j] = (v << 1) | carry;
                carry = v >> 31;
            }
            ct_cond_sub(r, carry, m);
        }
    }
}

// r = x mod m for x of up to 2 m.len limbs, in constant time, r2 = R^2
// mod m: x = lo + hi R, with lo mod m = (lo R^2 / R) / R and hi R mod m =
// hi R^2 / R (Montgomery multiplications, each valid for an operand below
// R and one below m), then a modular addition. Wider x take ct_reduce.
fn mont_reduce(r: u32[:], x: const u32[:], m: const u32[:], m0i: u32, r2: const u32[:]) {
    let n = m.len;
    assert(r.len == n && r2.len == n);
    if x.len > 2 * n {
        ct_reduce(r, x, m);
        return;
    }
    var buf: u32[>..] = [];
    buf.resize(5 * n + 2, 0);
    let lo = buf[..n];
    let hi = buf[n..2 * n];
    let a = buf[2 * n..3 * n];
    let one = buf[3 * n..4 * n];
    let t = buf[4 * n..];
    for i in x.len {
        if i < n { lo[i] = x[i]; } else { hi[i - n] = x[i]; }
    }
    one[0] = 1;
    mont_mul(a, lo, r2, m, m0i, t);                      // lo R mod m
    mont_mul(lo, a, one, m, m0i, t);                     // lo mod m
    mont_mul(a, hi, r2, m, m0i, t);                      // hi R mod m
    ct_mod_add(r, lo, a, m);
}

// r = a * b exactly, r.len == a.len + b.len; no data-dependent shortcuts.
fn ct_mul(r: u32[:], a: const u32[:], b: const u32[:]) {
    assert(r.len == a.len + b.len);
    for &x in r { x = 0; }
    let n = b.len;
    for i in a.len {
        let ai: u64 = a[i];
        let row = r[i..i + n + 1];               // a slice per row: no checks inside
        assert(row.len == n + 1);
        var carry: u64 = 0;
        for j in n {
            let bj: u64 = b[j];
            let t = row[j] + ai * bj + carry;
            row[j] = t as! u32;
            carry = t >> 32;
        }
        row[n] = carry as! u32;
    }
}

// The window of 4 exponent bits at bit position 4 * w.
fn exp_window(e: const u32[:], w: i64) -> u32 {
    (e[w / 8] >> (4 * (w % 8))) & 15
}

// r = x^e mod m for odd m > 1 and x < m, in normal (not Montgomery)
// form. Every window of e is processed, so the time depends on e.len
// alone; r2 is R^2 mod m (mont_r2).
fn mont_modexp(r: u32[:], x: const u32[:], e: const u32[:], m: const u32[:], m0i: u32,
               r2: const u32[:]) {
    let n = m.len;
    assert(r.len == n && x.len == n && r2.len == n);
    // The common widths (RSA's moduli and primes, 512 to 4096 bits) run on
    // 64-bit limbs; R = 2^(32 n) is the same with an even n.
    var done = false;
    const for <N> in [8, 16, 24, 32, 48, 64] {
        if n == 2 * N {
            let z: u64[N] = [0; N];
            let w: u64[2 * N] = [0; 2 * N];
            mont_modexp64(r, x, e, m, r2, z, w);
            done = true;
        }
    }
    if done { return; }
    var buf: u32[>..] = [];
    buf.resize(21 * n + 2, 0);
    let tab = buf[..16 * n];
    let acc = buf[16 * n..17 * n];
    let sel = buf[17 * n..18 * n];
    let tmp = buf[18 * n..19 * n];
    let one = buf[19 * n..20 * n];
    let t = buf[20 * n..];
    assert(tab.len == 16 * n && acc.len == n && sel.len == n && tmp.len == n && one.len == n && n > 0);
    one[0] = 1;
    mont_mul(tab[..n], r2, one, m, m0i, t);              // R mod m, the Montgomery 1
    mont_mul(tab[n..2 * n], x, r2, m, m0i, t);           // x R
    for i in 2..16 {
        mont_mul(tab[i * n..(i + 1) * n], tab[(i - 1) * n..i * n], tab[n..2 * n], m, m0i, t);
    }
    for i in n { acc[i] = tab[i]; }
    var w = 8 * e.len;
    while w > 0 {
        w--;
        for s in 4 {
            mont_mul(tmp, acc, acc, m, m0i, t);
            for i in n { acc[i] = tmp[i]; }
        }
        let win = exp_window(e, w);
        for &v in sel { v = 0; }
        for k in 16 {
            let mask = ct_mask(ct_eq_u32(win, k as! u32));
            let row = tab[k * n..(k + 1) * n];
            for i in n { sel[i] = sel[i] | (row[i] & mask); }
        }
        mont_mul(tmp, acc, sel, m, m0i, t);
        for i in n { acc[i] = tmp[i]; }
    }
    mont_mul(r, acc, one, m, m0i, t);                    // out of Montgomery form
}

// r = x^e mod m for a public exponent e (RSA's e) and x < m, in normal
// form: square and multiply from e's top bit, branching on e's bits only,
// so the time does not depend on x. r2 = R^2 mod m.
fn mont_modexp_public(r: u32[:], x: const u32[:], e: const u32[:], m: const u32[:], m0i: u32,
                      r2: const u32[:]) {
    let n = m.len;
    assert(r.len == n && x.len == n && r2.len == n);
    var done = false;
    const for <N> in [8, 16, 24, 32, 48, 64] {
        if n == 2 * N {
            let z: u64[N] = [0; N];
            mont_modexp_public64(r, x, e, m, r2, z);
            done = true;
        }
    }
    if done { return; }
    var buf: u32[>..] = [];
    buf.resize(5 * n + 2, 0);
    let xm = buf[..n];
    let acc = buf[n..2 * n];
    let tmp = buf[2 * n..3 * n];
    let one = buf[3 * n..4 * n];
    let t = buf[4 * n..];
    one[0] = 1;
    mont_mul(xm, x, r2, m, m0i, t);                      // x R
    mont_mul(acc, r2, one, m, m0i, t);                   // R, for x^0
    var b = 32 * e.len;
    while b > 0 && (e[(b - 1) / 32] >> ((b - 1) % 32) as! u32) & 1 == 0 { b--; }
    while b > 0 {
        b--;
        mont_mul(tmp, acc, acc, m, m0i, t);
        if (e[b / 32] >> (b % 32) as! u32) & 1 == 1 { mont_mul(acc, tmp, xm, m, m0i, t); }
        else { for i in n { acc[i] = tmp[i]; } }
    }
    mont_mul(r, acc, one, m, m0i, t);
}

fn mont_modexp_public64<T>(r: u32[:], x: const u32[:], e: const u32[:], m: const u32[:], r2: const u32[:],
                           z: T) {
    var mm = z;
    var xx = z;
    var rr = z;
    load64(mm, m);
    load64(xx, x);
    load64(rr, r2);
    let m0i = mont_m0i64(m);
    var one = z;
    one[0] = 1;
    var xm = z;
    mont_mul64(xm, xx, rr, mm, m0i);                      // x R
    var acc = z;
    mont_mul64(acc, rr, one, mm, m0i);                    // R, for x^0
    var b = 32 * e.len;
    while b > 0 && (e[(b - 1) / 32] >> ((b - 1) % 32) as! u32) & 1 == 0 { b--; }
    while b > 0 {
        b--;
        var sq = acc;
        mont_mul64(sq, acc, acc, mm, m0i);
        acc = sq;
        if (e[b / 32] >> (b % 32) as! u32) & 1 == 1 {
            var pr = acc;
            mont_mul64(pr, acc, xm, mm, m0i);
            acc = pr;
        }
    }
    var out = z;
    mont_mul64(out, acc, one, mm, m0i);
    store64(r, out);
}

// mont_modexp on 64-bit limbs of the type of z (u64[m.len / 2]), wide u64[m.len]
// for the squares: the same
// windows and the same scan of the table, so the same constant time.
fn mont_modexp64<T, W>(r: u32[:], x: const u32[:], e: const u32[:], m: const u32[:], r2: const u32[:], z: T,
                      wide: W) {
    var mm = z;
    var xx = z;
    var rr = z;
    load64(mm, m);
    load64(xx, x);
    load64(rr, r2);
    let m0i = mont_m0i64(m);
    var one = z;
    one[0] = 1;
    var tab: T[16] = [z; 16];
    mont_mul64(tab[0], rr, one, mm, m0i);                 // R mod m, the Montgomery 1
    mont_mul64(tab[1], xx, rr, mm, m0i);                  // x R
    for i in 2..16 { mont_mul64(tab[i], tab[i - 1], tab[1], mm, m0i); }
    var acc = tab[0];
    var w = 8 * e.len;
    while w > 0 {
        w--;
        for s in 4 {
            var sq = acc;
            mont_sqr64(sq, acc, mm, m0i, wide);
            acc = sq;
        }
        let win = exp_window(e, w);
        var sel = z;
        for k in 16 {
            let bit: u64 = ct_eq_u32(win, k as! u32);
            let mask = 0 - bit;
            for i in sel.len { sel[i] = sel[i] | (tab[k][i] & mask); }
        }
        var pr = acc;
        mont_mul64(pr, acc, sel, mm, m0i);
        acc = pr;
    }
    var out = z;
    mont_mul64(out, acc, one, mm, m0i);                   // out of Montgomery form
    store64(r, out);
}

// Big-endian bytes into limbs, and back, at fixed widths.
fn limbs_from_be(dst: u32[:], b: const u8[:]) {
    assert(b.len <= 4 * dst.len);
    for &x in dst { x = 0; }
    for i in b.len {
        let pos = b.len - 1 - i;
        dst[pos / 4] = dst[pos / 4] | (b[i] as u32) << (8 * (pos % 4));
    }
}

fn be_from_limbs(out: u8[:], src: const u32[:]) {
    for i in out.len {
        let pos = out.len - 1 - i;
        out[i] = if pos / 4 < src.len { (src[pos / 4] >> (8 * (pos % 4))) as! u8 } else { 0 };
    }
}

// r = a^-1 mod m for odd m > 1 and a < m, returning 1; 0 (and r = 0) when
// gcd(a, m) != 1. Binary extended Euclid in Moller's constant-time form
// (GMP's mpn_sec_invert): with x = a, y = m, u = 1, v = 0, every step keeps
// x = u a and y = v a (mod m) and y odd. An odd x smaller than y swaps
// with it; an odd x has y taken away; then x halves (and u, mod m). Each
// step shortens x and y together by a bit or more, so 64 m.len steps take
// x to 0, leaving y = gcd(a, m) and v = 1/a when it is 1. Every step does
// the same work whatever the values.
fn ct_mod_inv(r: u32[:], a: const u32[:], m: const u32[:]) -> u32 {
    let n = m.len;
    assert(r.len == n && a.len == n && (m[0] & 1) == 1);
    var buf: u32[>..] = [];
    buf.resize(6 * n, 0);
    let x = buf[..n];
    let y = buf[n..2 * n];
    let u = buf[2 * n..3 * n];
    let v = buf[3 * n..4 * n];
    let half = buf[4 * n..5 * n];                // (m + 1) / 2
    let one = buf[5 * n..];
    for i in n { x[i] = a[i]; y[i] = m[i]; half[i] = m[i]; }
    u[0] = 1;
    ct_shr1(half);
    one[0] = 1;
    ct_add(half, half, one);                     // m odd: no carry
    for i in 64 * n {
        let odd = x[0] & 1;
        let swap = ct_mask(odd & ct_lt(x, y));
        ct_cswap(swap, x, y);
        ct_cswap(swap, u, v);
        let take = ct_mask(odd);
        ct_sub_masked(x, y, take);               // x >= y here: no borrow
        ct_add_masked(u, m, ct_mask(ct_sub_masked(u, v, take)));
        ct_shr1(x);
        let uodd = ct_mask(u[0] & 1);
        ct_shr1(u);
        ct_add_masked(u, half, uodd);            // u/2 mod m: (u - 1)/2 + (m + 1)/2
    }
    let ok = ct_is_one(y);
    ct_select(r, ct_mask(ok), v, x);             // x is 0 by now
    return ok;
}


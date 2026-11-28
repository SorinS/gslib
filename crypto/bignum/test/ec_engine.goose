// The fixed-width engine's paths against each other, on all eight curves:
// the comb's precomputed table entries against the window method's k G;
// k G by the comb (Jacobian with mixed additions on the a = -3 curves)
// against k G by the window method for edge scalars (1, 2, n - 2, n - 1,
// one tooth or column set, every column 15) and random ones; and u1 G +
// u2 Q of verification (variable time: Jacobian, width-5 NAF) against the
// sum of two constant-time multiplications, including the cases where its
// additions meet a doubling or infinity (Q = G with u1 = u2 or u1 = -u2).
import std;
import gslib from "../../..";
import gslib.crypto.bignum;
import gslib.crypto.bignum.ec;

var failures = 0;
var checks = 0;

fn check(what: const u8[:], ok: bool) {
    checks++;
    if !ok { failures++; if failures <= 10 { print("FAIL ", what); } }
}

// Two points equal as affine points (or both at infinity).
fn same(c: const bignum::Curve&, p: bignum::EcPoint, q: bignum::EcPoint) -> bool {
    let px, py, pok = bignum::ec_affine(c, p);
    let qx, qy, qok = bignum::ec_affine(c, q);
    if !pok || !qok { return pok == qok; }
    return px == qx && py == qy;
}

fn zero(c: const bignum::Curve&) -> u32[..18] {
    var k: u32[..18] = [];
    k.resize(c.nl, 0);
    return k;
}

fn set_bit(k: u32[..18]&, i: i64) { k[i / 32] |= (1 as u32) << (i % 32) as! u32; }

// n - v for a small v.
fn n_minus(c: const bignum::Curve&, v: u32) -> u32[..18] {
    var k = zero(c);
    var borrow: u64 = v;
    for i in c.nl {
        let ni: u64 = c.n[i];
        let t = ni - borrow;
        k[i] = t as! u32;
        borrow = (t >> 32) & 1;
    }
    return k;
}

// k G by the comb (ec_mul_base) and by the window method (ec_mul).
fn base_vs_window(c: const bignum::Curve&, k: const u32[:], what: const u8[:]) {
    let g = bignum::ec_generator(c);
    check(what, same(c, bignum::ec_mul_base(c, k), bignum::ec_mul(c, k, g)));
}

fn random_scalar(c: const bignum::Curve&) -> u32[..18] {
    var sk: u8[>..] = [];
    sk.resize(c.len, 0);
    loop {
        entropy::random_bytes(sk);
        let k, ok = bignum::ec_scalar(c, sk);
        if ok { return k; }
    }
}

fn curve(c: bignum::Curve) {
    let d = (c.bits + 3) / 4;
    let g = bignum::ec_generator(c);
    // Table entry t is the multiple sum of 2^(i d) for the bits i of t.
    for t in 1..16 {
        var k = zero(c);
        for i in 4 { if (t >> i) & 1 == 1 { set_bit(k, i * d); } }
        var e = bignum::ec_infinity(c);
        e.x = c.tx[t - 1];
        e.y = c.ty[t - 1];
        var one = zero(c);
        one[0] = 1;
        e.z = bignum::to_mont(c, one[..]);
        check("table entry", same(c, e, bignum::ec_mul(c, k[..], g)));
    }
    var k = zero(c);
    k[0] = 1;
    base_vs_window(c, k[..], "1 G");
    k[0] = 2;
    base_vs_window(c, k[..], "2 G");
    base_vs_window(c, n_minus(c, 1)[..], "(n - 1) G");
    base_vs_window(c, n_minus(c, 2)[..], "(n - 2) G");
    // One tooth: 2^(i d) and 2^(i d + d - 1); every column 15: 2^(3d) + ... below n.
    for i in 4 {
        k = zero(c);
        set_bit(k, i * d);
        base_vs_window(c, k[..], "one tooth, column 0");
        if i < 3 {
            k = zero(c);
            set_bit(k, i * d + d - 1);
            base_vs_window(c, k[..], "one tooth, top column");
        }
    }
    k = zero(c);
    for b in 3 * d { set_bit(k, b); }
    base_vs_window(c, k[..], "three teeth full");
    for r in 8 { base_vs_window(c, random_scalar(c)[..], "random"); }

    // k Q by the signed windows against the variable-time NAF: runs of
    // ones (every digit negative, the carry running to the top window), a
    // lone 16 or 31 in each window, n - 1.
    let qq = bignum::ec_mul_base(c, random_scalar(c)[..]);
    for len in [5, 31, 64, c.bits - 2, c.bits - 1] {
        k = zero(c);
        for b in len { set_bit(k, b); }
        check("k Q ones", same(c, bignum::ec_mul(c, k[..], qq), bignum::ec_mul2_vartime(c, zero(c)[..], qq, k[..])));
    }
    let last = c.bits / 5 - 1;
    for i in [0, 1, 2, last / 2, last - 1, last] {
        k = zero(c);
        set_bit(k, 5 * i + 4);
        check("k Q 16", same(c, bignum::ec_mul(c, k[..], qq), bignum::ec_mul2_vartime(c, zero(c)[..], qq, k[..])));
        for b in 5 { set_bit(k, 5 * i + b); }
        check("k Q 31", same(c, bignum::ec_mul(c, k[..], qq), bignum::ec_mul2_vartime(c, zero(c)[..], qq, k[..])));
    }
    // n - 2j: the last window's addition is a doubling for one of these
    // (n - 18 on P-521, a Wycheproof case).
    for j in 1..17 {
        let nj = n_minus(c, (2 * j) as! u32);
        check("(n - 2j) Q", same(c, bignum::ec_mul(c, nj[..], qq), bignum::ec_mul2_vartime(c, zero(c)[..], qq, nj[..])));
        let ng = n_minus(c, (2 * j) as! u32);
        base_vs_window(c, ng[..], "(n - 2j) G");
    }
    let nm = n_minus(c, 1);
    check("(n - 1) Q", same(c, bignum::ec_mul(c, nm[..], qq), bignum::ec_mul2_vartime(c, zero(c)[..], qq, nm[..])));

    // Verification's u1 G + u2 Q.
    for r in 6 {
        let u1 = random_scalar(c);
        let u2 = random_scalar(c);
        let q = bignum::ec_mul_base(c, random_scalar(c)[..]);
        let a = bignum::ec_mul_base(c, u1[..]);
        let b = bignum::ec_mul(c, u2[..], q);
        let want = bignum::ec_add(c, a, b);
        check("u1 G + u2 Q", same(c, bignum::ec_mul2_vartime(c, u1[..], q, u2[..]), want));
    }
    // Q = G: u1 = u2 (the additions meet doublings), u2 = n - u1 (infinity),
    // u1 = 0 or u2 = 0, and the edge scalars.
    let u = random_scalar(c);
    let twice = bignum::ec_mul_base(c, bignum::nadd(c, u[..], u[..])[..]);
    check("u G + u G", same(c, bignum::ec_mul2_vartime(c, u[..], g, u[..]), twice));
    var nu = zero(c);
    bignum::ct_mod_sub(nu[..], zero(c)[..], u[..], c.n[..]);
    check("u G - u G", same(c, bignum::ec_mul2_vartime(c, u[..], g, nu[..]), bignum::ec_infinity(c)));
    let q = bignum::ec_mul_base(c, random_scalar(c)[..]);
    check("0 G + u Q", same(c, bignum::ec_mul2_vartime(c, zero(c)[..], q, u[..]), bignum::ec_mul(c, u[..], q)));
    check("u G + 0 Q", same(c, bignum::ec_mul2_vartime(c, u[..], q, zero(c)[..]), bignum::ec_mul_base(c, u[..])));
    let nm1 = n_minus(c, 1);
    let a = bignum::ec_mul_base(c, nm1[..]);
    let b = bignum::ec_mul(c, nm1[..], q);
    let want = bignum::ec_add(c, a, b);
    check("(n - 1) G + (n - 1) Q", same(c, bignum::ec_mul2_vartime(c, nm1[..], q, nm1[..]), want));
}

fn jsame<T>(c: const bignum::Curve&, k: const bignum::FCurve<T>&, p: const bignum::FPoint<T>&,
            q: bignum::EcPoint) -> bool {
    let pp = bignum::fx_from_jac(k, p);
    return same(c, bignum::fx_store(c, pp), q);
}

// The variable-time Jacobian additions on their exceptions (a = -3
// curves): p + p is the doubling, p + (-p) and p + infinity.
fn vartime_adds<T>(c: const bignum::Curve&, z: T) {
    let k = bignum::fx_curve(c, z);
    let g = bignum::ec_generator(c);
    let g2 = bignum::ec_add(c, g, g);
    let gp = bignum::fx_point(g, z);
    let p = bignum::fx_to_jac(k, gp);                              // Z = 1: affine too
    let q = bignum::fx_jdbl(k, p);
    let np = bignum::fx_neg(k, p);
    let inf = bignum::fx_jinf(k);
    let a1 = bignum::fx_jadd_vartime(k, p, p);
    check("jadd p + p", jsame(c, k, a1, g2));
    let a2 = bignum::fx_jmadd_vartime(k, p, p);
    check("jmadd p + p", jsame(c, k, a2, g2));
    let a3 = bignum::fx_jadd_vartime(k, q, np);
    check("jadd 2p - p", jsame(c, k, a3, g));
    let a4 = bignum::fx_jadd_vartime(k, p, np);
    check("jadd p - p", bignum::fx_is_zero(a4.z) == 1);
    let a5 = bignum::fx_jmadd_vartime(k, p, np);
    check("jmadd p - p", bignum::fx_is_zero(a5.z) == 1);
    let a6 = bignum::fx_jadd_vartime(k, inf, q);
    check("jadd inf + q", jsame(c, k, a6, g2));
    let a7 = bignum::fx_jmadd_vartime(k, inf, p);
    check("jmadd inf + p", jsame(c, k, a7, g));
    let a8 = bignum::fx_jadd(k, q, p);                              // the constant-time one
    let a9 = bignum::fx_jmadd(k, q, p);
    let g3 = bignum::ec_add(c, g2, g);
    check("jadd 2p + p", jsame(c, k, a8, g3));
    check("jmadd 2p + p", jsame(c, k, a9, g3));
    let a10 = bignum::fx_jmadd(k, inf, p);
    check("jmadd inf + p (ct)", jsame(c, k, a10, g));
}

fn adds(c: bignum::Curve) {
    const for <N> in [4, 6, 8, 9] {
        if c.nl == 2 * N {
            let z: u64[N] = [0; N];
            vartime_adds(c, z);
        }
    }
}

// The dedicated field multiplications against BigInt: P-256's Montgomery
// product (a b / 2^256 mod p, checked as (product) 2^256 = a b) and P-521's
// plain one, on edge values (0, 1, p - 1, all-ones limbs below p) whose
// carries run the furthest, and random ones.
fn field_values(c: const bignum::Curve&) -> u32[..18][>..] {
    var vs: u32[..18][>..] = [];
    var v = zero(c);
    vs.push(v);
    v[0] = 1;
    vs.push(v);
    v = c.p;
    v[0] -= 1;
    vs.push(v);                                                    // p - 1
    v[0] -= 1;
    vs.push(v);                                                    // p - 2
    for i in c.nl { v[i] = c.p[i]; }
    for i in c.nl / 2 { v[i] = 0xffffffff; }
    if bignum::ct_lt(v[..], c.p[..]) == 1 { vs.push(v); }
    v = zero(c);
    for i in c.nl - 1 { v[i] = 0xffffffff; }
    if bignum::ct_lt(v[..], c.p[..]) == 1 { vs.push(v); }
    for r in 6 {
        // Below 2^bits (as wide as p), so below 2p: one subtraction.
        var b: u8[>..] = [];
        b.resize(c.len, 0);
        entropy::random_bytes(b);
        if c.bits % 8 != 0 { b[0] &= ((1 << (c.bits % 8)) - 1) as! u8; }
        v = zero(c);
        bignum::limbs_from_be(v[..], b);
        bignum::ct_cond_sub(v[..], 0, c.p[..]);
        vs.push(v);
    }
    return vs;
}

fn field_p256() {
    let c = bignum::p256();
    let p = bignum::big_of(c.p);
    let vs = field_values(c);
    var pm: u64[4] = [0; 4];
    bignum::load64(pm, c.p[..]);
    for &a in vs {
        for &b in vs {
            var x: u64[4] = [0; 4];
            var y: u64[4] = [0; 4];
            bignum::load64(x, a[..]);
            bignum::load64(y, b[..]);
            var r: u64[4] = [0; 4];
            var g: u64[4] = [0; 4];
            bignum::p256_mul(r, x, y);
            bignum::mont_mul64(g, x, y, pm, 1);
            check("p256_mul", r == g);
            bignum::p256_sqr(r, x);
            bignum::mont_mul64(g, x, x, pm, 1);
            check("p256_sqr", r == g);
            var out: u32[8] = [0; 8];
            bignum::p256_mul(r, x, y);
            bignum::store64(out[..], r);
            // out 2^256 = a b mod p
            var sh: u32[16] = [0; 16];
            for i in 8 { sh[8 + i] = out[i]; }
            let lhs = bignum::rem(bignum::big_of(sh), p);
            let rhs = bignum::rem(bignum::mul(bignum::big_of(a), bignum::big_of(b)), p);
            check("p256_mul vs BigInt", bignum::to_bytes_be(lhs, 32) == bignum::to_bytes_be(rhs, 32));
        }
    }
}

fn field_p521() {
    let c = bignum::p521();
    let p = bignum::big_of(c.p);
    let vs = field_values(c);
    for &a in vs {
        for &b in vs {
            var x: u64[9] = [0; 9];
            var y: u64[9] = [0; 9];
            bignum::load64(x, a[..]);
            bignum::load64(y, b[..]);
            var r: u64[9] = [0; 9];
            var out: u32[18] = [0; 18];
            let want = bignum::to_bytes_be(bignum::rem(bignum::mul(bignum::big_of(a), bignum::big_of(b)), p), 66);
            bignum::p521_mul(r, x, y);
            bignum::store64(out[..], r);
            check("p521_mul", bignum::to_bytes_be(bignum::big_of(out), 66) == want);
            bignum::p521_sqr(r, x);
            bignum::store64(out[..], r);
            let want2 = bignum::to_bytes_be(bignum::rem(bignum::mul(bignum::big_of(a), bignum::big_of(a)), p), 66);
            check("p521_sqr", bignum::to_bytes_be(bignum::big_of(out), 66) == want2);
        }
    }
}

fn main() {
    field_p256();
    field_p521();
    adds(bignum::p224());
    adds(bignum::p256());
    adds(bignum::p384());
    adds(bignum::p521());
    curve(bignum::p224());
    curve(bignum::p256());
    curve(bignum::p384());
    curve(bignum::p521());
    curve(bignum::bp256());
    curve(bignum::bp384());
    curve(bignum::bp512());
    curve(bignum::secp256k1());
    print("ec engine: ", checks, " checks, ", failures, " failed");
    if failures > 0 { exit(1); }
}

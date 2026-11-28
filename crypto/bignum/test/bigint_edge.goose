// The 64-bit word kernels at their edges: every case in
// vectors/bigint_edge.txt (scripts/bigint_edge_vectors.py, from Python's
// integers), then randomized cross-checks: the schoolbook and Karatsuba
// products and squares against each other on words that are mostly all
// ones or zero, and q b + r == a with 0 <= r < b for the division.
import std;
import gslib from "../../..";
import gslib.crypto.bignum;

var failures = 0;
var cases = 0;

fn hx(s: const u8[:]) -> bignum::BigInt {
    let v, ok = bignum::parse(s, 16);
    assert(ok);
    return v;
}

fn check(line: const u8[:], got, want: const u8[:]) {
    cases++;
    let g = bignum::to_hex(got);
    if g != want {
        failures++;
        if failures <= 10 { print("FAIL: ", line[..::min(line.len, 120)], "\n  got  ", g, "\n  want ", want); }
    }
}

fn small(s: const u8[:]) -> i64 {
    let v, ok = bignum::to_i64(hx(s));
    assert(ok);
    return v;
}

fn vectors() {
    let text = embed_file("vectors/bigint_edge.txt");
    for line in split(text, '\n') {
        let w = words(line);
        if w.len == 0 { continue; }
        let op = w[0];
        if op == "add" { check(line, bignum::add(hx(w[1]), hx(w[2])), w[3]); }
        else if op == "sub" { check(line, bignum::sub(hx(w[1]), hx(w[2])), w[3]); }
        else if op == "mul" { check(line, bignum::mul(hx(w[1]), hx(w[2])), w[3]); }
        else if op == "sqr" { check(line, bignum::sqr(hx(w[1])), w[2]); }
        else if op == "divmod" {
            let q, r = bignum::divmod(hx(w[1]), hx(w[2]));
            check(line, q, w[3]);
            check(line, r, w[4]);
        } else if op == "modpow" { check(line, bignum::modpow(hx(w[1]), hx(w[2]), hx(w[3])), w[4]); }
        else if op == "shl" { check(line, bignum::shl(hx(w[1]), small(w[2])), w[3]); }
        else if op == "shr" { check(line, bignum::shr(hx(w[1]), small(w[2])), w[3]); }
        else { print("unknown op ", op); failures++; }
    }
}

// A word that is all ones half the time, zero an eighth of the time.
fn edge_word(r: rng&) -> u64 {
    let k = r.rand_u64() % 8;
    if k < 4 { return 18446744073709551615; }
    if k == 4 { return 0; }
    return r.rand_u64();
}

fn edge_words(r: rng&, n: i64) -> u64[>..] {
    var out: u64[>..] = [];
    for i in n { out.push(edge_word(r)); }
    return out;
}

fn fail(what: const u8[:], n: i64) {
    failures++;
    if failures <= 10 { print("FAIL: ", what, " at ", n, " words"); }
}

// Products and squares by both methods, n words by m.
fn cross_check(r: rng&, n: i64, m: i64) {
    let a = edge_words(r, n);
    let b = edge_words(r, m);
    var p1: u64[>..] = [];
    p1.resize(n + m, 0);
    var p2: u64[>..] = [];
    p2.resize(n + m, 0);
    var scratch: u64[>..<] = [];
    bignum::w_mul_school(p1, a, b);
    bignum::w_mul_kara(p2, a, b, scratch);
    cases++;
    if p1 != p2 { fail("w_mul_kara", n); }
    var s1: u64[>..] = [];
    s1.resize(2 * n, 0);
    var s2: u64[>..] = [];
    s2.resize(2 * n, 0);
    var s3: u64[>..] = [];
    s3.resize(2 * n, 0);
    bignum::w_sqr_school(s1, a);
    bignum::w_sqr_kara(s2, a, scratch);
    bignum::w_mul_school(s3, a, a);
    cases++;
    if s1 != s3 || s2 != s3 { fail("w_sqr", n); }
}

// The value of words, through their limbs.
fn of_words(w: const u64[:]) -> bignum::BigInt {
    var limbs: u32[>..] = [];
    for x in w { limbs.push(x as! u32); limbs.push((x >> 32) as! u32); }
    return bignum::big_of(limbs);
}

// a == q b + r and 0 <= r < b, for a of n words and b of m.
fn div_check(r: rng&, n: i64, m: i64) {
    let a = of_words(edge_words(r, n));
    var bw = edge_words(r, m);
    // The divisor's top word around 2^63, half the time.
    let tops: u64[4] = [9223372036854775808, 9223372036854775807, 9223372036854775809, 1];
    if r.rand_u64() % 2 == 0 { bw[m - 1] = tops[(r.rand_u64() % 4) as! i64]; }
    let b = of_words(bw);
    if bignum::is_zero(b) { return; }
    let q, rem = bignum::divmod(a, b);
    cases++;
    if !bignum::eq(bignum::add(bignum::mul(q, b), rem), a) || bignum::is_neg(rem) || !bignum::lt(rem, b) {
        fail("divmod", n);
    }
}

fn main() {
    vectors();
    var r = rng { 20261124 };
    for n in 1..100 {
        cross_check(r, n, n);
        cross_check(r, n + (r.rand_u64() % 40) as! i64, n);
    }
    let big: i64[6] = [128, 160, 199, 256, 300, 511];
    for n in big { cross_check(r, n, n); cross_check(r, n, n / 3 + 1); }
    for k in 400 {
        let m = 1 + (r.rand_u64() % 12) as! i64;
        div_check(r, m + (r.rand_u64() % 12) as! i64, m);
    }
    print("bigint edge cases: ", cases, " checks, ", failures, " failed");
    assert(failures == 0);
}

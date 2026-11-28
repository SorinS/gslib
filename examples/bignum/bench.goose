// Timings: schoolbook against Karatsuba multiplication and squaring on
// 64-bit words by operand size (to place KARA_WORDS and KARA_SQR_WORDS),
// and a few whole computations.
//
//   goose build examples/bignum/bench.goose && examples/bignum/bench
import std;
import os;
import gslib from "../..";
import gslib.crypto.bignum;

fn random_words(r: rng&, n: i64) -> u64[>..] {
    var out: u64[>..] = [];
    for i in n { out.push(r.rand_u64() | 1); }
    return out;
}

fn main() {
    var r = rng { 1 };
    print("words  mul: schoolbook us  karatsuba us  sqr: schoolbook us  karatsuba us");
    let sizes: i64[10] = [16, 24, 32, 40, 48, 64, 80, 96, 128, 512];
    for n in sizes {
        let a = random_words(r, n);
        let b = random_words(r, n);
        var out: u64[>..] = [];
        out.resize(2 * n, 0);
        var scratch: u64[>..<] = [];
        let reps = ::max(1, 2000000 / (n * n));
        var t0 = clock();
        for i in reps { bignum::w_mul_school(out, a, b); }
        let ts = (clock() - t0) / reps * 1000000.0;
        t0 = clock();
        for i in reps { bignum::w_mul_kara(out, a, b, scratch); }
        let tk = (clock() - t0) / reps * 1000000.0;
        t0 = clock();
        for i in reps { bignum::w_sqr_school(out, a); }
        let ss = (clock() - t0) / reps * 1000000.0;
        t0 = clock();
        for i in reps { bignum::w_sqr_kara(out, a, scratch); }
        let sk = (clock() - t0) / reps * 1000000.0;
        print(n, "  ", ts, "  ", tk, "  ", ss, "  ", sk);
    }
    var t0 = clock();
    var f = bignum::one();
    for i in 1..10001 { bignum::mul_add_small_to(f, i as u32, 0); }
    let digits = bignum::to_str(f).len;
    print("10000! (", digits, " digits) computed and printed in ", ((clock() - t0) * 1000.0) as! i64, " ms");

    t0 = clock();
    let m = bignum::sub(bignum::shl(bignum::one(), 2048), bignum::big(1557));
    let e = bignum::sub(m, bignum::big(2));
    let x = bignum::modpow(bignum::big(3), e, m);
    print("2048-bit modpow in ", ((clock() - t0) * 1000.0) as! i64, " ms");

    t0 = clock();
    let big1 = bignum::pow(bignum::big(3), 200000);
    let sq = bignum::mul(big1, big1);
    print("3^200000 squared (", bignum::bit_len(sq), " bits) in ", ((clock() - t0) * 1000.0) as! i64, " ms");
}

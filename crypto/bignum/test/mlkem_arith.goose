// ML-KEM's arithmetic and sampling, piece by piece, against plain
// definitions: Barrett reduction on every i16, Montgomery reduction over
// its whole input range |a| < q 2^15 (all of the middle, the ends, and
// random values), Compress_d and Decompress_d on every input, ByteEncode_d
// and ByteDecode_d against a bit-by-bit packing, the NTT and the
// NTT-domain products against schoolbook multiplication mod X^256 + 1 on
// random and extreme coefficients, and the two-state Keccak, sampling and
// noise against their one-state forms.
import std;
import gslib from "../../..";
import gslib.crypto.bignum;
import gslib.crypto.bignum.sha3;
import gslib.crypto.bignum.mlkem;

var failures = 0;
var checks = 0;

fn check(what: const u8[:], ok: bool) {
    checks++;
    if !ok { failures++; if failures <= 10 { print("FAIL ", what); } }
}

let Q: i64 = 3329;

fn modq(x: i64) -> i64 { x % Q }

// The polynomial product a b mod (X^256 + 1, q), coefficients in [0, q).
fn schoolbook(a: const i16[:], b: const i16[:]) -> i64[256] {
    var c: i64[512] = [0; 512];
    for i in 256 {
        for j in 256 { c[i + j] = modq(c[i + j] + modq(a[i]) * modq(b[j])); }
    }
    var r: i64[256] = [0; 256];
    for i in 256 { r[i] = modq(c[i] - c[i + 256]); }
    return r;
}

// Coefficients of one of the test shapes: random in (-q, q), all q - 1,
// all -(q - 1), alternating extremes, or small (noise-sized).
fn shape(f: i16[:], r: rng&, kind: i64) {
    for i in 256 {
        let v: i64 = if kind == 0 { (r.rand_u64() % 6657) as! i64 - 3328 }
            else if kind == 1 { 3328 }
            else if kind == 2 { -3328 }
            else if kind == 3 { if i % 2 == 0 { 3328 } else { -3328 } }
            else { (r.rand_u64() % 7) as! i64 - 3 };
        f[i] = v as! i16;
    }
}

fn reductions(r: rng&) {
    // Barrett: every i16, to the centered representative.
    var ok = true;
    for v in 65536 {
        let a = (v - 32768) as! i16;
        let b: i64 = bignum::mlkem_barrett(a);
        if modq(b - a) != 0 || b < -1664 || b > 1664 { ok = false; }
    }
    check("barrett on every i16", ok);
    // Montgomery: a R^-1 in (-q, q) for |a| < q 2^15.
    let top: i64 = 3329 * 32768 - 1;
    ok = true;
    var n = 0;
    while n < 300000 {
        let a: i64 = if n < 100000 { n - 50000 }
            else if n < 150000 { top - (n - 100000) }
            else if n < 200000 { -top + (n - 150000) }
            else { (r.rand_u64() % (2 * top + 1) as! u64) as! i64 - top };
        let m: i64 = bignum::mlkem_mont(a as! i32);
        if modq(m * 65536 - a) != 0 || m <= -Q || m >= Q { ok = false; }
        n++;
    }
    check("montgomery over |a| < q 2^15", ok);
    // fqmul on products up to the bound, and canon on (-q, q).
    ok = true;
    for t in 100000 {
        let a = ((r.rand_u64() % 8191) as! i64 - 4095) as! i16;
        let b = ((r.rand_u64() % 6657) as! i64 - 3328) as! i16;
        let m: i64 = bignum::mlkem_fqmul(a, b);
        if modq(m * 65536 - (a as i64) * b) != 0 || m <= -Q || m >= Q { ok = false; }
    }
    check("fqmul", ok);
    ok = true;
    for v in 6657 {
        let x = (v - 3328) as! i16;
        let c: i64 = bignum::mlkem_canon(x);
        if c < 0 || c >= Q || modq(c - x) != 0 { ok = false; }
    }
    check("canon on (-q, q)", ok);
}

fn compression() {
    let ds: i64[5] = [1, 4, 5, 10, 11];
    for d in ds {
        var ok = true;
        for x in 3329 {
            // round(2^d x / q) mod 2^d, as an exact fraction.
            let want = ((2 * (x << d) + Q) / (2 * Q)) % (1 << d);
            if bignum::mlkem_compress(x as! i16, d) != want { ok = false; }
        }
        check("compress on [0, q)", ok);
        ok = true;
        for y in 1 << d {
            let want = (2 * Q * y + (1 << d)) / (2 << d);
            if bignum::mlkem_decompress(y as! u16, d) != want { ok = false; }
        }
        check("decompress on [0, 2^d)", ok);
    }
}

fn packing(r: rng&) {
    let ds: i64[6] = [1, 4, 5, 10, 11, 12];
    for d in ds {
        for t in 20 {
            var v: u16[256] = [0; 256];
            for i in 256 {
                v[i] = if t == 0 { ((1 << d) - 1) as! u16 } else { (r.rand_u64() & ((1 << d) - 1)) as! u16 };
            }
            var out: u8[>..] = [];
            out.resize(32 * d, 0);
            bignum::mlkem_pack(out, v, d);
            // Bit j of value i is bit d i + j of the output, little-endian.
            var ok = true;
            for i in 256 {
                for j in d {
                    let bit = d * i + j;
                    if (out[bit / 8] >> (bit % 8)) & 1 != (v[i] >> j) & 1 { ok = false; }
                }
            }
            check("pack", ok);
            var back: u16[256] = [0; 256];
            bignum::mlkem_unpack(back, out, d);
            check("unpack", back == v);
        }
    }
}

fn ntt_products(r: rng&) {
    for kind in 5 {
        for t in 4 {
            var a: i16[256] = [0; 256];
            var b: i16[256] = [0; 256];
            shape(a, r, kind);
            shape(b, r, if t % 2 == 0 { kind } else { 0 });
            let want = schoolbook(a, b);
            var fa = a;
            var fb = b;
            bignum::mlkem_ntt(fa);
            bignum::mlkem_ntt(fb);
            var ok = true;
            for x in fa { if x < -1664 || x > 1664 { ok = false; } }
            check("ntt output reduced", ok);
            var c: i16[256] = [0; 256];
            bignum::mlkem_basemul_acc(c, fa, fb, 1);
            bignum::mlkem_ntt_inv(c);
            ok = true;
            for i in 256 {
                if c[i] <= -3329 || c[i] >= 3329 || modq(c[i] - want[i]) != 0 { ok = false; }
            }
            check("ntt product against schoolbook", ok);
            // The inverse NTT alone undoes the NTT up to its factor R.
            var g = a;
            bignum::mlkem_ntt(g);
            bignum::mlkem_ntt_inv(g);
            ok = true;
            for i in 256 { if modq(g[i] - (a[i] as i64) * 65536) != 0 { ok = false; } }
            check("ntt_inv of ntt", ok);
        }
    }
    // The sum of k products, with a's coefficients up to 2^12 - 1 (a
    // decapsulation key's, which are not checked against q) and b's at the
    // reduced bound q/2, against MultiplyNTTs's formula.
    for k in 2..5 {
        for t in 6 {
            var a: i16[1024] = [0; 1024];
            var b: i16[1024] = [0; 1024];
            for i in 256 * k {
                a[i] = (if t == 0 { 4095 } else { r.rand_u64() % 4096 }) as! i16;
                b[i] = (if t == 0 { -1664 } else if t == 1 { 1664 } else { (r.rand_u64() % 3329) as! i64 - 1664 }) as! i16;
            }
            var c: i16[256] = [0; 256];
            bignum::mlkem_basemul_acc(c, a[..256 * k], b[..256 * k], k);
            var ok = true;
            for i in 128 {
                var w0: i64 = 0;
                var w1: i64 = 0;
                let gamma: i64 = bignum::MLKEM_GAMMAS[i];
                for j in k {
                    let p = 256 * j + 2 * i;
                    let a0: i64 = a[p]; let a1: i64 = a[p + 1];
                    let b0: i64 = b[p]; let b1: i64 = b[p + 1];
                    // gamma is in Montgomery form, so it carries a factor R.
                    w0 = modq(w0 + a0 * b0 * 65536 + a1 * b1 * gamma);
                    w1 = modq(w1 + (a0 * b1 + a1 * b0) * 65536);
                }
                // c = w R^-1 R^-1... c R = (sum) here, as w is (sum) R.
                let c0: i64 = c[2 * i];
                let c1: i64 = c[2 * i + 1];
                if modq(c0 * 65536 * 65536 - w0) != 0 || modq(c1 * 65536 * 65536 - w1) != 0 { ok = false; }
                if c0 <= -Q || c0 >= Q || c1 <= -Q || c1 >= Q { ok = false; }
            }
            check("basemul_acc against MultiplyNTTs", ok);
        }
    }
}

fn multi_state(r: rng&) {
    for t in 20 {
        var a: u64[25] = [0; 25];
        var b: u64[25] = [0; 25];
        for i in 25 { a[i] = r.rand_u64(); b[i] = if t == 0 { a[i] } else { r.rand_u64() }; }
        var a1 = a;
        var b1 = b;
        bignum::keccak_f2(a, b);
        bignum::keccak_f(a1);
        bignum::keccak_f(b1);
        check("keccak_f2 against keccak_f", a == a1 && b == b1);
    }
    var rho: u8[32] = [0; 32];
    for t in 8 {
        for i in 32 { rho[i] = r.rand_u64() as! u8; }
        let x0 = r.rand_u64() as! u8; let y0 = r.rand_u64() as! u8;
        let x1 = r.rand_u64() as! u8; let y1 = r.rand_u64() as! u8;
        var f: i16[256] = [0; 256];
        var g: i16[256] = [0; 256];
        var f1: i16[256] = [0; 256];
        var g1: i16[256] = [0; 256];
        bignum::mlkem_sample_ntt2(f, g, rho, x0, y0, x1, y1);
        bignum::mlkem_sample_ntt(f1, rho, x0, y0);
        bignum::mlkem_sample_ntt(g1, rho, x1, y1);
        check("sample_ntt2 against sample_ntt", f == f1 && g == g1);
        for eta in 2..4 {
            bignum::mlkem_cbd2(f, g, rho, x0, x1, eta);
            bignum::mlkem_cbd(f1, rho, x0, eta);
            bignum::mlkem_cbd(g1, rho, x1, eta);
            var ok = f == f1 && g == g1;
            for v in f { if v < -eta || v > eta { ok = false; } }
            check("cbd2 against cbd", ok);
        }
    }
    // The matrix and the noise vectors, entry by entry.
    for k in 2..5 {
        for i in 32 { rho[i] = r.rand_u64() as! u8; }
        var m: i16[4096] = [0; 4096];
        for tr in 2 {
            let transpose = tr == 1;
            bignum::mlkem_matrix(m[..256 * k * k], rho, k, transpose);
            var ok = true;
            for i in k {
                for j in k {
                    var f: i16[256] = [0; 256];
                    if transpose { bignum::mlkem_sample_ntt(f, rho, i as! u8, j as! u8); }
                    else { bignum::mlkem_sample_ntt(f, rho, j as! u8, i as! u8); }
                    for x in 256 { if m[256 * (i * k + j) + x] != f[x] { ok = false; } }
                }
            }
            check("matrix entries", ok);
        }
        let eta1 = if k == 2 { 3 } else { 2 };
        var nz: i16[2304] = [0; 2304];
        bignum::mlkem_noise(nz[..256 * (2 * k + 1)], rho, 2 * k + 1, k, eta1);
        var ok = true;
        for i in 2 * k + 1 {
            var f: i16[256] = [0; 256];
            bignum::mlkem_cbd(f, rho, i as! u8, if i < k { eta1 } else { 2 });
            for x in 256 { if nz[256 * i + x] != f[x] { ok = false; } }
        }
        check("noise polynomials", ok);
    }
}

fn main() {
    var r = rng { 203 };
    reductions(r);
    compression();
    packing(r);
    ntt_products(r);
    multi_state(r);
    print("mlkem arith: ", checks, " checks, ", failures, " failed");
    assert(failures == 0);
}

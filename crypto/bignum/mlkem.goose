// bignum.mlkem: ML-KEM (FIPS 203), the module-lattice key encapsulation
// mechanism: ML-KEM-512, ML-KEM-768 and ML-KEM-1024 (k = 2, 3, 4), with
// the 64-byte seed as the private key, as Go's crypto/mlkem keeps it.
//
// Polynomials are 256 coefficients mod q = 3329 in i16s, as in the
// reference implementation (pq-crystals/kyber, PQClean): Montgomery
// multiplication with R = 2^16, Barrett reduction to a centered
// representative, and lazy reduction in the NTT, so that clang can
// vectorize the butterflies eight coefficients to a NEON register. Every
// reduction is a multiply and shift, never a division, so nothing depends
// on secret values in time (Compress included, the KyberSlash pitfall).
// Decapsulation re-encrypts and selects the implicit rejection key with a
// mask.

namespace bignum;

import std;
import crypto.bignum.ct;
import crypto.bignum.sha3;
import entropy;

let MLKEM_Q: i16 = 3329;

// q^-1 mod 2^16, for Montgomery reduction.
let MLKEM_QINV: u16 = 62209;

// zeta^BitRev7(i) R mod q for zeta = 17 (FIPS 203 §4.3), centered, and
// gamma_i = zeta^(2 BitRev7(i) + 1) R mod q: the NTT's twiddles in
// Montgomery form, so that a Montgomery multiplication by one is a plain
// multiplication by the root.
let MLKEM_ZETAS: i16[128] = [
    -1044, -758, -359, -1517, 1493, 1422, 287, 202, -171, 622, 1577, 182, 962, -1202, -1474, 1468,
    573, -1325, 264, 383, -829, 1458, -1602, -130, -681, 1017, 732, 608, -1542, 411, -205, -1571,
    1223, 652, -552, 1015, -1293, 1491, -282, -1544, 516, -8, -320, -666, -1618, -1162, 126, 1469,
    -853, -90, -271, 830, 107, -1421, -247, -951, -398, 961, -1508, -725, 448, -1065, 677, -1275,
    -1103, 430, 555, 843, -1251, 871, 1550, 105, 422, 587, 177, -235, -291, -460, 1574, 1653,
    -246, 778, 1159, -147, -777, 1483, -602, 1119, -1590, 644, -872, 349, 418, 329, -156, -75,
    817, 1097, 603, 610, 1322, -1285, -1465, 384, -1215, -136, 1218, -1335, -874, 220, -1187, -1659,
    -1185, -1530, -1278, 794, -1510, -854, -870, 478, -108, -308, 996, 991, 958, -1460, 1522, 1628
];
let MLKEM_GAMMAS: i16[128] = [
    -1103, 1103, 430, -430, 555, -555, 843, -843, -1251, 1251, 871, -871, 1550, -1550, 105, -105,
    422, -422, 587, -587, 177, -177, -235, 235, -291, 291, -460, 460, 1574, -1574, 1653, -1653,
    -246, 246, 778, -778, 1159, -1159, -147, 147, -777, 777, 1483, -1483, -602, 602, 1119, -1119,
    -1590, 1590, 644, -644, -872, 872, 349, -349, 418, -418, 329, -329, -156, 156, -75, 75,
    817, -817, 1097, -1097, 603, -603, 610, -610, 1322, -1322, -1285, 1285, -1465, 1465, 384, -384,
    -1215, 1215, -136, 136, 1218, -1218, -1335, 1335, -874, 874, 220, -220, -1187, 1187, -1659, 1659,
    -1185, 1185, -1530, 1530, -1278, 1278, 794, -794, -1510, 1510, -854, 854, -870, 870, 478, -478,
    -108, 108, -308, 308, 996, -996, 991, -991, 958, -958, -1460, 1460, 1522, -1522, 1628, -1628
];

// The parameter sets, by k.
fn mlkem_eta1(k: i64) -> i64 { if k == 2 { 3 } else { 2 } }
fn mlkem_du(k: i64) -> i64 { if k == 4 { 11 } else { 10 } }
fn mlkem_dv(k: i64) -> i64 { if k == 4 { 5 } else { 4 } }
fn mlkem_ek_len(k: i64) -> i64 { 384 * k + 32 }
fn mlkem_dk_len(k: i64) -> i64 { 768 * k + 96 }
fn mlkem_ct_len(k: i64) -> i64 { 32 * (mlkem_du(k) * k + mlkem_dv(k)) }

// a R^-1 mod q, in (-q, q), for |a| < q 2^15 (Montgomery reduction): t =
// a q^-1 mod 2^16 makes a - t q a multiple of 2^16. The low half wraps in
// a u16 multiply, as the reference's int16_t cast does.
inline fn mlkem_mont(a: i32) -> i16 {
    let t = ((a as! u16) * MLKEM_QINV) as! i16;
    return ((a - (t as i32) * 3329) >> 16) as! i16;
}

// a mod q for any i16 a, centered in [-(q - 1)/2, (q - 1)/2] (Barrett:
// 20159 is 2^26 / q rounded). Done in u32s on a + 10 q, which is positive:
// clang keeps unsigned 32-bit arithmetic 32 bits wide when it vectorizes,
// where the signed form's widened operations cost a scalar multiply per
// lane.
inline fn mlkem_barrett(a: i16) -> i16 {
    let x = ((a as i32) + 33290) as! u32;
    let t = (x * 20159 + (1 << 25)) >> 26;
    return (x - t * 3329) as! i16;
}

// a b R^-1 mod q, in (-q, q).
inline fn mlkem_fqmul(a: i16, b: i16) -> i16 { mlkem_mont((a as i32) * b) }

// x mod q in [0, q) for x in (-q, q), with a mask from the sign.
inline fn mlkem_canon(x: i16) -> i16 { x + ((x >> 15) & 3329) }

// One layer of the NTT (Algorithm 9), blocks of 2 len coefficients from
// twiddle k. Each call has a constant len, so that clang vectorizes the
// butterflies within a block (len 8 and up) with no overlap to rule out.
// No reduction: a layer adds less than q to the largest |coefficient|, so
// inputs below q stay below 8q < 2^15.
inline fn mlkem_ntt_layer(f: i16[:], len: i64, k: i64) {
    for b in 128 / len {
        let z = MLKEM_ZETAS[k + b];
        let s = 2 * len * b;
        for j in len {
            let t = mlkem_fqmul(z, f[s + len + j]);
            let x = f[s + j];
            f[s + len + j] = x - t;
            f[s + j] = x + t;
        }
    }
}

// The NTT of f (|coefficients| < q), reduced: centered, below q/2.
fn mlkem_ntt(f: i16[:]) {
    assert(f.len == 256);
    mlkem_ntt_layer(f, 128, 1);
    mlkem_ntt_layer(f, 64, 2);
    mlkem_ntt_layer(f, 32, 4);
    mlkem_ntt_layer(f, 16, 8);
    mlkem_ntt_layer(f, 8, 16);
    mlkem_ntt_layer(f, 4, 32);
    mlkem_ntt_layer(f, 2, 64);
    for i in 256 { f[i] = mlkem_barrett(f[i]); }
}

// One layer of the inverse NTT (Algorithm 10): the sum reduced, the
// difference (taken the other way round, which the twiddle's sign absorbs)
// multiplied by the twiddle, so every coefficient stays below q.
inline fn mlkem_ntt_inv_layer(f: i16[:], len: i64, k: i64) {
    for b in 128 / len {
        let z = MLKEM_ZETAS[k - b];
        let s = 2 * len * b;
        for j in len {
            let x = f[s + j];
            let y = f[s + len + j];
            f[s + j] = mlkem_barrett(x + y);
            f[s + len + j] = mlkem_fqmul(z, y - x);
        }
    }
}

// The inverse NTT of f (|coefficients| < q), times R (from the factor
// 1441 = R^2 / 128): it undoes the R^-1 a product in the NTT domain
// carries. Coefficients end in (-q, q).
fn mlkem_ntt_inv(f: i16[:]) {
    assert(f.len == 256);
    mlkem_ntt_inv_layer(f, 2, 127);
    mlkem_ntt_inv_layer(f, 4, 63);
    mlkem_ntt_inv_layer(f, 8, 31);
    mlkem_ntt_inv_layer(f, 16, 15);
    mlkem_ntt_inv_layer(f, 32, 7);
    mlkem_ntt_inv_layer(f, 64, 3);
    mlkem_ntt_inv_layer(f, 128, 1);
    for i in 256 { f[i] = mlkem_fqmul(f[i], 1441); }
}

// r = (a_0 b_0 + ... + a_(k-1) b_(k-1)) R^-1 in the NTT domain
// (MultiplyNTTs, Algorithm 11, summed), in (-q, q): a and b hold k
// polynomials each, a's coefficients below 2^12 and b's below q/2 in
// absolute value. Each pair's products are added up across the k terms in
// i32s, below 2^26 < q 2^15, and reduced once.
fn mlkem_basemul_acc(r: i16[:], a: const i16[:], b: const i16[:], k: i64) {
    assert(r.len == 256 && a.len == 256 * k && b.len == 256 * k);
    var c0: i16[128] = [0; 128];
    var c1: i16[128] = [0; 128];
    for j in k {
        let pa = a[256 * j..256 * j + 256];
        let pb = b[256 * j..256 * j + 256];
        assert(pa.len == 256 && pb.len == 256);
        for i in 128 {
            let a0 = pa[2 * i]; let a1 = pa[2 * i + 1];
            let b0 = pb[2 * i]; let b1 = pb[2 * i + 1];
            c0[i] += mlkem_fqmul(mlkem_fqmul(a1, b1), MLKEM_GAMMAS[i]) + mlkem_fqmul(a0, b0);
            c1[i] += mlkem_fqmul(a0, b1) + mlkem_fqmul(a1, b0);
        }
    }
    for i in 128 {
        r[2 * i] = mlkem_barrett(c0[i]);
        r[2 * i + 1] = mlkem_barrett(c1[i]);
    }
}

// ByteEncode_d (Algorithm 5) of 256 values below 2^d into out's 32 d
// bytes: eight values make d bytes, gathered in two words. Each call has a
// constant d, so the shifts are constants once clang unrolls.
inline fn mlkem_pack(out: u8[:], v: const u16[256]&, d: i64) {
    assert(out.len == 32 * d);
    for g in 32 {
        var lo: u64 = 0;
        var hi: u64 = 0;
        for c in 8 {
            let x: u64 = v[8 * g + c];
            let off = c * d;
            if off < 64 { lo = lo | x << off; }
            if off >= 64 { hi = hi | x << (off - 64); } else if off + d > 64 { hi = hi | x >> (64 - off); }
        }
        for i in d { out[d * g + i] = (if i < 8 { lo >> (8 * i) } else { hi >> (8 * (i - 8)) }) as! u8; }
    }
}

// ByteDecode_d (Algorithm 6): the 256 d-bit values of b's 32 d bytes.
inline fn mlkem_unpack(v: u16[256]&, b: const u8[:], d: i64) {
    assert(b.len == 32 * d);
    let mask: u64 = (1 << d) - 1;
    for g in 32 {
        var lo: u64 = 0;
        var hi: u64 = 0;
        for i in d {
            let x: u64 = b[d * g + i];
            if i < 8 { lo = lo | x << (8 * i); } else { hi = hi | x << (8 * (i - 8)); }
        }
        for c in 8 {
            let off = c * d;
            var x: u64 = 0;
            if off < 64 { x = lo >> off; }
            if off >= 64 { x = hi >> (off - 64); } else if off + d > 64 { x = x | hi << (64 - off); }
            v[8 * g + c] = (x & mask) as! u16;
        }
    }
}

// Compress_d(x) = round(2^d x / q) mod 2^d for x in [0, q): the division
// by q is a multiply by ceil(2^33 / q) and a shift, exact for the
// numerators below 2^23 that occur (KyberSlash: never a division).
inline fn mlkem_compress(x: i16, d: i64) -> u16 {
    let n = ((x as! u64) << d) + 1664;
    return (((n * 2580335) >> 33) & ((1 << d) - 1)) as! u16;
}

// Decompress_d(y) = round(q y / 2^d).
inline fn mlkem_decompress(y: u16, d: i64) -> i16 {
    ((y as u32 * 3329 + (1 << (d - 1))) >> d) as! i16
}

// The 12-bit encoding of a polynomial with coefficients in (-q, q), as
// their representatives in [0, q).
fn mlkem_encode12(out: u8[:], f: const i16[:]) {
    assert(f.len == 256);
    var v: u16[256] = [0; 256];
    for i in 256 { v[i] = mlkem_canon(f[i]) as! u16; }
    mlkem_pack(out, v, 12);
}

// f's 12-bit coefficients from b (not reduced: they may be q or more).
fn mlkem_decode12(f: i16[:], b: const u8[:]) {
    assert(f.len == 256);
    var v: u16[256] = [0; 256];
    mlkem_unpack(v, b, 12);
    for i in 256 { f[i] = v[i] as! i16; }
}

// Compress_d and ByteEncode_d of f (coefficients in (-q, q)) into out.
fn mlkem_compress_poly(out: u8[:], f: const i16[:], d: i64) {
    assert(f.len == 256);
    var v: u16[256] = [0; 256];
    for i in 256 { v[i] = mlkem_compress(mlkem_canon(f[i]), d); }
    if d == 4 { mlkem_pack(out, v, 4); }
    else if d == 5 { mlkem_pack(out, v, 5); }
    else if d == 10 { mlkem_pack(out, v, 10); }
    else { assert(d == 11); mlkem_pack(out, v, 11); }
}

// ByteDecode_d and Decompress_d of b into f.
fn mlkem_decompress_poly(f: i16[:], b: const u8[:], d: i64) {
    assert(f.len == 256);
    var v: u16[256] = [0; 256];
    if d == 4 { mlkem_unpack(v, b, 4); }
    else if d == 5 { mlkem_unpack(v, b, 5); }
    else if d == 10 { mlkem_unpack(v, b, 10); }
    else { assert(d == 11); mlkem_unpack(v, b, 11); }
    for i in 256 { f[i] = mlkem_decompress(v[i], d); }
}

// The SHAKE128 state of rho || x || y (34 bytes, one block), absorbed.
fn mlkem_xof_init(st: u64[25]&, rho: const u8[:], x: u8, y: u8) {
    for l in 25 { st[l] = 0; }
    for l in 4 { st[l] = keccak_ld64(rho, 8 * l); }
    st[4] = x | (y as u64) << 8 | 0x1f << 16;
    st[20] = 0x8000000000000000;
}

// The 16 12-bit candidates of three lanes into t from n, the ones below q
// kept: the new count. Every candidate is written and the count advanced
// by its comparison with q, so there is no branch on it (the matrix is
// public; one candidate in five is rejected, at random, which a branch
// would mispredict). t has room for 16 past n.
inline fn mlkem_rej16(t: i16[272]&, n0: i64, w0: u64, w1: u64, w2: u64) -> i64 {
    var n = n0;
    let d: u64[16] = [w0, w0 >> 12, w0 >> 24, w0 >> 36, w0 >> 48, w0 >> 60 | w1 << 4,
                      w1 >> 8, w1 >> 20, w1 >> 32, w1 >> 44, w1 >> 56 | w2 << 8,
                      w2 >> 4, w2 >> 16, w2 >> 28, w2 >> 40, w2 >> 52];
    for c in 16 {
        let v = (d[c] & 0xfff) as! i16;
        t[n] = v;
        n += ((v - MLKEM_Q) >> 15) & 1;
    }
    return n;
}

// A squeezed SHAKE128 block's candidates (seven groups of three lanes)
// into t, until it holds 256.
inline fn mlkem_rej_block(t: i16[272]&, n0: i64, st: const u64[25]&) -> i64 {
    var n = n0;
    for g in 7 {
        if n < 256 { n = mlkem_rej16(t, n, st[3 * g], st[3 * g + 1], st[3 * g + 2]); }
    }
    return n;
}

// SampleNTT (Algorithm 7) for two matrix entries at once, f from
// SHAKE128(rho || x0 || y0) and g from SHAKE128(rho || x1 || y1), squeezed
// straight from the Keccak states: their permutations run together
// (keccak_f2) while both need more, then one at a time.
fn mlkem_sample_ntt2(f: i16[:], g: i16[:], rho: const u8[:], x0: u8, y0: u8, x1: u8, y1: u8) {
    assert(f.len == 256 && g.len == 256);
    var a: u64[25] = [0; 25];
    var b: u64[25] = [0; 25];
    mlkem_xof_init(a, rho, x0, y0);
    mlkem_xof_init(b, rho, x1, y1);
    var ta: i16[272] = [0; 272];
    var tb: i16[272] = [0; 272];
    var na = 0;
    var nb = 0;
    while na < 256 && nb < 256 {
        keccak_f2(a, b);
        na = mlkem_rej_block(ta, na, a);
        nb = mlkem_rej_block(tb, nb, b);
    }
    while na < 256 {
        keccak_f(a);
        na = mlkem_rej_block(ta, na, a);
    }
    while nb < 256 {
        keccak_f(b);
        nb = mlkem_rej_block(tb, nb, b);
    }
    for i in 256 { f[i] = ta[i]; }
    for i in 256 { g[i] = tb[i]; }
}

// SampleNTT (Algorithm 7) for one entry.
fn mlkem_sample_ntt(f: i16[:], rho: const u8[:], x: u8, y: u8) {
    assert(f.len == 256);
    var a: u64[25] = [0; 25];
    mlkem_xof_init(a, rho, x, y);
    var t: i16[272] = [0; 272];
    var n = 0;
    while n < 256 {
        keccak_f(a);
        n = mlkem_rej_block(t, n, a);
    }
    for i in 256 { f[i] = t[i]; }
}

// The matrix A (transpose false) or its transpose in the NTT domain, k * k
// polynomials row by row: A[i][j] = SampleNTT(rho || j || i), two entries
// at a time.
fn mlkem_matrix(a: i16[:], rho: const u8[:], k: i64, transpose: bool) {
    let n = k * k;
    assert(a.len == 256 * n);
    var e = 0;
    while e < n {
        let i = e / k; let j = e % k;
        let x0 = (if transpose { i } else { j }) as! u8;
        let y0 = (if transpose { j } else { i }) as! u8;
        if e + 1 == n {
            mlkem_sample_ntt(a[256 * e..256 * e + 256], rho, x0, y0);
        } else {
            let i1 = (e + 1) / k; let j1 = (e + 1) % k;
            let x1 = (if transpose { i1 } else { j1 }) as! u8;
            let y1 = (if transpose { j1 } else { i1 }) as! u8;
            mlkem_sample_ntt2(a[256 * e..256 * e + 256], a[256 * e + 256..256 * e + 512], rho, x0, y0, x1, y1);
        }
        e += 2;
    }
}

// The SHAKE256 state of s || nonce (33 bytes, one block), absorbed.
fn mlkem_prf_init(st: u64[25]&, s: const u8[:], nonce: u8) {
    for l in 25 { st[l] = 0; }
    for l in 4 { st[l] = keccak_ld64(s, 8 * l); }
    st[4] = (nonce as u64) | 0x1f << 8;
    st[16] = 0x8000000000000000;
}

// SamplePolyCBD_2 (Algorithm 8) of a squeezed block's first 128 bytes, 16
// coefficients a lane: each the difference of two 2-bit popcounts, added
// up for a whole word at a time with masks (as the reference
// implementation does), no branch, no table.
inline fn mlkem_cbd_eta2(f: i16[:], w: const u64[25]&) {
    for l in 16 {
        let x = w[l];
        let d = (x & 0x5555555555555555) + ((x >> 1) & 0x5555555555555555);
        for c in 16 {
            f[16 * l + c] = ((d >> (4 * c)) & 3) as! i16 - ((d >> (4 * c + 2)) & 3) as! i16;
        }
    }
}

// SamplePolyCBD_3 of 192 bytes in 24 lanes: three lanes are four 48-bit
// groups of 8 coefficients, three bits for x and three for y.
inline fn mlkem_cbd_eta3(f: i16[:], w: const u64[24]&) {
    for g in 8 {
        let w0 = w[3 * g]; let w1 = w[3 * g + 1]; let w2 = w[3 * g + 2];
        let q: u64[4] = [w0, w0 >> 48 | w1 << 16, w1 >> 32 | w2 << 32, w2 >> 16];
        for h in 4 {
            let t = q[h];
            let m: u64 = 0x249249249249;
            let d = (t & m) + ((t >> 1) & m) + ((t >> 2) & m);
            for c in 8 {
                f[32 * g + 8 * h + c] = ((d >> (6 * c)) & 7) as! i16 - ((d >> (6 * c + 3)) & 7) as! i16;
            }
        }
    }
}

// SamplePolyCBD_eta (Algorithm 8) of PRF_eta(s, b) = SHAKE256(s || b),
// squeezed straight from the Keccak state: eta 2 takes 128 bytes, one
// block; eta 3 takes 192, 17 lanes of the first block and 7 of the next.
fn mlkem_cbd(f: i16[:], s: const u8[:], b: u8, eta: i64) {
    assert(f.len == 256);
    var a: u64[25] = [0; 25];
    mlkem_prf_init(a, s, b);
    keccak_f(a);
    if eta == 2 {
        mlkem_cbd_eta2(f, a);
        return;
    }
    var w: u64[24] = [0; 24];
    for l in 17 { w[l] = a[l]; }
    keccak_f(a);
    for l in 7 { w[17 + l] = a[l]; }
    mlkem_cbd_eta3(f, w);
}

// mlkem_cbd for nonces b0 and b1 at once, the two streams' permutations
// run together.
fn mlkem_cbd2(f: i16[:], g: i16[:], s: const u8[:], b0: u8, b1: u8, eta: i64) {
    assert(f.len == 256 && g.len == 256);
    var a: u64[25] = [0; 25];
    var b: u64[25] = [0; 25];
    mlkem_prf_init(a, s, b0);
    mlkem_prf_init(b, s, b1);
    keccak_f2(a, b);
    if eta == 2 {
        mlkem_cbd_eta2(f, a);
        mlkem_cbd_eta2(g, b);
        return;
    }
    var wa: u64[24] = [0; 24];
    var wb: u64[24] = [0; 24];
    for l in 17 { wa[l] = a[l]; wb[l] = b[l]; }
    keccak_f2(a, b);
    for l in 7 { wa[17 + l] = a[l]; wb[17 + l] = b[l]; }
    mlkem_cbd_eta3(f, wa);
    mlkem_cbd_eta3(g, wb);
}

// Polynomials n0 .. n0 + count - 1 of the noise from seed: polynomial i is
// SamplePolyCBD_eta(PRF_eta(seed, i)) in out[256 (i - n0)..], with eta1
// for the first `first` of them and 2 after. Two at a time where both
// have the same eta.
fn mlkem_noise(out: i16[:], seed: const u8[:], count: i64, first: i64, eta1: i64) {
    assert(out.len == 256 * count);
    var i = 0;
    while i < count {
        let eta = if i < first { eta1 } else { 2 };
        let eta_next = if i + 1 < first { eta1 } else { 2 };
        if i + 1 < count && eta_next == eta {
            mlkem_cbd2(out[256 * i..256 * i + 256], out[256 * i + 256..256 * i + 512], seed,
                       i as! u8, (i + 1) as! u8, eta);
            i += 2;
        } else {
            mlkem_cbd(out[256 * i..256 * i + 256], seed, i as! u8, eta);
            i++;
        }
    }
}

// K-PKE.KeyGen (Algorithm 13): the encryption key and the secret s in NTT
// form.
fn kpke_keygen(d: const u8[:], k: i64) -> u8[>..], u8[>..] {
    var seed: u8[33] = [0; 33];
    for i in 32 { seed[i] = d[i]; }
    seed[32] = k as! u8;
    let g = sha3(512, seed);
    var a: i16[4096] = [0; 4096];
    mlkem_matrix(a[..256 * k * k], g[..32], k, false);
    return kpke_keygen_with(a[..256 * k * k], g[..32], g[32..], k);
}

// K-PKE.KeyGen from the matrix A (public, from rho; its rejection sampling
// takes a time that depends on rho) on: everything that touches the secret
// sigma, s and e, which takes the same time for every sigma.
fn kpke_keygen_with(a: const i16[:], rho: const u8[:], sigma: const u8[:], k: i64) -> u8[>..], u8[>..] {
    let n = 256 * k;
    assert(a.len == k * n && rho.len == 32);
    // s and then e, from nonces 0 .. 2k - 1.
    var se: i16[2048] = [0; 2048];
    mlkem_noise(se[..2 * n], sigma, 2 * k, 2 * k, mlkem_eta1(k));
    for i in 2 * k { mlkem_ntt(se[256 * i..256 * i + 256]); }
    let s = se[..n];
    var ek: u8[>..] = [];
    ek.resize(384 * k + 32, 0);
    var t: i16[256] = [0; 256];
    for i in k {
        mlkem_basemul_acc(t, a[i * n..(i + 1) * n], s, k);
        // fqmul by R^2 mod q (1353) takes the product out of the R^-1 it
        // carries; then e's polynomial i.
        let e = se[n + 256 * i..n + 256 * i + 256];
        for x in 256 { t[x] = mlkem_barrett(mlkem_fqmul(t[x], 1353) + e[x]); }
        mlkem_encode12(ek[384 * i..384 * i + 384], t);
    }
    for i in 32 { ek[384 * k + i] = rho[i]; }
    var dk: u8[>..] = [];
    dk.resize(384 * k, 0);
    for i in k { mlkem_encode12(dk[384 * i..384 * i + 384], se[256 * i..256 * i + 256]); }
    return ek, dk;
}

// K-PKE.Encrypt (Algorithm 14). ek's coefficients may be q or more (a
// decapsulation key is not checked for that); the arithmetic allows it.
fn kpke_encrypt(ek: const u8[:], m: const u8[:], r: const u8[:], k: i64) -> u8[>..] {
    let rho = ek[384 * k..384 * k + 32];
    let n = 256 * k;
    let du = mlkem_du(k);
    let dv = mlkem_dv(k);
    var a: i16[4096] = [0; 4096];
    mlkem_matrix(a[..k * n], rho, k, true);
    // y, e1 and e2, from nonces 0 .. 2k.
    var noise: i16[2304] = [0; 2304];
    mlkem_noise(noise[..2 * n + 256], r, 2 * k + 1, k, mlkem_eta1(k));
    for i in k { mlkem_ntt(noise[256 * i..256 * i + 256]); }
    let y = noise[..n];
    var c: u8[>..] = [];
    c.resize(32 * (du * k + dv), 0);
    var u: i16[256] = [0; 256];
    for i in k {
        mlkem_basemul_acc(u, a[i * n..(i + 1) * n], y, k);
        mlkem_ntt_inv(u);
        let e1 = noise[n + 256 * i..n + 256 * i + 256];
        for x in 256 { u[x] = mlkem_barrett(u[x] + e1[x]); }
        mlkem_compress_poly(c[32 * du * i..32 * du * (i + 1)], u, du);
    }
    var t: i16[1024] = [0; 1024];
    for i in k { mlkem_decode12(t[256 * i..256 * i + 256], ek[384 * i..384 * i + 384]); }
    var v: i16[256] = [0; 256];
    mlkem_basemul_acc(v, t[..n], y, k);
    mlkem_ntt_inv(v);
    let e2 = noise[2 * n..2 * n + 256];
    // Decompress_1 of m's bits: 1665 where a bit is set, by a mask.
    for x in 256 {
        let bit = ((m[x / 8] >> (x % 8)) & 1) as! i16;
        v[x] = mlkem_barrett(v[x] + e2[x] + ((0 - bit) & 1665));
    }
    mlkem_compress_poly(c[32 * du * k..], v, dv);
    return c;
}

// K-PKE.Decrypt (Algorithm 15).
fn kpke_decrypt(dk: const u8[:], c: const u8[:], k: i64) -> u8[>..] {
    let du = mlkem_du(k);
    let dv = mlkem_dv(k);
    let n = 256 * k;
    var u: i16[1024] = [0; 1024];
    var s: i16[1024] = [0; 1024];
    for i in k {
        let ui = u[256 * i..256 * i + 256];
        mlkem_decompress_poly(ui, c[32 * du * i..32 * du * (i + 1)], du);
        mlkem_ntt(ui);
        mlkem_decode12(s[256 * i..256 * i + 256], dk[384 * i..384 * (i + 1)]);
    }
    var w: i16[256] = [0; 256];
    mlkem_basemul_acc(w, s[..n], u[..n], k);
    mlkem_ntt_inv(w);
    var v: i16[256] = [0; 256];
    mlkem_decompress_poly(v, c[32 * du * k..], dv);
    var m: u8[>..] = [];
    m.resize(32, 0);
    for i in 32 {
        var byte: u8 = 0;
        for j in 8 {
            let x = 8 * i + j;
            byte = byte | (mlkem_compress(mlkem_canon(mlkem_barrett(v[x] - w[x])), 1) as! u8) << j;
        }
        m[i] = byte;
    }
    return m;
}

// The keys of a 64-byte seed d || z (ML-KEM.KeyGen_internal, Algorithm
// 16): the encapsulation key, and the expanded decapsulation key.
fn mlkem_keys_from_seed(k: i64, seed: const u8[:]) -> u8[>..], u8[>..] {
    assert((k == 2 || k == 3 || k == 4) && seed.len == 64);
    let ek, dkp = kpke_keygen(seed[..32], k);
    var dk: u8[>..] = [];
    dk.append(dkp);
    dk.append(ek);
    dk.append(sha3(256, ek));
    dk.append(seed[32..]);
    return ek, dk;
}

// A fresh key pair from the OS's entropy: the seed (the private key) and
// the encapsulation key.
fn mlkem_keygen(k: i64) -> u8[>..], u8[>..] {
    var seed: u8[>..] = [];
    seed.resize(64, 0);
    entropy::random_bytes(seed);
    let ek, dk = mlkem_keys_from_seed(k, seed);
    return seed, ek;
}

// Whether ek is well formed: its length, and every coefficient below q
// (the modulus check of FIPS 203 §7.2).
fn mlkem_ek_ok(k: i64, ek: const u8[:]) -> bool {
    if ek.len != mlkem_ek_len(k) { return false; }
    var f: i16[256] = [0; 256];
    for i in k {
        mlkem_decode12(f, ek[384 * i..384 * (i + 1)]);
        for x in f { if x >= MLKEM_Q { return false; } }
    }
    return true;
}

// ML-KEM.Encaps_internal (Algorithm 17) with the message m: the 32-byte
// shared secret and the ciphertext; false for a malformed ek.
fn mlkem_encaps_with(k: i64, ek: const u8[:], m: const u8[:]) -> u8[>..], u8[>..], bool {
    var key: u8[>..] = [];
    if !mlkem_ek_ok(k, ek) || m.len != 32 { var nc: u8[>..] = []; return key, nc, false; }
    var g_in: u8[>..] = [];
    g_in.append(m);
    g_in.append(sha3(256, ek));
    let g = sha3(512, g_in);
    let c = kpke_encrypt(ek, m, g[32..], k);
    key.append(g[..32]);
    return key, c, true;
}

fn mlkem_encaps(k: i64, ek: const u8[:]) -> u8[>..], u8[>..], bool {
    var m: u8[32] = [0; 32];
    entropy::random_bytes(m);
    return mlkem_encaps_with(k, ek, m);
}

// ML-KEM.Decaps (Algorithm 18) from the expanded key dk: the shared
// secret, or for a ciphertext that does not re-encrypt to itself the
// implicit rejection key J(z || c), chosen in constant time. False only
// for malformed lengths or a dk whose hash of ek does not match.
fn mlkem_decaps_dk(k: i64, dk: const u8[:], c: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    if dk.len != mlkem_dk_len(k) || c.len != mlkem_ct_len(k) { return out, false; }
    let dkp = dk[..384 * k];
    let ek = dk[384 * k..768 * k + 32];
    let h = dk[768 * k + 32..768 * k + 64];
    let z = dk[768 * k + 64..];
    if sha3(256, ek) != h { return out, false; }
    let m2 = kpke_decrypt(dkp, c, k);
    var g_in: u8[>..] = [];
    g_in.append(m2);
    g_in.append(h);
    let g = sha3(512, g_in);
    var jz: u8[>..] = [];
    jz.append(z);
    jz.append(c);
    let reject = shake(256, jz, 32);
    let c2 = kpke_encrypt(ek, m2, g[32..], k);
    let same = ct_eq_bytes(c, c2);
    let mask: u8 = (0 - same) as! u8;                  // 0xff when they match
    out.resize(32, 0);
    for i in 32 { out[i] = reject[i] ^ (mask & (reject[i] ^ g[i])); }
    return out, true;
}

// Decapsulation from the 64-byte seed, as the private key.
fn mlkem_decaps(k: i64, seed: const u8[:], c: const u8[:]) -> u8[>..], bool {
    let ek, dk = mlkem_keys_from_seed(k, seed);
    return mlkem_decaps_dk(k, dk, c);
}

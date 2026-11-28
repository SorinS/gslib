// Ed25519 against vectors/ed25519.txt: RFC 8032's tests 1 to 3, then
// random seeds and messages signed by a transcription of the RFC and by
// openssl. Signatures must match byte for byte and verify; changed
// messages, signatures and keys, S >= L, and non-canonical encodings must
// not. Then the parts against slower or simpler ones: k B from the table
// against the windowed k p, verification's variable-time k p + s B
// against both, NAF digits against the scalar, scalars mod L against
// BigInt, and the cofactored check on an R moved by a point of order 8.
import std;
import gslib from "../../..";
import gslib.crypto.bignum;
import gslib.crypto.bignum.ed25519;

var failures = 0;
var checks = 0;

fn check(what: const u8[:], ok: bool) {
    checks++;
    if !ok { failures++; if failures <= 10 { print("FAIL ", what); } }
}

fn unhex(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    if s == "-" { return out; }
    var i = 0;
    while i < s.len {
        let v, ok = parse_int(s[i..i + 2], 16);
        assert(ok);
        out.push(v as! u8);
        i += 2;
    }
    return out;
}

// c mod 2^128, read as signed.
fn signed128(c: const u64[2]&) {
    var b: u8[16] = [0; 16];
    for i in 16 { b[i] = (c[i / 8] >> (8 * (i % 8))) as! u8; }
    let top = if (c[1] >> 63) == 0 { bignum::zero() } else { bignum::shl(bignum::one(), 128) };
    return bignum::sub(bignum::from_bytes_le(b), top);
}

// Verification by half-size scalars, by full-size ones (the fallback),
// and ed25519_verify agree (for encodings that decode and S < L, where the
// first two are reached).
fn halves_agree(pk: const u8[:], msg: const u8[:], sig: const u8[:]) -> bool {
    let key = bignum::ed25519_public_key(pk);
    let r, okr = bignum::ed_decode(sig[..32]);
    if !key.ok || !okr || sig[63] >= 16 { return true; }
    let k = bignum::ed_hram("", sig[..32], pk, msg);
    let nr = bignum::ed_neg(r);
    let tab = bignum::ed_odd_multiples(nr);
    let res, ok = bignum::ed_check_halves_vartime(k, key.neg_a, tab, sig[32..]);
    let full = bignum::ed_check_full_vartime(k, key.neg_a, r, sig[32..]);
    return ok && res == full && res == bignum::ed25519_verify(pk, msg, sig);
}

fn bytes64(v) -> u8[64] {
    let b = bignum::to_bytes_le(v, 64);
    var x: u8[64] = [0; 64];
    for i in 64 { x[i] = b[i]; }
    return x;
}

fn main() {
    for line in split(embed_file("vectors/ed25519.txt"), '\n') {
        let w = words(line);
        if w.len == 0 { continue; }
        let seed = unhex(w[1]);
        let msg = unhex(w[2]);
        let pk = unhex(w[3]);
        let sig = unhex(w[4]);
        check(line, bignum::ed25519_public(seed) == pk);
        check(line, bignum::ed25519_sign(seed, msg) == sig);
        check(line, bignum::ed25519_verify(pk, msg, sig));
        let key = bignum::ed25519_key(seed);
        check("key's public key", key.pk == pk);
        check("sign with key", bignum::ed25519_sign_key(key, msg) == sig);
        var other = copy(msg);
        other.push(1);
        check("other message", !bignum::ed25519_verify(pk, other, sig));
        check("halves: valid", halves_agree(pk, msg, sig));
        check("halves: other message", halves_agree(pk, other, sig));
        let vk = bignum::ed25519_public_key(pk);
        check("verify with a decoded key", vk.ok && bignum::ed25519_verify_key(vk, msg, sig));
        check("decoded key, other message", !bignum::ed25519_verify_key(vk, other, sig));
        var badr = copy(sig);
        badr[5] ^= 1;
        check("changed R", !bignum::ed25519_verify(pk, msg, badr));
        var bads = copy(sig);
        bads[40] ^= 1;
        check("changed S", !bignum::ed25519_verify(pk, msg, bads));
        check("halves: changed S", halves_agree(pk, msg, bads));
        var badk = copy(pk);
        badk[0] ^= 2;
        check("changed key", !bignum::ed25519_verify(badk, msg, sig));
        // S + L is the same scalar mod L, but S must be below L.
        let s = bignum::from_bytes_le(sig[32..]);
        let lo, okl = bignum::parse("27742317777372353535851937790883648493");
        let l = bignum::add(bignum::shl(bignum::one(), 252), lo);
        let sl = bignum::add(s, l);
        if bignum::bit_len(sl) <= 256 {
            var malleable = copy(sig);
            let b = bignum::to_bytes_le(sl, 32);
            for i in 32 { malleable[32 + i] = b[i]; }
            check("S >= L", !bignum::ed25519_verify(pk, msg, malleable));
        }
    }
    // y = p (non-canonical) and a y with no x are refused as keys.
    var yp: u8[32] = [0xff; 32];
    yp[0] = 0xed;
    yp[31] = 0x7f;
    let sig: u8[64] = [0; 64];
    check("y = p", !bignum::ed25519_verify(yp, "", sig));
    let vkp = bignum::ed25519_public_key(yp);
    check("y = p: no decoded key", !vkp.ok && !bignum::ed25519_verify_key(vkp, "", sig));
    var nox: u8[32] = [0; 32];
    nox[0] = 2;                                          // y = 2 is not on the curve
    check("not on curve", !bignum::ed25519_verify(nox, "", sig));
    // k B from the table against the windowed k p, for scalars whose
    // signed digits reach the edges: 0, 1, all 8s (each digit carries),
    // L - 1, 2^255 - 1, and random ones.
    var ks: u8[32][>..] = [];
    var k0: u8[32] = [0; 32];
    ks.push(k0);
    k0[0] = 1;
    ks.push(k0);
    var k8: u8[32] = [0x88; 32];
    k8[31] = 0x08;
    ks.push(k8);
    let lm1 = unhex("ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    var kl: u8[32] = [0; 32];
    for i in 32 { kl[i] = lm1[i]; }
    ks.push(kl);
    var kmax: u8[32] = [0xff; 32];
    kmax[31] = 0x7f;
    ks.push(kmax);
    for i in 20 {
        var kr: u8[32] = [0; 32];
        entropy::random_bytes(kr);
        kr[31] = kr[31] & 127;
        ks.push(kr);
    }
    let b = bignum::ed_base();
    for k in ks {
        let p1 = bignum::ed_mul_base(k);
        let p2 = bignum::ed_mul(k, b);
        check("k B", bignum::ed_encode(p1) == bignum::ed_encode(p2));
        let d1 = bignum::ed_dbl(p1);
        let d2 = bignum::ed_add(p2, p2);
        check("2 p", bignum::ed_encode(d1) == bignum::ed_encode(d2));
    }
    // k p + s B by NAFs against k p + s B in constant time, for the scalars
    // above in both places, p = B, a random point, the identity, and points
    // of order 2 and 8 (public keys an attacker may choose).
    var pts: bignum::EdPoint[>..] = [];
    pts.push(b);
    pts.push(bignum::ed_mul_base(ks[ks.len - 1]));
    pts.push(bignum::ed_identity());
    let small = ["ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
                 "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
                 "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"];
    for h in small {
        let t, ok = bignum::ed_decode(unhex(h));
        check("small-order point decodes", ok);
        pts.push(t);
    }
    let lo, okl = bignum::parse("27742317777372353535851937790883648493");
    let ell = bignum::add(bignum::shl(bignum::one(), 252), lo);
    for k in ks {
        for w in [5, 8] {
            let naf = bignum::ed_naf_vartime(k, w);
            var sum = bignum::zero();
            var ok = true;
            var last = 1000;
            var i = 256;
            while i > 0 {
                i--;
                let d: i64 = naf[i];
                let t = bignum::add(bignum::shl(sum, 1), bignum::big(d));
                sum = copy(t);
                if d != 0 {
                    if d % 2 == 0 || d >= (1 << (w - 1)) || d <= -(1 << (w - 1)) || last - i < w { ok = false; }
                    last = i;
                }
            }
            check("NAF digits", ok && bignum::cmp(sum, bignum::from_bytes_le(k)) == 0);
        }
    }
    for i in ks.len {
        let k = ks[i];
        let s = ks[(i * 7 + 3) % ks.len];
        for p in pts {
            let kp = bignum::ed_mul(k, p);
            let sb = bignum::ed_mul_base(s);
            let want = bignum::ed_add(kp, sb);
            let got = bignum::ed_double_mul_base_vartime(k, p, s);
            check("k p + s B", bignum::ed_encode(got) == bignum::ed_encode(want));
        }
        let zero: u8[32] = [0; 32];
        let only_s = bignum::ed_double_mul_base_vartime(zero, pts[1], s);
        let sb = bignum::ed_mul_base(s);
        check("0 p + s B", bignum::ed_encode(only_s) == bignum::ed_encode(sb));
        let only_k = bignum::ed_double_mul_base_vartime(k, pts[1], zero);
        let kp = bignum::ed_mul(k, pts[1]);
        check("k p + 0 B", bignum::ed_encode(only_k) == bignum::ed_encode(kp));
    }
    // Scalars mod L: 64-byte hashes and 32-byte values, at the edges and
    // random; and r + k a against BigInt.
    var xs: u8[64][>..] = [];                       // values, and their lengths
    var lens: i64[>..] = [];
    var x0: u8[64] = [0; 64];
    xs.push(x0); lens.push(0);
    var ones: u8[64] = [0xff; 64];
    xs.push(ones); lens.push(64);
    xs.push(ones); lens.push(32);
    xs.push(bytes64(ell)); lens.push(64);
    xs.push(bytes64(bignum::sub(ell, bignum::one()))); lens.push(32);
    xs.push(bytes64(bignum::mul(ell, ell))); lens.push(64);
    xs.push(bytes64(bignum::sub(bignum::shl(bignum::one(), 256), bignum::one()))); lens.push(64);
    for i in 20 {
        var x: u8[64] = [0; 64];
        entropy::random_bytes(x);
        xs.push(x); lens.push(64);
        xs.push(x); lens.push(32);
    }
    for i in xs.len {
        let x = xs[i][..lens[i]];
        let want = bignum::to_bytes_le(bignum::mod_floor(bignum::from_bytes_le(x), ell), 32);
        check("x mod L", bignum::ed_reduce(x) == want);
    }
    for i in 20 {
        var x: u8[64] = [0; 64];
        entropy::random_bytes(x);
        // The first time, r = k = a = L - 1: the largest product.
        let lm = bignum::ed_reduce(bytes64(bignum::sub(ell, bignum::one()))[..32]);
        let r2 = if i == 0 { lm } else { bignum::ed_reduce(x[..32]) };
        let k2 = if i == 0 { lm } else { bignum::ed_reduce(x[32..]) };
        let a = if i == 0 { lm } else { bignum::ed_reduce(x[16..48]) };
        let v = bignum::add(bignum::from_bytes_le(r2), bignum::mul(bignum::from_bytes_le(k2), bignum::from_bytes_le(a)));
        check("r + k a mod L", bignum::ed_muladd(r2, k2, a) == bignum::to_bytes_le(bignum::mod_floor(v, ell), 32));
    }
    // The halves c0 = c1 k mod L, c0^2 + c1^2 < 2^254, for k = 0, 1, 2,
    // L - 1, 2^252, and random k mod L.
    var hk: u8[32][>..] = [];
    var h0: u8[32] = [0; 32];
    hk.push(h0);
    h0[0] = 1;
    hk.push(h0);
    h0[0] = 2;
    hk.push(h0);
    hk.push(kl);
    var h252: u8[32] = [0; 32];
    h252[31] = 0x10;
    hk.push(h252);
    for i in 200 {
        var x: u8[64] = [0; 64];
        entropy::random_bytes(x);
        hk.push(bignum::ed_reduce(x));
    }
    for k in hk {
        let c0, c1, ok = bignum::ed_halves_vartime(k);
        let v0 = signed128(c0);
        let v1 = signed128(c1);
        let rel = bignum::mod_floor(bignum::sub(v0, bignum::mul(v1, bignum::from_bytes_le(k))), ell);
        let norm = bignum::add(bignum::mul(v0, v0), bignum::mul(v1, v1));
        check("halves of k", ok && bignum::is_zero(rel) && bignum::bit_len(norm) <= 254 && !bignum::is_zero(v1));
    }
    // A signature with R + T for T of order 8, S = r + k a for k = H(R + T,
    // A, M): S B = R + k A misses R + T + k A by T, which the cofactored
    // check ignores ([8] T = O) and the plain equation does not.
    {
        let w = words(split(embed_file("vectors/ed25519.txt"), '\n')[0]);
        let seed = unhex(w[1]);
        let msg = unhex(w[2]);
        let pk = unhex(w[3]);
        let sa, prefix = bignum::ed_expand(seed);
        let r = bignum::ed_hram("", prefix, msg, "");
        let rb = bignum::ed_mul_base(r);
        let rt = bignum::ed_add(rb, pts[4]);
        let enc = bignum::ed_encode(rt);
        let k = bignum::ed_hram("", enc, pk, msg);
        let sv = bignum::ed_muladd(r, k, bignum::ed_reduce(sa));
        var sig: u8[64] = [0; 64];
        for i in 32 { sig[i] = enc[i]; sig[32 + i] = sv[i]; }
        let a, oka = bignum::ed_decode(pk);
        let ka = bignum::ed_mul(k, a);
        let plain = bignum::ed_add(rt, ka);
        let sb = bignum::ed_mul_base(sv);
        check("R + T: not the plain equation", bignum::ed_encode(sb) != bignum::ed_encode(plain));
        check("R + T: cofactored check accepts", bignum::ed25519_verify(pk, msg, sig));
        let vk = bignum::ed25519_public_key(pk);
        check("R + T: with a decoded key", bignum::ed25519_verify_key(vk, msg, sig));
        check("R + T: halves", halves_agree(pk, msg, sig));
    }
    let seed, pk = bignum::ed25519_keypair();
    let s2 = bignum::ed25519_sign(seed, "fresh");
    check("fresh", bignum::ed25519_verify(pk, "fresh", s2));
    print("ed25519 vectors: ", checks, " checks, ", failures, " failed");
    assert(failures == 0);
}

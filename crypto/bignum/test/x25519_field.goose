// The GF(2^255 - 19) arithmetic of bignum.x25519 against BigInt: random
// and edge-case encodings (0, 1, p - 1, p, p + 1, 2^255 - 1, all ones),
// through each operation and through the ladder's add/sub-then-multiply;
// then elements built from raw limbs at the edges of what each operation
// accepts (2^51 - 1, 2^51, 2^52 - 1, 2^54 - 1 into a multiplication,
// 2^55 - 304 as a subtrahend), checking the values and that every result's
// limbs are reduced (below 2^51 + 2^18).
import std;
import gslib from "../../..";
import gslib.crypto.bignum;
import gslib.crypto.bignum.x25519;

var failures = 0;
var checks = 0;

fn p25519() -> bignum::BigInt { bignum::sub(bignum::shl(bignum::one(), 255), bignum::big(19)) }

// The value an encoding stands for: the top bit dropped, reduced mod p.
fn value(b: const u8[:]) -> bignum::BigInt {
    let low = bignum::sub(bignum::shl(bignum::one(), 255), bignum::one());
    return bignum::mod_floor(bignum::bit_and(bignum::from_bytes_le(b), low), p25519());
}

fn expect(what: const u8[:], got: const u8[:], want) {
    checks++;
    let w = bignum::to_bytes_le(want, 32);
    if got != w {
        failures++;
        if failures <= 10 { print("FAIL ", what, ": got ", bignum::from_bytes_le(got), " want ", want); }
    }
}

fn encode(v) -> u8[32] {
    let b = bignum::to_bytes_le(v, 32);
    var out: u8[32] = [0; 32];
    for i in 32 { out[i] = b[i]; }
    return out;
}

// The value of raw limbs: sum v[i] 2^(51 i) mod p.
fn limbs_value(f: const bignum::Fe&) -> bignum::BigInt {
    var v = bignum::zero();
    var i = 5;
    while i > 0 {
        i--;
        let t = bignum::add(bignum::shl(v, 51), bignum::from_bytes_le(u64_le(f.v[i])));
        v = copy(t);
    }
    return bignum::mod_floor(v, p25519());
}

fn u64_le(x: u64) -> u8[8] {
    var b: u8[8] = [0; 8];
    for i in 8 { b[i] = (x >> (8 * i)) as! u8; }
    return b;
}

fn reduced(what: const u8[:], f: const bignum::Fe&) {
    checks++;
    for i in 5 {
        if f.v[i] >= (1 << 51) + (1 << 18) {
            failures++;
            if failures <= 10 { print("FAIL ", what, ": limb ", i, " = ", f.v[i], " not reduced"); }
            return;
        }
    }
}

fn limb_edges() {
    let p = p25519();
    let m51: u64 = (1 << 51) - 1;
    let edges: u64[6] = [0, 1, m51, 1 << 51, (1 << 52) - 1, (1 << 54) - 1];
    var raw: bignum::Fe[>..] = [];
    for e in edges {
        raw.push(bignum::Fe { v: [e, e, e, e, e] });
        for i in 5 {                                // one limb at the edge, the others 2^51 - 1
            var f = bignum::Fe { v: [m51, m51, m51, m51, m51] };
            f.v[i] = e;
            raw.push(f);
        }
    }
    var r = rng { 20261124 };
    for i in 20 {                                   // random limbs below 2^54
        var f = bignum::fe_zero();
        for j in 5 { f.v[j] = r.rand_u64() >> 10; }
        raw.push(f);
    }
    for fa in raw {
        let va = limbs_value(fa);
        expect("raw canonical", bignum::fe_to_bytes(fa), va);
        let sq = bignum::fe_sq(fa);
        reduced("raw sq", sq);
        expect("raw sq", bignum::fe_to_bytes(sq), bignum::mod_floor(bignum::mul(va, va), p));
        let a24 = bignum::fe_mul_a24(fa);
        reduced("raw a24", a24);
        expect("raw a24", bignum::fe_to_bytes(a24), bignum::mod_floor(bignum::mul(va, bignum::big(121665)), p));
        var c = fa;
        bignum::fe_carry(c);
        reduced("raw carry", c);
        expect("raw carry", bignum::fe_to_bytes(c), va);
        for fb in raw {
            let vb = limbs_value(fb);
            let m = bignum::fe_mul(fa, fb);
            reduced("raw mul", m);
            expect("raw mul", bignum::fe_to_bytes(m), bignum::mod_floor(bignum::mul(va, vb), p));
        }
    }
    // A subtrahend's limbs may reach 2^55 - 304, 16 p's smallest limb.
    let top: u64 = (1 << 55) - 304;
    var subs: bignum::Fe[>..] = [];
    subs.push(bignum::Fe { v: [top, top, top, top, top] });
    subs.push(bignum::Fe { v: [top, 0, top, 0, top] });
    subs.push(bignum::Fe { v: [0, top, 0, top, 0] });
    subs.push(bignum::fe_zero());
    for fa in raw {
        let va = limbs_value(fa);
        for fb in subs {
            let d = bignum::fe_sub(fa, fb);
            reduced("raw sub", d);
            expect("raw sub", bignum::fe_to_bytes(d), bignum::mod_floor(bignum::sub(va, limbs_value(fb)), p));
        }
    }
    // fe_sub_lazy on reduced limbs, up to 2^51 + 2^18 - 1, then multiplied.
    let rt: u64 = (1 << 51) + (1 << 18) - 1;
    var red: bignum::Fe[>..] = [];
    red.push(bignum::Fe { v: [rt, rt, rt, rt, rt] });
    red.push(bignum::Fe { v: [rt, 0, rt, 0, rt] });
    red.push(bignum::Fe { v: [0, rt, 0, rt, 0] });
    red.push(bignum::fe_zero());
    for fa in raw[..30] { red.push(bignum::fe_sq(fa)); }
    for fa in red {
        let va = limbs_value(fa);
        for fb in red {
            let vd = bignum::mod_floor(bignum::sub(va, limbs_value(fb)), p);
            let d = bignum::fe_sub_lazy(fa, fb);
            expect("lazy sub", bignum::fe_to_bytes(d), vd);
            expect("lazy sub, squared", bignum::fe_to_bytes(bignum::fe_sq(d)), bignum::mod_floor(bignum::mul(vd, vd), p));
        }
    }
    // Reduced values summed (limbs below 2^53 + 2^20), then multiplied.
    for fa in raw[..30] {
        let a = bignum::fe_sq(fa);
        let b = bignum::fe_sub(bignum::fe_zero(), a);
        let s = bignum::fe_add(bignum::fe_add(a, b), bignum::fe_add(a, a));
        let vs = bignum::mod_floor(bignum::mul(limbs_value(a), bignum::big(2)), p);
        expect("sum of four, squared", bignum::fe_to_bytes(bignum::fe_sq(s)), bignum::mod_floor(bignum::mul(vs, vs), p));
    }
}

fn main() {
    let p = p25519();
    var samples: u8[32][>..] = [];
    samples.push(encode(bignum::zero()));
    samples.push(encode(bignum::one()));
    samples.push(encode(bignum::sub(p, bignum::one())));
    samples.push(encode(p));
    samples.push(encode(bignum::add(p, bignum::one())));
    samples.push(encode(bignum::add(p, bignum::big(18))));                     // 2^255 - 1
    samples.push(encode(bignum::sub(bignum::shl(bignum::one(), 256), bignum::one())));   // all ones
    samples.push(encode(bignum::shl(bignum::one(), 254)));
    var r = rng { 20261025 };
    for i in 60 {
        var b: u8[32] = [0; 32];
        for j in 32 { b[j] = (r.rand_u64() & 255) as! u8; }
        samples.push(b);
    }
    let pm2 = bignum::sub(p, bignum::big(2));
    for sa in samples {
        let fa = bignum::fe_from_bytes(sa);
        let va = value(sa);
        expect("canonical", bignum::fe_to_bytes(fa), va);
        expect("sq", bignum::fe_to_bytes(bignum::fe_sq(fa)), bignum::mod_floor(bignum::mul(va, va), p));
        expect("a24", bignum::fe_to_bytes(bignum::fe_mul_a24(fa)), bignum::mod_floor(bignum::mul(va, bignum::big(121665)), p));
        expect("invert", bignum::fe_to_bytes(bignum::fe_invert(fa)), bignum::modpow(va, pm2, p));
        for sb in samples[..12] {
            let fb = bignum::fe_from_bytes(sb);
            let vb = value(sb);
            expect("mul", bignum::fe_to_bytes(bignum::fe_mul(fa, fb)), bignum::mod_floor(bignum::mul(va, vb), p));
            expect("add", bignum::fe_to_bytes(bignum::fe_add(fa, fb)), bignum::mod_floor(bignum::add(va, vb), p));
            expect("sub", bignum::fe_to_bytes(bignum::fe_sub(fa, fb)), bignum::mod_floor(bignum::sub(va, vb), p));
            // The ladder multiplies sums and differences of products.
            let s = bignum::fe_add(bignum::fe_mul(fa, fb), bignum::fe_sq(fb));
            let d = bignum::fe_sub(bignum::fe_sq(fa), bignum::fe_mul(fb, fa));
            let vs = bignum::add(bignum::mul(va, vb), bignum::mul(vb, vb));
            let vd = bignum::sub(bignum::mul(va, va), bignum::mul(vb, va));
            expect("mul(sum, diff)", bignum::fe_to_bytes(bignum::fe_mul(s, d)), bignum::mod_floor(bignum::mul(vs, vd), p));
        }
    }
    limb_edges();
    print("x25519 field: ", checks, " checks, ", failures, " failed");
    assert(failures == 0);
}

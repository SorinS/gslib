// P-256's k G from its precomputed table (ec.goose's fx_mul_base_p256)
// against k G by the window method (ec_mul with p = G), for the scalars at
// the edges of its signed 6-bit windows: small values around 32 and 64,
// every single bit, every run of ones from bit 0, patterns that make every
// window's digit +-32 or +-1, the reduction mod n (n - 2 to n + 2, 2^256 -
// 1), and random ones.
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

var seed: u64 = 0x9e3779b97f4a7c15;

fn rnd() -> u64 {
    seed ^= seed << 13;
    seed ^= seed >> 7;
    seed ^= seed << 17;
    return seed;
}

fn kg(c: const bignum::Curve&, what: const u8[:], k: const u32[8]&) {
    let g = bignum::ec_generator(c);
    check(what, same(c, bignum::ec_mul_base(c, k[..]), bignum::ec_mul(c, k[..], g)));
}

fn main() {
    let c = bignum::p256();
    for v in [0, 1, 2, 3, 31, 32, 33, 63, 64, 65, 95, 96, 127, 128, 4095, 4096] {
        var k: u32[8] = [0; 8];
        k[0] = v as! u32;
        kg(c, "small", k);
    }
    for i in 256 {
        var k: u32[8] = [0; 8];
        k[i / 32] = (1 as u32) << (i % 32) as! u32;
        kg(c, "bit", k);
    }
    for b in 1..257 {
        var k: u32[8] = [0; 8];
        for i in b { k[i / 32] |= (1 as u32) << (i % 32) as! u32; }
        kg(c, "ones", k);
    }
    // Every window's digit +-32 (bit 6w + 5 set alone, or with the bit
    // below the window) and +-1, with and without the top bits.
    let pats: u32[6] = [0x82082082, 0x20820820, 0x08208208, 0x41041041, 0x10410410, 0x04104104];
    for top in [0xffffffff, 0x7fffffff, 0x0fffffff] {
        for at in 3 {
            var k: u32[8] = [0; 8];
            for i in 8 { k[i] = pats[(i + at) % 3 + 3 * (at % 2)]; }
            k[7] &= top as! u32;
            kg(c, "pattern", k);
            for i in 8 { k[i] = k[i] ^ 0xffffffff; }
            k[7] &= top as! u32;
            kg(c, "pattern inverted", k);
        }
    }
    for d in [-2, -1, 0, 1, 2] {
        var k: u32[8] = [0; 8];
        for i in 8 { k[i] = c.n[i]; }
        // k = n + d, the small d added or taken in the low limb (n's is not near a wrap).
        k[0] = (k[0] + d) as! u32;
        kg(c, "n + d", k);
    }
    var all: u32[8] = [0xffffffff; 8];
    kg(c, "2^256 - 1", all);
    for r in 300 {
        var k: u32[8] = [0; 8];
        for i in 4 {
            let x = rnd();
            k[2 * i] = x as! u32;
            k[2 * i + 1] = (x >> 32) as! u32;
        }
        kg(c, "random", k);
    }
    print("p256 table: ", checks, " checks, ", failures, " failed");
}

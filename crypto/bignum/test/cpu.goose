// bignum.cpu (cpu.goose and cpu.h, goose's crypto-instruction and 64-bit
// limb patches until std has them): goose's own tests of those functions,
// test/stdlib/stdlib_crypto.goose and stdlib_bits.goose's products and
// carries, on cpu:: rather than std. Published vectors, and each function
// against cpu.h's portable forms on pseudo-random inputs, so that whichever
// one a machine runs is checked. Nothing printed depends on the machine
// (cpu::hardware_aes() and the others are not printed).

import std;
import gslib from "../../..";
import gslib.crypto.bignum.cpu;

extern fn soft_round(s0: u64, s1: u64, k0: u64, k1: u64, hi: u64&, inverse: i32, last: i32) -> u64 = "gslc_aes_round_soft";
extern fn soft_imc(s0: u64, s1: u64, hi: u64&) -> u64 = "gslc_aes_imc_soft";
extern fn soft_clmul(a: u64, b: u64, hi: u64&) -> u64 = "gslc_clmul_soft";

fn to_block(b: const u8[:]) -> u64[2] {
    var lo: u64 = 0;
    var hi: u64 = 0;
    for i in 8 {
        lo |= (b[i] as u64) << (8 * i);
        hi |= (b[8 + i] as u64) << (8 * i);
    }
    return [lo, hi];
}

fn hex(x: u64[2]) -> u8[>..] {
    let digits = "0123456789abcdef";
    var out: u8[>..] = [];
    for i in 16 {
        let b = (x[i / 8] >> (8 * (i % 8))) & 0xff;
        out.push(digits[(b >> 4) as i64]);
        out.push(digits[(b & 15) as i64]);
    }
    return out;
}

fn parse(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    var i = 0;
    while i + 1 < s.len {
        var v: u8 = 0;
        for j in 2 {
            let c = s[i + j];
            let d: u8 = if c >= '0' && c <= '9' { c - '0' } else { c - 'a' + 10 };
            v = v << 4 | d;
        }
        out.push(v);
        i += 2;
    }
    return out;
}

// The key schedule (FIPS 197 5.2), its SubWord from aes_enc_last: with the
// word in all four columns, ShiftRows moves nothing.
fn expand(key: const u8[:]) -> u64[2][15] {
    let nk = key.len / 4;
    let rounds = nk + 6;
    var w: u32[60] = [0; 60];
    for i in nk {
        w[i] = key[4 * i] | (key[4 * i + 1] as u32) << 8 | (key[4 * i + 2] as u32) << 16 | (key[4 * i + 3] as u32) << 24;
    }
    var rcon: u32 = 1;
    for i in nk..4 * (rounds + 1) {
        var t = w[i - 1];
        if i % nk == 0 || (nk > 6 && i % nk == 4) {
            if i % nk == 0 { t = (t >> 8) | (t << 24); }
            let x: u64 = t | (t as u64) << 32;
            t = (cpu::aes_enc_last([x, x], [0, 0])[0] & 0xffffffff) as! u32;
            if i % nk == 0 {
                t ^= rcon;
                rcon = (rcon << 1) ^ (0x11b & (0 - (rcon >> 7)));
            }
        }
        w[i] = w[i - nk] ^ t;
    }
    var rk: u64[2][15] = [[0, 0]; 15];
    for r in rounds + 1 {
        rk[r] = [w[4 * r] | (w[4 * r + 1] as u64) << 32, w[4 * r + 2] | (w[4 * r + 3] as u64) << 32];
    }
    return rk;
}

fn x128(a: u64[2], b: u64[2]) -> u64[2] { [a[0] ^ b[0], a[1] ^ b[1]] }

fn encrypt(rk: const u64[2][15]&, rounds: i64, p: u64[2]) -> u64[2] {
    var s = x128(p, rk[0]);
    for r in 1..rounds { s = cpu::aes_enc(s, rk[r]); }
    return cpu::aes_enc_last(s, rk[rounds]);
}

// The equivalent inverse cipher (FIPS 197 5.3.5): the keys backwards, the
// middle ones through InvMixColumns.
fn decrypt(rk: const u64[2][15]&, rounds: i64, c: u64[2]) -> u64[2] {
    var s = x128(c, rk[rounds]);
    for r in 1..rounds { s = cpu::aes_dec(s, cpu::aes_inv_mix_columns(rk[rounds - r])); }
    return cpu::aes_dec_last(s, rk[0]);
}

fn fips197() {
    let p = to_block(parse("00112233445566778899aabbccddeeff"));
    for key in ["000102030405060708090a0b0c0d0e0f", "000102030405060708090a0b0c0d0e0f1011121314151617",
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"] {
        let k = parse(key);
        let rounds = k.len / 4 + 6;
        let rk = expand(k);
        let c = encrypt(rk, rounds, p);
        print("AES-", k.len * 8, " ", hex(c), " ", hex(decrypt(rk, rounds, c)));
    }
}

fn next(x: u64&) -> u64 {
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    return x;
}

// Each function against the portable form, and clmul against shifts.
fn against_soft() {
    var x: u64 = 0x9E3779B97F4A7C15;
    var bad = 0;
    for i in 2000 {
        let s: u64[2] = [next(x), next(x)];
        let k: u64[2] = [next(x), next(x)];
        var hi: u64 = 0;
        let want: u64[2][4] = [
            [soft_round(s[0], s[1], k[0], k[1], hi, 0, 0), hi],
            [soft_round(s[0], s[1], k[0], k[1], hi, 0, 1), hi],
            [soft_round(s[0], s[1], k[0], k[1], hi, 1, 0), hi],
            [soft_round(s[0], s[1], k[0], k[1], hi, 1, 1), hi]];
        let got: u64[2][4] = [cpu::aes_enc(s, k), cpu::aes_enc_last(s, k), cpu::aes_dec(s, k), cpu::aes_dec_last(s, k)];
        for j in 4 { if got[j][0] != want[j][0] || got[j][1] != want[j][1] { bad++; } }
        let lo = soft_imc(s[0], s[1], hi);
        let m = cpu::aes_inv_mix_columns(s);
        if m[0] != lo || m[1] != hi { bad++; }
        let a = next(x);
        let b = next(x);
        let ch, cl = cpu::clmul(a, b);
        let sl = soft_clmul(a, b, hi);
        if ch != hi || cl != sl { bad++; }
        var rl: u64 = 0;
        var rh: u64 = 0;
        for j in 64 {
            if (b >> j) & 1 == 1 {
                rl ^= a << j;
                if j > 0 { rh ^= a >> (64 - j); }
            }
        }
        if rl != cl || rh != ch { bad++; }
    }
    let h, l = cpu::clmul(0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF);
    print("clmul(~0, ~0) ", h, " ", l);
    print("round and clmul mismatches: ", bad);
}

// SHA padding in Goose; the blocks through std.
fn padded(msg: const u8[:], block_len: i64) -> u8[>..] {
    var out: u8[>..] = [];
    out.append(msg);
    out.push(0x80);
    let lenbytes = block_len / 8;
    while out.len % block_len != block_len - lenbytes { out.push(0); }
    for i in lenbytes - 8 { out.push(0); }
    let bits = (msg.len as u64) * 8;
    for i in 8 { out.push((bits >> (56 - 8 * i)) as! u8); }
    return out;
}

fn print32(name: const u8[:], h: const u32[:]) {
    var out: u8[>..] = [];
    out.append(name);
    out.append(" ");
    let digits = "0123456789abcdef";
    for w in h { for j in 8 { out.push(digits[((w >> (28 - 4 * j)) & 15) as i64]); } }
    print(out);
}

fn print64(name: const u8[:], h: const u64[:]) {
    var out: u8[>..] = [];
    out.append(name);
    out.append(" ");
    let digits = "0123456789abcdef";
    for w in h { for j in 16 { out.push(digits[((w >> (60 - 4 * j)) & 15) as i64]); } }
    print(out);
}

fn hashes() {
    var million: u8[>..] = [];
    for i in 1000000 { million.push('a'); }
    for which in 4 {
        let m = if which == 0 { "" } else if which == 1 { "abc" } else if which == 2 {
            "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq" } else { million[..] };
        var h1: u32[5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
        cpu::sha1_blocks(h1, padded(m, 64));
        print32("sha1", h1);
        var h2: u32[8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
        cpu::sha256_blocks(h2, padded(m, 64));
        print32("sha256", h2);
        var h5: u64[8] = [0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
                          0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179];
        cpu::sha512_blocks(h5, padded(m, 128));
        print64("sha512", h5);
    }
    // Blocks in one call and one at a time agree.
    var data: u8[>..] = [];
    var x: u64 = 12345;
    for i in 64 * 37 { data.push(next(x) as! u8); }
    var a: u32[8] = [1, 2, 3, 4, 5, 6, 7, 8];
    var b = a;
    cpu::sha256_blocks(a, data);
    for i in 37 { cpu::sha256_blocks(b, data[64 * i..64 * i + 64]); }
    var c: u64[8] = [1, 2, 3, 4, 5, 6, 7, 8];
    var d = c;
    cpu::sha512_blocks(c, data[..128 * 18]);
    for i in 18 { cpu::sha512_blocks(d, data[128 * i..128 * i + 128]); }
    var e: u32[5] = [1, 2, 3, 4, 5];
    var f = e;
    cpu::sha1_blocks(e, data);
    for i in 37 { cpu::sha1_blocks(f, data[64 * i..64 * i + 64]); }
    print("split blocks agree: ", a == b && c == d && e == f);
}

// load_block, store_block and xor_block against the bytes.
fn blocks() {
    var x: u64 = 77;
    var bytes: u8[>..] = [];
    for i in 64 { bytes.push(next(x) as! u8); }
    var bad = 0;
    for at in 48 {
        let b = cpu::load_block(bytes, at);
        if b[0] != to_block(bytes[at..at + 16])[0] || b[1] != to_block(bytes[at..at + 16])[1] { bad++; }
        var out: u8[>..] = [];
        for i in 64 { out.push(0); }
        cpu::store_block(out, at, cpu::xor_block(b, [next(x), next(x)]));
        let back = cpu::xor_block(cpu::load_block(out, at), b);
        var zero = true;
        for i in 64 { if (i < at || i >= at + 16) && out[i] != 0 { zero = false; } }
        if !zero { bad++; }
        // The XOR of a block with itself, and with zero.
        let z = cpu::xor_block(back, back);
        if z[0] != 0 || z[1] != 0 || cpu::xor_block(b, [0, 0])[0] != b[0] { bad++; }
    }
    // Key-first rounds are a form of the instructions only.
    if cpu::hardware_aes_key_first() && !cpu::hardware_aes() { bad++; }
    print("block load, store and xor mismatches: ", bad);
}

// mul_hi and mul_wide at the edges, and both against four 32-bit products
// over a pseudo-random sequence (the runtime's instruction or its fallback;
// mul_wide has a code path of its own under clang, GCC 14 on and MSVC).
fn products() {
    let m: u64 = 0xFFFFFFFFFFFFFFFF;
    let pairs: u64[14] = [0, 0, 1, 1, m, m, 0x8000000000000000, 2, 0x0123456789ABCDEF,
                          0xFEDCBA9876543210, 0x100000000, 0x100000000, m, 1];
    for i in 7 {
        let hi, lo = cpu::mul_wide(pairs[2 * i], pairs[2 * i + 1]);
        print(hi, " ", lo);
    }
    var x: u64 = 0x9E3779B97F4A7C15;
    var bad = 0;
    for i in 10000 {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        let y = x * 0xD1B54A32D192ED03 + i as! u64;
        let a0 = x & 0xFFFFFFFF;
        let a1 = x >> 32;
        let b0 = y & 0xFFFFFFFF;
        let b1 = y >> 32;
        let mid = ((a0 * b0) >> 32) + ((a0 * b1) & 0xFFFFFFFF) + ((a1 * b0) & 0xFFFFFFFF);
        let hi = a1 * b1 + ((a0 * b1) >> 32) + ((a1 * b0) >> 32) + (mid >> 32);
        if cpu::mul_hi(x, y) != hi { bad++; }
        let whi, wlo = cpu::mul_wide(x, y);
        if whi != hi || wlo != x * y { bad++; }
    }
    print("mul_hi and mul_wide mismatches: ", bad);
}

// add_carry and sub_borrow at the edges, and against 32-bit halves over a
// pseudo-random sequence.
fn carries() {
    let m: u64 = 0xFFFFFFFFFFFFFFFF;
    let s0, c0 = cpu::add_carry(m, 0, 1);
    let s1, c1 = cpu::add_carry(m, m, 1);
    let s2, c2 = cpu::add_carry(1, 2, 0);
    let d0, b0 = cpu::sub_borrow(0, 0, 1);
    let d1, b1 = cpu::sub_borrow(0, m, 1);
    let d2, b2 = cpu::sub_borrow(5, 3, 1);
    // 0 1 18446744073709551615 1 3 0
    print(s0, " ", c0, " ", s1, " ", c1, " ", s2, " ", c2);
    // 18446744073709551615 1 0 1 1 0
    print(d0, " ", b0, " ", d1, " ", b1, " ", d2, " ", b2);
    var x: u64 = 0x9E3779B97F4A7C15;
    var bad = 0;
    for i in 10000 {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        let y = x * 0xD1B54A32D192ED03;
        let c = (x >> 17) & 1;
        let lo = (x & 0xFFFFFFFF) + (y & 0xFFFFFFFF) + c;
        let hi = (x >> 32) + (y >> 32) + (lo >> 32);
        let s, carry = cpu::add_carry(x, y, c);
        if s != (hi << 32 | (lo & 0xFFFFFFFF)) || carry != hi >> 32 { bad++; }
        // a - b - c borrows when b + c > a.
        let d, borrow = cpu::sub_borrow(x, y, c);
        let want: u64 = if y > x || (y == x && c == 1) { 1 } else { 0 };
        if d + y + c != x || borrow != want { bad++; }
    }
    print("add_carry and sub_borrow mismatches: ", bad);
    // Any nonzero carry in counts as 1, under every C compiler (MSVC's
    // intrinsics read only a byte of it).
    let cs: u64[3] = [2, 256, m];
    for i in 3 {
        let s, k = cpu::add_carry(10, 20, cs[i]);
        let d, b = cpu::sub_borrow(10, 20, cs[i]);
        let s1, k1 = cpu::add_carry(m, 0, cs[i]);
        let d1, b1 = cpu::sub_borrow(0, 0, cs[i]);
        print(s, " ", k, " ", d, " ", b, " ", s1, " ", k1, " ", d1, " ", b1);
    }
}

fn main() {
    fips197();
    blocks();
    against_soft();
    hashes();
    products();
    carries();
}

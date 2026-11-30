// bignum.sha512: SHA-512, SHA-384, SHA-512/224 and SHA-512/256 (FIPS
// 180-4), which share one compression function and differ in their
// initial values and output length. Streaming like bignum.sha256: sha512_init or sha384_init,
// sha512_update, sha512_final; or sha512(data) and sha384(data). Nothing
// branches on the data, only on lengths.

namespace bignum;

import std;
import crypto.bignum.sha256;
import crypto.bignum.cpu;

struct Sha512 { h: u64[8], buf: u8[128], used: i64, total: u64, outlen: i64 }

let SHA512_K: u64[80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817
];

let SHA512_IV: u64[8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179
];

let SHA384_IV: u64[8] = [
    0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
    0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4
];

// SHA-512/224 and SHA-512/256 (FIPS 180-4 §5.3.6).
let SHA512_224_IV: u64[8] = [
    0x8c3d37c819544da2, 0x73e1996689dcd4d6, 0x1dfab7ae32ff9c82, 0x679dd514582f9fcf,
    0x0f6d2b697bd44da8, 0x77e36f7304c48942, 0x3f9d85a86a1d36c8, 0x1112e6ad91d692a1
];

let SHA512_256_IV: u64[8] = [
    0x22312194fc2bf72c, 0x9f555fa3c84c64c2, 0x2393b86b6f53b151, 0x963877195940eabd,
    0x96283ee2a88effe3, 0xbe5e1e2553863992, 0x2b0199fc2c85b8aa, 0x0eb72ddc81c52ca2
];

fn rotr64(x: u64, n: u64) -> u64 { (x >> n) | (x << (64 - n)) }

fn sha512_init() -> Sha512 {
    Sha512 { h: SHA512_IV, buf: [0; 128], used: 0, total: 0, outlen: 64 }
}

fn sha384_init() -> Sha512 {
    Sha512 { h: SHA384_IV, buf: [0; 128], used: 0, total: 0, outlen: 48 }
}

fn sha512_224_init() -> Sha512 {
    Sha512 { h: SHA512_224_IV, buf: [0; 128], used: 0, total: 0, outlen: 28 }
}

fn sha512_256_init() -> Sha512 {
    Sha512 { h: SHA512_256_IV, buf: [0; 128], used: 0, total: 0, outlen: 32 }
}

// The 8 bytes of p from i as a big-endian word, and back (a load or store
// and a byte reversal).
inline fn sha_ld64be(p: const u8[:], i: i64) -> u64 {
    let c = p[i..i + 8];
    (c[0] as u64) << 56 | (c[1] as u64) << 48 | (c[2] as u64) << 40 | (c[3] as u64) << 32 |
        (c[4] as u64) << 24 | (c[5] as u64) << 16 | (c[6] as u64) << 8 | c[7]
}

inline fn sha_st64be(p: u8[:], i: i64, x: u64) {
    let c = p[i..i + 8];
    c[0] = (x >> 56) as! u8; c[1] = (x >> 48) as! u8; c[2] = (x >> 40) as! u8; c[3] = (x >> 32) as! u8;
    c[4] = (x >> 24) as! u8; c[5] = (x >> 16) as! u8; c[6] = (x >> 8) as! u8; c[7] = x as! u8;
}

// SHA-512's Sigma rotation counts as constants, and in memory (see
// sha_rot_counts in sha256.goose).
inline fn sha512_rot() -> ShaRot { ShaRot { e1: 14, e2: 18, e3: 41, a1: 28, a2: 34, a3: 39 } }
var SHA512_ROT_MEM: ShaRot = ShaRot { e1: 14, e2: 18, e3: 41, a1: 28, a2: 34, a3: 39 };

// One round, as sha256_round on 64-bit words.
inline fn sha512_round(a: u64, b: u64, c: u64, d: u64&, e: u64, f: u64, g: u64, h: u64&, kw: u64,
                       xab: u64&, xbc: u64, r: ShaRot) {
    let t = h + kw + (g ^ (e & (f ^ g)));
    let s1 = rotr(e, r.e1) ^ rotr(e, r.e2) ^ rotr(e, r.e3);
    xab = a ^ b;
    d = (d + t) + s1;
    h = (t + s1) + ((rotr(a, r.a1) ^ rotr(a, r.a2) ^ rotr(a, r.a3)) + (b ^ (xab & xbc)));
}

inline fn sha512_8(a: u64&, b: u64&, c: u64&, d: u64&, e: u64&, f: u64&, g: u64&, h: u64&, x0: u64&, x1: u64&,
                   r: ShaRot, k0: u64, k1: u64, k2: u64, k3: u64, k4: u64, k5: u64, k6: u64, k7: u64) {
    sha512_round(a, b, c, d, e, f, g, h, k0, x0, x1, r);
    sha512_round(h, a, b, c, d, e, f, g, k1, x1, x0, r);
    sha512_round(g, h, a, b, c, d, e, f, k2, x0, x1, r);
    sha512_round(f, g, h, a, b, c, d, e, k3, x1, x0, r);
    sha512_round(e, f, g, h, a, b, c, d, k4, x0, x1, r);
    sha512_round(d, e, f, g, h, a, b, c, k5, x1, x0, r);
    sha512_round(c, d, e, f, g, h, a, b, k6, x0, x1, r);
    sha512_round(b, c, d, e, f, g, h, a, k7, x1, x0, r);
}

inline fn sha512_s0(x: u64) -> u64 { rotr(x, 1) ^ rotr(x, 8) ^ (x >> 7) }
inline fn sha512_s1(x: u64) -> u64 { rotr(x, 19) ^ rotr(x, 61) ^ (x >> 6) }

inline fn sha512_sched(w0: u64&, w1: u64, w9: u64, w14: u64) {
    w0 += sha512_s0(w1) + w9 + sha512_s1(w14);
}

inline fn sha512_16(a: u64&, b: u64&, c: u64&, d: u64&, e: u64&, f: u64&, g: u64&, h: u64&, x0: u64&, x1: u64&,
                    r: ShaRot, w0: u64, w1: u64, w2: u64, w3: u64, w4: u64, w5: u64, w6: u64, w7: u64,
                    w8: u64, w9: u64, w10: u64, w11: u64, w12: u64, w13: u64, w14: u64, w15: u64,
                    k: const u64[:]) {
    assert(k.len == 16);
    sha512_8(a, b, c, d, e, f, g, h, x0, x1, r, k[0] + w0, k[1] + w1, k[2] + w2, k[3] + w3,
             k[4] + w4, k[5] + w5, k[6] + w6, k[7] + w7);
    sha512_8(a, b, c, d, e, f, g, h, x0, x1, r, k[8] + w8, k[9] + w9, k[10] + w10, k[11] + w11,
             k[12] + w12, k[13] + w13, k[14] + w14, k[15] + w15);
}

// Blocks one at a time, as sha256_blocks1.
inline fn sha512_blocks1(st: u64[8]&, data: const u8[:], r: ShaRot) {
    var h0 = st[0]; var h1 = st[1]; var h2 = st[2]; var h3 = st[3];
    var h4 = st[4]; var h5 = st[5]; var h6 = st[6]; var h7 = st[7];
    var at = 0;
    while at < data.len {
        let p = data[at..at + 128];
        var w0 = sha_ld64be(p, 0); var w1 = sha_ld64be(p, 8); var w2 = sha_ld64be(p, 16); var w3 = sha_ld64be(p, 24);
        var w4 = sha_ld64be(p, 32); var w5 = sha_ld64be(p, 40); var w6 = sha_ld64be(p, 48); var w7 = sha_ld64be(p, 56);
        var w8 = sha_ld64be(p, 64); var w9 = sha_ld64be(p, 72); var w10 = sha_ld64be(p, 80); var w11 = sha_ld64be(p, 88);
        var w12 = sha_ld64be(p, 96); var w13 = sha_ld64be(p, 104); var w14 = sha_ld64be(p, 112); var w15 = sha_ld64be(p, 120);
        var a = h0; var b = h1; var c = h2; var d = h3; var e = h4; var f = h5; var g = h6; var h = h7;
        var x0: u64 = 0;
        var x1 = b ^ c;
        sha512_16(a, b, c, d, e, f, g, h, x0, x1, r, w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15,
                  SHA512_K[0..16]);
        var t = 16;
        while t < 80 {
            sha512_sched(w0, w1, w9, w14); sha512_sched(w1, w2, w10, w15);
            sha512_sched(w2, w3, w11, w0); sha512_sched(w3, w4, w12, w1);
            sha512_sched(w4, w5, w13, w2); sha512_sched(w5, w6, w14, w3);
            sha512_sched(w6, w7, w15, w4); sha512_sched(w7, w8, w0, w5);
            sha512_sched(w8, w9, w1, w6); sha512_sched(w9, w10, w2, w7);
            sha512_sched(w10, w11, w3, w8); sha512_sched(w11, w12, w4, w9);
            sha512_sched(w12, w13, w5, w10); sha512_sched(w13, w14, w6, w11);
            sha512_sched(w14, w15, w7, w12); sha512_sched(w15, w0, w8, w13);
            sha512_16(a, b, c, d, e, f, g, h, x0, x1, r, w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15,
                      SHA512_K[t..t + 16]);
            t += 16;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e; h5 += f; h6 += g; h7 += h;
        at += 128;
    }
    st[0] = h0; st[1] = h1; st[2] = h2; st[3] = h3; st[4] = h4; st[5] = h5; st[6] = h6; st[7] = h7;
}

// Four blocks at a time, as sha256_blocks4: the schedules first, as four
// lanes, then the rounds with the state alone in registers.
fn sha512_blocks4(st: u64[8]&, data: const u8[:]) {
    assert(data.len % 512 == 0);
    var wk: u64[320] = [0; 320];
    var h0 = st[0]; var h1 = st[1]; var h2 = st[2]; var h3 = st[3];
    var h4 = st[4]; var h5 = st[5]; var h6 = st[6]; var h7 = st[7];
    var at = 0;
    while at < data.len {
        let p = data[at..at + 512];
        for t in 16 {
            for l in 4 { wk[4 * t + l] = sha_ld64be(p, 128 * l + 8 * t); }
        }
        for t in 16..80 {
            for l in 4 {
                wk[4 * t + l] = sha512_s1(wk[4 * t + l - 8]) + wk[4 * t + l - 28] + sha512_s0(wk[4 * t + l - 60]) + wk[4 * t + l - 64];
            }
        }
        for t in 80 {
            for l in 4 { wk[4 * t + l] += SHA512_K[t]; }
        }
        for l in 4 {
            var a = h0; var b = h1; var c = h2; var d = h3; var e = h4; var f = h5; var g = h6; var h = h7;
            var x0: u64 = 0;
            var x1 = b ^ c;
            var t = 0;
            while t < 80 {
                let k = wk[4 * t..4 * t + 64];
                assert(k.len == 64 && l < 4);
                sha512_8(a, b, c, d, e, f, g, h, x0, x1, sha512_rot(), k[l], k[4 + l], k[8 + l], k[12 + l],
                         k[16 + l], k[20 + l], k[24 + l], k[28 + l]);
                sha512_8(a, b, c, d, e, f, g, h, x0, x1, sha512_rot(), k[32 + l], k[36 + l], k[40 + l], k[44 + l],
                         k[48 + l], k[52 + l], k[56 + l], k[60 + l]);
                t += 16;
            }
            h0 += a; h1 += b; h2 += c; h3 += d; h4 += e; h5 += f; h6 += g; h7 += h;
        }
        at += 512;
    }
    st[0] = h0; st[1] = h1; st[2] = h2; st[3] = h3; st[4] = h4; st[5] = h5; st[6] = h6; st[7] = h7;
}

// The compression function over every 128-byte block of data (a whole
// number of them); the one place SHA-512's blocks are compressed (for
// SHA-384 and SHA-512/t as well): on the CPU's SHA-512 instructions where
// it has them; else the whole batches of four on AVX2 where it has that,
// and the rest in software.
fn sha512_blocks(st: u64[8]&, data: const u8[:]) {
    assert(data.len % 128 == 0);
    if sha512_blocks_hw(st, data) { return; }
    let rest = data[sha512_avx2(st, data)..];
    if sha_rot_counts() {
        sha512_blocks1(st, rest, SHA512_ROT_MEM);
        return;
    }
    let n4 = rest.len / 512 * 512;
    if n4 > 0 { sha512_blocks4(st, rest[..n4]); }
    if n4 < rest.len { sha512_blocks1(st, rest[n4..], sha512_rot()); }
}

// One block (the first 128 bytes of p).
fn sha512_block(s: Sha512&, p: const u8[:]) { sha512_blocks(s.h, p[..128]); }

// Bytes into the block buffer until it is full, then every whole block of
// the input straight from the input, then the rest into the buffer.
fn sha512_update(s: Sha512&, data: const u8[:]) {
    s.total += data.len as u64;
    var i = 0;
    if s.used > 0 {
        let n = ::min(128 - s.used, data.len);
        for k in n { s.buf[s.used + k] = data[k]; }
        s.used += n;
        i = n;
        if s.used < 128 { return; }
        let blk = s.buf;
        sha512_blocks(s.h, blk);
        s.used = 0;
    }
    let whole = (data.len - i) / 128 * 128;
    if whole > 0 {
        sha512_blocks(s.h, data[i..i + whole]);
        i += whole;
    }
    for k in data.len - i { s.buf[k] = data[i + k]; }
    s.used = data.len - i;
}

// The buffered bytes, the 0x80, zeros and the 128-bit length (messages stay
// below 2^61 bytes, so its top 64 bits are zero), in one or two blocks.
fn sha512_pad(s: Sha512&) {
    var tail: u8[256] = [0; 256];
    for k in s.used { tail[k] = s.buf[k]; }
    tail[s.used] = 0x80;
    let n = if s.used < 112 { 128 } else { 256 };
    sha_st64be(tail, n - 8, s.total * 8);
    sha512_blocks(s.h, tail[..n]);
    s.used = 0;
}

// The digest: 64 bytes, or 48 for a context from sha384_init.
fn sha512_final(s: Sha512&) -> u8[>..] {
    sha512_pad(s);
    var full: u8[64] = [0; 64];
    for i in 8 { sha_st64be(full, 8 * i, s.h[i]); }
    var out: u8[>..] = [];
    out.append(full[..s.outlen]);
    return out;
}

fn sha512(data: const u8[:]) -> u8[>..] {
    var s = sha512_init();
    sha512_update(s, data);
    return sha512_final(s);
}

fn sha384(data: const u8[:]) -> u8[>..] {
    var s = sha384_init();
    sha512_update(s, data);
    return sha512_final(s);
}

// Fixed-size finalizers and one-shot hashes (zero dynamic allocation).
fn sha384_final(s: Sha512&) -> u8[48] {
    sha512_pad(s);
    var out: u8[48] = [0; 48];
    for i in 6 { sha_st64be(out, 8 * i, s.h[i]); }
    return out;
}

fn sha512_final_64(s: Sha512&) -> u8[64] {
    sha512_pad(s);
    var out: u8[64] = [0; 64];
    for i in 8 { sha_st64be(out, 8 * i, s.h[i]); }
    return out;
}

fn sha512_256_final(s: Sha512&) -> u8[32] {
    sha512_pad(s);
    var out: u8[32] = [0; 32];
    for i in 4 { sha_st64be(out, 8 * i, s.h[i]); }
    return out;
}

fn sha384_48(data: const u8[:]) -> u8[48] {
    var s = sha384_init();
    sha512_update(s, data);
    return sha384_final(s);
}

fn sha512_64(data: const u8[:]) -> u8[64] {
    var s = sha512_init();
    sha512_update(s, data);
    return sha512_final_64(s);
}

fn sha512_256(data: const u8[:]) -> u8[32] {
    var s = sha512_256_init();
    sha512_update(s, data);
    return sha512_256_final(s);
}

// The CPU's SHA-512 instructions (cpu::sha512_blocks), where it has them:
// sha512_blocks hands them its blocks first. Set sha512_soft_only to take the
// software compression whatever the CPU has (tests).
var sha512_soft_only = false;

// The blocks of p into st on the CPU's instructions (cpu::sha512_blocks,
// named with :: so that bignum's own does not take the call), when it has
// them; false, and nothing done, when it has not.
fn sha512_blocks_hw(st: u64[8]&, p: const u8[:]) -> bool {
    if !cpu::hardware_sha512() || sha512_soft_only { return false; }
    cpu::sha512_blocks(st, p);
    return true;
}

// The whole batches of four blocks of p into st on AVX2
// (cpu::sha512_blocks_avx2: x86-64 without the SHA-512 instructions), and
// the bytes done: 0 where the CPU has no AVX2, or with sha512_soft_only set.
fn sha512_avx2(st: u64[8]&, p: const u8[:]) -> i64 {
    if sha512_soft_only { return 0; }
    return cpu::sha512_blocks_avx2(st, p);
}

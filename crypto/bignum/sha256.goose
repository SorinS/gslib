// bignum.sha256: SHA-256 and SHA-224 (FIPS 180-4), and MGF1 (RFC 8017 §B.2.1), for
// RSA's padding schemes. Streaming: sha256_init, sha256_update any number
// of times, sha256_final; or sha256(data) in one call. Nothing branches on
// the data, only on lengths.

namespace bignum;

import std;
import math;
import crypto.bignum.cpu;

struct Sha256 { h: u32[8], buf: u8[64], used: i64, total: u64 }

let SHA256_K: u32[64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn rotr32(x: u32, n: u32) -> u32 { (x >> n) | (x << (32 - n)) }

fn sha256_init() -> Sha256 {
    Sha256 {
        h: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19],
        buf: [0; 64], used: 0, total: 0,
    }
}

// The 4 bytes of p from i as a big-endian word, and a word back into 4
// bytes: clang makes each one load or store and a byte reversal (`rev`,
// `bswap`).
inline fn sha_ld32be(p: const u8[:], i: i64) -> u32 {
    let c = p[i..i + 4];
    (c[0] as u32) << 24 | (c[1] as u32) << 16 | (c[2] as u32) << 8 | c[3]
}

inline fn sha_st32be(p: u8[:], i: i64, x: u32) {
    let c = p[i..i + 4];
    c[0] = (x >> 24) as! u8; c[1] = (x >> 16) as! u8; c[2] = (x >> 8) as! u8; c[3] = x as! u8;
}

// The rotation counts of Sigma0 and Sigma1, the round function's two
// rotations of three. See sha_rot_counts for why they are not always
// constants.
struct ShaRot { e1: u32, e2: u32, e3: u32, a1: u32, a2: u32, a3: u32 }

// As constants (a function: a global `let` of a struct is read from memory).
inline fn sha256_rot() -> ShaRot { ShaRot { e1: 6, e2: 11, e3: 25, a1: 2, a2: 13, a3: 22 } }

// The same counts in memory, which no code writes: read from here, they
// are numbers the C compiler cannot see.
var SHA256_ROT_MEM: ShaRot = ShaRot { e1: 6, e2: 11, e3: 25, a1: 2, a2: 13, a3: 22 };

// Whether the compression functions should take their rotation counts from
// memory rather than as constants. On arm64 a constant rotation that feeds
// an `eor` becomes the instruction's shifted operand (`eor w0, w1, w2, ror
// #6`), which on the M1 takes two cycles where a `ror` and an `eor` take
// one each, and Sigma1(e) is then five cycles on the round's critical path
// instead of three; a rotation by a register (`ror w0, w1, w2`, one cycle)
// cannot be folded, so SHA-256 runs 15% faster with counts the compiler
// cannot see. On x86-64 the reverse: a rotation by a register must take its
// count in cl, and the same code runs 20% slower. Goose cannot name the
// target, so this asks a question whose answer follows it: whether
// math.mul_add rounds once, which it does on arm64 (and on x86-64 built for
// AVX2), and not on baseline x86-64 or under MSVC or TinyCC. Clang folds the
// test to a constant. Only the speed depends on the answer.
fn sha_rot_counts() -> bool {
    let x = 1.0 + 1.0 / 1073741824.0;                  // 1 + 2^-30
    return mul_add(x, x, -(1.0 + 2.0 / 1073741824.0)) != 0.0;
}

// One round, the eight working variables named by the caller in their
// order for this round (so that nothing is moved between rounds: the
// names rotate instead), with kw = K[t] + W[t]. Only d and h change.
// Ch(e, f, g) = g ^ (e & (f ^ g)), and Maj(a, b, c) = b ^ ((a ^ b) & (b ^ c)),
// where b ^ c is the last round's a ^ b: xbc comes in, and xab goes out
// for the next round. The additions are grouped so that Sigma1(e), the
// last value of the round to be ready, is added last on the way to the
// new e.
inline fn sha256_round(a: u32, b: u32, c: u32, d: u32&, e: u32, f: u32, g: u32, h: u32&, kw: u32,
                       xab: u32&, xbc: u32, r: ShaRot) {
    let t = h + kw + (g ^ (e & (f ^ g)));
    let s1 = rotr(e, r.e1) ^ rotr(e, r.e2) ^ rotr(e, r.e3);
    xab = a ^ b;
    d = (d + t) + s1;
    h = (t + s1) + ((rotr(a, r.a1) ^ rotr(a, r.a2) ^ rotr(a, r.a3)) + (b ^ (xab & xbc)));
}

// Eight rounds; x0 and x1 carry Maj's a ^ b from one round to the next
// (x1 holds the last one on entry and on exit).
inline fn sha256_8(a: u32&, b: u32&, c: u32&, d: u32&, e: u32&, f: u32&, g: u32&, h: u32&, x0: u32&, x1: u32&,
                   r: ShaRot, k0: u32, k1: u32, k2: u32, k3: u32, k4: u32, k5: u32, k6: u32, k7: u32) {
    sha256_round(a, b, c, d, e, f, g, h, k0, x0, x1, r);
    sha256_round(h, a, b, c, d, e, f, g, k1, x1, x0, r);
    sha256_round(g, h, a, b, c, d, e, f, k2, x0, x1, r);
    sha256_round(f, g, h, a, b, c, d, e, k3, x1, x0, r);
    sha256_round(e, f, g, h, a, b, c, d, k4, x0, x1, r);
    sha256_round(d, e, f, g, h, a, b, c, k5, x1, x0, r);
    sha256_round(c, d, e, f, g, h, a, b, k6, x0, x1, r);
    sha256_round(b, c, d, e, f, g, h, a, k7, x1, x0, r);
}

inline fn sha256_s0(x: u32) -> u32 { rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3) }
inline fn sha256_s1(x: u32) -> u32 { rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10) }

// W[t] = sigma1(W[t - 2]) + W[t - 7] + sigma0(W[t - 15]) + W[t - 16], in
// a window of 16 words: w0 holds W[t - 16] and becomes W[t].
inline fn sha256_sched(w0: u32&, w1: u32, w9: u32, w14: u32) {
    w0 += sha256_s0(w1) + w9 + sha256_s1(w14);
}

// Sixteen rounds on the window w0..w15 with the constants k[0..16].
inline fn sha256_16(a: u32&, b: u32&, c: u32&, d: u32&, e: u32&, f: u32&, g: u32&, h: u32&, x0: u32&, x1: u32&,
                    r: ShaRot, w0: u32, w1: u32, w2: u32, w3: u32, w4: u32, w5: u32, w6: u32, w7: u32,
                    w8: u32, w9: u32, w10: u32, w11: u32, w12: u32, w13: u32, w14: u32, w15: u32,
                    k: const u32[:]) {
    assert(k.len == 16);
    sha256_8(a, b, c, d, e, f, g, h, x0, x1, r, k[0] + w0, k[1] + w1, k[2] + w2, k[3] + w3,
             k[4] + w4, k[5] + w5, k[6] + w6, k[7] + w7);
    sha256_8(a, b, c, d, e, f, g, h, x0, x1, r, k[8] + w8, k[9] + w9, k[10] + w10, k[11] + w11,
             k[12] + w12, k[13] + w13, k[14] + w14, k[15] + w15);
}

// Blocks one at a time: the state and the message schedule in locals, the
// schedule a window of 16 words computed as the rounds go, rounds 16 at a
// time, the rotation counts r.
inline fn sha256_blocks1(st: u32[8]&, data: const u8[:], r: ShaRot) {
    var h0 = st[0]; var h1 = st[1]; var h2 = st[2]; var h3 = st[3];
    var h4 = st[4]; var h5 = st[5]; var h6 = st[6]; var h7 = st[7];
    var at = 0;
    while at < data.len {
        let p = data[at..at + 64];
        var w0 = sha_ld32be(p, 0); var w1 = sha_ld32be(p, 4); var w2 = sha_ld32be(p, 8); var w3 = sha_ld32be(p, 12);
        var w4 = sha_ld32be(p, 16); var w5 = sha_ld32be(p, 20); var w6 = sha_ld32be(p, 24); var w7 = sha_ld32be(p, 28);
        var w8 = sha_ld32be(p, 32); var w9 = sha_ld32be(p, 36); var w10 = sha_ld32be(p, 40); var w11 = sha_ld32be(p, 44);
        var w12 = sha_ld32be(p, 48); var w13 = sha_ld32be(p, 52); var w14 = sha_ld32be(p, 56); var w15 = sha_ld32be(p, 60);
        var a = h0; var b = h1; var c = h2; var d = h3; var e = h4; var f = h5; var g = h6; var h = h7;
        var x0: u32 = 0;
        var x1 = b ^ c;
        sha256_16(a, b, c, d, e, f, g, h, x0, x1, r, w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15,
                  SHA256_K[0..16]);
        var t = 16;
        while t < 64 {
            sha256_sched(w0, w1, w9, w14); sha256_sched(w1, w2, w10, w15);
            sha256_sched(w2, w3, w11, w0); sha256_sched(w3, w4, w12, w1);
            sha256_sched(w4, w5, w13, w2); sha256_sched(w5, w6, w14, w3);
            sha256_sched(w6, w7, w15, w4); sha256_sched(w7, w8, w0, w5);
            sha256_sched(w8, w9, w1, w6); sha256_sched(w9, w10, w2, w7);
            sha256_sched(w10, w11, w3, w8); sha256_sched(w11, w12, w4, w9);
            sha256_sched(w12, w13, w5, w10); sha256_sched(w13, w14, w6, w11);
            sha256_sched(w14, w15, w7, w12); sha256_sched(w15, w0, w8, w13);
            sha256_16(a, b, c, d, e, f, g, h, x0, x1, r, w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15,
                      SHA256_K[t..t + 16]);
            t += 16;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e; h5 += f; h6 += g; h7 += h;
        at += 64;
    }
    st[0] = h0; st[1] = h1; st[2] = h2; st[3] = h3; st[4] = h4; st[5] = h5; st[6] = h6; st[7] = h7;
}

// Four blocks at a time, for x86-64: the message schedules of the four
// first, as four lanes (wk[4 t + l] is W[t] + K[t] of block l), in loops
// the C compiler turns into SSE2 or NEON on four lanes; then the rounds of
// each block with the state alone in registers, x86-64 having 16. Twice as
// many registers as that are needed with the schedule's window in them, and
// the spills, and the schedule's shifts on the two ports that shift, held
// the one-block loop to the speed of Rust's.
fn sha256_blocks4(st: u32[8]&, data: const u8[:]) {
    assert(data.len % 256 == 0);
    var wk: u32[256] = [0; 256];
    var h0 = st[0]; var h1 = st[1]; var h2 = st[2]; var h3 = st[3];
    var h4 = st[4]; var h5 = st[5]; var h6 = st[6]; var h7 = st[7];
    var at = 0;
    while at < data.len {
        let p = data[at..at + 256];
        for t in 16 {
            for l in 4 { wk[4 * t + l] = sha_ld32be(p, 64 * l + 4 * t); }
        }
        for t in 16..64 {
            for l in 4 {
                wk[4 * t + l] = sha256_s1(wk[4 * t + l - 8]) + wk[4 * t + l - 28] + sha256_s0(wk[4 * t + l - 60]) + wk[4 * t + l - 64];
            }
        }
        for t in 64 {
            for l in 4 { wk[4 * t + l] += SHA256_K[t]; }
        }
        for l in 4 {
            var a = h0; var b = h1; var c = h2; var d = h3; var e = h4; var f = h5; var g = h6; var h = h7;
            var x0: u32 = 0;
            var x1 = b ^ c;
            var t = 0;
            while t < 64 {
                let k = wk[4 * t..4 * t + 64];
                assert(k.len == 64 && l < 4);
                sha256_8(a, b, c, d, e, f, g, h, x0, x1, sha256_rot(), k[l], k[4 + l], k[8 + l], k[12 + l],
                         k[16 + l], k[20 + l], k[24 + l], k[28 + l]);
                sha256_8(a, b, c, d, e, f, g, h, x0, x1, sha256_rot(), k[32 + l], k[36 + l], k[40 + l], k[44 + l],
                         k[48 + l], k[52 + l], k[56 + l], k[60 + l]);
                t += 16;
            }
            h0 += a; h1 += b; h2 += c; h3 += d; h4 += e; h5 += f; h6 += g; h7 += h;
        }
        at += 256;
    }
    st[0] = h0; st[1] = h1; st[2] = h2; st[3] = h3; st[4] = h4; st[5] = h5; st[6] = h6; st[7] = h7;
}

// The compression function over every 64-byte block of data (a whole
// number of them). The one place SHA-256's blocks are compressed: on the
// CPU's SHA-256 instructions where it has them; else the whole batches of
// eight on AVX2 where it has that, and the rest in software.
fn sha256_blocks(st: u32[8]&, data: const u8[:]) {
    assert(data.len % 64 == 0);
    if sha256_blocks_hw(st, data) { return; }
    let rest = data[sha256_avx2(st, data)..];
    if sha_rot_counts() {
        sha256_blocks1(st, rest, SHA256_ROT_MEM);
        return;
    }
    let n4 = rest.len / 256 * 256;
    if n4 > 0 { sha256_blocks4(st, rest[..n4]); }
    if n4 < rest.len { sha256_blocks1(st, rest[n4..], sha256_rot()); }
}

// One block (the first 64 bytes of p).
fn sha256_block(s: Sha256&, p: const u8[:]) { sha256_blocks(s.h, p[..64]); }

// Bytes into the block buffer until it is full, then every whole block of
// the input straight from the input, then the rest into the buffer.
fn sha256_update(s: Sha256&, data: const u8[:]) {
    s.total += data.len as u64;
    var i = 0;
    if s.used > 0 {
        let n = ::min(64 - s.used, data.len);
        for k in n { s.buf[s.used + k] = data[k]; }
        s.used += n;
        i = n;
        if s.used < 64 { return; }
        let blk = s.buf;
        sha256_blocks(s.h, blk);
        s.used = 0;
    }
    let whole = (data.len - i) / 64 * 64;
    if whole > 0 {
        sha256_blocks(s.h, data[i..i + whole]);
        i += whole;
    }
    for k in data.len - i { s.buf[k] = data[i + k]; }
    s.used = data.len - i;
}

// The buffered bytes, the 0x80, zeros and the bit length, in one or two
// blocks compressed together.
fn sha256_pad(s: Sha256&) {
    var tail: u8[128] = [0; 128];
    for k in s.used { tail[k] = s.buf[k]; }
    tail[s.used] = 0x80;
    let n = if s.used < 56 { 64 } else { 128 };
    let bits = s.total * 8;
    sha_st32be(tail, n - 8, (bits >> 32) as! u32);
    sha_st32be(tail, n - 4, bits as! u32);
    sha256_blocks(s.h, tail[..n]);
    s.used = 0;
}

fn sha256_final(s: Sha256&) -> u8[32] {
    sha256_pad(s);
    var out: u8[32] = [0; 32];
    for i in 8 { sha_st32be(out, 4 * i, s.h[i]); }
    return out;
}

// SHA-224: SHA-256 from other initial values, cut to 28 bytes.
fn sha224_init() -> Sha256 {
    Sha256 {
        h: [0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4],
        buf: [0; 64], used: 0, total: 0,
    }
}

fn sha224_final(s: Sha256&) -> u8[28] {
    sha256_pad(s);
    var out: u8[28] = [0; 28];
    for i in 7 { sha_st32be(out, 4 * i, s.h[i]); }
    return out;
}

fn sha224(data: const u8[:]) -> u8[28] {
    var s = sha224_init();
    sha256_update(s, data);
    return sha224_final(s);
}

fn sha256(data: const u8[:]) -> u8[32] {
    var s = sha256_init();
    sha256_update(s, data);
    return sha256_final(s);
}

// out ^= MGF1-SHA-256(seed), over out's whole length: the mask generation
// of OAEP and PSS.
fn mgf1_xor(out: u8[:], seed: const u8[:]) {
    var counter: u32 = 0;
    var off = 0;
    while off < out.len {
        var s = sha256_init();
        sha256_update(s, seed);
        let c: u8[4] = [(counter >> 24) as! u8, (counter >> 16) as! u8, (counter >> 8) as! u8, counter as! u8];
        sha256_update(s, c);
        let d = sha256_final(s);
        let n = ::min(32, out.len - off);
        for k in n { out[off + k] ^= d[k]; }
        off += n;
        counter++;
    }
}

// The CPU's SHA-256 instructions (cpu::sha256_blocks), where it has them:
// sha256_blocks hands them its blocks first. Set sha256_soft_only to take the
// software compression whatever the CPU has (tests).
var sha256_soft_only = false;

// The blocks of p into st on the CPU's instructions (cpu::sha256_blocks,
// named with :: so that bignum's own does not take the call), when it has
// them; false, and nothing done, when it has not.
fn sha256_blocks_hw(st: u32[8]&, p: const u8[:]) -> bool {
    if !cpu::hardware_sha256() || sha256_soft_only { return false; }
    cpu::sha256_blocks(st, p);
    return true;
}

// The whole batches of eight blocks of p into st on AVX2
// (cpu::sha256_blocks_avx2: x86-64 without the SHA instructions), and the
// bytes done: 0 where the CPU has no AVX2, or with sha256_soft_only set.
fn sha256_avx2(st: u32[8]&, p: const u8[:]) -> i64 {
    if sha256_soft_only { return 0; }
    return cpu::sha256_blocks_avx2(st, p);
}

// bignum.sha1: SHA-1 (FIPS 180-4). Broken for collision resistance, so
// only for what still needs it: old signatures, HMAC-SHA-1, key
// identifiers, protocols that name it. Streaming like bignum.sha256.

namespace bignum;

import std;
import crypto.bignum.cpu;

struct Sha1 { h: u32[5], buf: u8[64], used: i64, total: u64 }

fn rotl32_1(x: u32, n: u32) -> u32 { (x << n) | (x >> (32 - n)) }

fn sha1_init() -> Sha1 {
    Sha1 { h: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0], buf: [0; 64], used: 0, total: 0 }
}

// The 4 bytes of p from i as a big-endian word, and back.
inline fn sha1_ld32be(p: const u8[:], i: i64) -> u32 {
    let c = p[i..i + 4];
    (c[0] as u32) << 24 | (c[1] as u32) << 16 | (c[2] as u32) << 8 | c[3]
}

inline fn sha1_st32be(p: u8[:], i: i64, x: u32) {
    let c = p[i..i + 4];
    c[0] = (x >> 24) as! u8; c[1] = (x >> 16) as! u8; c[2] = (x >> 8) as! u8; c[3] = x as! u8;
}

// The rounds, one function a group of 20, the five working variables named
// by the caller in their order for this round (the names rotate, nothing
// is moved): e += rotl(a, 5) + f(b, c, d) + K + W, b = rotl(b, 30). Only
// rotl(a, 5) waits on the last round's result; f's b is the result of the
// round before, so f, e, K and W are added first, and the round costs a
// rotation and one addition on the critical path.
// Ch(b, c, d) = d ^ (b & (c ^ d)); Maj(b, c, d) = (b & c) + (d & (b ^ c)),
// the two terms having no bit in common.
inline fn sha1_ch(a: u32, b: u32&, c: u32, d: u32, e: u32&, kw: u32) {
    e = (e + kw + (d ^ (b & (c ^ d)))) + rotl(a, 5);
    b = rotl(b, 30);
}

inline fn sha1_par(a: u32, b: u32&, c: u32, d: u32, e: u32&, kw: u32) {
    e = (e + kw + (b ^ c ^ d)) + rotl(a, 5);
    b = rotl(b, 30);
}

inline fn sha1_maj(a: u32, b: u32&, c: u32, d: u32, e: u32&, kw: u32) {
    e = (e + kw + (b & c) + (d & (b ^ c))) + rotl(a, 5);
    b = rotl(b, 30);
}

// W[t] = rotl(W[t - 3] ^ W[t - 8] ^ W[t - 14] ^ W[t - 16], 1) in a window
// of 16: w0 holds W[t - 16] and becomes W[t].
inline fn sha1_sched(w0: u32&, w2: u32, w8: u32, w13: u32) { w0 = rotl(w13 ^ w8 ^ w2 ^ w0, 1); }

// The compression function over every 64-byte block of data (a whole
// number of them); the one place SHA-1's blocks are compressed: on the
// CPU's SHA-1 instructions where it has them; else the whole batches of
// eight on AVX2 where it has that, and the rest here. The state and a
// 16-word window of the schedule in locals, all 80 rounds written out (80
// being a multiple of both the five names' cycle and the window's 16), so
// that every name and window word is fixed at each round.
fn sha1_blocks(st: u32[5]&, data: const u8[:]) {
    assert(data.len % 64 == 0);
    if sha1_blocks_hw(st, data) { return; }
    var at = sha1_avx2(st, data);
    var h0 = st[0]; var h1 = st[1]; var h2 = st[2]; var h3 = st[3]; var h4 = st[4];
    while at < data.len {
        let p = data[at..at + 64];
        var w0 = sha1_ld32be(p, 0); var w1 = sha1_ld32be(p, 4); var w2 = sha1_ld32be(p, 8); var w3 = sha1_ld32be(p, 12);
        var w4 = sha1_ld32be(p, 16); var w5 = sha1_ld32be(p, 20); var w6 = sha1_ld32be(p, 24); var w7 = sha1_ld32be(p, 28);
        var w8 = sha1_ld32be(p, 32); var w9 = sha1_ld32be(p, 36); var w10 = sha1_ld32be(p, 40); var w11 = sha1_ld32be(p, 44);
        var w12 = sha1_ld32be(p, 48); var w13 = sha1_ld32be(p, 52); var w14 = sha1_ld32be(p, 56); var w15 = sha1_ld32be(p, 60);
        var a = h0; var b = h1; var c = h2; var d = h3; var e = h4;
        sha1_ch(a, b, c, d, e, 0x5a827999 + w0);
        sha1_ch(e, a, b, c, d, 0x5a827999 + w1);
        sha1_ch(d, e, a, b, c, 0x5a827999 + w2);
        sha1_ch(c, d, e, a, b, 0x5a827999 + w3);
        sha1_ch(b, c, d, e, a, 0x5a827999 + w4);
        sha1_ch(a, b, c, d, e, 0x5a827999 + w5);
        sha1_ch(e, a, b, c, d, 0x5a827999 + w6);
        sha1_ch(d, e, a, b, c, 0x5a827999 + w7);
        sha1_ch(c, d, e, a, b, 0x5a827999 + w8);
        sha1_ch(b, c, d, e, a, 0x5a827999 + w9);
        sha1_ch(a, b, c, d, e, 0x5a827999 + w10);
        sha1_ch(e, a, b, c, d, 0x5a827999 + w11);
        sha1_ch(d, e, a, b, c, 0x5a827999 + w12);
        sha1_ch(c, d, e, a, b, 0x5a827999 + w13);
        sha1_ch(b, c, d, e, a, 0x5a827999 + w14);
        sha1_ch(a, b, c, d, e, 0x5a827999 + w15);
        sha1_sched(w0, w2, w8, w13); sha1_ch(e, a, b, c, d, 0x5a827999 + w0);
        sha1_sched(w1, w3, w9, w14); sha1_ch(d, e, a, b, c, 0x5a827999 + w1);
        sha1_sched(w2, w4, w10, w15); sha1_ch(c, d, e, a, b, 0x5a827999 + w2);
        sha1_sched(w3, w5, w11, w0); sha1_ch(b, c, d, e, a, 0x5a827999 + w3);
        sha1_sched(w4, w6, w12, w1); sha1_par(a, b, c, d, e, 0x6ed9eba1 + w4);
        sha1_sched(w5, w7, w13, w2); sha1_par(e, a, b, c, d, 0x6ed9eba1 + w5);
        sha1_sched(w6, w8, w14, w3); sha1_par(d, e, a, b, c, 0x6ed9eba1 + w6);
        sha1_sched(w7, w9, w15, w4); sha1_par(c, d, e, a, b, 0x6ed9eba1 + w7);
        sha1_sched(w8, w10, w0, w5); sha1_par(b, c, d, e, a, 0x6ed9eba1 + w8);
        sha1_sched(w9, w11, w1, w6); sha1_par(a, b, c, d, e, 0x6ed9eba1 + w9);
        sha1_sched(w10, w12, w2, w7); sha1_par(e, a, b, c, d, 0x6ed9eba1 + w10);
        sha1_sched(w11, w13, w3, w8); sha1_par(d, e, a, b, c, 0x6ed9eba1 + w11);
        sha1_sched(w12, w14, w4, w9); sha1_par(c, d, e, a, b, 0x6ed9eba1 + w12);
        sha1_sched(w13, w15, w5, w10); sha1_par(b, c, d, e, a, 0x6ed9eba1 + w13);
        sha1_sched(w14, w0, w6, w11); sha1_par(a, b, c, d, e, 0x6ed9eba1 + w14);
        sha1_sched(w15, w1, w7, w12); sha1_par(e, a, b, c, d, 0x6ed9eba1 + w15);
        sha1_sched(w0, w2, w8, w13); sha1_par(d, e, a, b, c, 0x6ed9eba1 + w0);
        sha1_sched(w1, w3, w9, w14); sha1_par(c, d, e, a, b, 0x6ed9eba1 + w1);
        sha1_sched(w2, w4, w10, w15); sha1_par(b, c, d, e, a, 0x6ed9eba1 + w2);
        sha1_sched(w3, w5, w11, w0); sha1_par(a, b, c, d, e, 0x6ed9eba1 + w3);
        sha1_sched(w4, w6, w12, w1); sha1_par(e, a, b, c, d, 0x6ed9eba1 + w4);
        sha1_sched(w5, w7, w13, w2); sha1_par(d, e, a, b, c, 0x6ed9eba1 + w5);
        sha1_sched(w6, w8, w14, w3); sha1_par(c, d, e, a, b, 0x6ed9eba1 + w6);
        sha1_sched(w7, w9, w15, w4); sha1_par(b, c, d, e, a, 0x6ed9eba1 + w7);
        sha1_sched(w8, w10, w0, w5); sha1_maj(a, b, c, d, e, 0x8f1bbcdc + w8);
        sha1_sched(w9, w11, w1, w6); sha1_maj(e, a, b, c, d, 0x8f1bbcdc + w9);
        sha1_sched(w10, w12, w2, w7); sha1_maj(d, e, a, b, c, 0x8f1bbcdc + w10);
        sha1_sched(w11, w13, w3, w8); sha1_maj(c, d, e, a, b, 0x8f1bbcdc + w11);
        sha1_sched(w12, w14, w4, w9); sha1_maj(b, c, d, e, a, 0x8f1bbcdc + w12);
        sha1_sched(w13, w15, w5, w10); sha1_maj(a, b, c, d, e, 0x8f1bbcdc + w13);
        sha1_sched(w14, w0, w6, w11); sha1_maj(e, a, b, c, d, 0x8f1bbcdc + w14);
        sha1_sched(w15, w1, w7, w12); sha1_maj(d, e, a, b, c, 0x8f1bbcdc + w15);
        sha1_sched(w0, w2, w8, w13); sha1_maj(c, d, e, a, b, 0x8f1bbcdc + w0);
        sha1_sched(w1, w3, w9, w14); sha1_maj(b, c, d, e, a, 0x8f1bbcdc + w1);
        sha1_sched(w2, w4, w10, w15); sha1_maj(a, b, c, d, e, 0x8f1bbcdc + w2);
        sha1_sched(w3, w5, w11, w0); sha1_maj(e, a, b, c, d, 0x8f1bbcdc + w3);
        sha1_sched(w4, w6, w12, w1); sha1_maj(d, e, a, b, c, 0x8f1bbcdc + w4);
        sha1_sched(w5, w7, w13, w2); sha1_maj(c, d, e, a, b, 0x8f1bbcdc + w5);
        sha1_sched(w6, w8, w14, w3); sha1_maj(b, c, d, e, a, 0x8f1bbcdc + w6);
        sha1_sched(w7, w9, w15, w4); sha1_maj(a, b, c, d, e, 0x8f1bbcdc + w7);
        sha1_sched(w8, w10, w0, w5); sha1_maj(e, a, b, c, d, 0x8f1bbcdc + w8);
        sha1_sched(w9, w11, w1, w6); sha1_maj(d, e, a, b, c, 0x8f1bbcdc + w9);
        sha1_sched(w10, w12, w2, w7); sha1_maj(c, d, e, a, b, 0x8f1bbcdc + w10);
        sha1_sched(w11, w13, w3, w8); sha1_maj(b, c, d, e, a, 0x8f1bbcdc + w11);
        sha1_sched(w12, w14, w4, w9); sha1_par(a, b, c, d, e, 0xca62c1d6 + w12);
        sha1_sched(w13, w15, w5, w10); sha1_par(e, a, b, c, d, 0xca62c1d6 + w13);
        sha1_sched(w14, w0, w6, w11); sha1_par(d, e, a, b, c, 0xca62c1d6 + w14);
        sha1_sched(w15, w1, w7, w12); sha1_par(c, d, e, a, b, 0xca62c1d6 + w15);
        sha1_sched(w0, w2, w8, w13); sha1_par(b, c, d, e, a, 0xca62c1d6 + w0);
        sha1_sched(w1, w3, w9, w14); sha1_par(a, b, c, d, e, 0xca62c1d6 + w1);
        sha1_sched(w2, w4, w10, w15); sha1_par(e, a, b, c, d, 0xca62c1d6 + w2);
        sha1_sched(w3, w5, w11, w0); sha1_par(d, e, a, b, c, 0xca62c1d6 + w3);
        sha1_sched(w4, w6, w12, w1); sha1_par(c, d, e, a, b, 0xca62c1d6 + w4);
        sha1_sched(w5, w7, w13, w2); sha1_par(b, c, d, e, a, 0xca62c1d6 + w5);
        sha1_sched(w6, w8, w14, w3); sha1_par(a, b, c, d, e, 0xca62c1d6 + w6);
        sha1_sched(w7, w9, w15, w4); sha1_par(e, a, b, c, d, 0xca62c1d6 + w7);
        sha1_sched(w8, w10, w0, w5); sha1_par(d, e, a, b, c, 0xca62c1d6 + w8);
        sha1_sched(w9, w11, w1, w6); sha1_par(c, d, e, a, b, 0xca62c1d6 + w9);
        sha1_sched(w10, w12, w2, w7); sha1_par(b, c, d, e, a, 0xca62c1d6 + w10);
        sha1_sched(w11, w13, w3, w8); sha1_par(a, b, c, d, e, 0xca62c1d6 + w11);
        sha1_sched(w12, w14, w4, w9); sha1_par(e, a, b, c, d, 0xca62c1d6 + w12);
        sha1_sched(w13, w15, w5, w10); sha1_par(d, e, a, b, c, 0xca62c1d6 + w13);
        sha1_sched(w14, w0, w6, w11); sha1_par(c, d, e, a, b, 0xca62c1d6 + w14);
        sha1_sched(w15, w1, w7, w12); sha1_par(b, c, d, e, a, 0xca62c1d6 + w15);
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
        at += 64;
    }
    st[0] = h0; st[1] = h1; st[2] = h2; st[3] = h3; st[4] = h4;
}

// One block (the first 64 bytes of p).
fn sha1_block(s: Sha1&, p: const u8[:]) { sha1_blocks(s.h, p[..64]); }

// Bytes into the block buffer until it is full, then every whole block of
// the input straight from the input, then the rest into the buffer.
fn sha1_update(s: Sha1&, data: const u8[:]) {
    s.total += data.len as u64;
    var i = 0;
    if s.used > 0 {
        let n = ::min(64 - s.used, data.len);
        for k in n { s.buf[s.used + k] = data[k]; }
        s.used += n;
        i = n;
        if s.used < 64 { return; }
        let blk = s.buf;
        sha1_blocks(s.h, blk);
        s.used = 0;
    }
    let whole = (data.len - i) / 64 * 64;
    if whole > 0 {
        sha1_blocks(s.h, data[i..i + whole]);
        i += whole;
    }
    for k in data.len - i { s.buf[k] = data[i + k]; }
    s.used = data.len - i;
}

fn sha1_final(s: Sha1&) -> u8[20] {
    var tail: u8[128] = [0; 128];
    for k in s.used { tail[k] = s.buf[k]; }
    tail[s.used] = 0x80;
    let n = if s.used < 56 { 64 } else { 128 };
    let bits = s.total * 8;
    sha1_st32be(tail, n - 8, (bits >> 32) as! u32);
    sha1_st32be(tail, n - 4, bits as! u32);
    sha1_blocks(s.h, tail[..n]);
    s.used = 0;
    var out: u8[20] = [0; 20];
    for i in 5 { sha1_st32be(out, 4 * i, s.h[i]); }
    return out;
}

fn sha1(data: const u8[:]) -> u8[20] {
    var s = sha1_init();
    sha1_update(s, data);
    return sha1_final(s);
}

// The CPU's SHA-1 instructions (cpu::sha1_blocks), where it has them:
// sha1_blocks hands them its blocks first. Set sha1_soft_only to take the
// software compression whatever the CPU has (tests).
var sha1_soft_only = false;

// The blocks of p into st on the CPU's instructions (cpu::sha1_blocks,
// named with :: so that bignum's own does not take the call), when it has
// them; false, and nothing done, when it has not.
fn sha1_blocks_hw(st: u32[5]&, p: const u8[:]) -> bool {
    if !cpu::hardware_sha1() || sha1_soft_only { return false; }
    cpu::sha1_blocks(st, p);
    return true;
}

// The whole batches of eight blocks of p into st on AVX2
// (cpu::sha1_blocks_avx2: x86-64 without the SHA instructions), and the
// bytes done: 0 where the CPU has no AVX2, or with sha1_soft_only set.
fn sha1_avx2(st: u32[5]&, p: const u8[:]) -> i64 {
    if sha1_soft_only { return 0; }
    return cpu::sha1_blocks_avx2(st, p);
}

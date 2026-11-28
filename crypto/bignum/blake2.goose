// bignum.blake2: BLAKE2b and BLAKE2s (RFC 7693), as in Go's
// x/crypto/blake2b and blake2s: digests of 1 to 64 (BLAKE2b) or 1 to 32
// (BLAKE2s) bytes, optionally keyed as a MAC with a key up to that long.
// Streaming: blake2b_init, blake2b_update any number of times, then
// blake2b_final; or blake2b(data). Argon2 (bignum.argon2) is built on
// BLAKE2b. Constant time.
//
// BLAKE2Xb and BLAKE2Xs (blake2.net/blake2x.pdf) are the extendable-output
// forms, as Go's blake2b.NewXOF and blake2s.NewXOF: the output length is
// fixed up front (up to 2^32 - 2 or 2^16 - 2 bytes) and is part of the
// hash, or left unknown with 0, which allows up to 256 GiB or 128 GiB.
// blake2xb_init, blake2xb_update, then blake2xb_read for as many pieces of
// output as wanted; or blake2xb(data, n).
//
// As hashes for HMAC, HKDF, PBKDF2 and signatures, bignum.hmac names
// BLAKE2b-256, -384, -512 and BLAKE2s-256 (Go's crypto.BLAKE2b_256 and so
// on), unkeyed.

namespace bignum;

import std;

// The last block is held back until final, which compresses it with the
// finalization flag.
struct Blake2b { h: u64[8], buf: u8[128], used: i64, t: u64, outlen: i64 }
struct Blake2s { h: u32[8], buf: u8[64], used: i64, t: u64, outlen: i64 }

// SHA-512's and SHA-256's initial values.
let BLAKE2B_IV: u64[8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179
];
let BLAKE2S_IV: u32[8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
];

// The message word permutation of each round.
let BLAKE2_SIGMA: u8[160] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
    11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4,
    7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8,
    9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13,
    2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9,
    12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11,
    13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10,
    6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5,
    10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0
];

fn b2_rotr64(x: u64, n: u32) -> u64 { (x >> n) | (x << (64 - n)) }
fn b2_rotr32(x: u32, n: u32) -> u32 { (x >> n) | (x << (32 - n)) }

// The little-endian word of p at i (one load).
inline fn b2_ld64(p: const u8[:], i: i64) -> u64 {
    let c = p[i..i + 8];
    c[0] | (c[1] as u64) << 8 | (c[2] as u64) << 16 | (c[3] as u64) << 24 |
        (c[4] as u64) << 32 | (c[5] as u64) << 40 | (c[6] as u64) << 48 | (c[7] as u64) << 56
}

inline fn b2_ld32(p: const u8[:], i: i64) -> u32 {
    let c = p[i..i + 4];
    c[0] | (c[1] as u32) << 8 | (c[2] as u32) << 16 | (c[3] as u32) << 24
}

// G on four of the sixteen state words, all of them locals of the caller.
inline fn b2b_g(a: u64&, b: u64&, c: u64&, d: u64&, x: u64, y: u64) {
    a = a + b + x; d = rotr(d ^ a, 32);
    c = c + d;     b = rotr(b ^ c, 24);
    a = a + b + y; d = rotr(d ^ a, 16);
    c = c + d;     b = rotr(b ^ c, 63);
}

inline fn b2s_g(a: u32&, b: u32&, c: u32&, d: u32&, x: u32, y: u32) {
    a = a + b + x; d = rotr(d ^ a, 16);
    c = c + d;     b = rotr(b ^ c, 12);
    a = a + b + y; d = rotr(d ^ a, 8);
    c = c + d;     b = rotr(b ^ c, 7);
}

// One round: the columns, then the diagonals, the message words given in
// the round's sigma order (s0 to s15 are m[sigma[0]] to m[sigma[15]]).
inline fn b2b_round(v0: u64&, v1: u64&, v2: u64&, v3: u64&, v4: u64&, v5: u64&, v6: u64&, v7: u64&,
                    v8: u64&, v9: u64&, v10: u64&, v11: u64&, v12: u64&, v13: u64&, v14: u64&, v15: u64&,
                    s0: u64, s1: u64, s2: u64, s3: u64, s4: u64, s5: u64, s6: u64, s7: u64,
                    s8: u64, s9: u64, s10: u64, s11: u64, s12: u64, s13: u64, s14: u64, s15: u64) {
    b2b_g(v0, v4, v8, v12, s0, s1);
    b2b_g(v1, v5, v9, v13, s2, s3);
    b2b_g(v2, v6, v10, v14, s4, s5);
    b2b_g(v3, v7, v11, v15, s6, s7);
    b2b_g(v0, v5, v10, v15, s8, s9);
    b2b_g(v1, v6, v11, v12, s10, s11);
    b2b_g(v2, v7, v8, v13, s12, s13);
    b2b_g(v3, v4, v9, v14, s14, s15);
}

inline fn b2s_round(v0: u32&, v1: u32&, v2: u32&, v3: u32&, v4: u32&, v5: u32&, v6: u32&, v7: u32&,
                    v8: u32&, v9: u32&, v10: u32&, v11: u32&, v12: u32&, v13: u32&, v14: u32&, v15: u32&,
                    s0: u32, s1: u32, s2: u32, s3: u32, s4: u32, s5: u32, s6: u32, s7: u32,
                    s8: u32, s9: u32, s10: u32, s11: u32, s12: u32, s13: u32, s14: u32, s15: u32) {
    b2s_g(v0, v4, v8, v12, s0, s1);
    b2s_g(v1, v5, v9, v13, s2, s3);
    b2s_g(v2, v6, v10, v14, s4, s5);
    b2s_g(v3, v7, v11, v15, s6, s7);
    b2s_g(v0, v5, v10, v15, s8, s9);
    b2s_g(v1, v6, v11, v12, s10, s11);
    b2s_g(v2, v7, v8, v13, s12, s13);
    b2s_g(v3, v4, v9, v14, s14, s15);
}

// The compression of the 128-byte block at p[at..] into h, with the byte
// counter t and the finalization flag: the state and the message words in
// locals, the twelve rounds written out with each one's message order
// (BLAKE2_SIGMA's rows) in its arguments, so that no word is read through
// an index.
fn blake2b_compress_h(h: u64[8]&, p: const u8[:], at: i64, t: u64, last: bool) {
    let q = p[at..at + 128];
    let m0 = b2_ld64(q, 0); let m1 = b2_ld64(q, 8); let m2 = b2_ld64(q, 16); let m3 = b2_ld64(q, 24);
    let m4 = b2_ld64(q, 32); let m5 = b2_ld64(q, 40); let m6 = b2_ld64(q, 48); let m7 = b2_ld64(q, 56);
    let m8 = b2_ld64(q, 64); let m9 = b2_ld64(q, 72); let m10 = b2_ld64(q, 80); let m11 = b2_ld64(q, 88);
    let m12 = b2_ld64(q, 96); let m13 = b2_ld64(q, 104); let m14 = b2_ld64(q, 112); let m15 = b2_ld64(q, 120);
    var v0 = h[0]; var v1 = h[1]; var v2 = h[2]; var v3 = h[3];
    var v4 = h[4]; var v5 = h[5]; var v6 = h[6]; var v7 = h[7];
    var v8: u64 = 0x6a09e667f3bcc908; var v9: u64 = 0xbb67ae8584caa73b;
    var v10: u64 = 0x3c6ef372fe94f82b; var v11: u64 = 0xa54ff53a5f1d36f1;
    var v12: u64 = 0x510e527fade682d1 ^ t; var v13: u64 = 0x9b05688c2b3e6c1f;
    var v14: u64 = if last { ~0x1f83d9abfb41bd6b } else { 0x1f83d9abfb41bd6b }; var v15: u64 = 0x5be0cd19137e2179;
    b2b_round(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
        m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15);
    b2b_round(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
        m14, m10, m4, m8, m9, m15, m13, m6, m1, m12, m0, m2, m11, m7, m5, m3);
    b2b_round(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
        m11, m8, m12, m0, m5, m2, m15, m13, m10, m14, m3, m6, m7, m1, m9, m4);
    b2b_round(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
        m7, m9, m3, m1, m13, m12, m11, m14, m2, m6, m5, m10, m4, m0, m15, m8);
    b2b_round(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
        m9, m0, m5, m7, m2, m4, m10, m15, m14, m1, m11, m12, m6, m8, m3, m13);
    b2b_round(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
        m2, m12, m6, m10, m0, m11, m8, m3, m4, m13, m7, m5, m15, m14, m1, m9);
    b2b_round(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
        m12, m5, m1, m15, m14, m13, m4, m10, m0, m7, m6, m3, m9, m2, m8, m11);
    b2b_round(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
        m13, m11, m7, m14, m12, m1, m3, m9, m5, m0, m15, m4, m8, m6, m2, m10);
    b2b_round(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
        m6, m15, m14, m9, m11, m3, m0, m8, m12, m2, m13, m7, m1, m4, m10, m5);
    b2b_round(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
        m10, m2, m8, m4, m7, m6, m1, m5, m15, m11, m9, m14, m3, m12, m13, m0);
    b2b_round(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
        m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15);
    b2b_round(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
        m14, m10, m4, m8, m9, m15, m13, m6, m1, m12, m0, m2, m11, m7, m5, m3);
    h[0] ^= v0 ^ v8; h[1] ^= v1 ^ v9; h[2] ^= v2 ^ v10; h[3] ^= v3 ^ v11;
    h[4] ^= v4 ^ v12; h[5] ^= v5 ^ v13; h[6] ^= v6 ^ v14; h[7] ^= v7 ^ v15;
}

// The same for BLAKE2s: a 64-byte block, ten rounds, a 64-bit counter in
// two words.
fn blake2s_compress_h(h: u32[8]&, p: const u8[:], at: i64, t: u64, last: bool) {
    let q = p[at..at + 64];
    let m0 = b2_ld32(q, 0); let m1 = b2_ld32(q, 4); let m2 = b2_ld32(q, 8); let m3 = b2_ld32(q, 12);
    let m4 = b2_ld32(q, 16); let m5 = b2_ld32(q, 20); let m6 = b2_ld32(q, 24); let m7 = b2_ld32(q, 28);
    let m8 = b2_ld32(q, 32); let m9 = b2_ld32(q, 36); let m10 = b2_ld32(q, 40); let m11 = b2_ld32(q, 44);
    let m12 = b2_ld32(q, 48); let m13 = b2_ld32(q, 52); let m14 = b2_ld32(q, 56); let m15 = b2_ld32(q, 60);
    var v0 = h[0]; var v1 = h[1]; var v2 = h[2]; var v3 = h[3];
    var v4 = h[4]; var v5 = h[5]; var v6 = h[6]; var v7 = h[7];
    var v8: u32 = 0x6a09e667; var v9: u32 = 0xbb67ae85; var v10: u32 = 0x3c6ef372; var v11: u32 = 0xa54ff53a;
    var v12: u32 = 0x510e527f ^ (t as! u32); var v13: u32 = 0x9b05688c ^ ((t >> 32) as! u32);
    var v14: u32 = if last { ~0x1f83d9ab } else { 0x1f83d9ab }; var v15: u32 = 0x5be0cd19;
    b2s_round(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
        m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15);
    b2s_round(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
        m14, m10, m4, m8, m9, m15, m13, m6, m1, m12, m0, m2, m11, m7, m5, m3);
    b2s_round(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
        m11, m8, m12, m0, m5, m2, m15, m13, m10, m14, m3, m6, m7, m1, m9, m4);
    b2s_round(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
        m7, m9, m3, m1, m13, m12, m11, m14, m2, m6, m5, m10, m4, m0, m15, m8);
    b2s_round(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
        m9, m0, m5, m7, m2, m4, m10, m15, m14, m1, m11, m12, m6, m8, m3, m13);
    b2s_round(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
        m2, m12, m6, m10, m0, m11, m8, m3, m4, m13, m7, m5, m15, m14, m1, m9);
    b2s_round(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
        m12, m5, m1, m15, m14, m13, m4, m10, m0, m7, m6, m3, m9, m2, m8, m11);
    b2s_round(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
        m13, m11, m7, m14, m12, m1, m3, m9, m5, m0, m15, m4, m8, m6, m2, m10);
    b2s_round(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
        m6, m15, m14, m9, m11, m3, m0, m8, m12, m2, m13, m7, m1, m4, m10, m5);
    b2s_round(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
        m10, m2, m8, m4, m7, m6, m1, m5, m15, m11, m9, m14, m3, m12, m13, m0);
    h[0] ^= v0 ^ v8; h[1] ^= v1 ^ v9; h[2] ^= v2 ^ v10; h[3] ^= v3 ^ v11;
    h[4] ^= v4 ^ v12; h[5] ^= v5 ^ v13; h[6] ^= v6 ^ v14; h[7] ^= v7 ^ v15;
}

fn blake2b_compress(s: Blake2b&, p: const u8[:], last: bool) { blake2b_compress_h(s.h, p, 0, s.t, last); }

fn blake2s_compress(s: Blake2s&, p: const u8[:], last: bool) { blake2s_compress_h(s.h, p, 0, s.t, last); }

// A digest of outlen bytes (1..64), keyed when key is not empty (at most
// 64 bytes).
fn blake2b_init(outlen: i64 = 64, key: const u8[:] = "") -> Blake2b {
    assert(outlen >= 1 && outlen <= 64 && key.len <= 64);
    var s = Blake2b { h: BLAKE2B_IV, buf: [0; 128], used: 0, t: 0, outlen: outlen };
    s.h[0] ^= 0x01010000 ^ ((key.len as u64) << 8) ^ (outlen as u64);
    if key.len > 0 {
        for i in key.len { s.buf[i] = key[i]; }
        s.used = 128;                            // the key fills one block, zero padded
    }
    return s;
}

// The last block is compressed in final, with the finalization flag, so a
// full buffer waits until more input comes. Then: the buffer topped up and
// compressed, every whole block of the input but the last compressed
// straight from the input, and the rest (1 to 128 bytes) into the buffer.
fn blake2b_update(s: Blake2b&, data: const u8[:]) {
    if data.len == 0 { return; }
    var i = 0;
    if s.used > 0 {
        let n = ::min(128 - s.used, data.len);
        for k in n { s.buf[s.used + k] = data[k]; }
        s.used += n;
        i = n;
        if i == data.len { return; }
        s.t += 128;
        let blk = s.buf;
        blake2b_compress_h(s.h, blk, 0, s.t, false);
        s.used = 0;
    }
    while data.len - i > 128 {
        s.t += 128;
        blake2b_compress_h(s.h, data, i, s.t, false);
        i += 128;
    }
    for k in data.len - i { s.buf[k] = data[i + k]; }
    s.used = data.len - i;
}

fn blake2b_final(s: Blake2b&) -> u8[>..] {
    s.t += s.used as u64;
    for k in s.used..128 { s.buf[k] = 0; }
    let blk = s.buf;
    blake2b_compress(s, blk, true);
    var out: u8[>..] = [];
    for i in s.outlen { out.push((s.h[i / 8] >> (8 * (i % 8))) as! u8); }
    return out;
}

fn blake2b(data: const u8[:], outlen: i64 = 64, key: const u8[:] = "") -> u8[>..] {
    var s = blake2b_init(outlen, key);
    blake2b_update(s, data);
    return blake2b_final(s);
}

// A state from a whole parameter block (64 bytes), unkeyed.
fn blake2b_init_cfg(cfg: const u8[:]) -> Blake2b {
    var s = Blake2b { h: BLAKE2B_IV, buf: [0; 128], used: 0, t: 0, outlen: cfg[0] };
    for i in 8 {
        var w: u64 = 0;
        for k in 8 { w = w | (cfg[8 * i + k] as u64) << (8 * k); }
        s.h[i] ^= w;
    }
    return s;
}

// A digest of outlen bytes (1..32), keyed when key is not empty (at most
// 32 bytes).
fn blake2s_init(outlen: i64 = 32, key: const u8[:] = "") -> Blake2s {
    assert(outlen >= 1 && outlen <= 32 && key.len <= 32);
    var s = Blake2s { h: BLAKE2S_IV, buf: [0; 64], used: 0, t: 0, outlen: outlen };
    s.h[0] ^= 0x01010000 ^ ((key.len as! u32) << 8) ^ (outlen as! u32);
    if key.len > 0 {
        for i in key.len { s.buf[i] = key[i]; }
        s.used = 64;
    }
    return s;
}

fn blake2s_update(s: Blake2s&, data: const u8[:]) {
    if data.len == 0 { return; }
    var i = 0;
    if s.used > 0 {
        let n = ::min(64 - s.used, data.len);
        for k in n { s.buf[s.used + k] = data[k]; }
        s.used += n;
        i = n;
        if i == data.len { return; }
        s.t += 64;
        let blk = s.buf;
        blake2s_compress_h(s.h, blk, 0, s.t, false);
        s.used = 0;
    }
    while data.len - i > 64 {
        s.t += 64;
        blake2s_compress_h(s.h, data, i, s.t, false);
        i += 64;
    }
    for k in data.len - i { s.buf[k] = data[i + k]; }
    s.used = data.len - i;
}

fn blake2s_final(s: Blake2s&) -> u8[>..] {
    s.t += s.used as u64;
    for k in s.used..64 { s.buf[k] = 0; }
    let blk = s.buf;
    blake2s_compress(s, blk, true);
    var out: u8[>..] = [];
    for i in s.outlen { out.push((s.h[i / 4] >> (8 * (i % 4))) as! u8); }
    return out;
}

fn blake2s(data: const u8[:], outlen: i64 = 32, key: const u8[:] = "") -> u8[>..] {
    var s = blake2s_init(outlen, key);
    blake2s_update(s, data);
    return blake2s_final(s);
}

// A state from a whole parameter block (32 bytes), unkeyed.
fn blake2s_init_cfg(cfg: const u8[:]) -> Blake2s {
    var s = Blake2s { h: BLAKE2S_IV, buf: [0; 64], used: 0, t: 0, outlen: cfg[0] };
    for i in 8 {
        let b0: u32 = cfg[4 * i];
        s.h[i] ^= b0 | (cfg[4 * i + 1] as u32) << 8 | (cfg[4 * i + 2] as u32) << 16 | (cfg[4 * i + 3] as u32) << 24;
    }
    return s;
}

// BLAKE2X: the root hash absorbs the input (its parameter block carries
// the output length); output block i is then the hash of the root under a
// parameter block with node offset i, and the last block's digest length
// cut to what is left. `left` counts the output still to give, `off` the
// next unread byte of blk (a whole block when blk is used up).
struct Blake2xb { d: Blake2b, cfg: u8[64], root: u8[64], blk: u8[64], left: u64, off: i64, node: u32, reading: bool }
struct Blake2xs { d: Blake2s, cfg: u8[32], root: u8[32], blk: u8[32], left: u64, off: i64, node: u32, reading: bool }

let BLAKE2XB_UNKNOWN: u64 = 0xffffffff;
let BLAKE2XS_UNKNOWN: u64 = 0xffff;

// An XOF of n bytes, or of unknown length when n is 0, keyed when key is
// not empty (at most 64 bytes).
fn blake2xb_init(n: i64 = 0, key: const u8[:] = "") -> Blake2xb {
    assert(n >= 0 && (n as! u64) < BLAKE2XB_UNKNOWN);
    let len: u64 = if n == 0 { BLAKE2XB_UNKNOWN } else { n as! u64 };
    var x = Blake2xb { d: blake2b_init(64, key), cfg: [0; 64], root: [0; 64], blk: [0; 64],
                       left: if n == 0 { 64 << 32 } else { len }, off: 64, node: 0, reading: false };
    x.d.h[1] ^= len << 32;
    x.cfg[0] = 64;                               // digest length
    x.cfg[4] = 64;                               // leaf length
    for k in 4 { x.cfg[12 + k] = (len >> (8 * k)) as! u8; }
    x.cfg[17] = 64;                              // inner hash length
    return x;
}

fn blake2xb_update(x: Blake2xb&, data: const u8[:]) {
    assert(!x.reading);
    blake2b_update(x.d, data);
}

// Fills out with the next output; fewer bytes (the count is returned)
// once the output runs out.
fn blake2xb_read(x: Blake2xb&, out: u8[:]) -> i64 {
    if !x.reading {
        let r = blake2b_final(x.d);
        for i in 64 { x.root[i] = r[i]; }
        x.reading = true;
    }
    let n: i64 = if (out.len as! u64) > x.left { x.left as! i64 } else { out.len };
    for i in n {
        if x.off == 64 {
            x.cfg[0] = if x.left < 64 { x.left as! u8 } else { 64 };
            for k in 4 { x.cfg[8 + k] = (x.node >> (8 * k)) as! u8; }
            x.node++;
            var s = blake2b_init_cfg(x.cfg);
            blake2b_update(s, x.root);
            let b = blake2b_final(s);
            for k in b.len { x.blk[k] = b[k]; }
            x.off = 0;
        }
        out[i] = x.blk[x.off];
        x.off++;
        x.left--;
    }
    return n;
}

// n bytes (1..2^32 - 2) of BLAKE2Xb of data.
fn blake2xb(data: const u8[:], n: i64, key: const u8[:] = "") -> u8[>..] {
    assert(n >= 1);
    var x = blake2xb_init(n, key);
    blake2xb_update(x, data);
    var out: u8[>..] = [];
    out.resize(n, 0);
    blake2xb_read(x, out);
    return out;
}

// An XOF of n bytes, or of unknown length when n is 0, keyed when key is
// not empty (at most 32 bytes).
fn blake2xs_init(n: i64 = 0, key: const u8[:] = "") -> Blake2xs {
    assert(n >= 0 && (n as! u64) < BLAKE2XS_UNKNOWN);
    let len: u64 = if n == 0 { BLAKE2XS_UNKNOWN } else { n as! u64 };
    var x = Blake2xs { d: blake2s_init(32, key), cfg: [0; 32], root: [0; 32], blk: [0; 32],
                       left: if n == 0 { 32 << 32 } else { len }, off: 32, node: 0, reading: false };
    x.d.h[3] ^= len as! u32;
    x.cfg[0] = 32;                               // digest length
    x.cfg[4] = 32;                               // leaf length
    x.cfg[12] = len as! u8;
    x.cfg[13] = (len >> 8) as! u8;
    x.cfg[15] = 32;                              // inner hash length
    return x;
}

fn blake2xs_update(x: Blake2xs&, data: const u8[:]) {
    assert(!x.reading);
    blake2s_update(x.d, data);
}

fn blake2xs_read(x: Blake2xs&, out: u8[:]) -> i64 {
    if !x.reading {
        let r = blake2s_final(x.d);
        for i in 32 { x.root[i] = r[i]; }
        x.reading = true;
    }
    let n: i64 = if (out.len as! u64) > x.left { x.left as! i64 } else { out.len };
    for i in n {
        if x.off == 32 {
            x.cfg[0] = if x.left < 32 { x.left as! u8 } else { 32 };
            for k in 4 { x.cfg[8 + k] = (x.node >> (8 * k)) as! u8; }
            x.node++;
            var s = blake2s_init_cfg(x.cfg);
            blake2s_update(s, x.root);
            let b = blake2s_final(s);
            for k in b.len { x.blk[k] = b[k]; }
            x.off = 0;
        }
        out[i] = x.blk[x.off];
        x.off++;
        x.left--;
    }
    return n;
}

// n bytes (1..65534) of BLAKE2Xs of data.
fn blake2xs(data: const u8[:], n: i64, key: const u8[:] = "") -> u8[>..] {
    assert(n >= 1);
    var x = blake2xs_init(n, key);
    blake2xs_update(x, data);
    var out: u8[>..] = [];
    out.resize(n, 0);
    blake2xs_read(x, out);
    return out;
}

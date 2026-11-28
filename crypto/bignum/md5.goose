// bignum.md5: MD5 (RFC 1321). Broken for collisions, so only for what
// still needs it (old protocols and file formats, HMAC-MD5). Streaming
// like bignum.sha1.

namespace bignum;

import std;

struct Md5 { h: u32[4], buf: u8[64], used: i64, total: u64 }

// floor(|sin(i + 1)| * 2^32).
let MD5_K: u32[64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391
];

let MD5_R: u32[16] = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];

fn md5_init() -> Md5 {
    Md5 { h: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476], buf: [0; 64], used: 0, total: 0 }
}

// The 4 bytes of p from i as a little-endian word, and back (one load or
// store).
inline fn md5_ld32(p: const u8[:], i: i64) -> u32 {
    let c = p[i..i + 4];
    c[0] | (c[1] as u32) << 8 | (c[2] as u32) << 16 | (c[3] as u32) << 24
}

inline fn md5_st32(p: u8[:], i: i64, x: u32) {
    let c = p[i..i + 4];
    c[0] = x as! u8; c[1] = (x >> 8) as! u8; c[2] = (x >> 16) as! u8; c[3] = (x >> 24) as! u8;
}

// The four round functions, a = b + rotl(a + f(b, c, d) + M + K, s), the
// names rotating as the caller passes them. The new a waits on b, the last
// round's result, through f, the rotation and the last addition, so a, M
// and K are added before f, and of f what does not need b: G is
// (b & d) + (c & ~d), the two terms disjoint, and c & ~d goes in with a.
inline fn md5_f(a: u32&, b: u32, c: u32, d: u32, mk: u32, s: u32) {
    a = b + rotl((a + mk) + (d ^ (b & (c ^ d))), s);
}

inline fn md5_g(a: u32&, b: u32, c: u32, d: u32, mk: u32, s: u32) {
    a = b + rotl((a + mk + (c & ~d)) + (b & d), s);
}

inline fn md5_h(a: u32&, b: u32, c: u32, d: u32, mk: u32, s: u32) {
    a = b + rotl((a + mk) + (b ^ c ^ d), s);
}

inline fn md5_i(a: u32&, b: u32, c: u32, d: u32, mk: u32, s: u32) {
    a = b + rotl((a + mk) + (c ^ (b | ~d)), s);
}

// The compression function over every 64-byte block of data (a whole
// number of them); the one place MD5's blocks are compressed. The state
// and the 16 message words in locals, the 64 rounds written out with their
// message word, constant and rotation, no branch and no table.
fn md5_blocks(st: u32[4]&, data: const u8[:]) {
    assert(data.len % 64 == 0);
    var h0 = st[0]; var h1 = st[1]; var h2 = st[2]; var h3 = st[3];
    var at = 0;
    while at < data.len {
        let p = data[at..at + 64];
        let m0 = md5_ld32(p, 0); let m1 = md5_ld32(p, 4); let m2 = md5_ld32(p, 8); let m3 = md5_ld32(p, 12);
        let m4 = md5_ld32(p, 16); let m5 = md5_ld32(p, 20); let m6 = md5_ld32(p, 24); let m7 = md5_ld32(p, 28);
        let m8 = md5_ld32(p, 32); let m9 = md5_ld32(p, 36); let m10 = md5_ld32(p, 40); let m11 = md5_ld32(p, 44);
        let m12 = md5_ld32(p, 48); let m13 = md5_ld32(p, 52); let m14 = md5_ld32(p, 56); let m15 = md5_ld32(p, 60);
        var a = h0; var b = h1; var c = h2; var d = h3;
        md5_f(a, b, c, d, m0 + 0xd76aa478, 7);
        md5_f(d, a, b, c, m1 + 0xe8c7b756, 12);
        md5_f(c, d, a, b, m2 + 0x242070db, 17);
        md5_f(b, c, d, a, m3 + 0xc1bdceee, 22);
        md5_f(a, b, c, d, m4 + 0xf57c0faf, 7);
        md5_f(d, a, b, c, m5 + 0x4787c62a, 12);
        md5_f(c, d, a, b, m6 + 0xa8304613, 17);
        md5_f(b, c, d, a, m7 + 0xfd469501, 22);
        md5_f(a, b, c, d, m8 + 0x698098d8, 7);
        md5_f(d, a, b, c, m9 + 0x8b44f7af, 12);
        md5_f(c, d, a, b, m10 + 0xffff5bb1, 17);
        md5_f(b, c, d, a, m11 + 0x895cd7be, 22);
        md5_f(a, b, c, d, m12 + 0x6b901122, 7);
        md5_f(d, a, b, c, m13 + 0xfd987193, 12);
        md5_f(c, d, a, b, m14 + 0xa679438e, 17);
        md5_f(b, c, d, a, m15 + 0x49b40821, 22);

        md5_g(a, b, c, d, m1 + 0xf61e2562, 5);
        md5_g(d, a, b, c, m6 + 0xc040b340, 9);
        md5_g(c, d, a, b, m11 + 0x265e5a51, 14);
        md5_g(b, c, d, a, m0 + 0xe9b6c7aa, 20);
        md5_g(a, b, c, d, m5 + 0xd62f105d, 5);
        md5_g(d, a, b, c, m10 + 0x02441453, 9);
        md5_g(c, d, a, b, m15 + 0xd8a1e681, 14);
        md5_g(b, c, d, a, m4 + 0xe7d3fbc8, 20);
        md5_g(a, b, c, d, m9 + 0x21e1cde6, 5);
        md5_g(d, a, b, c, m14 + 0xc33707d6, 9);
        md5_g(c, d, a, b, m3 + 0xf4d50d87, 14);
        md5_g(b, c, d, a, m8 + 0x455a14ed, 20);
        md5_g(a, b, c, d, m13 + 0xa9e3e905, 5);
        md5_g(d, a, b, c, m2 + 0xfcefa3f8, 9);
        md5_g(c, d, a, b, m7 + 0x676f02d9, 14);
        md5_g(b, c, d, a, m12 + 0x8d2a4c8a, 20);

        md5_h(a, b, c, d, m5 + 0xfffa3942, 4);
        md5_h(d, a, b, c, m8 + 0x8771f681, 11);
        md5_h(c, d, a, b, m11 + 0x6d9d6122, 16);
        md5_h(b, c, d, a, m14 + 0xfde5380c, 23);
        md5_h(a, b, c, d, m1 + 0xa4beea44, 4);
        md5_h(d, a, b, c, m4 + 0x4bdecfa9, 11);
        md5_h(c, d, a, b, m7 + 0xf6bb4b60, 16);
        md5_h(b, c, d, a, m10 + 0xbebfbc70, 23);
        md5_h(a, b, c, d, m13 + 0x289b7ec6, 4);
        md5_h(d, a, b, c, m0 + 0xeaa127fa, 11);
        md5_h(c, d, a, b, m3 + 0xd4ef3085, 16);
        md5_h(b, c, d, a, m6 + 0x04881d05, 23);
        md5_h(a, b, c, d, m9 + 0xd9d4d039, 4);
        md5_h(d, a, b, c, m12 + 0xe6db99e5, 11);
        md5_h(c, d, a, b, m15 + 0x1fa27cf8, 16);
        md5_h(b, c, d, a, m2 + 0xc4ac5665, 23);

        md5_i(a, b, c, d, m0 + 0xf4292244, 6);
        md5_i(d, a, b, c, m7 + 0x432aff97, 10);
        md5_i(c, d, a, b, m14 + 0xab9423a7, 15);
        md5_i(b, c, d, a, m5 + 0xfc93a039, 21);
        md5_i(a, b, c, d, m12 + 0x655b59c3, 6);
        md5_i(d, a, b, c, m3 + 0x8f0ccc92, 10);
        md5_i(c, d, a, b, m10 + 0xffeff47d, 15);
        md5_i(b, c, d, a, m1 + 0x85845dd1, 21);
        md5_i(a, b, c, d, m8 + 0x6fa87e4f, 6);
        md5_i(d, a, b, c, m15 + 0xfe2ce6e0, 10);
        md5_i(c, d, a, b, m6 + 0xa3014314, 15);
        md5_i(b, c, d, a, m13 + 0x4e0811a1, 21);
        md5_i(a, b, c, d, m4 + 0xf7537e82, 6);
        md5_i(d, a, b, c, m11 + 0xbd3af235, 10);
        md5_i(c, d, a, b, m2 + 0x2ad7d2bb, 15);
        md5_i(b, c, d, a, m9 + 0xeb86d391, 21);
        h0 += a; h1 += b; h2 += c; h3 += d;
        at += 64;
    }
    st[0] = h0; st[1] = h1; st[2] = h2; st[3] = h3;
}

// One block (the first 64 bytes of p).
fn md5_block(s: Md5&, p: const u8[:]) { md5_blocks(s.h, p[..64]); }

// Bytes into the block buffer until it is full, then every whole block of
// the input straight from the input, then the rest into the buffer.
fn md5_update(s: Md5&, data: const u8[:]) {
    s.total += data.len as u64;
    var i = 0;
    if s.used > 0 {
        let n = ::min(64 - s.used, data.len);
        for k in n { s.buf[s.used + k] = data[k]; }
        s.used += n;
        i = n;
        if s.used < 64 { return; }
        let blk = s.buf;
        md5_blocks(s.h, blk);
        s.used = 0;
    }
    let whole = (data.len - i) / 64 * 64;
    if whole > 0 {
        md5_blocks(s.h, data[i..i + whole]);
        i += whole;
    }
    for k in data.len - i { s.buf[k] = data[i + k]; }
    s.used = data.len - i;
}

fn md5_final(s: Md5&) -> u8[16] {
    var tail: u8[128] = [0; 128];
    for k in s.used { tail[k] = s.buf[k]; }
    tail[s.used] = 0x80;
    let n = if s.used < 56 { 64 } else { 128 };
    let bits = s.total * 8;
    md5_st32(tail, n - 8, bits as! u32);
    md5_st32(tail, n - 4, (bits >> 32) as! u32);
    md5_blocks(s.h, tail[..n]);
    s.used = 0;
    var out: u8[16] = [0; 16];
    for i in 4 { md5_st32(out, 4 * i, s.h[i]); }
    return out;
}

fn md5(data: const u8[:]) -> u8[16] {
    var s = md5_init();
    md5_update(s, data);
    return md5_final(s);
}

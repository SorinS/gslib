// bignum.sha3: SHA-3 and SHAKE (FIPS 202) and cSHAKE (SP 800-185), on
// Keccak-f[1600]. sha3_init(bits) for SHA3-224/256/384/512,
// shake_init(128 or 256) or cshake_init for the extendable-output
// functions; sha3_update any number of times, then sha3_final for a
// digest or shake_read as often as needed. Constant time by construction.

namespace bignum;

import std;

// The rate in bytes, the domain padding byte (0x06 for SHA-3, 0x1f for
// SHAKE), the output length (0 for SHAKE), and where absorbing or
// squeezing stands in the block.
struct Keccak { a: u64[25], rate: i64, dsbyte: u8, outlen: i64, pos: i64, squeezing: bool }

let KECCAK_RC: u64[24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008
];

// One round on the 25 lanes in locals (FIPS 202 §3.3), written out: theta's
// column parities c and their mixes d, then a plane of the output at a time,
// each from its five rotated lanes (rho and pi) through chi, with iota's
// constant on lane 0. The rotations are by constants, so each is one ror;
// chi's ~x & y is one bic on arm64 (no lane complementing needed).
inline fn keccak_round(a0: u64&, a1: u64&, a2: u64&, a3: u64&, a4: u64&, a5: u64&, a6: u64&, a7: u64&, a8: u64&,
                      a9: u64&, a10: u64&, a11: u64&, a12: u64&, a13: u64&, a14: u64&, a15: u64&, a16: u64&,
                      a17: u64&, a18: u64&, a19: u64&, a20: u64&, a21: u64&, a22: u64&, a23: u64&, a24: u64&, rc: u64) {
    let c0 = a0 ^ a5 ^ a10 ^ a15 ^ a20;
    let c1 = a1 ^ a6 ^ a11 ^ a16 ^ a21;
    let c2 = a2 ^ a7 ^ a12 ^ a17 ^ a22;
    let c3 = a3 ^ a8 ^ a13 ^ a18 ^ a23;
    let c4 = a4 ^ a9 ^ a14 ^ a19 ^ a24;
    let d0 = c4 ^ rotl(c1, 1);
    let d1 = c0 ^ rotl(c2, 1);
    let d2 = c1 ^ rotl(c3, 1);
    let d3 = c2 ^ rotl(c4, 1);
    let d4 = c3 ^ rotl(c0, 1);
    let b0_0 = a0 ^ d0; let b1_0 = rotl(a6 ^ d1, 44); let b2_0 = rotl(a12 ^ d2, 43);
    let b3_0 = rotl(a18 ^ d3, 21); let b4_0 = rotl(a24 ^ d4, 14);
    let e0 = b0_0 ^ (~b1_0 & b2_0) ^ rc;
    let e1 = b1_0 ^ (~b2_0 & b3_0);
    let e2 = b2_0 ^ (~b3_0 & b4_0);
    let e3 = b3_0 ^ (~b4_0 & b0_0);
    let e4 = b4_0 ^ (~b0_0 & b1_0);
    let b0_1 = rotl(a3 ^ d3, 28); let b1_1 = rotl(a9 ^ d4, 20); let b2_1 = rotl(a10 ^ d0, 3);
    let b3_1 = rotl(a16 ^ d1, 45); let b4_1 = rotl(a22 ^ d2, 61);
    let e5 = b0_1 ^ (~b1_1 & b2_1);
    let e6 = b1_1 ^ (~b2_1 & b3_1);
    let e7 = b2_1 ^ (~b3_1 & b4_1);
    let e8 = b3_1 ^ (~b4_1 & b0_1);
    let e9 = b4_1 ^ (~b0_1 & b1_1);
    let b0_2 = rotl(a1 ^ d1, 1); let b1_2 = rotl(a7 ^ d2, 6); let b2_2 = rotl(a13 ^ d3, 25);
    let b3_2 = rotl(a19 ^ d4, 8); let b4_2 = rotl(a20 ^ d0, 18);
    let e10 = b0_2 ^ (~b1_2 & b2_2);
    let e11 = b1_2 ^ (~b2_2 & b3_2);
    let e12 = b2_2 ^ (~b3_2 & b4_2);
    let e13 = b3_2 ^ (~b4_2 & b0_2);
    let e14 = b4_2 ^ (~b0_2 & b1_2);
    let b0_3 = rotl(a4 ^ d4, 27); let b1_3 = rotl(a5 ^ d0, 36); let b2_3 = rotl(a11 ^ d1, 10);
    let b3_3 = rotl(a17 ^ d2, 15); let b4_3 = rotl(a23 ^ d3, 56);
    let e15 = b0_3 ^ (~b1_3 & b2_3);
    let e16 = b1_3 ^ (~b2_3 & b3_3);
    let e17 = b2_3 ^ (~b3_3 & b4_3);
    let e18 = b3_3 ^ (~b4_3 & b0_3);
    let e19 = b4_3 ^ (~b0_3 & b1_3);
    let b0_4 = rotl(a2 ^ d2, 62); let b1_4 = rotl(a8 ^ d3, 55); let b2_4 = rotl(a14 ^ d4, 39);
    let b3_4 = rotl(a15 ^ d0, 41); let b4_4 = rotl(a21 ^ d1, 2);
    let e20 = b0_4 ^ (~b1_4 & b2_4);
    let e21 = b1_4 ^ (~b2_4 & b3_4);
    let e22 = b2_4 ^ (~b3_4 & b4_4);
    let e23 = b3_4 ^ (~b4_4 & b0_4);
    let e24 = b4_4 ^ (~b0_4 & b1_4);
    a0 = e0; a1 = e1; a2 = e2; a3 = e3; a4 = e4; a5 = e5; a6 = e6; a7 = e7; a8 = e8;
    a9 = e9; a10 = e10; a11 = e11; a12 = e12; a13 = e13; a14 = e14; a15 = e15; a16 = e16; a17 = e17;
    a18 = e18; a19 = e19; a20 = e20; a21 = e21; a22 = e22; a23 = e23; a24 = e24;
}

// Keccak-f[1600] on a's 25 lanes, after xoring into them the first `lanes`
// lanes of data from `at` (0, or a whole block at one of the five rates:
// 9, 13, 17, 18 or 21 lanes). The state is held in locals for the 24
// rounds, four rounds a loop iteration: the same speed as all 24 written
// out, at a sixth of the code. Absorbing here, into the locals, saves a
// block's round trip through memory. Twice as fast as the loops over a and
// a temporary it replaced, which kept the state in memory and branched on
// the rotation amount.
fn keccak_xor_f(a: u64[25]&, data: const u8[:], at: i64, lanes: i64) {
    var a0 = a[0]; var a1 = a[1]; var a2 = a[2]; var a3 = a[3]; var a4 = a[4];
    var a5 = a[5]; var a6 = a[6]; var a7 = a[7]; var a8 = a[8]; var a9 = a[9];
    var a10 = a[10]; var a11 = a[11]; var a12 = a[12]; var a13 = a[13]; var a14 = a[14];
    var a15 = a[15]; var a16 = a[16]; var a17 = a[17]; var a18 = a[18]; var a19 = a[19];
    var a20 = a[20]; var a21 = a[21]; var a22 = a[22]; var a23 = a[23]; var a24 = a[24];
    assert(lanes == 0 || lanes == 9 || lanes == 13 || lanes == 17 || lanes == 18 || lanes == 21);
    if lanes > 0 {
        let d = data[at..at + 8 * lanes];
        a0 ^= keccak_ld64(d, 0); a1 ^= keccak_ld64(d, 8); a2 ^= keccak_ld64(d, 16); a3 ^= keccak_ld64(d, 24); a4 ^= keccak_ld64(d, 32);
        a5 ^= keccak_ld64(d, 40); a6 ^= keccak_ld64(d, 48); a7 ^= keccak_ld64(d, 56); a8 ^= keccak_ld64(d, 64);
        if lanes > 9 { a9 ^= keccak_ld64(d, 72); a10 ^= keccak_ld64(d, 80); a11 ^= keccak_ld64(d, 88); a12 ^= keccak_ld64(d, 96); }
        if lanes > 13 { a13 ^= keccak_ld64(d, 104); a14 ^= keccak_ld64(d, 112); a15 ^= keccak_ld64(d, 120); a16 ^= keccak_ld64(d, 128); }
        if lanes > 17 { a17 ^= keccak_ld64(d, 136); }
        if lanes > 18 { a18 ^= keccak_ld64(d, 144); a19 ^= keccak_ld64(d, 152); a20 ^= keccak_ld64(d, 160); }
    }
    var r = 0;
    while r < 24 {
        keccak_round(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17, a18, a19, a20, a21, a22, a23, a24, KECCAK_RC[r]);
        keccak_round(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17, a18, a19, a20, a21, a22, a23, a24, KECCAK_RC[r + 1]);
        keccak_round(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17, a18, a19, a20, a21, a22, a23, a24, KECCAK_RC[r + 2]);
        keccak_round(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17, a18, a19, a20, a21, a22, a23, a24, KECCAK_RC[r + 3]);
        r += 4;
    }
    a[0] = a0; a[1] = a1; a[2] = a2; a[3] = a3; a[4] = a4;
    a[5] = a5; a[6] = a6; a[7] = a7; a[8] = a8; a[9] = a9;
    a[10] = a10; a[11] = a11; a[12] = a12; a[13] = a13; a[14] = a14;
    a[15] = a15; a[16] = a16; a[17] = a17; a[18] = a18; a[19] = a19;
    a[20] = a20; a[21] = a21; a[22] = a22; a[23] = a23; a[24] = a24;
}

fn keccak_f(a: u64[25]&) { keccak_xor_f(a, "", 0, 0); }

// Keccak-f[1600] on two states at once, their rounds interleaved: the two
// are independent, so the M1's six integer units find twice the work to
// overlap in each round, and a permutation costs about 10% less than one
// at a time (186 against 204 ns), with no vector instructions. For the
// independent SHAKE streams of ML-KEM's matrix and noise.
fn keccak_f2(a: u64[25]&, b: u64[25]&) {
    var a0 = a[0]; var a1 = a[1]; var a2 = a[2]; var a3 = a[3]; var a4 = a[4];
    var a5 = a[5]; var a6 = a[6]; var a7 = a[7]; var a8 = a[8]; var a9 = a[9];
    var a10 = a[10]; var a11 = a[11]; var a12 = a[12]; var a13 = a[13]; var a14 = a[14];
    var a15 = a[15]; var a16 = a[16]; var a17 = a[17]; var a18 = a[18]; var a19 = a[19];
    var a20 = a[20]; var a21 = a[21]; var a22 = a[22]; var a23 = a[23]; var a24 = a[24];
    var b0 = b[0]; var b1 = b[1]; var b2 = b[2]; var b3 = b[3]; var b4 = b[4];
    var b5 = b[5]; var b6 = b[6]; var b7 = b[7]; var b8 = b[8]; var b9 = b[9];
    var b10 = b[10]; var b11 = b[11]; var b12 = b[12]; var b13 = b[13]; var b14 = b[14];
    var b15 = b[15]; var b16 = b[16]; var b17 = b[17]; var b18 = b[18]; var b19 = b[19];
    var b20 = b[20]; var b21 = b[21]; var b22 = b[22]; var b23 = b[23]; var b24 = b[24];
    var r = 0;
    while r < 24 {
        keccak_round(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17, a18, a19, a20, a21, a22, a23, a24, KECCAK_RC[r]);
        keccak_round(b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15, b16, b17, b18, b19, b20, b21, b22, b23, b24, KECCAK_RC[r]);
        keccak_round(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17, a18, a19, a20, a21, a22, a23, a24, KECCAK_RC[r + 1]);
        keccak_round(b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15, b16, b17, b18, b19, b20, b21, b22, b23, b24, KECCAK_RC[r + 1]);
        r += 2;
    }
    a[0] = a0; a[1] = a1; a[2] = a2; a[3] = a3; a[4] = a4;
    a[5] = a5; a[6] = a6; a[7] = a7; a[8] = a8; a[9] = a9;
    a[10] = a10; a[11] = a11; a[12] = a12; a[13] = a13; a[14] = a14;
    a[15] = a15; a[16] = a16; a[17] = a17; a[18] = a18; a[19] = a19;
    a[20] = a20; a[21] = a21; a[22] = a22; a[23] = a23; a[24] = a24;
    b[0] = b0; b[1] = b1; b[2] = b2; b[3] = b3; b[4] = b4;
    b[5] = b5; b[6] = b6; b[7] = b7; b[8] = b8; b[9] = b9;
    b[10] = b10; b[11] = b11; b[12] = b12; b[13] = b13; b[14] = b14;
    b[15] = b15; b[16] = b16; b[17] = b17; b[18] = b18; b[19] = b19;
    b[20] = b20; b[21] = b21; b[22] = b22; b[23] = b23; b[24] = b24;
}

fn sha3_init(bits: i64) -> Keccak {
    assert(bits == 224 || bits == 256 || bits == 384 || bits == 512);
    Keccak { a: [0; 25], rate: 200 - 2 * (bits / 8), dsbyte: 0x06, outlen: bits / 8, pos: 0, squeezing: false }
}

fn shake_init(bits: i64) -> Keccak {
    assert(bits == 128 || bits == 256);
    Keccak { a: [0; 25], rate: 200 - bits / 4, dsbyte: 0x1f, outlen: 0, pos: 0, squeezing: false }
}

fn xor_byte(s: Keccak&, i: i64, v: u8) {
    let lane: u64 = v;
    s.a[i / 8] ^= lane << (8 * (i % 8));
}

// Eight bytes of p from i as a little-endian lane, and a lane back into
// eight bytes: clang turns each into one load or store.
inline fn keccak_ld64(p: const u8[:], i: i64) -> u64 {
    let c = p[i..i + 8];
    c[0] | (c[1] as u64) << 8 | (c[2] as u64) << 16 | (c[3] as u64) << 24 |
        (c[4] as u64) << 32 | (c[5] as u64) << 40 | (c[6] as u64) << 48 | (c[7] as u64) << 56
}

inline fn keccak_st64(p: u8[:], i: i64, x: u64) {
    let c = p[i..i + 8];
    c[0] = x as! u8; c[1] = (x >> 8) as! u8; c[2] = (x >> 16) as! u8; c[3] = (x >> 24) as! u8;
    c[4] = (x >> 32) as! u8; c[5] = (x >> 40) as! u8; c[6] = (x >> 48) as! u8; c[7] = (x >> 56) as! u8;
}

// Absorbs data: bytes up to the next lane boundary, then whole lanes (every
// rate is a multiple of 8, so a block boundary is a lane boundary), then
// the bytes left. A lane at a time is eight times fewer state updates than
// a byte at a time, which cost more than the permutation did.
fn sha3_update(s: Keccak&, data: const u8[:]) {
    assert(!s.squeezing);
    let n = data.len;
    let rate = s.rate;
    var i = 0;
    while i < n && s.pos % 8 != 0 {
        xor_byte(s, s.pos, data[i]);
        i++;
        s.pos++;
        if s.pos == rate {
            keccak_f(s.a);
            s.pos = 0;
        }
    }
    if s.pos == 0 {
        let lanes = rate / 8;
        while n - i >= rate {
            keccak_xor_f(s.a, data, i, lanes);
            i += rate;
        }
    }
    while n - i >= 8 {
        s.a[s.pos / 8] ^= keccak_ld64(data, i);
        i += 8;
        s.pos += 8;
        if s.pos == rate {
            keccak_f(s.a);
            s.pos = 0;
        }
    }
    while i < n {
        xor_byte(s, s.pos, data[i]);
        i++;
        s.pos++;
    }
}

fn keccak_pad(s: Keccak&) {
    xor_byte(s, s.pos, s.dsbyte);
    xor_byte(s, s.rate - 1, 0x80);
    keccak_f(s.a);
    s.pos = 0;
    s.squeezing = true;
}

// The next out.len bytes of a SHAKE stream, a lane at a time where both
// the stream and the rest of out allow it.
fn shake_read(s: Keccak&, out: u8[:]) {
    if !s.squeezing { keccak_pad(s); }
    let n = out.len;
    var i = 0;
    while i < n {
        if s.pos == s.rate {
            keccak_f(s.a);
            s.pos = 0;
        }
        if s.pos % 8 == 0 && n - i >= 8 {
            keccak_st64(out, i, s.a[s.pos / 8]);
            i += 8;
            s.pos += 8;
        } else {
            out[i] = (s.a[s.pos / 8] >> (8 * (s.pos % 8))) as! u8;
            i++;
            s.pos++;
        }
    }
}

fn sha3_final(s: Keccak&) -> u8[>..] {
    assert(s.outlen > 0);
    var out: u8[>..] = [];
    out.resize(s.outlen, 0);
    shake_read(s, out);
    return out;
}

fn sha3(bits: i64, data: const u8[:]) -> u8[>..] {
    var s = sha3_init(bits);
    sha3_update(s, data);
    return sha3_final(s);
}

fn shake(bits: i64, data: const u8[:], n: i64) -> u8[>..] {
    var s = shake_init(bits);
    sha3_update(s, data);
    var out: u8[>..] = [];
    out.resize(n, 0);
    shake_read(s, out);
    return out;
}

// left_encode (SP 800-185 §2.3.1): x in as few big-endian bytes as it
// takes (at least one), after their count.
fn left_encode(out: u8[>..]&, x: u64) {
    var n = 1;
    while n < 8 && (x >> (8 * n)) != 0 { n++; }
    out.push(n as! u8);
    var i = n;
    while i > 0 {
        i--;
        out.push((x >> (8 * i)) as! u8);
    }
}

// cSHAKE128 or cSHAKE256 (SP 800-185 §3), as Go's sha3.NewCSHAKE128 and
// NewCSHAKE256: SHAKE separated by a function name and a customization
// string. With both empty it is SHAKE itself. Absorb with sha3_update and
// read with shake_read.
fn cshake_init(bits: i64, name: const u8[:], custom: const u8[:]) -> Keccak {
    var s = shake_init(bits);
    if name.len == 0 && custom.len == 0 { return s; }
    s.dsbyte = 0x04;
    var pre: u8[>..] = [];
    left_encode(pre, s.rate as! u64);
    left_encode(pre, 8 * name.len as! u64);
    pre.append(name);
    left_encode(pre, 8 * custom.len as! u64);
    pre.append(custom);
    while pre.len % s.rate != 0 { pre.push(0); }
    sha3_update(s, pre);
    return s;
}

fn cshake(bits: i64, name: const u8[:], custom: const u8[:], data: const u8[:], n: i64) -> u8[>..] {
    var s = cshake_init(bits, name, custom);
    sha3_update(s, data);
    var out: u8[>..] = [];
    out.resize(n, 0);
    shake_read(s, out);
    return out;
}

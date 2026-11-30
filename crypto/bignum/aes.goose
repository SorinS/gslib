// bignum.aes: AES-128/192/256 (FIPS 197) and CTR mode, constant time.
//
// Bitsliced, after BearSSL's aes_ct64: no table lookups, so no cache
// timing. Eight u64 words hold four blocks at once, bit j of every byte in
// word j, and the S-box is Boyar and Peralta's 113-gate circuit evaluated
// on all 64 bytes in parallel. The rounds are fixsliced (Adomnicai and
// Peyrin, TCHES 2021), so ShiftRows disappears into rotations of
// MixColumns and of the round keys.
//
// Where the CPU has AES instructions (cpu::hardware_aes(): AES-NI on
// x86-64, the crypto extensions on arm64), aes_init chooses them instead,
// and every function here and in the modes runs on cpu::aes_enc and kin,
// eight blocks at a time where the mode allows. The instructions are
// constant time as well.

namespace bignum;

import std;
import crypto.bignum.cpu;

// The S-box on the eight bit planes of q (q[0] the low bit), for planes of
// any width: u32 for the key schedule (and Camellia), u64 for the rounds.
// n is all ones for S itself, or 0 for S ^ 0x63, its four NOTs left out
// (the rounds fold them into the round keys). The x and s names run from
// the high bit down, as in the paper.
inline fn aes_sbox_n<T>(q: T[:], n: T) {
    let x0 = q[7]; let x1 = q[6]; let x2 = q[5]; let x3 = q[4];
    let x4 = q[3]; let x5 = q[2]; let x6 = q[1]; let x7 = q[0];

    // Top linear transformation.
    let y14 = x3 ^ x5;
    let y13 = x0 ^ x6;
    let y9 = x0 ^ x3;
    let y8 = x0 ^ x5;
    let t0 = x1 ^ x2;
    let y1 = t0 ^ x7;
    let y4 = y1 ^ x3;
    let y12 = y13 ^ y14;
    let y2 = y1 ^ x0;
    let y5 = y1 ^ x6;
    let y3 = y5 ^ y8;
    let t1 = x4 ^ y12;
    let y15 = t1 ^ x5;
    let y20 = t1 ^ x1;
    let y6 = y15 ^ x7;
    let y10 = y15 ^ t0;
    let y11 = y20 ^ y9;
    let y7 = x7 ^ y11;
    let y17 = y10 ^ y11;
    let y19 = y10 ^ y8;
    let y16 = t0 ^ y11;
    let y21 = y13 ^ y16;
    let y18 = x0 ^ y16;

    // Non-linear section.
    let t2 = y12 & y15;
    let t3 = y3 & y6;
    let t4 = t3 ^ t2;
    let t5 = y4 & x7;
    let t6 = t5 ^ t2;
    let t7 = y13 & y16;
    let t8 = y5 & y1;
    let t9 = t8 ^ t7;
    let t10 = y2 & y7;
    let t11 = t10 ^ t7;
    let t12 = y9 & y11;
    let t13 = y14 & y17;
    let t14 = t13 ^ t12;
    let t15 = y8 & y10;
    let t16 = t15 ^ t12;
    let t17 = t4 ^ t14;
    let t18 = t6 ^ t16;
    let t19 = t9 ^ t14;
    let t20 = t11 ^ t16;
    let t21 = t17 ^ y20;
    let t22 = t18 ^ y19;
    let t23 = t19 ^ y21;
    let t24 = t20 ^ y18;

    let t25 = t21 ^ t22;
    let t26 = t21 & t23;
    let t27 = t24 ^ t26;
    let t28 = t25 & t27;
    let t29 = t28 ^ t22;
    let t30 = t23 ^ t24;
    let t31 = t22 ^ t26;
    let t32 = t31 & t30;
    let t33 = t32 ^ t24;
    let t34 = t23 ^ t33;
    let t35 = t27 ^ t33;
    let t36 = t24 & t35;
    let t37 = t36 ^ t34;
    let t38 = t27 ^ t36;
    let t39 = t29 & t38;
    let t40 = t25 ^ t39;

    let t41 = t40 ^ t37;
    let t42 = t29 ^ t33;
    let t43 = t29 ^ t40;
    let t44 = t33 ^ t37;
    let t45 = t42 ^ t41;
    let z0 = t44 & y15;
    let z1 = t37 & y6;
    let z2 = t33 & x7;
    let z3 = t43 & y16;
    let z4 = t40 & y1;
    let z5 = t29 & y7;
    let z6 = t42 & y11;
    let z7 = t45 & y17;
    let z8 = t41 & y10;
    let z9 = t44 & y12;
    let z10 = t37 & y3;
    let z11 = t33 & y4;
    let z12 = t43 & y13;
    let z13 = t40 & y5;
    let z14 = t29 & y2;
    let z15 = t42 & y9;
    let z16 = t45 & y14;
    let z17 = t41 & y8;

    // Bottom linear transformation.
    let t46 = z15 ^ z16;
    let t47 = z10 ^ z11;
    let t48 = z5 ^ z13;
    let t49 = z9 ^ z10;
    let t50 = z2 ^ z12;
    let t51 = z2 ^ z5;
    let t52 = z7 ^ z8;
    let t53 = z0 ^ z3;
    let t54 = z6 ^ z7;
    let t55 = z16 ^ z17;
    let t56 = z12 ^ t48;
    let t57 = t50 ^ t53;
    let t58 = z4 ^ t46;
    let t59 = z3 ^ t54;
    let t60 = t46 ^ t57;
    let t61 = z14 ^ t57;
    let t62 = t52 ^ t58;
    let t63 = t49 ^ t58;
    let t64 = z4 ^ t59;
    let t65 = t61 ^ t62;
    let t66 = z1 ^ t63;
    let s0 = t59 ^ t63;
    let s6 = t56 ^ t62 ^ n;
    let s7 = t48 ^ t60 ^ n;
    let t67 = t64 ^ t65;
    let s3 = t53 ^ t66;
    let s4 = t51 ^ t66;
    let s5 = t47 ^ t65;
    let s1 = t64 ^ s3 ^ n;
    let s2 = t55 ^ t67 ^ n;

    q[7] = s0; q[6] = s1; q[5] = s2; q[4] = s3;
    q[3] = s4; q[2] = s5; q[1] = s6; q[0] = s7;
}

fn aes_sbox(q: u32[:]) { aes_sbox_n(q, 0xffffffff); }

// The inverse affine map with 0x63 folded in: B(x ^ 0x63) on the planes.
fn aes_inv_affine(q: u32[:]) {
    let q0 = ~q[0]; let q1 = ~q[1]; let q2 = q[2]; let q3 = q[3];
    let q4 = q[4]; let q5 = ~q[5]; let q6 = ~q[6]; let q7 = q[7];
    q[7] = q1 ^ q4 ^ q6;
    q[6] = q0 ^ q3 ^ q5;
    q[5] = q7 ^ q2 ^ q4;
    q[4] = q6 ^ q1 ^ q3;
    q[3] = q5 ^ q0 ^ q2;
    q[2] = q4 ^ q7 ^ q1;
    q[1] = q3 ^ q6 ^ q0;
    q[0] = q2 ^ q5 ^ q7;
}

// S(x) = A(I(x)) ^ 0x63 with A linear and I an involution, so the inverse
// S-box is B(S(B(x ^ 0x63)) ^ 0x63) for B the inverse of A.
fn aes_inv_sbox(q: u32[:]) {
    aes_inv_affine(q);
    aes_sbox(q);
    aes_inv_affine(q);
}

// Swaps bit groups between word pairs so that word j collects bit j of
// every byte; its own inverse.
fn aes_swapn(q: u32[:], i: i64, j: i64, cl: u32, ch: u32, s: u32) {
    let a = q[i];
    let b = q[j];
    q[i] = (a & cl) | ((b & cl) << s);
    q[j] = ((a & ch) >> s) | (b & ch);
}

fn aes_ortho(q: u32[:]) {
    aes_swapn(q, 0, 1, 0x55555555, 0xaaaaaaaa, 1);
    aes_swapn(q, 2, 3, 0x55555555, 0xaaaaaaaa, 1);
    aes_swapn(q, 4, 5, 0x55555555, 0xaaaaaaaa, 1);
    aes_swapn(q, 6, 7, 0x55555555, 0xaaaaaaaa, 1);
    aes_swapn(q, 0, 2, 0x33333333, 0xcccccccc, 2);
    aes_swapn(q, 1, 3, 0x33333333, 0xcccccccc, 2);
    aes_swapn(q, 4, 6, 0x33333333, 0xcccccccc, 2);
    aes_swapn(q, 5, 7, 0x33333333, 0xcccccccc, 2);
    aes_swapn(q, 0, 4, 0x0f0f0f0f, 0xf0f0f0f0, 4);
    aes_swapn(q, 1, 5, 0x0f0f0f0f, 0xf0f0f0f0, 4);
    aes_swapn(q, 2, 6, 0x0f0f0f0f, 0xf0f0f0f0, 4);
    aes_swapn(q, 3, 7, 0x0f0f0f0f, 0xf0f0f0f0, 4);
}

fn le32(p: const u8[:]) -> u32 {
    p[0] | (p[1] as u32) << 8 | (p[2] as u32) << 16 | (p[3] as u32) << 24
}

fn put_le32(p: u8[:], x: u32) {
    p[0] = x as! u8; p[1] = (x >> 8) as! u8; p[2] = (x >> 16) as! u8; p[3] = (x >> 24) as! u8;
}

// The 8 bytes of p from i, little-endian, and back: one load or store each
// once the C compiler sees the 8 bytes checked together.
inline fn aes_ld64(p: const u8[:], i: i64) -> u64 {
    let c = p[i..i + 8];
    c[0] | (c[1] as u64) << 8 | (c[2] as u64) << 16 | (c[3] as u64) << 24 |
        (c[4] as u64) << 32 | (c[5] as u64) << 40 | (c[6] as u64) << 48 | (c[7] as u64) << 56
}

inline fn aes_st64(p: u8[:], i: i64, x: u64) {
    let c = p[i..i + 8];
    c[0] = x as! u8; c[1] = (x >> 8) as! u8; c[2] = (x >> 16) as! u8; c[3] = (x >> 24) as! u8;
    c[4] = (x >> 32) as! u8; c[5] = (x >> 40) as! u8; c[6] = (x >> 48) as! u8; c[7] = (x >> 56) as! u8;
}

// The 64-bit bitsliced layout, after BearSSL's aes_ct64 and the fixslicing
// of Adomnicai and Peyrin ("Fixslicing AES-like ciphers", TCHES 2021, as
// RustCrypto's aes soft backend): eight u64 planes hold four blocks, plane
// p bit p of every byte, the byte of row r, column c of block b at bit
// 16 r + 4 c + b. Rotating a plane by 16 then moves every row up by one,
// and rotating a row's 16 bits by 4 moves its columns by one.
//
// A block's halves load as two little-endian words, q[b] (columns 0 and
// 1) and q[4 + b] (columns 2 and 3), whose bit 32 c0 + 8 r + p (c0 the
// low bit of the column) must go to plane p, bit 16 r + 4 c + b. Six
// exchanges of an index bit of the word with one of the bit do that, each
// on four pairs of words: delta swaps, after Knuth.
inline fn aes_swap64(q: u64[8]&, i: i64, j: i64, s: i64, m: u64) {
    let t = ((q[i] >> s) ^ q[j]) & m;
    q[j] ^= t;
    q[i] ^= t << s;
}

inline fn aes_swap64x4(q: u64[8]&, d: i64, s: i64, m: u64) {
    // The four pairs of words that differ in word-index bit d.
    if d == 1 {
        aes_swap64(q, 0, 1, s, m); aes_swap64(q, 2, 3, s, m);
        aes_swap64(q, 4, 5, s, m); aes_swap64(q, 6, 7, s, m);
    } else if d == 2 {
        aes_swap64(q, 0, 2, s, m); aes_swap64(q, 1, 3, s, m);
        aes_swap64(q, 4, 6, s, m); aes_swap64(q, 5, 7, s, m);
    } else {
        aes_swap64(q, 0, 4, s, m); aes_swap64(q, 1, 5, s, m);
        aes_swap64(q, 2, 6, s, m); aes_swap64(q, 3, 7, s, m);
    }
}

// The word index is (c1, b1, b0) and the bit index (c0, r1, r0, p2, p1,
// p0) when the blocks are loaded; the layout wants (p2, p1, p0) and (r1,
// r0, c1, c0, b1, b0). b0 and b1 trade places with p0 and p1; c1 then
// trades with r0, r1, c0 and p2 in turn, which runs the cycle through the
// other five.
inline fn aes_bitslice(q: u64[8]&) {
    aes_swap64x4(q, 1, 1, 0x5555555555555555);
    aes_swap64x4(q, 2, 2, 0x3333333333333333);
    aes_swap64x4(q, 4, 8, 0x00ff00ff00ff00ff);
    aes_swap64x4(q, 4, 16, 0x0000ffff0000ffff);
    aes_swap64x4(q, 4, 32, 0x00000000ffffffff);
    aes_swap64x4(q, 4, 4, 0x0f0f0f0f0f0f0f0f);
}

// The same exchanges in the opposite order.
inline fn aes_unbitslice(q: u64[8]&) {
    aes_swap64x4(q, 4, 4, 0x0f0f0f0f0f0f0f0f);
    aes_swap64x4(q, 4, 32, 0x00000000ffffffff);
    aes_swap64x4(q, 4, 16, 0x0000ffff0000ffff);
    aes_swap64x4(q, 4, 8, 0x00ff00ff00ff00ff);
    aes_swap64x4(q, 2, 2, 0x3333333333333333);
    aes_swap64x4(q, 1, 1, 0x5555555555555555);
}

// ShiftRows applied k times to a plane: row r turns by k r columns.
fn aes_shift_rows64(x: u64, k: i64) -> u64 {
    var out = x & 0xffff;
    for r in 1..4 {
        let f = (x >> (16 * r)) & 0xffff;
        let s = (4 * r * k) % 16;
        out |= (((f >> s) | (f << (16 - s))) & 0xffff) << (16 * r);
    }
    return out;
}

// ShiftRows twice, on every plane: rows 1 and 3 swap their halves.
inline fn aes_shift_rows2(q: u64[8]&) {
    for i in 8 {
        let x = q[i];
        q[i] = (x & 0x0000ffff0000ffff) | ((x & 0xff000000ff000000) >> 8)
             | ((x & 0x00ff000000ff0000) << 8);
    }
}

// Row r, column c of the result holds row r + rows, column c + cols of x
// (both modulo 4): a rotation of the plane, and a second one for the
// columns that wrap around their row.
inline fn aes_rot64(x: u64, rows: i64, cols: i64) -> u64 {
    if cols == 0 { return rotr(x, 16 * rows); }
    let lo: u64 = if cols == 1 { 0x0fff0fff0fff0fff } else if cols == 2 { 0x00ff00ff00ff00ff }
                  else { 0x000f000f000f000f };
    return (rotr(x, 16 * rows + 4 * cols) & lo) | (rotr(x, 16 * rows - 16 + 4 * cols) & ~lo);
}

// Fixslicing: the state after round i is kept as ShiftRows^-i of the real
// one, so no round shifts its rows. Round i's MixColumns is then
// SR^-i MC SR^i: the same circuit (as BearSSL's), with each turn of the
// rows also turning the columns by i mod 4 (k here). Round i's key is
// stored shifted to match, and the last round shifts by what is left, R
// mod 4 of ShiftRows.
inline fn aes_mix64(q: u64[8]&, k: i64) {
    let k2 = (2 * k) % 4;
    let a0 = q[0]; let a1 = q[1]; let a2 = q[2]; let a3 = q[3];
    let a4 = q[4]; let a5 = q[5]; let a6 = q[6]; let a7 = q[7];
    let b0 = aes_rot64(a0, 1, k); let b1 = aes_rot64(a1, 1, k);
    let b2 = aes_rot64(a2, 1, k); let b3 = aes_rot64(a3, 1, k);
    let b4 = aes_rot64(a4, 1, k); let b5 = aes_rot64(a5, 1, k);
    let b6 = aes_rot64(a6, 1, k); let b7 = aes_rot64(a7, 1, k);
    let c0 = a0 ^ b0; let c1 = a1 ^ b1; let c2 = a2 ^ b2; let c3 = a3 ^ b3;
    let c4 = a4 ^ b4; let c5 = a5 ^ b5; let c6 = a6 ^ b6; let c7 = a7 ^ b7;
    q[0] = b0 ^ c7 ^ aes_rot64(c0, 2, k2);
    q[1] = b1 ^ c0 ^ c7 ^ aes_rot64(c1, 2, k2);
    q[2] = b2 ^ c1 ^ aes_rot64(c2, 2, k2);
    q[3] = b3 ^ c2 ^ c7 ^ aes_rot64(c3, 2, k2);
    q[4] = b4 ^ c3 ^ c7 ^ aes_rot64(c4, 2, k2);
    q[5] = b5 ^ c4 ^ aes_rot64(c5, 2, k2);
    q[6] = b6 ^ c5 ^ aes_rot64(c6, 2, k2);
    q[7] = b7 ^ c6 ^ aes_rot64(c7, 2, k2);
}

inline fn aes_inv_mix64(q: u64[8]&, k: i64) {
    let k2 = (2 * k) % 4;
    let q0 = q[0]; let q1 = q[1]; let q2 = q[2]; let q3 = q[3];
    let q4 = q[4]; let q5 = q[5]; let q6 = q[6]; let q7 = q[7];
    let r0 = aes_rot64(q0, 1, k); let r1 = aes_rot64(q1, 1, k);
    let r2 = aes_rot64(q2, 1, k); let r3 = aes_rot64(q3, 1, k);
    let r4 = aes_rot64(q4, 1, k); let r5 = aes_rot64(q5, 1, k);
    let r6 = aes_rot64(q6, 1, k); let r7 = aes_rot64(q7, 1, k);
    q[0] = q5 ^ q6 ^ q7 ^ r0 ^ r5 ^ r7 ^ aes_rot64(q0 ^ q5 ^ q6 ^ r0 ^ r5, 2, k2);
    q[1] = q0 ^ q5 ^ r0 ^ r1 ^ r5 ^ r6 ^ r7 ^ aes_rot64(q1 ^ q5 ^ q7 ^ r1 ^ r5 ^ r6, 2, k2);
    q[2] = q0 ^ q1 ^ q6 ^ r1 ^ r2 ^ r6 ^ r7 ^ aes_rot64(q0 ^ q2 ^ q6 ^ r2 ^ r6 ^ r7, 2, k2);
    q[3] = q0 ^ q1 ^ q2 ^ q5 ^ q6 ^ r0 ^ r2 ^ r3 ^ r5
         ^ aes_rot64(q0 ^ q1 ^ q3 ^ q5 ^ q6 ^ q7 ^ r0 ^ r3 ^ r5 ^ r7, 2, k2);
    q[4] = q1 ^ q2 ^ q3 ^ q5 ^ r1 ^ r3 ^ r4 ^ r5 ^ r6 ^ r7
         ^ aes_rot64(q1 ^ q2 ^ q4 ^ q5 ^ q7 ^ r1 ^ r4 ^ r5 ^ r6, 2, k2);
    q[5] = q2 ^ q3 ^ q4 ^ q6 ^ r2 ^ r4 ^ r5 ^ r6 ^ r7
         ^ aes_rot64(q2 ^ q3 ^ q5 ^ q6 ^ r2 ^ r5 ^ r6 ^ r7, 2, k2);
    q[6] = q3 ^ q4 ^ q5 ^ q7 ^ r3 ^ r5 ^ r6 ^ r7
         ^ aes_rot64(q3 ^ q4 ^ q6 ^ q7 ^ r3 ^ r6 ^ r7, 2, k2);
    q[7] = q4 ^ q5 ^ q6 ^ r4 ^ r6 ^ r7 ^ aes_rot64(q4 ^ q5 ^ q7 ^ r4 ^ r7, 2, k2);
}

// A^-1, the inverse of the S-box's linear map, without its constant.
inline fn aes_inv_linear64(q: u64[8]&) {
    let q0 = q[0]; let q1 = q[1]; let q2 = q[2]; let q3 = q[3];
    let q4 = q[4]; let q5 = q[5]; let q6 = q[6]; let q7 = q[7];
    q[7] = q1 ^ q4 ^ q6;
    q[6] = q0 ^ q3 ^ q5;
    q[5] = q7 ^ q2 ^ q4;
    q[4] = q6 ^ q1 ^ q3;
    q[3] = q5 ^ q0 ^ q2;
    q[2] = q4 ^ q7 ^ q1;
    q[1] = q3 ^ q6 ^ q0;
    q[0] = q2 ^ q5 ^ q7;
}

// The S-box without its NOTs computes A(I(x)); the inverse S-box of y ^
// 0x63 is then A^-1(that(A^-1(y))), and the 0x63 is in the round keys.
inline fn aes_inv_sbox64(q: u64[8]&) {
    aes_inv_linear64(q);
    aes_sbox_n(q, 0);
    aes_inv_linear64(q);
}

inline fn aes_ark64(q: u64[8]&, sk: const u64[:], u: i64) {
    let o = 8 * u;
    let rk = sk[o..o + 8];
    q[0] ^= rk[0]; q[1] ^= rk[1]; q[2] ^= rk[2]; q[3] ^= rk[3];
    q[4] ^= rk[4]; q[5] ^= rk[5]; q[6] ^= rk[6]; q[7] ^= rk[7];
}

// The expanded key: rounds + 1 round keys, eight planes each, round i's
// shifted by ShiftRows^-i for 0 < i < rounds (fixslicing) and, past round
// 0, XORed with 0x63 in every byte: the S-box's NOTs, moved out of it.
// The same keys serve decryption.
//
// With the CPU's instructions (hw), ek holds the round keys as blocks
// instead, and dk the equivalent inverse cipher's (FIPS 197 5.3.5): ek
// backwards, the middle ones through InvMixColumns, and lk the last round
// key XOR the first (see modes.goose's chained modes). sk is then unused.
struct Aes { rounds: i64, sk: u64[120], hw: bool, ek: u64[2][15], dk: u64[2][15], lk: u64[2] }

// Set to make aes_init (and gcm_init) take the bitsliced code whatever the
// CPU has: for tests and comparisons.
var aes_soft_only = false;

// Whether a new key takes the CPU's AES instructions.
fn aes_use_hw() -> bool { cpu::hardware_aes() && !aes_soft_only }

let AES_RCON: u32[10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

// The S-box on each byte of a word, for the key schedule: the bitsliced
// one, or the CPU's last round on the word in all four columns, where
// ShiftRows then moves nothing.
fn aes_sub_word_by(x: u32, hw: bool) -> u32 {
    if !hw { return aes_sub_word(x); }
    let v: u64 = x | (x as u64) << 32;
    return (cpu::aes_enc_last([v, v], [0, 0])[0] & 0xffffffff) as! u32;
}

fn aes_sub_word(x: u32) -> u32 {
    var q: u32[8] = [x; 8];
    aes_ortho(q);
    aes_sbox(q);
    aes_ortho(q);
    return q[0];
}

// The key schedule for a 16-, 24- or 32-byte key, for the CPU's AES
// instructions where it has them. The branches depend on the position in
// the schedule only.
fn aes_init(key: const u8[:]) -> Aes { aes_init_with(key, aes_use_hw()) }

// The key schedule for the instructions (hw, which must then be there) or
// the bitsliced code.
fn aes_init_with(key: const u8[:], hw: bool) -> Aes {
    assert(key.len == 16 || key.len == 24 || key.len == 32);
    assert(!hw || cpu::hardware_aes());
    let nk = key.len / 4;
    let rounds = nk + 6;
    let nw = 4 * (rounds + 1);
    var w: u32[60] = [0; 60];
    for i in nk { w[i] = le32(key[4 * i..]); }
    var j = 0;
    var k = 0;
    for i in nk..nw {
        var t = w[i - 1];
        if j == 0 {
            t = aes_sub_word_by((t >> 8) | (t << 24), hw) ^ AES_RCON[k];
        } else if nk > 6 && j == 4 {
            t = aes_sub_word_by(t, hw);
        }
        w[i] = w[i - nk] ^ t;
        j++;
        if j == nk { j = 0; k++; }
    }
    var r = Aes { rounds: rounds, sk: [0; 120], hw: hw, ek: [[0, 0]; 15], dk: [[0, 0]; 15], lk: [0, 0] };
    if hw {
        for u in rounds + 1 {
            r.ek[u] = [w[4 * u] | (w[4 * u + 1] as u64) << 32, w[4 * u + 2] | (w[4 * u + 3] as u64) << 32];
        }
        r.dk[0] = r.ek[rounds];
        for u in 1..rounds { r.dk[u] = cpu::aes_inv_mix_columns(r.ek[rounds - u]); }
        r.dk[rounds] = r.ek[0];
        r.lk = cpu::xor_block(r.ek[rounds], r.ek[0]);
        return r;
    }
    // Each round key goes into all four block lanes, then into planes.
    for u in rounds + 1 {
        var q: u64[8] = [0; 8];
        let lo = w[4 * u] | (w[4 * u + 1] as u64) << 32;
        let hi = w[4 * u + 2] | (w[4 * u + 3] as u64) << 32;
        for b in 4 { q[b] = lo; q[4 + b] = hi; }
        aes_bitslice(q);
        if u > 0 && u < rounds {
            for i in 8 { q[i] = aes_shift_rows64(q[i], 4 - u % 4); }
        }
        if u > 0 {
            q[0] = ~q[0]; q[1] = ~q[1]; q[5] = ~q[5]; q[6] = ~q[6];
        }
        for i in 8 { r.sk[8 * u + i] = q[i]; }
    }
    return r;
}

// One round of each kind: round i's S-box, its MixColumns (k = i mod 4)
// and key.
inline fn aes_round64(q: u64[8]&, sk: const u64[:], u: i64, k: i64) {
    aes_sbox_n(q, 0);
    aes_mix64(q, k);
    aes_ark64(q, sk, u);
}

inline fn aes_inv_round64(q: u64[8]&, sk: const u64[:], u: i64, k: i64) {
    aes_ark64(q, sk, u);
    aes_inv_mix64(q, k);
    aes_inv_sbox64(q);
}

// Encrypts the four bitsliced blocks of q. Rounds 1 to R - 1 run four to a
// pass so that each MixColumns has its rotations as constants; R - 1 is 1
// mod 4 for AES-128 and AES-256 and 3 for AES-192.
fn aes_encrypt4(k: const Aes&, q: u64[8]&) {
    assert(!k.hw);
    let sk = k.sk[..8 * k.rounds + 8];
    let last = k.rounds;
    aes_ark64(q, sk, 0);
    var u = 1;
    while true {
        aes_round64(q, sk, u, 1);
        if u + 1 == last { break; }
        aes_round64(q, sk, u + 1, 2);
        aes_round64(q, sk, u + 2, 3);
        if u + 3 == last { break; }
        aes_round64(q, sk, u + 3, 0);
        u += 4;
    }
    aes_sbox_n(q, 0);
    if last % 4 == 2 { aes_shift_rows2(q); }
    aes_ark64(q, sk, last);
}

// Decrypts the four bitsliced blocks of q: the rounds backwards, with the
// same keys.
fn aes_decrypt4(k: const Aes&, q: u64[8]&) {
    assert(!k.hw);
    let sk = k.sk[..8 * k.rounds + 8];
    let last = k.rounds;
    aes_ark64(q, sk, last);
    if last % 4 == 2 { aes_shift_rows2(q); }
    aes_inv_sbox64(q);
    var u = last - 1;
    if u % 4 == 3 {
        aes_inv_round64(q, sk, u, 3);
        aes_inv_round64(q, sk, u - 1, 2);
        u -= 2;
    }
    while true {
        aes_inv_round64(q, sk, u, 1);
        if u == 1 { break; }
        aes_inv_round64(q, sk, u - 1, 0);
        aes_inv_round64(q, sk, u - 2, 3);
        aes_inv_round64(q, sk, u - 3, 2);
        u -= 4;
    }
    aes_ark64(q, sk, 0);
}

// One block each way, in lane 0 of a four-block pass: as fast as the
// two-block u32 pass of before, and one code path for every size.
fn aes_encrypt_block(k: const Aes&, blk: const u8[:]) -> u8[16] {
    assert(blk.len == 16);
    if k.hw {
        var out: u8[16] = [0; 16];
        aes_st128(out, 0, aes_hw_encrypt(k, aes_ld128(blk, 0)));
        return out;
    }
    var q: u64[8] = [0; 8];
    q[0] = aes_ld64(blk, 0);
    q[4] = aes_ld64(blk, 8);
    aes_bitslice(q);
    aes_encrypt4(k, q);
    aes_unbitslice(q);
    var out: u8[16] = [0; 16];
    aes_st64(out, 0, q[0]);
    aes_st64(out, 8, q[4]);
    return out;
}

fn aes_decrypt_block(k: const Aes&, blk: const u8[:]) -> u8[16] {
    assert(blk.len == 16);
    if k.hw {
        var out: u8[16] = [0; 16];
        aes_st128(out, 0, aes_hw_decrypt(k, aes_ld128(blk, 0)));
        return out;
    }
    var q: u64[8] = [0; 8];
    q[0] = aes_ld64(blk, 0);
    q[4] = aes_ld64(blk, 8);
    aes_bitslice(q);
    aes_decrypt4(k, q);
    aes_unbitslice(q);
    var out: u8[16] = [0; 16];
    aes_st64(out, 0, q[0]);
    aes_st64(out, 8, q[4]);
    return out;
}

// One block as two little-endian words (bytes 0-7 and 8-15), for the modes
// that chain blocks and keep them in registers.
fn aes_encrypt_words(k: const Aes&, w0: u64, w1: u64) -> u64, u64 {
    if k.hw {
        let e = aes_hw_encrypt(k, [w0, w1]);
        return e[0], e[1];
    }
    var q: u64[8] = [0; 8];
    q[0] = w0;
    q[4] = w1;
    aes_bitslice(q);
    aes_encrypt4(k, q);
    aes_unbitslice(q);
    return q[0], q[4];
}

// Decrypts n whole blocks (1 to 4) of data in place, in one pass.
fn aes_decrypt_n(k: const Aes&, data: u8[:], n: i64) {
    assert(n >= 1 && n <= 4 && data.len >= 16 * n);
    if k.hw {
        for b in n { aes_st128(data, 16 * b, aes_hw_decrypt(k, aes_ld128(data, 16 * b))); }
        return;
    }
    var q: u64[8] = [0; 8];
    for b in n {
        q[b] = aes_ld64(data, 16 * b);
        q[4 + b] = aes_ld64(data, 16 * b + 8);
    }
    aes_bitslice(q);
    aes_decrypt4(k, q);
    aes_unbitslice(q);
    for b in n {
        aes_st64(data, 16 * b, q[b]);
        aes_st64(data, 16 * b + 8, q[4 + b]);
    }
}

// Adds one to the counter block: the whole 16 bytes big-endian, or only the
// last 4 (GCM's inc32) when `low32`.
fn ctr_increment(cb: u8[:], low32: bool) {
    var carry: u32 = 1;
    let stop = if low32 { 12 } else { 0 };
    var i = 16;
    while i > stop {
        i--;
        let t = cb[i] + carry;
        cb[i] = t as! u8;
        carry = t >> 8;
    }
}

// The counter block hi:lo (big-endian halves) plus n, n < 2^32: carried
// through all 128 bits, or through the low 32 only when `low32`.
inline fn aes_ctr_add(hi: u64, lo: u64, n: u64, low32: bool) -> u64, u64 {
    if low32 { return hi, (lo & 0xffffffff00000000) | ((lo + n) & 0xffffffff); }
    let s, c = cpu::add_carry(lo, n, 0);
    return hi + c, s;
}

// data ^= the keystream from counter block cb, which is left at the next
// unused value. Four blocks of keystream per pass, the counters made in
// registers and the keystream XORed in 8-byte words.
fn aes_ctr_xor(k: const Aes&, cb: u8[:], data: u8[:], low32: bool) {
    assert(cb.len == 16);
    if k.hw { aes_hw_ctr_xor(k, cb, data, low32); return; }
    var hi = byte_swap(aes_ld64(cb, 0));
    var lo = byte_swap(aes_ld64(cb, 8));
    var q: u64[8] = [0; 8];
    var off = 0;
    while off < data.len {
        for b in 4 {
            let h, l = aes_ctr_add(hi, lo, b as u64, low32);
            q[b] = byte_swap(h);
            q[4 + b] = byte_swap(l);
        }
        aes_bitslice(q);
        aes_encrypt4(k, q);
        aes_unbitslice(q);
        let n = ::min(64, data.len - off);
        if n == 64 {
            let d = data[off..off + 64];
            for b in 4 {
                aes_st64(d, 16 * b, aes_ld64(d, 16 * b) ^ q[b]);
                aes_st64(d, 16 * b + 8, aes_ld64(d, 16 * b + 8) ^ q[4 + b]);
            }
        } else {
            var ks: u8[64] = [0; 64];
            for b in 4 {
                aes_st64(ks, 16 * b, q[b]);
                aes_st64(ks, 16 * b + 8, q[4 + b]);
            }
            for i in n { data[off + i] ^= ks[i]; }
        }
        let h, l = aes_ctr_add(hi, lo, ((n + 15) / 16) as u64, low32);
        hi = h;
        lo = l;
        off += n;
    }
    aes_st64(cb, 0, byte_swap(hi));
    aes_st64(cb, 8, byte_swap(lo));
}

// AES-CTR (SP 800-38A): data ^= the keystream from a 16-byte initial
// counter block, incremented as a 128-bit big-endian number. Encryption and
// decryption are the same.
fn aes_ctr(k: const Aes&, iv: const u8[:], data: u8[:]) {
    assert(iv.len == 16);
    var cb: u8[16] = [0; 16];
    for i in 16 { cb[i] = iv[i]; }
    aes_ctr_xor(k, cb, data, false);
}


// ---- The CPU's AES instructions (cpu::aes_enc and kin) ----
//
// A block is a u64[2], bytes 0-7 and 8-15 little-endian, and moves
// between memory and registers through cpu::load_block and store_block
// and is XORed by xor_block, never touched a u64 at a time.
// Clang keeps a block in one vector register from the first round to the
// last when every access to it is at a constant place: the rounds are
// written out rather than looped over (in a loop it carries each block
// from one iteration to the next as two u64s, shuffled between vector
// lanes every round), and so are the eight lanes' loads, stores and XORs
// (a loop over the lanes leaves the array in memory).

inline fn aes_ld128(p: const u8[:], i: i64) -> u64[2] { cpu::load_block(p, i) }
inline fn aes_st128(p: u8[:], i: i64, x: u64[2]) { cpu::store_block(p, i, x); }
inline fn aes_x128(a: u64[2], b: u64[2]) -> u64[2] { cpu::xor_block(a, b) }

// Rounds 1 to R - 1 of a block that has had round key 0, or of its
// decryption with the inverse cipher's keys.
inline fn aes_hw_middle(rk: const u64[2][15]&, rounds: i64, x: u64[2]) -> u64[2] {
    var s = cpu::aes_enc(x, rk[1]);
    s = cpu::aes_enc(s, rk[2]);
    s = cpu::aes_enc(s, rk[3]);
    s = cpu::aes_enc(s, rk[4]);
    s = cpu::aes_enc(s, rk[5]);
    s = cpu::aes_enc(s, rk[6]);
    s = cpu::aes_enc(s, rk[7]);
    s = cpu::aes_enc(s, rk[8]);
    s = cpu::aes_enc(s, rk[9]);
    if rounds > 10 {
        s = cpu::aes_enc(s, rk[10]);
        s = cpu::aes_enc(s, rk[11]);
        if rounds > 12 {
            s = cpu::aes_enc(s, rk[12]);
            s = cpu::aes_enc(s, rk[13]);
        }
    }
    return s;
}

inline fn aes_hw_inv_middle(rk: const u64[2][15]&, rounds: i64, x: u64[2]) -> u64[2] {
    var s = cpu::aes_dec(x, rk[1]);
    s = cpu::aes_dec(s, rk[2]);
    s = cpu::aes_dec(s, rk[3]);
    s = cpu::aes_dec(s, rk[4]);
    s = cpu::aes_dec(s, rk[5]);
    s = cpu::aes_dec(s, rk[6]);
    s = cpu::aes_dec(s, rk[7]);
    s = cpu::aes_dec(s, rk[8]);
    s = cpu::aes_dec(s, rk[9]);
    if rounds > 10 {
        s = cpu::aes_dec(s, rk[10]);
        s = cpu::aes_dec(s, rk[11]);
        if rounds > 12 {
            s = cpu::aes_dec(s, rk[12]);
            s = cpu::aes_dec(s, rk[13]);
        }
    }
    return s;
}

inline fn aes_hw_encrypt(k: const Aes&, x: u64[2]) -> u64[2] {
    cpu::aes_enc_last(aes_hw_middle(k.ek, k.rounds, aes_x128(x, k.ek[0])), k.ek[k.rounds])
}

inline fn aes_hw_decrypt(k: const Aes&, x: u64[2]) -> u64[2] {
    cpu::aes_dec_last(aes_hw_inv_middle(k.dk, k.rounds, aes_x128(x, k.dk[0])), k.dk[k.rounds])
}

// Eight independent blocks through all the rounds together, so that each
// round's instructions overlap (their latency is several cycles, their
// throughput one or two a cycle), encrypting with rk = ek or decrypting
// with rk = dk. The blocks are eight variables rather than an array: GCC
// keeps an array of eight blocks in memory, too big for its scalar
// replacement, and then every round loads and stores each block.
inline fn aes_hw_encrypt8(rk: const u64[2][15]&, rounds: i64, b0: u64[2]&, b1: u64[2]&, b2: u64[2]&, b3: u64[2]&, b4: u64[2]&, b5: u64[2]&, b6: u64[2]&, b7: u64[2]&) {
    let k0 = rk[0];
    b0 = aes_x128(b0, k0);
    b1 = aes_x128(b1, k0);
    b2 = aes_x128(b2, k0);
    b3 = aes_x128(b3, k0);
    b4 = aes_x128(b4, k0);
    b5 = aes_x128(b5, k0);
    b6 = aes_x128(b6, k0);
    b7 = aes_x128(b7, k0);
    let k1 = rk[1];
    b0 = cpu::aes_enc(b0, k1);
    b1 = cpu::aes_enc(b1, k1);
    b2 = cpu::aes_enc(b2, k1);
    b3 = cpu::aes_enc(b3, k1);
    b4 = cpu::aes_enc(b4, k1);
    b5 = cpu::aes_enc(b5, k1);
    b6 = cpu::aes_enc(b6, k1);
    b7 = cpu::aes_enc(b7, k1);
    let k2 = rk[2];
    b0 = cpu::aes_enc(b0, k2);
    b1 = cpu::aes_enc(b1, k2);
    b2 = cpu::aes_enc(b2, k2);
    b3 = cpu::aes_enc(b3, k2);
    b4 = cpu::aes_enc(b4, k2);
    b5 = cpu::aes_enc(b5, k2);
    b6 = cpu::aes_enc(b6, k2);
    b7 = cpu::aes_enc(b7, k2);
    let k3 = rk[3];
    b0 = cpu::aes_enc(b0, k3);
    b1 = cpu::aes_enc(b1, k3);
    b2 = cpu::aes_enc(b2, k3);
    b3 = cpu::aes_enc(b3, k3);
    b4 = cpu::aes_enc(b4, k3);
    b5 = cpu::aes_enc(b5, k3);
    b6 = cpu::aes_enc(b6, k3);
    b7 = cpu::aes_enc(b7, k3);
    let k4 = rk[4];
    b0 = cpu::aes_enc(b0, k4);
    b1 = cpu::aes_enc(b1, k4);
    b2 = cpu::aes_enc(b2, k4);
    b3 = cpu::aes_enc(b3, k4);
    b4 = cpu::aes_enc(b4, k4);
    b5 = cpu::aes_enc(b5, k4);
    b6 = cpu::aes_enc(b6, k4);
    b7 = cpu::aes_enc(b7, k4);
    let k5 = rk[5];
    b0 = cpu::aes_enc(b0, k5);
    b1 = cpu::aes_enc(b1, k5);
    b2 = cpu::aes_enc(b2, k5);
    b3 = cpu::aes_enc(b3, k5);
    b4 = cpu::aes_enc(b4, k5);
    b5 = cpu::aes_enc(b5, k5);
    b6 = cpu::aes_enc(b6, k5);
    b7 = cpu::aes_enc(b7, k5);
    let k6 = rk[6];
    b0 = cpu::aes_enc(b0, k6);
    b1 = cpu::aes_enc(b1, k6);
    b2 = cpu::aes_enc(b2, k6);
    b3 = cpu::aes_enc(b3, k6);
    b4 = cpu::aes_enc(b4, k6);
    b5 = cpu::aes_enc(b5, k6);
    b6 = cpu::aes_enc(b6, k6);
    b7 = cpu::aes_enc(b7, k6);
    let k7 = rk[7];
    b0 = cpu::aes_enc(b0, k7);
    b1 = cpu::aes_enc(b1, k7);
    b2 = cpu::aes_enc(b2, k7);
    b3 = cpu::aes_enc(b3, k7);
    b4 = cpu::aes_enc(b4, k7);
    b5 = cpu::aes_enc(b5, k7);
    b6 = cpu::aes_enc(b6, k7);
    b7 = cpu::aes_enc(b7, k7);
    let k8 = rk[8];
    b0 = cpu::aes_enc(b0, k8);
    b1 = cpu::aes_enc(b1, k8);
    b2 = cpu::aes_enc(b2, k8);
    b3 = cpu::aes_enc(b3, k8);
    b4 = cpu::aes_enc(b4, k8);
    b5 = cpu::aes_enc(b5, k8);
    b6 = cpu::aes_enc(b6, k8);
    b7 = cpu::aes_enc(b7, k8);
    let k9 = rk[9];
    b0 = cpu::aes_enc(b0, k9);
    b1 = cpu::aes_enc(b1, k9);
    b2 = cpu::aes_enc(b2, k9);
    b3 = cpu::aes_enc(b3, k9);
    b4 = cpu::aes_enc(b4, k9);
    b5 = cpu::aes_enc(b5, k9);
    b6 = cpu::aes_enc(b6, k9);
    b7 = cpu::aes_enc(b7, k9);
    if rounds > 10 {
        let k10 = rk[10];
        b0 = cpu::aes_enc(b0, k10);
        b1 = cpu::aes_enc(b1, k10);
        b2 = cpu::aes_enc(b2, k10);
        b3 = cpu::aes_enc(b3, k10);
        b4 = cpu::aes_enc(b4, k10);
        b5 = cpu::aes_enc(b5, k10);
        b6 = cpu::aes_enc(b6, k10);
        b7 = cpu::aes_enc(b7, k10);
        let k11 = rk[11];
        b0 = cpu::aes_enc(b0, k11);
        b1 = cpu::aes_enc(b1, k11);
        b2 = cpu::aes_enc(b2, k11);
        b3 = cpu::aes_enc(b3, k11);
        b4 = cpu::aes_enc(b4, k11);
        b5 = cpu::aes_enc(b5, k11);
        b6 = cpu::aes_enc(b6, k11);
        b7 = cpu::aes_enc(b7, k11);
        if rounds > 12 {
            let k12 = rk[12];
            b0 = cpu::aes_enc(b0, k12);
            b1 = cpu::aes_enc(b1, k12);
            b2 = cpu::aes_enc(b2, k12);
            b3 = cpu::aes_enc(b3, k12);
            b4 = cpu::aes_enc(b4, k12);
            b5 = cpu::aes_enc(b5, k12);
            b6 = cpu::aes_enc(b6, k12);
            b7 = cpu::aes_enc(b7, k12);
            let k13 = rk[13];
            b0 = cpu::aes_enc(b0, k13);
            b1 = cpu::aes_enc(b1, k13);
            b2 = cpu::aes_enc(b2, k13);
            b3 = cpu::aes_enc(b3, k13);
            b4 = cpu::aes_enc(b4, k13);
            b5 = cpu::aes_enc(b5, k13);
            b6 = cpu::aes_enc(b6, k13);
            b7 = cpu::aes_enc(b7, k13);
        }
    }
    let kl = rk[rounds];
    b0 = cpu::aes_enc_last(b0, kl);
    b1 = cpu::aes_enc_last(b1, kl);
    b2 = cpu::aes_enc_last(b2, kl);
    b3 = cpu::aes_enc_last(b3, kl);
    b4 = cpu::aes_enc_last(b4, kl);
    b5 = cpu::aes_enc_last(b5, kl);
    b6 = cpu::aes_enc_last(b6, kl);
    b7 = cpu::aes_enc_last(b7, kl);
}

inline fn aes_hw_decrypt8(rk: const u64[2][15]&, rounds: i64, b0: u64[2]&, b1: u64[2]&, b2: u64[2]&, b3: u64[2]&, b4: u64[2]&, b5: u64[2]&, b6: u64[2]&, b7: u64[2]&) {
    let k0 = rk[0];
    b0 = aes_x128(b0, k0);
    b1 = aes_x128(b1, k0);
    b2 = aes_x128(b2, k0);
    b3 = aes_x128(b3, k0);
    b4 = aes_x128(b4, k0);
    b5 = aes_x128(b5, k0);
    b6 = aes_x128(b6, k0);
    b7 = aes_x128(b7, k0);
    let k1 = rk[1];
    b0 = cpu::aes_dec(b0, k1);
    b1 = cpu::aes_dec(b1, k1);
    b2 = cpu::aes_dec(b2, k1);
    b3 = cpu::aes_dec(b3, k1);
    b4 = cpu::aes_dec(b4, k1);
    b5 = cpu::aes_dec(b5, k1);
    b6 = cpu::aes_dec(b6, k1);
    b7 = cpu::aes_dec(b7, k1);
    let k2 = rk[2];
    b0 = cpu::aes_dec(b0, k2);
    b1 = cpu::aes_dec(b1, k2);
    b2 = cpu::aes_dec(b2, k2);
    b3 = cpu::aes_dec(b3, k2);
    b4 = cpu::aes_dec(b4, k2);
    b5 = cpu::aes_dec(b5, k2);
    b6 = cpu::aes_dec(b6, k2);
    b7 = cpu::aes_dec(b7, k2);
    let k3 = rk[3];
    b0 = cpu::aes_dec(b0, k3);
    b1 = cpu::aes_dec(b1, k3);
    b2 = cpu::aes_dec(b2, k3);
    b3 = cpu::aes_dec(b3, k3);
    b4 = cpu::aes_dec(b4, k3);
    b5 = cpu::aes_dec(b5, k3);
    b6 = cpu::aes_dec(b6, k3);
    b7 = cpu::aes_dec(b7, k3);
    let k4 = rk[4];
    b0 = cpu::aes_dec(b0, k4);
    b1 = cpu::aes_dec(b1, k4);
    b2 = cpu::aes_dec(b2, k4);
    b3 = cpu::aes_dec(b3, k4);
    b4 = cpu::aes_dec(b4, k4);
    b5 = cpu::aes_dec(b5, k4);
    b6 = cpu::aes_dec(b6, k4);
    b7 = cpu::aes_dec(b7, k4);
    let k5 = rk[5];
    b0 = cpu::aes_dec(b0, k5);
    b1 = cpu::aes_dec(b1, k5);
    b2 = cpu::aes_dec(b2, k5);
    b3 = cpu::aes_dec(b3, k5);
    b4 = cpu::aes_dec(b4, k5);
    b5 = cpu::aes_dec(b5, k5);
    b6 = cpu::aes_dec(b6, k5);
    b7 = cpu::aes_dec(b7, k5);
    let k6 = rk[6];
    b0 = cpu::aes_dec(b0, k6);
    b1 = cpu::aes_dec(b1, k6);
    b2 = cpu::aes_dec(b2, k6);
    b3 = cpu::aes_dec(b3, k6);
    b4 = cpu::aes_dec(b4, k6);
    b5 = cpu::aes_dec(b5, k6);
    b6 = cpu::aes_dec(b6, k6);
    b7 = cpu::aes_dec(b7, k6);
    let k7 = rk[7];
    b0 = cpu::aes_dec(b0, k7);
    b1 = cpu::aes_dec(b1, k7);
    b2 = cpu::aes_dec(b2, k7);
    b3 = cpu::aes_dec(b3, k7);
    b4 = cpu::aes_dec(b4, k7);
    b5 = cpu::aes_dec(b5, k7);
    b6 = cpu::aes_dec(b6, k7);
    b7 = cpu::aes_dec(b7, k7);
    let k8 = rk[8];
    b0 = cpu::aes_dec(b0, k8);
    b1 = cpu::aes_dec(b1, k8);
    b2 = cpu::aes_dec(b2, k8);
    b3 = cpu::aes_dec(b3, k8);
    b4 = cpu::aes_dec(b4, k8);
    b5 = cpu::aes_dec(b5, k8);
    b6 = cpu::aes_dec(b6, k8);
    b7 = cpu::aes_dec(b7, k8);
    let k9 = rk[9];
    b0 = cpu::aes_dec(b0, k9);
    b1 = cpu::aes_dec(b1, k9);
    b2 = cpu::aes_dec(b2, k9);
    b3 = cpu::aes_dec(b3, k9);
    b4 = cpu::aes_dec(b4, k9);
    b5 = cpu::aes_dec(b5, k9);
    b6 = cpu::aes_dec(b6, k9);
    b7 = cpu::aes_dec(b7, k9);
    if rounds > 10 {
        let k10 = rk[10];
        b0 = cpu::aes_dec(b0, k10);
        b1 = cpu::aes_dec(b1, k10);
        b2 = cpu::aes_dec(b2, k10);
        b3 = cpu::aes_dec(b3, k10);
        b4 = cpu::aes_dec(b4, k10);
        b5 = cpu::aes_dec(b5, k10);
        b6 = cpu::aes_dec(b6, k10);
        b7 = cpu::aes_dec(b7, k10);
        let k11 = rk[11];
        b0 = cpu::aes_dec(b0, k11);
        b1 = cpu::aes_dec(b1, k11);
        b2 = cpu::aes_dec(b2, k11);
        b3 = cpu::aes_dec(b3, k11);
        b4 = cpu::aes_dec(b4, k11);
        b5 = cpu::aes_dec(b5, k11);
        b6 = cpu::aes_dec(b6, k11);
        b7 = cpu::aes_dec(b7, k11);
        if rounds > 12 {
            let k12 = rk[12];
            b0 = cpu::aes_dec(b0, k12);
            b1 = cpu::aes_dec(b1, k12);
            b2 = cpu::aes_dec(b2, k12);
            b3 = cpu::aes_dec(b3, k12);
            b4 = cpu::aes_dec(b4, k12);
            b5 = cpu::aes_dec(b5, k12);
            b6 = cpu::aes_dec(b6, k12);
            b7 = cpu::aes_dec(b7, k12);
            let k13 = rk[13];
            b0 = cpu::aes_dec(b0, k13);
            b1 = cpu::aes_dec(b1, k13);
            b2 = cpu::aes_dec(b2, k13);
            b3 = cpu::aes_dec(b3, k13);
            b4 = cpu::aes_dec(b4, k13);
            b5 = cpu::aes_dec(b5, k13);
            b6 = cpu::aes_dec(b6, k13);
            b7 = cpu::aes_dec(b7, k13);
        }
    }
    let kl = rk[rounds];
    b0 = cpu::aes_dec_last(b0, kl);
    b1 = cpu::aes_dec_last(b1, kl);
    b2 = cpu::aes_dec_last(b2, kl);
    b3 = cpu::aes_dec_last(b3, kl);
    b4 = cpu::aes_dec_last(b4, kl);
    b5 = cpu::aes_dec_last(b5, kl);
    b6 = cpu::aes_dec_last(b6, kl);
    b7 = cpu::aes_dec_last(b7, kl);
}

// aes_ctr_xor on the instructions, eight blocks of keystream a pass. The
// keys are copied to a local first: read through k, clang would reload
// them after every store to data, which might overlap them.
fn aes_hw_ctr_xor(k: const Aes&, cb: u8[:], data: u8[:], low32: bool) {
    let rk = k.ek;
    let rounds = k.rounds;
    var hi = byte_swap(aes_ld64(cb, 0));
    var lo = byte_swap(aes_ld64(cb, 8));
    var b0: u64[2] = [0, 0];
    var b1: u64[2] = [0, 0];
    var b2: u64[2] = [0, 0];
    var b3: u64[2] = [0, 0];
    var b4: u64[2] = [0, 0];
    var b5: u64[2] = [0, 0];
    var b6: u64[2] = [0, 0];
    var b7: u64[2] = [0, 0];
    var off = 0;
    while off < data.len {
        let h0, l0 = aes_ctr_add(hi, lo, 0, low32);
        let h1, l1 = aes_ctr_add(hi, lo, 1, low32);
        let h2, l2 = aes_ctr_add(hi, lo, 2, low32);
        let h3, l3 = aes_ctr_add(hi, lo, 3, low32);
        let h4, l4 = aes_ctr_add(hi, lo, 4, low32);
        let h5, l5 = aes_ctr_add(hi, lo, 5, low32);
        let h6, l6 = aes_ctr_add(hi, lo, 6, low32);
        let h7, l7 = aes_ctr_add(hi, lo, 7, low32);
        b0 = [byte_swap(h0), byte_swap(l0)];
        b1 = [byte_swap(h1), byte_swap(l1)];
        b2 = [byte_swap(h2), byte_swap(l2)];
        b3 = [byte_swap(h3), byte_swap(l3)];
        b4 = [byte_swap(h4), byte_swap(l4)];
        b5 = [byte_swap(h5), byte_swap(l5)];
        b6 = [byte_swap(h6), byte_swap(l6)];
        b7 = [byte_swap(h7), byte_swap(l7)];
        aes_hw_encrypt8(rk, rounds, b0, b1, b2, b3, b4, b5, b6, b7);
        let n = ::min(128, data.len - off);
        if n == 128 {
            let d = data[off..off + 128];
            aes_st128(d, 0, aes_x128(aes_ld128(d, 0), b0));
            aes_st128(d, 16, aes_x128(aes_ld128(d, 16), b1));
            aes_st128(d, 32, aes_x128(aes_ld128(d, 32), b2));
            aes_st128(d, 48, aes_x128(aes_ld128(d, 48), b3));
            aes_st128(d, 64, aes_x128(aes_ld128(d, 64), b4));
            aes_st128(d, 80, aes_x128(aes_ld128(d, 80), b5));
            aes_st128(d, 96, aes_x128(aes_ld128(d, 96), b6));
            aes_st128(d, 112, aes_x128(aes_ld128(d, 112), b7));
        } else {
            var ks: u8[128] = [0; 128];
            aes_st128(ks, 0, b0);
            aes_st128(ks, 16, b1);
            aes_st128(ks, 32, b2);
            aes_st128(ks, 48, b3);
            aes_st128(ks, 64, b4);
            aes_st128(ks, 80, b5);
            aes_st128(ks, 96, b6);
            aes_st128(ks, 112, b7);
            for i in n { data[off + i] ^= ks[i]; }
        }
        let h, l = aes_ctr_add(hi, lo, ((n + 15) / 16) as u64, low32);
        hi = h;
        lo = l;
        off += n;
    }
    aes_st64(cb, 0, byte_swap(hi));
    aes_st64(cb, 8, byte_swap(lo));
}

// Wipes expanded round keys from an Aes key schedule without dead-store elimination.
fn aes_zeroize(k: Aes&) {
    cpu::zeroize_u64(k.sk[..]);
    for i in 15 {
        cpu::zeroize_u64(k.ek[i][..]);
        cpu::zeroize_u64(k.dk[i][..]);
    }
    cpu::zeroize_u64(k.lk[..]);
    k.rounds = 0;
    k.hw = false;
}

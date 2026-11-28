// bignum.chacha20: ChaCha20, Poly1305 and the ChaCha20-Poly1305 AEAD
// (RFC 8439), the TLS 1.3 alternative to AES-GCM for machines without AES
// instructions, and XChaCha20-Poly1305, its 24-byte-nonce form. Additions,
// rotations and xors only: constant time by construction. ChaCha20 runs
// four blocks at once in NEON lanes; Poly1305 keeps its accumulator in
// three limbs of 44, 44 and 42 bits (as poly1305-donna-64), multiplied
// with 128-bit products. Where the CPU allows, the C kernels of the cpu
// module take over: cpu::chacha20_blocks under chacha20_xor (eight blocks
// in AVX2, four in NEON), and cpu::chacha20_poly1305, the whole AEAD with
// ChaCha20 and Poly1305 in one pass.

namespace bignum;

import std;
import crypto.bignum.ct;
import crypto.bignum.cpu;

fn rotl32(x: u32, n: u32) -> u32 { (x << n) | (x >> (32 - n)) }

fn le32_at(p: const u8[:], i: i64) -> u32 {
    let b0: u32 = p[i];
    b0 | (p[i + 1] as u32) << 8 | (p[i + 2] as u32) << 16 | (p[i + 3] as u32) << 24
}

// The twenty rounds on x, the state in locals for them.
fn chacha_rounds(x: u32[16]&) {
    var x0 = x[0]; var x1 = x[1]; var x2 = x[2]; var x3 = x[3];
    var x4 = x[4]; var x5 = x[5]; var x6 = x[6]; var x7 = x[7];
    var x8 = x[8]; var x9 = x[9]; var x10 = x[10]; var x11 = x[11];
    var x12 = x[12]; var x13 = x[13]; var x14 = x[14]; var x15 = x[15];
    for i in 10 {
        chacha_dround(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15);
    }
    x[0] = x0; x[1] = x1; x[2] = x2; x[3] = x3; x[4] = x4; x[5] = x5; x[6] = x6; x[7] = x7;
    x[8] = x8; x[9] = x9; x[10] = x10; x[11] = x11; x[12] = x12; x[13] = x13; x[14] = x14; x[15] = x15;
}

// One 64-byte keystream block (RFC 8439 §2.3): 32-byte key, block counter,
// 12-byte nonce.
fn chacha20_block(key: const u8[:], counter: u32, nonce: const u8[:]) -> u8[64] {
    assert(key.len == 32 && nonce.len == 12);
    var s: u32[16] = [0; 16];
    s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
    for i in 8 { s[4 + i] = le32_at(key, 4 * i); }
    s[12] = counter;
    for i in 3 { s[13 + i] = le32_at(nonce, 4 * i); }
    var x = s;
    chacha_rounds(x);
    var out: u8[64] = [0; 64];
    for i in 8 { cc_st64(out, 8 * i, (x[2 * i] + s[2 * i]) | ((x[2 * i + 1] + s[2 * i + 1]) as u64) << 32); }
    return out;
}

// Whether n bytes of keystream from block `counter` stay below 2^32
// blocks, so that the 32-bit counter never wraps (as Go's chacha20).
fn chacha20_fits(counter: u32, n: i64) -> bool {
    if n < 0 { return false; }
    let blocks = n / 64 + (if n % 64 != 0 { 1 } else { 0 });
    return blocks <= 4294967296 - (counter as i64);
}

// The largest ChaCha20-Poly1305 plaintext, (2^32 - 1) * 64 bytes (RFC
// 8439 §2.8): block 0 makes the Poly1305 key, the data starts at block 1.
let CHACHA20_POLY1305_MAX: i64 = 274877906880;

// A double round on one block's state, in locals.
inline fn chacha_qr(a: u32&, b: u32&, c: u32&, d: u32&) {
    a += b; d = rotl32(d ^ a, 16);
    c += d; b = rotl32(b ^ c, 12);
    a += b; d = rotl32(d ^ a, 8);
    c += d; b = rotl32(b ^ c, 7);
}

inline fn chacha_dround(x0: u32&, x1: u32&, x2: u32&, x3: u32&, x4: u32&, x5: u32&, x6: u32&, x7: u32&,
                        x8: u32&, x9: u32&, x10: u32&, x11: u32&, x12: u32&, x13: u32&, x14: u32&, x15: u32&) {
    chacha_qr(x0, x4, x8, x12); chacha_qr(x1, x5, x9, x13);
    chacha_qr(x2, x6, x10, x14); chacha_qr(x3, x7, x11, x15);
    chacha_qr(x0, x5, x10, x15); chacha_qr(x1, x6, x11, x12);
    chacha_qr(x2, x7, x8, x13); chacha_qr(x3, x4, x9, x14);
}

// Four keystream blocks, counters counter to counter + 3, from the input
// words s (s[12] unused), as words: block j's word w in ks[4 w + j]. The
// loop over the four blocks has a body of straight-line scalar code (the
// twenty rounds written out, the state in locals), which is what clang's
// loop vectorizer turns into NEON: each u32 operation one add.4s, eor or
// shift on the four blocks at once, and the results stored a vector at a
// time.
fn chacha20_blocks4(s: const u32[16]&, counter: u32, ks: u32[64]&) {
    // The inputs in locals first: read through s inside the loop, they
    // could alias ks, and clang would not vectorize.
    let s0 = s[0]; let s1 = s[1]; let s2 = s[2]; let s3 = s[3];
    let s4 = s[4]; let s5 = s[5]; let s6 = s[6]; let s7 = s[7];
    let s8 = s[8]; let s9 = s[9]; let s10 = s[10]; let s11 = s[11];
    let s13 = s[13]; let s14 = s[14]; let s15 = s[15];
    for j in 4 {
        var x0 = s0; var x1 = s1; var x2 = s2; var x3 = s3;
        var x4 = s4; var x5 = s5; var x6 = s6; var x7 = s7;
        var x8 = s8; var x9 = s9; var x10 = s10; var x11 = s11;
        let c = counter + (j as! u32);
        var x12 = c; var x13 = s13; var x14 = s14; var x15 = s15;
        chacha_dround(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15);
        chacha_dround(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15);
        chacha_dround(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15);
        chacha_dround(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15);
        chacha_dround(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15);
        chacha_dround(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15);
        chacha_dround(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15);
        chacha_dround(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15);
        chacha_dround(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15);
        chacha_dround(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15);
        ks[j] = x0 + s0; ks[4 + j] = x1 + s1; ks[8 + j] = x2 + s2; ks[12 + j] = x3 + s3;
        ks[16 + j] = x4 + s4; ks[20 + j] = x5 + s5; ks[24 + j] = x6 + s6; ks[28 + j] = x7 + s7;
        ks[32 + j] = x8 + s8; ks[36 + j] = x9 + s9; ks[40 + j] = x10 + s10; ks[44 + j] = x11 + s11;
        ks[48 + j] = x12 + c; ks[52 + j] = x13 + s13; ks[56 + j] = x14 + s14; ks[60 + j] = x15 + s15;
    }
}

// data ^= the keystream starting at block `counter` (RFC 8439 §2.4).
// Aborts, before touching data, if the counter would wrap. The bulk in
// cpu::chacha20_blocks (eight blocks at once in AVX2, four in NEON) where
// it has code for the CPU; then four blocks per pass, XORed in 8-byte
// words, a last pass of fewer using only what it needs.
fn chacha20_xor(key: const u8[:], counter: u32, nonce: const u8[:], data: u8[:]) {
    assert(key.len == 32 && nonce.len == 12);
    assert(chacha20_fits(counter, data.len));
    var s: u32[16] = [0; 16];
    s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
    for i in 8 { s[4 + i] = le32_at(key, 4 * i); }
    for i in 3 { s[13 + i] = le32_at(nonce, 4 * i); }
    var ks: u32[64] = [0; 64];
    let done = cpu::chacha20_blocks(key, counter, nonce, data);
    var ctr = counter + (done / 64) as! u32;
    var off = done;
    while data.len - off >= 256 {
        chacha20_blocks4(s, ctr, ks);
        let d = data[off..off + 256];
        for j in 4 {
            for w in 8 {
                let i = 64 * j + 8 * w;
                cc_st64(d, i, cc_ld64(d, i) ^ (ks[8 * w + j] | (ks[8 * w + 4 + j] as u64) << 32));
            }
        }
        off += 256;
        ctr += 4;
    }
    if off < data.len {
        chacha20_blocks4(s, ctr, ks);
        let d = data[off..];
        for i in d.len {
            let w = ks[4 * ((i % 64) / 4) + i / 64];
            d[i] ^= (w >> (8 * (i % 4))) as! u8;
        }
    }
}

// The 8 bytes of p from i, little-endian, and back (one load or store).
inline fn cc_ld64(p: const u8[:], i: i64) -> u64 {
    let c = p[i..i + 8];
    c[0] | (c[1] as u64) << 8 | (c[2] as u64) << 16 | (c[3] as u64) << 24 |
        (c[4] as u64) << 32 | (c[5] as u64) << 40 | (c[6] as u64) << 48 | (c[7] as u64) << 56
}

inline fn cc_st64(p: u8[:], i: i64, x: u64) {
    let c = p[i..i + 8];
    c[0] = x as! u8; c[1] = (x >> 8) as! u8; c[2] = (x >> 16) as! u8; c[3] = (x >> 24) as! u8;
    c[4] = (x >> 32) as! u8; c[5] = (x >> 40) as! u8; c[6] = (x >> 48) as! u8; c[7] = (x >> 56) as! u8;
}

// The accumulator h and the key r in three limbs of 44, 44 and 42 bits
// (poly1305-donna-64), so that each limb product is one 64x64 -> 128-bit
// multiply and a block takes nine of them; s is the second half of the
// key.
struct Poly1305 { r: u64[3], h: u64[3], s: u64[2], buf: u8[16], used: i64 }

let POLY_M44: u64 = 0xfffffffffff;
let POLY_M42: u64 = 0x3ffffffffff;

fn poly1305_init(key: const u8[:]) -> Poly1305 {
    assert(key.len == 32);
    var st = Poly1305 { r: [0; 3], h: [0; 3], s: [0; 2], buf: [0; 16], used: 0 };
    // r is clamped (RFC 8439 §2.5) as it is split into limbs.
    let t0 = cc_ld64(key, 0);
    let t1 = cc_ld64(key, 8);
    st.r[0] = t0 & 0xffc0fffffff;
    st.r[1] = ((t0 >> 44) | (t1 << 20)) & 0xfffffc0ffff;
    st.r[2] = (t1 >> 24) & 0x00ffffffc0f;
    st.s[0] = cc_ld64(key, 16);
    st.s[1] = cc_ld64(key, 24);
    return st;
}

// a + b as 128-bit numbers, each a (high, low) pair.
inline fn poly_add128(ah: u64, al: u64, bh: u64, bl: u64) -> u64, u64 {
    let l, c = cpu::add_carry(al, bl, 0);
    return ah + bh + c, l;
}

// The 128-bit h_i r_j sum of one limb of the product.
inline fn poly_dot3(a0: u64, b0: u64, a1: u64, b1: u64, a2: u64, b2: u64) -> u64, u64 {
    let h0, l0 = cpu::mul_wide(a0, b0);
    let h1, l1 = cpu::mul_wide(a1, b1);
    let h2, l2 = cpu::mul_wide(a2, b2);
    let h01, l01 = poly_add128(h0, l0, h1, l1);
    return poly_add128(h01, l01, h2, l2);
}

// h = (h + m + hibit 2^128) r mod 2^130 - 5 for each whole 16-byte block of
// m: the limbs stay in locals across the blocks. r's limbs times 5 * 4
// fold the parts of the product past 2^130 back in (2^130 = 5 mod p, and
// the limbs above 2^128 are 2 bits short of 44).
fn poly1305_blocks(st: Poly1305&, m: const u8[:], hibit: u64) {
    let r0 = st.r[0]; let r1 = st.r[1]; let r2 = st.r[2];
    let s1 = r1 * 20; let s2 = r2 * 20;
    var h0 = st.h[0]; var h1 = st.h[1]; var h2 = st.h[2];
    var off = 0;
    while m.len - off >= 16 {
        let t0 = cc_ld64(m, off);
        let t1 = cc_ld64(m, off + 8);
        h0 += t0 & POLY_M44;
        h1 += ((t0 >> 44) | (t1 << 20)) & POLY_M44;
        h2 += ((t1 >> 24) & POLY_M42) | hibit;
        let d0h, d0l = poly_dot3(h0, r0, h1, s2, h2, s1);
        var d1h, d1l = poly_dot3(h0, r1, h1, r0, h2, s2);
        var d2h, d2l = poly_dot3(h0, r2, h1, r1, h2, r0);
        // Carry through the limbs; d0 >> 44 is below 2^54, so one add each.
        var c = (d0l >> 44) | (d0h << 20);
        h0 = d0l & POLY_M44;
        d1h, d1l = poly_add128(d1h, d1l, 0, c);
        c = (d1l >> 44) | (d1h << 20);
        h1 = d1l & POLY_M44;
        d2h, d2l = poly_add128(d2h, d2l, 0, c);
        c = (d2l >> 42) | (d2h << 22);
        h2 = d2l & POLY_M42;
        h0 += c * 5;
        c = h0 >> 44;
        h0 &= POLY_M44;
        h1 += c;
        off += 16;
    }
    st.h[0] = h0; st.h[1] = h1; st.h[2] = h2;
}

fn poly1305_update(st: Poly1305&, data: const u8[:]) {
    var i = 0;
    if st.used > 0 {
        let n = ::min(16 - st.used, data.len);
        for k in n { st.buf[st.used + k] = data[k]; }
        st.used += n;
        i = n;
        if st.used < 16 { return; }
        let blk = st.buf;
        poly1305_blocks(st, blk, 1 << 40);
        st.used = 0;
    }
    let whole = (data.len - i) / 16 * 16;
    poly1305_blocks(st, data[i..i + whole], 1 << 40);
    i += whole;
    for k in data.len - i { st.buf[k] = data[i + k]; }
    st.used = data.len - i;
}

fn poly1305_final(st: Poly1305&) -> u8[16] {
    if st.used > 0 {
        // The last partial block gets a 1 byte after it, and no 2^128.
        var last: u8[16] = [0; 16];
        for k in st.used { last[k] = st.buf[k]; }
        last[st.used] = 1;
        poly1305_blocks(st, last, 0);
    }
    var h0 = st.h[0]; var h1 = st.h[1]; var h2 = st.h[2];
    // Carry all the way, twice round, so that h < 2^130.
    var c = h1 >> 44; h1 &= POLY_M44;
    h2 += c; c = h2 >> 42; h2 &= POLY_M42;
    h0 += c * 5; c = h0 >> 44; h0 &= POLY_M44;
    h1 += c; c = h1 >> 44; h1 &= POLY_M44;
    h2 += c; c = h2 >> 42; h2 &= POLY_M42;
    h0 += c * 5; c = h0 >> 44; h0 &= POLY_M44;
    h1 += c;
    // g = h + 5 - 2^130; keep it when it did not go negative (h >= p).
    var g0 = h0 + 5; c = g0 >> 44; g0 &= POLY_M44;
    var g1 = h1 + c; c = g1 >> 44; g1 &= POLY_M44;
    let g2 = h2 + c - (1 << 42);
    let keep_g = (g2 >> 63) - 1;
    h0 = (h0 & ~keep_g) | (g0 & keep_g);
    h1 = (h1 & ~keep_g) | (g1 & keep_g);
    h2 = (h2 & ~keep_g) | (g2 & POLY_M42 & keep_g);
    // h + s mod 2^128.
    let t0 = st.s[0];
    let t1 = st.s[1];
    h0 += t0 & POLY_M44; c = h0 >> 44; h0 &= POLY_M44;
    h1 += (((t0 >> 44) | (t1 << 20)) & POLY_M44) + c; c = h1 >> 44; h1 &= POLY_M44;
    h2 += ((t1 >> 24) & POLY_M42) + c; h2 &= POLY_M42;
    var out: u8[16] = [0; 16];
    cc_st64(out, 0, h0 | (h1 << 44));
    cc_st64(out, 8, (h1 >> 20) | (h2 << 24));
    return out;
}

// The one-shot MAC; a key must authenticate only one message.
fn poly1305(key: const u8[:], msg: const u8[:]) -> u8[16] {
    var st = poly1305_init(key);
    poly1305_update(st, msg);
    return poly1305_final(st);
}

fn aead_mac(otk: const u8[:], aad: const u8[:], ct: const u8[:]) -> u8[16] {
    var st = poly1305_init(otk);
    let zeros: u8[16] = [0; 16];
    poly1305_update(st, aad);
    poly1305_update(st, zeros[..(16 - aad.len % 16) % 16]);
    poly1305_update(st, ct);
    poly1305_update(st, zeros[..(16 - ct.len % 16) % 16]);
    var lens: u8[16] = [0; 16];
    for k in 8 {
        lens[k] = (aad.len >> (8 * k)) as! u8;
        lens[8 + k] = (ct.len >> (8 * k)) as! u8;
    }
    poly1305_update(st, lens);
    return poly1305_final(st);
}

// ChaCha20-Poly1305 (RFC 8439 §2.8): encrypts data in place, returns the
// tag. 32-byte key, 12-byte nonce that must never repeat under the key.
// Data longer than CHACHA20_POLY1305_MAX aborts, as in Go.
fn chacha20_poly1305_encrypt(key: const u8[:], nonce: const u8[:], aad: const u8[:], data: u8[:]) -> u8[16] {
    assert(data.len <= CHACHA20_POLY1305_MAX);
    assert(key.len == 32 && nonce.len == 12);
    var tag: u8[16] = [0; 16];
    if cpu::chacha20_poly1305(key, nonce, aad, data, tag, false) { return tag; }
    let otk = chacha20_block(key, 0, nonce);
    chacha20_xor(key, 1, nonce, data);
    return aead_mac(otk[..32], aad, data);
}

// Checks the tag in constant time, then decrypts in place; false, with
// data zeroed, on a mismatch (a tag of another length never matches) or
// for data longer than CHACHA20_POLY1305_MAX. With the one-call kernel
// the data is decrypted as it is hashed, before the check: a mismatch
// zeroes it then as well, so unchecked plaintext never reaches the
// caller.
fn chacha20_poly1305_decrypt(key: const u8[:], nonce: const u8[:], aad: const u8[:], data: u8[:],
                             tag: const u8[:]) -> bool {
    if key.len != 32 || nonce.len != 12 || data.len > CHACHA20_POLY1305_MAX {
        for &x in data { x = 0; }
        return false;
    }
    var got: u8[16] = [0; 16];
    if cpu::chacha20_poly1305(key, nonce, aad, data, got, true) {
        if tag.len != 16 || ct_eq_bytes(got, tag) == 0 {
            for &x in data { x = 0; }
            return false;
        }
        return true;
    }
    let otk = chacha20_block(key, 0, nonce);
    let want = aead_mac(otk[..32], aad, data);
    if tag.len != 16 || ct_eq_bytes(want, tag) == 0 {
        for &x in data { x = 0; }
        return false;
    }
    chacha20_xor(key, 1, nonce, data);
    return true;
}

// One-shot forms: ciphertext followed by the tag, and back.
fn chacha20_poly1305_seal(key: const u8[:], nonce: const u8[:], aad: const u8[:],
                          plaintext: const u8[:]) -> u8[>..] {
    assert(plaintext.len <= CHACHA20_POLY1305_MAX);
    var out: u8[>..] = [];
    out.append(plaintext);
    let tag = chacha20_poly1305_encrypt(key, nonce, aad, out);
    out.append(tag);
    return out;
}

fn chacha20_poly1305_open(key: const u8[:], nonce: const u8[:], aad: const u8[:],
                          sealed: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    if sealed.len < 16 || sealed.len - 16 > CHACHA20_POLY1305_MAX { return out, false; }
    let n = sealed.len - 16;
    out.append(sealed[..n]);
    let ok = chacha20_poly1305_decrypt(key, nonce, aad, out, sealed[n..]);
    if !ok { out.clear(); }
    return out, ok;
}

// HChaCha20 (draft-irtf-cfrg-xchacha §2.2): a 32-byte subkey from the key
// and a 16-byte nonce: the ChaCha20 rounds without the final addition,
// words 0-3 and 12-15.
fn hchacha20(key: const u8[:], nonce: const u8[:]) -> u8[32] {
    assert(key.len == 32 && nonce.len == 16);
    var x: u32[16] = [0; 16];
    x[0] = 0x61707865; x[1] = 0x3320646e; x[2] = 0x79622d32; x[3] = 0x6b206574;
    for i in 8 { x[4 + i] = le32_at(key, 4 * i); }
    for i in 4 { x[12 + i] = le32_at(nonce, 4 * i); }
    chacha_rounds(x);
    var out: u8[32] = [0; 32];
    for i in 4 {
        for k in 4 {
            out[4 * i + k] = (x[i] >> (8 * k)) as! u8;
            out[16 + 4 * i + k] = (x[12 + i] >> (8 * k)) as! u8;
        }
    }
    return out;
}

// XChaCha20's subkey and 12-byte nonce for a 24-byte nonce.
fn xchacha_keys(key: const u8[:], nonce: const u8[:]) -> u8[32], u8[12] {
    assert(nonce.len == 24);
    let sub = hchacha20(key, nonce[..16]);
    var n12: u8[12] = [0; 12];
    for i in 8 { n12[4 + i] = nonce[16 + i]; }
    return sub, n12;
}

// XChaCha20: ChaCha20 with a 24-byte nonce, long enough to choose at
// random.
fn xchacha20_xor(key: const u8[:], counter: u32, nonce: const u8[:], data: u8[:]) {
    let sub, n12 = xchacha_keys(key, nonce);
    chacha20_xor(sub, counter, n12, data);
}

// XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha §2.3, Go's
// chacha20poly1305.NewX): ChaCha20-Poly1305 under the HChaCha20 subkey.
fn xchacha20_poly1305_encrypt(key: const u8[:], nonce: const u8[:], aad: const u8[:], data: u8[:]) -> u8[16] {
    let sub, n12 = xchacha_keys(key, nonce);
    return chacha20_poly1305_encrypt(sub, n12, aad, data);
}

fn xchacha20_poly1305_decrypt(key: const u8[:], nonce: const u8[:], aad: const u8[:], data: u8[:],
                              tag: const u8[:]) -> bool {
    if key.len != 32 || nonce.len != 24 {
        for &x in data { x = 0; }
        return false;
    }
    let sub, n12 = xchacha_keys(key, nonce);
    return chacha20_poly1305_decrypt(sub, n12, aad, data, tag);
}

fn xchacha20_poly1305_seal(key: const u8[:], nonce: const u8[:], aad: const u8[:],
                           plaintext: const u8[:]) -> u8[>..] {
    let sub, n12 = xchacha_keys(key, nonce);
    return chacha20_poly1305_seal(sub, n12, aad, plaintext);
}

fn xchacha20_poly1305_open(key: const u8[:], nonce: const u8[:], aad: const u8[:],
                           sealed: const u8[:]) -> u8[>..], bool {
    if key.len != 32 || nonce.len != 24 { var none: u8[>..] = []; return none, false; }
    let sub, n12 = xchacha_keys(key, nonce);
    return chacha20_poly1305_open(sub, n12, aad, sealed);
}

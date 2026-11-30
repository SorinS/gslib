// bignum.gcm: AES-GCM (NIST SP 800-38D), the AEAD of TLS 1.3, constant
// time.
//
// GHASH multiplies in GF(2^128) without tables: carry-less products come
// from ordinary integer multiplies with the operands spread into 4-bit
// lanes ("holes"), as in BearSSL's ghash_ctmul64, so the time does not
// depend on the hash key or the data. Four blocks at a time share one
// reduction, against the precomputed powers H to H^4. Where the CPU has
// AES and carry-less multiply instructions, cpu::gcm_blocks (a C kernel)
// encrypts and hashes the bulk in one pass instead (gcm_bulk).

namespace bignum;

import std;
import crypto.bignum.ct;
import crypto.bignum.aes;
import crypto.bignum.cpu;

// The hash key's first four powers H, H^2, H^3, H^4, each as the six
// operands its products take (see ghash_acc); or, with the CPU's
// carry-less multiply (hw), the first eight as the three operands of
// ghash_hw_acc.
struct AesGcm { aes: Aes, hp: u64[24], hw: bool }

// The low 64 bits of the carry-less product x * y. Each lane keeps every
// fourth bit, so the carries of a lane's sums land in the holes and are
// masked off; the only sum that would reach the next lane's bit falls
// past bit 63.
inline fn bmul64(x: u64, y: u64) -> u64 {
    let m0: u64 = 0x1111111111111111;
    let m1: u64 = 0x2222222222222222;
    let m2: u64 = 0x4444444444444444;
    let m3: u64 = 0x8888888888888888;
    let x0 = x & m0; let x1 = x & m1; let x2 = x & m2; let x3 = x & m3;
    let y0 = y & m0; let y1 = y & m1; let y2 = y & m2; let y3 = y & m3;
    let z0 = (x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1);
    let z1 = (x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2);
    let z2 = (x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3);
    let z3 = (x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0);
    return (z0 & m0) | (z1 & m1) | (z2 & m2) | (z3 & m3);
}

// The bits of v in the opposite order (one rbit on arm64: clang knows the
// pattern).
fn rev64(v: u64) -> u64 {
    var x = v;
    x = ((x & 0x5555555555555555) << 1) | ((x >> 1) & 0x5555555555555555);
    x = ((x & 0x3333333333333333) << 2) | ((x >> 2) & 0x3333333333333333);
    x = ((x & 0x0f0f0f0f0f0f0f0f) << 4) | ((x >> 4) & 0x0f0f0f0f0f0f0f0f);
    x = ((x & 0x00ff00ff00ff00ff) << 8) | ((x >> 8) & 0x00ff00ff00ff00ff);
    x = ((x & 0x0000ffff0000ffff) << 16) | ((x >> 16) & 0x0000ffff0000ffff);
    return (x << 32) | (x >> 32);
}

fn be64(p: const u8[:]) -> u64 {
    var r: u64 = 0;
    for i in 8 { r = (r << 8) | p[i]; }
    return r;
}

fn put_be64(p: u8[:], x: u64) {
    for i in 8 { p[i] = (x >> (56 - 8 * i)) as! u8; }
}

// The 8 bytes of p from i, big-endian: one load and a byte reversal.
inline fn gcm_ld_be64(p: const u8[:], i: i64) -> u64 { byte_swap(aes_ld64(p, i)) }

// Power p of H (0 for H itself) is hp[6 p..6 p + 6]: its halves h0 (low)
// and h1, h0 ^ h1 for Karatsuba, and the same three bit-reversed.
fn ghash_set_power(hp: u64[24]&, p: i64, h1: u64, h0: u64) {
    let o = 6 * p;
    let h = hp[o..o + 6];
    h[0] = h0; h[1] = h1; h[2] = h0 ^ h1;
    h[3] = rev64(h0); h[4] = rev64(h1); h[5] = h[3] ^ h[4];
}

// z += (a1:a0) * H^(p+1), unreduced: the six products of Karatsuba over
// the 64-bit halves, the high halves of each from the bit-reversed
// operands. All of it is linear, so the products of several blocks add up
// before the one reduction they share.
inline fn ghash_acc(z: u64[6]&, a1: u64, a0: u64, hp: const u64[:], p: i64) {
    let o = 6 * p;
    let h = hp[o..o + 6];
    let a0r = rev64(a0);
    let a1r = rev64(a1);
    z[0] ^= bmul64(a0, h[0]);
    z[1] ^= bmul64(a1, h[1]);
    z[2] ^= bmul64(a0 ^ a1, h[2]);
    z[3] ^= bmul64(a0r, h[3]);
    z[4] ^= bmul64(a1r, h[4]);
    z[5] ^= bmul64(a0r ^ a1r, h[5]);
}

// The 256-bit product in z, reduced: GCM's bit order reflects the
// operands, so the product is shifted by one and then reduced by
// x^128 = x^7 + x^2 + x + 1.
inline fn ghash_reduce(z: const u64[6]&) -> u64, u64 {
    let z0 = z[0];
    let z1 = z[1];
    let z2 = z[2] ^ z0 ^ z1;
    let z0h = rev64(z[3]) >> 1;
    let z1h = rev64(z[4]) >> 1;
    let z2h = rev64(z[5] ^ z[3] ^ z[4]) >> 1;
    var v0 = z0;
    var v1 = z0h ^ z2;
    var v2 = z1 ^ z2h;
    var v3 = z1h;
    v3 = (v3 << 1) | (v2 >> 63);
    v2 = (v2 << 1) | (v1 >> 63);
    v1 = (v1 << 1) | (v0 >> 63);
    v0 = v0 << 1;
    v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7);
    v1 ^= (v0 << 63) ^ (v0 << 62) ^ (v0 << 57);
    v3 ^= v1 ^ (v1 >> 1) ^ (v1 >> 2) ^ (v1 >> 7);
    v2 ^= (v1 << 63) ^ (v1 << 62) ^ (v1 << 57);
    return v3, v2;
}

// y = y * H^(p+1) in GF(2^128), GCM's bit order. y1:y0 is the block read
// big-endian.
fn ghash_mul(y1: u64&, y0: u64&, hp: const u64[:], p: i64) {
    var z: u64[6] = [0; 6];
    ghash_acc(z, y1, y0, hp, p);
    let r1, r0 = ghash_reduce(z);
    y1 = r1;
    y0 = r0;
}

// Folds data into the GHASH state, zero-padded to whole blocks. Four
// blocks share a reduction: y = ((((y + b0) H + b1) H + b2) H + b3) H is
// (y + b0) H^4 + b1 H^3 + b2 H^2 + b3 H (Horner's rule undone, as in
// aggregated reduction; Gueron and Kounavis, the Intel CLMUL white paper).
fn ghash_update(y1: u64&, y0: u64&, hp: const u64[:], data: const u8[:]) {
    var off = 0;
    var z: u64[6] = [0; 6];
    while data.len - off >= 64 {
        let d = data[off..off + 64];
        for i in 6 { z[i] = 0; }
        ghash_acc(z, y1 ^ gcm_ld_be64(d, 0), y0 ^ gcm_ld_be64(d, 8), hp, 3);
        ghash_acc(z, gcm_ld_be64(d, 16), gcm_ld_be64(d, 24), hp, 2);
        ghash_acc(z, gcm_ld_be64(d, 32), gcm_ld_be64(d, 40), hp, 1);
        ghash_acc(z, gcm_ld_be64(d, 48), gcm_ld_be64(d, 56), hp, 0);
        let r1, r0 = ghash_reduce(z);
        y1 = r1;
        y0 = r0;
        off += 64;
    }
    var blk: u8[16] = [0; 16];
    while off < data.len {
        let n = ::min(16, data.len - off);
        for i in 16 { blk[i] = if i < n { data[off + i] } else { 0 }; }
        y1 ^= gcm_ld_be64(blk, 0);
        y0 ^= gcm_ld_be64(blk, 8);
        ghash_mul(y1, y0, hp, 0);
        off += n;
    }
}

// GHASH on the CPU's carry-less multiply (cpu::clmul: PMULL, PCLMULQDQ).
// Power p of H (0 for H) is hp[3 p..3 p + 3]: its halves h0 (low) and h1
// and h0 ^ h1, the operands of Karatsuba's three products.
fn ghash_hw_set_power(hp: u64[24]&, p: i64, h1: u64, h0: u64) {
    hp[3 * p] = h0;
    hp[3 * p + 1] = h1;
    hp[3 * p + 2] = h0 ^ h1;
}

// z += (a1:a0) * H^(p+1), unreduced: Karatsuba's three products, in the
// accumulators of the low (l), high (h) and middle (m) ones.
inline fn ghash_hw_acc(z: u64[6]&, a1: u64, a0: u64, hp: const u64[:], p: i64) {
    let o = 3 * p;
    let lh, ll = cpu::clmul(a0, hp[o]);
    let hh, hl = cpu::clmul(a1, hp[o + 1]);
    let mh, ml = cpu::clmul(a0 ^ a1, hp[o + 2]);
    z[0] ^= ll; z[1] ^= lh;
    z[2] ^= hl; z[3] ^= hh;
    z[4] ^= ml; z[5] ^= mh;
}

// The 256-bit product from z's three, reduced as ghash_reduce does: the
// products are of the operands as integers, so GCM's reflected bit order
// costs a shift by one before the reduction.
inline fn ghash_hw_reduce(z: const u64[6]&) -> u64, u64 {
    let m0 = z[4] ^ z[0] ^ z[2];
    let m1 = z[5] ^ z[1] ^ z[3];
    var v0 = z[0];
    var v1 = z[1] ^ m0;
    var v2 = z[2] ^ m1;
    var v3 = z[3];
    v3 = (v3 << 1) | (v2 >> 63);
    v2 = (v2 << 1) | (v1 >> 63);
    v1 = (v1 << 1) | (v0 >> 63);
    v0 = v0 << 1;
    v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7);
    v1 ^= (v0 << 63) ^ (v0 << 62) ^ (v0 << 57);
    v3 ^= v1 ^ (v1 >> 1) ^ (v1 >> 2) ^ (v1 >> 7);
    v2 ^= (v1 << 63) ^ (v1 << 62) ^ (v1 << 57);
    return v3, v2;
}

fn ghash_hw_mul(y1: u64&, y0: u64&, hp: const u64[:]) {
    var z: u64[6] = [0; 6];
    ghash_hw_acc(z, y1, y0, hp, 0);
    let r1, r0 = ghash_hw_reduce(z);
    y1 = r1;
    y0 = r0;
}

// ghash_update eight blocks to a reduction, against H^8 to H.
fn ghash_hw_update(y1: u64&, y0: u64&, hp: const u64[:], data: const u8[:]) {
    var off = 0;
    var z: u64[6] = [0; 6];
    var a1 = y1;
    var a0 = y0;
    while data.len - off >= 128 {
        let d = data[off..off + 128];
        for i in 6 { z[i] = 0; }
        ghash_hw_acc(z, a1 ^ gcm_ld_be64(d, 0), a0 ^ gcm_ld_be64(d, 8), hp, 7);
        for b in 1..8 { ghash_hw_acc(z, gcm_ld_be64(d, 16 * b), gcm_ld_be64(d, 16 * b + 8), hp, 7 - b); }
        let r1, r0 = ghash_hw_reduce(z);
        a1 = r1;
        a0 = r0;
        off += 128;
    }
    var blk: u8[16] = [0; 16];
    while off < data.len {
        let n = ::min(16, data.len - off);
        for i in 16 { blk[i] = if i < n { data[off + i] } else { 0 }; }
        a1 ^= gcm_ld_be64(blk, 0);
        a0 ^= gcm_ld_be64(blk, 8);
        ghash_hw_mul(a1, a0, hp);
        off += n;
    }
    y1 = a1;
    y0 = a0;
}

fn gcm_init(key: const u8[:]) -> AesGcm {
    let a = aes_init(key);
    let zero: u8[16] = [0; 16];
    let h = aes_encrypt_block(a, zero);
    var g = AesGcm { aes: a, hp: [0; 24], hw: cpu::hardware_clmul() && !aes_soft_only };
    let h1 = be64(h[..8]);
    let h0 = be64(h[8..]);
    if g.hw {
        ghash_hw_set_power(g.hp, 0, h1, h0);
        var y1 = h1;
        var y0 = h0;
        for p in 1..8 {
            ghash_hw_mul(y1, y0, g.hp);
            ghash_hw_set_power(g.hp, p, y1, y0);
        }
        return g;
    }
    ghash_set_power(g.hp, 0, h1, h0);
    var y1 = h1;
    var y0 = h0;
    for p in 1..4 {
        ghash_mul(y1, y0, g.hp, 0);
        ghash_set_power(g.hp, p, y1, y0);
    }
    return g;
}

// y = y * H and the GHASH of data, by the code g was set up for.
fn gcm_mul_h(g: const AesGcm&, y1: u64&, y0: u64&) {
    if g.hw { ghash_hw_mul(y1, y0, g.hp); } else { ghash_mul(y1, y0, g.hp, 0); }
}

fn gcm_ghash(g: const AesGcm&, y1: u64&, y0: u64&, data: const u8[:]) {
    if g.hw { ghash_hw_update(y1, y0, g.hp, data); } else { ghash_update(y1, y0, g.hp, data); }
}

// The pre-counter block J0: the nonce with a 32-bit 1 for the usual 12
// bytes, else the GHASH of the nonce and its length.
fn gcm_j0(g: const AesGcm&, nonce: const u8[:]) -> u8[16] {
    var j0: u8[16] = [0; 16];
    if nonce.len == 12 {
        for i in 12 { j0[i] = nonce[i]; }
        j0[15] = 1;
        return j0;
    }
    var y1: u64 = 0;
    var y0: u64 = 0;
    gcm_ghash(g, y1, y0, nonce);
    y0 ^= (nonce.len as u64) * 8;
    gcm_mul_h(g, y1, y0);
    put_be64(j0[..8], y1);
    put_be64(j0[8..], y0);
    return j0;
}

// The tag from the GHASH state y1:y0 over aad and the ciphertext, their
// lengths and pre-counter block j0.
fn gcm_finish(g: const AesGcm&, j0: const u8[:], y1: u64, y0: u64, aad_len: i64, ct_len: i64) -> u8[16] {
    var h1 = y1 ^ (aad_len as u64) * 8;
    var h0 = y0 ^ (ct_len as u64) * 8;
    gcm_mul_h(g, h1, h0);
    var s: u8[16] = [0; 16];
    put_be64(s[..8], h1);
    put_be64(s[8..], h0);
    let ek = aes_encrypt_block(g.aes, j0);
    for i in 16 { s[i] ^= ek[i]; }
    return s;
}

// The tag over aad and ciphertext ct for pre-counter block j0.
fn gcm_tag(g: const AesGcm&, j0: const u8[:], aad: const u8[:], ct: const u8[:]) -> u8[16] {
    var y1: u64 = 0;
    var y0: u64 = 0;
    gcm_ghash(g, y1, y0, aad);
    gcm_ghash(g, y1, y0, ct);
    return gcm_finish(g, j0, y1, y0, aad.len, ct.len);
}

// The largest GCM plaintext, (2^32 - 2) * 16 bytes (SP 800-38D §5.2.1.1):
// more and the 32-bit counter would come back to J0, whose block masks
// the tag, and then repeat.
let GCM_MAX: i64 = 68719476704;

// Whether a GCM message of n bytes is within GCM_MAX: what every entry
// point below checks.
fn gcm_fits(n: i64) -> bool { n >= 0 && n <= GCM_MAX }

// The bulk of data in one pass where the CPU has AES and carry-less
// multiply instructions: cpu::gcm_blocks (a C kernel) encrypts or decrypts
// every whole block of data in place from counter block cb and folds the
// ciphertext into y1:y0, cb and y1:y0 then standing after them. Returns
// how much it did: 0 without the kernel (TinyCC, the bitsliced AES, the
// table-free GHASH), the callers then doing all of it.
fn gcm_bulk(g: const AesGcm&, cb: u8[16]&, y1: u64&, y0: u64&, data: u8[:], decrypt: bool) -> i64 {
    if !g.hw || !g.aes.hw { return 0; }
    var y: u64[2] = [y0, y1];
    let n = cpu::gcm_blocks(g.aes.ek, g.aes.rounds, cb, g.hp, y, data, decrypt);
    y0 = y[0];
    y1 = y[1];
    return n;
}

// Encrypts data in place and returns the 16-byte tag. A nonce must never
// repeat under one key; 12 bytes is the standard size. Data longer than
// GCM_MAX aborts, as in Go.
fn gcm_encrypt(g: const AesGcm&, nonce: const u8[:], aad: const u8[:], data: u8[:]) -> u8[16] {
    assert(nonce.len > 0 && gcm_fits(data.len));
    let j0 = gcm_j0(g, nonce);
    var cb = j0;
    ctr_increment(cb, true);
    var y1: u64 = 0;
    var y0: u64 = 0;
    gcm_ghash(g, y1, y0, aad);
    let done = gcm_bulk(g, cb, y1, y0, data, false);
    aes_ctr_xor(g.aes, cb, data[done..], true);
    gcm_ghash(g, y1, y0, data[done..]);
    return gcm_finish(g, j0, y1, y0, aad.len, data.len);
}

// Checks the tag, then decrypts data in place; returns false, with data
// zeroed, when the tag does not match (a tag of another length never
// does), data is longer than GCM_MAX or the nonce is empty. The
// comparison is constant time. With the one-pass kernel the bulk is
// decrypted as it is hashed, before the check: a mismatch zeroes it then
// as well, so unchecked plaintext never reaches the caller.
fn gcm_decrypt(g: const AesGcm&, nonce: const u8[:], aad: const u8[:], data: u8[:],
               tag: const u8[:]) -> bool {
    if nonce.len == 0 || !gcm_fits(data.len) {
        ct_zeroize(data);
        return false;
    }
    let j0 = gcm_j0(g, nonce);
    if g.hw && g.aes.hw {
        var cb = j0;
        ctr_increment(cb, true);
        var y1: u64 = 0;
        var y0: u64 = 0;
        gcm_ghash(g, y1, y0, aad);
        let done = gcm_bulk(g, cb, y1, y0, data, true);
        gcm_ghash(g, y1, y0, data[done..]);
        let want = gcm_finish(g, j0, y1, y0, aad.len, data.len);
        if tag.len != 16 || ct_eq_bytes(want, tag) == 0 {
            ct_zeroize(data);
            return false;
        }
        aes_ctr_xor(g.aes, cb, data[done..], true);
        return true;
    }
    let want = gcm_tag(g, j0, aad, data);
    if tag.len != 16 || ct_eq_bytes(want, tag) == 0 {
        ct_zeroize(data);
        return false;
    }
    var cb = j0;
    ctr_increment(cb, true);
    aes_ctr_xor(g.aes, cb, data, true);
    return true;
}

// Wipes AES round keys and GHASH subkey powers from an AesGcm context.
fn gcm_zeroize(g: AesGcm&) {
    aes_zeroize(g.aes);
    ct_zeroize_u64(g.hp[..]);
    g.hw = false;
}

// One-shot forms: ciphertext followed by the tag, and back.
fn aes_gcm_seal(key: const u8[:], nonce: const u8[:], aad: const u8[:],
                plaintext: const u8[:]) -> u8[>..] {
    assert(gcm_fits(plaintext.len));
    let g = gcm_init(key);
    var out: u8[>..] = [];
    out.append(plaintext);
    let tag = gcm_encrypt(g, nonce, aad, out);
    out.append(tag);
    return out;
}

fn aes_gcm_open(key: const u8[:], nonce: const u8[:], aad: const u8[:],
                sealed: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    if key.len != 16 && key.len != 24 && key.len != 32 { return out, false; }
    if nonce.len == 0 || sealed.len < 16 || !gcm_fits(sealed.len - 16) { return out, false; }
    let g = gcm_init(key);
    let n = sealed.len - 16;
    out.append(sealed[..n]);
    let ok = gcm_decrypt(g, nonce, aad, out, sealed[n..]);
    if !ok { out.clear(); }
    return out, ok;
}

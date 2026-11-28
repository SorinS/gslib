// bignum.modes: the block cipher modes of SP 800-38A over any block
// cipher here (AES, DES, triple DES, and the legacy ciphers that add
// themselves): CBC, CFB, OFB and CTR, as Go's crypto/cipher has them,
// XTS (IEEE 1619) for 16-byte blocks as Go's x/crypto/xts has it, and
// PKCS #7 padding for CBC.
//
// Each mode works in place on the whole message, from an IV of one block.
// CBC takes whole blocks only; CFB (with full-block segments, CFB-128 for
// AES), OFB and CTR take any length. A cipher joins by giving overloads of
// cipher_block_len, cipher_encrypt and cipher_decrypt for its key type,
// as AES, DES and triple DES do below. None of this branches on the data;
// pkcs7_unpad checks the padding in constant time, but a CBC decryption
// that reports bad padding is still a padding oracle, so authenticate the
// ciphertext before decrypting it.

namespace bignum;

import std;
import crypto.bignum.ct;
import crypto.bignum.aes;
import crypto.bignum.des;
import crypto.bignum.cpu;

fn cipher_block_len(k: const Aes&) -> i64 { 16 }
fn cipher_encrypt(k: const Aes&, b: const u8[:]) -> u8[16] { aes_encrypt_block(k, b) }
fn cipher_decrypt(k: const Aes&, b: const u8[:]) -> u8[16] { aes_decrypt_block(k, b) }

fn cipher_block_len(k: const Des&) -> i64 { 8 }
fn cipher_encrypt(k: const Des&, b: const u8[:]) -> u8[8] { des_encrypt_block(k, b) }
fn cipher_decrypt(k: const Des&, b: const u8[:]) -> u8[8] { des_decrypt_block(k, b) }

fn cipher_block_len(k: const Des3&) -> i64 { 8 }
fn cipher_encrypt(k: const Des3&, b: const u8[:]) -> u8[8] { des3_encrypt_block(k, b) }
fn cipher_decrypt(k: const Des3&, b: const u8[:]) -> u8[8] { des3_decrypt_block(k, b) }

fn mode_check<K>(k: const K&, iv: const u8[:]) -> i64 {
    let bs = cipher_block_len(k);
    assert(iv.len == bs);
    return bs;
}

// CBC: each block is XORed with the previous ciphertext (the IV first),
// then encrypted. data.len must be a multiple of the block length.
fn cbc_encrypt_impl<K>(k: const K&, iv: const u8[:], data: u8[:]) {
    let bs = mode_check(k, iv);
    assert(data.len % bs == 0);
    var x: u8[16] = [0; 16];
    for i in bs { x[i] = iv[i]; }
    var off = 0;
    while off < data.len {
        for i in bs { x[i] ^= data[off + i]; }
        let e = cipher_encrypt(k, x[..bs]);
        for i in bs { data[off + i] = e[i]; x[i] = e[i]; }
        off += bs;
    }
}

fn cbc_encrypt<K>(k: const K&, iv: const u8[:], data: u8[:]) { cbc_encrypt_impl(k, iv, data); }

fn cbc_decrypt_impl<K>(k: const K&, iv: const u8[:], data: u8[:]) {
    let bs = mode_check(k, iv);
    assert(data.len % bs == 0);
    var prev: u8[16] = [0; 16];
    var c: u8[16] = [0; 16];
    for i in bs { prev[i] = iv[i]; }
    var off = 0;
    while off < data.len {
        for i in bs { c[i] = data[off + i]; }
        let d = cipher_decrypt(k, c[..bs]);
        for i in bs { data[off + i] = d[i] ^ prev[i]; prev[i] = c[i]; }
        off += bs;
    }
}

fn cbc_decrypt<K>(k: const K&, iv: const u8[:], data: u8[:]) { cbc_decrypt_impl(k, iv, data); }

// CFB with segments of a whole block: the keystream is the encryption of
// the previous ciphertext block (the IV first). A short last block takes
// as much keystream as it needs.
fn cfb_crypt_impl<K>(k: const K&, iv: const u8[:], data: u8[:], decrypt: bool) {
    let bs = mode_check(k, iv);
    var x: u8[16] = [0; 16];
    for i in bs { x[i] = iv[i]; }
    var off = 0;
    while off < data.len {
        let ks = cipher_encrypt(k, x[..bs]);
        let n = ::min(bs, data.len - off);
        for i in n {
            let c = if decrypt { data[off + i] } else { data[off + i] ^ ks[i] };
            data[off + i] ^= ks[i];
            x[i] = c;
        }
        off += n;
    }
}

fn cfb_crypt<K>(k: const K&, iv: const u8[:], data: u8[:], decrypt: bool) { cfb_crypt_impl(k, iv, data, decrypt); }
fn cfb_encrypt<K>(k: const K&, iv: const u8[:], data: u8[:]) { cfb_crypt_impl(k, iv, data, false); }
fn cfb_decrypt<K>(k: const K&, iv: const u8[:], data: u8[:]) { cfb_crypt_impl(k, iv, data, true); }

// OFB: the keystream is the IV encrypted again and again. Encryption and
// decryption are the same.
fn ofb_xor_impl<K>(k: const K&, iv: const u8[:], data: u8[:]) {
    let bs = mode_check(k, iv);
    var x: u8[16] = [0; 16];
    for i in bs { x[i] = iv[i]; }
    var off = 0;
    while off < data.len {
        let ks = cipher_encrypt(k, x[..bs]);
        let n = ::min(bs, data.len - off);
        for i in bs { x[i] = ks[i]; }
        for i in n { data[off + i] ^= ks[i]; }
        off += n;
    }
}

fn ofb_xor<K>(k: const K&, iv: const u8[:], data: u8[:]) { ofb_xor_impl(k, iv, data); }

// CTR: the keystream is the encryption of the IV, then of the IV plus one,
// and so on, the whole block counted as one big-endian number. For AES,
// aes_ctr gives the same bytes faster.
fn ctr_xor_impl<K>(k: const K&, iv: const u8[:], data: u8[:]) {
    let bs = mode_check(k, iv);
    var x: u8[16] = [0; 16];
    for i in bs { x[i] = iv[i]; }
    var off = 0;
    while off < data.len {
        let ks = cipher_encrypt(k, x[..bs]);
        let n = ::min(bs, data.len - off);
        for i in n { data[off + i] ^= ks[i]; }
        var carry: u32 = 1;
        var i = bs;
        while i > 0 {
            i--;
            let t = x[i] + carry;
            x[i] = t as! u8;
            carry = t >> 8;
        }
        off += n;
    }
}

fn ctr_xor<K>(k: const K&, iv: const u8[:], data: u8[:]) { ctr_xor_impl(k, iv, data); }

// XTS (IEEE 1619, SP 800-38E) for a 16-byte block cipher: k1 encrypts
// the data and k2 the tweak, which starts as the sector number in 16
// little-endian bytes and is multiplied by x in GF(2^128) each block.
// Whole blocks only, as in Go (no ciphertext stealing).
fn xts_crypt_impl<K>(k1: const K&, k2: const K&, sector: u64, data: u8[:], decrypt: bool) {
    assert(cipher_block_len(k1) == 16 && data.len % 16 == 0);
    var t: u8[16] = [0; 16];
    for i in 8 { t[i] = (sector >> (8 * i)) as! u8; }
    var tw = cipher_encrypt(k2, t);
    var off = 0;
    var x: u8[16] = [0; 16];
    while off < data.len {
        for i in 16 { x[i] = data[off + i] ^ tw[i]; }
        let e = if decrypt { cipher_decrypt(k1, x) } else { cipher_encrypt(k1, x) };
        for i in 16 { data[off + i] = e[i] ^ tw[i]; }
        var carry: u8 = 0;
        for i in 16 {
            let c = tw[i] >> 7;
            tw[i] = (tw[i] << 1) | carry;
            carry = c;
        }
        tw[0] ^= 0x87 & (0 - carry);
        off += 16;
    }
}

fn xts_encrypt<K>(k1: const K&, k2: const K&, sector: u64, data: u8[:]) { xts_crypt_impl(k1, k2, sector, data, false); }
fn xts_decrypt<K>(k1: const K&, k2: const K&, sector: u64, data: u8[:]) { xts_crypt_impl(k1, k2, sector, data, true); }

// AES's own forms of the modes, which the entry points above call for an
// Aes key (a concrete overload is chosen over a generic one that matches
// as well): the same bytes, faster. The chained
// value stays in two little-endian words, and what can run four blocks to
// a pass does (CBC decryption, CTR, XTS); CBC encryption, CFB and OFB
// need each block's output before the next one starts, so they run a pass
// per block.
fn cbc_encrypt_impl(k: const Aes&, iv: const u8[:], data: u8[:]) {
    assert(iv.len == 16 && data.len % 16 == 0);
    if k.hw { aes_hw_cbc_encrypt(k, iv, data); return; }
    var x0 = aes_ld64(iv, 0);
    var x1 = aes_ld64(iv, 8);
    var off = 0;
    while off < data.len {
        let e0, e1 = aes_encrypt_words(k, x0 ^ aes_ld64(data, off), x1 ^ aes_ld64(data, off + 8));
        aes_st64(data, off, e0);
        aes_st64(data, off + 8, e1);
        x0 = e0;
        x1 = e1;
        off += 16;
    }
}

fn cbc_decrypt_impl(k: const Aes&, iv: const u8[:], data: u8[:]) {
    assert(iv.len == 16 && data.len % 16 == 0);
    if k.hw { aes_hw_cbc_decrypt(k, iv, data); return; }
    var p0 = aes_ld64(iv, 0);
    var p1 = aes_ld64(iv, 8);
    var c: u64[8] = [0; 8];
    var off = 0;
    while off < data.len {
        let n = ::min(4, (data.len - off) / 16);
        let d = data[off..off + 16 * n];
        // The ciphertext is kept: each block's is the next one's mask.
        for b in n {
            c[b] = aes_ld64(d, 16 * b);
            c[4 + b] = aes_ld64(d, 16 * b + 8);
        }
        aes_decrypt_n(k, d, n);
        for b in n {
            aes_st64(d, 16 * b, aes_ld64(d, 16 * b) ^ p0);
            aes_st64(d, 16 * b + 8, aes_ld64(d, 16 * b + 8) ^ p1);
            p0 = c[b];
            p1 = c[4 + b];
        }
        off += 16 * n;
    }
}

fn cfb_crypt_impl(k: const Aes&, iv: const u8[:], data: u8[:], decrypt: bool) {
    assert(iv.len == 16);
    if k.hw {
        if decrypt { aes_hw_cfb_decrypt(k, iv, data); } else { aes_hw_cfb_encrypt(k, iv, data); }
        return;
    }
    var x0 = aes_ld64(iv, 0);
    var x1 = aes_ld64(iv, 8);
    var off = 0;
    while off + 16 <= data.len {
        let e0, e1 = aes_encrypt_words(k, x0, x1);
        let d0 = aes_ld64(data, off);
        let d1 = aes_ld64(data, off + 8);
        aes_st64(data, off, d0 ^ e0);
        aes_st64(data, off + 8, d1 ^ e1);
        // The next input is the ciphertext block, whichever way this runs.
        x0 = if decrypt { d0 } else { d0 ^ e0 };
        x1 = if decrypt { d1 } else { d1 ^ e1 };
        off += 16;
    }
    if off < data.len {
        let e0, e1 = aes_encrypt_words(k, x0, x1);
        var ks: u8[16] = [0; 16];
        aes_st64(ks, 0, e0);
        aes_st64(ks, 8, e1);
        for i in data.len - off { data[off + i] ^= ks[i]; }
    }
}

fn ofb_xor_impl(k: const Aes&, iv: const u8[:], data: u8[:]) {
    assert(iv.len == 16);
    if k.hw { aes_hw_ofb_xor(k, iv, data); return; }
    var x0 = aes_ld64(iv, 0);
    var x1 = aes_ld64(iv, 8);
    var off = 0;
    while off < data.len {
        let e0, e1 = aes_encrypt_words(k, x0, x1);
        x0 = e0;
        x1 = e1;
        if off + 16 <= data.len {
            aes_st64(data, off, aes_ld64(data, off) ^ e0);
            aes_st64(data, off + 8, aes_ld64(data, off + 8) ^ e1);
        } else {
            var ks: u8[16] = [0; 16];
            aes_st64(ks, 0, e0);
            aes_st64(ks, 8, e1);
            for i in data.len - off { data[off + i] ^= ks[i]; }
        }
        off += 16;
    }
}

fn ctr_xor_impl(k: const Aes&, iv: const u8[:], data: u8[:]) { aes_ctr(k, iv, data); }

// XTS four blocks to a pass: the four tweaks (little-endian words, times x
// in GF(2^128) from one to the next) are made first.
fn xts_crypt_impl(k1: const Aes&, k2: const Aes&, sector: u64, data: u8[:], decrypt: bool) {
    assert(data.len % 16 == 0);
    if k1.hw { aes_hw_xts(k1, k2, sector, data, decrypt); return; }
    var t0, t1 = aes_encrypt_words(k2, sector, 0);
    var tw: u64[8] = [0; 8];
    var q: u64[8] = [0; 8];
    var off = 0;
    while off < data.len {
        let n = ::min(4, (data.len - off) / 16);
        let d = data[off..off + 16 * n];
        for b in n {
            tw[b] = t0;
            tw[4 + b] = t1;
            q[b] = aes_ld64(d, 16 * b) ^ t0;
            q[4 + b] = aes_ld64(d, 16 * b + 8) ^ t1;
            let carry = t1 >> 63;
            t1 = (t1 << 1) | (t0 >> 63);
            t0 = (t0 << 1) ^ (0x87 & (0 - carry));
        }
        aes_bitslice(q);
        if decrypt { aes_decrypt4(k1, q); } else { aes_encrypt4(k1, q); }
        aes_unbitslice(q);
        for b in n {
            aes_st64(d, 16 * b, q[b] ^ tw[b]);
            aes_st64(d, 16 * b + 8, q[4 + b] ^ tw[4 + b]);
        }
        off += 16 * n;
    }
}

// The modes on the CPU's AES instructions (aes.goose's aes_hw_*), for keys
// that aes_init gave them. CBC decryption, CFB decryption and XTS run
// eight blocks to a pass, a short last pass on a copy padded to eight.
//
// CBC encryption, CFB encryption and OFB are chains: each block's input
// needs the block before. Their speed is the latency of the chain, so
// nothing else stays on it, and the XOR between two blocks' rounds goes
// where the CPU's instruction does it for free (std's
// hardware_aes_key_first). On x86, AESENCLAST XORs its key in last: the
// next block's input after round key 0 (c ^ k0, and ^ p for CBC) is the
// last round with that folded into its key, kl ^ k0 (^ p). On arm64, AESE
// XORs its key in first: a block carries y, its last round without the
// key, to the next, whose first round takes y ^ m (m those same keys and
// plaintext) as AESE(y, m). Each mode is written out for 10, 12 and 14
// rounds, so that no branch on the key size breaks the chain either; m and
// the folded keys come from k (lk) or a variable carried from the pass
// before, where clang cannot regroup their XORs with the chain's.
fn aes_hw_cbc_encrypt(k: const Aes&, iv: const u8[:], data: u8[:]) {
    let kf = cpu::hardware_aes_key_first();
    if k.rounds == 10 { if kf { aes_hw_cbc_encrypt_r(k, iv, data, 10, true); } else { aes_hw_cbc_encrypt_r(k, iv, data, 10, false); } }
    else if k.rounds == 12 { if kf { aes_hw_cbc_encrypt_r(k, iv, data, 12, true); } else { aes_hw_cbc_encrypt_r(k, iv, data, 12, false); } }
    else if kf { aes_hw_cbc_encrypt_r(k, iv, data, 14, true); } else { aes_hw_cbc_encrypt_r(k, iv, data, 14, false); }
}

inline fn aes_hw_cbc_encrypt_r(k: const Aes&, iv: const u8[:], data: u8[:], rounds: i64, key_first: bool) {
    let rk = k.ek;
    let kl = rk[rounds];
    let k0 = rk[0];
    let lk = k.lk;
    let zero: u64[2] = [0, 0];
    let nb = data.len / 16;
    if nb == 0 { return; }
    if key_first {
        // c = y ^ kl, so the IV is y = iv ^ kl; m = p ^ kl ^ k0.
        var y = aes_x128(aes_ld128(iv, 0), kl);
        var m = aes_x128(lk, aes_ld128(data, 0));
        for i in nb {
            y = cpu::aes_enc_last(aes_hw_middle(rk, rounds, aes_x128(y, m)), zero);
            if i + 1 < nb { m = aes_x128(lk, aes_ld128(data, 16 * i + 16)); }
            aes_st128(data, 16 * i, aes_x128(y, kl));
        }
    } else {
        // x = c ^ q for q = p' ^ k0 of the next block.
        var x = aes_x128(aes_x128(aes_ld128(data, 0), aes_ld128(iv, 0)), k0);
        for i in nb {
            let s = aes_hw_middle(rk, rounds, x);
            let q = if i + 1 < nb { aes_x128(aes_ld128(data, 16 * i + 16), k0) } else { k0 };
            x = cpu::aes_enc_last(s, aes_x128(kl, q));
            aes_st128(data, 16 * i, aes_x128(x, q));
        }
    }
}

fn aes_hw_cfb_encrypt(k: const Aes&, iv: const u8[:], data: u8[:]) {
    let kf = cpu::hardware_aes_key_first();
    if k.rounds == 10 { if kf { aes_hw_cfb_encrypt_r(k, iv, data, 10, true); } else { aes_hw_cfb_encrypt_r(k, iv, data, 10, false); } }
    else if k.rounds == 12 { if kf { aes_hw_cfb_encrypt_r(k, iv, data, 12, true); } else { aes_hw_cfb_encrypt_r(k, iv, data, 12, false); } }
    else if kf { aes_hw_cfb_encrypt_r(k, iv, data, 14, true); } else { aes_hw_cfb_encrypt_r(k, iv, data, 14, false); }
}

// c = p ^ E(c before), and the next input is c ^ k0.
inline fn aes_hw_cfb_encrypt_r(k: const Aes&, iv: const u8[:], data: u8[:], rounds: i64, key_first: bool) {
    let rk = k.ek;
    let kl = rk[rounds];
    let k0 = rk[0];
    let lk = k.lk;
    let zero: u64[2] = [0, 0];
    var off = 0;
    // The keystream for a short last block.
    var last: u64[2] = [0, 0];
    if key_first {
        // c = y ^ kl ^ p; m = c ^ y ^ k0 carried.
        var y = aes_x128(aes_ld128(iv, 0), kl);
        var m = lk;
        while off + 16 <= data.len {
            y = cpu::aes_enc_last(aes_hw_middle(rk, rounds, aes_x128(y, m)), zero);
            let p = aes_ld128(data, off);
            aes_st128(data, off, aes_x128(aes_x128(y, kl), p));
            m = aes_x128(lk, p);
            off += 16;
        }
        last = aes_x128(cpu::aes_enc_last(aes_hw_middle(rk, rounds, aes_x128(y, m)), zero), kl);
    } else {
        // x = c ^ k0, the last round with key kl ^ k0 ^ p.
        var x = aes_x128(aes_ld128(iv, 0), k0);
        while off + 16 <= data.len {
            let s = aes_hw_middle(rk, rounds, x);
            x = cpu::aes_enc_last(s, aes_x128(lk, aes_ld128(data, off)));
            aes_st128(data, off, aes_x128(x, k0));
            off += 16;
        }
        last = cpu::aes_enc_last(aes_hw_middle(rk, rounds, x), kl);
    }
    if off < data.len {
        var ks: u8[16] = [0; 16];
        aes_st128(ks, 0, last);
        for i in data.len - off { data[off + i] ^= ks[i]; }
    }
}

fn aes_hw_ofb_xor(k: const Aes&, iv: const u8[:], data: u8[:]) {
    let kf = cpu::hardware_aes_key_first();
    if k.rounds == 10 { if kf { aes_hw_ofb_xor_r(k, iv, data, 10, true); } else { aes_hw_ofb_xor_r(k, iv, data, 10, false); } }
    else if k.rounds == 12 { if kf { aes_hw_ofb_xor_r(k, iv, data, 12, true); } else { aes_hw_ofb_xor_r(k, iv, data, 12, false); } }
    else if kf { aes_hw_ofb_xor_r(k, iv, data, 14, true); } else { aes_hw_ofb_xor_r(k, iv, data, 14, false); }
}

// The keystream block is the next one's input: y ^ kl, or x ^ k0.
inline fn aes_hw_ofb_xor_r(k: const Aes&, iv: const u8[:], data: u8[:], rounds: i64, key_first: bool) {
    let rk = k.ek;
    let kl = rk[rounds];
    let k0 = rk[0];
    let lk = k.lk;
    let zero: u64[2] = [0, 0];
    var off = 0;
    var y = aes_x128(aes_ld128(iv, 0), kl);
    var x = aes_x128(aes_ld128(iv, 0), k0);
    while off + 16 <= data.len {
        var ks: u64[2] = [0, 0];
        if key_first {
            y = cpu::aes_enc_last(aes_hw_middle(rk, rounds, aes_x128(y, lk)), zero);
            ks = aes_x128(y, kl);
        } else {
            x = cpu::aes_enc_last(aes_hw_middle(rk, rounds, x), lk);
            ks = aes_x128(x, k0);
        }
        aes_st128(data, off, aes_x128(aes_ld128(data, off), ks));
        off += 16;
    }
    if off < data.len {
        let ks = if key_first { aes_x128(cpu::aes_enc_last(aes_hw_middle(rk, rounds, aes_x128(y, lk)), zero), kl) }
                 else { cpu::aes_enc_last(aes_hw_middle(rk, rounds, x), kl) };
        var t: u8[16] = [0; 16];
        aes_st128(t, 0, ks);
        for i in data.len - off { data[off + i] ^= t[i]; }
    }
}

// Eight blocks of d (128 bytes) decrypted in place, prev the ciphertext
// block before them; returns the last one.
inline fn aes_hw_cbc_decrypt8(rk: const u64[2][15]&, rounds: i64, d: u8[:], prev: u64[2]) -> u64[2] {
    let c0 = aes_ld128(d, 0);
    let c1 = aes_ld128(d, 16);
    let c2 = aes_ld128(d, 32);
    let c3 = aes_ld128(d, 48);
    let c4 = aes_ld128(d, 64);
    let c5 = aes_ld128(d, 80);
    let c6 = aes_ld128(d, 96);
    let c7 = aes_ld128(d, 112);
    var b0 = c0;
    var b1 = c1;
    var b2 = c2;
    var b3 = c3;
    var b4 = c4;
    var b5 = c5;
    var b6 = c6;
    var b7 = c7;
    aes_hw_decrypt8(rk, rounds, b0, b1, b2, b3, b4, b5, b6, b7);
    aes_st128(d, 0, aes_x128(b0, prev));
    aes_st128(d, 16, aes_x128(b1, c0));
    aes_st128(d, 32, aes_x128(b2, c1));
    aes_st128(d, 48, aes_x128(b3, c2));
    aes_st128(d, 64, aes_x128(b4, c3));
    aes_st128(d, 80, aes_x128(b5, c4));
    aes_st128(d, 96, aes_x128(b6, c5));
    aes_st128(d, 112, aes_x128(b7, c6));
    return c7;
}

fn aes_hw_cbc_decrypt(k: const Aes&, iv: const u8[:], data: u8[:]) {
    let rk = k.dk;
    let rounds = k.rounds;
    var prev = aes_ld128(iv, 0);
    var off = 0;
    while data.len - off >= 128 {
        prev = aes_hw_cbc_decrypt8(rk, rounds, data[off..off + 128], prev);
        off += 128;
    }
    if off < data.len {
        let n = data.len - off;
        var t: u8[128] = [0; 128];
        for i in n { t[i] = data[off + i]; }
        let unused = aes_hw_cbc_decrypt8(rk, rounds, t, prev);
        for i in n { data[off + i] = t[i]; }
    }
}

// Eight blocks of d decrypted in place: the keystream is the encryption
// of the ciphertext before each, prev for the first. Returns the last
// ciphertext block.
inline fn aes_hw_cfb_decrypt8(rk: const u64[2][15]&, rounds: i64, d: u8[:], prev: u64[2]) -> u64[2] {
    var b0 = prev;
    var b1 = aes_ld128(d, 0);
    var b2 = aes_ld128(d, 16);
    var b3 = aes_ld128(d, 32);
    var b4 = aes_ld128(d, 48);
    var b5 = aes_ld128(d, 64);
    var b6 = aes_ld128(d, 80);
    var b7 = aes_ld128(d, 96);
    let last = aes_ld128(d, 112);
    aes_hw_encrypt8(rk, rounds, b0, b1, b2, b3, b4, b5, b6, b7);
    aes_st128(d, 0, aes_x128(aes_ld128(d, 0), b0));
    aes_st128(d, 16, aes_x128(aes_ld128(d, 16), b1));
    aes_st128(d, 32, aes_x128(aes_ld128(d, 32), b2));
    aes_st128(d, 48, aes_x128(aes_ld128(d, 48), b3));
    aes_st128(d, 64, aes_x128(aes_ld128(d, 64), b4));
    aes_st128(d, 80, aes_x128(aes_ld128(d, 80), b5));
    aes_st128(d, 96, aes_x128(aes_ld128(d, 96), b6));
    aes_st128(d, 112, aes_x128(aes_ld128(d, 112), b7));
    return last;
}

fn aes_hw_cfb_decrypt(k: const Aes&, iv: const u8[:], data: u8[:]) {
    let rk = k.ek;
    let rounds = k.rounds;
    var prev = aes_ld128(iv, 0);
    var off = 0;
    while data.len - off >= 128 {
        prev = aes_hw_cfb_decrypt8(rk, rounds, data[off..off + 128], prev);
        off += 128;
    }
    if off < data.len {
        let n = data.len - off;
        var t: u8[128] = [0; 128];
        for i in n { t[i] = data[off + i]; }
        let unused = aes_hw_cfb_decrypt8(rk, rounds, t, prev);
        for i in n { data[off + i] = t[i]; }
    }
}

// Eight blocks of d (128 bytes) through XTS in place, with tweaks tw0..tw7.
inline fn aes_hw_xts8(rk: const u64[2][15]&, rounds: i64, d: u8[:], tw0: u64[2], tw1: u64[2], tw2: u64[2], tw3: u64[2], tw4: u64[2], tw5: u64[2], tw6: u64[2], tw7: u64[2], decrypt: bool) {
    var b0 = aes_x128(aes_ld128(d, 0), tw0);
    var b1 = aes_x128(aes_ld128(d, 16), tw1);
    var b2 = aes_x128(aes_ld128(d, 32), tw2);
    var b3 = aes_x128(aes_ld128(d, 48), tw3);
    var b4 = aes_x128(aes_ld128(d, 64), tw4);
    var b5 = aes_x128(aes_ld128(d, 80), tw5);
    var b6 = aes_x128(aes_ld128(d, 96), tw6);
    var b7 = aes_x128(aes_ld128(d, 112), tw7);
    if decrypt { aes_hw_decrypt8(rk, rounds, b0, b1, b2, b3, b4, b5, b6, b7); } else { aes_hw_encrypt8(rk, rounds, b0, b1, b2, b3, b4, b5, b6, b7); }
    aes_st128(d, 0, aes_x128(b0, tw0));
    aes_st128(d, 16, aes_x128(b1, tw1));
    aes_st128(d, 32, aes_x128(b2, tw2));
    aes_st128(d, 48, aes_x128(b3, tw3));
    aes_st128(d, 64, aes_x128(b4, tw4));
    aes_st128(d, 80, aes_x128(b5, tw5));
    aes_st128(d, 96, aes_x128(b6, tw6));
    aes_st128(d, 112, aes_x128(b7, tw7));
}

// XTS eight blocks to a pass: the tweaks (little-endian words, times x in
// GF(2^128) from one block to the next) made first, a short last pass on
// a copy padded to eight blocks.
fn aes_hw_xts(k1: const Aes&, k2: const Aes&, sector: u64, data: u8[:], decrypt: bool) {
    var t0, t1 = aes_encrypt_words(k2, sector, 0);
    let rk = if decrypt { k1.dk } else { k1.ek };
    let rounds = k1.rounds;
    var off = 0;
    while off < data.len {
        let tw0: u64[2] = [t0, t1];
        xts_double(t0, t1);
        let tw1: u64[2] = [t0, t1];
        xts_double(t0, t1);
        let tw2: u64[2] = [t0, t1];
        xts_double(t0, t1);
        let tw3: u64[2] = [t0, t1];
        xts_double(t0, t1);
        let tw4: u64[2] = [t0, t1];
        xts_double(t0, t1);
        let tw5: u64[2] = [t0, t1];
        xts_double(t0, t1);
        let tw6: u64[2] = [t0, t1];
        xts_double(t0, t1);
        let tw7: u64[2] = [t0, t1];
        xts_double(t0, t1);
        if data.len - off >= 128 {
            aes_hw_xts8(rk, rounds, data[off..off + 128], tw0, tw1, tw2, tw3, tw4, tw5, tw6, tw7, decrypt);
            off += 128;
        } else {
            let n = data.len - off;
            var t: u8[128] = [0; 128];
            for i in n { t[i] = data[off + i]; }
            aes_hw_xts8(rk, rounds, t, tw0, tw1, tw2, tw3, tw4, tw5, tw6, tw7, decrypt);
            for i in n { data[off + i] = t[i]; }
            off = data.len;
        }
    }
}

// t1:t0 times x in GF(2^128), XTS's little-endian order.
inline fn xts_double(t0: u64&, t1: u64&) {
    let carry = t1 >> 63;
    t1 = (t1 << 1) | (t0 >> 63);
    t0 = (t0 << 1) ^ (0x87 & (0 - carry));
}

// PKCS #7 padding (RFC 5652 §6.3): 1 to bs bytes, each holding the count.
fn pkcs7_pad(data: const u8[:], bs: i64 = 16) -> u8[>..] {
    assert(bs >= 1 && bs <= 255);
    let n = bs - data.len % bs;
    var out: u8[>..] = [];
    out.append(data);
    for i in n { out.push(n as! u8); }
    return out;
}

// The data without its padding, and true; or empty and false when the
// length is not a whole number of blocks or the padding is malformed. The
// padding is checked without branching on its bytes.
fn pkcs7_unpad(data: const u8[:], bs: i64 = 16) -> u8[>..], bool {
    var out: u8[>..] = [];
    if bs < 1 || bs > 255 || data.len == 0 || data.len % bs != 0 { return out, false; }
    let n: u32 = data[data.len - 1];
    // 1 <= n <= bs, and each of the last n bytes equals n.
    var good = ct_is_zero_u32(n) ^ 1;
    good = good & (ct_lt_u32(bs as! u32, n) ^ 1);
    for i in bs {
        let b: u32 = data[data.len - 1 - i];
        let inpad = ct_lt_u32(i as! u32, n);       // byte i from the end lies in the padding
        good = good & (ct_eq_u32(b, n) | (inpad ^ 1));
    }
    if good == 0 { return out, false; }
    let keep: i64 = data.len - n;
    out.append(data[..keep]);
    return out, true;
}

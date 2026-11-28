// The CPU-instruction paths (AES rounds, carry-less GHASH, the SHA
// compression functions; cpu::aes_enc, clmul, sha256_blocks and kin) and
// the C kernels (cpu::gcm_blocks, chacha20_blocks, chacha20_poly1305,
// sha256_blocks_avx2 and kin)
// against the software ones on the same inputs: every AES mode, GCM,
// ChaCha20(-Poly1305) and SHA-1/256/384/512 at every length to 300, at
// unaligned offsets, on long random inputs, and streamed in uneven pieces.
// Forged tags must leave decrypted data all zeros. Where the CPU has none of
// the instructions, both sides are the software path and agree trivially;
// the published vectors (aes_vectors, modes_vectors, gcm_vectors,
// hash_vectors) run on both paths themselves.
import std;
import gslib from "../../..";
import gslib.crypto.bignum;
import gslib.crypto.bignum.aes;
import gslib.crypto.bignum.gcm;
import gslib.crypto.bignum.modes;
import gslib.crypto.bignum.sha1;
import gslib.crypto.bignum.sha256;
import gslib.crypto.bignum.sha512;
import gslib.crypto.bignum.chacha20;
import gslib.crypto.bignum.cpu;

var failures = 0;
var checks = 0;

fn check(what: const u8[:], ok: bool) {
    checks++;
    if !ok { failures++; if failures <= 10 { print("FAIL ", what); } }
}

var seed: u64 = 0x2545f4914f6cdd1d;

fn rnd() -> u64 {
    seed ^= seed >> 12;
    seed ^= seed << 25;
    seed ^= seed >> 27;
    return seed * 0x2545f4914f6cdd1d;
}

fn rnd_bytes(n: i64) -> u8[>..] {
    var out: u8[>..] = [];
    for i in n { out.push((rnd() >> 56) as! u8); }
    return out;
}

fn copy(x: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    out.append(x);
    return out;
}

// The lengths: 0 to 300, then long ones around multiples of the
// eight-block pass and of the SHA kernels' 512-byte batches.
fn lengths() -> i64[>..] {
    var out: i64[>..] = [];
    for n in 301 { out.push(n); }
    for n in [511, 512, 513, 960, 1023, 1024, 1025, 1984, 4096 + 15, 65536 + 17] { out.push(n); }
    return out;
}

// Each mode with key a (the instructions, where the CPU has them) and
// key b (the bitsliced code), on the same data at offset `at`.
fn modes_agree(a: const bignum::Aes&, b: const bignum::Aes&, a2: const bignum::Aes&, b2: const bignum::Aes&,
               pt: const u8[:], at: i64) {
    let n = pt.len;
    let iv = rnd_bytes(16);
    for mode in 9 {
        // CBC and XTS take whole blocks only.
        if (mode >= 2 && mode <= 3 || mode >= 7) && n % 16 != 0 { continue; }
        var x: u8[>..] = [];
        var y: u8[>..] = [];
        for i in at { x.push(0); y.push(0); }
        x.append(pt);
        y.append(pt);
        let xs = x[at..at + n];
        let ys = y[at..at + n];
        let sector = rnd();
        if mode == 0 { bignum::aes_ctr(a, iv, xs); bignum::aes_ctr(b, iv, ys); }
        else if mode == 1 {
            var c1: u8[16] = [0; 16];
            var c2: u8[16] = [0; 16];
            for i in 16 { c1[i] = iv[i]; c2[i] = iv[i]; }
            c1[15] = 0xfd; c1[14] = 0xff; c1[13] = 0xff; c1[12] = 0xff;
            c2[15] = 0xfd; c2[14] = 0xff; c2[13] = 0xff; c2[12] = 0xff;
            bignum::aes_ctr_xor(a, c1, xs, true);
            bignum::aes_ctr_xor(b, c2, ys, true);
            check("ctr32 counter", c1 == c2);
        }
        else if mode == 2 { bignum::cbc_encrypt(a, iv, xs); bignum::cbc_encrypt(b, iv, ys); }
        else if mode == 3 { bignum::cbc_decrypt(a, iv, xs); bignum::cbc_decrypt(b, iv, ys); }
        else if mode == 4 { bignum::cfb_encrypt(a, iv, xs); bignum::cfb_encrypt(b, iv, ys); }
        else if mode == 5 { bignum::cfb_decrypt(a, iv, xs); bignum::cfb_decrypt(b, iv, ys); }
        else if mode == 6 { bignum::ofb_xor(a, iv, xs); bignum::ofb_xor(b, iv, ys); }
        else if mode == 7 { bignum::xts_encrypt(a, a2, sector, xs); bignum::xts_encrypt(b, b2, sector, ys); }
        else { bignum::xts_decrypt(a, a2, sector, xs); bignum::xts_decrypt(b, b2, sector, ys); }
        check("mode", x == y);
    }
}

fn aes() {
    for ksize in [16, 24, 32] {
        let key = rnd_bytes(ksize);
        let key2 = rnd_bytes(ksize);
        let hw = cpu::hardware_aes();
        let a = bignum::aes_init_with(key, hw);
        let b = bignum::aes_init_with(key, false);
        let a2 = bignum::aes_init_with(key2, hw);
        let b2 = bignum::aes_init_with(key2, false);
        for i in 200 {
            let blk = rnd_bytes(16);
            check("block", bignum::aes_encrypt_block(a, blk) == bignum::aes_encrypt_block(b, blk));
            check("inverse", bignum::aes_decrypt_block(a, blk) == bignum::aes_decrypt_block(b, blk));
        }
        for n in lengths() { modes_agree(a, b, a2, b2, rnd_bytes(n), n % 8); }
    }
}

fn gcm() {
    for ksize in [16, 24, 32] {
        let key = rnd_bytes(ksize);
        bignum::aes_soft_only = false;
        let g = bignum::gcm_init(key);
        bignum::aes_soft_only = true;
        let s = bignum::gcm_init(key);
        bignum::aes_soft_only = false;
        check("gcm soft", !s.hw && !s.aes.hw);
        for n in lengths() {
            let pt = rnd_bytes(n);
            let aad = rnd_bytes((n * 7) % 300);
            let nonce = rnd_bytes(if n % 7 == 0 { 16 } else { 12 });
            var x = copy(pt);
            var y = copy(pt);
            let tx = bignum::gcm_encrypt(g, nonce, aad, x);
            let ty = bignum::gcm_encrypt(s, nonce, aad, y);
            check("gcm", x == y && tx == ty);
            // A forged tag: the one-pass kernel decrypts before the check,
            // so the refusal must leave nothing but zeros.
            var forged = copy(x);
            var bad_tag = ty;
            bad_tag[n % 16] ^= 1;
            var zeros: u8[>..] = [];
            zeros.resize(n, 0);
            check("gcm forged", !bignum::gcm_decrypt(g, nonce, aad, forged, bad_tag) && forged == zeros);
            check("gcm open", bignum::gcm_decrypt(g, nonce, aad, x, ty) && x == pt);
        }
    }
}

// The ends of the pieces data is hashed in: one piece, or pieces of 1 to
// 97 bytes.
fn cuts(n: i64, pieces: bool) -> i64[>..] {
    var out: i64[>..] = [];
    if !pieces { out.push(n); return out; }
    var off = 0;
    var step = 1;
    while off < n {
        off = ::min(n, off + step);
        out.push(off);
        step = step * 5 % 97 + 1;
    }
    return out;
}

// A hash of data, by `which` (1, 256, 384 or 512), whole or streamed.
fn digest(which: i64, data: const u8[:], pieces: bool) -> u8[>..] {
    var out: u8[>..] = [];
    let ends = cuts(data.len, pieces);
    if which == 1 {
        var s = bignum::sha1_init();
        var off = 0;
        for e in ends { bignum::sha1_update(s, data[off..e]); off = e; }
        out.append(bignum::sha1_final(s));
    } else if which == 256 {
        var s = bignum::sha256_init();
        var off = 0;
        for e in ends { bignum::sha256_update(s, data[off..e]); off = e; }
        out.append(bignum::sha256_final(s));
    } else {
        var s = if which == 384 { bignum::sha384_init() } else { bignum::sha512_init() };
        var off = 0;
        for e in ends { bignum::sha512_update(s, data[off..e]); off = e; }
        out.append(bignum::sha512_final(s));
    }
    return out;
}

fn set_soft(on: bool) {
    bignum::sha1_soft_only = on;
    bignum::sha256_soft_only = on;
    bignum::sha512_soft_only = on;
}

fn sha() {
    for n in lengths() {
        let data = rnd_bytes(n);
        for which in [1, 256, 384, 512] {
            for pieces in [false, true] {
                set_soft(false);
                let x = digest(which, data, pieces);
                set_soft(true);
                let y = digest(which, data, pieces);
                set_soft(false);
                check("sha", x == y);
            }
        }
    }
}

// ChaCha20-Poly1305 through the kernels (cpu::chacha20_poly1305, and
// cpu::chacha20_blocks under chacha20_xor) against a reference built from
// the one-block function and the Goose Poly1305: every length to 300 and
// some past the kernels' batches (256 and 512 bytes), then opened, and
// opened with a forged tag, which must leave only zeros.
fn chacha() {
    for n in lengths() {
        let key = rnd_bytes(32);
        let nonce = rnd_bytes(12);
        let aad = rnd_bytes((n * 5) % 70);
        let pt = rnd_bytes(n);
        var want = copy(pt);
        var off = 0;
        var ctr: u32 = 1;
        while off < n {
            let ks = bignum::chacha20_block(key, ctr, nonce);
            for i in ::min(64, n - off) { want[off + i] ^= ks[i]; }
            off += 64;
            ctr += 1;
        }
        let otk = bignum::chacha20_block(key, 0, nonce);
        let want_tag = bignum::aead_mac(otk[..32], aad, want);
        var x = copy(pt);
        let tag = bignum::chacha20_poly1305_encrypt(key, nonce, aad, x);
        check("chacha20-poly1305", x == want && tag == want_tag);
        var forged = copy(x);
        var bad_tag = tag;
        bad_tag[n % 16] ^= 0x80;
        var zeros: u8[>..] = [];
        zeros.resize(n, 0);
        check("chacha20-poly1305 forged", !bignum::chacha20_poly1305_decrypt(key, nonce, aad, forged, bad_tag) && forged == zeros);
        check("chacha20-poly1305 open", bignum::chacha20_poly1305_decrypt(key, nonce, aad, x, tag) && x == pt);
        var y = copy(pt);
        bignum::chacha20_xor(key, 7, nonce, y);
        var z = copy(pt);
        off = 0;
        ctr = 7;
        while off < n {
            let ks = bignum::chacha20_block(key, ctr, nonce);
            for i in ::min(64, n - off) { z[off + i] ^= ks[i]; }
            off += 64;
            ctr += 1;
        }
        check("chacha20", y == z);
    }
}

fn main() {
    aes();
    gcm();
    sha();
    chacha();
    print("hw paths: ", checks, " checks, ", failures, " failed");
    assert(failures == 0);
}

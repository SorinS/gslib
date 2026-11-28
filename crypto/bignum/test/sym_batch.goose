// The multi-block paths of the symmetric ciphers against their one-block
// forms: AES's four-block passes (CTR, GCM's counter, CBC decryption, XTS)
// and its word-chained modes (CBC encryption, CFB, OFB) against modes
// built here from aes_encrypt_block and aes_decrypt_block (which
// aes_vectors checks against FIPS 197); GHASH's four-block aggregated
// reduction against one block at a time; ChaCha20's four-block NEON
// passes against chacha20_block; and Poly1305 on 64-bit limbs against
// the 26-bit poly1305-donna-32 code it replaced. Every length from 0 to
// 200 (600 for ChaCha20), at unaligned offsets, with counters that wrap
// inside a pass, and streamed in uneven pieces.
import std;
import gslib from "../../..";
import gslib.crypto.bignum;
import gslib.crypto.bignum.aes;
import gslib.crypto.bignum.gcm;
import gslib.crypto.bignum.modes;
import gslib.crypto.bignum.chacha20;

var failures = 0;
var checks = 0;

fn check(what: const u8[:], ok: bool) {
    checks++;
    if !ok { failures++; if failures <= 10 { print("FAIL ", what); } }
}

// A fixed pseudo-random stream (xorshift64*), so that failures repeat.
var seed: u64 = 0x9e3779b97f4a7c15;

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

// n bytes at offset `at` of a larger buffer, so that 8-byte words are
// not aligned.
fn at_offset(src: const u8[:], at: i64) -> u8[>..] {
    var out: u8[>..] = [];
    for i in at { out.push(0xa5); }
    out.append(src);
    for i in 3 { out.push(0x5a); }
    return out;
}

// The reference modes, one block at a time.
fn ref_ctr(k: const bignum::Aes&, cb: u8[:], data: u8[:], low32: bool) {
    var off = 0;
    while off < data.len {
        let ks = bignum::aes_encrypt_block(k, cb);
        let n = ::min(16, data.len - off);
        for i in n { data[off + i] ^= ks[i]; }
        bignum::ctr_increment(cb, low32);
        off += n;
    }
}

fn ref_cbc(k: const bignum::Aes&, iv: const u8[:], data: u8[:], decrypt: bool) {
    var x: u8[16] = [0; 16];
    for i in 16 { x[i] = iv[i]; }
    var off = 0;
    while off < data.len {
        var b: u8[16] = [0; 16];
        for i in 16 { b[i] = data[off + i]; }
        if decrypt {
            let d = bignum::aes_decrypt_block(k, b);
            for i in 16 { data[off + i] = d[i] ^ x[i]; }
            x = b;
        } else {
            for i in 16 { b[i] ^= x[i]; }
            x = bignum::aes_encrypt_block(k, b);
            for i in 16 { data[off + i] = x[i]; }
        }
        off += 16;
    }
}

fn ref_cfb_ofb(k: const bignum::Aes&, iv: const u8[:], data: u8[:], mode: i64) {
    // mode 0: CFB encryption, 1: CFB decryption, 2: OFB.
    var x: u8[16] = [0; 16];
    for i in 16 { x[i] = iv[i]; }
    var off = 0;
    while off < data.len {
        let ks = bignum::aes_encrypt_block(k, x);
        let n = ::min(16, data.len - off);
        for i in n {
            let c = data[off + i];
            data[off + i] ^= ks[i];
            x[i] = if mode == 0 { data[off + i] } else if mode == 1 { c } else { ks[i] };
        }
        off += n;
    }
}

fn ref_xts(k1: const bignum::Aes&, k2: const bignum::Aes&, sector: u64, data: u8[:], decrypt: bool) {
    var t: u8[16] = [0; 16];
    for i in 8 { t[i] = (sector >> (8 * i)) as! u8; }
    var tw = bignum::aes_encrypt_block(k2, t);
    var off = 0;
    while off < data.len {
        var x: u8[16] = [0; 16];
        for i in 16 { x[i] = data[off + i] ^ tw[i]; }
        let e = if decrypt { bignum::aes_decrypt_block(k1, x) } else { bignum::aes_encrypt_block(k1, x) };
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

fn aes_modes() {
    for ksize in [16, 24, 32] {
        let k = bignum::aes_init(rnd_bytes(ksize));
        let k2 = bignum::aes_init(rnd_bytes(ksize));
        for n in 201 {
            let pt = rnd_bytes(n);
            let iv = rnd_bytes(16);
            let at = n % 8;
            // CTR, from aes_ctr and the generic entry point.
            var want = copy(pt);
            var cb: u8[16] = [0; 16];
            for i in 16 { cb[i] = iv[i]; }
            ref_ctr(k, cb, want, false);
            var buf = at_offset(pt, at);
            bignum::aes_ctr(k, iv, buf[at..at + n]);
            check("ctr", buf[at..at + n] == want && buf[..at] == at_offset("", at)[..at]);
            var buf2 = copy(pt);
            bignum::ctr_xor(k, iv, buf2);
            check("ctr_xor", buf2 == want);
            // CFB and OFB.
            for mode in 3 {
                var w = copy(pt);
                ref_cfb_ofb(k, iv, w, mode);
                var b = at_offset(pt, at);
                if mode == 0 { bignum::cfb_encrypt(k, iv, b[at..at + n]); }
                else if mode == 1 { bignum::cfb_decrypt(k, iv, b[at..at + n]); }
                else { bignum::ofb_xor(k, iv, b[at..at + n]); }
                check("cfb/ofb", b[at..at + n] == w);
            }
            // CBC and XTS on whole blocks.
            if n % 16 == 0 {
                for dec in [false, true] {
                    var w = copy(pt);
                    ref_cbc(k, iv, w, dec);
                    var b = at_offset(pt, at);
                    if dec { bignum::cbc_decrypt(k, iv, b[at..at + n]); } else { bignum::cbc_encrypt(k, iv, b[at..at + n]); }
                    check("cbc", b[at..at + n] == w);
                    let sector = rnd();
                    var wx = copy(pt);
                    ref_xts(k, k2, sector, wx, dec);
                    var bx = at_offset(pt, at);
                    if dec { bignum::xts_decrypt(k, k2, sector, bx[at..at + n]); }
                    else { bignum::xts_encrypt(k, k2, sector, bx[at..at + n]); }
                    check("xts", bx[at..at + n] == wx);
                }
            }
        }
        // Counters that wrap inside a four-block pass: the low 32 bits
        // (GCM's inc32, the rest unchanged) and all 128.
        for start in 8 {
            for low32 in [false, true] {
                var cb: u8[16] = [0; 16];
                for i in 16 { cb[i] = 0xff; }
                cb[0] = 0x12;
                cb[15] = (0xff - start) as! u8;
                if !low32 { cb[0] = 0xff; }
                let pt = rnd_bytes(150);
                var want = copy(pt);
                var c1 = cb;
                ref_ctr(k, c1, want, low32);
                var got = copy(pt);
                var c2 = cb;
                bignum::aes_ctr_xor(k, c2, got, low32);
                check("wrap", got == want && c1 == c2);
                // Streamed in uneven pieces, the counter carried over.
                var parts = copy(pt);
                var c3 = cb;
                var off = 0;
                var step = 1;
                while off < parts.len {
                    let end = ::min(parts.len, off + 16 * step);
                    bignum::aes_ctr_xor(k, c3, parts[off..end], low32);
                    off = end;
                    step = step % 6 + 1;
                }
                check("wrap streamed", parts == want && c3 == c1);
            }
        }
        // Four blocks decrypted in one pass, and fewer.
        for nb in 1..5 {
            let ct = rnd_bytes(16 * nb);
            var got = copy(ct);
            bignum::aes_decrypt_n(k, got, nb);
            var ok = true;
            for b in nb {
                if bignum::aes_decrypt_block(k, ct[16 * b..16 * b + 16]) != got[16 * b..16 * b + 16] { ok = false; }
            }
            check("decrypt_n", ok);
        }
    }
}

// GCM against GHASH one block at a time (gcm_vectors checks that against
// the NIST vectors), the counter part against ref_ctr.
fn gcm_ref(g: const bignum::AesGcm&, nonce: const u8[:], aad: const u8[:], data: u8[:]) -> u8[16] {
    let j0 = bignum::gcm_j0(g, nonce);
    var cb = j0;
    bignum::ctr_increment(cb, true);
    ref_ctr(g.aes, cb, data, true);
    var y1: u64 = 0;
    var y0: u64 = 0;
    for part in [aad, data] {
        var off = 0;
        while off < part.len {
            var blk: u8[16] = [0; 16];
            let n = ::min(16, part.len - off);
            for i in n { blk[i] = part[off + i]; }
            y1 ^= bignum::be64(blk[..8]);
            y0 ^= bignum::be64(blk[8..]);
            bignum::gcm_mul_h(g, y1, y0);
            off += n;
        }
    }
    return bignum::gcm_finish(g, j0, y1, y0, aad.len, data.len);
}

fn gcm() {
    for ksize in [16, 32] {
        let g = bignum::gcm_init(rnd_bytes(ksize));
        for n in 201 {
            let aad = rnd_bytes((n * 7) % 97);
            let nonce = rnd_bytes(if n % 5 == 0 { 16 } else { 12 });
            let pt = rnd_bytes(n);
            var want = copy(pt);
            let wtag = gcm_ref(g, nonce, aad, want);
            let at = n % 8;
            var buf = at_offset(pt, at);
            let tag = bignum::gcm_encrypt(g, nonce, aad, buf[at..at + n]);
            check("gcm", buf[at..at + n] == want && tag == wtag);
            check("gcm open", bignum::gcm_decrypt(g, nonce, aad, buf[at..at + n], tag) && buf[at..at + n] == pt);
        }
    }
    // (GCM's inc32 wrapping inside a pass is aes_ctr_xor's with low32, above.)
}

// ChaCha20 against chacha20_block, at every length to 600 (two whole
// four-block passes and the tail), at unaligned offsets, and up to the
// last counter.
fn chacha() {
    let key = rnd_bytes(32);
    let nonce = rnd_bytes(12);
    for n in 601 {
        let ctr: u32 = if n % 3 == 0 { 0 } else { (rnd() >> 40) as! u32 };
        let pt = rnd_bytes(n);
        var want = copy(pt);
        var off = 0;
        var c = ctr;
        while off < n {
            let ks = bignum::chacha20_block(key, c, nonce);
            let m = ::min(64, n - off);
            for i in m { want[off + i] ^= ks[i]; }
            off += m;
            c++;
        }
        let at = n % 8;
        var buf = at_offset(pt, at);
        bignum::chacha20_xor(key, ctr, nonce, buf[at..at + n]);
        check("chacha20", buf[at..at + n] == want);
    }
    // The last blocks before the counter would wrap: a pass whose lanes
    // past the end would wrap is fine, its keystream unused.
    for blocks in 1..9 {
        let ctr = (4294967296 - blocks) as! u32;
        let pt = rnd_bytes(64 * blocks - 5);
        var want = copy(pt);
        for b in blocks {
            let ks = bignum::chacha20_block(key, ctr + (b as! u32), nonce);
            for i in ::min(64, pt.len - 64 * b) { want[64 * b + i] ^= ks[i]; }
        }
        var got = copy(pt);
        bignum::chacha20_xor(key, ctr, nonce, got);
        check("chacha20 last counter", got == want);
    }
}

// poly1305-donna-32, as this library had it: the reference for the
// 64-bit limbs.
fn ref_le32(p: const u8[:], i: i64) -> u32 {
    let b0: u32 = p[i];
    b0 | (p[i + 1] as u32) << 8 | (p[i + 2] as u32) << 16 | (p[i + 3] as u32) << 24
}

fn ref_poly_block(r: const u32[5]&, h: u32[5]&, m: const u8[:], hibit: u32) {
    let mask: u32 = 0x3ffffff;
    let r0: u64 = r[0]; let r1: u64 = r[1]; let r2: u64 = r[2];
    let r3: u64 = r[3]; let r4: u64 = r[4];
    let s1 = r1 * 5; let s2 = r2 * 5; let s3 = r3 * 5; let s4 = r4 * 5;
    let h0: u64 = h[0] + (ref_le32(m, 0) & mask);
    let h1: u64 = h[1] + ((ref_le32(m, 3) >> 2) & mask);
    let h2: u64 = h[2] + ((ref_le32(m, 6) >> 4) & mask);
    let h3: u64 = h[3] + ((ref_le32(m, 9) >> 6) & mask);
    let h4: u64 = h[4] + ((ref_le32(m, 12) >> 8) | hibit);
    let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
    var d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
    var d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
    var d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
    var d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;
    d1 += d0 >> 26;
    d2 += d1 >> 26;
    d3 += d2 >> 26;
    d4 += d3 >> 26;
    var n0 = (d0 & 0x3ffffff) + (d4 >> 26) * 5;
    let n1 = (d1 & 0x3ffffff) + (n0 >> 26);
    n0 = n0 & 0x3ffffff;
    h[0] = n0 as! u32;
    h[1] = n1 as! u32;
    h[2] = (d2 & 0x3ffffff) as! u32;
    h[3] = (d3 & 0x3ffffff) as! u32;
    h[4] = (d4 & 0x3ffffff) as! u32;
}

fn ref_poly1305(key: const u8[:], msg: const u8[:]) -> u8[16] {
    var r: u32[5] = [0; 5];
    r[0] = ref_le32(key, 0) & 0x3ffffff;
    r[1] = (ref_le32(key, 3) >> 2) & 0x3ffff03;
    r[2] = (ref_le32(key, 6) >> 4) & 0x3ffc0ff;
    r[3] = (ref_le32(key, 9) >> 6) & 0x3f03fff;
    r[4] = (ref_le32(key, 12) >> 8) & 0x00fffff;
    var h: u32[5] = [0; 5];
    var off = 0;
    while msg.len - off >= 16 {
        ref_poly_block(r, h, msg[off..off + 16], 1 << 24);
        off += 16;
    }
    if off < msg.len {
        var last: u8[16] = [0; 16];
        for k in msg.len - off { last[k] = msg[off + k]; }
        last[msg.len - off] = 1;
        ref_poly_block(r, h, last, 0);
    }
    let mask: u32 = 0x3ffffff;
    var h0 = h[0]; var h1 = h[1]; var h2 = h[2]; var h3 = h[3]; var h4 = h[4];
    var c = h1 >> 26; h1 &= mask;
    h2 += c; c = h2 >> 26; h2 &= mask;
    h3 += c; c = h3 >> 26; h3 &= mask;
    h4 += c; c = h4 >> 26; h4 &= mask;
    h0 += c * 5; c = h0 >> 26; h0 &= mask;
    h1 += c;
    var g0 = h0 + 5; c = g0 >> 26; g0 &= mask;
    var g1 = h1 + c; c = g1 >> 26; g1 &= mask;
    var g2 = h2 + c; c = g2 >> 26; g2 &= mask;
    var g3 = h3 + c; c = g3 >> 26; g3 &= mask;
    let g4 = h4 + c - (1 << 26);
    let keep_g = (g4 >> 31) - 1;
    h0 = (h0 & ~keep_g) | (g0 & keep_g);
    h1 = (h1 & ~keep_g) | (g1 & keep_g);
    h2 = (h2 & ~keep_g) | (g2 & keep_g);
    h3 = (h3 & ~keep_g) | (g3 & keep_g);
    h4 = (h4 & ~keep_g) | (g4 & mask & keep_g);
    let w0: u64 = h0 | (h1 << 26);
    let w1: u64 = (h1 >> 6) | (h2 << 20);
    let w2: u64 = (h2 >> 12) | (h3 << 14);
    let w3: u64 = (h3 >> 18) | (h4 << 8);
    let ws: u64[4] = [w0 & 0xffffffff, w1 & 0xffffffff, w2 & 0xffffffff, w3 & 0xffffffff];
    var out: u8[16] = [0; 16];
    var f: u64 = 0;
    for i in 4 {
        f = ws[i] + ref_le32(key, 16 + 4 * i) + (f >> 32);
        for k in 4 { out[4 * i + k] = (f >> (8 * k)) as! u8; }
    }
    return out;
}

fn poly() {
    for n in 301 {
        var key = rnd_bytes(32);
        var msg = rnd_bytes(n);
        // Every so often the largest limbs: all-ones key and message, which
        // push h and its carries to their limits.
        if n % 4 == 0 { for &x in key { x = 0xff; } for &x in msg { x = 0xff; } }
        let want = ref_poly1305(key, msg);
        let at = n % 8;
        let buf = at_offset(msg, at);
        check("poly1305", bignum::poly1305(key, buf[at..at + n]) == want);
        // Streamed in uneven pieces.
        var st = bignum::poly1305_init(key);
        var off = 0;
        var step = 1;
        while off < n {
            let end = ::min(n, off + step);
            bignum::poly1305_update(st, msg[off..end]);
            off = end;
            step = step * 3 % 37 + 1;
        }
        check("poly1305 streamed", bignum::poly1305_final(st) == want);
    }
}

fn main() {
    aes_modes();
    gcm();
    chacha();
    poly();
    print("sym batch: ", checks, " checks, ", failures, " failed");
    assert(failures == 0);
}

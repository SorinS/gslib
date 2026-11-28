// MD5, SHA-1, SHA-2, BLAKE2, HMAC and PBKDF2 against vectors/hash_edge.txt
// (hashlib and hmac, made by scripts/hash_edge_vectors.py): every length
// from 0 to 300 bytes and longer ones around groups of four blocks, each
// hashed whole and fed in pieces of 1, 7, 63, 64, 65, 127, 128 and 129
// bytes and of growing sizes, so that the buffered, whole-block and
// padding paths meet at every offset in a block. SHA-256 and SHA-512 are
// also run through each of their compression functions directly (the
// constant and the register rotation counts, one block and four at a
// time), as the dispatcher picks only one of them on a given machine.
// HMAC with keys around the block size; PBKDF2 with 1, 2, 3 and 1000
// iterations and output that ends inside a later block.
import std;
import gslib from "../../..";
import gslib.crypto.bignum;
import gslib.crypto.bignum.hmac;
import gslib.crypto.bignum.kdf;
import gslib.crypto.bignum.sha1;
import gslib.crypto.bignum.sha256;
import gslib.crypto.bignum.sha512;
import gslib.crypto.bignum.md5;
import gslib.crypto.bignum.blake2;

var failures = 0;
var checks = 0;

fn check(what: const u8[:], ok: bool) {
    checks++;
    if !ok { failures++; if failures <= 10 { print("FAIL ", what); } }
}

fn unhex(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    var i = 0;
    while i < s.len {
        let v, ok = parse_int(s[i..i + 2], 16);
        assert(ok);
        out.push(v as! u8);
        i += 2;
    }
    return out;
}

fn num(s: const u8[:]) -> i64 {
    let v, ok = parse_int(s, 10);
    assert(ok);
    return v;
}

fn msg(n: i64) -> u8[>..] {
    var m: u8[>..] = [];
    for i in n { m.push(((i * 131 + 7) % 251) as! u8); }
    return m;
}

fn key(n: i64) -> u8[>..] {
    var k: u8[>..] = [];
    for i in n { k.push(((i * 7 + 3) % 256) as! u8); }
    return k;
}

fn hash_id(name: const u8[:]) -> i64 {
    if name == "md5" { return 128; }
    if name == "sha1" { return 160; }
    if name == "sha224" { return 224; }
    if name == "sha256" { return 256; }
    if name == "sha384" { return 384; }
    if name == "sha512" { return 512; }
    if name == "sha512_224" { return bignum::HASH_SHA512_224; }
    assert(name == "sha512_256");
    return bignum::HASH_SHA512_256;
}

let PIECES: i64[9] = [1, 7, 63, 64, 65, 127, 128, 129, -1];

// m fed to a state in pieces of `size` bytes (growing ones for -1), then
// the digest.
fn pieces(s0, bits: i64, m: const u8[:], size: i64) -> u8[>..] {
    var s = s0;
    var off = 0;
    var step = 1;
    while off < m.len {
        let k = if size > 0 { size } else { step };
        let e = ::min(m.len, off + k);
        bignum::kdf_update(s, m[off..e]);
        off = e;
        step++;
    }
    var out: u8[64] = [0; 64];
    bignum::kdf_final(s, bits, out);
    var r: u8[>..] = [];
    r.append(out[..bignum::hash_len(bits)]);
    return r;
}

fn fresh_md(bits: i64) -> bignum::Sha256 { if bits == 224 { bignum::sha224_init() } else { bignum::sha256_init() } }

fn fresh_512(bits: i64) -> bignum::Sha512 {
    if bits == 384 { return bignum::sha384_init(); }
    if bits == 512 { return bignum::sha512_init(); }
    if bits == bignum::HASH_SHA512_224 { return bignum::sha512_224_init(); }
    return bignum::sha512_256_init();
}

// m with SHA-2's padding: 0x80, zeros, the bit length in `lenbytes` bytes.
fn md_pad(m: const u8[:], bsize: i64, lenbytes: i64) -> u8[>..] {
    var p: u8[>..] = [];
    p.append(m);
    p.push(0x80);
    while p.len % bsize != bsize - lenbytes { p.push(0); }
    let bits = (m.len as u64) * 8;
    for k in lenbytes { p.push(if lenbytes - 1 - k < 8 { (bits >> (8 * (lenbytes - 1 - k))) as! u8 } else { 0 }); }
    return p;
}

// SHA-256 of m through each compression function on its own.
fn sha256_paths(line: const u8[:], m: const u8[:], want: const u8[:]) {
    let p = md_pad(m, 64, 8);
    let iv = bignum::sha256_init().h;
    for path in 3 {
        var st = iv;
        if path == 0 { bignum::sha256_blocks1(st, p, bignum::sha256_rot()); }
        else if path == 1 { bignum::sha256_blocks1(st, p, bignum::SHA256_ROT_MEM); }
        else {
            let n4 = p.len / 256 * 256;
            if n4 > 0 { bignum::sha256_blocks4(st, p[..n4]); }
            bignum::sha256_blocks1(st, p[n4..], bignum::sha256_rot());
        }
        var d: u8[>..] = [];
        for w in 8 {
            for k in 4 { d.push((st[w] >> (24 - 8 * k)) as! u8); }
        }
        check(line, d == want);
    }
}

fn sha512_paths(line: const u8[:], m: const u8[:], want: const u8[:]) {
    let p = md_pad(m, 128, 16);
    let iv = bignum::sha512_init().h;
    for path in 3 {
        var st = iv;
        if path == 0 { bignum::sha512_blocks1(st, p, bignum::sha512_rot()); }
        else if path == 1 { bignum::sha512_blocks1(st, p, bignum::SHA512_ROT_MEM); }
        else {
            let n4 = p.len / 512 * 512;
            if n4 > 0 { bignum::sha512_blocks4(st, p[..n4]); }
            bignum::sha512_blocks1(st, p[n4..], bignum::sha512_rot());
        }
        var d: u8[>..] = [];
        for w in 8 {
            for k in 8 { d.push((st[w] >> (56 - 8 * k)) as! u8); }
        }
        check(line, d == want);
    }
}

fn main() {
    let names: const u8[:][8] = ["md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha512_224", "sha512_256"];
    for line in split(embed_file("vectors/hash_edge.txt"), '\n') {
        let w = words(line);
        if w.len == 0 { continue; }
        if w[0] == "hmac" {
            let bits = hash_id(w[1]);
            check(line, bignum::hmac(bits, key(num(w[2])), msg(num(w[3]))) == unhex(w[4]));
            continue;
        }
        if w[0] == "pbkdf2" {
            let bits = hash_id(w[1]);
            check(line, bignum::pbkdf2(bits, "password", "saltSALTsalt", num(w[2]), num(w[3])) == unhex(w[4]));
            continue;
        }
        let m = msg(num(w[0]));
        for k in 8 {
            let bits = hash_id(names[k]);
            let want = unhex(w[1 + k]);
            check(line, bignum::hash_bits(bits, m) == want);
            for size in PIECES {
                if k == 0 { check(line, pieces(bignum::md5_init(), bits, m, size) == want); }
                else if k == 1 { check(line, pieces(bignum::sha1_init(), bits, m, size) == want); }
                else if k < 4 { check(line, pieces(fresh_md(bits), bits, m, size) == want); }
                else { check(line, pieces(fresh_512(bits), bits, m, size) == want); }
            }
            if k == 3 { sha256_paths(line, m, want); }
            if k == 5 { sha512_paths(line, m, want); }
        }
        let b2b = unhex(w[9]);
        let b2s = unhex(w[10]);
        check(line, bignum::blake2b(m) == b2b);
        check(line, bignum::blake2s(m) == b2s);
        for size in PIECES {
            check(line, pieces(bignum::blake2b_init(), bignum::HASH_BLAKE2B_512, m, size) == b2b);
            check(line, pieces(bignum::blake2s_init(), bignum::HASH_BLAKE2S_256, m, size) == b2s);
        }
    }
    print("hash edges: ", checks, " checks, ", failures, " failed");
    assert(failures == 0);
}

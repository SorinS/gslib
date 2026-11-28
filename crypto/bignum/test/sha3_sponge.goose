// The SHA-3 sponge against vectors/sha3.txt (hashlib, made by
// scripts/sha3_vectors.py): SHA3-224/256/384/512 and SHAKE128/256 of every
// length from 0 to 300 bytes, absorbed whole and in pieces of 1, 7, 8, 9,
// rate - 1, rate and rate + 1 bytes and of growing sizes, so that the
// byte, lane and whole-block paths of sha3_update meet at every offset in
// a lane and in a block; SHAKE output squeezed in the same kinds of pieces,
// over three blocks and more.
import std;
import gslib from "../../..";
import gslib.crypto.bignum;
import gslib.crypto.bignum.sha3;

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

// The sizes to absorb or squeeze in, for a rate: -1 for sizes growing by
// one from 1.
fn piece_sizes(rate: i64) -> i64[8] { [1, 7, 8, 9, rate - 1, rate, rate + 1, -1] }

// s with m absorbed in pieces of `size` bytes (growing ones for -1).
fn absorb(s: bignum::Keccak&, m: const u8[:], size: i64) {
    var off = 0;
    var step = 1;
    while off < m.len {
        let k = if size > 0 { size } else { step };
        let e = ::min(m.len, off + k);
        bignum::sha3_update(s, m[off..e]);
        off = e;
        step++;
    }
}

// n bytes of SHAKE output read in pieces of `size` bytes (growing for -1).
fn squeeze(s: bignum::Keccak&, n: i64, size: i64) -> u8[>..] {
    var out: u8[>..] = [];
    var step = 1;
    while out.len < n {
        var part: u8[>..] = [];
        part.resize(::min(if size > 0 { size } else { step }, n - out.len), 0);
        bignum::shake_read(s, part);
        out.append(part);
        step++;
    }
    return out;
}

fn main() {
    let sha3_bits: i64[4] = [224, 256, 384, 512];
    let shake_bits: i64[2] = [128, 256];
    for line in split(embed_file("vectors/sha3.txt"), '\n') {
        let w = words(line);
        if w.len == 0 { continue; }
        if w[0] == "long" {
            let bits = num(w[1]);
            let m = msg(num(w[2]));
            let n = num(w[3]);
            let want = unhex(w[4]);
            check(line, bignum::shake(bits, m, n) == want);
            for size in piece_sizes(200 - bits / 4) {
                var s = bignum::shake_init(bits);
                bignum::sha3_update(s, m);
                check(line, squeeze(s, n, size) == want);
            }
            continue;
        }
        let m = msg(num(w[0]));
        for k in 4 {
            let bits = sha3_bits[k];
            let want = unhex(w[1 + k]);
            check(line, bignum::sha3(bits, m) == want);
            for size in piece_sizes(200 - 2 * (bits / 8)) {
                var s = bignum::sha3_init(bits);
                absorb(s, m, size);
                check(line, bignum::sha3_final(s) == want);
            }
        }
        for k in 2 {
            let bits = shake_bits[k];
            let want = unhex(w[5 + k]);
            check(line, bignum::shake(bits, m, 64) == want);
            for size in piece_sizes(200 - bits / 4) {
                var s = bignum::shake_init(bits);
                absorb(s, m, size);
                check(line, squeeze(s, 64, size) == want);
            }
        }
    }
    print("sha3 sponge: ", checks, " checks, ", failures, " failed");
    assert(failures == 0);
}

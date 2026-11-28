// AES on the CPU's instructions and on the bitsliced code: aes_init takes
// the instructions where cpu::hardware_aes() says the CPU has them (AES-NI
// on x86-64, the crypto extensions on arm64), and aes_init_with(key, false)
// the bitsliced code whatever the CPU has. Both give the same bytes, in
// constant time; this shows which one a machine gets and how fast each runs
// AES-128-CTR and AES-128-GCM over 16 KiB.
//
//   goose examples/aes_paths.goose
import std;
import os;
import gslib from "../..";
import gslib.crypto.bignum;
import gslib.crypto.bignum.aes;
import gslib.crypto.bignum.gcm;
import gslib.crypto.bignum.cpu;

fn mbps(secs: f64, bytes: i64) -> i64 { (bytes / secs / 1000000.0) as! i64 }

fn main() {
    print("AES instructions: ", cpu::hardware_aes(), ", carry-less multiply: ", cpu::hardware_clmul(),
          ", SHA-256 instructions: ", cpu::hardware_sha256());
    var key: u8[16] = [0; 16];
    for i in 16 { key[i] = (i * 7 + 1) as! u8; }
    let iv: u8[16] = [9; 16];
    var data: u8[>..] = [];
    for i in 16384 { data.push((i * 131 + 7) as! u8); }

    let fast = bignum::aes_init(key);
    let soft = bignum::aes_init_with(key, false);
    var a = data;
    var b = data;
    bignum::aes_ctr(fast, iv, a);
    bignum::aes_ctr(soft, iv, b);
    print("same ciphertext on both paths: ", a == b);

    for which in 2 {
        let k = if which == 0 { fast } else { soft };
        let name = if k.hw { "instructions" } else { "bitsliced" };
        let t0 = clock();
        var n = 0;
        while clock() - t0 < 0.2 { bignum::aes_ctr(k, iv, a); n++; }
        print("aes-128-ctr, ", name, ": ", mbps(clock() - t0, n * a.len), " MB/s");
    }

    let nonce: u8[12] = [3; 12];
    bignum::aes_soft_only = false;
    let g1 = bignum::gcm_init(key);
    bignum::aes_soft_only = true;
    let g2 = bignum::gcm_init(key);
    bignum::aes_soft_only = false;
    for which in 2 {
        let g = if which == 0 { g1 } else { g2 };
        let name = if g.hw { "instructions" } else { "software" };
        let t0 = clock();
        var n = 0;
        var acc: u8 = 0;
        // The tag is used, so that the compiler keeps GHASH.
        while clock() - t0 < 0.2 { let tag = bignum::gcm_encrypt(g, nonce, "", a); acc ^= tag[0]; n++; }
        if acc == 0 && n < 0 { print(""); }
        print("aes-128-gcm, ", name, ": ", mbps(clock() - t0, n * a.len), " MB/s");
    }
}

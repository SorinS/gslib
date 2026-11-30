// Tests for zero-alloc fixed-size SHA-384/512/HMAC/HKDF helpers,
// rsa_public_from_bytes, DSE-proof zeroization, and ChaCha20 AVX2 blocks.
import std;
import gslib from "../../..";
import gslib.crypto.bignum;
import gslib.crypto.bignum.ct;
import gslib.crypto.bignum.aes;
import gslib.crypto.bignum.gcm;
import gslib.crypto.bignum.chacha20;
import gslib.crypto.bignum.sha256;
import gslib.crypto.bignum.sha512;
import gslib.crypto.bignum.hmac;
import gslib.crypto.bignum.rsa;

var failures = 0;
var checks = 0;

fn check(what: const u8[:], ok: bool) {
    checks++;
    if !ok { failures++; if failures <= 10 { print("FAIL ", what); } }
}

fn eq_slice(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in a.len { if a[i] != b[i] { return false; } }
    return true;
}

fn all_zero(a: const u8[:]) -> bool {
    for x in a { if x != 0 { return false; } }
    return true;
}

fn all_zero_u64(a: const u64[:]) -> bool {
    for x in a { if x != 0 { return false; } }
    return true;
}

fn test_zeroize() {
    var b: u8[64] = [0xA5; 64];
    bignum::ct_zeroize(b);
    check("ct_zeroize", all_zero(b));

    var w: u64[8] = [0x0123456789abcdef; 8];
    bignum::ct_zeroize_u64(w);
    check("ct_zeroize_u64", all_zero_u64(w));

    check("ct_barrier_u32", bignum::ct_barrier_u32(0xdeadbeef) == 0xdeadbeef);
    check("ct_barrier_u64", bignum::ct_barrier_u64(0x0123456789abcdef) == 0x0123456789abcdef);
    bignum::ct_scrub_stack();

    let key: u8[32] = [0x42; 32];
    var ak = bignum::aes_init(key);
    bignum::aes_zeroize(ak);
    check("aes_zeroize rounds", ak.rounds == 0);
    check("aes_zeroize sk", all_zero_u64(ak.sk));
    check("aes_zeroize lk", all_zero_u64(ak.lk));

    var gk = bignum::gcm_init(key);
    let nonce: u8[12] = [0x11; 12];
    var msg: u8[48] = [0x55; 48];
    var tag = bignum::gcm_encrypt(gk, nonce, "aad", msg);
    tag[0] ^= 0x01;
    let ok = bignum::gcm_decrypt(gk, nonce, "aad", msg, tag);
    check("gcm_decrypt bad tag", !ok);
    check("gcm_decrypt scrubs", all_zero(msg));
    bignum::gcm_zeroize(gk);
    check("gcm_zeroize hp", all_zero_u64(gk.hp));

    var cc_msg: u8[1024] = [0x33; 1024];
    var cc_tag = bignum::chacha20_poly1305_encrypt(key, nonce, "aad", cc_msg);
    let cc_ok = bignum::chacha20_poly1305_decrypt(key, nonce, "aad", cc_msg, cc_tag);
    check("cc_poly roundtrip", cc_ok && cc_msg[0] == 0x33 && cc_msg[1023] == 0x33);
    cc_tag = bignum::chacha20_poly1305_encrypt(key, nonce, "aad", cc_msg);
    cc_tag[15] ^= 0x80;
    let cc_bad = bignum::chacha20_poly1305_decrypt(key, nonce, "aad", cc_msg, cc_tag);
    check("cc_poly bad tag", !cc_bad);
    check("cc_poly scrubs", all_zero(cc_msg));
}

fn test_sha_hmac_hkdf() {
    let inputs: const u8[:][3] = ["", "abc", "The quick brown fox jumps over the lazy dog"];
    for s in inputs {
        let h384 = bignum::sha384_48(s);
        let h384_ref = bignum::sha384(s);
        check("sha384_48", eq_slice(h384, h384_ref));

        let h512 = bignum::sha512_64(s);
        let h512_ref = bignum::sha512(s);
        check("sha512_64", eq_slice(h512, h512_ref));

        let h512_256 = bignum::sha512_256(s);
        var st = bignum::sha512_256_init();
        bignum::sha512_update(st, s);
        let h512_256_ref = bignum::sha512_final(st);
        check("sha512_256", eq_slice(h512_256, h512_256_ref));
    }

    let short_key = "short-hmac-key";
    let long_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef!";
    let keys: const u8[:][2] = [short_key, long_key];
    for k in keys {
        check("hmac_sha256_32", eq_slice(bignum::hmac_sha256_32(k, "hello"), bignum::hmac_sha256(k, "hello")));
        check("hmac_sha384_48", eq_slice(bignum::hmac_sha384_48(k, "hello"), bignum::hmac_sha384(k, "hello")));
        check("hmac_sha512_64", eq_slice(bignum::hmac_sha512_64(k, "hello"), bignum::hmac_sha512(k, "hello")));
    }

    // HKDF-Extract and HKDF-Expand zero-alloc slice variants against reference.
    var prk256: u8[32] = [0; 32];
    check("hkdf_extract_into 256", bignum::hkdf_extract_into(256, "salt", "ikm", prk256));
    check("hkdf_extract_into 256 eq", eq_slice(prk256, bignum::hkdf_extract(256, "salt", "ikm")));
    check("hkdf_extract_into bad len", !bignum::hkdf_extract_into(256, "salt", "ikm", prk256[..16]));

    var okm256: u8[80] = [0; 80];
    check("hkdf_expand_into 256", bignum::hkdf_expand_into(256, prk256, "tls13 key", okm256));
    check("hkdf_expand_into 256 eq", eq_slice(okm256, bignum::hkdf_expand(256, prk256, "tls13 key", 80)));

    var prk384: u8[48] = [0; 48];
    check("hkdf_extract_into 384 empty salt", bignum::hkdf_extract_into(384, "", "ikm384", prk384));
    check("hkdf_extract_into 384 eq", eq_slice(prk384, bignum::hkdf_extract(384, "", "ikm384")));

    var okm384: u8[96] = [0; 96];
    check("hkdf_expand_into 384", bignum::hkdf_expand_into(384, prk384, "tls13 iv", okm384));
    check("hkdf_expand_into 384 eq", eq_slice(okm384, bignum::hkdf_expand(384, prk384, "tls13 iv", 96)));
}

fn test_rsa_public_from_bytes() {
    let priv_k = bignum::rsa_generate(1024);
    let pub_ref = bignum::rsa_public(priv_k);
    let n_bytes = bignum::to_bytes_be(bignum::big_of(pub_ref.n), 128);
    let e_bytes = bignum::to_bytes_be(bignum::big_of(pub_ref.e), 3);

    let pub_k, ok = bignum::rsa_public_from_bytes(n_bytes, e_bytes);
    check("rsa_public_from_bytes ok", ok);
    let sig, s_ok = bignum::rsa_sign_pkcs1(priv_k, "goose-crypto test", 256);
    check("rsa_sign_pkcs1 ok", s_ok);
    check("rsa_verify_pkcs1", bignum::rsa_verify_pkcs1(pub_k, "goose-crypto test", sig, 256));

    // Reject too-small modulus and even exponent.
    let bad_n: u8[64] = [0xFF; 64];
    let bad_e: u8[1] = [2];
    let _, ok_small = bignum::rsa_public_from_bytes(bad_n, e_bytes);
    let _, ok_even = bignum::rsa_public_from_bytes(n_bytes, bad_e);
    check("rsa_public_from_bytes small", !ok_small);
    check("rsa_public_from_bytes even", !ok_even);
}

fn main() {
    test_zeroize();
    test_sha_hmac_hkdf();
    test_rsa_public_from_bytes();
    print(checks, " checks, ", failures, " failures");
    if failures > 0 { ::exit(1); }
}

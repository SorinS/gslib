// Timing tests of the constant-time code, after dudect (Reparaz, Balasch
// and Verbauwhede, "Dude, is my code constant time?", 2017). Each
// operation runs on one fixed input (class 0) and on random ones (class
// 1), the classes interleaved at random, and Welch's t-test compares the
// two classes' times: over all of them, and over those below the 50th to
// 99th percentile, which keeps a difference in the fast runs from being
// lost in the noise of the slow ones. A |t| above 10 says the classes
// differ (dudect's threshold for a leak). BigInt's modpow runs as a
// control, and must be caught.
//
//	python3 scripts/ct_timing.py [scale]
//
// Built natively at -O2 (the code as shipped); `scale` multiplies the
// number of runs (default 1). Not part of run_tests.py: it takes a minute
// and wants a quiet machine.

import std;
import os;
import math;
import gslib from "../../../..";
import gslib.crypto.bignum;
import gslib.crypto.bignum.ct;
import gslib.crypto.bignum.mont;
import gslib.crypto.bignum.rsa;
import gslib.crypto.bignum.x25519;
import gslib.crypto.bignum.ec;
import gslib.crypto.bignum.ed25519;
import gslib.crypto.bignum.camellia;
import gslib.crypto.bignum.cmac;
import gslib.crypto.bignum.aes;
import gslib.crypto.bignum.gcm;
import gslib.crypto.bignum.chacha20;
import gslib.crypto.bignum.mlkem;
import gslib.crypto.bignum.hmac;
import gslib.crypto.bignum.kdf;

let LIMIT = 10.0;

var failures = 0;

// A test's runs, each its time in nanoseconds times 2 plus its class.
fn sample(s: i64[>..]&, class: u8, ns: i64) { s.push(2 * ns + class); }

// Welch's t for the runs that took `cut` nanoseconds or less.
fn welch(s: const i64[:], cut: i64) -> f64 {
    var n: f64[2] = [0.0, 0.0];
    var sum: f64[2] = [0.0, 0.0];
    for x in s {
        if x / 2 > cut { continue; }
        n[x & 1] += 1.0;
        sum[x & 1] += x / 2;
    }
    if n[0] < 2.0 || n[1] < 2.0 { return 0.0; }
    let m0 = sum[0] / n[0];
    let m1 = sum[1] / n[1];
    var v: f64[2] = [0.0, 0.0];
    for x in s {
        if x / 2 > cut { continue; }
        let d = x / 2 - (if (x & 1) == 0 { m0 } else { m1 });
        v[x & 1] += d * d;
    }
    let se = sqrt(v[0] / (n[0] - 1.0) / n[0] + v[1] / (n[1] - 1.0) / n[1]);
    if se == 0.0 { return 0.0; }
    return (m0 - m1) / se;
}

// The largest |t| over all the times and the percentile crops.
fn max_t(s: const i64[:]) -> f64 {
    var sorted: i64[>..] = [];
    sorted.append(s);
    sort(sorted);
    var worst = abs(welch(s, sorted[sorted.len - 1] / 2));
    for pct in [50, 60, 70, 80, 90, 95, 99] {
        worst = max(worst, abs(welch(s, sorted[sorted.len * pct / 100] / 2)));
    }
    return worst;
}

// Reports a test; a leak is a failure unless one is expected (the control).
// A case's name with the path it ran on.
fn path_name(name: const u8[:], soft: bool) -> u8[>..] {
    var out: u8[>..] = [];
    out.append(name);
    out.append(if soft { " [bitsliced]" } else { " [CPU instructions where present]" });
    return out;
}

fn report(name: const u8[:], s: const i64[:], leaky: bool) {
    let t = max_t(s);
    let leak = t > LIMIT;
    let ok = leak == leaky;
    if !ok { failures++; }
    let verdict = if leak { "differs" } else { "same" };
    print(if ok { "ok    " } else { "FAIL  " }, name, ": max |t| = ", t, " over ", s.len,
          " runs (", verdict, if leaky { ", a leak expected" } else { "" }, ")");
}

fn random_bytes_into(r: rng&, out: u8[:]) {
    for &b in out { b = r.rand_u64() as! u8; }
}

fn random_limbs(r: rng&, out: u32[:]) {
    for &x in out { x = r.rand_u64() as! u32; }
}

fn limbs(n: i64) -> u32[>..] {
    var v: u32[>..] = [];
    v.resize(n, 0);
    return v;
}

// An odd modulus of n limbs with its top bit set.
fn modulus(r: rng&, n: i64) -> u32[>..] {
    var m = limbs(n);
    random_limbs(r, m);
    m[0] = m[0] | 1;
    m[n - 1] = m[n - 1] | 0x80000000;
    return m;
}

fn main() {
    let args = args();
    var scale = 1;
    if args.len > 1 {
        let v, ok = parse_int(args[1]);
        if !ok || v < 1 { print("usage: ct_timing [scale]"); exit(2); }
        scale = v;
    }
    var r = rng { 2024 };

    // mont_modexp: exponent 0 against random ones, 512-bit modulus.
    block {
        let n = 16;
        let m = modulus(r, n);
        let m0i = bignum::mont_m0i(m[0]);
        var r2 = limbs(n);
        bignum::mont_r2(r2, m);
        var x = limbs(n);
        random_limbs(r, x);
        x[n - 1] = x[n - 1] & 0x7fffffff;
        var e = limbs(n);
        var out = limbs(n);
        var s: i64[>..] = [];
        for i in 3000 * scale {
            let c = (r.rand_u64() & 1) as! u8;
            if c == 0 { for &v in e { v = 0; } } else { random_limbs(r, e); }
            let t0 = clock_ns();
            bignum::mont_modexp(out, x, e, m, m0i, r2);
            sample(s, c, clock_ns() - t0);
        }
        report("mont_modexp, exponent 0 or random", s, false);
    }

    // The control: BigInt's modpow, an exponent with one bit set against
    // random ones of the same length. It multiplies for every 1 bit.
    block {
        let m = bignum::big_of(modulus(r, 16));
        var xl = limbs(16);
        random_limbs(r, xl);
        let x = bignum::mod_floor(bignum::big_of(xl), m);
        var s: i64[>..] = [];
        var el = limbs(16);
        for i in 1500 * scale {
            let c = (r.rand_u64() & 1) as! u8;
            if c == 0 { for &v in el { v = 0; } } else { random_limbs(r, el); }
            el[15] = el[15] | 0x80000000;
            let e = bignum::big_of(el);
            let t0 = clock_ns();
            let y = bignum::modpow(x, e, m);
            sample(s, c, clock_ns() - t0);
        }
        report("BigInt modpow (the control)", s, true);
    }

    // ct_mod_inv: 1 against random values, 1024-bit modulus.
    block {
        let n = 32;
        let m = modulus(r, n);
        var a = limbs(n);
        var inv = limbs(n);
        var scratch = limbs(n);
        var s: i64[>..] = [];
        for i in 3000 * scale {
            let c = (r.rand_u64() & 1) as! u8;
            // Both classes do the same work before the timed call (drawing
            // random limbs, then a copy), so what came before can't differ.
            random_limbs(r, scratch);
            scratch[n - 1] = scratch[n - 1] & 0x7fffffff;
            for k in n { a[k] = if c == 0 { if k == 0 { 1 } else { 0 } } else { scratch[k] }; }
            let t0 = clock_ns();
            let ok = bignum::ct_mod_inv(inv, a, m);
            sample(s, c, clock_ns() - t0);
        }
        report("ct_mod_inv, 1 or random", s, false);
    }

    // ct_mod_small, 100 times a run: 0 against random 1024-bit values.
    // Every run's input is made before any is timed, as dudect does. Made
    // between the timed calls, behind a branch on the class, the inputs
    // left the core in a state that differed by class, and the time
    // differed with it: |t| 14 to 160 on an i7-8700, varying as the
    // program's stack layout changed, while the timed code was the same
    // instructions in every build.
    block {
        let runs = 5000 * scale;
        var inputs = limbs(32 * runs);
        var classes: u8[>..] = [];
        for i in runs {
            let c = (r.rand_u64() & 1) as! u8;
            classes.push(c);
            random_limbs(r, inputs[32 * i..32 * i + 32]);
            if c == 0 { for k in 32 { inputs[32 * i + k] = 0; } }
        }
        var s: i64[>..] = [];
        var acc: u32 = 0;
        for i in runs {
            let a = inputs[32 * i..32 * i + 32];
            let t0 = clock_ns();
            for k in 100 { acc = acc ^ bignum::ct_mod_small(a, 1999); }
            sample(s, classes[i], clock_ns() - t0);
        }
        report("ct_mod_small, 0 or random", s, false);
        if acc == 12345 { print(""); }           // keep the work
    }

    // The RSA private-key operation, 1024 bits: one ciphertext against
    // random ones.
    let key = bignum::rsa_generate(1024);
    block {
        let k = bignum::rsa_size(key);
        var fixed: u8[>..] = [];
        fixed.resize(k, 0);
        random_bytes_into(r, fixed);
        fixed[0] = 0;
        var x: u8[>..] = [];
        x.resize(k, 0);
        var s: i64[>..] = [];
        for i in 1000 * scale {
            let c = (r.rand_u64() & 1) as! u8;
            if c == 0 { for j in k { x[j] = fixed[j]; } } else { random_bytes_into(r, x); x[0] = 0; }
            let t0 = clock_ns();
            let y, ok = bignum::rsa_private_op(key, x);
            sample(s, c, clock_ns() - t0);
        }
        report("rsa_private_op, 1024 bits, one input or random", s, false);
    }

    // RSA encryption's x^e mod n: one (secret) padded message against
    // random ones.
    block {
        let k = bignum::rsa_size(key);
        var fixed: u8[>..] = [];
        fixed.resize(k, 0);
        random_bytes_into(r, fixed);
        fixed[0] = 0;
        var x: u8[>..] = [];
        x.resize(k, 0);
        var other: u8[>..] = [];
        other.resize(k, 0);
        var s: i64[>..] = [];
        for i in 3000 * scale {
            let c = (r.rand_u64() & 1) as! u8;
            // Both classes copy their input the same way: random bytes written
            // just before the measurement were read through failed store
            // forwarding (|t| 12 to 15 on the i7-8700 otherwise).
            random_bytes_into(r, other);
            other[0] = 0;
            if c == 0 { for j in k { x[j] = fixed[j]; } } else { for j in k { x[j] = other[j]; } }
            let t0 = clock_ns();
            let y, ok = bignum::rsa_public_op_ct(key, x);
            sample(s, c, clock_ns() - t0);
        }
        report("rsa_public_op_ct, 1024 bits, one input or random", s, false);
    }

    // Loading an RSA key: one key against seven others, 1024 bits each.
    block {
        var keys: bignum::RsaPrivateKey[8] = [key; 8];
        for i in 1..8 { keys[i] = bignum::rsa_generate(1024); }
        var s: i64[>..] = [];
        for i in 1000 * scale {
            let c = (r.rand_u64() & 1) as! u8;
            let which = if c == 0 { 0 } else { 1 + (r.rand_u64() % 7) as! i64 };
            let t0 = clock_ns();
            let k2, ok = bignum::rsa_key_from_limbs(keys[which].n, keys[which].e, keys[which].d, keys[which].p,
                                                    keys[which].q);
            sample(s, c, clock_ns() - t0);
            assert(ok);
        }
        report("rsa_key_from_limbs, one key or seven others", s, false);
    }

    // X25519: one scalar against random ones, on the base point.
    block {
        var fixed: u8[32] = [0; 32];
        random_bytes_into(r, fixed);
        var sk: u8[32] = [0; 32];
        var s: i64[>..] = [];
        for i in 3000 * scale {
            let c = (r.rand_u64() & 1) as! u8;
            if c == 0 { sk = fixed; } else { random_bytes_into(r, sk); }
            let t0 = clock_ns();
            let pk = bignum::x25519_base(sk);
            sample(s, c, clock_ns() - t0);
        }
        report("x25519_base, one scalar or random", s, false);
    }

    // ECDSA on P-256: one private key against random ones, one message.
    block {
        let curve = bignum::p256();
        let fixed, fpub = bignum::ec_keypair(curve);
        var sk: u8[>..] = [];
        sk.append(fixed);
        var s: i64[>..] = [];
        for i in 1500 * scale {
            let c = (r.rand_u64() & 1) as! u8;
            if c == 0 { for j in sk.len { sk[j] = fixed[j]; } } else { random_bytes_into(r, sk); sk[0] = sk[0] & 0x7f; }
            let t0 = clock_ns();
            let sig = bignum::ecdsa_sign(curve, sk, "a message");
            sample(s, c, clock_ns() - t0);
        }
        report("ecdsa_sign P-256, one key or random", s, false);
    }

    // ECDH on P-256 (k p, Jacobian on a = -3 curves): one private key
    // against random ones, one peer.
    block {
        let curve = bignum::p256();
        let fixed, fpub = bignum::ec_keypair(curve);
        let other, peer = bignum::ec_keypair(curve);
        var sk: u8[>..] = [];
        sk.append(fixed);
        var s: i64[>..] = [];
        for i in 1500 * scale {
            let c = (r.rand_u64() & 1) as! u8;
            if c == 0 { for j in sk.len { sk[j] = fixed[j]; } } else { random_bytes_into(r, sk); sk[0] = sk[0] & 0x7f; }
            let t0 = clock_ns();
            let z, ok = bignum::ecdh_shared(curve, sk, peer);
            sample(s, c, clock_ns() - t0);
        }
        report("ecdh_shared P-256, one key or random", s, false);
    }

    // ECDSA and ECDH on P-521 (nine 64-bit limbs, its own reduction):
    // one private key against random ones, the top byte 0 in both, as
    // random keys below n need.
    block {
        let curve = bignum::p521();
        let kp, kpub = bignum::ec_keypair(curve);
        var fixed: u8[>..] = [];
        fixed.append(kp);
        fixed[0] = 0;
        let other, peer = bignum::ec_keypair(curve);
        var sk: u8[>..] = [];
        sk.append(fixed);
        var s: i64[>..] = [];
        var s2: i64[>..] = [];
        for i in 600 * scale {
            let c = (r.rand_u64() & 1) as! u8;
            if c == 0 { for j in sk.len { sk[j] = fixed[j]; } } else { random_bytes_into(r, sk); sk[0] = 0; }
            let t0 = clock_ns();
            let sig = bignum::ecdsa_sign(curve, sk, "a message");
            sample(s, c, clock_ns() - t0);
            let t1 = clock_ns();
            let z, ok = bignum::ecdh_shared(curve, sk, peer);
            sample(s2, c, clock_ns() - t1);
        }
        report("ecdsa_sign P-521, one key or random", s, false);
        report("ecdh_shared P-521, one key or random", s2, false);
    }

    // Ed25519: one seed against random ones, one message.
    block {
        var fixed: u8[32] = [0; 32];
        random_bytes_into(r, fixed);
        var seed: u8[32] = [0; 32];
        var s: i64[>..] = [];
        for i in 2000 * scale {
            let c = (r.rand_u64() & 1) as! u8;
            if c == 0 { seed = fixed; } else { random_bytes_into(r, seed); }
            let t0 = clock_ns();
            let sig = bignum::ed25519_sign(seed, "a message");
            sample(s, c, clock_ns() - t0);
        }
        report("ed25519_sign, one seed or random", s, false);
    }

    // Camellia-128, twenty blocks a run under one key: one plaintext
    // against random ones.
    block {
        var key: u8[16] = [0; 16];
        random_bytes_into(r, key);
        let k = bignum::camellia_init(key);
        var fixed: u8[16] = [0; 16];
        random_bytes_into(r, fixed);
        var blk: u8[16] = [0; 16];
        var acc: u8 = 0;
        var s: i64[>..] = [];
        for i in 3000 * scale {
            let c = (r.rand_u64() & 1) as! u8;
            if c == 0 { blk = fixed; } else { random_bytes_into(r, blk); }
            let t0 = clock_ns();
            for j in 20 { blk = bignum::camellia_encrypt_block(k, blk); }
            sample(s, c, clock_ns() - t0);
            acc ^= blk[0];
        }
        report("camellia-128 encrypt, one block or random", s, false);
        if acc == 1 && failures == 12345 { print(""); }
    }

    // Camellia-256's key schedule and a block: one key against random ones.
    block {
        var fixed: u8[32] = [0; 32];
        random_bytes_into(r, fixed);
        var key: u8[32] = [0; 32];
        let zero: u8[16] = [0; 16];
        var acc: u8 = 0;
        var s: i64[>..] = [];
        for i in 3000 * scale {
            let c = (r.rand_u64() & 1) as! u8;
            if c == 0 { key = fixed; } else { random_bytes_into(r, key); }
            let t0 = clock_ns();
            let k = bignum::camellia_init(key);
            let out = bignum::camellia_decrypt_block(k, zero);
            sample(s, c, clock_ns() - t0);
            acc ^= out[0];
        }
        report("camellia-256 key schedule and decrypt, one key or random", s, false);
        if acc == 1 && failures == 12345 { print(""); }
    }

    // CMAC over Camellia-128 of one 40-byte message: one key against
    // random ones.
    block {
        var fixed: u8[16] = [0; 16];
        random_bytes_into(r, fixed);
        var key: u8[16] = [0; 16];
        var acc: u8 = 0;
        var s: i64[>..] = [];
        for i in 2000 * scale {
            let c = (r.rand_u64() & 1) as! u8;
            if c == 0 { key = fixed; } else { random_bytes_into(r, key); }
            let t0 = clock_ns();
            let k = bignum::camellia_init(key);
            let t = bignum::cmac(k, "a message of forty bytes, give or take..");
            sample(s, c, clock_ns() - t0);
            acc ^= t[0];
        }
        report("cmac camellia-128, one key or random", s, false);
        if acc == 1 && failures == 12345 { print(""); }
    }

    // The AES and GCM cases run on both paths: the CPU's instructions where it
    // has them (cpu::aes_enc, clmul), then the bitsliced code.
    for soft in [false, true] {
        bignum::aes_soft_only = soft;
        // AES-128's key schedule and one block (a single-lane pass of the
        // fixsliced core): one key against random ones.
        block {
            var fixed: u8[16] = [0; 16];
            random_bytes_into(r, fixed);
            var key: u8[16] = [0; 16];
            var other: u8[16] = [0; 16];
            let zero: u8[16] = [0; 16];
            var acc: u8 = 0;
            var s: i64[>..] = [];
            for i in 3000 * scale {
                let c = (r.rand_u64() & 1) as! u8;
                // Both classes copy their key the same way: a random key written
                // byte by byte just before was read through failed store
                // forwarding, which the instructions' short key schedule showed
                // as a difference on the i7-8700 (|t| 12 to 19).
                random_bytes_into(r, other);
                if c == 0 { key = fixed; } else { key = other; }
                let t0 = clock_ns();
                let k = bignum::aes_init(key);
                let out = bignum::aes_encrypt_block(k, zero);
                sample(s, c, clock_ns() - t0);
                acc ^= out[0];
            }
            report(path_name("aes-128 key schedule and encrypt, one key or random", soft), s, false);
            if acc == 1 && failures == 12345 { print(""); }
        }

        // AES-256 decryption, four blocks in one pass: one input or random.
        block {
            var key: u8[32] = [0; 32];
            random_bytes_into(r, key);
            let k = bignum::aes_init(key);
            var fixed: u8[64] = [0; 64];
            random_bytes_into(r, fixed);
            var blk: u8[64] = [0; 64];
            var other: u8[64] = [0; 64];
            var acc: u8 = 0;
            var s: i64[>..] = [];
            for i in 3000 * scale {
                let c = (r.rand_u64() & 1) as! u8;
                // Both classes copy their input the same way, as for the key
                // schedule above (|t| 15 to 19 on the i7-8700 otherwise).
                random_bytes_into(r, other);
                if c == 0 { blk = fixed; } else { blk = other; }
                let t0 = clock_ns();
                for j in 10 { bignum::aes_decrypt_n(k, blk, 4); }
                sample(s, c, clock_ns() - t0);
                acc ^= blk[0];
            }
            report(path_name("aes-256 decrypt, four blocks, one input or random", soft), s, false);
            if acc == 1 && failures == 12345 { print(""); }
        }

        // AES-128-GCM over 256 bytes with one key: one message or random ones
        // (GHASH's multiplies on the data, the CTR passes).
        block {
            var key: u8[16] = [0; 16];
            random_bytes_into(r, key);
            let g = bignum::gcm_init(key);
            let nonce: u8[12] = [7; 12];
            var fixed: u8[256] = [0; 256];
            random_bytes_into(r, fixed);
            var msg: u8[256] = [0; 256];
            var acc: u8 = 0;
            var s: i64[>..] = [];
            for i in 3000 * scale {
                let c = (r.rand_u64() & 1) as! u8;
                if c == 0 { msg = fixed; } else { random_bytes_into(r, msg); }
                let t0 = clock_ns();
                let tag = bignum::gcm_encrypt(g, nonce, "", msg);
                sample(s, c, clock_ns() - t0);
                acc ^= tag[0];
            }
            report(path_name("aes-128-gcm 256 bytes, one message or random", soft), s, false);
            if acc == 1 && failures == 12345 { print(""); }
        }

        // GCM's setup and a short message: one key (so one H and its powers)
        // against random ones.
        block {
            var fixed: u8[16] = [0; 16];
            random_bytes_into(r, fixed);
            var key: u8[16] = [0; 16];
            var other: u8[16] = [0; 16];
            let nonce: u8[12] = [7; 12];
            var msg: u8[64] = [0; 64];
            var acc: u8 = 0;
            var s: i64[>..] = [];
            for i in 3000 * scale {
                let c = (r.rand_u64() & 1) as! u8;
                // Both classes copy their key the same way: a random key written
                // byte by byte just before was read through failed store
                // forwarding, which the instructions' short key schedule showed
                // as a difference on the i7-8700 (|t| 12 to 19).
                random_bytes_into(r, other);
                if c == 0 { key = fixed; } else { key = other; }
                let t0 = clock_ns();
                let g = bignum::gcm_init(key);
                let tag = bignum::gcm_encrypt(g, nonce, "", msg);
                sample(s, c, clock_ns() - t0);
                acc ^= tag[0];
            }
            report(path_name("aes-128-gcm init and 64 bytes, one key or random", soft), s, false);
            if acc == 1 && failures == 12345 { print(""); }
        }
    }
    bignum::aes_soft_only = false;

    // ChaCha20-Poly1305 over 256 bytes: one key and message against random
    // ones (the four-lane ChaCha20 and the 64-bit-limb Poly1305).
    block {
        var fkey: u8[32] = [0; 32];
        random_bytes_into(r, fkey);
        var fmsg: u8[256] = [0; 256];
        random_bytes_into(r, fmsg);
        var key: u8[32] = [0; 32];
        var msg: u8[256] = [0; 256];
        let nonce: u8[12] = [9; 12];
        var acc: u8 = 0;
        var s: i64[>..] = [];
        for i in 3000 * scale {
            let c = (r.rand_u64() & 1) as! u8;
            if c == 0 { key = fkey; msg = fmsg; } else { random_bytes_into(r, key); random_bytes_into(r, msg); }
            let t0 = clock_ns();
            let tag = bignum::chacha20_poly1305_encrypt(key, nonce, "", msg);
            sample(s, c, clock_ns() - t0);
            acc ^= tag[0];
        }
        report("chacha20-poly1305 256 bytes, one key and message or random", s, false);
        if acc == 1 && failures == 12345 { print(""); }
    }

    // Poly1305 alone, 256 bytes: one key and message or random, including
    // all-ones inputs that drive the limbs and carries to their maximum.
    block {
        var fkey: u8[32] = [0xff; 32];
        var fmsg: u8[256] = [0xff; 256];
        var key: u8[32] = [0; 32];
        var msg: u8[256] = [0; 256];
        var acc: u8 = 0;
        var s: i64[>..] = [];
        for i in 3000 * scale {
            let c = (r.rand_u64() & 1) as! u8;
            if c == 0 { key = fkey; msg = fmsg; } else { random_bytes_into(r, key); random_bytes_into(r, msg); }
            let t0 = clock_ns();
            for j in 4 { let t = bignum::poly1305(key, msg); acc ^= t[0]; }
            sample(s, c, clock_ns() - t0);
        }
        report("poly1305 256 bytes, all-ones or random", s, false);
        if acc == 1 && failures == 12345 { print(""); }
    }

    // ML-KEM-768 decapsulation with one key: a valid ciphertext against
    // random ones, which fail the re-encryption check and take the
    // implicit rejection key (the decryption, the comparison and the
    // masked choice of key all touch the secret).
    block {
        var seed: u8[64] = [0; 64];
        random_bytes_into(r, seed);
        let ek, dk = bignum::mlkem_keys_from_seed(3, seed);
        var m: u8[32] = [0; 32];
        random_bytes_into(r, m);
        let ss, valid, oke = bignum::mlkem_encaps_with(3, ek, m);
        var c: u8[1088] = [0; 1088];
        var acc: u8 = 0;
        var s: i64[>..] = [];
        for i in 3000 * scale {
            let cl = (r.rand_u64() & 1) as! u8;
            if cl == 0 { for j in 1088 { c[j] = valid[j]; } } else { random_bytes_into(r, c); }
            let t0 = clock_ns();
            let key, ok = bignum::mlkem_decaps_dk(3, dk, c);
            sample(s, cl, clock_ns() - t0);
            acc ^= key[0];
        }
        report("mlkem768 decaps, a valid ciphertext or random (rejected) ones", s, false);
        if acc == 1 && failures == 12345 { print(""); }
    }

    // ML-KEM-768 key generation's secret part (kpke_keygen_with: the noise,
    // the NTTs and A s + e) on one matrix: one sigma against random ones.
    // The matrix itself comes from the public rho by rejection sampling,
    // whose time depends on rho, so it is made once outside the timing.
    block {
        var rho: u8[32] = [0; 32];
        random_bytes_into(r, rho);
        var a: i16[2304] = [0; 2304];
        bignum::mlkem_matrix(a, rho, 3, false);
        var fixed: u8[32] = [0; 32];
        random_bytes_into(r, fixed);
        var sigma: u8[32] = [0; 32];
        var acc: u8 = 0;
        var s: i64[>..] = [];
        for i in 3000 * scale {
            let cl = (r.rand_u64() & 1) as! u8;
            if cl == 0 { sigma = fixed; } else { random_bytes_into(r, sigma); }
            let t0 = clock_ns();
            let ek, dk = bignum::kpke_keygen_with(a, rho, sigma, 3);
            sample(s, cl, clock_ns() - t0);
            acc ^= dk[0];
        }
        report("mlkem768 keygen (secret part), one sigma or random", s, false);
        if acc == 1 && failures == 12345 { print(""); }
    }

    // HMAC-SHA-256 and HMAC-SHA-512 over 200 bytes, and PBKDF2-SHA-256
    // (64 iterations, the keyed states and the fixed-size compressions of
    // pbkdf2_iter_sha256): one key (all zeros) or random keys of the same
    // length, the message fixed.
    block {
        var zero: u8[32] = [0; 32];
        var key: u8[32] = [0; 32];
        var other: u8[32] = [0; 32];
        var msg: u8[200] = [0; 200];
        random_bytes_into(r, msg);
        var acc: u8 = 0;
        var s: i64[>..] = [];
        var s2: i64[>..] = [];
        var s3: i64[>..] = [];
        for i in 3000 * scale {
            let c = (r.rand_u64() & 1) as! u8;
            // Both classes copy their key the same way (|t| 34 with GCC on the
            // i7-8700 when the random key was written just before).
            random_bytes_into(r, other);
            if c == 0 { key = zero; } else { key = other; }
            var t0 = clock_ns();
            let t = bignum::hmac(256, key, msg);
            sample(s, c, clock_ns() - t0);
            t0 = clock_ns();
            let t2 = bignum::hmac(512, key, msg);
            sample(s2, c, clock_ns() - t0);
            t0 = clock_ns();
            let t3 = bignum::pbkdf2(256, key, "saltSALTsalt", 64, 32);
            sample(s3, c, clock_ns() - t0);
            acc ^= t[0] ^ t2[0] ^ t3[0];
        }
        report("hmac-sha256 200 bytes, one key or random", s, false);
        report("hmac-sha512 200 bytes, one key or random", s2, false);
        report("pbkdf2-sha256 64 iterations, one password or random", s3, false);
        if acc == 1 && failures == 12345 { print(""); }
    }

    print(if failures == 0 { "ct timing: no leak found" } else { "ct timing: FAILED" });
    exit(if failures == 0 { 0 } else { 1 });
}

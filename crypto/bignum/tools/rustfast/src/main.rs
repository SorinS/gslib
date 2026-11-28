// examples/speed.goose's measurements with ring or aws-lc-rs, the Rust
// libraries on BoringSSL's and AWS-LC's assembly, for the operations each
// has: the same names, inputs and units as tools/rustbench, so
// scripts/speed_vs_rust.py can take the fastest Rust figure of the three.
//
//   cargo run --release -- --lib ring|aws-lc-rs [--seconds S] [prefix]
//
// Left out because the library cannot measure the same thing: ring's ECDH
// and X25519 (ephemeral keys only, so a key generation in every call);
// AES-CTR, CBC and CFB in ring (no such API); P-224 and OFB (neither has
// them). aws-lc-rs's CBC is PKCS#7-padded, one block more per 16 KiB.
// ring's public_modulus_len is deprecated, but aws-lc-rs has no other name.
#![allow(deprecated)]

use std::hint::black_box;
use std::num::NonZeroU32;
use std::time::Instant;

use rsa::pkcs8::EncodePrivateKey;

const BUF: usize = 16384;

struct Bench {
    only: String,
    secs: f64,
}

// Runs f until secs have passed and returns calls per second.
fn rate(secs: f64, mut f: impl FnMut()) -> f64 {
    let t0 = Instant::now();
    let mut n = 0u64;
    loop {
        f();
        n += 1;
        let s = t0.elapsed().as_secs_f64();
        if s >= secs {
            return n as f64 / s;
        }
    }
}

impl Bench {
    fn wanted(&self, name: &str) -> bool {
        name.starts_with(&self.only)
    }
    fn mbps(&self, name: &str, f: impl FnMut()) {
        if self.wanted(name) {
            println!("{} {} MB/s", name, rate(self.secs, f) * BUF as f64 / 1e6);
        }
    }
    fn ops(&self, name: &str, f: impl FnMut()) {
        if self.wanted(name) {
            println!("{} {} op/s", name, rate(self.secs, f));
        }
    }
}

fn bytes_of(n: usize, seed: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 131 + seed * 17 + 7) % 251) as u8).collect()
}

fn rsa_pkcs8(bits: usize) -> Vec<u8> {
    let key = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, bits).unwrap();
    key.to_pkcs8_der().unwrap().as_bytes().to_vec()
}

// The two libraries share ring's API for what both have; the macro writes
// those measurements once for each. ecdsa_key turns (algorithm, PKCS#8,
// rng) into a key pair, which ring wants the rng for and aws-lc-rs not.
macro_rules! common {
    ($b:expr, $buf:expr, $lib:ident, $ecdsa_key:expr) => {{
        use $lib::{aead, digest, hmac, pbkdf2, rand as lrand, signature};
        use signature::KeyPair;
        let b: &Bench = $b;
        let buf: &mut [u8] = $buf;
        for (name, alg) in [("sha1", &digest::SHA1_FOR_LEGACY_USE_ONLY), ("sha256", &digest::SHA256),
                            ("sha512", &digest::SHA512)] {
            b.mbps(name, || {
                let h = digest::digest(alg, buf);
                buf[0] = h.as_ref()[0];
            });
        }
        let key = bytes_of(32, 1);
        b.mbps("hmac-sha256", || {
            let k = hmac::Key::new(hmac::HMAC_SHA256, &key);
            let h = hmac::sign(&k, buf);
            buf[0] = h.as_ref()[0];
        });
        let nonce: [u8; 12] = bytes_of(12, 5).try_into().unwrap();
        for (name, alg, k) in [("aes-128-gcm", &aead::AES_128_GCM, bytes_of(16, 2)),
                               ("aes-256-gcm", &aead::AES_256_GCM, bytes_of(32, 3)),
                               ("chacha20-poly1305", &aead::CHACHA20_POLY1305, bytes_of(32, 3))] {
            let sk = aead::LessSafeKey::new(aead::UnboundKey::new(alg, &k).unwrap());
            b.mbps(name, || {
                let _tag = black_box(sk.seal_in_place_separate_tag(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::empty(), buf).unwrap());
            });
        }
        let rng = lrand::SystemRandom::new();
        let msg = bytes_of(32, 8);
        if b.wanted("ed25519") {
            let kp = signature::Ed25519KeyPair::from_seed_unchecked(&bytes_of(32, 9)).unwrap();
            let sig = kp.sign(&msg);
            let pk = kp.public_key().as_ref().to_vec();
            b.ops("ed25519-sign", || {
                black_box(kp.sign(&msg));
            });
            b.ops("ed25519-verify", || {
                assert!(signature::UnparsedPublicKey::new(&signature::ED25519, &pk).verify(&msg, sig.as_ref()).is_ok());
            });
        }
        for (name, salg, valg) in [("p256", &signature::ECDSA_P256_SHA256_FIXED_SIGNING, &signature::ECDSA_P256_SHA256_FIXED),
                                   ("p384", &signature::ECDSA_P384_SHA384_FIXED_SIGNING, &signature::ECDSA_P384_SHA384_FIXED)] {
            let ns = format!("ecdsa-{name}-sign");
            let nv = format!("ecdsa-{name}-verify");
            if !b.wanted(&ns) && !b.wanted(&nv) {
                continue;
            }
            let p8 = signature::EcdsaKeyPair::generate_pkcs8(salg, &rng).unwrap();
            let kp: signature::EcdsaKeyPair = $ecdsa_key(salg, p8.as_ref(), &rng);
            let sig = kp.sign(&rng, &msg).unwrap();
            let pk = kp.public_key().as_ref().to_vec();
            b.ops(&ns, || {
                black_box(kp.sign(&rng, &msg).unwrap());
            });
            b.ops(&nv, || {
                assert!(signature::UnparsedPublicKey::new(valg, &pk).verify(&msg, sig.as_ref()).is_ok());
            });
        }
        for bits in [2048usize, 3072, 4096] {
            let nm = format!("rsa{bits}");
            if !b.wanted(&nm) {
                continue;
            }
            let kp = signature::RsaKeyPair::from_pkcs8(&rsa_pkcs8(bits)).unwrap();
            let mut sig = vec![0u8; kp.public_modulus_len()];
            kp.sign(&signature::RSA_PKCS1_SHA256, &rng, &msg, &mut sig).unwrap();
            let pk = kp.public_key().as_ref().to_vec();
            b.ops(&format!("{nm}-sign"), || {
                let mut s = vec![0u8; kp.public_modulus_len()];
                kp.sign(&signature::RSA_PKCS1_SHA256, &rng, &msg, &mut s).unwrap();
                black_box(s);
            });
            b.ops(&format!("{nm}-verify"), || {
                assert!(signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, &pk).verify(&msg, &sig).is_ok());
            });
        }
        let mut dk = [0u8; 32];
        b.ops("pbkdf2-sha256-100k", || {
            pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, NonZeroU32::new(100000).unwrap(), b"saltsaltsaltsalt", b"password", &mut dk);
        });
        black_box(dk);
    }};
}

fn ring_only(b: &Bench, buf: &mut [u8]) {
    common!(b, buf, ring, |a, p, r| ring::signature::EcdsaKeyPair::from_pkcs8(a, p, r).unwrap());
}

fn aws_lc(b: &Bench, buf: &mut [u8]) {
    use aws_lc_rs::cipher::{EncryptingKey, EncryptionContext, PaddedBlockEncryptingKey, UnboundCipherKey, AES_128, AES_256};
    use aws_lc_rs::iv::FixedLength;
    use aws_lc_rs::{agreement, digest, error::Unspecified, kem, signature};
    common!(b, buf, aws_lc_rs, |a, p, _r: &aws_lc_rs::rand::SystemRandom| aws_lc_rs::signature::EcdsaKeyPair::from_pkcs8(a, p).unwrap());
    b.mbps("sha3-256", || {
        let h = digest::digest(&digest::SHA3_256, buf);
        buf[0] = h.as_ref()[0];
    });
    let k16 = bytes_of(16, 2);
    let k32 = bytes_of(32, 3);
    let iv: [u8; 16] = bytes_of(16, 4).try_into().unwrap();
    // The key schedules are made once, as aes_init's are.
    for (name, alg, k) in [("aes-128-ctr", &AES_128, &k16), ("aes-256-ctr", &AES_256, &k32)] {
        let key = EncryptingKey::ctr(UnboundCipherKey::new(alg, k).unwrap()).unwrap();
        b.mbps(name, || {
            key.less_safe_encrypt(buf, EncryptionContext::Iv128(FixedLength::from(iv))).unwrap();
        });
    }
    let key = EncryptingKey::cfb128(UnboundCipherKey::new(&AES_128, &k16).unwrap()).unwrap();
    b.mbps("aes-128-cfb", || {
        key.less_safe_encrypt(buf, EncryptionContext::Iv128(FixedLength::from(iv))).unwrap();
    });
    for (name, alg, k) in [("aes-128-cbc", &AES_128, &k16), ("aes-256-cbc", &AES_256, &k32)] {
        let key = PaddedBlockEncryptingKey::cbc_pkcs7(UnboundCipherKey::new(alg, k).unwrap()).unwrap();
        let mut v = buf.to_vec();
        b.mbps(name, || {
            v.truncate(BUF);
            key.less_safe_encrypt(&mut v, EncryptionContext::Iv128(FixedLength::from(iv))).unwrap();
        });
    }
    let sk = bytes_of(32, 9);
    let x = agreement::PrivateKey::from_private_key(&agreement::X25519, &sk).unwrap();
    let base = agreement::PrivateKey::from_private_key(&agreement::X25519, &bytes_of(32, 10)).unwrap();
    let pk = base.compute_public_key().unwrap().as_ref().to_vec();
    b.ops("x25519", || {
        black_box(agreement::agree(&x, agreement::UnparsedPublicKey::new(&agreement::X25519, &pk), Unspecified, |s| Ok(s[0])).unwrap());
    });
    for (name, alg, len) in [("p256", &agreement::ECDH_P256, 32), ("p384", &agreement::ECDH_P384, 48),
                             ("p521", &agreement::ECDH_P521, 66)] {
        let mut d = bytes_of(len, 11);
        d[0] = 1;
        let mut d2 = bytes_of(len, 12);
        d2[0] = 1;
        let me = agreement::PrivateKey::from_private_key(alg, &d).unwrap();
        let peer = agreement::PrivateKey::from_private_key(alg, &d2).unwrap().compute_public_key().unwrap().as_ref().to_vec();
        b.ops(&format!("ecdh-{name}"), || {
            black_box(agreement::agree(&me, agreement::UnparsedPublicKey::new(alg, &peer), Unspecified, |s| Ok(s[0])).unwrap());
        });
    }
    if b.wanted("ecdsa-p521") {
        use signature::KeyPair;
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let msg = bytes_of(32, 8);
        let salg = &signature::ECDSA_P521_SHA512_FIXED_SIGNING;
        let p8 = signature::EcdsaKeyPair::generate_pkcs8(salg, &rng).unwrap();
        let kp = signature::EcdsaKeyPair::from_pkcs8(salg, p8.as_ref()).unwrap();
        let sig = kp.sign(&rng, &msg).unwrap();
        let pk = kp.public_key().as_ref().to_vec();
        b.ops("ecdsa-p521-sign", || {
            black_box(kp.sign(&rng, &msg).unwrap());
        });
        b.ops("ecdsa-p521-verify", || {
            assert!(signature::UnparsedPublicKey::new(&signature::ECDSA_P521_SHA512_FIXED, &pk).verify(&msg, sig.as_ref()).is_ok());
        });
    }
    for (k, alg) in [(512, &kem::ML_KEM_512), (768, &kem::ML_KEM_768), (1024, &kem::ML_KEM_1024)] {
        let nm = format!("mlkem{k}");
        if !b.wanted(&nm) {
            continue;
        }
        b.ops(&format!("{nm}-keygen"), || {
            black_box(kem::DecapsulationKey::generate(alg).unwrap());
        });
        let dk = kem::DecapsulationKey::generate(alg).unwrap();
        let ek = dk.encapsulation_key().unwrap();
        b.ops(&format!("{nm}-encaps"), || {
            black_box(ek.encapsulate().unwrap());
        });
        let (c, _) = ek.encapsulate().unwrap();
        let c = c.as_ref().to_vec();
        b.ops(&format!("{nm}-decaps"), || {
            black_box(dk.decapsulate(kem::Ciphertext::from(c.as_slice())).unwrap());
        });
    }
}

fn main() {
    let mut b = Bench { only: String::new(), secs: 0.5 };
    let mut lib = String::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        if a == "--seconds" {
            b.secs = args.next().and_then(|s| s.parse().ok()).expect("--seconds S");
        } else if a == "--lib" {
            lib = args.next().expect("--lib ring|aws-lc-rs");
        } else {
            b.only = a;
        }
    }
    let mut buf = bytes_of(BUF, 0);
    match lib.as_str() {
        "ring" => ring_only(&b, &mut buf),
        "aws-lc-rs" => aws_lc(&b, &mut buf),
        _ => panic!("--lib ring|aws-lc-rs"),
    }
}

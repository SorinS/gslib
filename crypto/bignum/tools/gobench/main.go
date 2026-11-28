// Go's figures for the operations of examples/speed.goose, on the same
// inputs, one line each: "name value unit", MB/s over 16 KiB buffers or
// operations a second. The standard library where it has the primitive
// (its assembly and the CPU's crypto instructions included), x/crypto for
// BLAKE2, ChaCha20, scrypt and Argon2. Go has no ML-KEM-512, no P-224 ECDH
// in crypto/ecdh and no decoded Ed25519 public key; those lines are left
// out. Argon2 runs on one core. scripts/speed_compare.py runs it.
//
//	go run . [--seconds S] [prefix]
package main

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"flag"
	"fmt"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/scrypt"
)

const bufLen = 16384

var (
	secs = flag.Float64("seconds", 1, "seconds per operation")
	only string
)

func wanted(name string) bool { return strings.HasPrefix(name, only) }

// bytesOf is speed.goose's bytes_of: the same inputs.
func bytesOf(n, seed int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte((i*131 + seed*17 + 7) % 251)
	}
	return out
}

// run calls f until the time is up and returns the calls a second.
func run(f func()) float64 {
	d := time.Duration(*secs * float64(time.Second))
	n, t0 := 0, time.Now()
	for n == 0 || time.Since(t0) < d {
		f()
		n++
	}
	return float64(n) / time.Since(t0).Seconds()
}

func mbps(name string, f func()) {
	if wanted(name) {
		fmt.Println(name, run(f)*bufLen/1e6, "MB/s")
	}
}

func ops(name string, f func()) {
	if wanted(name) {
		fmt.Println(name, run(f), "op/s")
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func hashes(buf []byte) {
	mbps("md5", func() { h := md5.Sum(buf); buf[0] = h[0] })
	mbps("sha1", func() { h := sha1.Sum(buf); buf[0] = h[0] })
	mbps("sha256", func() { h := sha256.Sum256(buf); buf[0] = h[0] })
	mbps("sha512", func() { h := sha512.Sum512(buf); buf[0] = h[0] })
	mbps("sha3-256", func() { h := sha3.Sum256(buf); buf[0] = h[0] })
	mbps("blake2b512", func() { h := blake2b.Sum512(buf); buf[0] = h[0] })
	mbps("blake2s256", func() { h := blake2s.Sum256(buf); buf[0] = h[0] })
	key := bytesOf(32, 1)
	mbps("hmac-sha256", func() {
		m := hmac.New(sha256.New, key)
		m.Write(buf)
		h := m.Sum(nil)
		buf[0] = h[0]
	})
}

func ciphers(buf []byte) {
	k16, k32, iv, nonce := bytesOf(16, 2), bytesOf(32, 3), bytesOf(16, 4), bytesOf(12, 5)
	a128 := must(aes.NewCipher(k16))
	a256 := must(aes.NewCipher(k32))
	out := make([]byte, 0, bufLen+16)
	g128 := must(cipher.NewGCM(a128))
	g256 := must(cipher.NewGCM(a256))
	mbps("aes-128-gcm", func() { out = g128.Seal(out[:0], nonce, buf, nil) })
	mbps("aes-256-gcm", func() { out = g256.Seal(out[:0], nonce, buf, nil) })
	cp := must(chacha20poly1305.New(k32))
	mbps("chacha20-poly1305", func() { out = cp.Seal(out[:0], nonce, buf, nil) })
	mbps("chacha20", func() {
		c := must(chacha20.NewUnauthenticatedCipher(k32, nonce))
		c.SetCounter(1)
		c.XORKeyStream(buf, buf)
	})
	mbps("aes-128-ctr", func() { cipher.NewCTR(a128, iv).XORKeyStream(buf, buf) })
	mbps("aes-256-ctr", func() { cipher.NewCTR(a256, iv).XORKeyStream(buf, buf) })
	mbps("aes-128-cbc", func() { cipher.NewCBCEncrypter(a128, iv).CryptBlocks(buf, buf) })
	mbps("aes-256-cbc", func() { cipher.NewCBCEncrypter(a256, iv).CryptBlocks(buf, buf) })
	mbps("aes-128-cfb", func() { cipher.NewCFBEncrypter(a128, iv).XORKeyStream(buf, buf) })
	mbps("aes-128-ofb", func() { cipher.NewOFB(a128, iv).XORKeyStream(buf, buf) })
	d1 := must(des.NewCipher(bytesOf(8, 6)))
	d3 := must(des.NewTripleDESCipher(bytesOf(24, 7)))
	mbps("des-cbc", func() { cipher.NewCBCEncrypter(d1, iv[:8]).CryptBlocks(buf, buf) })
	mbps("des-ede3-cbc", func() { cipher.NewCBCEncrypter(d3, iv[:8]).CryptBlocks(buf, buf) })
	r := must(rc4.NewCipher(k16))
	mbps("rc4", func() { r.XORKeyStream(buf, buf) })
}

func curves() {
	msg, sk := bytesOf(32, 8), bytesOf(32, 9)
	if wanted("x25519") {
		priv := must(ecdh.X25519().NewPrivateKey(sk))
		peer := must(ecdh.X25519().NewPrivateKey(bytesOf(32, 10))).PublicKey().Bytes()
		ops("x25519", func() { must(priv.ECDH(must(ecdh.X25519().NewPublicKey(peer)))) })
	}
	if wanted("ed25519") {
		key := ed25519.NewKeyFromSeed(sk)
		pub := key.Public().(ed25519.PublicKey)
		sig := ed25519.Sign(key, msg)
		ops("ed25519-sign", func() { ed25519.Sign(key, msg) })
		ops("ed25519-sign-seed", func() { ed25519.Sign(ed25519.NewKeyFromSeed(sk), msg) })
		ops("ed25519-verify", func() {
			if !ed25519.Verify(pub, msg, sig) {
				panic("ed25519")
			}
		})
	}
	type nist struct {
		name string
		ec   elliptic.Curve
		dh   ecdh.Curve // nil: crypto/ecdh has no P-224
		hash crypto.Hash
		len  int
	}
	for _, c := range []nist{
		{"p224", elliptic.P224(), nil, crypto.SHA224, 28},
		{"p256", elliptic.P256(), ecdh.P256(), crypto.SHA256, 32},
		{"p384", elliptic.P384(), ecdh.P384(), crypto.SHA384, 48},
		{"p521", elliptic.P521(), ecdh.P521(), crypto.SHA512, 66},
	} {
		nd, ns, nv := "ecdh-"+c.name, "ecdsa-"+c.name+"-sign", "ecdsa-"+c.name+"-verify"
		if !wanted(nd) && !wanted(ns) && !wanted(nv) {
			continue
		}
		d := bytesOf(c.len, 11)
		d[0] = 1
		d2 := bytesOf(c.len, 12)
		d2[0] = 1
		if c.dh != nil {
			priv := must(c.dh.NewPrivateKey(d))
			peer := must(c.dh.NewPrivateKey(d2)).PublicKey().Bytes()
			ops(nd, func() { must(priv.ECDH(must(c.dh.NewPublicKey(peer)))) })
		}
		key := must(ecdsa.ParseRawPrivateKey(c.ec, d))
		// The message is hashed in the loop, as speed.goose's ecdsa_sign does.
		digest := func() []byte { h := c.hash.New(); h.Write(msg); return h.Sum(nil) }
		sig := must(ecdsa.SignASN1(rand.Reader, key, digest()))
		ops(ns, func() { must(ecdsa.SignASN1(rand.Reader, key, digest())) })
		ops(nv, func() {
			if !ecdsa.VerifyASN1(&key.PublicKey, digest(), sig) {
				panic("ecdsa")
			}
		})
	}
}

func rsas() {
	msg := bytesOf(32, 13)
	for _, bits := range []int{2048, 3072, 4096} {
		nm := fmt.Sprintf("rsa%d", bits)
		if !wanted(nm) {
			continue
		}
		key := must(rsa.GenerateKey(rand.Reader, bits))
		h := sha256.Sum256(msg)
		sig := must(rsa.SignPKCS1v15(nil, key, crypto.SHA256, h[:]))
		ops(nm+"-sign", func() { h := sha256.Sum256(msg); must(rsa.SignPKCS1v15(nil, key, crypto.SHA256, h[:])) })
		ops(nm+"-verify", func() {
			h := sha256.Sum256(msg)
			if rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, h[:], sig) != nil {
				panic("rsa")
			}
		})
	}
}

func kems() {
	if wanted("mlkem768") {
		seed := bytesOf(64, 14+3)
		ops("mlkem768-keygen", func() { must(mlkem.NewDecapsulationKey768(seed)) })
		dk := must(mlkem.NewDecapsulationKey768(seed))
		ek := dk.EncapsulationKey()
		ops("mlkem768-encaps", func() { ek.Encapsulate() })
		_, c := ek.Encapsulate()
		ops("mlkem768-decaps", func() { must(dk.Decapsulate(c)) })
	}
	if wanted("mlkem1024") {
		seed := bytesOf(64, 14+4)
		ops("mlkem1024-keygen", func() { must(mlkem.NewDecapsulationKey1024(seed)) })
		dk := must(mlkem.NewDecapsulationKey1024(seed))
		ek := dk.EncapsulationKey()
		ops("mlkem1024-encaps", func() { ek.Encapsulate() })
		_, c := ek.Encapsulate()
		ops("mlkem1024-decaps", func() { must(dk.Decapsulate(c)) })
	}
}

func kdfs() {
	salt := []byte("saltsaltsaltsalt")
	ops("pbkdf2-sha256-100k", func() { must(pbkdf2.Key(sha256.New, "password", salt, 100000, 32)) })
	ops("scrypt-n15-r8", func() { must(scrypt.Key([]byte("password"), salt, 1<<15, 8, 1, 32)) })
	// x/crypto's Argon2 fills its 4 lanes on 4 goroutines; on one core here,
	// as speed.goose and the others fill them one after the other.
	procs := runtime.GOMAXPROCS(1)
	ops("argon2id-t1-64m-p4", func() { argon2.IDKey([]byte("password"), salt, 1, 65536, 4, 32) })
	runtime.GOMAXPROCS(procs)
}

func main() {
	flag.Parse()
	only = flag.Arg(0)
	buf := bytesOf(bufLen, 0)
	hashes(buf)
	ciphers(buf)
	curves()
	rsas()
	kems()
	kdfs()
}

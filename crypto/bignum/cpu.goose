// bignum.cpu: the CPU's crypto and wide-arithmetic instructions, until
// goose's std has them. These are the functions goose's
// benchmark-crypto_instructions.patch and benchmark-limbs64.patch add to
// std, with std's names and meaning, called here as cpu::aes_enc,
// cpu::mul_wide and so on. Their C is src/cpu.h, a c_headers file of gslib's,
// so that it compiles into each program and inlines into the loops that
// call it. When std has them, this module goes and the calls drop cpu::
// (qualified, they cannot clash with std's in the meantime).
//
// A 128-bit block is a u64[2] holding its bytes 0-7 (little-endian) and
// 8-15, as two 8-byte loads find them. aes_enc, aes_enc_last, aes_dec and
// aes_dec_last are one AES round with round key k, as x86's AESENC,
// AESENCLAST, AESDEC and AESDECLAST define it: (Inv)ShiftRows,
// (Inv)SubBytes, (Inv)MixColumns except in the last round, then XOR k.
// Decryption takes the equivalent inverse cipher's keys, aes_inv_mix_columns
// of the encryption keys of the middle rounds. clmul(a, b) is the
// carry-less product of a and b as high, low. sha1_blocks, sha256_blocks
// and sha512_blocks run the compression function over each whole block of
// `blocks` (64, 64 and 128 bytes).
//
// hardware_aes() and the others say whether these are the instructions
// (AES-NI and PCLMULQDQ on x86-64; AES, PMULL and SHA on arm64). Where they
// are not (another CPU, TinyCC), they are portable C computing the same,
// the AES rounds and clmul in constant time but slowly: hardware_aes() is
// the test that picks between them and a bitsliced AES. xor_block,
// load_block and store_block move blocks without splitting them into u64s,
// which keeps them in vector registers for the rounds.
//
// mul_hi(a, b) is the high half of the 128-bit product, mul_wide(a, b)
// both halves (high, low); add_carry(a, b, c) is a + b + c with its carry
// out, sub_borrow(a, b, c) a - b - c with its borrow out, any nonzero c
// counting as 1: the steps of arithmetic on 64-bit limbs.

namespace cpu;

import std;

extern fn cpu_detail::crypto() -> u32 = "gslc_cpu_crypto";
fn hardware_aes() -> bool { (cpu_detail::crypto() & 1) != 0 }
fn hardware_clmul() -> bool { (cpu_detail::crypto() & 2) != 0 }
fn hardware_sha1() -> bool { (cpu_detail::crypto() & 4) != 0 }
fn hardware_sha256() -> bool { (cpu_detail::crypto() & 8) != 0 }
fn hardware_sha512() -> bool { (cpu_detail::crypto() & 16) != 0 }
// Whether the CPU's AES instruction XORs the round key in before SubBytes
// (arm64's AESE) rather than after (x86's AESENC): there, an XOR of a
// block with a key just before a round costs nothing, and one just after
// costs an instruction, and the other way round elsewhere. A chain of
// blocks (CBC encryption) can be arranged for the one it runs on.
fn hardware_aes_key_first() -> bool { (cpu_detail::crypto() & 32) != 0 }

extern fn cpu_detail::aes_enc(s: u64&, k: const u64&) = "gslc_aes_enc";
extern fn cpu_detail::aes_enc_last(s: u64&, k: const u64&) = "gslc_aes_enc_last";
extern fn cpu_detail::aes_dec(s: u64&, k: const u64&) = "gslc_aes_dec";
extern fn cpu_detail::aes_dec_last(s: u64&, k: const u64&) = "gslc_aes_dec_last";
extern fn cpu_detail::aes_imc(s: u64&) = "gslc_aes_imc";
extern fn cpu_detail::xor_block(a: u64&, b: const u64&) = "gslc_xor_block";
extern fn cpu_detail::load_block(p: const u8&, x: u64&) = "gslc_load_block";
extern fn cpu_detail::store_block(p: u8&, x: const u64&) = "gslc_store_block";
extern fn cpu_detail::clmul(a: u64, b: u64, hi: u64&) -> u64 = "gslc_clmul";
extern fn cpu_detail::sha1_blocks(state: u32&, blocks: const u8[:]) = "gslc_sha1_blocks";
extern fn cpu_detail::sha256_blocks(state: u32&, blocks: const u8[:]) = "gslc_sha256_blocks";
extern fn cpu_detail::sha512_blocks(state: u64&, blocks: const u8[:]) = "gslc_sha512_blocks";
inline fn aes_enc(s: u64[2], k: u64[2]) -> u64[2] { var r = s; cpu_detail::aes_enc(r[0], k[0]); return r; }
inline fn aes_enc_last(s: u64[2], k: u64[2]) -> u64[2] { var r = s; cpu_detail::aes_enc_last(r[0], k[0]); return r; }
inline fn aes_dec(s: u64[2], k: u64[2]) -> u64[2] { var r = s; cpu_detail::aes_dec(r[0], k[0]); return r; }
inline fn aes_dec_last(s: u64[2], k: u64[2]) -> u64[2] { var r = s; cpu_detail::aes_dec_last(r[0], k[0]); return r; }
inline fn aes_inv_mix_columns(s: u64[2]) -> u64[2] { var r = s; cpu_detail::aes_imc(r[0]); return r; }

// a ^ b, and the 16 bytes of p from i as a block and back: one vector
// instruction each, which leaves a block where the rounds want it (a
// vector register) rather than in two general ones, as two u64 XORs or
// 8-byte loads would.
inline fn xor_block(a: u64[2], b: u64[2]) -> u64[2] { var r = a; cpu_detail::xor_block(r[0], b[0]); return r; }
inline fn load_block(p: const u8[:], i: i64) -> u64[2] {
    let c = p[i..i + 16];
    var r: u64[2] = [0, 0];
    cpu_detail::load_block(c[0], r[0]);
    return r;
}
inline fn store_block(p: u8[:], i: i64, x: u64[2]) {
    let c = p[i..i + 16];
    cpu_detail::store_block(c[0], x[0]);
}
inline fn clmul(a: u64, b: u64) -> u64, u64 {
    var hi: u64 = 0;
    let lo = cpu_detail::clmul(a, b, hi);
    return hi, lo;
}
fn sha1_blocks(state: u32[5]&, blocks: const u8[:]) {
    assert(blocks.len % 64 == 0);
    cpu_detail::sha1_blocks(state[0], blocks);
}
fn sha256_blocks(state: u32[8]&, blocks: const u8[:]) {
    assert(blocks.len % 64 == 0);
    cpu_detail::sha256_blocks(state[0], blocks);
}
fn sha512_blocks(state: u64[8]&, blocks: const u8[:]) {
    assert(blocks.len % 128 == 0);
    cpu_detail::sha512_blocks(state[0], blocks);
}

extern fn mul_hi(a: u64, b: u64) -> u64 = "gslc_mul_hi";
extern fn cpu_detail::mul_wide(a: u64, b: u64, lo: u64&) -> u64 = "gslc_mul_wide";
fn mul_wide(a: u64, b: u64) -> u64, u64 {
    var lo: u64 = 0;
    let hi = cpu_detail::mul_wide(a, b, lo);
    return hi, lo;
}
extern fn cpu_detail::add_carry(a: u64, b: u64, c: u64, k: u64&) -> u64 = "gslc_add_carry";
extern fn cpu_detail::sub_borrow(a: u64, b: u64, c: u64, k: u64&) -> u64 = "gslc_sub_borrow";
fn add_carry(a: u64, b: u64, c: u64) -> u64, u64 {
    var k: u64 = 0;
    let s = cpu_detail::add_carry(a, b, c, k);
    return s, k;
}
fn sub_borrow(a: u64, b: u64, c: u64) -> u64, u64 {
    var k: u64 = 0;
    let d = cpu_detail::sub_borrow(a, b, c, k);
    return d, k;
}

// The second tier: whole algorithms in C (src/cpu.h's second half), where
// single instructions called from Goose cannot keep the registers and
// units busy enough. These stay when std gains the instructions.

// AES-GCM's bulk in one pass: AES-CTR and GHASH interleaved, so that the
// CPU's AES unit and its multiplier work at once. Over every whole 16-byte
// block of data, in place, from counter block ctr (updated past the last
// block done), with rk the expanded key (Aes.ek), hp the hash key's powers
// H to H^8 and y the hash state as gcm.goose keeps them (y updated).
// Encryption hashes what it writes, decryption what it reads. Returns the
// bytes done: all but a last partial block, or 0 where this build or CPU
// has no such code (TinyCC, a CPU without AES or carry-less multiply), the
// caller then taking its own.
extern fn cpu_detail::gcm_blocks(rk: const u64&, rounds: i64, ctr: u8&, hp: const u64&, y: u64&, data: u8[:],
                                 decrypt: i64) -> i64 = "gslc_gcm_blocks";
fn gcm_blocks(rk: const u64[2][15]&, rounds: i64, ctr: u8[16]&, hp: const u64[24]&, y: u64[2]&, data: u8[:],
              decrypt: bool) -> i64 {
    return cpu_detail::gcm_blocks(rk[0][0], rounds, ctr[0], hp[0], y[0], data, if decrypt { 1 } else { 0 });
}

// ChaCha20's keystream XORed into data in place, from block `counter`,
// many blocks at once (eight in AVX2 registers, four in NEON): over the
// whole batches of data (512 or 256 bytes). Returns the bytes done, or 0
// where this build or CPU has no such code (TinyCC, x86 without AVX2), the
// caller doing the rest from block counter + done / 64. key is 32 bytes,
// nonce 12; the caller has checked that the counter does not wrap.
extern fn cpu_detail::chacha20_blocks(key: const u8&, counter: u32, nonce: const u8&, data: u8[:]) -> i64
    = "gslc_chacha20_blocks";
fn chacha20_blocks(key: const u8[:], counter: u32, nonce: const u8[:], data: u8[:]) -> i64 {
    assert(key.len == 32 && nonce.len == 12);
    return cpu_detail::chacha20_blocks(key[0], counter, nonce[0], data);
}

// ChaCha20-Poly1305 (RFC 8439 2.8) in one call: data encrypted (decrypt
// false) or decrypted in place and the tag computed over the ciphertext,
// ChaCha20 and Poly1305 in one pass where that is faster. On decryption
// the tag is of the ciphertext given, for the caller to compare (and to
// zero data on a mismatch). False where this build has no such code
// (TinyCC: no 128-bit products), the caller then doing all of it.
extern fn cpu_detail::chacha20_poly1305(key: const u8&, nonce: const u8&, aad: const u8[:], data: u8[:], tag: u8&,
                                        decrypt: i64) -> i64 = "gslc_chacha20_poly1305";
fn chacha20_poly1305(key: const u8[:], nonce: const u8[:], aad: const u8[:], data: u8[:], tag: u8[16]&,
                     decrypt: bool) -> bool {
    assert(key.len == 32 && nonce.len == 12);
    return cpu_detail::chacha20_poly1305(key[0], nonce[0], aad, data, tag[0], if decrypt { 1 } else { 0 }) == 16;
}

// SHA-1, SHA-256 and SHA-512 compression over the whole batches of blocks
// (eight for SHA-1 and SHA-256, four for SHA-512) on AVX2 and BMI2, for the
// x86-64 CPUs without SHA instructions: the batch's message schedules in
// vector lanes, then each block's rounds with rorx and andn. Returns the
// bytes done, or 0 where this build or CPU has no such code (TinyCC, arm64,
// x86 without AVX2); the caller does the rest.
extern fn cpu_detail::sha1_blocks_avx2(state: u32&, blocks: const u8[:]) -> i64 = "gslc_sha1_avx2";
extern fn cpu_detail::sha256_blocks_avx2(state: u32&, blocks: const u8[:]) -> i64 = "gslc_sha256_avx2";
extern fn cpu_detail::sha512_blocks_avx2(state: u64&, blocks: const u8[:]) -> i64 = "gslc_sha512_avx2";
fn sha1_blocks_avx2(state: u32[5]&, blocks: const u8[:]) -> i64 { return cpu_detail::sha1_blocks_avx2(state[0], blocks); }
fn sha256_blocks_avx2(state: u32[8]&, blocks: const u8[:]) -> i64 {
    return cpu_detail::sha256_blocks_avx2(state[0], blocks);
}
fn sha512_blocks_avx2(state: u64[8]&, blocks: const u8[:]) -> i64 {
    return cpu_detail::sha512_blocks_avx2(state[0], blocks);
}

// Dead-store-elimination-proof secret zeroization, optimization barriers, and stack scrubbing.
extern fn cpu_detail::zeroize(buf: u8[:]) = "gslc_zeroize";
extern fn cpu_detail::zeroize_u64(p: u64&, n: i64) = "gslc_zeroize_u64";
extern fn cpu_detail::scrub_stack_1024() = "gslc_scrub_stack_1024";
extern fn cpu_detail::barrier_u32(v: u32) -> u32 = "gslc_barrier_u32";
extern fn cpu_detail::barrier_u64(v: u64) -> u64 = "gslc_barrier_u64";
fn zeroize(buf: u8[:]) { cpu_detail::zeroize(buf); }
fn zeroize_u64(buf: u64[:]) { if buf.len > 0 { cpu_detail::zeroize_u64(buf[0], buf.len); } }
fn scrub_stack() { cpu_detail::scrub_stack_1024(); }
inline fn barrier_u32(v: u32) -> u32 { return cpu_detail::barrier_u32(v); }
inline fn barrier_u64(v: u64) -> u64 { return cpu_detail::barrier_u64(v); }

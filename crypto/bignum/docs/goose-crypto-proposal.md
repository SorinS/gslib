# Proposal: `goose-crypto` integration with `goose-wing`

This proposal outlines how to align `crypto/bignum` (and its standalone split
repository) with [`goose-wing`](https://github.com/Lemon4ksan/goose-wing) as a
shared cryptography layer for the Goose ecosystem, plus cross-platform GitHub
Actions CI and candidate optimizations from `goose-wing`.

## 1. Repository layout and `scripts/split.py`

`scripts/split.py` already splits `crypto/bignum` into a standalone repository
(`SorinS/bigmongoose`) with a minimal sidecar (`c_headers = ["src/cpu.h"]`,
`c_sources = ["src/cpu.c"]`) and no `net`, `pkcs11`, `service`, or `sys` C
dependencies.

Two clean options once `entropy` is retired in favor of Goose stdlib's
`os::random_bytes`:

- **Option A (standalone `goose-crypto` repo)**: point the split target (or a
  dedicated `goose-crypto` repo) at `crypto/bignum` without `entropy`, keeping
  the dependency graph acyclic:
  `std::os::random_bytes` -> `goose-crypto` -> `goose-wing` -> higher-level
  HTTP/PKI clients.
- **Option B (direct split target)**: keep authoring in `gslib` and publish the
  standalone split as `goose-crypto` (or keep `bigmongoose` as the repo name)
  via `scripts/split.py` + `split_tag.py` + `split_push.py`.

Phase 1 covers `crypto/bignum` primitives only. `encoding/asn1` and
`crypto/x509` can be evaluated in Phase 2 after `goose-wing` runs on Phase 1 in
CI.

## 2. `goose-wing` API compatibility audit

Every cryptographic symbol currently called by `goose-wing` (`tls/`, `quic/`,
`auth/`, `http/`, `client/`, `server/`, `security/`) mapped against
`crypto/bignum`:

| Area | `goose-wing` usage | `crypto/bignum` equivalent | Notes |
| :--- | :--- | :--- | :--- |
| AES-GCM (hot path) | `aes_gcm_prepare_key`, `aes_gcm_seal_prepared_inplace`, `aes_gcm_open_prepared_into` | `gcm_init(key) -> AesGcm`, `gcm_encrypt(g, nonce, aad, data: u8[:]) -> u8[16]`, `gcm_decrypt(g, nonce, aad, data: u8[:], tag) -> bool` | Direct match (zero-alloc in-place) |
| AES block (QUIC HP) | `aes128/256_key_schedule`, `aes_encrypt_block` | `aes_init(key) -> Aes`, `aes_encrypt_block(k, blk) -> u8[16]` | Direct match |
| ChaCha20 / XChaCha20 | `chacha20_block`, `chacha20_poly1305_seal_inplace/open_into`, `xchacha20_poly1305_seal/open` | `chacha20_block`, `chacha20_poly1305_encrypt/decrypt`, `xchacha20_poly1305_encrypt/decrypt` | Direct match (zero-alloc in-place) |
| SHA-256 / SHA-1 / MD5 | `sha256_update/final`, `sha256`, `sha1`, `md5` | `sha256_init/update/final -> u8[32]`, `sha1 -> u8[20]`, `md5 -> u8[16]` | Direct match |
| SHA-384 / SHA-512 / SHA-512/256 | `sha384 -> u8[48]`, `sha512 -> u8[64]`, `sha512_256 -> u8[32]` | `sha384_init`, `sha512_init`, `sha512_256_init`, `sha512_final -> u8[>..]` | Addition #1 (fixed-size outputs) |
| HMAC / HKDF | `hmac_sha256/384/512`, `hkdf_extract`, `hkdf_expand_bytes_256/384` | `hmac_sha256/384/512 -> u8[>..]`, `hkdf_extract/expand -> u8[>..]` | Addition #2 (fixed-size / `into` slice) |
| X25519 | `x25519_scalarmult`, `x25519_base_scalarmult`, `x25519_shared_secret` | `x25519`, `x25519_base`, `x25519_shared` | Direct match (`u8[32]`) |
| Ed25519 | `ed25519_public_key`, `ed25519_sign`, `ed25519_sign_with_pub`, `ed25519_verify` | `ed25519_public`, `ed25519_key`, `ed25519_sign`, `ed25519_sign_key`, `ed25519_verify`, `ed25519_verify_key` | Direct match |
| P-256 / P-384 | `is_valid_p256_private_key`, `decode_p256/384_public_key`, `p256/384_ecdh_shared_secret`, `ecdsa_p256_sign`, `ecdsa_p256/384_verify_der`, `ecdsa_p256_verify_p1363` | `ec_scalar`, `ec_decode`, `ecdh_shared`, `ecdsa_sign`, `ecdsa_verify`, `ecdsa_sig_to_der`, `ecdsa_sig_from_der` | Direct match |
| RSA PKCS#1 / PSS | `rsa_pkcs1_sha256/384_verify`, `rsa_pss_sha256/384/512_verify/sign` | `rsa_verify_pkcs1/pss`, `rsa_sign_pkcs1/pss`, `rsa_key_from_bytes` | Addition #3 (`rsa_public_from_bytes`) |
| ML-KEM-768 / 1024 | `mlkem768_keygen/encapsulate/decapsulate`, `verify_ek768/1024_poly_modulus` | `mlkem_keys_from_seed`, `mlkem_keygen`, `mlkem_ek_ok`, `mlkem_encaps_with/encaps`, `mlkem_decaps_dk` | Direct match |
| HPKE (ECH / OHTTP) | `tls/ech_internal.goose` custom HPKE | `hpke.goose` (RFC 9180 + ML-KEM/X-Wing hybrids) | Direct match |
| CT & zeroization | `ct_eq_bytes`, `ct_select_u8`, `secure_zeroize_*`, `ct_barrier_*` | `ct_eq_bytes -> u32`, `ct_select_u32` | Addition #4 (DSE-proof zeroize) |

`base64` stays in `goose-wing`'s `core/bytes` (text encoding, not crypto).

## 3. Implemented additive API improvements

All four backwards-compatible additions for TLS 1.3 / QUIC hot paths are
implemented on this branch and covered by `test/goose_crypto_api.goose`:

1. **Fixed-size SHA-384 / SHA-512 / SHA-512/256 helpers** (`sha512.goose`):
   - `sha384_final(s: Sha512&) -> u8[48]`, `sha384_48(data: const u8[:]) -> u8[48]`
   - `sha512_final_64(s: Sha512&) -> u8[64]`, `sha512_64(data: const u8[:]) -> u8[64]`
   - `sha512_256_final(s: Sha512&) -> u8[32]`, `sha512_256(data: const u8[:]) -> u8[32]`
2. **Slice-output / fixed-size HMAC and HKDF** (`hmac.goose`):
   - `hmac_sha256_32(key, msg) -> u8[32]`, `hmac_sha384_48 -> u8[48]`, `hmac_sha512_64 -> u8[64]`
   - `hkdf_extract_into(bits, salt, ikm, out: u8[:]) -> bool`
   - `hkdf_expand_into(bits, prk, info, out: u8[:]) -> bool`
3. **Byte-slice RSA public key constructor** (`rsa.goose`, audited in `scripts/ct_audit.py`):
   - `rsa_public_from_bytes(n: const u8[:], e: const u8[:]) -> RsaPublicKey, bool`
   (avoids intermediate `BigInt` construction during TLS X.509 and JWKS verification).
4. **DSE-proof secret zeroization, optimization barriers, and register/stack scrubbing** (`src/cpu.h`, `cpu.goose`, `ct.goose`, `aes.goose`, `gcm.goose`, `chacha20.goose`):
   - `ct_zeroize(buf: u8[:])`, `ct_zeroize_u64(buf: u64[:])`, and
     `ct_scrub_stack()` backed by `volatile` writes and a compiler memory
     barrier (`__asm__ __volatile__` on GCC/clang, `_ReadWriteBarrier()` on
     MSVC).
   - `ct_barrier_u32` and `ct_barrier_u64` wired into `ct_mask` and
     `ct_is_zero_u32` so GCC/clang cannot turn constant-time masks into
     secret-dependent conditional jumps.
   - `GSLC_ZERO_REGS` (`__attribute__((zero_call_used_regs("used")))`) on the
     vectorized x86-64 AES-GCM and ChaCha20 C kernels, plus DSE-proof scrubbing
     of local key/state buffers in `gslc_chacha20_blocks` and
     `gslc_chacha20_poly1305`.
   - `aes_zeroize(k: Aes&)` and `gcm_zeroize(g: AesGcm&)`.
   - Wired into authentication-failure scrubs in `gcm_decrypt`,
     `chacha20_poly1305_decrypt`, and `xchacha20_poly1305_decrypt`.

## 4. Performance work on Windows MSVC and x86-64

- **Implemented**: enabled `gslc_chacha20_avx2` and a full 64-bit `_umul128` +
  `_addcarry_u64` Poly1305 path inside `gslc_chacha20_poly1305` on Windows MSVC
  x64 (`src/cpu.h`), removing the fallback to scalar Goose for ChaCha20 and
  ChaCha20-Poly1305 on MSVC.
- **Follow-up candidate**: benchmark `goose-wing`'s 4-block interleaved x86-64
  AES-NI + PCLMULQDQ fusion loop (4,460 vs 4,188 MB/s on Linux AES-256-GCM)
  against `gslc_gcm_blocks6_avx` across all three machines.

## 5. Cross-platform CI and test harnesses

Implemented in [`.github/workflows/ci.yml`](../../../.github/workflows/ci.yml)
and [`scripts/verify_ct_asm.py`](../scripts/verify_ct_asm.py):

- Strict C header/shim compilation (`-Wall -Wextra -Werror`) under both `gcc`
  and `clang`.
- Automated machine-code constant-time assembly verification
  (`scripts/verify_ct_asm.py`) confirming 0 conditional branches at `-O3` for
  `ct_mask` + `ct_select_u32`, `ct_lt_u32`, and fixed-width `ct_eq_bytes`.
- Full test matrix across Linux x64 (`clang` and `gcc`), macOS arm64 (Apple
  `clang`), and Windows x64 (`MSVC` and `clang`) building `aardappel/goose`
  master (cached by commit SHA) and running `crypto/bignum/scripts/run_tests.py
  --native` (JIT `-O0`, `-O2`, `--debug`, native C build, and `ct_audit.py`).
- `scripts/split.py --graph` and `--only bignum --dry-run` verification.
- Wycheproof test vector suite (`crypto/bignum/scripts/wycheproof.py`).
- Manual `workflow_dispatch` benchmark smoke run (`examples/bignum/speed.goose`).

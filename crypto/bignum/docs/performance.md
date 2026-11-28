# Performance: what makes this code fast, and why

The instructions this file relies on (std's `mul_wide`, `add_carry`,
`aes_enc` and the rest, from the two goose patches it describes) come, in
gslib, from bignum's `cpu` module (`cpu.goose` and `src/cpu.h`) until goose's
std has them: there they are `cpu::mul_wide` and so on.

A running record of the speed work on the public-key code: each technique,
the reason it helps, where it comes from, and what it measured. Figures are
operations per second on an Apple M1 (clang) unless stated otherwise, from
`examples/speed.goose`; "Rust" is RustCrypto's software build on the same
machine (`scripts/speed_vs_rust.py`).

Goose compiles to C, and rustc emits LLVM IR as clang does, so neither
language is faster by itself: what separates two implementations is the
operations the source lets the compiler see and the algorithms on top of
them. Every gap measured so far came from one of those two.

## Where it stands

Goose / Rust 1.100 (software build), Apple M1, all at once on an idle
machine (2026-11-24); above 1 is faster than Rust.

| Public key | Goose / Rust | | BigInt (256 to 65,536 bits) | Goose / Rust |
|---|---:|---|---|---:|
| X25519 | 1.28 | | mul | 1.21–1.63 |
| Ed25519 sign / verify | 1.09 / 1.04 | | sqr | 1.22–2.40 |
| P-224 ECDH / sign / verify | 1.55 / 2.70 / 2.84 | | divmod | 1.25–1.84 |
| P-256 ECDH / sign / verify | 1.12 / 2.11 / 1.93 | | add / sub | 1.17–3.61 |
| P-384 ECDH / sign / verify | 1.64 / 3.00 / 2.86 | | shl / shr | 1.34–2.41 |
| P-521 ECDH / sign / verify | 0.97 / 2.13 / 1.69 | | modpow 1024 / 2048 | 1.46 / 1.54 |
| RSA-2048 / 3072 / 4096 sign | 1.19 / 1.22 / 1.22 | | gcd-1024 | 1.48 |
| RSA verify | 2.79–2.94 | | modinv-1024 | 7.30 |

Ed25519 verification here decodes the public key at every call, as
`ed25519_verify` does; with a key decoded once (`ed25519_verify_key`,
which is what Rust's benchmark measures) it is 1.24.

| Symmetric (MB/s) | Goose | Rust, software | Goose / Rust | Rust, CPU instructions |
|---|---:|---:|---:|---:|
| AES-128-GCM / AES-256-GCM | 234 / 188 | 174 / 139 | 1.34 / 1.35 | 1,931 / 1,835 |
| AES-128-CTR / AES-256-CTR | 329 / 246 | 237 / 179 | 1.39 / 1.37 | 8,367 / 6,545 |
| AES-128-CBC / AES-256-CBC | 81 / 61 | 60 / 45 | 1.34 / 1.36 | 1,381 / 972 |
| AES-128-CFB / OFB | 75 / 75 | 60 / 60 | 1.25 / 1.25 | 1,502 / 1,402 |
| ChaCha20 | 1,172 | 676 | 1.73 | 1,239 |
| ChaCha20-Poly1305 | 733 | 474 | 1.55 | 681 |
| SHA3-256 | 631 | 606 | 1.04 | 616 |

| ML-KEM (op/s) | keygen | encaps | decaps | Goose / Rust |
|---|---:|---:|---:|---|
| ML-KEM-512 | 113,298 | 91,077 | 77,728 | 1.77 / 1.52 / 1.68 |
| ML-KEM-768 | 68,603 | 57,130 | 48,705 | 1.82 / 1.58 / 1.69 |
| ML-KEM-1024 | 43,631 | 38,171 | 32,961 | 1.77 / 1.58 / 1.66 |

The last column is Rust built for the M1's AES and vector instructions,
which Goose cannot reach without intrinsics; ChaCha20-Poly1305 is ahead
of it anyway.

On x86-64 (Hetzner, clang 17, before the symmetric work) the same code is
further behind: P-256 ECDH 0.40, the other curves' ECDH 0.58 to 0.72,
Ed25519 signing 0.66, RSA signing 0.86 to 0.92, BigInt mul 0.76 to 1.00,
with signing and verification on P-224, P-384 and P-521 ahead (1.07 to
1.42). See *Planned*.

## Goose primitives (draft patches to goose)

The work on the `benchmark1-u64` branches needs two additions to goose's
`std`, kept as patches in the goose repository's `benchmark1-u64` branch:

- `mul_hi(a, b)` and `mul_wide(a, b) -> hi, lo`: the 128-bit product of two
  u64 (`unsigned __int128` under clang and GCC, `__umulh` under MSVC, four
  32-bit products under TinyCC). Without it, multi-precision code has to
  use 32-bit limbs with u64 products: four times the word products of
  64-bit limbs.
- `add_carry(a, b, c) -> sum, carry` and `sub_borrow(a, b, c) -> diff,
  borrow` (Go's `bits.Add64`/`Sub64`). Written in Goose with masks, a
  carry costs a formula of five operations, and a P-256 multiplication on
  64-bit limbs ran half as fast. Since round 2 the sum and the carry come
  from one runtime call, `__builtin_addcll`/`__builtin_subcll` under clang
  (and GCC 14 on), `_addcarry_u64` under MSVC, an unsigned comparison
  elsewhere; see *x86-64* below for why the comparison alone did not make
  carry chains on x86.

Both were tested on macOS arm64 (clang), Linux x86-64 (clang 17) and
Windows x64 (MSVC), with goose's own suite, before round 2.

Round 2 adds a third patch, the CPU's crypto instructions (`aes_enc` and
the other rounds, `clmul`, whole-buffer `sha1_blocks`, `sha256_blocks`,
`sha512_blocks`, and `hardware_*()` to ask for them), each with a portable
constant-time fallback; see *CPU crypto instructions* below. The round 2
runtime changes (carries, `mul_wide`, 32-bit shifts, crypto instructions)
are not yet compiled with MSVC.

The round 2 goose changes are in `~/Dev/Goose/patches/`, a series made with
`git format-patch` against goose `benchmark1-u64` (02c4a265), applied in
this order with `git am`:

1. `benchmark-gs_arith.patch`: sum and carry from one runtime call, both
   halves of the product from one call, 32-bit shifts in 32 bits (std's
   signatures unchanged).
2. `benchmark-crypto_instructions.patch`: AES, `clmul`, SHA blocks.
3. `benchmark-prefer_clang.patch`: Linux tries `clang` before `gcc`
   (changes documented behaviour; optional).

## Field and modular arithmetic

### 64-bit limbs (`mont_mul64`, `mont_mul_fixed` on `u64[4]`)

Montgomery multiplication (CIOS) on `u64[N]` with `mul_wide` and
`add_carry`, generic over `N` so that each width is its own unrolled copy.
R is `2^256` for both `u32[8]` and `u64[4]`, so values in Montgomery form
are the same numbers in either representation, and the curve and key
constants need no change: limbs are paired on the way in and split on the
way out. The machine code has no data-dependent branch (checked with
`otool`: only the loop counter's `b.ne`; the reduction is `subs`/`sbcs`/
`csel`), and `scripts/ct_timing.py` finds no leak.

| P-256 | 32-bit limbs | 64-bit limbs | Rust | Goose / Rust |
|---|---:|---:|---:|---:|
| ECDSA sign | 4,792 | 12,399 | 7,917 | 1.57 |
| ECDSA verify | 2,197 | 6,207 | 4,858 | 1.28 |
| ECDH | 2,657 | 7,539 | 9,693 | 0.78 |

On Linux x86-64 (Hetzner, clang 17) the same change doubled P-256 (sign
2,716 → 5,179), and on Windows with MSVC it gave 1.8x.

### Dedicated Montgomery squaring (`mont_sqr64`)

A square needs each cross product `a[i] a[j]` once, doubled, plus the
`n` squares `a[i]^2`: about half the products of a multiplication, before
the reduction's `n^2`. Computed separately and then reduced (SOS form), a
Montgomery squaring takes about 3/4 of the word products. Squarings are
four in five of the multiplications of a 4-bit window exponentiation.
Measured: a 1024-bit exponentiation mod p, 530 → 471 µs.
Source: Gueron, *Efficient software implementations of modular
exponentiation*, ePrint 2011/239, which also describes "almost
Montgomery" multiplication (not used yet).

### R^2 mod m without 64 n doublings (`mont_r2`)

`R^2 mod m` was built by doubling 1 a total of `64 n` times, each a pass
over m with a conditional subtraction: 460 µs for a 2048-bit modulus, at
every RSA signature (for n, p and q). Now: `2^(32 (n - 1)) < m` whenever
m's top limb is nonzero, so 32 doublings reach `R mod m`; with `32 n = a
2^s`, a odd, `a` more doublings give `R 2^a`, and `s` Montgomery squarings
(each doubles the exponent of 2) give `R 2^(32 n) = R^2`. About 50 steps,
their count fixed by n. 460 → 20 µs.

### Reduction of a double-width number (`mont_reduce`)

`x mod p` for x up to twice p's width, as RSA's CRT needs (c mod p, c mod
q), went a bit at a time (2048 shift-and-subtract passes). Now `x = lo + hi
R`: `lo R^2 / R / R = lo` and `hi R^2 / R = hi R`, three Montgomery
multiplications and a modular addition, each valid because one operand is
below R and the other below m. 100 → a few µs.

## RSA private-key operation

### Exponentiation on 64-bit limbs (`mont_modexp64`)

The constant-time fixed-window exponentiation (4-bit windows, every table
entry scanned) runs on `u64[N]` for the common widths (512 to 4096 bits),
falling back to 32-bit limbs for others. This alone took RSA-2048 signing
from 113 to 301 op/s; one 1024-bit exponentiation (half a signature's CRT)
then took 530 µs, 471 with the dedicated squaring.

### Public exponent by square-and-multiply (`mont_modexp_public`)

Blinding computes `r^e` and the fault check `m^e`, both with the public e
(65537). The windowed exponentiation builds a 16-entry table and processes
every window; square-and-multiply on e's bits (branching on e only, so the
time does not depend on r or m) needs 17 squarings and one multiplication.
83 → 32 µs each.

### Blinding without a constant-time inversion (`rsa_blind_inverse`)

Blinding needs `1/r mod n` for a random r. The constant-time inversion
(`ct_mod_inv`, Möller's binary method, 64 n steps) took 1,350 µs, more than
both exponentiations together. Instead, invert `r s` for a fresh random s
in variable time and multiply by s: `r s` is uniform and independent of r
and of the key, so the inversion's timing reveals nothing about either.
This is BoringSSL's `bn_mod_inverse_blinded`. Listed in
`scripts/ct_audit.py` with that reason.

### Lehmer's extended Euclid (`modinv`)

The variable-time inversion was textbook Euclid: about 1,200 long divisions
for 2048 bits, both cofactors kept, copies at every step (523 µs). Lehmer's
form (Knuth, TAOCP 4.5.2, Algorithm L) takes the quotients from the leading
62 bits in single precision while two bounds agree on them, and applies
them to the full numbers as one 2x2 matrix: about 30 bits of progress for a
few multiplications by one-word factors. Only a's cofactor is kept.
523 → 123 µs. Every caller of `modinv` gains (DSA verification, BigInt).

### Result

| RSA-2048 sign | µs | op/s |
|---|---:|---:|
| start (32-bit limbs) | 8,850 | 113 |
| 64-bit exponentiation | 3,320 | 301 |
| + fast R^2, blinded inversion, Montgomery reduction | 1,956 | 511 |
| + public-exponent square-and-multiply | 1,745 | 573 |
| + dedicated squaring | 1,614 | 620 |
| + Lehmer inversion | 1,212 | 825 |
| Rust (`rsa` crate, num-bigint-dig) | 1,372 | 729 |

The `rsa` crate's private operation is blinded but not constant time
(RUSTSEC-2023-0071); the one here is both.

| Goose / Rust (M1) | 2048 | 3072 | 4096 |
|---|---:|---:|---:|
| sign | 1.13 | 1.18 | 1.20 |

### Public-key operation

Verification and encryption both run `mont_modexp_public` on 64-bit limbs
(R^2 from `mont_r2`), constant time in x whether x is secret (an
encryption's padded message) or not. Verification went through BigInt's
32-bit `modpow` before, level with Rust.

## Elliptic curves

### Jacobian coordinates for k p on the a = -3 curves (`fx_mul_jac`)

The complete formulas of Renes, Costello and Batina (2016) need no special
cases, but their doubling costs 8M + 3S. In Jacobian coordinates (x =
X/Z^2, y = Y/Z^3) the a = -3 doubling (EFD `dbl-2001-b`) is 3M + 5S, and
doublings are four in five of the operations of a 4-bit window k p. The
Jacobian addition (EFD `add-2007-bl`, 11M + 5S) is not complete, so:

- an input at infinity (Z = 0) is handled by selecting the other input
  afterwards, in constant time (`fx_jadd`);
- p = q cannot occur: the accumulator is `16 a p` with `16 a + w <= s < n`
  when the window `w p` is added to it, so the two are equal only when both
  are infinity; the scalars reaching `ec_mul` are checked below n
  (`ec_scalar`);
- p = -q gives Z3 = 0, the point at infinity, correctly;
- the table is built with doublings for the even entries and additions of
  p for the odd ones, never p + p.

Brainpool and secp256k1 (a != -3) keep the complete formulas. Renes's own
measurements put the complete formulas 1.38x behind incomplete ones for
OpenSSL's P-256 ECDH. Source: the Explicit-Formulas Database,
https://hyperelliptic.org/EFD/g1p/auto-shortw-jacobian-3.html.

| ECDH (M1) | complete | Jacobian | Rust |
|---|---:|---:|---:|
| P-224 | 3,635 | 4,630 | 7,498 |
| P-256 (64-bit limbs) | 7,539 | 9,916 | 9,713 |
| P-384 | 805 | 1,099 | 2,564 |
| P-521 | 406 | 521 | 2,194 |

### Ed25519: base-point table, dedicated doubling, signing key

Signing computed the public key `a B` again at every signature, then `r
B`, each by the generic 4-bit window method: a 16-entry table built at run
time, 256 doublings done by the complete addition (9M), and 64 additions.
Three changes:

- **Dedicated doubling** (EFD `dbl-2008-hwcd` with a = -1): 4M + 4S.
- **Precomputed base-point table** (`ED_BTAB`, generated by
  `scripts/ed25519_table.py`): `j 256^i B` for 32 rows i and j = 1..8, each
  as `(y + x, y - x, 2 d x y)`. The scalar is recoded into 64 signed digits
  in [-8, 8]; k B is the sum of the odd digits' entries, times 16 (four
  doublings), plus the even digits' entries: 64 mixed additions (7M) and 4
  doublings in place of 256 doublings and 64 additions. Each row is
  scanned whole and the digit's sign applied with masks (swap y + x and
  y - x, negate 2 d x y), so the time does not depend on the scalar. This
  is ref10's `ge_scalarmult_base` (Bernstein, Duif, Lange, Schwabe and Yang,
  *High-speed high-security signatures*, 2011).
- **A signing key** (`ed25519_key`, `ed25519_sign_key`): the secret scalar,
  nonce prefix and public key derived once, as Go's 64-byte private key and
  Rust's `SigningKey` hold the public key. It is built from the seed only:
  signing one message under two public keys would give two S with the same
  r, and their difference reveals the secret scalar.

Verification gains the table for `S B` and the doubling inside `k A`.

| Ed25519 (M1) | before | after | Rust | Goose / Rust |
|---|---:|---:|---:|---:|
| sign (key) | 3,371 | 23,082 | 79,121 | 0.29 |
| sign (seed) | 3,371 | 14,301 | | |
| verify | 3,641 | 7,179 | 32,717 | 0.22 |

What remained was the field (ten 25.5-bit limbs: 100 64-bit products per
multiplication where five 51-bit limbs need 25 128-bit ones) and a
variable-time verification; both are done below, in *X25519 and Ed25519*.

## Elliptic curves on 64-bit limbs: P-224, P-384, P-521, k G and verification

Figures from a machine shared with other jobs while the work was done: each step was measured against the previous build in one locked run, so the steps compare, while the final figures are in the summary at the top.

### Start

| op/s | P-224 | P-256 | P-384 | P-521 |
|---|---:|---:|---:|---:|
| ECDH | 4,440 | 9,322 | 1,007 | 499 |
| ECDSA sign | 6,004 | 11,902 | 1,534 | 719 |
| ECDSA verify | 2,842 | 5,987 | 669 | 317 |

Only P-256 ran on 64-bit limbs; the other three multiplied 32-bit limbs.

### Every curve on 64-bit limbs (`fx_*` on `u64[nl / 2]`)

**What.** The fixed-width engine now runs only on `u64[N]`: N = 4 for
the 256-bit curves and P-224, 6 for P-384 and brainpoolP384r1, 8 for
brainpoolP512r1, 9 for P-521. The u32 engine (`mont_mul_fixed` on
`u32[N]`, `p521_mont_mul`) and its overloads are gone; the generic field
functions (`fx_add_mod`, `fx_sub_mod`, `fx_sel`, `fx_load`, `fx_put`) use
`add_carry`/`sub_borrow` once for every width. `fmul` (the `Curve`-level
multiplication) and `nmul` go through the same `u64` code, so the
scalar arithmetic of signing and verification moved too.

**Why it needs no conversions.** Montgomery form depends on R = 2^(32 nl);
values are the same numbers in `u32[2N]` and `u64[N]` as long as nl is
even. P-224 is therefore carried in 8 limbs (its top limb zero, R =
2^256) and P-521 in 18. Montgomery multiplication is correct for any odd
m below R, and `ec_r2` computes R^2 mod m for an m with zero top limbs
(`mont_r2` at m's own width, then 64 doublings per extra limb).
Everything that counted bits from the limb count now uses the curve's
`bits`: the number of windows of k P, the comb's spacing d = bits / 4
rounded up (P-521's comb points were regenerated for d = 131), and the
sliding windows of verification. `fx_pow` skips the exponent's leading
zero windows (public).

**Dedicated squaring.** `fxq` / `fx_sqr` beside `fxm`: `mont_sqr64` for 6,
8 and 9 limbs, used for every square in the formulas (`fx_jdbl`,
`fx_jadd`, `fx_to_jac`, the complete doublings) and in `fx_pow`.

**P-521 (`p521_mul`, `p521_sqr`, `p521_fold`).** p = 2^521 - 1, so its
field elements are kept in plain form (R = 1: `r2p` is 1, `to_mont` is
the identity) and multiplied without a Montgomery reduction: the 1042-bit
product t = hi 2^521 + lo is hi + lo mod p (2^521 = 1), folded once more
and p taken off when it is reached; 81 word products (45 for a square)
and shifts. `ec_decode_compressed`'s square root runs through the
engine's `fx_inv` (it called `mont_modexp` with Montgomery constants that
no longer exist for P-521).

| op/s | P-224 | P-384 | P-521 |
|---|---:|---:|---:|
| ECDH | 4,440 → 10,675 | 1,007 → 3,514 | 499 → 1,808 |
| ECDSA sign | 6,004 → 13,775 | 1,534 → 4,683 | 719 → 2,319 |
| ECDSA verify | 2,842 → 6,872 | 669 → 2,099 | 317 → 1,141 |

P-256 unchanged (it was on this path already).

### k G: affine comb table, mixed additions (`fx_mul_base_jac`)

**What.** The comb's 15 points (sums of G, 2^d G, 2^2d G, 2^3d G) are
precomputed in affine form by `scripts/ec_comb_points.py` (now emitting
all 15, `--write` updates `ec.goose`), loaded with Z = 1, and on the a =
-3 curves added to a Jacobian accumulator by the mixed formula (EFD
`madd-2007-bl`, 7M + 4S, `fx_jmadd`), with the Jacobian doubling
(3M + 5S). Before: projective complete formulas (12M per addition, 8M +
3S per doubling), and 11 additions at run time to build the table.

**Constant time.** Every column does the scan of the whole table (x and y
only), the mixed addition and a masked selection: a column of 0 keeps the
accumulator, an accumulator at infinity takes the entry. The formula's
exceptions cannot occur: before the addition at column j the
accumulator is A G with A = sum of 2^(t d) a_t, a_t even, and the entry
E G with bits c_t in the same positions; A + E <= s < n, so A G = +-E G
only when A = E = 0 (the column-0 case, selected away). Brainpool and
secp256k1 (a != -3) keep the complete formulas with the same table.

Source: Lim and Lee's comb; the EFD,
https://hyperelliptic.org/EFD/g1p/auto-shortw-jacobian-3.html.

### Verification: Jacobian, variable time (`fx_mul2_jac_vartime`)

**What.** u1 G + u2 Q on the a = -3 curves: the comb for u1 (affine
entries, `fx_jmadd_vartime`) interleaved with the width-5 NAF of u2
(`ec_wnaf_vartime`) over Q, 3Q, ..., 15Q in Jacobian coordinates
(`fx_jadd_vartime`, negation for negative digits), the doublings shared.
The variable-time additions are complete by branching on public values:
infinity, H = 0 with S1 = S2 (a doubling) or not (infinity). Leading
doublings of infinity are skipped. All are named `*_vartime`, and
`ecdsa_verify_digest` was already listed in `scripts/ct_audit.py`.

**No inversion for the final check (`ec_x_is`).** x(R) mod n = r is
checked as X = r Z (x = X/Z) or, when r + n < p, X = (r + n) Z, instead of
inverting Z: one field inversion fewer per verification.

### Combined effect of the two (measured together)

| op/s | P-224 | P-256 | P-384 | P-521 |
|---|---:|---:|---:|---:|
| ECDSA sign | 13,775 → 16,812 | 11,236 → 15,305 | 4,431 → 6,275 | 2,300 → 3,018 |
| ECDSA verify | 5,719 → 9,886 | 4,375 → 8,620 | 2,155 → 3,373 | 1,124 → 1,491 |

(same locked run, previous build first; ECDH is untouched by these).

### P-256's reduction (`p256_mul`, `p256_sqr`, `p256_reduce`)

**What.** -1/p mod 2^64 = 1 for P-256's p = 2^256 - 2^224 + 2^192 + 2^96
- 1, so a reduction step's factor is the low limb t0 itself, and t + t0 p
= (t - t0) + t0 (p + 1) with p + 1 = 2^96 + (2^64 - 2^32 + 1) 2^192: the
low limb cancels and the step adds t0 2^32 (a shift) and one word product
to the limbs above (`p256_step`). The product (16 word products, 10 for a
square) is computed first and its low half reduced in four steps, then
the high half added: 20 and 14 word products where `mont_mul64` takes 32.
Selected by the engine's `special` flag (`ec_special`: P-256's or
P-521's p; n keeps the generic code). Same Montgomery form as before.

**Measured.** Field operation alone (dependent chain): `mont_mul64` 27 ns,
`p256_mul` 24 ns, `p256_sqr` 16 ns. Whole operations, the same locked
run:

| P-256 op/s | before | after |
|---|---:|---:|
| ECDH | 9,284 | 9,685 |
| ECDSA sign | 15,425 | 15,655 |
| ECDSA verify | 8,628 | 8,786 |

At four limbs the time is in the carry chains more than in the
products, so fewer products gain less than their count suggests.

### k P: signed 5-bit windows (`fx_mul_jac`, `ec_booth`)

**What.** Booth's recoding (BoringSSL's
`ec_GFp_nistp_recode_scalar_bits`): window w's digit, from bits 5w - 1 to
5w + 4, is in [-16, 16]; the table holds 0 to 16 P (the even entries by
doubling, the odd ones by adding P), it is scanned whole, and a negative
digit's y is negated by masked selection. bits / 5 + 1 additions where
4-bit windows took bits / 4 (P-256: 52 for 64, P-521: 105 for 131).

**The one exceptional case.** Before window i's addition the accumulator
is 32 A P and 32 A + d is the scalar's part from window i up. Above the
last window 32 A is below n / 32 + 32, so the incomplete addition never
meets p = +-q except at infinity (selected). In the last window, though,
32 A = n + d can occur with a negative digit, when s = n + 2d: then the
accumulator equals the selected entry, a doubling. Wycheproof's
`ecdh_secp521r1_ecpoint` case 633 (s = n - 18, digit -9; CVE-2017-10176)
found it. The last window's addition is `fx_jadd_complete`: the doubling
is computed too and selected, in constant time, when H = 0 and S1 = S2
with neither input at infinity. Tests: `(n - 2j) P` and `(n - 2j) G` for
j = 1 to 16 on every curve (`test/ec_engine.goose`).

| ECDH op/s | P-224 | P-256 | P-384 | P-521 |
|---|---:|---:|---:|---:|
| 4-bit windows | 10,658 | 9,879 | 3,702 | 1,923 |
| signed 5-bit | 11,251 | 9,823 | 4,003 | 2,072 |
| second run, 4-bit | 10,603 | 10,008 | 3,787 | 1,944 |
| second run, signed | 11,074 | 10,482 | 3,919 | 2,069 |

### Tried and dropped

- **Product scanning (Comba) for P-521**: one three-word accumulator per
  column, the products independent. 78 ns per multiplication against 68
  for rows, and the square slower (73 against 51): the M1 keeps the row
  form's carries in flight well enough.
- **P-521's own addition and subtraction** (two carry chains instead of
  three: t = a + b + 1, then t mod 2^521 less 1 when bit 521 is clear; a
  - b, then (d - borrow) mod 2^521): 10 to 15% faster each (11 ns against
  13), no change in a whole ECDH within the noise. Not kept.

### Result

Final build, mean of two runs in one locked run (Rust as measured before):

| op/s | start | now | Rust | now / Rust |
|---|---:|---:|---:|---:|
| P-224 ECDH | 4,440 | 11,425 | 7,498 | 1.52 |
| P-224 sign | 6,004 | 17,656 | 6,602 | 2.67 |
| P-224 verify | 2,842 | 10,386 | 3,669 | 2.83 |
| P-256 ECDH | 9,322 | 10,871 | 9,713 | 1.12 |
| P-256 sign | 11,902 | 16,661 | 7,928 | 2.10 |
| P-256 verify | 5,987 | 9,322 | 4,869 | 1.91 |
| P-384 ECDH | 1,007 | 4,063 | 2,564 | 1.58 |
| P-384 sign | 1,534 | 6,963 | 2,328 | 2.99 |
| P-384 verify | 669 | 3,671 | 1,281 | 2.87 |
| P-521 ECDH | 499 | 2,032 | 2,194 | 0.93 |
| P-521 sign | 719 | 3,285 | 1,545 | 2.13 |
| P-521 verify | 317 | 1,730 | 1,033 | 1.67 |

`scripts/ct_timing.py` (now with P-521 signing and ECDH beside P-256's)
finds no leak; Wycheproof's 80 EC files pass (22,412 tests, 0 failed).

### What is left

- **P-521 ECDH** is still behind Rust. Its time is the field's: a
  multiplication takes 68 ns, a square 51, an addition 13 (nine 64-bit
  limbs, carries through every limb). Rust's `p521` uses fiat-crypto's
  unsaturated form (nine limbs of 58 bits): products accumulate without
  carries, columns above the ninth fold back times 2 (2^522 = 2), and
  additions are limb-wise with no reduction. That is the next step, a
  separate representation for P-521's engine (it shares `u64[9]` with n's
  generic code today, so it needs its own type or flag).
- **Inversion by an addition chain** for p - 2 (P-521: 2^521 - 3 needs
  520 squarings and about 12 multiplications, against 131 now), and for
  P-256 and P-384; about 2% of an ECDH.
- **Booth windows for the non-a = -3 curves** (Brainpool, secp256k1),
  which keep the complete formulas and 4-bit windows.

## X25519 and Ed25519: radix 2^51, Straus, half-size scalars

Figures from a machine shared with other jobs while the work was done: each step was measured against the previous build in one locked run, so the steps compare, while the final figures are in the summary at the top.

| (M1, op/s) | start | radix 2^51 | lazy ladder | P1P1, scalars, Straus | inline field | + public key | inline points | half-size k | Rust | Goose / Rust |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| x25519 | 10,644 | 24,110 | 26,349 | 26,400 | 32,499 | 31,732 | 32,679 | 31,636 | 26,620 | 1.19 |
| ed25519-sign (key) | 23,172 | 40,376 | 40,374 | 71,607 | 79,330 | 79,362 | 81,225 | 79,786 | 79,121 | 1.01 |
| ed25519-sign-seed | 13,267 | 25,956 | 25,960 | 35,718 | 41,822 | 42,169 | 41,349 | 41,355 | | |
| ed25519-verify (bytes) | 6,712 | 15,034 | 15,074 | 24,901 | 28,419 | 28,160 | 28,838 | 31,913 | | |
| ed25519-verify-key | | | | | | 32,370 | 33,725 | 37,934 | 32,717 | 1.16 |

Runs of the same binary vary by about 3% between sessions (another one
gave the last column's verify-key 39,257 and sign 82,433), so sign is
level with Rust rather than ahead of it. The Rust verify line is the one
comparable with `ed25519-verify-key` (below).

### The field in radix 2^51 (`x25519.goose`)

What: a field element of GF(2^255 - 19) was ten signed limbs in radix
2^25.5 (ref10), so a multiplication took 100 64-bit products. It is now
five unsigned limbs in radix 2^51, as curve25519-donna-c64 and
curve25519-dalek: 25 products of 128 bits (std's `mul_wide`), each column
summed as a high and a low word with `add_carry`, limbs `i + j >= 5`
folded back times 19 (2^255 = 19 mod p); the factors `19 g[j]` are
computed once. A square takes 15 products, the cross terms once with one
factor doubled. `fe_mul_a24` multiplies each limb by 121665 with
`mul_wide` too, since 121665 2^51 does not fit a word.

Bounds, documented in the file and tested at their edges
(`test/x25519_field.goose` builds elements from raw limbs: 2^51 - 1,
2^51, 2^52 - 1, 2^54 - 1 into a multiplication, 2^55 - 304 as a
subtrahend, 2^51 + 2^18 - 1 into a lazy subtraction, and checks each
result's value against BigInt and that its limbs are reduced):

- "reduced" is every limb below 2^51 + 2^18; `fe_mul`, `fe_sq`, `fe_sub`,
  `fe_mul_a24`, `fe_carry` and `fe_from_bytes` return reduced elements;
- `fe_mul` and `fe_sq` accept limbs below 2^54. Then `19 g[j] < 2^59`, a
  column stays below 2^115, and column 4, which has no factor 19, below
  2^111, so `19 (c4 >> 51)` folded into limb 0 fits a word (curve25519-dalek
  makes the same argument);
- `fe_add` does not carry, so up to four reduced values may be summed
  before a multiplication;
- `fe_sub` computes `f + 16 p - g` and carries (16 p's limbs are 2^55 - 304
  and 2^55 - 16, so any subtrahend up to 2^55 - 304 is safe);
  `fe_sub_lazy` computes `f + 2 p - g` with no carry, for a reduced
  subtrahend (2 p's limbs, 2^52 - 38 and 2^52 - 2, are above a reduced
  limb).

The machine code (otool on the speed binary): `fe_mul` is 25 `mul`/`umulh`
pairs plus four `mul` by 19, the carries `adds`/`adc` or `adds`/`cset`,
no branch and no call; `fe_sq` is 93 instructions with no spill.

Source: Bernstein, *Curve25519: new Diffie-Hellman speed records* (2006)
and the donna-c64 code; curve25519-dalek's `backend/serial/u64/field.rs`.

Measured: x25519 10,644 → 24,110, and every Ed25519 line about doubled (table).

### The X25519 ladder

What: RFC 7748's step was already the cheapest formula (5M + 4S and one
multiplication by a24, the swap by masks). With the new field its four
subtractions became `fe_sub_lazy`: every subtrahend in the step is a
reduced value (an input of the step or a product), and no sum adds more
than two reduced values before it is multiplied, so none needs a carry.

Measured: x25519 24,110 → 26,349.

### Ed25519: completed coordinates, scalars mod L, Straus's verification

**Completed coordinates** (`EdP1P1`, `EdP2`, `EdCached`): as in ref10, an
addition or doubling stops at ((X : Z), (Y : T)), and the caller takes only
the products the next step needs: four (`ed_to_p3`) when an addition
follows, three (`ed_to_p2`, no T) when a doubling follows, which reads no
T. The doubling is ref10's `ge_p2_dbl` (4S); the addition `ge_add` (4M,
plus 4M to extended coordinates), the mixed one 3M. In `ed_mul_base` the
first three of the four doublings now skip T; in `ed_mul` the table holds
cached points (Y + X, Y - X, Z, 2 d T), so `2 d T` is not recomputed per
addition. Source: Bernstein et al., *High-speed high-security signatures*
(2011), and its ref10 code.

**Scalars mod L** (`sc_mont_mul`, `ed_reduce`, `ed_muladd`): `ed_reduce`
went through `ct_reduce`, a shift-and-subtract per bit (512 passes of an
8-limb shift and conditional subtraction for a hash), three times per
signature; `ed_muladd` recomputed R^2 mod L with `mont_r2` each time. Now
a Montgomery multiplication on four 64-bit limbs with L's constants
precomputed (-1/L mod 2^64, 2^256 mod L, 2^512 mod L, from Python and
tested against BigInt): `x = lo + hi 2^256` gives `x mod L = mont(lo, R) +
mont(hi, R^2)`, two multiplications and an addition, and `r + k a =
mont(mont(k, a), R^2) + r`. Constant time (`sub_borrow` and masks), and
self-contained: ed25519 no longer imports bignum.mont.

**Verification in variable time** (`ed_double_mul_tab_vartime`):
`[8][S]B == [8]R + [8][k]A` was two constant-time scalar multiplications
(`ed_mul_base` and the 4-bit window `ed_mul`) and an addition. It is now
`[8](S B - k A - R) == O`, the same equation, with `S B - k A` by Straus's
method: one chain of about 253 doublings, the width-5 NAF of k over a
table of -A, -3A, ..., -15A (built once per key), and the width-8 NAF of S
over `ED_BNAF`, the 64 odd multiples B, 3B, ..., 127B as affine Niels
points (generated with ED_BTAB by `scripts/ed25519_table.py`): about 42
additions and 28 mixed additions. The identity test is on the last
doubling's completed coordinates (X = 0, Y = T), so it needs no
conversion. Only public values reach it: the key, R, S (checked below L
first) and k = H(R, A, M); both encodings are decoded strictly before
it, and the cofactored equation is unchanged, so the same signatures are
accepted (`test/ed25519_vectors.goose` builds one with R + T, T of order
8, which only the cofactored equation accepts). `ed_verify_key_dom` is
listed in `scripts/ct_audit.py` for calling a `_vartime` function. The
NAF is curve25519-dalek's `non_adjacent_form`; Straus, *Addition chains
of vectors* (1964).

Measured: sign 40,374 → 71,607 (mostly `ed_reduce`: three bit-serial reductions were about a third of a signature), verify 15,074 → 24,901.

### Inlining the field multiplication

`fe_mul` and `fe_sq` are `inline fn`. Out of line, every call passes its
40-byte operands through memory (arm64 passes such structs by reference
to a copy) and returns through memory, and the 254 squarings of an
inversion or square root are one dependency chain, where the store and
reload sit on the critical path. Inlined, the compiler keeps the limbs in
registers across consecutive operations and interleaves independent
ones. Cost: about 50 KB of code in the speed binary.

Measured: x25519 26,400 → 32,499, sign 71,607 → 79,330, verify 24,901 → 28,419.

### A decoded public key (`ed25519_public_key`, `ed25519_verify_key`)

Rust's `ed25519-verify` line verifies under a `VerifyingKey`, whose point
was decompressed once outside the loop; `ed25519_verify` here decodes A
(a square root, about 255 squarings) at every call. `Ed25519PublicKey`
holds the encoding and the odd multiples of -A, made once by
`ed25519_public_key`; `ed25519_verify_key` then decodes only R. Go's
`ed25519.Verify` decodes the key every call, as `ed25519_verify` does.
`examples/speed.goose` reports both: `ed25519-verify` and
`ed25519-verify-key`, the one comparable with Rust's line. Measured: 28,160
from bytes, 32,370 with the decoded key.

### Inlining the point formulas

`ed_to_p3`, `ed_to_p2`, `ed_dbl_p1p1` and the four additions to completed
coordinates are `inline fn` (about 33 KB more code), and the final
identity test reads the last doubling's completed coordinates (3M less).
Measured: verify-key 32,370 → 33,725, sign 79,362 → 81,225 (within the
noise for sign).

### Half-size scalars for verification (`ed_check_halves_vartime`)

What: Pornin's method (*Optimized lattice basis reduction in dimension 2,
and fast Schnorr and EdDSA signature verification*, ePrint 2020/454).
Lagrange's reduction of the lattice {(x, y): x = y k mod L}, from the
basis (L, 0), (k, 1), with his binary steps (u -= 2^s v, s from the bit
lengths of the inner product and |v|^2), stops at v = (c0, c1) with c0^2 +
c1^2 < 2^254; such a vector exists since the lattice's determinant is L
< 2^253. Multiplying `S B = R + k A` by c1 gives `(c1 S mod L) B = c1 R + c0
A` up to points of order 8, so the cofactored check becomes `[8]((c1 S mod
L) B - c0 A - c1 R) == O`: four scalars of at most 128 bits (c0 and c1 by
width-5 NAFs over odd multiples of -A, kept in the public key, and of -R;
the two halves of `c1 S mod L` by width-8 NAFs over `ED_BNAF` and
`ED_BNAF128`, the odd multiples of 2^128 B), about 128 doublings instead
of 253, and as many additions as before.

The norms and the inner product are 512-bit two's-complement integers on
`u64[8]`, using only as many limbs as the larger norm needs; the
coordinates are kept mod 2^128, which gives c0 and c1 exactly since they
are below 2^127. The equivalence needs `c0 = c1 k mod L` and `c1 != 0 mod
L`; both are checked at run time (two Montgomery multiplications), and if
either failed, or the reduction ran past 2000 steps, verification would
take the full-size Straus path (`ed_check_full_vartime`) instead; none has
been seen. The reduction averages 94 steps for random k, about 10% of a
verification after making its shifted additions skip the limbs below the
shift.

Tests: c0 = c1 k mod L, c0^2 + c1^2 < 2^254 and c1 != 0 against BigInt for
205 values of k (0, 1, 2, L - 1, 2^252, random); the halves check, the
full-size one and `ed25519_verify` agree on valid signatures, changed
messages, changed S, and the R + T signature.

Measured: verify-key 33,725 → 37,934, verify from bytes 28,838 → 31,913.
The first version lost most of the gain to a helper that copied a
160-byte completed point in and out four times per doubling, also for
zero digits (34,201 then); branching on the digit before the call fixed
it.

### What remains

- The lattice reduction could take Lehmer-style steps on the top 64
  bits of the norms (most of its 94 steps), as Pornin's own code does.
- The square root in decoding and the inversion in encoding are 254
  dependent squarings each; nothing shortens that chain short of a
  different exponentiation (or Bernstein-Yang inversion for encoding).

## BigInt on 64-bit words

Figures from a machine shared with other jobs while the work was done: each step was measured against the previous build in one locked run, so the steps compare, while the final figures are in the summary at the top.

The representation did not change: a BigInt is still a sign and `mag:
u32[>..]`, which ec, rsa, dsa and the tests read limb by limb. The
kernels pair the limbs into 64-bit words internally.

### Word kernels (`w_mul_school`, `w_sqr_school`, `w_mul_kara`, `w_div_knuth`)

Multiplication and division worked on 32-bit limbs with u64 products: four
times the word products of 64-bit limbs with 128-bit products. They now
pack the operands into `u64` words on the data stack (`pack`, a `u64[>..<]`
that costs a pointer bump), run on words with std's `mul_wide`,
`add_carry` and `sub_borrow`, and split the result back into limbs
(`unpack`). The packing is linear and does not show even at 256 bits.

- **Schoolbook product**: a row per word of the shorter operand, the first
  row a plain product (`w_mul_1`), no zeroing of the result.
- **Squaring**: the cross products `a[i] a[j]`, i < j, once, then a single
  pass that doubles them and adds the squares on the diagonal.
- **Karatsuba** for products and squares, as before but on words.
- **Division**: Knuth's Algorithm D on words. Each quotient word comes from
  Möller and Granlund's 3-by-2 division (`div_3by2`: two `mul_wide`s and no
  hardware division, with the reciprocal of the divisor's top two words
  computed once per division, `recip_3by2`); it is exact for the top three
  words, so it is right or one too large and Knuth's `v[n-2]` test loop is
  gone. The multiply-subtract covers only the divisor's other words, its
  borrow taken from the 3-by-2 remainder (GMP's `sbpi1_div_qr`). The one
  128-by-64 division a reciprocal needs is Hacker's Delight's `divlu` on
  the hardware's 64-bit division. A one-word divisor takes one Möller and
  Granlund 2-by-1 division per word (`w_div_1`).

Sources: Möller and Granlund, *Improved division by invariant integers*,
IEEE Trans. Computers 60(2), 2011 (Algorithms 4, 5 and 6); Knuth, TAOCP
vol. 2, 4.3.1; Warren, *Hacker's Delight*, 9-4 (`divlu`); GMP's
`mpn/generic/sbpi1_div_qr.c`.

At this step Karatsuba started at 24 words for products and 32 for squares
(tuned below), and the multiply-subtract still had one carry chain:

| op/s | 32-bit limbs | words | after / before | Rust | after / Rust |
|---|---:|---:|---:|---:|---:|
| mul-256 | 6,726,242 | 19,168,236 | 2.85 | 17,223,504 | 1.11 |
| mul-1024 | 716,869 | 4,513,432 | 6.30 | 3,707,887 | 1.22 |
| mul-4096 | 79,002 | 443,449 | 5.61 | 323,580 | 1.37 |
| mul-16384 | 8,277 | 45,298 | 5.47 | 31,713 | 1.43 |
| mul-65536 | 902 | 4,861 | 5.39 | 3,965 | 1.23 |
| sqr-256 | 8,208,084 | 19,999,028 | 2.44 | 17,075,302 | 1.17 |
| sqr-1024 | 1,247,320 | 5,675,528 | 4.55 | 3,695,921 | 1.54 |
| sqr-4096 | 127,000 | 513,262 | 4.04 | 324,964 | 1.58 |
| sqr-16384 | 13,120 | 52,745 | 4.02 | 31,368 | 1.68 |
| sqr-65536 | 1,432 | 5,686 | 3.97 | 3,942 | 1.44 |
| divmod-256 | 4,729,984 | 9,947,710 | 2.10 | 5,831,580 | 1.71 |
| divmod-1024 | 576,961 | 1,820,892 | 3.16 | 1,245,624 | 1.46 |
| divmod-4096 | 41,561 | 160,571 | 3.86 | 133,326 | 1.20 |
| divmod-16384 | 2,698 | 11,027 | 4.09 | 14,226 | 0.78 |

### Two borrow chains in the multiply-subtract (`w_submul_1`)

The division's inner loop folded the subtraction's borrow into the
product's carry word (`c = ph + c1 + c2`). That chains each word's add,
subtract, flag and add: four dependent operations per word. Kept apart,
the product's carry (`adds`/`adc`) and the subtraction's borrow
(`subs`/`ccmp`/`cset`) are two chains of two operations that the core
runs side by side, and they meet once at the end (the sum is below 2^64,
as `a b < 2^64 B^n`).

| op/s | one chain | two chains | after / before | Rust | after / Rust |
|---|---:|---:|---:|---:|---:|
| divmod-256 | 9,927,048 | 9,907,462 | 1.00 | 5,831,580 | 1.70 |
| divmod-1024 | 1,827,072 | 2,166,102 | 1.19 | 1,245,624 | 1.74 |
| divmod-4096 | 160,426 | 222,668 | 1.39 | 133,326 | 1.67 |
| divmod-16384 | 10,992 | 16,540 | 1.50 | 14,226 | 1.16 |

### Thresholds in words

Measured with schoolbook against Karatsuba at each size (now
`examples/bench.goose` on words). The word schoolbook is fast enough that
Karatsuba only pays from 32 words (2048 bits) for products and 80 words
(5120 bits) for squares, whose schoolbook does half the products: `KARA_WORDS
= 32`, `KARA_SQR_WORDS = 80`; thresholds of 12 to 20 words (the old 40
limbs) were slower from 24 to 128 words. Toom-3 was not needed: with
Karatsuba on words, products are 1.3-1.6x num-bigint at 16384 and 65536
bits.

### modpow on words (`modpow_odd`, `w_redc`)

The variable-time `modpow` of an odd modulus ran its Montgomery products
on 32-bit limbs (`mul_school`/`mul_kara` and a limb `redc`), so it did not
gain from the kernels above by itself. It now keeps the modulus, the window
table and the accumulator as words (R = 2^(64 n)), `-1/m mod 2^64` by
Newton's iteration, and reduces with a row of `w_addmul_1` per word. An
even modulus multiplies and divides, and gains through those.

With the thresholds above:

| op/s | limbs | words | after / before | Rust | after / Rust |
|---|---:|---:|---:|---:|---:|
| modpow-1024 | 423 | 2,329 | 5.51 | 1,998 | 1.17 |
| modpow-2048 | 57.0 | 353 | 6.19 | 289 | 1.22 |
| modpow-4096 | 7.0 | 50.0 | 7.14 | 38.2 | 1.31 |

### Addition and subtraction on limb pairs (`add_limbs`, `sub_limbs`)

`mag_add` and `mag_sub` pushed one limb at a time: a capacity check per
limb and a carry chain per 32 bits. Now the result is sized once, and the
loop reads two limbs of each operand as one word (`lo | hi << 32`, which
clang turns into one 64-bit load), adds them with `add_carry` and writes
the two halves (one 64-bit store): one carry per 64 bits. Four words to an
iteration: the loop's overhead halves and clang chains the four carries
with conditional selects rather than a flag-to-register round trip per
word. Past the shorter operand only the carry runs, then the rest is a
copy (`copy_into`, a `memcpy`). Written as `while i + 7 < y.len` with
indices `i + k`, every bounds check is elided (`--bce-lines`).

| op/s | push | limb pairs | after / before | Rust | after / Rust |
|---|---:|---:|---:|---:|---:|
| add-256 | 29,873,246 | 29,572,896 | 0.99 | 12,906,970 | 2.29 |
| add-1024 | 26,403,922 | 27,207,510 | 1.03 | 11,980,677 | 2.27 |
| add-4096 | 7,972,058 | 17,768,424 | 2.23 | 5,906,920 | 3.01 |
| add-16384 | 1,950,180 | 4,893,126 | 2.51 | 2,234,733 | 2.19 |
| add-65536 | 483,564 | 1,360,332 | 2.81 | 628,721 | 2.16 |
| sub-256 | 29,205,838 | 30,303,946 | 1.04 | 27,226,170 | 1.11 |
| sub-1024 | 24,318,682 | 27,934,776 | 1.15 | 22,644,868 | 1.23 |
| sub-4096 | 7,649,040 | 16,259,430 | 2.13 | 11,068,158 | 1.47 |
| sub-16384 | 1,928,110 | 4,914,788 | 2.55 | 4,333,165 | 1.13 |
| sub-65536 | 480,845 | 1,357,466 | 2.82 | 1,250,184 | 1.09 |

### Shifts that vectorize (`shl_limbs`, `shr_limbs`)

`mag_shl` and `mag_shr` pushed a limb at a time and tested `i + 1 < a.len`
in the loop. Each output limb depends only on two input limbs, never on a
carry, so over slices `lo = a[..n-1]`, `hi = a[1..]` of equal, asserted
length the loop is `r[i] = lo[i] >> s | hi[i] << (32 - s)` with no checks
and clang vectorizes it with NEON, four limbs at a time.

| op/s | push | vectorized | after / before | Rust | after / Rust |
|---|---:|---:|---:|---:|---:|
| shl-256 | 30,465,288 | 27,297,642 | 0.90 | 14,764,129 | 1.85 |
| shr-256 | 29,492,326 | 27,204,952 | 0.92 | 18,100,269 | 1.50 |
| shl-1024 | 26,582,360 | 24,730,916 | 0.93 | 14,493,920 | 1.71 |
| shr-1024 | 25,393,654 | 25,292,038 | 1.00 | 17,168,878 | 1.47 |
| shl-4096 | 12,100,006 | 18,756,000 | 1.55 | 8,463,117 | 2.22 |
| shr-4096 | 9,543,686 | 19,881,098 | 2.08 | 15,043,271 | 1.32 |
| shl-16384 | 3,412,250 | 9,625,252 | 2.82 | 5,459,633 | 1.76 |
| shr-16384 | 3,023,212 | 10,517,312 | 3.48 | 7,715,019 | 1.36 |
| shl-65536 | 879,382 | 3,269,344 | 3.72 | 2,100,329 | 1.56 |
| shr-65536 | 791,736 | 3,505,022 | 4.43 | 2,747,625 | 1.28 |

### Two rows at a time (`w_addmul_2`)

A schoolbook row `r += a b_i` is one carry chain: each word's carry waits
for the previous word's addition, two dependent operations per word, while
the two multiplications per word have room to spare. `w_addmul_2` adds
`a (b_i + b_{i+1} B)`: row i + 1 runs a word behind row i, each with its
own carry, so at each word the core works on two independent chains (the
second consumes the first's sum word, a forward dependency, not a carried
one). This is GMP's `addmul_2` idea. Each chain's sum stays below B^2:
`r + a b + c <= (B - 1) + (B - 1)^2 + (B - 1) = B^2 - 1`.

The same pairing applies to the squaring's rows (rows i and i + 1 share the
operand suffix `a[i + 2..]`, after the single product `a[i + 1] a[i]`) and
to Montgomery reduction (`w_redc`: row i + 1's factor `t[i + 1] m0i` needs
`t[i + 1]` after row i, which row i's first two words settle; the rest of
both rows then run side by side).

Products (`w_mul_school`):

| op/s | one row | two rows | after / before | Rust | after / Rust |
|---|---:|---:|---:|---:|---:|
| mul-256 | 19,377,350 | 19,139,942 | 0.99 | 17,223,504 | 1.11 |
| mul-1024 | 4,398,186 | 5,018,422 | 1.14 | 3,707,887 | 1.35 |
| mul-4096 | 436,034 | 476,214 | 1.09 | 323,580 | 1.47 |
| mul-16384 | 44,452 | 48,182 | 1.08 | 31,713 | 1.52 |
| mul-65536 | 4,777 | 5,169 | 1.08 | 3,965 | 1.30 |

Squares (`w_sqr_school`):

| op/s | one row | two rows | after / before | Rust | after / Rust |
|---|---:|---:|---:|---:|---:|
| sqr-256 | 19,247,112 | 19,407,420 | 1.01 | 17,075,302 | 1.14 |
| sqr-1024 | 5,227,442 | 6,919,466 | 1.32 | 3,695,921 | 1.87 |
| sqr-4096 | 605,374 | 689,319 | 1.14 | 324,964 | 2.12 |
| sqr-16384 | 62,575 | 69,972 | 1.12 | 31,368 | 2.23 |
| sqr-65536 | 6,665 | 7,480 | 1.12 | 3,942 | 1.90 |

Modular exponentiation (`w_redc`):

| op/s | one row | two rows | after / before | Rust | after / Rust |
|---|---:|---:|---:|---:|---:|
| modpow-1024 | 2,714 | 2,952 | 1.09 | 1,998 | 1.48 |
| modpow-2048 | 390 | 415 | 1.06 | 289 | 1.44 |
| modpow-4096 | 51.0 | 54.0 | 1.06 | 38.2 | 1.41 |

### Result

From the start of this work to the end, and against num-bigint (the Rust
figures are an earlier run on the same machine, not re-measured).
`mont-modexp` is `mont.goose`'s constant-time exponentiation, unchanged
here. Shifts of 256 and 1024 bits lost 5-8% (sizing the result and the
vectorized loop's setup cost more than they save at 8-32 limbs); they
stay 1.5-1.9x num-bigint.

| op/s | before | after | after / before | Rust | after / Rust |
|---|---:|---:|---:|---:|---:|
| add-256 | 29,782,390 | 30,386,760 | 1.02 | 12,906,970 | 2.35 |
| sub-256 | 28,938,544 | 30,646,108 | 1.06 | 27,226,170 | 1.13 |
| mul-256 | 6,723,240 | 19,386,236 | 2.88 | 17,223,504 | 1.13 |
| sqr-256 | 8,160,514 | 19,754,894 | 2.42 | 17,075,302 | 1.16 |
| shl-256 | 30,317,846 | 27,876,284 | 0.92 | 14,764,129 | 1.89 |
| shr-256 | 29,480,958 | 28,012,060 | 0.95 | 18,100,269 | 1.55 |
| divmod-256 | 4,723,474 | 10,031,368 | 2.12 | 5,831,580 | 1.72 |
| add-1024 | 26,289,554 | 27,885,428 | 1.06 | 11,980,677 | 2.33 |
| sub-1024 | 24,419,436 | 28,786,762 | 1.18 | 22,644,868 | 1.27 |
| mul-1024 | 720,314 | 5,180,294 | 7.19 | 3,707,887 | 1.40 |
| sqr-1024 | 1,244,682 | 7,103,936 | 5.71 | 3,695,921 | 1.92 |
| shl-1024 | 26,468,692 | 25,027,668 | 0.95 | 14,493,920 | 1.73 |
| shr-1024 | 25,419,078 | 25,957,276 | 1.02 | 17,168,878 | 1.51 |
| divmod-1024 | 575,584 | 2,186,640 | 3.80 | 1,245,624 | 1.76 |
| add-4096 | 7,928,838 | 18,269,842 | 2.30 | 5,906,920 | 3.09 |
| sub-4096 | 7,888,172 | 16,741,960 | 2.12 | 11,068,158 | 1.51 |
| mul-4096 | 81,853 | 491,773 | 6.01 | 323,580 | 1.52 |
| sqr-4096 | 130,419 | 709,390 | 5.44 | 324,964 | 2.18 |
| shl-4096 | 12,397,242 | 19,255,222 | 1.55 | 8,463,117 | 2.28 |
| shr-4096 | 8,994,324 | 20,105,128 | 2.24 | 15,043,271 | 1.34 |
| divmod-4096 | 42,227 | 223,427 | 5.29 | 133,326 | 1.68 |
| add-16384 | 1,950,196 | 5,042,968 | 2.59 | 2,234,733 | 2.26 |
| sub-16384 | 1,947,186 | 5,061,100 | 2.60 | 4,333,165 | 1.17 |
| mul-16384 | 8,560 | 49,654 | 5.80 | 31,713 | 1.57 |
| sqr-16384 | 13,511 | 71,328 | 5.28 | 31,368 | 2.27 |
| shl-16384 | 3,517,644 | 9,824,692 | 2.79 | 5,459,633 | 1.80 |
| shr-16384 | 2,699,420 | 10,860,768 | 4.02 | 7,715,019 | 1.41 |
| divmod-16384 | 2,771 | 16,954 | 6.12 | 14,226 | 1.19 |
| add-65536 | 498,484 | 1,381,402 | 2.77 | 628,721 | 2.20 |
| sub-65536 | 495,627 | 1,406,870 | 2.84 | 1,250,184 | 1.13 |
| mul-65536 | 923 | 5,319 | 5.76 | 3,965 | 1.34 |
| sqr-65536 | 1,465 | 7,598 | 5.19 | 3,942 | 1.93 |
| shl-65536 | 904,812 | 3,354,040 | 3.71 | 2,100,329 | 1.60 |
| shr-65536 | 709,390 | 3,705,206 | 5.22 | 2,747,625 | 1.35 |
| modpow-1024 | 433 | 3,044 | 7.03 | 1,998 | 1.52 |
| gcd-1024 | 69,231 | 98,475 | 1.42 | 68,658 | 1.43 |
| modinv-1024 | 95,690 | 157,873 | 1.65 | 22,482 | 7.02 |
| modpow-2048 | 59.0 | 427 | 7.24 | 289 | 1.48 |
| mont-modexp-2048 | 313 | 312 | 1.00 | 258 | 1.21 |
| modpow-4096 | 7.0 | 54.0 | 7.71 | 38.2 | 1.41 |
| mont-modexp-4096 | 43.0 | 42.0 | 0.98 | 30.8 | 1.36 |
| gcd-4096 | 2,449 | 4,393 | 1.79 | 8,768 | 0.50 |
| modinv-4096 | 4,176 | 11,535 | 2.76 | 1,165 | 9.90 |
| to_str-4096 | 46,653 | 83,497 | 1.79 | 86,484 | 0.97 |
| parse-4096 | 95,423 | 95,069 | 1.00 | 353,755 | 0.27 |
| to_str-65536 | 304 | 1,483 | 4.88 | 1,450 | 1.02 |
| parse-65536 | 759 | 2,589 | 3.41 | 2,801 | 0.92 |

### Not done

- **gcd** is plain Euclid on `rem`: 1.4x faster here from the division, but
  still about half of num-bigint at 4096 bits. Lehmer's method, as in
  `modinv`, would fix it.
- **parse** below 1600 digits multiplies by 10^9 per chunk over the whole
  number (`mag_mul_add_small`, on limbs): 19 digits per 64-bit word and a
  word kernel would make it about four times faster.
- **Division by pairs of rows**: the quotient word of row j - 1 needs row
  j's top words, which its first words settle, as in `w_redc`; not done,
  since division already leads num-bigint at every size.

## Symmetric ciphers: AES, GCM, ChaCha20, Poly1305

The speed work on AES (all modes), GCM, ChaCha20 and Poly1305. Figures
are MB/s over 16 KiB buffers on an Apple M1 (clang 21, `-O2`) from
`examples/speed.goose`. "Rust" is
RustCrypto's *software* build on the same machine (the `aes` crate's
fixslice backend, `ghash`/`polyval` soft, `chacha20` and `poly1305`
soft); the AES and PMULL instructions are out of reach (Goose has no
intrinsics), so the comparison is software against software. Everything
here stays constant time: no table lookups, no branches or indexes that
depend on keys or data.

### Where it stands

| | before | after | Rust (soft) | after / Rust |
|---|---:|---:|---:|---:|
| aes-128-gcm | 81.6 | 234.0 | 174.3 | 1.34 |
| aes-256-gcm | 61.7 | 188.7 | 139.5 | 1.35 |
| aes-128-ctr | 91.6 | 328.8 | 241.6 | 1.36 |
| aes-256-ctr | 67.3 | 245.9 | 179.6 | 1.37 |
| aes-128-cbc (encrypt) | 48.3 | 81.4 | 60.2 | 1.35 |
| aes-256-cbc (encrypt) | 35.0 | 61.0 | 44.8 | 1.36 |
| aes-128-cfb | 48.0 | 81.1 | 59.9 | 1.35 |
| aes-128-ofb | 48.5 | 81.0 | 60.3 | 1.34 |
| chacha20 | 530.7 | 1,165 | 676.8 | 1.72 |
| chacha20-poly1305 | 390.2 | 732.7 | 473.5 | 1.55 |

"Before" is the 32-bit two-block AES, the 26-bit Poly1305 and the
one-block ChaCha20 this replaced; it and "Rust" are from the same machine
on the same day.

### AES

#### 64-bit bitslicing, four blocks to a pass (`aes_bitslice`, `aes_encrypt4`)

What: eight u64 planes hold four blocks, plane p bit p of all 64 bytes;
the S-box (Boyar and Peralta's 113-gate circuit, as before) then works on
64 bytes per gate instead of 32. The byte of row r, column c of block b
sits at bit `16 r + 4 c + b`, so that turning a plane by 16 bits moves
every row up by one (MixColumns) and turning a row's 16 bits by 4 moves
its columns (ShiftRows).

Getting there from memory: each block's halves load as two little-endian
words, whose bit index is `(c0, r1, r0, p2, p1, p0)` and word index `(c1,
b1, b0)`; the target is `(r1, r0, c1, c0, b1, b0)` and `(p2, p1, p0)`.
Six exchanges of a word-index bit with a bit-index bit (delta swaps on
four pairs of words, five instructions each on arm64) do the
permutation, where BearSSL's aes_ct64 spends a byte interleave per block
and then three exchanges: the same count of exchanges and no spreading.
Unslicing is the same six in the opposite order.

Why: a gate costs one instruction whatever the width, so twice the
blocks per gate halves the cost per byte; the 64-bit core uses all of a
64-bit register.

Source: BearSSL `aes_ct64.c` (Pornin) for the 64-bit layout; Knuth, TAOCP
7.1.3, for delta swaps.

#### Fixslicing (`aes_mix64`, `aes_rot64`, key schedule in `aes_init`)

What: no round performs ShiftRows. The state after round i is kept as
`SR^-i` of the real one; round i's MixColumns becomes `SR^-i MC SR^i`,
which is the same circuit with each "turn the rows by one" also turning
the columns by `i mod 4` (a rotation of the plane plus a second rotation
for the columns that wrap around their row: two `ror`s, two `and`s and
an `orr`, the masks arm64 logical immediates). The round keys are stored
already shifted by `SR^-i`, and the last round applies what is left,
`SR^(R mod 4)`: ShiftRows twice for AES-128 and AES-256 (one plane-wide
byte swap per row pair), nothing for AES-192. Rounds run four to a pass of
the loop so that each MixColumns has its rotations as constants.

The S-box's four NOTs (its constant 0x63) are moved into the round keys
too: MixColumns maps a byte constant repeated over a column to itself
(`2 + 3 + 1 + 1 = 1` in GF(2^8)), so XORing 0x63 into every byte of keys
1 to R does what the NOTs did. Decryption uses the same keys: the inverse
MixColumns conjugates the same way, and the inverse S-box of `y ^ 0x63` is
`A^-1(S'(A^-1(y)))` with `S'` the NOT-less S-box and `A^-1` the S-box's
inverse linear map without its constant, sixteen XORs each side.

Why: in the plain bitsliced round ShiftRows costs about as much as the
S-box (seven masks, six shifts and six ORs per plane, 150 instructions a
round); conjugated MixColumns costs 40 to 110 depending on i, and
`eor x, y, z, ror #n` absorbs many of its rotations. About 210
instructions a round for four blocks against 330.

Source: Adomnicai and Peyrin, "Fixslicing AES-like ciphers", TCHES
2021(1), ePrint 2020/1123; RustCrypto `aes` `soft/fixslice64.rs`, whose
rotation constants these match.

#### Batched modes (`aes_ctr_xor`, `aes_decrypt_n`, modes.goose)

What: CTR and GCM's counter mode build four counter blocks in registers
(the counter as two big-endian u64 halves, `add_carry` for the 128-bit
increment, the low 32 bits only for GCM's inc32), run one pass and XOR
the keystream in 8-byte words. CBC decryption and XTS also run four
blocks to a pass. CBC encryption, CFB and OFB can't (each block's input is
the previous output): they keep the chained block in two u64s and run a
pass with one lane in use (`aes_encrypt_words`). The modes reach the AES
forms through an overload set: `cbc_encrypt<K>` calls
`cbc_encrypt_impl(k, ...)`, and a concrete `cbc_encrypt_impl(k: const
Aes&, ...)` wins over the generic one for AES keys (resolution prefers a
concrete exact match; overloading the public entry point itself would be
ambiguous, since both forms then take the caller's array by coercion).

Why: 8-byte loads and stores instead of byte loops, no 16-byte copies of
the counter, one pass for four blocks. A one-lane pass costs a whole pass,
but the fixsliced pass is cheaper than the two-lane u32 one it replaced,
so even the serial modes gained (CBC encryption 48.3 → 81.4 MB/s, the
one-lane fixsliced pass against the shipped two-lane u32 build). So the
u32 rounds went (the u32 S-box stays, for the key schedule's SubWord and
for Camellia).

Measured (AES-128 CTR): u32 two-block 91.6 → 64-bit fixsliced four-block
328.8. AES-256 CTR 67.3 → 245.9.

### GHASH

#### Precomputed powers and aggregated reduction (`ghash_acc`, `ghash_reduce`)

What: `gcm_init` stores H, H^2, H^3 and H^4, each with the operands its
products take (the 64-bit halves, their XOR for Karatsuba, and the same
three bit-reversed), so no block reverses or combines H again. Four
blocks are then hashed as `(y + b0) H^4 + b1 H^3 + b2 H^2 + b3 H`: the six
carry-less 64x64 products per block (each the "holes" multiply of
BearSSL's ghash_ctmul64) are XORed together unreduced, and one bit-reversal
of the high halves, shift and reduction serves all four. Blocks load as
one 8-byte load and a `rev` each.

Why: the reduction, the three result reversals and the H-side reversals
and XORs were a third of a block's work; what is left is the 96 integer
multiplies per block that the holes technique needs (16 per 64-bit
product, six products), and clang turns the `rev64` mask ladder into one
`rbit`.

Source: Gueron and Kounavis, Intel's carry-less multiplication white
paper (aggregated reduction); BearSSL `ghash_ctmul64.c` (bmul64 and the
bit-reversal trick for high halves).

Measured, both on the fixsliced AES: AES-128-GCM 210.5 → 234.0 MB/s,
AES-256-GCM 173.3 → 188.7. GHASH alone, taken as `1 / (1/gcm - 1/ctr)`,
about 590 → 817 MB/s.

Tried and dropped: encrypting and hashing 64 to 2048 bytes at a time, so
that GHASH's multiplies would overlap the next piece's AES rounds (the two
use different units): no measurable change at any piece size, so
`gcm_encrypt` stays two passes.

### ChaCha20

#### Four blocks in NEON lanes (`chacha20_blocks4`)

What: a loop over the four blocks whose body is one block's twenty rounds
written out, the state in sixteen local u32s, and its 16 output words
stored lane-major (`ks[4 w + j]`). Clang's loop vectorizer turns the loop
into one pass of NEON code over four lanes: `add.4s`, `eor.16b`, `rev32.8h`
for the 16-bit rotation and `shl.4s` + `usra.4s` for the others, about 1,170
vector instructions for 256 bytes. The keystream is XORed into the data
in 8-byte words, two words of one block at a time.

Two things were needed for clang to vectorize it, found with
`-Rpass-analysis=loop-vectorize` on the generated C:

- The input words are copied to locals before the loop. Read through the
  `s` reference inside it, they could alias the output, and the
  vectorizer would need a run-time overlap check it then judges not worth
  it.
- The state is scalar locals in a lane loop, not `u32[4]` lanes per
  word: arrays of lanes are promoted to scalars after unrolling and left
  for the SLP vectorizer, which needs stores to start from and found
  none in a loop whose values all live in registers (this first version
  came out scalar).

Why: one block per pass was scalar code with its state in an array; four
blocks per vector instruction is the gain, as in every SIMD ChaCha (and
what RustCrypto's NEON backend does by hand).

Measured: chacha20 530.7 → 1,165 MB/s.

#### One block, state in locals (`chacha_rounds`)

`chacha20_block` (the AEAD's Poly1305 key) and `hchacha20` (XChaCha20's
subkey) run the rounds on sixteen locals rather than indexing an array
through `quarter`, and store words in 8-byte stores.

### Poly1305

#### 64-bit limbs (`poly1305_blocks`)

What: the accumulator and r in three limbs of 44, 44 and 42 bits; a block
is nine 64x64 → 128-bit products (`mul_wide`, `mul` + `umulh`), summed
with `add_carry`, then a carry chain; the parts past 2^130 fold back
through r's limbs times 20 (5 for 2^130 = 5 mod p, 4 for the 2 bits the
top limb is short). The loop keeps h in registers across blocks instead
of loading and storing the state per block, and messages load in 8-byte
words.

Why: five 26-bit limbs need 25 32x32 products a block; three 64-bit limbs
need nine. What remains is the dependency chain through h (a multiply, a
128-bit add, two carries per block), not the multiplies.

Source: poly1305-donna-64 (Andrew Moon).

Measured: Poly1305 alone (from chacha20-poly1305 minus chacha20) about
1,470 → 1,975 MB/s; chacha20-poly1305 390.2 → 732.7.

### Checks

- `test/sym_batch.goose` (new): the four-block and word-chained AES modes
  (CTR, CBC both ways, CFB both ways, OFB, XTS both ways) against modes
  built from single-block AES at every length 0 to 200, at unaligned
  offsets, for 128-, 192- and 256-bit keys; counters that wrap inside a
  pass (the low 32 bits and all 128) streamed in uneven pieces; GCM
  against one-block GHASH at every length with assorted AAD and 12- and
  16-byte nonces; ChaCha20 against `chacha20_block` at every length to 600
  and up to the last counter; Poly1305 against the old 26-bit code at
  every length to 300, all-ones inputs included, and streamed.
- The FIPS 197, SP 800-38A, NIST GCM and RFC 8439 vectors (aes, modes,
  gcm, ccm, keywrap, chacha20 tests), and Wycheproof's aes_cbc_pkcs5,
  aes_cmac, aes_gcm, aes_xts, chacha20_poly1305 and xchacha20_poly1305:
  0 failed.
- `scripts/ct_timing.py` has new cases: AES-128 key schedule and a block
  (one key or random), AES-256 four-block decryption (one input or
  random), AES-128-GCM over 256 bytes (one message or random) and its
  setup (one key or random), ChaCha20-Poly1305 over 256 bytes and Poly1305
  alone with all-ones inputs against random ones.
- Results (2026-11-24): `run_tests.py --native` 190 passed, 0 failed
  (`ct_audit.py` 0 findings among them); Wycheproof 1,501 tests on the six
  AES and ChaCha files, 0 failed (105 XTS cases unsupported as before:
  ciphertext stealing and tweaks over 64 bits), Camellia's two files 0
  failed; `ct_timing.py` no leak, the new cases at max |t| 0.2 to 2.0.

### Interface changes

The public entry points are unchanged (`aes_init`, `aes_encrypt_block`,
`aes_decrypt_block`, `aes_ctr`, `aes_ctr_xor`, the modes, `gcm_*`,
`aes_gcm_seal`/`open`, `chacha20_*`, `poly1305*`, the AEADs). What changed
is internal: `Aes.sk` is `u64[120]` (fixsliced keys), `AesGcm` holds `hp`
(H to H^4) instead of `h1`/`h0`, `ghash_mul` and `ghash_update` take
`hp` (and a power), `Poly1305` holds 64-bit limbs. The u32 round
functions (`aes_shift_rows`, `aes_mix_columns`, `aes_load2`, ...),
`quarter` and `poly1305_block` are gone, and `cfb_crypt<K>` and
`xts_crypt<K>` are now `cfb_crypt_impl` and `xts_crypt_impl` (the public
`cfb_encrypt`/`decrypt` and `xts_encrypt`/`decrypt` are unchanged); `aes_sbox` and `aes_inv_sbox`
(u32, used by Camellia and the tests) remain. New: `aes_encrypt4`,
`aes_decrypt4`, `aes_bitslice`/`aes_unbitslice`, `aes_encrypt_words`,
`aes_decrypt_n`, `gcm_finish`, `chacha20_blocks4`, `poly1305_blocks`, and
the `*_impl` overloads behind the modes. `Aes` grows from about 490 to
970 bytes and `AesGcm` to about 1.2 KB.

## ML-KEM and SHA-3

The speed work on ML-KEM (FIPS 203, `mlkem.goose`) and the Keccak sponge
under it (`sha3.goose`). Figures are on an
Apple M1 (clang, as goose builds: `cc -O2`), from `examples/speed.goose`
or a smaller benchmark of the same loops; "Rust" is RustCrypto's
software build (`ml-kem` and `sha3` crates) on the same machine.

### Where it stands

Goose / Rust 1.100 (software build), Apple M1, 2026-11-24; operations a
second from `examples/speed.goose` (second of two runs; the first run of a
process is a few percent slower while the core clocks up). Above 1 is
faster than Rust.

| | start | now | Rust | Goose / Rust (start → now) |
|---|---:|---:|---:|---:|
| SHA3-256 (MB/s, 16 KiB) | 209.6 | 632 | 615.2 | 0.34 → 1.03 |
| ML-KEM-512 keygen | 39,796 | 112,392 | 64,075 | 0.62 → 1.75 |
| ML-KEM-512 encaps | 33,441 | 91,073 | 59,985 | 0.56 → 1.52 |
| ML-KEM-512 decaps | 26,566 | 77,665 | 46,283 | 0.57 → 1.68 |
| ML-KEM-768 keygen | 24,144 | 68,594 | 37,547 | 0.64 → 1.83 |
| ML-KEM-768 encaps | 20,547 | 57,191 | 36,158 | 0.57 → 1.58 |
| ML-KEM-768 decaps | 16,812 | 48,495 | 28,878 | 0.58 → 1.68 |
| ML-KEM-1024 keygen | 15,649 | 42,362 | 24,573 | 0.64 → 1.72 |
| ML-KEM-1024 encaps | 13,707 | 38,224 | 24,200 | 0.57 → 1.58 |
| ML-KEM-1024 decaps | 11,387 | 33,183 | 19,837 | 0.57 → 1.67 |

Decapsulation here includes the FIPS 203 §7.3 hash check of the expanded
key (H(ek) against the stored hash: nine Keccak permutations for
ML-KEM-768), which Rust's decapsulation does not do; encapsulation draws
its 32 random bytes from the OS (`getentropy`, 2% of the time).

Step by step (op/s, keygen / encaps / decaps, ML-KEM-768, the smaller
benchmark):

| | ML-KEM-768 | SHA3-256 MB/s |
|---|---:|---:|
| start | 24,600 / 20,800 / 16,900 | 205 |
| Keccak in locals, lane-wise sponge | 37,400 / 29,500 / 24,100 | 592 |
| + block absorbed in the permutation | | 638 |
| + sampling from the state | 41,300 / 32,400 / 25,700 | |
| + i16, Montgomery, lazy NTT | 60,700 / 49,500 / 41,900 | |
| + bounds checks out of the loops | 62,600 / 51,100 / 43,300 | |
| + i16 basemul, unsigned Barrett | 66,000 / 56,900 / 48,800 | |
| + two Keccak states at once | 68,600 / 57,300 / 48,900 | |

ML-DSA, SLH-DSA (SHAKE sets), KMAC, cSHAKE, HPKE's SHAKE-based KDF and
everything else on `sha3.goose` gain from the Keccak work without a change
of their own:

| (same benchmark, before → after) | before | after | |
|---|---:|---:|---:|
| SHAKE128 (MB/s) | 213 | 736 | 3.5x |
| SHA3-512 (MB/s) | 139 | 340 | 2.4x |
| KMAC256 (MB/s) | 205 | 622 | 3.0x |
| ML-DSA-65 keygen | 6,930 | 11,001 | 1.59x |
| ML-DSA-65 sign (deterministic) | 1,995 | 3,354 | 1.68x |
| ML-DSA-65 verify | 7,183 | 11,579 | 1.61x |
| SLH-DSA-SHAKE-128f sign | 38.1 | 42.3 | 1.11x |
| SLH-DSA-SHAKE-128f verify | 668 | 684 | 1.02x |

SLH-DSA gains least: it already had a state-in-locals Keccak-f of its own
and absorbed whole lanes; it now shares `keccak_f`.

### Where the time went

`sample` on ML-KEM-768 at the start: Keccak-f 38% of the samples, the
byte-at-a-time absorbing and squeezing around it (inlined into the
callers) about another 20%, the NTT, its inverse and the NTT-domain
products 24%, the rest encoding, compression and copies. So the sponge
first, then the arithmetic; after both, Keccak is back to over half the
time (it is about 45 permutations an ML-KEM-768 encapsulation), and what
helped last was running two of them at once.

### Keccak and the sponge

#### Keccak-f[1600] with the state in 25 locals (`keccak_xor_f`, `keccak_round`)

The permutation was written over the state array with loops: theta's
column parities into a temporary, rho and pi into a second 25-lane array,
chi from it, each lane a load and a store per step, and the rotation a
function that branched on `n == 0` (rho's first offset is 0). Now the 25
lanes are locals for all 24 rounds, and a round is written out once as an
`inline fn` over 25 `u64&` (the shape of `chacha_dround`): the column
parities and theta's mixes, then one output plane at a time from its five
rotated lanes through chi, iota on lane 0. Every rotation is by a
constant, one `ror`; chi's `~b & c` is one `bic`, so the lane-complementing
transform (which saves NOTs on x86) buys nothing on arm64. Four rounds a
loop iteration measured the same as all 24 written out (210 against 204
ns, within the noise) at a sixth of the code; one round an iteration,
the register shuffle of the loop-carried lanes costs 3% more. The
assembly is 76 `eor`, 25 `bic`, 24 `ror` and about 12 spills a round:
125 ALU operations on six integer units, which is where the M1's scalar
code ends. slhdsa.goose had a private copy of the same idea
(`slh_keccak_f`); it now calls this one.

Measured (one permutation): 393 → 211 ns.

#### Absorbing and squeezing a lane at a time (`sha3_update`, `shake_read`)

`sha3_update` xored the input into the state a byte at a time, each byte a
shift, an xor into `a[i / 8]` and a block-end test; at 136 bytes a block
that cost more than the permutation. Now: bytes until the position is
lane-aligned, then whole 8-byte lanes (every rate is a multiple of 8, so
a block boundary is a lane boundary), then the tail. Whole blocks go
straight into the permutation (`keccak_xor_f(a, data, at, lanes)`), which
xors them into the locals after loading the state, saving a store and
reload of the rate's lanes. `shake_read` stores whole lanes where the
stream position and the output allow. The eight-byte loads and stores are
the `cc_ld64` idiom, one `ldr`/`str` each.

Measured, SHA3-256 over 16 KiB: 205 → 592 MB/s with the lane loop, 638
with the block fused into the permutation (Rust 615). Loading the state
once for a run of blocks instead of once a block gained nothing measurable
and was not kept.

#### Two states at once (`keccak_f2`)

ML-KEM's matrix is k^2 independent SHAKE128 streams and its noise 2k or
2k + 1 independent SHAKE256 streams. `keccak_f2` runs two permutations
with their rounds interleaved: `keccak_round` on the first state's locals,
then on the second's, two rounds a loop iteration. Neither state's rounds
get faster, but the out-of-order core finds two independent instruction
streams to overlap: 216 → 192 ns a permutation (a third state would not
fit the 31 registers the first two already overflow). `mlkem_sample_ntt2`
squeezes two matrix entries together while both still need blocks, then
finishes the one that needs more alone; `mlkem_cbd2` and `mlkem_noise`
pair the noise polynomials of equal eta. ML-KEM-768: about 3% on each
operation (keygen 66,000 → 68,600 op/s), within run-to-run noise for
some lines.

What did not work, so that nobody tries it again from Goose source:

- NEON with the SHA-3 extension (EOR3, BCAX, XAR, RAX1, two states in a
  register). Clang emits those instructions for v2i64 code on the M1
  (checked with a C test: `a ^ b ^ c`, `a ^ (~b & c)` and a rotate of an
  xor become `eor3`, `bcax`, `xar`), but neither of its vectorizers makes
  v2i64 code of two Keccak states: the loop vectorizer refuses a loop over
  2 states whose body holds the 24 rounds ("value used outside the loop"),
  or finds it "not beneficial" over 4; the SLP vectorizer leaves the
  paired straight-line round scalar even in hand-written C with `restrict`
  pointers. Without intrinsics or vector types in Goose there is no way
  to reach the instructions.
- Lazy rotations (Becker and Kannwischer, "Hybrid scalar/vector
  implementations of Keccak and SPHINCS+ on AArch64", 2022): keep each
  lane rotated by a statically known amount and fold the rotations into
  the shifted-register operands of `eor` and `bic`. Generated for all 24
  rounds and for loops of 2 to 6, it removes the 24 `ror`s a round (2,014
  shifted operands, 178 `ror`s left in all), and runs at 310 to 320 ns
  against 204: on the M1 a logical instruction with a rotated operand is
  slower than the two instructions it replaces.

### Sampling

#### SampleNTT and the CBD from the state's lanes (`mlkem_sample_ntt`, `mlkem_cbd`)

Each matrix entry was a `Keccak` object, two `sha3_update` calls for rho
and the two index bytes, and `shake_read` into a 168-byte buffer read
back a byte at a time; each noise polynomial built `s || b` in a growing
array, called `shake`, which allocated the output, and summed `eta` bits
for x and for y one at a time. Now the 34 or 33 input bytes and the
padding are written into the state's lanes directly (`mlkem_xof_init`,
`mlkem_prf_init`), and the output is read from the lanes:

- SampleNTT: a SHAKE128 block's 21 lanes are seven groups of three lanes,
  each 16 12-bit candidates (`mlkem_rej16`). Every candidate is stored
  and the count advanced by `(v - q) >> 15 & 1`, its comparison with q,
  so there is no branch on it. The matrix is public, so this is for
  speed: one candidate in five is rejected, at random, which a branch
  mispredicts.
- CBD: the reference implementation's popcount by masks, a whole word at
  a time: for eta = 2, `d = (w & 0x55..) + ((w >> 1) & 0x55..)` gives 32
  two-bit sums of a lane, and coefficient c is `(d >> 4c & 3) - (d >> 4c
  + 2 & 3)`; for eta = 3 (ML-KEM-512's s, e and y), three lanes are four
  48-bit groups and the mask is `0x249249249249`, three bits for x and
  three for y. No branch, no table, as before.

Measured with the u32 arithmetic still in place (op/s, keygen / encaps /
decaps): ML-KEM-768 37,400 / 29,500 / 24,100 → 41,300 / 32,400 / 25,700.

### Arithmetic

#### i16 coefficients, Montgomery and Barrett as the reference does

Coefficients were u32 in [0, q), and every product reduced at once with a
32 x 32 → 64-bit Barrett multiply and a masked correction, each butterfly
a reduction and two conditional subtractions. Now they are i16, as in the
reference implementation (pq-crystals/kyber `ref`, and PQClean):

- `mlkem_mont(a)`: `a R^-1 mod q` in (-q, q) for |a| < q 2^15, R = 2^16:
  `t = (a mod 2^16) q^-1 mod 2^16` in a u16 multiply (the reference's
  `int16_t` cast; Goose's signed multiply would trap on the wrap in a
  debug build), then `(a - t q) >> 16`.
- `mlkem_barrett(a)`: the centered representative of any i16, in
  [-(q - 1)/2, (q - 1)/2], with 20159 = round(2^26 / q).
- The NTT's twiddles are in Montgomery form (`zeta R mod q`, centered), so
  `fqmul(zeta, x)` is `zeta x mod q`. The forward NTT does no reduction at
  all: a layer adds less than q to the largest |coefficient|, so inputs
  below q stay below 8q < 2^15 after seven layers, and one Barrett pass
  ends it. The inverse NTT reduces the sum in each butterfly and multiplies
  the difference by the twiddle, so every coefficient stays below q, and
  its last multiplication by 1441 = R^2 / 128 removes both the 128 and
  the R^-1 a product in the NTT domain carries. Key generation takes `A s`
  out of the Montgomery domain with one `fqmul` by R^2 mod q (1353).
- Each NTT layer is an `inline fn` called with a constant `len`, so clang
  sees the distance between the two halves of a butterfly and vectorizes
  eight butterflies to a NEON register (`smull`/`smull2`, `mul.4s`,
  `shrn`) for len 8 and up.
- Compress_d is `((x << d) + 1664) * 2580335 >> 33`, ceil(2^33 / q) being
  exact for the numerators below 2^23 that occur (KyberSlash: no
  division); Decompress_d `(q y + 2^(d - 1)) >> d`; Decompress_1 of the
  message a mask, `-bit & 1665`.
- Polynomials live in fixed arrays on the data stack (`i16[1024]` for a
  vector, `i16[4096]` for the matrix) instead of `u32[>..]` arrays sized
  and zeroed at every call; encoding writes into the key or ciphertext at
  its offset (`mlkem_pack`, eight values to d bytes through two words,
  each call with a constant d) instead of pushing bytes.

Measured (op/s, keygen / encaps / decaps): ML-KEM-768 41,300 / 32,400 /
25,700 → 60,700 / 49,500 / 41,900.

#### The products in the NTT domain (`mlkem_basemul_acc`)

The sum over k of `a_j b_j` for one row (MultiplyNTTs, then the sum) runs
the k products into two i16 accumulators per coefficient pair, each
product a Montgomery multiplication (`fqmul`; `a1 b1 gamma` two of them),
and reduces once at the end, as the reference's
`polyvec_basemul_acc_montgomery` does. Accumulating the raw 32-bit
products and reducing once would be fewer multiplications, but clang's
cost model then declined to vectorize the loop, and the i16 form, which
it vectorizes with `ld2.8h` loads of the interleaved pairs, ran 1.5 times
faster (528 → 353 ns for k = 3). Bound: a decapsulation key's
coefficients are not checked against q, so a's may be up to 4095 and b's
are reduced below q/2: each product is below q 2^15, each `fqmul` output
below q, the k = 4 sum below 8q.

#### Bounds checks out of the inner loops

The polynomials are slices of larger arrays (`a[256 j..256 j + 256]`), and
Goose's bounds-check elimination does not carry a slice's length from the
slicing expression, so `pa[2 i + 1]` kept its check, and a loop with an
exit clang cannot vectorize. An `assert(f.len == 256)` at the top of each
function (and on each slice made in a loop) states it once; the checks in
the loops go (`goose build --bce-lines`), and the basemul loop vectorizes.
2-4% on each operation.

#### Barrett in unsigned arithmetic for the vectorizer

Goose's signed operations are C expressions computed in 64 bits and
truncated (so that a debug build can check them), and after vectorization
clang kept Barrett's `(a * 20159 + 2^25) >> 26` as 64-bit lanes: two
lanes a register, and a scalar `mul` with two `fmov`s per lane since NEON
has no 64-bit multiply. Barrett on `a + 10q`, which is positive, in u32
(`mlkem_barrett`), gives the same result for every i16 (checked
exhaustively, as is the signed form: both land in [-1664, 1664]) and stays
32 bits wide. The inverse NTT 505 → 316 ns, `mlkem_basemul_acc` (k = 3)
353 → 301 ns.

What did not help: the NTT's last two layers (len 4 and 2) written out on
each block of 8 coefficients for clang to vectorize across blocks; it does
not, and the NTT took 313 ns against 214 with the loops.

### Constant time

Nothing secret decides a branch, an index or a division:
`mlkem_mont`, `mlkem_barrett`, `mlkem_canon` (`x + (x >> 15 & q)`), the
NTTs, the products, compression and decompression are straight-line
arithmetic; the CBD uses masks; the message bits become coefficients by a
mask; decapsulation compares ciphertexts with `ct_eq_bytes` and picks the
key with a mask, as before. The data-dependent loops are the matrix's
rejection sampling (public rho) and `mlkem_ek_ok` (the public key). Key
generation is split at that line: `kpke_keygen` samples the matrix from
rho, and `kpke_keygen_with` does everything that touches sigma, s and e,
so that `test/timing/ct_timing.goose` can time the secret part on one
matrix (one sigma against random ones). It also times decapsulation with
one key, a valid ciphertext against random ones that are rejected.
`scripts/ct_audit.py`: 0 findings; `scripts/ct_timing.py`: no leak found (decapsulation max |t| 1.4, key
generation 0.4, against the threshold of 10).

### Tests

- `test/sha3_sponge.goose` (vectors from `scripts/sha3_vectors.py`,
  hashlib): SHA3-224/256/384/512 and SHAKE128/256 of every length from 0
  to 300 bytes, absorbed whole and in pieces of 1, 7, 8, 9, rate - 1,
  rate and rate + 1 bytes and of growing sizes, SHAKE output squeezed in
  the same pieces over three blocks and more: the byte, lane and block
  paths meet at every offset in a lane and in a block, for every rate.
- `test/mlkem_arith.goose`: Barrett on every i16; Montgomery over |a| < q
  2^15 (all of the middle, both ends, random); `fqmul` and `mlkem_canon`;
  Compress_d and Decompress_d on every input for d = 1, 4, 5, 10, 11
  against the exact fractions; ByteEncode_d and ByteDecode_d against a
  bit-by-bit packing; NTT, product and inverse NTT against schoolbook
  multiplication mod X^256 + 1 on random coefficients, all q - 1, all
  -(q - 1), alternating extremes and noise-sized ones; `mlkem_basemul_acc`
  against MultiplyNTTs with 12-bit and extreme operands for k = 2, 3, 4;
  `keccak_f2` against `keccak_f`, `mlkem_sample_ntt2` and `mlkem_cbd2`
  against their one-state forms, the matrix and the noise vectors entry
  by entry.
- The existing ML-KEM vectors (openssl), Wycheproof (`mlkem_*`, `mldsa_*`,
  `hmac_sha3_*` and the SHA-3/SHAKE signature files: 0 failed), and every
  other test of the package.

## x86-64: why the public-key code was 2-3x behind, and the fix

Round 2, agent x86. Machines: Hetzner i7-8700 (Coffee Lake, Ubuntu 20.04,
gcc 9.4, clang 10 and 17), Apple M1 (Apple clang). Figures are op/s from
`examples/speed.goose` and `examples/bigint_speed.goose`, each pair measured
in one locked run.

### The C compiler goose picked (no code change; a measurement)

**What.** `goose build` on Linux looks for `cc`, then `gcc`, then `clang`
(goose's `docs/design/packages.md` §6.1). On the Hetzner box `cc` is GCC
9.4, so every x86 figure so far (run2, run3) was GCC's, at `-O2`, while
Rust's is LLVM's. `goose toolchain` shows it; `goose build -v` prints the
command (`/usr/bin/cc -O2 ...`).

**Measured** (same goose, same C, `-O2`, no `-march` on either side):

| op/s | GCC 9.4 | clang 10 | clang 17 | Rust (run3) |
|---|---:|---:|---:|---:|
| X25519 | 18,481 | 23,915 | 26,705 | 20,107 |
| Ed25519 sign | 45,076 | | 68,422 | 68,270 |
| P-224 ECDH | 4,196 | 8,720 | 9,569 | 6,906 |
| P-256 ECDH | 3,934 | 8,124 | 10,799 | 9,735 |
| P-384 ECDH | 1,552 | 2,730 | 3,044 | 2,132 |
| P-521 ECDH | 871 | 1,443 | 1,459 | 1,538 |
| P-256 sign | 7,183 | 13,516 | 16,916 | 7,881 |
| RSA-2048 sign | 593 | | 766 | 636 |

This alone is the 2-3x swing: with clang 17 the x86 ratios are close to the
M1's. **Why GCC is slow here** (asm of `p256_mul` and `p256_reduce`
from the same `speed.c`, both compilers at `-O2`): GCC 9 at `-O2` does not unroll
the fixed 4x4 loops (clang does completely), keeps `t[i + j]` in memory,
computes `mul_wide`'s halves with an `imul` and a `mul` (two
multiplications), and calls `p256_reduce` instead of inlining it. `-O3`
helps GCC (P-256 ECDH 3,913 to 5,729) but it stays at half of clang's.

`scripts/speed_vs_rust.py` and `scripts/bigint_vs_rust.py` now take `--cc`
(passed to `goose build --cc`), so the comparison can be made LLVM against
LLVM: `--cc /usr/bin/clang-17`. Without it they measure what a user of the
default toolchain gets.

A draft goose patch that makes Linux discovery try `clang` first is
`~/Dev/Goose/patches/benchmark-prefer_clang.patch`, separate from the runtime patches:
it changes documented behaviour, so it is the user's call.

### Sum and carry from one call (goose runtime: `gs_add_carry`, `gs_sub_borrow`)

**What.** `std::add_carry(a, b, c)` returned `a + b + c` computed in Goose and
the carry from the runtime's `gs_add_carry(a, b, c)`, `(s < a) | (s + c <
s)`: two expressions the C compiler has to recognize as one addition with
carry. Clang on x86-64 does not: in `p256_reduce` it kept a `setb` and
an add per limb (read in the asm); on the M1 the gain below says the
same (measured, the arm64 listing not read). Now the runtime returns both,
`gs_add_carry(a, b, c, &k)`, with `__builtin_addcll`/`__builtin_subcll`
where the compiler has them (clang; GCC from 14), MSVC's
`_addcarry_u64`/`_subborrow_u64` on x64, and the comparisons elsewhere
(TinyCC, GCC before 14). `std::add_carry` passes a local by reference and
returns `s, k`; the call is inlined and the local disappears.

**Measured.** Hand-patched variants of one `speed.c` first (clang 17,
i7-8700), to tell the interface from the lowering:

| P-256 / P-521 ECDH | op/s |
|---|---:|
| before | 10,757 / 1,456 |
| builtin, sum still computed apart | 8,763 / 1,474 |
| one call, comparisons inside | 13,116 / 1,886 |
| one call, `__builtin_addcll` | 13,668 / 1,886 |
| one call, `_addcarry_u64` | 12,905 / 1,706 |
| `_addcarry_u64`, sum still computed apart | 10,881 / 1,574 |

So the interface (one call) is most of it on x86, and the builtin the rest.
Then the patched goose, whole operations, clang 17 on x86 and Apple clang on
the M1:

| op/s | x86 before | x86 after | M1 before | M1 after |
|---|---:|---:|---:|---:|
| P-224 ECDH | 9,541 | 11,266 | 11,268 | 12,653 |
| P-256 ECDH | 10,780 | 13,734 | 10,491 | 16,228 |
| P-384 ECDH | 3,033 | 3,749 | 4,016 | 4,496 |
| P-521 ECDH | 1,450 | 1,910 | 2,068 | 2,332 |
| P-256 sign | 16,814 | 20,367 | 16,195 | 21,660 |
| P-256 verify | 9,270 | 11,823 | 8,754 | 13,888 |
| RSA-2048 sign | 765 | 775 | 829 | 859 |
| X25519 | 26,897 | 26,495 | 32,796 | 32,162 |
| Ed25519 sign | 68,901 | 69,194 | 84,251 | 83,675 |

The M1 gains as much as x86: the old runtime comment's claim that the
comparisons became `adcs` was true for a lone addition, not for chains.
X25519 and Ed25519 (radix 2^51, carries by shifts) and RSA (few carry
chains per product) do not move.

**GCC.** GCC 9 has no `__builtin_addcll`, so it keeps the comparisons; its
figures are unchanged within noise. `_addcarry_u64` under GCC 9 was tried:
division +30%, ECDH +6 to 13%, but multiplication -15% and X25519/Ed25519
-13%. Not used.

### `mul_wide` from one product (goose runtime: `gs_mul_wide`)

**What.** `std::mul_wide(a, b)` was `mul_hi(a, b), a * b`. Now the runtime's
`gs_mul_wide(a, b, &lo)`: one `unsigned __int128` product under clang,
`_umul128` under MSVC x64, and the old pair elsewhere.

**Measured.** Under clang 17 with the builtin carries: P-521 ECDH 1,684 to
1,918, P-256 13,121 to 13,548 (one run each; the rest within noise). Under
GCC 9 the 128-bit product was slower (bigint mul -8%, RSA-2048 sign -6%:
GCC moves the pair through extra registers), so GCC keeps `mul_hi` and
`a * b`, which it had already turned into `imul` + `mul`.

### Two words a pass in `w_submul_1` (bignum.goose)

**What.** With the builtin borrow, the division's multiply-subtract loop
on the M1 became `subs, cset, subs, csinc` per word where the comparisons
gave `subs, ccmp, cset`, and divmod lost 10 to 12% (4096 and 16384 bits;
isolated by putting the comparison form back in that loop alone). Two
words a pass keep both chains in the flags inside the pass (`adds, adcs`
for the product's carry, `subs, sbcs` for the borrow) and turn each into a
value once per two words.

| divmod op/s, M1 | before (old runtime) | new runtime | new + two words |
|---|---:|---:|---:|
| 4096 | 227,336 | 199,426 | 230,729 |
| 16384 | 17,150 | 14,572 | 17,071 |

On x86 (clang 17) it is neutral (divmod-16384 14,304 against 14,178), and
under GCC 9 neutral once GCC keeps `mul_hi` + `a * b` (10,003 against
9,955).

### 32-bit shifts in 32 bits (goose runtime: `gs_shl_u32`, `gs_shr_u32`)

**What.** The runtime's shift macros widened to `uint64_t` before
shifting (`(uint32_t)((uint64_t)a << (n & 31))`). In `shl_limbs` and
`shr_limbs` (u32 limbs) clang vectorizes the loop as it should, but on
64-bit lanes: on x86-64's SSE2 each four limbs became `pshufd`,
`punpck*dq`, two `psllq`/`psrlq` and a `shufps` to narrow again. NEON
shifts 32-bit lanes either way, so the M1 never showed it. The macros now
shift `uint32_t` by a `uint32_t` count (same result: the count is masked
to 0..31); `gs_shl_i32` likewise.

**Measured** (x86, clang 17, one C file, only the macros changed):

| op/s | before | after |
|---|---:|---:|
| shl-4096 | 11,008,887 | 19,553,460 |
| shl-16384 | 3,185,670 | 8,373,170 |
| shl-65536 | 872,431 | 2,669,580 |
| shr-65536 | 874,116 | 2,707,958 |

Rust's shl-65536 is 1.63M: 0.53 before, 1.6 after. M1: unchanged
(shl-65536 3.55M against 3.49M, noise), and the symmetric code and
ML-KEM unchanged within the noise of a loaded machine.

### Tried and not kept

- **Karatsuba threshold for x86** (`KARA_WORDS` 16, 24, 48 against 32):
  32 is best on x86 too; 16 loses 10%.
- **clang `-O3`** (hand-built, old runtime): P-521 ECDH +19%, RSA-2048
  sign +6%, P-256 +5%, Ed25519 verify -6%. Not a goose change made here;
  worth a look with the build flags as a whole.
- **`_addcarry_u64` under GCC 9** (above).

### Result: the full x86 run (final tree and goose patch)

`speed_vs_rust.py` and `bigint_vs_rust.py`, i7-8700, Goose / Rust
(software), with `--cc /usr/bin/clang-17` and with goose's default (GCC 9.4):

| | clang 17 | GCC 9.4 |
|---|---:|---:|
| X25519 | 1.30 | 0.98 |
| Ed25519 sign / verify | 1.01 / 1.02 | 0.66 / 0.71 |
| P-224 ECDH / sign / verify | 1.63 / 3.02 / 3.12 | 0.62 / 1.34 / 1.19 |
| P-256 ECDH / sign / verify | 1.41 / 2.57 / 2.41 | 0.39 / 0.91 / 0.73 |
| P-384 ECDH / sign / verify | 1.74 / 3.44 / 3.19 | 0.72 / 1.40 / 1.32 |
| P-521 ECDH / sign / verify | 1.30 / 2.75 / 2.23 | 0.57 / 1.30 / 1.04 |
| RSA-2048 / 3072 / 4096 sign | 1.20 / 1.16 / 1.10 | 0.93 / 0.89 / 0.85 |
| RSA verify | 2.48–2.60 | 1.69–1.86 |
| ML-KEM keygen / encaps / decaps | 1.60–1.69 / 1.29–1.37 / 1.41–1.44 | 0.93–0.98 / 0.73–0.81 / 0.72–0.82 |
| AES-GCM / CTR / CBC | 1.19–1.21 / 1.13–1.22 / 1.08–1.16 | 1.09–1.10 / 1.01 / 1.07–1.08 |
| ChaCha20 / ChaCha20-Poly1305 | 1.93 / 1.34 | 0.86 / 0.98 |
| SHA-256 / SHA-512 / SHA3-256 | 0.98 / 0.81 / 0.93 | 0.88 / 0.71 / 0.99 |
| BigInt mul (256 to 65,536 bits) | 0.91–1.15 | 0.74–0.99 |
| BigInt sqr | 1.32–1.47 | 1.13–1.29 |
| BigInt shl / shr | 1.55–1.94 / 1.17–2.53 | 0.28–1.98 / 0.52–1.11 |
| BigInt divmod | 0.80–1.93 | 0.61–1.66 |
| modpow 1024 / 2048 / 4096 | 1.23 / 1.25 / 1.21 | 1.05 / 1.04 / 0.97 |

Tests (198, `--native`, both compilers) and Wycheproof (42,263, 0 failed,
both compilers) pass; `ct_timing.py` finds no leak with GCC and, with clang
17, flags "aes-128-gcm init and 64 bytes" (t 11 to 19, reproducible under
the bench lock) with the old goose as with the new one: a clang-on-x86
issue in the GCM key setup, not in the code changed here.

### What is left on x86

- BigInt multiplication from 4096 bits up is 0.9 to 0.95 of num-bigint
  with clang 17 (the M1 is 1.4 to 1.6). The `w_addmul_2` loop is tight
  (two `mulq`, four adds, two `adc` per two products); num-bigint's u128
  multiply-accumulate is the same shape, and the remaining gap is outside
  the loop. `mulx`/`adcx`/`adox` would help but are not in the x86-64
  baseline Rust is built for.
- Everything compiled by GCC 9 (goose's default compiler on that box) is
  far behind Rust; see the first section.

## Hashes: SHA-2, SHA-1, MD5, BLAKE2, HMAC and PBKDF2

The speed work on the Merkle-Damgard hashes and BLAKE2 (`sha256.goose`,
`sha512.goose`, `sha1.goose`, `md5.goose`, `blake2.goose`) and on what is
built on them (`hmac.goose`, `kdf.goose`). Figures are MB/s over 16 KiB
(`examples/speed.goose`); "Rust" is RustCrypto's software build (`sha1`,
`sha2` with `force-soft`, `md-5`, `blake2`, `hmac`, `pbkdf2`) on the same
machine. M1: clang as goose builds (`cc -O2`). x86-64: the Hetzner
i7-8700 (4.5 GHz under load, no SHA-NI), with both C compilers there:
gcc 9.4, which goose finds first on that box's PATH and so is what
`speed_vs_rust.py` uses by default, and clang 17 (`GOOSE_CC=/usr/bin/clang-17`).

### Where it stands

Goose / Rust (software build), MB/s over 16 KiB unless stated, 2026-11-24.

| | M1 start | M1 now | M1 Rust | M1 ratio (start → now) | x86 clang 17 | x86 gcc 9 |
|---|---:|---:|---:|---:|---:|---:|
| MD5 | 293 | 673 | 633 | 0.47 → 1.06 | 1.12 | 1.30 |
| SHA-1 | 221 | 922 | 953 | 0.23 → 0.97 | 1.04 | 0.98 |
| SHA-256 | 205 | 403 | 336 | 0.61 → 1.20 | 1.52 | 0.96 |
| SHA-512 | 300 | 631 | 545 | 0.56 → 1.16 | 1.18 | 0.90 |
| BLAKE2b-512 | 567 | 1,000 | 1,030 | 0.56 → 0.97 | 1.03 | 0.99 |
| BLAKE2s-256 | 432 | 594 | 590 | 0.74 → 1.01 | 1.03 | 1.03 |
| HMAC-SHA-256 | 201 | 398 | 337 | 0.58 → 1.18 | 1.52 | 0.99 |
| PBKDF2-SHA-256, 100k (op/s) | 12.9 | 31.2 | 26.0 | 0.50 → 1.20 | 1.05 | 1.07 |

x86 at the start (gcc 9): MD5 0.58, SHA-1 0.45, SHA-256 0.88, SHA-512
0.66, BLAKE2b 0.24, BLAKE2s 0.30, HMAC-SHA-256 0.87, PBKDF2 0.68. Rust's
x86 figures move by 5-15% between runs on that box (SHA-512 395 to 488).

SHA-1 and BLAKE2b on the M1 are level with Rust, not ahead; see their
sections.

### What the starting code did

Every compression function kept the message schedule in an array
(`w: u32[64]`, zeroed at every block), ran its rounds in a loop that moved
the eight working variables one place each round, rotated with a
`(x >> n) | (x << (32 - n))` helper, loaded big-endian words byte by byte,
and SHA-1 and MD5 chose the round function with a branch per round.
`sha256_final` padded through `sha256_update`; BLAKE2 copied every input
byte into its block buffer.

### SHA-256 and SHA-512

#### The state and the schedule in locals (`sha256_blocks1`, `sha512_blocks1`)

The eight working variables and a 16-word window of the schedule are
locals; a round is an `inline fn` over the variables named in the round's
order (`sha256_round(a, b, c, d, e, f, g, h, ...)`, then `(h, a, b, ...)`),
so nothing moves between rounds, eight rounds to a call (`sha256_8`) and
16 with the schedule (`sha256_16`), the 48 later schedule words computed in
place in the window (`sha256_sched(w0, w1, w9, w14)`). Ch is
`g ^ (e & (f ^ g))`, Maj `b ^ ((a ^ b) & (b ^ c))` with `b ^ c` carried
over from the round before (its `a ^ b`): one operation fewer each. The
big-endian loads are the shift-or idiom, which clang and gcc make one load
and a `rev`/`bswap`. Every whole block of the input is compressed in
place, without a copy into the block buffer, and the padding is one call
on one or two blocks built in a local array.

M1, SHA-256: 205 → 314 MB/s.

#### Where the round's additions go

As written in the textbook, `T1 = h + Sigma1(e) + Ch(e, f, g) + K + W`
puts Sigma1 (the last value of the round to be ready) in the middle of a
chain of additions, and clang's reassociation left it there. Grouped as
`t = h + kw + Ch`, `d = (d + t) + Sigma1`, the new e is one addition after
Sigma1. 314 → 329.

#### Rotations by a register on arm64 (`sha_rot_counts`, `SHA256_ROT_MEM`)

The round is latency-bound: e's chain is Sigma1, then two additions. On
arm64 clang folds a constant rotation into the `eor` that uses it
(`eor w0, w1, w2, ror #6`), and on the M1 that instruction takes two
cycles (measured: a chain of them runs at 0.64 ns each, a chain of plain
`eor` at 0.32 ns, of `ror` by a register at 0.32 ns). Sigma1 then costs
1 + 2 + 2 = 5 cycles instead of 3 (three independent `ror`, two `eor`).
The fold is only made for a rotation with one use, so it cannot be
avoided by writing the code differently; but a rotation by a count in a
register cannot be folded at all. The Sigma counts are therefore a
parameter of the round (`ShaRot`), passed as constants
(`sha256_rot()`) or read from a global `var` nobody writes
(`SHA256_ROT_MEM`), which the C compiler cannot fold. M1, SHA-256:
329 → 400 MB/s; SHA-512 the same way.

On x86-64 the same thing is a disaster: a rotation by a register needs its
count in `cl`, and the code becomes `mov ecx, ...; ror r, cl` for every
rotation (Intel: two µops each). Goose cannot name the target, so
`sha_rot_counts()` asks a question whose answer follows the target:
whether `math.mul_add` rounds once (fused on arm64, and on x86-64 built
for AVX2; separate on baseline x86-64, under MSVC and under TinyCC). Clang
and gcc fold the test to a constant. Only the speed depends on it; it is
a stand-in for a real target query, which the hardware dispatch should
provide.

A lesson on the way: a global `let` of a struct (`let SHA256_ROT: ShaRot =
...`) is stored in the globals block like a `var`, so passing it made the
x86 code rotate by `cl` too (15 cycles a round, 210 MB/s); a function
returning the struct literal (`sha256_rot()`) is folded.

#### Four schedules at a time on x86-64 (`sha256_blocks4`, `sha512_blocks4`)

x86-64 has 16 registers; the eight working variables, the 16-word window
and the temporaries need about 30, and the spills plus the schedule's
shifts (only ports 0 and 6 shift) held the one-block code at the speed of
Rust's (232 MB/s with clang 17). `sha256_blocks4` computes the schedules
of four blocks first, as four lanes (`wk[4 t + l]`), in loops that clang
vectorizes with SSE2 (`pslld`/`psrld`/`por` for the rotations), adds K,
then runs each block's rounds with only the state in registers and K + W
loaded from `wk`. Clang 17: 232 → 410 MB/s (Rust 281). Groups of four
whole blocks go this way, the rest through `sha256_blocks1` with constant
rotations.

On the M1 the same code is slower than `sha256_blocks1` (330 against 400
MB/s, in C): the rounds there are bound by latency, not by the integer
units, so taking the schedule out of them gains nothing, and the schedule
phase, a chain through memory, adds its own time. Gcc 9 at -O2 does not
vectorize, and runs the four-lane loops as scalar code (SHA-256 276 MB/s
against 307 for the one-block code); the dispatcher cannot tell the C
compilers apart, and clang is what performance.md's x86 figures use.

### SHA-1 (`sha1_blocks`)

Locals and a 16-word window as for SHA-256, and all 80 rounds written out:
80 is a multiple of both the five names' cycle and the window's 16, so
each round's names and window word are fixed, and no branch picks the
round function. Only `rotl(a, 5)` waits on the last round's result (f's b
is the round before's), so the round adds `e + K + W + f` first and the
rotation last: one rotation and one addition on the critical path. Maj is
`(b & c) + (d & (b ^ c))`, the two terms disjoint, so the `+` folds into
the round's additions. M1: 221 → 888 MB/s with f added last, 933 with the
rotation last (Rust 960); x86: 743 (clang 17) and 763 (gcc 9) against
Rust's 717.

Tried and dropped: four schedules at a time as for SHA-256 (the rounds
then load K + W). On x86 with clang 17 it was faster (826 MB/s) but with
gcc 9 slower (619); on the M1, 454 MB/s, half the speed: the rounds read
the schedule back with 4-byte loads from the 16-byte vector stores just
made, which (as far as the measurements go) the M1 does not forward
from the store buffer; SHA-256's four-lane version lost on the M1 the same
way.

### MD5 (`md5_blocks`)

The 64 rounds written out with their message word, constant and rotation
(no branch, no `% 16` index, no table read), the state and the 16 message
words in locals, little-endian loads as one `ldr`. A round is
`a = b + rotl(a + f(b, c, d) + M + K, s)`; the new a waits on b (the last
round's result) through f, the rotation and the final addition, so
`a + M + K` is added before f, and in the G rounds the half of f that does
not need b as well: G is `(b & d) + (c & ~d)` (disjoint terms), and
`c & ~d` goes in with a. M1: 293 → 667 MB/s (Rust 626).

### BLAKE2b and BLAKE2s (`blake2b_compress_h`, `blake2s_compress_h`)

G worked on a slice of 16 words through indices, and the message words
through `m[sigma[i]]`, two indirections a word. Now the 16 state words and
the 16 message words are locals, a round is an `inline fn` over the 16
state words taking the message words as arguments in that round's sigma
order, and the twelve (ten) rounds are twelve calls, each written with its
own permutation, so every word is a register (or a spill slot) known at
compile time. Updating no longer copies every byte through the block
buffer: whole blocks of the input are compressed in place, except the
last, which BLAKE2 must hold back for the finalization flag. M1: BLAKE2b
567 → 1,001 MB/s (Rust 1,021), BLAKE2s 431 → 597 (Rust 582).

BLAKE2b is about level with Rust: about 1,350 integer operations a block,
with G's chain 13 cycles long and four G at a time, keeps the M1 at 3.4
instructions a cycle. Tried and not kept: adding the message word before
b (`(a + x) + b`, what clang does anyway), and reading the message words
from the input at each use instead of holding them (clang merges the loads
back).

### PBKDF2 (`pbkdf2_iter_sha256`, `pbkdf2_iter_sha1`, `pbkdf2_iter_sha512`)

`pbkdf2_with` already made HMAC's two keyed states once; each iteration
still copied a whole state (buffer included), absorbed U through
`sha256_update`, and finalized (padding built byte by byte, a second
`update`, the digest written out and copied). Every U_j is an HMAC of
hl bytes, so both of its hashes are one compression of a block whose
padding never changes. The block is built once, with 0x80 and the bit
length of 64 + hl bytes; an iteration copies the keyed state (eight
words), compresses the block, writes the eight result words big-endian
into the block's first hl bytes, and does the same from the outer state,
xoring the words into T. SHA-1 and the SHA-512 family the same way
(SHA-512/224's 28 bytes end half way through a word, which is written as
a half). The other hashes keep the general loop. M1, PBKDF2-SHA-256 with
100,000 iterations: 12.9 → 32 op/s (Rust 25.8).

### Checks

- `test/hash_edge.goose` (vectors from `scripts/hash_edge_vectors.py`,
  hashlib and hmac): MD5, SHA-1, SHA-224/256/384/512, SHA-512/224 and /256,
  BLAKE2b and BLAKE2s of every length from 0 to 300 bytes and of lengths
  around groups of four blocks up to 16 KiB, whole and in pieces of 1, 7,
  63, 64, 65, 127, 128, 129 and growing sizes; SHA-256 and SHA-512 through
  each compression function directly (constant and register rotation
  counts, one and four blocks at a time), since the dispatcher runs only
  one of them on a given machine; HMAC with keys of 0 to 200 bytes; PBKDF2
  with 1, 2, 3 and 1000 iterations and outputs ending inside later blocks.
  35,648 checks, on the M1 and on x86.
- `test/timing/ct_timing.goose`: HMAC-SHA-256, HMAC-SHA-512 and
  PBKDF2-SHA-256 with one key or random ones: max |t| 1.3, 0.3, 1.1.
- Wycheproof (HMAC and PBKDF2 files among the 224): 42,263 tests, 0
  failed. `ct_audit.py`: 0 findings.

## CPU crypto instructions: AES, GHASH, SHA-1/256/512 (round 2, "hw")

Round 1 made the constant-time software as fast as RustCrypto's software
build; Rust's other column, built with the CPU's AES, PMULL/PCLMULQDQ and
SHA instructions, was still 6 to 25 times ahead on AES and GCM and 10
times on SHA-256. This round gives Goose those instructions (a draft goose
patch, `hw-goose.patch`, on top of benchmark1-u64) and uses them in
bigmongoose wherever the CPU has them, keeping the bitsliced AES, the
software GHASH and the portable SHA code for everything else.

Figures are MB/s over 16 KiB buffers from `examples/speed.goose`, Apple M1
(clang 21) and Hetzner's Core i7-8700 (clang 17 unless said), against
`scripts/speed_vs_rust.py`'s Rust columns measured in the same run.

### Where it stands

Apple M1, `speed_vs_rust.py`, one run (2026-11-24); before = round 1's
bitsliced/software figures (performance.md).

| M1 (MB/s) | before | Goose | Rust soft | Rust CPU instr. | Goose / Rust CPU |
|---|---:|---:|---:|---:|---:|
| aes-128-gcm | 234 | 5,031 | 168 | 1,854 | 2.71 |
| aes-256-gcm | 188 | 4,861 | 139 | 1,835 | 2.65 |
| aes-128-ctr | 329 | 10,586 | 242 | 8,254 | 1.28 |
| aes-256-ctr | 246 | 8,950 | 179 | 6,566 | 1.36 |
| aes-128-cbc | 81 | 1,557 | 60 | 1,367 | 1.14 |
| aes-256-cbc | 61 | 1,108 | 45 | 1,012 | 1.09 |
| aes-128-cfb | 81 | 1,692 | 60 | 1,508 | 1.12 |
| aes-128-ofb | 81 | 1,594 | 60 | 1,410 | 1.13 |
| sha1 | 233 | 2,105 | 956 | 952 | 2.21 |
| sha256 | 210 | 2,196 | 354 | 2,183 | 1.01 |
| sha512 | 306 | 1,440 | 564 | 1,438 | 1.00 |
| hmac-sha256 | 206 | 2,079 | 336 | 2,067 | 1.01 |
| pbkdf2-sha256-100k (op/s) | 14 | 69 | 26 | 134 | 0.52 |

Core i7-8700 (Hetzner), same day, under load from other jobs (load
average about 1.8). gcc 9.4 is what `goose build` picks there (`cc`), and
what earlier x86 tables used; clang 17 through `GOOSE_CC=/usr/bin/clang-17`.
Rust's columns are from the same runs.

| i7-8700 (MB/s) | Goose gcc | Goose clang-17 | Rust CPU instr. (gcc run / clang run) | gcc / Rust | clang / Rust |
|---|---:|---:|---:|---:|---:|
| aes-128-gcm | 2,332 | 2,598 | 1,489 / 1,502 | 1.57 | 1.73 |
| aes-256-gcm | 2,062 | 2,310 | 1,413 / 1,441 | 1.46 | 1.60 |
| aes-128-ctr | 3,942 | 5,846 | 4,952 / 5,024 | 0.80 | 1.16 |
| aes-256-ctr | 3,240 | 4,363 | 3,819 / 3,878 | 0.85 | 1.13 |
| aes-128-cbc | 1,390 | 1,720 | 1,424 / 1,458 | 0.98 | 1.18 |
| aes-256-cbc | 1,050 | 1,244 | 1,073 / 1,100 | 0.98 | 1.13 |
| aes-128-cfb | 1,505 | 1,740 | 1,603 / 1,616 | 0.94 | 1.08 |
| aes-128-ofb | 1,629 | 1,783 | 1,473 / 1,500 | 1.11 | 1.19 |

The gcc serial-mode figures moved by 5 to 10% between runs (1,454 to
1,511 for CBC, 1,505 to 1,648 for CFB); x86 SHA is unchanged by this
work (no SHA-NI on the box).

### The goose patch: std's crypto instructions

#### What std gets

`hardware_aes()`, `hardware_clmul()`, `hardware_sha1()`,
`hardware_sha256()`, `hardware_sha512()`, `hardware_aes_key_first()`;
`aes_enc`, `aes_enc_last`, `aes_dec`, `aes_dec_last` (one round, x86's
AESENC/AESENCLAST/AESDEC/AESDECLAST semantics), `aes_inv_mix_columns`
(AESIMC, for the equivalent inverse cipher's keys), `clmul(a, b) -> hi, lo`
(64 x 64 -> 128 carry-less), `xor_block`, `load_block`, `store_block`, and
`sha1_blocks`, `sha256_blocks`, `sha512_blocks` (the compression function
over whole blocks). A 128-bit block is a `u64[2]`, bytes 0-7 and 8-15 each
little-endian. Runtime C in `src/runtime/runtime_ext.h` (and the embedded
copy, regenerated), declarations in `stdlib/std.goose`, `docs/stdlib.md`,
`test/stdlib/stdlib_crypto.goose`.

#### Why rounds and not whole blocks, and which round

The modes need different things around the rounds (eight independent
blocks for CTR, a chain for CBC, tweaks for XTS, a GHASH beside CTR), so a
"encrypt N blocks" call would have to grow a mode parameter per mode; one
round is the instruction both ISAs have, and general. The two ISAs split
a round differently: x86's AESENC is SubBytes, ShiftRows, MixColumns, then
the key XOR; arm64's AESE XORs the key first, then SubBytes and ShiftRows,
and AESMC is MixColumns. std's rounds are x86's. On arm64 `aes_enc(s, k)`
is `AESMC(AESE(s, 0)) ^ k`, which looks like an extra XOR a round, but
LLVM's instcombine folds `aese(x ^ k, 0)` into `aese(x, k)` (it is in
`AArch64TargetTransformInfo`), so a chain of `aes_enc` calls compiles to
AESE/AESMC pairs alone: measured in the generated assembly of every mode.
The fold needs the XOR in bytes (`<16 x i8>`): `xor_block` on arm64 is
`veorq_u8`, since a `<2 x i64>` XOR sits behind a bitcast that the fold's
pattern does not see (found when it did not fire in CBC).

SHA is whole-block: arm64's SHA256H/H2/SU0/SU1 and x86's
SHA256RNDS2/MSG1/MSG2 split the rounds and the state differently (x86
wants ABEF/CDGH), so a per-instruction API would cost shuffles on one
of them; the compression function over many blocks is one call per
message and keeps the state in registers across blocks.

#### Getting the instructions into code built for the baseline CPU

- x86-64, GCC and clang: inline assembly (`aesenc %1, %0` on `__m128i`
  with "x" constraints). The assembler takes the instructions whatever the
  target; an intrinsic would need `target("aes")` on the helper, and clang
  will not inline such a helper into a caller without it (every Goose
  function), so each round would be a call. Register operands only: the
  legacy-SSE memory form needs 16-byte alignment and Goose data is packed.
  MSVC: the intrinsics, which need no flag there (written, not built:
  no MSVC here).
- arm64: the ACLE intrinsics, used where the compiler targets the crypto
  extensions (`__ARM_FEATURE_AES`, `_SHA2`, `_SHA512`): Apple's default
  target has all of them, so the instructions are always used on macOS
  with no run-time test. Linux arm64 builds for the baseline get the
  portable code (a program-wide `target("aes")` would be safe, LLVM never
  invents AESE or PMULL, but `+sha3` is not, it brings EOR3; and nothing
  of it could be tested here).
- The test on x86: `gs_cpu_crypto()` runs CPUID once (AES-NI bit 25 and
  PCLMULQDQ bit 1 of leaf 1 ECX, both or neither) and is declared
  `__attribute__((const, noinline))`, so the compiler hoists the call out
  of loops (it unswitches the round loops on it). Measured on Hetzner: a
  per-round check of a `volatile` flag cost 40% of CTR's speed; the const
  function costs nothing measurable.
- Every function has a portable form, used under TinyCC (the JIT), on
  CPUs without the instructions, and as the reference in the tests: the
  AES rounds byte by byte with the S-box as x^254 in GF(2^8) (eleven
  constant-time products) through the affine map, so no table and no
  secret-dependent branch; `clmul` by 64 masked shifts; the SHA functions
  plain C.

#### Keeping a block in a vector register

This is where most of the time went. A `u64[2]` is a C struct of two
`uint64_t`; how the C compiler stores it decides everything.

- Through values (the first version: `gs_aes_enc(s0, s1, k0, k1, &hi)`),
  clang's SROA splits every block into two i64s. In straight-line code
  instcombine folds the insert/extract pairs away, but a block carried
  around a loop becomes two i64 phis: each round then moved it from
  general registers to a vector one and back (`fmov`, `mov.d`), and the
  SLP vectorizer paired lanes of different blocks (`zip1`/`zip2` every
  round). CTR measured 3.0 GB/s on the M1.
- Through pointers (`gs_aes_enc(gs_u64 *s, const gs_u64 *k)`, a 16-byte
  vector load and store inside), a block that is only ever touched by
  these functions and by whole-struct copies is promoted by SROA to one
  `<16 x i8>` value: one q register from the load to the store.
- So every operation on a block must be one of them: the XOR of two
  blocks as two u64 XORs in Goose put the block back into general
  registers (CFB went 1,042 -> 1,348 MB/s on the M1 with `xor_block`), and
  so did loading it as two `aes_ld64`: `load_block` and `store_block` are
  16-byte memcpys. Without them the XOR into the data was 16 byte stores
  a block (`strb`), which LLVM's store merging did not rejoin, from
  vector lanes: CTR 3.5 -> 9.7 GB/s on the M1 once they were 16-byte
  `ldr q`/`str q`.
- GCC splits the struct into two u64s whatever is done with it, and a
  16-byte load of a block just stored as two 8-byte halves stalls on the
  store forwarding: GCC 9 ran the hardware path at 200 to 270 MB/s. Under
  GCC the runtime builds the vector from the halves and takes it apart
  again (`(__m128i){s[0], s[1]}`, `s[0] = v[0]`), which GCC's forwprop
  folds away between consecutive calls, and the eight-lane modes keep
  eight named blocks rather than an array (GCC does not scalarize an
  array of eight blocks: too big for its SRA). Then GCC runs AESENC
  chains like clang.
- The helpers are `GS_INLINE` (always_inline): GCC did not inline them
  otherwise (they are called from dozens of places), and each round was a
  call. The portable forms are `GS_NOINLINE`, so that the inlined helper
  is the instruction plus a hoisted test.

#### Rounds written out

A loop over the rounds carries each block from one iteration to the next
as a phi, which clang types as two i64s again (same shuffling as above);
written out, the rounds are a straight chain. AES-192 and AES-256 add
rounds under `if rounds > 10` / `> 12`, which is a merge per branch for
the parallel modes (eight XORs) and nothing measurable; the chained modes
are written out for each key size (below).

### bigmongoose

#### Dispatch

`aes_init(key)` takes the instructions when `hardware_aes()` (and not
`aes_soft_only`, a global the tests set): `Aes` gains `hw`, `ek` (the 11
to 15 round keys as blocks), `dk` (the equivalent inverse cipher's keys:
`ek` backwards, the middle ones through `aes_inv_mix_columns`) and `lk`
(`ek[R] ^ ek[0]`, below); the bitsliced `sk` is then not computed.
`aes_init_with(key, hw)` picks explicitly. The key schedule's SubWord uses
`aes_enc_last` on the word repeated in four columns (ShiftRows then moves
nothing) instead of the bitsliced S-box. Each entry point
(`aes_encrypt_block`, `aes_decrypt_block`, `aes_encrypt_words`,
`aes_decrypt_n`, `aes_ctr_xor`, and the modes' `*_impl` for AES) tests
`k.hw` once. `gcm_init` takes `clmul` when `hardware_clmul()`; `AesGcm`
gains `hw` and keeps H to H^8 in `hp` (same 24 words). The SHA files get
`sha*_blocks_hw(state, blocks) -> bool` (std's `::sha*_blocks` when the
CPU has the instructions; `::` because the hash work names bignum's own
software compression `sha*_blocks` too) and `sha*_compress(s, blocks)`, which `sha*_update` (and HMAC's
constant-time prefix code) call with all their whole blocks: one
`sha*_blocks` call where the CPU has the instructions, `sha*_block` per
block elsewhere; `sha*_soft_only` for tests.

#### Eight blocks a pass (CTR, GCM's CTR, CBC and CFB decryption, XTS)

What: eight independent blocks through each round together, as eight
named `u64[2]` variables; their round keys copied to a local first (read
through `k`, clang reloads them after every store to `data`, which it
cannot tell apart). CTR builds the eight counters in general registers
(`add_carry` for the 128-bit increment, as round 1) and moves each into a
vector register once.

Why: AESE/AESENC have a latency of 3 to 4 cycles and a throughput of one
or two a cycle, so one block at a time uses a quarter of the units; eight
in flight fill them (BoringSSL and Rust's aes crate do the same).

Measured (M1, AES-128-CTR): one-lane fixsliced 329 MB/s (round 1) ->
eight lanes 10.4 GB/s; Rust with the instructions 8.0 to 8.4 GB/s.

#### Chained modes: nothing but the rounds on the chain

CBC encryption, CFB encryption and OFB need each block's output for the
next block's input, so their speed is the latency of a block's rounds
plus whatever lies between two blocks. The XOR between them (the
ciphertext or keystream with round key 0, and the plaintext for CBC) is
moved into the instruction that does an XOR for free, and that differs:

- x86 (AESENCLAST XORs its key last): the next block's input after round
  key 0 is `c ^ k0` (`^ p'` for CBC), which is the last round with key
  `kl ^ k0 ^ p'`: `x = aes_enc_last(s, lk ^ p')`, the plaintext XOR off the
  chain.
- arm64 (AESE XORs its key first): a block carries `y`, its last round
  with a zero key, and the next block's first round takes `y ^ m` with `m =
  lk ^ p'`, which LLVM folds into `AESE(y, m)`.

Each costs an XOR on the chain on the other ISA, so std got
`hardware_aes_key_first()` and each chained mode is written for both
(and for 10, 12 and 14 rounds, so that no branch on the key size
breaks the chain). `lk = ek[R] ^ ek[0]` is stored in `Aes` and `m` is
carried in a variable from one block to the next, because the
reassociation pass otherwise regroups `y ^ (lk ^ p)` into `(y ^ p) ^ lk`
and puts an EOR3 back on the chain (seen in CBC's assembly).

Measured, AES-128-CFB: M1, the x86 arrangement 1,454 MB/s, the arm64 one
1,688 (Rust 1,509); i7-8700, the arm64 arrangement 1,589 (Rust 1,618),
the x86 one 1,700.

#### GHASH with clmul

What: `ghash_hw_update` hashes eight blocks a reduction against H^8 to H:
per block, Karatsuba's three products (`clmul(a0, h0)`, `clmul(a1, h1)`,
`clmul(a0 ^ a1, h0 ^ h1)`, the last factor precomputed), XORed into six
u64 accumulators unreduced; then one 256-bit shift by one (GCM's
reflected bit order: the products of the byte-swapped halves as
integers) and the same reduction as `ghash_reduce`.

Why: one reduction per eight blocks instead of per block (Gueron and
Kounavis); with PMULL/PCLMULQDQ each product is one instruction instead
of the 16 integer multiplies of the holes method.

Measured: GHASH alone 8.5 GB/s on the M1 and 6.4 on the i7-8700 (a
prototype of this loop); AES-128-GCM on the M1 234 MB/s (round 1) -> 4.9
GB/s; Rust 1.9 GB/s.

Tried and not needed: keeping GHASH's accumulators in vector registers
(`clmul` returns two u64s; clang keeps them where they are needed), and
interleaving GHASH with CTR in one pass (two passes over 16 KiB in L1 are
already twice Rust's GCM).

#### SHA-1, SHA-256, SHA-512

What: the arm64 SHA1C/P/M/H/SU0/SU1, SHA256H/H2/SU0/SU1 and
SHA512H/H2/SU0/SU1 sequences in the runtime, over all the blocks of an
update in one call, written out (in a `uint32x4_t w[4]` indexed by the
round, clang kept the message in memory: sha256 1,408 -> 2,192 MB/s,
sha1 966 -> 2,115).

Why: the instructions do four (two for SHA-512) rounds each; what is
left is the latency of SHA256H/H2's chain, the same as Rust's, so SHA-256
and SHA-512 are level with Rust's instruction build, not ahead. SHA-1 is
twice Rust's, whose sha1 crate has no arm64 instruction backend.

x86's SHA-NI is not used: the test box has none, and untested code that
runs on other people's CPUs is worse than none; x86 keeps the portable
code (and bigmongoose its own, which the hash work is rewriting).

### Checks

- goose: `test/stdlib/stdlib_crypto.goose`: FIPS 197 C.1-C.3 through the
  rounds (key schedule from `aes_enc_last`), decryption with the
  inverse cipher's keys; 2,000 random rounds of each kind, InvMixColumns
  and `clmul` against the runtime's portable forms and `clmul` against
  shifts; SHA-1/256/512 of "", "abc", the 448-bit message and a million
  'a's; blocks in one call and one at a time; `load_block`,
  `store_block`, `xor_block` at every offset. The same output under the
  JIT (portable code) and native (the instructions).
- bigmongoose: `test/hw_paths.goose` (new): every mode, GCM and
  SHA-1/256/384/512 with the instructions against the software path on
  the same inputs, lengths 0 to 300 and long ones (to 64 KiB + 17) at
  unaligned offsets, the 32-bit counter wrapping, hashes streamed in
  uneven pieces; 11,235 checks. The vector tests (`aes_vectors`,
  `modes_vectors`, `gcm_vectors`, `ccm_vectors`, `keywrap_vectors`,
  `hash_vectors`) now run every vector on both paths (their counts
  doubled), and `ct_timing` runs its AES and GCM cases on both.

Results (2026-11-24): `run_tests.py --native` 202 passed on the M1 and 203
on Hetzner (gcc 9.4, goose's default there), 0 failed, `ct_audit.py` 0
findings among them; Wycheproof 42,263 tests, 0 failed, on both machines
and on both paths (`wycheproof.py`, and `--soft`, new, which runs the
driver with the software paths); `ct_timing.py` no leak, the AES and GCM
cases on both paths (M1 max |t| 0.13 to 3.98). goose's suite: all passed
on the M1; on Hetzner every generated-C, GS_DEBUG and JIT run passed (760,
222, 942), with 4 environment failures there unrelated to the patch (g++ 9
has no -std=c++20 for three compiler-process tests; git 2.25 has no
`init -b`).

### Not done

- x86 SHA-NI (no test hardware), MSVC (written, not compiled), arm64
  Linux without `-march=...+crypto` (portable code).
- x86 under GCC: CTR 0.8 of Rust (clang-17 1.2); the chain is clean
  (eight AESENCs a round key, no stack traffic), the rest is GCC's code
  around it, not looked into further.
- PBKDF2-HMAC-SHA256 is 71 op/s against Rust's 139 with the instructions:
  per iteration the time is HMAC's bookkeeping (copies of the state,
  padding a block in Goose), not the two compressions. A one-block path
  (build the padded block once, call `sha256_blocks` twice per iteration)
  belongs in kdf.goose with the hash work.

## 0.9.5: P-256's k G from a table, SHA on AVX2

### P-256's k G: signed 6-bit windows over a precomputed table (`fx_mul_base_p256`)

**What.** k G on P-256 takes 43 signed 6-bit windows of the scalar
(Booth's recoding, `ec_booth6`), and adds each digit's |d| 2^(6w) G from
a table of 43 x 32 affine multiples (`p256_table.goose`, 88 KiB, made by
`scripts/p256_table.py`) by the mixed Jacobian formula, the sign applied
by a masked negation of y: 43 additions and no doublings, where the comb
took 64 doublings and 64 additions. The other curves keep the comb.

**Constant time.** Every window scans its 32 entries (x and y), adds,
and selects: a digit of 0 keeps the accumulator, an accumulator at
infinity takes the entry. The scalar is reduced mod n first (one masked
subtraction), and then the formula's exceptions cannot occur: before
window w the accumulator is A G with |A| <= 2^(6w - 1) and the entry d
2^(6w) G with 1 <= |d| <= 32, so A = +-d 2^(6w) mod n would need equal
integers below the top window, and in the top one A + d 2^252 = s < n
rules it out. `test/p256_table.goose` checks the windows' edges.

| op/s | comb | table |
|---|---:|---:|
| ECDSA P-256 sign, Apple M1 | 25,275 | 36,505 |
| ECDSA P-256 sign, Core i7-8700 (clang 17) | 20,110 | 28,839 |

k G alone went from 22.4 to 10.3 us on the M1. A signature (28 us there)
is now k G, 1/k mod n by Fermat (8.7 us, the generic Montgomery
multiplication mod n at 22 ns) and the affine conversion's inversion
(6.2 us, `p256_mul` at 17 ns): the field multiplication sets P-256's
speed now, and the inversions are item 5 below. Seven-bit windows (as
nistz256: 37 additions, 150 KiB) would trade six additions for scans
twice as long, about even by count; not measured.

Source: Gueron and Krasnov, ePrint 2013/816 (OpenSSL's nistz256 table).

### SHA-1, SHA-256 and SHA-512 on AVX2 (`cpu::sha1_blocks_avx2` and kin)

**What.** For x86-64 CPUs without SHA-NI, C kernels in `src/cpu.h`'s
second tier: the message schedules of eight blocks at once (four for
SHA-512), each block a lane, transposed in, computed and stored as W + K;
then each block's rounds in scalar registers, with BMI2's `rorx` and
`andn` (target attributes under GCC and clang, the intrinsics under
MSVC). sha1_blocks, sha256_blocks and sha512_blocks hand them their whole
batches and do the rest as before.

| MB/s, Core i7-8700, clang 17 | Goose | AVX2 kernel | OpenSSL 4.1.0 | ring | Go |
|---|---:|---:|---:|---:|---:|
| SHA-1 | 718 | 823 | 1,280 | 551 | 1,258 |
| SHA-256 | 428 | 482 | 581 | 515 | 508 |
| SHA-512 | 572 | 726 | 861 | 746 | 758 |

The rounds are what is left: SHA-256's take about 8.4 cycles each where
their dependency chains allow about 5, the scalar ports being shared;
OpenSSL's hand-scheduled assembly does about 7.7. One-block kernels with
the schedule in scalar were slower than the Goose code (its 16-word
window stays in registers), so the kernels take whole batches only.

## Planned, in order

1. **What is still behind on x86-64 with clang**: BigInt mul from 4096
   bits, divmod-16384, gcd, parse and to_str (see *What is left on x86*),
   and SHA-NI for the x86 CPUs that have it.
2. **P-521's field in unsaturated limbs** (nine of 58 bits, as
   fiat-crypto): its ECDH is the one curve operation behind Rust (0.97).
3. **Larger fixed-base tables for k G** on the other curves, as P-256's
   (done in 0.9.5, above; ECCKiila, arXiv 2007.11481), and a faster P-256
   field multiplication (`p256_mul`, 17 ns on the M1, about 54 cycles).
4. **BigInt gcd and parsing**: Lehmer for `gcd` as for `modinv`, and
   19-digit chunks per 64-bit word for `parse`.
5. **Constant-time inversion by divsteps** (Bernstein and Yang, ePrint
   2019/266; Bernstein et al., *Accelerating and verifying constant-time
   modular inversion*, Eurocrypt 2026: 590 divsteps suffice for 256-bit
   inputs), or Pornin's optimized binary GCD (ePrint 2020/972), to replace
   `ct_mod_inv` (1,350 µs at 2048 bits) in key generation and ECDSA's
   `1/k`.

Considered and set aside: truncated Montgomery multiplication (arXiv
2410.18129, measured only with AVX-512), and a 2026 family of complete
formulas (ePrint 2026/2724, 13M per addition against 12M here).

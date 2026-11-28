/* crypto/bignum/src/cpu.h: the CPU's crypto and wide-arithmetic instructions
   for gslib, until goose's std has them. bignum's cpu module (cpu.goose)
   declares each function here as an extern fn; this header, listed in
   gslib.build's c_headers, defines them as static functions in the
   program's own C, so that the C compiler inlines them into the Goose
   loops that call them (a separately compiled C file would cost a call
   per AES round or limb product).

   The code is goose's benchmark-crypto_instructions.patch and
   benchmark-limbs64.patch (~/Dev/Goose/patches), the C of std's
   aes_enc and the other rounds, clmul, the SHA block functions, mul_hi,
   mul_wide, add_carry and sub_borrow, with the runtime's names gs_ and
   GS_ renamed gslc_ and GSLC_, so that nothing here clashes with goose's
   runtime when it gains the same functions. When it has, cpu.goose and
   this header go, and cpu::aes_enc becomes std's aes_enc.

   It uses only the runtime's integer types (gs_u64, gs_u32, gs_i64, which
   every program defines) and its byte slice sl_u8. A Goose u64& is a
   gs_u64 * and a u8& a uint8_t *, and goose writes no const into its
   prototypes for externs, so the definitions here take none either. */
#ifndef GSLIB_CPU_H
#define GSLIB_CPU_H

#include <stdint.h>
#include <string.h>

#if defined(GSLC_EXTERNAL)
#define GSLC_INLINE
#define GSLC_NOINLINE
#elif defined(__TINYC__)
#define GSLC_INLINE inline
#define GSLC_NOINLINE
#elif defined(_MSC_VER) && !defined(__clang__)
#define GSLC_INLINE __forceinline
#define GSLC_NOINLINE __declspec(noinline)
#else
#define GSLC_INLINE __attribute__((always_inline)) inline
#define GSLC_NOINLINE __attribute__((noinline))
#endif

/* static in a program's own C; external in cpu.c, which compiles this
   header once for the JIT's library. */
#ifdef GSLC_EXTERNAL
#define GSLC_STATIC
#else
#define GSLC_STATIC static
#endif

#if defined(__SIZEOF_INT128__) && !defined(__TINYC__)
#define GSLC_HAVE_U128 1
#else
#define GSLC_HAVE_U128 0
#endif

/* std's mul_hi: the high 64 bits of a * b, one instruction (umulh on
   arm64, mul on x86-64) through the divisions' gslc_mulhi_u64 where the C
   compiler has 128-bit products, and four 32-bit products elsewhere
   (TinyCC). */
GSLC_STATIC uint64_t gslc_mul_hi(uint64_t a, uint64_t b) {
#if GSLC_HAVE_U128
    return (uint64_t)(((unsigned __int128)a * b) >> 64);
#else
    uint64_t a0 = a & 0xFFFFFFFF, a1 = a >> 32, b0 = b & 0xFFFFFFFF, b1 = b >> 32;
    uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0;
    uint64_t mid = (p00 >> 32) + (p01 & 0xFFFFFFFF) + (p10 & 0xFFFFFFFF);
    return a1 * b1 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
#endif
}

/* std's mul_wide: the 128-bit product of a and b, its low half through lo.
   Under clang and GCC 14 on one unsigned __int128 product (mul on x86-64,
   mul and umulh on arm64), which keeps the halves together in the carry
   chains that follow: with GCC 16 on an i7-8700 RSA ran 8-22% and the NIST
   curves 5-9% faster than with the halves apart. GCC 9 made slower code of
   it than of the high half from gslc_mul_hi and the low one from a * b, which
   older GCCs keep. */
GSLC_STATIC uint64_t gslc_mul_wide(uint64_t a, uint64_t b, gs_u64 *lo) {
#if (defined(__clang__) || (defined(__GNUC__) && __GNUC__ >= 14)) && defined(__SIZEOF_INT128__)
    unsigned __int128 p = (unsigned __int128)a * b;
    *lo = (uint64_t)p;
    return (uint64_t)(p >> 64);
#elif defined(_MSC_VER) && _MSC_VER >= 1920 && defined(_M_X64)
    uint64_t hi;
    *lo = _umul128(a, b, &hi);
    return hi;
#else
    *lo = a * b;
    return gslc_mul_hi(a, b);
#endif
}

/* std's add_carry and sub_borrow: a + b + c with its carry out through k,
   and a - b - c with its borrow out, where any nonzero c counts as 1. c is
   normalized on every path because MSVC's intrinsics read only a byte of
   it, as zero or nonzero, while the builtins and the comparisons would add
   all of it. In a chain c is the last call's 0 or 1, and the C compiler
   drops the test. Sum and carry come from
   one call, so that the C compiler sees one addition with carry in and out:
   clang's (and GCC 14's) __builtin_addcll and __builtin_subcll, which LLVM
   chains through the flags (adc and sbb on x86-64, adcs and sbcs on arm64),
   MSVC's _addcarry_u64 and _subborrow_u64, and elsewhere unsigned
   comparisons. With the sum and the carry apart, as comparisons on a sum
   computed again, clang left a setb or cset and an add at every limb: P-256
   ECDH ran 10.8k op/s against 13.7k on an i7-8700 (clang 17), and 10.5k
   against 16.2k on an Apple M1. */
#if defined(__has_builtin) && !defined(__TINYC__)
#if __has_builtin(__builtin_addcll) && __has_builtin(__builtin_subcll)
#define GSLC_ADDC_BUILTIN 1
#endif
#endif
#if !defined(GSLC_ADDC_BUILTIN) && defined(_MSC_VER) && !defined(__clang__) && defined(_M_X64)
#include <intrin.h>
#define GSLC_ADDC_MSVC 1
#endif
GSLC_STATIC uint64_t gslc_add_carry(uint64_t a, uint64_t b, uint64_t c, gs_u64 *k) {
    c = c != 0;
#if defined(GSLC_ADDC_BUILTIN)
    unsigned long long co;
    uint64_t s = __builtin_addcll(a, b, c, &co);
    *k = co;
    return s;
#elif defined(GSLC_ADDC_MSVC)
    unsigned long long s;
    *k = _addcarry_u64((unsigned char)c, a, b, &s);
    return s;
#else
    uint64_t s = a + b;
    uint64_t t = s + c;
    *k = (uint64_t)(s < a) | (uint64_t)(t < s);
    return t;
#endif
}

GSLC_STATIC uint64_t gslc_sub_borrow(uint64_t a, uint64_t b, uint64_t c, gs_u64 *k) {
    c = c != 0;
#if defined(GSLC_ADDC_BUILTIN)
    unsigned long long bo;
    uint64_t d = __builtin_subcll(a, b, c, &bo);
    *k = bo;
    return d;
#elif defined(GSLC_ADDC_MSVC)
    unsigned long long d;
    *k = _subborrow_u64((unsigned char)c, a, b, &d);
    return d;
#else
    uint64_t d = a - b;
    *k = (uint64_t)(a < b) | (uint64_t)(d < c);
    return d - c;
#endif
}

/* std's CPU crypto instructions: AES rounds, the carry-less product and the
   SHA-1, SHA-256 and SHA-512 compression functions. A 128-bit block is two
   u64 halves, bytes 0-7 of it little-endian in the low one, so that the
   halves load from memory as they lie. The AES rounds are x86's AESENC,
   AESENCLAST, AESDEC, AESDECLAST and AESIMC; on arm64 a round is AESE with
   a zero key, AESMC and an EOR, which clang folds into the next round's
   AESE once the calls are inlined (aese(x ^ k, 0) is aese(x, k)), so that a
   chain of rounds compiles to the instructions alone.

   Where the instructions are used:
   - x86-64 under GCC and clang (inline assembly, so no target attribute
     keeps the helpers from inlining into code built for the baseline) and
     MSVC (intrinsics), when CPUID reports AES-NI and PCLMULQDQ; the test
     is a const function, so the C compiler hoists it out of loops;
   - arm64 under GCC and clang when the compiler targets the crypto
     extensions (__ARM_FEATURE_AES, __ARM_FEATURE_SHA2, __ARM_FEATURE_SHA512:
     Apple's default target has all three), with no run-time test.
   Everywhere else, and under TinyCC, each function is portable C computing
   the same: the AES rounds and the carry-less product without branches or
   indexes that depend on the data (an S-box from inversion in GF(2^8)),
   slow but constant time. gslc_cpu_crypto() reports which are instructions:
   bit 0 AES, 1 the carry-less product, 2 SHA-1, 3 SHA-256, 4 SHA-512, and
   bit 5 that the AES instruction XORs its key in first (arm64's AESE). */
#if !defined(__TINYC__) && (defined(__x86_64__) || defined(_M_X64)) && \
    (defined(__GNUC__) || defined(__clang__) || defined(_MSC_VER))
#define GSLC_CRYPTO_X86 1
#if defined(__GNUC__) || defined(__clang__)
#include <emmintrin.h>
#define GSLC_CRYPTO_CONST __attribute__((const, noinline))
#else
#include <intrin.h>
#define GSLC_CRYPTO_CONST
#endif
#elif !defined(__TINYC__) && (defined(__GNUC__) || defined(__clang__)) && \
    defined(__aarch64__) && defined(__AARCH64EL__) && defined(__ARM_FEATURE_AES)
#define GSLC_CRYPTO_ARM 1
#include <arm_neon.h>
#endif

#if GSLC_CRYPTO_X86
GSLC_STATIC uint32_t gslc_crypto_detect(void) {
    uint32_t c;
#if defined(__GNUC__) || defined(__clang__)
    uint32_t a, b, d;
    __asm__("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(1), "c"(0));
#else
    int r[4];
    __cpuid(r, 1);
    c = (uint32_t)r[2];
#endif
    /* AES-NI (bit 25) and PCLMULQDQ (bit 1) both, or neither. */
    return ((c >> 25) & (c >> 1) & 1) ? 3u : 0u;
}

/* Detected at the first call and kept: every thread computes the same, so
   a race between two first calls is harmless. */
GSLC_STATIC GSLC_CRYPTO_CONST uint32_t gslc_cpu_crypto(void) {
    static volatile uint32_t flags;
    uint32_t f = flags;
    if (!f) flags = f = gslc_crypto_detect() | 0x80000000u;
    return f & 0x7fffffffu;
}
#elif GSLC_CRYPTO_ARM
GSLC_STATIC uint32_t gslc_cpu_crypto(void) {
    return 35u
#ifdef __ARM_FEATURE_SHA2
           | 12u
#endif
#ifdef __ARM_FEATURE_SHA512
           | 16u
#endif
        ;
}
#else
GSLC_STATIC uint32_t gslc_cpu_crypto(void) { return 0; }
#endif

/* The portable forms. A byte's S-box is its inverse in GF(2^8), x^254
   by eleven constant-time products, through the affine map. */
GSLC_STATIC uint8_t gslc_gf8_mul(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    int i;
    for (i = 0; i < 8; i++) {
        r ^= a & (uint8_t)-(b & 1);
        a = (uint8_t)((a << 1) ^ (0x1b & (uint8_t)-(a >> 7)));
        b >>= 1;
    }
    return r;
}
GSLC_STATIC uint8_t gslc_gf8_inv(uint8_t x) {
    uint8_t x2 = gslc_gf8_mul(x, x), x3 = gslc_gf8_mul(x2, x), x12, x15, x240;
    x12 = gslc_gf8_mul(x3, x3);
    x12 = gslc_gf8_mul(x12, x12);
    x15 = gslc_gf8_mul(x12, x3);
    x240 = gslc_gf8_mul(x15, x15);
    x240 = gslc_gf8_mul(x240, x240);
    x240 = gslc_gf8_mul(x240, x240);
    x240 = gslc_gf8_mul(x240, x240);
    return gslc_gf8_mul(gslc_gf8_mul(x240, x12), x2);
}
GSLC_STATIC uint8_t gslc_rotl8(uint8_t x, int n) { return (uint8_t)((x << n) | (x >> (8 - n))); }
GSLC_STATIC uint8_t gslc_aes_sub(uint8_t x) {
    uint8_t y = gslc_gf8_inv(x);
    return (uint8_t)(y ^ gslc_rotl8(y, 1) ^ gslc_rotl8(y, 2) ^ gslc_rotl8(y, 3) ^ gslc_rotl8(y, 4) ^ 0x63);
}
GSLC_STATIC uint8_t gslc_aes_inv_sub(uint8_t x) {
    return gslc_gf8_inv((uint8_t)(gslc_rotl8(x, 1) ^ gslc_rotl8(x, 3) ^ gslc_rotl8(x, 6) ^ 0x05));
}
GSLC_STATIC uint8_t gslc_xtime(uint8_t x) { return (uint8_t)((x << 1) ^ (0x1b & (uint8_t)-(x >> 7))); }

/* The block's bytes from its halves and back; byte 4 c + r is row r of
   column c. */
GSLC_STATIC void gslc_aes_unpack(uint8_t b[16], uint64_t lo, uint64_t hi) {
    int i;
    for (i = 0; i < 8; i++) {
        b[i] = (uint8_t)(lo >> (8 * i));
        b[8 + i] = (uint8_t)(hi >> (8 * i));
    }
}
GSLC_STATIC uint64_t gslc_aes_pack(const uint8_t b[16], gs_u64 *hi) {
    uint64_t lo = 0, h = 0;
    int i;
    for (i = 7; i >= 0; i--) {
        lo = lo << 8 | b[i];
        h = h << 8 | b[8 + i];
    }
    *hi = h;
    return lo;
}
GSLC_STATIC void gslc_aes_mix(uint8_t b[16], int inverse) {
    int c;
    for (c = 0; c < 4; c++) {
        uint8_t *p = b + 4 * c, a0 = p[0], a1 = p[1], a2 = p[2], a3 = p[3], u, v;
        if (inverse) {
            /* InvMixColumns is MixColumns after adding x^2 (a0 + a2) to
               rows 0 and 2 and x^2 (a1 + a3) to rows 1 and 3 (Daemen and
               Rijmen, The Design of Rijndael, 4.1.3). */
            u = gslc_xtime(gslc_xtime((uint8_t)(a0 ^ a2)));
            v = gslc_xtime(gslc_xtime((uint8_t)(a1 ^ a3)));
            a0 ^= u; a1 ^= v; a2 ^= u; a3 ^= v;
        }
        u = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
        p[0] = (uint8_t)(a0 ^ u ^ gslc_xtime((uint8_t)(a0 ^ a1)));
        p[1] = (uint8_t)(a1 ^ u ^ gslc_xtime((uint8_t)(a1 ^ a2)));
        p[2] = (uint8_t)(a2 ^ u ^ gslc_xtime((uint8_t)(a2 ^ a3)));
        p[3] = (uint8_t)(a3 ^ u ^ gslc_xtime((uint8_t)(a3 ^ a0)));
    }
}

/* One round of either direction, as the x86 instruction: (Inv)ShiftRows
   and (Inv)SubBytes, (Inv)MixColumns unless last, then the key. */
GSLC_STATIC GSLC_NOINLINE uint64_t gslc_aes_round_soft(uint64_t s0, uint64_t s1, uint64_t k0, uint64_t k1, gs_u64 *hi,
                                  int inverse, int last) {
    uint8_t a[16], b[16];
    int r, c;
    gslc_aes_unpack(a, s0, s1);
    for (c = 0; c < 4; c++)
        for (r = 0; r < 4; r++) {
            /* Row r turns left by r columns, or right when inverse. */
            uint8_t x = a[4 * ((c + (inverse ? 4 - r : r)) & 3) + r];
            b[4 * c + r] = inverse ? gslc_aes_inv_sub(x) : gslc_aes_sub(x);
        }
    if (!last) gslc_aes_mix(b, inverse);
    {
        uint64_t h, l = gslc_aes_pack(b, &h);
        *hi = h ^ k1;
        return l ^ k0;
    }
}
GSLC_STATIC GSLC_NOINLINE uint64_t gslc_aes_imc_soft(uint64_t s0, uint64_t s1, gs_u64 *hi) {
    uint8_t b[16];
    gslc_aes_unpack(b, s0, s1);
    gslc_aes_mix(b, 1);
    return gslc_aes_pack(b, hi);
}
GSLC_STATIC GSLC_NOINLINE uint64_t gslc_clmul_soft(uint64_t a, uint64_t b, gs_u64 *hi) {
    uint64_t lo = 0, h = 0;
    int i;
    for (i = 0; i < 64; i++) {
        uint64_t m = (uint64_t)0 - ((b >> i) & 1);
        lo ^= (a << i) & m;
        h ^= i ? (a >> (64 - i)) & m : 0;
    }
    *hi = h;
    return lo;
}

/* The rounds work in place on the block at s: through pointers, so that
   clang keeps a Goose u64[2] in one vector register (it splits a value
   passed as two u64s into two general registers). GCC keeps a u64[2] as
   two u64s whatever is done with it, and a 16-byte load of them would
   stall on their two 8-byte stores; built from the two and taken apart
   into them (GSLC_V128_LD, GSLC_V128_ST), the block stays in a vector register
   from one call to the next, GCC folding the two away. */
#if defined(__GNUC__) && !defined(__clang__)
#define GSLC_V128_GCC 1
#endif
GSLC_STATIC GSLC_INLINE void gslc_aes_enc(gs_u64 *s, gs_u64 *k);
GSLC_STATIC GSLC_INLINE void gslc_aes_enc_last(gs_u64 *s, gs_u64 *k);
GSLC_STATIC GSLC_INLINE void gslc_aes_dec(gs_u64 *s, gs_u64 *k);
GSLC_STATIC GSLC_INLINE void gslc_aes_dec_last(gs_u64 *s, gs_u64 *k);
#define GSLC_AES_SOFT(s, k, inv, last)                                     \
    do {                                                                 \
        uint64_t h_;                                                     \
        (s)[0] = gslc_aes_round_soft((s)[0], (s)[1], (k)[0], (k)[1], &h_, inv, last); \
        (s)[1] = h_;                                                     \
    } while (0)
#if GSLC_CRYPTO_X86
#if defined(__GNUC__) || defined(__clang__)
#define GSLC_X86_OP(op, x, y) __asm__(#op " %1, %0" : "+x"(x) : "x"(y))
#else
#define GSLC_X86_OP(op, x, y) ((x) = _mm_##op##_si128((x), (y)))
#endif
#if GSLC_V128_GCC
#define GSLC_V128_LD(p) ((__m128i){(long long)(p)[0], (long long)(p)[1]})
#define GSLC_V128_ST(p, v) ((p)[0] = (uint64_t)(v)[0], (p)[1] = (uint64_t)(v)[1])
#else
#define GSLC_V128_LD(p) _mm_loadu_si128((const __m128i *)(const void *)(p))
#define GSLC_V128_ST(p, v) _mm_storeu_si128((__m128i *)(void *)(p), (v))
#endif
#define GSLC_AES_FN(name, op, inv, last)                                          \
    GSLC_STATIC GSLC_INLINE void name(gs_u64 *s, gs_u64 *k) {                  \
        __m128i x, y;                                                         \
        if (!(gslc_cpu_crypto() & 1)) {                                         \
            GSLC_AES_SOFT(s, k, inv, last);                                     \
            return;                                                           \
        }                                                                     \
        x = GSLC_V128_LD(s);                                                    \
        y = GSLC_V128_LD(k);                                                    \
        GSLC_X86_OP(op, x, y);                                                  \
        GSLC_V128_ST(s, x);                                                     \
    }
#elif GSLC_CRYPTO_ARM
#if GSLC_V128_GCC
#define GSLC_V128_LD(p) vreinterpretq_u8_u64((uint64x2_t){(p)[0], (p)[1]})
#define GSLC_V128_ST(p, v)                                                        \
    do {                                                                      \
        uint64x2_t w_ = vreinterpretq_u64_u8(v);                              \
        (p)[0] = w_[0], (p)[1] = w_[1];                                       \
    } while (0)
#else
#define GSLC_V128_LD(p) vld1q_u8((const uint8_t *)(p))
#define GSLC_V128_ST(p, v) vst1q_u8((uint8_t *)(p), (v))
#endif
#define GSLC_AES_FN(name, op, inv, last)                                          \
    GSLC_STATIC GSLC_INLINE void name(gs_u64 *s, gs_u64 *k) {                  \
        uint8x16_t x = GSLC_V128_LD(s), z = vdupq_n_u8(0);                      \
        x = op;                                                               \
        GSLC_V128_ST(s, veorq_u8(x, GSLC_V128_LD(k)));                            \
    }
#define aesenc vaesmcq_u8(vaeseq_u8(x, z))
#define aesenclast vaeseq_u8(x, z)
#define aesdec vaesimcq_u8(vaesdq_u8(x, z))
#define aesdeclast vaesdq_u8(x, z)
#else
#define GSLC_AES_FN(name, op, inv, last)                                          \
    GSLC_STATIC GSLC_INLINE void name(gs_u64 *s, gs_u64 *k) { GSLC_AES_SOFT(s, k, inv, last); }
#endif
GSLC_AES_FN(gslc_aes_enc, aesenc, 0, 0)
GSLC_AES_FN(gslc_aes_enc_last, aesenclast, 0, 1)
GSLC_AES_FN(gslc_aes_dec, aesdec, 1, 0)
GSLC_AES_FN(gslc_aes_dec_last, aesdeclast, 1, 1)
#undef aesenc
#undef aesenclast
#undef aesdec
#undef aesdeclast

GSLC_STATIC GSLC_INLINE void gslc_aes_imc(gs_u64 *s) {
#if GSLC_CRYPTO_X86
    __m128i x;
    if (gslc_cpu_crypto() & 1) {
        x = GSLC_V128_LD(s);
#if defined(__GNUC__) || defined(__clang__)
        __asm__("aesimc %0, %0" : "+x"(x));
#else
        x = _mm_aesimc_si128(x);
#endif
        GSLC_V128_ST(s, x);
        return;
    }
#elif GSLC_CRYPTO_ARM
    GSLC_V128_ST(s, vaesimcq_u8(GSLC_V128_LD(s)));
    return;
#endif
    {
        uint64_t h;
        s[0] = gslc_aes_imc_soft(s[0], s[1], &h);
        s[1] = h;
    }
}

/* std's xor_block: a ^= b, one vector instruction (SSE2 is in x86-64's
   baseline). Done in C rather than as two u64 XORs in Goose, so that the
   C compiler sees only whole-block operations on the block and keeps it
   in a vector register. */
GSLC_STATIC GSLC_INLINE void gslc_xor_block(gs_u64 *a, gs_u64 *b) {
#if GSLC_CRYPTO_X86
    __m128i v = _mm_xor_si128(GSLC_V128_LD(a), GSLC_V128_LD(b));
    GSLC_V128_ST(a, v);
#elif GSLC_CRYPTO_ARM
    /* As bytes, the type the AES intrinsics take: an XOR of another type
       would hide behind a cast from clang's folding it into AESE. */
    uint8x16_t v = veorq_u8(GSLC_V128_LD(a), GSLC_V128_LD(b));
    GSLC_V128_ST(a, v);
#else
    a[0] ^= b[0];
    a[1] ^= b[1];
#endif
}

/* std's load_block and store_block: 16 bytes as a block's two
   little-endian halves, one 16-byte load or store. */
GSLC_STATIC GSLC_INLINE void gslc_load_block(uint8_t *p, gs_u64 *x) {
#if GSLC_CRYPTO_X86
    __m128i v = _mm_loadu_si128((const __m128i *)(const void *)p);
    GSLC_V128_ST(x, v);
#elif GSLC_CRYPTO_ARM
    uint8x16_t v = vld1q_u8(p);
    GSLC_V128_ST(x, v);
#elif defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    int i;
    x[0] = x[1] = 0;
    for (i = 7; i >= 0; i--) x[0] = x[0] << 8 | p[i], x[1] = x[1] << 8 | p[8 + i];
#else
    memcpy((void *)x, p, 16);
#endif
}
GSLC_STATIC GSLC_INLINE void gslc_store_block(uint8_t *p, gs_u64 *x) {
#if GSLC_CRYPTO_X86
    _mm_storeu_si128((__m128i *)(void *)p, GSLC_V128_LD(x));
#elif GSLC_CRYPTO_ARM
    vst1q_u8(p, GSLC_V128_LD(x));
#elif defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    int i;
    for (i = 0; i < 8; i++) p[i] = (uint8_t)(x[0] >> (8 * i)), p[8 + i] = (uint8_t)(x[1] >> (8 * i));
#else
    memcpy(p, (const void *)x, 16);
#endif
}

/* The carry-less product of a and b: the low half, and the high in *hi. */
GSLC_STATIC GSLC_INLINE uint64_t gslc_clmul(uint64_t a, uint64_t b, gs_u64 *hi) {
#if GSLC_CRYPTO_X86
    __m128i x, y;
    if (!(gslc_cpu_crypto() & 2)) return gslc_clmul_soft(a, b, hi);
    x = _mm_cvtsi64_si128((long long)a);
    y = _mm_cvtsi64_si128((long long)b);
#if defined(__GNUC__) || defined(__clang__)
    __asm__("pclmulqdq $0, %1, %0" : "+x"(x) : "x"(y));
#else
    x = _mm_clmulepi64_si128(x, y, 0);
#endif
    *hi = (uint64_t)_mm_cvtsi128_si64(_mm_unpackhi_epi64(x, x));
    return (uint64_t)_mm_cvtsi128_si64(x);
#elif GSLC_CRYPTO_ARM
    {
        uint64x2_t r = vreinterpretq_u64_p128(vmull_p64((poly64_t)a, (poly64_t)b));
        *hi = vgetq_lane_u64(r, 1);
        return vgetq_lane_u64(r, 0);
    }
#else
    return gslc_clmul_soft(a, b, hi);
#endif
}

/* SHA-1, SHA-256 and SHA-512 over whole blocks (64, 64 and 128 bytes): the
   state is updated by each block of p in turn. The round constants: */
static const uint32_t gslc_sha256_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};
static const uint64_t gslc_sha512_k[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

GSLC_STATIC uint32_t gslc_be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
GSLC_STATIC uint32_t gslc_ror32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
GSLC_STATIC uint64_t gslc_ror64(uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }

GSLC_STATIC void gslc_sha1_soft(uint32_t h[5], const uint8_t *p, int64_t n) {
    uint32_t w[80], a, b, c, d, e, f, k, t;
    int i;
    for (; n >= 64; n -= 64, p += 64) {
        for (i = 0; i < 16; i++) w[i] = gslc_be32(p + 4 * i);
        for (i = 16; i < 80; i++) w[i] = gslc_ror32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 31);
        a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (i = 0; i < 80; i++) {
            if (i < 20) f = (b & c) | (~b & d), k = 0x5a827999;
            else if (i < 40) f = b ^ c ^ d, k = 0x6ed9eba1;
            else if (i < 60) f = (b & c) | (b & d) | (c & d), k = 0x8f1bbcdc;
            else f = b ^ c ^ d, k = 0xca62c1d6;
            t = gslc_ror32(a, 27) + f + e + k + w[i];
            e = d, d = c, c = gslc_ror32(b, 2), b = a, a = t;
        }
        h[0] += a, h[1] += b, h[2] += c, h[3] += d, h[4] += e;
    }
}

GSLC_STATIC void gslc_sha256_soft(uint32_t h[8], const uint8_t *p, int64_t n) {
    uint32_t w[64], s[8], t1, t2;
    int i;
    for (; n >= 64; n -= 64, p += 64) {
        for (i = 0; i < 16; i++) w[i] = gslc_be32(p + 4 * i);
        for (i = 16; i < 64; i++)
            w[i] = w[i - 16] + (gslc_ror32(w[i - 15], 7) ^ gslc_ror32(w[i - 15], 18) ^ (w[i - 15] >> 3)) +
                   w[i - 7] + (gslc_ror32(w[i - 2], 17) ^ gslc_ror32(w[i - 2], 19) ^ (w[i - 2] >> 10));
        for (i = 0; i < 8; i++) s[i] = h[i];
        for (i = 0; i < 64; i++) {
            t1 = s[7] + (gslc_ror32(s[4], 6) ^ gslc_ror32(s[4], 11) ^ gslc_ror32(s[4], 25)) +
                 ((s[4] & s[5]) ^ (~s[4] & s[6])) + gslc_sha256_k[i] + w[i];
            t2 = (gslc_ror32(s[0], 2) ^ gslc_ror32(s[0], 13) ^ gslc_ror32(s[0], 22)) +
                 ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]));
            s[7] = s[6], s[6] = s[5], s[5] = s[4], s[4] = s[3] + t1;
            s[3] = s[2], s[2] = s[1], s[1] = s[0], s[0] = t1 + t2;
        }
        for (i = 0; i < 8; i++) h[i] += s[i];
    }
}

GSLC_STATIC void gslc_sha512_soft(uint64_t h[8], const uint8_t *p, int64_t n) {
    uint64_t w[80], s[8], t1, t2;
    int i;
    for (; n >= 128; n -= 128, p += 128) {
        for (i = 0; i < 16; i++) w[i] = (uint64_t)gslc_be32(p + 8 * i) << 32 | gslc_be32(p + 8 * i + 4);
        for (i = 16; i < 80; i++)
            w[i] = w[i - 16] + (gslc_ror64(w[i - 15], 1) ^ gslc_ror64(w[i - 15], 8) ^ (w[i - 15] >> 7)) +
                   w[i - 7] + (gslc_ror64(w[i - 2], 19) ^ gslc_ror64(w[i - 2], 61) ^ (w[i - 2] >> 6));
        for (i = 0; i < 8; i++) s[i] = h[i];
        for (i = 0; i < 80; i++) {
            t1 = s[7] + (gslc_ror64(s[4], 14) ^ gslc_ror64(s[4], 18) ^ gslc_ror64(s[4], 41)) +
                 ((s[4] & s[5]) ^ (~s[4] & s[6])) + gslc_sha512_k[i] + w[i];
            t2 = (gslc_ror64(s[0], 28) ^ gslc_ror64(s[0], 34) ^ gslc_ror64(s[0], 39)) +
                 ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]));
            s[7] = s[6], s[6] = s[5], s[5] = s[4], s[4] = s[3] + t1;
            s[3] = s[2], s[2] = s[1], s[1] = s[0], s[0] = t1 + t2;
        }
        for (i = 0; i < 8; i++) h[i] += s[i];
    }
}

#if GSLC_CRYPTO_ARM && defined(__ARM_FEATURE_SHA2)
/* The arm64 forms, written out: in arrays indexed by the round, clang
   keeps the message words in memory. Four rounds a step: the words of W
   from 4 i to 4 i + 3 plus their constants (t), with W 16 on made from
   the four steps before (su0, then su1). */
#define GSLC_SHA1_STEP(op, w, k)                                \
    t = vaddq_u32(w, vdupq_n_u32(k));                        \
    e1 = vsha1h_u32(vgetq_lane_u32(abcd, 0));                \
    abcd = op(abcd, e, t);                                   \
    e = e1;
GSLC_STATIC void gslc_sha1_arm(uint32_t h[5], const uint8_t *p, int64_t n) {
    uint32x4_t abcd = vld1q_u32(h), abcd0, w0, w1, w2, w3, t;
    uint32_t e = h[4], e0, e1;
    for (; n >= 64; n -= 64, p += 64) {
        abcd0 = abcd, e0 = e;
        w0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p)));
        w1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p + 16)));
        w2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p + 32)));
        w3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p + 48)));
        GSLC_SHA1_STEP(vsha1cq_u32, w0, 0x5a827999) w0 = vsha1su1q_u32(vsha1su0q_u32(w0, w1, w2), w3);
        GSLC_SHA1_STEP(vsha1cq_u32, w1, 0x5a827999) w1 = vsha1su1q_u32(vsha1su0q_u32(w1, w2, w3), w0);
        GSLC_SHA1_STEP(vsha1cq_u32, w2, 0x5a827999) w2 = vsha1su1q_u32(vsha1su0q_u32(w2, w3, w0), w1);
        GSLC_SHA1_STEP(vsha1cq_u32, w3, 0x5a827999) w3 = vsha1su1q_u32(vsha1su0q_u32(w3, w0, w1), w2);
        GSLC_SHA1_STEP(vsha1cq_u32, w0, 0x5a827999) w0 = vsha1su1q_u32(vsha1su0q_u32(w0, w1, w2), w3);
        GSLC_SHA1_STEP(vsha1pq_u32, w1, 0x6ed9eba1) w1 = vsha1su1q_u32(vsha1su0q_u32(w1, w2, w3), w0);
        GSLC_SHA1_STEP(vsha1pq_u32, w2, 0x6ed9eba1) w2 = vsha1su1q_u32(vsha1su0q_u32(w2, w3, w0), w1);
        GSLC_SHA1_STEP(vsha1pq_u32, w3, 0x6ed9eba1) w3 = vsha1su1q_u32(vsha1su0q_u32(w3, w0, w1), w2);
        GSLC_SHA1_STEP(vsha1pq_u32, w0, 0x6ed9eba1) w0 = vsha1su1q_u32(vsha1su0q_u32(w0, w1, w2), w3);
        GSLC_SHA1_STEP(vsha1pq_u32, w1, 0x6ed9eba1) w1 = vsha1su1q_u32(vsha1su0q_u32(w1, w2, w3), w0);
        GSLC_SHA1_STEP(vsha1mq_u32, w2, 0x8f1bbcdc) w2 = vsha1su1q_u32(vsha1su0q_u32(w2, w3, w0), w1);
        GSLC_SHA1_STEP(vsha1mq_u32, w3, 0x8f1bbcdc) w3 = vsha1su1q_u32(vsha1su0q_u32(w3, w0, w1), w2);
        GSLC_SHA1_STEP(vsha1mq_u32, w0, 0x8f1bbcdc) w0 = vsha1su1q_u32(vsha1su0q_u32(w0, w1, w2), w3);
        GSLC_SHA1_STEP(vsha1mq_u32, w1, 0x8f1bbcdc) w1 = vsha1su1q_u32(vsha1su0q_u32(w1, w2, w3), w0);
        GSLC_SHA1_STEP(vsha1mq_u32, w2, 0x8f1bbcdc) w2 = vsha1su1q_u32(vsha1su0q_u32(w2, w3, w0), w1);
        GSLC_SHA1_STEP(vsha1pq_u32, w3, 0xca62c1d6) w3 = vsha1su1q_u32(vsha1su0q_u32(w3, w0, w1), w2);
        GSLC_SHA1_STEP(vsha1pq_u32, w0, 0xca62c1d6)
        GSLC_SHA1_STEP(vsha1pq_u32, w1, 0xca62c1d6)
        GSLC_SHA1_STEP(vsha1pq_u32, w2, 0xca62c1d6)
        GSLC_SHA1_STEP(vsha1pq_u32, w3, 0xca62c1d6)
        abcd = vaddq_u32(abcd, abcd0), e += e0;
    }
    vst1q_u32(h, abcd);
    h[4] = e;
}
#undef GSLC_SHA1_STEP

#define GSLC_SHA256_STEP(w, i)                                      \
    t = vaddq_u32(w, vld1q_u32(gslc_sha256_k + 4 * (i)));          \
    s = abcd;                                                    \
    abcd = vsha256hq_u32(abcd, efgh, t);                         \
    efgh = vsha256h2q_u32(efgh, s, t);
GSLC_STATIC void gslc_sha256_arm(uint32_t h[8], const uint8_t *p, int64_t n) {
    uint32x4_t abcd = vld1q_u32(h), efgh = vld1q_u32(h + 4), abcd0, efgh0, w0, w1, w2, w3, t, s;
    for (; n >= 64; n -= 64, p += 64) {
        abcd0 = abcd, efgh0 = efgh;
        w0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p + 0)));
        w1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p + 16)));
        w2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p + 32)));
        w3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p + 48)));
        GSLC_SHA256_STEP(w0, 0) w0 = vsha256su1q_u32(vsha256su0q_u32(w0, w1), w2, w3);
        GSLC_SHA256_STEP(w1, 1) w1 = vsha256su1q_u32(vsha256su0q_u32(w1, w2), w3, w0);
        GSLC_SHA256_STEP(w2, 2) w2 = vsha256su1q_u32(vsha256su0q_u32(w2, w3), w0, w1);
        GSLC_SHA256_STEP(w3, 3) w3 = vsha256su1q_u32(vsha256su0q_u32(w3, w0), w1, w2);
        GSLC_SHA256_STEP(w0, 4) w0 = vsha256su1q_u32(vsha256su0q_u32(w0, w1), w2, w3);
        GSLC_SHA256_STEP(w1, 5) w1 = vsha256su1q_u32(vsha256su0q_u32(w1, w2), w3, w0);
        GSLC_SHA256_STEP(w2, 6) w2 = vsha256su1q_u32(vsha256su0q_u32(w2, w3), w0, w1);
        GSLC_SHA256_STEP(w3, 7) w3 = vsha256su1q_u32(vsha256su0q_u32(w3, w0), w1, w2);
        GSLC_SHA256_STEP(w0, 8) w0 = vsha256su1q_u32(vsha256su0q_u32(w0, w1), w2, w3);
        GSLC_SHA256_STEP(w1, 9) w1 = vsha256su1q_u32(vsha256su0q_u32(w1, w2), w3, w0);
        GSLC_SHA256_STEP(w2, 10) w2 = vsha256su1q_u32(vsha256su0q_u32(w2, w3), w0, w1);
        GSLC_SHA256_STEP(w3, 11) w3 = vsha256su1q_u32(vsha256su0q_u32(w3, w0), w1, w2);
        GSLC_SHA256_STEP(w0, 12)
        GSLC_SHA256_STEP(w1, 13)
        GSLC_SHA256_STEP(w2, 14)
        GSLC_SHA256_STEP(w3, 15)
        abcd = vaddq_u32(abcd, abcd0), efgh = vaddq_u32(efgh, efgh0);
    }
    vst1q_u32(h, abcd);
    vst1q_u32(h + 4, efgh);
}
#undef GSLC_SHA256_STEP
#endif

#if GSLC_CRYPTO_ARM && defined(__ARM_FEATURE_SHA512)
/* Two rounds a step, on the state in pairs (ab, cd, ef, gh) that change
   roles each step, as in the Arm reference sequence; W from 16 on is made
   from the eight pairs before at the start of a step. */
#define GSLC_SHA512_STEP(w, i, ab, cd, ef, gh)                                  \
    t = vaddq_u64(w, vld1q_u64(gslc_sha512_k + 2 * (i)));                      \
    t = vaddq_u64(vextq_u64(t, t, 1), gh);                                   \
    t = vsha512hq_u64(t, vextq_u64(ef, gh, 1), vextq_u64(cd, ef, 1));        \
    gh = vsha512h2q_u64(t, cd, ab);                                          \
    cd = vaddq_u64(cd, t);
GSLC_STATIC void gslc_sha512_arm(uint64_t h[8], const uint8_t *p, int64_t n) {
    uint64x2_t ab = vld1q_u64(h), cd = vld1q_u64(h + 2), ef = vld1q_u64(h + 4), gh = vld1q_u64(h + 6);
    uint64x2_t ab0, cd0, ef0, gh0, w0, w1, w2, w3, w4, w5, w6, w7, t;
    for (; n >= 128; n -= 128, p += 128) {
        ab0 = ab, cd0 = cd, ef0 = ef, gh0 = gh;
        w0 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(p + 0)));
        w1 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(p + 16)));
        w2 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(p + 32)));
        w3 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(p + 48)));
        w4 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(p + 64)));
        w5 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(p + 80)));
        w6 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(p + 96)));
        w7 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(p + 112)));
        GSLC_SHA512_STEP(w0, 0, ab, cd, ef, gh)
        GSLC_SHA512_STEP(w1, 1, gh, ab, cd, ef)
        GSLC_SHA512_STEP(w2, 2, ef, gh, ab, cd)
        GSLC_SHA512_STEP(w3, 3, cd, ef, gh, ab)
        GSLC_SHA512_STEP(w4, 4, ab, cd, ef, gh)
        GSLC_SHA512_STEP(w5, 5, gh, ab, cd, ef)
        GSLC_SHA512_STEP(w6, 6, ef, gh, ab, cd)
        GSLC_SHA512_STEP(w7, 7, cd, ef, gh, ab)
        w0 = vsha512su1q_u64(vsha512su0q_u64(w0, w1), w7, vextq_u64(w4, w5, 1));
        GSLC_SHA512_STEP(w0, 8, ab, cd, ef, gh)
        w1 = vsha512su1q_u64(vsha512su0q_u64(w1, w2), w0, vextq_u64(w5, w6, 1));
        GSLC_SHA512_STEP(w1, 9, gh, ab, cd, ef)
        w2 = vsha512su1q_u64(vsha512su0q_u64(w2, w3), w1, vextq_u64(w6, w7, 1));
        GSLC_SHA512_STEP(w2, 10, ef, gh, ab, cd)
        w3 = vsha512su1q_u64(vsha512su0q_u64(w3, w4), w2, vextq_u64(w7, w0, 1));
        GSLC_SHA512_STEP(w3, 11, cd, ef, gh, ab)
        w4 = vsha512su1q_u64(vsha512su0q_u64(w4, w5), w3, vextq_u64(w0, w1, 1));
        GSLC_SHA512_STEP(w4, 12, ab, cd, ef, gh)
        w5 = vsha512su1q_u64(vsha512su0q_u64(w5, w6), w4, vextq_u64(w1, w2, 1));
        GSLC_SHA512_STEP(w5, 13, gh, ab, cd, ef)
        w6 = vsha512su1q_u64(vsha512su0q_u64(w6, w7), w5, vextq_u64(w2, w3, 1));
        GSLC_SHA512_STEP(w6, 14, ef, gh, ab, cd)
        w7 = vsha512su1q_u64(vsha512su0q_u64(w7, w0), w6, vextq_u64(w3, w4, 1));
        GSLC_SHA512_STEP(w7, 15, cd, ef, gh, ab)
        w0 = vsha512su1q_u64(vsha512su0q_u64(w0, w1), w7, vextq_u64(w4, w5, 1));
        GSLC_SHA512_STEP(w0, 16, ab, cd, ef, gh)
        w1 = vsha512su1q_u64(vsha512su0q_u64(w1, w2), w0, vextq_u64(w5, w6, 1));
        GSLC_SHA512_STEP(w1, 17, gh, ab, cd, ef)
        w2 = vsha512su1q_u64(vsha512su0q_u64(w2, w3), w1, vextq_u64(w6, w7, 1));
        GSLC_SHA512_STEP(w2, 18, ef, gh, ab, cd)
        w3 = vsha512su1q_u64(vsha512su0q_u64(w3, w4), w2, vextq_u64(w7, w0, 1));
        GSLC_SHA512_STEP(w3, 19, cd, ef, gh, ab)
        w4 = vsha512su1q_u64(vsha512su0q_u64(w4, w5), w3, vextq_u64(w0, w1, 1));
        GSLC_SHA512_STEP(w4, 20, ab, cd, ef, gh)
        w5 = vsha512su1q_u64(vsha512su0q_u64(w5, w6), w4, vextq_u64(w1, w2, 1));
        GSLC_SHA512_STEP(w5, 21, gh, ab, cd, ef)
        w6 = vsha512su1q_u64(vsha512su0q_u64(w6, w7), w5, vextq_u64(w2, w3, 1));
        GSLC_SHA512_STEP(w6, 22, ef, gh, ab, cd)
        w7 = vsha512su1q_u64(vsha512su0q_u64(w7, w0), w6, vextq_u64(w3, w4, 1));
        GSLC_SHA512_STEP(w7, 23, cd, ef, gh, ab)
        w0 = vsha512su1q_u64(vsha512su0q_u64(w0, w1), w7, vextq_u64(w4, w5, 1));
        GSLC_SHA512_STEP(w0, 24, ab, cd, ef, gh)
        w1 = vsha512su1q_u64(vsha512su0q_u64(w1, w2), w0, vextq_u64(w5, w6, 1));
        GSLC_SHA512_STEP(w1, 25, gh, ab, cd, ef)
        w2 = vsha512su1q_u64(vsha512su0q_u64(w2, w3), w1, vextq_u64(w6, w7, 1));
        GSLC_SHA512_STEP(w2, 26, ef, gh, ab, cd)
        w3 = vsha512su1q_u64(vsha512su0q_u64(w3, w4), w2, vextq_u64(w7, w0, 1));
        GSLC_SHA512_STEP(w3, 27, cd, ef, gh, ab)
        w4 = vsha512su1q_u64(vsha512su0q_u64(w4, w5), w3, vextq_u64(w0, w1, 1));
        GSLC_SHA512_STEP(w4, 28, ab, cd, ef, gh)
        w5 = vsha512su1q_u64(vsha512su0q_u64(w5, w6), w4, vextq_u64(w1, w2, 1));
        GSLC_SHA512_STEP(w5, 29, gh, ab, cd, ef)
        w6 = vsha512su1q_u64(vsha512su0q_u64(w6, w7), w5, vextq_u64(w2, w3, 1));
        GSLC_SHA512_STEP(w6, 30, ef, gh, ab, cd)
        w7 = vsha512su1q_u64(vsha512su0q_u64(w7, w0), w6, vextq_u64(w3, w4, 1));
        GSLC_SHA512_STEP(w7, 31, cd, ef, gh, ab)
        w0 = vsha512su1q_u64(vsha512su0q_u64(w0, w1), w7, vextq_u64(w4, w5, 1));
        GSLC_SHA512_STEP(w0, 32, ab, cd, ef, gh)
        w1 = vsha512su1q_u64(vsha512su0q_u64(w1, w2), w0, vextq_u64(w5, w6, 1));
        GSLC_SHA512_STEP(w1, 33, gh, ab, cd, ef)
        w2 = vsha512su1q_u64(vsha512su0q_u64(w2, w3), w1, vextq_u64(w6, w7, 1));
        GSLC_SHA512_STEP(w2, 34, ef, gh, ab, cd)
        w3 = vsha512su1q_u64(vsha512su0q_u64(w3, w4), w2, vextq_u64(w7, w0, 1));
        GSLC_SHA512_STEP(w3, 35, cd, ef, gh, ab)
        w4 = vsha512su1q_u64(vsha512su0q_u64(w4, w5), w3, vextq_u64(w0, w1, 1));
        GSLC_SHA512_STEP(w4, 36, ab, cd, ef, gh)
        w5 = vsha512su1q_u64(vsha512su0q_u64(w5, w6), w4, vextq_u64(w1, w2, 1));
        GSLC_SHA512_STEP(w5, 37, gh, ab, cd, ef)
        w6 = vsha512su1q_u64(vsha512su0q_u64(w6, w7), w5, vextq_u64(w2, w3, 1));
        GSLC_SHA512_STEP(w6, 38, ef, gh, ab, cd)
        w7 = vsha512su1q_u64(vsha512su0q_u64(w7, w0), w6, vextq_u64(w3, w4, 1));
        GSLC_SHA512_STEP(w7, 39, cd, ef, gh, ab)
        ab = vaddq_u64(ab, ab0), cd = vaddq_u64(cd, cd0), ef = vaddq_u64(ef, ef0), gh = vaddq_u64(gh, gh0);
    }
    vst1q_u64(h, ab);
    vst1q_u64(h + 2, cd);
    vst1q_u64(h + 4, ef);
    vst1q_u64(h + 6, gh);
}
#undef GSLC_SHA512_STEP
#endif

/* std's sha1_blocks, sha256_blocks and sha512_blocks: the state goes
   through a local copy, since a Goose array may lie at any address. */
GSLC_STATIC void gslc_sha1_blocks(gs_u32 *st, sl_u8 p) {
    uint32_t h[5];
    int i;
    for (i = 0; i < 5; i++) h[i] = st[i];
#if GSLC_CRYPTO_ARM && defined(__ARM_FEATURE_SHA2)
    gslc_sha1_arm(h, p.data, p.len);
#else
    gslc_sha1_soft(h, p.data, p.len);
#endif
    for (i = 0; i < 5; i++) st[i] = h[i];
}
GSLC_STATIC void gslc_sha256_blocks(gs_u32 *st, sl_u8 p) {
    uint32_t h[8];
    int i;
    for (i = 0; i < 8; i++) h[i] = st[i];
#if GSLC_CRYPTO_ARM && defined(__ARM_FEATURE_SHA2)
    gslc_sha256_arm(h, p.data, p.len);
#else
    gslc_sha256_soft(h, p.data, p.len);
#endif
    for (i = 0; i < 8; i++) st[i] = h[i];
}
GSLC_STATIC void gslc_sha512_blocks(gs_u64 *st, sl_u8 p) {
    uint64_t h[8];
    int i;
    for (i = 0; i < 8; i++) h[i] = st[i];
#if GSLC_CRYPTO_ARM && defined(__ARM_FEATURE_SHA512)
    gslc_sha512_arm(h, p.data, p.len);
#else
    gslc_sha512_soft(h, p.data, p.len);
#endif
    for (i = 0; i < 8; i++) st[i] = h[i];
}


#endif

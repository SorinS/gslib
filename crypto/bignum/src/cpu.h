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
#ifdef _MSC_VER
#include <intrin.h>
#endif

#if defined(GSLC_EXTERNAL)
#define GSLC_INLINE
#define GSLC_NOINLINE
#define GSLC_ZERO_REGS
#elif defined(__TINYC__)
#define GSLC_INLINE inline
#define GSLC_NOINLINE
#define GSLC_ZERO_REGS
#elif defined(_MSC_VER) && !defined(__clang__)
#define GSLC_INLINE __forceinline
#define GSLC_NOINLINE __declspec(noinline)
#define GSLC_ZERO_REGS
#else
#define GSLC_INLINE __attribute__((always_inline)) inline
#define GSLC_NOINLINE __attribute__((noinline))
#if (defined(__GNUC__) && __GNUC__ >= 11) || (defined(__clang__) && __clang_major__ >= 15)
#define GSLC_ZERO_REGS __attribute__((zero_call_used_regs("used")))
#else
#define GSLC_ZERO_REGS
#endif
#endif

/* Dead-store-elimination-proof raw zeroization helper usable from C kernels. */
static inline void gslc_zeroize_raw(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    size_t i;
    for (i = 0; i < len; i++) p[i] = 0;
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#elif defined(_MSC_VER)
    _ReadWriteBarrier();
#endif
}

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



/* ---------------------------------------------------------------------
   The second tier: whole algorithms in C, where the CPU's instructions
   need more than single calls from Goose can give them (registers held
   across steps, two units kept busy at once). Unlike the functions above,
   these stay when goose's std gains the instructions.
   --------------------------------------------------------------------- */

/* AES-GCM's bulk, AES-CTR and GHASH in one pass ("stitched"): each pass
   encrypts six counter blocks (eight on arm64) and folds as many ciphertext
   blocks into the hash, the AES rounds and the carry-less products
   interleaved, so that the CPU's AES unit and its multiplier work at once
   rather than in turn
   (two passes over the data cost the sum of their times; one costs about
   the larger).

   gslc_gcm_blocks runs it over every whole 16-byte block of data, in
   place: chunks of six blocks on x86 and eight on arm64, then the last few
   blocks as one short chunk.
   rk is the expanded key, rounds + 1 round keys of two u64 (bignum's
   Aes.ek); ctr the counter block of the first block, its last four bytes
   a big-endian counter that wraps alone (GCM's inc32), updated to the
   block after the last; hp the hash key's powers H^1 to H^8 as gcm.goose
   keeps them (for power p, hp[3 p] and hp[3 p + 1] the low and high halves
   h0 and h1 of the 128-bit integer whose big-endian bytes are H^p, and
   hp[3 p + 2] = h0 ^ h1); y the hash state the same way (y[0] low, y[1]
   high), updated. Encryption hashes what it writes, a chunk behind;
   decryption what it reads, each block before it is overwritten. It
   returns the bytes it did (all but a last partial block), or 0 where this
   build or CPU has no such code; the caller does the rest with its own. */

#if defined(_MSC_VER) && !defined(__clang__)
#define GSLC_BSWAP32(x) _byteswap_ulong(x)
#else
#define GSLC_BSWAP32(x) __builtin_bswap32(x)
#endif

/* The 256-bit product's reduction, as gcm.goose's ghash_hw_reduce: the
   products are of the operands as integers, so GCM's reflected bit order
   costs a shift by one first. (v3, v2) is the result. */
GSLC_STATIC GSLC_INLINE void gslc_ghash_reduce(uint64_t v0, uint64_t v1, uint64_t v2, uint64_t v3,
                                              uint64_t *r1, uint64_t *r0) {
    v3 = (v3 << 1) | (v2 >> 63);
    v2 = (v2 << 1) | (v1 >> 63);
    v1 = (v1 << 1) | (v0 >> 63);
    v0 = v0 << 1;
    v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7);
    v1 ^= (v0 << 63) ^ (v0 << 62) ^ (v0 << 57);
    v3 ^= v1 ^ (v1 >> 1) ^ (v1 >> 2) ^ (v1 >> 7);
    v2 ^= (v1 << 63) ^ (v1 << 62) ^ (v1 << 57);
    *r1 = v3;
    *r0 = v2;
}

#if GSLC_CRYPTO_X86
#if defined(__GNUC__) || defined(__clang__)
#include <immintrin.h>
#else
#include <intrin.h>
#endif

/* A block's bytes as the 128-bit integer they are big-endian: lane 0 the
   low half (bytes 8-15), lane 1 the high (bytes 0-7). */
#define GSLC_X_BSWAP(v) _mm_shuffle_epi8((v), bswap_mask)
#define GSLC_X_LD(p) _mm_loadu_si128((const __m128i *)(const void *)(p))
#define GSLC_X_ST(p, v) _mm_storeu_si128((__m128i *)(void *)(p), (v))

/* lo, hi, mid += the block at s (^ y for the first) times power p (pw[p]
   and its halves' XOR kw[p]: the kernel's own form of hp, below). */
#define GSLC_X_ACC(s, p)                                                             \
    do {                                                                              \
        __m128i a_ = GSLC_X_BSWAP(GSLC_X_LD(s));                                      \
        __m128i t_;                                                                   \
        if ((p) == 5) a_ = _mm_xor_si128(a_, yv);                                     \
        t_ = _mm_xor_si128(a_, _mm_shuffle_epi32(a_, 0x4e));                          \
        lo = _mm_xor_si128(lo, _mm_clmulepi64_si128(a_, pw[p], 0x00));                \
        hi = _mm_xor_si128(hi, _mm_clmulepi64_si128(a_, pw[p], 0x11));                \
        mid = _mm_xor_si128(mid, _mm_clmulepi64_si128(t_, kw[p], 0x00));              \
    } while (0)

#define GSLC_X_ROUND(r)                                                              \
    do {                                                                              \
        __m128i k_ = GSLC_X_LD(rk + 2 * (r));                                         \
        x0 = _mm_aesenc_si128(x0, k_); x1 = _mm_aesenc_si128(x1, k_);                 \
        x2 = _mm_aesenc_si128(x2, k_); x3 = _mm_aesenc_si128(x3, k_);                 \
        x4 = _mm_aesenc_si128(x4, k_); x5 = _mm_aesenc_si128(x5, k_);                 \
    } while (0)

/* Counter block n of the chunk, its key XORed in. While the counter's last
   byte does not wrap within the chunk (fast), the block is cv (the chunk's
   first) plus n in that byte, an addition to the top byte of lane 3;
   otherwise the counter is put in whole. */
#define GSLC_X_CTR(n)                                                                \
    _mm_xor_si128(fast ? _mm_add_epi32(cv, _mm_set_epi32((n) << 24, 0, 0, 0))         \
                       : _mm_insert_epi32(base, (int)GSLC_BSWAP32(b + (n)), 3), k0)

#define GSLC_X_OUT(d, n, x)                                                          \
    GSLC_X_ST((d) + 16 * (n), _mm_xor_si128(GSLC_X_LD((d) + 16 * (n)), _mm_aesenclast_si128((x), klast)))

/* The reduction of lo, hi, mid into the new y. The powers are in
   POLYVAL's domain (each H^k times x: see the run below), so the product
   needs no shift by one and its reduction is POLYVAL's (RFC 8452): two
   carry-less products by the polynomial's top half, each folding 64 bits. */
#define GSLC_X_FOLD()                                                                \
    do {                                                                              \
        __m128i m_ = _mm_xor_si128(mid, _mm_xor_si128(lo, hi));                       \
        __m128i l_ = _mm_xor_si128(lo, _mm_slli_si128(m_, 8));                        \
        __m128i h_ = _mm_xor_si128(hi, _mm_srli_si128(m_, 8));                        \
        l_ = _mm_xor_si128(_mm_clmulepi64_si128(l_, poly, 0x10), _mm_shuffle_epi32(l_, 0x4e)); \
        l_ = _mm_xor_si128(_mm_clmulepi64_si128(l_, poly, 0x10), _mm_shuffle_epi32(l_, 0x4e)); \
        yv = _mm_xor_si128(h_, l_);                                                   \
    } while (0)

/* One chunk of six blocks: encrypt the six at d, hashing the six at s,
   interleaved: rounds 1 to 6 each carry one block's products. Six, not
   eight as on arm64: x86 has 16 vector registers, and eight blocks with
   the hash's accumulators spill. Six still cover AESENC's latency. */
#define GSLC_X_CHUNK(d, s)                                                           \
    do {                                                                              \
        __m128i x0, x1, x2, x3, x4, x5, lo, hi, mid;                                  \
        uint32_t b = c;                                                               \
        int fast = (c & 255) <= 250;                                                  \
        if (!fast) cv = _mm_insert_epi32(base, (int)GSLC_BSWAP32(c), 3);              \
        lo = hi = mid = _mm_setzero_si128();                                          \
        x0 = GSLC_X_CTR(0); x1 = GSLC_X_CTR(1); x2 = GSLC_X_CTR(2);                   \
        x3 = GSLC_X_CTR(3); x4 = GSLC_X_CTR(4); x5 = GSLC_X_CTR(5);                   \
        GSLC_X_ROUND(1); GSLC_X_ACC((s) + 0, 5);                                      \
        GSLC_X_ROUND(2); GSLC_X_ACC((s) + 16, 4);                                     \
        GSLC_X_ROUND(3); GSLC_X_ACC((s) + 32, 3);                                     \
        GSLC_X_ROUND(4); GSLC_X_ACC((s) + 48, 2);                                     \
        GSLC_X_ROUND(5); GSLC_X_ACC((s) + 64, 1);                                     \
        GSLC_X_ROUND(6); GSLC_X_ACC((s) + 80, 0);                                     \
        GSLC_X_ROUND(7); GSLC_X_ROUND(8); GSLC_X_ROUND(9);                            \
        if (rounds > 10) { GSLC_X_ROUND(10); GSLC_X_ROUND(11); }                      \
        if (rounds > 12) { GSLC_X_ROUND(12); GSLC_X_ROUND(13); }                      \
        GSLC_X_FOLD();                                                                \
        GSLC_X_OUT(d, 0, x0); GSLC_X_OUT(d, 1, x1); GSLC_X_OUT(d, 2, x2);             \
        GSLC_X_OUT(d, 3, x3); GSLC_X_OUT(d, 4, x4); GSLC_X_OUT(d, 5, x5);             \
        c += 6;                                                                       \
        cv = fast && (c & 255) >= 6 ? _mm_add_epi32(cv, _mm_set_epi32(6 << 24, 0, 0, 0)) \
                                    : _mm_insert_epi32(base, (int)GSLC_BSWAP32(c), 3); \
    } while (0)

#define GSLC_X_ENC_ONLY(d)                                                           \
    do {                                                                              \
        __m128i x0, x1, x2, x3, x4, x5;                                               \
        uint32_t b = c;                                                               \
        int fast = (c & 255) <= 250;                                                  \
        x0 = GSLC_X_CTR(0); x1 = GSLC_X_CTR(1); x2 = GSLC_X_CTR(2);                   \
        x3 = GSLC_X_CTR(3); x4 = GSLC_X_CTR(4); x5 = GSLC_X_CTR(5);                   \
        GSLC_X_ROUND(1); GSLC_X_ROUND(2); GSLC_X_ROUND(3); GSLC_X_ROUND(4);           \
        GSLC_X_ROUND(5); GSLC_X_ROUND(6); GSLC_X_ROUND(7); GSLC_X_ROUND(8);           \
        GSLC_X_ROUND(9);                                                              \
        if (rounds > 10) { GSLC_X_ROUND(10); GSLC_X_ROUND(11); }                      \
        if (rounds > 12) { GSLC_X_ROUND(12); GSLC_X_ROUND(13); }                      \
        GSLC_X_OUT(d, 0, x0); GSLC_X_OUT(d, 1, x1); GSLC_X_OUT(d, 2, x2);             \
        GSLC_X_OUT(d, 3, x3); GSLC_X_OUT(d, 4, x4); GSLC_X_OUT(d, 5, x5);             \
        c += 6;                                                                       \
        cv = fast && (c & 255) >= 6 ? _mm_add_epi32(cv, _mm_set_epi32(6 << 24, 0, 0, 0)) \
                                    : _mm_insert_epi32(base, (int)GSLC_BSWAP32(c), 3); \
    } while (0)

#define GSLC_X_HASH_ONLY(s)                                                          \
    do {                                                                              \
        __m128i lo, hi, mid;                                                          \
        lo = hi = mid = _mm_setzero_si128();                                          \
        GSLC_X_ACC((s) + 0, 5); GSLC_X_ACC((s) + 16, 4); GSLC_X_ACC((s) + 32, 3);     \
        GSLC_X_ACC((s) + 48, 2); GSLC_X_ACC((s) + 64, 1); GSLC_X_ACC((s) + 80, 0);    \
        GSLC_X_FOLD();                                                                \
    } while (0)

/* The last k (1 to 5) whole blocks, as a short chunk: their counter
   blocks through the rounds side by side, and their hash against H^k down
   to H^1 with one fold (the input for decryption, the output for
   encryption). */
#define GSLC_X_REM(d, k)                                                             \
    do {                                                                              \
        __m128i xr[5], lo, hi, mid;                                                   \
        gs_i64 j_, r_;                                                                \
        lo = hi = mid = _mm_setzero_si128();                                          \
        for (j_ = 0; j_ < (k); j_++)                                                  \
            xr[j_] = _mm_xor_si128(_mm_insert_epi32(base, (int)GSLC_BSWAP32(c + (uint32_t)j_), 3), k0); \
        if (decrypt) for (j_ = 0; j_ < (k); j_++) GSLC_X_ACCK((d) + 16 * j_, (k) - 1 - j_, j_ == 0); \
        for (r_ = 1; r_ < rounds; r_++) {                                             \
            __m128i k_ = GSLC_X_LD(rk + 2 * r_);                                      \
            for (j_ = 0; j_ < (k); j_++) xr[j_] = _mm_aesenc_si128(xr[j_], k_);       \
        }                                                                             \
        for (j_ = 0; j_ < (k); j_++)                                                  \
            GSLC_X_ST((d) + 16 * j_, _mm_xor_si128(GSLC_X_LD((d) + 16 * j_), _mm_aesenclast_si128(xr[j_], klast))); \
        if (!decrypt) for (j_ = 0; j_ < (k); j_++) GSLC_X_ACCK((d) + 16 * j_, (k) - 1 - j_, j_ == 0); \
        GSLC_X_FOLD();                                                                \
        c += (uint32_t)(k);                                                           \
    } while (0)

/* GSLC_X_ACC for a power chosen at run time, y XORed into the first. */
#define GSLC_X_ACCK(s, p, first)                                                     \
    do {                                                                              \
        __m128i a_ = GSLC_X_BSWAP(GSLC_X_LD(s));                                      \
        __m128i t_;                                                                   \
        if (first) a_ = _mm_xor_si128(a_, yv);                                        \
        t_ = _mm_xor_si128(a_, _mm_shuffle_epi32(a_, 0x4e));                          \
        lo = _mm_xor_si128(lo, _mm_clmulepi64_si128(a_, pw[p], 0x00));                \
        hi = _mm_xor_si128(hi, _mm_clmulepi64_si128(a_, pw[p], 0x11));                \
        mid = _mm_xor_si128(mid, _mm_clmulepi64_si128(t_, kw[p], 0x00));              \
    } while (0)

/* The whole run, for one instruction set (the body is the same for the AVX
   build, whose three-operand forms save the register copies). */
#define GSLC_X_BODY                                                                  \
    const __m128i bswap_mask = _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15); \
    uint32_t c = (uint32_t)ctr[12] << 24 | (uint32_t)ctr[13] << 16 | (uint32_t)ctr[14] << 8 | ctr[15]; \
    gs_i64 n6 = nb / 6;                                                               \
    __m128i base = GSLC_X_LD(ctr);                                                    \
    __m128i k0 = GSLC_X_LD(rk);                                                       \
    __m128i klast = GSLC_X_LD(rk + 2 * rounds);                                       \
    __m128i yv = _mm_set_epi64x((long long)y[1], (long long)y[0]);                    \
    __m128i cv = _mm_insert_epi32(base, (int)GSLC_BSWAP32(c), 3);                     \
    /* The powers H^1 to H^6 times x (POLYVAL's mulX: a shift left by one,   \
       the polynomial XORed in when a bit carries out), and their halves'    \
       XOR for Karatsuba's middle product. */                                         \
    const __m128i poly = _mm_set_epi64x((long long)0xc200000000000000ULL, 1);          \
    __m128i pw[6], kw[6];                                                             \
    gs_i64 i;                                                                         \
    for (i = 0; i < 6; i++) {                                                         \
        uint64_t h0 = hp[3 * i], h1 = hp[3 * i + 1], m = 0 - (h1 >> 63);              \
        uint64_t s0 = (h0 << 1) ^ (m & 1), s1 = ((h1 << 1) | (h0 >> 63)) ^ (m & 0xc200000000000000ULL); \
        pw[i] = _mm_set_epi64x((long long)s1, (long long)s0);                         \
        kw[i] = _mm_cvtsi64_si128((long long)(s0 ^ s1));                              \
    }                                                                                 \
    if (decrypt) {                                                                    \
        for (i = 0; i < n6; i++) GSLC_X_CHUNK(p + 96 * i, p + 96 * i);                \
    } else if (n6 > 0) {                                                              \
        GSLC_X_ENC_ONLY(p);                                                           \
        for (i = 1; i < n6; i++) GSLC_X_CHUNK(p + 96 * i, p + 96 * (i - 1));          \
        GSLC_X_HASH_ONLY(p + 96 * (n6 - 1));                                          \
    }                                                                                 \
    if (nb % 6) GSLC_X_REM(p + 96 * n6, nb % 6);                                      \
    y[0] = (uint64_t)_mm_cvtsi128_si64(yv);                                           \
    y[1] = (uint64_t)_mm_extract_epi64(yv, 1);                                        \
    ctr[12] = (uint8_t)(c >> 24); ctr[13] = (uint8_t)(c >> 16);                       \
    ctr[14] = (uint8_t)(c >> 8); ctr[15] = (uint8_t)c;                                \
    return 16 * nb;

#if defined(__GNUC__) || defined(__clang__)
GSLC_STATIC __attribute__((target("avx,aes,pclmul"))) GSLC_NOINLINE GSLC_ZERO_REGS gs_i64
gslc_gcm_blocks6_avx(gs_u64 *rk, gs_i64 rounds, uint8_t *ctr, gs_u64 *hp, gs_u64 *y, uint8_t *p, gs_i64 nb,
                     gs_i64 decrypt) {
    GSLC_X_BODY
}
GSLC_STATIC __attribute__((target("sse4.1,aes,pclmul"))) GSLC_NOINLINE GSLC_ZERO_REGS gs_i64
gslc_gcm_blocks6_sse(gs_u64 *rk, gs_i64 rounds, uint8_t *ctr, gs_u64 *hp, gs_u64 *y, uint8_t *p, gs_i64 nb,
                     gs_i64 decrypt) {
    GSLC_X_BODY
}
/* AVX where the CPU has it and the OS saves its registers (CPUID 1: ECX
   bits 27 OSXSAVE and 28 AVX; XCR0 bits 1 and 2). */
GSLC_STATIC int gslc_cpu_avx(void) {
    static volatile int f;
    int r = f;
    if (!r) {
        uint32_t a, b, c, d, lo = 0, hi = 0;
        __asm__("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(1), "c"(0));
        if (((c >> 27) & 1) && ((c >> 28) & 1)) {
            __asm__("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
            r = (lo & 6) == 6 ? 1 : 2;
        } else {
            r = 2;
        }
        (void)hi;
        f = r;
    }
    return r == 1;
}
#else
/* MSVC: one build, VEX encodings where /arch says so. */
GSLC_STATIC GSLC_NOINLINE gs_i64 gslc_gcm_blocks6_sse(gs_u64 *rk, gs_i64 rounds, uint8_t *ctr, gs_u64 *hp,
                                                     gs_u64 *y, uint8_t *p, gs_i64 nb, gs_i64 decrypt) {
    GSLC_X_BODY
}
GSLC_STATIC int gslc_cpu_avx(void) {
    static volatile int f;
    int r = f;
    if (!r) {
        int info[4];
        __cpuid(info, 1);
        uint32_t c = (uint32_t)info[2];
        if (((c >> 27) & 1u) && ((c >> 28) & 1u)) {
            r = (_xgetbv(0) & 6u) == 6u ? 1 : 2;
        } else {
            r = 2;
        }
        f = r;
    }
    return r == 1;
}
#endif
#undef GSLC_X_BODY
#undef GSLC_X_REM
#undef GSLC_X_ACCK
#undef GSLC_X_HASH_ONLY
#undef GSLC_X_ENC_ONLY
#undef GSLC_X_CHUNK
#undef GSLC_X_FOLD
#undef GSLC_X_OUT
#undef GSLC_X_CTR
#undef GSLC_X_ROUND
#undef GSLC_X_ACC
#undef GSLC_X_ST
#undef GSLC_X_LD
#undef GSLC_X_BSWAP
#endif

#if GSLC_CRYPTO_ARM
/* Lane 0 the low half of the block as a big-endian integer, lane 1 the
   high, as on x86: each 8-byte half reversed, then the halves swapped. */
GSLC_STATIC GSLC_INLINE uint64x2_t gslc_a_bswap(uint8x16_t v) {
    uint64x2_t r = vreinterpretq_u64_u8(vrev64q_u8(v));
    return vextq_u64(r, r, 1);
}

#define GSLC_A_ACC(s, p)                                                             \
    do {                                                                              \
        uint64x2_t a_ = gslc_a_bswap(vld1q_u8(s));                                    \
        uint64x2_t h_ = vld1q_u64(hp + 3 * (p));                                      \
        uint64x2_t t_;                                                                \
        if ((p) == 7) a_ = veorq_u64(a_, yv);                                         \
        t_ = veorq_u64(a_, vextq_u64(a_, a_, 1));                                     \
        lo = veorq_u64(lo, vreinterpretq_u64_p128(vmull_p64((poly64_t)vgetq_lane_u64(a_, 0), \
                                                            (poly64_t)vgetq_lane_u64(h_, 0)))); \
        hi = veorq_u64(hi, vreinterpretq_u64_p128(vmull_high_p64(vreinterpretq_p64_u64(a_), \
                                                                 vreinterpretq_p64_u64(h_)))); \
        mid = veorq_u64(mid, vreinterpretq_u64_p128(vmull_p64((poly64_t)vgetq_lane_u64(t_, 0), \
                                                              (poly64_t)hp[3 * (p) + 2]))); \
    } while (0)

/* AESE XORs the key in first: x86's round r is AESE with key r - 1, then
   AESMC; the last is AESE with the second-to-last key, then the XOR. */
#define GSLC_A_ROUND(r)                                                              \
    do {                                                                              \
        uint8x16_t k_ = vld1q_u8((const uint8_t *)(rk + 2 * (r)));                    \
        x0 = vaesmcq_u8(vaeseq_u8(x0, k_)); x1 = vaesmcq_u8(vaeseq_u8(x1, k_));       \
        x2 = vaesmcq_u8(vaeseq_u8(x2, k_)); x3 = vaesmcq_u8(vaeseq_u8(x3, k_));       \
        x4 = vaesmcq_u8(vaeseq_u8(x4, k_)); x5 = vaesmcq_u8(vaeseq_u8(x5, k_));       \
        x6 = vaesmcq_u8(vaeseq_u8(x6, k_)); x7 = vaesmcq_u8(vaeseq_u8(x7, k_));       \
    } while (0)

#define GSLC_A_CTR(n) vreinterpretq_u8_u32(vsetq_lane_u32(GSLC_BSWAP32(b + (n)), base, 3))

#define GSLC_A_OUT(d, n, x) vst1q_u8((d) + 16 * (n), veorq_u8(vld1q_u8((d) + 16 * (n)), veorq_u8(vaeseq_u8((x), kpen), klast)))

#define GSLC_A_FOLD()                                                                \
    do {                                                                              \
        uint64x2_t z_ = vdupq_n_u64(0);                                               \
        uint64x2_t m_ = veorq_u64(mid, veorq_u64(lo, hi));                            \
        uint64x2_t l_ = veorq_u64(lo, vextq_u64(z_, m_, 1));                          \
        uint64x2_t h_ = veorq_u64(hi, vextq_u64(m_, z_, 1));                          \
        uint64x2_t cl_ = vshrq_n_u64(l_, 63), ch_ = vshrq_n_u64(h_, 63);              \
        uint64x2_t x_, b_, g_;                                                        \
        l_ = vorrq_u64(vshlq_n_u64(l_, 1), vextq_u64(z_, cl_, 1));                    \
        h_ = vorrq_u64(vorrq_u64(vshlq_n_u64(h_, 1), vextq_u64(z_, ch_, 1)), vextq_u64(cl_, z_, 1)); \
        x_ = veorq_u64(veorq_u64(vshlq_n_u64(l_, 63), vshlq_n_u64(l_, 62)), vshlq_n_u64(l_, 57)); \
        b_ = veorq_u64(l_, vextq_u64(z_, x_, 1));                                     \
        g_ = veorq_u64(veorq_u64(b_, vshrq_n_u64(b_, 1)), veorq_u64(vshrq_n_u64(b_, 2), vshrq_n_u64(b_, 7))); \
        yv = veorq_u64(veorq_u64(h_, g_), vextq_u64(x_, z_, 1));                      \
    } while (0)

#define GSLC_A_CTR8()                                                                \
    x0 = GSLC_A_CTR(0); x1 = GSLC_A_CTR(1); x2 = GSLC_A_CTR(2); x3 = GSLC_A_CTR(3);   \
    x4 = GSLC_A_CTR(4); x5 = GSLC_A_CTR(5); x6 = GSLC_A_CTR(6); x7 = GSLC_A_CTR(7)

#define GSLC_A_TAIL(d)                                                               \
    if (rounds > 10) { GSLC_A_ROUND(9); GSLC_A_ROUND(10); }                           \
    if (rounds > 12) { GSLC_A_ROUND(11); GSLC_A_ROUND(12); }                          \
    GSLC_A_OUT(d, 0, x0); GSLC_A_OUT(d, 1, x1); GSLC_A_OUT(d, 2, x2); GSLC_A_OUT(d, 3, x3); \
    GSLC_A_OUT(d, 4, x4); GSLC_A_OUT(d, 5, x5); GSLC_A_OUT(d, 6, x6); GSLC_A_OUT(d, 7, x7); \
    c += 8

#define GSLC_A_ACCK(s, p, first)                                                     \
    do {                                                                              \
        uint64x2_t a_ = gslc_a_bswap(vld1q_u8(s));                                    \
        uint64x2_t h_ = vld1q_u64(hp + 3 * (p));                                      \
        uint64x2_t t_;                                                                \
        if (first) a_ = veorq_u64(a_, yv);                                            \
        t_ = veorq_u64(a_, vextq_u64(a_, a_, 1));                                     \
        lo = veorq_u64(lo, vreinterpretq_u64_p128(vmull_p64((poly64_t)vgetq_lane_u64(a_, 0), \
                                                            (poly64_t)vgetq_lane_u64(h_, 0)))); \
        hi = veorq_u64(hi, vreinterpretq_u64_p128(vmull_high_p64(vreinterpretq_p64_u64(a_), \
                                                                 vreinterpretq_p64_u64(h_)))); \
        mid = veorq_u64(mid, vreinterpretq_u64_p128(vmull_p64((poly64_t)vgetq_lane_u64(t_, 0), \
                                                              (poly64_t)hp[3 * (p) + 2]))); \
    } while (0)

GSLC_STATIC GSLC_NOINLINE gs_i64 gslc_gcm_blocks8_arm(gs_u64 *rk, gs_i64 rounds, uint8_t *ctr, gs_u64 *hp,
                                                     gs_u64 *y, uint8_t *p, gs_i64 nb, gs_i64 decrypt) {
    gs_i64 n8 = nb / 8, k = nb % 8;
    uint32_t c = (uint32_t)ctr[12] << 24 | (uint32_t)ctr[13] << 16 | (uint32_t)ctr[14] << 8 | ctr[15];
    uint32x4_t base = vreinterpretq_u32_u8(vld1q_u8(ctr));
    uint8x16_t kpen = vld1q_u8((const uint8_t *)(rk + 2 * (rounds - 1)));
    uint8x16_t klast = vld1q_u8((const uint8_t *)(rk + 2 * rounds));
    uint64x2_t yv = vcombine_u64(vcreate_u64(y[0]), vcreate_u64(y[1]));
    gs_i64 i;
    for (i = 0; i <= n8; i++) {
        uint8_t *d = p + 128 * i;
        /* Encryption hashes the chunk before; decryption this one. */
        uint8_t *s = decrypt ? d : d - 128;
        int crypt = i < n8, hash = decrypt ? crypt : i > 0;
        uint8x16_t x0, x1, x2, x3, x4, x5, x6, x7;
        uint32_t b = c;
        if (crypt && hash) {
            uint64x2_t lo = vdupq_n_u64(0), hi = vdupq_n_u64(0), mid = vdupq_n_u64(0);
            GSLC_A_CTR8();
            GSLC_A_ROUND(0); GSLC_A_ACC(s + 0, 7);
            GSLC_A_ROUND(1); GSLC_A_ACC(s + 16, 6);
            GSLC_A_ROUND(2); GSLC_A_ACC(s + 32, 5);
            GSLC_A_ROUND(3); GSLC_A_ACC(s + 48, 4);
            GSLC_A_ROUND(4); GSLC_A_ACC(s + 64, 3);
            GSLC_A_ROUND(5); GSLC_A_ACC(s + 80, 2);
            GSLC_A_ROUND(6); GSLC_A_ACC(s + 96, 1);
            GSLC_A_ROUND(7); GSLC_A_ACC(s + 112, 0);
            GSLC_A_ROUND(8);
            GSLC_A_FOLD();
            GSLC_A_TAIL(d);
        } else if (crypt) {
            GSLC_A_CTR8();
            GSLC_A_ROUND(0); GSLC_A_ROUND(1); GSLC_A_ROUND(2); GSLC_A_ROUND(3);
            GSLC_A_ROUND(4); GSLC_A_ROUND(5); GSLC_A_ROUND(6); GSLC_A_ROUND(7);
            GSLC_A_ROUND(8);
            GSLC_A_TAIL(d);
        } else if (hash) {
            uint64x2_t lo = vdupq_n_u64(0), hi = vdupq_n_u64(0), mid = vdupq_n_u64(0);
            GSLC_A_ACC(s + 0, 7); GSLC_A_ACC(s + 16, 6); GSLC_A_ACC(s + 32, 5); GSLC_A_ACC(s + 48, 4);
            GSLC_A_ACC(s + 64, 3); GSLC_A_ACC(s + 80, 2); GSLC_A_ACC(s + 96, 1); GSLC_A_ACC(s + 112, 0);
            GSLC_A_FOLD();
        }
    }
    /* The last k (1 to 7) whole blocks, as a short chunk. */
    if (k) {
        uint8_t *d = p + 128 * n8;
        uint8x16_t xr[7];
        uint64x2_t lo = vdupq_n_u64(0), hi = vdupq_n_u64(0), mid = vdupq_n_u64(0);
        gs_i64 j, r;
        for (j = 0; j < k; j++) xr[j] = vreinterpretq_u8_u32(vsetq_lane_u32(GSLC_BSWAP32(c + (uint32_t)j), base, 3));
        if (decrypt) for (j = 0; j < k; j++) GSLC_A_ACCK(d + 16 * j, k - 1 - j, j == 0);
        for (r = 0; r < rounds - 1; r++) {
            uint8x16_t k_ = vld1q_u8((const uint8_t *)(rk + 2 * r));
            for (j = 0; j < k; j++) xr[j] = vaesmcq_u8(vaeseq_u8(xr[j], k_));
        }
        for (j = 0; j < k; j++) vst1q_u8(d + 16 * j, veorq_u8(vld1q_u8(d + 16 * j), veorq_u8(vaeseq_u8(xr[j], kpen), klast)));
        if (!decrypt) for (j = 0; j < k; j++) GSLC_A_ACCK(d + 16 * j, k - 1 - j, j == 0);
        GSLC_A_FOLD();
        c += (uint32_t)k;
    }
    y[0] = vgetq_lane_u64(yv, 0);
    y[1] = vgetq_lane_u64(yv, 1);
    ctr[12] = (uint8_t)(c >> 24); ctr[13] = (uint8_t)(c >> 16);
    ctr[14] = (uint8_t)(c >> 8); ctr[15] = (uint8_t)c;
    return 16 * nb;
}
#undef GSLC_A_TAIL
#undef GSLC_A_ACCK
#undef GSLC_A_CTR8
#undef GSLC_A_FOLD
#undef GSLC_A_OUT
#undef GSLC_A_CTR
#undef GSLC_A_ROUND
#undef GSLC_A_ACC
#endif

GSLC_STATIC gs_i64 gslc_gcm_blocks(gs_u64 *rk, gs_i64 rounds, uint8_t *ctr, gs_u64 *hp, gs_u64 *y, sl_u8 data,
                                   gs_i64 decrypt) {
    gs_i64 nb = data.len / 16;
    if (nb <= 0 || (rounds != 10 && rounds != 12 && rounds != 14)) return 0;
#if GSLC_CRYPTO_X86
    if ((gslc_cpu_crypto() & 3) != 3) return 0;
#if defined(__GNUC__) || defined(__clang__)
    if (gslc_cpu_avx()) return gslc_gcm_blocks6_avx(rk, rounds, ctr, hp, y, data.data, nb, decrypt);
#endif
    return gslc_gcm_blocks6_sse(rk, rounds, ctr, hp, y, data.data, nb, decrypt);
#elif GSLC_CRYPTO_ARM
    return gslc_gcm_blocks8_arm(rk, rounds, ctr, hp, y, data.data, nb, decrypt);
#else
    (void)rk; (void)ctr; (void)hp; (void)y; (void)decrypt;
    return 0;
#endif
}


/* ChaCha20's keystream (RFC 8439 2.3), many blocks at once in vector
   registers: each register holds one word of the state for every block
   of the batch (eight blocks with AVX2, four with NEON), so the quarter
   rounds run on all of them together; the words are then transposed back
   into blocks and XORed into the data.

   gslc_chacha20_blocks XORs data, in place, with the keystream of key and
   nonce from block `counter`, over the whole batches of data (512 bytes
   with AVX2, 256 with NEON). It returns the bytes it did, or 0 where this
   build or CPU has no such code (TinyCC, x86 without AVX2); the caller
   does the rest from block counter + done / 64. The counter wraps as a
   32-bit word, as in RFC 8439: the caller has checked that it does not. */

GSLC_STATIC GSLC_INLINE uint32_t gslc_le32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

#if GSLC_CRYPTO_X86
#include <immintrin.h>
#define GSLC_CC_AVX2 1
#if defined(__GNUC__) || defined(__clang__)
#define GSLC_CC_AVX2_TARGET __attribute__((target("avx2")))
#else
#define GSLC_CC_AVX2_TARGET
#endif

/* AVX2 where the CPU has it (CPUID 7: EBX bit 5) and the OS saves the
   registers (gslc_cpu_avx). */
GSLC_STATIC int gslc_cpu_avx2(void) {
    static volatile int f;
    int r = f;
    if (!r) {
        uint32_t b;
#if defined(__GNUC__) || defined(__clang__)
        uint32_t a, c, d;
        __asm__("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(7), "c"(0));
#else
        int info[4];
        __cpuidex(info, 7, 0);
        b = (uint32_t)info[1];
#endif
        r = gslc_cpu_avx() && ((b >> 5) & 1u) ? 1 : 2;
        f = r;
    }
    return r == 1;
}

#define GSLC_CC_ROTV(x, n) _mm256_or_si256(_mm256_slli_epi32((x), (n)), _mm256_srli_epi32((x), 32 - (n)))
#define GSLC_CC_QR(a, b, c, d)                                                       \
    do {                                                                              \
        a = _mm256_add_epi32(a, b); d = _mm256_shuffle_epi8(_mm256_xor_si256(d, a), rot16); \
        c = _mm256_add_epi32(c, d); b = _mm256_xor_si256(b, c); b = GSLC_CC_ROTV(b, 12); \
        a = _mm256_add_epi32(a, b); d = _mm256_shuffle_epi8(_mm256_xor_si256(d, a), rot8); \
        c = _mm256_add_epi32(c, d); b = _mm256_xor_si256(b, c); b = GSLC_CC_ROTV(b, 7); \
    } while (0)

/* Four words (a, b, c, d) of eight blocks into each block's four words:
   o0 holds block 0's (low half) and block 4's (high half), o1 blocks 1
   and 5, and so on. */
#define GSLC_CC_T4(a, b, c, d, o0, o1, o2, o3)                                       \
    do {                                                                              \
        __m256i t0_ = _mm256_unpacklo_epi32(a, b), t1_ = _mm256_unpacklo_epi32(c, d); \
        __m256i t2_ = _mm256_unpackhi_epi32(a, b), t3_ = _mm256_unpackhi_epi32(c, d); \
        o0 = _mm256_unpacklo_epi64(t0_, t1_); o1 = _mm256_unpackhi_epi64(t0_, t1_);    \
        o2 = _mm256_unpacklo_epi64(t2_, t3_); o3 = _mm256_unpackhi_epi64(t2_, t3_);    \
    } while (0)

#define GSLC_CC_LD(p) _mm256_loadu_si256((const __m256i *)(const void *)(p))
#define GSLC_CC_ST(p, v) _mm256_storeu_si256((__m256i *)(void *)(p), (v))
/* Block b's 64 bytes from the transposed quarters q0..q3 (words 0-3,
   4-7, 8-11, 12-15), lo choosing blocks 0-3 (0x20) or 4-7 (0x31). */
#define GSLC_CC_OUT(d, q0, q1, q2, q3, sel)                                          \
    do {                                                                              \
        GSLC_CC_ST((d), _mm256_xor_si256(GSLC_CC_LD(d), _mm256_permute2x128_si256(q0, q1, sel))); \
        GSLC_CC_ST((d) + 32, _mm256_xor_si256(GSLC_CC_LD((d) + 32), _mm256_permute2x128_si256(q2, q3, sel))); \
    } while (0)

GSLC_STATIC GSLC_CC_AVX2_TARGET GSLC_NOINLINE GSLC_ZERO_REGS void
gslc_chacha20_avx2(const uint32_t *s, uint8_t *p, gs_i64 n8) {
    const __m256i rot16 = _mm256_set_epi8(13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2,
                                          13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2);
    const __m256i rot8 = _mm256_set_epi8(14, 13, 12, 15, 10, 9, 8, 11, 6, 5, 4, 7, 2, 1, 0, 3,
                                         14, 13, 12, 15, 10, 9, 8, 11, 6, 5, 4, 7, 2, 1, 0, 3);
    const __m256i lanes = _mm256_set_epi32(7, 6, 5, 4, 3, 2, 1, 0);
    uint32_t ctr = s[12];
    gs_i64 i;
    int r;
    for (i = 0; i < n8; i++, p += 512, ctr += 8) {
        __m256i x0 = _mm256_set1_epi32((int)s[0]), x1 = _mm256_set1_epi32((int)s[1]);
        __m256i x2 = _mm256_set1_epi32((int)s[2]), x3 = _mm256_set1_epi32((int)s[3]);
        __m256i x4 = _mm256_set1_epi32((int)s[4]), x5 = _mm256_set1_epi32((int)s[5]);
        __m256i x6 = _mm256_set1_epi32((int)s[6]), x7 = _mm256_set1_epi32((int)s[7]);
        __m256i x8 = _mm256_set1_epi32((int)s[8]), x9 = _mm256_set1_epi32((int)s[9]);
        __m256i x10 = _mm256_set1_epi32((int)s[10]), x11 = _mm256_set1_epi32((int)s[11]);
        __m256i c12 = _mm256_add_epi32(_mm256_set1_epi32((int)ctr), lanes), x12 = c12;
        __m256i x13 = _mm256_set1_epi32((int)s[13]), x14 = _mm256_set1_epi32((int)s[14]);
        __m256i x15 = _mm256_set1_epi32((int)s[15]);
        for (r = 0; r < 10; r++) {
            GSLC_CC_QR(x0, x4, x8, x12); GSLC_CC_QR(x1, x5, x9, x13);
            GSLC_CC_QR(x2, x6, x10, x14); GSLC_CC_QR(x3, x7, x11, x15);
            GSLC_CC_QR(x0, x5, x10, x15); GSLC_CC_QR(x1, x6, x11, x12);
            GSLC_CC_QR(x2, x7, x8, x13); GSLC_CC_QR(x3, x4, x9, x14);
        }
        x0 = _mm256_add_epi32(x0, _mm256_set1_epi32((int)s[0])); x1 = _mm256_add_epi32(x1, _mm256_set1_epi32((int)s[1]));
        x2 = _mm256_add_epi32(x2, _mm256_set1_epi32((int)s[2])); x3 = _mm256_add_epi32(x3, _mm256_set1_epi32((int)s[3]));
        x4 = _mm256_add_epi32(x4, _mm256_set1_epi32((int)s[4])); x5 = _mm256_add_epi32(x5, _mm256_set1_epi32((int)s[5]));
        x6 = _mm256_add_epi32(x6, _mm256_set1_epi32((int)s[6])); x7 = _mm256_add_epi32(x7, _mm256_set1_epi32((int)s[7]));
        x8 = _mm256_add_epi32(x8, _mm256_set1_epi32((int)s[8])); x9 = _mm256_add_epi32(x9, _mm256_set1_epi32((int)s[9]));
        x10 = _mm256_add_epi32(x10, _mm256_set1_epi32((int)s[10])); x11 = _mm256_add_epi32(x11, _mm256_set1_epi32((int)s[11]));
        x12 = _mm256_add_epi32(x12, c12); x13 = _mm256_add_epi32(x13, _mm256_set1_epi32((int)s[13]));
        x14 = _mm256_add_epi32(x14, _mm256_set1_epi32((int)s[14])); x15 = _mm256_add_epi32(x15, _mm256_set1_epi32((int)s[15]));
        {
            __m256i a0, a1, a2, a3, b0, b1, b2, b3, c0, c1, c2, c3, d0, d1, d2, d3;
            GSLC_CC_T4(x0, x1, x2, x3, a0, a1, a2, a3);
            GSLC_CC_T4(x4, x5, x6, x7, b0, b1, b2, b3);
            GSLC_CC_T4(x8, x9, x10, x11, c0, c1, c2, c3);
            GSLC_CC_T4(x12, x13, x14, x15, d0, d1, d2, d3);
            GSLC_CC_OUT(p + 0, a0, b0, c0, d0, 0x20);
            GSLC_CC_OUT(p + 64, a1, b1, c1, d1, 0x20);
            GSLC_CC_OUT(p + 128, a2, b2, c2, d2, 0x20);
            GSLC_CC_OUT(p + 192, a3, b3, c3, d3, 0x20);
            GSLC_CC_OUT(p + 256, a0, b0, c0, d0, 0x31);
            GSLC_CC_OUT(p + 320, a1, b1, c1, d1, 0x31);
            GSLC_CC_OUT(p + 384, a2, b2, c2, d2, 0x31);
            GSLC_CC_OUT(p + 448, a3, b3, c3, d3, 0x31);
        }
    }
}
#undef GSLC_CC_OUT
#undef GSLC_CC_ST
#undef GSLC_CC_LD
#undef GSLC_CC_T4
#undef GSLC_CC_QR
#undef GSLC_CC_ROTV
#endif

#if GSLC_CRYPTO_ARM
#define GSLC_CC_NEON 1
#define GSLC_CC_ROTN(x, n) vsliq_n_u32(vshrq_n_u32((x), 32 - (n)), (x), (n))
#define GSLC_CC_QR(a, b, c, d)                                                       \
    do {                                                                              \
        a = vaddq_u32(a, b); d = vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(veorq_u32(d, a)))); \
        c = vaddq_u32(c, d); b = veorq_u32(b, c); b = GSLC_CC_ROTN(b, 12);            \
        a = vaddq_u32(a, b); d = vreinterpretq_u32_u8(vqtbl1q_u8(vreinterpretq_u8_u32(veorq_u32(d, a)), rot8)); \
        c = vaddq_u32(c, d); b = veorq_u32(b, c); b = GSLC_CC_ROTN(b, 7);             \
    } while (0)

/* Words (a, b, c, d) of four blocks into each block's four words. */
#define GSLC_CC_T4(a, b, c, d, o0, o1, o2, o3)                                       \
    do {                                                                              \
        uint32x4x2_t p_ = vtrnq_u32(a, b), q_ = vtrnq_u32(c, d);                      \
        o0 = vcombine_u32(vget_low_u32(p_.val[0]), vget_low_u32(q_.val[0]));          \
        o1 = vcombine_u32(vget_low_u32(p_.val[1]), vget_low_u32(q_.val[1]));          \
        o2 = vcombine_u32(vget_high_u32(p_.val[0]), vget_high_u32(q_.val[0]));        \
        o3 = vcombine_u32(vget_high_u32(p_.val[1]), vget_high_u32(q_.val[1]));        \
    } while (0)

#define GSLC_CC_X(d, v) vst1q_u8((d), veorq_u8(vld1q_u8(d), vreinterpretq_u8_u32(v)))

GSLC_STATIC GSLC_NOINLINE void gslc_chacha20_neon(const uint32_t *s, uint8_t *p, gs_i64 n4) {
    static const uint8_t rot8_tab[16] = {3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14};
    const uint8x16_t rot8 = vld1q_u8(rot8_tab);
    const uint32x4_t lanes = {0, 1, 2, 3};
    uint32_t ctr = s[12];
    gs_i64 i;
    int r;
    for (i = 0; i < n4; i++, p += 256, ctr += 4) {
        uint32x4_t x0 = vdupq_n_u32(s[0]), x1 = vdupq_n_u32(s[1]), x2 = vdupq_n_u32(s[2]), x3 = vdupq_n_u32(s[3]);
        uint32x4_t x4 = vdupq_n_u32(s[4]), x5 = vdupq_n_u32(s[5]), x6 = vdupq_n_u32(s[6]), x7 = vdupq_n_u32(s[7]);
        uint32x4_t x8 = vdupq_n_u32(s[8]), x9 = vdupq_n_u32(s[9]), x10 = vdupq_n_u32(s[10]), x11 = vdupq_n_u32(s[11]);
        uint32x4_t c12 = vaddq_u32(vdupq_n_u32(ctr), lanes), x12 = c12;
        uint32x4_t x13 = vdupq_n_u32(s[13]), x14 = vdupq_n_u32(s[14]), x15 = vdupq_n_u32(s[15]);
        for (r = 0; r < 10; r++) {
            GSLC_CC_QR(x0, x4, x8, x12); GSLC_CC_QR(x1, x5, x9, x13);
            GSLC_CC_QR(x2, x6, x10, x14); GSLC_CC_QR(x3, x7, x11, x15);
            GSLC_CC_QR(x0, x5, x10, x15); GSLC_CC_QR(x1, x6, x11, x12);
            GSLC_CC_QR(x2, x7, x8, x13); GSLC_CC_QR(x3, x4, x9, x14);
        }
        x0 = vaddq_u32(x0, vdupq_n_u32(s[0])); x1 = vaddq_u32(x1, vdupq_n_u32(s[1]));
        x2 = vaddq_u32(x2, vdupq_n_u32(s[2])); x3 = vaddq_u32(x3, vdupq_n_u32(s[3]));
        x4 = vaddq_u32(x4, vdupq_n_u32(s[4])); x5 = vaddq_u32(x5, vdupq_n_u32(s[5]));
        x6 = vaddq_u32(x6, vdupq_n_u32(s[6])); x7 = vaddq_u32(x7, vdupq_n_u32(s[7]));
        x8 = vaddq_u32(x8, vdupq_n_u32(s[8])); x9 = vaddq_u32(x9, vdupq_n_u32(s[9]));
        x10 = vaddq_u32(x10, vdupq_n_u32(s[10])); x11 = vaddq_u32(x11, vdupq_n_u32(s[11]));
        x12 = vaddq_u32(x12, c12); x13 = vaddq_u32(x13, vdupq_n_u32(s[13]));
        x14 = vaddq_u32(x14, vdupq_n_u32(s[14])); x15 = vaddq_u32(x15, vdupq_n_u32(s[15]));
        {
            uint32x4_t a0, a1, a2, a3, b0, b1, b2, b3, c0, c1, c2, c3, d0, d1, d2, d3;
            GSLC_CC_T4(x0, x1, x2, x3, a0, a1, a2, a3);
            GSLC_CC_T4(x4, x5, x6, x7, b0, b1, b2, b3);
            GSLC_CC_T4(x8, x9, x10, x11, c0, c1, c2, c3);
            GSLC_CC_T4(x12, x13, x14, x15, d0, d1, d2, d3);
            GSLC_CC_X(p + 0, a0); GSLC_CC_X(p + 16, b0); GSLC_CC_X(p + 32, c0); GSLC_CC_X(p + 48, d0);
            GSLC_CC_X(p + 64, a1); GSLC_CC_X(p + 80, b1); GSLC_CC_X(p + 96, c1); GSLC_CC_X(p + 112, d1);
            GSLC_CC_X(p + 128, a2); GSLC_CC_X(p + 144, b2); GSLC_CC_X(p + 160, c2); GSLC_CC_X(p + 176, d2);
            GSLC_CC_X(p + 192, a3); GSLC_CC_X(p + 208, b3); GSLC_CC_X(p + 224, c3); GSLC_CC_X(p + 240, d3);
        }
    }
}
#undef GSLC_CC_X
#undef GSLC_CC_T4
#undef GSLC_CC_QR
#undef GSLC_CC_ROTN
#endif

GSLC_STATIC gs_i64 gslc_chacha20_blocks(uint8_t *key, gs_u32 counter, uint8_t *nonce, sl_u8 data) {
    uint32_t s[16];
    int i;
    s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
    for (i = 0; i < 8; i++) s[4 + i] = gslc_le32(key + 4 * i);
    s[12] = counter;
    for (i = 0; i < 3; i++) s[13 + i] = gslc_le32(nonce + 4 * i);
#if GSLC_CC_AVX2
    if (data.len >= 512 && gslc_cpu_avx2()) {
        gslc_chacha20_avx2(s, data.data, data.len / 512);
        gslc_zeroize_raw(s, sizeof(s));
        return data.len / 512 * 512;
    }
#elif GSLC_CC_NEON
    if (data.len >= 256) {
        gslc_chacha20_neon(s, data.data, data.len / 256);
        gslc_zeroize_raw(s, sizeof(s));
        return data.len / 256 * 256;
    }
#endif
    gslc_zeroize_raw(s, sizeof(s));
    return 0;
}

/* The ChaCha20-Poly1305 tag (RFC 8439 2.8) of aad and ciphertext ct
   under one-time key otk (32 bytes) into tag: Poly1305 over aad and ct,
   each padded with zeros to 16 bytes, then their lengths. The accumulator
   is three limbs of 64, 64 and a few bits, multiplied with 128-bit
   products (where the C compiler has them; else it returns 0 and the
   caller computes the tag itself). r's clamping leaves r1's low two bits
   zero, so 2^130 = 5 folds r1's high product as r1 + r1 / 4. Constant
   time: additions, products and masks only. */
GSLC_STATIC GSLC_INLINE uint64_t gslc_le64(const uint8_t *p) {
    return (uint64_t)gslc_le32(p) | (uint64_t)gslc_le32(p + 4) << 32;
}

#if GSLC_HAVE_U128
typedef unsigned __int128 gslc_u128;
struct gslc_poly { uint64_t h0, h1, h2, r0, r1, s1; };

/* h += each 16-byte block of p (with 2^128 added), h *= r, partly
   reduced. n is a multiple of 16. */
GSLC_STATIC void gslc_poly_blocks(struct gslc_poly *st, const uint8_t *p, int64_t n) {
    uint64_t h0 = st->h0, h1 = st->h1, h2 = st->h2, r0 = st->r0, r1 = st->r1, s1 = st->s1, c;
    gslc_u128 d0, d1;
    for (; n >= 16; n -= 16, p += 16) {
        d0 = (gslc_u128)h0 + gslc_le64(p);
        h0 = (uint64_t)d0;
        d1 = (gslc_u128)h1 + (uint64_t)(d0 >> 64) + gslc_le64(p + 8);
        h1 = (uint64_t)d1;
        h2 += (uint64_t)(d1 >> 64) + 1;
        d0 = (gslc_u128)h0 * r0 + (gslc_u128)h1 * s1;
        d1 = (gslc_u128)h0 * r1 + (gslc_u128)h1 * r0 + (gslc_u128)(h2 * s1);
        h2 = h2 * r0;
        h0 = (uint64_t)d0;
        d1 += (uint64_t)(d0 >> 64);
        h1 = (uint64_t)d1;
        h2 += (uint64_t)(d1 >> 64);
        /* The bits from 2^130 up, times 5, back in at the bottom. */
        c = (h2 >> 2) + (h2 & ~(uint64_t)3);
        h2 &= 3;
        d0 = (gslc_u128)h0 + c;
        h0 = (uint64_t)d0;
        d1 = (gslc_u128)h1 + (uint64_t)(d0 >> 64);
        h1 = (uint64_t)d1;
        h2 += (uint64_t)(d1 >> 64);
    }
    st->h0 = h0; st->h1 = h1; st->h2 = h2;
}

/* h = h r mod 2^130 - 5, fully reduced: for r's powers. */
GSLC_STATIC void gslc_poly_mulr(struct gslc_poly *st) {
    uint64_t h0 = st->h0, h1 = st->h1, h2 = st->h2, r0 = st->r0, r1 = st->r1, s1 = st->s1, c, g0, g1, g2, m;
    gslc_u128 d0, d1;
    d0 = (gslc_u128)h0 * r0 + (gslc_u128)h1 * s1;
    d1 = (gslc_u128)h0 * r1 + (gslc_u128)h1 * r0 + (gslc_u128)(h2 * s1);
    h2 = h2 * r0;
    h0 = (uint64_t)d0;
    d1 += (uint64_t)(d0 >> 64);
    h1 = (uint64_t)d1;
    h2 += (uint64_t)(d1 >> 64);
    c = (h2 >> 2) + (h2 & ~(uint64_t)3);
    h2 &= 3;
    d0 = (gslc_u128)h0 + c;
    h0 = (uint64_t)d0;
    d1 = (gslc_u128)h1 + (uint64_t)(d0 >> 64);
    h1 = (uint64_t)d1;
    h2 += (uint64_t)(d1 >> 64);
    /* below p */
    d0 = (gslc_u128)h0 + 5;
    g0 = (uint64_t)d0;
    d1 = (gslc_u128)h1 + (uint64_t)(d0 >> 64);
    g1 = (uint64_t)d1;
    g2 = h2 + (uint64_t)(d1 >> 64);
    m = 0 - (g2 >> 2);
    st->h0 = (h0 & ~m) | (g0 & m);
    st->h1 = (h1 & ~m) | (g1 & m);
    st->h2 = (h2 & ~m) | ((g2 & 3) & m);
}

#if GSLC_CC_AVX2 && GSLC_HAVE_U128
/* Poly1305 four blocks at a time (Goll and Gueron, "Vectorization of
   Poly1305 message authentication code", 2015): four accumulators, one in
   each 64-bit lane of an AVX2 register, each folding every fourth block
   as h = h r^4 + m, the 130-bit values in five limbs of 26 bits so that
   VPMULUDQ's 32 x 32-bit products and their sums fit in a lane. At the
   end each lane is multiplied by its own power of r (r^4, r^3, r^2, r:
   lane j holds blocks j, j + 4, ...) and the four are added. */

/* a = a * r mod 2^130 - 5, partly reduced: five limbs (a) times five
   limbs (r) and the r limbs times 5 (s) for the products that wrap. */
#define GSLC_P_MUL(a0, a1, a2, a3, a4, r0, r1, r2, r3, r4, s1, s2, s3, s4)          \
    do {                                                                              \
        __m256i d0_ = _mm256_add_epi64(_mm256_add_epi64(_mm256_mul_epu32(a0, r0), _mm256_mul_epu32(a1, s4)), \
                      _mm256_add_epi64(_mm256_add_epi64(_mm256_mul_epu32(a2, s3), _mm256_mul_epu32(a3, s2)), _mm256_mul_epu32(a4, s1))); \
        __m256i d1_ = _mm256_add_epi64(_mm256_add_epi64(_mm256_mul_epu32(a0, r1), _mm256_mul_epu32(a1, r0)), \
                      _mm256_add_epi64(_mm256_add_epi64(_mm256_mul_epu32(a2, s4), _mm256_mul_epu32(a3, s3)), _mm256_mul_epu32(a4, s2))); \
        __m256i d2_ = _mm256_add_epi64(_mm256_add_epi64(_mm256_mul_epu32(a0, r2), _mm256_mul_epu32(a1, r1)), \
                      _mm256_add_epi64(_mm256_add_epi64(_mm256_mul_epu32(a2, r0), _mm256_mul_epu32(a3, s4)), _mm256_mul_epu32(a4, s3))); \
        __m256i d3_ = _mm256_add_epi64(_mm256_add_epi64(_mm256_mul_epu32(a0, r3), _mm256_mul_epu32(a1, r2)), \
                      _mm256_add_epi64(_mm256_add_epi64(_mm256_mul_epu32(a2, r1), _mm256_mul_epu32(a3, r0)), _mm256_mul_epu32(a4, s4))); \
        __m256i d4_ = _mm256_add_epi64(_mm256_add_epi64(_mm256_mul_epu32(a0, r4), _mm256_mul_epu32(a1, r3)), \
                      _mm256_add_epi64(_mm256_add_epi64(_mm256_mul_epu32(a2, r2), _mm256_mul_epu32(a3, r1)), _mm256_mul_epu32(a4, r0))); \
        a0 = d0_; a1 = d1_; a2 = d2_; a3 = d3_; a4 = d4_;                             \
    } while (0)

/* The carries, limb to limb and from the top back to the bottom times 5:
   each limb ends at most a little over 26 bits. */
#define GSLC_P_CARRY(a0, a1, a2, a3, a4)                                             \
    do {                                                                              \
        __m256i c_;                                                                   \
        c_ = _mm256_srli_epi64(a0, 26); a0 = _mm256_and_si256(a0, m26); a1 = _mm256_add_epi64(a1, c_); \
        c_ = _mm256_srli_epi64(a3, 26); a3 = _mm256_and_si256(a3, m26); a4 = _mm256_add_epi64(a4, c_); \
        c_ = _mm256_srli_epi64(a1, 26); a1 = _mm256_and_si256(a1, m26); a2 = _mm256_add_epi64(a2, c_); \
        c_ = _mm256_srli_epi64(a4, 26); a4 = _mm256_and_si256(a4, m26);               \
        a0 = _mm256_add_epi64(a0, _mm256_add_epi64(c_, _mm256_slli_epi64(c_, 2)));    \
        c_ = _mm256_srli_epi64(a2, 26); a2 = _mm256_and_si256(a2, m26); a3 = _mm256_add_epi64(a3, c_); \
        c_ = _mm256_srli_epi64(a0, 26); a0 = _mm256_and_si256(a0, m26); a1 = _mm256_add_epi64(a1, c_); \
        c_ = _mm256_srli_epi64(a3, 26); a3 = _mm256_and_si256(a3, m26); a4 = _mm256_add_epi64(a4, c_); \
    } while (0)

/* Four blocks at p into five limb vectors, lane j block j, with 2^128. */
#define GSLC_P_LOAD(p, m0, m1, m2, m3, m4)                                           \
    do {                                                                              \
        __m256i v0_ = _mm256_loadu_si256((const __m256i *)(const void *)(p));         \
        __m256i v1_ = _mm256_loadu_si256((const __m256i *)(const void *)((p) + 32));  \
        __m256i lo_ = _mm256_permute4x64_epi64(_mm256_unpacklo_epi64(v0_, v1_), 0xd8); \
        __m256i hi_ = _mm256_permute4x64_epi64(_mm256_unpackhi_epi64(v0_, v1_), 0xd8); \
        m0 = _mm256_and_si256(lo_, m26);                                              \
        m1 = _mm256_and_si256(_mm256_srli_epi64(lo_, 26), m26);                       \
        m2 = _mm256_and_si256(_mm256_or_si256(_mm256_srli_epi64(lo_, 52), _mm256_slli_epi64(hi_, 12)), m26); \
        m3 = _mm256_and_si256(_mm256_srli_epi64(hi_, 14), m26);                       \
        m4 = _mm256_or_si256(_mm256_srli_epi64(hi_, 40), bit128);                     \
    } while (0)

/* A 130-bit value (h0, h1 low 64-bit words, h2 the rest) as five 26-bit
   limbs, and back (the limbs may hold a few bits more: the carries go
   through). */
GSLC_STATIC GSLC_INLINE void gslc_p_split(uint64_t h0, uint64_t h1, uint64_t h2, uint64_t l[5]) {
    l[0] = h0 & 0x3ffffff;
    l[1] = (h0 >> 26) & 0x3ffffff;
    l[2] = ((h0 >> 52) | (h1 << 12)) & 0x3ffffff;
    l[3] = (h1 >> 14) & 0x3ffffff;
    l[4] = (h1 >> 40) | (h2 << 24);
}

/* The vector loop over n (a multiple of 64, at least 128) bytes of whole
   blocks; st's h in and out, r^1 to r^4 in limbs from the caller. */
GSLC_STATIC __attribute__((target("avx2"))) GSLC_NOINLINE void
gslc_poly_avx2(uint64_t *h, const uint64_t rl[4][5], const uint8_t *p, int64_t n) {
    const __m256i m26 = _mm256_set1_epi64x(0x3ffffff), bit128 = _mm256_set1_epi64x(1 << 24);
    __m256i a0, a1, a2, a3, a4, m0, m1, m2, m3, m4;
    __m256i r0 = _mm256_set1_epi64x((long long)rl[3][0]), r1 = _mm256_set1_epi64x((long long)rl[3][1]);
    __m256i r2 = _mm256_set1_epi64x((long long)rl[3][2]), r3 = _mm256_set1_epi64x((long long)rl[3][3]);
    __m256i r4 = _mm256_set1_epi64x((long long)rl[3][4]);
    __m256i s1 = _mm256_set1_epi64x((long long)(rl[3][1] * 5)), s2 = _mm256_set1_epi64x((long long)(rl[3][2] * 5));
    __m256i s3 = _mm256_set1_epi64x((long long)(rl[3][3] * 5)), s4 = _mm256_set1_epi64x((long long)(rl[3][4] * 5));
    uint64_t hl[5], out[5];
    gs_i64 i;
    gslc_p_split(h[0], h[1], h[2], hl);
    /* The first four blocks, h added into lane 0's. */
    GSLC_P_LOAD(p, a0, a1, a2, a3, a4);
    a0 = _mm256_add_epi64(a0, _mm256_set_epi64x(0, 0, 0, (long long)hl[0]));
    a1 = _mm256_add_epi64(a1, _mm256_set_epi64x(0, 0, 0, (long long)hl[1]));
    a2 = _mm256_add_epi64(a2, _mm256_set_epi64x(0, 0, 0, (long long)hl[2]));
    a3 = _mm256_add_epi64(a3, _mm256_set_epi64x(0, 0, 0, (long long)hl[3]));
    a4 = _mm256_add_epi64(a4, _mm256_set_epi64x(0, 0, 0, (long long)hl[4]));
    /* One block of four a pass: unrolled, the five accumulators, five
       message limbs and nine key vectors spill out of 16 registers. */
#if defined(__clang__)
#pragma clang loop unroll(disable)
#endif
    for (i = 64; i < n; i += 64) {
        GSLC_P_MUL(a0, a1, a2, a3, a4, r0, r1, r2, r3, r4, s1, s2, s3, s4);
        GSLC_P_LOAD(p + i, m0, m1, m2, m3, m4);
        a0 = _mm256_add_epi64(a0, m0); a1 = _mm256_add_epi64(a1, m1); a2 = _mm256_add_epi64(a2, m2);
        a3 = _mm256_add_epi64(a3, m3); a4 = _mm256_add_epi64(a4, m4);
        GSLC_P_CARRY(a0, a1, a2, a3, a4);
    }
    /* Lane j times r^(4 - j). */
    {
        __m256i q0 = _mm256_set_epi64x((long long)rl[0][0], (long long)rl[1][0], (long long)rl[2][0], (long long)rl[3][0]);
        __m256i q1 = _mm256_set_epi64x((long long)rl[0][1], (long long)rl[1][1], (long long)rl[2][1], (long long)rl[3][1]);
        __m256i q2 = _mm256_set_epi64x((long long)rl[0][2], (long long)rl[1][2], (long long)rl[2][2], (long long)rl[3][2]);
        __m256i q3 = _mm256_set_epi64x((long long)rl[0][3], (long long)rl[1][3], (long long)rl[2][3], (long long)rl[3][3]);
        __m256i q4 = _mm256_set_epi64x((long long)rl[0][4], (long long)rl[1][4], (long long)rl[2][4], (long long)rl[3][4]);
        __m256i five = _mm256_set1_epi64x(5);
        __m256i t1 = _mm256_mul_epu32(q1, five), t2 = _mm256_mul_epu32(q2, five);
        __m256i t3 = _mm256_mul_epu32(q3, five), t4 = _mm256_mul_epu32(q4, five);
        __m128i x_;
        GSLC_P_MUL(a0, a1, a2, a3, a4, q0, q1, q2, q3, q4, t1, t2, t3, t4);
#define GSLC_P_HSUM(v, k)                                                            \
        x_ = _mm_add_epi64(_mm256_castsi256_si128(v), _mm256_extracti128_si256(v, 1)); \
        out[k] = (uint64_t)_mm_cvtsi128_si64(_mm_add_epi64(x_, _mm_unpackhi_epi64(x_, x_)))
        GSLC_P_HSUM(a0, 0); GSLC_P_HSUM(a1, 1); GSLC_P_HSUM(a2, 2); GSLC_P_HSUM(a3, 3); GSLC_P_HSUM(a4, 4);
#undef GSLC_P_HSUM
    }
    /* Back to (h0, h1, h2), the limbs' carries through; h2 is reduced past
       bit 130 by the next block or the final step. */
    {
        gslc_u128 t = (gslc_u128)out[0] + ((gslc_u128)out[1] << 26) + ((gslc_u128)out[2] << 52);
        gslc_u128 u;
        uint64_t c;
        h[0] = (uint64_t)t;
        u = (t >> 64) + ((gslc_u128)out[3] << 14) + ((gslc_u128)out[4] << 40);
        h[1] = (uint64_t)u;
        h[2] = (uint64_t)(u >> 64);
        /* Fold the bits from 2^130 up, as the scalar loop does. */
        c = (h[2] >> 2) + (h[2] & ~(uint64_t)3);
        h[2] &= 3;
        t = (gslc_u128)h[0] + c;
        h[0] = (uint64_t)t;
        u = (gslc_u128)h[1] + (uint64_t)(t >> 64);
        h[1] = (uint64_t)u;
        h[2] += (uint64_t)(u >> 64);
    }
}
#undef GSLC_P_LOAD
#undef GSLC_P_CARRY
#undef GSLC_P_MUL
#endif

/* The whole blocks of p, then its last partial block padded with zeros. */
GSLC_STATIC void gslc_poly_padded(struct gslc_poly *st, const uint8_t *p, int64_t n) {
    int64_t whole = n & ~(int64_t)15;
#if GSLC_CC_AVX2
    /* Long runs four blocks at a time in AVX2 lanes. */
    if (whole >= 256 && gslc_cpu_avx2()) {
        int64_t v = whole & ~(int64_t)63;
        uint64_t h[3] = {st->h0, st->h1, st->h2}, rl[4][5], k0 = st->r0, k1 = st->r1, k2 = 0;
        int j;
        /* rl[j] = r^(j + 1): each the last times r, through the scalar
           multiplication (a block of zeros with no 2^128 is just h * r). */
        for (j = 0; j < 4; j++) {
            if (j > 0) {
                struct gslc_poly q = *st;
                q.h0 = k0; q.h1 = k1; q.h2 = k2;
                gslc_poly_mulr(&q);
                k0 = q.h0; k1 = q.h1; k2 = q.h2;
            }
            gslc_p_split(k0, k1, k2, rl[j]);
        }
        gslc_poly_avx2(h, (const uint64_t (*)[5])rl, p, v);
        st->h0 = h[0]; st->h1 = h[1]; st->h2 = h[2];
        p += v; n -= v; whole -= v;
    }
#endif
    gslc_poly_blocks(st, p, whole);
    if (n > whole) {
        uint8_t b[16] = {0};
        memcpy(b, p + whole, (size_t)(n - whole));
        gslc_poly_blocks(st, b, 16);
    }
}
#endif

GSLC_STATIC gs_i64 gslc_chacha_poly_tag(uint8_t *otk, sl_u8 aad, sl_u8 ct, uint8_t *tag) {
#if GSLC_HAVE_U128
    struct gslc_poly st;
    uint8_t lens[16];
    uint64_t g0, g1, g2, m;
    gslc_u128 t;
    int i;
    st.r0 = gslc_le64(otk) & 0x0ffffffc0fffffffULL;
    st.r1 = gslc_le64(otk + 8) & 0x0ffffffc0ffffffcULL;
    st.s1 = st.r1 + (st.r1 >> 2);
    st.h0 = st.h1 = st.h2 = 0;
    gslc_poly_padded(&st, aad.data, aad.len);
    gslc_poly_padded(&st, ct.data, ct.len);
    for (i = 0; i < 8; i++) {
        lens[i] = (uint8_t)((uint64_t)aad.len >> (8 * i));
        lens[8 + i] = (uint8_t)((uint64_t)ct.len >> (8 * i));
    }
    gslc_poly_blocks(&st, lens, 16);
    /* h mod 2^130 - 5: h + 5 reaching 2^130 means h was at least p. */
    t = (gslc_u128)st.h0 + 5;
    g0 = (uint64_t)t;
    t = (gslc_u128)st.h1 + (uint64_t)(t >> 64);
    g1 = (uint64_t)t;
    g2 = st.h2 + (uint64_t)(t >> 64);
    m = 0 - (g2 >> 2);
    g0 = (st.h0 & ~m) | (g0 & m);
    g1 = (st.h1 & ~m) | (g1 & m);
    /* + s, mod 2^128. */
    t = (gslc_u128)g0 + gslc_le64(otk + 16);
    g0 = (uint64_t)t;
    g1 = g1 + gslc_le64(otk + 24) + (uint64_t)(t >> 64);
    for (i = 0; i < 8; i++) {
        tag[i] = (uint8_t)(g0 >> (8 * i));
        tag[8 + i] = (uint8_t)(g1 >> (8 * i));
    }
    return 16;
#else
    (void)otk; (void)aad; (void)ct; (void)tag;
    return 0;
#endif
}

/* ChaCha20-Poly1305 (RFC 8439 2.8) whole: the one-time key from block 0,
   the AAD hashed, then the data encrypted (or decrypted) and hashed in one
   pass ("stitched"): each batch of ChaCha20 blocks in vector registers is
   interleaved with Poly1305 over the ciphertext in the integer registers,
   so the two use different units at once (as OpenSSL's x86 code does).
   Encryption hashes a batch behind; decryption hashes each batch before
   overwriting it. Then the tail, the padding and the lengths, and the tag
   into tag (on decryption, of the ciphertext it was given: the caller
   compares). Returns 16, or 0 without 128-bit products (TinyCC), the
   caller then doing all of it. */
#if GSLC_HAVE_U128

/* One Poly1305 block at p into the locals h0, h1, h2 (r0, r1, s1 too). */
#define GSLC_POLY_BLOCK(p)                                                           \
    do {                                                                              \
        gslc_u128 d0_ = (gslc_u128)h0 + gslc_le64(p), d1_;                            \
        uint64_t c_;                                                                  \
        h0 = (uint64_t)d0_;                                                           \
        d1_ = (gslc_u128)h1 + (uint64_t)(d0_ >> 64) + gslc_le64((p) + 8);             \
        h1 = (uint64_t)d1_;                                                           \
        h2 += (uint64_t)(d1_ >> 64) + 1;                                              \
        d0_ = (gslc_u128)h0 * r0 + (gslc_u128)h1 * s1;                                \
        d1_ = (gslc_u128)h0 * r1 + (gslc_u128)h1 * r0 + (gslc_u128)(h2 * s1);         \
        h2 = h2 * r0;                                                                 \
        h0 = (uint64_t)d0_;                                                           \
        d1_ += (uint64_t)(d0_ >> 64);                                                 \
        h1 = (uint64_t)d1_;                                                           \
        h2 += (uint64_t)(d1_ >> 64);                                                  \
        c_ = (h2 >> 2) + (h2 & ~(uint64_t)3);                                         \
        h2 &= 3;                                                                      \
        d0_ = (gslc_u128)h0 + c_;                                                     \
        h0 = (uint64_t)d0_;                                                           \
        d1_ = (gslc_u128)h1 + (uint64_t)(d0_ >> 64);                                  \
        h1 = (uint64_t)d1_;                                                           \
        h2 += (uint64_t)(d1_ >> 64);                                                  \
    } while (0)

/* The 64-byte ChaCha20 block of state s, plainly: the one-time key and the
   tail. */
GSLC_STATIC void gslc_chacha_block(const uint32_t *s, uint8_t *out) {
    uint32_t x[16];
    int i, r;
    for (i = 0; i < 16; i++) x[i] = s[i];
#define GSLC_R(v, n) (((v) << (n)) | ((v) >> (32 - (n))))
#define GSLC_Q(a, b, c, d)                                                           \
    x[a] += x[b]; x[d] = GSLC_R(x[d] ^ x[a], 16); x[c] += x[d]; x[b] = GSLC_R(x[b] ^ x[c], 12); \
    x[a] += x[b]; x[d] = GSLC_R(x[d] ^ x[a], 8); x[c] += x[d]; x[b] = GSLC_R(x[b] ^ x[c], 7)
    for (r = 0; r < 10; r++) {
        GSLC_Q(0, 4, 8, 12); GSLC_Q(1, 5, 9, 13); GSLC_Q(2, 6, 10, 14); GSLC_Q(3, 7, 11, 15);
        GSLC_Q(0, 5, 10, 15); GSLC_Q(1, 6, 11, 12); GSLC_Q(2, 7, 8, 13); GSLC_Q(3, 4, 9, 14);
    }
#undef GSLC_Q
#undef GSLC_R
    for (i = 0; i < 16; i++) {
        uint32_t v = x[i] + s[i];
        out[4 * i] = (uint8_t)v; out[4 * i + 1] = (uint8_t)(v >> 8);
        out[4 * i + 2] = (uint8_t)(v >> 16); out[4 * i + 3] = (uint8_t)(v >> 24);
    }
}

#if GSLC_CC_AVX2
#define GSLC_CC_ROTV(x, n) _mm256_or_si256(_mm256_slli_epi32((x), (n)), _mm256_srli_epi32((x), 32 - (n)))
#define GSLC_CC_QR(a, b, c, d)                                                       \
    do {                                                                              \
        a = _mm256_add_epi32(a, b); d = _mm256_shuffle_epi8(_mm256_xor_si256(d, a), rot16); \
        c = _mm256_add_epi32(c, d); b = _mm256_xor_si256(b, c); b = GSLC_CC_ROTV(b, 12); \
        a = _mm256_add_epi32(a, b); d = _mm256_shuffle_epi8(_mm256_xor_si256(d, a), rot8); \
        c = _mm256_add_epi32(c, d); b = _mm256_xor_si256(b, c); b = GSLC_CC_ROTV(b, 7); \
    } while (0)
#define GSLC_CC_T4(a, b, c, d, o0, o1, o2, o3)                                       \
    do {                                                                              \
        __m256i t0_ = _mm256_unpacklo_epi32(a, b), t1_ = _mm256_unpacklo_epi32(c, d); \
        __m256i t2_ = _mm256_unpackhi_epi32(a, b), t3_ = _mm256_unpackhi_epi32(c, d); \
        o0 = _mm256_unpacklo_epi64(t0_, t1_); o1 = _mm256_unpackhi_epi64(t0_, t1_);    \
        o2 = _mm256_unpacklo_epi64(t2_, t3_); o3 = _mm256_unpackhi_epi64(t2_, t3_);    \
    } while (0)
#define GSLC_CC_LD(p) _mm256_loadu_si256((const __m256i *)(const void *)(p))
#define GSLC_CC_ST(p, v) _mm256_storeu_si256((__m256i *)(void *)(p), (v))
#define GSLC_CC_OUT(d, q0, q1, q2, q3, sel)                                          \
    do {                                                                              \
        GSLC_CC_ST((d), _mm256_xor_si256(GSLC_CC_LD(d), _mm256_permute2x128_si256(q0, q1, sel))); \
        GSLC_CC_ST((d) + 32, _mm256_xor_si256(GSLC_CC_LD((d) + 32), _mm256_permute2x128_si256(q2, q3, sel))); \
    } while (0)

/* n8 batches of 512 bytes at p: ChaCha20 from s (counter s[12]) and
   Poly1305 into st over the ciphertext, the 32 blocks of a batch spread
   over its ten double rounds. */
GSLC_STATIC __attribute__((target("avx2,bmi2"))) GSLC_NOINLINE GSLC_ZERO_REGS void
gslc_ccp_avx2(const uint32_t *s, struct gslc_poly *st, uint8_t *p, gs_i64 n8, int decrypt) {
    const __m256i rot16 = _mm256_set_epi8(13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2,
                                          13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2);
    const __m256i rot8 = _mm256_set_epi8(14, 13, 12, 15, 10, 9, 8, 11, 6, 5, 4, 7, 2, 1, 0, 3,
                                         14, 13, 12, 15, 10, 9, 8, 11, 6, 5, 4, 7, 2, 1, 0, 3);
    const __m256i lanes = _mm256_set_epi32(7, 6, 5, 4, 3, 2, 1, 0);
    uint64_t h0 = st->h0, h1 = st->h1, h2 = st->h2, r0 = st->r0, r1 = st->r1, s1 = st->s1;
    uint32_t ctr = s[12];
    gs_i64 i;
    int r, b;
    for (i = 0; i <= n8; i++) {
        const uint8_t *hs = decrypt ? (i < n8 ? p + 512 * i : 0) : (i > 0 ? p + 512 * (i - 1) : 0);
        if (i < n8) {
            uint8_t *d = p + 512 * i;
            __m256i x0 = _mm256_set1_epi32((int)s[0]), x1 = _mm256_set1_epi32((int)s[1]);
            __m256i x2 = _mm256_set1_epi32((int)s[2]), x3 = _mm256_set1_epi32((int)s[3]);
            __m256i x4 = _mm256_set1_epi32((int)s[4]), x5 = _mm256_set1_epi32((int)s[5]);
            __m256i x6 = _mm256_set1_epi32((int)s[6]), x7 = _mm256_set1_epi32((int)s[7]);
            __m256i x8 = _mm256_set1_epi32((int)s[8]), x9 = _mm256_set1_epi32((int)s[9]);
            __m256i x10 = _mm256_set1_epi32((int)s[10]), x11 = _mm256_set1_epi32((int)s[11]);
            __m256i c12 = _mm256_add_epi32(_mm256_set1_epi32((int)(ctr + 8 * (uint32_t)i)), lanes), x12 = c12;
            __m256i x13 = _mm256_set1_epi32((int)s[13]), x14 = _mm256_set1_epi32((int)s[14]);
            __m256i x15 = _mm256_set1_epi32((int)s[15]);
            for (r = 0; r < 10; r++) {
                GSLC_CC_QR(x0, x4, x8, x12); GSLC_CC_QR(x1, x5, x9, x13);
                GSLC_CC_QR(x2, x6, x10, x14); GSLC_CC_QR(x3, x7, x11, x15);
                GSLC_CC_QR(x0, x5, x10, x15); GSLC_CC_QR(x1, x6, x11, x12);
                GSLC_CC_QR(x2, x7, x8, x13); GSLC_CC_QR(x3, x4, x9, x14);
                if (hs) for (b = r * 32 / 10; b < (r + 1) * 32 / 10; b++) GSLC_POLY_BLOCK(hs + 16 * b);
            }
            x0 = _mm256_add_epi32(x0, _mm256_set1_epi32((int)s[0])); x1 = _mm256_add_epi32(x1, _mm256_set1_epi32((int)s[1]));
            x2 = _mm256_add_epi32(x2, _mm256_set1_epi32((int)s[2])); x3 = _mm256_add_epi32(x3, _mm256_set1_epi32((int)s[3]));
            x4 = _mm256_add_epi32(x4, _mm256_set1_epi32((int)s[4])); x5 = _mm256_add_epi32(x5, _mm256_set1_epi32((int)s[5]));
            x6 = _mm256_add_epi32(x6, _mm256_set1_epi32((int)s[6])); x7 = _mm256_add_epi32(x7, _mm256_set1_epi32((int)s[7]));
            x8 = _mm256_add_epi32(x8, _mm256_set1_epi32((int)s[8])); x9 = _mm256_add_epi32(x9, _mm256_set1_epi32((int)s[9]));
            x10 = _mm256_add_epi32(x10, _mm256_set1_epi32((int)s[10])); x11 = _mm256_add_epi32(x11, _mm256_set1_epi32((int)s[11]));
            x12 = _mm256_add_epi32(x12, c12); x13 = _mm256_add_epi32(x13, _mm256_set1_epi32((int)s[13]));
            x14 = _mm256_add_epi32(x14, _mm256_set1_epi32((int)s[14])); x15 = _mm256_add_epi32(x15, _mm256_set1_epi32((int)s[15]));
            {
                __m256i a0, a1, a2, a3, b0, b1, b2, b3, c0, c1, c2, c3, d0, d1, d2, d3;
                GSLC_CC_T4(x0, x1, x2, x3, a0, a1, a2, a3);
                GSLC_CC_T4(x4, x5, x6, x7, b0, b1, b2, b3);
                GSLC_CC_T4(x8, x9, x10, x11, c0, c1, c2, c3);
                GSLC_CC_T4(x12, x13, x14, x15, d0, d1, d2, d3);
                GSLC_CC_OUT(d + 0, a0, b0, c0, d0, 0x20);
                GSLC_CC_OUT(d + 64, a1, b1, c1, d1, 0x20);
                GSLC_CC_OUT(d + 128, a2, b2, c2, d2, 0x20);
                GSLC_CC_OUT(d + 192, a3, b3, c3, d3, 0x20);
                GSLC_CC_OUT(d + 256, a0, b0, c0, d0, 0x31);
                GSLC_CC_OUT(d + 320, a1, b1, c1, d1, 0x31);
                GSLC_CC_OUT(d + 384, a2, b2, c2, d2, 0x31);
                GSLC_CC_OUT(d + 448, a3, b3, c3, d3, 0x31);
            }
        } else if (hs) {
            for (b = 0; b < 32; b++) GSLC_POLY_BLOCK(hs + 16 * b);
        }
    }
    st->h0 = h0; st->h1 = h1; st->h2 = h2;
}
#undef GSLC_CC_OUT
#undef GSLC_CC_ST
#undef GSLC_CC_LD
#undef GSLC_CC_T4
#undef GSLC_CC_QR
#undef GSLC_CC_ROTV
#endif

#if GSLC_CC_NEON
#define GSLC_CC_ROTN(x, n) vsliq_n_u32(vshrq_n_u32((x), 32 - (n)), (x), (n))
#define GSLC_CC_QR(a, b, c, d)                                                       \
    do {                                                                              \
        a = vaddq_u32(a, b); d = vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(veorq_u32(d, a)))); \
        c = vaddq_u32(c, d); b = veorq_u32(b, c); b = GSLC_CC_ROTN(b, 12);            \
        a = vaddq_u32(a, b); d = vreinterpretq_u32_u8(vqtbl1q_u8(vreinterpretq_u8_u32(veorq_u32(d, a)), rot8)); \
        c = vaddq_u32(c, d); b = veorq_u32(b, c); b = GSLC_CC_ROTN(b, 7);             \
    } while (0)
#define GSLC_CC_T4(a, b, c, d, o0, o1, o2, o3)                                       \
    do {                                                                              \
        uint32x4x2_t p_ = vtrnq_u32(a, b), q_ = vtrnq_u32(c, d);                      \
        o0 = vcombine_u32(vget_low_u32(p_.val[0]), vget_low_u32(q_.val[0]));          \
        o1 = vcombine_u32(vget_low_u32(p_.val[1]), vget_low_u32(q_.val[1]));          \
        o2 = vcombine_u32(vget_high_u32(p_.val[0]), vget_high_u32(q_.val[0]));        \
        o3 = vcombine_u32(vget_high_u32(p_.val[1]), vget_high_u32(q_.val[1]));        \
    } while (0)
#define GSLC_CC_X(d, v) vst1q_u8((d), veorq_u8(vld1q_u8(d), vreinterpretq_u8_u32(v)))

/* n4 batches of 256 bytes: four blocks in NEON lanes, the 16 Poly1305
   blocks of a batch spread over the ten double rounds. */
GSLC_STATIC GSLC_NOINLINE void gslc_ccp_neon(const uint32_t *s, struct gslc_poly *st, uint8_t *p, gs_i64 n4,
                                            int decrypt) {
    static const uint8_t rot8_tab[16] = {3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14};
    const uint8x16_t rot8 = vld1q_u8(rot8_tab);
    const uint32x4_t lanes = {0, 1, 2, 3};
    uint64_t h0 = st->h0, h1 = st->h1, h2 = st->h2, r0 = st->r0, r1 = st->r1, s1 = st->s1;
    uint32_t ctr = s[12];
    gs_i64 i;
    int r, b;
    for (i = 0; i <= n4; i++) {
        const uint8_t *hs = decrypt ? (i < n4 ? p + 256 * i : 0) : (i > 0 ? p + 256 * (i - 1) : 0);
        if (i < n4) {
            uint8_t *d = p + 256 * i;
            uint32x4_t x0 = vdupq_n_u32(s[0]), x1 = vdupq_n_u32(s[1]), x2 = vdupq_n_u32(s[2]), x3 = vdupq_n_u32(s[3]);
            uint32x4_t x4 = vdupq_n_u32(s[4]), x5 = vdupq_n_u32(s[5]), x6 = vdupq_n_u32(s[6]), x7 = vdupq_n_u32(s[7]);
            uint32x4_t x8 = vdupq_n_u32(s[8]), x9 = vdupq_n_u32(s[9]), x10 = vdupq_n_u32(s[10]), x11 = vdupq_n_u32(s[11]);
            uint32x4_t c12 = vaddq_u32(vdupq_n_u32(ctr + 4 * (uint32_t)i), lanes), x12 = c12;
            uint32x4_t x13 = vdupq_n_u32(s[13]), x14 = vdupq_n_u32(s[14]), x15 = vdupq_n_u32(s[15]);
            for (r = 0; r < 10; r++) {
                GSLC_CC_QR(x0, x4, x8, x12); GSLC_CC_QR(x1, x5, x9, x13);
                GSLC_CC_QR(x2, x6, x10, x14); GSLC_CC_QR(x3, x7, x11, x15);
                GSLC_CC_QR(x0, x5, x10, x15); GSLC_CC_QR(x1, x6, x11, x12);
                GSLC_CC_QR(x2, x7, x8, x13); GSLC_CC_QR(x3, x4, x9, x14);
                if (hs) for (b = r * 16 / 10; b < (r + 1) * 16 / 10; b++) GSLC_POLY_BLOCK(hs + 16 * b);
            }
            x0 = vaddq_u32(x0, vdupq_n_u32(s[0])); x1 = vaddq_u32(x1, vdupq_n_u32(s[1]));
            x2 = vaddq_u32(x2, vdupq_n_u32(s[2])); x3 = vaddq_u32(x3, vdupq_n_u32(s[3]));
            x4 = vaddq_u32(x4, vdupq_n_u32(s[4])); x5 = vaddq_u32(x5, vdupq_n_u32(s[5]));
            x6 = vaddq_u32(x6, vdupq_n_u32(s[6])); x7 = vaddq_u32(x7, vdupq_n_u32(s[7]));
            x8 = vaddq_u32(x8, vdupq_n_u32(s[8])); x9 = vaddq_u32(x9, vdupq_n_u32(s[9]));
            x10 = vaddq_u32(x10, vdupq_n_u32(s[10])); x11 = vaddq_u32(x11, vdupq_n_u32(s[11]));
            x12 = vaddq_u32(x12, c12); x13 = vaddq_u32(x13, vdupq_n_u32(s[13]));
            x14 = vaddq_u32(x14, vdupq_n_u32(s[14])); x15 = vaddq_u32(x15, vdupq_n_u32(s[15]));
            {
                uint32x4_t a0, a1, a2, a3, b0, b1, b2, b3, c0, c1, c2, c3, d0, d1, d2, d3;
                GSLC_CC_T4(x0, x1, x2, x3, a0, a1, a2, a3);
                GSLC_CC_T4(x4, x5, x6, x7, b0, b1, b2, b3);
                GSLC_CC_T4(x8, x9, x10, x11, c0, c1, c2, c3);
                GSLC_CC_T4(x12, x13, x14, x15, d0, d1, d2, d3);
                GSLC_CC_X(d + 0, a0); GSLC_CC_X(d + 16, b0); GSLC_CC_X(d + 32, c0); GSLC_CC_X(d + 48, d0);
                GSLC_CC_X(d + 64, a1); GSLC_CC_X(d + 80, b1); GSLC_CC_X(d + 96, c1); GSLC_CC_X(d + 112, d1);
                GSLC_CC_X(d + 128, a2); GSLC_CC_X(d + 144, b2); GSLC_CC_X(d + 160, c2); GSLC_CC_X(d + 176, d2);
                GSLC_CC_X(d + 192, a3); GSLC_CC_X(d + 208, b3); GSLC_CC_X(d + 224, c3); GSLC_CC_X(d + 240, d3);
            }
        } else if (hs) {
            for (b = 0; b < 16; b++) GSLC_POLY_BLOCK(hs + 16 * b);
        }
    }
    st->h0 = h0; st->h1 = h1; st->h2 = h2;
}
#undef GSLC_CC_X
#undef GSLC_CC_T4
#undef GSLC_CC_QR
#undef GSLC_CC_ROTN
#endif
#undef GSLC_POLY_BLOCK
#endif

GSLC_STATIC gs_i64 gslc_chacha20_poly1305(uint8_t *key, uint8_t *nonce, sl_u8 aad, sl_u8 data, uint8_t *tag,
                                         gs_i64 decrypt) {
#if GSLC_HAVE_U128
    uint32_t s[16];
    uint8_t blk[64], lens[16];
    struct gslc_poly st;
    uint64_t g0, g1, g2, m;
    gslc_u128 t;
    int64_t done = 0, off;
    int i;
    s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
    for (i = 0; i < 8; i++) s[4 + i] = gslc_le32(key + 4 * i);
    s[12] = 0;
    for (i = 0; i < 3; i++) s[13 + i] = gslc_le32(nonce + 4 * i);
    gslc_chacha_block(s, blk);
    st.r0 = gslc_le64(blk) & 0x0ffffffc0fffffffULL;
    st.r1 = gslc_le64(blk + 8) & 0x0ffffffc0ffffffcULL;
    st.s1 = st.r1 + (st.r1 >> 2);
    st.h0 = st.h1 = st.h2 = 0;
    gslc_poly_padded(&st, aad.data, aad.len);
    s[12] = 1;
#if GSLC_CC_AVX2 && !defined(__clang__)
    /* Under GCC, two passes: ChaCha20 in AVX2, then Poly1305 four blocks at
       a time in AVX2 lanes (gslc_poly_padded), which GCC compiles well;
       measured faster than stitching with scalar Poly1305 (2.26 against
       1.47 GB/s on an i7-8700, GCC 9). Under clang the vector Poly1305
       compiles to far more instructions, and stitching wins (1.89 against
       1.77). */
    if (data.len >= 512 && gslc_cpu_avx2()) {
        if (decrypt) gslc_poly_padded(&st, data.data, data.len);
        done = gslc_chacha20_blocks(key, 1, nonce, data);
        s[12] += (uint32_t)(done / 64);
        for (off = done; off < data.len; off += 64, s[12]++) {
            int64_t k, n = data.len - off < 64 ? data.len - off : 64;
            gslc_chacha_block(s, blk);
            for (k = 0; k < n; k++) data.data[off + k] ^= blk[k];
        }
        if (!decrypt) gslc_poly_padded(&st, data.data, data.len);
        goto lengths;
    }
#endif
#if GSLC_CC_AVX2
    if (data.len >= 512 && gslc_cpu_avx2()) {
        done = data.len / 512 * 512;
        gslc_ccp_avx2(s, &st, data.data, done / 512, (int)decrypt);
    }
#elif GSLC_CC_NEON
    if (data.len >= 256) {
        done = data.len / 256 * 256;
        gslc_ccp_neon(s, &st, data.data, done / 256, (int)decrypt);
    }
#endif
    s[12] += (uint32_t)(done / 64);
    /* The rest: hashed before decryption, after encryption. */
    if (decrypt) gslc_poly_padded(&st, data.data + done, data.len - done);
    for (off = done; off < data.len; off += 64, s[12]++) {
        int64_t k, n = data.len - off < 64 ? data.len - off : 64;
        gslc_chacha_block(s, blk);
        for (k = 0; k < n; k++) data.data[off + k] ^= blk[k];
    }
    if (!decrypt) gslc_poly_padded(&st, data.data + done, data.len - done);
#if GSLC_CC_AVX2 && !defined(__clang__)
lengths:
#endif
    for (i = 0; i < 8; i++) {
        lens[i] = (uint8_t)((uint64_t)aad.len >> (8 * i));
        lens[8 + i] = (uint8_t)((uint64_t)data.len >> (8 * i));
    }
    gslc_poly_blocks(&st, lens, 16);
    t = (gslc_u128)st.h0 + 5;
    g0 = (uint64_t)t;
    t = (gslc_u128)st.h1 + (uint64_t)(t >> 64);
    g1 = (uint64_t)t;
    g2 = st.h2 + (uint64_t)(t >> 64);
    m = 0 - (g2 >> 2);
    g0 = (st.h0 & ~m) | (g0 & m);
    g1 = (st.h1 & ~m) | (g1 & m);
    /* s: the one-time key's second half (block 0 bytes 16 to 31). */
    {
        uint32_t s0[16];
        uint8_t b0[64];
        for (i = 0; i < 16; i++) s0[i] = s[i];
        s0[12] = 0;
        gslc_chacha_block(s0, b0);
        t = (gslc_u128)g0 + gslc_le64(b0 + 16);
        g0 = (uint64_t)t;
        g1 = g1 + gslc_le64(b0 + 24) + (uint64_t)(t >> 64);
        gslc_zeroize_raw(b0, sizeof(b0));
        gslc_zeroize_raw(s0, sizeof(s0));
    }
    for (i = 0; i < 8; i++) {
        tag[i] = (uint8_t)(g0 >> (8 * i));
        tag[8 + i] = (uint8_t)(g1 >> (8 * i));
    }
    gslc_zeroize_raw(blk, sizeof(blk));
    gslc_zeroize_raw(s, sizeof(s));
    gslc_zeroize_raw(&st, sizeof(st));
    return 16;
#elif defined(_MSC_VER) && !defined(__clang__) && defined(_M_X64)
    /* MSVC x64: AVX2 ChaCha20 (via gslc_chacha20_blocks) + 64-bit Poly1305
       using _umul128 and _addcarry_u64. */
    uint32_t s[16];
    uint8_t blk[64], lens[16];
    uint64_t h0 = 0, h1 = 0, h2 = 0, r0, r1, s1, otk_s0, otk_s1;
    uint64_t g0, g1, g2, m;
    int64_t done = 0, off;
    int i;
    unsigned char cy;
    s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
    for (i = 0; i < 8; i++) s[4 + i] = gslc_le32(key + 4 * i);
    s[12] = 0;
    for (i = 0; i < 3; i++) s[13 + i] = gslc_le32(nonce + 4 * i);
#define GSLC_MSVC_CHACHA_BLK(st_in, out_buf)                                           \
    do {                                                                               \
        uint32_t x_[16];                                                               \
        int k_;                                                                        \
        for (k_ = 0; k_ < 16; k_++) x_[k_] = (st_in)[k_];                              \
        for (k_ = 0; k_ < 10; k_++) {                                                  \
            uint32_t t_;                                                               \
            x_[0]+=x_[4]; t_=x_[12]^x_[0]; x_[12]=(t_<<16)|(t_>>16);                   \
            x_[8]+=x_[12]; t_=x_[4]^x_[8]; x_[4]=(t_<<12)|(t_>>20);                    \
            x_[0]+=x_[4]; t_=x_[12]^x_[0]; x_[12]=(t_<<8)|(t_>>24);                    \
            x_[8]+=x_[12]; t_=x_[4]^x_[8]; x_[4]=(t_<<7)|(t_>>25);                     \
            x_[1]+=x_[5]; t_=x_[13]^x_[1]; x_[13]=(t_<<16)|(t_>>16);                   \
            x_[9]+=x_[13]; t_=x_[5]^x_[9]; x_[5]=(t_<<12)|(t_>>20);                    \
            x_[1]+=x_[5]; t_=x_[13]^x_[1]; x_[13]=(t_<<8)|(t_>>24);                    \
            x_[9]+=x_[13]; t_=x_[5]^x_[9]; x_[5]=(t_<<7)|(t_>>25);                     \
            x_[2]+=x_[6]; t_=x_[14]^x_[2]; x_[14]=(t_<<16)|(t_>>16);                   \
            x_[10]+=x_[14]; t_=x_[6]^x_[10]; x_[6]=(t_<<12)|(t_>>20);                  \
            x_[2]+=x_[6]; t_=x_[14]^x_[2]; x_[14]=(t_<<8)|(t_>>24);                    \
            x_[10]+=x_[14]; t_=x_[6]^x_[10]; x_[6]=(t_<<7)|(t_>>25);                   \
            x_[3]+=x_[7]; t_=x_[15]^x_[3]; x_[15]=(t_<<16)|(t_>>16);                   \
            x_[11]+=x_[15]; t_=x_[7]^x_[11]; x_[7]=(t_<<12)|(t_>>20);                  \
            x_[3]+=x_[7]; t_=x_[15]^x_[3]; x_[15]=(t_<<8)|(t_>>24);                    \
            x_[11]+=x_[15]; t_=x_[7]^x_[11]; x_[7]=(t_<<7)|(t_>>25);                   \
            x_[0]+=x_[5]; t_=x_[15]^x_[0]; x_[15]=(t_<<16)|(t_>>16);                   \
            x_[10]+=x_[15]; t_=x_[5]^x_[10]; x_[5]=(t_<<12)|(t_>>20);                  \
            x_[0]+=x_[5]; t_=x_[15]^x_[0]; x_[15]=(t_<<8)|(t_>>24);                    \
            x_[10]+=x_[15]; t_=x_[5]^x_[10]; x_[5]=(t_<<7)|(t_>>25);                   \
            x_[1]+=x_[6]; t_=x_[12]^x_[1]; x_[12]=(t_<<16)|(t_>>16);                   \
            x_[11]+=x_[12]; t_=x_[6]^x_[11]; x_[6]=(t_<<12)|(t_>>20);                  \
            x_[1]+=x_[6]; t_=x_[12]^x_[1]; x_[12]=(t_<<8)|(t_>>24);                    \
            x_[11]+=x_[12]; t_=x_[6]^x_[11]; x_[6]=(t_<<7)|(t_>>25);                   \
            x_[2]+=x_[7]; t_=x_[13]^x_[2]; x_[13]=(t_<<16)|(t_>>16);                   \
            x_[8]+=x_[13]; t_=x_[7]^x_[8]; x_[7]=(t_<<12)|(t_>>20);                    \
            x_[2]+=x_[7]; t_=x_[13]^x_[2]; x_[13]=(t_<<8)|(t_>>24);                    \
            x_[8]+=x_[13]; t_=x_[7]^x_[8]; x_[7]=(t_<<7)|(t_>>25);                     \
            x_[3]+=x_[4]; t_=x_[14]^x_[3]; x_[14]=(t_<<16)|(t_>>16);                   \
            x_[9]+=x_[14]; t_=x_[4]^x_[9]; x_[4]=(t_<<12)|(t_>>20);                    \
            x_[3]+=x_[4]; t_=x_[14]^x_[3]; x_[14]=(t_<<8)|(t_>>24);                    \
            x_[9]+=x_[14]; t_=x_[4]^x_[9]; x_[4]=(t_<<7)|(t_>>25);                     \
        }                                                                              \
        for (k_ = 0; k_ < 16; k_++) {                                                  \
            uint32_t v_ = x_[k_] + (st_in)[k_];                                        \
            (out_buf)[4*k_] = (uint8_t)v_; (out_buf)[4*k_+1] = (uint8_t)(v_ >> 8);     \
            (out_buf)[4*k_+2] = (uint8_t)(v_ >> 16); (out_buf)[4*k_+3] = (uint8_t)(v_ >> 24); \
        }                                                                              \
    } while (0)
#define GSLC_MSVC_POLY_STEP(ptr)                                                       \
    do {                                                                               \
        uint64_t p0l_, p0h_, p1l_, p1h_, d0l_, d0h_, d1l_, d1h_, c_;                   \
        unsigned char c0_;                                                             \
        c0_ = _addcarry_u64(0, h0, gslc_le64((ptr)), &h0);                             \
        c0_ = _addcarry_u64(c0_, h1, gslc_le64((ptr) + 8), &h1);                       \
        h2 += (uint64_t)c0_ + 1;                                                       \
        p0l_ = _umul128(h0, r0, &p0h_);                                                \
        p1l_ = _umul128(h1, s1, &p1h_);                                                \
        c0_ = _addcarry_u64(0, p0l_, p1l_, &d0l_);                                     \
        (void)_addcarry_u64(c0_, p0h_, p1h_, &d0h_);                                   \
        p0l_ = _umul128(h0, r1, &p0h_);                                                \
        p1l_ = _umul128(h1, r0, &p1h_);                                                \
        c0_ = _addcarry_u64(0, p0l_, p1l_, &d1l_);                                     \
        (void)_addcarry_u64(c0_, p0h_, p1h_, &d1h_);                                   \
        c0_ = _addcarry_u64(0, d1l_, h2 * s1, &d1l_);                                  \
        (void)_addcarry_u64(c0_, d1h_, 0, &d1h_);                                      \
        h2 = h2 * r0;                                                                  \
        h0 = d0l_;                                                                     \
        c0_ = _addcarry_u64(0, d1l_, d0h_, &h1);                                       \
        (void)_addcarry_u64(c0_, d1h_, 0, &d1h_);                                      \
        h2 += d1h_;                                                                    \
        c_ = (h2 >> 2) + (h2 & ~(uint64_t)3);                                          \
        h2 &= 3;                                                                       \
        c0_ = _addcarry_u64(0, h0, c_, &h0);                                           \
        c0_ = _addcarry_u64(c0_, h1, 0, &h1);                                          \
        h2 += c0_;                                                                     \
    } while (0)
#define GSLC_MSVC_POLY_PAD(buf_ptr, buf_len)                                           \
    do {                                                                               \
        const uint8_t *bp_ = (buf_ptr);                                                \
        int64_t bl_ = (buf_len);                                                       \
        for (; bl_ >= 16; bl_ -= 16, bp_ += 16) { GSLC_MSVC_POLY_STEP(bp_); }          \
        if (bl_ > 0) {                                                                 \
            uint8_t pad_[16] = {0};                                                    \
            int64_t j_;                                                                \
            for (j_ = 0; j_ < bl_; j_++) pad_[j_] = bp_[j_];                           \
            GSLC_MSVC_POLY_STEP(pad_);                                                 \
        }                                                                              \
    } while (0)
    GSLC_MSVC_CHACHA_BLK(s, blk);
    r0 = gslc_le64(blk) & 0x0ffffffc0fffffffULL;
    r1 = gslc_le64(blk + 8) & 0x0ffffffc0ffffffcULL;
    s1 = r1 + (r1 >> 2);
    otk_s0 = gslc_le64(blk + 16);
    otk_s1 = gslc_le64(blk + 24);
    GSLC_MSVC_POLY_PAD(aad.data, aad.len);
    if (decrypt) GSLC_MSVC_POLY_PAD(data.data, data.len);
    s[12] = 1;
    done = gslc_chacha20_blocks(key, 1, nonce, data);
    s[12] += (uint32_t)(done / 64);
    for (off = done; off < data.len; off += 64, s[12]++) {
        int64_t k, n = data.len - off < 64 ? data.len - off : 64;
        GSLC_MSVC_CHACHA_BLK(s, blk);
        for (k = 0; k < n; k++) data.data[off + k] ^= blk[k];
    }
    if (!decrypt) GSLC_MSVC_POLY_PAD(data.data, data.len);
    for (i = 0; i < 8; i++) {
        lens[i] = (uint8_t)((uint64_t)aad.len >> (8 * i));
        lens[8 + i] = (uint8_t)((uint64_t)data.len >> (8 * i));
    }
    GSLC_MSVC_POLY_STEP(lens);
    cy = _addcarry_u64(0, h0, 5, &g0);
    cy = _addcarry_u64(cy, h1, 0, &g1);
    g2 = h2 + cy;
    m = 0 - (g2 >> 2);
    g0 = (h0 & ~m) | (g0 & m);
    g1 = (h1 & ~m) | (g1 & m);
    cy = _addcarry_u64(0, g0, otk_s0, &g0);
    (void)_addcarry_u64(cy, g1, otk_s1, &g1);
    for (i = 0; i < 8; i++) {
        tag[i] = (uint8_t)(g0 >> (8 * i));
        tag[8 + i] = (uint8_t)(g1 >> (8 * i));
    }
    gslc_zeroize_raw(blk, sizeof(blk));
    gslc_zeroize_raw(s, sizeof(s));
    otk_s0 = otk_s1 = r0 = r1 = s1 = h0 = h1 = h2 = 0;
#undef GSLC_MSVC_POLY_PAD
#undef GSLC_MSVC_POLY_STEP
#undef GSLC_MSVC_CHACHA_BLK
    return 16;
#else
    (void)key; (void)nonce; (void)aad; (void)data; (void)tag; (void)decrypt;
    return 0;
#endif
}

/* ---------------------------------------------------------------------
   SHA-1, SHA-256 and SHA-512 on AVX2 and BMI2, for the x86-64 CPUs
   without SHA instructions (gslc_cpu_crypto() reports none on x86-64):
   the message schedules of eight blocks at once (four for SHA-512), a
   block to each lane, stored as W[t] + K[t]; then each block's rounds in
   the scalar registers, rotating with rorx and taking Ch's ~e & g with
   andn, neither of which baseline x86-64 code (the Goose fallback) has.
   gslc_sha1_avx2, gslc_sha256_avx2 and gslc_sha512_avx2 do the whole
   batches of the blocks at p and return the bytes they did (0 where this
   build or CPU has no such code); the caller does the rest, fewer blocks
   than a batch, with its own code, which one block at a time is as fast
   as these rounds without the batch's schedule. */

#if GSLC_CRYPTO_X86
#define GSLC_SHAX 1
#include <immintrin.h>
#if defined(_MSC_VER) && !defined(__clang__)
#define GSLC_SHAX_TARGET
#define GSLC_ROR32(x, n) _rorx_u32((x), (n))
#define GSLC_ROR64(x, n) _rorx_u64((x), (n))
#define GSLC_ANDN32(x, y) _andn_u32((x), (y))
#define GSLC_ANDN64(x, y) _andn_u64((x), (y))
#else
#define GSLC_SHAX_TARGET __attribute__((target("avx2,bmi,bmi2")))
#define GSLC_ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define GSLC_ROR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))
#define GSLC_ANDN32(x, y) (~(x) & (y))
#define GSLC_ANDN64(x, y) (~(x) & (y))
#endif

/* AVX2, BMI1 and BMI2 (CPUID 7: EBX bits 5, 3 and 8), with the OS saving
   the YMM registers (CPUID 1: ECX bits 27 OSXSAVE and 28 AVX; XCR0 bits 1
   and 2). */
GSLC_STATIC int gslc_cpu_shax(void) {
    static volatile int f;
    int r = f;
    if (!r) {
        uint32_t c1, b7;
        int os = 0;
#if defined(_MSC_VER) && !defined(__clang__)
        int q[4];
        __cpuid(q, 1);
        c1 = (uint32_t)q[2];
        __cpuidex(q, 7, 0);
        b7 = (uint32_t)q[1];
        if (((c1 >> 27) & 1) && ((c1 >> 28) & 1)) os = (_xgetbv(0) & 6) == 6;
#else
        uint32_t a, b, c, d;
        __asm__("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(1), "c"(0));
        c1 = c;
        __asm__("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(7), "c"(0));
        b7 = b;
        if (((c1 >> 27) & 1) && ((c1 >> 28) & 1)) {
            uint32_t lo, hi;
            __asm__("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
            os = (lo & 6) == 6;
            (void)hi;
        }
#endif
        r = os && ((b7 >> 5) & 1) && ((b7 >> 3) & 1) && ((b7 >> 8) & 1) ? 1 : 2;
        f = r;
    }
    return r == 1;
}

#define GSLC_LDV(p) _mm256_loadu_si256((const __m256i *)(const void *)(p))
#define GSLC_STV(p, v) _mm256_storeu_si256((__m256i *)(void *)(p), (v))

/* Eight rows of eight 32-bit words, transposed: o<i> gets word i of each
   row r0 to r7. */
#define GSLC_T8X8(r0, r1, r2, r3, r4, r5, r6, r7, o0, o1, o2, o3, o4, o5, o6, o7)      \
    {                                                                                  \
        __m256i t0_ = _mm256_unpacklo_epi32(r0, r1), t1_ = _mm256_unpackhi_epi32(r0, r1); \
        __m256i t2_ = _mm256_unpacklo_epi32(r2, r3), t3_ = _mm256_unpackhi_epi32(r2, r3); \
        __m256i t4_ = _mm256_unpacklo_epi32(r4, r5), t5_ = _mm256_unpackhi_epi32(r4, r5); \
        __m256i t6_ = _mm256_unpacklo_epi32(r6, r7), t7_ = _mm256_unpackhi_epi32(r6, r7); \
        __m256i u0_ = _mm256_unpacklo_epi64(t0_, t2_), u1_ = _mm256_unpackhi_epi64(t0_, t2_); \
        __m256i u2_ = _mm256_unpacklo_epi64(t1_, t3_), u3_ = _mm256_unpackhi_epi64(t1_, t3_); \
        __m256i u4_ = _mm256_unpacklo_epi64(t4_, t6_), u5_ = _mm256_unpackhi_epi64(t4_, t6_); \
        __m256i u6_ = _mm256_unpacklo_epi64(t5_, t7_), u7_ = _mm256_unpackhi_epi64(t5_, t7_); \
        o0 = _mm256_permute2x128_si256(u0_, u4_, 0x20);                                \
        o1 = _mm256_permute2x128_si256(u1_, u5_, 0x20);                                \
        o2 = _mm256_permute2x128_si256(u2_, u6_, 0x20);                                \
        o3 = _mm256_permute2x128_si256(u3_, u7_, 0x20);                                \
        o4 = _mm256_permute2x128_si256(u0_, u4_, 0x31);                                \
        o5 = _mm256_permute2x128_si256(u1_, u5_, 0x31);                                \
        o6 = _mm256_permute2x128_si256(u2_, u6_, 0x31);                                \
        o7 = _mm256_permute2x128_si256(u3_, u7_, 0x31);                                \
    }

/* Words 0 to 15 of eight 64-byte blocks at p, big-endian, into w[0..16]
   with block l in lane l. */
#define GSLC_LOAD8(w, p, bs)                                                           \
    {                                                                                  \
        int h_;                                                                        \
        for (h_ = 0; h_ < 2; h_++) {                                                   \
            const uint8_t *q_ = (p) + 32 * h_;                                         \
            __m256i r0_ = _mm256_shuffle_epi8(GSLC_LDV(q_), bs);                       \
            __m256i r1_ = _mm256_shuffle_epi8(GSLC_LDV(q_ + 64), bs);                  \
            __m256i r2_ = _mm256_shuffle_epi8(GSLC_LDV(q_ + 128), bs);                 \
            __m256i r3_ = _mm256_shuffle_epi8(GSLC_LDV(q_ + 192), bs);                 \
            __m256i r4_ = _mm256_shuffle_epi8(GSLC_LDV(q_ + 256), bs);                 \
            __m256i r5_ = _mm256_shuffle_epi8(GSLC_LDV(q_ + 320), bs);                 \
            __m256i r6_ = _mm256_shuffle_epi8(GSLC_LDV(q_ + 384), bs);                 \
            __m256i r7_ = _mm256_shuffle_epi8(GSLC_LDV(q_ + 448), bs);                 \
            GSLC_T8X8(r0_, r1_, r2_, r3_, r4_, r5_, r6_, r7_, w[8 * h_], w[8 * h_ + 1],   \
                      w[8 * h_ + 2], w[8 * h_ + 3], w[8 * h_ + 4], w[8 * h_ + 5],      \
                      w[8 * h_ + 6], w[8 * h_ + 7])                                    \
        }                                                                              \
    }

/* SHA-256. A round, the names rotating, kw = K[t] + W[t]; only d and h
   change. Maj(a, b, c) = b ^ ((a ^ b) & (b ^ c)), b ^ c being the last
   round's a ^ b: xbc comes in, xab goes out. What is ready early is added
   first and Sigma1(e), the last to be ready, last: the new e is then four
   cycles after e, where d + (t + Sigma1(e)) took six. */
#define GSLC_S2_BS0(a) (GSLC_ROR32(a, 2) ^ GSLC_ROR32(a, 13) ^ GSLC_ROR32(a, 22))
#define GSLC_S2_BS1(e) (GSLC_ROR32(e, 6) ^ GSLC_ROR32(e, 11) ^ GSLC_ROR32(e, 25))
#define GSLC_S2_R(a, b, c, d, e, f, g, h, kw, xab, xbc)                                \
    {                                                                                  \
        uint32_t t_ = (h + (kw)) + ((e & f) ^ GSLC_ANDN32(e, g));                      \
        uint32_t s_ = GSLC_S2_BS1(e);                                                  \
        xab = a ^ b;                                                                   \
        h = (t_ + GSLC_S2_BS0(a)) + (b ^ (xab & xbc));                                 \
        d += t_;                                                                       \
        d += s_;                                                                       \
        h += s_;                                                                       \
    }
/* Eight rounds, kw of round j at k[j * s]; the names are back after them. */
#define GSLC_S2_R8(k, s)                                                               \
    GSLC_S2_R(a, b, c, d, e, f, g, h, (k)[0], x0, x1)                                  \
    GSLC_S2_R(h, a, b, c, d, e, f, g, (k)[1 * (s)], x1, x0)                            \
    GSLC_S2_R(g, h, a, b, c, d, e, f, (k)[2 * (s)], x0, x1)                            \
    GSLC_S2_R(f, g, h, a, b, c, d, e, (k)[3 * (s)], x1, x0)                            \
    GSLC_S2_R(e, f, g, h, a, b, c, d, (k)[4 * (s)], x0, x1)                            \
    GSLC_S2_R(d, e, f, g, h, a, b, c, (k)[5 * (s)], x1, x0)                            \
    GSLC_S2_R(c, d, e, f, g, h, a, b, (k)[6 * (s)], x0, x1)                            \
    GSLC_S2_R(b, c, d, e, f, g, h, a, (k)[7 * (s)], x1, x0)

/* The 64 rounds of one block from wk (kw of round t at wk[t * s]) into st. */
#define GSLC_S2_BLOCK(st, wk, s)                                                       \
    {                                                                                  \
        uint32_t a = st[0], b = st[1], c = st[2], d = st[3];                           \
        uint32_t e = st[4], f = st[5], g = st[6], h = st[7];                           \
        uint32_t x0 = 0, x1 = b ^ c;                                                   \
        int j_;                                                                        \
        for (j_ = 0; j_ < 64; j_ += 8) { GSLC_S2_R8((wk) + j_ * (s), s) }              \
        st[0] += a; st[1] += b; st[2] += c; st[3] += d;                                \
        st[4] += e; st[5] += f; st[6] += g; st[7] += h;                                \
    }

GSLC_STATIC GSLC_SHAX_TARGET GSLC_NOINLINE void gslc_sha256_x8(uint32_t *st, const uint8_t *p, gs_i64 nb) {
    __m256i w[64];
    uint32_t wk[64 * 8];
    const __m256i bs = _mm256_setr_epi8(3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12,
                                        3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12);
    int t, l;
    for (; nb >= 8; nb -= 8, p += 512) {
        GSLC_LOAD8(w, p, bs)
        for (t = 16; t < 64; t++) {
            __m256i x = w[t - 15], y = w[t - 2];
            __m256i s0 = _mm256_xor_si256(
                _mm256_xor_si256(_mm256_or_si256(_mm256_srli_epi32(x, 7), _mm256_slli_epi32(x, 25)),
                                 _mm256_or_si256(_mm256_srli_epi32(x, 18), _mm256_slli_epi32(x, 14))),
                _mm256_srli_epi32(x, 3));
            __m256i s1 = _mm256_xor_si256(
                _mm256_xor_si256(_mm256_or_si256(_mm256_srli_epi32(y, 17), _mm256_slli_epi32(y, 15)),
                                 _mm256_or_si256(_mm256_srli_epi32(y, 19), _mm256_slli_epi32(y, 13))),
                _mm256_srli_epi32(y, 10));
            w[t] = _mm256_add_epi32(_mm256_add_epi32(s0, w[t - 16]), _mm256_add_epi32(s1, w[t - 7]));
        }
        for (t = 0; t < 64; t++)
            GSLC_STV(wk + 8 * t, _mm256_add_epi32(w[t], _mm256_set1_epi32((int)gslc_sha256_k[t])));
        for (l = 0; l < 8; l++) { GSLC_S2_BLOCK(st, wk + l, 8) }
    }
}

GSLC_STATIC gs_i64 gslc_sha256_avx2(gs_u32 *st, sl_u8 p) {
    uint32_t h[8];
    gs_i64 nb = p.len / 64;
    int i;
    if (nb < 8 || !gslc_cpu_shax()) return 0;
    for (i = 0; i < 8; i++) h[i] = st[i];
    gslc_sha256_x8(h, p.data, nb / 8 * 8);
    for (i = 0; i < 8; i++) st[i] = h[i];
    return nb / 8 * 512;
}

/* SHA-512, the same with 64-bit words, 80 rounds and four blocks a batch. */
#define GSLC_S5_BS0(a) (GSLC_ROR64(a, 28) ^ GSLC_ROR64(a, 34) ^ GSLC_ROR64(a, 39))
#define GSLC_S5_BS1(e) (GSLC_ROR64(e, 14) ^ GSLC_ROR64(e, 18) ^ GSLC_ROR64(e, 41))
#define GSLC_S5_R(a, b, c, d, e, f, g, h, kw, xab, xbc)                                \
    {                                                                                  \
        uint64_t t_ = (h + (kw)) + ((e & f) ^ GSLC_ANDN64(e, g));                      \
        uint64_t s_ = GSLC_S5_BS1(e);                                                  \
        xab = a ^ b;                                                                   \
        h = (t_ + GSLC_S5_BS0(a)) + (b ^ (xab & xbc));                                 \
        d += t_;                                                                       \
        d += s_;                                                                       \
        h += s_;                                                                       \
    }
#define GSLC_S5_R8(k, s)                                                               \
    GSLC_S5_R(a, b, c, d, e, f, g, h, (k)[0], x0, x1)                                  \
    GSLC_S5_R(h, a, b, c, d, e, f, g, (k)[1 * (s)], x1, x0)                            \
    GSLC_S5_R(g, h, a, b, c, d, e, f, (k)[2 * (s)], x0, x1)                            \
    GSLC_S5_R(f, g, h, a, b, c, d, e, (k)[3 * (s)], x1, x0)                            \
    GSLC_S5_R(e, f, g, h, a, b, c, d, (k)[4 * (s)], x0, x1)                            \
    GSLC_S5_R(d, e, f, g, h, a, b, c, (k)[5 * (s)], x1, x0)                            \
    GSLC_S5_R(c, d, e, f, g, h, a, b, (k)[6 * (s)], x0, x1)                            \
    GSLC_S5_R(b, c, d, e, f, g, h, a, (k)[7 * (s)], x1, x0)
#define GSLC_S5_BLOCK(st, wk, s)                                                       \
    {                                                                                  \
        uint64_t a = st[0], b = st[1], c = st[2], d = st[3];                           \
        uint64_t e = st[4], f = st[5], g = st[6], h = st[7];                           \
        uint64_t x0 = 0, x1 = b ^ c;                                                   \
        int j_;                                                                        \
        for (j_ = 0; j_ < 80; j_ += 8) { GSLC_S5_R8((wk) + j_ * (s), s) }              \
        st[0] += a; st[1] += b; st[2] += c; st[3] += d;                                \
        st[4] += e; st[5] += f; st[6] += g; st[7] += h;                                \
    }

#define GSLC_ROTV64(x, n) _mm256_or_si256(_mm256_srli_epi64((x), (n)), _mm256_slli_epi64((x), 64 - (n)))

GSLC_STATIC GSLC_SHAX_TARGET GSLC_NOINLINE void gslc_sha512_x4(uint64_t *st, const uint8_t *p, gs_i64 nb) {
    __m256i w[80];
    uint64_t wk[80 * 4];
    const __m256i bs = _mm256_setr_epi8(7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8,
                                        7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8);
    int t, l, g;
    for (; nb >= 4; nb -= 4, p += 512) {
        /* Words 4g to 4g + 3 of the four blocks, transposed. */
        for (g = 0; g < 4; g++) {
            __m256i r0 = _mm256_shuffle_epi8(GSLC_LDV(p + 32 * g), bs);
            __m256i r1 = _mm256_shuffle_epi8(GSLC_LDV(p + 128 + 32 * g), bs);
            __m256i r2 = _mm256_shuffle_epi8(GSLC_LDV(p + 256 + 32 * g), bs);
            __m256i r3 = _mm256_shuffle_epi8(GSLC_LDV(p + 384 + 32 * g), bs);
            __m256i t0 = _mm256_unpacklo_epi64(r0, r1), t1 = _mm256_unpackhi_epi64(r0, r1);
            __m256i t2 = _mm256_unpacklo_epi64(r2, r3), t3 = _mm256_unpackhi_epi64(r2, r3);
            w[4 * g] = _mm256_permute2x128_si256(t0, t2, 0x20);
            w[4 * g + 1] = _mm256_permute2x128_si256(t1, t3, 0x20);
            w[4 * g + 2] = _mm256_permute2x128_si256(t0, t2, 0x31);
            w[4 * g + 3] = _mm256_permute2x128_si256(t1, t3, 0x31);
        }
        for (t = 16; t < 80; t++) {
            __m256i x = w[t - 15], y = w[t - 2];
            __m256i s0 = _mm256_xor_si256(_mm256_xor_si256(GSLC_ROTV64(x, 1), GSLC_ROTV64(x, 8)),
                                          _mm256_srli_epi64(x, 7));
            __m256i s1 = _mm256_xor_si256(_mm256_xor_si256(GSLC_ROTV64(y, 19), GSLC_ROTV64(y, 61)),
                                          _mm256_srli_epi64(y, 6));
            w[t] = _mm256_add_epi64(_mm256_add_epi64(s0, w[t - 16]), _mm256_add_epi64(s1, w[t - 7]));
        }
        for (t = 0; t < 80; t++)
            GSLC_STV(wk + 4 * t, _mm256_add_epi64(w[t], _mm256_set1_epi64x((long long)gslc_sha512_k[t])));
        for (l = 0; l < 4; l++) { GSLC_S5_BLOCK(st, wk + l, 4) }
    }
}

GSLC_STATIC gs_i64 gslc_sha512_avx2(gs_u64 *st, sl_u8 p) {
    uint64_t h[8];
    gs_i64 nb = p.len / 128;
    int i;
    if (nb < 4 || !gslc_cpu_shax()) return 0;
    for (i = 0; i < 8; i++) h[i] = st[i];
    gslc_sha512_x4(h, p.data, nb / 4 * 4);
    for (i = 0; i < 8; i++) st[i] = h[i];
    return nb / 4 * 512;
}

/* SHA-1: e += rotl(a, 5) + F(b, c, d) + kw and b = rotl(b, 30), the names
   rotating; after five rounds they are back. rotl(a, 5) is added last, a
   being the last round's result. Maj's two terms have no bit in common,
   so they are added. */
#define GSLC_ROL32(x, n) GSLC_ROR32(x, 32 - (n))
#define GSLC_S1_CH(b, c, d) ((b & c) ^ GSLC_ANDN32(b, d))
#define GSLC_S1_PAR(b, c, d) (b ^ c ^ d)
#define GSLC_S1_MAJ(b, c, d) ((b & c) + (d & (b ^ c)))
#define GSLC_S1_R(F, a, b, c, d, e, kw)                                                \
    {                                                                                  \
        e += (kw) + F(b, c, d);                                                        \
        e += GSLC_ROL32(a, 5);                                                         \
        b = GSLC_ROL32(b, 30);                                                         \
    }
#define GSLC_S1_R5(F, k, s)                                                            \
    GSLC_S1_R(F, a, b, c, d, e, (k)[0])                                                \
    GSLC_S1_R(F, e, a, b, c, d, (k)[1 * (s)])                                          \
    GSLC_S1_R(F, d, e, a, b, c, (k)[2 * (s)])                                          \
    GSLC_S1_R(F, c, d, e, a, b, (k)[3 * (s)])                                          \
    GSLC_S1_R(F, b, c, d, e, a, (k)[4 * (s)])
#define GSLC_S1_BLOCK(st, wk, s)                                                       \
    {                                                                                  \
        uint32_t a = st[0], b = st[1], c = st[2], d = st[3], e = st[4];                \
        int j_;                                                                        \
        for (j_ = 0; j_ < 20; j_ += 5) { GSLC_S1_R5(GSLC_S1_CH, (wk) + j_ * (s), s) }  \
        for (; j_ < 40; j_ += 5) { GSLC_S1_R5(GSLC_S1_PAR, (wk) + j_ * (s), s) }       \
        for (; j_ < 60; j_ += 5) { GSLC_S1_R5(GSLC_S1_MAJ, (wk) + j_ * (s), s) }       \
        for (; j_ < 80; j_ += 5) { GSLC_S1_R5(GSLC_S1_PAR, (wk) + j_ * (s), s) }       \
        st[0] += a; st[1] += b; st[2] += c; st[3] += d; st[4] += e;                    \
    }
#define GSLC_S1_K(t) ((t) < 20 ? 0x5a827999u : (t) < 40 ? 0x6ed9eba1u : (t) < 60 ? 0x8f1bbcdcu : 0xca62c1d6u)

GSLC_STATIC GSLC_SHAX_TARGET GSLC_NOINLINE void gslc_sha1_x8(uint32_t *st, const uint8_t *p, gs_i64 nb) {
    __m256i w[80];
    uint32_t wk[80 * 8];
    const __m256i bs = _mm256_setr_epi8(3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12,
                                        3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12);
    int t, l;
    for (; nb >= 8; nb -= 8, p += 512) {
        GSLC_LOAD8(w, p, bs)
        for (t = 16; t < 80; t++) {
            __m256i x = _mm256_xor_si256(_mm256_xor_si256(w[t - 3], w[t - 8]),
                                         _mm256_xor_si256(w[t - 14], w[t - 16]));
            w[t] = _mm256_or_si256(_mm256_slli_epi32(x, 1), _mm256_srli_epi32(x, 31));
        }
        for (t = 0; t < 80; t++)
            GSLC_STV(wk + 8 * t, _mm256_add_epi32(w[t], _mm256_set1_epi32((int)GSLC_S1_K(t))));
        for (l = 0; l < 8; l++) { GSLC_S1_BLOCK(st, wk + l, 8) }
    }
}

GSLC_STATIC gs_i64 gslc_sha1_avx2(gs_u32 *st, sl_u8 p) {
    uint32_t h[5];
    gs_i64 nb = p.len / 64;
    int i;
    if (nb < 8 || !gslc_cpu_shax()) return 0;
    for (i = 0; i < 5; i++) h[i] = st[i];
    gslc_sha1_x8(h, p.data, nb / 8 * 8);
    for (i = 0; i < 5; i++) st[i] = h[i];
    return nb / 8 * 512;
}
#else
GSLC_STATIC gs_i64 gslc_sha1_avx2(gs_u32 *st, sl_u8 p) { (void)st; (void)p; return 0; }
GSLC_STATIC gs_i64 gslc_sha256_avx2(gs_u32 *st, sl_u8 p) { (void)st; (void)p; return 0; }
GSLC_STATIC gs_i64 gslc_sha512_avx2(gs_u64 *st, sl_u8 p) { (void)st; (void)p; return 0; }
#endif

/* Dead-store-elimination-proof zeroization for secret byte slices and u64
   key schedules, plus optimization barriers and stack scrubbing. */
GSLC_STATIC void gslc_zeroize(sl_u8 buf) {
    gslc_zeroize_raw(buf.data, buf.len > 0 ? (size_t)buf.len : 0);
}

GSLC_STATIC void gslc_zeroize_u64(gs_u64 *p, gs_i64 n) {
    if (!p || n <= 0) return;
    volatile uint64_t *vp = (volatile uint64_t *)p;
    gs_i64 i;
    for (i = 0; i < n; i++) vp[i] = 0;
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(p) : "memory");
#elif defined(_MSC_VER)
    _ReadWriteBarrier();
#endif
}

GSLC_STATIC GSLC_NOINLINE void gslc_scrub_stack_1024(void) {
    uint8_t scrub[1024];
    gslc_zeroize_raw(scrub, sizeof(scrub));
}

GSLC_STATIC GSLC_INLINE uint32_t gslc_barrier_u32(uint32_t v) {
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
    __asm__ __volatile__("" : "+r"(v) : : );
    return v;
#else
    volatile uint32_t tmp = v;
    return tmp;
#endif
}

GSLC_STATIC GSLC_INLINE uint64_t gslc_barrier_u64(uint64_t v) {
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
    __asm__ __volatile__("" : "+r"(v) : : );
    return v;
#else
    volatile uint64_t tmp = v;
    return tmp;
#endif
}

#endif
